//! Local IPC between `stolasedrd` and `stolasedr`.
//!
//! Transport: a Unix stream socket (`/run/stolasedr/stolasedr.sock`), readable
//! by root only. Framing: one JSON document per line. A connection may carry
//! several request/response pairs; each request gets exactly one response.

use std::{io, path::Path, time::Duration};

use chrono::{DateTime, Utc};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use tokio::{
    io::{AsyncBufRead, AsyncBufReadExt, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::UnixStream,
};

use crate::{
    alert::{Alert, AlertKind, Severity},
    config::{Mode, Plan},
    i18n::Language,
};

/// Maximum size of a single framed message, newline included. Large enough
/// for a full page of recent events.
pub const MAX_MESSAGE_BYTES: u64 = 1024 * 1024;

/// How long the CLI waits for an answer. Generous because `TestAlert` waits
/// for Telegram, including its retries.
pub const CLIENT_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Ping,
    Status,
    ReloadConfig,
    TestAlert,
    /// Most recent alerts, newest first.
    Events {
        limit: usize,
    },
    /// Start a full file scan now.
    ScanNow,
    /// Build the activity report for the current period and send it to
    /// Telegram (when configured). The text is returned either way.
    SendReport,
    /// Re-read the YARA rules directory.
    ReloadRules,
    /// Any agent API call (see `crate::api`).
    Api {
        request: crate::api::ApiRequest,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Pong { version: String },
    Status(DaemonStatus),
    Events { events: Vec<EventRecord> },
    Ok { message: String },
    Error { message: String },
    Api { response: crate::api::ApiResponse },
}

/// An alert as remembered by the agent for `stolasedr events`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventRecord {
    /// Row id in the event history (0 for events not yet stored).
    #[serde(default)]
    pub id: i64,
    pub timestamp: DateTime<Utc>,
    pub severity: Severity,
    pub kind: AlertKind,
    pub title: String,
    pub fields: Vec<(String, String)>,
}

impl From<&Alert> for EventRecord {
    fn from(alert: &Alert) -> Self {
        Self {
            id: 0,
            timestamp: alert.timestamp,
            severity: alert.severity,
            kind: alert.kind,
            title: alert.title.clone(),
            fields: alert.fields.clone(),
        }
    }
}

/// Health of one detector, shown by `stolasedr status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetectorStatus {
    pub name: String,
    pub enabled: bool,
    pub last_run: Option<DateTime<Utc>>,
    /// Short human-readable summary of the last run.
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DaemonStatus {
    pub version: String,
    pub pid: u32,
    pub started_at: DateTime<Utc>,
    pub uptime_secs: u64,
    pub mode: Mode,
    pub language: Language,
    pub telegram_enabled: bool,
    pub alerts_sent: u64,
    pub alerts_suppressed: u64,
    pub alerts_failed: u64,
    pub hostname: String,
    /// What alerts call the server: the panel name with the hostname, or
    /// the hostname alone.
    #[serde(default)]
    pub display_name: String,
    /// Name given in the panel, if any.
    #[serde(default)]
    pub panel_name: Option<String>,
    pub primary_ip: Option<String>,
    pub config_path: String,
    pub detectors: Vec<DetectorStatus>,
    /// Resident memory of the agent.
    pub memory_rss_kb: u64,
    /// Number of compiled YARA rules; `None` when YARA is unavailable.
    pub yara_rules: Option<usize>,
    /// Telegram commands accepted from this many admins (0 = disabled).
    pub telegram_admins: usize,
    /// Automatic response is active (`mode = "protect"`).
    #[serde(default)]
    pub protect_active: bool,
    /// Addresses currently banned by the agent.
    #[serde(default)]
    pub active_bans: usize,
    /// Score of the latest security audit, 0-100.
    #[serde(default)]
    pub security_score: Option<u8>,
    /// Link to the admin panel account.
    #[serde(default)]
    pub account: AccountInfo,
    /// Link to the StolasEDR cloud.
    #[serde(default)]
    pub cloud: CloudLink,
    /// What the panel may do on this server (`[cloud] panel_commands`).
    #[serde(default)]
    pub panel_commands: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudLink {
    /// Cloud address from `[cloud] url`; `None` = standalone.
    pub url: Option<String>,
    /// Last successful heartbeat since the agent started.
    pub last_contact: Option<DateTime<Utc>>,
    /// Error of the latest attempt, if it failed.
    pub last_error: Option<String>,
    /// Subscription as the cloud reported it in the last heartbeat.
    #[serde(default)]
    pub subscription: Option<SubscriptionInfo>,
}

/// State of the account's subscription. Protection never depends on it:
/// without one the agent only stops getting rule and blocklist updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubscriptionState {
    Active,
    /// Expired recently; the cloud still serves updates until `grace_until`.
    Grace,
    Expired,
    /// The account never had one.
    None,
}

impl SubscriptionState {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "active" => Some(Self::Active),
            "grace" => Some(Self::Grace),
            "expired" => Some(Self::Expired),
            "none" => Some(Self::None),
            _ => None,
        }
    }
}

impl SubscriptionInfo {
    /// One line for `stolas status` and the daily report, e.g.
    /// "expired; rules and the blocklist are not updated since 2026-12-01
    /// (protection keeps working)".
    pub fn describe(&self, s: &crate::i18n::Strings) -> String {
        let day = |t: Option<DateTime<Utc>>| {
            t.map(|t| t.format("%Y-%m-%d").to_string())
                .unwrap_or_else(|| "?".to_owned())
        };
        match self.state {
            SubscriptionState::Active => {
                format!("{} {}", s.sub_active_until, day(self.active_until))
            }
            SubscriptionState::Grace => format!(
                "{} {} ({})",
                s.sub_grace,
                day(self.grace_until),
                s.sub_protection
            ),
            SubscriptionState::Expired => format!(
                "{} {} ({})",
                s.sub_expired,
                day(self.grace_until),
                s.sub_protection
            ),
            SubscriptionState::None => format!("{} ({})", s.sub_none, s.sub_protection),
        }
    }

    /// True when updates have stopped or are about to.
    pub fn needs_attention(&self) -> bool {
        self.state != SubscriptionState::Active
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionInfo {
    pub state: SubscriptionState,
    pub active_until: Option<DateTime<Utc>>,
    /// Updates stop after this moment if the subscription is not renewed.
    pub grace_until: Option<DateTime<Utc>>,
}

/// Account fields reported by the agent; see [`crate::config::Account`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountInfo {
    pub plan: Plan,
    pub server_id: Option<String>,
    pub watcher_id: Option<String>,
    /// Servers allowed by the plan; `None` = individual.
    pub server_limit: Option<u32>,
    /// Watchers allowed by the plan; `None` = individual.
    pub watcher_limit: Option<u32>,
}

#[derive(Debug, thiserror::Error)]
pub enum IpcError {
    #[error("the agent is not running (no socket at {path})")]
    NotRunning { path: String },
    #[error("permission denied on {path}; run this command as root (sudo)")]
    PermissionDenied { path: String },
    #[error("I/O error while talking to the agent: {0}")]
    Io(#[from] io::Error),
    #[error("malformed IPC message: {0}")]
    Protocol(String),
    #[error("timed out waiting for the agent")]
    Timeout,
    #[error("the agent closed the connection without replying")]
    Closed,
}

/// Reads one framed message. Returns `Ok(None)` on a clean end of stream.
pub async fn read_message<T, R>(reader: &mut R) -> Result<Option<T>, IpcError>
where
    T: DeserializeOwned,
    R: AsyncBufRead + Unpin,
{
    let mut line = String::new();
    let read = (&mut *reader)
        .take(MAX_MESSAGE_BYTES)
        .read_line(&mut line)
        .await?;
    if read == 0 {
        return Ok(None);
    }
    if !line.ends_with('\n') && read as u64 >= MAX_MESSAGE_BYTES {
        return Err(IpcError::Protocol(format!(
            "message exceeds {MAX_MESSAGE_BYTES} bytes"
        )));
    }
    serde_json::from_str(line.trim_end())
        .map(Some)
        .map_err(|e| IpcError::Protocol(e.to_string()))
}

/// Writes one framed message and flushes it.
pub async fn write_message<T, W>(writer: &mut W, message: &T) -> Result<(), IpcError>
where
    T: Serialize,
    W: AsyncWrite + Unpin,
{
    let mut buf = serde_json::to_vec(message).map_err(|e| IpcError::Protocol(e.to_string()))?;
    buf.push(b'\n');
    writer.write_all(&buf).await?;
    writer.flush().await?;
    Ok(())
}

/// Sends a single request to the agent and waits for its response.
pub async fn request(socket: &Path, req: &Request) -> Result<Response, IpcError> {
    let exchange = async {
        let stream = UnixStream::connect(socket).await.map_err(|e| {
            let path = socket.display().to_string();
            match e.kind() {
                io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
                    IpcError::NotRunning { path }
                }
                io::ErrorKind::PermissionDenied => IpcError::PermissionDenied { path },
                _ => IpcError::Io(e),
            }
        })?;
        let (read_half, mut write_half) = stream.into_split();
        write_message(&mut write_half, req).await?;
        let mut reader = BufReader::new(read_half);
        read_message::<Response, _>(&mut reader)
            .await?
            .ok_or(IpcError::Closed)
    };

    tokio::time::timeout(CLIENT_TIMEOUT, exchange)
        .await
        .map_err(|_| IpcError::Timeout)?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_format_is_stable() {
        assert_eq!(
            serde_json::to_string(&Request::ReloadConfig).unwrap(),
            r#"{"cmd":"reload_config"}"#
        );
        assert_eq!(
            serde_json::to_string(&Response::Ok {
                message: "done".into()
            })
            .unwrap(),
            r#"{"type":"ok","message":"done"}"#
        );
    }

    #[tokio::test]
    async fn reads_multiple_messages_then_eof() {
        let input: &[u8] = b"{\"cmd\":\"ping\"}\n{\"cmd\":\"status\"}\n";
        let mut reader = input;
        assert_eq!(
            read_message::<Request, _>(&mut reader).await.unwrap(),
            Some(Request::Ping)
        );
        assert_eq!(
            read_message::<Request, _>(&mut reader).await.unwrap(),
            Some(Request::Status)
        );
        assert_eq!(read_message::<Request, _>(&mut reader).await.unwrap(), None);
    }

    #[tokio::test]
    async fn rejects_oversized_messages() {
        let big = vec![b'a'; (MAX_MESSAGE_BYTES + 10) as usize];
        let mut reader: &[u8] = &big;
        assert!(matches!(
            read_message::<Request, _>(&mut reader).await,
            Err(IpcError::Protocol(_))
        ));
    }

    #[tokio::test]
    async fn write_then_read_round_trip() {
        let mut buf = Vec::new();
        write_message(&mut buf, &Request::TestAlert).await.unwrap();
        let mut reader: &[u8] = &buf;
        assert_eq!(
            read_message::<Request, _>(&mut reader).await.unwrap(),
            Some(Request::TestAlert)
        );
    }
}

#[cfg(test)]
mod subscription_tests {
    use super::*;

    #[test]
    fn subscription_lines_say_protection_keeps_working() {
        let at = |s: &str| Some(s.parse::<DateTime<Utc>>().unwrap());
        let mut info = SubscriptionInfo {
            state: SubscriptionState::Active,
            active_until: at("2027-01-31T00:00:00Z"),
            grace_until: at("2027-02-05T00:00:00Z"),
        };
        let ru = crate::i18n::Language::Ru.strings();
        assert_eq!(info.describe(ru), "активна до 2027-01-31");
        assert!(!info.needs_attention());
        info.state = SubscriptionState::Grace;
        assert!(info.describe(ru).contains("обновляются до 2027-02-05"));
        info.state = SubscriptionState::Expired;
        let text = info.describe(crate::i18n::Language::En.strings());
        assert!(text.contains("not updated since 2027-02-05"), "{text}");
        assert!(text.contains("protection keeps working"));
        assert!(info.needs_attention());
        assert_eq!(
            SubscriptionState::parse("grace"),
            Some(SubscriptionState::Grace)
        );
        assert_eq!(SubscriptionState::parse("trial"), None);
    }
}
