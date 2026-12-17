//! Agent API.
//!
//! Every function exposed by the Telegram bot and the future admin panel is
//! a typed request with a typed, structured response — data, not text. The
//! same API is reachable over the local control socket (`Request::Api`), and
//! will be reachable over the outbound connection to the StolasEDR backend.
//! Clients render responses themselves: the Telegram bot turns them into
//! chat messages, the panel into tables and charts.
//!
//! Wire format (JSON): requests are `{"method": "...", "params": {...}}`,
//! responses `{"type": "...", "data": ...}`. See `docs/API.md`.

use std::{collections::HashMap, net::IpAddr, time::Duration};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{
    allowlist::{Allowlist, Kind as AllowKind},
    audit::AuditReport,
    ipc::{DaemonStatus, EventRecord},
    procscan::{self, Reason},
    quarantine, sysinfo, users,
};

fn default_limit() -> usize {
    25
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum ApiRequest {
    // --- Read-only ---------------------------------------------------------
    Status,
    Server,
    Processes {
        #[serde(default)]
        suspicious_only: bool,
        #[serde(default = "default_limit")]
        limit: usize,
    },
    /// Events from the history, newest first. `before_id` pages backwards.
    Events {
        #[serde(default = "default_limit")]
        limit: usize,
        #[serde(default)]
        before_id: Option<i64>,
        #[serde(default)]
        min_severity: Option<crate::alert::Severity>,
    },
    Users {
        #[serde(default)]
        include_system: bool,
    },
    Quarantine,
    Allowlist,
    Bans,
    /// Activity summary for the current reporting period.
    Report,
    /// Runs the security audit now.
    Audit,
    /// Starts a full file scan; findings arrive as events.
    Scan,

    // --- Actions (need confirmation in interactive clients) -------------------
    QuarantineAdd {
        path: String,
    },
    QuarantineRestore {
        id: String,
        #[serde(default)]
        allowlist: bool,
    },
    QuarantineDelete {
        id: String,
    },
    AllowAdd {
        kind: AllowKind,
        value: String,
    },
    AllowRemove {
        value: String,
    },
    LockUser {
        user: String,
    },
    UnlockUser {
        user: String,
    },
    DeleteUser {
        user: String,
        #[serde(default)]
        remove_home: bool,
    },
    KillProcess {
        pid: u32,
    },
    BanIp {
        ip: String,
        /// Defaults to `protect.ban_minutes`.
        #[serde(default)]
        minutes: Option<u64>,
    },
    UnbanIp {
        ip: String,
    },
    /// Is a newer signed release available? (Downloads only the signed list.)
    UpdateCheck,
    /// Installs the newest signed release; the agent restarts and rolls back
    /// by itself if the new version does not start.
    UpdateInstall,
}

/// Every action method, for `[cloud] panel_commands`.
pub const ACTION_METHODS: &[&str] = &[
    "quarantine_add",
    "quarantine_restore",
    "quarantine_delete",
    "allow_add",
    "allow_remove",
    "lock_user",
    "unlock_user",
    "delete_user",
    "kill_process",
    "ban_ip",
    "unban_ip",
    "update_install",
];

/// What the panel may ask by default: everything read-only plus bans,
/// which expire and never touch the administrator's own addresses.
/// Actions that could be abused by whoever controls the cloud (deleting
/// users, quarantining or allowlisting files, installing updates) need the
/// server's administrator to list them in `[cloud] panel_commands`.
pub const DEFAULT_PANEL_COMMANDS: &[&str] = &["read", "ban_ip", "unban_ip"];

/// Named permission sets for `stolas panel allow <set>`.
pub const PANEL_PRESETS: &[&str] = &["read", "standard", "full"];

/// `[cloud] panel_commands` for a named set:
/// - `read`: read-only methods only;
/// - `standard`: plus bans, quarantine, killing processes, locking and
///   unlocking accounts;
/// - `full`: every action, including deleting accounts, allowlist changes
///   and agent updates.
pub fn panel_preset(name: &str) -> Option<Vec<String>> {
    let methods: Vec<&str> = match name {
        "read" => vec!["read"],
        "standard" => vec![
            "read",
            "ban_ip",
            "unban_ip",
            "quarantine_add",
            "quarantine_restore",
            "quarantine_delete",
            "kill_process",
            "lock_user",
            "unlock_user",
        ],
        "full" => std::iter::once("read")
            .chain(ACTION_METHODS.iter().copied())
            .collect(),
        _ => return None,
    };
    Some(methods.into_iter().map(str::to_owned).collect())
}

/// Name of the preset `allowed` equals, if any (order does not matter).
pub fn panel_preset_name(allowed: &[String]) -> Option<&'static str> {
    let mut sorted = allowed.to_vec();
    sorted.sort();
    sorted.dedup();
    PANEL_PRESETS.iter().copied().find(|name| {
        let mut preset = panel_preset(name).unwrap_or_default();
        preset.sort();
        preset == sorted
    })
}

/// Machine-readable reasons in error responses to panel commands
/// (`{"type":"error","data":{"message":...,"code":...}}`).
pub mod error_code {
    /// The method is not in `[cloud] panel_commands`.
    pub const NOT_ALLOWED: &str = "not_allowed";
    /// Unknown method or bad parameters.
    pub const INVALID: &str = "invalid";
    /// The command expired in the queue before the agent got it.
    pub const EXPIRED: &str = "expired";
    /// The response did not fit the result size limit.
    pub const TOO_LARGE: &str = "too_large";
}

impl ApiRequest {
    /// Parses a request from JSON, accepting `"params": {}` or `null` for
    /// methods without parameters (clients often send them anyway).
    pub fn from_json(mut value: serde_json::Value) -> Result<Self, serde_json::Error> {
        if let Some(object) = value.as_object_mut() {
            let empty = object
                .get("params")
                .is_some_and(|p| p.is_null() || p.as_object().is_some_and(|o| o.is_empty()));
            if empty {
                object.remove("params");
            }
        }
        serde_json::from_value(value)
    }

    /// Wire name of the method (`ban_ip`, `processes`, ...).
    pub fn method(&self) -> String {
        serde_json::to_value(self)
            .ok()
            .and_then(|v| v.get("method")?.as_str().map(str::to_owned))
            .unwrap_or_default()
    }

    /// Whether the panel may run this request under `allowed`
    /// (`[cloud] panel_commands`): `"read"` covers every read-only method,
    /// actions must be listed by name.
    pub fn allowed_for_panel(&self, allowed: &[String]) -> bool {
        let method = self.method();
        allowed
            .iter()
            .any(|a| *a == method || (a == "read" && !self.is_action()))
    }

    /// True for requests that change the server.
    pub fn is_action(&self) -> bool {
        matches!(
            self,
            ApiRequest::QuarantineAdd { .. }
                | ApiRequest::QuarantineRestore { .. }
                | ApiRequest::QuarantineDelete { .. }
                | ApiRequest::AllowAdd { .. }
                | ApiRequest::AllowRemove { .. }
                | ApiRequest::LockUser { .. }
                | ApiRequest::UnlockUser { .. }
                | ApiRequest::DeleteUser { .. }
                | ApiRequest::KillProcess { .. }
                | ApiRequest::BanIp { .. }
                | ApiRequest::UnbanIp { .. }
                | ApiRequest::UpdateInstall
        )
    }

    /// Short human-readable form for confirmations and the audit log.
    pub fn describe(&self) -> String {
        match self {
            ApiRequest::QuarantineAdd { path } => format!("quarantine add {path}"),
            ApiRequest::QuarantineRestore { id, allowlist } => {
                format!(
                    "quarantine restore {id}{}",
                    if *allowlist { " +allowlist" } else { "" }
                )
            }
            ApiRequest::QuarantineDelete { id } => format!("quarantine delete {id}"),
            ApiRequest::AllowAdd { kind, value } => {
                format!("allow {kind:?} {value}").to_lowercase()
            }
            ApiRequest::AllowRemove { value } => format!("allow remove {value}"),
            ApiRequest::LockUser { user } => format!("lock user {user}"),
            ApiRequest::UnlockUser { user } => format!("unlock user {user}"),
            ApiRequest::DeleteUser { user, remove_home } => {
                format!(
                    "delete user {user}{}",
                    if *remove_home { " +home" } else { "" }
                )
            }
            ApiRequest::KillProcess { pid } => format!("kill {pid}"),
            ApiRequest::BanIp { ip, minutes } => match minutes {
                Some(m) => format!("ban {ip} for {m} min"),
                None => format!("ban {ip}"),
            },
            ApiRequest::UnbanIp { ip } => format!("unban {ip}"),
            ApiRequest::UpdateInstall => "update agent".to_owned(),
            other => format!("{other:?}").to_lowercase(),
        }
    }
}

/// Who asked for an API call; recorded with every action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "via", rename_all = "snake_case")]
pub enum Origin {
    Cli,
    Telegram { user_id: i64 },
    Panel { operator: String },
}

impl Origin {
    pub fn describe(&self) -> String {
        match self {
            Origin::Cli => "cli".to_owned(),
            Origin::Telegram { user_id } => format!("telegram:{user_id}"),
            Origin::Panel { operator } => format!("panel:{operator}"),
        }
    }
}

// Responses are short-lived and serialized right away; boxing the status
// would only add noise at every call site.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum ApiResponse {
    Status(DaemonStatus),
    Server(ServerInfo),
    Processes(Vec<ProcessRow>),
    Events(Vec<EventRecord>),
    Users(Vec<UserRow>),
    Quarantine(Vec<quarantine::Entry>),
    Allowlist(Allowlist),
    Bans(Vec<Ban>),
    Report(ActivityReport),
    Audit(AuditReport),
    Update(UpdateInfo),
    Done { message: String },
    Error { message: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateInfo {
    pub current: String,
    /// Newest signed release for this architecture; `None` if the check failed.
    pub latest: Option<String>,
    pub available: bool,
    pub mode: crate::config::UpdateMode,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerInfo {
    pub hostname: String,
    pub cpu_percent: f64,
    pub cores: usize,
    pub load: [f64; 3],
    pub memory_total_kb: u64,
    pub memory_used_kb: u64,
    pub swap_total_kb: u64,
    pub swap_used_kb: u64,
    pub disks: Vec<DiskInfo>,
    pub uptime_secs: u64,
    pub tcp: TcpSummary,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiskInfo {
    pub mount: String,
    pub fs_type: String,
    pub total_bytes: u64,
    pub used_bytes: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TcpSummary {
    pub established: usize,
    pub listen: usize,
    pub time_wait: usize,
    pub syn_recv: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProcessRow {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub user: String,
    pub name: String,
    pub exe: Option<String>,
    pub exe_deleted: bool,
    pub cmdline: String,
    pub cpu_percent: f64,
    pub rss_kb: u64,
    /// Empty for ordinary processes.
    pub risks: Vec<Reason>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserRow {
    pub name: String,
    pub uid: u32,
    pub home: String,
    pub shell: String,
    pub system: bool,
    pub locked: bool,
    pub has_password: bool,
    pub can_log_in: bool,
    pub ssh_keys: usize,
    pub processes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ban {
    pub ip: String,
    pub reason: String,
    /// `ssh`, `http`, `manual`, ...
    pub source: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivityReport {
    pub period_start: DateTime<Utc>,
    pub critical: u64,
    pub warnings: u64,
    pub info: u64,
    pub threats: Vec<(String, u64)>,
    pub ssh_failures: u64,
    pub ssh_failure_sources: usize,
    pub ssh_top_ips: Vec<(String, u64)>,
    pub ssh_logins: u64,
    pub http_requests: u64,
    pub http_top_ips: Vec<(String, u64)>,
    pub files_scanned: u64,
    pub quarantined: usize,
    pub bans: usize,
    pub security_score: Option<u8>,
    /// The same report rendered for Telegram.
    pub html: String,
}

// --- Collectors shared by the agent and the CLI ----------------------------------

/// Server overview, sampling CPU over `sample`. Blocking.
pub fn collect_server(sample: Duration) -> ServerInfo {
    let snap = sysinfo::snapshot(sample);
    let sockets = procscan::read_tcp_sockets();
    let count = |state: u8| sockets.iter().filter(|s| s.state == state).count();
    ServerInfo {
        hostname: std::fs::read_to_string("/proc/sys/kernel/hostname")
            .map(|s| s.trim().to_owned())
            .unwrap_or_default(),
        cpu_percent: snap.cpu_percent,
        cores: snap.cores,
        load: [snap.load.0, snap.load.1, snap.load.2],
        memory_total_kb: snap.memory.total_kb,
        memory_used_kb: snap.memory.used_kb(),
        swap_total_kb: snap.memory.swap_total_kb,
        swap_used_kb: snap
            .memory
            .swap_total_kb
            .saturating_sub(snap.memory.swap_free_kb),
        disks: snap
            .disks
            .iter()
            .map(|d| DiskInfo {
                mount: d.mount.clone(),
                fs_type: d.fs_type.clone(),
                total_bytes: d.total,
                used_bytes: d.used(),
            })
            .collect(),
        uptime_secs: snap.uptime_secs,
        tcp: TcpSummary {
            established: count(procscan::TCP_ESTABLISHED),
            listen: count(procscan::TCP_LISTEN),
            time_wait: count(procscan::TCP_TIME_WAIT),
            syn_recv: count(procscan::TCP_SYN_RECV),
        },
    }
}

/// Processes with CPU usage and risk assessment, suspicious ones first.
/// Blocking for `sample`.
pub fn collect_processes(
    allow: &Allowlist,
    suspicious_only: bool,
    limit: usize,
    sample: Duration,
) -> Vec<ProcessRow> {
    let names: HashMap<u32, String> = users::user_names();
    let own_pid = std::process::id();
    let mut rows: Vec<ProcessRow> = procscan::sample_usage(sample)
        .into_iter()
        .filter(|(p, _)| !p.is_kernel_thread && p.pid != own_pid)
        .map(|(p, cpu)| {
            let risks = if allow.allows_process(p.exe.as_deref(), &p.comm) {
                Vec::new()
            } else {
                procscan::assess(&p)
            };
            ProcessRow {
                user: names
                    .get(&p.uid)
                    .cloned()
                    .unwrap_or_else(|| p.uid.to_string()),
                pid: p.pid,
                ppid: p.ppid,
                uid: p.uid,
                name: p.comm,
                exe: p.exe,
                exe_deleted: p.exe_deleted,
                cmdline: p.cmdline,
                cpu_percent: cpu,
                rss_kb: p.rss_kb,
                risks,
            }
        })
        .filter(|r| !suspicious_only || !r.risks.is_empty())
        .collect();
    rows.sort_by(|a, b| {
        b.risks
            .is_empty()
            .cmp(&a.risks.is_empty())
            .reverse()
            .then(b.cpu_percent.total_cmp(&a.cpu_percent))
            .then(b.rss_kb.cmp(&a.rss_kb))
    });
    rows.truncate(limit.clamp(1, 1000));
    rows
}

/// Accounts; system accounts only when asked (root and extra UID 0 always).
pub fn collect_users(include_system: bool) -> Vec<UserRow> {
    users::list_accounts()
        .into_iter()
        .filter(|a| include_system || !a.is_system())
        .map(|a| UserRow {
            system: a.is_system(),
            can_log_in: a.can_log_in(),
            locked: a.locked,
            has_password: a.has_password,
            ssh_keys: a.ssh_keys,
            processes: a.processes,
            name: a.entry.name,
            uid: a.entry.uid,
            home: a.entry.home,
            shell: a.entry.shell,
        })
        .collect()
}

/// Validates an address given by a user.
pub fn parse_ip(value: &str) -> Result<IpAddr, String> {
    value
        .trim()
        .parse()
        .map_err(|_| format!("'{value}' is not an IP address"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panel_permissions() {
        let default: Vec<String> = DEFAULT_PANEL_COMMANDS
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert!(ApiRequest::Processes {
            suspicious_only: false,
            limit: 5
        }
        .allowed_for_panel(&default));
        assert!(ApiRequest::BanIp {
            ip: "203.0.113.1".into(),
            minutes: None
        }
        .allowed_for_panel(&default));
        assert!(!ApiRequest::DeleteUser {
            user: "x".into(),
            remove_home: false
        }
        .allowed_for_panel(&default));
        assert!(!ApiRequest::UpdateInstall.allowed_for_panel(&default));
        assert!(!ApiRequest::Status.allowed_for_panel(&["ban_ip".to_owned()]));
        // Presets: every name is valid config, and they nest.
        for name in PANEL_PRESETS {
            let set = panel_preset(name).unwrap();
            assert_eq!(panel_preset_name(&set), Some(*name));
            for m in &set {
                assert!(m == "read" || ACTION_METHODS.contains(&m.as_str()), "{m}");
            }
        }
        let standard = panel_preset("standard").unwrap();
        assert!(ApiRequest::KillProcess { pid: 9 }.allowed_for_panel(&standard));
        assert!(!ApiRequest::UpdateInstall.allowed_for_panel(&standard));
        assert!(ApiRequest::UpdateInstall.allowed_for_panel(&panel_preset("full").unwrap()));
        assert!(panel_preset("admin").is_none());
        assert_eq!(panel_preset_name(&default), None);
        for params in [serde_json::json!({}), serde_json::Value::Null] {
            let parsed =
                ApiRequest::from_json(serde_json::json!({"method": "status", "params": params}));
            assert_eq!(parsed.unwrap(), ApiRequest::Status);
        }
        assert!(ApiRequest::from_json(serde_json::json!({"method": "status"})).is_ok());
        for method in ACTION_METHODS {
            let params = if *method == "update_install" {
                serde_json::json!({})
            } else {
                serde_json::json!({"path": "/x", "id": "1", "kind": "ip", "value": "1.2.3.4",
                                   "user": "u", "pid": 9, "ip": "1.2.3.4"})
            };
            let request =
                ApiRequest::from_json(serde_json::json!({"method": method, "params": params}))
                    .unwrap_or_else(|e| panic!("{method}: {e}"));
            assert!(request.is_action(), "{method}");
            assert_eq!(request.method(), *method);
        }
    }

    #[test]
    fn wire_format_is_method_and_params() {
        let json = serde_json::to_string(&ApiRequest::KillProcess { pid: 42 }).unwrap();
        assert_eq!(json, r#"{"method":"kill_process","params":{"pid":42}}"#);
        let status: ApiRequest = serde_json::from_str(r#"{"method":"status"}"#).unwrap();
        assert_eq!(status, ApiRequest::Status);
        let events: ApiRequest = serde_json::from_str(
            r#"{"method":"events","params":{"limit":5,"min_severity":"critical"}}"#,
        )
        .unwrap();
        assert!(matches!(
            events,
            ApiRequest::Events {
                limit: 5,
                before_id: None,
                ..
            }
        ));
        let allow: ApiRequest = serde_json::from_str(
            r#"{"method":"allow_add","params":{"kind":"ip","value":"1.2.3.4"}}"#,
        )
        .unwrap();
        assert!(allow.is_action());
    }

    #[test]
    fn responses_serialise_with_type_and_data() {
        let json = serde_json::to_string(&ApiResponse::Done {
            message: "ok".into(),
        })
        .unwrap();
        assert_eq!(json, r#"{"type":"done","data":{"message":"ok"}}"#);
    }

    #[test]
    fn read_only_requests_are_not_actions() {
        assert!(!ApiRequest::Status.is_action());
        assert!(!ApiRequest::Audit.is_action());
        assert!(ApiRequest::BanIp {
            ip: "1.2.3.4".into(),
            minutes: None
        }
        .is_action());
        assert_eq!(
            ApiRequest::BanIp {
                ip: "1.2.3.4".into(),
                minutes: Some(30)
            }
            .describe(),
            "ban 1.2.3.4 for 30 min"
        );
    }
}
