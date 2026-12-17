//! Cloud link (subscription): heartbeat, copies of events, the signed rule
//! feed, the shared pools of the network (attacker addresses, malware
//! hashes), the server's name from the panel and commands from the panel.
//! See `docs/CLOUD_PROTOCOL.md`.
//!
//! Panel commands are API requests executed exactly like the CLI's, limited
//! to what `[cloud] panel_commands` allows on this server. While someone
//! works in the panel the cloud asks for fast polling (`poll_secs`); the
//! agent then checks for commands every few seconds for a few minutes.
//!
//! Without `[cloud] url` or before enrolment the task only reports
//! "standalone". When the cloud is unreachable nothing is lost: events wait
//! in the local database and are sent later, and the last verified feed
//! stays in use.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use chrono::{DateTime, Utc};
use reqwest::Method;
use serde::{Deserialize, Serialize};
use stolasedr_core::{
    alert::AlertKind,
    api::{error_code, ApiRequest, ApiResponse, Origin},
    cloud::{self, CloudError, FeedFile, Identity, SignedManifest},
    host,
    intel::{self, Blocklist, HashPool},
    ipc::{DaemonStatus, EventRecord, SubscriptionInfo, SubscriptionState},
    paths,
};
use tracing::{info, warn};

use crate::daemon::Daemon;

const NAME: &str = "cloud";
const CURSOR_FILE: &str = "cloud.cursor";
const EVENTS_PER_CALL: usize = 500;

#[derive(Debug, Serialize)]
struct Heartbeat {
    status: DaemonStatus,
    security_score: Option<u8>,
    feed_version: u64,
    share_attackers: bool,
}

#[derive(Debug, Default, Deserialize)]
struct HeartbeatReply {
    #[serde(default)]
    feed_version: u64,
    #[serde(default)]
    blocklist_version: u64,
    #[serde(default)]
    hashes_version: u64,
    /// Absent: the cloud does not manage names; `null`: no name in the
    /// panel; a string: the name to show.
    #[serde(default)]
    name: Option<serde_json::Value>,
    /// Commands waiting in the panel's queue.
    #[serde(default)]
    commands: u32,
    /// Set while someone works with this server in the panel.
    #[serde(default)]
    poll_secs: Option<u64>,
    /// `active`, `grace`, `expired` or `none`; absent on older clouds.
    #[serde(default)]
    subscription: Option<String>,
    /// Unix times.
    #[serde(default)]
    active_until: Option<i64>,
    #[serde(default)]
    grace_until: Option<i64>,
}

impl HeartbeatReply {
    fn subscription(&self) -> Option<SubscriptionInfo> {
        let at = |t: Option<i64>| t.and_then(|t| DateTime::<Utc>::from_timestamp(t, 0));
        Some(SubscriptionInfo {
            state: SubscriptionState::parse(self.subscription.as_deref()?)?,
            active_until: at(self.active_until),
            grace_until: at(self.grace_until),
        })
    }
}

#[derive(Debug, Deserialize)]
struct PanelCommand {
    id: String,
    request: serde_json::Value,
    #[serde(default)]
    operator: String,
    expires_at: i64,
}

#[derive(Debug, Default, Deserialize)]
struct CommandList {
    #[serde(default)]
    commands: Vec<PanelCommand>,
    #[serde(default)]
    poll_secs: Option<u64>,
}

#[derive(Debug, Serialize)]
struct CommandResult<'a> {
    id: &'a str,
    ok: bool,
    response: serde_json::Value,
}

/// Fast polling lasts this long after the cloud last asked for it.
const FAST_POLL_WINDOW: Duration = Duration::from_secs(10 * 60);
const MAX_COMMANDS_PER_POLL: usize = 20;
/// Larger answers are refused rather than truncated.
const MAX_RESULT_BYTES: usize = 512 * 1024;

#[derive(Debug, Serialize)]
struct EventBatch<'a> {
    events: &'a [EventRecord],
}

#[derive(Default)]
struct State {
    next_feed_check: Option<Instant>,
    blocklist_version: u64,
    hashes_version: u64,
    last_error: Option<String>,
    next_heartbeat: Option<Instant>,
    /// Fast polling for panel commands: until when, and how often.
    fast_until: Option<Instant>,
    poll_every: Duration,
}

pub async fn run(daemon: Arc<Daemon>) {
    let mut state = State::default();
    // The pool saved by the last update keeps working across restarts and
    // while the cloud is unreachable, until its entries expire.
    let worker = Arc::clone(&daemon);
    let _ = tokio::task::spawn_blocking(move || {
        if let Some(list) = intel::load_blocklist() {
            worker.set_network_pool(list);
        }
    })
    .await;
    loop {
        let config = daemon.config();
        let interval = Duration::from_secs(config.cloud.heartbeat_secs);
        let Some(url) = config.cloud.url.clone() else {
            daemon.report_health(NAME, true, "standalone (no cloud configured)");
            tokio::time::sleep(Duration::from_secs(60)).await;
            continue;
        };
        let Some(identity) = Identity::load(config.account.server_id.as_deref()) else {
            daemon.report_health(NAME, true, "not enrolled (stolas enroll <token>)");
            tokio::time::sleep(Duration::from_secs(60)).await;
            continue;
        };

        if state.next_heartbeat.map_or(true, |t| Instant::now() >= t) {
            state.next_heartbeat = Some(Instant::now() + jitter(interval));
            match cycle(&daemon, &url, &identity, &mut state).await {
                Ok(summary) => {
                    state.last_error = None;
                    daemon.set_cloud_contact(None);
                    daemon.report_health(NAME, true, summary);
                }
                Err(e) => {
                    let text = e.to_string();
                    if state.last_error.as_deref() != Some(text.as_str()) {
                        warn!("cloud: {text}");
                    }
                    daemon.report_health(NAME, true, format!("offline: {text}"));
                    daemon.set_cloud_contact(Some(text.clone()));
                    state.last_error = Some(text);
                }
            }
        } else if let Err(e) = poll_commands(&daemon, &url, &identity, &mut state).await {
            warn!("cloud: panel commands: {e}");
        }

        let until_heartbeat = state
            .next_heartbeat
            .map_or(interval, |t| t.saturating_duration_since(Instant::now()));
        let fast = state.fast_until.is_some_and(|t| Instant::now() < t);
        let pause = if fast {
            state.poll_every.min(until_heartbeat)
        } else {
            until_heartbeat
        };
        tokio::time::sleep(pause.max(Duration::from_secs(1))).await;
    }
}

/// Fetches and runs queued panel commands and updates fast polling.
async fn poll_commands(
    daemon: &Arc<Daemon>,
    url: &str,
    identity: &Identity,
    state: &mut State,
) -> Result<usize, CloudError> {
    let list: CommandList = cloud::request(url, identity, Method::GET, "/v1/commands", None)
        .await?
        .json()
        .await
        .map_err(|e| CloudError::Http(e.to_string()))?;
    set_fast_poll(state, list.poll_secs);
    let count = list.commands.len().min(MAX_COMMANDS_PER_POLL);
    for command in list.commands.into_iter().take(MAX_COMMANDS_PER_POLL) {
        let (ok, response) = run_command(daemon, &command).await;
        let body = serde_json::to_vec(&CommandResult {
            id: &command.id,
            ok,
            response,
        })
        .map_err(|e| CloudError::Http(e.to_string()))?;
        cloud::request(
            url,
            identity,
            Method::POST,
            "/v1/commands/result",
            Some(body),
        )
        .await?;
    }
    Ok(count)
}

fn set_fast_poll(state: &mut State, poll_secs: Option<u64>) {
    match poll_secs {
        Some(secs) => {
            state.fast_until = Some(Instant::now() + FAST_POLL_WINDOW);
            state.poll_every = Duration::from_secs(secs.clamp(5, 60));
        }
        None => state.fast_until = None,
    }
}

/// Runs one panel command through the agent API, as the CLI would, if this
/// server allows it.
async fn run_command(daemon: &Arc<Daemon>, command: &PanelCommand) -> (bool, serde_json::Value) {
    let refuse = |code: &str, message: String| {
        (
            false,
            serde_json::json!({ "type": "error", "data": { "message": message, "code": code } }),
        )
    };
    if command.expires_at < Utc::now().timestamp() {
        return refuse(
            error_code::EXPIRED,
            "command expired before the agent received it".to_owned(),
        );
    }
    let request = match ApiRequest::from_json(command.request.clone()) {
        Ok(request) => request,
        Err(e) => return refuse(error_code::INVALID, format!("unsupported request: {e}")),
    };
    let allowed = daemon.config().cloud.panel_commands;
    if !request.allowed_for_panel(&allowed) {
        let method = request.method();
        return refuse(
            error_code::NOT_ALLOWED,
            format!(
                "{method} is not allowed from the panel on this server. On the server run                  `sudo stolas panel allow standard` (or `full`), or add \"{method}\" to                  [cloud] panel_commands in /etc/stolasedr/config.toml and run                  `sudo systemctl reload stolasedr`"
            ),
        );
    }
    let operator: String = command
        .operator
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    info!(method = %request.method(), operator = %operator, "panel command");
    let response = crate::api::handle(daemon, request, Origin::Panel { operator }).await;
    let ok = !matches!(response, ApiResponse::Error { .. });
    match serde_json::to_value(&response) {
        Ok(value) if value.to_string().len() <= MAX_RESULT_BYTES => (ok, value),
        Ok(_) => refuse(
            error_code::TOO_LARGE,
            "response too large; ask for fewer items".to_owned(),
        ),
        Err(e) => refuse(error_code::INVALID, e.to_string()),
    }
}

/// Stores the subscription state and logs when it changes. Protection does
/// not depend on it: an expired subscription only stops updates.
fn note_subscription(daemon: &Daemon, info: Option<SubscriptionInfo>) {
    let before = daemon.subscription().map(|s| s.state);
    let now = info.as_ref().map(|s| s.state);
    if before != now {
        match now {
            Some(SubscriptionState::Grace) => warn!(
                "subscription expired; rule and blocklist updates stop after the grace period, protection keeps working"
            ),
            Some(SubscriptionState::Expired | SubscriptionState::None) => warn!(
                "no active subscription: rules and the blocklist are not updated, protection keeps working with what is installed"
            ),
            Some(SubscriptionState::Active) if before.is_some() => info!("subscription active"),
            _ => {}
        }
    }
    daemon.set_subscription(info);
}

/// ±10 % so that thousands of agents do not call at the same second.
fn jitter(base: Duration) -> Duration {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.subsec_nanos());
    let spread = base.as_millis() as u64 / 10;
    let offset = if spread == 0 {
        0
    } else {
        u64::from(nanos) % (2 * spread)
    };
    Duration::from_millis(base.as_millis() as u64 - spread + offset)
}

async fn cycle(
    daemon: &Arc<Daemon>,
    url: &str,
    identity: &Identity,
    state: &mut State,
) -> Result<String, CloudError> {
    let config = daemon.config();
    let installed = tokio::task::spawn_blocking(cloud::installed_version)
        .await
        .unwrap_or(0);

    let worker = Arc::clone(daemon);
    let status = tokio::task::spawn_blocking(move || worker.status())
        .await
        .map_err(|e| CloudError::Http(e.to_string()))?;
    let heartbeat = Heartbeat {
        status,
        security_score: daemon.last_audit().map(|a| a.score),
        feed_version: installed,
        share_attackers: config.cloud.share_attackers,
    };
    let body = serde_json::to_vec(&heartbeat).map_err(|e| CloudError::Http(e.to_string()))?;
    let reply: Option<HeartbeatReply> =
        cloud::request(url, identity, Method::POST, "/v1/heartbeat", Some(body))
            .await?
            .json()
            .await
            .ok();
    if let Some(name) = reply.as_ref().and_then(|r| r.name.as_ref()) {
        apply_name(daemon, name).await;
    }
    let reply = reply.unwrap_or_default();
    note_subscription(daemon, reply.subscription());
    set_fast_poll(state, reply.poll_secs);
    if reply.commands > 0 {
        if let Err(e) = poll_commands(daemon, url, identity, state).await {
            warn!("cloud: panel commands: {e}");
        }
    }

    let sent = send_events(daemon, url, identity, config.cloud.share_attackers).await?;

    let feed_due = state.next_feed_check.map_or(true, |t| Instant::now() >= t);
    let mut feed_note = format!("feed v{installed}");
    if reply.feed_version > installed || feed_due {
        state.next_feed_check =
            Some(Instant::now() + Duration::from_secs(config.cloud.feed_check_hours * 3600));
        if reply.feed_version > installed || reply.feed_version == 0 {
            match update_feed(daemon, url, identity, installed).await {
                Ok(Some(version)) => feed_note = format!("feed v{version} (updated)"),
                Ok(None) => {}
                Err(e) => {
                    warn!("feed update failed, keeping v{installed}: {e}");
                    feed_note = format!("feed v{installed} (update failed: {e})");
                }
            }
        }
    }

    if reply.blocklist_version != state.blocklist_version && reply.blocklist_version > 0 {
        match update_blocklist(daemon, url, identity).await {
            Ok(version) => state.blocklist_version = version,
            Err(e) => warn!("blocklist update failed: {e}"),
        }
    }
    if reply.hashes_version != state.hashes_version && reply.hashes_version > 0 {
        match update_hashes(url, identity).await {
            Ok(version) => state.hashes_version = version,
            Err(e) => warn!("hash pool update failed: {e}"),
        }
    }

    let pool = daemon.pool_size();
    let pool_note = if pool > 0 {
        format!(", {pool} addresses blocked by the network")
    } else {
        String::new()
    };
    Ok(format!(
        "connected, {feed_note}, {sent} events sent{pool_note}"
    ))
}

fn cursor_path() -> std::path::PathBuf {
    paths::state_dir().join(CURSOR_FILE)
}

/// Sends stored events newer than the cursor, oldest first. On the first
/// run the cursor starts at the newest event: history stays local.
async fn send_events(
    daemon: &Arc<Daemon>,
    url: &str,
    identity: &Identity,
    share_attackers: bool,
) -> Result<usize, CloudError> {
    let Some(store) = daemon.store() else {
        return Ok(0);
    };
    let cursor = match std::fs::read_to_string(cursor_path())
        .ok()
        .and_then(|t| t.trim().parse::<i64>().ok())
    {
        Some(c) => c,
        None => {
            let last = store.last_event_id().unwrap_or(0);
            save_cursor(last);
            return Ok(0);
        }
    };
    let mut cursor = cursor;
    let mut total = 0;
    loop {
        let mut events = store
            .events_after(cursor, EVENTS_PER_CALL)
            .map_err(|e| CloudError::Http(e.to_string()))?;
        if events.is_empty() {
            break;
        }
        let last = events.last().map_or(cursor, |e| e.id);
        if !share_attackers {
            for event in &mut events {
                strip_attacker(event);
            }
        }
        let body = serde_json::to_vec(&EventBatch { events: &events })
            .map_err(|e| CloudError::Http(e.to_string()))?;
        cloud::request(url, identity, Method::POST, "/v1/events", Some(body)).await?;
        total += events.len();
        cursor = last;
        save_cursor(cursor);
        if events.len() < EVENTS_PER_CALL {
            break;
        }
    }
    Ok(total)
}

/// With `share_attackers = false`, attack events keep their kind and counts
/// but lose the address, so they cannot feed the collective blocklist.
fn strip_attacker(event: &mut EventRecord) {
    let attack = matches!(
        event.kind,
        AlertKind::SshBruteForce
            | AlertKind::HttpFlood
            | AlertKind::HttpScanner
            | AlertKind::HttpBruteForce
            | AlertKind::ServiceBruteForce
            | AlertKind::NetworkFlood
    );
    if attack {
        for (_, value) in &mut event.fields {
            if value.parse::<std::net::IpAddr>().is_ok() {
                *value = "(not shared)".to_owned();
            }
        }
    }
}

fn save_cursor(id: i64) {
    let _ = stolasedr_core::fsutil::write_atomic(&cursor_path(), id.to_string().as_bytes(), 0o600);
}

/// Downloads, verifies and installs a newer feed. `Ok(None)` when there is
/// nothing newer. Any failure leaves the installed feed untouched.
async fn update_feed(
    daemon: &Arc<Daemon>,
    url: &str,
    identity: &Identity,
    installed: u64,
) -> Result<Option<u64>, CloudError> {
    let Some(key) = cloud::feed_public_key() else {
        return Err(CloudError::Feed(
            "this build has no feed key; feeds are refused".into(),
        ));
    };
    let signed: SignedManifest =
        cloud::request(url, identity, Method::GET, "/v1/feed/manifest", None)
            .await?
            .json()
            .await
            .map_err(|e| CloudError::Feed(e.to_string()))?;
    let manifest = match cloud::verify_manifest(&signed, &key, installed) {
        Ok(m) => m,
        // Same or older version: nothing to do.
        Err(CloudError::Feed(e)) if e.contains("not newer") => return Ok(None),
        Err(e) => return Err(e),
    };

    let mut files: Vec<(FeedFile, Vec<u8>)> = Vec::new();
    for entry in &manifest.files {
        let path = format!("/v1/feed/file/{}/{}", manifest.version, entry.name);
        let data = cloud::request(url, identity, Method::GET, &path, None)
            .await?
            .bytes()
            .await
            .map_err(|e| CloudError::Http(e.to_string()))?;
        cloud::verify_file(entry, &data)?;
        files.push((entry.clone(), data.to_vec()));
    }

    let version = manifest.version;
    tokio::task::spawn_blocking(move || cloud::install_feed(&manifest, &files))
        .await
        .map_err(|e| CloudError::Feed(e.to_string()))?
        .map_err(|e| {
            let _ = cloud::rollback_feed();
            CloudError::Feed(format!("install: {e}"))
        })?;

    // New YARA rules take effect now; threat lists and audit checks are
    // re-read by their detectors.
    let worker = Arc::clone(daemon);
    let summary = tokio::task::spawn_blocking(move || worker.reload_rules())
        .await
        .unwrap_or_default();
    cloud::commit_feed();
    info!(version, rules = %summary, "rule feed updated");
    Ok(Some(version))
}

/// Bans addresses that attacked several servers recently (protect mode with
/// `use_blocklist`). Returns the blocklist version applied.
/// Shows the name given in the panel; `null` removes it.
async fn apply_name(daemon: &Arc<Daemon>, value: &serde_json::Value) {
    let name = match value {
        serde_json::Value::String(text) => host::sanitize_name(text),
        _ => None,
    };
    let worker = Arc::clone(daemon);
    let _ = tokio::task::spawn_blocking(move || worker.set_panel_name(name)).await;
}

async fn update_blocklist(
    daemon: &Arc<Daemon>,
    url: &str,
    identity: &Identity,
) -> Result<u64, CloudError> {
    let list: Blocklist = cloud::request(url, identity, Method::GET, "/v1/intel/blocklist", None)
        .await?
        .json()
        .await
        .map_err(|e| CloudError::Http(e.to_string()))?;
    let list = list.cleaned(Utc::now());
    let version = list.version;
    let worker = Arc::clone(daemon);
    tokio::task::spawn_blocking(move || {
        if let Err(e) = intel::save_blocklist(&list) {
            warn!("cannot store the collective blocklist: {e}");
        }
        worker.set_network_pool(list);
    })
    .await
    .map_err(|e| CloudError::Http(e.to_string()))?;
    Ok(version)
}

/// Stores the network's malware hashes as an IOC list; the file scanner
/// picks it up on its next list reload.
async fn update_hashes(url: &str, identity: &Identity) -> Result<u64, CloudError> {
    let pool: HashPool = cloud::request(url, identity, Method::GET, "/v1/intel/hashes", None)
        .await?
        .json()
        .await
        .map_err(|e| CloudError::Http(e.to_string()))?;
    let version = pool.version;
    let count = tokio::task::spawn_blocking(move || intel::save_hashes(&pool))
        .await
        .map_err(|e| CloudError::Http(e.to_string()))?
        .map_err(|e| CloudError::Http(format!("cannot store the hash pool: {e}")))?;
    info!(version, hashes = count, "network hash pool updated");
    Ok(version)
}

#[cfg(test)]
mod tests {
    use super::*;
    use stolasedr_core::alert::Severity;

    #[test]
    fn jitter_stays_within_ten_percent() {
        for _ in 0..100 {
            let d = jitter(Duration::from_secs(300));
            assert!(d >= Duration::from_secs(270) && d <= Duration::from_secs(330));
        }
    }

    #[test]
    fn attacker_addresses_can_be_withheld() {
        let mut event = EventRecord {
            id: 1,
            timestamp: Utc::now(),
            severity: Severity::Warning,
            kind: AlertKind::SshBruteForce,
            title: "x".into(),
            fields: vec![
                ("IP".into(), "203.0.113.9".into()),
                ("Attempts".into(), "40".into()),
            ],
        };
        strip_attacker(&mut event);
        assert_eq!(event.fields[0].1, "(not shared)");
        assert_eq!(event.fields[1].1, "40");
    }
}
