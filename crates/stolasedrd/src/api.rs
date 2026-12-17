//! Executes agent API requests for every client: the local control socket,
//! the Telegram bot and, later, the backend connection of the admin panel.
//!
//! Confirmation of actions (buttons and PIN in Telegram, 2FA in the panel) is
//! the client's job; this module performs the request and records every
//! action as an event, with who asked for it.

use std::{path::Path, sync::Arc, time::Duration};

use stolasedr_core::{
    alert::{Action, Alert, AlertKind, Severity},
    allowlist::{self, Allowlist, Kind as AllowKind},
    api::{self, ApiRequest, ApiResponse, Origin},
    audit::{self, AuditReport},
    procscan,
    quarantine::Quarantine,
    users,
};

use crate::{daemon::Daemon, report};

const CPU_SAMPLE: Duration = Duration::from_secs(1);
const KILL_GRACE: Duration = Duration::from_secs(3);

fn error(message: impl Into<String>) -> ApiResponse {
    ApiResponse::Error {
        message: message.into(),
    }
}

/// Runs `f` on the blocking pool, turning a panic into an error response.
async fn blocking(f: impl FnOnce() -> ApiResponse + Send + 'static) -> ApiResponse {
    tokio::task::spawn_blocking(f)
        .await
        .unwrap_or_else(|e| error(format!("internal error: {e}")))
}

pub async fn handle(daemon: &Arc<Daemon>, request: ApiRequest, origin: Origin) -> ApiResponse {
    if request.is_action() {
        return action(daemon, request, origin).await;
    }
    match request {
        ApiRequest::Status => ApiResponse::Status(daemon.status()),
        ApiRequest::Server => {
            blocking(|| ApiResponse::Server(api::collect_server(Duration::from_millis(500)))).await
        }
        ApiRequest::Processes {
            suspicious_only,
            limit,
        } => {
            let allow = daemon.allowlist();
            blocking(move || {
                ApiResponse::Processes(api::collect_processes(
                    &allow,
                    suspicious_only,
                    limit,
                    CPU_SAMPLE,
                ))
            })
            .await
        }
        ApiRequest::Events {
            limit,
            before_id,
            min_severity,
        } => ApiResponse::Events(daemon.notifier().events(limit, before_id, min_severity)),
        ApiRequest::Users { include_system } => {
            blocking(move || ApiResponse::Users(api::collect_users(include_system))).await
        }
        ApiRequest::Quarantine => {
            blocking(|| match Quarantine::open_default().list() {
                Ok(list) => ApiResponse::Quarantine(list),
                Err(e) => error(e.to_string()),
            })
            .await
        }
        ApiRequest::Allowlist => ApiResponse::Allowlist((*daemon.allowlist()).clone()),
        ApiRequest::Bans => {
            let daemon = Arc::clone(daemon);
            blocking(move || ApiResponse::Bans(daemon.active_bans())).await
        }
        ApiRequest::Report => ApiResponse::Report(report::activity(daemon, false, false).await),
        ApiRequest::Audit => ApiResponse::Audit(run_audit(daemon).await),
        ApiRequest::UpdateCheck => ApiResponse::Update(crate::update::info(daemon).await),
        ApiRequest::Scan => {
            daemon.request_scan();
            ApiResponse::Done {
                message: "full file scan started".to_owned(),
            }
        }
        _ => error("unsupported request"),
    }
}

/// Runs the security audit and remembers the result.
pub async fn run_audit(daemon: &Arc<Daemon>) -> AuditReport {
    let config = daemon.config();
    let inputs = audit::Inputs {
        ssh_failures: daemon.stats().snapshot().ssh_failures,
        protect_mode: config.protect_active(),
        alerts_configured: daemon.notifier().telegram_enabled(),
    };
    let language = config.general.language;
    let report = tokio::task::spawn_blocking(move || audit::run(language, &inputs))
        .await
        .unwrap_or_else(|_| AuditReport {
            score: 0,
            grade: "F".to_owned(),
            generated_at: chrono::Utc::now(),
            checks: Vec::new(),
        });
    daemon.set_audit(report.clone());
    report
}

async fn action(daemon: &Arc<Daemon>, request: ApiRequest, origin: Origin) -> ApiResponse {
    let description = request.describe();
    let result = if request == ApiRequest::UpdateInstall {
        crate::update::install(daemon).await
    } else {
        let worker = Arc::clone(daemon);
        tokio::task::spawn_blocking(move || execute(&worker, &request))
            .await
            .unwrap_or_else(|e| Err(format!("internal error: {e}")))
    };

    // Every action is recorded, successful or not.
    let s = daemon.config().general.language.strings();
    let (severity, detail) = match &result {
        Ok(message) => (Severity::Info, message.clone()),
        Err(message) => (Severity::Warning, message.clone()),
    };
    let audit_event = Alert::new(AlertKind::TelegramAction, severity, s.title_telegram_action)
        .with_field(s.label_command, description)
        .with_field(s.label_origin, origin.describe())
        .with_field(s.label_result, detail)
        .with_action(Action::AlertOnly);
    daemon.alert(&audit_event).await;

    match result {
        Ok(message) => ApiResponse::Done { message },
        Err(message) => ApiResponse::Error { message },
    }
}

fn modify_allowlist(
    f: impl FnOnce(&mut Allowlist) -> Result<bool, String>,
) -> Result<String, String> {
    let path = allowlist::default_path();
    let mut list = Allowlist::load(&path).map_err(|e| e.to_string())?;
    let changed = f(&mut list)?;
    if changed {
        list.save(&path).map_err(|e| e.to_string())?;
        Ok("allowlist updated".to_owned())
    } else {
        Ok("allowlist unchanged".to_owned())
    }
}

/// Performs an action. Blocking.
fn execute(daemon: &Daemon, request: &ApiRequest) -> Result<String, String> {
    match request {
        ApiRequest::QuarantineAdd { path } => Quarantine::open_default()
            .add(Path::new(path), "api")
            .map(|e| format!("{} → quarantine id {}", e.original_path, e.id))
            .map_err(|e| e.to_string()),
        ApiRequest::QuarantineRestore { id, allowlist } => {
            let entry = Quarantine::open_default()
                .restore(id)
                .map_err(|e| e.to_string())?;
            if *allowlist {
                modify_allowlist(|list| {
                    list.add(AllowKind::Hash, &entry.sha256)
                        .map_err(|e| e.to_string())
                })?;
            }
            Ok(format!("restored {}", entry.original_path))
        }
        ApiRequest::QuarantineDelete { id } => Quarantine::open_default()
            .delete(id)
            .map(|e| format!("deleted {}", e.id))
            .map_err(|e| e.to_string()),
        ApiRequest::AllowAdd { kind, value } => {
            modify_allowlist(|list| list.add(*kind, value).map_err(|e| e.to_string()))
        }
        ApiRequest::AllowRemove { value } => modify_allowlist(|list| {
            if list.remove(value) {
                Ok(true)
            } else {
                Err(format!("'{value}' is not in the allowlist"))
            }
        }),
        ApiRequest::LockUser { user } => users::lock(user, &[])
            .map(|n| format!("{user} locked, {n} processes terminated"))
            .map_err(|e| e.to_string()),
        ApiRequest::UnlockUser { user } => users::unlock(user)
            .map(|()| format!("{user} unlocked"))
            .map_err(|e| e.to_string()),
        ApiRequest::DeleteUser { user, remove_home } => users::delete(user, *remove_home, &[])
            .map(|()| {
                if *remove_home {
                    format!("{user} deleted with home directory")
                } else {
                    format!("{user} deleted (home directory kept)")
                }
            })
            .map_err(|e| e.to_string()),
        ApiRequest::KillProcess { pid } => procscan::terminate(*pid, KILL_GRACE)
            .map(|forced| {
                if forced {
                    format!("{pid} killed (SIGKILL)")
                } else {
                    format!("{pid} terminated")
                }
            })
            .map_err(|e| e.to_string()),
        ApiRequest::BanIp { ip, minutes } => {
            let addr = api::parse_ip(ip)?;
            daemon
                .ban(addr, "manual", "manual", *minutes)
                .map(|m| format!("{addr} blocked for {m} min"))
        }
        ApiRequest::UnbanIp { ip } => {
            let addr = api::parse_ip(ip)?;
            daemon.unban(addr).map(|()| format!("{addr} unblocked"))
        }
        other => Err(format!("{} is not an action", other.describe())),
    }
}
