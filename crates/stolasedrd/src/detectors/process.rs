//! Process detector: crypto-miners and disguised processes.
//!
//! The heuristics live in `stolasedr_core::procscan` so that the CLI's
//! process list marks the same processes the agent alerts about.

use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant},
};

use stolasedr_core::{
    alert::{truncate_chars, Action, Alert, AlertKind},
    allowlist::Allowlist,
    i18n::Strings,
    procscan::{self, ProcessInfo, Reason},
    users,
};
use tracing::warn;

use crate::daemon::Daemon;

const NAME: &str = "processes";

/// A process that keeps running is reported again after this long, as a
/// reminder that it is still there.
const REALERT_AFTER: Duration = Duration::from_secs(6 * 3600);

struct ScanResult {
    total: usize,
    findings: Vec<(ProcessInfo, Vec<Reason>)>,
    user_names: HashMap<u32, String>,
}

pub async fn run(daemon: Arc<Daemon>) {
    let mut reported: HashMap<String, Instant> = HashMap::new();
    // Real-time exec events when the kernel offers them; polling always runs
    // too, for processes that turn bad after they start (a shell that opens
    // a reverse connection, a miner that connects to its pool later).
    let mut execs = if daemon.config().processes.realtime {
        crate::exec_events::subscribe()
    } else {
        None
    };
    let mode = if execs.is_some() {
        "real-time + scan"
    } else {
        "scan"
    };
    let mut next_scan = tokio::time::Instant::now();

    loop {
        let config = daemon.config();
        let interval = Duration::from_secs(config.processes.interval_secs);

        tokio::select! {
            _ = tokio::time::sleep_until(next_scan) => {
                next_scan = tokio::time::Instant::now() + interval;
                if !config.processes.enabled {
                    daemon.report_health(NAME, false, "disabled");
                    continue;
                }
                let allow = daemon.allowlist();
                let own_pid = std::process::id();
                match tokio::task::spawn_blocking(move || scan(&allow, own_pid)).await {
                    Ok(result) => {
                        handle(&daemon, &result.findings, &result.user_names, &mut reported).await;
                        reported.retain(|_, at| at.elapsed() < REALERT_AFTER);
                        daemon.report_health(
                            NAME,
                            true,
                            format!(
                                "{} processes checked, {} suspicious ({mode})",
                                result.total,
                                result.findings.len()
                            ),
                        );
                    }
                    Err(e) => warn!("process scan failed: {e}"),
                }
            }
            Some(first) = recv(&mut execs) => {
                if !config.processes.enabled {
                    continue;
                }
                // Take whatever else is queued, then judge the batch at once.
                let mut batch = vec![first];
                if let Some(rx) = execs.as_mut() {
                    while batch.len() < 512 {
                        match rx.try_recv() {
                            Ok(p) => batch.push(p),
                            Err(_) => break,
                        }
                    }
                }
                let allow = daemon.allowlist();
                let judged = tokio::task::spawn_blocking(move || judge_new(batch, &allow)).await;
                if let Ok(findings) = judged {
                    if !findings.is_empty() {
                        let names = tokio::task::spawn_blocking(users::user_names)
                            .await
                            .unwrap_or_default();
                        handle(&daemon, &findings, &names, &mut reported).await;
                    }
                }
            }
        }
    }
}

/// Receives from the exec channel, or never resolves when there is none.
async fn recv(rx: &mut Option<tokio::sync::mpsc::Receiver<ProcessInfo>>) -> Option<ProcessInfo> {
    match rx {
        Some(rx) => rx.recv().await,
        None => std::future::pending().await,
    }
}

/// Alerts (and responds) once per process and reason set per
/// [`REALERT_AFTER`].
async fn handle(
    daemon: &Arc<Daemon>,
    findings: &[(ProcessInfo, Vec<Reason>)],
    user_names: &HashMap<u32, String>,
    reported: &mut HashMap<String, Instant>,
) {
    let config = daemon.config();
    let strings = config.general.language.strings();
    for (process, reasons) in findings {
        let key = format!(
            "{}:{}",
            process.display_name(),
            reasons
                .iter()
                .map(|r| r.code())
                .collect::<Vec<_>>()
                .join(",")
        );
        let now = Instant::now();
        if reported
            .get(&key)
            .is_some_and(|at| now.duration_since(*at) < REALERT_AFTER)
        {
            continue;
        }
        reported.insert(key.clone(), now);
        let alert = build_alert(process, reasons, user_names, strings, key);
        let alert =
            if config.protect_active() && config.protect.kill_miners && procscan::is_miner(reasons)
            {
                stop_miner(process.clone(), alert, strings).await
            } else {
                alert
            };
        daemon.alert(&alert).await;
    }
}

/// Judges freshly started processes: static signals plus the web-server
/// parent check. Connections are checked by the periodic scan.
fn judge_new(batch: Vec<ProcessInfo>, allow: &Allowlist) -> Vec<(ProcessInfo, Vec<Reason>)> {
    let none = HashSet::new();
    batch
        .into_iter()
        .filter(|p| !p.is_kernel_thread && !allow.allows_process(p.exe.as_deref(), &p.comm))
        .filter_map(|p| {
            let parent = procscan::read_process(p.ppid).ok();
            let mut reasons = procscan::assess(&p);
            reasons.extend(procscan::assess_context(&p, parent.as_ref(), &none));
            // A process just started has no sockets yet; its environment is
            // already there.
            reasons.extend(procscan::assess_runtime(&p, &none));
            (!reasons.is_empty()).then_some((p, reasons))
        })
        .collect()
}

fn scan(allow: &Allowlist, own_pid: u32) -> ScanResult {
    let processes = procscan::list_processes();
    let pool_sockets = procscan::mining_pool_socket_inodes();
    let remote_sockets = procscan::remote_socket_inodes();
    let packet_sockets = procscan::packet_socket_inodes();
    let by_pid: HashMap<u32, &ProcessInfo> = processes.iter().map(|p| (p.pid, p)).collect();
    let mut findings = Vec::new();

    for process in &processes {
        if process.pid == own_pid
            || process.is_kernel_thread
            || allow.allows_process(process.exe.as_deref(), &process.comm)
        {
            continue;
        }
        let mut reasons = procscan::assess(process);
        if !pool_sockets.is_empty() && procscan::process_has_socket(process.pid, &pool_sockets) {
            reasons.push(Reason::MiningPoolConnection);
        }
        let parent = by_pid.get(&process.ppid).copied();
        reasons.extend(procscan::assess_context(process, parent, &remote_sockets));
        reasons.extend(procscan::assess_runtime(process, &packet_sockets));
        if !reasons.is_empty() {
            findings.push((process.clone(), reasons));
        }
    }

    ScanResult {
        total: processes.len(),
        findings,
        user_names: if processes.is_empty() {
            HashMap::new()
        } else {
            users::user_names()
        },
    }
}

fn build_alert(
    process: &ProcessInfo,
    reasons: &[Reason],
    user_names: &HashMap<u32, String>,
    s: &Strings,
    dedup_key: String,
) -> Alert {
    let miner = procscan::is_miner(reasons);
    let (kind, title) = if miner {
        (AlertKind::CryptoMiner, s.title_miner)
    } else {
        (AlertKind::SuspiciousProcess, s.title_suspicious_process)
    };
    let user = user_names
        .get(&process.uid)
        .map(|name| format!("{name} ({})", process.uid))
        .unwrap_or_else(|| process.uid.to_string());
    let exe = match (&process.exe, process.exe_deleted) {
        (Some(exe), true) => format!("{exe} (deleted)"),
        (Some(exe), false) => exe.clone(),
        (None, _) => "?".to_owned(),
    };
    let why = reasons
        .iter()
        .map(|r| r.label(s))
        .collect::<Vec<_>>()
        .join("; ");

    let mut alert = Alert::new(kind, procscan::severity_for(reasons), title)
        .with_body(s.body_process)
        .with_field(s.label_pid, process.pid.to_string())
        .with_field(s.label_process, process.comm.as_str())
        .with_field(s.label_user, user)
        .with_field(s.label_exe, exe);
    if !process.cmdline.is_empty() {
        alert = alert.with_field(s.label_cmdline, truncate_chars(&process.cmdline, 300));
    }
    alert
        .with_field(s.label_reasons, why)
        .with_action(Action::AlertOnly)
        .with_dedup_key(format!("process:{dedup_key}"))
}

/// Protect mode: terminates a miner and quarantines its binary when it lives
/// outside system directories (a binary under /usr belongs to a package and
/// is left alone).
async fn stop_miner(process: ProcessInfo, alert: Alert, s: &'static Strings) -> Alert {
    let pid = process.pid;
    let killed = tokio::task::spawn_blocking(move || {
        procscan::terminate(pid, Duration::from_secs(3)).map_err(|e| e.to_string())
    })
    .await
    .unwrap_or_else(|e| Err(e.to_string()));
    let mut alert = match killed {
        Ok(_) => alert.with_action(Action::ProcessKilled),
        Err(e) => return alert.with_field(s.label_auto_response_failed, e),
    };
    if let Some(exe) = process
        .exe
        .filter(|exe| !process.exe_deleted && !procscan::is_system_path(exe))
    {
        let path = exe.clone();
        let quarantined = tokio::task::spawn_blocking(move || {
            stolasedr_core::quarantine::Quarantine::open_default()
                .add(std::path::Path::new(&path), "crypto miner")
                .map_err(|e| e.to_string())
        })
        .await
        .unwrap_or_else(|e| Err(e.to_string()));
        alert = match quarantined {
            Ok(entry) => alert.with_field(s.action_quarantined, format!("{exe} → {}", entry.id)),
            Err(e) => alert.with_field(s.label_auto_response_failed, e),
        };
    }
    alert
}
