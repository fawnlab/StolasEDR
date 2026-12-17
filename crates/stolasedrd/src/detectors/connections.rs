//! Connections detector: new listening ports and connections to known
//! malicious hosts.
//!
//! - A **bind shell** or backdoor opens a port and waits. A new public
//!   listener is reported; one owned by a shell, a program in a temporary
//!   directory or a deleted binary is critical.
//! - A **connection to an address from a threat list** (command servers,
//!   mining pools, malware hosts; see `stolasedr_core::ioc`) is critical
//!   whatever the process.

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use stolasedr_core::{
    alert::{truncate_chars, Action, Alert, AlertKind, Severity},
    i18n::Strings,
    ioc::IocSet,
    procscan::{self, ProcessInfo, TcpSocket},
};
use tracing::warn;

use crate::daemon::Daemon;

const NAME: &str = "connections";
const INTERVAL: Duration = Duration::from_secs(30);
/// Threat lists are re-read this often (the feed updates them).
const IOC_RELOAD: Duration = Duration::from_secs(600);
/// The same malicious connection is reported again after this long.
const REALERT_AFTER: Duration = Duration::from_secs(3600);
/// New listeners resolved to a process per cycle; the rest wait.
const MAX_LOOKUPS: usize = 16;

/// A listening port: number and address family (IPv6 or not).
type Listener = (u16, bool);
/// A malicious connection: remote address and owning pid, with its alert.
type ConnFinding = ((IpAddr, u32), Alert);

pub async fn run(daemon: Arc<Daemon>) {
    // Ports known to listen; `None` until the first scan, which is silent.
    let mut known: Option<HashSet<Listener>> = None;
    let mut iocs = Arc::new(IocSet::default());
    let mut iocs_loaded: Option<Instant> = None;
    let mut reported: HashMap<(IpAddr, u32), Instant> = HashMap::new();

    loop {
        let config = daemon.config();
        if !config.network.enabled {
            daemon.report_health(NAME, false, "disabled");
            tokio::time::sleep(INTERVAL).await;
            continue;
        }
        let reload = match iocs_loaded {
            None => true,
            Some(at) => at.elapsed() >= IOC_RELOAD,
        };
        if reload {
            if let Ok(set) = tokio::task::spawn_blocking(IocSet::load).await {
                iocs = Arc::new(set);
            }
            iocs_loaded = Some(Instant::now());
        }

        let strings = config.general.language.strings();
        let previous = known.take();
        let lists = Arc::clone(&iocs);
        match tokio::task::spawn_blocking(move || scan(previous, &lists, strings)).await {
            Ok((now_known, listener_alerts, conns)) => {
                for alert in &listener_alerts {
                    daemon.alert(alert).await;
                }
                for (key, alert) in conns {
                    let fresh = match reported.get(&key) {
                        None => true,
                        Some(at) => at.elapsed() > REALERT_AFTER,
                    };
                    if fresh {
                        reported.insert(key, Instant::now());
                        daemon.alert(&alert).await;
                    }
                }
                reported.retain(|_, at| at.elapsed() < REALERT_AFTER);
                daemon.report_health(
                    NAME,
                    true,
                    format!(
                        "{} open ports, threat lists: {} addresses",
                        now_known.len(),
                        iocs.ip_count()
                    ),
                );
                known = Some(now_known);
            }
            Err(e) => warn!("connection scan failed: {e}"),
        }
        tokio::time::sleep(INTERVAL).await;
    }
}

fn family(t: &TcpSocket) -> Listener {
    (t.local_port, matches!(t.local_ip, Some(IpAddr::V6(_))))
}

fn scan(
    previous: Option<HashSet<Listener>>,
    iocs: &IocSet,
    s: &'static Strings,
) -> (HashSet<Listener>, Vec<Alert>, Vec<ConnFinding>) {
    let sockets = procscan::read_tcp_sockets();
    let listeners: Vec<&TcpSocket> = sockets
        .iter()
        .filter(|t| t.state == procscan::TCP_LISTEN && is_public(t.local_ip))
        .collect();
    let now_known: HashSet<Listener> = listeners.iter().map(|t| family(t)).collect();

    let mut alerts = Vec::new();
    if let Some(previous) = previous {
        // The same port on IPv4 and IPv6 is one finding.
        let mut seen_ports = HashSet::new();
        for t in listeners
            .iter()
            .filter(|t| !previous.contains(&family(t)))
            .take(MAX_LOOKUPS)
        {
            if !seen_ports.insert(t.local_port) {
                continue;
            }
            let owner = owner_of(t.inode);
            alerts.push(listener_alert(t.local_port, owner.as_ref(), s));
        }
    }

    let mut conns = Vec::new();
    if iocs.ip_count() > 0 {
        for t in sockets
            .iter()
            .filter(|t| t.state == procscan::TCP_ESTABLISHED)
        {
            let Some(remote) = t.remote_ip else { continue };
            let Some(list) = iocs.match_ip(&remote) else {
                continue;
            };
            let owner = owner_of(t.inode);
            let pid = owner.as_ref().map_or(0, |p| p.pid);
            conns.push((
                (remote, pid),
                connection_alert(remote, t.remote_port, list, owner.as_ref(), s),
            ));
        }
    }
    (now_known, alerts, conns)
}

fn owner_of(inode: u64) -> Option<ProcessInfo> {
    procscan::socket_owner(inode).and_then(|pid| procscan::read_process(pid).ok())
}

fn is_public(ip: Option<IpAddr>) -> bool {
    ip.is_some_and(|ip| !ip.is_loopback())
}

/// A listener owned by something that has no business listening.
fn is_backdoor(p: &ProcessInfo) -> bool {
    let shell = matches!(
        p.comm.as_str(),
        "sh" | "bash"
            | "dash"
            | "zsh"
            | "nc"
            | "ncat"
            | "netcat"
            | "socat"
            | "python"
            | "python3"
            | "perl"
    );
    let temp = p.exe.as_deref().is_some_and(procscan::is_temp_path);
    shell || temp || p.exe_deleted || procscan::is_dangerous_command(&p.cmdline)
}

fn with_process(mut alert: Alert, p: Option<&ProcessInfo>, s: &Strings) -> Alert {
    if let Some(p) = p {
        alert = alert
            .with_field(s.label_pid, p.pid.to_string())
            .with_field(s.label_process, p.comm.as_str())
            .with_field(s.label_exe, p.exe.as_deref().unwrap_or("?"));
        if !p.cmdline.is_empty() {
            alert = alert.with_field(s.label_cmdline, truncate_chars(&p.cmdline, 300));
        }
    }
    alert
}

fn listener_alert(port: u16, owner: Option<&ProcessInfo>, s: &Strings) -> Alert {
    let backdoor = owner.is_some_and(is_backdoor);
    let (severity, title, action) = if backdoor {
        (
            Severity::Critical,
            s.title_bind_shell,
            Action::NeedsAttention,
        )
    } else {
        (Severity::Info, s.title_new_listener, Action::AlertOnly)
    };
    let exe = owner.and_then(|p| p.exe.clone()).unwrap_or_default();
    let alert = Alert::new(AlertKind::NewListener, severity, title)
        .with_body(s.body_new_listener)
        .with_field(s.label_port, port.to_string());
    with_process(alert, owner, s)
        .with_action(action)
        .with_dedup_key(format!("listener:{port}:{exe}"))
}

fn connection_alert(
    remote: IpAddr,
    port: u16,
    list: &str,
    owner: Option<&ProcessInfo>,
    s: &Strings,
) -> Alert {
    let alert = Alert::new(
        AlertKind::MaliciousConnection,
        Severity::Critical,
        s.title_malicious_connection,
    )
    .with_body(s.body_malicious_connection)
    .with_field(s.label_remote, format!("{remote}:{port}"))
    .with_field(s.label_list, list);
    with_process(alert, owner, s)
        .with_action(Action::NeedsAttention)
        .with_dedup_key(format!("ioc-conn:{remote}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use stolasedr_core::i18n::EN;

    fn proc(comm: &str, exe: &str) -> ProcessInfo {
        ProcessInfo {
            pid: 7,
            ppid: 1,
            uid: 0,
            comm: comm.into(),
            cmdline: comm.into(),
            exe: Some(exe.into()),
            exe_deleted: false,
            cpu_ticks: 0,
            rss_kb: 0,
            is_kernel_thread: false,
        }
    }

    #[test]
    fn listener_severity_depends_on_owner() {
        let nginx = listener_alert(443, Some(&proc("nginx", "/usr/sbin/nginx")), &EN);
        assert_eq!(nginx.severity, Severity::Info);
        let nc = listener_alert(4444, Some(&proc("nc", "/usr/bin/nc.openbsd")), &EN);
        assert_eq!(nc.severity, Severity::Critical);
        let tmp = listener_alert(31337, Some(&proc("x", "/tmp/.x/x")), &EN);
        assert_eq!(tmp.severity, Severity::Critical);
    }
}
