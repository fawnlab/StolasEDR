//! Password guessing on network services other than SSH: mail (Postfix
//! SASL, Exim, Dovecot IMAP/POP3), FTP (vsftpd, ProFTPD, Pure-FTPd) and
//! databases (MySQL/MariaDB, PostgreSQL).
//!
//! Sources: journald for services that log through syslog, plus the files
//! that some services write themselves (vsftpd, MySQL, PostgreSQL). Without
//! journald the classic syslog files (`mail.log`, `maillog`, ProFTPD's log)
//! are followed instead.
//!
//! MySQL 8 logs failed logins only with `log_error_verbosity = 3`; MariaDB
//! with `log_warnings >= 2` (the default). PostgreSQL logs the client address
//! when `log_line_prefix` contains `%h` or `%r`, or with `log_connections =
//! on` (the failure is then matched to its connection by backend PID). With
//! neither, failures cannot be attributed; the security audit says so.

use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    process::Stdio,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use regex::Regex;
use stolasedr_core::{
    alert::{Action, Alert, AlertKind, Severity},
    i18n::Strings,
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    process::Command,
    sync::mpsc,
    task::JoinSet,
};
use tracing::{info, warn};

use crate::{daemon::Daemon, logtail::LogTail};

const NAME: &str = "services";
/// Re-check configuration and log files this often.
const RESCAN: Duration = Duration::from_secs(300);
const MAX_TRACKED: usize = 50_000;

/// Syslog identifiers of the services, for journald.
const JOURNAL_IDS: &[&str] = &[
    "postfix/smtpd",
    "postfix/submission/smtpd",
    "postfix/smtps/smtpd",
    "dovecot",
    "exim",
    "exim4",
    "proftpd",
    "pure-ftpd",
    "vsftpd",
    "mysqld",
    "mariadbd",
    "postgres",
];
/// Files written by the services themselves (not via syslog).
const OWN_LOGS: &[&str] = &[
    "/var/log/vsftpd.log",
    "/var/log/mysql/error.log",
    "/var/log/mysqld.log",
    "/var/log/mariadb/mariadb.log",
    "/var/log/exim4/mainlog",
    "/var/log/exim/main.log",
];
/// Syslog files, used only without journald.
const SYSLOG_FILES: &[&str] = &[
    "/var/log/mail.log",
    "/var/log/maillog",
    "/var/log/proftpd/proftpd.log",
];
const POSTGRES_LOG_DIR: &str = "/var/log/postgresql";

/// A failed login: service and client address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub service: &'static str,
    pub ip: IpAddr,
}

fn patterns() -> &'static [(&'static str, Regex)] {
    static PATTERNS: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        const IP: &str = r"((?:\d{1,3}\.){3}\d{1,3}|[0-9A-Fa-f]*:[0-9A-Fa-f:.]+)";
        [
            (
                "smtp",
                format!(r"\[{IP}\]: SASL [A-Z0-9-]* ?authentication failed"),
            ),
            (
                "smtp",
                format!(r"authenticator failed for .*\[{IP}\]"),
            ),
            (
                "imap/pop3",
                format!(
                    r"(?:imap|pop3|submission|managesieve)-login: .*(?:auth failed|Authentication failure|Aborted login).*rip={IP}"
                ),
            ),
            ("ftp", format!(r#"FAIL LOGIN: Client "(?:::ffff:)?{IP}""#)),
            (
                "ftp",
                format!(r"\[{IP}\]\)? - USER [^:(]*(?:\(Login failed\)|: no such user)"),
            ),
            (
                "ftp",
                format!(r"\(\?@{IP}\) \[WARNING\] Authentication failed"),
            ),
            (
                "mysql",
                format!(r"Access denied for user '[^']*'@'{IP}'"),
            ),
            (
                "postgresql",
                format!(r#"no pg_hba\.conf entry for host "{IP}""#),
            ),
            (
                "postgresql",
                format!(r"{IP}(?:\(\d+\))? .*password authentication failed"),
            ),
        ]
        .into_iter()
        .map(|(service, p)| {
            (
                service,
                Regex::new(&p).expect("built-in service patterns must compile"),
            )
        })
        .collect()
    })
}

/// PostgreSQL with `log_connections = on` but no address in
/// `log_line_prefix` (the Debian/Ubuntu default prefix is `%m [%p] ...`)
/// logs the address only on the "connection received" line. The failure line
/// that follows carries the same backend PID, which ties the two together.
#[derive(Default)]
pub struct PgSessions {
    by_pid: HashMap<u32, IpAddr>,
    order: VecDeque<u32>,
}

/// Backends remembered at once; more than enough for connections that are
/// still authenticating.
const PG_SESSIONS: usize = 4096;

impl PgSessions {
    pub fn observe(&mut self, line: &str) -> Option<Failure> {
        static RE: OnceLock<(Regex, Regex)> = OnceLock::new();
        let (received, failed) = RE.get_or_init(|| {
            (
                Regex::new(r"\[(\d+)\].*connection received: host=([0-9A-Fa-f.:]+)")
                    .expect("built-in pattern"),
                Regex::new(r"\[(\d+)\].*(?:password )?authentication failed for user")
                    .expect("built-in pattern"),
            )
        });
        if let Some(caps) = received.captures(line) {
            let pid: u32 = caps[1].parse().ok()?;
            let raw = &caps[2];
            let ip: IpAddr = raw.strip_prefix("::ffff:").unwrap_or(raw).parse().ok()?;
            if ip.is_loopback() || ip.is_unspecified() {
                self.by_pid.remove(&pid);
                return None;
            }
            if self.by_pid.insert(pid, ip).is_none() {
                self.order.push_back(pid);
                while self.order.len() > PG_SESSIONS {
                    if let Some(old) = self.order.pop_front() {
                        self.by_pid.remove(&old);
                    }
                }
            }
            return None;
        }
        let caps = failed.captures(line)?;
        let pid: u32 = caps[1].parse().ok()?;
        let ip = self.by_pid.remove(&pid)?;
        self.order.retain(|p| *p != pid);
        Some(Failure {
            service: "postgresql",
            ip,
        })
    }
}

pub fn parse_line(line: &str) -> Option<Failure> {
    for (service, re) in patterns() {
        // The address pattern also matches times like 10:00:00; keep looking
        // further along the line until a real address is found.
        let mut start = 0;
        while let Some(caps) = re.captures_at(line, start) {
            let group = caps.get(1)?;
            let raw = group.as_str();
            let raw = raw.strip_prefix("::ffff:").unwrap_or(raw);
            match raw.parse::<IpAddr>() {
                Ok(ip) if ip.is_loopback() || ip.is_unspecified() => return None,
                Ok(ip) => return Some(Failure { service, ip }),
                Err(_) => start = group.end(),
            }
        }
    }
    None
}

#[derive(Debug, Default)]
struct Window {
    failures: VecDeque<Instant>,
    alerted: Option<Instant>,
}

#[derive(Debug, Default)]
pub struct Tracker {
    windows: HashMap<(&'static str, IpAddr), Window>,
}

impl Tracker {
    /// Records a failure; returns the number of failures in the window when
    /// it reaches the threshold (once per window).
    pub fn record(
        &mut self,
        failure: &Failure,
        now: Instant,
        threshold: u32,
        window: Duration,
    ) -> Option<usize> {
        if self.windows.len() >= MAX_TRACKED {
            self.prune(now, window);
            if self.windows.len() >= MAX_TRACKED {
                self.windows.clear();
            }
        }
        let w = self
            .windows
            .entry((failure.service, failure.ip))
            .or_default();
        w.failures.push_back(now);
        while w
            .failures
            .front()
            .is_some_and(|t| now.duration_since(*t) > window)
        {
            w.failures.pop_front();
        }
        let recently = w.alerted.is_some_and(|t| now.duration_since(t) < window);
        if w.failures.len() >= threshold as usize && !recently {
            w.alerted = Some(now);
            let count = w.failures.len();
            w.failures.clear();
            return Some(count);
        }
        None
    }

    fn prune(&mut self, now: Instant, window: Duration) {
        self.windows.retain(|_, w| {
            w.failures
                .back()
                .is_some_and(|t| now.duration_since(*t) <= window)
                || w.alerted.is_some_and(|t| now.duration_since(t) <= window)
        });
    }
}

pub async fn run(daemon: Arc<Daemon>) {
    let mut tracker = Tracker::default();
    let mut pg_sessions = PgSessions::default();
    let mut last_prune = Instant::now();
    loop {
        let config = daemon.config();
        if !config.services.enabled {
            daemon.report_health(NAME, false, "disabled");
            tokio::time::sleep(Duration::from_secs(60)).await;
            continue;
        }

        let (tx, mut rx) = mpsc::channel::<String>(4096);
        let mut sources = JoinSet::new();
        let journald = journal_available().await;
        let mut names = Vec::new();
        if journald {
            sources.spawn(follow_journal(tx.clone()));
            names.push("journald".to_owned());
        }
        for path in log_files(journald) {
            names.push(path.clone());
            sources.spawn(follow_file(path, tx.clone()));
        }
        drop(tx);
        daemon.report_health(NAME, true, format!("following {}", names.join(", ")));

        let until = tokio::time::Instant::now() + RESCAN;
        loop {
            let line = tokio::select! {
                _ = tokio::time::sleep_until(until) => break,
                line = rx.recv() => match line {
                    Some(line) => line,
                    None => {
                        tokio::time::sleep_until(until).await;
                        break;
                    }
                },
            };
            let Some(failure) = parse_line(&line).or_else(|| pg_sessions.observe(&line)) else {
                continue;
            };
            handle(&daemon, &mut tracker, &failure).await;
            if last_prune.elapsed() >= RESCAN {
                let window = Duration::from_secs(daemon.config().services.window_secs);
                tracker.prune(Instant::now(), window);
                last_prune = Instant::now();
            }
        }
        sources.abort_all();
    }
}

async fn handle(daemon: &Daemon, tracker: &mut Tracker, failure: &Failure) {
    if daemon.allowlist().allows_ip(&failure.ip) {
        return;
    }
    let config = daemon.config();
    let settings = &config.services;
    let Some(count) = tracker.record(
        failure,
        Instant::now(),
        settings.failure_threshold,
        Duration::from_secs(settings.window_secs),
    ) else {
        return;
    };
    let s = config.general.language.strings();
    let alert = brute_force_alert(failure, count, settings.window_secs, s);
    let reason = format!("{} brute force", failure.service);
    let outcome = daemon
        .auto_ban(failure.ip, &reason, "services")
        .map(|r| r.map(|minutes| format!("{minutes} {}", s.unit_minutes)));
    let alert =
        crate::protect::apply_outcome(alert, outcome, Action::IpBlocked, s.label_ban_duration, s);
    daemon.alert(&alert).await;
}

fn brute_force_alert(failure: &Failure, count: usize, window_secs: u64, s: &Strings) -> Alert {
    Alert::new(
        AlertKind::ServiceBruteForce,
        Severity::Warning,
        s.title_service_brute_force,
    )
    .with_body(s.body_service_brute_force)
    .with_field(s.label_service, failure.service)
    .with_field(s.label_source_ip, failure.ip.to_string())
    .with_field(
        s.label_attempts,
        format!("{count} / {} min", window_secs.div_ceil(60)),
    )
    .with_action(Action::AlertOnly)
    .with_dedup_key(format!("service-brute:{}:{}", failure.service, failure.ip))
}

async fn journal_available() -> bool {
    Command::new("journalctl")
        .args(["--version"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .is_ok_and(|s| s.success())
}

/// Files to follow: the services' own logs, current PostgreSQL logs, and
/// the syslog files when journald is not there.
fn log_files(journald: bool) -> Vec<String> {
    let mut files: Vec<String> = OWN_LOGS.iter().map(|p| (*p).to_owned()).collect();
    if !journald {
        files.extend(SYSLOG_FILES.iter().map(|p| (*p).to_owned()));
    }
    if let Ok(entries) = std::fs::read_dir(POSTGRES_LOG_DIR) {
        let mut pg: Vec<String> = entries
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "log"))
            .map(|p| p.display().to_string())
            .collect();
        pg.sort();
        files.extend(pg);
    }
    files.retain(|p| std::path::Path::new(p).is_file());
    files
}

async fn follow_journal(tx: mpsc::Sender<String>) {
    let mut args = vec![
        "--follow".to_owned(),
        "--lines=0".to_owned(),
        "--output=cat".to_owned(),
        "--no-pager".to_owned(),
    ];
    args.extend(
        JOURNAL_IDS
            .iter()
            .map(|id| format!("SYSLOG_IDENTIFIER={id}")),
    );
    loop {
        let child = Command::new("journalctl")
            .args(&args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn();
        let mut child = match child {
            Ok(child) => child,
            Err(e) => {
                warn!("cannot start journalctl for service logs: {e}");
                return;
            }
        };
        let Some(stdout) = child.stdout.take() else {
            return;
        };
        let mut reader = BufReader::new(stdout);
        let mut buf = Vec::with_capacity(512);
        loop {
            buf.clear();
            match reader.read_until(b'\n', &mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    let line = String::from_utf8_lossy(&buf).trim_end().to_owned();
                    if tx.send(line).await.is_err() {
                        return;
                    }
                }
            }
        }
        let _ = child.kill().await;
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
}

async fn follow_file(path: String, tx: mpsc::Sender<String>) {
    let mut tail = match LogTail::open(&path).await {
        Ok(tail) => tail,
        Err(e) => {
            warn!("cannot follow {path}: {e:#}");
            return;
        }
    };
    info!(log = %path, "following service log");
    loop {
        match tail.next_lines().await {
            Ok(lines) => {
                for line in lines {
                    if tx.send(line).await.is_err() {
                        return;
                    }
                }
            }
            Err(e) => {
                warn!("reading {path} failed: {e:#}");
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// User names in mail, FTP and database logs come from attackers.
    #[test]
    fn parser_survives_mutated_input() {
        let seeds = [
            "postfix/smtpd[1]: warning: unknown[203.0.113.5]: SASL LOGIN authentication failed: authentication failure",
            "dovecot: imap-login: Disconnected (auth failed, 3 attempts in 6 secs): user=<a@b>, method=PLAIN, rip=203.0.113.5, lip=10.0.0.1",
            "vsftpd: pam_unix(vsftpd:auth): authentication failure; logname= uid=0 euid=0 tty=ftp ruser=x rhost=203.0.113.5",
            "[Warning] Access denied for user 'root'@'203.0.113.5' (using password: YES)",
            "FATAL:  password authentication failed for user \"postgres\"",
            "2026-12-07 10:00:00 dovecot_login authenticator failed for (x) [203.0.113.5]:1234: 535 Incorrect authentication data (set_id=a@b)",
        ];
        for line in stolasedr_core::testkit::mutations(&seeds, 30_000) {
            let _ = parse_line(&line);
        }
    }

    #[test]
    fn postgres_failures_are_matched_to_connections_by_pid() {
        let mut pg = PgSessions::default();
        let lines = [
            "2026-12-02 22:47:11.900 CET [3861867] [unknown]@[unknown] LOG:  connection received: host=198.51.100.70 port=51234",
            "2026-12-02 22:47:11.900 CET [3861868] [unknown]@[unknown] LOG:  connection received: host=127.0.0.1 port=40000",
            "2026-12-02 22:47:11.902 CET [3861868] admin@postgres FATAL:  password authentication failed for user \"admin\"",
            "2026-12-02 22:47:11.902 CET [3861867] admin@postgres FATAL:  password authentication failed for user \"admin\"",
            "2026-12-02 22:47:11.903 CET [3861867] admin@postgres FATAL:  password authentication failed for user \"admin\"",
        ];
        let found: Vec<_> = lines
            .iter()
            .filter_map(|l| parse_line(l).or_else(|| pg.observe(l)))
            .collect();
        // Loopback is ignored, and one connection counts as one failure.
        assert_eq!(
            found,
            vec![Failure {
                service: "postgresql",
                ip: "198.51.100.70".parse().unwrap()
            }]
        );
        assert!(pg.by_pid.is_empty() && pg.order.is_empty());
    }

    fn parsed(line: &str) -> Option<(&'static str, String)> {
        parse_line(line).map(|f| (f.service, f.ip.to_string()))
    }

    #[test]
    fn recognises_failed_logins_of_each_service() {
        let cases = [
            ("warning: unknown[203.0.113.5]: SASL LOGIN authentication failed: UGFzc3dvcmQ6", "smtp", "203.0.113.5"),
            ("2026-12-01 10:00:00 dovecot_plain authenticator failed for (User) [198.51.100.7]:58010: 535 Incorrect authentication data", "smtp", "198.51.100.7"),
            ("imap-login: Disconnected: Connection closed (auth failed, 3 attempts in 12 secs): user=<info>, method=PLAIN, rip=192.0.2.44, lip=10.0.0.2, TLS", "imap/pop3", "192.0.2.44"),
            (r#"Tue Dec  1 10:00:00 2026 [pid 123] [admin] FAIL LOGIN: Client "::ffff:203.0.113.9""#, "ftp", "203.0.113.9"),
            ("srv proftpd[42] srv (198.51.100.2[198.51.100.2]) - USER admin (Login failed): Incorrect password", "ftp", "198.51.100.2"),
            ("pure-ftpd: (?@192.0.2.3) [WARNING] Authentication failed for user [test]", "ftp", "192.0.2.3"),
            ("2026-12-01T10:00:00.1Z 12 [Note] Access denied for user 'root'@'203.0.113.77' (using password: YES)", "mysql", "203.0.113.77"),
            (r#"FATAL:  no pg_hba.conf entry for host "198.51.100.60", user "postgres", database "x""#, "postgresql", "198.51.100.60"),
            ("2026-12-01 10:00:00 UTC 198.51.100.61(51234) postgres FATAL:  password authentication failed for user \"postgres\"", "postgresql", "198.51.100.61"),
            // The log_line_prefix the audit recommends: '%m [%p] %h %q%u@%d '.
            ("2026-12-02 22:47:11.902 CET [3861867] 198.51.100.62 admin@postgres FATAL:  password authentication failed for user \"admin\"", "postgresql", "198.51.100.62"),
        ];
        for (line, service, ip) in cases {
            assert_eq!(parsed(line), Some((service, ip.to_owned())), "{line}");
        }
    }

    #[test]
    fn ignores_successes_and_local_clients() {
        assert_eq!(
            parsed("imap-login: Login: user=<a>, method=PLAIN, rip=192.0.2.1"),
            None
        );
        assert_eq!(
            parsed("Access denied for user 'x'@'localhost' (using password: YES)"),
            None
        );
        assert_eq!(
            parsed("Access denied for user 'x'@'127.0.0.1' (using password: YES)"),
            None
        );
        assert_eq!(parsed("some unrelated line"), None);
    }

    #[test]
    fn alerts_once_per_window() {
        let mut tracker = Tracker::default();
        let failure = Failure {
            service: "smtp",
            ip: "203.0.113.5".parse().unwrap(),
        };
        let now = Instant::now();
        let window = Duration::from_secs(600);
        let alerts: Vec<usize> = (0..25)
            .filter_map(|_| tracker.record(&failure, now, 10, window))
            .collect();
        assert_eq!(alerts, vec![10]);
        // After the window passes, a continuing attack is reported again.
        let later = now + window + Duration::from_secs(1);
        let again: Vec<usize> = (0..10)
            .filter_map(|_| tracker.record(&failure, later, 10, window))
            .collect();
        assert_eq!(again, vec![10]);
    }
}
