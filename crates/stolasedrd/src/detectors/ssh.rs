//! SSH detector: brute-force attempts and logins.
//!
//! Log lines come from journald (`journalctl -f` filtered to sshd). Systems
//! without journald fall back to following `/var/log/auth.log`.
//!
//! Three alerts are produced:
//!
//! * brute force — many failed attempts from one address within a window;
//! * login after failures — a successful login from an address that was
//!   just failing, the classic sign of a guessed password;
//! * login — every successful login (optional, de-duplicated per user/IP).

use std::{
    collections::{HashMap, VecDeque},
    io::SeekFrom,
    net::IpAddr,
    os::unix::fs::MetadataExt,
    path::Path,
    process::Stdio,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use regex::Regex;
use stolasedr_core::{
    alert::{Action, Alert, AlertKind, Severity},
    config::Ssh,
    i18n::Strings,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncSeekExt, BufReader},
    process::Command,
};
use tracing::{info, warn};

use crate::daemon::Daemon;

const NAME: &str = "ssh";
/// Debian and Ubuntu log sshd to `auth.log`, the RHEL family to `secure`.
const AUTH_LOGS: [&str; 2] = ["/var/log/auth.log", "/var/log/secure"];

fn auth_log() -> &'static str {
    AUTH_LOGS
        .into_iter()
        .find(|p| Path::new(p).exists())
        .unwrap_or(AUTH_LOGS[0])
}
const AUTH_LOG_POLL: Duration = Duration::from_secs(2);
const RESTART_DELAY: Duration = Duration::from_secs(10);
/// A successful login is "after failures" when the address failed at least
/// this many times recently.
const LOGIN_AFTER_FAILURES_MIN: usize = 3;
const MAX_TRACKED_IPS: usize = 100_000;
const MAX_USERNAMES_SHOWN: usize = 8;
/// Forgotten addresses are dropped from memory this often.
const PRUNE_EVERY: Duration = Duration::from_secs(300);
/// A successful login is announced at most this often for the same user and
/// source address; administrators and deploy tools log in many times a day.
const LOGIN_NOTICE_INTERVAL: Duration = Duration::from_secs(24 * 3600);
const MAX_TRACKED_LOGINS: usize = 10_000;

/// One parsed sshd event.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    Failure {
        ip: IpAddr,
        user: String,
    },
    Success {
        ip: IpAddr,
        user: String,
        method: String,
    },
}

struct Patterns {
    failed: Regex,
    invalid_user: Regex,
    preauth_closed: Regex,
    max_attempts: Regex,
    accepted: Regex,
}

fn patterns() -> &'static Patterns {
    static PATTERNS: OnceLock<Patterns> = OnceLock::new();
    PATTERNS.get_or_init(|| {
        let re = |p: &str| Regex::new(p).expect("built-in SSH patterns must compile");
        Patterns {
            failed: re(r"Failed (?:password|publickey|none|keyboard-interactive/pam) for (?:invalid user )?(\S*) from (\S+) port \d+"),
            invalid_user: re(r"Invalid user (\S*) from (\S+)"),
            preauth_closed: re(r"Connection (?:closed|reset) by authenticating user (\S+) (\S+) port \d+ \[preauth\]"),
            max_attempts: re(r"maximum authentication attempts exceeded for (?:invalid user )?(\S*) from (\S+) port \d+"),
            accepted: re(r"Accepted (\S+) for (\S+) from (\S+) port \d+"),
        }
    })
}

/// Parses one sshd log line. Unknown lines yield `None`.
fn parse_line(line: &str) -> Option<Event> {
    let p = patterns();
    if let Some(c) = p.accepted.captures(line) {
        return Some(Event::Success {
            method: c[1].to_owned(),
            user: c[2].to_owned(),
            ip: c[3].parse().ok()?,
        });
    }
    for re in [
        &p.failed,
        &p.invalid_user,
        &p.preauth_closed,
        &p.max_attempts,
    ] {
        if let Some(c) = re.captures(line) {
            return Some(Event::Failure {
                user: c[1].to_owned(),
                ip: c[2].parse().ok()?,
            });
        }
    }
    None
}

#[derive(Default)]
struct IpState {
    failures: VecDeque<Instant>,
    usernames: Vec<String>,
    last_alert: Option<Instant>,
}

/// Sliding-window failure counter per source address.
#[derive(Default)]
struct Tracker {
    ips: HashMap<IpAddr, IpState>,
    last_prune: Option<Instant>,
    /// Last announced login per (user, source address).
    logins: HashMap<(String, IpAddr), Instant>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LoginVerdict {
    /// Password login right after failed attempts: probably guessed.
    AfterFailures(usize),
    /// Ordinary login worth announcing.
    Notice,
    /// Already announced recently, or announcements are off.
    Silent,
}

struct BruteForce {
    ip: IpAddr,
    attempts: usize,
    usernames: Vec<String>,
}

impl Tracker {
    fn record_failure(
        &mut self,
        ip: IpAddr,
        user: &str,
        now: Instant,
        settings: &Ssh,
    ) -> Option<BruteForce> {
        if self.ips.len() >= MAX_TRACKED_IPS && !self.ips.contains_key(&ip) {
            self.prune(now, Duration::from_secs(settings.window_secs));
            if self.ips.len() >= MAX_TRACKED_IPS {
                self.ips.clear();
            }
        }
        let window = Duration::from_secs(settings.window_secs);
        let state = self.ips.entry(ip).or_default();
        state.failures.push_back(now);
        while state
            .failures
            .front()
            .is_some_and(|t| now.duration_since(*t) > window)
        {
            state.failures.pop_front();
        }
        if !user.is_empty()
            && state.usernames.len() < 50
            && !state.usernames.iter().any(|u| u == user)
        {
            state.usernames.push(user.to_owned());
        }

        let over_threshold = state.failures.len() >= settings.failure_threshold as usize;
        let cooled_down = match state.last_alert {
            Some(t) => now.duration_since(t) >= window,
            None => true,
        };
        if over_threshold && cooled_down {
            state.last_alert = Some(now);
            Some(BruteForce {
                ip,
                attempts: state.failures.len(),
                usernames: state.usernames.clone(),
            })
        } else {
            None
        }
    }

    /// Decides how a successful login is reported.
    ///
    /// Only a *password* login after failed attempts means a guessed password.
    /// A key login cannot result from password guessing, so it is treated as
    /// an ordinary login (typically the administrator, whose client failed a
    /// few times first). Either way the address's failures are cleared so the
    /// next login is not reported again.
    fn judge_login(
        &mut self,
        ip: IpAddr,
        user: &str,
        method: &str,
        now: Instant,
        window: Duration,
        notify_logins: bool,
    ) -> LoginVerdict {
        let password_like = method == "password" || method.starts_with("keyboard-interactive");
        let failures = self.recent_failures(&ip, now, window);
        if failures > 0 {
            if let Some(state) = self.ips.get_mut(&ip) {
                state.failures.clear();
            }
        }
        if password_like && failures >= LOGIN_AFTER_FAILURES_MIN {
            self.logins.insert((user.to_owned(), ip), now);
            return LoginVerdict::AfterFailures(failures);
        }
        if !notify_logins {
            return LoginVerdict::Silent;
        }
        let key = (user.to_owned(), ip);
        if self
            .logins
            .get(&key)
            .is_some_and(|t| now.duration_since(*t) < LOGIN_NOTICE_INTERVAL)
        {
            return LoginVerdict::Silent;
        }
        if self.logins.len() >= MAX_TRACKED_LOGINS {
            self.logins
                .retain(|_, t| now.duration_since(*t) < LOGIN_NOTICE_INTERVAL);
            if self.logins.len() >= MAX_TRACKED_LOGINS {
                self.logins.clear();
            }
        }
        self.logins.insert(key, now);
        LoginVerdict::Notice
    }

    fn recent_failures(&self, ip: &IpAddr, now: Instant, window: Duration) -> usize {
        self.ips.get(ip).map_or(0, |s| {
            s.failures
                .iter()
                .filter(|t| now.duration_since(**t) <= window)
                .count()
        })
    }

    fn prune(&mut self, now: Instant, window: Duration) {
        self.ips.retain(|_, s| {
            s.failures
                .back()
                .is_some_and(|t| now.duration_since(*t) <= window)
                || s.last_alert
                    .is_some_and(|t| now.duration_since(t) <= window)
        });
    }
}

pub async fn run(daemon: Arc<Daemon>) {
    let mut tracker = Tracker::default();
    loop {
        if !daemon.config().ssh.enabled {
            daemon.report_health(NAME, false, "disabled");
            tokio::time::sleep(Duration::from_secs(60)).await;
            continue;
        }

        match follow_journal(&daemon, &mut tracker).await {
            Ok(()) => {}
            Err(e) => {
                info!(
                    "journald is not available for SSH logs ({e:#}); following {}",
                    auth_log()
                );
                if let Err(e) = follow_auth_log(&daemon, &mut tracker).await {
                    warn!("cannot read SSH logs: {e:#}");
                    daemon.report_health(NAME, true, format!("no SSH log source: {e}"));
                }
            }
        }
        tokio::time::sleep(RESTART_DELAY).await;
    }
}

/// Follows sshd messages in journald. Returns `Err` when `journalctl` cannot
/// be started at all, `Ok` when it exits or the detector gets disabled.
async fn follow_journal(daemon: &Daemon, tracker: &mut Tracker) -> Result<()> {
    let mut child = Command::new("journalctl")
        .args([
            "--follow",
            "--lines=0",
            "--output=cat",
            "--no-pager",
            // Matches on the same field are OR-ed. Newer OpenSSH versions log
            // authentication from a separate `sshd-session` binary.
            "SYSLOG_IDENTIFIER=sshd",
            "SYSLOG_IDENTIFIER=sshd-session",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .context("starting journalctl")?;
    let stdout = child.stdout.take().context("journalctl has no stdout")?;
    daemon.report_health(NAME, true, "following journald");

    let mut reader = BufReader::new(stdout);
    let mut buf = Vec::with_capacity(512);
    loop {
        buf.clear();
        let read = reader.read_until(b'\n', &mut buf).await?;
        if read == 0 {
            break;
        }
        let line = String::from_utf8_lossy(&buf);
        handle_line(daemon, tracker, line.trim_end()).await;
        if !daemon.config().ssh.enabled {
            break;
        }
    }
    let _ = child.kill().await;
    warn!("journalctl stopped; restarting the SSH log reader");
    Ok(())
}

/// Follows `/var/log/auth.log` (or `/var/log/secure`), handling rotation
/// and truncation.
async fn follow_auth_log(daemon: &Daemon, tracker: &mut Tracker) -> Result<()> {
    let name = auth_log();
    let path = Path::new(name);
    let meta = tokio::fs::metadata(path)
        .await
        .with_context(|| format!("reading {name}"))?;
    let mut inode = meta.ino();
    let mut position = meta.len();
    let mut pending = String::new();
    daemon.report_health(NAME, true, format!("following {name}"));

    loop {
        tokio::time::sleep(AUTH_LOG_POLL).await;
        if !daemon.config().ssh.enabled {
            return Ok(());
        }
        let Ok(meta) = tokio::fs::metadata(path).await else {
            continue;
        };
        if meta.ino() != inode || meta.len() < position {
            // Rotated or truncated: start over from the beginning.
            inode = meta.ino();
            position = 0;
            pending.clear();
        }
        if meta.len() == position {
            continue;
        }

        let mut file = tokio::fs::File::open(path).await?;
        file.seek(SeekFrom::Start(position)).await?;
        let mut chunk = Vec::new();
        file.take(4 * 1024 * 1024).read_to_end(&mut chunk).await?;
        position += chunk.len() as u64;
        pending.push_str(&String::from_utf8_lossy(&chunk));

        while let Some(end) = pending.find('\n') {
            let line: String = pending.drain(..=end).collect();
            // auth.log mixes many programs; only sshd lines are relevant.
            if line.contains("sshd[") || line.contains("sshd-session[") {
                handle_line(daemon, tracker, line.trim_end()).await;
            }
        }
        if pending.len() > 64 * 1024 {
            pending.clear();
        }
    }
}

async fn handle_line(daemon: &Daemon, tracker: &mut Tracker, line: &str) {
    let Some(event) = parse_line(line) else {
        return;
    };
    let config = daemon.config();
    let settings = &config.ssh;
    let s = config.general.language.strings();
    let now = Instant::now();

    match event {
        Event::Failure { ip, user } => {
            if daemon.allowlist().allows_ip(&ip) {
                return;
            }
            daemon.stats().ssh_failure(ip);
            if let Some(attack) = tracker.record_failure(ip, &user, now, settings) {
                let alert = brute_force_alert(&attack, settings, s);
                let outcome = daemon
                    .auto_ban(attack.ip, "ssh brute force", "ssh")
                    .map(|r| r.map(|minutes| format!("{minutes} {}", s.unit_minutes)));
                let alert = crate::protect::apply_outcome(
                    alert,
                    outcome,
                    Action::IpBlocked,
                    s.label_ban_duration,
                    s,
                );
                daemon.alert(&alert).await;
            }
        }
        Event::Success { ip, user, method } => {
            daemon.stats().ssh_login();
            if daemon.allowlist().allows_ip(&ip) {
                return;
            }
            let window = Duration::from_secs(settings.window_secs.max(3600));
            let verdict =
                tracker.judge_login(ip, &user, &method, now, window, settings.notify_logins);
            let alert = match verdict {
                LoginVerdict::AfterFailures(failures) => Alert::new(
                    AlertKind::SshLoginAfterFailures,
                    Severity::Critical,
                    s.title_ssh_login_after_failures,
                )
                .with_body(s.body_ssh_login_after_failures)
                .with_field(s.label_attempts, failures.to_string())
                .with_dedup_key(format!("ssh-login-after-failures:{user}:{ip}")),
                LoginVerdict::Notice => {
                    Alert::new(AlertKind::SshLogin, Severity::Info, s.title_ssh_login)
                        .with_dedup_key(format!("ssh-login:{user}:{ip}"))
                }
                LoginVerdict::Silent => return,
            };
            let alert = alert
                .with_field(s.label_user, user.as_str())
                .with_field(s.label_source_ip, ip.to_string())
                .with_field(s.label_method, method.as_str());
            daemon.alert(&alert).await;
        }
    }

    let prune_due = match tracker.last_prune {
        Some(t) => now.duration_since(t) >= PRUNE_EVERY,
        None => true,
    };
    if prune_due {
        tracker.prune(now, Duration::from_secs(settings.window_secs.max(3600)));
        tracker.last_prune = Some(now);
    }
}

fn brute_force_alert(attack: &BruteForce, settings: &Ssh, s: &Strings) -> Alert {
    let mut usernames = attack
        .usernames
        .iter()
        .take(MAX_USERNAMES_SHOWN)
        .cloned()
        .collect::<Vec<_>>()
        .join(", ");
    if attack.usernames.len() > MAX_USERNAMES_SHOWN {
        usernames.push_str(&format!(
            " … +{}",
            attack.usernames.len() - MAX_USERNAMES_SHOWN
        ));
    }
    let mut alert = Alert::new(
        AlertKind::SshBruteForce,
        Severity::Warning,
        s.title_ssh_bruteforce,
    )
    .with_body(s.body_ssh_bruteforce)
    .with_field(s.label_source_ip, attack.ip.to_string())
    .with_field(s.label_attempts, attack.attempts.to_string())
    .with_field(
        s.label_window,
        format!("{} {}", settings.window_secs.div_ceil(60), s.unit_minutes),
    );
    if !usernames.is_empty() {
        alert = alert.with_field(s.label_usernames, usernames);
    }
    alert
        .with_action(Action::AlertOnly)
        .with_dedup_key(format!("ssh-bruteforce:{}", attack.ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// User names and addresses in these lines come from attackers.
    #[test]
    fn parser_survives_mutated_input() {
        let seeds = [
            "Failed password for invalid user admin from 203.0.113.5 port 52814 ssh2",
            "Failed password for root from 2001:db8::7 port 22 ssh2",
            "Accepted publickey for deploy from 198.51.100.4 port 40022 ssh2: ED25519 SHA256:abc",
            "Invalid user oracle from 203.0.113.9 port 4242",
            "Connection closed by authenticating user root 203.0.113.5 port 1 [preauth]",
            "Dec  7 10:00:00 host sshd[123]: Disconnected from invalid user x 203.0.113.5 port 2 [preauth]",
        ];
        for line in stolasedr_core::testkit::mutations(&seeds, 30_000) {
            let _ = parse_line(&line);
        }
    }

    #[test]
    fn parses_sshd_messages() {
        let ip: IpAddr = "203.0.113.7".parse().unwrap();
        assert_eq!(
            parse_line("Failed password for invalid user admin from 203.0.113.7 port 50122 ssh2"),
            Some(Event::Failure {
                ip,
                user: "admin".into()
            })
        );
        assert_eq!(
            parse_line("Failed password for root from 203.0.113.7 port 50122 ssh2"),
            Some(Event::Failure {
                ip,
                user: "root".into()
            })
        );
        assert_eq!(
            parse_line("Invalid user oracle from 203.0.113.7 port 41000"),
            Some(Event::Failure {
                ip,
                user: "oracle".into()
            })
        );
        assert_eq!(
            parse_line(
                "Connection closed by authenticating user root 203.0.113.7 port 1 [preauth]"
            ),
            Some(Event::Failure {
                ip,
                user: "root".into()
            })
        );
        assert_eq!(
            parse_line(
                "Accepted publickey for deploy from 203.0.113.7 port 2222 ssh2: ED25519 SHA256:abc"
            ),
            Some(Event::Success {
                ip,
                user: "deploy".into(),
                method: "publickey".into()
            })
        );
        assert_eq!(
            parse_line("Nov 20 10:00:00 web sshd[812]: Accepted password for root from 2001:db8::1 port 2 ssh2"),
            Some(Event::Success {
                ip: "2001:db8::1".parse().unwrap(),
                user: "root".into(),
                method: "password".into()
            })
        );
        assert_eq!(parse_line("Server listening on 0.0.0.0 port 22."), None);
        assert_eq!(
            parse_line("Received disconnect from 203.0.113.7 port 1:11: Bye"),
            None
        );
    }

    #[test]
    fn alerts_once_per_window_after_threshold() {
        let settings = Ssh {
            failure_threshold: 3,
            window_secs: 60,
            ..Ssh::default()
        };
        let ip: IpAddr = "198.51.100.1".parse().unwrap();
        let mut tracker = Tracker::default();
        let t0 = Instant::now();
        assert!(tracker.record_failure(ip, "root", t0, &settings).is_none());
        assert!(tracker.record_failure(ip, "admin", t0, &settings).is_none());
        let attack = tracker.record_failure(ip, "test", t0, &settings).unwrap();
        assert_eq!(attack.attempts, 3);
        assert_eq!(attack.usernames, vec!["root", "admin", "test"]);
        assert!(tracker
            .record_failure(ip, "x", t0 + Duration::from_secs(1), &settings)
            .is_none());
        assert_eq!(tracker.recent_failures(&ip, t0, Duration::from_secs(60)), 4);
    }

    #[test]
    fn key_login_after_failures_is_not_a_guessed_password() {
        // The real case: an admin's own brute-force test (fakeuser), then
        // repeated key logins from the same address.
        let settings = Ssh::default();
        let window = Duration::from_secs(3600);
        let ip: IpAddr = "198.51.100.200".parse().unwrap();
        let mut tracker = Tracker::default();
        let t0 = Instant::now();
        for _ in 0..11 {
            tracker.record_failure(ip, "fakeuser", t0, &settings);
        }
        assert_eq!(
            tracker.judge_login(ip, "root", "publickey", t0, window, true),
            LoginVerdict::Notice
        );
        // Further logins of the same user from the same address are quiet.
        for i in 1..30 {
            assert_eq!(
                tracker.judge_login(
                    ip,
                    "root",
                    "publickey",
                    t0 + Duration::from_secs(60 * i),
                    window,
                    true
                ),
                LoginVerdict::Silent
            );
        }
        // A day later it is announced again.
        assert_eq!(
            tracker.judge_login(
                ip,
                "root",
                "publickey",
                t0 + LOGIN_NOTICE_INTERVAL,
                window,
                true
            ),
            LoginVerdict::Notice
        );
    }

    #[test]
    fn password_login_after_failures_is_critical_once() {
        let settings = Ssh::default();
        let window = Duration::from_secs(3600);
        let ip: IpAddr = "198.51.100.66".parse().unwrap();
        let mut tracker = Tracker::default();
        let t0 = Instant::now();
        for _ in 0..5 {
            tracker.record_failure(ip, "root", t0, &settings);
        }
        assert_eq!(
            tracker.judge_login(ip, "root", "password", t0, window, true),
            LoginVerdict::AfterFailures(5)
        );
        // Failures were cleared: the next login is not "after failures" again.
        assert_eq!(
            tracker.judge_login(
                ip,
                "root",
                "password",
                t0 + Duration::from_secs(5),
                window,
                true
            ),
            LoginVerdict::Silent
        );
    }

    #[test]
    fn logins_can_be_silenced_but_attacks_cannot() {
        let settings = Ssh::default();
        let window = Duration::from_secs(3600);
        let ip: IpAddr = "198.51.100.67".parse().unwrap();
        let mut tracker = Tracker::default();
        let t0 = Instant::now();
        assert_eq!(
            tracker.judge_login(ip, "deploy", "publickey", t0, window, false),
            LoginVerdict::Silent
        );
        for _ in 0..3 {
            tracker.record_failure(ip, "deploy", t0, &settings);
        }
        assert_eq!(
            tracker.judge_login(ip, "deploy", "keyboard-interactive/pam", t0, window, false),
            LoginVerdict::AfterFailures(3)
        );
    }
    #[test]
    fn old_failures_leave_the_window() {
        let settings = Ssh {
            failure_threshold: 3,
            window_secs: 60,
            ..Ssh::default()
        };
        let ip: IpAddr = "198.51.100.2".parse().unwrap();
        let mut tracker = Tracker::default();
        let t0 = Instant::now();
        tracker.record_failure(ip, "a", t0, &settings);
        tracker.record_failure(ip, "b", t0, &settings);
        assert!(tracker
            .record_failure(ip, "c", t0 + Duration::from_secs(120), &settings)
            .is_none());
    }
}
