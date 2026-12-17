//! Agent configuration stored in `/etc/stolasedr/config.toml`.
//!
//! The file is owned by root with mode `0600` because it contains secrets
//! (Telegram bot token, licence key). The CLI rewrites it atomically, so the
//! daemon never observes a half-written file. Every section and key is
//! optional: a missing value falls back to a safe default.

use std::{
    collections::BTreeMap,
    fmt, fs, io,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::{
    alert::{AlertKind, Severity},
    fsutil,
    i18n::Language,
    telegram,
};

/// How the agent responds to detections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Detect and alert only. Nothing on the server is changed.
    #[default]
    Monitor,
    /// Additionally take automatic action (ban, kill, quarantine) where the
    /// corresponding `[protect]` switch allows it.
    Protect,
}

impl fmt::Display for Mode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Mode::Monitor => "monitor",
            Mode::Protect => "protect",
        })
    }
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub general: General,
    pub telegram: Telegram,
    pub alerts: Alerts,
    pub persistence: Persistence,
    pub processes: Processes,
    pub webshells: Webshells,
    pub yara: Yara,
    pub ransomware: Ransomware,
    pub ssh: Ssh,
    pub services: Services,
    pub rootkit: Rootkit,
    pub http: Http,
    pub network: Network,
    pub report: Report,
    pub protect: Protect,
    pub audit: Audit,
    pub updates: Updates,
    pub cloud: Cloud,
    pub account: Account,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct General {
    /// Language of alerts.
    pub language: Language,
    pub mode: Mode,
    /// Name shown in alerts instead of the kernel hostname.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Telegram {
    pub enabled: bool,
    pub bot_token: String,
    pub chat_id: String,
    /// Accept bot commands (`/status`, `/events`, ...) in the alert chat.
    pub commands_enabled: bool,
    /// Telegram user ids allowed to send commands. Empty disables commands.
    pub admin_user_ids: Vec<i64>,
    /// Salted hash of the PIN that confirms dangerous commands. Empty
    /// disables dangerous commands. Set with `stolasedr telegram pin`.
    pub action_pin_hash: String,
}

impl Default for Telegram {
    fn default() -> Self {
        Self {
            enabled: false,
            bot_token: String::new(),
            chat_id: String::new(),
            commands_enabled: true,
            admin_user_ids: Vec::new(),
            action_pin_hash: String::new(),
        }
    }
}

impl fmt::Debug for Telegram {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Telegram")
            .field("enabled", &self.enabled)
            .field("bot_token", &telegram::mask_token(&self.bot_token))
            .field("chat_id", &self.chat_id)
            .field("commands_enabled", &self.commands_enabled)
            .field("admin_user_ids", &self.admin_user_ids)
            .field("action_pin_set", &!self.action_pin_hash.is_empty())
            .finish()
    }
}

/// YARA rules used by the file scanner in addition to the built-in rules.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Yara {
    pub enabled: bool,
    /// Extra `*.yar` / `*.yara` files are loaded from this directory.
    pub rules_dir: String,
}

impl Default for Yara {
    fn default() -> Self {
        Self {
            enabled: true,
            rules_dir: "/etc/stolasedr/rules".to_owned(),
        }
    }
}

/// Ransomware detection with decoy files.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Ransomware {
    pub enabled: bool,
    /// Directories that receive a hidden decoy file.
    pub canary_dirs: Vec<String>,
    /// Also place a decoy in every home directory under `/home`.
    pub canary_in_home_dirs: bool,
    pub interval_secs: u64,
}

impl Default for Ransomware {
    fn default() -> Self {
        Self {
            enabled: true,
            canary_dirs: ["/root", "/srv", "/var/www", "/var/backups"]
                .map(String::from)
                .to_vec(),
            canary_in_home_dirs: true,
            interval_secs: 10,
        }
    }
}

/// HTTP flood and scanner detection from web server access logs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Http {
    pub enabled: bool,
    /// Access logs: common/combined (nginx, Apache, LiteSpeed, Traefik) or
    /// JSON (Caddy, Traefik, custom nginx formats). Missing files are skipped.
    pub access_logs: Vec<String>,
    /// Also follow access logs found in the usual web server log directories
    /// (per-site logs of nginx, Apache, Caddy, LiteSpeed, Traefik).
    pub auto_discover: bool,
    pub requests_per_ip_per_min: u32,
    pub not_found_per_ip_per_min: u32,
    pub scanner_hits_per_ip_per_min: u32,
    /// Login form submissions (WordPress, xmlrpc, Joomla, phpMyAdmin,
    /// generic /login) from one address per minute that count as brute force.
    pub login_attempts_per_ip_per_min: u32,
    pub errors_5xx_per_min: u32,
    /// Reverse proxies (IP or CIDR). Requests from them are attributed to
    /// the client address found later in the log line (X-Forwarded-For or
    /// CF-Connecting-IP), and they are never banned. Cloudflare and
    /// loopback are included by default.
    pub trusted_proxies: Vec<String>,
}

impl Default for Http {
    fn default() -> Self {
        Self {
            enabled: true,
            access_logs: [
                "/var/log/nginx/access.log",
                "/var/log/apache2/access.log",
                "/var/log/httpd/access_log",
            ]
            .map(String::from)
            .to_vec(),
            auto_discover: true,
            requests_per_ip_per_min: 600,
            not_found_per_ip_per_min: 120,
            scanner_hits_per_ip_per_min: 20,
            login_attempts_per_ip_per_min: 20,
            errors_5xx_per_min: 300,
            trusted_proxies: crate::net::default_trusted_proxies(),
        }
    }
}

/// Automatic response. Only active when `general.mode = "protect"`; each
/// action can additionally be switched off on its own.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Protect {
    /// Ban addresses that brute-force SSH.
    pub ban_ssh_bruteforce: bool,
    /// Ban addresses that flood the web server or scan it for vulnerabilities.
    pub ban_http_attackers: bool,
    /// Ban addresses that guess passwords on mail, FTP and database servers.
    pub ban_service_bruteforce: bool,
    /// Terminate crypto-miners and quarantine their binaries when they live
    /// outside system directories.
    pub kill_miners: bool,
    /// Quarantine files that reach the critical score (web shells,
    /// droppers). Lower scores are only reported.
    pub quarantine_critical_files: bool,
    /// Freeze (SIGSTOP) the process that encrypts files when a decoy is hit
    /// or mass encryption is seen. Reversible with `kill -CONT <pid>`.
    pub suspend_ransomware: bool,
    /// First ban duration. Repeat offenders get four times longer each time,
    /// up to `max_ban_minutes`.
    pub ban_minutes: u64,
    pub max_ban_minutes: u64,
    /// Addresses or networks that are never banned, in addition to the
    /// allowlist, trusted proxies, loopback and any address with an open SSH
    /// session to this server.
    pub never_ban: Vec<String>,
}

impl Default for Protect {
    fn default() -> Self {
        Self {
            ban_ssh_bruteforce: true,
            ban_http_attackers: true,
            ban_service_bruteforce: true,
            kill_miners: true,
            quarantine_critical_files: true,
            suspend_ransomware: true,
            ban_minutes: 60,
            max_ban_minutes: 7 * 24 * 60,
            never_ban: Vec::new(),
        }
    }
}

/// Periodic security audit of the server configuration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Audit {
    pub enabled: bool,
    pub interval_hours: u64,
    /// Alert when a check that used to pass starts failing.
    pub alert_on_new_problems: bool,
}

impl Default for Audit {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_hours: 6,
            alert_on_new_problems: true,
        }
    }
}

/// Host-level network flood detection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Network {
    pub enabled: bool,
    pub interval_secs: u64,
    /// Half-open (SYN_RECV) connections that indicate a SYN flood.
    pub syn_recv_threshold: u32,
    /// Packets per second must exceed both this floor and
    /// `spike_multiplier` times the learned baseline.
    pub min_packets_per_sec: u64,
    /// Established connections must exceed both this floor and
    /// `spike_multiplier` times the learned baseline.
    pub min_connections: u64,
    pub spike_multiplier: f64,
}

impl Default for Network {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 10,
            syn_recv_threshold: 256,
            min_packets_per_sec: 20_000,
            min_connections: 2_000,
            spike_multiplier: 8.0,
        }
    }
}

/// Daily Telegram report.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Report {
    pub enabled: bool,
    /// Hour of the day (server local time, 0-23) to send the report.
    pub hour: u8,
}

impl Default for Report {
    fn default() -> Self {
        Self {
            enabled: true,
            hour: 9,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Alerts {
    /// Alerts below this severity are logged but not sent to Telegram.
    pub min_severity: Severity,
    /// Repeats of the same event within this window are collapsed.
    /// `0` disables de-duplication.
    pub dedup_window_secs: u64,
    /// Interval of the summary message for kinds delivered as `digest`.
    pub digest_interval_mins: u64,
    /// How each kind of alert is delivered; kinds not listed are `instant`.
    pub delivery: BTreeMap<AlertKind, Delivery>,
}

impl Alerts {
    /// Delivery mode of one kind of alert.
    pub fn delivery_for(&self, kind: AlertKind) -> Delivery {
        self.delivery.get(&kind).copied().unwrap_or_default()
    }
}

impl Default for Alerts {
    fn default() -> Self {
        Self {
            min_severity: Severity::Info,
            dedup_window_secs: 600,
            digest_interval_mins: 60,
            // Constant background noise on any public server: summarised
            // instead of one message per attacker.
            delivery: BTreeMap::from([
                (AlertKind::SshBruteForce, Delivery::Digest),
                (AlertKind::HttpScanner, Delivery::Digest),
                (AlertKind::HttpBruteForce, Delivery::Digest),
                (AlertKind::ServiceBruteForce, Delivery::Digest),
            ]),
        }
    }
}

/// How an alert reaches Telegram. Every alert is always written to the
/// journal and the event history, whatever the mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Delivery {
    /// A message per alert (after de-duplication).
    #[default]
    Instant,
    /// Collected and sent as one summary every `digest_interval_mins`.
    Digest,
    /// Only counted in the daily report.
    Report,
    /// Not sent at all.
    Off,
}

impl fmt::Display for Delivery {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Delivery::Instant => "instant",
            Delivery::Digest => "digest",
            Delivery::Report => "report",
            Delivery::Off => "off",
        })
    }
}

/// Watches SSH keys, cron, systemd units, sudoers, `ld.so.preload` and
/// user accounts for changes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Persistence {
    pub enabled: bool,
    pub interval_secs: u64,
}

impl Default for Persistence {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 60,
        }
    }
}

/// Looks for crypto-miners and disguised processes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Processes {
    pub enabled: bool,
    pub interval_secs: u64,
    /// Check every new process as it starts (kernel process events).
    pub realtime: bool,
}

impl Default for Processes {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_secs: 30,
            realtime: true,
        }
    }
}

/// Scans web roots for web shells and temporary directories for droppers.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Webshells {
    pub enabled: bool,
    /// Directories with web applications (PHP and scripts are scanned).
    pub paths: Vec<String>,
    /// Temporary directories (every file is scanned).
    pub temp_paths: Vec<String>,
    /// Directory names skipped anywhere in the tree.
    pub exclude_dirs: Vec<String>,
    /// Interval of the quick scan, which only looks at recently changed files.
    pub quick_scan_interval_secs: u64,
    /// Interval of the full scan.
    pub full_scan_interval_hours: u64,
    /// Larger files are skipped.
    pub max_file_size_kb: u64,
    /// Executables in temporary directories are checked with YARA up to
    /// this size (miners are often several megabytes).
    pub max_binary_size_kb: u64,
    /// Check new and changed files the moment they are written (inotify),
    /// in addition to the scheduled scans.
    pub realtime: bool,
    /// Upper bound on watched directories; beyond it the quick scan covers
    /// the rest.
    pub max_watches: usize,
}

impl Default for Webshells {
    fn default() -> Self {
        Self {
            enabled: true,
            paths: ["/var/www", "/srv", "/home"].map(String::from).to_vec(),
            temp_paths: ["/tmp", "/var/tmp", "/dev/shm"].map(String::from).to_vec(),
            exclude_dirs: [
                "node_modules",
                ".git",
                ".cache",
                ".npm",
                ".cargo",
                ".rustup",
                ".nvm",
                ".local",
                "systemd-private-*",
            ]
            .map(String::from)
            .to_vec(),
            quick_scan_interval_secs: 600,
            full_scan_interval_hours: 24,
            max_file_size_kb: 2048,
            max_binary_size_kb: 32_768,
            realtime: true,
            max_watches: 16_384,
        }
    }
}

/// SSH brute-force and login monitoring.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Ssh {
    pub enabled: bool,
    /// Failed attempts from one IP within `window_secs` that raise an alert.
    pub failure_threshold: u32,
    pub window_secs: u64,
    /// Send an informational alert on every successful SSH login.
    pub notify_logins: bool,
}

impl Default for Ssh {
    fn default() -> Self {
        Self {
            enabled: true,
            failure_threshold: 10,
            window_secs: 300,
            notify_logins: true,
        }
    }
}

/// Password guessing on other network services: mail (Postfix, Exim,
/// Dovecot), FTP (vsftpd, ProFTPD, Pure-FTPd) and databases (MySQL/MariaDB,
/// PostgreSQL).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Services {
    pub enabled: bool,
    /// Failed logins from one address within `window_secs` that raise an
    /// alert.
    pub failure_threshold: u32,
    pub window_secs: u64,
}

impl Default for Services {
    fn default() -> Self {
        Self {
            enabled: true,
            failure_threshold: 10,
            window_secs: 600,
        }
    }
}

/// Rootkit hunt: processes, files and kernel modules hidden from normal
/// listings, libraries injected into the agent, known rootkit artifacts.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Rootkit {
    pub enabled: bool,
    /// Hours between hunts. A hunt probes every possible process id, which
    /// takes a second or two of CPU.
    pub interval_hours: u64,
}

impl Default for Rootkit {
    fn default() -> Self {
        Self {
            enabled: true,
            interval_hours: 6,
        }
    }
}

/// Connection to the StolasEDR cloud (subscription): signed rule feed,
/// collective blocklist, heartbeat and off-host event copies. Without `url`
/// or before `stolas enroll` the agent works standalone.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Cloud {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Report attacking addresses for collective blocking.
    pub share_attackers: bool,
    /// Ban addresses that attacked several servers recently (protect mode).
    pub use_blocklist: bool,
    pub heartbeat_secs: u64,
    pub feed_check_hours: u64,
    /// What the admin panel may ask this agent to do: `"read"` (every
    /// read-only API method) and action methods by name. Decided here, on
    /// the server, so that whoever controls the cloud cannot widen it.
    pub panel_commands: Vec<String>,
}

impl Default for Cloud {
    fn default() -> Self {
        Self {
            url: None,
            share_attackers: true,
            use_blocklist: true,
            heartbeat_secs: 300,
            feed_check_hours: 6,
            panel_commands: crate::api::DEFAULT_PANEL_COMMANDS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        }
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Updates {
    /// Agent updates: `off`, `notify` (alert when a signed release is out;
    /// install with `stolas update`) or `auto` (install it, with automatic
    /// rollback if the new version does not start).
    pub mode: UpdateMode,
    /// Where signed releases are downloaded from (`SHA256SUMS`,
    /// `SHA256SUMS.sig` and the archives). A plain download: nothing about
    /// the server is sent.
    pub url: String,
    /// Legacy, unused: the cloud is configured in `[cloud]`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worker_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub license_key: Option<String>,
    pub check_interval_hours: u32,
}

impl Default for Updates {
    fn default() -> Self {
        Self {
            mode: UpdateMode::Notify,
            url: DEFAULT_RELEASES_URL.to_owned(),
            worker_url: None,
            license_key: None,
            check_interval_hours: 6,
        }
    }
}

impl fmt::Debug for Updates {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Updates")
            .field("mode", &self.mode)
            .field("url", &self.url)
            .field("worker_url", &self.worker_url)
            .field("license_key", &self.license_key.as_ref().map(|_| "****"))
            .field("check_interval_hours", &self.check_interval_hours)
            .finish()
    }
}

/// StolasEDR cloud used by `stolas enroll` when neither `--url` nor
/// `[cloud] url` is given. The agent never contacts it before enrolment.
pub const DEFAULT_CLOUD_URL: &str = "https://api.stolasedr.com";

pub const DEFAULT_RELEASES_URL: &str =
    "https://github.com/hadeshound/StolasEDR/releases/latest/download";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UpdateMode {
    Off,
    #[default]
    Notify,
    Auto,
}

/// Subscription plan of the account that owns this server. Informational for
/// now: the agent never limits protection by plan; the future admin panel
/// uses it to decide how many servers and watchers an account may connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Plan {
    /// One server.
    #[default]
    Solo,
    /// Up to 5 servers.
    Pack,
    /// Up to 15 servers and up to 3 watchers.
    Flock,
    /// Individual limits.
    Custom,
}

impl Plan {
    /// Servers allowed by the plan; `None` means set individually.
    pub fn server_limit(self) -> Option<u32> {
        match self {
            Plan::Solo => Some(1),
            Plan::Pack => Some(5),
            Plan::Flock => Some(15),
            Plan::Custom => None,
        }
    }

    /// Watchers (panel users who receive alerts and manage servers) allowed
    /// by the plan; `None` means set individually.
    pub fn watcher_limit(self) -> Option<u32> {
        match self {
            Plan::Solo | Plan::Pack => Some(1),
            Plan::Flock => Some(3),
            Plan::Custom => None,
        }
    }
}

impl fmt::Display for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Plan::Solo => "solo",
            Plan::Pack => "pack",
            Plan::Flock => "flock",
            Plan::Custom => "custom",
        })
    }
}

/// Link between this server and an account in the admin panel. Filled in by
/// the panel when the server is connected; empty on a standalone install.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Account {
    pub plan: Plan,
    /// Identifier of this server in the panel.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_id: Option<String>,
    /// Identifier of the watcher (panel user) that connected this server.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watcher_id: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read {}: {source}", .path.display())]
    Read { path: PathBuf, source: io::Error },
    #[error("failed to parse {}: {source}", .path.display())]
    Parse {
        path: PathBuf,
        source: toml::de::Error,
    },
    #[error("failed to write {}: {source}", .path.display())]
    Write { path: PathBuf, source: io::Error },
    #[error("failed to serialise configuration: {0}")]
    Serialize(#[from] toml::ser::Error),
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

const FILE_HEADER: &str = "\
# StolasEDR configuration.
# Managed by `stolasedr`; manual edits are fine, but comments are not preserved
# when the CLI rewrites this file. Apply changes with `systemctl reload stolasedr`.
";

impl Config {
    /// Loads the configuration from `path`. A missing file yields defaults so
    /// that a fresh install starts in a safe, alert-only state.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => {
                return Err(ConfigError::Read {
                    path: path.to_owned(),
                    source,
                })
            }
        };
        let config: Config = toml::from_str(&text).map_err(|source| ConfigError::Parse {
            path: path.to_owned(),
            source,
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Validates and atomically writes the configuration with mode `0600`.
    pub fn save(&self, path: &Path) -> Result<(), ConfigError> {
        self.validate()?;
        let contents = format!("{FILE_HEADER}\n{}", toml::to_string_pretty(self)?);
        fsutil::write_atomic(path, contents.as_bytes(), 0o600).map_err(|source| {
            ConfigError::Write {
                path: path.to_owned(),
                source,
            }
        })
    }

    /// Checks invariants that serde cannot express.
    /// True when automatic response is switched on.
    pub fn protect_active(&self) -> bool {
        self.general.mode == Mode::Protect
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut problems: Vec<String> = Vec::new();
        let mut check = |ok: bool, message: &str| {
            if !ok {
                problems.push(message.to_owned());
            }
        };

        if self.telegram.enabled {
            check(
                telegram::is_valid_bot_token(self.telegram.bot_token.trim()),
                "telegram.bot_token is missing or malformed",
            );
            check(
                telegram::is_valid_chat_id(self.telegram.chat_id.trim()),
                "telegram.chat_id is missing or malformed",
            );
        }

        if let Some(name) = &self.general.server_name {
            check(
                !name.trim().is_empty() && name.chars().count() <= 64,
                "general.server_name must be 1-64 characters",
            );
        }

        check(
            self.alerts.dedup_window_secs <= 86_400,
            "alerts.dedup_window_secs must not exceed 86400 (one day)",
        );
        check(
            (5..=1440).contains(&self.alerts.digest_interval_mins),
            "alerts.digest_interval_mins must be between 5 and 1440",
        );

        check(
            (10..=86_400).contains(&self.persistence.interval_secs),
            "persistence.interval_secs must be between 10 and 86400",
        );
        check(
            (5..=86_400).contains(&self.processes.interval_secs),
            "processes.interval_secs must be between 5 and 86400",
        );

        let w = &self.webshells;
        check(
            w.paths
                .iter()
                .chain(&w.temp_paths)
                .all(|p| p.starts_with('/')),
            "webshells.paths and webshells.temp_paths must be absolute",
        );
        check(
            (60..=86_400).contains(&w.quick_scan_interval_secs),
            "webshells.quick_scan_interval_secs must be between 60 and 86400",
        );
        check(
            (1..=168).contains(&w.full_scan_interval_hours),
            "webshells.full_scan_interval_hours must be between 1 and 168",
        );
        check(
            (1..=65_536).contains(&w.max_file_size_kb),
            "webshells.max_file_size_kb must be between 1 and 65536",
        );

        check(
            (1..=1_048_576).contains(&w.max_binary_size_kb),
            "webshells.max_binary_size_kb must be between 1 and 1048576",
        );
        check(
            (16..=1_048_576).contains(&w.max_watches),
            "webshells.max_watches must be between 16 and 1048576",
        );

        check(
            self.yara.rules_dir.starts_with('/'),
            "yara.rules_dir must be absolute",
        );

        let r = &self.ransomware;
        check(
            r.canary_dirs.iter().all(|p| p.starts_with('/')),
            "ransomware.canary_dirs must be absolute",
        );
        check(
            (2..=3_600).contains(&r.interval_secs),
            "ransomware.interval_secs must be between 2 and 3600",
        );

        let h = &self.http;
        check(
            h.access_logs.iter().all(|p| p.starts_with('/')),
            "http.access_logs must be absolute",
        );
        check(
            h.requests_per_ip_per_min >= 10
                && h.not_found_per_ip_per_min >= 5
                && h.scanner_hits_per_ip_per_min >= 3
                && h.login_attempts_per_ip_per_min >= 3
                && h.errors_5xx_per_min >= 10,
            "http thresholds are too low (minimum 10 requests, 5 not-found, 3 scanner hits, 3 login attempts, 10 errors)",
        );

        let n = &self.network;
        check(
            (2..=3_600).contains(&n.interval_secs),
            "network.interval_secs must be between 2 and 3600",
        );
        check(
            n.syn_recv_threshold >= 16 && n.spike_multiplier >= 2.0,
            "network.syn_recv_threshold must be at least 16 and spike_multiplier at least 2",
        );

        check(
            self.report.hour <= 23,
            "report.hour must be between 0 and 23",
        );

        let (_, bad_proxies) = crate::net::parse_list(&self.http.trusted_proxies);
        check(
            bad_proxies.is_empty(),
            "http.trusted_proxies must contain IP addresses or CIDR networks",
        );
        let (_, bad_never_ban) = crate::net::parse_list(&self.protect.never_ban);
        check(
            bad_never_ban.is_empty(),
            "protect.never_ban must contain IP addresses or CIDR networks",
        );
        check(
            self.protect.ban_minutes >= 1
                && self.protect.max_ban_minutes >= self.protect.ban_minutes,
            "protect.ban_minutes must be at least 1 and not exceed protect.max_ban_minutes",
        );
        check(
            (1..=168).contains(&self.audit.interval_hours),
            "audit.interval_hours must be between 1 and 168",
        );

        check(
            self.telegram.admin_user_ids.iter().all(|id| *id > 0),
            "telegram.admin_user_ids must be positive Telegram user ids",
        );

        check(
            (3..=100_000).contains(&self.ssh.failure_threshold),
            "ssh.failure_threshold must be between 3 and 100000",
        );
        check(
            (30..=86_400).contains(&self.ssh.window_secs),
            "ssh.window_secs must be between 30 and 86400",
        );
        check(
            (3..=100_000).contains(&self.services.failure_threshold),
            "services.failure_threshold must be between 3 and 100000",
        );
        check(
            (30..=86_400).contains(&self.services.window_secs),
            "services.window_secs must be between 30 and 86400",
        );
        check(
            (1..=168).contains(&self.rootkit.interval_hours),
            "rootkit.interval_hours must be between 1 and 168",
        );
        let c = &self.cloud;
        check(
            (60..=3600).contains(&c.heartbeat_secs),
            "cloud.heartbeat_secs must be between 60 and 3600",
        );
        check(
            (1..=168).contains(&c.feed_check_hours),
            "cloud.feed_check_hours must be between 1 and 168",
        );
        check(
            c.url
                .as_deref()
                .map_or(true, |u| u.starts_with("https://") && !u.ends_with('/')),
            "cloud.url must start with https:// and have no trailing slash",
        );
        for command in &c.panel_commands {
            check(
                command == "read" || crate::api::ACTION_METHODS.contains(&command.as_str()),
                "cloud.panel_commands: unknown method (use \"read\" or action names such as \"ban_ip\")",
            );
        }

        check(
            self.updates.url.starts_with("https://") && !self.updates.url.ends_with('/'),
            "updates.url must start with https:// and have no trailing slash",
        );
        if let Some(url) = &self.updates.worker_url {
            check(
                url.starts_with("https://"),
                "updates.worker_url must start with https://",
            );
        }
        check(
            (1..=168).contains(&self.updates.check_interval_hours),
            "updates.check_interval_hours must be between 1 and 168",
        );

        if problems.is_empty() {
            Ok(())
        } else {
            Err(ConfigError::Invalid(problems.join("; ")))
        }
    }

    /// Renders the configuration as TOML with secrets masked, for display.
    pub fn to_display_toml(&self) -> Result<String, ConfigError> {
        let mut shown = self.clone();
        shown.telegram.bot_token = telegram::mask_token(&shown.telegram.bot_token);
        if !shown.telegram.action_pin_hash.is_empty() {
            shown.telegram.action_pin_hash = "****".to_owned();
        }
        if shown.updates.license_key.is_some() {
            shown.updates.license_key = Some("****".to_owned());
        }
        Ok(toml::to_string_pretty(&shown)?)
    }
}

/// Returns true when the file is readable or writable by group or others.
pub fn has_insecure_permissions(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o077 != 0)
        .unwrap_or(false)
}

/// Matches a directory name against an exclusion pattern. A single trailing
/// `*` acts as a prefix wildcard (`systemd-private-*`).
pub fn dir_name_matches(name: &str, pattern: &str) -> bool {
    match pattern.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => name == pattern,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsawq";

    fn valid_config() -> Config {
        let mut c = Config::default();
        c.general.language = Language::Ru;
        c.general.server_name = Some("web-01".into());
        c.telegram = Telegram {
            enabled: true,
            bot_token: TOKEN.into(),
            chat_id: "-1001234567890".into(),
            admin_user_ids: vec![123_456],
            action_pin_hash: "salt$hash".into(),
            ..Telegram::default()
        };
        c.updates.worker_url = Some("https://api.example.com".into());
        c
    }

    #[test]
    fn defaults_are_valid_and_safe() {
        let config = Config::default();
        config.validate().unwrap();
        assert_eq!(config.general.mode, Mode::Monitor);
        assert!(!config.telegram.enabled);
    }

    #[test]
    fn missing_file_yields_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config::load(&dir.path().join("absent.toml")).unwrap();
        assert_eq!(config, Config::default());
    }

    #[test]
    fn save_and_load_round_trip_with_private_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("etc/config.toml");
        let config = valid_config();
        config.save(&path).unwrap();

        assert_eq!(Config::load(&path).unwrap(), config);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!has_insecure_permissions(&path));
    }

    #[test]
    fn partial_file_is_filled_with_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(
            &path,
            "[general]\nlanguage = \"ru\"\n[ssh]\nfailure_threshold = 5\n",
        )
        .unwrap();
        let config = Config::load(&path).unwrap();
        assert_eq!(config.general.language, Language::Ru);
        assert_eq!(config.ssh.failure_threshold, 5);
        assert_eq!(config.ssh.window_secs, 300);
        assert_eq!(config.alerts.dedup_window_secs, 600);
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        fs::write(&path, "[general]\nlangauge = \"ru\"\n").unwrap();
        assert!(matches!(
            Config::load(&path),
            Err(ConfigError::Parse { .. })
        ));
    }

    #[test]
    fn enabled_telegram_requires_credentials() {
        let mut config = Config::default();
        config.telegram.enabled = true;
        let err = config.validate().unwrap_err().to_string();
        assert!(err.contains("bot_token"));
        assert!(err.contains("chat_id"));
    }

    #[test]
    fn rejects_bad_values() {
        let mut config = Config::default();
        config.updates.worker_url = Some("http://example.com".into());
        assert!(config.validate().is_err());

        let mut config = Config::default();
        config.webshells.paths.push("relative".into());
        assert!(config.validate().is_err());

        let mut config = Config::default();
        config.ssh.failure_threshold = 1;
        assert!(config.validate().is_err());
    }

    #[test]
    fn secrets_are_never_displayed() {
        let mut config = valid_config();
        config.updates.license_key = Some("SECRET-LICENSE".into());
        let shown = config.to_display_toml().unwrap();
        assert!(!shown.contains("salt$hash"));
        assert!(!shown.contains("AAHdq"));
        assert!(!shown.contains("SECRET-LICENSE"));
        let debug = format!("{config:?}");
        assert!(!debug.contains("AAHdq"));
        assert!(!debug.contains("SECRET-LICENSE"));
    }

    #[test]
    fn matches_excluded_dir_names() {
        assert!(dir_name_matches("node_modules", "node_modules"));
        assert!(dir_name_matches("systemd-private-abc", "systemd-private-*"));
        assert!(!dir_name_matches("node", "node_modules"));
    }
}
