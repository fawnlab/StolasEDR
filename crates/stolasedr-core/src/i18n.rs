//! Localisation of user-facing alert text.
//!
//! Strings live in plain structs rather than in external resource files: adding
//! a field to [`Strings`] forces every language table to provide a translation,
//! so a missing translation is a compile error instead of a runtime surprise.

use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};

/// Language used for alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    En,
    Ru,
}

impl Language {
    pub const ALL: [Language; 2] = [Language::En, Language::Ru];

    /// Short ISO 639-1 code, as used in the configuration file.
    pub fn code(self) -> &'static str {
        match self {
            Language::En => "en",
            Language::Ru => "ru",
        }
    }

    /// Human-readable name of the language in that language.
    pub fn native_name(self) -> &'static str {
        match self {
            Language::En => "English",
            Language::Ru => "Русский",
        }
    }

    /// Translation table for this language.
    pub fn strings(self) -> &'static Strings {
        match self {
            Language::En => &EN,
            Language::Ru => &RU,
        }
    }
}

impl fmt::Display for Language {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

#[derive(Debug, thiserror::Error)]
#[error("unsupported language '{0}' (supported: en, ru)")]
pub struct UnknownLanguage(pub String);

impl FromStr for Language {
    type Err = UnknownLanguage;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "en" | "eng" | "english" => Ok(Language::En),
            "ru" | "rus" | "russian" => Ok(Language::Ru),
            other => Err(UnknownLanguage(other.to_string())),
        }
    }
}

/// Every user-facing string used when rendering alerts.
#[derive(Debug)]
pub struct Strings {
    // Frame.
    pub severity_info: &'static str,
    pub severity_warning: &'static str,
    pub severity_critical: &'static str,
    pub label_server: &'static str,
    pub label_ip: &'static str,
    pub label_time: &'static str,
    pub label_action: &'static str,
    pub label_mode: &'static str,
    pub label_version: &'static str,
    pub label_suppressed: &'static str,
    pub mode_monitor: &'static str,
    pub mode_protect: &'static str,
    pub action_alert_only: &'static str,
    pub action_process_killed: &'static str,
    pub action_process_suspended: &'static str,
    pub label_resume_hint: &'static str,
    pub action_quarantined: &'static str,
    pub action_ip_blocked: &'static str,
    pub action_needs_attention: &'static str,

    // Lifecycle.
    pub agent_started_title: &'static str,
    pub agent_started_body: &'static str,
    pub agent_stopped_title: &'static str,
    pub agent_stopped_body: &'static str,
    pub test_alert_title: &'static str,
    pub test_alert_body: &'static str,

    // Common field labels.
    pub label_file: &'static str,
    pub label_category: &'static str,
    pub label_change: &'static str,
    pub label_added_lines: &'static str,
    pub label_user: &'static str,
    pub label_uid: &'static str,
    pub label_shell: &'static str,
    pub label_pid: &'static str,
    pub label_process: &'static str,
    pub label_exe: &'static str,
    pub label_cmdline: &'static str,
    pub label_reasons: &'static str,
    pub label_size: &'static str,
    pub label_modified: &'static str,
    pub label_sha256: &'static str,
    pub label_network: &'static str,
    /// `{n}`: number of servers.
    pub network_attacked: &'static str,
    pub label_rules: &'static str,
    pub label_score: &'static str,
    pub label_source_ip: &'static str,
    pub label_attempts: &'static str,
    pub label_window: &'static str,
    pub label_usernames: &'static str,
    pub label_method: &'static str,
    pub unit_minutes: &'static str,

    // Persistence.
    pub title_persistence: &'static str,
    pub change_added: &'static str,
    pub change_modified: &'static str,
    pub change_removed: &'static str,
    pub cat_ssh_keys: &'static str,
    pub cat_cron: &'static str,
    pub cat_systemd: &'static str,
    pub cat_sudoers: &'static str,
    pub cat_preload: &'static str,
    pub cat_rc_local: &'static str,
    pub cat_shell_profile: &'static str,
    pub cat_pam: &'static str,
    pub cat_pam_module: &'static str,
    pub cat_kernel_modules: &'static str,
    pub cat_init: &'static str,
    pub cat_lib_path: &'static str,
    pub cat_ssh_config: &'static str,
    pub cat_login_scripts: &'static str,
    pub cat_udev: &'static str,
    pub cat_package_hooks: &'static str,
    pub cat_hosts: &'static str,
    pub body_persistence: &'static str,
    pub title_new_root_user: &'static str,
    pub body_new_root_user: &'static str,
    pub title_new_user: &'static str,

    // Processes.
    pub title_miner: &'static str,
    pub title_suspicious_process: &'static str,
    pub body_process: &'static str,
    pub reason_miner_cmdline: &'static str,
    pub reason_miner_name: &'static str,
    pub reason_temp_exe: &'static str,
    pub reason_kthread_mimic: &'static str,
    pub reason_daemon_mimic: &'static str,
    pub reason_deleted_exe: &'static str,
    pub reason_pool_connection: &'static str,
    pub reason_reverse_shell: &'static str,
    pub reason_web_server_shell: &'static str,
    pub reason_malicious_cmdline: &'static str,
    pub reason_fileless_exe: &'static str,
    pub reason_ld_preload: &'static str,
    pub reason_packet_sniffer: &'static str,

    // Files.
    pub title_webshell: &'static str,
    pub title_suspicious_file: &'static str,
    pub body_file: &'static str,

    // SSH.
    pub title_ssh_bruteforce: &'static str,
    pub body_ssh_bruteforce: &'static str,
    pub title_ssh_login: &'static str,
    pub title_ssh_login_after_failures: &'static str,
    pub body_ssh_login_after_failures: &'static str,

    // Ransomware.
    pub title_ransomware_canary: &'static str,
    pub title_ransom_note: &'static str,
    pub title_mass_encryption: &'static str,
    pub body_ransomware: &'static str,
    pub title_canary_removed: &'static str,
    pub body_canary_removed: &'static str,
    pub label_top_writers: &'static str,
    pub label_files: &'static str,
    pub label_examples: &'static str,

    // HTTP.
    pub title_http_flood: &'static str,
    pub title_http_scanner: &'static str,
    pub title_http_brute_force: &'static str,
    pub body_http_brute_force: &'static str,
    pub title_service_brute_force: &'static str,
    pub body_service_brute_force: &'static str,
    pub title_rootkit: &'static str,
    pub title_update_available: &'static str,
    pub body_update_available: &'static str,
    pub title_update_installed: &'static str,
    pub body_update_installed: &'static str,
    pub title_update_failed: &'static str,
    pub body_update_rolled_back: &'static str,
    pub body_update_error: &'static str,
    pub body_rootkit_hidden_process: &'static str,
    pub body_rootkit_preload_hidden: &'static str,
    pub body_rootkit_module: &'static str,
    pub body_rootkit_files: &'static str,
    pub body_rootkit_injected: &'static str,
    pub body_rootkit_artifact: &'static str,
    pub label_module: &'static str,
    pub label_directory: &'static str,
    pub label_service: &'static str,
    pub title_http_not_found: &'static str,
    pub title_http_errors: &'static str,
    pub title_http_spike: &'static str,
    pub body_http_flood: &'static str,
    pub label_requests_per_min: &'static str,
    pub label_log: &'static str,
    pub label_baseline: &'static str,
    pub label_paths: &'static str,

    // Network.
    pub title_syn_flood: &'static str,
    pub title_packet_flood: &'static str,
    pub title_connection_flood: &'static str,
    pub title_network_calm: &'static str,
    pub title_new_listener: &'static str,
    pub body_new_listener: &'static str,
    pub title_bind_shell: &'static str,
    pub title_malicious_connection: &'static str,
    pub body_malicious_connection: &'static str,
    pub label_port: &'static str,
    pub label_remote: &'static str,
    pub label_list: &'static str,
    pub body_ddos: &'static str,
    pub label_syn_recv: &'static str,
    pub label_packets: &'static str,
    pub label_connections: &'static str,
    pub label_top_sources: &'static str,

    // Telegram actions.
    pub title_telegram_action: &'static str,
    pub title_pin_failures: &'static str,
    pub label_command: &'static str,
    pub label_result: &'static str,

    // Daily report.
    pub report_title: &'static str,
    pub report_period: &'static str,
    pub report_no_threats: &'static str,
    pub report_threats: &'static str,
    pub report_critical: &'static str,
    pub report_warnings: &'static str,
    pub report_ssh: &'static str,
    pub report_failed_attempts: &'static str,
    pub report_addresses: &'static str,
    pub report_logins: &'static str,
    pub report_web: &'static str,
    pub report_requests: &'static str,
    pub report_top: &'static str,
    pub report_files: &'static str,
    pub report_server: &'static str,
    pub report_cpu: &'static str,
    pub report_load: &'static str,
    pub report_memory: &'static str,
    pub report_disk: &'static str,
    pub report_uptime: &'static str,
    pub report_agent: &'static str,
    pub report_agent_memory: &'static str,
    pub report_quarantine: &'static str,
    pub report_detectors_off: &'static str,
    pub report_all_detectors_on: &'static str,

    // Telegram bot.
    pub bot_help: &'static str,
    pub bot_unknown: &'static str,
    pub bot_usage: &'static str,
    pub bot_confirm: &'static str,
    pub bot_button_confirm: &'static str,
    pub bot_button_cancel: &'static str,
    pub bot_enter_pin: &'static str,
    pub bot_pin_wrong: &'static str,
    pub bot_pin_locked: &'static str,
    pub bot_cancelled: &'static str,
    pub bot_expired: &'static str,
    pub bot_done: &'static str,
    pub bot_failed: &'static str,
    pub bot_dangerous_disabled: &'static str,
    pub bot_scan_started: &'static str,
    pub bot_no_events: &'static str,
    pub bot_no_suspicious: &'static str,
    pub bot_quarantine_empty: &'static str,
    pub bot_own_account_warning: &'static str,
    pub bot_status_running: &'static str,
    pub bot_alerts_sent: &'static str,
    pub bot_users_title: &'static str,
    pub bot_user_locked: &'static str,
    pub bot_user_can_login: &'static str,
    pub bot_user_no_login: &'static str,
    pub bot_user_keys: &'static str,
    pub bot_user_processes: &'static str,
    pub bot_processes_title: &'static str,
    pub bot_events_title: &'static str,
    pub bot_quarantine_title: &'static str,

    // Protect mode, audit.
    pub label_ban_duration: &'static str,
    pub label_auto_response_failed: &'static str,
    pub label_origin: &'static str,
    pub title_audit_summary: &'static str,
    pub title_audit_problem: &'static str,
    pub body_audit_problem: &'static str,
    pub report_security_score: &'static str,
    pub report_bans: &'static str,
    pub subscription: &'static str,
    pub sub_active_until: &'static str,
    pub sub_grace: &'static str,
    pub sub_expired: &'static str,
    pub sub_none: &'static str,
    pub sub_protection: &'static str,
    pub bot_audit_title: &'static str,
    pub bot_bans_title: &'static str,
    pub bot_no_bans: &'static str,
    /// Header of the periodic summary; `{mins}` is replaced.
    pub digest_title: &'static str,
    pub digest_total: &'static str,
    pub digest_blocked: &'static str,
    pub digest_more: &'static str,
    pub digest_hint: &'static str,
}

pub static EN: Strings = Strings {
    severity_info: "INFO",
    severity_warning: "WARNING",
    severity_critical: "CRITICAL",
    label_server: "Server",
    label_ip: "IP",
    label_time: "Time",
    label_action: "Action",
    label_mode: "Mode",
    label_version: "Version",
    label_suppressed: "Similar alerts suppressed since the last one",
    mode_monitor: "monitor (alerts only)",
    mode_protect: "protect (automatic response)",
    action_alert_only: "alert only, no changes made",
    action_process_killed: "process terminated",
    action_process_suspended: "process frozen (SIGSTOP)",
    label_resume_hint: "If this is a mistake",
    action_quarantined: "file moved to quarantine",
    action_ip_blocked: "IP address blocked",
    action_needs_attention: "manual review required",

    agent_started_title: "Agent started",
    agent_started_body: "StolasEDR is running and watching this server.",
    agent_stopped_title: "Agent stopped",
    agent_stopped_body: "StolasEDR has stopped, so this server is not being monitored. \
                         If you did not stop it, check the server.",
    test_alert_title: "Test alert",
    test_alert_body: "If you can read this, StolasEDR alerts are configured correctly.",

    label_file: "File",
    label_category: "Category",
    label_change: "Change",
    label_added_lines: "Added lines",
    label_user: "User",
    label_uid: "UID",
    label_shell: "Shell",
    label_pid: "PID",
    label_process: "Process",
    label_exe: "Executable",
    label_cmdline: "Command line",
    label_reasons: "Why",
    label_size: "Size",
    label_modified: "Modified",
    label_sha256: "SHA-256",
    label_network: "StolasEDR network",
    network_attacked: "attacked {n} servers",
    label_rules: "Matched rules",
    label_score: "Score",
    label_source_ip: "Source IP",
    label_attempts: "Failed attempts",
    label_window: "Within",
    label_usernames: "Usernames tried",
    label_method: "Method",
    unit_minutes: "min",

    title_persistence: "Persistence",
    change_added: "added",
    change_modified: "modified",
    change_removed: "removed",
    cat_ssh_keys: "SSH authorized keys",
    cat_cron: "cron job",
    cat_systemd: "systemd unit",
    cat_sudoers: "sudo rules",
    cat_preload: "ld.so.preload",
    cat_rc_local: "rc.local",
    cat_shell_profile: "shell startup file",
    cat_pam: "PAM configuration",
    cat_pam_module: "PAM module",
    cat_kernel_modules: "kernel modules",
    cat_init: "init script",
    cat_lib_path: "library search path",
    cat_ssh_config: "SSH server configuration",
    cat_login_scripts: "login message script",
    cat_udev: "udev rule",
    cat_package_hooks: "package manager hook",
    cat_hosts: "/etc/hosts",
    body_persistence: "Attackers use this location to keep access to a server. \
                       If you did not make this change, investigate.",
    title_new_root_user: "New account with root privileges",
    body_new_root_user: "An account with UID 0 has full control of the server. \
                         This is almost never legitimate.",
    title_new_user: "New user account",

    title_miner: "Crypto miner detected",
    title_suspicious_process: "Suspicious process",
    body_process: "Nothing was changed. If this process is legitimate, allowlist it with \
                   `stolasedr allow process <path>`.",
    reason_miner_cmdline: "mining pool arguments in the command line",
    reason_miner_name: "known miner name",
    reason_temp_exe: "runs from a temporary directory",
    reason_kthread_mimic: "user process disguised as a kernel thread",
    reason_daemon_mimic: "system service name, but the binary is outside system directories",
    reason_deleted_exe: "binary was deleted from disk after start",
    reason_pool_connection: "connected to a typical mining pool port",
    reason_reverse_shell: "shell connected to a remote host over TCP (reverse shell)",
    reason_web_server_shell: "shell started by the web server (web shell running commands)",
    reason_malicious_cmdline: "malicious command line (download and run, /dev/tcp, encoded payload)",
    reason_fileless_exe: "runs from memory only, no file on disk (fileless malware)",
    reason_ld_preload: "LD_PRELOAD injects a library from outside the system directories",
    reason_packet_sniffer: "listens to raw network packets from outside the system directories (sniffer backdoor)",

    title_webshell: "Possible web shell",
    title_suspicious_file: "Suspicious file",
    body_file: "Nothing was changed. Review the file, then quarantine it with \
                `stolasedr quarantine add <path>` or allowlist it with \
                `stolasedr allow hash <sha256>`.",

    title_ssh_bruteforce: "SSH brute-force attack",
    body_ssh_bruteforce: "Consider key-only authentication and fail2ban.",
    title_ssh_login: "SSH login",
    title_ssh_login_after_failures: "SSH login after failed attempts",
    body_ssh_login_after_failures: "A login succeeded from an address that was just guessing \
                                    passwords. If this was not you, the server may be compromised.",

    title_ransomware_canary: "Ransomware activity: decoy file was changed",
    title_ransom_note: "Ransom note found",
    title_mass_encryption: "Mass file encryption",
    body_ransomware: "Files on this server are probably being encrypted right now. Disconnect \
                      the server from the network or stop the process writing to disk, then check \
                      your backups.",
    title_canary_removed: "Decoy file removed",
    body_canary_removed: "A StolasEDR decoy file was deleted and has been recreated. This is \
                          expected after deploys that clean directories.",
    label_top_writers: "Top disk writers",
    label_files: "Files",
    label_examples: "Examples",

    title_http_flood: "HTTP flood from one address",
    title_http_scanner: "Vulnerability scan",
    title_http_brute_force: "Password guessing on a website login",
    body_http_brute_force: "Many login form submissions from one address. Use strong passwords and two-factor authentication; for WordPress consider disabling xmlrpc.php.",
    title_service_brute_force: "Password guessing on a service",
    body_service_brute_force: "Repeated failed logins to a network service from one address.",
    title_rootkit: "Rootkit",
    title_update_available: "Agent update available",
    body_update_available: "StolasEDR {version} is available (signed release). Install it with: sudo stolas update",
    title_update_installed: "Agent updated",
    body_update_installed: "StolasEDR was updated from {from} to {to} and is running.",
    title_update_failed: "Agent update failed",
    body_update_rolled_back: "StolasEDR {to} did not start correctly; version {from} was restored automatically. This version will not be installed automatically again.",
    body_update_error: "StolasEDR could not install {version}: {error}. The current version keeps running.",
    body_rootkit_hidden_process: "A running process is hidden from the process list. Only a kernel rootkit does this. Do not trust this server: take a snapshot for investigation and reinstall it.",
    body_rootkit_preload_hidden: "Entries are missing from what programs see but present in what the kernel reports: a library preloaded into every program (usually from /etc/ld.so.preload) hides them. Check /etc/ld.so.preload and the libraries it names.",
    body_rootkit_module: "A kernel module is loaded but hidden from the module list, or has the name of a known rootkit. Do not trust this server: take a snapshot for investigation and reinstall it.",
    body_rootkit_files: "Files are hidden from programs by a library preloaded into them. Check /etc/ld.so.preload.",
    body_rootkit_injected: "A library from outside the system directories is loaded into the StolasEDR agent itself: something injects code into running programs.",
    body_rootkit_artifact: "Files of known malware or rootkits are present.",
    label_module: "Module",
    label_directory: "Directory",
    label_service: "Service",
    title_http_not_found: "Many missing pages requested",
    title_http_errors: "Spike of server errors (5xx)",
    title_http_spike: "Web traffic spike",
    body_http_flood: "Consider rate limiting in the web server (nginx limit_req) or blocking \
                      the address.",
    label_requests_per_min: "Requests per minute",
    label_log: "Log",
    label_baseline: "Usual level",
    label_paths: "Requested paths",

    title_syn_flood: "Possible SYN flood",
    title_packet_flood: "Possible packet flood (DDoS)",
    title_connection_flood: "Unusual number of connections",
    title_network_calm: "Network attack subsided",
    title_new_listener: "New open port",
    body_new_listener: "A program started accepting connections from the network. If you did not expect it, check what it is.",
    title_bind_shell: "Backdoor listening on a port",
    title_malicious_connection: "Connection to a known malicious host",
    body_malicious_connection: "A process on the server talks to an address from a threat list: command server, mining pool or malware host.",
    label_port: "Port",
    label_remote: "Remote address",
    label_list: "Threat list",
    body_ddos: "The agent cannot stop a volumetric attack on the server itself. If it continues, \
                ask your hosting provider about DDoS protection.",
    label_syn_recv: "Half-open connections",
    label_packets: "Packets per second",
    label_connections: "Established connections",
    label_top_sources: "Top sources",

    title_telegram_action: "Action performed",
    title_pin_failures: "Wrong PIN entered in Telegram",
    label_command: "Command",
    label_result: "Result",

    report_title: "Daily report",
    report_period: "last 24 hours",
    report_no_threats: "No threats detected",
    report_threats: "Threats",
    report_critical: "critical",
    report_warnings: "warnings",
    report_ssh: "SSH",
    report_failed_attempts: "failed attempts",
    report_addresses: "addresses",
    report_logins: "logins",
    report_web: "Web",
    report_requests: "requests",
    report_top: "Top",
    report_files: "Files checked",
    report_server: "Server",
    report_cpu: "CPU",
    report_load: "Load",
    report_memory: "Memory",
    report_disk: "Disk",
    report_uptime: "Uptime",
    report_agent: "Agent",
    report_agent_memory: "agent memory",
    report_quarantine: "In quarantine",
    report_detectors_off: "Disabled detectors",
    report_all_detectors_on: "all detectors active",

    bot_help: "<b>StolasEDR commands</b>\n\
               \n\
               /status — agent status\n\
               /server — CPU, memory, disks\n\
               /processes — top processes\n\
               /suspicious — suspicious processes\n\
               /events — recent alerts\n\
               /users — user accounts\n\
               /quarantine — quarantined files\n\
               /report — report for the last 24 hours\n\
               /scan — full file scan now\n\
               /audit — security audit with score\n\
               /bans — blocked addresses\n\
               \n\
               <b>Need confirmation and PIN</b>\n\
               /qadd &lt;path&gt; — move a file to quarantine\n\
               /qrestore &lt;id&gt; — restore a file\n\
               /qdelete &lt;id&gt; — delete a quarantined file\n\
               /allowhash &lt;sha256&gt; — trust a file\n\
               /allowip &lt;ip&gt; — trust an address\n\
               /lock &lt;user&gt; — lock an account and end its sessions\n\
               /unlock &lt;user&gt; — unlock an account\n\
               /deluser &lt;user&gt; — delete an account (home is kept)\n\
               /kill &lt;pid&gt; — terminate a process\n\
               /ban &lt;ip&gt; [minutes] — block an address\n\
               /unban &lt;ip&gt; — unblock an address",
    bot_unknown: "Unknown command. Send /help for the list.",
    bot_usage: "Usage:",
    bot_confirm: "Confirm the action:",
    bot_button_confirm: "Confirm",
    bot_button_cancel: "Cancel",
    bot_enter_pin: "Send the PIN in the next message. It will be deleted from the chat.",
    bot_pin_wrong: "Wrong PIN.",
    bot_pin_locked: "Too many wrong PINs. Dangerous commands are blocked for 15 minutes.",
    bot_cancelled: "Cancelled.",
    bot_expired: "This confirmation has expired. Send the command again.",
    bot_done: "Done:",
    bot_failed: "Failed:",
    bot_dangerous_disabled: "Dangerous commands are disabled. Set a PIN on the server with \
                             <code>sudo stolasedr telegram pin</code>.",
    bot_scan_started: "Full file scan started. Findings will arrive as alerts.",
    bot_no_events: "No alerts since the agent started.",
    bot_no_suspicious: "No suspicious processes.",
    bot_quarantine_empty: "Quarantine is empty.",
    bot_own_account_warning: "Make sure this is not the account you use to log in.",
    bot_status_running: "Agent is running",
    bot_alerts_sent: "alerts sent",
    bot_users_title: "User accounts",
    bot_user_locked: "locked",
    bot_user_can_login: "can log in",
    bot_user_no_login: "no login",
    bot_user_keys: "SSH keys",
    bot_user_processes: "processes",
    bot_processes_title: "Top processes",
    bot_events_title: "Recent alerts",
    bot_quarantine_title: "Quarantine",
    label_ban_duration: "Blocked for",
    label_auto_response_failed: "Automatic response not applied",
    label_origin: "Requested by",
    title_audit_summary: "Security audit",
    title_audit_problem: "Security audit: new problems",
    body_audit_problem: "Something changed in the server configuration. Details and fixes: /audit or `stolasedr audit`.",
    report_security_score: "Security score",
    report_bans: "Blocked addresses",
    subscription: "Subscription",
    sub_active_until: "active until",
    sub_grace: "expired; rule and blocklist updates continue until",
    sub_expired: "expired; rules and the blocklist are not updated since",
    sub_none: "none; rules and the blocklist are not updated",
    sub_protection: "protection keeps working",
    bot_audit_title: "Security audit",
    bot_bans_title: "Blocked addresses",
    bot_no_bans: "No addresses are blocked.",
    digest_title: "Summary for the last {mins} min",
    digest_total: "events",
    digest_blocked: "blocked",
    digest_more: "and {n} more",
    digest_hint: "Change how often:",
};

pub static RU: Strings = Strings {
    severity_info: "ИНФО",
    severity_warning: "ВНИМАНИЕ",
    severity_critical: "КРИТИЧНО",
    label_server: "Сервер",
    label_ip: "IP",
    label_time: "Время",
    label_action: "Действие",
    label_mode: "Режим",
    label_version: "Версия",
    label_suppressed: "Похожих алертов подавлено с прошлого раза",
    mode_monitor: "мониторинг (только уведомления)",
    mode_protect: "защита (автоматические действия)",
    action_alert_only: "только уведомление, изменений не вносилось",
    action_process_killed: "процесс завершён",
    action_process_suspended: "процесс заморожен (SIGSTOP)",
    label_resume_hint: "Если это ошибка",
    action_quarantined: "файл перемещён в карантин",
    action_ip_blocked: "IP-адрес заблокирован",
    action_needs_attention: "требуется ручная проверка",

    agent_started_title: "Агент запущен",
    agent_started_body: "StolasEDR запущен и следит за сервером.",
    agent_stopped_title: "Агент остановлен",
    agent_stopped_body: "StolasEDR остановлен, сервер сейчас не отслеживается. \
                         Если вы его не останавливали, проверьте сервер.",
    test_alert_title: "Тестовое уведомление",
    test_alert_body: "Если вы видите это сообщение, уведомления StolasEDR настроены правильно.",

    label_file: "Файл",
    label_category: "Категория",
    label_change: "Изменение",
    label_added_lines: "Добавленные строки",
    label_user: "Пользователь",
    label_uid: "UID",
    label_shell: "Оболочка",
    label_pid: "PID",
    label_process: "Процесс",
    label_exe: "Исполняемый файл",
    label_cmdline: "Командная строка",
    label_reasons: "Причина",
    label_size: "Размер",
    label_modified: "Изменён",
    label_sha256: "SHA-256",
    label_network: "Сеть StolasEDR",
    network_attacked: "атаковал серверов: {n}",
    label_rules: "Сработавшие правила",
    label_score: "Оценка",
    label_source_ip: "IP источника",
    label_attempts: "Неудачных попыток",
    label_window: "За",
    label_usernames: "Перебираемые логины",
    label_method: "Метод",
    unit_minutes: "мин",

    title_persistence: "Закрепление",
    change_added: "добавлено",
    change_modified: "изменено",
    change_removed: "удалено",
    cat_ssh_keys: "SSH-ключи",
    cat_cron: "задача cron",
    cat_systemd: "юнит systemd",
    cat_sudoers: "правила sudo",
    cat_preload: "ld.so.preload",
    cat_rc_local: "rc.local",
    cat_shell_profile: "файл запуска оболочки",
    cat_pam: "настройки PAM",
    cat_pam_module: "модуль PAM",
    cat_kernel_modules: "модули ядра",
    cat_init: "init-скрипт",
    cat_lib_path: "пути поиска библиотек",
    cat_ssh_config: "настройки SSH-сервера",
    cat_login_scripts: "скрипт приветствия при входе",
    cat_udev: "правило udev",
    cat_package_hooks: "хук пакетного менеджера",
    cat_hosts: "/etc/hosts",
    body_persistence: "Через это место злоумышленники сохраняют доступ к серверу. \
                       Если это изменение делали не вы, проверьте сервер.",
    title_new_root_user: "Новый пользователь с правами root",
    body_new_root_user: "Пользователь с UID 0 полностью управляет сервером. \
                         Легитимно такое почти не бывает.",
    title_new_user: "Новый пользователь",

    title_miner: "Обнаружен криптомайнер",
    title_suspicious_process: "Подозрительный процесс",
    body_process: "Ничего не изменено. Если процесс легитимный, добавьте его в исключения: \
                   `stolasedr allow process <путь>`.",
    reason_miner_cmdline: "аргументы майнинг-пула в командной строке",
    reason_miner_name: "известное имя майнера",
    reason_temp_exe: "запущен из временной директории",
    reason_kthread_mimic: "пользовательский процесс маскируется под поток ядра",
    reason_daemon_mimic: "имя системной службы, но бинарник вне системных директорий",
    reason_deleted_exe: "бинарник удалён с диска после запуска",
    reason_pool_connection: "соединение на типичный порт майнинг-пула",
    reason_reverse_shell: "оболочка подключена к удалённому хосту по TCP (reverse shell)",
    reason_web_server_shell: "оболочку запустил веб-сервер (веб-шелл выполняет команды)",
    reason_malicious_cmdline: "вредоносная команда (скачать и запустить, /dev/tcp, закодированная нагрузка)",
    reason_fileless_exe: "работает только из памяти, файла на диске нет (бесфайловый вредонос)",
    reason_ld_preload: "LD_PRELOAD подгружает библиотеку не из системных каталогов",
    reason_packet_sniffer: "слушает сырые сетевые пакеты, запущен не из системных каталогов (бэкдор-сниффер)",

    title_webshell: "Возможный веб-шелл",
    title_suspicious_file: "Подозрительный файл",
    body_file: "Ничего не изменено. Проверьте файл, затем отправьте его в карантин \
                `stolasedr quarantine add <путь>` или добавьте в исключения \
                `stolasedr allow hash <sha256>`.",

    title_ssh_bruteforce: "Подбор пароля SSH",
    body_ssh_bruteforce: "Рекомендуем вход только по ключам и fail2ban.",
    title_ssh_login: "Вход по SSH",
    title_ssh_login_after_failures: "Вход по SSH после неудачных попыток",
    body_ssh_login_after_failures: "Успешный вход с адреса, который только что подбирал пароли. \
                                    Если это были не вы, сервер может быть взломан.",

    title_ransomware_canary: "Активность шифровальщика: изменён файл-приманка",
    title_ransom_note: "Найдена записка с требованием выкупа",
    title_mass_encryption: "Массовое шифрование файлов",
    body_ransomware: "Скорее всего, файлы на сервере прямо сейчас шифруются. Отключите сервер \
                      от сети или остановите процесс, который пишет на диск, затем проверьте \
                      резервные копии.",
    title_canary_removed: "Удалён файл-приманка",
    body_canary_removed: "Файл-приманка StolasEDR был удалён и создан заново. Так бывает после \
                          деплоя, который очищает директории.",
    label_top_writers: "Больше всех пишут на диск",
    label_files: "Файлов",
    label_examples: "Примеры",

    title_http_flood: "HTTP-флуд с одного адреса",
    title_http_scanner: "Сканирование уязвимостей",
    title_http_brute_force: "Подбор пароля к входу на сайт",
    body_http_brute_force: "Много попыток входа через форму с одного адреса. Используйте сложные пароли и двухфакторную аутентификацию; для WordPress стоит отключить xmlrpc.php.",
    title_service_brute_force: "Подбор пароля к сервису",
    body_service_brute_force: "Повторяющиеся неудачные входы в сетевой сервис с одного адреса.",
    title_rootkit: "Руткит",
    title_update_available: "Доступно обновление агента",
    body_update_available: "Вышла версия StolasEDR {version} (подписанный релиз). Установить: sudo stolas update",
    title_update_installed: "Агент обновлён",
    body_update_installed: "StolasEDR обновлён с {from} до {to} и работает.",
    title_update_failed: "Обновление агента не удалось",
    body_update_rolled_back: "StolasEDR {to} не запустился как надо, версия {from} восстановлена автоматически. Эту версию агент больше не будет ставить сам.",
    body_update_error: "StolasEDR не смог установить {version}: {error}. Текущая версия продолжает работать.",
    body_rootkit_hidden_process: "Работающий процесс скрыт из списка процессов. Так делает только руткит в ядре. Серверу нельзя доверять: снимите образ для расследования и переустановите систему.",
    body_rootkit_preload_hidden: "Программы не видят записи, которые показывает ядро: их прячет библиотека, подгружаемая во все программы (обычно через /etc/ld.so.preload). Проверьте /etc/ld.so.preload и библиотеки в нём.",
    body_rootkit_module: "Модуль ядра загружен, но скрыт из списка модулей, или называется как известный руткит. Серверу нельзя доверять: снимите образ для расследования и переустановите систему.",
    body_rootkit_files: "Файлы скрыты от программ библиотекой, подгружаемой в них. Проверьте /etc/ld.so.preload.",
    body_rootkit_injected: "В сам агент StolasEDR загружена библиотека не из системных каталогов: что-то внедряет код в работающие программы.",
    body_rootkit_artifact: "Найдены файлы известного вредоноса или руткита.",
    label_module: "Модуль",
    label_directory: "Каталог",
    label_service: "Сервис",
    title_http_not_found: "Много запросов несуществующих страниц",
    title_http_errors: "Всплеск ошибок сервера (5xx)",
    title_http_spike: "Всплеск веб-трафика",
    body_http_flood: "Рекомендуем ограничить частоту запросов в веб-сервере (nginx limit_req) \
                      или заблокировать адрес.",
    label_requests_per_min: "Запросов в минуту",
    label_log: "Лог",
    label_baseline: "Обычный уровень",
    label_paths: "Запрошенные пути",

    title_syn_flood: "Возможен SYN-флуд",
    title_packet_flood: "Возможна пакетная атака (DDoS)",
    title_connection_flood: "Необычно много соединений",
    title_network_calm: "Сетевая атака утихла",
    title_new_listener: "Открыт новый порт",
    body_new_listener: "Программа начала принимать соединения из сети. Если вы этого не ждали, проверьте, что это.",
    title_bind_shell: "Бэкдор слушает порт",
    title_malicious_connection: "Соединение с известным вредоносным хостом",
    body_malicious_connection: "Процесс на сервере общается с адресом из списка угроз: управляющий сервер, майнинг-пул или хост с вредоносом.",
    label_port: "Порт",
    label_remote: "Удалённый адрес",
    label_list: "Список угроз",
    body_ddos: "Агент не может остановить объёмную атаку на самом сервере. Если она продолжится, \
                обратитесь к хостинг-провайдеру за защитой от DDoS.",
    label_syn_recv: "Полуоткрытых соединений",
    label_packets: "Пакетов в секунду",
    label_connections: "Установленных соединений",
    label_top_sources: "Основные источники",

    title_telegram_action: "Выполнено действие",
    title_pin_failures: "Неверный PIN в Telegram",
    label_command: "Команда",
    label_result: "Результат",

    report_title: "Ежедневный отчёт",
    report_period: "за последние 24 часа",
    report_no_threats: "Угроз не обнаружено",
    report_threats: "Угрозы",
    report_critical: "критических",
    report_warnings: "предупреждений",
    report_ssh: "SSH",
    report_failed_attempts: "неудачных попыток",
    report_addresses: "адресов",
    report_logins: "входов",
    report_web: "Веб",
    report_requests: "запросов",
    report_top: "Топ",
    report_files: "Проверено файлов",
    report_server: "Сервер",
    report_cpu: "CPU",
    report_load: "Нагрузка",
    report_memory: "Память",
    report_disk: "Диск",
    report_uptime: "Аптайм",
    report_agent: "Агент",
    report_agent_memory: "память агента",
    report_quarantine: "В карантине",
    report_detectors_off: "Отключены детекторы",
    report_all_detectors_on: "все детекторы активны",

    bot_help: "<b>Команды StolasEDR</b>\n\
               \n\
               /status — состояние агента\n\
               /server — CPU, память, диски\n\
               /processes — топ процессов\n\
               /suspicious — подозрительные процессы\n\
               /events — последние уведомления\n\
               /users — пользователи сервера\n\
               /quarantine — файлы в карантине\n\
               /report — отчёт за последние 24 часа\n\
               /scan — полная проверка файлов сейчас\n\
               /audit — аудит безопасности с оценкой\n\
               /bans — заблокированные адреса\n\
               \n\
               <b>С подтверждением и PIN</b>\n\
               /qadd &lt;путь&gt; — отправить файл в карантин\n\
               /qrestore &lt;id&gt; — вернуть файл\n\
               /qdelete &lt;id&gt; — удалить файл из карантина\n\
               /allowhash &lt;sha256&gt; — доверять файлу\n\
               /allowip &lt;ip&gt; — доверять адресу\n\
               /lock &lt;пользователь&gt; — заблокировать и завершить сессии\n\
               /unlock &lt;пользователь&gt; — разблокировать\n\
               /deluser &lt;пользователь&gt; — удалить (домашняя папка сохранится)\n\
               /kill &lt;pid&gt; — завершить процесс\n\
               /ban &lt;ip&gt; [минут] — заблокировать адрес\n\
               /unban &lt;ip&gt; — разблокировать адрес",
    bot_unknown: "Неизвестная команда. Список: /help",
    bot_usage: "Использование:",
    bot_confirm: "Подтвердите действие:",
    bot_button_confirm: "Подтвердить",
    bot_button_cancel: "Отмена",
    bot_enter_pin: "Отправьте PIN следующим сообщением. Оно будет удалено из чата.",
    bot_pin_wrong: "Неверный PIN.",
    bot_pin_locked: "Слишком много неверных PIN. Опасные команды заблокированы на 15 минут.",
    bot_cancelled: "Отменено.",
    bot_expired: "Время подтверждения истекло. Отправьте команду ещё раз.",
    bot_done: "Готово:",
    bot_failed: "Ошибка:",
    bot_dangerous_disabled: "Опасные команды отключены. Задайте PIN на сервере: \
                             <code>sudo stolasedr telegram pin</code>.",
    bot_scan_started: "Полная проверка файлов запущена. Находки придут уведомлениями.",
    bot_no_events: "С момента запуска агента уведомлений не было.",
    bot_no_suspicious: "Подозрительных процессов нет.",
    bot_quarantine_empty: "Карантин пуст.",
    bot_own_account_warning: "Убедитесь, что это не ваш собственный аккаунт для входа.",
    bot_status_running: "Агент работает",
    bot_alerts_sent: "уведомлений отправлено",
    bot_users_title: "Пользователи",
    bot_user_locked: "заблокирован",
    bot_user_can_login: "может войти",
    bot_user_no_login: "вход невозможен",
    bot_user_keys: "SSH-ключей",
    bot_user_processes: "процессов",
    bot_processes_title: "Топ процессов",
    bot_events_title: "Последние уведомления",
    bot_quarantine_title: "Карантин",
    label_ban_duration: "Заблокирован на",
    label_auto_response_failed: "Автоматическое действие не выполнено",
    label_origin: "Кто запросил",
    title_audit_summary: "Аудит безопасности",
    title_audit_problem: "Аудит безопасности: новые проблемы",
    body_audit_problem: "В настройках сервера что-то изменилось. Подробности и как исправить: /audit или `stolasedr audit`.",
    report_security_score: "Оценка безопасности",
    report_bans: "Заблокировано адресов",
    subscription: "Подписка",
    sub_active_until: "активна до",
    sub_grace: "закончилась; правила и блок-лист обновляются до",
    sub_expired: "закончилась; правила и блок-лист не обновляются с",
    sub_none: "нет; правила и блок-лист не обновляются",
    sub_protection: "защита продолжает работать",
    bot_audit_title: "Аудит безопасности",
    bot_bans_title: "Заблокированные адреса",
    bot_no_bans: "Заблокированных адресов нет.",
    digest_title: "Сводка за последние {mins} мин",
    digest_total: "событий",
    digest_blocked: "заблокировано",
    digest_more: "и ещё {n}",
    digest_hint: "Настроить частоту:",
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_language_codes() {
        assert_eq!("en".parse::<Language>().unwrap(), Language::En);
        assert_eq!(" RU ".parse::<Language>().unwrap(), Language::Ru);
        assert_eq!("russian".parse::<Language>().unwrap(), Language::Ru);
        assert!("uk".parse::<Language>().is_err());
    }

    #[test]
    fn code_round_trips() {
        for lang in Language::ALL {
            assert_eq!(lang.code().parse::<Language>().unwrap(), lang);
        }
    }
}
