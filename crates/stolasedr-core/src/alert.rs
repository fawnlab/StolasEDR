//! Alert model and its rendering for Telegram.

use std::fmt::Write as _;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{
    host::HostInfo,
    i18n::{Language, Strings},
};

/// How urgent an alert is. Ordered from least to most severe.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    #[default]
    Info,
    Warning,
    Critical,
}

impl Severity {
    pub fn label(self, s: &Strings) -> &'static str {
        match self {
            Severity::Info => s.severity_info,
            Severity::Warning => s.severity_warning,
            Severity::Critical => s.severity_critical,
        }
    }

    fn icon(self) -> &'static str {
        match self {
            Severity::Info => "ℹ️",
            Severity::Warning => "⚠️",
            Severity::Critical => "🚨",
        }
    }
}

/// What the agent did about the event that triggered an alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    AlertOnly,
    ProcessKilled,
    ProcessSuspended,
    Quarantined,
    IpBlocked,
    NeedsAttention,
}

impl Action {
    pub fn label(self, s: &Strings) -> &'static str {
        match self {
            Action::AlertOnly => s.action_alert_only,
            Action::ProcessKilled => s.action_process_killed,
            Action::ProcessSuspended => s.action_process_suspended,
            Action::Quarantined => s.action_quarantined,
            Action::IpBlocked => s.action_ip_blocked,
            Action::NeedsAttention => s.action_needs_attention,
        }
    }
}

/// Category of the event behind an alert. Grows as detectors are added.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    AgentStarted,
    AgentStopped,
    Test,
    Persistence,
    NewPrivilegedUser,
    NewUser,
    CryptoMiner,
    SuspiciousProcess,
    WebShell,
    SuspiciousFile,
    SshBruteForce,
    SshLogin,
    SshLoginAfterFailures,
    Ransomware,
    CanaryRemoved,
    HttpFlood,
    HttpScanner,
    HttpErrors,
    HttpSpike,
    NetworkFlood,
    NetworkCalm,
    TelegramAction,
    Audit,
    NewListener,
    MaliciousConnection,
    HttpBruteForce,
    ServiceBruteForce,
    Rootkit,
    AgentUpdate,
    /// Summary of the day, kept in the history for the panel.
    DailyReport,
}

impl AlertKind {
    /// Every kind, in declaration order.
    pub const ALL: [AlertKind; 30] = [
        AlertKind::AgentStarted,
        AlertKind::AgentStopped,
        AlertKind::Test,
        AlertKind::Persistence,
        AlertKind::NewPrivilegedUser,
        AlertKind::NewUser,
        AlertKind::CryptoMiner,
        AlertKind::SuspiciousProcess,
        AlertKind::WebShell,
        AlertKind::SuspiciousFile,
        AlertKind::SshBruteForce,
        AlertKind::SshLogin,
        AlertKind::SshLoginAfterFailures,
        AlertKind::Ransomware,
        AlertKind::CanaryRemoved,
        AlertKind::HttpFlood,
        AlertKind::HttpScanner,
        AlertKind::HttpErrors,
        AlertKind::HttpSpike,
        AlertKind::NetworkFlood,
        AlertKind::NetworkCalm,
        AlertKind::TelegramAction,
        AlertKind::Audit,
        AlertKind::NewListener,
        AlertKind::MaliciousConnection,
        AlertKind::HttpBruteForce,
        AlertKind::ServiceBruteForce,
        AlertKind::Rootkit,
        AlertKind::AgentUpdate,
        AlertKind::DailyReport,
    ];

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.as_str() == name)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            AlertKind::AgentStarted => "agent_started",
            AlertKind::AgentStopped => "agent_stopped",
            AlertKind::Test => "test",
            AlertKind::Persistence => "persistence",
            AlertKind::NewPrivilegedUser => "new_privileged_user",
            AlertKind::NewUser => "new_user",
            AlertKind::CryptoMiner => "crypto_miner",
            AlertKind::SuspiciousProcess => "suspicious_process",
            AlertKind::WebShell => "web_shell",
            AlertKind::SuspiciousFile => "suspicious_file",
            AlertKind::SshBruteForce => "ssh_brute_force",
            AlertKind::SshLogin => "ssh_login",
            AlertKind::SshLoginAfterFailures => "ssh_login_after_failures",
            AlertKind::Ransomware => "ransomware",
            AlertKind::CanaryRemoved => "canary_removed",
            AlertKind::HttpFlood => "http_flood",
            AlertKind::HttpScanner => "http_scanner",
            AlertKind::HttpErrors => "http_errors",
            AlertKind::HttpSpike => "http_spike",
            AlertKind::NetworkFlood => "network_flood",
            AlertKind::NetworkCalm => "network_calm",
            AlertKind::TelegramAction => "telegram_action",
            AlertKind::Audit => "audit",
            AlertKind::NewListener => "new_listener",
            AlertKind::MaliciousConnection => "malicious_connection",
            AlertKind::HttpBruteForce => "http_brute_force",
            AlertKind::ServiceBruteForce => "service_brute_force",
            AlertKind::Rootkit => "rootkit",
            AlertKind::AgentUpdate => "agent_update",
            AlertKind::DailyReport => "daily_report",
        }
    }
}

/// A single security event worth telling a human about.
///
/// Text in `title`, `body` and field labels is expected to be already
/// localised by whoever builds the alert; rendering only localises the
/// surrounding frame (severity, server, time, action).
#[derive(Debug, Clone)]
pub struct Alert {
    pub kind: AlertKind,
    pub severity: Severity,
    pub title: String,
    pub body: Option<String>,
    pub fields: Vec<(String, String)>,
    pub action: Option<Action>,
    /// Alerts sharing a key are de-duplicated. `None` means "always deliver".
    pub dedup_key: Option<String>,
    pub timestamp: DateTime<Utc>,
}

impl Alert {
    pub fn new(kind: AlertKind, severity: Severity, title: impl Into<String>) -> Self {
        Self {
            kind,
            severity,
            title: title.into(),
            body: None,
            fields: Vec::new(),
            action: None,
            dedup_key: None,
            timestamp: Utc::now(),
        }
    }

    pub fn with_body(mut self, body: impl Into<String>) -> Self {
        self.body = Some(body.into());
        self
    }

    pub fn with_field(mut self, label: impl Into<String>, value: impl Into<String>) -> Self {
        self.fields.push((label.into(), value.into()));
        self
    }

    pub fn with_action(mut self, action: Action) -> Self {
        self.action = Some(action);
        self
    }

    pub fn with_dedup_key(mut self, key: impl Into<String>) -> Self {
        self.dedup_key = Some(key.into());
        self
    }
}

/// Environment an alert is rendered in.
#[derive(Debug, Clone, Copy)]
pub struct RenderContext<'a> {
    pub host: &'a HostInfo,
    pub language: Language,
    /// Number of identical alerts suppressed since the previous delivery.
    pub suppressed: u32,
}

/// Hard limit of the Telegram Bot API for a single message.
pub const TELEGRAM_MAX_CHARS: usize = 4096;

/// Size limits for one rendering pass. The compact pass is used when the
/// regular one would not fit into a single Telegram message.
#[derive(Clone, Copy)]
struct Limits {
    body_chars: usize,
    value_chars: usize,
    fields: usize,
}

const REGULAR: Limits = Limits {
    body_chars: 1000,
    value_chars: 300,
    fields: 15,
};

const COMPACT: Limits = Limits {
    body_chars: 200,
    value_chars: 80,
    fields: 8,
};

/// Renders an alert as a Telegram message using the HTML parse mode.
///
/// All dynamic text is HTML-escaped. Field values come from untrusted sources
/// (file names, process arguments, attacker IPs) and must never be able to
/// inject markup.
pub fn render_telegram_html(alert: &Alert, ctx: &RenderContext<'_>) -> String {
    let text = render_with(alert, ctx, REGULAR);
    if text.chars().count() <= TELEGRAM_MAX_CHARS {
        return text;
    }
    let text = render_with(alert, ctx, COMPACT);
    if text.chars().count() <= TELEGRAM_MAX_CHARS {
        return text;
    }
    // Only reachable with absurdly long titles or labels. Fall back to plain
    // escaped text so that truncation can never cut an HTML tag in half.
    let plain = escape_html(&truncate_chars(&alert.title, 200));
    format!(
        "{} <b>{}</b> · <b>{}</b>",
        alert.severity.icon(),
        alert.severity.label(ctx.language.strings()),
        plain
    )
}

fn render_with(alert: &Alert, ctx: &RenderContext<'_>, limits: Limits) -> String {
    let s = ctx.language.strings();
    let mut out = String::with_capacity(512);

    let _ = writeln!(
        out,
        "{} <b>{}</b> · <b>{}</b>",
        alert.severity.icon(),
        escape_html(alert.severity.label(s)),
        escape_html(&alert.title)
    );

    if let Some(body) = alert.body.as_deref().filter(|b| !b.trim().is_empty()) {
        let _ = writeln!(
            out,
            "\n{}",
            escape_html(&truncate_chars(body, limits.body_chars))
        );
    }

    out.push('\n');
    push_field(&mut out, s.label_server, &ctx.host.display(), limits);
    if let Some(ip) = ctx.host.primary_ip {
        push_field(&mut out, s.label_ip, &ip.to_string(), limits);
    }

    for (label, value) in alert.fields.iter().take(limits.fields) {
        push_field(&mut out, label, value, limits);
    }
    if alert.fields.len() > limits.fields {
        let _ = writeln!(out, "<i>… +{}</i>", alert.fields.len() - limits.fields);
    }

    if let Some(action) = alert.action {
        let _ = writeln!(
            out,
            "<b>{}:</b> {}",
            escape_html(s.label_action),
            escape_html(action.label(s))
        );
    }

    if ctx.suppressed > 0 {
        let _ = writeln!(
            out,
            "<i>{}: {}</i>",
            escape_html(s.label_suppressed),
            ctx.suppressed
        );
    }

    let _ = write!(
        out,
        "<b>{}:</b> {}",
        escape_html(s.label_time),
        alert.timestamp.format("%Y-%m-%d %H:%M:%S UTC")
    );

    out
}

fn push_field(out: &mut String, label: &str, value: &str, limits: Limits) {
    let _ = writeln!(
        out,
        "<b>{}:</b> <code>{}</code>",
        escape_html(&truncate_chars(label, 64)),
        escape_html(&truncate_chars(value, limits.value_chars))
    );
}

/// Escapes the three characters that are significant in Telegram HTML.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Truncates `input` to at most `max` characters, appending an ellipsis when
/// something was cut. Works on `char` boundaries, so it is UTF-8 safe.
pub fn truncate_chars(input: &str, max: usize) -> String {
    if input.chars().count() <= max {
        return input.to_string();
    }
    let mut out: String = input.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn host() -> HostInfo {
        HostInfo {
            hostname: "web-01".into(),
            primary_ip: Some(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))),
            panel_name: None,
        }
    }

    #[test]
    fn escapes_untrusted_values() {
        let alert = Alert::new(AlertKind::Test, Severity::Critical, "<script>")
            .with_field("Path", "/var/www/a&b<c>.php");
        let host = host();
        let text = render_telegram_html(
            &alert,
            &RenderContext {
                host: &host,
                language: Language::En,
                suppressed: 0,
            },
        );
        assert!(text.contains("&lt;script&gt;"));
        assert!(text.contains("/var/www/a&amp;b&lt;c&gt;.php"));
        assert!(!text.contains("<script>"));
    }

    #[test]
    fn includes_frame_and_localisation() {
        let alert =
            Alert::new(AlertKind::Test, Severity::Warning, "Тест").with_action(Action::AlertOnly);
        let host = host();
        let text = render_telegram_html(
            &alert,
            &RenderContext {
                host: &host,
                language: Language::Ru,
                suppressed: 3,
            },
        );
        assert!(text.contains("ВНИМАНИЕ"));
        assert!(text.contains("web-01"));
        assert!(text.contains("203.0.113.7"));
        assert!(text.contains("только уведомление"));
        assert!(text.contains(": 3</i>"));
    }

    #[test]
    fn stays_within_telegram_limit() {
        let mut alert =
            Alert::new(AlertKind::Test, Severity::Info, "big").with_body("x".repeat(10_000));
        for i in 0..50 {
            alert = alert.with_field(format!("f{i}"), "<".repeat(1_000));
        }
        let host = host();
        let text = render_telegram_html(
            &alert,
            &RenderContext {
                host: &host,
                language: Language::En,
                suppressed: 0,
            },
        );
        assert!(text.chars().count() <= TELEGRAM_MAX_CHARS);
    }

    #[test]
    fn truncation_is_utf8_safe() {
        assert_eq!(truncate_chars("привет", 4), "при…");
        assert_eq!(truncate_chars("ok", 4), "ok");
    }
}

#[cfg(test)]
mod kind_tests {
    use super::AlertKind;

    #[test]
    fn all_kinds_parse_back() {
        let mut names: Vec<_> = AlertKind::ALL.iter().map(|k| k.as_str()).collect();
        for k in AlertKind::ALL {
            assert_eq!(AlertKind::parse(k.as_str()), Some(k));
        }
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), AlertKind::ALL.len());
    }
}
