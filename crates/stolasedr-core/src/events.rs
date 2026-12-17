//! Built-in alerts that do not come from a detector.

use crate::{
    alert::{Alert, AlertKind, Severity},
    config::{Config, Mode},
    i18n::Strings,
    VERSION,
};

pub fn mode_label(mode: Mode, s: &Strings) -> &'static str {
    match mode {
        Mode::Monitor => s.mode_monitor,
        Mode::Protect => s.mode_protect,
    }
}

/// Sent once the agent has started and is ready.
pub fn agent_started(config: &Config) -> Alert {
    let s = config.general.language.strings();
    Alert::new(
        AlertKind::AgentStarted,
        Severity::Info,
        s.agent_started_title,
    )
    .with_body(s.agent_started_body)
    .with_field(s.label_version, VERSION)
    .with_field(s.label_mode, mode_label(config.general.mode, s))
}

/// Sent on shutdown. It is a warning on purpose: an attacker with root access
/// will often stop security tooling first, and the owner should notice.
pub fn agent_stopped(config: &Config) -> Alert {
    let s = config.general.language.strings();
    Alert::new(
        AlertKind::AgentStopped,
        Severity::Warning,
        s.agent_stopped_title,
    )
    .with_body(s.agent_stopped_body)
    .with_field(s.label_version, VERSION)
}

/// Sent on demand to verify Telegram delivery.
pub fn test_alert(config: &Config) -> Alert {
    let s = config.general.language.strings();
    Alert::new(AlertKind::Test, Severity::Info, s.test_alert_title)
        .with_body(s.test_alert_body)
        .with_field(s.label_version, VERSION)
        .with_field(s.label_mode, mode_label(config.general.mode, s))
}
