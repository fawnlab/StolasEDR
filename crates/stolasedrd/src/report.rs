//! Daily activity report.
//!
//! Sent once a day at the configured local hour. It shows that protection is
//! working even on quiet days: blocked noise (SSH guessing, scanners),
//! threats found, server health and the agent's own footprint.

use std::{fmt::Write as _, sync::Arc, time::Duration};

use chrono::{Local, NaiveDate, Timelike, Utc};
use stolasedr_core::{
    alert::{escape_html, Action, Alert, AlertKind, Severity},
    api::ActivityReport,
    config::Config,
    host::HostInfo,
    i18n::Strings,
    ipc::{DetectorStatus, SubscriptionInfo},
    quarantine::Quarantine,
    sysinfo::{self, format_bytes, format_duration, Snapshot},
    VERSION,
};
use tracing::{info, warn};

use crate::{
    daemon::Daemon,
    stats::{top, Period},
};

const CHECK_EVERY: Duration = Duration::from_secs(60);
const TOP_IPS: usize = 5;
const TOP_THREATS: usize = 5;

pub async fn run(daemon: Arc<Daemon>) {
    let mut last_sent: Option<NaiveDate> = None;
    let mut minutes: u64 = 0;
    loop {
        tokio::time::sleep(CHECK_EVERY).await;
        minutes += 1;
        housekeeping(&daemon, minutes).await;
        let config = daemon.config();
        let telegram = daemon.notifier().telegram_enabled();
        let in_cloud = config.cloud.url.is_some() && config.account.server_id.is_some();
        if !config.report.enabled || !(telegram || in_cloud) {
            continue;
        }
        let now = Local::now();
        let today = now.date_naive();
        if now.hour() != u32::from(config.report.hour) || last_sent == Some(today) {
            continue;
        }
        last_sent = Some(today);
        let report = activity(&daemon, true, true).await;
        // In the history, so the panel has it without Telegram.
        daemon
            .notifier()
            .record(&report_event(&report, &config, daemon.subscription()));
        if telegram {
            match daemon.notifier().send_text(&report.html).await {
                Ok(()) => info!("daily report sent"),
                Err(e) => warn!("failed to send the daily report: {e}"),
            }
        }
    }
}

/// The daily report as an informational event with its key numbers.
fn report_event(
    r: &ActivityReport,
    config: &Config,
    subscription: Option<SubscriptionInfo>,
) -> Alert {
    let s = config.general.language.strings();
    let ranked = |list: &[(String, u64)]| {
        list.iter()
            .map(|(name, n)| format!("{name} ({n})"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut alert = Alert::new(AlertKind::DailyReport, Severity::Info, s.report_title)
        .with_field(
            s.report_threats,
            format!(
                "{} {}, {} {}",
                r.critical, s.report_critical, r.warnings, s.report_warnings
            ),
        )
        .with_field(
            s.report_ssh,
            format!(
                "{} {}, {} {}",
                r.ssh_failures, s.report_failed_attempts, r.ssh_logins, s.report_logins
            ),
        )
        .with_field(s.report_files, r.files_scanned.to_string())
        .with_field(s.report_bans, r.bans.to_string())
        .with_field(s.report_quarantine, r.quarantined.to_string())
        .with_action(Action::AlertOnly);
    if !r.threats.is_empty() {
        alert = alert.with_field(s.label_rules, ranked(&r.threats));
    }
    if !r.ssh_top_ips.is_empty() {
        alert = alert.with_field(s.label_top_sources, ranked(&r.ssh_top_ips));
    }
    if let Some(score) = r.security_score {
        alert = alert.with_field(s.report_security_score, format!("{score}/100"));
    }
    if let Some(sub) = subscription {
        alert = alert.with_field(s.subscription, sub.describe(s));
    }
    alert
}

/// Once a minute: protect-mode health. Once an hour: prune old history.
async fn housekeeping(daemon: &Arc<Daemon>, minutes: u64) {
    let config = daemon.config();
    let worker = Arc::clone(daemon);
    let bans = tokio::task::spawn_blocking(move || worker.active_bans().len())
        .await
        .unwrap_or(0);
    let detail = if !daemon.firewall_available() {
        "nftables unavailable: bans disabled".to_owned()
    } else if config.protect_active() {
        format!("active, {bans} addresses blocked")
    } else {
        format!("monitor mode (automatic response off), {bans} manual bans")
    };
    daemon.report_health("protect", config.protect_active(), detail);

    if minutes % 60 == 0 {
        let worker = Arc::clone(daemon);
        let pruned = tokio::task::spawn_blocking(move || worker.store().map(|s| s.prune()))
            .await
            .ok()
            .flatten();
        match pruned {
            Some(Ok(n)) if n > 0 => info!(rows = n, "old events pruned"),
            Some(Err(e)) => warn!("pruning event history failed: {e:#}"),
            _ => {}
        }
    }
}

/// Builds the report text. `reset` starts a new statistics period (scheduled
/// reports); on-demand reports leave the counters untouched.
pub async fn build(daemon: &Arc<Daemon>, reset: bool, daily: bool) -> String {
    activity(daemon, reset, daily).await.html
}

/// Builds the structured activity report together with its Telegram text.
pub async fn activity(daemon: &Arc<Daemon>, reset: bool, daily: bool) -> ActivityReport {
    let period = if reset {
        daemon.stats().take()
    } else {
        daemon.stats().snapshot()
    };
    let snapshot = tokio::task::spawn_blocking(|| sysinfo::snapshot(Duration::from_millis(500)))
        .await
        .ok();
    let quarantined = tokio::task::spawn_blocking(|| {
        Quarantine::open_default()
            .list()
            .map(|l| l.len())
            .unwrap_or(0)
    })
    .await
    .unwrap_or(0);
    let bans = {
        let daemon = Arc::clone(daemon);
        tokio::task::spawn_blocking(move || daemon.active_bans().len())
            .await
            .unwrap_or(0)
    };
    let audit = daemon.last_audit().map(|a| (a.score, a.grade));
    let strings = daemon.config().general.language.strings();
    let subscription = daemon.subscription();
    let html = render(&Inputs {
        period: &period,
        snapshot: snapshot.as_ref(),
        quarantined,
        bans,
        audit: audit.clone(),
        detectors: &daemon.detector_health(),
        agent_rss_kb: sysinfo::own_rss_kb(),
        host: &daemon.host(),
        daily,
        subscription: subscription.as_ref(),
        s: strings,
    });
    let threats = {
        let mut t: Vec<(String, u64)> = period
            .threats
            .iter()
            .map(|(k, v)| (k.clone(), *v))
            .collect();
        t.sort_by_key(|entry| std::cmp::Reverse(entry.1));
        t
    };
    let as_strings = |v: Vec<(std::net::IpAddr, u64)>| -> Vec<(String, u64)> {
        v.into_iter().map(|(ip, n)| (ip.to_string(), n)).collect()
    };
    ActivityReport {
        period_start: period.started,
        critical: period.critical,
        warnings: period.warnings,
        info: period.info,
        threats,
        ssh_failures: period.ssh_failures,
        ssh_failure_sources: period.ssh_failure_ips.len(),
        ssh_top_ips: as_strings(top(&period.ssh_failure_ips, TOP_IPS)),
        ssh_logins: period.ssh_logins,
        http_requests: period.http_requests,
        http_top_ips: as_strings(top(&period.http_ips, TOP_IPS)),
        files_scanned: period.files_scanned,
        quarantined,
        bans,
        security_score: audit.map(|(score, _)| score),
        html,
    }
}

pub struct Inputs<'a> {
    pub period: &'a Period,
    pub snapshot: Option<&'a Snapshot>,
    pub quarantined: usize,
    pub bans: usize,
    /// Score and grade of the latest security audit.
    pub audit: Option<(u8, String)>,
    pub detectors: &'a [DetectorStatus],
    pub agent_rss_kb: u64,
    pub host: &'a HostInfo,
    pub daily: bool,
    /// Shown only when it needs attention (grace, expired, none).
    pub subscription: Option<&'a SubscriptionInfo>,
    pub s: &'a Strings,
}

fn ip_list(entries: &[(std::net::IpAddr, u64)]) -> String {
    entries
        .iter()
        .map(|(ip, n)| format!("<code>{ip}</code> ({n})"))
        .collect::<Vec<_>>()
        .join(", ")
}

pub fn render(i: &Inputs<'_>) -> String {
    let s = i.s;
    let p = i.period;
    let mut out = String::with_capacity(1024);

    let _ = writeln!(
        out,
        "📊 <b>{}</b> · <b>{}</b>",
        escape_html(s.report_title),
        escape_html(&i.host.display())
    );
    if i.daily {
        let _ = writeln!(out, "<i>{}</i>", escape_html(s.report_period));
    } else {
        let _ = writeln!(
            out,
            "<i>{} — {}</i>",
            p.started.format("%Y-%m-%d %H:%M"),
            Utc::now().format("%H:%M UTC")
        );
    }
    out.push('\n');

    // Threats.
    if p.critical == 0 && p.warnings == 0 {
        let _ = writeln!(
            out,
            "🛡 <b>{}</b>: ✅ {}",
            s.report_threats, s.report_no_threats
        );
    } else {
        let _ = writeln!(
            out,
            "🛡 <b>{}</b>: 🚨 {} {}, ⚠️ {} {}",
            s.report_threats, p.critical, s.report_critical, p.warnings, s.report_warnings
        );
        let mut threats: Vec<(&String, &u64)> = p.threats.iter().collect();
        threats.sort_by(|a, b| b.1.cmp(a.1));
        for (title, count) in threats.into_iter().take(TOP_THREATS) {
            let _ = writeln!(out, "  • {} ×{count}", escape_html(title));
        }
    }

    // SSH.
    let _ = writeln!(
        out,
        "🔐 <b>{}</b>: {} {} ({} {}), {} {}",
        s.report_ssh,
        p.ssh_failures,
        s.report_failed_attempts,
        p.ssh_failure_ips.len(),
        s.report_addresses,
        p.ssh_logins,
        s.report_logins
    );
    let ssh_top = top(&p.ssh_failure_ips, TOP_IPS);
    if !ssh_top.is_empty() {
        let _ = writeln!(out, "  {}: {}", s.report_top, ip_list(&ssh_top));
    }

    // Web.
    if p.http_requests > 0 {
        let _ = writeln!(
            out,
            "🌐 <b>{}</b>: {} {}",
            s.report_web, p.http_requests, s.report_requests
        );
        let web_top = top(&p.http_ips, TOP_IPS);
        if !web_top.is_empty() {
            let _ = writeln!(out, "  {}: {}", s.report_top, ip_list(&web_top));
        }
    }

    let _ = writeln!(out, "📁 <b>{}</b>: {}", s.report_files, p.files_scanned);
    if i.quarantined > 0 {
        let _ = writeln!(out, "📦 <b>{}</b>: {}", s.report_quarantine, i.quarantined);
    }
    if i.bans > 0 {
        let _ = writeln!(out, "⛔ <b>{}</b>: {}", s.report_bans, i.bans);
    }
    if let Some((score, grade)) = &i.audit {
        let icon = match *score {
            90..=100 => "🟢",
            60..=89 => "🟡",
            _ => "🔴",
        };
        let _ = writeln!(
            out,
            "{icon} <b>{}</b>: {score}/100 ({grade})",
            s.report_security_score
        );
    }

    if let Some(sub) = i.subscription.filter(|s| s.needs_attention()) {
        let _ = writeln!(
            out,
            "⚠️ <b>{}</b>: {}",
            s.subscription,
            escape_html(&sub.describe(s))
        );
    }

    // Server.
    if let Some(snap) = i.snapshot {
        out.push('\n');
        let _ = writeln!(out, "🖥 <b>{}</b>", s.report_server);
        let _ = writeln!(
            out,
            "  {} {:.0}% · {} {:.2} {:.2} {:.2}",
            s.report_cpu, snap.cpu_percent, s.report_load, snap.load.0, snap.load.1, snap.load.2
        );
        let _ = writeln!(
            out,
            "  {} {} / {} ({:.0}%)",
            s.report_memory,
            format_bytes(snap.memory.used_kb() * 1024),
            format_bytes(snap.memory.total_kb * 1024),
            snap.memory.used_fraction() * 100.0
        );
        for disk in &snap.disks {
            let pct = disk.used_fraction() * 100.0;
            let mark = if pct >= 90.0 {
                " 🔴"
            } else if pct >= 80.0 {
                " 🟡"
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "  {} <code>{}</code> {:.0}% ({} / {}){mark}",
                s.report_disk,
                escape_html(&disk.mount),
                pct,
                format_bytes(disk.used()),
                format_bytes(disk.total)
            );
        }
        let _ = writeln!(
            out,
            "  {} {}",
            s.report_uptime,
            format_duration(snap.uptime_secs)
        );
    }

    // Agent.
    out.push('\n');
    let disabled: Vec<&str> = i
        .detectors
        .iter()
        .filter(|d| !d.enabled)
        .map(|d| d.name.as_str())
        .collect();
    let detectors = if disabled.is_empty() {
        s.report_all_detectors_on.to_owned()
    } else {
        format!("{}: {}", s.report_detectors_off, disabled.join(", "))
    };
    let _ = write!(
        out,
        "🧩 <b>{}</b>: v{VERSION} · {} {} · {}",
        s.report_agent,
        s.report_agent_memory,
        format_bytes(i.agent_rss_kb * 1024),
        escape_html(&detectors)
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stats::Stats;
    use stolasedr_core::{
        alert::{Alert, AlertKind, Severity},
        i18n::{EN, RU},
    };

    fn host() -> HostInfo {
        HostInfo {
            hostname: "web-01".into(),
            primary_ip: None,
            panel_name: None,
        }
    }

    #[test]
    fn quiet_day_report() {
        let period = Stats::new().snapshot();
        let host = host();
        let text = render(&Inputs {
            period: &period,
            snapshot: None,
            quarantined: 0,
            bans: 0,
            audit: None,
            detectors: &[],
            agent_rss_kb: 20_480,
            host: &host,
            daily: true,
            subscription: None,
            s: &EN,
        });
        assert!(text.contains("No threats detected"));
        assert!(text.contains("web-01"));
        assert!(text.contains("20.0 MB"));
    }

    #[test]
    fn busy_day_report_in_russian() {
        let stats = Stats::new();
        for _ in 0..3 {
            stats.ssh_failure("203.0.113.9".parse().unwrap());
        }
        stats.record_alert(&Alert::new(
            AlertKind::WebShell,
            Severity::Critical,
            "<b>shell</b>",
        ));
        let period = stats.take();
        let host = host();
        let text = render(&Inputs {
            period: &period,
            snapshot: None,
            quarantined: 2,
            bans: 3,
            audit: Some((72, "C".into())),
            detectors: &[DetectorStatus {
                name: "http".into(),
                enabled: false,
                last_run: None,
                detail: String::new(),
            }],
            agent_rss_kb: 1024,
            host: &host,
            daily: true,
            subscription: None,
            s: &RU,
        });
        assert!(text.contains("1 критических"));
        assert!(text.contains("&lt;b&gt;shell"));
        assert!(text.contains("203.0.113.9"));
        assert!(text.contains("Отключены детекторы: http"));
        assert!(text.contains("В карантине"));
        assert!(text.contains("72/100 (C)"));
        assert!(
            text.contains("Заблокировано адресов: 3")
                || text.contains("Заблокировано адресов</b>: 3")
        );
    }
}
