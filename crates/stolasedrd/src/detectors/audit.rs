//! Periodic security audit.
//!
//! Runs a few minutes after start and then every `audit.interval_hours`.
//! The first run reports the score; later runs alert only about checks that
//! started failing since the previous run, so a configuration change that
//! weakens the server (a new open database, root login re-enabled, a
//! replaced system binary) is noticed without repeating known issues.

use std::{collections::HashSet, sync::Arc, time::Duration};

use stolasedr_core::{
    alert::{truncate_chars, Action, Alert, AlertKind, Severity},
    audit::{AuditReport, Status, Weight},
    i18n::Strings,
};

use crate::{api::run_audit, daemon::Daemon};

const NAME: &str = "audit";
const FIRST_RUN_DELAY: Duration = Duration::from_secs(180);
const MAX_LISTED: usize = 6;

pub async fn run(daemon: Arc<Daemon>) {
    daemon.report_health(NAME, true, "first audit in 3 minutes");
    tokio::time::sleep(FIRST_RUN_DELAY).await;
    let mut previous: Option<HashSet<String>> = None;

    loop {
        let config = daemon.config();
        if config.audit.enabled {
            let report = run_audit(&daemon).await;
            let failing: HashSet<String> = report.failing().map(|c| c.id.clone()).collect();
            let s = config.general.language.strings();
            match &previous {
                None => daemon.alert(&summary_alert(&report, s)).await,
                Some(before) if config.audit.alert_on_new_problems => {
                    let new: Vec<_> = report
                        .failing()
                        .filter(|c| !before.contains(&c.id))
                        .collect();
                    if !new.is_empty() {
                        daemon.alert(&new_problems_alert(&report, &new, s)).await;
                    }
                }
                Some(_) => {}
            }
            previous = Some(failing);
            daemon.report_health(
                NAME,
                true,
                format!("score {}/100 ({})", report.score, report.grade),
            );
        } else {
            daemon.report_health(NAME, false, "disabled");
        }
        tokio::time::sleep(Duration::from_secs(
            config.audit.interval_hours.max(1) * 3600,
        ))
        .await;
    }
}

fn problem_line(check: &stolasedr_core::audit::Check) -> String {
    let icon = if check.status == Status::Fail {
        "✖"
    } else {
        "!"
    };
    truncate_chars(&format!("{icon} {}: {}", check.title, check.detail), 160)
}

fn summary_alert(report: &AuditReport, s: &Strings) -> Alert {
    let problems: Vec<String> = report
        .failing()
        .take(MAX_LISTED)
        .map(problem_line)
        .collect();
    let severity = if report.score < 60 {
        Severity::Warning
    } else {
        Severity::Info
    };
    let mut alert = Alert::new(AlertKind::Audit, severity, s.title_audit_summary).with_field(
        s.report_security_score,
        format!("{}/100 ({})", report.score, report.grade),
    );
    if !problems.is_empty() {
        alert = alert.with_field(s.label_reasons, problems.join("\n"));
    }
    alert.with_action(Action::AlertOnly)
}

fn new_problems_alert(
    report: &AuditReport,
    new: &[&stolasedr_core::audit::Check],
    s: &Strings,
) -> Alert {
    let critical = new
        .iter()
        .any(|c| c.status == Status::Fail && c.weight == Weight::Critical);
    let severity = if critical {
        Severity::Critical
    } else {
        Severity::Warning
    };
    let lines: Vec<String> = new
        .iter()
        .take(MAX_LISTED)
        .map(|c| problem_line(c))
        .collect();
    Alert::new(AlertKind::Audit, severity, s.title_audit_problem)
        .with_body(s.body_audit_problem)
        .with_field(
            s.report_security_score,
            format!("{}/100 ({})", report.score, report.grade),
        )
        .with_field(s.label_reasons, lines.join("\n"))
        .with_action(Action::AlertOnly)
        .with_dedup_key(format!(
            "audit:{}",
            new.iter()
                .map(|c| c.id.as_str())
                .collect::<Vec<_>>()
                .join(",")
        ))
}
