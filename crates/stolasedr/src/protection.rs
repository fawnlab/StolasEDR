//! `stolasedr audit`, `bans`, `ban`, `unban` — through the agent API.

use anyhow::{bail, Result};
use console::style;
use stolasedr_core::{
    api::{ApiRequest, ApiResponse},
    audit::{self, AuditReport, Status},
    config::Config,
    ipc::{self, IpcError, Request, Response},
    paths,
};

use crate::{commands::require_root, text::t, ui};

/// Calls the agent API over the control socket.
pub async fn call(request: ApiRequest) -> Result<ApiResponse, IpcError> {
    match ipc::request(&paths::socket_path(), &Request::Api { request }).await? {
        Response::Api { response } => Ok(response),
        Response::Error { message } => Ok(ApiResponse::Error { message }),
        other => Err(IpcError::Protocol(format!(
            "unexpected response: {other:?}"
        ))),
    }
}

pub async fn audit() -> Result<()> {
    let report = match call(ApiRequest::Audit).await {
        Ok(ApiResponse::Audit(report)) => report,
        Ok(ApiResponse::Error { message }) => bail!("{message}"),
        Ok(other) => bail!("{}: {other:?}", t().unexpected_response),
        Err(IpcError::NotRunning { .. }) => {
            ui::hint(t().audit_local);
            let config = Config::load(&paths::config_path()).unwrap_or_default();
            let inputs = audit::Inputs {
                ssh_failures: 0,
                protect_mode: config.protect_active(),
                alerts_configured: config.telegram.enabled,
            };
            let language = config.general.language;
            tokio::task::spawn_blocking(move || audit::run(language, &inputs)).await?
        }
        Err(e) => return Err(e.into()),
    };
    print_audit(&report);
    Ok(())
}

fn print_audit(report: &AuditReport) {
    let tx = t();
    let score = format!("{}/100 ({})", report.score, report.grade);
    let score = match report.score {
        90..=100 => style(score).green().bold(),
        60..=89 => style(score).yellow().bold(),
        _ => style(score).red().bold(),
    };
    ui::heading(&format!("{} · {score}", tx.audit_title));
    println!();

    let mut checks: Vec<_> = report.checks.iter().collect();
    // Problems first, the most serious on top.
    checks.sort_by_key(|c| {
        let rank = match c.status {
            Status::Fail => 0,
            Status::Warn => 1,
            Status::Info => 2,
            Status::Pass => 3,
        };
        (rank, std::cmp::Reverse(c.weight))
    });
    for check in &checks {
        let mark = match check.status {
            Status::Pass => style("✔").green(),
            Status::Warn => style("!").yellow().bold(),
            Status::Fail => style("✘").red().bold(),
            Status::Info => style("•").dim(),
        };
        println!(
            "  {mark} {}  {}",
            style(&check.title).bold(),
            style(&check.detail).dim()
        );
    }

    let problems: Vec<_> = checks
        .iter()
        .filter(|c| matches!(c.status, Status::Fail | Status::Warn))
        .collect();
    if !problems.is_empty() {
        ui::heading(tx.audit_how_to_fix);
        for check in problems {
            println!("  {} {}", style("→").cyan(), style(&check.title).bold());
            println!("    {}", check.recommendation);
        }
    }
    let passed = report
        .checks
        .iter()
        .filter(|c| c.status == Status::Pass)
        .count();
    println!();
    ui::hint(&format!(
        "{passed}/{} {}",
        report.checks.len(),
        tx.audit_passed
    ));
}

pub async fn bans() -> Result<()> {
    let tx = t();
    match call(ApiRequest::Bans).await? {
        ApiResponse::Bans(bans) if bans.is_empty() => {
            ui::info(tx.no_bans);
            Ok(())
        }
        ApiResponse::Bans(bans) => {
            let rows: Vec<Vec<String>> = bans
                .iter()
                .map(|b| {
                    vec![
                        b.ip.clone(),
                        b.source.clone(),
                        b.expires_at.format("%Y-%m-%d %H:%M").to_string(),
                        b.reason.clone(),
                    ]
                })
                .collect();
            ui::table(
                &[tx.col_ip, tx.col_source, tx.col_until, tx.col_reason],
                &rows,
            );
            Ok(())
        }
        ApiResponse::Error { message } => bail!("{message}"),
        other => bail!("{}: {other:?}", tx.unexpected_response),
    }
}

async fn action(request: ApiRequest) -> Result<()> {
    require_root()?;
    match call(request).await? {
        ApiResponse::Done { message } => {
            ui::success(&message);
            Ok(())
        }
        ApiResponse::Error { message } => bail!("{message}"),
        other => bail!("{}: {other:?}", t().unexpected_response),
    }
}

/// `stolas update [--check]`: shows the installed and the latest signed
/// version, and installs the latest unless `check_only`.
pub async fn update(check_only: bool) -> Result<()> {
    let tx = t();
    let info = match call(ApiRequest::UpdateCheck).await? {
        ApiResponse::Update(info) => info,
        ApiResponse::Error { message } => bail!("{message}"),
        other => bail!("{}: {other:?}", tx.unexpected_response),
    };
    println!("{}: {}", tx.update_installed, info.current);
    match (&info.latest, &info.error) {
        (Some(latest), _) => println!("{}: {latest}", tx.update_latest),
        (None, Some(error)) => bail!("{}: {error}", tx.update_check_failed),
        (None, None) => bail!("{}", tx.update_check_failed),
    }
    if !info.available {
        ui::success(tx.update_up_to_date);
        return Ok(());
    }
    if check_only {
        ui::hint(tx.update_available);
        return Ok(());
    }
    action(ApiRequest::UpdateInstall).await
}

pub async fn ban(ip: String, minutes: Option<u64>) -> Result<()> {
    action(ApiRequest::BanIp { ip, minutes }).await
}

pub async fn unban(ip: String) -> Result<()> {
    action(ApiRequest::UnbanIp { ip }).await
}
