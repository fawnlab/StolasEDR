//! Security commands: events, scans, file checks, quarantine and allowlist.

use std::path::Path;

use anyhow::{bail, Context, Result};
use console::style;
use dialoguer::{theme::ColorfulTheme, Confirm};
use stolasedr_core::{
    alert::truncate_chars,
    allowlist::{self, Allowlist},
    fsutil,
    ipc::{self, IpcError, Request, Response},
    paths,
    quarantine::Quarantine,
    sysinfo::format_bytes,
    webshell::{self, FileClass},
};

pub use stolasedr_core::allowlist::Kind as AllowKind;

use crate::{commands::require_root, text::t, ui};

/// Files larger than this are not checked by `stolasedr check`.
const CHECK_MAX_BYTES: u64 = 16 * 1024 * 1024;

pub async fn events(limit: usize) -> Result<()> {
    let tx = t();
    match ipc::request(&paths::socket_path(), &Request::Events { limit }).await {
        Ok(Response::Events { events }) => {
            if events.is_empty() {
                ui::info(tx.no_events);
                ui::hint(tx.journal_hint);
                return Ok(());
            }
            let rows: Vec<Vec<String>> = events
                .iter()
                .map(|e| {
                    let detail = e
                        .fields
                        .first()
                        .map(|(k, v)| format!("{k}: {}", v.replace('\n', " ")))
                        .unwrap_or_default();
                    vec![
                        e.timestamp.format("%m-%d %H:%M").to_string(),
                        ui::severity_label(e.severity),
                        e.title.clone(),
                        truncate_chars(&detail, 60),
                    ]
                })
                .collect();
            ui::table(
                &[tx.col_time, tx.col_level, tx.col_event, tx.col_detail],
                &rows,
            );
            Ok(())
        }
        Ok(Response::Error { message }) => bail!("{message}"),
        Ok(other) => bail!("{}: {other:?}", tx.unexpected_response),
        Err(IpcError::NotRunning { .. }) => bail!("{}", tx.events_need_agent),
        Err(e) => Err(e.into()),
    }
}

pub async fn scan() -> Result<()> {
    match ipc::request(&paths::socket_path(), &Request::ScanNow).await? {
        Response::Ok { .. } => {
            ui::success(t().scan_started);
            Ok(())
        }
        Response::Error { message } => bail!("{message}"),
        other => bail!("{}: {other:?}", t().unexpected_response),
    }
}

/// Checks one file locally with the built-in rules (and YARA when this build
/// has it). Useful to understand why a file was reported.
pub fn check(path: &Path) -> Result<()> {
    let tx = t();
    let class = webshell::classify(path).unwrap_or(FileClass::Other);
    let data = fsutil::read_limited(path, CHECK_MAX_BYTES)
        .with_context(|| path.display().to_string())?
        .with_context(|| format!("{} {}", path.display(), tx.too_large))?;
    let sha256 = fsutil::sha256_bytes(&data);

    let builtin = webshell::score_bytes(&data, class);
    let mut score = builtin.score;
    let mut rules: Vec<String> = builtin.rules.iter().map(|r| (*r).to_owned()).collect();
    for (rule, rule_score) in yara_matches(&data) {
        score += rule_score;
        rules.push(rule);
    }

    ui::row(tx.file, path.display());
    ui::row(tx.file_type, format!("{class:?}"));
    ui::row("SHA-256", &sha256);
    let elf_in_shm = webshell::is_elf(&data) && path.starts_with("/dev/shm");
    if score >= webshell::ALERT_THRESHOLD {
        let level = if score >= webshell::CRITICAL_THRESHOLD {
            style("CRITICAL").red().bold()
        } else {
            style("WARNING").yellow().bold()
        };
        ui::row(tx.verdict, level);
    } else if elf_in_shm {
        ui::row(tx.verdict, style(tx.elf_in_shm).red().bold());
    } else {
        ui::row(tx.verdict, style(tx.clean).green().bold());
    }
    ui::row(
        tx.score,
        format!("{score} ({} {})", tx.threshold, webshell::ALERT_THRESHOLD),
    );
    if !rules.is_empty() {
        ui::row(tx.matched_rules, rules.join(", "));
    }
    Ok(())
}

#[cfg(feature = "yara")]
fn yara_matches(data: &[u8]) -> Vec<(String, u32)> {
    let config = stolasedr_core::config::Config::load(&paths::config_path()).unwrap_or_default();
    let dir = config
        .yara
        .enabled
        .then(|| Path::new(&config.yara.rules_dir).to_path_buf());
    let loaded = stolasedr_core::yara::YaraEngine::load(dir.as_deref());
    for warning in &loaded.warnings {
        ui::warn(warning);
    }
    loaded
        .engine
        .map(|engine| {
            engine
                .scanner()
                .scan_bytes(data)
                .into_iter()
                .map(|m| (format!("yara:{}", m.rule), m.score))
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(not(feature = "yara"))]
fn yara_matches(_data: &[u8]) -> Vec<(String, u32)> {
    Vec::new()
}

pub fn quarantine_list() -> Result<()> {
    let tx = t();
    let entries = Quarantine::open_default().list()?;
    if entries.is_empty() {
        ui::info(tx.quarantine_empty);
        return Ok(());
    }
    let rows: Vec<Vec<String>> = entries
        .iter()
        .map(|e| {
            vec![
                e.id.clone(),
                e.quarantined_at.format("%Y-%m-%d %H:%M").to_string(),
                format_bytes(e.size),
                e.original_path.clone(),
                e.reason.clone(),
            ]
        })
        .collect();
    ui::table(
        &[
            tx.col_id,
            tx.col_date,
            tx.col_size,
            tx.col_path,
            tx.col_reason,
        ],
        &rows,
    );
    Ok(())
}

pub fn quarantine_add(path: &Path, reason: &str) -> Result<()> {
    require_root()?;
    let tx = t();
    let entry = Quarantine::open_default().add(path, reason)?;
    ui::success(&format!(
        "{} {} {}",
        entry.original_path, tx.moved_to_quarantine, entry.id
    ));
    ui::hint(&format!("{} {}", tx.restore_hint, entry.id));
    Ok(())
}

pub fn quarantine_restore(id: &str, allow: bool) -> Result<()> {
    require_root()?;
    let tx = t();
    let entry = Quarantine::open_default().restore(id)?;
    ui::success(&format!("{} {}", tx.restored, entry.original_path));
    if allow {
        let path = allowlist::default_path();
        let mut list = Allowlist::load(&path)?;
        list.add(AllowKind::Hash, &entry.sha256)?;
        list.save(&path)?;
        ui::success(tx.hash_allowlisted);
    }
    Ok(())
}

pub fn quarantine_delete(id: &str, yes: bool) -> Result<()> {
    require_root()?;
    let tx = t();
    let quarantine = Quarantine::open_default();
    let entry = quarantine
        .list()?
        .into_iter()
        .find(|e| e.id == id)
        .with_context(|| format!("'{id}': {}", tx.no_such_id))?;
    if !yes {
        let confirmed = Confirm::with_theme(&ColorfulTheme::default())
            .with_prompt(format!(
                "{} {} ({})? {}",
                tx.delete_confirm, entry.id, entry.original_path, tx.cannot_undo
            ))
            .default(false)
            .interact()?;
        if !confirmed {
            ui::info(tx.nothing_deleted);
            return Ok(());
        }
    }
    quarantine.delete(id)?;
    ui::success(&format!("{} {}", tx.deleted, entry.id));
    Ok(())
}

pub fn allow_list() -> Result<()> {
    let tx = t();
    let list = Allowlist::load(&allowlist::default_path())?;
    if list.is_empty() {
        ui::info(tx.allowlist_empty);
        return Ok(());
    }
    let mut rows = Vec::new();
    for (kind, values) in [
        ("path", &list.paths),
        ("hash", &list.hashes),
        ("process", &list.processes),
        ("ip", &list.ips),
    ] {
        rows.extend(values.iter().map(|v| vec![kind.to_owned(), v.clone()]));
    }
    ui::table(&[tx.col_type, tx.col_value], &rows);
    Ok(())
}

pub fn allow_add(kind: AllowKind, value: &str) -> Result<()> {
    require_root()?;
    let tx = t();
    let path = allowlist::default_path();
    let mut list = Allowlist::load(&path)?;
    if list.add(kind, value)? {
        list.save(&path)?;
        ui::success(tx.allow_added);
    } else {
        ui::info(tx.allow_exists);
    }
    Ok(())
}

pub fn allow_remove(value: &str) -> Result<()> {
    require_root()?;
    let tx = t();
    let path = allowlist::default_path();
    let mut list = Allowlist::load(&path)?;
    if !list.remove(value) {
        bail!("'{value}' {}", tx.allow_missing);
    }
    list.save(&path)?;
    ui::success(tx.allow_removed);
    Ok(())
}
