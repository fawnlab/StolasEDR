//! Self-update of the agent from signed releases, with automatic rollback.
//!
//! 1. `SHA256SUMS` and its signature are downloaded from `[updates] url` and
//!    verified with the release key compiled into the agent
//!    (`stolasedr_core::release`). Only a newer version is accepted.
//! 2. The archive is downloaded, its sha256 checked against the signed list,
//!    unpacked, and the new binaries must answer `--version` correctly.
//! 3. The running binaries are copied to `update/prev/`, the new ones are
//!    renamed into place, and a one-shot systemd timer is armed that runs the
//!    **previous** binary with `--rollback-check` a few minutes later.
//! 4. The agent restarts. The new version, once it has run for a while,
//!    confirms the update by removing `update/pending.json`. If it never
//!    does (it crashes or hangs), the timer finds the marker still there,
//!    puts the previous binaries back and restarts the agent, which then
//!    reports the failed update. A version that was rolled back is never
//!    installed automatically again.
//!
//! The rollback runs in the old, known-good binary, so a broken release
//! cannot prevent its own rollback.

use std::{
    fs, io,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
    sync::Arc,
    time::Duration,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use stolasedr_core::{
    alert::{Action, Alert, AlertKind, Severity},
    api::UpdateInfo,
    config::UpdateMode,
    fsutil, paths,
    release::{self, Asset, Version},
};
use tracing::{info, warn};

use crate::daemon::Daemon;

const FIRST_CHECK_DELAY: Duration = Duration::from_secs(15 * 60);
/// A new version that has run this long is considered good.
const CONFIRM_AFTER: Duration = Duration::from_secs(90);
/// When the rollback guard looks at the marker; well after `CONFIRM_AFTER`.
const GUARD_DELAY_SECS: u32 = 300;
const MAX_ARCHIVE_BYTES: usize = 128 * 1024 * 1024;
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(300);
const SERVICE: &str = "stolasedr";

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Pending {
    from: String,
    to: String,
    daemon_path: PathBuf,
    cli_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RolledBack {
    from: String,
    to: String,
}

fn dir() -> PathBuf {
    paths::state_dir().join("update")
}
fn pending_path() -> PathBuf {
    dir().join("pending.json")
}
fn rolled_back_path() -> PathBuf {
    dir().join("rolled-back.json")
}
fn failed_path() -> PathBuf {
    dir().join("failed.txt")
}
fn notified_path() -> PathBuf {
    dir().join("notified.txt")
}

pub async fn run(daemon: Arc<Daemon>) {
    finish_previous_update(&daemon).await;
    tokio::time::sleep(FIRST_CHECK_DELAY).await;
    loop {
        let config = daemon.config();
        if config.updates.mode != UpdateMode::Off {
            periodic_check(&daemon, config.updates.mode).await;
        }
        let hours = u64::from(daemon.config().updates.check_interval_hours.max(1));
        tokio::time::sleep(Duration::from_secs(hours * 3600)).await;
    }
}

async fn periodic_check(daemon: &Arc<Daemon>, mode: UpdateMode) {
    let asset = match latest(daemon).await {
        Ok(asset) => asset,
        Err(e) => {
            warn!("update check failed: {e}");
            return;
        }
    };
    if asset.version <= Version::current() {
        return;
    }
    let version = asset.version.to_string();
    if mode == UpdateMode::Auto && !failed_versions().contains(&version) {
        info!(%version, "installing agent update");
        if let Err(e) = install_asset(daemon, &asset).await {
            warn!(%version, "update failed: {e}");
            let s = daemon.config().general.language.strings();
            let alert = Alert::new(
                AlertKind::AgentUpdate,
                Severity::Warning,
                s.title_update_failed,
            )
            .with_body(
                s.body_update_error
                    .replace("{version}", &version)
                    .replace("{error}", &e),
            )
            .with_action(Action::AlertOnly);
            daemon.alert(&alert).await;
        }
        return;
    }
    // Notify once per version.
    if fs::read_to_string(notified_path()).is_ok_and(|v| v.trim() == version) {
        return;
    }
    let s = daemon.config().general.language.strings();
    let alert = Alert::new(
        AlertKind::AgentUpdate,
        Severity::Info,
        s.title_update_available,
    )
    .with_body(s.body_update_available.replace("{version}", &version))
    .with_field(s.label_version, &version)
    .with_action(Action::AlertOnly);
    daemon.alert(&alert).await;
    let _ = write(&notified_path(), version.as_bytes());
}

/// For the API: what is installed and what is available.
pub async fn info(daemon: &Arc<Daemon>) -> UpdateInfo {
    let config = daemon.config();
    let current = Version::current();
    let (latest, error) = match latest(daemon).await {
        Ok(asset) => (Some(asset.version.to_string()), None),
        Err(e) => (None, Some(e)),
    };
    let available = latest
        .as_deref()
        .and_then(Version::parse)
        .is_some_and(|v| v > current);
    UpdateInfo {
        current: current.to_string(),
        latest,
        available,
        mode: config.updates.mode,
        error,
    }
}

/// For the API: installs the newest signed release now (the agent restarts).
pub async fn install(daemon: &Arc<Daemon>) -> Result<String, String> {
    let asset = latest(daemon).await?;
    if asset.version <= Version::current() {
        return Ok(format!("already up to date ({})", Version::current()));
    }
    install_asset(daemon, &asset).await?;
    Ok(format!(
        "{} installed, the agent restarts now; it rolls back by itself if the new version does not start",
        asset.version
    ))
}

fn client(timeout: Duration) -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(timeout)
        .user_agent(concat!("stolasedr/", env!("CARGO_PKG_VERSION")))
        .https_only(true)
        .build()
        .map_err(|e| e.to_string())
}

async fn download(url: &str, max: usize, timeout: Duration) -> Result<Vec<u8>, String> {
    let response = client(timeout)?
        .get(url)
        .send()
        .await
        .and_then(reqwest::Response::error_for_status)
        .map_err(|e| format!("{url}: {e}"))?;
    if response.content_length().is_some_and(|n| n > max as u64) {
        return Err(format!("{url}: too large"));
    }
    let bytes = response.bytes().await.map_err(|e| format!("{url}: {e}"))?;
    if bytes.len() > max {
        return Err(format!("{url}: too large"));
    }
    Ok(bytes.to_vec())
}

/// The newest release for this architecture, verified.
async fn latest(daemon: &Arc<Daemon>) -> Result<Asset, String> {
    let base = daemon.config().updates.url;
    let timeout = Duration::from_secs(30);
    let sums = download(
        &format!("{base}/SHA256SUMS"),
        release::MAX_SUMS_BYTES,
        timeout,
    )
    .await?;
    let sig = download(
        &format!("{base}/SHA256SUMS.sig"),
        release::MAX_SUMS_BYTES,
        timeout,
    )
    .await?;
    release::verify(&sums, &sig, release::arch()).map_err(|e| e.to_string())
}

async fn install_asset(daemon: &Arc<Daemon>, asset: &Asset) -> Result<(), String> {
    let base = daemon.config().updates.url;
    let archive = download(
        &format!("{base}/{}", asset.file),
        MAX_ARCHIVE_BYTES,
        DOWNLOAD_TIMEOUT,
    )
    .await?;
    let digest = hex(&Sha256::digest(&archive));
    if digest != asset.sha256 {
        return Err(format!(
            "{}: sha256 does not match the signed list",
            asset.file
        ));
    }
    let asset = asset.clone();
    tokio::task::spawn_blocking(move || stage_and_swap(&asset, &archive))
        .await
        .map_err(|e| format!("internal error: {e}"))??;

    // Let the API answer reach the caller before the restart.
    tokio::spawn(async {
        tokio::time::sleep(Duration::from_secs(2)).await;
        if let Err(e) = systemctl(&["restart", "--no-block", SERVICE]) {
            warn!("restart after update failed: {e}");
        }
    });
    Ok(())
}

/// Unpacks, checks and installs the new binaries and arms the rollback
/// guard. On any error the installed binaries are left (or put back) as
/// they were. Blocking.
fn stage_and_swap(asset: &Asset, archive: &[u8]) -> Result<(), String> {
    let version = asset.version.to_string();
    let dir = dir();
    let stage = dir.join("stage");
    let _ = fs::remove_dir_all(&stage);
    fs::create_dir_all(&stage).map_err(|e| e.to_string())?;
    let tarball = dir.join("download.tar.gz");
    write(&tarball, archive).map_err(|e| e.to_string())?;
    let status = Command::new("tar")
        .args(["-xzf"])
        .arg(&tarball)
        .arg("-C")
        .arg(&stage)
        .arg("--no-same-owner")
        .status()
        .map_err(|e| format!("tar: {e}"))?;
    let _ = fs::remove_file(&tarball);
    if !status.success() {
        return Err("could not unpack the archive".to_owned());
    }
    let unpacked = stage.join(asset.file.trim_end_matches(".tar.gz"));
    let new_daemon = unpacked.join("stolasedrd");
    let new_cli = unpacked.join("stolasedr");
    for (binary, name) in [(&new_daemon, "stolasedrd"), (&new_cli, "stolasedr")] {
        let output = Command::new(binary)
            .arg("--version")
            .output()
            .map_err(|e| format!("new {name} does not run: {e}"))?;
        let text = String::from_utf8_lossy(&output.stdout);
        if !output.status.success() || !text.split_whitespace().any(|w| w == version) {
            return Err(format!(
                "new {name} reports {:?}, expected {version}",
                text.trim()
            ));
        }
    }

    let daemon_path = installed_daemon_path();
    let cli_path = daemon_path
        .parent()
        .map(|d| d.join("stolasedr"))
        .filter(|p| p.is_file());

    // Keep the running version for the rollback.
    let prev = dir.join("prev");
    let _ = fs::remove_dir_all(&prev);
    fs::create_dir_all(&prev).map_err(|e| e.to_string())?;
    copy_executable(&daemon_path, &prev.join("stolasedrd")).map_err(|e| e.to_string())?;
    if let Some(cli) = &cli_path {
        copy_executable(cli, &prev.join("stolasedr")).map_err(|e| e.to_string())?;
    }

    let pending = Pending {
        from: Version::current().to_string(),
        to: version.clone(),
        daemon_path: daemon_path.clone(),
        cli_path: cli_path.clone(),
    };
    write(
        &pending_path(),
        serde_json::to_string(&pending)
            .map_err(|e| e.to_string())?
            .as_bytes(),
    )
    .map_err(|e| e.to_string())?;

    // Arm the guard before touching the installed files: without it there
    // would be no way back.
    if let Err(e) = arm_guard(&prev.join("stolasedrd")) {
        let _ = fs::remove_file(pending_path());
        return Err(format!("could not arm the rollback timer: {e}"));
    }

    let swap = replace_executable(&new_daemon, &daemon_path).and_then(|()| match &cli_path {
        Some(cli) => replace_executable(&new_cli, cli),
        None => Ok(()),
    });
    if let Err(e) = swap {
        // Put back whatever was replaced; the guard has nothing left to do.
        let _ = replace_executable(&prev.join("stolasedrd"), &daemon_path);
        if let Some(cli) = &cli_path {
            let _ = replace_executable(&prev.join("stolasedr"), cli);
        }
        let _ = fs::remove_file(pending_path());
        return Err(format!("could not install the new binaries: {e}"));
    }
    let _ = fs::remove_dir_all(&stage);
    info!(from = %pending.from, to = %version, "agent binaries updated, restarting");
    Ok(())
}

fn installed_daemon_path() -> PathBuf {
    std::env::current_exe()
        .ok()
        .map(|p| {
            // After a replacement the link reads "<path> (deleted)".
            let text = p.to_string_lossy();
            PathBuf::from(text.trim_end_matches(" (deleted)"))
        })
        .unwrap_or_else(|| PathBuf::from("/usr/local/bin/stolasedrd"))
}

fn arm_guard(prev_daemon: &Path) -> Result<(), String> {
    let unit = format!("stolasedr-rollback-{}", chrono::Utc::now().timestamp());
    let output = Command::new("systemd-run")
        .arg(format!("--unit={unit}"))
        .arg(format!("--on-active={GUARD_DELAY_SECS}"))
        .arg("--timer-property=AccuracySec=5s")
        .arg("--description=StolasEDR update rollback guard")
        .arg(prev_daemon)
        .arg("--rollback-check")
        .output()
        .map_err(|e| format!("systemd-run: {e}"))?;
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_owned())
    }
}

/// Called by the new version on start: confirms the update after it has
/// run for a while, or reports a rollback that happened.
async fn finish_previous_update(daemon: &Arc<Daemon>) {
    if let Ok(text) = fs::read_to_string(rolled_back_path()) {
        let _ = fs::remove_file(rolled_back_path());
        if let Ok(rolled) = serde_json::from_str::<RolledBack>(&text) {
            let s = daemon.config().general.language.strings();
            let alert = Alert::new(
                AlertKind::AgentUpdate,
                Severity::Warning,
                s.title_update_failed,
            )
            .with_body(
                s.body_update_rolled_back
                    .replace("{to}", &rolled.to)
                    .replace("{from}", &rolled.from),
            )
            .with_action(Action::AlertOnly);
            daemon.alert(&alert).await;
        }
    }
    let Some(pending) = read_pending() else {
        return;
    };
    if pending.to != Version::current().to_string() {
        return;
    }
    tokio::time::sleep(CONFIRM_AFTER).await;
    let _ = fs::remove_file(pending_path());
    let _ = fs::remove_file(notified_path());
    info!(from = %pending.from, to = %pending.to, "update confirmed");
    let s = daemon.config().general.language.strings();
    let alert = Alert::new(
        AlertKind::AgentUpdate,
        Severity::Info,
        s.title_update_installed,
    )
    .with_body(
        s.body_update_installed
            .replace("{from}", &pending.from)
            .replace("{to}", &pending.to),
    )
    .with_action(Action::AlertOnly);
    daemon.alert(&alert).await;
}

fn read_pending() -> Option<Pending> {
    serde_json::from_str(&fs::read_to_string(pending_path()).ok()?).ok()
}

/// `stolasedrd --rollback-check`, run by the guard timer from the previous
/// binary. Synchronous and self-contained on purpose.
pub fn rollback_check() -> ExitCode {
    let Some(pending) = read_pending() else {
        return ExitCode::SUCCESS; // confirmed
    };
    // Someone installed another version by hand in the meantime: leave it.
    let installed = Command::new(&pending.daemon_path)
        .arg("--version")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    if !installed.split_whitespace().any(|w| w == pending.to) {
        let _ = fs::remove_file(pending_path());
        return ExitCode::SUCCESS;
    }
    let prev = dir().join("prev");
    let mut ok = replace_executable(&prev.join("stolasedrd"), &pending.daemon_path).is_ok();
    if let Some(cli) = &pending.cli_path {
        ok &= replace_executable(&prev.join("stolasedr"), cli).is_ok();
    }
    if !ok {
        eprintln!("stolasedr rollback: could not restore the previous binaries");
        return ExitCode::FAILURE;
    }
    let mut failed = failed_versions();
    failed.push(pending.to.clone());
    let _ = write(&failed_path(), failed.join("\n").as_bytes());
    let rolled = RolledBack {
        from: pending.from,
        to: pending.to,
    };
    if let Ok(json) = serde_json::to_string(&rolled) {
        let _ = write(&rolled_back_path(), json.as_bytes());
    }
    let _ = fs::remove_file(pending_path());
    eprintln!(
        "stolasedr rollback: {} did not confirm; restored {}",
        rolled.to, rolled.from
    );
    match systemctl(&["restart", SERVICE]) {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => ExitCode::FAILURE,
    }
}

fn failed_versions() -> Vec<String> {
    fs::read_to_string(failed_path())
        .map(|t| {
            t.lines()
                .map(|l| l.trim().to_owned())
                .filter(|l| !l.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

fn systemctl(args: &[&str]) -> Result<(), String> {
    let status = Command::new("systemctl")
        .args(args)
        .status()
        .map_err(|e| e.to_string())?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("systemctl {} failed", args.join(" ")))
    }
}

fn copy_executable(from: &Path, to: &Path) -> io::Result<()> {
    fs::copy(from, to)?;
    fs::set_permissions(to, fs::Permissions::from_mode(0o755))
}

/// Atomically replaces `dest` (a running binary can be replaced this way).
fn replace_executable(from: &Path, dest: &Path) -> io::Result<()> {
    let tmp = dest.with_extension("stolasedr-new");
    copy_executable(from, &tmp)?;
    fs::rename(&tmp, dest).inspect_err(|_| {
        let _ = fs::remove_file(&tmp);
    })
}

fn write(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    fsutil::write_atomic(path, data, 0o600)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replaces_a_file_atomically() {
        let dir = tempfile::tempdir().unwrap();
        let src = dir.path().join("new");
        let dest = dir.path().join("stolasedrd");
        fs::write(&src, b"new").unwrap();
        fs::write(&dest, b"old").unwrap();
        replace_executable(&src, &dest).unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"new");
        assert_eq!(
            fs::metadata(&dest).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert!(!dest.with_extension("stolasedr-new").exists());
    }
}
