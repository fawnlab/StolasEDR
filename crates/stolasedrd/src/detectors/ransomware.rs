//! Ransomware detector based on decoy ("canary") files.
//!
//! A small hidden file is placed in every configured directory, owned by the
//! directory's owner so that ransomware running as that user can reach it.
//! Ransomware encrypts everything it can; legitimate software has no reason
//! to touch a file named `.0000-stolasedr-decoy.docx`. A changed or renamed
//! decoy is therefore a strong, almost false-positive-free signal.
//!
//! The decoys are checked every few seconds with `stat`, which costs next to
//! nothing. When one is hit, the processes writing the most to disk at that
//! moment are included in the alert to point at the culprit.

use std::{
    collections::HashMap,
    fs,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use stolasedr_core::{
    alert::{Action, Alert, AlertKind, Severity},
    allowlist::Allowlist,
    config::Ransomware,
    fsutil,
    i18n::Strings,
};
use tracing::{info, warn};

use crate::{daemon::Daemon, response::Writer};

const NAME: &str = "ransomware";
/// Leading zeros sort the decoy first, so it tends to be encrypted early.
const CANARY_PREFIX: &str = ".0000-stolasedr-decoy";
const CANARY_NAME: &str = ".0000-stolasedr-decoy.docx";
const CANARY_SIZE: usize = 8 * 1024;
const MAX_HOME_DIRS: usize = 200;
/// How often the list of directories is re-evaluated (new home dirs, config).
const LAYOUT_REFRESH: Duration = Duration::from_secs(600);
/// A removed decoy is reported at most this often per directory.
const REMOVED_REPORT_INTERVAL: Duration = Duration::from_secs(24 * 3600);

#[derive(Debug, Clone)]
struct Canary {
    path: PathBuf,
    sha256: String,
    size: u64,
    mtime: i64,
    inode: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Hit {
    Modified,
    Renamed(PathBuf),
    Removed,
}

pub async fn run(daemon: Arc<Daemon>) {
    let mut canaries: HashMap<PathBuf, Canary> = HashMap::new();
    let mut layout_at: Option<Instant> = None;
    let mut removed_reported: HashMap<PathBuf, Instant> = HashMap::new();
    // inotify on the decoys for an immediate reaction; the timed check stays
    // as a fallback. Re-created whenever the set of decoys changes.
    let mut wake: Option<tokio::sync::mpsc::Receiver<()>> = None;
    let mut watched: Vec<PathBuf> = Vec::new();

    loop {
        let config = daemon.config();
        let settings = config.ransomware.clone();
        if !settings.enabled {
            daemon.report_health(NAME, false, "disabled");
            layout_at = None;
            tokio::time::sleep(Duration::from_secs(60)).await;
            continue;
        }

        if layout_at.map_or(true, |t| t.elapsed() >= LAYOUT_REFRESH) {
            let allow = daemon.allowlist();
            let known = canaries.clone();
            let placed =
                tokio::task::spawn_blocking(move || place_all(&settings, &allow, known)).await;
            match placed {
                Ok(placed) => {
                    if placed.len() != canaries.len() {
                        info!(decoys = placed.len(), "ransomware decoy files in place");
                    }
                    canaries = placed;
                }
                Err(e) => warn!("placing decoy files failed: {e}"),
            }
            layout_at = Some(Instant::now());
        }

        let mut decoys: Vec<PathBuf> = canaries.keys().cloned().collect();
        decoys.sort();
        if decoys != watched || wake.is_none() {
            wake = crate::file_events::watch_files(&decoys);
            watched = decoys;
        }

        let current = canaries.clone();
        let hits = tokio::task::spawn_blocking(move || {
            current
                .values()
                .filter_map(|c| check(c).map(|hit| (c.clone(), hit)))
                .collect::<Vec<_>>()
        })
        .await
        .unwrap_or_default();

        let strings = config.general.language.strings();
        for (canary, hit) in hits {
            let dir = canary
                .path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_default();
            match &hit {
                Hit::Modified | Hit::Renamed(_) => {
                    let suspend = config.protect_active() && config.protect.suspend_ransomware;
                    let dirs = vec![dir.clone()];
                    let writers = tokio::task::spawn_blocking(move || {
                        crate::response::find_encryptors(&dirs, suspend)
                    })
                    .await
                    .unwrap_or_default();
                    // The decoy is re-created below with a new inode.
                    watched.clear();
                    daemon
                        .alert(&encryption_alert(&canary, &hit, &writers, strings))
                        .await;
                }
                Hit::Removed => {
                    let due = removed_reported
                        .get(&dir)
                        .map_or(true, |t| t.elapsed() >= REMOVED_REPORT_INTERVAL);
                    if due {
                        removed_reported.insert(dir.clone(), Instant::now());
                        daemon.alert(&removed_alert(&canary, strings)).await;
                    }
                }
            }
            // Put a fresh decoy back so detection continues.
            let refreshed = tokio::task::spawn_blocking(move || place(&dir))
                .await
                .ok()
                .flatten();
            match refreshed {
                Some(new) => {
                    canaries.insert(new.path.clone(), new);
                }
                None => {
                    canaries.remove(&canary.path);
                }
            }
        }

        daemon.report_health(
            NAME,
            true,
            format!("{} decoy files watched", canaries.len()),
        );
        let interval = Duration::from_secs(config.ransomware.interval_secs);
        match wake.as_mut() {
            Some(rx) => {
                tokio::select! {
                    _ = tokio::time::sleep(interval) => {}
                    woke = rx.recv() => {
                        if woke.is_none() {
                            wake = None;
                        }
                    }
                }
            }
            None => tokio::time::sleep(interval).await,
        }
    }
}

/// Directories that should hold a decoy.
fn target_dirs(settings: &Ransomware, allow: &Allowlist) -> Vec<PathBuf> {
    let subdirs = |parent: &str| -> Vec<PathBuf> {
        fs::read_dir(parent)
            .map(|entries| {
                entries
                    .filter_map(Result::ok)
                    .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
                    .map(|e| e.path())
                    .take(MAX_HOME_DIRS)
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut dirs: Vec<PathBuf> = settings.canary_dirs.iter().map(PathBuf::from).collect();
    // Site directories are usually owned by the web server user. Ransomware
    // that got in through a web shell runs as that user and could not touch
    // a root-owned decoy one level up, so each site gets its own.
    for parent in ["/var/www", "/srv"] {
        if settings.canary_dirs.iter().any(|d| d == parent) {
            dirs.extend(subdirs(parent));
        }
    }
    if settings.canary_in_home_dirs {
        dirs.extend(subdirs("/home"));
    }
    dirs.sort();
    dirs.dedup();
    dirs.retain(|d| d.is_dir() && !allow.allows_path(d));
    dirs
}

fn place_all(
    settings: &Ransomware,
    allow: &Allowlist,
    known: HashMap<PathBuf, Canary>,
) -> HashMap<PathBuf, Canary> {
    let mut result = HashMap::new();
    for dir in target_dirs(settings, allow) {
        let path = dir.join(CANARY_NAME);
        // Keep decoys that are already tracked and untouched.
        if let Some(existing) = known.get(&path) {
            if check(existing).is_none() {
                result.insert(path, existing.clone());
                continue;
            }
        }
        if let Some(canary) = place(&dir) {
            result.insert(canary.path.clone(), canary);
        }
    }
    result
}

/// Creates (or replaces) the decoy in `dir`, owned by the directory owner.
fn place(dir: &Path) -> Option<Canary> {
    let dir_meta = fs::metadata(dir).ok()?;
    let path = dir.join(CANARY_NAME);
    let content = canary_content(dir);
    if let Err(e) = fsutil::write_atomic(&path, &content, 0o644) {
        warn!("cannot create decoy {}: {e}", path.display());
        return None;
    }
    let _ = std::os::unix::fs::chown(&path, Some(dir_meta.uid()), Some(dir_meta.gid()));
    let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o644));
    let meta = fs::symlink_metadata(&path).ok()?;
    Some(Canary {
        sha256: fsutil::sha256_bytes(&content),
        size: meta.len(),
        mtime: meta.mtime(),
        inode: meta.ino(),
        path,
    })
}

/// Plausible-looking content: a short notice followed by letters derived
/// from the directory name, so decoys differ between directories.
fn canary_content(dir: &Path) -> Vec<u8> {
    let mut out = b"StolasEDR decoy file used to detect ransomware.\n\
                    Please do not modify or delete it; it is recreated automatically.\n\n"
        .to_vec();
    let mut state: u64 = fsutil::sha256_bytes(dir.as_os_str().as_encoded_bytes())
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325, |h, b| {
            (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
        });
    const WORDS: &[&str] = &[
        "invoice", "contract", "balance", "payment", "client", "report", "quarter", "budget",
        "account", "password", "backup", "salary", "tax", "order", "project", "summary",
    ];
    while out.len() < CANARY_SIZE {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        out.extend_from_slice(WORDS[(state >> 33) as usize % WORDS.len()].as_bytes());
        out.push(if (state >> 20) % 9 == 0 { b'\n' } else { b' ' });
    }
    out.truncate(CANARY_SIZE);
    out
}

/// Compares a decoy with its recorded state. `None` means untouched.
fn check(canary: &Canary) -> Option<Hit> {
    match fs::symlink_metadata(&canary.path) {
        Ok(meta) => {
            if !meta.is_file() {
                return Some(Hit::Modified);
            }
            if meta.len() == canary.size
                && meta.mtime() == canary.mtime
                && meta.ino() == canary.inode
            {
                return None;
            }
            match fsutil::read_limited(&canary.path, 1024 * 1024) {
                Ok(Some(data)) if fsutil::sha256_bytes(&data) == canary.sha256 => None,
                _ => Some(Hit::Modified),
            }
        }
        Err(_) => {
            let dir = canary.path.parent()?;
            let renamed = fs::read_dir(dir).ok().and_then(|entries| {
                entries.filter_map(Result::ok).map(|e| e.path()).find(|p| {
                    p.file_name()
                        .and_then(|n| n.to_str())
                        .is_some_and(|n| n.starts_with(CANARY_PREFIX) && n != CANARY_NAME)
                })
            });
            Some(match renamed {
                Some(path) => Hit::Renamed(path),
                None => Hit::Removed,
            })
        }
    }
}

fn encryption_alert(canary: &Canary, hit: &Hit, writers: &[Writer], s: &Strings) -> Alert {
    let dir = canary
        .path
        .parent()
        .map(|d| d.display().to_string())
        .unwrap_or_default();
    let mut alert = Alert::new(
        AlertKind::Ransomware,
        Severity::Critical,
        s.title_ransomware_canary,
    )
    .with_body(s.body_ransomware)
    .with_field(s.label_file, canary.path.display().to_string());
    if let Hit::Renamed(path) = hit {
        alert = alert.with_field(s.label_change, path.display().to_string());
    }
    with_writers(alert, writers, s).with_dedup_key(format!("ransomware-decoy:{dir}"))
}

/// Adds the busiest writers and, when some were frozen, how to undo it.
pub fn with_writers(mut alert: Alert, writers: &[Writer], s: &Strings) -> Alert {
    if !writers.is_empty() {
        let lines: Vec<String> = writers.iter().map(Writer::describe).collect();
        alert = alert.with_field(s.label_top_writers, lines.join("\n"));
    }
    let frozen: Vec<String> = writers
        .iter()
        .filter(|w| matches!(w.suspended, Some(Ok(()))))
        .map(|w| w.process.pid.to_string())
        .collect();
    if frozen.is_empty() {
        alert.with_action(Action::NeedsAttention)
    } else {
        alert
            .with_field(
                s.label_resume_hint,
                format!("kill -CONT {}", frozen.join(" ")),
            )
            .with_action(Action::ProcessSuspended)
    }
}

fn removed_alert(canary: &Canary, s: &Strings) -> Alert {
    Alert::new(
        AlertKind::CanaryRemoved,
        Severity::Info,
        s.title_canary_removed,
    )
    .with_body(s.body_canary_removed)
    .with_field(s.label_file, canary.path.display().to_string())
    .with_dedup_key(format!("decoy-removed:{}", canary.path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untouched_decoy_is_silent_and_changes_are_detected() {
        let dir = tempfile::tempdir().unwrap();
        let canary = place(dir.path()).unwrap();
        assert_eq!(check(&canary), None);
        assert_eq!(
            fs::metadata(&canary.path).unwrap().len(),
            CANARY_SIZE as u64
        );

        fs::write(&canary.path, b"encrypted garbage").unwrap();
        assert_eq!(check(&canary), Some(Hit::Modified));
    }

    #[test]
    fn renamed_and_removed_decoys_are_told_apart() {
        let dir = tempfile::tempdir().unwrap();
        let canary = place(dir.path()).unwrap();
        let renamed = dir.path().join(format!("{CANARY_NAME}.locked"));
        fs::rename(&canary.path, &renamed).unwrap();
        assert_eq!(check(&canary), Some(Hit::Renamed(renamed.clone())));

        fs::remove_file(&renamed).unwrap();
        assert_eq!(check(&canary), Some(Hit::Removed));
    }

    #[test]
    fn decoys_differ_between_directories() {
        assert_ne!(
            canary_content(Path::new("/srv")),
            canary_content(Path::new("/root"))
        );
    }
}
