//! File quarantine.
//!
//! Quarantined files are moved into `/var/lib/stolasedr/quarantine`
//! (mode `0700`, root only), stored under an opaque id with mode `0400` so
//! they can be neither executed nor served by a web server. Metadata needed
//! to restore a file (original path, owner, mode) is kept in `index.json`.

use std::{
    fs, io,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{fsutil, paths};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub id: String,
    pub original_path: String,
    pub sha256: String,
    pub size: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub reason: String,
    pub quarantined_at: DateTime<Utc>,
}

#[derive(Debug, thiserror::Error)]
pub enum QuarantineError {
    #[error("{context}: {source}")]
    Io { context: String, source: io::Error },
    #[error("no quarantined file with id '{0}'")]
    UnknownId(String),
    #[error("{0} does not exist")]
    NotFound(String),
    #[error("{0} is not a regular file (directories and symlinks are not quarantined)")]
    NotRegularFile(String),
    #[error("{0} is already inside the quarantine directory")]
    InsideQuarantine(String),
    #[error("cannot restore: {0} already exists")]
    DestinationExists(String),
    #[error("cannot restore: directory {0} no longer exists")]
    ParentMissing(String),
    #[error("quarantine index is corrupted: {0}")]
    Index(String),
}

fn io_err(context: impl Into<String>) -> impl FnOnce(io::Error) -> QuarantineError {
    let context = context.into();
    move |source| QuarantineError::Io { context, source }
}

pub struct Quarantine {
    dir: PathBuf,
}

impl Quarantine {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Quarantine in the default location.
    pub fn open_default() -> Self {
        Self::new(paths::quarantine_dir())
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn index_path(&self) -> PathBuf {
        self.dir.join("index.json")
    }

    fn stored_path(&self, id: &str) -> PathBuf {
        self.dir.join(id)
    }

    fn ensure_dir(&self) -> Result<(), QuarantineError> {
        fs::create_dir_all(&self.dir)
            .map_err(io_err(format!("creating {}", self.dir.display())))?;
        fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o700))
            .map_err(io_err(format!("securing {}", self.dir.display())))
    }

    /// All quarantined files, oldest first.
    pub fn list(&self) -> Result<Vec<Entry>, QuarantineError> {
        let path = self.index_path();
        match fs::read_to_string(&path) {
            Ok(text) => {
                serde_json::from_str(&text).map_err(|e| QuarantineError::Index(e.to_string()))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
            Err(e) => Err(QuarantineError::Io {
                context: format!("reading {}", path.display()),
                source: e,
            }),
        }
    }

    fn save_index(&self, entries: &[Entry]) -> Result<(), QuarantineError> {
        let json = serde_json::to_vec_pretty(entries)
            .map_err(|e| QuarantineError::Index(e.to_string()))?;
        let path = self.index_path();
        fsutil::write_atomic(&path, &json, 0o600)
            .map_err(io_err(format!("writing {}", path.display())))
    }

    /// Moves a file into quarantine.
    pub fn add(&self, path: &Path, reason: &str) -> Result<Entry, QuarantineError> {
        let path =
            std::path::absolute(path).map_err(io_err(format!("resolving {}", path.display())))?;
        let shown = path.display().to_string();

        let meta = match fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                return Err(QuarantineError::NotFound(shown))
            }
            Err(e) => {
                return Err(QuarantineError::Io {
                    context: format!("inspecting {shown}"),
                    source: e,
                })
            }
        };
        if !meta.is_file() {
            return Err(QuarantineError::NotRegularFile(shown));
        }
        if path.starts_with(&self.dir) {
            return Err(QuarantineError::InsideQuarantine(shown));
        }

        self.ensure_dir()?;
        let sha256 = fsutil::sha256_file(&path).map_err(io_err(format!("hashing {shown}")))?;
        let mut entries = self.list()?;
        let id = unique_id(&sha256, &entries);
        let stored = self.stored_path(&id);

        move_file(&path, &stored)?;
        fs::set_permissions(&stored, fs::Permissions::from_mode(0o400))
            .map_err(io_err(format!("securing {}", stored.display())))?;

        let entry = Entry {
            id,
            original_path: shown,
            sha256,
            size: meta.len(),
            mode: meta.mode() & 0o7777,
            uid: meta.uid(),
            gid: meta.gid(),
            reason: reason.trim().to_owned(),
            quarantined_at: Utc::now(),
        };
        entries.push(entry.clone());
        self.save_index(&entries)?;
        Ok(entry)
    }

    /// Moves a file back to its original location with its original owner
    /// and permissions.
    pub fn restore(&self, id: &str) -> Result<Entry, QuarantineError> {
        let mut entries = self.list()?;
        let index = entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| QuarantineError::UnknownId(id.to_owned()))?;
        let entry = entries[index].clone();

        let dest = PathBuf::from(&entry.original_path);
        if fs::symlink_metadata(&dest).is_ok() {
            return Err(QuarantineError::DestinationExists(entry.original_path));
        }
        match dest.parent() {
            Some(parent) if parent.is_dir() => {}
            Some(parent) => {
                return Err(QuarantineError::ParentMissing(parent.display().to_string()))
            }
            None => return Err(QuarantineError::ParentMissing("/".into())),
        }

        let stored = self.stored_path(&entry.id);
        move_file(&stored, &dest)?;
        fs::set_permissions(&dest, fs::Permissions::from_mode(entry.mode)).map_err(io_err(
            format!("restoring permissions of {}", dest.display()),
        ))?;
        // Ownership can only be restored by root; without it the file stays
        // owned by the caller, which is still a usable result.
        let _ = std::os::unix::fs::chown(&dest, Some(entry.uid), Some(entry.gid));

        entries.remove(index);
        self.save_index(&entries)?;
        Ok(entry)
    }

    /// Deletes a quarantined file permanently.
    pub fn delete(&self, id: &str) -> Result<Entry, QuarantineError> {
        let mut entries = self.list()?;
        let index = entries
            .iter()
            .position(|e| e.id == id)
            .ok_or_else(|| QuarantineError::UnknownId(id.to_owned()))?;
        let stored = self.stored_path(id);
        match fs::remove_file(&stored) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(QuarantineError::Io {
                    context: format!("deleting {}", stored.display()),
                    source: e,
                })
            }
        }
        let entry = entries.remove(index);
        self.save_index(&entries)?;
        Ok(entry)
    }
}

/// Short id derived from the hash, made unique within the index.
fn unique_id(sha256: &str, entries: &[Entry]) -> String {
    let base: String = sha256.chars().take(12).collect();
    if !entries.iter().any(|e| e.id == base) {
        return base;
    }
    (2..)
        .map(|n| format!("{base}-{n}"))
        .find(|candidate| !entries.iter().any(|e| &e.id == candidate))
        .unwrap_or(base)
}

/// `rename(2)`, falling back to copy + delete across filesystems.
fn move_file(from: &Path, to: &Path) -> Result<(), QuarantineError> {
    match fs::rename(from, to) {
        Ok(()) => return Ok(()),
        Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {}
        Err(e) => {
            return Err(QuarantineError::Io {
                context: format!("moving {} to {}", from.display(), to.display()),
                source: e,
            })
        }
    }
    fs::copy(from, to).map_err(io_err(format!(
        "copying {} to {}",
        from.display(),
        to.display()
    )))?;
    if let Ok(file) = fs::File::open(to) {
        let _ = file.sync_all();
    }
    if let Err(e) = fs::remove_file(from) {
        // Never leave two copies behind silently.
        let _ = fs::remove_file(to);
        return Err(QuarantineError::Io {
            context: format!("removing {}", from.display()),
            source: e,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_restore_delete_cycle() {
        let root = tempfile::tempdir().unwrap();
        let q = Quarantine::new(root.path().join("q"));
        let file = root.path().join("shell.php");
        fs::write(&file, b"<?php evil(); ?>").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();

        let entry = q.add(&file, "test").unwrap();
        assert!(!file.exists());
        assert_eq!(q.list().unwrap().len(), 1);
        assert_eq!(
            fs::metadata(q.dir().join(&entry.id))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o400
        );

        q.restore(&entry.id).unwrap();
        assert_eq!(fs::read(&file).unwrap(), b"<?php evil(); ?>");
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o644
        );
        assert!(q.list().unwrap().is_empty());

        let entry = q.add(&file, "again").unwrap();
        q.delete(&entry.id).unwrap();
        assert!(q.list().unwrap().is_empty());
        assert!(!q.dir().join(&entry.id).exists());
    }

    #[test]
    fn refuses_restore_over_existing_file() {
        let root = tempfile::tempdir().unwrap();
        let q = Quarantine::new(root.path().join("q"));
        let file = root.path().join("a.txt");
        fs::write(&file, b"one").unwrap();
        let entry = q.add(&file, "").unwrap();
        fs::write(&file, b"two").unwrap();
        assert!(matches!(
            q.restore(&entry.id),
            Err(QuarantineError::DestinationExists(_))
        ));
    }

    #[test]
    fn refuses_symlinks_and_unknown_ids() {
        let root = tempfile::tempdir().unwrap();
        let q = Quarantine::new(root.path().join("q"));
        let target = root.path().join("t");
        let link = root.path().join("l");
        fs::write(&target, b"x").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(matches!(
            q.add(&link, ""),
            Err(QuarantineError::NotRegularFile(_))
        ));
        assert!(matches!(
            q.delete("nope"),
            Err(QuarantineError::UnknownId(_))
        ));
    }

    #[test]
    fn ids_are_unique_for_identical_content() {
        let root = tempfile::tempdir().unwrap();
        let q = Quarantine::new(root.path().join("q"));
        for name in ["a", "b"] {
            let f = root.path().join(name);
            fs::write(&f, b"same").unwrap();
            q.add(&f, "").unwrap();
        }
        let ids: Vec<String> = q.list().unwrap().into_iter().map(|e| e.id).collect();
        assert_eq!(ids.len(), 2);
        assert_ne!(ids[0], ids[1]);
    }
}
