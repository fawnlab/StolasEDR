//! Local allowlist: things the administrator has reviewed and trusts.
//!
//! Stored as JSON in `/var/lib/stolasedr/allowlist.json` (mode `0600`).
//! The CLI edits the file; the agent notices the change by its modification
//! time and reloads it, so no restart is needed.

use std::{
    fs, io,
    net::IpAddr,
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use crate::{fsutil, paths};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Allowlist {
    /// Absolute paths. A directory entry covers everything below it.
    pub paths: Vec<String>,
    /// SHA-256 hashes (lowercase hex) of trusted files.
    pub hashes: Vec<String>,
    /// Process executables (absolute path) or process names.
    pub processes: Vec<String>,
    /// IP addresses that never trigger SSH alerts.
    pub ips: Vec<String>,
}

/// Which list an entry belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Path,
    Hash,
    Process,
    Ip,
}

#[derive(Debug, thiserror::Error)]
pub enum AllowlistError {
    #[error("failed to read {}: {source}", .path.display())]
    Read { path: PathBuf, source: io::Error },
    #[error("failed to parse {}: {source}", .path.display())]
    Parse {
        path: PathBuf,
        source: serde_json::Error,
    },
    #[error("failed to write {}: {source}", .path.display())]
    Write { path: PathBuf, source: io::Error },
    #[error("invalid entry: {0}")]
    Invalid(String),
}

/// Default location of the allowlist file.
pub fn default_path() -> PathBuf {
    paths::state_dir().join("allowlist.json")
}

impl Allowlist {
    /// Loads the allowlist; a missing file means an empty allowlist.
    pub fn load(path: &Path) -> Result<Self, AllowlistError> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => {
                return Err(AllowlistError::Read {
                    path: path.to_owned(),
                    source,
                })
            }
        };
        serde_json::from_str(&text).map_err(|source| AllowlistError::Parse {
            path: path.to_owned(),
            source,
        })
    }

    pub fn save(&self, path: &Path) -> Result<(), AllowlistError> {
        let mut json = serde_json::to_vec_pretty(self)
            .map_err(|e| AllowlistError::Invalid(format!("cannot serialise allowlist: {e}")))?;
        json.push(b'\n');
        fsutil::write_atomic(path, &json, 0o600).map_err(|source| AllowlistError::Write {
            path: path.to_owned(),
            source,
        })
    }

    /// Validates, normalises and adds an entry. Returns `false` if it was
    /// already present.
    pub fn add(&mut self, kind: Kind, value: &str) -> Result<bool, AllowlistError> {
        let value = normalize(kind, value)?;
        let list = self.list_mut(kind);
        if list.contains(&value) {
            return Ok(false);
        }
        list.push(value);
        list.sort();
        Ok(true)
    }

    /// Removes an entry from whichever list contains it. Returns `true` if
    /// something was removed.
    pub fn remove(&mut self, value: &str) -> bool {
        let value = value.trim();
        let mut removed = false;
        for list in [
            &mut self.paths,
            &mut self.hashes,
            &mut self.processes,
            &mut self.ips,
        ] {
            let before = list.len();
            list.retain(|v| v != value && !v.eq_ignore_ascii_case(value));
            removed |= list.len() != before;
        }
        removed
    }

    pub fn is_empty(&self) -> bool {
        self.paths.is_empty()
            && self.hashes.is_empty()
            && self.processes.is_empty()
            && self.ips.is_empty()
    }

    /// True when `path` equals an allowlisted path or lies below one.
    pub fn allows_path(&self, path: &Path) -> bool {
        self.paths.iter().any(|p| path.starts_with(p))
    }

    pub fn allows_hash(&self, sha256: &str) -> bool {
        self.hashes.iter().any(|h| h.eq_ignore_ascii_case(sha256))
    }

    /// Entries starting with `/` match the executable path (exactly or as a
    /// directory prefix); other entries match the process name.
    pub fn allows_process(&self, exe: Option<&str>, name: &str) -> bool {
        self.processes.iter().any(|entry| {
            if entry.starts_with('/') {
                exe.is_some_and(|exe| Path::new(exe).starts_with(entry))
            } else {
                entry == name
            }
        })
    }

    pub fn allows_ip(&self, ip: &IpAddr) -> bool {
        self.ips
            .iter()
            .any(|entry| entry.parse::<IpAddr>().is_ok_and(|allowed| &allowed == ip))
    }

    fn list_mut(&mut self, kind: Kind) -> &mut Vec<String> {
        match kind {
            Kind::Path => &mut self.paths,
            Kind::Hash => &mut self.hashes,
            Kind::Process => &mut self.processes,
            Kind::Ip => &mut self.ips,
        }
    }
}

fn normalize(kind: Kind, value: &str) -> Result<String, AllowlistError> {
    let value = value.trim();
    match kind {
        Kind::Path => {
            if !value.starts_with('/') {
                return Err(AllowlistError::Invalid(format!(
                    "'{value}' is not an absolute path"
                )));
            }
            let trimmed = value.trim_end_matches('/');
            Ok(if trimmed.is_empty() { "/" } else { trimmed }.to_owned())
        }
        Kind::Hash => {
            if value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
                Ok(value.to_ascii_lowercase())
            } else {
                Err(AllowlistError::Invalid(format!(
                    "'{value}' is not a SHA-256 hash (64 hex characters)"
                )))
            }
        }
        Kind::Process => {
            if value.is_empty() || value.contains(char::is_whitespace) {
                Err(AllowlistError::Invalid(
                    "process must be an executable path or a process name without spaces".into(),
                ))
            } else {
                Ok(value.to_owned())
            }
        }
        Kind::Ip => value
            .parse::<IpAddr>()
            .map(|ip| ip.to_string())
            .map_err(|_| AllowlistError::Invalid(format!("'{value}' is not an IP address"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_entries_cover_subtrees() {
        let mut a = Allowlist::default();
        a.add(Kind::Path, "/var/www/site/vendor/").unwrap();
        assert!(a.allows_path(Path::new("/var/www/site/vendor/lib/x.php")));
        assert!(a.allows_path(Path::new("/var/www/site/vendor")));
        assert!(!a.allows_path(Path::new("/var/www/site/vendor2/x.php")));
    }

    #[test]
    fn validates_entries() {
        let mut a = Allowlist::default();
        assert!(a.add(Kind::Path, "relative/path").is_err());
        assert!(a.add(Kind::Hash, "abc").is_err());
        assert!(a.add(Kind::Ip, "not-an-ip").is_err());
        assert!(a.add(Kind::Ip, "203.0.113.5").unwrap());
        assert!(!a.add(Kind::Ip, "203.0.113.5").unwrap());
    }

    #[test]
    fn matches_processes_by_path_or_name() {
        let mut a = Allowlist::default();
        a.add(Kind::Process, "/opt/agent").unwrap();
        a.add(Kind::Process, "backup-tool").unwrap();
        assert!(a.allows_process(Some("/opt/agent/bin/run"), "run"));
        assert!(a.allows_process(None, "backup-tool"));
        assert!(!a.allows_process(Some("/tmp/x"), "x"));
    }

    #[test]
    fn removes_and_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("allow.json");
        let mut a = Allowlist::default();
        let hash = "A".repeat(64);
        a.add(Kind::Hash, &hash).unwrap();
        assert!(a.allows_hash(&"a".repeat(64)));
        a.save(&path).unwrap();
        let mut loaded = Allowlist::load(&path).unwrap();
        assert_eq!(loaded, a);
        assert!(loaded.remove(&hash));
        assert!(loaded.is_empty());
    }
}
