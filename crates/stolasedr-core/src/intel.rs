//! The shared pools of the StolasEDR network: addresses that attacked
//! servers of several customers (collective blocklist) and hashes of files
//! that several customers' agents judged malicious.
//!
//! Both come unsigned from the cloud, so they are used only where a mistake
//! is cheap and reversible: blocklist bans expire on their own and never
//! touch addresses the agent refuses to ban; a pool hash only raises an
//! alert, it never quarantines a file by itself.

use std::{
    collections::HashMap,
    fs, io,
    net::IpAddr,
    path::{Path, PathBuf},
};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::{net, paths};

/// Entries accepted from the cloud at most.
pub const MAX_BLOCKLIST: usize = 5_000;
pub const MAX_HASHES: usize = 50_000;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Blocklist {
    pub version: u64,
    pub entries: Vec<PoolEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PoolEntry {
    pub ip: IpAddr,
    /// Servers it attacked in the network.
    #[serde(default)]
    pub servers: u32,
    /// Alert kinds it was seen in (`ssh_brute_force`, `http_scanner`, ...).
    #[serde(default)]
    pub kinds: Vec<String>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashPool {
    pub version: u64,
    pub entries: Vec<HashEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashEntry {
    pub sha256: String,
    #[serde(default)]
    pub accounts: u32,
    #[serde(default)]
    pub kinds: Vec<String>,
}

pub fn dir() -> PathBuf {
    paths::state_dir().join("intel")
}

fn blocklist_path() -> PathBuf {
    dir().join("blocklist.json")
}

/// The community hash list, read by the IOC loader.
pub fn hashes_path() -> PathBuf {
    dir().join("sha256-community.txt")
}

impl Blocklist {
    /// Drops expired, private and duplicate entries and caps the size.
    pub fn cleaned(mut self, now: DateTime<Utc>) -> Self {
        let mut seen = std::collections::HashSet::new();
        self.entries.retain(|e| {
            e.expires_at > now
                && !net::is_never_bannable(&e.ip)
                && !is_local_range(&e.ip)
                && seen.insert(e.ip)
        });
        self.entries.truncate(MAX_BLOCKLIST);
        self
    }

    /// Lookup table for alert enrichment.
    pub fn index(&self) -> HashMap<IpAddr, PoolEntry> {
        self.entries.iter().map(|e| (e.ip, e.clone())).collect()
    }
}

/// Private and shared ranges: the same address is a different machine on
/// every network, so the network's pool must never carry one.
fn is_local_range(ip: &IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(*ip),
        IpAddr::V4(_) => *ip,
    };
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            v4.is_private() || (a == 100 && (64..=127).contains(&b))
        }
        IpAddr::V6(v6) => (v6.segments()[0] & 0xfe00) == 0xfc00,
    }
}

/// The blocklist saved by the last update, without expired entries, so that
/// it survives a restart. `None` when there is none.
pub fn load_blocklist() -> Option<Blocklist> {
    let text = fs::read_to_string(blocklist_path()).ok()?;
    let list: Blocklist = serde_json::from_str(&text).ok()?;
    Some(list.cleaned(Utc::now()))
}

pub fn save_blocklist(list: &Blocklist) -> io::Result<()> {
    write_atomic(
        &blocklist_path(),
        serde_json::to_string(list)
            .map_err(io::Error::other)?
            .as_bytes(),
    )
}

/// Writes the valid hashes of the pool as an IOC list; returns how many.
pub fn save_hashes(pool: &HashPool) -> io::Result<usize> {
    let mut text = format!(
        "# StolasEDR network: files judged malicious on several customers' servers.\n# Pool version {}. Matches raise alerts only, never quarantine.\n",
        pool.version
    );
    let mut count = 0;
    for entry in pool.entries.iter().take(MAX_HASHES) {
        let hash = entry.sha256.to_ascii_lowercase();
        if hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            text.push_str(&hash);
            text.push('\n');
            count += 1;
        }
    }
    write_atomic(&hashes_path(), text.as_bytes())?;
    Ok(count)
}

fn write_atomic(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    crate::fsutil::write_atomic(path, data, 0o600)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(ip: &str, hours: i64) -> PoolEntry {
        PoolEntry {
            ip: ip.parse().unwrap(),
            servers: 3,
            kinds: vec!["ssh_brute_force".into()],
            expires_at: Utc::now() + chrono::Duration::hours(hours),
        }
    }

    #[test]
    fn blocklist_drops_expired_private_and_duplicate_entries() {
        let list = Blocklist {
            version: 7,
            entries: vec![
                entry("203.0.113.5", 2),
                entry("203.0.113.5", 3),
                entry("198.51.100.9", -1),
                entry("10.0.0.1", 2),
                entry("127.0.0.1", 2),
            ],
        }
        .cleaned(Utc::now());
        assert_eq!(list.entries.len(), 1);
        assert_eq!(list.entries[0].ip.to_string(), "203.0.113.5");
    }

    #[test]
    fn parses_the_cloud_format() {
        let list: Blocklist = serde_json::from_str(
            r#"{"version":493000,"entries":[{"ip":"203.0.113.5","servers":4,"kinds":["ssh_brute_force","http_scanner"],"expires_at":"2099-12-03T10:00:00Z"}]}"#,
        )
        .unwrap();
        assert_eq!(list.entries[0].servers, 4);
        let pool: HashPool = serde_json::from_str(
            r#"{"version":1,"entries":[{"sha256":"AB","accounts":2,"kinds":["web_shell"]}]}"#,
        )
        .unwrap();
        assert_eq!(pool.entries[0].accounts, 2);
    }
}
