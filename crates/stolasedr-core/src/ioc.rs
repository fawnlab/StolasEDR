//! Indicators of compromise: lists of malicious addresses and file hashes.
//!
//! Lists come from the subscription feed (`/var/lib/stolasedr/feed/ioc/`)
//! and from your own files in `/etc/stolasedr/ioc/`. Format: one entry per
//! line, `#` starts a comment. IP addresses and CIDR ranges go in `*.txt`
//! files whose name starts with `ip`; SHA-256 hashes in files whose name
//! starts with `sha256`.

use std::{
    collections::HashMap,
    fs,
    net::IpAddr,
    path::{Path, PathBuf},
};

use crate::{
    net::{self, Cidr},
    paths,
};

/// Where the user's own lists live.
pub const USER_DIR: &str = "/etc/stolasedr/ioc";

/// List name of the StolasEDR network's hash pool. Its matches only raise
/// alerts: an unsigned list must never make the agent quarantine a file.
pub const COMMUNITY_LIST: &str = "community";

#[derive(Debug, Default, Clone)]
pub struct IocSet {
    /// Exact addresses, with the list they came from.
    ips: HashMap<IpAddr, String>,
    ranges: Vec<(Cidr, String)>,
    /// Lower-case hex SHA-256 → list name.
    hashes: HashMap<String, String>,
}

impl IocSet {
    /// Loads every list from the feed and the user directory. Unreadable
    /// files and malformed lines are skipped.
    pub fn load() -> Self {
        let mut set = Self::default();
        // First, so that the same hash in a signed or local list wins.
        if let Ok(text) = fs::read_to_string(crate::intel::hashes_path()) {
            set.add_hashes(&text, COMMUNITY_LIST);
        }
        for dir in [
            paths::state_dir().join("feed").join("ioc"),
            PathBuf::from(USER_DIR),
        ] {
            set.load_dir(&dir);
        }
        set
    }

    fn load_dir(&mut self, dir: &Path) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.ends_with(".txt") {
                continue;
            }
            let Ok(text) = fs::read_to_string(entry.path()) else {
                continue;
            };
            let list = name.trim_end_matches(".txt").to_owned();
            if name.starts_with("ip") {
                self.add_ips(&text, &list);
            } else if name.starts_with("sha256") {
                self.add_hashes(&text, &list);
            }
        }
    }

    pub fn add_ips(&mut self, text: &str, list: &str) {
        for entry in entries(text) {
            if let Ok(ip) = entry.parse::<IpAddr>() {
                // Never let a list mark loopback or private ranges.
                if !net::is_never_bannable(&ip) {
                    self.ips.insert(ip, list.to_owned());
                }
            } else if let Ok(cidr) = entry.parse::<Cidr>() {
                self.ranges.push((cidr, list.to_owned()));
            }
        }
    }

    pub fn add_hashes(&mut self, text: &str, list: &str) {
        for entry in entries(text) {
            let h = entry.to_ascii_lowercase();
            if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
                self.hashes.insert(h, list.to_owned());
            }
        }
    }

    /// The list that names `ip`, if any.
    pub fn match_ip(&self, ip: &IpAddr) -> Option<&str> {
        if let Some(list) = self.ips.get(ip) {
            return Some(list);
        }
        self.ranges
            .iter()
            .find(|(c, _)| c.contains(ip))
            .map(|(_, l)| l.as_str())
    }

    pub fn match_sha256(&self, hex: &str) -> Option<&str> {
        self.hashes
            .get(&hex.to_ascii_lowercase())
            .map(String::as_str)
    }

    pub fn ip_count(&self) -> usize {
        self.ips.len() + self.ranges.len()
    }

    pub fn hash_count(&self) -> usize {
        self.hashes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.ips.is_empty() && self.ranges.is_empty() && self.hashes.is_empty()
    }
}

fn entries(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_addresses_ranges_and_hashes() {
        let mut set = IocSet::default();
        set.add_ips(
            "203.0.113.7 # c2\n198.51.100.0/24\n127.0.0.1\nnot-an-ip\n",
            "ip-c2",
        );
        set.add_hashes(&format!("{}\nshort\n", "A".repeat(64)), "sha256-malware");
        assert_eq!(set.match_ip(&"203.0.113.7".parse().unwrap()), Some("ip-c2"));
        assert_eq!(
            set.match_ip(&"198.51.100.42".parse().unwrap()),
            Some("ip-c2")
        );
        assert_eq!(set.match_ip(&"127.0.0.1".parse().unwrap()), None);
        assert_eq!(set.match_sha256(&"a".repeat(64)), Some("sha256-malware"));
        assert_eq!(set.hash_count(), 1);
    }
}
