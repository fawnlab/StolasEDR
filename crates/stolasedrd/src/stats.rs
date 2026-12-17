//! Activity counters for the daily report.
//!
//! Counters cover one reporting period and are reset when the report is
//! sent. Per-address maps are capped so that an attack with millions of
//! spoofed sources cannot grow the agent's memory.

use std::{
    collections::{BTreeMap, HashMap},
    net::IpAddr,
    sync::{Mutex, PoisonError},
};

use chrono::{DateTime, Utc};
use stolasedr_core::alert::{Alert, Severity};

const MAX_TRACKED_IPS: usize = 10_000;

#[derive(Debug, Clone)]
pub struct Period {
    pub started: DateTime<Utc>,
    pub critical: u64,
    pub warnings: u64,
    pub info: u64,
    /// Alert titles of warnings and critical alerts with their counts.
    pub threats: BTreeMap<String, u64>,
    pub ssh_failures: u64,
    pub ssh_failure_ips: HashMap<IpAddr, u64>,
    pub ssh_logins: u64,
    pub http_requests: u64,
    pub http_ips: HashMap<IpAddr, u64>,
    pub files_scanned: u64,
}

impl Period {
    fn new() -> Self {
        Self {
            started: Utc::now(),
            critical: 0,
            warnings: 0,
            info: 0,
            threats: BTreeMap::new(),
            ssh_failures: 0,
            ssh_failure_ips: HashMap::new(),
            ssh_logins: 0,
            http_requests: 0,
            http_ips: HashMap::new(),
            files_scanned: 0,
        }
    }
}

/// The `n` addresses with the highest counts.
pub fn top(map: &HashMap<IpAddr, u64>, n: usize) -> Vec<(IpAddr, u64)> {
    let mut entries: Vec<(IpAddr, u64)> = map.iter().map(|(ip, c)| (*ip, *c)).collect();
    entries.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    entries.truncate(n);
    entries
}

fn bump(map: &mut HashMap<IpAddr, u64>, ip: IpAddr) {
    if map.len() >= MAX_TRACKED_IPS && !map.contains_key(&ip) {
        return;
    }
    *map.entry(ip).or_default() += 1;
}

pub struct Stats {
    period: Mutex<Period>,
}

impl Default for Stats {
    fn default() -> Self {
        Self::new()
    }
}

impl Stats {
    pub fn new() -> Self {
        Self {
            period: Mutex::new(Period::new()),
        }
    }

    fn with<R>(&self, f: impl FnOnce(&mut Period) -> R) -> R {
        f(&mut self.period.lock().unwrap_or_else(PoisonError::into_inner))
    }

    pub fn record_alert(&self, alert: &Alert) {
        self.with(|p| match alert.severity {
            Severity::Info => p.info += 1,
            Severity::Warning | Severity::Critical => {
                if alert.severity == Severity::Critical {
                    p.critical += 1;
                } else {
                    p.warnings += 1;
                }
                if p.threats.len() < 100 || p.threats.contains_key(&alert.title) {
                    *p.threats.entry(alert.title.clone()).or_default() += 1;
                }
            }
        });
    }

    pub fn ssh_failure(&self, ip: IpAddr) {
        self.with(|p| {
            p.ssh_failures += 1;
            bump(&mut p.ssh_failure_ips, ip);
        });
    }

    pub fn ssh_login(&self) {
        self.with(|p| p.ssh_logins += 1);
    }

    pub fn http_request(&self, ip: IpAddr) {
        self.with(|p| {
            p.http_requests += 1;
            bump(&mut p.http_ips, ip);
        });
    }

    pub fn files_scanned(&self, count: u64) {
        self.with(|p| p.files_scanned += count);
    }

    /// Copy of the current period.
    pub fn snapshot(&self) -> Period {
        self.with(|p| p.clone())
    }

    /// Ends the current period and starts a new one.
    pub fn take(&self) -> Period {
        self.with(|p| std::mem::replace(p, Period::new()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stolasedr_core::alert::AlertKind;

    #[test]
    fn counts_and_resets() {
        let stats = Stats::new();
        let ip: IpAddr = "203.0.113.4".parse().unwrap();
        stats.ssh_failure(ip);
        stats.ssh_failure(ip);
        stats.record_alert(&Alert::new(
            AlertKind::WebShell,
            Severity::Critical,
            "Web shell",
        ));
        stats.record_alert(&Alert::new(AlertKind::SshLogin, Severity::Info, "Login"));

        let period = stats.take();
        assert_eq!(period.ssh_failures, 2);
        assert_eq!(top(&period.ssh_failure_ips, 5), vec![(ip, 2)]);
        assert_eq!(period.critical, 1);
        assert_eq!(period.info, 1);
        assert_eq!(period.threats.get("Web shell"), Some(&1));

        assert_eq!(stats.snapshot().ssh_failures, 0);
    }
}
