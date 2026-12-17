//! Automatic response: IP bans through nftables.
//!
//! The agent owns one nftables table, `inet stolasedr`, with timed sets for
//! its own bans (`ban4`, `ban6`) and the collective blocklist (`pool4`,
//! `pool6`), and input and forward chains that drop their members. Bans
//! carry a kernel-side timeout, so they expire on schedule even if the agent
//! stops. The table is rebuilt at startup from the ban records in the
//! database.
//!
//! Safety comes first: an address is never banned when it is loopback or
//! link-local, one of this server's own addresses, a trusted reverse proxy
//! (banning Cloudflare would take every site offline), on the allowlist or
//! `protect.never_ban`, or currently connected over SSH — the administrator
//! must never lock themselves out.

use std::{
    collections::HashSet,
    io::Write,
    net::IpAddr,
    process::{Command, Stdio},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex, PoisonError,
    },
    time::{Duration, Instant},
};

use stolasedr_core::{allowlist::Allowlist, config::Config, net, procscan};
use tracing::{info, warn};

const TABLE: &str = "stolasedr";

/// Why an address was not banned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    SpecialAddress,
    OwnAddress,
    TrustedProxy,
    Allowlisted,
    NeverBan,
    ActiveSshSession,
    FirewallUnavailable,
}

impl Refusal {
    pub fn describe(&self) -> &'static str {
        match self {
            Refusal::SpecialAddress => "loopback or link-local address",
            Refusal::OwnAddress => "address of this server",
            Refusal::TrustedProxy => "trusted reverse proxy",
            Refusal::Allowlisted => "address is allowlisted",
            Refusal::NeverBan => "listed in protect.never_ban",
            Refusal::ActiveSshSession => "address has an open SSH session",
            Refusal::FirewallUnavailable => "nftables is not available",
        }
    }
}

/// Normalises IPv4-mapped IPv6 addresses to plain IPv4.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        IpAddr::V4(_) => ip,
    }
}

/// Addresses of remote ends of established SSH sessions, plus this host's
/// own addresses seen on local sockets.
fn connected_and_own_addresses() -> (HashSet<IpAddr>, HashSet<IpAddr>) {
    let sockets = procscan::read_tcp_sockets();
    let ssh_ports = sshd_ports(&sockets);
    let mut ssh_peers = HashSet::new();
    let mut own = HashSet::new();
    for s in &sockets {
        if let Some(local) = s.local_ip {
            if !local.is_unspecified() {
                own.insert(canonical(local));
            }
        }
        if s.state == procscan::TCP_ESTABLISHED && ssh_ports.contains(&s.local_port) {
            if let Some(peer) = s.remote_ip {
                ssh_peers.insert(canonical(peer));
            }
        }
    }
    (ssh_peers, own)
}

/// Ports sshd listens on, found through the sockets it owns; 22 when that
/// cannot be determined.
fn sshd_ports(sockets: &[procscan::TcpSocket]) -> HashSet<u16> {
    let listening: Vec<&procscan::TcpSocket> = sockets
        .iter()
        .filter(|s| s.state == procscan::TCP_LISTEN)
        .collect();
    let mut ports = HashSet::new();
    for p in procscan::list_processes() {
        if p.comm != "sshd" {
            continue;
        }
        for s in &listening {
            let inodes = HashSet::from([s.inode]);
            if procscan::process_has_socket(p.pid, &inodes) {
                ports.insert(s.local_port);
            }
        }
    }
    if ports.is_empty() {
        ports.insert(22);
    }
    ports
}

/// Checks every rule that forbids banning `ip`.
pub fn refusal(ip: IpAddr, config: &Config, allow: &Allowlist) -> Option<Refusal> {
    let ip = canonical(ip);
    if net::is_never_bannable(&ip) {
        return Some(Refusal::SpecialAddress);
    }
    let (proxies, _) = net::parse_list(&config.http.trusted_proxies);
    if net::contains_any(&proxies, &ip) {
        return Some(Refusal::TrustedProxy);
    }
    if allow.allows_ip(&ip) {
        return Some(Refusal::Allowlisted);
    }
    let (never, _) = net::parse_list(&config.protect.never_ban);
    if net::contains_any(&never, &ip) {
        return Some(Refusal::NeverBan);
    }
    let (ssh_peers, own) = connected_and_own_addresses();
    if own.contains(&ip) {
        return Some(Refusal::OwnAddress);
    }
    if ssh_peers.contains(&ip) {
        return Some(Refusal::ActiveSshSession);
    }
    None
}

/// Records the outcome of an automatic response on an alert.
pub fn apply_outcome<T: std::fmt::Display>(
    alert: stolasedr_core::alert::Alert,
    outcome: Option<Result<T, String>>,
    done: stolasedr_core::alert::Action,
    done_label: &str,
    s: &stolasedr_core::i18n::Strings,
) -> stolasedr_core::alert::Alert {
    match outcome {
        Some(Ok(value)) => alert
            .with_action(done)
            .with_field(done_label, value.to_string()),
        Some(Err(reason)) => alert.with_field(s.label_auto_response_failed, reason),
        None => alert,
    }
}

/// Ban duration with escalation: four times longer for each earlier ban in
/// the last week, capped.
pub fn ban_minutes(base: u64, max: u64, previous_bans: u32) -> u64 {
    let factor = 4u64.saturating_pow(previous_bans.min(10));
    base.saturating_mul(factor).min(max).max(1)
}

pub struct Firewall {
    available: AtomicBool,
    /// The collective blocklist as last applied, with expiry, so that it can
    /// be restored when the table is rebuilt.
    pool: Mutex<Vec<(IpAddr, Instant)>>,
}

fn nft(script: &str) -> Result<(), String> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("cannot run nft: {e}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .map_err(|e| format!("cannot write to nft: {e}"))?;
    }
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_owned())
    }
}

/// The ban table. Its chains run before the usual filter priority and a drop
/// is final in nftables, so an `accept` in ufw, firewalld or iptables rules
/// cannot let a banned address through. The forward chain covers traffic to
/// Docker and other containers, which never passes the input hook.
fn create_table() -> Result<(), String> {
    let _ = nft(&format!("delete table inet {TABLE}\n"));
    nft(&format!(
        "table inet {TABLE} {{\n\
           set ban4 {{ type ipv4_addr; flags timeout; }}\n\
           set ban6 {{ type ipv6_addr; flags timeout; }}\n\
           set pool4 {{ type ipv4_addr; flags timeout; }}\n\
           set pool6 {{ type ipv6_addr; flags timeout; }}\n\
           chain input {{\n\
             type filter hook input priority -5; policy accept;\n\
             ip saddr @ban4 drop comment \"stolasedr: banned IPv4\"\n\
             ip6 saddr @ban6 drop comment \"stolasedr: banned IPv6\"\n\
             ip saddr @pool4 drop comment \"stolasedr: collective blocklist IPv4\"\n\
             ip6 saddr @pool6 drop comment \"stolasedr: collective blocklist IPv6\"\n\
           }}\n\
           chain forward {{\n\
             type filter hook forward priority -5; policy accept;\n\
             ip saddr @ban4 drop comment \"stolasedr: banned IPv4 to containers\"\n\
             ip6 saddr @ban6 drop comment \"stolasedr: banned IPv6 to containers\"\n\
             ip saddr @pool4 drop comment \"stolasedr: collective blocklist IPv4\"\n\
             ip6 saddr @pool6 drop comment \"stolasedr: collective blocklist IPv6\"\n\
           }}\n\
         }}\n"
    ))
}

/// Flushes both pool sets and fills them again, as one transaction.
fn pool_script(entries: &[(IpAddr, u64)]) -> String {
    let mut script = format!("flush set inet {TABLE} pool4\nflush set inet {TABLE} pool6\n");
    for (set, v4) in [("pool4", true), ("pool6", false)] {
        let elements: Vec<String> = entries
            .iter()
            .map(|(ip, minutes)| (canonical(*ip), minutes))
            .filter(|(ip, _)| ip.is_ipv4() == v4)
            .map(|(ip, minutes)| format!("{ip} timeout {minutes}m"))
            .collect();
        for chunk in elements.chunks(500) {
            script.push_str(&format!(
                "add element inet {TABLE} {set} {{ {} }}\n",
                chunk.join(", ")
            ));
        }
    }
    script
}

fn set_for(ip: &IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(_) => "ban4",
        IpAddr::V6(_) => "ban6",
    }
}

impl Firewall {
    /// Creates the nftables table, dropping any leftover from a previous run.
    /// Blocking.
    pub fn init() -> Self {
        let available = match create_table() {
            Ok(()) => {
                info!("nftables ban table ready");
                true
            }
            Err(e) => {
                warn!("automatic IP bans are unavailable: {e}");
                false
            }
        };
        Self {
            available: AtomicBool::new(available),
            pool: Mutex::new(Vec::new()),
        }
    }

    pub fn available(&self) -> bool {
        self.available.load(Ordering::Relaxed)
    }

    /// Whether the table is still loaded. `nft flush ruleset` (for example
    /// from `systemctl restart nftables`) removes it. Blocking.
    pub fn present(&self) -> bool {
        Command::new("nft")
            .args(["list", "table", "inet", TABLE])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    }

    /// Creates the table again after it was removed, with the collective
    /// blocklist. Blocking.
    pub fn rebuild(&self) -> Result<(), String> {
        let result = create_table();
        self.available.store(result.is_ok(), Ordering::Relaxed);
        result?;
        let now = Instant::now();
        let entries: Vec<(IpAddr, u64)> = self
            .pool
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, until)| *until > now)
            .map(|(ip, until)| (*ip, (until.duration_since(now).as_secs() / 60).max(1)))
            .collect();
        if !entries.is_empty() {
            nft(&pool_script(&entries))?;
        }
        Ok(())
    }

    /// Replaces the collective blocklist in one nftables transaction: the
    /// pool never stands half-applied, and thousands of addresses cost one
    /// `nft` call instead of thousands. The caller has already removed the
    /// addresses that must never be banned. Blocking.
    pub fn set_pool(&self, entries: &[(IpAddr, u64)]) -> Result<(), String> {
        if !self.available() {
            return Err(Refusal::FirewallUnavailable.describe().to_owned());
        }
        nft(&pool_script(entries))?;
        let now = Instant::now();
        *self.pool.lock().unwrap_or_else(PoisonError::into_inner) = entries
            .iter()
            .map(|(ip, minutes)| (*ip, now + Duration::from_secs(minutes * 60)))
            .collect();
        Ok(())
    }

    /// Addresses in the collective blocklist that have not expired.
    pub fn pool_size(&self) -> usize {
        let now = Instant::now();
        self.pool
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .filter(|(_, until)| *until > now)
            .count()
    }

    /// Adds or refreshes a ban. Blocking.
    pub fn ban(&self, ip: IpAddr, minutes: u64) -> Result<(), String> {
        if !self.available() {
            return Err(Refusal::FirewallUnavailable.describe().to_owned());
        }
        let ip = canonical(ip);
        let set = set_for(&ip);
        // Re-adding an element does not update its timeout, so remove first.
        let _ = nft(&format!("delete element inet {TABLE} {set} {{ {ip} }}\n"));
        nft(&format!(
            "add element inet {TABLE} {set} {{ {ip} timeout {minutes}m }}\n"
        ))
    }

    /// Removes a ban. Blocking.
    pub fn unban(&self, ip: IpAddr) -> Result<(), String> {
        if !self.available() {
            return Err(Refusal::FirewallUnavailable.describe().to_owned());
        }
        let ip = canonical(ip);
        match nft(&format!(
            "delete element inet {TABLE} {} {{ {ip} }}\n",
            set_for(&ip)
        )) {
            Ok(()) => Ok(()),
            // Already expired.
            Err(e) if e.contains("No such file") || e.contains("does not exist") => Ok(()),
            Err(e) => Err(e),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_is_replaced_in_one_script() {
        let script = pool_script(&[
            ("203.0.113.5".parse().unwrap(), 60),
            ("::ffff:198.51.100.1".parse().unwrap(), 30),
            ("2001:db8::1".parse().unwrap(), 10),
        ]);
        assert!(
            script.starts_with("flush set inet stolasedr pool4\nflush set inet stolasedr pool6\n")
        );
        assert!(script.contains("pool4 { 203.0.113.5 timeout 60m, 198.51.100.1 timeout 30m }"));
        assert!(script.contains("pool6 { 2001:db8::1 timeout 10m }"));
        assert_eq!(pool_script(&[]).lines().count(), 2);
    }

    #[test]
    fn escalates_ban_duration() {
        assert_eq!(ban_minutes(60, 10_080, 0), 60);
        assert_eq!(ban_minutes(60, 10_080, 1), 240);
        assert_eq!(ban_minutes(60, 10_080, 2), 960);
        assert_eq!(ban_minutes(60, 10_080, 3), 3_840);
        assert_eq!(ban_minutes(60, 10_080, 4), 10_080);
        assert_eq!(ban_minutes(60, 10_080, 40), 10_080);
    }

    #[test]
    fn refuses_special_and_trusted_addresses() {
        let config = Config::default();
        let allow = Allowlist::default();
        assert_eq!(
            refusal("127.0.0.1".parse().unwrap(), &config, &allow),
            Some(Refusal::SpecialAddress)
        );
        assert_eq!(
            refusal("104.22.56.165".parse().unwrap(), &config, &allow),
            Some(Refusal::TrustedProxy)
        );
        let mut allow = Allowlist::default();
        allow
            .add(stolasedr_core::allowlist::Kind::Ip, "198.51.100.7")
            .unwrap();
        assert_eq!(
            refusal("198.51.100.7".parse().unwrap(), &config, &allow),
            Some(Refusal::Allowlisted)
        );
        let mut config = Config::default();
        config.protect.never_ban = vec!["192.0.2.0/24".into()];
        assert_eq!(
            refusal(
                "192.0.2.77".parse().unwrap(),
                &config,
                &Allowlist::default()
            ),
            Some(Refusal::NeverBan)
        );
    }
}
