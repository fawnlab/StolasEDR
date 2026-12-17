//! Identification of the host the agent runs on.

use std::net::{IpAddr, UdpSocket};

/// How the server introduces itself in alerts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostInfo {
    pub hostname: String,
    /// Address of the interface used for outbound traffic. Behind NAT this is
    /// the private address, which is still useful to tell servers apart.
    pub primary_ip: Option<IpAddr>,
    /// Name given to the server in the panel. It wins over the hostname in
    /// everything the agent shows, with the hostname kept beside it.
    pub panel_name: Option<String>,
}

impl HostInfo {
    /// Detects the host identity. `name_override` (from the configuration)
    /// replaces the kernel hostname when set.
    pub fn detect(name_override: Option<&str>) -> Self {
        Self {
            hostname: Self::detect_name(name_override),
            primary_ip: detect_primary_ip(),
            panel_name: None,
        }
    }

    /// The configured name, or the kernel hostname.
    pub fn detect_name(name_override: Option<&str>) -> String {
        name_override
            .map(str::trim)
            .filter(|n| !n.is_empty())
            .map(str::to_owned)
            .unwrap_or_else(read_hostname)
    }

    /// The name to show: `Panel name (hostname)`, or the hostname alone.
    pub fn display(&self) -> String {
        match &self.panel_name {
            Some(name) if name != &self.hostname => format!("{name} ({})", self.hostname),
            Some(name) => name.clone(),
            None => self.hostname.clone(),
        }
    }
}

/// Longest panel name accepted, in characters.
pub const MAX_NAME_CHARS: usize = 64;

/// Cleans a server name that comes from the network: no control characters
/// (they could rewrite the terminal), collapsed whitespace, bounded length.
/// `None` when nothing printable is left.
pub fn sanitize_name(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let cleaned: String = cleaned.chars().take(MAX_NAME_CHARS).collect();
    let cleaned = cleaned.trim().to_owned();
    (!cleaned.is_empty()).then_some(cleaned)
}

fn read_hostname() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "unknown-host".to_owned())
}

/// Finds the source address the kernel would use to reach the internet.
///
/// `connect` on a UDP socket only performs a route lookup; no packet is sent.
fn detect_primary_ip() -> Option<IpAddr> {
    probe("0.0.0.0:0", "1.1.1.1:53").or_else(|| probe("[::]:0", "[2606:4700:4700::1111]:53"))
}

fn probe(bind: &str, target: &str) -> Option<IpAddr> {
    let socket = UdpSocket::bind(bind).ok()?;
    socket.connect(target).ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_unspecified()).then_some(ip)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn override_wins_over_kernel_hostname() {
        assert_eq!(HostInfo::detect(Some("  prod-db  ")).hostname, "prod-db");
    }

    #[test]
    fn panel_name_is_shown_with_the_hostname() {
        let mut host = HostInfo {
            hostname: "vmi358".into(),
            primary_ip: None,
            panel_name: None,
        };
        assert_eq!(host.display(), "vmi358");
        host.panel_name = Some("Prod API".into());
        assert_eq!(host.display(), "Prod API (vmi358)");
        host.panel_name = Some("vmi358".into());
        assert_eq!(host.display(), "vmi358");
    }

    #[test]
    fn panel_names_are_sanitized() {
        assert_eq!(
            sanitize_name("  Prod\x1b[31m  API\n ").as_deref(),
            Some("Prod [31m API")
        );
        assert_eq!(sanitize_name("\u{7}\t "), None);
        assert_eq!(
            sanitize_name(&"я".repeat(100)).unwrap().chars().count(),
            MAX_NAME_CHARS
        );
    }

    #[test]
    fn blank_override_is_ignored() {
        assert!(!HostInfo::detect(Some("   ")).hostname.trim().is_empty());
    }
}
