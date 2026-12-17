//! IP networks (CIDR) and the list of well-known reverse proxies.
//!
//! Many sites sit behind Cloudflare or another proxy. Their access logs then
//! show the proxy's address for every request, and an agent that does not
//! know this would blame (and, in protect mode, ban) the proxy itself, which
//! would take the whole site offline. Requests from trusted proxies are
//! attributed to the real client address when the log contains it, and a
//! trusted proxy is never banned.

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    str::FromStr,
};

/// An IPv4 or IPv6 network such as `104.16.0.0/13` or `2606:4700::/32`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Cidr {
    V4 { network: u32, prefix: u8 },
    V6 { network: u128, prefix: u8 },
}

#[derive(Debug, thiserror::Error)]
#[error("'{0}' is not an IP address or CIDR network")]
pub struct CidrError(pub String);

fn mask_v4(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix))
    }
}

fn mask_v6(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - u32::from(prefix))
    }
}

impl FromStr for Cidr {
    type Err = CidrError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        let err = || CidrError(s.to_owned());
        let (addr, prefix) = match s.split_once('/') {
            Some((addr, prefix)) => (addr, Some(prefix.parse::<u8>().map_err(|_| err())?)),
            None => (s, None),
        };
        match addr.parse::<IpAddr>().map_err(|_| err())? {
            IpAddr::V4(ip) => {
                let prefix = prefix.unwrap_or(32);
                if prefix > 32 {
                    return Err(err());
                }
                Ok(Cidr::V4 {
                    network: u32::from(ip) & mask_v4(prefix),
                    prefix,
                })
            }
            IpAddr::V6(ip) => {
                let prefix = prefix.unwrap_or(128);
                if prefix > 128 {
                    return Err(err());
                }
                Ok(Cidr::V6 {
                    network: u128::from(ip) & mask_v6(prefix),
                    prefix,
                })
            }
        }
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Cidr::V4 { network, prefix } => write!(f, "{}/{prefix}", Ipv4Addr::from(*network)),
            Cidr::V6 { network, prefix } => write!(f, "{}/{prefix}", Ipv6Addr::from(*network)),
        }
    }
}

impl Cidr {
    pub fn contains(&self, ip: &IpAddr) -> bool {
        // IPv4-mapped IPv6 addresses (::ffff:1.2.3.4) are treated as IPv4.
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(*ip),
            IpAddr::V4(_) => *ip,
        };
        match (self, ip) {
            (Cidr::V4 { network, prefix }, IpAddr::V4(ip)) => {
                u32::from(ip) & mask_v4(*prefix) == *network
            }
            (Cidr::V6 { network, prefix }, IpAddr::V6(ip)) => {
                u128::from(ip) & mask_v6(*prefix) == *network
            }
            _ => false,
        }
    }
}

/// Parses a list of networks, skipping (and returning) invalid entries.
pub fn parse_list(entries: &[String]) -> (Vec<Cidr>, Vec<String>) {
    let mut networks = Vec::new();
    let mut invalid = Vec::new();
    for entry in entries {
        match entry.parse() {
            Ok(cidr) => networks.push(cidr),
            Err(_) => invalid.push(entry.clone()),
        }
    }
    (networks, invalid)
}

pub fn contains_any(networks: &[Cidr], ip: &IpAddr) -> bool {
    networks.iter().any(|n| n.contains(ip))
}

/// Published Cloudflare edge ranges (https://www.cloudflare.com/ips/).
pub const CLOUDFLARE: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// Default trusted proxies: Cloudflare plus loopback (a local reverse proxy).
pub fn default_trusted_proxies() -> Vec<String> {
    let mut list: Vec<String> = CLOUDFLARE.iter().map(|s| (*s).to_owned()).collect();
    list.push("127.0.0.0/8".to_owned());
    list.push("::1/128".to_owned());
    list
}

/// Addresses that must never be banned regardless of configuration:
/// loopback, link-local, unspecified and multicast.
pub fn is_never_bannable(ip: &IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(*ip),
        IpAddr::V4(_) => *ip,
    };
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_and_matches_networks() {
        let net: Cidr = "104.16.0.0/13".parse().unwrap();
        assert!(net.contains(&ip("104.22.56.165")));
        assert!(!net.contains(&ip("104.24.0.1")));
        let v6: Cidr = "2606:4700::/32".parse().unwrap();
        assert!(v6.contains(&ip("2606:4700:10::6816:1")));
        assert!(!v6.contains(&ip("2001:db8::1")));
        let single: Cidr = "203.0.113.7".parse().unwrap();
        assert!(single.contains(&ip("203.0.113.7")));
        assert!(!single.contains(&ip("203.0.113.8")));
        assert!("10.0.0.0/33".parse::<Cidr>().is_err());
        assert!("bogus".parse::<Cidr>().is_err());
        assert_eq!(net.to_string(), "104.16.0.0/13");
    }

    #[test]
    fn cloudflare_list_is_valid_and_covers_seen_addresses() {
        let (nets, invalid) = parse_list(&default_trusted_proxies());
        assert!(invalid.is_empty());
        for seen in [
            "104.22.56.165",
            "104.22.57.27",
            "172.68.151.67",
            "127.0.0.1",
        ] {
            assert!(contains_any(&nets, &ip(seen)), "{seen}");
        }
        assert!(!contains_any(&nets, &ip("203.0.113.200")));
    }

    #[test]
    fn mapped_addresses_match_ipv4_networks() {
        let net: Cidr = "127.0.0.0/8".parse().unwrap();
        assert!(net.contains(&ip("::ffff:127.0.0.1")));
    }

    #[test]
    fn special_addresses_are_never_bannable() {
        assert!(is_never_bannable(&ip("127.0.0.1")));
        assert!(is_never_bannable(&ip("::1")));
        assert!(is_never_bannable(&ip("fe80::1")));
        assert!(!is_never_bannable(&ip("203.0.113.9")));
    }
}
