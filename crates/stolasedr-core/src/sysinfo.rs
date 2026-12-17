//! Server metrics read straight from `/proc` and `statvfs(3)`, without
//! external tools. Used by the CLI, the daily report and the Telegram bot.

use std::{
    collections::{BTreeMap, HashSet},
    ffi::CString,
    fs,
    time::Duration,
};

/// Aggregate CPU counters from the first line of `/proc/stat`.
#[derive(Debug, Clone, Copy, Default)]
pub struct CpuTimes {
    pub total: u64,
    pub idle: u64,
}

pub fn cpu_times() -> CpuTimes {
    let Ok(stat) = fs::read_to_string("/proc/stat") else {
        return CpuTimes::default();
    };
    let Some(line) = stat.lines().next() else {
        return CpuTimes::default();
    };
    // cpu user nice system idle iowait irq softirq steal [guest guest_nice]
    // Guest time is already included in user/nice, so only the first eight
    // values are summed.
    let values: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .take(8)
        .filter_map(|v| v.parse().ok())
        .collect();
    if values.len() < 5 {
        return CpuTimes::default();
    }
    CpuTimes {
        total: values.iter().sum(),
        idle: values[3] + values[4],
    }
}

/// CPU usage in percent between two samples.
pub fn cpu_usage(before: CpuTimes, after: CpuTimes) -> f64 {
    let total = after.total.saturating_sub(before.total);
    let idle = after.idle.saturating_sub(before.idle);
    if total == 0 {
        return 0.0;
    }
    100.0 * (total - idle.min(total)) as f64 / total as f64
}

pub fn cpu_count() -> usize {
    fs::read_to_string("/proc/stat")
        .map(|s| {
            s.lines()
                .filter(|l| {
                    l.starts_with("cpu") && l.as_bytes().get(3).is_some_and(u8::is_ascii_digit)
                })
                .count()
        })
        .unwrap_or(0)
        .max(1)
}

pub fn load_average() -> (f64, f64, f64) {
    let text = fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let mut values = text
        .split_whitespace()
        .filter_map(|v| v.parse::<f64>().ok());
    (
        values.next().unwrap_or(0.0),
        values.next().unwrap_or(0.0),
        values.next().unwrap_or(0.0),
    )
}

pub fn uptime_secs() -> u64 {
    fs::read_to_string("/proc/uptime")
        .ok()
        .and_then(|s| s.split_whitespace().next()?.parse::<f64>().ok())
        .map(|v| v as u64)
        .unwrap_or(0)
}

/// Memory figures in kilobytes.
#[derive(Debug, Clone, Copy, Default)]
pub struct Memory {
    pub total_kb: u64,
    pub available_kb: u64,
    pub swap_total_kb: u64,
    pub swap_free_kb: u64,
}

impl Memory {
    pub fn used_kb(&self) -> u64 {
        self.total_kb.saturating_sub(self.available_kb)
    }

    pub fn used_fraction(&self) -> f64 {
        fraction(self.used_kb(), self.total_kb)
    }
}

pub fn memory() -> Memory {
    let text = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let mut values: BTreeMap<&str, u64> = BTreeMap::new();
    for line in text.lines() {
        if let Some((key, rest)) = line.split_once(':') {
            if let Some(v) = rest.split_whitespace().next().and_then(|v| v.parse().ok()) {
                values.insert(key, v);
            }
        }
    }
    let get = |k: &str| values.get(k).copied().unwrap_or(0);
    Memory {
        total_kb: get("MemTotal"),
        available_kb: get("MemAvailable"),
        swap_total_kb: get("SwapTotal"),
        swap_free_kb: get("SwapFree"),
    }
}

/// Resident memory of the calling process in kilobytes.
pub fn own_rss_kb() -> u64 {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("VmRSS:"))
                .and_then(|v| v.split_whitespace().next()?.parse().ok())
        })
        .unwrap_or(0)
}

#[derive(Debug, Clone)]
pub struct Disk {
    pub mount: String,
    pub fs_type: String,
    pub total: u64,
    pub available: u64,
}

impl Disk {
    pub fn used(&self) -> u64 {
        self.total.saturating_sub(self.available)
    }

    pub fn used_fraction(&self) -> f64 {
        fraction(self.used(), self.total)
    }
}

/// Filesystems that store data on a real device.
const REAL_FILESYSTEMS: &[&str] = &[
    "ext2", "ext3", "ext4", "xfs", "btrfs", "zfs", "f2fs", "vfat", "jfs", "reiserfs",
];

pub fn disks() -> Vec<Disk> {
    let text = fs::read_to_string("/proc/mounts").unwrap_or_default();
    let mut seen_devices = HashSet::new();
    let mut disks = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 3 || !REAL_FILESYSTEMS.contains(&fields[2]) {
            continue;
        }
        // Bind mounts and snaps show the same device several times.
        if !seen_devices.insert(fields[0].to_owned()) {
            continue;
        }
        let mount = fields[1].replace("\\040", " ");
        let Some((total, available)) = statvfs(&mount) else {
            continue;
        };
        disks.push(Disk {
            mount,
            fs_type: fields[2].to_owned(),
            total,
            available,
        });
    }
    disks
}

/// Total and available bytes of the filesystem holding `path`.
// statvfs field types differ between architectures; the casts are no-ops on
// 64-bit targets only.
#[allow(clippy::unnecessary_cast)]
fn statvfs(path: &str) -> Option<(u64, u64)> {
    let c_path = CString::new(path).ok()?;
    // SAFETY: `statvfs` only writes into the zero-initialised struct we pass
    // and reads the NUL-terminated path, which outlives the call.
    let mut stat: libc::statvfs = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), &mut stat) };
    if rc != 0 {
        return None;
    }
    let block = stat.f_frsize as u64;
    Some((stat.f_blocks as u64 * block, stat.f_bavail as u64 * block))
}

/// Received bytes, transmitted bytes and received packets per network
/// interface, loopback excluded.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetCounters {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
}

pub fn network_counters() -> BTreeMap<String, NetCounters> {
    let text = fs::read_to_string("/proc/net/dev").unwrap_or_default();
    parse_net_dev(&text)
}

fn parse_net_dev(text: &str) -> BTreeMap<String, NetCounters> {
    text.lines()
        .skip(2)
        .filter_map(|line| {
            let (name, rest) = line.split_once(':')?;
            let name = name.trim();
            if name == "lo" {
                return None;
            }
            let v: Vec<u64> = rest
                .split_whitespace()
                .filter_map(|x| x.parse().ok())
                .collect();
            Some((
                name.to_owned(),
                NetCounters {
                    rx_bytes: *v.first()?,
                    rx_packets: *v.get(1)?,
                    tx_bytes: *v.get(8)?,
                },
            ))
        })
        .collect()
}

/// Sum over all interfaces.
pub fn total_network(counters: &BTreeMap<String, NetCounters>) -> NetCounters {
    counters
        .values()
        .fold(NetCounters::default(), |acc, c| NetCounters {
            rx_bytes: acc.rx_bytes + c.rx_bytes,
            tx_bytes: acc.tx_bytes + c.tx_bytes,
            rx_packets: acc.rx_packets + c.rx_packets,
        })
}

/// Point-in-time overview of the server.
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub cpu_percent: f64,
    pub cores: usize,
    pub load: (f64, f64, f64),
    pub memory: Memory,
    pub disks: Vec<Disk>,
    pub uptime_secs: u64,
}

/// Takes a snapshot, sampling CPU usage over `sample`. Blocks the thread.
pub fn snapshot(sample: Duration) -> Snapshot {
    let before = cpu_times();
    std::thread::sleep(sample);
    let after = cpu_times();
    Snapshot {
        cpu_percent: cpu_usage(before, after),
        cores: cpu_count(),
        load: load_average(),
        memory: memory(),
        disks: disks(),
        uptime_secs: uptime_secs(),
    }
}

pub fn fraction(part: u64, total: u64) -> f64 {
    if total == 0 {
        0.0
    } else {
        part as f64 / total as f64
    }
}

/// Formats a byte count with binary units: `512 B`, `3.4 MB`, `1.2 GB`.
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// Formats seconds as a compact duration: `3d 4h`, `5h 12m`, `42s`.
pub fn format_duration(total_secs: u64) -> String {
    let days = total_secs / 86_400;
    let hours = total_secs % 86_400 / 3_600;
    let minutes = total_secs % 3_600 / 60;
    let seconds = total_secs % 60;
    match (days, hours, minutes) {
        (0, 0, 0) => format!("{seconds}s"),
        (0, 0, m) => format!("{m}m {seconds}s"),
        (0, h, m) => format!("{h}h {m}m"),
        (d, h, _) => format!("{d}d {h}h"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_cpu_usage() {
        let a = CpuTimes {
            total: 1000,
            idle: 800,
        };
        let b = CpuTimes {
            total: 1100,
            idle: 850,
        };
        assert!((cpu_usage(a, b) - 50.0).abs() < f64::EPSILON);
        assert_eq!(cpu_usage(a, a), 0.0);
    }

    #[test]
    fn parses_net_dev() {
        let text = "Inter-|   Receive                                                |  Transmit\n \
face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n    \
lo: 100 2 0 0 0 0 0 0 100 2 0 0 0 0 0 0\n  \
eth0: 5000 40 0 0 0 0 0 0 7000 30 0 0 0 0 0 0\n";
        let counters = parse_net_dev(text);
        assert_eq!(counters.len(), 1);
        assert_eq!(
            counters["eth0"],
            NetCounters {
                rx_bytes: 5000,
                rx_packets: 40,
                tx_bytes: 7000
            }
        );
    }

    #[test]
    fn formats_values() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KB");
        assert_eq!(format_bytes(5 * 1024 * 1024 * 1024), "5.0 GB");
        assert_eq!(format_duration(42), "42s");
        assert_eq!(format_duration(125), "2m 5s");
        assert_eq!(format_duration(3 * 3600 + 120), "3h 2m");
        assert_eq!(format_duration(2 * 86_400 + 5 * 3600), "2d 5h");
    }
}
