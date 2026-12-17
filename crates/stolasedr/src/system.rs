//! Server analytics: `stolasedr server` and `stolasedr processes`.

use std::time::Duration;

use anyhow::Result;
use console::style;
use stolasedr_core::{
    alert::truncate_chars,
    allowlist::{self, Allowlist},
    i18n::{EN, RU},
    procscan,
    sysinfo::{self, format_bytes, format_duration, fraction},
    users,
};

use crate::{
    text::{t, RU as RU_TEXT},
    ui,
};

const SAMPLE: Duration = Duration::from_secs(1);

pub async fn server() -> Result<()> {
    let tx = t();
    let net_before = sysinfo::network_counters();
    let sampled_at = std::time::Instant::now();
    let snap = tokio::task::spawn_blocking(|| sysinfo::snapshot(SAMPLE)).await?;
    let net_after = sysinfo::network_counters();
    let secs = sampled_at.elapsed().as_secs_f64().max(0.001);

    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    ui::heading(&format!("{} {hostname}", tx.server));

    ui::row(tx.uptime, format_duration(snap.uptime_secs));
    ui::row(
        tx.cpu,
        format!(
            "{} {:.0}% / {} {}",
            ui::bar(snap.cpu_percent / 100.0),
            snap.cpu_percent,
            snap.cores,
            tx.cores
        ),
    );
    ui::row(
        tx.load,
        format!(
            "{:.2}  {:.2}  {:.2}  (1m 5m 15m)",
            snap.load.0, snap.load.1, snap.load.2
        ),
    );

    let mem = snap.memory;
    ui::row(
        tx.memory,
        format!(
            "{} {} / {} {}",
            ui::bar(mem.used_fraction()),
            format_bytes(mem.used_kb() * 1024),
            format_bytes(mem.total_kb * 1024),
            tx.used
        ),
    );
    if mem.swap_total_kb > 0 {
        let swap_used = mem.swap_total_kb.saturating_sub(mem.swap_free_kb);
        ui::row(
            tx.swap,
            format!(
                "{} {} / {} {}",
                ui::bar(fraction(swap_used, mem.swap_total_kb)),
                format_bytes(swap_used * 1024),
                format_bytes(mem.swap_total_kb * 1024),
                tx.used
            ),
        );
    }

    ui::heading(tx.disks);
    for disk in &snap.disks {
        ui::row(
            &disk.mount,
            format!(
                "{} {} / {} {} ({})",
                ui::bar(disk.used_fraction()),
                format_bytes(disk.used()),
                format_bytes(disk.total),
                tx.used,
                disk.fs_type
            ),
        );
    }

    ui::heading(tx.network);
    for (iface, after) in &net_after {
        let before = net_before.get(iface).copied().unwrap_or(*after);
        ui::row(
            iface,
            format!(
                "↓ {}/s   ↑ {}/s",
                format_bytes((after.rx_bytes.saturating_sub(before.rx_bytes) as f64 / secs) as u64),
                format_bytes((after.tx_bytes.saturating_sub(before.tx_bytes) as f64 / secs) as u64)
            ),
        );
    }

    let sockets = procscan::read_tcp_sockets();
    let count = |state: u8| sockets.iter().filter(|s| s.state == state).count();
    let syn_recv = count(procscan::TCP_SYN_RECV);
    let syn_text = if syn_recv > 100 {
        style(syn_recv.to_string()).red().bold().to_string()
    } else {
        syn_recv.to_string()
    };
    ui::row(
        tx.tcp,
        format!(
            "{} {}, {} {}, {} {}, {syn_text} {}",
            count(procscan::TCP_ESTABLISHED),
            tx.established,
            count(procscan::TCP_LISTEN),
            tx.listening,
            count(procscan::TCP_TIME_WAIT),
            tx.time_wait,
            tx.syn_recv
        ),
    );
    Ok(())
}

pub async fn processes(only_suspicious: bool, limit: usize) -> Result<()> {
    let tx = t();
    // Reason labels follow the CLI language.
    let strings = if std::ptr::eq(tx, &RU_TEXT) { &RU } else { &EN };
    let allow = Allowlist::load(&allowlist::default_path()).unwrap_or_default();
    let sampled = tokio::task::spawn_blocking(|| procscan::sample_usage(SAMPLE)).await?;
    let names = users::user_names();
    let own_pid = std::process::id();

    struct Row {
        pid: u32,
        user: String,
        cpu: f64,
        rss_kb: u64,
        name: String,
        risk: Option<String>,
        command: String,
    }

    let mut rows: Vec<Row> = sampled
        .iter()
        .filter(|(p, _)| !p.is_kernel_thread && p.pid != own_pid)
        .map(|(p, cpu)| {
            let reasons = if allow.allows_process(p.exe.as_deref(), &p.comm) {
                Vec::new()
            } else {
                procscan::assess(p)
            };
            let risk = (!reasons.is_empty()).then(|| {
                reasons
                    .iter()
                    .map(|r| r.label(strings))
                    .collect::<Vec<_>>()
                    .join("; ")
            });
            Row {
                pid: p.pid,
                user: names
                    .get(&p.uid)
                    .cloned()
                    .unwrap_or_else(|| p.uid.to_string()),
                cpu: *cpu,
                rss_kb: p.rss_kb,
                name: p.comm.clone(),
                risk,
                command: if p.cmdline.is_empty() {
                    p.display_name().to_owned()
                } else {
                    p.cmdline.clone()
                },
            }
        })
        .filter(|r| !only_suspicious || r.risk.is_some())
        .collect();

    // Suspicious first, then by CPU, then by memory.
    rows.sort_by(|a, b| {
        b.risk
            .is_some()
            .cmp(&a.risk.is_some())
            .then(b.cpu.total_cmp(&a.cpu))
            .then(b.rss_kb.cmp(&a.rss_kb))
    });

    let total = rows.len();
    let suspicious = rows.iter().filter(|r| r.risk.is_some()).count();
    let table: Vec<Vec<String>> = rows
        .iter()
        .take(limit)
        .map(|r| {
            vec![
                r.pid.to_string(),
                truncate_chars(&r.user, 12),
                format!("{:.1}", r.cpu),
                format!("{:.0}", r.rss_kb as f64 / 1024.0),
                truncate_chars(&r.name, 16),
                match &r.risk {
                    Some(why) => style(truncate_chars(why, 40)).red().bold().to_string(),
                    None => style(tx.ok).green().to_string(),
                },
                truncate_chars(&r.command, 60),
            ]
        })
        .collect();

    if table.is_empty() {
        ui::success(tx.no_suspicious);
        return Ok(());
    }
    ui::table(
        &[
            tx.col_pid,
            tx.col_user,
            tx.col_cpu,
            tx.col_mem,
            tx.col_name,
            tx.col_risk,
            tx.col_command,
        ],
        &table,
    );
    println!();
    ui::hint(&format!(
        "{} {} / {total} {}, {suspicious} {}",
        tx.processes_shown,
        table.len(),
        tx.processes_total,
        tx.processes_suspicious
    ));
    Ok(())
}
