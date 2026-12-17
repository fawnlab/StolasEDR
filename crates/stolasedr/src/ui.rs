//! Terminal output helpers. Colours are disabled automatically when output is
//! not a terminal or `NO_COLOR` is set (handled by the `console` crate).

use std::fmt::Display;

use console::{measure_text_width, style, Term};
use stolasedr_core::{
    alert::Severity,
    config::Mode,
    ipc::DaemonStatus,
    sysinfo::{format_bytes, format_duration},
    VERSION,
};

use crate::text::t;

const LABEL_WIDTH: usize = 14;

pub fn success(message: &str) {
    println!("{} {message}", style("✔").green().bold());
}

pub fn info(message: &str) {
    println!("{} {message}", style("•").cyan().bold());
}

pub fn hint(message: &str) {
    println!("{}", style(message).dim());
}

pub fn warn(message: &str) {
    eprintln!("{} {message}", style("!").yellow().bold());
}

pub fn error(message: &str) {
    eprintln!("{} {message}", style("✘").red().bold());
}

/// Logo in a terminal that fits it, a single line otherwise.
pub fn banner() {
    if !crate::logo::print_banner() {
        println!(
            "{} {}",
            style("StolasEDR").color256(46).bold(),
            style(format!("v{VERSION}")).dim()
        );
    }
    println!();
}

pub fn heading(title: &str) {
    println!();
    println!("{}", style(title).bold().underlined());
}

pub fn row(label: &str, value: impl Display) {
    // Pad by visible width so Cyrillic labels line up too.
    let pad = LABEL_WIDTH.saturating_sub(measure_text_width(label));
    println!("  {}{} {value}", style(label).dim(), " ".repeat(pad));
}

pub fn severity_label(severity: Severity) -> String {
    match severity {
        Severity::Info => style("INFO").cyan().to_string(),
        Severity::Warning => style("WARNING").yellow().bold().to_string(),
        Severity::Critical => style("CRITICAL").red().bold().to_string(),
    }
}

/// Ten-segment usage bar coloured by level.
pub fn bar(fraction: f64) -> String {
    let fraction = fraction.clamp(0.0, 1.0);
    let filled = (fraction * 10.0).round() as usize;
    let text = format!("[{}{}]", "#".repeat(filled), ".".repeat(10 - filled));
    if fraction >= 0.9 {
        style(text).red().to_string()
    } else if fraction >= 0.7 {
        style(text).yellow().to_string()
    } else {
        style(text).green().to_string()
    }
}

/// Prints a table with aligned columns. Cells may contain ANSI colours; the
/// last column is cut to the terminal width.
pub fn table(headers: &[&str], rows: &[Vec<String>]) {
    let columns = headers.len();
    let mut widths: Vec<usize> = headers.iter().map(|h| measure_text_width(h)).collect();
    for row in rows {
        for (i, cell) in row.iter().enumerate().take(columns) {
            widths[i] = widths[i].max(measure_text_width(cell));
        }
    }

    if let Some((_, term_width)) = Term::stdout().size_checked() {
        let term_width = term_width as usize;
        let fixed: usize = widths[..columns - 1].iter().map(|w| w + 2).sum();
        if fixed < term_width {
            widths[columns - 1] = widths[columns - 1].min(term_width - fixed);
        }
    }

    let render = |cells: &[String]| {
        let mut line = String::new();
        for (i, cell) in cells.iter().enumerate().take(columns) {
            let width = widths[i];
            let cell = if i == columns - 1 && measure_text_width(cell) > width {
                console::truncate_str(cell, width, "…").into_owned()
            } else {
                cell.clone()
            };
            line.push_str(&cell);
            if i + 1 < columns {
                line.push_str(&" ".repeat(width.saturating_sub(measure_text_width(&cell)) + 2));
            }
        }
        line
    };

    let header_cells: Vec<String> = headers.iter().map(|h| h.to_string()).collect();
    println!("{}", style(render(&header_cells)).bold());
    for row in rows {
        println!("{}", render(row));
    }
}

pub fn print_status(s: &DaemonStatus) {
    let tx = t();
    banner();
    row(tx.agent, style(tx.running).green().bold());
    row(tx.version, &s.version);
    row(tx.pid, s.pid);
    row(
        tx.uptime,
        format!(
            "{} ({} {})",
            format_duration(s.uptime_secs),
            tx.since,
            s.started_at.format("%Y-%m-%d %H:%M UTC")
        ),
    );
    row(
        tx.host,
        if s.display_name.is_empty() {
            &s.hostname
        } else {
            &s.display_name
        },
    );
    row(tx.ip, s.primary_ip.as_deref().unwrap_or(tx.unknown));
    row(
        tx.mode,
        match s.mode {
            Mode::Monitor => style(tx.mode_monitor).cyan(),
            Mode::Protect => style(tx.mode_protect).magenta(),
        },
    );
    row(
        tx.language,
        format!("{} ({})", s.language.native_name(), s.language.code()),
    );
    row(
        tx.telegram,
        if s.telegram_enabled {
            style(tx.enabled).green()
        } else if s.cloud.url.is_some() && s.account.server_id.is_some() {
            style(tx.telegram_via_panel).dim()
        } else {
            style(tx.telegram_disabled_hint).yellow()
        },
    );
    row(
        tx.bot,
        if s.telegram_admins > 0 {
            format!("{} {}", tx.bot_admins, s.telegram_admins)
        } else {
            tx.bot_off.to_owned()
        },
    );
    let failed = if s.alerts_failed > 0 {
        style(format!("{} {}", s.alerts_failed, tx.failed))
            .red()
            .to_string()
    } else {
        format!("0 {}", tx.failed)
    };
    row(
        tx.alerts,
        format!(
            "{} {}, {} {}, {failed}",
            s.alerts_sent, tx.sent, s.alerts_suppressed, tx.suppressed
        ),
    );
    row(tx.cloud, cloud_line(s));
    if let Some(sub) = &s.cloud.subscription {
        let strings = s.language.strings();
        let text = sub.describe(strings);
        row(
            strings.subscription,
            if sub.needs_attention() {
                style(text).yellow()
            } else {
                style(text).green()
            },
        );
    }
    if s.cloud.url.is_some() && s.account.server_id.is_some() {
        let rights = match stolasedr_core::api::panel_preset_name(&s.panel_commands) {
            Some(name) => format!("{name} ({})", s.panel_commands.join(", ")),
            None => format!("{} ({})", tx.panel_custom, s.panel_commands.join(", ")),
        };
        row(tx.panel_rights, rights);
    }
    if s.active_bans > 0 {
        row(tx.blocked, s.active_bans);
    }
    if let Some(score) = s.security_score {
        let text = format!("{score}/100 (stolasedr audit)");
        row(
            tx.security,
            match score {
                90..=100 => style(text).green(),
                60..=89 => style(text).yellow(),
                _ => style(text).red(),
            },
        );
    }
    row(tx.memory, format_bytes(s.memory_rss_kb * 1024));
    row(
        tx.yara,
        match s.yara_rules {
            Some(n) => format!("{n} {}", tx.rules),
            None => tx.not_available.to_owned(),
        },
    );
    row(tx.config, &s.config_path);

    if !s.detectors.is_empty() {
        heading(tx.detectors);
        for d in &s.detectors {
            let state = if d.enabled {
                style("on ").green().bold()
            } else {
                style("off").dim()
            };
            let when = d
                .last_run
                .map(|t| format!(" · {}", t.format("%H:%M:%S UTC")))
                .unwrap_or_default();
            row(
                &d.name,
                format!("{state} {}{}", d.detail, style(when).dim()),
            );
        }
    }
}

/// "connected, last heartbeat 42 s ago, server "Prod API"" and the like.
fn cloud_line(s: &DaemonStatus) -> String {
    let tx = t();
    if s.cloud.url.is_none() {
        return style(tx.cloud_not_connected).dim().to_string();
    }
    if s.account.server_id.is_none() {
        return style(tx.cloud_not_enrolled).yellow().to_string();
    }
    let name = s
        .panel_name
        .as_deref()
        .map(|n| format!(", \"{n}\""))
        .unwrap_or_default();
    match (&s.cloud.last_contact, &s.cloud.last_error) {
        (_, Some(error)) => style(format!("{} {error}", tx.cloud_offline))
            .red()
            .to_string(),
        (Some(at), None) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as i64);
            let ago = (now - at.timestamp()).max(0);
            style(format!(
                "{} {ago} {}{name}",
                tx.cloud_connected, tx.cloud_ago
            ))
            .green()
            .to_string()
        }
        (None, None) => style(format!("{}{name}", tx.cloud_waiting))
            .yellow()
            .to_string(),
    }
}

pub fn print_not_running() {
    let tx = t();
    banner();
    row(tx.agent, style(tx.not_running).red().bold());
    println!();
    hint(tx.start_hint);
}

/// Strips Telegram HTML so a report can be printed in the terminal.
pub fn html_to_text(html: &str) -> String {
    let mut out = String::with_capacity(html.len());
    let mut in_tag = false;
    for ch in html.chars() {
        match ch {
            '<' => in_tag = true,
            '>' if in_tag => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_html_to_text() {
        assert_eq!(
            html_to_text("<b>Hi</b> &lt;x&gt; &amp; <code>y</code>"),
            "Hi <x> & y"
        );
    }
}
