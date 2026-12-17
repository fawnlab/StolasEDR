//! Telegram command bot — a thin client of the agent API (`crate::api`).
//!
//! The bot only parses commands into [`ApiRequest`]s and renders the
//! structured [`ApiResponse`]s as chat messages; the admin panel will use the
//! very same API. Security model:
//!
//! * only messages from the configured chat **and** from a Telegram user id
//!   listed in `telegram.admin_user_ids` are considered; everything else is
//!   ignored silently;
//! * read-only commands answer immediately;
//! * actions need an inline "Confirm" tap and then the PIN in a separate
//!   message, which the bot deletes from the chat;
//! * five wrong PINs lock actions for 15 minutes and raise an alert; every
//!   executed action is recorded by the API layer;
//! * there is deliberately no command that runs arbitrary shell commands.
//!
//! Telegram delivers a bot's updates to a single consumer, so each server
//! needs its own bot token.

use std::{
    fmt::Write as _,
    sync::Arc,
    time::{Duration, Instant},
};

use stolasedr_core::{
    alert::{escape_html, truncate_chars, Alert, AlertKind, Severity},
    allowlist::Kind as AllowKind,
    api::{ApiRequest, ApiResponse, Origin},
    audit::{AuditReport, Status as CheckStatus},
    config::Telegram,
    i18n::Strings,
    pin,
    sysinfo::{format_bytes, format_duration},
    telegram::{CallbackQuery, InlineKeyboard, Message, TelegramClient, TelegramError},
};
use tracing::{info, warn};

use crate::{api, daemon::Daemon};

const POLL_TIMEOUT_SECS: u64 = 50;
const CONFIRM_TTL: Duration = Duration::from_secs(120);
const MAX_PIN_FAILURES: u32 = 5;
const PIN_LOCKOUT: Duration = Duration::from_secs(15 * 60);
const MAX_LINES: usize = 40;

/// Commands shown in the Telegram client's menu.
const MENU: &[(&str, &str)] = &[
    ("status", "Agent status"),
    ("audit", "Security audit"),
    ("server", "CPU, memory, disks"),
    ("processes", "Top processes"),
    ("suspicious", "Suspicious processes"),
    ("events", "Recent alerts"),
    ("bans", "Blocked addresses"),
    ("users", "User accounts"),
    ("quarantine", "Quarantined files"),
    ("report", "Activity report"),
    ("scan", "Full file scan now"),
    ("help", "All commands"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    Help,
    /// A read-only API call.
    Query(ApiRequest),
    /// An API action that needs confirmation and the PIN.
    Action(ApiRequest),
    /// Known command with missing or invalid arguments.
    Usage(&'static str),
    Unknown,
}

fn parse_command(text: &str) -> Command {
    let text = text.trim();
    let (head, arg) = match text.split_once(char::is_whitespace) {
        Some((head, rest)) => (head, rest.trim()),
        None => (text, ""),
    };
    // `/status@MyBot` → `status`
    let name = head
        .trim_start_matches('/')
        .split('@')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    let action = |usage: &'static str, make: &dyn Fn(String) -> ApiRequest| {
        if arg.is_empty() {
            Command::Usage(usage)
        } else {
            Command::Action(make(arg.to_owned()))
        }
    };
    match name.as_str() {
        "start" | "help" => Command::Help,
        "status" => Command::Query(ApiRequest::Status),
        "server" => Command::Query(ApiRequest::Server),
        "processes" | "top" => Command::Query(ApiRequest::Processes {
            suspicious_only: false,
            limit: 20,
        }),
        "suspicious" => Command::Query(ApiRequest::Processes {
            suspicious_only: true,
            limit: 20,
        }),
        "events" => Command::Query(ApiRequest::Events {
            limit: 15,
            before_id: None,
            min_severity: None,
        }),
        "users" => Command::Query(ApiRequest::Users {
            include_system: false,
        }),
        "quarantine" => Command::Query(ApiRequest::Quarantine),
        "bans" => Command::Query(ApiRequest::Bans),
        "report" => Command::Query(ApiRequest::Report),
        "audit" => Command::Query(ApiRequest::Audit),
        "scan" => Command::Query(ApiRequest::Scan),
        "qadd" => action("/qadd /path/to/file", &|path| ApiRequest::QuarantineAdd {
            path,
        }),
        "qrestore" => action("/qrestore <id>", &|id| ApiRequest::QuarantineRestore {
            id,
            allowlist: false,
        }),
        "qdelete" => action("/qdelete <id>", &|id| ApiRequest::QuarantineDelete { id }),
        "allowhash" => action("/allowhash <sha256>", &|value| ApiRequest::AllowAdd {
            kind: AllowKind::Hash,
            value,
        }),
        "allowip" => action("/allowip <ip>", &|value| ApiRequest::AllowAdd {
            kind: AllowKind::Ip,
            value,
        }),
        "lock" => action("/lock <user>", &|user| ApiRequest::LockUser { user }),
        "unlock" => action("/unlock <user>", &|user| ApiRequest::UnlockUser { user }),
        "deluser" => action("/deluser <user>", &|user| ApiRequest::DeleteUser {
            user,
            remove_home: false,
        }),
        "kill" => match arg.parse::<u32>() {
            Ok(pid) => Command::Action(ApiRequest::KillProcess { pid }),
            Err(_) => Command::Usage("/kill <pid>"),
        },
        "ban" => {
            let mut parts = arg.split_whitespace();
            match (parts.next(), parts.next().map(str::parse::<u64>)) {
                (Some(ip), None) => Command::Action(ApiRequest::BanIp {
                    ip: ip.to_owned(),
                    minutes: None,
                }),
                (Some(ip), Some(Ok(minutes))) if minutes > 0 => {
                    Command::Action(ApiRequest::BanIp {
                        ip: ip.to_owned(),
                        minutes: Some(minutes),
                    })
                }
                _ => Command::Usage("/ban <ip> [minutes]"),
            }
        }
        "unban" => action("/unban <ip>", &|ip| ApiRequest::UnbanIp { ip }),
        _ => Command::Unknown,
    }
}

fn touches_account(request: &ApiRequest) -> bool {
    matches!(
        request,
        ApiRequest::LockUser { .. } | ApiRequest::DeleteUser { .. }
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    AwaitConfirm,
    AwaitPin,
}

#[derive(Debug, Clone)]
struct Pending {
    request: ApiRequest,
    nonce: u64,
    stage: Stage,
    user: i64,
    expires: Instant,
    message_id: i64,
}

/// Fields that require the bot to restart when they change.
fn identity(t: &Telegram) -> (String, String, bool, Vec<i64>) {
    (
        t.bot_token.clone(),
        t.chat_id.clone(),
        t.commands_enabled,
        t.admin_user_ids.clone(),
    )
}

pub async fn run(daemon: Arc<Daemon>) {
    let mut warned_chat = false;
    loop {
        let config = daemon.config();
        let t = &config.telegram;
        if !(t.enabled && t.commands_enabled && !t.admin_user_ids.is_empty()) {
            tokio::time::sleep(Duration::from_secs(60)).await;
            continue;
        }
        let client = match TelegramClient::new(&t.bot_token, &t.chat_id) {
            Ok(client) => client,
            Err(e) => {
                warn!("Telegram bot disabled: {e}");
                tokio::time::sleep(Duration::from_secs(300)).await;
                continue;
            }
        };
        let Some(chat) = client.chat_id_number() else {
            if !warned_chat {
                warn!(
                    "Telegram commands need a numeric chat id, not @channel; commands are disabled"
                );
                warned_chat = true;
            }
            tokio::time::sleep(Duration::from_secs(300)).await;
            continue;
        };

        let mut bot = Bot {
            daemon: Arc::clone(&daemon),
            client,
            chat,
            admins: t.admin_user_ids.clone(),
            pending: None,
            pin_failures: 0,
            locked_until: None,
            next_nonce: 1,
        };
        bot.serve(identity(t)).await;
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

struct Bot {
    daemon: Arc<Daemon>,
    client: TelegramClient,
    chat: i64,
    admins: Vec<i64>,
    pending: Option<Pending>,
    pin_failures: u32,
    locked_until: Option<Instant>,
    next_nonce: u64,
}

impl Bot {
    fn strings(&self) -> &'static Strings {
        self.daemon.config().general.language.strings()
    }

    /// Runs until the Telegram settings change.
    async fn serve(&mut self, started_with: (String, String, bool, Vec<i64>)) {
        if let Err(e) = self.client.set_my_commands(MENU).await {
            warn!("cannot register bot commands: {e}");
        }
        // Skip commands sent while the agent was down: acting on stale
        // instructions would be surprising.
        let mut offset = match self.client.get_updates(Some(-1), 0).await {
            Ok(updates) => updates.last().map(|u| u.update_id + 1),
            Err(_) => None,
        };
        info!(admins = self.admins.len(), "Telegram command bot started");

        loop {
            if identity(&self.daemon.config().telegram) != started_with {
                info!("Telegram settings changed, restarting the command bot");
                return;
            }
            let updates = match self.client.get_updates(offset, POLL_TIMEOUT_SECS).await {
                Ok(updates) => updates,
                Err(TelegramError::Api { code: 409, .. }) => {
                    warn!("another program is reading this bot's updates; use a separate bot per server");
                    tokio::time::sleep(Duration::from_secs(60)).await;
                    continue;
                }
                Err(TelegramError::Api { code: 401, .. }) => {
                    warn!("bot token rejected by Telegram; command bot paused until the token changes");
                    tokio::time::sleep(Duration::from_secs(300)).await;
                    continue;
                }
                Err(e) => {
                    warn!("Telegram polling failed: {e}");
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }
            };
            for update in updates {
                offset = Some(update.update_id + 1);
                if let Some(message) = update.message {
                    self.on_message(message).await;
                } else if let Some(callback) = update.callback_query {
                    self.on_callback(callback).await;
                }
            }
        }
    }

    fn authorized(&self, chat: i64, user: Option<i64>) -> bool {
        chat == self.chat && user.is_some_and(|u| self.admins.contains(&u))
    }

    async fn reply(&self, text: &str) {
        if let Err(e) = self.client.send_message(text, None).await {
            warn!("cannot send bot reply: {e}");
        }
    }

    async fn on_message(&mut self, message: Message) {
        let user = message.from.as_ref().map(|u| u.id);
        if !self.authorized(message.chat.id, user) {
            return;
        }
        let Some(text) = message.text.as_deref() else {
            return;
        };
        let user = user.unwrap_or_default();

        let awaiting_pin = self
            .pending
            .as_ref()
            .is_some_and(|p| p.stage == Stage::AwaitPin && p.user == user);
        if awaiting_pin && !text.starts_with('/') {
            // The PIN must not stay in the chat history.
            let _ = self.client.delete_message(message.message_id).await;
            self.on_pin(text.to_owned()).await;
            return;
        }
        if !text.starts_with('/') {
            return;
        }

        let s = self.strings();
        match parse_command(text) {
            Command::Help => self.reply(s.bot_help).await,
            Command::Query(request) => {
                let response =
                    api::handle(&self.daemon, request, Origin::Telegram { user_id: user }).await;
                self.reply(&render(&response, s)).await;
            }
            Command::Usage(usage) => {
                self.reply(&format!(
                    "{} <code>{}</code>",
                    s.bot_usage,
                    escape_html(usage)
                ))
                .await;
            }
            Command::Unknown => self.reply(s.bot_unknown).await,
            Command::Action(request) => self.request_confirmation(request, user).await,
        }
    }

    async fn request_confirmation(&mut self, request: ApiRequest, user: i64) {
        let s = self.strings();
        if self.daemon.config().telegram.action_pin_hash.is_empty() {
            self.reply(s.bot_dangerous_disabled).await;
            return;
        }
        if self.locked_until.is_some_and(|t| Instant::now() < t) {
            self.reply(s.bot_pin_locked).await;
            return;
        }
        let nonce = self.next_nonce;
        self.next_nonce += 1;
        let mut text = format!(
            "⚠️ {}\n<code>{}</code>",
            s.bot_confirm,
            escape_html(&request.describe())
        );
        if touches_account(&request) {
            let _ = write!(text, "\n\n{}", s.bot_own_account_warning);
        }
        let ok = format!("ok:{nonce}");
        let no = format!("no:{nonce}");
        let confirm_label = format!("✅ {}", s.bot_button_confirm);
        let cancel_label = format!("✖ {}", s.bot_button_cancel);
        let keyboard = InlineKeyboard::row(&[
            (confirm_label.as_str(), ok.as_str()),
            (cancel_label.as_str(), no.as_str()),
        ]);
        match self.client.send_message(&text, Some(&keyboard)).await {
            Ok(sent) => {
                self.pending = Some(Pending {
                    request,
                    nonce,
                    stage: Stage::AwaitConfirm,
                    user,
                    expires: Instant::now() + CONFIRM_TTL,
                    message_id: sent.message_id,
                });
            }
            Err(e) => warn!("cannot send confirmation request: {e}"),
        }
    }

    async fn on_callback(&mut self, callback: CallbackQuery) {
        let chat = callback
            .message
            .as_ref()
            .map(|m| m.chat.id)
            .unwrap_or_default();
        let _ = self.client.answer_callback(&callback.id, None).await;
        if !self.authorized(chat, Some(callback.from.id)) {
            return;
        }
        let s = self.strings();
        let Some((verb, nonce)) = callback.data.as_deref().and_then(|d| d.split_once(':')) else {
            return;
        };
        let Some(pending) = self.pending.clone() else {
            return;
        };
        if nonce.parse::<u64>().ok() != Some(pending.nonce)
            || pending.user != callback.from.id
            || pending.stage != Stage::AwaitConfirm
        {
            return;
        }
        if Instant::now() > pending.expires {
            self.pending = None;
            let _ = self
                .client
                .edit_message(pending.message_id, s.bot_expired, None)
                .await;
            return;
        }
        if verb == "ok" {
            let text = format!(
                "⚠️ {}\n<code>{}</code>\n\n🔑 {}",
                s.bot_confirm,
                escape_html(&pending.request.describe()),
                s.bot_enter_pin
            );
            let _ = self
                .client
                .edit_message(pending.message_id, &text, None)
                .await;
            if let Some(p) = self.pending.as_mut() {
                p.stage = Stage::AwaitPin;
                p.expires = Instant::now() + CONFIRM_TTL;
            }
        } else {
            self.pending = None;
            let _ = self
                .client
                .edit_message(pending.message_id, s.bot_cancelled, None)
                .await;
        }
    }

    async fn on_pin(&mut self, entered: String) {
        let s = self.strings();
        let Some(pending) = self.pending.take() else {
            return;
        };
        if Instant::now() > pending.expires {
            self.reply(s.bot_expired).await;
            return;
        }
        let stored = self.daemon.config().telegram.action_pin_hash;
        let valid = tokio::task::spawn_blocking(move || pin::verify_pin(&entered, &stored))
            .await
            .unwrap_or(false);
        if !valid {
            self.pin_failures += 1;
            if self.pin_failures >= MAX_PIN_FAILURES {
                self.pin_failures = 0;
                self.locked_until = Some(Instant::now() + PIN_LOCKOUT);
                self.reply(s.bot_pin_locked).await;
                let alert = Alert::new(
                    AlertKind::TelegramAction,
                    Severity::Warning,
                    s.title_pin_failures,
                )
                .with_field(s.label_user, pending.user.to_string())
                .with_field(s.label_command, pending.request.describe());
                self.daemon.alert(&alert).await;
            } else {
                // Keep the action pending so the admin can retry.
                self.pending = Some(pending);
                self.reply(s.bot_pin_wrong).await;
            }
            return;
        }
        self.pin_failures = 0;

        let description = pending.request.describe();
        let response = api::handle(
            &self.daemon,
            pending.request,
            Origin::Telegram {
                user_id: pending.user,
            },
        )
        .await;
        let (prefix, detail) = match &response {
            ApiResponse::Done { message } => (s.bot_done, message.clone()),
            ApiResponse::Error { message } => (s.bot_failed, message.clone()),
            other => (s.bot_done, render(other, s)),
        };
        self.reply(&format!(
            "{} <code>{}</code>\n{}",
            prefix,
            escape_html(&description),
            escape_html(&detail)
        ))
        .await;
    }
}

// --- Rendering of API responses ---------------------------------------------

/// Wraps lines in `<pre>` with escaping, keeping the message short.
fn pre(lines: &[String]) -> String {
    let mut body: Vec<String> = lines
        .iter()
        .take(MAX_LINES)
        .map(|l| escape_html(l))
        .collect();
    if lines.len() > MAX_LINES {
        body.push(format!("… +{}", lines.len() - MAX_LINES));
    }
    format!("<pre>{}</pre>", body.join("\n"))
}

fn render(response: &ApiResponse, s: &Strings) -> String {
    match response {
        ApiResponse::Status(st) => {
            let mut out = format!(
                "🟢 <b>{}</b> · <b>{}</b>\nv{} · {} · {} {}\n{} {}",
                s.bot_status_running,
                escape_html(&st.hostname),
                st.version,
                format_duration(st.uptime_secs),
                st.alerts_sent,
                s.bot_alerts_sent,
                s.report_agent_memory,
                format_bytes(st.memory_rss_kb * 1024)
            );
            if let Some(rules) = st.yara_rules {
                let _ = write!(out, " · YARA {rules}");
            }
            let _ = write!(
                out,
                "\n{}: {}",
                s.label_mode,
                if st.protect_active {
                    s.mode_protect
                } else {
                    s.mode_monitor
                }
            );
            if let Some(score) = st.security_score {
                let _ = write!(out, "\n{}: {score}/100", s.report_security_score);
            }
            if st.active_bans > 0 {
                let _ = write!(out, "\n{}: {}", s.report_bans, st.active_bans);
            }
            out.push_str("\n\n");
            for d in &st.detectors {
                let mark = if d.enabled { "✅" } else { "⏸" };
                let _ = writeln!(
                    out,
                    "{mark} <b>{}</b> {}",
                    escape_html(&d.name),
                    escape_html(&d.detail)
                );
            }
            out
        }
        ApiResponse::Server(info) => {
            let mut lines = vec![
                format!(
                    "{:<8} {:.0}% / {} cores",
                    s.report_cpu, info.cpu_percent, info.cores
                ),
                format!(
                    "{:<8} {:.2} {:.2} {:.2}",
                    s.report_load, info.load[0], info.load[1], info.load[2]
                ),
                format!(
                    "{:<8} {} / {}",
                    s.report_memory,
                    format_bytes(info.memory_used_kb * 1024),
                    format_bytes(info.memory_total_kb * 1024)
                ),
            ];
            for d in &info.disks {
                let pct = if d.total_bytes > 0 {
                    d.used_bytes as f64 * 100.0 / d.total_bytes as f64
                } else {
                    0.0
                };
                lines.push(format!(
                    "{:<8} {} {pct:.0}% ({} / {})",
                    s.report_disk,
                    d.mount,
                    format_bytes(d.used_bytes),
                    format_bytes(d.total_bytes)
                ));
            }
            lines.push(format!(
                "TCP      {} est, {} listen, {} syn-recv",
                info.tcp.established, info.tcp.listen, info.tcp.syn_recv
            ));
            lines.push(format!(
                "{:<8} {}",
                s.report_uptime,
                format_duration(info.uptime_secs)
            ));
            format!(
                "🖥 <b>{}</b> · {}\n{}",
                s.report_server,
                escape_html(&info.hostname),
                pre(&lines)
            )
        }
        ApiResponse::Processes(rows) => {
            if rows.is_empty() {
                return s.bot_no_suspicious.to_owned();
            }
            let lines: Vec<String> = rows
                .iter()
                .map(|p| {
                    format!(
                        "{}{:>7} {:<10} {:>5.1}% {:>6}M {}",
                        if p.risks.is_empty() { " " } else { "!" },
                        p.pid,
                        truncate_chars(&p.user, 10),
                        p.cpu_percent,
                        p.rss_kb / 1024,
                        truncate_chars(&p.name, 16)
                    )
                })
                .collect();
            let mut out = format!("⚙️ <b>{}</b>\n{}", s.bot_processes_title, pre(&lines));
            for p in rows.iter().filter(|p| !p.risks.is_empty()).take(5) {
                let why = p
                    .risks
                    .iter()
                    .map(|r| r.label(s))
                    .collect::<Vec<_>>()
                    .join("; ");
                let _ = write!(
                    out,
                    "\n<b>{}</b> {}: {}",
                    p.pid,
                    escape_html(&p.name),
                    escape_html(&why)
                );
            }
            out
        }
        ApiResponse::Events(events) => {
            if events.is_empty() {
                return s.bot_no_events.to_owned();
            }
            let mut out = format!("<b>{}</b>\n", s.bot_events_title);
            for e in events {
                let icon = match e.severity {
                    Severity::Info => "ℹ️",
                    Severity::Warning => "⚠️",
                    Severity::Critical => "🚨",
                };
                let detail = e
                    .fields
                    .first()
                    .map(|(_, v)| truncate_chars(&v.replace('\n', " "), 60))
                    .unwrap_or_default();
                let _ = writeln!(
                    out,
                    "{icon} {} {} <code>{}</code>",
                    e.timestamp.format("%m-%d %H:%M"),
                    escape_html(&e.title),
                    escape_html(&detail)
                );
            }
            out
        }
        ApiResponse::Users(rows) => {
            let lines: Vec<String> = rows
                .iter()
                .map(|u| {
                    let state = if u.locked {
                        s.bot_user_locked
                    } else if u.can_log_in {
                        s.bot_user_can_login
                    } else {
                        s.bot_user_no_login
                    };
                    format!(
                        "{:<14} uid {:<6} {} · {} {} · {} {}",
                        truncate_chars(&u.name, 14),
                        u.uid,
                        state,
                        u.ssh_keys,
                        s.bot_user_keys,
                        u.processes,
                        s.bot_user_processes
                    )
                })
                .collect();
            format!("👤 <b>{}</b>\n{}", s.bot_users_title, pre(&lines))
        }
        ApiResponse::Quarantine(entries) => {
            if entries.is_empty() {
                return s.bot_quarantine_empty.to_owned();
            }
            let lines: Vec<String> = entries
                .iter()
                .map(|e| {
                    format!(
                        "{}  {}  {}",
                        e.id,
                        e.quarantined_at.format("%m-%d %H:%M"),
                        truncate_chars(&e.original_path, 60)
                    )
                })
                .collect();
            format!("📦 <b>{}</b>\n{}", s.bot_quarantine_title, pre(&lines))
        }
        ApiResponse::Bans(bans) => {
            if bans.is_empty() {
                return s.bot_no_bans.to_owned();
            }
            let lines: Vec<String> = bans
                .iter()
                .map(|b| {
                    format!(
                        "{:<39} {} → {} {}",
                        b.ip,
                        b.source,
                        b.expires_at.format("%m-%d %H:%M"),
                        truncate_chars(&b.reason, 30)
                    )
                })
                .collect();
            format!("⛔ <b>{}</b>\n{}", s.bot_bans_title, pre(&lines))
        }
        ApiResponse::Report(report) => report.html.clone(),
        ApiResponse::Audit(report) => render_audit(report, s),
        ApiResponse::Allowlist(list) => {
            let mut lines = Vec::new();
            for (kind, values) in [
                ("path", &list.paths),
                ("hash", &list.hashes),
                ("process", &list.processes),
                ("ip", &list.ips),
            ] {
                lines.extend(values.iter().map(|v| format!("{kind:<8} {v}")));
            }
            pre(&lines)
        }
        ApiResponse::Update(info) => format!(
            "StolasEDR {} → {}",
            escape_html(&info.current),
            escape_html(info.latest.as_deref().unwrap_or("?"))
        ),
        ApiResponse::Done { message } => format!("✅ {}", escape_html(message)),
        ApiResponse::Error { message } => format!("❌ {} {}", s.bot_failed, escape_html(message)),
    }
}

fn render_audit(report: &AuditReport, s: &Strings) -> String {
    let icon = match report.score {
        90..=100 => "🟢",
        60..=89 => "🟡",
        _ => "🔴",
    };
    let mut out = format!(
        "{icon} <b>{}</b>: {}/100 ({})\n",
        s.bot_audit_title, report.score, report.grade
    );
    let mut problems: Vec<_> = report.failing().collect();
    problems.sort_by(|a, b| {
        (b.status == CheckStatus::Fail)
            .cmp(&(a.status == CheckStatus::Fail))
            .then(b.weight.cmp(&a.weight))
    });
    for check in problems {
        let mark = if check.status == CheckStatus::Fail {
            "✖"
        } else {
            "⚠️"
        };
        let _ = write!(
            out,
            "\n{mark} <b>{}</b>\n<i>{}</i>\n{}\n",
            escape_html(&check.title),
            escape_html(&check.detail),
            escape_html(&check.recommendation)
        );
    }
    let passed = report
        .checks
        .iter()
        .filter(|c| c.status == CheckStatus::Pass)
        .count();
    let _ = write!(out, "\n✅ {passed}/{}", report.checks.len());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_commands() {
        assert_eq!(parse_command("/status"), Command::Query(ApiRequest::Status));
        assert_eq!(
            parse_command("/status@StolasEDRBot"),
            Command::Query(ApiRequest::Status)
        );
        assert_eq!(parse_command("/audit"), Command::Query(ApiRequest::Audit));
        assert!(matches!(
            parse_command("/suspicious"),
            Command::Query(ApiRequest::Processes {
                suspicious_only: true,
                ..
            })
        ));
        assert_eq!(
            parse_command("/qadd /var/www/site/my shell.php"),
            Command::Action(ApiRequest::QuarantineAdd {
                path: "/var/www/site/my shell.php".into()
            })
        );
        assert_eq!(
            parse_command("/kill 1234"),
            Command::Action(ApiRequest::KillProcess { pid: 1234 })
        );
        assert_eq!(
            parse_command("/ban 203.0.113.9 30"),
            Command::Action(ApiRequest::BanIp {
                ip: "203.0.113.9".into(),
                minutes: Some(30)
            })
        );
        assert_eq!(
            parse_command("/ban 203.0.113.9 x"),
            Command::Usage("/ban <ip> [minutes]")
        );
        assert_eq!(parse_command("/kill abc"), Command::Usage("/kill <pid>"));
        assert_eq!(parse_command("/lock"), Command::Usage("/lock <user>"));
        assert_eq!(parse_command("/rm -rf /"), Command::Unknown);
    }

    #[test]
    fn every_action_command_is_an_api_action() {
        for text in [
            "/qadd /x",
            "/qrestore a",
            "/qdelete a",
            "/allowhash a",
            "/allowip 1.2.3.4",
            "/lock u",
            "/unlock u",
            "/deluser u",
            "/kill 5",
            "/ban 1.2.3.4",
            "/unban 1.2.3.4",
        ] {
            match parse_command(text) {
                Command::Action(request) => assert!(request.is_action(), "{text}"),
                other => panic!("{text}: {other:?}"),
            }
        }
    }

    #[test]
    fn pre_escapes_and_limits() {
        let lines: Vec<String> = (0..50).map(|i| format!("<{i}>")).collect();
        let text = pre(&lines);
        assert!(text.starts_with("<pre>&lt;0&gt;"));
        assert!(text.contains("… +10"));
    }
}
