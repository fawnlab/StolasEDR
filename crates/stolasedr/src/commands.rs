//! Agent control, Telegram and configuration commands.

use std::process::Command as Process;

use anyhow::{bail, Context, Result};
use dialoguer::{theme::ColorfulTheme, Input, Password};
use stolasedr_core::{
    alert::{render_telegram_html, AlertKind, RenderContext},
    config::{Config, Delivery},
    events,
    host::HostInfo,
    i18n::Language,
    ipc::{self, IpcError, Request, Response},
    paths, pin,
    telegram::{self, TelegramClient},
};

use crate::{text::t, ui};

const TOKEN_ENV: &str = "STOLASEDR_TELEGRAM_TOKEN";

/// Status followed by a hint; used when the menu cannot be shown.
pub async fn overview() -> Result<()> {
    status().await?;
    println!();
    ui::hint(t().help_hint);
    Ok(())
}

pub async fn status() -> Result<()> {
    match ipc::request(&paths::socket_path(), &Request::Status).await {
        Ok(Response::Status(status)) => {
            ui::print_status(&status);
            Ok(())
        }
        Ok(Response::Error { message }) => bail!("{message}"),
        Ok(other) => bail!("{}: {other:?}", t().unexpected_response),
        Err(IpcError::NotRunning { .. }) => {
            ui::print_not_running();
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

/// Thin wrapper around `systemctl <verb> stolasedr.service`.
pub fn systemctl(verb: &str) -> Result<()> {
    require_root()?;
    let status = Process::new("systemctl")
        .arg(verb)
        .arg(paths::SYSTEMD_UNIT)
        .status()
        .context("systemctl")?;
    if !status.success() {
        bail!("{} ({status})", t().systemctl_failed);
    }
    let tx = t();
    ui::success(match verb {
        "start" => tx.agent_started,
        "stop" => tx.agent_stopped,
        _ => tx.agent_restarted,
    });
    Ok(())
}

fn load_config() -> Result<(std::path::PathBuf, Config)> {
    let path = paths::config_path();
    let config = Config::load(&path)?;
    Ok((path, config))
}

pub async fn telegram_set(chat_id: Option<String>, no_test: bool) -> Result<()> {
    require_root()?;
    let tx = t();
    let (path, mut config) = load_config()?;
    let theme = ColorfulTheme::default();

    let token = match std::env::var(TOKEN_ENV) {
        Ok(token) if !token.trim().is_empty() => token.trim().to_owned(),
        _ => Password::with_theme(&theme)
            .with_prompt(tx.token_prompt)
            .interact()?
            .trim()
            .to_owned(),
    };
    if !telegram::is_valid_bot_token(&token) {
        bail!(telegram::TelegramError::InvalidToken);
    }

    let chat_id = match chat_id {
        Some(id) => id.trim().to_owned(),
        None => Input::<String>::with_theme(&theme)
            .with_prompt(tx.chat_prompt)
            .validate_with(|input: &String| -> Result<(), &str> {
                if telegram::is_valid_chat_id(input.trim()) {
                    Ok(())
                } else {
                    Err(t().invalid_chat)
                }
            })
            .interact_text()?
            .trim()
            .to_owned(),
    };
    if !telegram::is_valid_chat_id(&chat_id) {
        bail!(telegram::TelegramError::InvalidChatId);
    }

    if !no_test {
        ui::info(tx.sending_test);
        send_test_directly(&config, &token, &chat_id)
            .await
            .context(tx.test_failed_nothing_saved)?;
        ui::success(tx.test_delivered);
    }

    config.telegram.enabled = true;
    config.telegram.bot_token = token;
    config.telegram.chat_id = chat_id.clone();
    // In a private chat the chat id is the user's own id: make that user the
    // bot admin right away.
    let mut admin_added = false;
    if let Ok(id) = chat_id.parse::<i64>() {
        if id > 0 && !config.telegram.admin_user_ids.contains(&id) {
            config.telegram.admin_user_ids.push(id);
            admin_added = true;
        }
    }
    config.save(&path)?;
    ui::success(&format!("{} ({})", tx.telegram_saved, path.display()));
    if admin_added {
        ui::success(tx.admin_added);
    } else if config.telegram.admin_user_ids.is_empty() {
        ui::hint(tx.admins_group_hint);
    }
    reload_agent().await;
    Ok(())
}

pub async fn telegram_test() -> Result<()> {
    let tx = t();
    match ipc::request(&paths::socket_path(), &Request::TestAlert).await {
        Ok(Response::Ok { .. }) => {
            ui::success(tx.test_delivered);
            Ok(())
        }
        Ok(Response::Error { message }) => bail!("{message}"),
        Ok(other) => bail!("{}: {other:?}", tx.unexpected_response),
        Err(IpcError::NotRunning { .. }) => {
            // Without the agent, test the saved configuration directly.
            let (_, config) = load_config()?;
            if !config.telegram.enabled {
                bail!("{}", tx.telegram_not_configured);
            }
            ui::info(tx.sending_directly);
            send_test_directly(
                &config,
                &config.telegram.bot_token,
                &config.telegram.chat_id,
            )
            .await?;
            ui::success(tx.test_delivered);
            Ok(())
        }
        Err(e) => Err(e.into()),
    }
}

pub async fn telegram_disable() -> Result<()> {
    require_root()?;
    let tx = t();
    let (path, mut config) = load_config()?;
    if !config.telegram.enabled {
        ui::info(tx.telegram_already_disabled);
        return Ok(());
    }
    config.telegram.enabled = false;
    config.save(&path)?;
    ui::success(tx.telegram_disabled_done);
    reload_agent().await;
    Ok(())
}

/// Sets the PIN that confirms dangerous Telegram commands.
pub async fn telegram_pin() -> Result<()> {
    require_root()?;
    let tx = t();
    let (path, mut config) = load_config()?;
    let theme = ColorfulTheme::default();
    let first = Password::with_theme(&theme)
        .with_prompt(tx.pin_prompt)
        .interact()?;
    let second = Password::with_theme(&theme)
        .with_prompt(tx.pin_repeat)
        .interact()?;
    if first != second {
        bail!("{}", tx.pin_mismatch);
    }
    config.telegram.action_pin_hash = pin::hash_pin(first.trim())?;
    config.save(&path)?;
    ui::success(tx.pin_saved);
    if config.telegram.admin_user_ids.is_empty() {
        ui::hint(tx.pin_no_admins);
    }
    reload_agent().await;
    Ok(())
}

/// Replaces the list of Telegram users allowed to send commands. Without
/// arguments, prints the current list.
pub async fn telegram_admins(ids: Vec<String>) -> Result<()> {
    let tx = t();
    if ids.is_empty() {
        let (_, config) = load_config()?;
        let list: Vec<String> = config
            .telegram
            .admin_user_ids
            .iter()
            .map(i64::to_string)
            .collect();
        ui::info(&format!("{} {}", tx.admins_now, list.join(", ")));
        return Ok(());
    }
    require_root()?;
    let mut parsed = Vec::new();
    for id in &ids {
        match id.trim().parse::<i64>() {
            Ok(n) if n > 0 => parsed.push(n),
            _ => bail!("'{id}': {}", tx.admin_invalid),
        }
    }
    parsed.sort_unstable();
    parsed.dedup();
    let (path, mut config) = load_config()?;
    config.telegram.admin_user_ids = parsed;
    config.save(&path)?;
    ui::success(&format!("{} {}", tx.admins_now, ids.join(", ")));
    reload_agent().await;
    Ok(())
}

pub async fn set_language(language: Language) -> Result<()> {
    require_root()?;
    let (path, mut config) = load_config()?;
    config.general.language = language;
    config.save(&path)?;
    ui::success(&format!(
        "{} {} ({})",
        t().language_set,
        language.native_name(),
        language.code()
    ));
    reload_agent().await;
    Ok(())
}

pub fn config_show() -> Result<()> {
    let tx = t();
    let path = paths::config_path();
    let config = Config::load(&path).map_err(|e| {
        let hint = if nix::unistd::geteuid().is_root() {
            ""
        } else {
            tx.config_root_hint
        };
        anyhow::anyhow!("{e} {hint}")
    })?;
    if !path.exists() {
        ui::hint(&format!("{} {}", path.display(), tx.config_defaults));
    }
    print!("{}", config.to_display_toml()?);
    Ok(())
}

pub fn config_path() {
    println!("{}", paths::config_path().display());
}

/// Builds the activity report in the agent; sends it to Telegram when
/// configured and prints it here.
pub async fn report() -> Result<()> {
    let tx = t();
    match ipc::request(&paths::socket_path(), &Request::SendReport).await? {
        Response::Ok { message } => {
            println!("{}", ui::html_to_text(&message));
            println!();
            let (_, config) = load_config().unwrap_or_default();
            if config.telegram.enabled {
                ui::success(tx.report_sent);
            } else {
                ui::hint(tx.report_local);
            }
            Ok(())
        }
        Response::Error { message } => bail!("{message}"),
        other => bail!("{}: {other:?}", tx.unexpected_response),
    }
}

/// Recompiles YARA rules after files in the rules directory changed.
pub async fn rules_reload() -> Result<()> {
    match ipc::request(&paths::socket_path(), &Request::ReloadRules).await? {
        Response::Ok { message } => {
            ui::success(&message);
            Ok(())
        }
        Response::Error { message } => bail!("{message}"),
        other => bail!("{}: {other:?}", t().unexpected_response),
    }
}

async fn send_test_directly(config: &Config, token: &str, chat_id: &str) -> Result<()> {
    let host = HostInfo::detect(config.general.server_name.as_deref());
    let text = render_telegram_html(
        &events::test_alert(config),
        &RenderContext {
            host: &host,
            language: config.general.language,
            suppressed: 0,
        },
    );
    TelegramClient::new(token, chat_id)?
        .send_html(&text)
        .await?;
    Ok(())
}

/// Asks a running agent to pick up configuration changes.
pub async fn reload_agent() {
    let tx = t();
    match ipc::request(&paths::socket_path(), &Request::ReloadConfig).await {
        Ok(Response::Ok { .. }) => ui::info(tx.reload_ok),
        Ok(Response::Error { message }) => ui::warn(&format!("{} {message}", tx.reload_rejected)),
        Ok(_) => ui::warn(tx.unexpected_response),
        Err(IpcError::NotRunning { .. }) => ui::hint(tx.reload_not_running),
        Err(e) => ui::warn(&format!("{} {e}", tx.reload_failed)),
    }
}

/// Commands that modify the system need root. Checking up front gives a
/// clear message instead of a bare "permission denied" halfway through.
pub fn require_root() -> Result<()> {
    if nix::unistd::geteuid().is_root() || std::env::var_os("STOLASEDR_ALLOW_NON_ROOT").is_some() {
        return Ok(());
    }
    bail!("{}", t().need_root)
}

/// `stolas alerts`: how each kind of alert reaches Telegram.
pub fn alerts_show() -> Result<()> {
    let tx = t();
    let (_, config) = load_config()?;
    ui::heading(tx.alerts_title);
    for kind in AlertKind::ALL {
        if matches!(kind, AlertKind::Test) {
            continue;
        }
        ui::row(kind.as_str(), config.alerts.delivery_for(kind));
    }
    ui::row(tx.alerts_digest_every, config.alerts.digest_interval_mins);
    println!();
    ui::hint(tx.alerts_modes);
    ui::hint("stolas alerts set ssh_brute_force digest | stolas alerts digest 120");
    Ok(())
}

/// `stolas alerts set <kind|all> <mode>`.
pub async fn alerts_set(kind: &str, delivery: Delivery) -> Result<()> {
    require_root()?;
    let tx = t();
    let kinds: Vec<AlertKind> = if kind == "all" {
        AlertKind::ALL
            .into_iter()
            .filter(|k| !matches!(k, AlertKind::Test))
            .collect()
    } else {
        match AlertKind::parse(kind) {
            Some(k) => vec![k],
            None => {
                let names: Vec<_> = AlertKind::ALL.iter().map(|k| k.as_str()).collect();
                bail!("{} all, {}", tx.alerts_unknown_kind, names.join(", "));
            }
        }
    };
    let (path, mut config) = load_config()?;
    for k in &kinds {
        if delivery == Delivery::Instant {
            config.alerts.delivery.remove(k);
        } else {
            config.alerts.delivery.insert(*k, delivery);
        }
    }
    config.save(&path)?;
    ui::success(&format!("{} {kind} = {delivery}", tx.alerts_saved));
    reload_agent().await;
    Ok(())
}

/// `stolas alerts digest <minutes>`.
pub async fn alerts_digest(minutes: u64) -> Result<()> {
    require_root()?;
    let tx = t();
    let (path, mut config) = load_config()?;
    config.alerts.digest_interval_mins = minutes;
    config.validate()?;
    config.save(&path)?;
    ui::success(&format!(
        "{} {} {minutes}",
        tx.alerts_saved, tx.alerts_digest_every
    ));
    reload_agent().await;
    Ok(())
}

/// `stolas panel show`.
pub fn panel_show() -> Result<()> {
    let (_, config) = load_config()?;
    let allowed = &config.cloud.panel_commands;
    let name = stolasedr_core::api::panel_preset_name(allowed).unwrap_or(t().panel_custom);
    ui::row(t().panel_rights, format!("{name} ({})", allowed.join(", ")));
    Ok(())
}

/// `stolas panel allow <read|standard|full>`: writes `[cloud] panel_commands`.
pub async fn panel_allow(set: &str) -> Result<()> {
    require_root()?;
    let tx = t();
    let Some(methods) = stolasedr_core::api::panel_preset(set) else {
        bail!(
            "{} {}",
            tx.panel_unknown_set,
            stolasedr_core::api::PANEL_PRESETS.join(", ")
        );
    };
    let (path, mut config) = load_config()?;
    config.cloud.panel_commands = methods;
    config.validate()?;
    config.save(&path)?;
    ui::success(&format!(
        "{} {set} ({})",
        tx.panel_saved,
        config.cloud.panel_commands.join(", ")
    ));
    reload_agent().await;
    Ok(())
}

/// Connects this server to the cloud with a one-time token from the panel.
pub async fn enroll(token: &str, url: Option<String>) -> Result<()> {
    require_root()?;
    let tx = t();
    let (path, mut config) = load_config()?;
    // --url, else the configured cloud, else the StolasEDR cloud.
    let url = url
        .or_else(|| config.cloud.url.clone())
        .unwrap_or_else(|| stolasedr_core::config::DEFAULT_CLOUD_URL.to_owned());
    config.cloud.url = Some(url.trim_end_matches('/').to_owned());
    config.validate()?;
    let url = config.cloud.url.clone().unwrap_or_default();
    let host = HostInfo::detect(config.general.server_name.as_deref());
    let os = std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|text| {
            text.lines()
                .find_map(|l| l.strip_prefix("PRETTY_NAME="))
                .map(|v| v.trim_matches('"').to_owned())
        })
        .unwrap_or_else(|| "Linux".to_owned());
    let enrolled = stolasedr_core::cloud::enroll(&url, token.trim(), &host.hostname, &os)
        .await
        .context("enrolment failed")?;
    config.account.server_id = Some(enrolled.server_id.clone());
    config.account.plan = enrolled.plan;
    if enrolled.watcher_id.is_some() {
        config.account.watcher_id = enrolled.watcher_id;
    }
    config.save(&path)?;
    ui::success(tx.enroll_done);
    ui::row("server_id", &enrolled.server_id);
    ui::row(
        tx.enroll_plan,
        format!("{:?}", enrolled.plan).to_lowercase(),
    );
    reload_agent().await;
    Ok(())
}
