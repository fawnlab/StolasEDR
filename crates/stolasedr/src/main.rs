//! `stolasedr` — command-line interface for the StolasEDR agent.

mod accounts;
mod commands;
mod logo;
mod menu;
mod protection;
mod security;
mod system;
mod text;
mod ui;

use std::{path::PathBuf, process::ExitCode};

use clap::{Parser, Subcommand};
use stolasedr_core::i18n::Language;

#[derive(Parser)]
#[command(
    name = "StolasEDR",
    bin_name = "stolasedr",
    version = concat!(env!("CARGO_PKG_VERSION"), " (alpha)"),
    about = "StolasEDR: lightweight security agent for Linux servers",
    long_about = "StolasEDR: lightweight security agent for Linux servers.\n\n\
                  Run without arguments for an interactive menu.",
    propagate_version = true
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Show agent status and detector health
    Status,
    /// Start the agent via systemd
    Start,
    /// Stop the agent via systemd
    Stop,
    /// Restart the agent via systemd
    Restart,
    /// Server overview: CPU, memory, disks, network, connections
    Server,
    /// List processes with CPU and memory usage, marking suspicious ones
    Processes {
        /// Show only suspicious processes
        #[arg(long)]
        suspicious: bool,
        /// Number of processes to show
        #[arg(long, short = 'n', default_value_t = 25)]
        limit: usize,
    },
    /// Show recent alerts
    Events {
        /// Number of events to show
        #[arg(long, short = 'n', default_value_t = 20)]
        limit: usize,
    },
    /// Build the activity report now (and send it to Telegram)
    Report,
    /// Security audit of the server configuration with a 0-100 score
    Audit,
    /// Connect this server to the StolasEDR cloud with a token from the panel
    Enroll {
        token: String,
        /// Cloud API address (saved to [cloud] url)
        #[arg(long)]
        url: Option<String>,
    },
    /// Addresses currently blocked by the agent
    Bans,
    /// Block an address (needs nftables)
    Ban {
        ip: String,
        /// Ban duration; defaults to protect.ban_minutes with escalation
        #[arg(long)]
        minutes: Option<u64>,
    },
    /// Unblock an address
    Unban { ip: String },
    /// Install the latest signed release of the agent (rolls back by itself
    /// if the new version does not start)
    Update {
        /// Only show whether a new version is available
        #[arg(long)]
        check: bool,
    },
    /// Start a full file scan in the agent now
    Scan,
    /// Check a single file against the rules
    Check { path: PathBuf },
    /// User accounts: list, lock, unlock, delete
    Users {
        #[command(subcommand)]
        action: Option<UsersCommand>,
        /// Include system accounts in the list
        #[arg(long)]
        all: bool,
    },
    /// Manage quarantined files
    Quarantine {
        #[command(subcommand)]
        action: QuarantineCommand,
    },
    /// Manage the allowlist (trusted paths, files, processes, IPs)
    #[command(visible_alias = "exceptions")]
    Allow {
        #[command(subcommand)]
        action: AllowCommand,
    },
    /// YARA rules
    Rules {
        #[command(subcommand)]
        action: RulesCommand,
    },
    /// Configure Telegram alerts and the command bot
    Telegram {
        #[command(subcommand)]
        action: TelegramCommand,
    },
    /// How often alerts reach Telegram: per alert, as a summary, or not at all
    Alerts {
        #[command(subcommand)]
        action: Option<AlertsCommand>,
    },
    /// Set the language of alerts and of this CLI (en, ru)
    Lang { language: Language },
    /// What the StolasEDR panel may do on this server
    Panel {
        #[command(subcommand)]
        action: Option<PanelCommand>,
    },
    /// Inspect the configuration
    Config {
        #[command(subcommand)]
        action: ConfigCommand,
    },
    /// Show the logo variants (sentinel, crowned, sigil, night-flight)
    #[command(hide = true)]
    Logo { variant: Option<String> },
}

#[derive(Subcommand)]
enum PanelCommand {
    /// Show what the panel may do
    Show,
    /// Allow a set of panel actions: read (read-only), standard (plus bans,
    /// quarantine, killing processes, locking accounts) or full (everything,
    /// including deleting accounts, allowlist changes and agent updates)
    Allow { set: String },
}

#[derive(Subcommand)]
enum UsersCommand {
    /// Lock an account (password and SSH keys) and end its sessions
    Lock {
        user: String,
        /// Do not ask for confirmation
        #[arg(long, short = 'y')]
        yes: bool,
    },
    /// Unlock an account locked with `users lock`
    Unlock { user: String },
    /// Delete an account (the home directory is kept unless --remove-home)
    Delete {
        user: String,
        /// Also delete the home directory
        #[arg(long)]
        remove_home: bool,
        /// Do not ask for confirmation
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum QuarantineCommand {
    /// List quarantined files
    List,
    /// Move a file into quarantine
    Add {
        path: PathBuf,
        /// Why the file is quarantined
        #[arg(long, default_value = "manual")]
        reason: String,
    },
    /// Move a file back to its original location
    Restore {
        id: String,
        /// Also allowlist the file's hash so it is not reported again
        #[arg(long)]
        allow: bool,
    },
    /// Delete a quarantined file permanently
    Delete {
        id: String,
        /// Do not ask for confirmation
        #[arg(long, short = 'y')]
        yes: bool,
    },
}

#[derive(Subcommand)]
enum AllowCommand {
    /// Show the allowlist
    List,
    /// Trust a file or directory (everything below it)
    Path { path: String },
    /// Trust a file by its SHA-256 hash
    Hash { sha256: String },
    /// Trust a process by executable path or name
    Process { process: String },
    /// Never raise SSH or HTTP alerts for this IP address
    Ip { ip: String },
    /// Remove an entry
    Remove { value: String },
}

#[derive(Subcommand)]
enum RulesCommand {
    /// Recompile YARA rules after changing files in the rules directory
    Reload,
}

#[derive(Subcommand)]
enum TelegramCommand {
    /// Set bot token and chat id, send a test message and enable alerts.
    ///
    /// The token is asked for interactively (input is hidden) or read from
    /// the STOLASEDR_TELEGRAM_TOKEN environment variable. It is never
    /// accepted as a command-line argument, where it would leak into shell
    /// history and the process list.
    Set {
        /// Chat id to deliver alerts to (asked interactively when omitted)
        #[arg(long, allow_hyphen_values = true)]
        chat_id: Option<String>,
        /// Save without sending a test message first
        #[arg(long)]
        no_test: bool,
    },
    /// Send a test alert
    Test,
    /// Stop sending alerts to Telegram (credentials are kept)
    Disable,
    /// Set the PIN that confirms dangerous bot commands
    Pin,
    /// Show or replace the Telegram user ids allowed to send bot commands
    Admins { ids: Vec<String> },
}

#[derive(Subcommand)]
enum AlertsCommand {
    /// Set the delivery mode of one kind of alert, or of `all`
    Set {
        /// Alert kind, e.g. ssh_brute_force (see `stolas alerts`)
        kind: String,
        /// instant, digest, report or off
        mode: String,
    },
    /// Set the summary interval for `digest` alerts, in minutes (5-1440)
    Digest { minutes: u64 },
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Print the configuration with secrets masked
    Show,
    /// Print the path of the configuration file
    Path,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    // Behave like other command-line tools when the output is piped into
    // `head` or `less`: exit quietly instead of panicking on a closed pipe.
    // SAFETY: resetting a signal disposition at startup, before any threads
    // that could observe it are spawned.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    let cli = Cli::parse();
    let result = match cli.command {
        None => menu::run().await,
        Some(Command::Status) => commands::status().await,
        Some(Command::Logo { variant }) => {
            logo::preview(variant.as_deref()).map_err(anyhow::Error::msg)
        }
        Some(Command::Start) => commands::systemctl("start"),
        Some(Command::Stop) => commands::systemctl("stop"),
        Some(Command::Restart) => commands::systemctl("restart"),
        Some(Command::Server) => system::server().await,
        Some(Command::Processes { suspicious, limit }) => {
            system::processes(suspicious, limit).await
        }
        Some(Command::Events { limit }) => security::events(limit).await,
        Some(Command::Report) => commands::report().await,
        Some(Command::Scan) => security::scan().await,
        Some(Command::Audit) => protection::audit().await,
        Some(Command::Bans) => protection::bans().await,
        Some(Command::Ban { ip, minutes }) => protection::ban(ip, minutes).await,
        Some(Command::Unban { ip }) => protection::unban(ip).await,
        Some(Command::Update { check }) => protection::update(check).await,
        Some(Command::Check { path }) => security::check(&path),
        Some(Command::Users { action, all }) => match action {
            None => accounts::list(all),
            Some(UsersCommand::Lock { user, yes }) => accounts::lock(&user, yes),
            Some(UsersCommand::Unlock { user }) => accounts::unlock(&user),
            Some(UsersCommand::Delete {
                user,
                remove_home,
                yes,
            }) => accounts::delete(&user, remove_home, yes),
        },
        Some(Command::Quarantine { action }) => match action {
            QuarantineCommand::List => security::quarantine_list(),
            QuarantineCommand::Add { path, reason } => security::quarantine_add(&path, &reason),
            QuarantineCommand::Restore { id, allow } => security::quarantine_restore(&id, allow),
            QuarantineCommand::Delete { id, yes } => security::quarantine_delete(&id, yes),
        },
        Some(Command::Allow { action }) => match action {
            AllowCommand::List => security::allow_list(),
            AllowCommand::Path { path } => security::allow_add(security::AllowKind::Path, &path),
            AllowCommand::Hash { sha256 } => {
                security::allow_add(security::AllowKind::Hash, &sha256)
            }
            AllowCommand::Process { process } => {
                security::allow_add(security::AllowKind::Process, &process)
            }
            AllowCommand::Ip { ip } => security::allow_add(security::AllowKind::Ip, &ip),
            AllowCommand::Remove { value } => security::allow_remove(&value),
        },
        Some(Command::Rules {
            action: RulesCommand::Reload,
        }) => commands::rules_reload().await,
        Some(Command::Telegram { action }) => match action {
            TelegramCommand::Set { chat_id, no_test } => {
                commands::telegram_set(chat_id, no_test).await
            }
            TelegramCommand::Test => commands::telegram_test().await,
            TelegramCommand::Disable => commands::telegram_disable().await,
            TelegramCommand::Pin => commands::telegram_pin().await,
            TelegramCommand::Admins { ids } => commands::telegram_admins(ids).await,
        },
        Some(Command::Lang { language }) => commands::set_language(language).await,
        Some(Command::Panel { action }) => match action {
            None | Some(PanelCommand::Show) => commands::panel_show(),
            Some(PanelCommand::Allow { set }) => commands::panel_allow(&set).await,
        },
        Some(Command::Enroll { token, url }) => commands::enroll(&token, url).await,
        Some(Command::Alerts { action }) => match action {
            None => commands::alerts_show(),
            Some(AlertsCommand::Set { kind, mode }) => match parse_delivery(&mode) {
                Some(delivery) => commands::alerts_set(&kind, delivery).await,
                None => Err(anyhow::anyhow!(
                    "mode must be instant, digest, report or off"
                )),
            },
            Some(AlertsCommand::Digest { minutes }) => commands::alerts_digest(minutes).await,
        },
        Some(Command::Config { action }) => match action {
            ConfigCommand::Show => commands::config_show(),
            ConfigCommand::Path => {
                commands::config_path();
                Ok(())
            }
        },
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            ui::error(&format!("{e:#}"));
            ExitCode::FAILURE
        }
    }
}

fn parse_delivery(mode: &str) -> Option<stolasedr_core::config::Delivery> {
    use stolasedr_core::config::Delivery;
    match mode {
        "instant" => Some(Delivery::Instant),
        "digest" => Some(Delivery::Digest),
        "report" => Some(Delivery::Report),
        "off" => Some(Delivery::Off),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn negative_chat_ids_are_accepted() {
        let cli = Cli::try_parse_from([
            "stolasedr",
            "telegram",
            "set",
            "--chat-id",
            "-1001234567890",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Some(Command::Telegram {
                action: TelegramCommand::Set { chat_id: Some(ref id), .. }
            }) if id == "-1001234567890"
        ));
    }

    #[test]
    fn parses_new_commands() {
        for args in [
            vec!["stolasedr", "quarantine", "restore", "abc", "--allow"],
            vec!["stolasedr", "allow", "ip", "203.0.113.1"],
            vec!["stolasedr", "processes", "--suspicious", "-n", "5"],
            vec!["stolasedr", "users"],
            vec!["stolasedr", "users", "--all"],
            vec!["stolasedr", "users", "lock", "eve", "-y"],
            vec!["stolasedr", "users", "delete", "eve", "--remove-home"],
            vec!["stolasedr", "telegram", "admins", "123", "456"],
            vec!["stolasedr", "telegram", "pin"],
            vec!["stolasedr", "rules", "reload"],
            vec!["stolasedr", "report"],
            vec!["stolasedr", "audit"],
            vec!["stolasedr", "bans"],
            vec!["stolasedr", "ban", "203.0.113.9", "--minutes", "30"],
            vec!["stolasedr", "unban", "203.0.113.9"],
        ] {
            assert!(Cli::try_parse_from(args.clone()).is_ok(), "{args:?}");
        }
    }
}
