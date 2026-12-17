//! Interactive menu shown when `stolasedr` runs without arguments in a
//! terminal. Every entry maps to a regular subcommand, so the menu teaches
//! the commands rather than replacing them.

use std::io::IsTerminal;

use anyhow::Result;
use dialoguer::{theme::ColorfulTheme, Input, Select};
use stolasedr_core::i18n::Language;

use crate::{accounts, commands, protection, security, system, text::t, ui};

pub async fn run() -> Result<()> {
    // Scripts and pipes get the plain status instead of a menu.
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return commands::overview().await;
    }

    commands::status().await?;
    let theme = ColorfulTheme::default();
    let tx = t();
    loop {
        println!();
        let Some(choice) = Select::with_theme(&theme)
            .with_prompt(tx.menu_prompt)
            .items(&tx.menu_items)
            .default(0)
            .interact_opt()?
        else {
            return Ok(());
        };
        println!();

        let ask = |prompt: &str| -> Result<String> {
            Ok(Input::<String>::with_theme(&theme)
                .with_prompt(prompt)
                .interact_text()?
                .trim()
                .to_owned())
        };

        let result = match choice {
            0 => commands::status().await,
            1 => protection::audit().await,
            2 => system::server().await,
            3 => system::processes(false, 25).await,
            4 => system::processes(true, 50).await,
            5 => security::events(20).await,
            6 => commands::report().await,
            7 => accounts::list(false),
            8 => match ask(tx.user_prompt) {
                Ok(user) => accounts::lock(&user, false),
                Err(e) => Err(e),
            },
            9 => security::scan().await,
            10 => match ask(tx.file_prompt) {
                Ok(path) => security::check(std::path::Path::new(&path)),
                Err(e) => Err(e),
            },
            11 => security::quarantine_list(),
            12 => security::allow_list(),
            13 => commands::telegram_test().await,
            15 => protection::bans().await,
            14 => {
                let languages = ["English", "Русский"];
                match Select::with_theme(&theme)
                    .items(&languages)
                    .default(0)
                    .interact_opt()?
                {
                    Some(0) => commands::set_language(Language::En).await,
                    Some(_) => commands::set_language(Language::Ru).await,
                    None => Ok(()),
                }
            }
            _ => return Ok(()),
        };
        if let Err(e) = result {
            ui::error(&format!("{e:#}"));
        }
    }
}
