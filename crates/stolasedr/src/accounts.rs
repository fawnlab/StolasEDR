//! `stolasedr users`: list, lock, unlock and delete accounts.

use anyhow::Result;
use console::style;
use dialoguer::{theme::ColorfulTheme, Confirm};
use stolasedr_core::users;

use crate::{commands::require_root, text::t, ui};

/// The account the administrator is logged in as (`sudo` keeps it in
/// `SUDO_USER`). It is never locked or deleted, to avoid a lock-out.
fn invoking_user() -> Option<String> {
    std::env::var("SUDO_USER")
        .ok()
        .filter(|u| !u.is_empty() && u != "root")
}

pub fn list(all: bool) -> Result<()> {
    let tx = t();
    let accounts = users::list_accounts();
    let rows: Vec<Vec<String>> = accounts
        .iter()
        .filter(|a| all || !a.is_system())
        .map(|a| {
            let state = if a.entry.uid == 0 && a.entry.name != "root" {
                style(tx.user_root_extra).red().bold().to_string()
            } else if a.locked {
                style(tx.user_locked).yellow().to_string()
            } else if a.can_log_in() {
                style(tx.user_can_login).green().to_string()
            } else {
                style(tx.user_no_login).dim().to_string()
            };
            vec![
                a.entry.name.clone(),
                a.entry.uid.to_string(),
                state,
                a.ssh_keys.to_string(),
                a.processes.to_string(),
                a.entry.shell.clone(),
            ]
        })
        .collect();
    ui::table(
        &[
            tx.col_user,
            "UID",
            tx.col_state,
            tx.col_keys,
            tx.col_procs,
            tx.col_shell,
        ],
        &rows,
    );
    if !all {
        println!();
        ui::hint(tx.users_all_hint);
    }
    Ok(())
}

fn confirm(question: &str, user: &str) -> Result<bool> {
    let tx = t();
    ui::warn(tx.own_account_warning);
    Ok(Confirm::with_theme(&ColorfulTheme::default())
        .with_prompt(format!("{question} ({user})"))
        .default(false)
        .interact()?)
}

pub fn lock(user: &str, yes: bool) -> Result<()> {
    require_root()?;
    let tx = t();
    if !yes && !confirm(tx.lock_confirm, user)? {
        return Ok(());
    }
    let protected: Vec<String> = invoking_user().into_iter().collect();
    let protected: Vec<&str> = protected.iter().map(String::as_str).collect();
    let killed = users::lock(user, &protected)?;
    ui::success(&format!("{user} {} {killed}", tx.lock_done));
    Ok(())
}

pub fn unlock(user: &str) -> Result<()> {
    require_root()?;
    users::unlock(user)?;
    ui::success(&format!("{user} {}", t().unlock_done));
    Ok(())
}

pub fn delete(user: &str, remove_home: bool, yes: bool) -> Result<()> {
    require_root()?;
    let tx = t();
    if !yes && !confirm(tx.delete_user_confirm, user)? {
        return Ok(());
    }
    let protected: Vec<String> = invoking_user().into_iter().collect();
    let protected: Vec<&str> = protected.iter().map(String::as_str).collect();
    users::delete(user, remove_home, &protected)?;
    ui::success(&format!(
        "{user} {} ({})",
        tx.delete_user_done,
        if remove_home {
            tx.home_removed
        } else {
            tx.home_kept
        }
    ));
    Ok(())
}
