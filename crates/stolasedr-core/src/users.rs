//! Local user accounts: listing, locking, unlocking and deletion.
//!
//! StolasEDR never removes or locks accounts on its own. These operations
//! run only on an explicit administrator request (CLI or confirmed Telegram
//! command), and system accounts are protected: deleting `postgres` or
//! `www-data` would take services down.

use std::{collections::HashMap, fs, process::Command};

/// UIDs below this belong to system accounts (Debian/Ubuntu policy).
pub const FIRST_REGULAR_UID: u32 = 1000;

/// One line of `/etc/passwd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswdEntry {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
}

impl PasswdEntry {
    /// True when the account can open an interactive shell.
    pub fn has_login_shell(&self) -> bool {
        let shell = self.shell.trim();
        !(shell.is_empty()
            || shell.ends_with("/nologin")
            || shell.ends_with("/false")
            || shell == "/bin/sync")
    }
}

/// Parses `/etc/passwd` content. Malformed lines are skipped.
pub fn parse_passwd(content: &str) -> Vec<PasswdEntry> {
    content
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .filter_map(|line| {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() < 7 {
                return None;
            }
            Some(PasswdEntry {
                name: parts[0].to_owned(),
                uid: parts[2].parse().ok()?,
                gid: parts[3].parse().ok()?,
                home: parts[5].to_owned(),
                shell: parts[6].to_owned(),
            })
        })
        .collect()
}

/// Reads and parses `/etc/passwd`. Returns an empty list on error.
pub fn read_passwd() -> Vec<PasswdEntry> {
    fs::read_to_string("/etc/passwd")
        .map(|c| parse_passwd(&c))
        .unwrap_or_default()
}

/// UID of a user name.
pub fn uid_of(name: &str) -> Option<u32> {
    read_passwd()
        .into_iter()
        .find(|e| e.name == name)
        .map(|e| e.uid)
}

/// Map from UID to user name.
pub fn user_names() -> HashMap<u32, String> {
    read_passwd().into_iter().map(|e| (e.uid, e.name)).collect()
}

/// An account with the details an administrator needs to judge it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub entry: PasswdEntry,
    /// Password locked (`!` prefix) or account expired.
    pub locked: bool,
    /// Has a usable password hash (not `*`, `!` or empty).
    pub has_password: bool,
    /// Number of keys in `~/.ssh/authorized_keys`.
    pub ssh_keys: usize,
    /// Number of running processes owned by the account.
    pub processes: usize,
}

impl Account {
    pub fn is_system(&self) -> bool {
        self.entry.uid != 0 && self.entry.uid < FIRST_REGULAR_UID
    }

    /// Can this account log in at all (shell plus password or keys)?
    pub fn can_log_in(&self) -> bool {
        !self.locked && self.entry.has_login_shell() && (self.has_password || self.ssh_keys > 0)
    }
}

struct ShadowEntry {
    password: String,
    expire_days: Option<i64>,
}

fn read_shadow() -> HashMap<String, ShadowEntry> {
    let content = fs::read_to_string("/etc/shadow").unwrap_or_default();
    content
        .lines()
        .filter_map(|line| {
            let parts: Vec<&str> = line.split(':').collect();
            if parts.len() < 8 {
                return None;
            }
            Some((
                parts[0].to_owned(),
                ShadowEntry {
                    password: parts[1].to_owned(),
                    expire_days: parts[7].parse().ok(),
                },
            ))
        })
        .collect()
}

fn days_since_epoch() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| (d.as_secs() / 86_400) as i64)
        .unwrap_or(0)
}

fn count_ssh_keys(home: &str) -> usize {
    ["authorized_keys", "authorized_keys2"]
        .iter()
        .filter_map(|name| fs::read_to_string(format!("{home}/.ssh/{name}")).ok())
        .map(|content| {
            content
                .lines()
                .map(str::trim)
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .count()
        })
        .sum()
}

/// Every account with details. Reading `/etc/shadow` needs root; without
/// it, lock and password state are reported as unknown (`false`).
pub fn list_accounts() -> Vec<Account> {
    let shadow = read_shadow();
    let today = days_since_epoch();
    let mut processes: HashMap<u32, usize> = HashMap::new();
    for p in crate::procscan::list_processes() {
        if !p.is_kernel_thread {
            *processes.entry(p.uid).or_default() += 1;
        }
    }
    read_passwd()
        .into_iter()
        .map(|entry| {
            let (locked, has_password) = match shadow.get(&entry.name) {
                Some(s) => (
                    s.password.starts_with('!') || s.expire_days.is_some_and(|d| d <= today),
                    !s.password.is_empty()
                        && !s.password.starts_with('!')
                        && !s.password.starts_with('*'),
                ),
                None => (false, false),
            };
            Account {
                ssh_keys: count_ssh_keys(&entry.home),
                processes: processes.get(&entry.uid).copied().unwrap_or(0),
                locked,
                has_password,
                entry,
            }
        })
        .collect()
}

#[derive(Debug, thiserror::Error)]
pub enum UserError {
    #[error("user '{0}' does not exist")]
    NotFound(String),
    #[error("'{0}' is protected: the root account cannot be locked or deleted")]
    Root(String),
    #[error("'{0}' is a system account (UID {1}); locking or deleting it can break services")]
    SystemAccount(String, u32),
    #[error("'{0}' is the account you are logged in as")]
    CurrentUser(String),
    #[error("{command} failed: {message}")]
    Command { command: String, message: String },
}

/// Finds an account and checks that it may be locked or deleted.
///
/// Extra UID 0 accounts are allowed (they are a classic backdoor); other
/// system accounts are refused.
fn guard(name: &str, protected: &[&str]) -> Result<PasswdEntry, UserError> {
    let entry = read_passwd()
        .into_iter()
        .find(|e| e.name == name)
        .ok_or_else(|| UserError::NotFound(name.to_owned()))?;
    if entry.name == "root" {
        return Err(UserError::Root(entry.name));
    }
    if entry.uid != 0 && entry.uid < FIRST_REGULAR_UID {
        return Err(UserError::SystemAccount(entry.name, entry.uid));
    }
    if protected.contains(&entry.name.as_str()) {
        return Err(UserError::CurrentUser(entry.name));
    }
    Ok(entry)
}

fn run(program: &str, args: &[&str]) -> Result<(), UserError> {
    let command = format!("{program} {}", args.join(" "));
    let output = Command::new(program)
        .args(args)
        .output()
        .map_err(|e| UserError::Command {
            command: command.clone(),
            message: e.to_string(),
        })?;
    if output.status.success() {
        Ok(())
    } else {
        Err(UserError::Command {
            command,
            message: String::from_utf8_lossy(&output.stderr).trim().to_owned(),
        })
    }
}

/// Terminates every process of a UID. Returns how many were signalled.
fn kill_processes(uid: u32) -> usize {
    let mut killed = 0;
    for p in crate::procscan::list_processes() {
        if p.uid == uid && !p.is_kernel_thread && p.pid > 1 {
            // SAFETY: kill(2) has no memory-safety preconditions.
            if unsafe { libc::kill(p.pid as libc::pid_t, libc::SIGKILL) } == 0 {
                killed += 1;
            }
        }
    }
    killed
}

/// Locks an account: password locked, account expired (which also blocks
/// SSH key logins) and all its processes terminated. Reversible with
/// [`unlock`]. Returns the number of terminated processes.
pub fn lock(name: &str, protected: &[&str]) -> Result<usize, UserError> {
    let entry = guard(name, protected)?;
    run("usermod", &["--lock", "--expiredate", "1", &entry.name])?;
    Ok(kill_processes(entry.uid))
}

/// Reverses [`lock`].
pub fn unlock(name: &str) -> Result<(), UserError> {
    let entry = read_passwd()
        .into_iter()
        .find(|e| e.name == name)
        .ok_or_else(|| UserError::NotFound(name.to_owned()))?;
    run("usermod", &["--expiredate", "", &entry.name])?;
    // Unlocking fails for accounts that never had a password; that is fine,
    // the expiry removal above already restores key-based logins.
    let _ = run("usermod", &["--unlock", &entry.name]);
    Ok(())
}

/// Deletes an account after terminating its processes. The home directory
/// is kept unless `remove_home` is set, so evidence is not destroyed.
pub fn delete(name: &str, remove_home: bool, protected: &[&str]) -> Result<(), UserError> {
    let entry = guard(name, protected)?;
    kill_processes(entry.uid);
    if remove_home {
        run("userdel", &["--remove", &entry.name])
    } else {
        run("userdel", &[&entry.name])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_passwd() {
        let content = "root:x:0:0:root:/root:/bin/bash\n\
                       www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n\
                       broken line\n";
        let entries = parse_passwd(content);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].uid, 0);
        assert!(entries[0].has_login_shell());
        assert_eq!(entries[1].home, "/var/www");
        assert!(!entries[1].has_login_shell());
    }

    #[test]
    fn root_and_unknown_users_are_refused() {
        assert!(matches!(guard("root", &[]), Err(UserError::Root(_))));
        assert!(matches!(
            guard("no-such-user-stolasedr", &[]),
            Err(UserError::NotFound(_))
        ));
    }
}
