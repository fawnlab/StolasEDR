//! Detectors. Each one is an independent task that inspects one aspect of
//! the system and hands alerts to the daemon. A detector re-reads the
//! configuration on every cycle, so `reload` takes effect without restarts,
//! including enabling or disabling it.

pub mod audit;
pub mod connections;
pub mod http;
pub mod network;
pub mod persistence;
pub mod process;
pub mod ransomware;
pub mod rootkit;
pub mod services;
pub mod ssh;
pub mod webshell;

use std::sync::Arc;

use tokio::task::JoinHandle;

use crate::{bot, daemon::Daemon, report};

/// Starts every detector plus the report scheduler and the Telegram bot.
/// The handles are aborted on shutdown.
pub fn spawn_all(daemon: &Arc<Daemon>) -> Vec<JoinHandle<()>> {
    vec![
        tokio::spawn(persistence::run(Arc::clone(daemon))),
        tokio::spawn(process::run(Arc::clone(daemon))),
        tokio::spawn(webshell::run(Arc::clone(daemon))),
        tokio::spawn(ransomware::run(Arc::clone(daemon))),
        tokio::spawn(rootkit::run(Arc::clone(daemon))),
        tokio::spawn(ssh::run(Arc::clone(daemon))),
        tokio::spawn(services::run(Arc::clone(daemon))),
        tokio::spawn(http::run(Arc::clone(daemon))),
        tokio::spawn(network::run(Arc::clone(daemon))),
        tokio::spawn(connections::run(Arc::clone(daemon))),
        tokio::spawn(audit::run(Arc::clone(daemon))),
        tokio::spawn(crate::cloud::run(Arc::clone(daemon))),
        tokio::spawn(crate::update::run(Arc::clone(daemon))),
        tokio::spawn(report::run(Arc::clone(daemon))),
        tokio::spawn(bot::run(Arc::clone(daemon))),
    ]
}
