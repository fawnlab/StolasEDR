//! Shared building blocks for StolasEDR.
//!
//! This crate is used by both binaries:
//!
//! * `stolasedrd` — the background agent that runs under systemd;
//! * `stolasedr` — the command-line interface administrators interact with.
//!
//! It contains everything the two need to agree on: configuration format,
//! localisation tables, the alert model and its Telegram rendering, alert
//! de-duplication, detection logic that both sides use (process assessment,
//! web shell rules), quarantine and allowlist storage, and the local IPC
//! protocol spoken over a Unix socket.

#[cfg(not(target_os = "linux"))]
compile_error!("StolasEDR supports Linux only.");

pub mod alert;
pub mod allowlist;
pub mod api;
pub mod audit;
pub mod audit_rules;
pub mod cloud;
pub mod config;
pub mod dedup;
pub mod events;
pub mod fsutil;
pub mod host;
pub mod i18n;
pub mod intel;
pub mod ioc;
pub mod ipc;
pub mod net;
pub mod paths;
pub mod pin;
pub mod procscan;
pub mod quarantine;
pub mod release;
pub mod sysinfo;
pub mod telegram;
pub mod testkit;
pub mod users;
pub mod webshell;
#[cfg(feature = "yara")]
pub mod yara;

/// Version of the StolasEDR workspace, shared by the agent and the CLI.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
