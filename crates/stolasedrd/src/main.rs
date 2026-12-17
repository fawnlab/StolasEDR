//! `stolasedrd` — the StolasEDR background agent.
//!
//! Normally started by systemd (`stolasedr.service`). Runs as root because
//! detectors need to read every process and file on the host.
//!
//! Environment variables:
//!
//! * `STOLASEDR_LOG` — log filter, e.g. `info` (default) or `stolasedrd=debug`;
//! * `STOLASEDR_CONFIG`, `STOLASEDR_SOCKET`, `STOLASEDR_STATE_DIR` —
//!   override default paths (development and tests);
//! * `STOLASEDR_ALLOW_NON_ROOT=1` — allow running unprivileged (development).

mod api;
mod bot;
mod cloud;
mod daemon;
mod detectors;
mod exec_events;
mod file_events;
mod ipc_server;
mod logtail;
mod notifier;
mod protect;
mod report;
mod response;
mod stats;
mod store;
mod update;

use std::process::ExitCode;

use tracing::error;

fn main() -> ExitCode {
    // The daemon takes no arguments; answer the usual ones instead of
    // starting a second agent by accident.
    if let Some(arg) = std::env::args().nth(1) {
        match arg.as_str() {
            "--version" | "-V" => println!("stolasedrd {}", env!("CARGO_PKG_VERSION")),
            // Run by the rollback timer armed during a self-update.
            "--rollback-check" => return update::rollback_check(),
            "--help" | "-h" => println!(
                "stolasedrd {}: the StolasEDR agent, run by systemd (stolasedr.service).\n\
                 Use the `stolasedr` command to control it.",
                env!("CARGO_PKG_VERSION")
            ),
            other => {
                eprintln!("stolasedrd takes no arguments (got {other:?}); see --help");
                return ExitCode::FAILURE;
            }
        }
        return ExitCode::SUCCESS;
    }

    init_logging();

    // Memory budget: one thread runs every async task (the agent is
    // I/O-bound), and a small pool does blocking work: file scans, process
    // sampling and DNS lookups for Telegram. Four threads keep alerts flowing
    // while a long full scan occupies one of them.
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(4)
        .thread_name("stolasedr-worker")
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(e) => {
            error!("failed to start async runtime: {e}");
            return ExitCode::FAILURE;
        }
    };

    match runtime.block_on(daemon::run()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            error!("fatal: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn init_logging() {
    use tracing_subscriber::{fmt, EnvFilter};

    let filter =
        EnvFilter::try_from_env("STOLASEDR_LOG").unwrap_or_else(|_| EnvFilter::new("info"));

    // journald adds its own timestamps and does not render ANSI colours.
    if std::env::var_os("JOURNAL_STREAM").is_some() {
        fmt()
            .with_env_filter(filter)
            .with_target(false)
            .without_time()
            .with_ansi(false)
            .init();
    } else {
        fmt().with_env_filter(filter).with_target(false).init();
    }
}
