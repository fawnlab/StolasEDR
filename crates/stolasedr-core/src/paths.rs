//! Well-known filesystem locations.
//!
//! Every location can be overridden through an environment variable. This is
//! intended for development and integration tests, e.g. running the agent as
//! an unprivileged user against a throwaway directory.

use std::path::PathBuf;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/stolasedr/config.toml";
pub const DEFAULT_SOCKET_PATH: &str = "/run/stolasedr/stolasedr.sock";
pub const DEFAULT_STATE_DIR: &str = "/var/lib/stolasedr";

pub const ENV_CONFIG: &str = "STOLASEDR_CONFIG";
pub const ENV_SOCKET: &str = "STOLASEDR_SOCKET";
pub const ENV_STATE_DIR: &str = "STOLASEDR_STATE_DIR";

/// Name of the systemd unit that runs the agent.
pub const SYSTEMD_UNIT: &str = "stolasedr.service";

fn from_env_or(var: &str, default: &str) -> PathBuf {
    match std::env::var_os(var) {
        Some(value) if !value.is_empty() => PathBuf::from(value),
        _ => PathBuf::from(default),
    }
}

/// Path of the TOML configuration file.
pub fn config_path() -> PathBuf {
    from_env_or(ENV_CONFIG, DEFAULT_CONFIG_PATH)
}

/// Path of the Unix socket the agent listens on.
pub fn socket_path() -> PathBuf {
    from_env_or(ENV_SOCKET, DEFAULT_SOCKET_PATH)
}

/// Directory holding persistent agent state (baselines, quarantine, rule cache).
pub fn state_dir() -> PathBuf {
    from_env_or(ENV_STATE_DIR, DEFAULT_STATE_DIR)
}

/// Directory where quarantined files are stored.
pub fn quarantine_dir() -> PathBuf {
    state_dir().join("quarantine")
}
