//! Daemon lifecycle: startup, signal handling, configuration reload, shutdown,
//! and the state shared by detectors.

use std::{
    collections::{BTreeMap, HashMap},
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError, RwLock},
    time::{Duration, Instant, SystemTime},
};

use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use std::net::IpAddr;
use stolasedr_core::{
    alert::Alert,
    allowlist::{self, Allowlist},
    api::Ban,
    audit::AuditReport,
    config::{self, Config},
    events,
    host::HostInfo,
    intel::{Blocklist, PoolEntry},
    ipc::{AccountInfo, CloudLink, DaemonStatus, DetectorStatus, SubscriptionInfo},
    paths, sysinfo, VERSION,
};

use crate::{
    protect::{self, Firewall},
    store::Store,
};
use tokio::{
    signal::unix::{signal, SignalKind},
    sync::Notify,
};
use tracing::{info, warn};

use crate::{detectors, ipc_server, notifier::Notifier, stats::Stats};

#[cfg(feature = "yara")]
use stolasedr_core::yara::YaraEngine;

/// Upper bound on how long shutdown waits for the "agent stopped" alert, so
/// that a dead network never delays a reboot.
const SHUTDOWN_ALERT_TIMEOUT: Duration = Duration::from_secs(5);
/// A collective blocklist entry is never enforced longer than this.
const POOL_MAX_MINUTES: u64 = 7 * 24 * 60;

/// The collective blocklist and its lookup table.
#[derive(Default)]
struct NetworkPool {
    list: Blocklist,
    index: HashMap<IpAddr, PoolEntry>,
}

/// Shared state of the running agent.
pub struct Daemon {
    config_path: PathBuf,
    config: RwLock<Config>,
    notifier: Notifier,
    allowlist: AllowlistHandle,
    health: Mutex<BTreeMap<&'static str, DetectorStatus>>,
    scan_trigger: Notify,
    stats: Stats,
    store: Option<Arc<Store>>,
    firewall: Firewall,
    audit: RwLock<Option<AuditReport>>,
    /// The collective blocklist: enriches alerts and, in protect mode with
    /// `cloud.use_blocklist`, is enforced in the firewall.
    network_pool: RwLock<Arc<NetworkPool>>,
    /// Version of the pool currently enforced, and whether it was enforced.
    pool_applied: Mutex<(u64, bool)>,
    #[cfg(feature = "yara")]
    yara: RwLock<Option<Arc<YaraEngine>>>,
    /// Last successful cloud heartbeat, latest error and subscription
    /// (`url` is filled in from the configuration by `status`).
    cloud_link: Mutex<CloudLink>,
    started_at: DateTime<Utc>,
    started: Instant,
}

impl Daemon {
    pub fn store(&self) -> Option<&Store> {
        self.store.as_deref()
    }

    pub fn firewall_available(&self) -> bool {
        self.firewall.available()
    }

    /// Latest security audit.
    pub fn last_audit(&self) -> Option<AuditReport> {
        self.audit
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn set_audit(&self, report: AuditReport) {
        *self.audit.write().unwrap_or_else(PoisonError::into_inner) = Some(report);
    }

    /// Bans an address after the safety checks in [`protect::refusal`].
    /// Returns the ban duration in minutes. Blocking (runs `nft`).
    pub fn ban(
        &self,
        ip: IpAddr,
        reason: &str,
        source: &str,
        minutes: Option<u64>,
    ) -> std::result::Result<u64, String> {
        let config = self.config();
        if let Some(refusal) = protect::refusal(ip, &config, &self.allowlist()) {
            return Err(refusal.describe().to_owned());
        }
        let ip = protect::canonical(ip);
        let previous = self
            .store()
            .and_then(|s| {
                s.ban_count_since(&ip.to_string(), Utc::now() - chrono::Duration::days(7))
                    .ok()
            })
            .unwrap_or(0);
        let minutes = minutes.unwrap_or_else(|| {
            protect::ban_minutes(
                config.protect.ban_minutes,
                config.protect.max_ban_minutes,
                previous,
            )
        });
        self.firewall.ban(ip, minutes)?;
        let now = Utc::now();
        let record = Ban {
            ip: ip.to_string(),
            reason: reason.to_owned(),
            source: source.to_owned(),
            created_at: now,
            expires_at: now + chrono::Duration::minutes(minutes as i64),
        };
        if let Some(store) = self.store() {
            if let Err(e) = store.insert_ban(&record) {
                warn!("recording ban failed: {e:#}");
            }
        }
        info!(ip = %ip, minutes, reason, source, "address banned");
        Ok(minutes)
    }

    /// Bans an attacker when protect mode and the matching switch are on.
    /// `None` means automatic response is off for this source. Blocking.
    pub fn auto_ban(
        &self,
        ip: IpAddr,
        reason: &str,
        source: &str,
    ) -> Option<std::result::Result<u64, String>> {
        let config = self.config();
        let enabled = config.protect_active()
            && match source {
                "ssh" => config.protect.ban_ssh_bruteforce,
                "http" => config.protect.ban_http_attackers,
                "services" => config.protect.ban_service_bruteforce,
                _ => false,
            };
        enabled.then(|| self.ban(ip, reason, source, None))
    }

    /// Lifts a ban. Blocking.
    pub fn unban(&self, ip: IpAddr) -> std::result::Result<(), String> {
        let ip = protect::canonical(ip);
        self.firewall.unban(ip)?;
        if let Some(store) = self.store() {
            let _ = store.end_ban(&ip.to_string());
        }
        info!(ip = %ip, "ban lifted");
        Ok(())
    }

    pub fn active_bans(&self) -> Vec<Ban> {
        self.store()
            .and_then(|s| s.active_bans().ok())
            .unwrap_or_default()
    }

    /// Snapshot of the current configuration.
    pub fn config(&self) -> Config {
        self.config
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub fn notifier(&self) -> &Notifier {
        &self.notifier
    }

    /// How the server is named right now (configuration and panel).
    pub fn host(&self) -> HostInfo {
        self.notifier.host()
    }

    /// Records the outcome of a cloud heartbeat: `None` = success.
    pub fn set_cloud_contact(&self, error: Option<String>) {
        let mut link = self
            .cloud_link
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if error.is_none() {
            link.last_contact = Some(Utc::now());
        }
        link.last_error = error;
    }

    /// Subscription from the last heartbeat; `None` when the cloud did not say.
    pub fn set_subscription(&self, info: Option<SubscriptionInfo>) {
        self.cloud_link
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .subscription = info;
    }

    pub fn subscription(&self) -> Option<SubscriptionInfo> {
        self.cloud_link
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .subscription
            .clone()
    }

    /// Applies the name given in the panel; `None` clears it.
    pub fn set_panel_name(&self, name: Option<String>) {
        if self.notifier.rename(None, Some(name.clone())) {
            if let Err(e) = stolasedr_core::cloud::save_panel_name(name.as_deref()) {
                warn!("could not store the panel name: {e}");
            }
            info!(
                name = name.as_deref().unwrap_or("-"),
                "server renamed in the panel"
            );
        }
    }

    pub fn stats(&self) -> &Stats {
        &self.stats
    }

    /// Records an alert in the statistics and delivers it. Addresses that
    /// the StolasEDR network knows as attackers are marked in the alert.
    pub async fn alert(&self, alert: &Alert) {
        self.stats.record_alert(alert);
        match self.enrich(alert) {
            Some(enriched) => self.notifier.notify(&enriched).await,
            None => self.notifier.notify(alert).await,
        }
    }

    fn enrich(&self, alert: &Alert) -> Option<Alert> {
        let pool = Arc::clone(
            &self
                .network_pool
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        );
        if pool.index.is_empty() {
            return None;
        }
        let entry = alert
            .fields
            .iter()
            .filter_map(|(_, value)| value.parse::<IpAddr>().ok())
            .find_map(|ip| pool.index.get(&protect::canonical(ip)))?;
        let s = self.config().general.language.strings();
        Some(
            alert.clone().with_field(
                s.label_network,
                s.network_attacked
                    .replace("{n}", &entry.servers.to_string()),
            ),
        )
    }

    /// Takes a new collective blocklist and enforces it when protect mode
    /// and `cloud.use_blocklist` allow. Blocking.
    pub fn set_network_pool(&self, list: Blocklist) {
        let pool = Arc::new(NetworkPool {
            index: list.index(),
            list,
        });
        *self
            .network_pool
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Arc::clone(&pool);
        self.sync_pool(&pool.list);
    }

    /// Re-checks the pool against the current settings (mode changes).
    /// Blocking.
    pub fn resync_pool(&self) {
        let pool = Arc::clone(
            &self
                .network_pool
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        );
        self.sync_pool(&pool.list);
    }

    /// Applies or withdraws the pool in the firewall when the list or the
    /// settings changed. Addresses the agent never bans are left out.
    /// Blocking.
    fn sync_pool(&self, list: &Blocklist) {
        let config = self.config();
        let enforce = config.protect_active() && config.cloud.use_blocklist;
        let wanted = (list.version, enforce);
        {
            let applied = self
                .pool_applied
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if *applied == wanted {
                return;
            }
        }
        let entries: Vec<(IpAddr, u64)> = if enforce {
            let allow = self.allowlist();
            let now = Utc::now();
            list.entries
                .iter()
                .filter(|e| protect::refusal(e.ip, &config, &allow).is_none())
                .filter_map(|e| {
                    let minutes = (e.expires_at - now).num_minutes();
                    (minutes > 0).then(|| (e.ip, (minutes as u64).min(POOL_MAX_MINUTES)))
                })
                .collect()
        } else {
            Vec::new()
        };
        match self.firewall.set_pool(&entries) {
            Ok(()) => {
                if enforce {
                    info!(
                        version = list.version,
                        addresses = entries.len(),
                        "collective blocklist enforced"
                    );
                }
                *self
                    .pool_applied
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = wanted;
            }
            Err(e) => warn!("collective blocklist not applied: {e}"),
        }
    }

    /// Addresses of the collective blocklist enforced right now.
    pub fn pool_size(&self) -> usize {
        self.firewall.pool_size()
    }

    /// Current allowlist, reloaded automatically when the file changes.
    pub fn allowlist(&self) -> Arc<Allowlist> {
        self.allowlist.current()
    }

    /// Wakes the file scanner for an immediate full scan.
    pub fn request_scan(&self) {
        self.scan_trigger.notify_one();
    }

    pub fn scan_requested(&self) -> &Notify {
        &self.scan_trigger
    }

    /// Compiled YARA rules, if available.
    #[cfg(feature = "yara")]
    pub fn yara(&self) -> Option<Arc<YaraEngine>> {
        self.yara
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Recompiles the YARA rules. Returns a short summary.
    pub fn reload_rules(&self) -> String {
        #[cfg(feature = "yara")]
        {
            let engine = load_yara(&self.config());
            let summary = match &engine {
                Some(e) => format!("{} YARA rules loaded", e.rule_count()),
                None => "YARA is disabled".to_owned(),
            };
            *self.yara.write().unwrap_or_else(PoisonError::into_inner) = engine.map(Arc::new);
            summary
        }
        #[cfg(not(feature = "yara"))]
        {
            "this build has no YARA support".to_owned()
        }
    }

    fn yara_rule_count(&self) -> Option<usize> {
        #[cfg(feature = "yara")]
        {
            self.yara().map(|e| e.rule_count())
        }
        #[cfg(not(feature = "yara"))]
        {
            None
        }
    }

    /// Records the outcome of a detector run for `stolasedr status`.
    pub fn report_health(&self, name: &'static str, enabled: bool, detail: impl Into<String>) {
        let status = DetectorStatus {
            name: name.to_owned(),
            enabled,
            last_run: enabled.then(Utc::now),
            detail: detail.into(),
        };
        self.health
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(name, status);
    }

    pub fn detector_health(&self) -> Vec<DetectorStatus> {
        self.health
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .cloned()
            .collect()
    }

    /// Re-reads the configuration file. On error the running configuration
    /// is kept unchanged.
    pub fn reload(&self) -> Result<()> {
        let new = Config::load(&self.config_path)
            .with_context(|| format!("loading {}", self.config_path.display()))?;
        warn_about_config(&self.config_path, &new);
        self.notifier.apply_config(&new)?;
        let hostname = HostInfo::detect_name(new.general.server_name.as_deref());
        self.notifier.rename(Some(hostname), None);
        let rules_changed = {
            let old = self.config.read().unwrap_or_else(PoisonError::into_inner);
            old.yara != new.yara
        };
        *self.config.write().unwrap_or_else(PoisonError::into_inner) = new;
        if rules_changed {
            info!("{}", self.reload_rules());
        }
        // Protect mode or `cloud.use_blocklist` may have changed.
        self.resync_pool();
        info!("configuration reloaded");
        Ok(())
    }

    pub fn status(&self) -> DaemonStatus {
        let config = self.config();
        let host = self.host();
        let counters = self.notifier.counters();
        DaemonStatus {
            version: VERSION.to_owned(),
            pid: std::process::id(),
            started_at: self.started_at,
            uptime_secs: self.started.elapsed().as_secs(),
            mode: config.general.mode,
            language: config.general.language,
            telegram_enabled: self.notifier.telegram_enabled(),
            alerts_sent: counters.sent,
            alerts_suppressed: counters.suppressed,
            alerts_failed: counters.failed,
            hostname: host.hostname.clone(),
            display_name: host.display(),
            panel_name: host.panel_name.clone(),
            primary_ip: host.primary_ip.map(|ip| ip.to_string()),
            config_path: self.config_path.display().to_string(),
            detectors: self.detector_health(),
            memory_rss_kb: sysinfo::own_rss_kb(),
            yara_rules: self.yara_rule_count(),
            telegram_admins: if config.telegram.enabled && config.telegram.commands_enabled {
                config.telegram.admin_user_ids.len()
            } else {
                0
            },
            protect_active: config.protect_active(),
            active_bans: self.active_bans().len(),
            security_score: self.last_audit().map(|a| a.score),
            account: AccountInfo {
                plan: config.account.plan,
                server_id: config.account.server_id.clone(),
                watcher_id: config.account.watcher_id.clone(),
                server_limit: config.account.plan.server_limit(),
                watcher_limit: config.account.plan.watcher_limit(),
            },
            cloud: CloudLink {
                url: config.cloud.url.clone(),
                ..self
                    .cloud_link
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone()
            },
            panel_commands: config.cloud.panel_commands.clone(),
        }
    }
}

/// Puts bans that have not expired yet back into the firewall. Blocking.
fn restore_bans(firewall: &Firewall, store: &Store) {
    let now = Utc::now();
    for ban in store.active_bans().unwrap_or_default() {
        let remaining = (ban.expires_at - now).num_minutes().max(1) as u64;
        if let Ok(ip) = ban.ip.parse::<IpAddr>() {
            if let Err(e) = firewall.ban(ip, remaining) {
                warn!("restoring ban for {} failed: {e}", ban.ip);
            }
        }
    }
}

/// Re-creates the ban table when something removed it (`nft flush ruleset`,
/// a firewall service restart) and restores the active bans.
async fn guard_firewall(daemon: Arc<Daemon>) {
    let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        let worker = Arc::clone(&daemon);
        let _ = tokio::task::spawn_blocking(move || {
            if !worker.firewall.available() || worker.firewall.present() {
                return;
            }
            warn!("the nftables ban table was removed by someone else; restoring it");
            match worker.firewall.rebuild() {
                Ok(()) => {
                    if let Some(store) = worker.store() {
                        restore_bans(&worker.firewall, store);
                    }
                }
                Err(e) => warn!("restoring the ban table failed: {e}"),
            }
        })
        .await;
    }
}

#[cfg(feature = "yara")]
fn load_yara(config: &Config) -> Option<YaraEngine> {
    if !config.yara.enabled {
        return None;
    }
    // Signed rules from the feed, then the administrator's own.
    let feed = paths::state_dir().join("feed").join("yara");
    let loaded = YaraEngine::load_dirs(&[
        ("feed_", feed.as_path()),
        ("", Path::new(&config.yara.rules_dir)),
    ]);
    for warning in &loaded.warnings {
        warn!("YARA rules skipped: {warning}");
    }
    if let Some(engine) = &loaded.engine {
        info!(rules = engine.rule_count(), "YARA rules compiled");
    }
    loaded.engine
}

/// Runs the agent until SIGTERM or SIGINT.
pub async fn run() -> Result<()> {
    ensure_privileges()?;

    // Claim the control socket first: a second instance must stop here,
    // before it rebuilds the nftables table and drops the running agent's bans.
    // Connections made before the server starts wait in the backlog.
    let socket_path = paths::socket_path();
    let listener = ipc_server::bind(&socket_path).await?;

    let config_path = paths::config_path();
    let config =
        Config::load(&config_path).with_context(|| format!("loading {}", config_path.display()))?;
    warn_about_config(&config_path, &config);

    let state_dir = paths::state_dir();
    fs::create_dir_all(&state_dir).with_context(|| format!("creating {}", state_dir.display()))?;

    let mut host = HostInfo::detect(config.general.server_name.as_deref());
    host.panel_name = stolasedr_core::cloud::load_panel_name();
    let db_path = state_dir.join("stolasedr.db");
    let store = match Store::open(&db_path) {
        Ok(store) => Some(Arc::new(store)),
        Err(e) => {
            warn!("event history disabled, keeping events in memory only: {e:#}");
            None
        }
    };
    let notifier = Notifier::new(&config, host.clone(), store.clone())?;

    // Rebuild the ban table and restore bans that have not expired yet.
    let firewall = tokio::task::spawn_blocking(Firewall::init).await?;
    if let Some(store) = &store {
        restore_bans(&firewall, store);
    }

    info!(
        version = VERSION,
        hostname = %host.display(),
        mode = %config.general.mode,
        language = %config.general.language,
        telegram = notifier.telegram_enabled(),
        "StolasEDR agent starting"
    );

    #[cfg(feature = "yara")]
    let yara = {
        let config = config.clone();
        tokio::task::spawn_blocking(move || load_yara(&config))
            .await
            .ok()
            .flatten()
            .map(Arc::new)
    };

    let daemon = Arc::new(Daemon {
        config_path,
        config: RwLock::new(config),
        notifier,
        allowlist: AllowlistHandle::new(allowlist::default_path()),
        health: Mutex::new(BTreeMap::new()),
        scan_trigger: Notify::new(),
        stats: Stats::new(),
        store,
        firewall,
        audit: RwLock::new(None),
        network_pool: RwLock::new(Arc::new(NetworkPool::default())),
        pool_applied: Mutex::new((0, false)),
        #[cfg(feature = "yara")]
        yara: RwLock::new(yara),
        cloud_link: Mutex::new(CloudLink::default()),
        started_at: Utc::now(),
        started: Instant::now(),
    });

    // Register signal handlers before announcing readiness so that an early
    // SIGTERM is never lost.
    let mut sigterm = signal(SignalKind::terminate()).context("installing SIGTERM handler")?;
    let mut sigint = signal(SignalKind::interrupt()).context("installing SIGINT handler")?;
    let mut sighup = signal(SignalKind::hangup()).context("installing SIGHUP handler")?;

    let server = tokio::spawn(ipc_server::serve(listener, Arc::clone(&daemon)));
    info!(socket = %socket_path.display(), "control socket ready");

    daemon
        .notifier
        .notify(&events::agent_started(&daemon.config()))
        .await;

    let detector_tasks = detectors::spawn_all(&daemon);
    let digest_task = tokio::spawn(crate::notifier::run_digest(Arc::clone(&daemon)));
    let firewall_task = tokio::spawn(guard_firewall(Arc::clone(&daemon)));
    info!(memory_kb = sysinfo::own_rss_kb(), "all detectors started");

    loop {
        tokio::select! {
            _ = sigterm.recv() => {
                info!("SIGTERM received, shutting down");
                break;
            }
            _ = sigint.recv() => {
                info!("SIGINT received, shutting down");
                break;
            }
            _ = sighup.recv() => {
                info!("SIGHUP received, reloading configuration");
                if let Err(e) = daemon.reload() {
                    warn!("reload failed, keeping the previous configuration: {e:#}");
                }
            }
        }
    }

    for task in detector_tasks {
        task.abort();
    }
    digest_task.abort();
    firewall_task.abort();
    server.abort();
    let stopped = events::agent_stopped(&daemon.config());
    if tokio::time::timeout(SHUTDOWN_ALERT_TIMEOUT, daemon.notifier.notify(&stopped))
        .await
        .is_err()
    {
        warn!("timed out delivering the shutdown alert");
    }
    ipc_server::cleanup(&socket_path);
    info!("StolasEDR agent stopped");
    Ok(())
}

fn ensure_privileges() -> Result<()> {
    if nix::unistd::geteuid().is_root() {
        return Ok(());
    }
    if std::env::var_os("STOLASEDR_ALLOW_NON_ROOT").is_some() {
        warn!("running without root: most detectors will see only part of the system");
        return Ok(());
    }
    bail!("stolasedrd must run as root (set STOLASEDR_ALLOW_NON_ROOT=1 for development)")
}

fn warn_about_config(path: &Path, config: &Config) {
    if config::has_insecure_permissions(path) {
        warn!(
            path = %path.display(),
            "configuration file is accessible by other users; it contains secrets, run: chmod 600 {}",
            path.display()
        );
    }
    let in_cloud = config.cloud.url.is_some() && config.account.server_id.is_some();
    if !config.telegram.enabled && in_cloud {
        info!("alerts are delivered by the StolasEDR panel (local Telegram bot is optional)");
    } else if !config.telegram.enabled {
        warn!("Telegram alerts are disabled and the server is not connected to the cloud; alerts go to the system journal only (connect with `stolas enroll <token>` or configure `stolas telegram set`)");
    } else if config.telegram.commands_enabled && config.telegram.admin_user_ids.is_empty() {
        warn!("Telegram commands are enabled but no admin user ids are configured; the bot ignores all commands");
    }
}

/// Allowlist that reloads itself when the file on disk changes. The CLI
/// edits the file directly, so no explicit reload command is needed.
struct AllowlistHandle {
    path: PathBuf,
    cached: Mutex<(Option<SystemTime>, Arc<Allowlist>)>,
}

impl AllowlistHandle {
    fn new(path: PathBuf) -> Self {
        Self {
            path,
            cached: Mutex::new((None, Arc::new(Allowlist::default()))),
        }
    }

    fn current(&self) -> Arc<Allowlist> {
        let mtime = fs::metadata(&self.path).and_then(|m| m.modified()).ok();
        let mut cached = self.cached.lock().unwrap_or_else(PoisonError::into_inner);
        if cached.0 != mtime {
            match Allowlist::load(&self.path) {
                Ok(list) => {
                    if mtime.is_some() {
                        info!(
                            paths = list.paths.len(),
                            hashes = list.hashes.len(),
                            processes = list.processes.len(),
                            ips = list.ips.len(),
                            "allowlist loaded"
                        );
                    }
                    *cached = (mtime, Arc::new(list));
                }
                Err(e) => {
                    warn!("ignoring invalid allowlist, keeping the previous one: {e}");
                    cached.0 = mtime;
                }
            }
        }
        Arc::clone(&cached.1)
    }
}
