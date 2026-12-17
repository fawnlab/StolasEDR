//! Alert delivery: journal logging, severity filtering, de-duplication and
//! Telegram.

use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    fmt::Write as _,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, PoisonError, RwLock,
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use stolasedr_core::{
    alert::{escape_html, render_telegram_html, Action, Alert, AlertKind, RenderContext, Severity},
    config::{Alerts, Config, Delivery},
    dedup::{Decision, Deduplicator},
    host::HostInfo,
    i18n::Language,
    ipc::EventRecord,
    telegram::TelegramClient,
};
use tracing::{error, info, warn};

use crate::store::Store;

/// How many recent alerts are kept in memory for `stolasedr events`.
const EVENT_HISTORY: usize = 500;

/// Settings derived from the configuration. Replaced as a whole on reload so
/// that an in-flight delivery always sees a consistent snapshot.
struct Settings {
    language: Language,
    min_severity: Severity,
    alerts: Alerts,
    telegram: Option<TelegramClient>,
}

impl Settings {
    fn from_config(config: &Config) -> Result<Self> {
        let telegram = if config.telegram.enabled {
            Some(
                TelegramClient::new(&config.telegram.bot_token, &config.telegram.chat_id)
                    .context("configuring Telegram")?,
            )
        } else {
            None
        };
        Ok(Self {
            language: config.general.language,
            min_severity: config.alerts.min_severity,
            alerts: config.alerts.clone(),
            telegram,
        })
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Counters {
    pub sent: u64,
    pub suppressed: u64,
    pub failed: u64,
}

pub struct Notifier {
    /// Changes when the server is renamed (configuration or panel).
    host: RwLock<HostInfo>,
    settings: RwLock<Arc<Settings>>,
    dedup: Mutex<Deduplicator>,
    /// In-memory history, used when the database is unavailable.
    events: Mutex<VecDeque<EventRecord>>,
    store: Option<Arc<Store>>,
    digest: Mutex<Digest>,
    sent: AtomicU64,
    suppressed: AtomicU64,
    failed: AtomicU64,
}

impl Notifier {
    /// Alerts from the history, newest first.
    pub fn events(
        &self,
        limit: usize,
        before_id: Option<i64>,
        min_severity: Option<Severity>,
    ) -> Vec<EventRecord> {
        if let Some(store) = &self.store {
            match store.events(limit, before_id, min_severity) {
                Ok(events) => return events,
                Err(e) => warn!("reading event history failed: {e:#}"),
            }
        }
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .rev()
            .filter(|e| match min_severity {
                Some(min) => e.severity >= min,
                None => true,
            })
            .take(limit)
            .cloned()
            .collect()
    }

    /// Most recent alerts, newest first.
    pub fn recent_events(&self, limit: usize) -> Vec<EventRecord> {
        self.events(limit, None, None)
    }

    /// Keeps an event in the history (and so in the panel) without sending
    /// it anywhere.
    pub fn record(&self, alert: &Alert) {
        log_alert(alert);
        self.remember(alert);
    }

    fn remember(&self, alert: &Alert) {
        let record = EventRecord::from(alert);
        if let Some(store) = &self.store {
            match store.insert_event(&record) {
                Ok(_) => return,
                Err(e) => warn!("writing event history failed: {e:#}"),
            }
        }
        let mut events = self.events.lock().unwrap_or_else(PoisonError::into_inner);
        if events.len() >= EVENT_HISTORY {
            events.pop_front();
        }
        events.push_back(record);
    }

    pub fn new(config: &Config, host: HostInfo, store: Option<Arc<Store>>) -> Result<Self> {
        Ok(Self {
            host: RwLock::new(host),
            store,
            settings: RwLock::new(Arc::new(Settings::from_config(config)?)),
            dedup: Mutex::new(Deduplicator::new(Duration::from_secs(
                config.alerts.dedup_window_secs,
            ))),
            events: Mutex::new(VecDeque::with_capacity(EVENT_HISTORY)),
            digest: Mutex::new(Digest::new()),
            sent: AtomicU64::new(0),
            suppressed: AtomicU64::new(0),
            failed: AtomicU64::new(0),
        })
    }

    /// How the server is named in messages right now.
    pub fn host(&self) -> HostInfo {
        self.host
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Applies a new name; returns whether anything changed.
    pub fn rename(&self, hostname: Option<String>, panel_name: Option<Option<String>>) -> bool {
        let mut host = self.host.write().unwrap_or_else(PoisonError::into_inner);
        let before = host.clone();
        if let Some(hostname) = hostname {
            host.hostname = hostname;
        }
        if let Some(panel_name) = panel_name {
            host.panel_name = panel_name;
        }
        *host != before
    }

    pub fn apply_config(&self, config: &Config) -> Result<()> {
        let settings = Arc::new(Settings::from_config(config)?);
        *self
            .settings
            .write()
            .unwrap_or_else(PoisonError::into_inner) = settings;
        self.dedup
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .set_window(Duration::from_secs(config.alerts.dedup_window_secs));
        Ok(())
    }

    pub fn telegram_enabled(&self) -> bool {
        self.settings().telegram.is_some()
    }

    pub fn counters(&self) -> Counters {
        Counters {
            sent: self.sent.load(Ordering::Relaxed),
            suppressed: self.suppressed.load(Ordering::Relaxed),
            failed: self.failed.load(Ordering::Relaxed),
        }
    }

    /// Records an alert in the journal and delivers it to Telegram, subject
    /// to the severity threshold and de-duplication.
    ///
    /// Delivery failures are logged, never propagated: a broken notification
    /// channel must not stop detection.
    pub async fn notify(&self, alert: &Alert) {
        log_alert(alert);
        if !matches!(alert.kind, AlertKind::Test) {
            self.remember(alert);
        }

        let settings = self.settings();
        if alert.severity < settings.min_severity {
            return;
        }
        match settings.alerts.delivery_for(alert.kind) {
            Delivery::Instant => {}
            Delivery::Digest => {
                self.digest
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .add(alert);
                return;
            }
            // History and the daily report already have it.
            Delivery::Report | Delivery::Off => return,
        }

        let suppressed = match &alert.dedup_key {
            Some(key) => {
                let decision = self
                    .dedup
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .check(key, Instant::now());
                match decision {
                    Decision::Suppress => {
                        self.suppressed.fetch_add(1, Ordering::Relaxed);
                        return;
                    }
                    Decision::Send {
                        suppressed_since_last,
                    } => suppressed_since_last,
                }
            }
            None => 0,
        };

        let Some(telegram) = settings.telegram.as_ref() else {
            return;
        };

        let text = render_telegram_html(
            alert,
            &RenderContext {
                host: &self.host(),
                language: settings.language,
                suppressed,
            },
        );
        match telegram.send_html(&text).await {
            Ok(()) => {
                self.sent.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                self.failed.fetch_add(1, Ordering::Relaxed);
                error!(
                    kind = alert.kind.as_str(),
                    "failed to deliver alert to Telegram: {e}"
                );
            }
        }
    }

    /// Sends a test alert straight to Telegram, bypassing the severity filter
    /// and de-duplication, and reports the outcome to the caller.
    pub async fn send_test(&self, alert: &Alert) -> Result<(), String> {
        let settings = self.settings();
        let Some(telegram) = settings.telegram.as_ref() else {
            return Err("Telegram is not configured; run `stolasedr telegram set`".to_owned());
        };
        let text = render_telegram_html(
            alert,
            &RenderContext {
                host: &self.host(),
                language: settings.language,
                suppressed: 0,
            },
        );
        telegram.send_html(&text).await.map_err(|e| e.to_string())
    }

    /// Sends a ready-made HTML message (reports, bot answers built elsewhere).
    pub async fn send_text(&self, html: &str) -> Result<(), String> {
        let settings = self.settings();
        let Some(telegram) = settings.telegram.as_ref() else {
            return Err("Telegram is not configured".to_owned());
        };
        telegram.send_html(html).await.map_err(|e| e.to_string())
    }

    fn settings(&self) -> Arc<Settings> {
        Arc::clone(&self.settings.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Sends the summary of digest alerts once the configured interval has
    /// passed. Called every minute by [`run_digest`].
    pub async fn tick_digest(&self) {
        let settings = self.settings();
        let interval = Duration::from_secs(settings.alerts.digest_interval_mins * 60);
        let html = {
            let mut digest = self.digest.lock().unwrap_or_else(PoisonError::into_inner);
            if digest.started.elapsed() < interval {
                return;
            }
            let html = digest.render(
                &self.host(),
                settings.language,
                settings.alerts.digest_interval_mins,
            );
            *digest = Digest::new();
            html
        };
        let (Some(html), Some(telegram)) = (html, settings.telegram.as_ref()) else {
            return;
        };
        match telegram.send_html(&html).await {
            Ok(()) => {
                self.sent.fetch_add(1, Ordering::Relaxed);
            }
            Err(e) => {
                self.failed.fetch_add(1, Ordering::Relaxed);
                error!("failed to deliver alert summary to Telegram: {e}");
            }
        }
    }
}

/// Background task flushing digest alerts.
pub async fn run_digest(daemon: Arc<crate::daemon::Daemon>) {
    let mut tick = tokio::time::interval(Duration::from_secs(60));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        daemon.notifier().tick_digest().await;
    }
}

/// Upper bound on distinct subjects remembered per kind, so that an attacker
/// rotating addresses cannot grow memory without limit.
const DIGEST_MAX_SUBJECTS: usize = 1000;
/// Subjects listed by name in the summary, per kind.
const DIGEST_TOP: usize = 5;

#[derive(Default)]
struct DigestBucket {
    title: String,
    count: u64,
    blocked: u64,
    severity: Severity,
    subjects: HashMap<String, u64>,
    other_subjects: u64,
}

/// Alerts waiting for the next summary, grouped by kind.
struct Digest {
    started: Instant,
    buckets: BTreeMap<AlertKind, DigestBucket>,
}

impl Digest {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            buckets: BTreeMap::new(),
        }
    }

    fn add(&mut self, alert: &Alert) {
        let bucket = self.buckets.entry(alert.kind).or_default();
        if bucket.title.is_empty() {
            bucket.title.clone_from(&alert.title);
        }
        bucket.count += 1;
        bucket.severity = bucket.severity.max(alert.severity);
        if alert.action == Some(Action::IpBlocked) {
            bucket.blocked += 1;
        }
        // The dedup key names the subject after its prefix: "ssh-bruteforce:<ip>".
        let subject = alert
            .dedup_key
            .as_deref()
            .and_then(|key| key.split_once(':').map(|(_, s)| s.to_owned()));
        if let Some(subject) = subject {
            let known = bucket.subjects.len();
            match bucket.subjects.get_mut(&subject) {
                Some(n) => *n += 1,
                None if known < DIGEST_MAX_SUBJECTS => {
                    bucket.subjects.insert(subject, 1);
                }
                None => bucket.other_subjects += 1,
            }
        }
    }

    /// The summary message, or `None` when nothing was collected.
    fn render(&self, host: &HostInfo, language: Language, mins: u64) -> Option<String> {
        if self.buckets.is_empty() {
            return None;
        }
        let s = language.strings();
        let mut out = String::new();
        let _ = writeln!(
            out,
            "📋 <b>{}</b> · {}",
            escape_html(&s.digest_title.replace("{mins}", &mins.to_string())),
            escape_html(&host.display())
        );
        for bucket in self.buckets.values() {
            let _ = write!(
                out,
                "\n<b>{}</b> ({}): {} {}",
                escape_html(&bucket.title),
                bucket.severity.label(s),
                bucket.count,
                s.digest_total
            );
            if bucket.blocked > 0 {
                let _ = write!(out, ", {} {}", s.digest_blocked, bucket.blocked);
            }
            out.push('\n');
            let mut top: Vec<_> = bucket.subjects.iter().collect();
            top.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
            for (subject, n) in top.iter().take(DIGEST_TOP) {
                let _ = writeln!(out, "  <code>{}</code> ×{n}", escape_html(subject));
            }
            let rest = top.len().saturating_sub(DIGEST_TOP) as u64 + bucket.other_subjects;
            if rest > 0 {
                let _ = writeln!(out, "  {}", s.digest_more.replace("{n}", &rest.to_string()));
            }
        }
        let _ = write!(out, "\n<i>{}</i> <code>stolas alerts</code>", s.digest_hint);
        Some(out)
    }
}

/// Every alert ends up in the journal, regardless of Telegram, so that there
/// is a local audit trail even when the notification channel is down.
fn log_alert(alert: &Alert) {
    let fields = alert
        .fields
        .iter()
        .map(|(k, v)| format!("{k}={v:?}"))
        .collect::<Vec<_>>()
        .join(" ");
    let kind = alert.kind.as_str();
    match alert.severity {
        Severity::Info => info!(kind, "ALERT {}: {} {}", "INFO", alert.title, fields),
        Severity::Warning => warn!(kind, "ALERT {}: {} {}", "WARNING", alert.title, fields),
        Severity::Critical => error!(kind, "ALERT {}: {} {}", "CRITICAL", alert.title, fields),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bruteforce(ip: &str) -> Alert {
        Alert::new(
            AlertKind::SshBruteForce,
            Severity::Warning,
            "SSH brute force",
        )
        .with_dedup_key(format!("ssh-bruteforce:{ip}"))
    }

    #[test]
    fn digest_counts_subjects_and_renders_top() {
        let mut digest = Digest::new();
        for _ in 0..3 {
            digest.add(&bruteforce("203.0.113.1"));
        }
        for i in 2..10 {
            digest.add(&bruteforce(&format!("203.0.113.{i}")));
        }
        let host = HostInfo {
            hostname: "web-01".into(),
            primary_ip: None,
            panel_name: None,
        };
        let html = digest.render(&host, Language::En, 60).unwrap();
        assert!(html.contains("11 events"));
        assert!(html.contains("<code>203.0.113.1</code> ×3"));
        assert!(html.contains("and 4 more"));
    }

    #[test]
    fn empty_digest_sends_nothing() {
        let host = HostInfo {
            hostname: "web-01".into(),
            primary_ip: None,
            panel_name: None,
        };
        assert!(Digest::new().render(&host, Language::En, 60).is_none());
    }
}
