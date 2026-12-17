//! Host-level network flood detection (SYN floods, packet floods,
//! connection floods).
//!
//! The detector samples `/proc/net/dev` and `/proc/net/tcp*` every few
//! seconds and learns the usual packet rate and connection count. An alert
//! is raised when a metric jumps far above both a fixed floor and the learned
//! baseline, and a follow-up when the attack subsides.
//!
//! The agent cannot stop a volumetric attack — the link is saturated before
//! packets reach the server — so these alerts tell the owner to involve the
//! hosting provider early.

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use stolasedr_core::{
    alert::{Action, Alert, AlertKind, Severity},
    config::Network,
    i18n::Strings,
    procscan, sysinfo,
};
use tracing::warn;

use crate::daemon::Daemon;

const NAME: &str = "network";
/// Samples needed before baselines are trusted.
const WARMUP_SAMPLES: u32 = 30;
/// Consecutive calm samples before an attack is declared over.
const CALM_SAMPLES: u32 = 6;
const EWMA_ALPHA: f64 = 0.05;
const TOP_SOURCES: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Metric {
    SynRecv,
    Packets,
    Connections,
}

#[derive(Debug, Clone, Default)]
pub struct Sample {
    pub rx_packets: u64,
    pub syn_recv: u64,
    pub established: u64,
    pub top_syn: Vec<(IpAddr, u64)>,
    pub top_established: Vec<(IpAddr, u64)>,
}

impl Sample {
    fn take() -> Self {
        let net = sysinfo::total_network(&sysinfo::network_counters());
        let mut syn: HashMap<IpAddr, u64> = HashMap::new();
        let mut est: HashMap<IpAddr, u64> = HashMap::new();
        let mut sample = Sample {
            rx_packets: net.rx_packets,
            ..Sample::default()
        };
        for socket in procscan::read_tcp_sockets() {
            match socket.state {
                procscan::TCP_SYN_RECV => {
                    sample.syn_recv += 1;
                    if let Some(ip) = socket.remote_ip {
                        *syn.entry(ip).or_default() += 1;
                    }
                }
                procscan::TCP_ESTABLISHED => {
                    sample.established += 1;
                    if let Some(ip) = socket.remote_ip {
                        *est.entry(ip).or_default() += 1;
                    }
                }
                _ => {}
            }
        }
        sample.top_syn = top(syn);
        sample.top_established = top(est);
        sample
    }
}

fn top(map: HashMap<IpAddr, u64>) -> Vec<(IpAddr, u64)> {
    let mut v: Vec<(IpAddr, u64)> = map.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    v.truncate(TOP_SOURCES);
    v
}

#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    Started {
        metric: Metric,
        value: u64,
        baseline: u64,
        sources: Vec<(IpAddr, u64)>,
    },
    Ended {
        metric: Metric,
    },
}

#[derive(Debug, Default)]
struct MetricState {
    baseline: f64,
    active: bool,
    calm: u32,
}

/// Learns baselines and turns samples into attack start/end events.
#[derive(Debug, Default)]
pub struct Monitor {
    previous: Option<(u64, Instant)>,
    samples: u32,
    states: HashMap<Metric, MetricState>,
}

impl Monitor {
    pub fn update(&mut self, sample: &Sample, now: Instant, cfg: &Network) -> Vec<Event> {
        let pps = match self.previous {
            Some((packets, at)) => {
                let secs = now.duration_since(at).as_secs_f64().max(0.001);
                (sample.rx_packets.saturating_sub(packets) as f64 / secs) as u64
            }
            None => 0,
        };
        let first = self.previous.is_none();
        self.previous = Some((sample.rx_packets, now));
        if first {
            return Vec::new();
        }
        self.samples = self.samples.saturating_add(1);
        let warmed_up = self.samples > WARMUP_SAMPLES;

        type Threshold = fn(f64, &Network) -> f64;
        type Check<'a> = (Metric, u64, Threshold, bool, &'a Vec<(IpAddr, u64)>);
        let no_sources: Vec<(IpAddr, u64)> = Vec::new();
        let mut events = Vec::new();
        let checks: [Check<'_>; 3] = [
            (
                Metric::SynRecv,
                sample.syn_recv,
                // Half-open connections have a fixed threshold: the normal
                // value is close to zero on almost every server.
                |_, cfg| f64::from(cfg.syn_recv_threshold),
                true,
                &sample.top_syn,
            ),
            (
                Metric::Packets,
                pps,
                |baseline, cfg| {
                    (baseline * cfg.spike_multiplier).max(cfg.min_packets_per_sec as f64)
                },
                warmed_up,
                &no_sources,
            ),
            (
                Metric::Connections,
                sample.established,
                |baseline, cfg| (baseline * cfg.spike_multiplier).max(cfg.min_connections as f64),
                warmed_up,
                &sample.top_established,
            ),
        ];

        for (metric, value, threshold_of, armed, sources) in checks {
            let state = self.states.entry(metric).or_default();
            let threshold = threshold_of(state.baseline, cfg);
            let attacking = armed && value as f64 > threshold;
            if attacking {
                state.calm = 0;
                if !state.active {
                    state.active = true;
                    events.push(Event::Started {
                        metric,
                        value,
                        baseline: state.baseline.round() as u64,
                        sources: sources.clone(),
                    });
                }
            } else {
                // Learn only from normal traffic, so an attack cannot raise
                // its own threshold.
                state.baseline = if state.baseline == 0.0 {
                    value as f64
                } else {
                    state.baseline * (1.0 - EWMA_ALPHA) + value as f64 * EWMA_ALPHA
                };
                if state.active {
                    state.calm += 1;
                    if state.calm >= CALM_SAMPLES {
                        state.active = false;
                        state.calm = 0;
                        events.push(Event::Ended { metric });
                    }
                }
            }
        }
        events
    }

    fn baselines(&self) -> (u64, u64) {
        let get = |m| self.states.get(&m).map_or(0, |s| s.baseline.round() as u64);
        (get(Metric::Packets), get(Metric::Connections))
    }
}

pub async fn run(daemon: Arc<Daemon>) {
    let mut monitor = Monitor::default();
    loop {
        let config = daemon.config();
        let cfg = config.network.clone();
        if !cfg.enabled {
            daemon.report_health(NAME, false, "disabled");
            monitor = Monitor::default();
            tokio::time::sleep(Duration::from_secs(60)).await;
            continue;
        }

        match tokio::task::spawn_blocking(Sample::take).await {
            Ok(sample) => {
                let events = monitor.update(&sample, Instant::now(), &cfg);
                let strings = config.general.language.strings();
                for event in &events {
                    daemon.alert(&build_alert(event, strings)).await;
                }
                let (pps, conns) = monitor.baselines();
                daemon.report_health(
                    NAME,
                    true,
                    format!(
                        "usual: {pps} packets/s, {conns} connections; now {} connections, {} half-open",
                        sample.established, sample.syn_recv
                    ),
                );
            }
            Err(e) => warn!("network sample failed: {e}"),
        }
        tokio::time::sleep(Duration::from_secs(cfg.interval_secs)).await;
    }
}

fn metric_title(metric: Metric, s: &Strings) -> (&'static str, &'static str) {
    match metric {
        Metric::SynRecv => (s.title_syn_flood, s.label_syn_recv),
        Metric::Packets => (s.title_packet_flood, s.label_packets),
        Metric::Connections => (s.title_connection_flood, s.label_connections),
    }
}

fn build_alert(event: &Event, s: &Strings) -> Alert {
    match event {
        Event::Started {
            metric,
            value,
            baseline,
            sources,
        } => {
            let (title, label) = metric_title(*metric, s);
            let severity = match metric {
                Metric::Connections => Severity::Warning,
                _ => Severity::Critical,
            };
            let mut alert = Alert::new(AlertKind::NetworkFlood, severity, title)
                .with_body(s.body_ddos)
                .with_field(label, value.to_string());
            if *metric != Metric::SynRecv {
                alert = alert.with_field(s.label_baseline, baseline.to_string());
            }
            if !sources.is_empty() {
                let list = sources
                    .iter()
                    .map(|(ip, n)| format!("{ip} ({n})"))
                    .collect::<Vec<_>>()
                    .join("\n");
                alert = alert.with_field(s.label_top_sources, list);
            }
            alert
                .with_action(Action::NeedsAttention)
                .with_dedup_key(format!("network:{metric:?}"))
        }
        Event::Ended { metric } => {
            let (title, _) = metric_title(*metric, s);
            Alert::new(AlertKind::NetworkCalm, Severity::Info, s.title_network_calm)
                .with_field(s.label_category, title)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(packets: u64, syn: u64, est: u64) -> Sample {
        Sample {
            rx_packets: packets,
            syn_recv: syn,
            established: est,
            ..Sample::default()
        }
    }

    #[test]
    fn syn_flood_starts_and_ends() {
        let cfg = Network::default();
        let mut monitor = Monitor::default();
        let t0 = Instant::now();
        let step = Duration::from_secs(10);
        assert!(monitor.update(&sample(0, 0, 10), t0, &cfg).is_empty());
        let events = monitor.update(&sample(100, 5_000, 10), t0 + step, &cfg);
        assert!(matches!(
            &events[..],
            [Event::Started {
                metric: Metric::SynRecv,
                value: 5_000,
                ..
            }]
        ));
        // Still under attack: no duplicate event.
        assert!(monitor
            .update(&sample(200, 4_000, 10), t0 + step * 2, &cfg)
            .is_empty());
        let mut ended = Vec::new();
        for i in 3..3 + CALM_SAMPLES {
            ended.extend(monitor.update(&sample(300, 0, 10), t0 + step * i, &cfg));
        }
        assert_eq!(
            ended,
            vec![Event::Ended {
                metric: Metric::SynRecv
            }]
        );
    }

    #[test]
    fn packet_flood_needs_baseline_and_large_jump() {
        let cfg = Network::default();
        let mut monitor = Monitor::default();
        let t0 = Instant::now();
        let step = Duration::from_secs(10);
        let mut packets = 0;
        // Normal traffic: 1 000 packets/s.
        for i in 0..=WARMUP_SAMPLES + 1 {
            packets += 10_000;
            assert!(monitor
                .update(&sample(packets, 0, 50), t0 + step * i, &cfg)
                .is_empty());
        }
        // 100 000 packets/s.
        packets += 1_000_000;
        let events = monitor.update(
            &sample(packets, 0, 50),
            t0 + step * (WARMUP_SAMPLES + 2),
            &cfg,
        );
        assert!(matches!(
            &events[..],
            [Event::Started {
                metric: Metric::Packets,
                ..
            }]
        ));
    }
}
