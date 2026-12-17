//! Time-window de-duplication of alerts.
//!
//! A brute-force attack or a crash-looping miner can produce the same event
//! hundreds of times per minute. Only the first occurrence within a window is
//! delivered; the following ones are counted, and the count is reported with
//! the next delivered alert for the same key.

use std::{
    collections::HashMap,
    time::{Duration, Instant},
};

/// Upper bound on tracked keys, so that an attacker generating unique events
/// (e.g. random file names) cannot grow memory without limit.
const MAX_ENTRIES: usize = 10_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Deliver the alert. `suppressed_since_last` identical alerts were
    /// dropped since the previous delivery for this key.
    Send { suppressed_since_last: u32 },
    /// Drop the alert; it is a repeat within the current window.
    Suppress,
}

#[derive(Debug)]
struct Entry {
    last_sent: Instant,
    suppressed: u32,
}

#[derive(Debug)]
pub struct Deduplicator {
    window: Duration,
    entries: HashMap<String, Entry>,
}

impl Deduplicator {
    /// Creates a de-duplicator. A zero window disables de-duplication.
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            entries: HashMap::new(),
        }
    }

    pub fn window(&self) -> Duration {
        self.window
    }

    pub fn set_window(&mut self, window: Duration) {
        self.window = window;
    }

    /// Records an occurrence of `key` at `now` and decides whether to deliver it.
    pub fn check(&mut self, key: &str, now: Instant) -> Decision {
        if self.window.is_zero() {
            return Decision::Send {
                suppressed_since_last: 0,
            };
        }

        if self.entries.len() >= MAX_ENTRIES && !self.entries.contains_key(key) {
            self.prune(now);
        }

        match self.entries.get_mut(key) {
            Some(entry) if now.saturating_duration_since(entry.last_sent) < self.window => {
                entry.suppressed = entry.suppressed.saturating_add(1);
                Decision::Suppress
            }
            Some(entry) => {
                let suppressed = std::mem::take(&mut entry.suppressed);
                entry.last_sent = now;
                Decision::Send {
                    suppressed_since_last: suppressed,
                }
            }
            None => {
                self.entries.insert(
                    key.to_owned(),
                    Entry {
                        last_sent: now,
                        suppressed: 0,
                    },
                );
                Decision::Send {
                    suppressed_since_last: 0,
                }
            }
        }
    }

    /// Number of keys currently tracked.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn prune(&mut self, now: Instant) {
        let window = self.window;
        self.entries
            .retain(|_, e| now.saturating_duration_since(e.last_sent) < window);
        if self.entries.len() >= MAX_ENTRIES {
            // Still full: every key is active. Forgetting them is preferable to
            // unbounded growth; the worst case is a few extra alerts.
            self.entries.clear();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const WINDOW: Duration = Duration::from_secs(60);

    #[test]
    fn first_occurrence_is_sent() {
        let mut d = Deduplicator::new(WINDOW);
        assert_eq!(
            d.check("a", Instant::now()),
            Decision::Send {
                suppressed_since_last: 0
            }
        );
    }

    #[test]
    fn repeats_inside_window_are_suppressed_and_counted() {
        let mut d = Deduplicator::new(WINDOW);
        let t0 = Instant::now();
        d.check("a", t0);
        assert_eq!(
            d.check("a", t0 + Duration::from_secs(1)),
            Decision::Suppress
        );
        assert_eq!(
            d.check("a", t0 + Duration::from_secs(2)),
            Decision::Suppress
        );
        assert_eq!(
            d.check("a", t0 + WINDOW + Duration::from_secs(1)),
            Decision::Send {
                suppressed_since_last: 2
            }
        );
    }

    #[test]
    fn keys_are_independent() {
        let mut d = Deduplicator::new(WINDOW);
        let t0 = Instant::now();
        d.check("a", t0);
        assert!(matches!(d.check("b", t0), Decision::Send { .. }));
    }

    #[test]
    fn zero_window_disables_dedup() {
        let mut d = Deduplicator::new(Duration::ZERO);
        let t0 = Instant::now();
        d.check("a", t0);
        assert!(matches!(d.check("a", t0), Decision::Send { .. }));
        assert!(d.is_empty());
    }

    #[test]
    fn memory_is_bounded() {
        let mut d = Deduplicator::new(WINDOW);
        let t0 = Instant::now();
        for i in 0..(MAX_ENTRIES + 10) {
            d.check(&format!("k{i}"), t0);
        }
        assert!(d.len() <= MAX_ENTRIES);
    }
}
