//! Persistent storage: event history and ban records.
//!
//! A single SQLite database in the state directory (`stolasedr.db`, mode
//! `0600`). Events survive restarts and can be paged through by the API;
//! bans are restored into the firewall after a restart. Old rows are pruned
//! so the file stays small.

use std::{
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Mutex, PoisonError},
};

use anyhow::{Context, Result};
use chrono::{DateTime, TimeZone, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use stolasedr_core::{
    alert::{AlertKind, Severity},
    api::Ban,
    ipc::EventRecord,
};

/// Events older than this are deleted.
const EVENT_RETENTION_DAYS: i64 = 90;
/// Hard cap on stored events.
const MAX_EVENTS: i64 = 200_000;

pub struct Store {
    conn: Mutex<Connection>,
}

fn severity_code(s: Severity) -> i64 {
    match s {
        Severity::Info => 0,
        Severity::Warning => 1,
        Severity::Critical => 2,
    }
}

fn severity_from(code: i64) -> Severity {
    match code {
        2 => Severity::Critical,
        1 => Severity::Warning,
        _ => Severity::Info,
    }
}

fn kind_from(text: &str) -> AlertKind {
    serde_json::from_value(serde_json::Value::String(text.to_owned())).unwrap_or(AlertKind::Test)
}

fn time(ts: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(ts, 0).single().unwrap_or_default()
}

impl Store {
    pub fn open(path: &Path) -> Result<Self> {
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        conn.execute_batch(
            "PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA busy_timeout = 2000;
             CREATE TABLE IF NOT EXISTS events (
                 id       INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts       INTEGER NOT NULL,
                 severity INTEGER NOT NULL,
                 kind     TEXT NOT NULL,
                 title    TEXT NOT NULL,
                 fields   TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS events_ts ON events (ts);
             CREATE TABLE IF NOT EXISTS bans (
                 id      INTEGER PRIMARY KEY AUTOINCREMENT,
                 ip      TEXT NOT NULL,
                 reason  TEXT NOT NULL,
                 source  TEXT NOT NULL,
                 created INTEGER NOT NULL,
                 expires INTEGER NOT NULL
             );
             CREATE INDEX IF NOT EXISTS bans_ip ON bans (ip);",
        )
        .context("initialising database")?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// In-memory database, for tests.
    #[cfg(test)]
    pub fn in_memory() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Self::open(&dir.path().join("t.db")).unwrap();
        std::mem::forget(dir);
        store
    }

    fn with<R>(&self, f: impl FnOnce(&Connection) -> rusqlite::Result<R>) -> Result<R> {
        let conn = self.conn.lock().unwrap_or_else(PoisonError::into_inner);
        f(&conn).map_err(Into::into)
    }

    pub fn insert_event(&self, event: &EventRecord) -> Result<i64> {
        let fields = serde_json::to_string(&event.fields)?;
        self.with(|c| {
            c.execute(
                "INSERT INTO events (ts, severity, kind, title, fields) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    event.timestamp.timestamp(),
                    severity_code(event.severity),
                    event.kind.as_str(),
                    event.title,
                    fields
                ],
            )?;
            Ok(c.last_insert_rowid())
        })
    }

    /// Newest first. `before_id` pages backwards through history.
    pub fn events(
        &self,
        limit: usize,
        before_id: Option<i64>,
        min_severity: Option<Severity>,
    ) -> Result<Vec<EventRecord>> {
        let limit = limit.clamp(1, 500) as i64;
        let before = before_id.unwrap_or(i64::MAX);
        let min = min_severity.map(severity_code).unwrap_or(0);
        self.with(|c| {
            let mut stmt = c.prepare(
                "SELECT id, ts, severity, kind, title, fields FROM events
                 WHERE id < ?1 AND severity >= ?2 ORDER BY id DESC LIMIT ?3",
            )?;
            let rows = stmt.query_map(params![before, min, limit], |row| {
                let fields: String = row.get(5)?;
                Ok(EventRecord {
                    id: row.get(0)?,
                    timestamp: time(row.get(1)?),
                    severity: severity_from(row.get(2)?),
                    kind: kind_from(&row.get::<_, String>(3)?),
                    title: row.get(4)?,
                    fields: serde_json::from_str(&fields).unwrap_or_default(),
                })
            })?;
            rows.collect()
        })
    }

    /// Oldest first, after `after_id`: the outbox of events not yet copied to
    /// the cloud.
    pub fn events_after(&self, after_id: i64, limit: usize) -> Result<Vec<EventRecord>> {
        let limit = limit.clamp(1, 500) as i64;
        self.with(|c| {
            let mut stmt = c.prepare(
                "SELECT id, ts, severity, kind, title, fields FROM events
                 WHERE id > ?1 ORDER BY id ASC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![after_id, limit], |row| {
                let fields: String = row.get(5)?;
                Ok(EventRecord {
                    id: row.get(0)?,
                    timestamp: time(row.get(1)?),
                    severity: severity_from(row.get(2)?),
                    kind: kind_from(&row.get::<_, String>(3)?),
                    title: row.get(4)?,
                    fields: serde_json::from_str(&fields).unwrap_or_default(),
                })
            })?;
            rows.collect()
        })
    }

    pub fn last_event_id(&self) -> Result<i64> {
        self.with(|c| c.query_row("SELECT COALESCE(MAX(id), 0) FROM events", [], |r| r.get(0)))
    }

    /// Deletes old events. Returns the number of deleted rows.
    pub fn prune(&self) -> Result<usize> {
        let cutoff = Utc::now().timestamp() - EVENT_RETENTION_DAYS * 86_400;
        self.with(|c| {
            let mut deleted = c.execute("DELETE FROM events WHERE ts < ?1", params![cutoff])?;
            deleted += c.execute(
                "DELETE FROM events WHERE id <= (SELECT MAX(id) FROM events) - ?1",
                params![MAX_EVENTS],
            )?;
            c.execute(
                "DELETE FROM bans WHERE expires < ?1",
                params![Utc::now().timestamp() - 30 * 86_400],
            )?;
            Ok(deleted)
        })
    }

    pub fn insert_ban(&self, ban: &Ban) -> Result<()> {
        self.with(|c| {
            c.execute(
                "INSERT INTO bans (ip, reason, source, created, expires) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![
                    ban.ip,
                    ban.reason,
                    ban.source,
                    ban.created_at.timestamp(),
                    ban.expires_at.timestamp()
                ],
            )?;
            Ok(())
        })
    }

    /// Bans that have not expired yet, newest first, one per address.
    pub fn active_bans(&self) -> Result<Vec<Ban>> {
        let now = Utc::now().timestamp();
        self.with(|c| {
            let mut stmt = c.prepare(
                "SELECT ip, reason, source, created, expires FROM bans
                 WHERE expires > ?1 AND id IN (SELECT MAX(id) FROM bans GROUP BY ip)
                 ORDER BY created DESC",
            )?;
            let rows = stmt.query_map(params![now], |row| {
                Ok(Ban {
                    ip: row.get(0)?,
                    reason: row.get(1)?,
                    source: row.get(2)?,
                    created_at: time(row.get(3)?),
                    expires_at: time(row.get(4)?),
                })
            })?;
            rows.collect()
        })
    }

    /// Ends an active ban early.
    pub fn end_ban(&self, ip: &str) -> Result<bool> {
        let now = Utc::now().timestamp();
        self.with(|c| {
            Ok(c.execute(
                "UPDATE bans SET expires = ?1 WHERE ip = ?2 AND expires > ?1",
                params![now, ip],
            )? > 0)
        })
    }

    /// How many times an address was banned since `since`.
    pub fn ban_count_since(&self, ip: &str, since: DateTime<Utc>) -> Result<u32> {
        self.with(|c| {
            let n: Option<i64> = c
                .query_row(
                    "SELECT COUNT(*) FROM bans WHERE ip = ?1 AND created >= ?2",
                    params![ip, since.timestamp()],
                    |row| row.get(0),
                )
                .optional()?;
            Ok(n.unwrap_or(0) as u32)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use stolasedr_core::alert::Alert;

    #[test]
    fn stores_and_pages_events() {
        let store = Store::in_memory();
        for i in 0..5 {
            let severity = if i % 2 == 0 {
                Severity::Critical
            } else {
                Severity::Info
            };
            let alert = Alert::new(AlertKind::WebShell, severity, format!("event {i}"))
                .with_field("File", format!("/f{i}"));
            store.insert_event(&EventRecord::from(&alert)).unwrap();
        }
        let page = store.events(2, None, None).unwrap();
        assert_eq!(page.len(), 2);
        assert_eq!(page[0].title, "event 4");
        assert_eq!(page[0].kind, AlertKind::WebShell);
        assert_eq!(page[0].fields[0].1, "/f4");
        let older = store.events(10, Some(page[1].id), None).unwrap();
        assert_eq!(older.len(), 3);
        let critical = store.events(10, None, Some(Severity::Critical)).unwrap();
        assert_eq!(critical.len(), 3);
    }

    #[test]
    fn tracks_bans() {
        let store = Store::in_memory();
        let now = Utc::now();
        let ban = Ban {
            ip: "203.0.113.5".into(),
            reason: "ssh".into(),
            source: "ssh".into(),
            created_at: now,
            expires_at: now + chrono::Duration::minutes(60),
        };
        store.insert_ban(&ban).unwrap();
        store.insert_ban(&ban).unwrap();
        assert_eq!(store.active_bans().unwrap().len(), 1);
        assert_eq!(
            store
                .ban_count_since("203.0.113.5", now - chrono::Duration::days(7))
                .unwrap(),
            2
        );
        assert!(store.end_ban("203.0.113.5").unwrap());
        assert!(store.active_bans().unwrap().is_empty());
    }
}
