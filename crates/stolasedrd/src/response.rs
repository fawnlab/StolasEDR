//! Response to ransomware: finding the process that encrypts files and, in
//! protect mode, freezing it.
//!
//! Freezing (SIGSTOP) rather than killing is deliberate: it stops the damage
//! at once, keeps the process and its memory (often with the encryption key)
//! for investigation, and is undone with `kill -CONT <pid>` if it was the
//! wrong process.
//!
//! A process is suspended only when it is writing to disk and either works
//! inside the attacked directory or runs from a place no legitimate service
//! does (temporary directory, deleted binary). Critical system processes are
//! never touched.

use std::{collections::HashMap, path::PathBuf, time::Duration};

use stolasedr_core::{
    procscan::{self, ProcessInfo},
    sysinfo::format_bytes,
};
use tracing::warn;

/// Writers listed in the alert.
const TOP_WRITERS: usize = 5;
/// A writer outside the attacked directory is suspended only from this rate.
const FAST_WRITER: u64 = 1024 * 1024;
const SAMPLE: Duration = Duration::from_secs(1);

#[derive(Debug, Clone)]
pub struct Writer {
    pub process: ProcessInfo,
    pub bytes_per_sec: u64,
    pub in_dir: bool,
    /// `Some(Ok)` suspended, `Some(Err)` the attempt failed, `None` left alone.
    pub suspended: Option<Result<(), String>>,
}

impl Writer {
    pub fn describe(&self) -> String {
        let mut line = format!(
            "{} {} ({}) {}/s",
            self.process.pid,
            self.process.comm,
            self.process.display_name(),
            format_bytes(self.bytes_per_sec)
        );
        match &self.suspended {
            Some(Ok(())) => line.push_str(" — SIGSTOP"),
            Some(Err(e)) => line.push_str(&format!(" — SIGSTOP failed: {e}")),
            None => {}
        }
        line
    }
}

/// Samples disk writes for a second and returns the busiest writers. When
/// `suspend` is set, the likely encryptors among them are frozen. Blocking.
pub fn find_encryptors(dirs: &[PathBuf], suspend: bool) -> Vec<Writer> {
    let before: HashMap<u32, u64> = procscan::list_processes()
        .iter()
        .filter_map(|p| Some((p.pid, procscan::write_bytes(p.pid)?)))
        .collect();
    std::thread::sleep(SAMPLE);
    let mut writers: Vec<Writer> = procscan::list_processes()
        .into_iter()
        // Real system services (journald, sshd, ...) are never suspects and
        // only clutter the alert; impostors using their names stay listed.
        .filter(|p| !procscan::is_critical_process(p))
        .filter_map(|p| {
            let after = procscan::write_bytes(p.pid)?;
            let delta = after.saturating_sub(*before.get(&p.pid)?);
            (delta > 0).then(|| Writer {
                in_dir: dirs.iter().any(|d| procscan::works_in(p.pid, d)),
                process: p,
                bytes_per_sec: delta,
                suspended: None,
            })
        })
        .collect();
    writers.sort_by_key(|w| std::cmp::Reverse(w.bytes_per_sec));
    writers.truncate(TOP_WRITERS);

    if suspend {
        for w in &mut writers {
            if is_likely_encryptor(w) {
                let result = procscan::suspend(w.process.pid).map_err(|e| e.to_string());
                if let Err(e) = &result {
                    warn!(
                        pid = w.process.pid,
                        "could not suspend a ransomware suspect: {e}"
                    );
                }
                w.suspended = Some(result);
            }
        }
    }
    writers
}

fn is_likely_encryptor(w: &Writer) -> bool {
    let p = &w.process;
    if procscan::is_critical_process(p) {
        return false;
    }
    if w.in_dir {
        return true;
    }
    let odd_origin = p.exe_deleted || p.exe.as_deref().is_some_and(procscan::is_temp_path);
    odd_origin && w.bytes_per_sec >= FAST_WRITER
}

#[cfg(test)]
mod tests {
    use super::*;

    fn writer(comm: &str, exe: &str, rate: u64, in_dir: bool) -> Writer {
        Writer {
            process: ProcessInfo {
                pid: 4242,
                ppid: 1,
                uid: 33,
                comm: comm.into(),
                cmdline: comm.into(),
                exe: Some(exe.into()),
                exe_deleted: false,
                cpu_ticks: 0,
                rss_kb: 0,
                is_kernel_thread: false,
            },
            bytes_per_sec: rate,
            in_dir,
            suspended: None,
        }
    }

    #[test]
    fn suspects_are_chosen_conservatively() {
        // Works in the attacked directory: suspect whatever it is.
        assert!(is_likely_encryptor(&writer(
            "python3",
            "/usr/bin/python3.12",
            10,
            true
        )));
        // Fast writer from /tmp: suspect.
        assert!(is_likely_encryptor(&writer(
            "x",
            "/tmp/.x/x",
            5 << 20,
            false
        )));
        // Slow writer from /tmp, or a busy database elsewhere: left alone.
        assert!(!is_likely_encryptor(&writer("x", "/tmp/.x/x", 1000, false)));
        assert!(!is_likely_encryptor(&writer(
            "mysqld",
            "/usr/sbin/mysqld",
            50 << 20,
            false
        )));
        // Critical processes never.
        assert!(!is_likely_encryptor(&writer(
            "sshd",
            "/usr/sbin/sshd",
            10,
            true
        )));
    }
}
