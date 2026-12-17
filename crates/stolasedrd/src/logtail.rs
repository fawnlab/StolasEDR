//! Following a growing log file, like `tail -F`.
//!
//! Handles rotation (the path now points to a new inode) and truncation
//! (the file shrank). Starts at the end of the file: history is not
//! re-processed after a restart. Lines are bounded in size so a binary or
//! corrupted log cannot exhaust memory.

use std::{io::SeekFrom, os::unix::fs::MetadataExt, path::PathBuf, time::Duration};

use anyhow::{Context, Result};
use tokio::io::{AsyncReadExt, AsyncSeekExt};

const POLL_INTERVAL: Duration = Duration::from_secs(1);
const MAX_CHUNK: u64 = 4 * 1024 * 1024;
const MAX_PENDING: usize = 64 * 1024;

pub struct LogTail {
    path: PathBuf,
    inode: u64,
    position: u64,
    pending: String,
}

impl LogTail {
    /// Opens the log and positions at its end.
    pub async fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let meta = tokio::fs::metadata(&path)
            .await
            .with_context(|| format!("reading {}", path.display()))?;
        Ok(Self {
            path,
            inode: meta.ino(),
            position: meta.len(),
            pending: String::new(),
        })
    }

    pub fn path(&self) -> &std::path::Path {
        &self.path
    }

    /// Waits until new complete lines are available and returns them.
    pub async fn next_lines(&mut self) -> Result<Vec<String>> {
        loop {
            tokio::time::sleep(POLL_INTERVAL).await;
            let Ok(meta) = tokio::fs::metadata(&self.path).await else {
                // Between rotation and re-creation the file may be missing.
                continue;
            };
            if meta.ino() != self.inode || meta.len() < self.position {
                self.inode = meta.ino();
                self.position = 0;
                self.pending.clear();
            }
            if meta.len() == self.position {
                continue;
            }

            let mut file = tokio::fs::File::open(&self.path).await?;
            file.seek(SeekFrom::Start(self.position)).await?;
            let mut chunk = Vec::new();
            file.take(MAX_CHUNK).read_to_end(&mut chunk).await?;
            self.position += chunk.len() as u64;
            self.pending.push_str(&String::from_utf8_lossy(&chunk));

            let mut lines = Vec::new();
            while let Some(end) = self.pending.find('\n') {
                let line: String = self.pending.drain(..=end).collect();
                lines.push(line.trim_end().to_owned());
            }
            if self.pending.len() > MAX_PENDING {
                self.pending.clear();
            }
            if !lines.is_empty() {
                return Ok(lines);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[tokio::test]
    async fn follows_appends_and_truncation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        std::fs::write(&path, "old line\n").unwrap();

        let mut tail = LogTail::open(&path).await.unwrap();
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        writeln!(file, "first").unwrap();
        write!(file, "sec").unwrap();
        assert_eq!(tail.next_lines().await.unwrap(), vec!["first"]);
        writeln!(file, "ond").unwrap();
        assert_eq!(tail.next_lines().await.unwrap(), vec!["second"]);

        std::fs::write(&path, "after truncate\n").unwrap();
        assert_eq!(tail.next_lines().await.unwrap(), vec!["after truncate"]);
    }
}
