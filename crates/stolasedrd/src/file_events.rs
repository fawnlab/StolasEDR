//! Real-time file events from inotify for the file scanner.
//!
//! A web shell uploaded through a vulnerable form, or a dropper written to
//! `/tmp`, is checked the moment it is closed after writing instead of at
//! the next quick scan. Directories are watched recursively up to a limit
//! (`webshells.max_watches`, and the kernel's `fs.inotify.max_user_watches`);
//! anything beyond it is still covered by the scheduled scans, and an event
//! queue overflow triggers an immediate quick scan.

use std::{
    collections::HashMap,
    ffi::{CString, OsStr},
    io,
    os::unix::ffi::{OsStrExt, OsStringExt},
    path::{Path, PathBuf},
    thread,
};

use stolasedr_core::config::dir_name_matches;
use tokio::sync::mpsc;
use tracing::{info, warn};
use walkdir::WalkDir;

const QUEUE: usize = 8192;
/// How often the thread checks whether the scanner still listens.
const POLL_MS: libc::c_int = 1000;
/// Header of `struct inotify_event`: wd, mask, cookie, len.
const EVENT_HDR: usize = 16;
const MAX_DEPTH: usize = 32;

const WATCH_MASK: u32 =
    libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO | libc::IN_CREATE | libc::IN_ATTRIB | libc::IN_ONLYDIR;

#[derive(Debug)]
pub enum FileEvent {
    /// A file was written, moved in, or had its permissions changed.
    Changed(PathBuf),
    /// Events were lost; the caller should run a quick scan.
    Overflow,
}

/// What the watcher was started with; a change means restarting it.
#[derive(Debug, Clone, PartialEq)]
pub struct WatchSpec {
    pub roots: Vec<String>,
    pub exclude_dirs: Vec<String>,
    pub max_watches: usize,
}

pub struct Watching {
    pub events: mpsc::Receiver<FileEvent>,
    pub spec: WatchSpec,
}

pub fn subscribe(spec: WatchSpec) -> Option<Watching> {
    // SAFETY: plain syscall without pointers.
    let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
    if fd < 0 {
        warn!(
            "real-time file events unavailable, scheduled scans only: {}",
            io::Error::last_os_error()
        );
        return None;
    }
    let (tx, rx) = mpsc::channel(QUEUE);
    let thread_spec = spec.clone();
    let spawned = thread::Builder::new()
        .name("file-events".into())
        .spawn(move || {
            let mut watcher = Watcher {
                fd,
                spec: thread_spec,
                dirs: HashMap::new(),
                full: false,
            };
            for root in watcher.spec.roots.clone() {
                watcher.add_tree(Path::new(&root), None);
            }
            info!(
                directories = watcher.dirs.len(),
                complete = !watcher.full,
                "real-time file events enabled"
            );
            watcher.listen(&tx);
            // SAFETY: fd is owned by this thread and not used after this.
            unsafe { libc::close(fd) };
        });
    match spawned {
        Ok(_) => Some(Watching { events: rx, spec }),
        Err(e) => {
            warn!("could not start the file event thread: {e}");
            // SAFETY: the thread did not start, so fd is still ours alone.
            unsafe { libc::close(fd) };
            None
        }
    }
}

/// Wakes the receiver whenever one of `files` is written, renamed, deleted
/// or has its metadata changed. Used for the ransomware decoys: the watch
/// follows the inode, so the caller subscribes again after replacing them.
pub fn watch_files(files: &[PathBuf]) -> Option<mpsc::Receiver<()>> {
    // SAFETY: plain syscall without pointers.
    let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
    if fd < 0 {
        return None;
    }
    let mask = libc::IN_MODIFY
        | libc::IN_ATTRIB
        | libc::IN_CLOSE_WRITE
        | libc::IN_MOVE_SELF
        | libc::IN_DELETE_SELF;
    let mut watched = 0;
    for file in files {
        let Ok(c_path) = CString::new(file.as_os_str().as_bytes()) else {
            continue;
        };
        // SAFETY: c_path is a valid NUL-terminated string for the call.
        if unsafe { libc::inotify_add_watch(fd, c_path.as_ptr(), mask) } >= 0 {
            watched += 1;
        }
    }
    if watched == 0 {
        // SAFETY: fd is ours and unused.
        unsafe { libc::close(fd) };
        return None;
    }
    let (tx, rx) = mpsc::channel(1);
    let spawned = thread::Builder::new()
        .name("decoy-events".into())
        .spawn(move || {
            let mut buf = vec![0u8; 4096];
            while !tx.is_closed() {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: pfd is a live pollfd and the count is 1.
                if unsafe { libc::poll(&mut pfd, 1, POLL_MS) } <= 0 {
                    continue;
                }
                // SAFETY: buf is a live buffer of buf.len() bytes.
                let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
                if n > 0 {
                    // One wake-up is enough; a full channel already has one.
                    let _ = tx.try_send(());
                }
            }
            // SAFETY: fd is owned by this thread and not used after this.
            unsafe { libc::close(fd) };
        });
    if spawned.is_err() {
        // SAFETY: the thread did not start, so fd is still ours alone.
        unsafe { libc::close(fd) };
        return None;
    }
    Some(rx)
}

struct Watcher {
    fd: libc::c_int,
    spec: WatchSpec,
    /// Watch descriptor → directory.
    dirs: HashMap<i32, PathBuf>,
    /// The watch limit was reached; later directories are not watched.
    full: bool,
}

impl Watcher {
    fn excluded(&self, name: &OsStr) -> bool {
        let name = name.to_string_lossy();
        self.spec
            .exclude_dirs
            .iter()
            .any(|pattern| dir_name_matches(&name, pattern))
    }

    /// Watches `root` and the directories below it. Files already present
    /// in a directory that appeared while running are reported through `tx`
    /// (an archive unpacked or a directory moved in).
    fn add_tree(&mut self, root: &Path, tx: Option<&mpsc::Sender<FileEvent>>) {
        if !root.is_dir() {
            return;
        }
        let exclude = self.spec.exclude_dirs.clone();
        let walker = WalkDir::new(root)
            .follow_links(false)
            .same_file_system(true)
            .max_depth(MAX_DEPTH)
            .into_iter()
            .filter_entry(|e| {
                e.depth() == 0
                    || !e.file_type().is_dir()
                    || !exclude
                        .iter()
                        .any(|p| dir_name_matches(&e.file_name().to_string_lossy(), p))
            });
        for entry in walker.filter_map(Result::ok) {
            if entry.file_type().is_dir() {
                if !self.add(entry.path()) {
                    return;
                }
            } else if let Some(tx) = tx {
                if entry.file_type().is_file() {
                    let _ = tx.try_send(FileEvent::Changed(entry.into_path()));
                }
            }
        }
    }

    /// Returns false once no more watches can be added.
    fn add(&mut self, dir: &Path) -> bool {
        if self.full {
            return false;
        }
        if self.dirs.len() >= self.spec.max_watches {
            self.full = true;
            warn!(
                limit = self.spec.max_watches,
                "file watch limit reached, the rest is covered by the quick scan"
            );
            return false;
        }
        let Ok(c_path) = CString::new(dir.as_os_str().as_bytes()) else {
            return true;
        };
        // SAFETY: c_path is a valid NUL-terminated string for the call.
        let wd = unsafe { libc::inotify_add_watch(self.fd, c_path.as_ptr(), WATCH_MASK) };
        if wd < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOSPC) {
                self.full = true;
                warn!(
                    watched = self.dirs.len(),
                    "kernel inotify watch limit reached (fs.inotify.max_user_watches), \
                     the rest is covered by the quick scan"
                );
                return false;
            }
            // Removed meanwhile or not accessible: skip it.
            return true;
        }
        self.dirs.insert(wd, dir.to_owned());
        true
    }

    fn listen(&mut self, tx: &mpsc::Sender<FileEvent>) {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            if tx.is_closed() {
                return;
            }
            let mut pfd = libc::pollfd {
                fd: self.fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: pfd is a live pollfd and the count is 1.
            let ready = unsafe { libc::poll(&mut pfd, 1, POLL_MS) };
            if ready <= 0 {
                continue;
            }
            // SAFETY: buf is a live buffer of buf.len() bytes.
            let n = unsafe { libc::read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                let e = io::Error::last_os_error();
                match e.raw_os_error() {
                    Some(libc::EINTR) | Some(libc::EAGAIN) => continue,
                    _ => {
                        warn!("file event socket failed, scheduled scans only: {e}");
                        return;
                    }
                }
            }
            for event in parse(&buf[..n as usize]) {
                self.handle(event, tx);
            }
        }
    }

    fn handle(&mut self, event: RawEvent, tx: &mpsc::Sender<FileEvent>) {
        if event.mask & libc::IN_Q_OVERFLOW != 0 {
            let _ = tx.try_send(FileEvent::Overflow);
            return;
        }
        if event.mask & libc::IN_IGNORED != 0 {
            self.dirs.remove(&event.wd);
            return;
        }
        let Some(dir) = self.dirs.get(&event.wd) else {
            return;
        };
        let Some(name) = event.name else {
            return;
        };
        let path = dir.join(&name);
        if event.mask & libc::IN_ISDIR != 0 {
            if event.mask & (libc::IN_CREATE | libc::IN_MOVED_TO) != 0
                && !self.excluded(OsStr::new(&name))
            {
                self.add_tree(&path, Some(tx));
            }
            return;
        }
        // A file created empty is reported on close-write; IN_CREATE alone
        // only matters for directories.
        if event.mask & (libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO | libc::IN_ATTRIB) != 0
            && tx.try_send(FileEvent::Changed(path)).is_err()
        {
            let _ = tx.try_send(FileEvent::Overflow);
        }
    }
}

#[derive(Debug, PartialEq)]
struct RawEvent {
    wd: i32,
    mask: u32,
    name: Option<std::ffi::OsString>,
}

fn parse(data: &[u8]) -> Vec<RawEvent> {
    let mut events = Vec::new();
    let mut offset = 0;
    while offset + EVENT_HDR <= data.len() {
        let field = |at: usize| {
            let b = &data[offset + at..offset + at + 4];
            [b[0], b[1], b[2], b[3]]
        };
        let wd = i32::from_ne_bytes(field(0));
        let mask = u32::from_ne_bytes(field(4));
        let len = u32::from_ne_bytes(field(12)) as usize;
        let end = offset + EVENT_HDR + len;
        if end > data.len() {
            break;
        }
        let raw = &data[offset + EVENT_HDR..end];
        // The name is NUL-padded.
        let name_bytes: Vec<u8> = raw.iter().copied().take_while(|b| *b != 0).collect();
        let name = (!name_bytes.is_empty()).then(|| std::ffi::OsString::from_vec(name_bytes));
        events.push(RawEvent { wd, mask, name });
        offset = end;
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(wd: i32, mask: u32, name: &str) -> Vec<u8> {
        let mut padded = name.as_bytes().to_vec();
        if !padded.is_empty() {
            padded.resize((name.len() / 16 + 1) * 16, 0);
        }
        let mut d = Vec::new();
        d.extend_from_slice(&wd.to_ne_bytes());
        d.extend_from_slice(&mask.to_ne_bytes());
        d.extend_from_slice(&0u32.to_ne_bytes());
        d.extend_from_slice(&(padded.len() as u32).to_ne_bytes());
        d.extend_from_slice(&padded);
        d
    }

    #[test]
    fn parses_events_with_padded_names() {
        let mut data = event(3, libc::IN_CLOSE_WRITE, "shell.php");
        data.extend(event(-1, libc::IN_Q_OVERFLOW, ""));
        let events = parse(&data);
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].wd, 3);
        assert_eq!(events[0].name.as_deref(), Some(OsStr::new("shell.php")));
        assert_eq!(events[1].mask, libc::IN_Q_OVERFLOW);
        assert_eq!(events[1].name, None);
        assert!(parse(&[1, 2, 3]).is_empty());
    }

    #[test]
    fn header_matches_kernel_struct() {
        assert_eq!(std::mem::size_of::<libc::inotify_event>(), EVENT_HDR);
    }
}
