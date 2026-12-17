//! Rootkit hunt. A rootkit hides what the attacker runs and stores; the way
//! to see it is to ask the same question twice, through different paths,
//! and compare:
//!
//! - **Hidden processes.** Every possible process id is probed with a raw
//!   `kill(pid, 0)`; a live process that `/proc` does not list is hidden by
//!   a kernel rootkit (Diamorphine, Reptile and the like hook `getdents`).
//! - **Preload rootkits.** A library in `/etc/ld.so.preload` that hooks
//!   `readdir` hides processes and files from every dynamically linked
//!   program. The kernel's own answer (raw `getdents64` system call) is
//!   compared with the C library's.
//! - **Libraries injected into the agent** from outside the system
//!   directories.
//! - **Kernel modules** loaded but missing from `/proc/modules`, or named
//!   like known rootkits.
//! - **Known artifacts** of widespread Linux malware.
//!
//! Every system call used for the kernel's view goes through `syscall(2)`,
//! not the C library wrappers a preloaded rootkit can hook.

use std::{
    collections::{HashMap, HashSet},
    ffi::CString,
    fs,
    os::unix::ffi::OsStrExt,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use stolasedr_core::{
    alert::{truncate_chars, Alert, AlertKind, Severity},
    i18n::Strings,
};
use tracing::info;

use crate::daemon::Daemon;

const NAME: &str = "rootkit";
/// The first hunt waits for the system to settle after boot.
const FIRST_HUNT_DELAY: Duration = Duration::from_secs(10 * 60);
/// The same finding is reported again after this long.
const REALERT_AFTER: Duration = Duration::from_secs(24 * 3600);
/// Upper bound on probed process ids (the kernel maximum).
const PID_LIMIT: u32 = 4_194_304;
/// Directories compared between the C library and the kernel.
const COMPARED_DIRS: &[&str] = &[
    "/etc",
    "/tmp",
    "/var/tmp",
    "/dev/shm",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib",
    "/lib",
    "/root",
];
/// Names of kernel-mode rootkits seen in the wild.
const ROOTKIT_MODULES: &[&str] = &[
    "diamorphine",
    "reptile",
    "reptile_module",
    "khook",
    "suterusu",
    "kovid",
    "adore",
    "adore_ng",
    "enyelkm",
    "nurupo",
    "brokepkg",
    "rkduck",
    "puszek",
    "kopi",
    "ivyl",
    "spectral",
];
/// Files left by widespread Linux malware, with the family.
/// Files left by widespread Linux malware, with the family. Only paths no
/// legitimate package uses.
const ARTIFACTS: &[(&str, &str)] = &[
    ("/reptile", "Reptile rootkit"),
    ("/lib/udev/reptile", "Reptile rootkit"),
    ("/tmp/kdevtmpfsi", "Kinsing miner"),
    ("/var/tmp/kdevtmpfsi", "Kinsing miner"),
    ("/tmp/kinsing", "Kinsing"),
    ("/var/tmp/kinsing", "Kinsing"),
    ("/etc/kinsing", "Kinsing"),
    ("/etc/cron.hourly/gcc.sh", "XorDDoS"),
    ("/lib/libudev.so", "XorDDoS"),
    ("/dev/shm/kdmtmpflush", "BPFDoor"),
    ("/var/run/haldrund.pid", "BPFDoor"),
    ("/usr/bin/.sshd", "hidden SSH backdoor"),
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum Finding {
    /// Hidden from `/proc` itself (kernel rootkit).
    HiddenProcess {
        pid: u32,
        comm: String,
        exe: String,
    },
    /// Hidden from the C library only (preload rootkit), process or file.
    PreloadHidden {
        dir: String,
        names: Vec<String>,
    },
    HiddenModule {
        name: String,
    },
    KnownModule {
        name: String,
    },
    InjectedLibrary {
        path: String,
    },
    Artifact {
        path: String,
        family: String,
    },
}

impl Finding {
    fn key(&self) -> String {
        format!("{self:?}")
    }

    fn alert(&self, s: &Strings) -> Alert {
        let base = |body: &str| {
            Alert::new(AlertKind::Rootkit, Severity::Critical, s.title_rootkit).with_body(body)
        };
        match self {
            Finding::HiddenProcess { pid, comm, exe } => base(s.body_rootkit_hidden_process)
                .with_field(s.label_pid, pid.to_string())
                .with_field(s.label_process, comm.clone())
                .with_field(s.label_exe, exe.clone()),
            Finding::PreloadHidden { dir, names } => {
                let body = if dir == "/proc" {
                    s.body_rootkit_preload_hidden
                } else {
                    s.body_rootkit_files
                };
                base(body)
                    .with_field(s.label_directory, dir.clone())
                    .with_field(s.label_files, truncate_chars(&names.join(", "), 600))
            }
            Finding::HiddenModule { name } | Finding::KnownModule { name } => {
                base(s.body_rootkit_module).with_field(s.label_module, name.clone())
            }
            Finding::InjectedLibrary { path } => {
                base(s.body_rootkit_injected).with_field(s.label_file, path.clone())
            }
            Finding::Artifact { path, family } => base(s.body_rootkit_artifact)
                .with_field(s.label_file, path.clone())
                .with_field(s.label_category, family.clone()),
        }
    }
}

pub async fn run(daemon: Arc<Daemon>) {
    let mut next = Instant::now() + FIRST_HUNT_DELAY;
    let mut reported: HashMap<String, Instant> = HashMap::new();
    loop {
        let config = daemon.config();
        if !config.rootkit.enabled {
            daemon.report_health(NAME, false, "disabled");
            tokio::time::sleep(Duration::from_secs(60)).await;
            continue;
        }
        if Instant::now() < next {
            daemon.report_health(NAME, true, "waiting for the next hunt");
            tokio::time::sleep_until(tokio::time::Instant::from_std(next)).await;
            continue;
        }
        next = Instant::now() + Duration::from_secs(config.rootkit.interval_hours * 3600);

        let started = Instant::now();
        let Ok(findings) = tokio::task::spawn_blocking(hunt).await else {
            continue;
        };
        info!(
            findings = findings.len(),
            seconds = started.elapsed().as_secs(),
            "rootkit hunt finished"
        );
        let s = config.general.language.strings();
        reported.retain(|_, at| at.elapsed() < REALERT_AFTER);
        for finding in &findings {
            if reported.insert(finding.key(), Instant::now()).is_none() {
                daemon.alert(&finding.alert(s)).await;
            }
        }
        daemon.report_health(
            NAME,
            true,
            if findings.is_empty() {
                "last hunt: nothing hidden".to_owned()
            } else {
                format!("last hunt: {} findings", findings.len())
            },
        );
    }
}

/// One full hunt. Blocking; a second or two of CPU on a busy server.
fn hunt() -> Vec<Finding> {
    let mut findings = hidden_processes();
    findings.extend(preload_hidden_files());
    findings.extend(modules());
    findings.extend(injected_libraries());
    findings.extend(artifacts());
    findings
}

// --- the kernel's view, through raw system calls ---------------------------------

/// Directory entries as the kernel returns them (`getdents64`), or `None`
/// when the directory cannot be opened.
fn raw_entries(dir: &Path) -> Option<HashSet<Vec<u8>>> {
    let path = CString::new(dir.as_os_str().as_bytes()).ok()?;
    // SAFETY: plain system calls on a NUL-terminated path and an owned
    // buffer; the descriptor is closed on every path below.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat,
            libc::AT_FDCWD,
            path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    let mut buf = vec![0u8; 64 * 1024];
    let mut names = HashSet::new();
    let ok = loop {
        // SAFETY: the buffer is valid for `buf.len()` bytes.
        let n = unsafe { libc::syscall(libc::SYS_getdents64, fd, buf.as_mut_ptr(), buf.len()) };
        if n < 0 {
            break false;
        }
        if n == 0 {
            break true;
        }
        parse_dirents(&buf[..n as usize], &mut names);
    };
    // SAFETY: closing the descriptor opened above.
    unsafe { libc::close(fd as libc::c_int) };
    ok.then_some(names)
}

/// Parses `struct linux_dirent64` records: d_ino (8), d_off (8),
/// d_reclen (2), d_type (1), d_name (NUL-terminated).
fn parse_dirents(buf: &[u8], names: &mut HashSet<Vec<u8>>) {
    let mut off = 0;
    while off + 19 <= buf.len() {
        let reclen = u16::from_ne_bytes([buf[off + 16], buf[off + 17]]) as usize;
        if reclen < 19 || off + reclen > buf.len() {
            break;
        }
        let raw = &buf[off + 19..off + reclen];
        let name = &raw[..raw.iter().position(|b| *b == 0).unwrap_or(raw.len())];
        if name != b"." && name != b".." {
            names.insert(name.to_vec());
        }
        off += reclen;
    }
}

/// Directory entries as the C library returns them (what every other
/// program sees).
fn libc_entries(dir: &Path) -> Option<HashSet<Vec<u8>>> {
    Some(
        fs::read_dir(dir)
            .ok()?
            .flatten()
            .map(|e| e.file_name().as_bytes().to_vec())
            .collect(),
    )
}

fn pids(names: &HashSet<Vec<u8>>) -> HashSet<u32> {
    names
        .iter()
        .filter_map(|n| std::str::from_utf8(n).ok()?.parse().ok())
        .collect()
}

/// Whether a process or thread with this id exists (raw `kill(pid, 0)`).
fn alive(pid: u32) -> bool {
    // SAFETY: signal 0 only checks for existence; nothing is delivered.
    let r = unsafe { libc::syscall(libc::SYS_kill, pid as libc::pid_t, 0) };
    r == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// The thread-group id: equal to `pid` for a process, different for a
/// thread (threads answer `kill` but are not listed in `/proc`).
fn tgid(pid: u32) -> Option<u32> {
    fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()?
        .lines()
        .find_map(|l| l.strip_prefix("Tgid:"))?
        .trim()
        .parse()
        .ok()
}

fn hidden_processes() -> Vec<Finding> {
    let proc_dir = Path::new("/proc");
    let Some(raw) = raw_entries(proc_dir) else {
        return Vec::new();
    };
    let listed = pids(&raw);
    let limit = fs::read_to_string("/proc/sys/kernel/pid_max")
        .ok()
        .and_then(|t| t.trim().parse::<u32>().ok())
        .unwrap_or(PID_LIMIT)
        .min(PID_LIMIT);

    let candidates: Vec<u32> = (1..limit)
        .filter(|pid| !listed.contains(pid) && alive(*pid) && tgid(*pid) == Some(*pid))
        .collect();
    if candidates.is_empty() {
        return Vec::new();
    }
    // Processes start all the time: list again and keep only those that are
    // still alive and still missing.
    let listed = raw_entries(proc_dir).map(|r| pids(&r)).unwrap_or_default();
    candidates
        .into_iter()
        .filter(|pid| !listed.contains(pid) && alive(*pid) && tgid(*pid) == Some(*pid))
        .map(|pid| Finding::HiddenProcess {
            pid,
            comm: fs::read_to_string(format!("/proc/{pid}/comm"))
                .map(|c| c.trim().to_owned())
                .unwrap_or_default(),
            exe: fs::read_link(format!("/proc/{pid}/exe"))
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
        })
        .collect()
}

/// Entries the kernel lists but the C library does not, re-checked once.
fn preload_hidden_files() -> Vec<Finding> {
    let mut findings = Vec::new();
    for dir in std::iter::once("/proc").chain(COMPARED_DIRS.iter().copied()) {
        let path = Path::new(dir);
        let missing = |path: &Path| -> Option<HashSet<Vec<u8>>> {
            let raw = raw_entries(path)?;
            let seen = libc_entries(path)?;
            Some(raw.difference(&seen).cloned().collect())
        };
        let Some(first) = missing(path) else {
            continue;
        };
        if first.is_empty() {
            continue;
        }
        let Some(second) = missing(path) else {
            continue;
        };
        let mut names: Vec<String> = first
            .intersection(&second)
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .collect();
        if names.is_empty() {
            continue;
        }
        names.sort();
        findings.push(Finding::PreloadHidden {
            dir: dir.to_owned(),
            names,
        });
    }
    findings
}

// --- kernel modules ---------------------------------------------------------------------

fn modules() -> Vec<Finding> {
    let listed: HashSet<String> = fs::read_to_string("/proc/modules")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.split_whitespace().next().map(str::to_owned))
        .collect();
    // Loadable modules have `initstate` in sysfs; built-in ones do not.
    let in_sysfs: HashSet<String> = fs::read_dir("/sys/module")
        .map(|entries| {
            entries
                .flatten()
                .filter(|e| e.path().join("initstate").exists())
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect()
        })
        .unwrap_or_default();
    module_findings(&listed, &in_sysfs)
}

fn module_findings(listed: &HashSet<String>, in_sysfs: &HashSet<String>) -> Vec<Finding> {
    let mut findings: Vec<Finding> = Vec::new();
    if !listed.is_empty() {
        let mut hidden: Vec<&String> = in_sysfs.difference(listed).collect();
        hidden.sort();
        findings.extend(
            hidden
                .into_iter()
                .map(|name| Finding::HiddenModule { name: name.clone() }),
        );
    }
    let mut known: Vec<&String> = listed
        .union(in_sysfs)
        .filter(|name| ROOTKIT_MODULES.contains(&name.to_ascii_lowercase().as_str()))
        .collect();
    known.sort();
    known.dedup();
    findings.extend(
        known
            .into_iter()
            .map(|name| Finding::KnownModule { name: name.clone() }),
    );
    findings
}

// --- the agent itself -------------------------------------------------------------------

/// Shared libraries mapped into this process from outside the system
/// library directories.
fn injected_libraries() -> Vec<Finding> {
    let maps = fs::read_to_string("/proc/self/maps").unwrap_or_default();
    foreign_mappings(&maps)
        .into_iter()
        .map(|path| Finding::InjectedLibrary { path })
        .collect()
}

fn foreign_mappings(maps: &str) -> Vec<String> {
    const SYSTEM: &[&str] = &["/lib/", "/lib64/", "/usr/lib/", "/usr/lib64/"];
    let mut found: Vec<String> = maps
        .lines()
        .filter_map(|l| l.split_whitespace().nth(5))
        .map(|p| p.trim_end_matches(" (deleted)"))
        .filter(|p| p.contains(".so"))
        .filter(|p| !SYSTEM.iter().any(|d| p.starts_with(d)) || p.contains("/../"))
        .map(str::to_owned)
        .collect();
    found.sort();
    found.dedup();
    found
}

// --- known artifacts --------------------------------------------------------------------------

fn artifacts() -> Vec<Finding> {
    ARTIFACTS
        .iter()
        .filter(|(path, _)| {
            // A symlink (packaging) is not the malware's file.
            fs::symlink_metadata(path).is_ok_and(|m| !m.file_type().is_symlink())
        })
        .map(|(path, family)| Finding::Artifact {
            path: (*path).to_owned(),
            family: (*family).to_owned(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dirent(name: &str) -> Vec<u8> {
        let reclen = (19 + name.len() + 1).next_multiple_of(8);
        let mut rec = vec![0u8; reclen];
        rec[16..18].copy_from_slice(&(reclen as u16).to_ne_bytes());
        rec[19..19 + name.len()].copy_from_slice(name.as_bytes());
        rec
    }

    #[test]
    fn parses_kernel_directory_records() {
        let mut buf = Vec::new();
        for name in [".", "..", "1", "ld.so.preload", "4242"] {
            buf.extend(dirent(name));
        }
        let mut names = HashSet::new();
        parse_dirents(&buf, &mut names);
        let mut list: Vec<String> = names
            .iter()
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .collect();
        list.sort();
        assert_eq!(list, vec!["1", "4242", "ld.so.preload"]);
        assert_eq!(pids(&names), HashSet::from([1, 4242]));
    }

    #[test]
    fn raw_listing_matches_the_c_library_on_a_clean_directory() {
        let dir = std::env::temp_dir().join(format!("stolas-rk-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        for name in ["a", ".hidden", "b c"] {
            fs::write(dir.join(name), "x").unwrap();
        }
        assert_eq!(raw_entries(&dir), libc_entries(&dir));
        assert_eq!(raw_entries(&dir).unwrap().len(), 3);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn this_process_is_alive_and_listed() {
        let pid = std::process::id();
        assert!(alive(pid));
        assert_eq!(tgid(pid), Some(pid));
        assert!(pids(&raw_entries(Path::new("/proc")).unwrap()).contains(&pid));
    }

    #[test]
    fn modules_hidden_from_the_list_or_known_are_reported() {
        let listed = HashSet::from(["ext4".to_owned(), "Diamorphine".to_owned()]);
        let sysfs = HashSet::from(["ext4".to_owned(), "secret".to_owned()]);
        let findings = module_findings(&listed, &sysfs);
        assert!(findings.contains(&Finding::HiddenModule {
            name: "secret".into()
        }));
        assert!(findings.contains(&Finding::KnownModule {
            name: "Diamorphine".into()
        }));
        assert_eq!(findings.len(), 2);
        // Without /proc/modules (locked down) nothing is "hidden".
        assert!(module_findings(&HashSet::new(), &sysfs).is_empty());
    }

    #[test]
    fn libraries_outside_system_directories_are_foreign() {
        let maps = "\
7f00-7f01 r-xp 00000000 08:01 1 /usr/lib/x86_64-linux-gnu/libc.so.6
7f02-7f03 r-xp 00000000 08:01 2 /lib/x86_64-linux-gnu/libm.so.6
7f04-7f05 r-xp 00000000 08:01 3 /dev/shm/.l/libhide.so
7f06-7f07 r-xp 00000000 08:01 4 /usr/local/bin/stolasedrd
7f08-7f09 rw-p 00000000 00:00 0 [heap]";
        assert_eq!(foreign_mappings(maps), vec!["/dev/shm/.l/libhide.so"]);
    }
}
