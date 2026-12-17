//! Real-time process start events from the kernel's process connector
//! (netlink `NETLINK_CONNECTOR`, `CN_IDX_PROC`).
//!
//! Polling `/proc` every few seconds misses processes that live shorter than
//! the interval: a dropper that downloads, runs and deletes itself. The
//! process connector reports every `exec` as it happens. It needs root
//! (`CAP_NET_ADMIN`) and a kernel with `CONFIG_PROC_EVENTS`, which every
//! mainstream distribution kernel has. Without it the agent falls back to
//! polling alone.
//!
//! The events carry only the pid, so the process is read from `/proc`
//! immediately in the listener thread, before a short-lived process is gone.

use std::{io, mem, thread};

use stolasedr_core::procscan::{self, ProcessInfo};
use tokio::sync::mpsc;
use tracing::{info, warn};

const NETLINK_CONNECTOR: libc::c_int = 11;
const CN_IDX_PROC: u32 = 1;
const CN_VAL_PROC: u32 = 1;
const PROC_CN_MCAST_LISTEN: u32 = 1;
const PROC_EVENT_EXEC: u32 = 0x0000_0002;
const NLMSG_DONE: u16 = 3;

/// Sizes of the kernel structures: `nlmsghdr` (16), `cn_msg` (20), and the
/// start of `proc_event` (what, cpu, timestamp = 16).
const NLMSG_HDR: usize = 16;
const CN_MSG_HDR: usize = 20;
const PROC_EVENT_HDR: usize = 16;

/// Pending events; on overflow new ones are dropped rather than blocking
/// the listener (a build server can exec thousands of processes a second).
const QUEUE: usize = 4096;

/// Starts the listener thread. Returns `None` when the kernel refuses the
/// subscription; the caller then relies on polling.
pub fn subscribe() -> Option<mpsc::Receiver<ProcessInfo>> {
    let fd = match open() {
        Ok(fd) => fd,
        Err(e) => {
            warn!("real-time process events unavailable, polling only: {e}");
            return None;
        }
    };
    let (tx, rx) = mpsc::channel(QUEUE);
    let own_pid = std::process::id();
    let spawned = thread::Builder::new()
        .name("exec-events".into())
        .spawn(move || listen(fd, &tx, own_pid));
    match spawned {
        Ok(_) => {
            info!("real-time process events enabled");
            Some(rx)
        }
        Err(e) => {
            warn!("could not start the process event thread: {e}");
            // SAFETY: fd is a socket we own and no other thread uses it.
            unsafe { libc::close(fd) };
            None
        }
    }
}

fn open() -> io::Result<libc::c_int> {
    // SAFETY: plain socket syscalls on a descriptor we own; every pointer
    // passed points to a live, correctly sized value.
    unsafe {
        let fd = libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
            NETLINK_CONNECTOR,
        );
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut addr: libc::sockaddr_nl = mem::zeroed();
        addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        addr.nl_pid = 0; // let the kernel assign a unique port id
        addr.nl_groups = CN_IDX_PROC;
        let bound = libc::bind(
            fd,
            (&addr as *const libc::sockaddr_nl).cast(),
            mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        );
        if bound < 0 {
            let e = io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }

        let msg = listen_message();
        let sent = libc::send(fd, msg.as_ptr().cast(), msg.len(), 0);
        if sent < 0 {
            let e = io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }
        Ok(fd)
    }
}

/// `nlmsghdr` + `cn_msg` + `PROC_CN_MCAST_LISTEN`.
fn listen_message() -> Vec<u8> {
    let payload = PROC_CN_MCAST_LISTEN.to_ne_bytes();
    let total = NLMSG_HDR + CN_MSG_HDR + payload.len();
    let mut msg = Vec::with_capacity(total);
    msg.extend_from_slice(&(total as u32).to_ne_bytes()); // nlmsg_len
    msg.extend_from_slice(&NLMSG_DONE.to_ne_bytes()); // nlmsg_type
    msg.extend_from_slice(&0u16.to_ne_bytes()); // nlmsg_flags
    msg.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_seq
    msg.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_pid
    msg.extend_from_slice(&CN_IDX_PROC.to_ne_bytes()); // id.idx
    msg.extend_from_slice(&CN_VAL_PROC.to_ne_bytes()); // id.val
    msg.extend_from_slice(&0u32.to_ne_bytes()); // seq
    msg.extend_from_slice(&0u32.to_ne_bytes()); // ack
    msg.extend_from_slice(&(payload.len() as u16).to_ne_bytes()); // len
    msg.extend_from_slice(&0u16.to_ne_bytes()); // flags
    msg.extend_from_slice(&payload);
    msg
}

fn listen(fd: libc::c_int, tx: &mpsc::Sender<ProcessInfo>, own_pid: u32) {
    let mut buf = vec![0u8; 8192];
    let mut dropped: u64 = 0;
    loop {
        // SAFETY: buf is a live buffer of buf.len() bytes owned by this thread.
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            match e.raw_os_error() {
                // Interrupted, or the kernel dropped events under load.
                Some(libc::EINTR) | Some(libc::ENOBUFS) => continue,
                _ => {
                    warn!("process event socket failed, polling only from now on: {e}");
                    // SAFETY: fd is ours and is not used after this.
                    unsafe { libc::close(fd) };
                    return;
                }
            }
        }
        for pid in exec_pids(&buf[..n as usize]) {
            if pid == own_pid {
                continue;
            }
            // Read now: a short-lived process may be gone by the time an
            // async task would look.
            let Ok(process) = procscan::read_process(pid) else {
                continue;
            };
            match tx.try_send(process) {
                Ok(()) => {}
                Err(mpsc::error::TrySendError::Full(_)) => {
                    dropped += 1;
                    if dropped.is_power_of_two() {
                        warn!(dropped, "process event queue full, events dropped");
                    }
                }
                // The detector is gone (agent shutting down).
                Err(mpsc::error::TrySendError::Closed(_)) => return,
            }
        }
    }
}

/// Pids (thread group ids) of `exec` events in one datagram.
fn exec_pids(data: &[u8]) -> Vec<u32> {
    let mut pids = Vec::new();
    let mut offset = 0;
    let u32_at = |d: &[u8], at: usize| -> Option<u32> {
        d.get(at..at + 4)
            .map(|b| u32::from_ne_bytes([b[0], b[1], b[2], b[3]]))
    };
    while offset + NLMSG_HDR <= data.len() {
        let Some(len) = u32_at(data, offset).map(|l| l as usize) else {
            break;
        };
        if len < NLMSG_HDR || offset + len > data.len() {
            break;
        }
        let event = offset + NLMSG_HDR + CN_MSG_HDR;
        if u32_at(data, event) == Some(PROC_EVENT_EXEC) {
            // exec_proc_event { process_pid, process_tgid }
            let tgid = u32_at(data, event + PROC_EVENT_HDR + 4);
            if let Some(tgid) = tgid {
                pids.push(tgid);
            }
        }
        // Messages are aligned to 4 bytes.
        offset += (len + 3) & !3;
    }
    pids
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exec_datagram(tgid: u32) -> Vec<u8> {
        let mut d = Vec::new();
        let total = (NLMSG_HDR + CN_MSG_HDR + PROC_EVENT_HDR + 8) as u32;
        d.extend_from_slice(&total.to_ne_bytes());
        d.extend_from_slice(&[0u8; NLMSG_HDR - 4]);
        d.extend_from_slice(&[0u8; CN_MSG_HDR]);
        d.extend_from_slice(&PROC_EVENT_EXEC.to_ne_bytes());
        d.extend_from_slice(&[0u8; PROC_EVENT_HDR - 4]);
        d.extend_from_slice(&tgid.to_ne_bytes()); // pid
        d.extend_from_slice(&tgid.to_ne_bytes()); // tgid
        d
    }

    #[test]
    fn parses_exec_events_and_ignores_garbage() {
        let mut data = exec_datagram(1234);
        data.extend(exec_datagram(5678));
        assert_eq!(exec_pids(&data), vec![1234, 5678]);
        assert!(exec_pids(&[1, 2, 3]).is_empty());
        let mut fork = exec_datagram(1);
        let what = NLMSG_HDR + CN_MSG_HDR;
        fork[what..what + 4].copy_from_slice(&1u32.to_ne_bytes()); // PROC_EVENT_FORK
        assert!(exec_pids(&fork).is_empty());
    }

    #[test]
    fn listen_message_has_correct_length() {
        let msg = listen_message();
        assert_eq!(msg.len(), 40);
        assert_eq!(u32::from_ne_bytes([msg[0], msg[1], msg[2], msg[3]]), 40);
    }
}
