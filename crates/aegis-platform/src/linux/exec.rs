//! Reports programs started with a risky command line (see
//! `aegis_core::signals::command_sign`). The kernel's process connector says
//! when a program runs `exec`, and its arguments are read at once, though a
//! command that ends within milliseconds can be gone first. It needs root. Without it this falls back to scanning `/proc`
//! every 100 ms, which can miss very short commands.

use std::{collections::HashSet, fs, io, mem, thread, time::Duration};

use aegis_core::{signals, EventKind, SecurityEvent};

use super::{now_ms, pids, process_info, stat};
use crate::{procfs, EventSink, PlatformError};

/// A connector socket that has asked the kernel for process events.
fn connector() -> io::Result<i32> {
    // SAFETY: plain libc socket calls on values owned here; the fd is closed
    // on every error path.
    unsafe {
        let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 11);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut addr: libc::sockaddr_nl = mem::zeroed();
        addr.nl_family = libc::AF_NETLINK as u16;
        addr.nl_groups = 1;
        addr.nl_pid = libc::getpid() as u32;
        let bound = libc::bind(
            fd,
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            mem::size_of::<libc::sockaddr_nl>() as u32,
        );
        if bound < 0 {
            let e = io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }
        // nlmsghdr (16) + cn_msg (20) + the listen operation (4).
        let mut m = [0u8; 40];
        m[0..4].copy_from_slice(&40u32.to_ne_bytes());
        m[4..6].copy_from_slice(&3u16.to_ne_bytes()); // NLMSG_DONE
        m[12..16].copy_from_slice(&(libc::getpid() as u32).to_ne_bytes());
        m[16..20].copy_from_slice(&1u32.to_ne_bytes()); // CN_IDX_PROC
        m[20..24].copy_from_slice(&1u32.to_ne_bytes()); // CN_VAL_PROC
        m[32..34].copy_from_slice(&4u16.to_ne_bytes()); // payload length
        m[36..40].copy_from_slice(&1u32.to_ne_bytes()); // PROC_CN_MCAST_LISTEN
        let sent = libc::send(fd, m.as_ptr().cast(), m.len(), 0);
        if sent < 0 {
            let e = io::Error::last_os_error();
            libc::close(fd);
            return Err(e);
        }
        Ok(fd)
    }
}

/// Arguments of a running process, read at once so the process has had little
/// time to exit.
fn arguments(pid: u32) -> Option<Vec<String>> {
    let raw = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    let argv = procfs::parse_cmdline(&raw);
    (!argv.is_empty()).then_some(argv)
}

fn report(pid: u32, sink: &EventSink) -> bool {
    let Some(argv) = arguments(pid) else {
        return true;
    };
    let words: Vec<&str> = argv.iter().map(String::as_str).collect();
    if signals::command_sign(&words).is_none() {
        return true;
    }
    let Some(info) = process_info(pid) else {
        return true;
    };
    sink.send(SecurityEvent {
        process: info.key,
        ppid: info.ppid,
        timestamp_ms: now_ms(),
        binary: info.binary,
        identity: info.identity,
        parent_binary: info.parent_binary,
        kind: EventKind::Exec {
            cmdline: signals::sanitize_command(&words),
        },
    })
}

fn listen(fd: i32, sink: EventSink) {
    let own = std::process::id();
    let mut buf = [0u8; 4096];
    loop {
        // SAFETY: `buf` is a live, writable buffer of the length given.
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            // The receive queue overflowed, or a signal arrived: carry on.
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR)
                || io::Error::last_os_error().raw_os_error() == Some(libc::ENOBUFS)
            {
                continue;
            }
            tracing::warn!("the exec watcher stopped: {}", io::Error::last_os_error());
            return;
        }
        let Some(pid) = procfs::parse_exec_event(&buf[..n as usize]) else {
            continue;
        };
        if pid != own && !report(pid, &sink) {
            return;
        }
    }
}

fn scan(sink: EventSink) {
    let key = |pid| stat(pid).map(|s| (pid, s.start_time));
    let mut seen: HashSet<(u32, u64)> = pids().filter_map(key).collect();
    let own = std::process::id();
    loop {
        thread::sleep(Duration::from_millis(100));
        let now: HashSet<(u32, u64)> = pids().filter_map(key).collect();
        for &(pid, start) in now.difference(&seen) {
            let _ = start;
            if pid != own && !report(pid, &sink) {
                return;
            }
        }
        seen = now;
    }
}

/// Starts the watcher and says which way it works.
pub(super) fn start(sink: EventSink) -> Result<String, PlatformError> {
    let (how, fd) = match connector() {
        Ok(fd) => ("kernel exec events", Some(fd)),
        Err(e) => {
            tracing::warn!("no kernel exec events ({e}); scanning /proc instead");
            ("/proc scan, short commands can be missed", None)
        }
    };
    thread::Builder::new()
        .name("aegis-exec".into())
        .spawn(move || match fd {
            Some(fd) => listen(fd, sink),
            None => scan(sink),
        })
        .map_err(|e| PlatformError::Failed(e.to_string()))?;
    Ok(format!("risky command lines ({how})"))
}
