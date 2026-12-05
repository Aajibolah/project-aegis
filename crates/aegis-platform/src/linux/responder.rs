use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Write,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Mutex,
};

use aegis_core::{ProcessKey, ThreatTier};

use super::{pids, stat};
use crate::{PlatformError, Responder};

const CGROUP_ROOT: &str = "/sys/fs/cgroup";
const PREFIX: &str = "aegis-q-";

#[derive(Default)]
struct Applied {
    stopped: HashSet<ProcessKey>,
    /// Original cgroup of each process moved into the blocked group.
    moved: HashMap<u32, String>,
}

/// Suspends process trees and blocks their new network connections.
pub struct LinuxResponder {
    applied: Mutex<HashMap<ProcessKey, Applied>>,
}

fn failed(what: impl std::fmt::Display) -> PlatformError {
    PlatformError::Failed(what.to_string())
}

fn alive(key: ProcessKey) -> bool {
    stat(key.pid).is_some_and(|s| s.start_time == key.start_time)
}

/// The process and all of its descendants.
fn tree(root: ProcessKey) -> Vec<ProcessKey> {
    let all: Vec<(u32, u32, u64)> = pids()
        .filter_map(|p| stat(p).map(|s| (p, s.ppid, s.start_time)))
        .collect();
    let mut found = if alive(root) { vec![root] } else { Vec::new() };
    let mut i = 0;
    while i < found.len() {
        let parent = found[i].pid;
        for &(pid, ppid, start_time) in &all {
            let key = ProcessKey { pid, start_time };
            if ppid == parent && !found.contains(&key) {
                found.push(key);
            }
        }
        i += 1;
    }
    found
}

/// The daemon itself and everything that led to it.
fn own_lineage() -> HashSet<u32> {
    let mut set = HashSet::new();
    let mut pid = std::process::id();
    while pid > 1 && set.insert(pid) {
        pid = stat(pid).map_or(0, |s| s.ppid);
    }
    set
}

/// Signals through a pidfd so a recycled PID is never hit.
fn signal(key: ProcessKey, signo: libc::c_int) -> Result<(), PlatformError> {
    // SAFETY: pidfd_open takes a pid and flags and returns a new descriptor.
    let raw = unsafe { libc::syscall(libc::SYS_pidfd_open, key.pid as libc::pid_t, 0) };
    if raw < 0 {
        return Err(PlatformError::Gone(key.pid));
    }
    // SAFETY: the descriptor was just returned to us and is owned by nothing else.
    let fd = unsafe { OwnedFd::from_raw_fd(raw as i32) };
    // The identity check happens after the pidfd pins the process.
    if !alive(key) {
        return Err(PlatformError::Gone(key.pid));
    }
    // SAFETY: a valid pidfd, a signal number, no siginfo and no flags.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_pidfd_send_signal,
            fd.as_raw_fd(),
            signo,
            std::ptr::null::<libc::siginfo_t>(),
            0,
        )
    };
    if rc < 0 {
        return Err(failed(format!(
            "signal {signo} to pid {}: {}",
            key.pid,
            std::io::Error::last_os_error()
        )));
    }
    Ok(())
}

fn nft(script: &str) -> Result<String, PlatformError> {
    let mut child = Command::new("nft")
        .args(["-a", "-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| failed(format!("cannot run nft: {e}")))?;
    child
        .stdin
        .take()
        .expect("piped")
        .write_all(script.as_bytes())
        .map_err(failed)?;
    let out = child.wait_with_output().map_err(failed)?;
    if !out.status.success() {
        return Err(failed(format!(
            "nft: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn group_name(key: ProcessKey) -> String {
    format!("{PREFIX}{}-{}", key.pid, key.start_time)
}

fn current_cgroup(pid: u32) -> Option<String> {
    let text = fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?;
    text.lines()
        .find_map(|l| l.strip_prefix("0::"))
        .map(String::from)
}

fn join(group: &Path, pid: u32) -> std::io::Result<()> {
    fs::write(group.join("cgroup.procs"), pid.to_string())
}

impl LinuxResponder {
    pub fn new() -> Result<Self, PlatformError> {
        if !nix::unistd::geteuid().is_root() {
            return Err(failed("enforcement requires root"));
        }
        Ok(Self {
            applied: Mutex::default(),
        })
    }

    fn guard(&self, key: ProcessKey) -> Result<(), PlatformError> {
        if key.pid <= 2 || own_lineage().contains(&key.pid) {
            return Err(PlatformError::Refused(format!(
                "pid {} (system or daemon lineage)",
                key.pid
            )));
        }
        if !alive(key) {
            return Err(PlatformError::Gone(key.pid));
        }
        Ok(())
    }

    fn suspend(&self, key: ProcessKey, applied: &mut Applied) -> Result<String, PlatformError> {
        let lineage = own_lineage();
        // Repeat until a pass finds nothing new, to catch children forked meanwhile.
        for _ in 0..10 {
            let mut added = false;
            for member in tree(key) {
                if !lineage.contains(&member.pid) && !applied.stopped.contains(&member) {
                    match signal(member, libc::SIGSTOP) {
                        Ok(()) => {
                            applied.stopped.insert(member);
                            added = true;
                        }
                        Err(PlatformError::Gone(_)) => {}
                        Err(e) => return Err(e),
                    }
                }
            }
            if !added {
                break;
            }
        }
        if applied.stopped.is_empty() {
            return Err(PlatformError::Gone(key.pid));
        }
        Ok(format!("suspended {} process(es)", applied.stopped.len()))
    }

    fn block_network(
        &self,
        key: ProcessKey,
        applied: &mut Applied,
    ) -> Result<String, PlatformError> {
        if !Path::new(CGROUP_ROOT).join("cgroup.controllers").exists() {
            return Err(PlatformError::Unsupported(
                "network blocking without cgroup v2",
            ));
        }
        let name = group_name(key);
        let group = PathBuf::from(CGROUP_ROOT).join(&name);
        fs::create_dir_all(&group).map_err(|e| failed(format!("create cgroup: {e}")))?;
        // The rule goes in before processes move, so there is no open gap.
        let rules = format!(
            "add table inet aegis\n\
             add chain inet aegis out {{ type filter hook output priority 0; policy accept; }}\n\
             add rule inet aegis out socket cgroupv2 level 1 \"{name}\" drop comment \"{name}\"\n"
        );
        if let Err(e) = nft(&rules) {
            let _ = fs::remove_dir(&group);
            return Err(e);
        }
        let mut count = 0;
        for member in tree(key) {
            let origin = current_cgroup(member.pid);
            match join(&group, member.pid) {
                Ok(()) => {
                    count += 1;
                    if let Some(origin) = origin.filter(|o| !o.contains(PREFIX)) {
                        applied.moved.insert(member.pid, origin);
                    }
                }
                Err(e) if !alive(member) => {
                    tracing::debug!("pid {} exited before isolation: {e}", member.pid)
                }
                Err(e) => return Err(failed(format!("move pid {} into cgroup: {e}", member.pid))),
            }
        }
        Ok(format!(
            "blocked new connections for {count} process(es); existing connections are unaffected"
        ))
    }

    fn unblock_network(&self, key: ProcessKey, applied: &Applied) -> Result<(), PlatformError> {
        let name = group_name(key);
        let group = PathBuf::from(CGROUP_ROOT).join(&name);
        if !group.exists() {
            return Ok(());
        }
        let members = fs::read_to_string(group.join("cgroup.procs")).map_err(failed)?;
        for pid in members.lines().filter_map(|l| l.parse::<u32>().ok()) {
            let origin = applied.moved.get(&pid).map_or("/", String::as_str);
            let target = PathBuf::from(format!("{CGROUP_ROOT}{origin}"));
            if join(&target, pid).is_err() {
                // The original group may be gone; the root always accepts.
                join(Path::new(CGROUP_ROOT), pid)
                    .map_err(|e| failed(format!("restore pid {pid}: {e}")))?;
            }
        }
        let listing = nft("list chain inet aegis out\n")?;
        let tag = format!("comment \"{name}\"");
        for line in listing.lines().filter(|l| l.contains(&tag)) {
            if let Some(handle) = line
                .rsplit("# handle ")
                .next()
                .and_then(|h| h.trim().parse::<u64>().ok())
            {
                nft(&format!("delete rule inet aegis out handle {handle}\n"))?;
            }
        }
        fs::remove_dir(&group).map_err(|e| failed(format!("remove cgroup: {e}")))
    }
}

impl Responder for LinuxResponder {
    fn contain(&self, key: ProcessKey, tier: ThreatTier) -> Result<String, PlatformError> {
        self.guard(key)?;
        let mut all = self.applied.lock().unwrap_or_else(|p| p.into_inner());
        let applied = all.entry(key).or_default();
        match tier {
            ThreatTier::Clean => Ok("no action".into()),
            ThreatTier::ShadowQuarantine => Err(PlatformError::Unsupported("shadow quarantine")),
            ThreatTier::TransportWrap => self.block_network(key, applied),
            ThreatTier::Lockdown => self.suspend(key, applied),
        }
    }

    /// Also works after a daemon restart, when nothing is remembered.
    fn release(&self, key: ProcessKey) -> Result<(), PlatformError> {
        let mut all = self.applied.lock().unwrap_or_else(|p| p.into_inner());
        let applied = all.remove(&key).unwrap_or_default();
        let result = (|| {
            self.unblock_network(key, &applied)?;
            let members: HashSet<ProcessKey> =
                applied.stopped.iter().copied().chain(tree(key)).collect();
            for member in members {
                match signal(member, libc::SIGCONT) {
                    Ok(()) | Err(PlatformError::Gone(_)) => {}
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        })();
        if result.is_err() {
            all.insert(key, applied);
        }
        result
    }
}
