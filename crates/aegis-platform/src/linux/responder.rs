//! Containment on Linux.
//!
//! Each process that scores as anomalous is moved, at its first anomalous
//! event, into a cgroup of its own (`aegis-q-<pid>-<start>`), created below
//! the cgroup it was in so that its service's resource limits still apply.
//! Children inherit the group, so a process that double-forks to detach from
//! its parent is still inside it.
//!
//! - Network block: an nftables rule drops new outbound connections from the
//!   group. Existing connections are not cut.
//! - Suspend: the cgroup v2 freezer (`cgroup.freeze`). Unlike SIGSTOP, a
//!   SIGCONT from a sibling or a watchdog cannot undo it.
//!
//! Without a cgroup v2 hierarchy, suspension falls back to SIGSTOP and says so.

use std::{
    collections::{HashMap, HashSet},
    fs,
    io::Write,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

use aegis_core::{ProcessKey, ThreatTier};

use super::{pids, stat};
use crate::{procfs, PlatformError, Responder};

const PREFIX: &str = "aegis-q-";
/// Where nftables resolves `socket cgroupv2` paths.
const NFT_CGROUP_BASE: &str = "/sys/fs/cgroup";

/// The group one process and its descendants are kept in.
#[derive(Debug, Clone)]
struct Group {
    /// Absolute directory in the cgroup filesystem.
    dir: PathBuf,
    /// Original cgroup directory of members that came from somewhere other
    /// than the group's parent. Lost on restart, when members go to the parent.
    origins: HashMap<u32, PathBuf>,
}

#[derive(Default)]
struct State {
    groups: HashMap<ProcessKey, Group>,
    /// Processes stopped with SIGSTOP (no cgroup v2, or version 0.1.0).
    stopped: HashMap<ProcessKey, HashSet<ProcessKey>>,
}

/// Suspends process trees and blocks their new network connections.
pub struct LinuxResponder {
    /// Mount point of the cgroup v2 hierarchy, if the system has one.
    root: Option<PathBuf>,
    state: Mutex<State>,
}

fn failed(what: impl std::fmt::Display) -> PlatformError {
    PlatformError::Failed(what.to_string())
}

fn alive(key: ProcessKey) -> bool {
    stat(key.pid).is_some_and(|s| s.start_time == key.start_time)
}

/// The process and all of its descendants that still have it as an ancestor.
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

fn parse_group_name(name: &str) -> Option<ProcessKey> {
    let (pid, start_time) = name.strip_prefix(PREFIX)?.split_once('-')?;
    Some(ProcessKey {
        pid: pid.parse().ok()?,
        start_time: start_time.parse().ok()?,
    })
}

/// The process's cgroup v2 path, relative to the hierarchy's root.
fn current_cgroup(pid: u32) -> Option<String> {
    procfs::parse_cgroup(&fs::read_to_string(format!("/proc/{pid}/cgroup")).ok()?)
}

fn join(dir: &Path, pid: u32) -> std::io::Result<()> {
    fs::write(dir.join("cgroup.procs"), pid.to_string())
}

fn members(dir: &Path) -> Vec<u32> {
    fs::read_to_string(dir.join("cgroup.procs"))
        .map(|t| t.lines().filter_map(|l| l.parse().ok()).collect())
        .unwrap_or_default()
}

/// Every Aegis group under `dir`, at any depth.
fn find_groups(dir: &Path, depth: usize, out: &mut Vec<(ProcessKey, PathBuf)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name();
        match name.to_str().and_then(parse_group_name) {
            Some(key) => out.push((key, path)),
            None if depth > 0 => find_groups(&path, depth - 1, out),
            None => {}
        }
    }
}

impl LinuxResponder {
    pub fn new() -> Result<Self, PlatformError> {
        if !nix::unistd::geteuid().is_root() {
            return Err(failed("enforcement requires root"));
        }
        let root = fs::read_to_string("/proc/self/mountinfo")
            .ok()
            .and_then(|t| procfs::cgroup2_mount(&t))
            .filter(|r| r.join("cgroup.procs").exists());
        if root.is_none() {
            tracing::warn!(
                "no cgroup v2 hierarchy: suspension falls back to SIGSTOP, which a sibling \
                 process can undo, and network blocking is unavailable"
            );
        }
        Ok(Self {
            root,
            state: Mutex::default(),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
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

    fn cgroup_root(&self) -> Result<&Path, PlatformError> {
        self.root
            .as_deref()
            .ok_or(PlatformError::Unsupported("containment without cgroup v2"))
    }

    /// Path of a group relative to the hierarchy's root, as nftables wants it.
    fn relative(&self, dir: &Path) -> Result<String, PlatformError> {
        let rel = dir
            .strip_prefix(self.cgroup_root()?)
            .map_err(|_| failed("group outside the cgroup hierarchy"))?;
        Ok(rel.to_string_lossy().into_owned())
    }

    /// Finds a group made by this or an earlier run of the daemon.
    fn locate(&self, key: ProcessKey) -> Option<PathBuf> {
        let root = self.root.as_deref()?;
        let name = group_name(key);
        if alive(key) {
            if let Some(dir) = current_cgroup(key.pid)
                .map(|c| root.join(c.trim_start_matches('/')))
                .filter(|d| d.file_name().is_some_and(|n| n == name.as_str()))
            {
                return Some(dir);
            }
        }
        let mut all = Vec::new();
        find_groups(root, 12, &mut all);
        all.into_iter().find(|(k, _)| *k == key).map(|(_, d)| d)
    }

    /// Creates the group below the process's own cgroup, or at the top of
    /// the hierarchy when that is not allowed, and moves the tree into it.
    fn ensure_group(&self, key: ProcessKey, state: &mut State) -> Result<String, PlatformError> {
        let root = self.cgroup_root()?.to_path_buf();
        if let std::collections::hash_map::Entry::Vacant(slot) = state.groups.entry(key) {
            // A group made by an earlier run of the daemon.
            if let Some(dir) = self.locate(key) {
                slot.insert(Group {
                    dir,
                    origins: HashMap::new(),
                });
            }
        }
        let fresh = !state.groups.contains_key(&key);
        if fresh {
            let name = group_name(key);
            let origin = current_cgroup(key.pid).ok_or(PlatformError::Gone(key.pid))?;
            let nested = root.join(origin.trim_start_matches('/')).join(&name);
            let top = root.join(&name);
            let mut chosen = None;
            for dir in [nested, top] {
                if fs::create_dir(&dir).is_err() && !dir.is_dir() {
                    continue;
                }
                match join(&dir, key.pid) {
                    Ok(()) => {
                        chosen = Some(dir);
                        break;
                    }
                    Err(e) => {
                        tracing::debug!("cannot use {}: {e}", dir.display());
                        let _ = fs::remove_dir(&dir);
                    }
                }
            }
            let dir = chosen.ok_or_else(|| {
                if alive(key) {
                    failed(format!("cannot move pid {} into its own cgroup", key.pid))
                } else {
                    PlatformError::Gone(key.pid)
                }
            })?;
            let mut origins = HashMap::new();
            if dir.parent() != Some(root.join(origin.trim_start_matches('/')).as_path()) {
                origins.insert(key.pid, root.join(origin.trim_start_matches('/')));
            }
            state.groups.insert(key, Group { dir, origins });
        }
        let group = state.groups.get_mut(&key).expect("inserted above");
        // Children started before the group existed are moved too. Children
        // started after it are placed in it by the kernel.
        let lineage = own_lineage();
        let parent = group.dir.parent().map(Path::to_path_buf);
        let mut moved = 0;
        for member in tree(key) {
            if lineage.contains(&member.pid) {
                continue;
            }
            let from = current_cgroup(member.pid).map(|c| root.join(c.trim_start_matches('/')));
            if from.as_deref() == Some(group.dir.as_path()) {
                continue;
            }
            match join(&group.dir, member.pid) {
                Ok(()) => {
                    moved += 1;
                    if let Some(from) = from.filter(|f| Some(f) != parent.as_ref()) {
                        group.origins.entry(member.pid).or_insert(from);
                    }
                }
                Err(e) if !alive(member) => {
                    tracing::debug!("pid {} exited before it could be moved: {e}", member.pid)
                }
                Err(e) => return Err(failed(format!("move pid {} into cgroup: {e}", member.pid))),
            }
        }
        let total = members(&group.dir).len();
        Ok(if fresh {
            format!("tracking {total} process(es) in {}", group.dir.display())
        } else if moved > 0 {
            format!("{moved} more process(es) moved into the group")
        } else {
            String::new()
        })
    }

    fn block_network(&self, key: ProcessKey, state: &mut State) -> Result<String, PlatformError> {
        self.ensure_group(key, state)?;
        let group = &state.groups[&key];
        let rel = self.relative(&group.dir)?;
        let level = rel.split('/').filter(|p| !p.is_empty()).count();
        // nft looks the path up below /sys/fs/cgroup whatever the hierarchy's
        // mount point, so on hybrid systems (cgroup v2 at
        // /sys/fs/cgroup/unified) the path has to carry that prefix while the
        // level still counts from the hierarchy's own root.
        let lookup = group
            .dir
            .strip_prefix(NFT_CGROUP_BASE)
            .map_err(|_| {
                PlatformError::Unsupported("network blocking with cgroup v2 outside /sys/fs/cgroup")
            })?
            .to_string_lossy()
            .into_owned();
        let name = group_name(key);
        let listing = nft("list table inet aegis\n").unwrap_or_default();
        if !listing.contains(&format!("comment \"{name}\"")) {
            let rules = format!(
                "add table inet aegis\n\
                 add chain inet aegis out {{ type filter hook output priority 0; policy accept; }}\n\
                 add rule inet aegis out socket cgroupv2 level {level} \"{lookup}\" drop comment \"{name}\"\n"
            );
            nft(&rules)?;
        }
        Ok(format!(
            "blocked new connections for {} process(es); existing connections are unaffected",
            members(&group.dir).len()
        ))
    }

    fn freeze(&self, key: ProcessKey, state: &mut State) -> Result<String, PlatformError> {
        self.ensure_group(key, state)?;
        let dir = state.groups[&key].dir.clone();
        fs::write(dir.join("cgroup.freeze"), "1").map_err(|e| failed(format!("freeze: {e}")))?;
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let events = fs::read_to_string(dir.join("cgroup.events")).unwrap_or_default();
            if events.lines().any(|l| l == "frozen 1") {
                break;
            }
            if Instant::now() > deadline {
                return Err(failed("the cgroup did not report frozen within 2 seconds"));
            }
            thread::sleep(Duration::from_millis(10));
        }
        Ok(format!(
            "froze {} process(es) with the cgroup freezer",
            members(&dir).len()
        ))
    }

    /// Version 0.1.0 behaviour, kept for systems without cgroup v2.
    fn stop(&self, key: ProcessKey, state: &mut State) -> Result<String, PlatformError> {
        let lineage = own_lineage();
        let stopped = state.stopped.entry(key).or_default();
        // Repeat until a pass finds nothing new, to catch children forked meanwhile.
        for _ in 0..10 {
            let mut added = false;
            for member in tree(key) {
                if !lineage.contains(&member.pid) && !stopped.contains(&member) {
                    match signal(member, libc::SIGSTOP) {
                        Ok(()) => {
                            stopped.insert(member);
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
        if stopped.is_empty() {
            return Err(PlatformError::Gone(key.pid));
        }
        Ok(format!(
            "stopped {} process(es) with SIGSTOP; without cgroup v2 a sibling process can undo this",
            stopped.len()
        ))
    }

    /// Thaws the group, removes its rule, returns its members to where they
    /// came from and deletes it.
    fn dissolve(&self, key: ProcessKey, group: &Group) -> Result<(), PlatformError> {
        let dir = &group.dir;
        if !dir.exists() {
            return Ok(());
        }
        let freeze = dir.join("cgroup.freeze");
        if freeze.exists() {
            fs::write(&freeze, "0").map_err(|e| failed(format!("thaw: {e}")))?;
        }
        let name = group_name(key);
        if let Ok(listing) = nft("list chain inet aegis out\n") {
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
        }
        let parent = dir.parent().map(Path::to_path_buf);
        let root = self.root.clone();
        for pid in members(dir) {
            let targets = [
                group.origins.get(&pid).cloned(),
                parent.clone(),
                root.clone(),
            ];
            let mut done = false;
            for target in targets.into_iter().flatten() {
                if join(&target, pid).is_ok() {
                    done = true;
                    break;
                }
            }
            if !done && members(dir).contains(&pid) {
                return Err(failed(format!(
                    "cannot move pid {pid} out of {}",
                    dir.display()
                )));
            }
        }
        fs::remove_dir(dir).map_err(|e| failed(format!("remove cgroup: {e}")))
    }

    fn release_inner(&self, key: ProcessKey, resume: bool) -> Result<(), PlatformError> {
        let mut state = self.lock();
        let group = state.groups.remove(&key).or_else(|| {
            self.locate(key).map(|dir| Group {
                dir,
                origins: HashMap::new(),
            })
        });
        if let Some(group) = group {
            if let Err(e) = self.dissolve(key, &group) {
                state.groups.insert(key, group);
                return Err(e);
            }
        }
        if resume {
            // Also covers processes stopped by version 0.1.0 before an upgrade.
            let stopped = state.stopped.remove(&key).unwrap_or_default();
            let all: HashSet<ProcessKey> = stopped.iter().copied().chain(tree(key)).collect();
            for member in all {
                match signal(member, libc::SIGCONT) {
                    Ok(()) | Err(PlatformError::Gone(_)) => {}
                    Err(e) => {
                        state.stopped.insert(key, stopped);
                        return Err(e);
                    }
                }
            }
        }
        Ok(())
    }
}

impl Responder for LinuxResponder {
    fn contain(&self, key: ProcessKey, tier: ThreatTier) -> Result<String, PlatformError> {
        self.guard(key)?;
        let mut state = self.lock();
        match tier {
            ThreatTier::Clean => Ok("no action".into()),
            ThreatTier::Alert => Err(PlatformError::Unsupported("an automatic tier 1 action")),
            ThreatTier::NetworkBlock => self.block_network(key, &mut state),
            ThreatTier::Suspend if self.root.is_some() => self.freeze(key, &mut state),
            ThreatTier::Suspend => self.stop(key, &mut state),
        }
    }

    /// Also works after a daemon restart, when nothing is remembered.
    fn release(&self, key: ProcessKey) -> Result<(), PlatformError> {
        self.release_inner(key, true)
    }

    fn prepare(&self, key: ProcessKey) -> Result<String, PlatformError> {
        self.guard(key)?;
        let mut state = self.lock();
        self.ensure_group(key, &mut state)
    }

    fn forget(&self, key: ProcessKey) -> Result<(), PlatformError> {
        self.release_inner(key, false)
    }

    fn sweep(&self, keep: &[ProcessKey]) -> Result<usize, PlatformError> {
        let Some(root) = self.root.as_deref() else {
            return Ok(0);
        };
        let mut found = Vec::new();
        find_groups(root, 12, &mut found);
        let mut removed = 0;
        for (key, dir) in found {
            if keep.contains(&key) {
                continue;
            }
            let group = Group {
                dir,
                origins: HashMap::new(),
            };
            self.dissolve(key, &group)?;
            removed += 1;
        }
        Ok(removed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_names_round_trip() {
        let key = ProcessKey {
            pid: 4242,
            start_time: 987_654,
        };
        assert_eq!(parse_group_name(&group_name(key)), Some(key));
        assert_eq!(parse_group_name("aegis-q-x-1"), None);
        assert_eq!(parse_group_name("user.slice"), None);
    }
}
