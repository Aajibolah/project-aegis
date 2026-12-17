//! Linux support: fanotify for file writes, renames and deletes, `/proc/net`
//! sampling for outbound connections, pidfd signals and cgroup + nftables for containment.
//!
//! Known limits: renames and deletes need Linux 5.17, connections shorter than
//! the sampling interval can be missed, and nothing is blocked inline yet.

use std::{
    fs,
    path::{Path, PathBuf},
};

use aegis_core::{ProcessIdentity, ProcessKey};

use crate::{procfs, EventSink, PlatformError};

mod dns;
mod exec;
mod files;
mod guard;
pub use dns::start as start_dns;
mod names;
mod network;
mod responder;
mod ssh;
mod tls;
pub use tls::start as start_tls;

pub use responder::LinuxResponder;

pub(crate) struct ProcessInfo {
    pub key: ProcessKey,
    pub ppid: u32,
    pub binary: PathBuf,
    pub identity: ProcessIdentity,
    /// The program that started it, when it can be read.
    pub parent_binary: Option<PathBuf>,
}

/// User, login session, cgroup and container of a process. Missing files
/// leave a field empty rather than failing the event.
pub(crate) fn identity(pid: u32) -> ProcessIdentity {
    let read = |name: &str| fs::read_to_string(format!("/proc/{pid}/{name}")).ok();
    let ids = read("status").and_then(|t| procfs::parse_status_ids(&t));
    let cgroup = read("cgroup").and_then(|t| procfs::parse_cgroup(&t));
    ProcessIdentity {
        uid: ids.map(|i| i.0),
        euid: ids.map(|i| i.1),
        session: read("sessionid").and_then(|t| procfs::parse_session(&t)),
        container: cgroup.as_deref().and_then(procfs::container_id),
        cgroup,
    }
}

pub(crate) fn stat(pid: u32) -> Option<procfs::Stat> {
    procfs::parse_stat(&fs::read_to_string(format!("/proc/{pid}/stat")).ok()?)
}

pub(crate) fn process_info(pid: u32) -> Option<ProcessInfo> {
    let s = stat(pid)?;
    let binary = fs::read_link(format!("/proc/{pid}/exe"))
        .or_else(|_| {
            fs::read_to_string(format!("/proc/{pid}/comm")).map(|c| PathBuf::from(c.trim()))
        })
        .ok()?;
    Some(ProcessInfo {
        key: ProcessKey {
            pid,
            start_time: s.start_time,
        },
        ppid: s.ppid,
        binary,
        identity: identity(pid),
        parent_binary: fs::read_link(format!("/proc/{}/exe", s.ppid)).ok(),
    })
}

pub(crate) fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

pub(crate) fn pids() -> impl Iterator<Item = u32> {
    fs::read_dir("/proc")
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok())
}

pub fn start_sensors(watch: &[PathBuf], sink: EventSink) -> Result<Vec<String>, PlatformError> {
    let watch: Vec<PathBuf> = watch
        .iter()
        .map(|p| {
            p.canonicalize()
                .map_err(|e| PlatformError::Failed(format!("cannot watch {}: {e}", p.display())))
        })
        .collect::<Result<_, _>>()?;
    let mut started = Vec::new();
    if !watch.is_empty() {
        files::start(watch.clone(), sink.clone())?;
        let list: Vec<&Path> = watch.iter().map(PathBuf::as_path).collect();
        started.push(format!("fanotify file writes under {list:?}"));
        // Older kernels and some filesystems cannot report these. Write
        // monitoring still works there, so say so instead of failing.
        match names::start(watch.clone(), sink.clone()) {
            Ok(()) => started.push("fanotify renames and deletes".into()),
            Err(e) => {
                tracing::warn!("renames and deletes will NOT be observed: {e}");
                started.push(format!("renames and deletes NOT observed ({e})"));
            }
        }
    }
    match exec::start(sink.clone()) {
        Ok(note) => started.push(note),
        Err(e) => started.push(format!("risky command lines NOT observed ({e})")),
    }
    network::start(sink)?;
    started.push("outbound TCP sampling".into());
    Ok(started)
}

/// Follows sshd's log lines into `sender`.
pub fn start_ssh(sender: std::sync::mpsc::SyncSender<String>) -> Result<String, PlatformError> {
    ssh::start(sender)
}

/// Starts the inline guard: opens by processes in `table` are refused or copied
/// to the vault before they proceed. Needs root. Costs a short wait on every
/// file open under the watched folders, so it is opt-in.
pub fn start_guard(
    watch: &[PathBuf],
    table: crate::guard::GuardTable,
    vault: Option<std::sync::Arc<std::sync::Mutex<crate::vault::Vault>>>,
) -> Result<(), PlatformError> {
    let watch: Vec<PathBuf> = watch
        .iter()
        .map(|p| {
            p.canonicalize()
                .map_err(|e| PlatformError::Failed(format!("cannot guard {}: {e}", p.display())))
        })
        .collect::<Result<_, _>>()?;
    guard::start(watch, table, vault)
}
