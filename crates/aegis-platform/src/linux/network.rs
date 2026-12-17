use std::{
    collections::{HashMap, HashSet},
    fs, thread,
    time::Duration,
};

use aegis_core::{EventKind, SecurityEvent};

use super::{now_ms, pids, process_info};
use crate::{
    procfs::{self, Socket},
    EventSink, PlatformError,
};

const INTERVAL: Duration = Duration::from_millis(250);

fn sockets() -> Vec<Socket> {
    ["/proc/net/tcp", "/proc/net/tcp6"]
        .iter()
        .filter_map(|p| fs::read_to_string(p).ok())
        .flat_map(|t| procfs::parse_tcp(&t))
        .collect()
}

/// Sockets that look like they were opened outward by a local process.
fn outbound(all: &[Socket]) -> impl Iterator<Item = &Socket> {
    let listening: HashSet<u16> = all
        .iter()
        .filter(|s| s.state == procfs::LISTEN)
        .map(|s| s.local_port)
        .collect();
    all.iter().filter(move |s| {
        matches!(s.state, procfs::ESTABLISHED | procfs::SYN_SENT)
            && s.inode != 0
            && !listening.contains(&s.local_port)
    })
}

pub(super) fn owners(wanted: &HashSet<u64>) -> HashMap<u64, u32> {
    let mut found = HashMap::new();
    for pid in pids() {
        let Ok(dir) = fs::read_dir(format!("/proc/{pid}/fd")) else {
            continue;
        };
        for entry in dir.flatten() {
            let Ok(link) = fs::read_link(entry.path()) else {
                continue;
            };
            let inode = link
                .to_str()
                .and_then(|l| l.strip_prefix("socket:["))
                .and_then(|l| l.strip_suffix(']'))
                .and_then(|l| l.parse().ok());
            if let Some(inode) = inode.filter(|i| wanted.contains(i)) {
                found.insert(inode, pid);
            }
        }
        if found.len() == wanted.len() {
            break;
        }
    }
    found
}

pub(super) fn start(sink: EventSink) -> Result<(), PlatformError> {
    // Connections that predate the daemon are not reported.
    let mut seen: HashSet<u64> = sockets().iter().map(|s| s.inode).collect();
    thread::Builder::new()
        .name("aegis-network".into())
        .spawn(move || {
            let own = std::process::id();
            loop {
                thread::sleep(INTERVAL);
                let all = sockets();
                let fresh: Vec<Socket> = outbound(&all)
                    .filter(|s| !seen.contains(&s.inode))
                    .copied()
                    .collect();
                seen = all.iter().map(|s| s.inode).collect();
                if fresh.is_empty() {
                    continue;
                }
                let owner = owners(&fresh.iter().map(|s| s.inode).collect());
                for s in fresh {
                    let Some(info) = owner
                        .get(&s.inode)
                        .filter(|&&p| p != own)
                        .and_then(|&p| process_info(p))
                    else {
                        continue;
                    };
                    let event = SecurityEvent {
                        process: info.key,
                        ppid: info.ppid,
                        timestamp_ms: now_ms(),
                        binary: info.binary,
                        identity: info.identity,
                        parent_binary: info.parent_binary,
                        kind: EventKind::NetConnect {
                            addr: s.remote,
                            port: s.remote_port,
                        },
                    };
                    if !sink.send(event) {
                        return;
                    }
                }
            }
        })
        .map_err(|e| PlatformError::Failed(e.to_string()))?;
    Ok(())
}
