use std::{fmt, net::IpAddr, path::PathBuf};

use serde::{Deserialize, Serialize};

/// Identifies one process instance. The start time guards against PID reuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ProcessKey {
    pub pid: u32,
    pub start_time: u64,
}

impl fmt::Display for ProcessKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}@{}", self.pid, self.start_time)
    }
}

/// What containment a score leads to. The names say what an operator gets.
///
/// Version 0.1.0 used the names `shadow_quarantine`, `transport_wrap` and
/// `lockdown`; they are still accepted when reading saved files.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatTier {
    Clean,
    /// Tier 1: an alert only (or a network block with `--tier1-block-network`).
    #[serde(alias = "shadow_quarantine")]
    Alert,
    /// Tier 2: new outbound connections from the process tree are dropped.
    #[serde(alias = "transport_wrap")]
    NetworkBlock,
    /// Tier 3: the process tree is frozen with the cgroup v2 freezer.
    #[serde(alias = "lockdown")]
    Suspend,
}

/// Who a process runs as. Read from `/proc` on Linux; empty in older
/// recordings, which is why every field is optional.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub uid: Option<u32>,
    pub euid: Option<u32>,
    /// Audit login session, when the kernel tracks one.
    pub session: Option<u32>,
    /// cgroup v2 path, such as `/user.slice/user-1000.slice/session-3.scope`.
    pub cgroup: Option<String>,
    /// Container id recognised in the cgroup path (Docker, containerd, CRI-O, Podman).
    pub container: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventKind {
    /// A file was written and closed. `entropy` is in bits per byte (0 to 8)
    /// and is the highest of several samples taken across the file.
    FileWrite {
        path: PathBuf,
        entropy: f32,
        bytes: u64,
        /// The extension names a known format but the content does not start
        /// with that format's signature, as after in-place encryption.
        #[serde(default)]
        magic_mismatch: bool,
    },
    FileRename {
        from: PathBuf,
        to: PathBuf,
    },
    FileDelete {
        path: PathBuf,
    },
    NetConnect {
        addr: IpAddr,
        port: u16,
    },
    /// A program started with a command line that matches a known risky
    /// pattern (removing snapshots, adding accounts, enabling services). Only
    /// matches are reported, and the text is trimmed by
    /// `signals::sanitize_command` so secrets in arguments are not kept.
    Exec {
        cmdline: String,
    },
}

impl EventKind {
    pub fn name(&self) -> &'static str {
        match self {
            EventKind::FileWrite { .. } => "file_write",
            EventKind::FileRename { .. } => "file_rename",
            EventKind::FileDelete { .. } => "file_delete",
            EventKind::NetConnect { .. } => "net_connect",
            EventKind::Exec { .. } => "exec",
        }
    }

    pub fn target(&self) -> String {
        match self {
            EventKind::FileWrite { path, .. } | EventKind::FileDelete { path } => {
                path.display().to_string()
            }
            EventKind::FileRename { to, .. } => to.display().to_string(),
            EventKind::NetConnect { addr, port } => {
                std::net::SocketAddr::new(*addr, *port).to_string()
            }
            EventKind::Exec { cmdline } => cmdline.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub process: ProcessKey,
    pub ppid: u32,
    /// Milliseconds since the Unix epoch.
    pub timestamp_ms: u64,
    pub binary: PathBuf,
    #[serde(default)]
    pub identity: ProcessIdentity,
    /// The program that started this one, when the sensor could read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_binary: Option<PathBuf>,
    pub kind: EventKind,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_tier_names_still_load() {
        for (old, new) in [
            ("\"shadow_quarantine\"", ThreatTier::Alert),
            ("\"transport_wrap\"", ThreatTier::NetworkBlock),
            ("\"lockdown\"", ThreatTier::Suspend),
        ] {
            assert_eq!(serde_json::from_str::<ThreatTier>(old).unwrap(), new);
        }
        assert_eq!(
            serde_json::to_string(&ThreatTier::NetworkBlock).unwrap(),
            "\"network_block\""
        );
    }

    #[test]
    fn version_one_events_still_load() {
        let line = r#"{"process":{"pid":7,"start_time":1},"ppid":1,"timestamp_ms":5,"binary":"/x","kind":{"type":"file_write","path":"/a","entropy":7.9,"bytes":3}}"#;
        let event: SecurityEvent = serde_json::from_str(line).unwrap();
        assert_eq!(event.identity, ProcessIdentity::default());
        assert!(matches!(
            event.kind,
            EventKind::FileWrite {
                magic_mismatch: false,
                ..
            }
        ));
    }
}
