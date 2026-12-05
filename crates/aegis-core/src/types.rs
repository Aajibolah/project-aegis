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

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreatTier {
    Clean,
    ShadowQuarantine,
    TransportWrap,
    Lockdown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum EventKind {
    /// A file was written and closed. `entropy` is in bits per byte (0 to 8).
    FileWrite {
        path: PathBuf,
        entropy: f32,
        bytes: u64,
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
}

impl EventKind {
    pub fn name(&self) -> &'static str {
        match self {
            EventKind::FileWrite { .. } => "file_write",
            EventKind::FileRename { .. } => "file_rename",
            EventKind::FileDelete { .. } => "file_delete",
            EventKind::NetConnect { .. } => "net_connect",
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
    pub kind: EventKind,
}
