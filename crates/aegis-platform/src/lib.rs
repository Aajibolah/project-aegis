//! Operating-system sensors and containment.
//!
//! Linux is the only platform with real sensors and enforcement. Every platform
//! can run the simulator. An action that cannot be performed returns an error;
//! nothing here reports success for work it did not do.

use std::{path::PathBuf, sync::mpsc::SyncSender, sync::Arc};

use aegis_core::{ProcessKey, SecurityEvent, ThreatTier};

pub mod dirents;
pub mod guard;
pub mod procfs;
pub mod simulate;
pub mod snapshot;
pub mod vault;

#[cfg(target_os = "linux")]
pub mod linux;

#[cfg(not(target_os = "linux"))]
pub mod hostwatch;

#[derive(Debug, thiserror::Error)]
pub enum PlatformError {
    #[error("{0} is not supported on this platform")]
    Unsupported(&'static str),
    #[error("process {0} no longer exists")]
    Gone(u32),
    #[error("refusing to contain {0}")]
    Refused(String),
    #[error("{0}")]
    Failed(String),
}

/// Applies and reverses containment.
pub trait Responder: Send + Sync {
    /// Returns a description of what was actually done.
    fn contain(&self, process: ProcessKey, tier: ThreatTier) -> Result<String, PlatformError>;
    /// Reverses everything previously applied to the process.
    fn release(&self, process: ProcessKey) -> Result<(), PlatformError>;
    /// Called at a process's first anomalous score in enforce mode. Moves the
    /// process into a group of its own so that every child it starts from then
    /// on is contained with it, even one that detaches from its parent.
    fn prepare(&self, _process: ProcessKey) -> Result<String, PlatformError> {
        Err(PlatformError::Unsupported("early process tracking"))
    }
    /// Undoes `prepare` for a process that was never contained.
    fn forget(&self, _process: ProcessKey) -> Result<(), PlatformError> {
        Ok(())
    }
    /// Removes what `prepare` left behind in an earlier run, except for the
    /// given processes, which are still contained. Returns how many it removed.
    fn sweep(&self, _keep: &[ProcessKey]) -> Result<usize, PlatformError> {
        Ok(0)
    }
}

/// Handed to sensor threads. Events are dropped, and counted, when the daemon
/// falls behind, so a sensor can never stall the system.
#[derive(Clone)]
pub struct EventSink {
    sender: SyncSender<SecurityEvent>,
    dropped: Arc<std::sync::atomic::AtomicU64>,
}

impl EventSink {
    pub fn new(
        sender: SyncSender<SecurityEvent>,
        dropped: Arc<std::sync::atomic::AtomicU64>,
    ) -> Self {
        Self { sender, dropped }
    }

    /// Returns false once the receiver is gone.
    pub fn send(&self, event: SecurityEvent) -> bool {
        use std::sync::mpsc::TrySendError;
        match self.sender.try_send(event) {
            Ok(()) => true,
            Err(TrySendError::Full(_)) => {
                self.dropped
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                true
            }
            Err(TrySendError::Disconnected(_)) => false,
        }
    }
}

/// Starts the real sensors for this platform, watching the given mounts or
/// directories.
pub fn start_sensors(watch: &[PathBuf], sink: EventSink) -> Result<Vec<String>, PlatformError> {
    #[cfg(target_os = "linux")]
    {
        linux::start_sensors(watch, sink)
    }
    #[cfg(not(target_os = "linux"))]
    {
        hostwatch::start(watch, sink)
    }
}

/// Starts reading DNS questions off the wire (Linux, root). Each is sent as
/// the name and the time in unix milliseconds.
pub fn start_dns(sender: SyncSender<(String, u64)>) -> Result<String, PlatformError> {
    #[cfg(target_os = "linux")]
    {
        linux::start_dns(sender)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = sender;
        Err(PlatformError::Unsupported("DNS monitoring"))
    }
}

/// Follows the SSH server's log. Linux only; needs permission to read it.
pub fn start_ssh(sender: SyncSender<String>) -> Result<String, PlatformError> {
    #[cfg(target_os = "linux")]
    {
        linux::start_ssh(sender)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = sender;
        Err(PlatformError::Unsupported("SSH log monitoring"))
    }
}

/// One outgoing TLS connection, as recognised from its first message.
#[derive(Debug, Clone)]
pub struct TlsHello {
    pub ja4: String,
    pub destination: std::net::SocketAddr,
    /// Missing when the connection had closed before it could be looked up.
    pub program: Option<std::path::PathBuf>,
}

/// Fingerprints outgoing TLS connections. Linux only; needs root.
pub fn start_tls(sender: SyncSender<TlsHello>) -> Result<String, PlatformError> {
    #[cfg(target_os = "linux")]
    {
        linux::start_tls(sender)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = sender;
        Err(PlatformError::Unsupported("TLS fingerprinting"))
    }
}

/// The enforcing responder for this platform.
pub fn system_responder() -> Result<Arc<dyn Responder>, PlatformError> {
    #[cfg(target_os = "linux")]
    {
        Ok(Arc::new(linux::LinuxResponder::new()?))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(PlatformError::Unsupported("enforcement"))
    }
}

/// Starts the inline guard on platforms that support it.
pub fn start_guard(
    watch: &[PathBuf],
    table: guard::GuardTable,
    vault: Option<Arc<std::sync::Mutex<vault::Vault>>>,
) -> Result<(), PlatformError> {
    #[cfg(target_os = "linux")]
    {
        linux::start_guard(watch, table, vault)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (watch, table, vault);
        Err(PlatformError::Unsupported("the inline guard"))
    }
}
