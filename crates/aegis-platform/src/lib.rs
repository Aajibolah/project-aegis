//! Operating-system sensors and containment.
//!
//! Linux is the only platform with real sensors and enforcement. Every platform
//! can run the simulator. An action that cannot be performed returns an error;
//! nothing here reports success for work it did not do.

use std::{path::PathBuf, sync::mpsc::SyncSender, sync::Arc};

use aegis_core::{ProcessKey, SecurityEvent, ThreatTier};

pub mod dirents;
pub mod procfs;
pub mod simulate;

#[cfg(target_os = "linux")]
pub mod linux;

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
        let _ = (watch, sink);
        Err(PlatformError::Unsupported("live monitoring"))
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
