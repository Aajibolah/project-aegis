//! Synthetic telemetry for demos and tests. It never touches files, sockets or
//! processes.

use std::{
    net::IpAddr,
    sync::atomic::{AtomicU32, Ordering},
};

use aegis_core::{EventKind, ProcessKey, SecurityEvent, ThreatTier};
use rand::Rng;

use crate::{PlatformError, Responder};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scenario {
    Ransomware,
    /// Disguises documents by renaming them, without writing anything.
    Renamer,
    Beacon,
    Spike,
}

impl Scenario {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "ransomware" => Some(Self::Ransomware),
            "renamer" => Some(Self::Renamer),
            "beacon" => Some(Self::Beacon),
            "spike" => Some(Self::Spike),
            _ => None,
        }
    }
}

/// Pids start high so they are visibly synthetic.
static NEXT_PID: AtomicU32 = AtomicU32::new(900_000);

fn process() -> ProcessKey {
    ProcessKey {
        pid: NEXT_PID.fetch_add(1, Ordering::Relaxed),
        start_time: 1,
    }
}

fn event(process: ProcessKey, at: u64, binary: &str, kind: EventKind) -> SecurityEvent {
    SecurityEvent {
        process,
        ppid: 1,
        timestamp_ms: at,
        binary: binary.into(),
        kind,
    }
}

fn ip(last: u8) -> IpAddr {
    IpAddr::from([198, 51, 100, last])
}

/// Everyday activity from a few long-lived processes.
pub struct Background {
    processes: [(ProcessKey, &'static str); 4],
    counter: u64,
}

impl Default for Background {
    fn default() -> Self {
        let p = |name| (process(), name);
        Self {
            processes: [
                p("/usr/bin/cargo"),
                p("/usr/bin/editor"),
                p("/usr/bin/browser"),
                p("/usr/bin/logger"),
            ],
            counter: 0,
        }
    }
}

impl Background {
    pub fn next<R: Rng>(&mut self, at: u64, rng: &mut R) -> SecurityEvent {
        self.counter += 1;
        let i = rng.gen_range(0..self.processes.len());
        let (key, binary) = self.processes[i];
        let kind = if binary.ends_with("editor") && rng.gen_bool(0.2) {
            // An atomic save.
            let name = self.counter % 500;
            EventKind::FileRename {
                from: format!("/home/demo/work/file{name}.txt.tmp").into(),
                to: format!("/home/demo/work/file{name}.txt").into(),
            }
        } else if binary.ends_with("cargo") && rng.gen_bool(0.1) {
            EventKind::FileDelete {
                path: format!("/home/demo/work/target/file{}.o", self.counter % 500).into(),
            }
        } else if binary.ends_with("browser") {
            EventKind::NetConnect {
                addr: ip(rng.gen_range(1..250)),
                port: if rng.gen_bool(0.9) { 443 } else { 80 },
            }
        } else {
            let ext = ["rs", "txt", "log", "o", "json"][rng.gen_range(0..5)];
            EventKind::FileWrite {
                path: format!("/home/demo/work/file{}.{ext}", self.counter % 500).into(),
                entropy: rng.gen_range(3.8..5.8),
                bytes: rng.gen_range(200..40_000),
            }
        };
        event(key, at, binary, kind)
    }
}

/// Events for one attack, with millisecond offsets from `start`.
pub fn scenario(kind: Scenario, start: u64) -> Vec<SecurityEvent> {
    let p = process();
    match kind {
        Scenario::Ransomware => (0..40)
            .map(|i| {
                let path = format!("/home/demo/documents/report{i}.docx.locked").into();
                event(
                    p,
                    start + i * 60,
                    "/tmp/invoice_viewer",
                    EventKind::FileWrite {
                        path,
                        entropy: 7.97,
                        bytes: 90_000,
                    },
                )
            })
            .collect(),
        Scenario::Renamer => (0..30)
            .map(|i| {
                event(
                    p,
                    start + i * 60,
                    "/tmp/file-sorter",
                    EventKind::FileRename {
                        from: format!("/home/demo/documents/report{i}.docx").into(),
                        to: format!("/home/demo/documents/report{i}.docx.locked").into(),
                    },
                )
            })
            .collect(),
        Scenario::Beacon => (0..14)
            .map(|i| {
                event(
                    p,
                    start + i * 1000,
                    "/tmp/update-helper",
                    EventKind::NetConnect {
                        addr: "203.0.113.66".parse().expect("literal"),
                        port: 4444,
                    },
                )
            })
            .collect(),
        Scenario::Spike => vec![event(
            p,
            start,
            "/usr/bin/backup-agent",
            EventKind::FileWrite {
                path: "/home/demo/backup.tar.zst".into(),
                entropy: 7.99,
                bytes: 5_000_000,
            },
        )],
    }
}

/// Records containment without doing anything to the system.
#[derive(Default)]
pub struct SimulatedResponder;

impl Responder for SimulatedResponder {
    fn contain(&self, process: ProcessKey, tier: ThreatTier) -> Result<String, PlatformError> {
        Ok(format!("simulated {tier:?} for pid {}", process.pid))
    }

    fn release(&self, _process: ProcessKey) -> Result<(), PlatformError> {
        Ok(())
    }
}
