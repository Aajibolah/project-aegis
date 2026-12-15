//! Synthetic telemetry for demos and tests. It never touches files, sockets or
//! processes.

use std::{
    net::IpAddr,
    sync::atomic::{AtomicU32, Ordering},
};

use aegis_core::{EventKind, ProcessIdentity, ProcessKey, SecurityEvent, ThreatTier};
use rand::Rng;

use crate::{PlatformError, Responder};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scenario {
    Ransomware,
    /// Disguises documents by renaming them, without writing anything.
    Renamer,
    Beacon,
    Spike,
    /// Encrypts parts of documents in place and keeps their names.
    Intermittent,
    /// Calls home over HTTPS every two seconds with 25 percent jitter.
    HttpsBeacon,
    /// Ransomware started from a copy named like a system service.
    Masquerade,
    /// A browser starts a shell, which then reaches out to the network.
    Lineage,
    /// A program rewrites a decoy file.
    Decoy,
    /// A program deletes the backups.
    BackupWipe,
    /// A program installs a cron job and an SSH key.
    Persistence,
    /// A program with an egress list connects somewhere it may not.
    Egress,
    /// A program is started to delete snapshots and add an account.
    Command,
}

impl Scenario {
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "ransomware" => Some(Self::Ransomware),
            "renamer" => Some(Self::Renamer),
            "beacon" => Some(Self::Beacon),
            "spike" => Some(Self::Spike),
            "intermittent" => Some(Self::Intermittent),
            "https-beacon" => Some(Self::HttpsBeacon),
            "masquerade" => Some(Self::Masquerade),
            "lineage" => Some(Self::Lineage),
            "decoy" => Some(Self::Decoy),
            "backup-wipe" => Some(Self::BackupWipe),
            "persistence" => Some(Self::Persistence),
            "egress" => Some(Self::Egress),
            "command" => Some(Self::Command),
            _ => None,
        }
    }
}

/// A program the simulated daemon has an egress list for (10.0.0.0/8, port 443).
pub const SIMULATED_EGRESS_PROGRAM: &str = "/usr/bin/backup";

/// Decoy files the simulated daemon pretends to have planted.
pub const SIMULATED_DECOYS: &[&str] = &[
    "/home/demo/documents/tax-return-2025.pdf",
    "/home/demo/documents/passwords.xlsx",
];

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
        identity: ProcessIdentity {
            uid: Some(1000),
            euid: Some(1000),
            session: Some(2),
            cgroup: Some("/user.slice/user-1000.slice/session-2.scope".into()),
            container: None,
        },
        parent_binary: None,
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
                magic_mismatch: false,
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
                        magic_mismatch: true,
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
        Scenario::Intermittent => (0..40)
            .map(|i| {
                event(
                    p,
                    start + i * 60,
                    "/tmp/.cache/indexer",
                    EventKind::FileWrite {
                        path: format!("/home/demo/documents/report{i}.pdf").into(),
                        entropy: 7.6,
                        bytes: 900_000,
                        magic_mismatch: i % 3 != 0,
                    },
                )
            })
            .collect(),
        Scenario::Egress => (0..3)
            .map(|i| {
                event(
                    p,
                    start + i * 300,
                    SIMULATED_EGRESS_PROGRAM,
                    EventKind::NetConnect {
                        addr: "198.51.100.200".parse().expect("literal"),
                        port: 4444,
                    },
                )
            })
            .collect(),
        Scenario::HttpsBeacon => {
            // Fixed jitter pattern within plus or minus 25 percent.
            const JITTER: [i64; 8] = [-400, 250, -100, 480, -300, 50, 350, -450];
            let mut at = start;
            (0..16)
                .map(|i| {
                    at = (at as i64 + 2000 + JITTER[i % JITTER.len()]) as u64;
                    event(
                        p,
                        at,
                        "/home/demo/.local/bin/updater",
                        EventKind::NetConnect {
                            addr: "203.0.113.80".parse().expect("literal"),
                            port: 443,
                        },
                    )
                })
                .collect()
        }
        Scenario::Masquerade => (0..40)
            .map(|i| {
                event(
                    p,
                    start + i * 60,
                    "/tmp/sshd",
                    EventKind::FileWrite {
                        path: format!("/home/demo/documents/budget{i}.xlsx").into(),
                        entropy: 7.98,
                        bytes: 70_000,
                        magic_mismatch: true,
                    },
                )
            })
            .collect(),
        Scenario::Lineage => (0..8)
            .map(|i| {
                let mut e = event(
                    p,
                    start + i * 500,
                    "/usr/bin/bash",
                    EventKind::FileWrite {
                        path: format!("/home/demo/.cache/stage{i}.tmp").into(),
                        entropy: 5.0,
                        bytes: 4_000,
                        magic_mismatch: false,
                    },
                );
                e.parent_binary = Some("/usr/lib/firefox/firefox".into());
                e
            })
            .collect(),
        Scenario::Decoy => vec![event(
            p,
            start,
            "/tmp/photo_organizer",
            EventKind::FileWrite {
                path: SIMULATED_DECOYS[0].into(),
                entropy: 7.9,
                bytes: 12_000,
                magic_mismatch: true,
            },
        )],
        Scenario::BackupWipe => (0..10)
            .map(|i| {
                event(
                    p,
                    start + i * 200,
                    "/tmp/cleanup",
                    EventKind::FileDelete {
                        path: format!("/var/backups/db-{i}.sql.gz").into(),
                    },
                )
            })
            .collect(),
        Scenario::Command => ["zfs destroy tank/data@daily", "useradd -m support"]
            .iter()
            .enumerate()
            .map(|(i, cmd)| {
                event(
                    p,
                    start + i as u64 * 300,
                    "/tmp/.dropper",
                    EventKind::Exec {
                        cmdline: (*cmd).into(),
                    },
                )
            })
            .collect(),
        Scenario::Persistence => (0..6)
            .map(|i| {
                let path = if i % 2 == 0 {
                    "/etc/cron.d/updater".to_string()
                } else {
                    "/home/demo/.ssh/authorized_keys".to_string()
                };
                event(
                    p,
                    start + i * 400,
                    "/tmp/.dropper",
                    EventKind::FileWrite {
                        path: path.into(),
                        entropy: 4.5,
                        bytes: 400,
                        magic_mismatch: false,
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
                magic_mismatch: false,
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

    fn prepare(&self, process: ProcessKey) -> Result<String, PlatformError> {
        Ok(format!("simulated tracking group for pid {}", process.pid))
    }
}
