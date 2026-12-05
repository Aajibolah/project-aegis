//! Per-process sliding windows turned into normalized feature vectors.
//!
//! File and network behaviour get separate models, so an event of one kind
//! never contributes empty values to the other.

use std::{collections::VecDeque, net::IpAddr, path::Path};

use serde::{Deserialize, Serialize};

use crate::types::{EventKind, SecurityEvent};

pub const DIMS: usize = 4;
const MAX_ENTRIES: usize = 512;
/// Entropy (bits per byte) above which content looks encrypted or compressed.
const HIGH_ENTROPY: f32 = 7.2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Model {
    Filesystem,
    Network,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct FeatureVector {
    pub model: Model,
    /// Each value is in [0, 1] and larger means more attack-like.
    ///
    /// Filesystem: mean entropy, operation rate, high-entropy write share,
    /// destructive share (renames to odd extensions and deletes).
    ///
    /// Network: connection rate, repeat-destination share, timing regularity,
    /// uncommon-port share.
    pub values: [f64; DIMS],
    /// Whether the activity shows a concrete risk indicator. Novel activity
    /// without one is observed but never contained.
    pub risky: bool,
}

#[derive(Debug, Clone)]
struct FsEntry {
    at: u64,
    entropy: Option<f32>,
    /// A delete, or a write or rename that leaves an odd extension.
    destructive: bool,
    /// Only the odd-extension kind. Deleting alone is everyday work.
    mutated: bool,
}

#[derive(Debug, Clone)]
struct NetEntry {
    at: u64,
    addr: IpAddr,
    port: u16,
}

#[derive(Debug, Clone, Default)]
pub struct ProcessWindow {
    fs: VecDeque<FsEntry>,
    net: VecDeque<NetEntry>,
}

const COMMON_EXTENSIONS: &[&str] = &[
    "txt", "md", "log", "json", "toml", "yaml", "yml", "xml", "html", "css", "js", "ts", "tsx",
    "rs", "c", "h", "cpp", "py", "go", "java", "o", "d", "rlib", "rmeta", "so", "a", "bin", "lock",
    "tmp", "swp", "bak", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "csv", "png",
    "jpg", "jpeg", "gif", "svg", "webp", "mp3", "mp4", "zip", "gz", "xz", "zst", "bz2", "tar",
    "7z", "deb", "rpm", "db", "sqlite", "conf", "ini", "sh", "map", "woff2", "wasm", "pyc",
    "class", "jar", "pack", "idx",
];

fn odd_extension(path: &Path) -> bool {
    // "report.docx.locked": a known document extension followed by an unknown one.
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    // Numeric suffixes are versions or rotations, such as "lib.so.6".
    if ext.bytes().all(|b| b.is_ascii_digit())
        || COMMON_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str())
    {
        return false;
    }
    path.file_stem()
        .map(Path::new)
        .and_then(|s| s.extension())
        .and_then(|e| e.to_str())
        .is_some_and(|inner| COMMON_EXTENSIONS.contains(&inner.to_ascii_lowercase().as_str()))
}

fn extension_in(path: &Path, list: &[&str]) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| list.contains(&e.to_ascii_lowercase().as_str()))
}

/// A rename that makes a user document unrecognisable, such as "a.docx" to
/// "a.locked", or that appends an unknown extension.
fn odd_rename(from: &Path, to: &Path) -> bool {
    const DOCUMENTS: &[&str] = &[
        "txt", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "csv", "png", "jpg",
        "jpeg", "gif", "svg", "mp3", "mp4",
    ];
    // Names that programs routinely give to saved copies and partial files.
    const WORKING: &[&str] = &[
        "orig",
        "old",
        "new",
        "part",
        "partial",
        "crdownload",
        "temp",
    ];
    let unknown = to
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| !e.bytes().all(|b| b.is_ascii_digit()))
        && !extension_in(to, COMMON_EXTENSIONS)
        && !extension_in(to, WORKING);
    odd_extension(to) && !extension_in(to, WORKING) || unknown && extension_in(from, DOCUMENTS)
}

fn common_port(port: u16) -> bool {
    matches!(
        port,
        22 | 25
            | 53
            | 80
            | 110
            | 123
            | 143
            | 443
            | 465
            | 587
            | 853
            | 993
            | 995
            | 3306
            | 5432
            | 6379
            | 8080
            | 8443
    )
}

/// 1.0 for perfectly even intervals, 0.0 for irregular or too few samples.
fn regularity(times: &[u64]) -> f64 {
    if times.len() < 4 {
        return 0.0;
    }
    let gaps: Vec<f64> = times
        .windows(2)
        .map(|w| w[1].saturating_sub(w[0]) as f64)
        .collect();
    let mean = gaps.iter().sum::<f64>() / gaps.len() as f64;
    // Bursts closer than 50 ms are parallel connections, not a beacon.
    if mean < 50.0 {
        return 0.0;
    }
    let var = gaps.iter().map(|g| (g - mean).powi(2)).sum::<f64>() / gaps.len() as f64;
    (1.0 - var.sqrt() / mean).clamp(0.0, 1.0)
}

/// Log scale so that 1/s and 100/s are both distinguishable.
fn rate_scale(count: usize, window_ms: u64) -> f64 {
    let per_sec = count as f64 / (window_ms as f64 / 1000.0);
    ((1.0 + per_sec).ln() / 101f64.ln()).clamp(0.0, 1.0)
}

impl ProcessWindow {
    pub fn observe(&mut self, event: &SecurityEvent, window_ms: u64) -> FeatureVector {
        let now = event.timestamp_ms;
        let cutoff = now.saturating_sub(window_ms);
        match &event.kind {
            EventKind::FileWrite { path, entropy, .. } => {
                let odd = odd_extension(path);
                self.push_fs(FsEntry {
                    at: now,
                    entropy: Some(*entropy),
                    destructive: odd,
                    mutated: odd,
                });
            }
            EventKind::FileRename { from, to } => {
                let odd = odd_rename(from, to);
                self.push_fs(FsEntry {
                    at: now,
                    entropy: None,
                    destructive: odd,
                    mutated: odd,
                });
            }
            EventKind::FileDelete { .. } => self.push_fs(FsEntry {
                at: now,
                entropy: None,
                destructive: true,
                mutated: false,
            }),
            EventKind::NetConnect { addr, port } => {
                if self.net.len() == MAX_ENTRIES {
                    self.net.pop_front();
                }
                self.net.push_back(NetEntry {
                    at: now,
                    addr: *addr,
                    port: *port,
                });
            }
        }
        self.fs.retain(|e| e.at >= cutoff);
        // Beacons are slow, so network history is kept six times longer.
        let net_window = window_ms.saturating_mul(6);
        self.net.retain(|e| e.at >= now.saturating_sub(net_window));

        match event.kind {
            EventKind::NetConnect { addr, port } => self.network_vector(addr, port, net_window),
            _ => self.filesystem_vector(window_ms),
        }
    }

    fn push_fs(&mut self, entry: FsEntry) {
        if self.fs.len() == MAX_ENTRIES {
            self.fs.pop_front();
        }
        self.fs.push_back(entry);
    }

    fn filesystem_vector(&self, window_ms: u64) -> FeatureVector {
        let n = self.fs.len().max(1) as f64;
        let writes: Vec<f32> = self.fs.iter().filter_map(|e| e.entropy).collect();
        let w = writes.len().max(1) as f64;
        let mean = writes.iter().map(|&e| e as f64).sum::<f64>() / w;
        let high = writes.iter().filter(|&&e| e >= HIGH_ENTROPY).count();
        let destructive = self.fs.iter().filter(|e| e.destructive).count();
        let values = [
            (mean / 8.0).clamp(0.0, 1.0),
            rate_scale(self.fs.len(), window_ms),
            high as f64 / w,
            destructive as f64 / n,
        ];
        // Several encrypted-looking writes, or repeated extension changes.
        // Deletes raise the score but are never a risk indicator by themselves,
        // so cleaning a build directory cannot get a process contained.
        let mutated = self.fs.iter().filter(|e| e.mutated).count();
        let risky = (high >= 3 && values[2] >= 0.5) || (mutated >= 3 && mutated as f64 / n >= 0.3);
        FeatureVector {
            model: Model::Filesystem,
            values,
            risky,
        }
    }

    fn network_vector(&self, addr: IpAddr, port: u16, window_ms: u64) -> FeatureVector {
        let n = self.net.len().max(1) as f64;
        let same: Vec<u64> = self
            .net
            .iter()
            .filter(|e| e.addr == addr && e.port == port)
            .map(|e| e.at)
            .collect();
        let odd = self.net.iter().filter(|e| !common_port(e.port)).count();
        let values = [
            rate_scale(self.net.len(), window_ms),
            if self.net.len() > 1 {
                same.len() as f64 / n
            } else {
                0.0
            },
            regularity(&same),
            odd as f64 / n,
        ];
        let external = !addr.is_loopback();
        let beacon = same.len() >= 4 && values[2] >= 0.8 && !common_port(port);
        let flood = self.net.len() >= 60 && values[3] >= 0.5;
        FeatureVector {
            model: Model::Network,
            values,
            risky: external && (beacon || flood),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::ProcessKey;

    fn event(at: u64, kind: EventKind) -> SecurityEvent {
        SecurityEvent {
            process: ProcessKey {
                pid: 1,
                start_time: 1,
            },
            ppid: 0,
            timestamp_ms: at,
            binary: "x".into(),
            kind,
        }
    }

    #[test]
    fn extension_mutation() {
        assert!(odd_extension(Path::new("a/report.docx.locked")));
        assert!(!odd_extension(Path::new("a/archive.tar.gz")));
        assert!(!odd_extension(Path::new("a/main.rs")));
        assert!(!odd_extension(Path::new("a/lib.so.6")));
    }

    #[test]
    fn renames_that_disguise_documents() {
        let odd = |a: &str, b: &str| odd_rename(Path::new(a), Path::new(b));
        assert!(odd("a.docx", "a.docx.locked"));
        assert!(odd("a.pdf", "x81f.crypt"));
        assert!(!odd("a.txt.tmp", "a.txt"));
        assert!(!odd("a.txt", "a.txt.orig"));
        assert!(!odd("a.zip.part", "a.zip"));
        assert!(!odd("app.log", "app.log.1"));
        assert!(!odd("main.rs", "lib.rs"));
    }

    #[test]
    fn bulk_deletes_alone_are_not_risky() {
        let mut w = ProcessWindow::default();
        for i in 0..50 {
            let path = format!("target/f{i}.o").into();
            let v = w.observe(&event(i * 10, EventKind::FileDelete { path }), 10_000);
            assert!(!v.risky);
        }
    }

    #[test]
    fn rename_sweep_is_risky() {
        let mut w = ProcessWindow::default();
        let mut risky = false;
        for i in 0..3 {
            let kind = EventKind::FileRename {
                from: format!("f{i}.docx").into(),
                to: format!("f{i}.docx.locked").into(),
            };
            risky = w.observe(&event(i * 10, kind), 10_000).risky;
        }
        assert!(risky);
    }

    #[test]
    fn single_compressed_write_is_not_risky() {
        let mut w = ProcessWindow::default();
        let v = w.observe(
            &event(
                1000,
                EventKind::FileWrite {
                    path: "a.zip".into(),
                    entropy: 7.9,
                    bytes: 10,
                },
            ),
            10_000,
        );
        assert!(!v.risky);
    }

    #[test]
    fn encryption_sweep_is_risky() {
        let mut w = ProcessWindow::default();
        let mut last = None;
        for i in 0..5 {
            let path = format!("f{i}.docx.locked").into();
            last = Some(w.observe(
                &event(
                    1000 + i * 20,
                    EventKind::FileWrite {
                        path,
                        entropy: 7.95,
                        bytes: 10,
                    },
                ),
                10_000,
            ));
        }
        assert!(last.unwrap().risky);
    }

    #[test]
    fn regular_beacon_is_risky_but_web_traffic_is_not() {
        let addr: IpAddr = "203.0.113.9".parse().unwrap();
        for (port, expected) in [(4444, true), (443, false)] {
            let mut w = ProcessWindow::default();
            let mut risky = false;
            for i in 0..6 {
                risky = w
                    .observe(
                        &event(1000 + i * 5000, EventKind::NetConnect { addr, port }),
                        10_000,
                    )
                    .risky;
            }
            assert_eq!(risky, expected, "port {port}");
        }
    }

    #[test]
    fn old_entries_expire() {
        let mut w = ProcessWindow::default();
        w.observe(&event(0, EventKind::FileDelete { path: "a".into() }), 1000);
        w.observe(
            &event(5000, EventKind::FileDelete { path: "b".into() }),
            1000,
        );
        assert_eq!(w.fs.len(), 1);
    }
}
