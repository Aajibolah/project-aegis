//! Per-process sliding windows turned into normalized feature vectors.
//!
//! File and network behaviour get separate models, so an event of one kind
//! never contributes empty values to the other.

use std::{
    collections::{HashMap, VecDeque},
    net::IpAddr,
    path::Path,
};

use serde::{Deserialize, Serialize};

use crate::{
    rules::Rules,
    types::{EventKind, SecurityEvent},
};

pub const DIMS: usize = 4;
const MAX_ENTRIES: usize = 512;
/// Destination groups remembered per process for beacon detection.
const MAX_DESTINATIONS: usize = 96;
/// Connection times remembered per destination group.
const MAX_HITS: usize = 32;
/// Connection times remembered per process over the beacon history.
const MAX_HISTORY: usize = 1024;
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
    /// Network: connection rate, repeat-destination share, timing regularity
    /// (over the longer beacon history, tolerant of jitter), uncommon-port share.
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

/// One way of grouping connections. A beacon may keep its address and port,
/// rotate ports on one host, or rotate hosts inside one provider's network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Destination {
    Exact(IpAddr, u16),
    Host(IpAddr),
    /// The /24 (IPv4) or /48 (IPv6) network and the port.
    Network(u128, u16),
}

impl Destination {
    fn all(addr: IpAddr, port: u16) -> [Destination; 3] {
        let network = match addr {
            IpAddr::V4(v4) => u128::from(u32::from(v4) & 0xFFFF_FF00),
            IpAddr::V6(v6) => u128::from(v6) & !((1u128 << 80) - 1),
        };
        [
            Destination::Exact(addr, port),
            Destination::Host(addr),
            Destination::Network(network, port),
        ]
    }
}

#[derive(Debug, Clone, Default)]
struct BeaconHistory {
    hits: HashMap<Destination, VecDeque<u64>>,
    /// Every connection time in the history, for the destination's share.
    all: VecDeque<u64>,
}

impl BeaconHistory {
    fn record(&mut self, at: u64, addr: IpAddr, port: u16, horizon: u64) {
        let cutoff = at.saturating_sub(horizon);
        while self.all.front().is_some_and(|&t| t < cutoff) || self.all.len() >= MAX_HISTORY {
            self.all.pop_front();
        }
        self.all.push_back(at);
        for dest in Destination::all(addr, port) {
            if !self.hits.contains_key(&dest) && self.hits.len() >= MAX_DESTINATIONS {
                self.forget_stalest(cutoff);
            }
            let times = self.hits.entry(dest).or_default();
            while times.front().is_some_and(|&t| t < cutoff) || times.len() >= MAX_HITS {
                times.pop_front();
            }
            times.push_back(at);
        }
    }

    fn forget_stalest(&mut self, cutoff: u64) {
        self.hits
            .retain(|_, t| t.back().is_some_and(|&last| last >= cutoff));
        if self.hits.len() >= MAX_DESTINATIONS {
            if let Some(stalest) = self
                .hits
                .iter()
                .min_by_key(|(_, t)| t.back().copied().unwrap_or(0))
                .map(|(d, _)| *d)
            {
                self.hits.remove(&stalest);
            }
        }
    }

    /// The most beacon-like grouping that the latest connection belongs to.
    fn strongest(&self, addr: IpAddr, port: u16) -> BeaconSignal {
        let total = self.all.len().max(1);
        Destination::all(addr, port)
            .iter()
            .filter_map(|d| self.hits.get(d))
            .map(|times| {
                let times: Vec<u64> = times.iter().copied().collect();
                BeaconSignal {
                    hits: times.len(),
                    regularity: regularity(&times),
                    share: times.len() as f64 / total as f64,
                }
            })
            .max_by(|a, b| a.strength().total_cmp(&b.strength()))
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq)]
struct BeaconSignal {
    hits: usize,
    regularity: f64,
    /// Fraction of the process's connections that went to this group.
    share: f64,
}

impl BeaconSignal {
    fn strength(&self) -> f64 {
        if self.hits < 4 {
            0.0
        } else {
            self.regularity
        }
    }

    /// The port is only a weight: an uncommon port needs less evidence, a
    /// common one needs more hits and a process that talks mostly to that
    /// one place, which a browser or a package manager does not.
    fn is_beacon(&self, common: bool) -> bool {
        if common {
            self.hits >= 8 && self.regularity >= 0.85 && self.share >= 0.5
        } else {
            self.hits >= 4 && self.regularity >= 0.75
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ProcessWindow {
    fs: VecDeque<FsEntry>,
    net: VecDeque<NetEntry>,
    beacons: BeaconHistory,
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

/// Share of gaps between connections that fall within 30 percent of the
/// median gap: 1.0 for a steady beacon, about 0.75 for one with 40 percent
/// jitter, and about 0.2 for connections at random times.
fn regularity(times: &[u64]) -> f64 {
    if times.len() < 4 {
        return 0.0;
    }
    let mut gaps: Vec<f64> = times
        .windows(2)
        .map(|w| w[1].saturating_sub(w[0]) as f64)
        .collect();
    gaps.sort_by(f64::total_cmp);
    let median = gaps[gaps.len() / 2];
    // Bursts closer than 50 ms are parallel connections, not a beacon.
    if median < 50.0 {
        return 0.0;
    }
    let steady = gaps
        .iter()
        .filter(|&&g| (g - median).abs() <= 0.3 * median)
        .count();
    steady as f64 / gaps.len() as f64
}

/// Log scale so that 1/s and 100/s are both distinguishable.
fn rate_scale(count: usize, window_ms: u64) -> f64 {
    let per_sec = count as f64 / (window_ms as f64 / 1000.0);
    ((1.0 + per_sec).ln() / 101f64.ln()).clamp(0.0, 1.0)
}

impl ProcessWindow {
    pub fn observe(&mut self, event: &SecurityEvent, rules: &Rules) -> FeatureVector {
        let window_ms = rules.window_ms;
        let now = event.timestamp_ms;
        let cutoff = now.saturating_sub(window_ms);
        match &event.kind {
            EventKind::FileWrite {
                path,
                entropy,
                magic_mismatch,
                ..
            } => {
                // Content that no longer matches its own file type counts like
                // a disguising rename: encryption in place keeps the name.
                let odd = odd_extension(path) || *magic_mismatch;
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
            // A command line says what a program was asked to do. It is judged
            // by `signals`, and carries nothing the learned model uses.
            EventKind::Exec { .. } => {}
            EventKind::NetConnect { addr, port } => {
                if self.net.len() == MAX_ENTRIES {
                    self.net.pop_front();
                }
                self.net.push_back(NetEntry {
                    at: now,
                    addr: *addr,
                    port: *port,
                });
                self.beacons
                    .record(now, *addr, *port, rules.beacon_history_ms);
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
        let same = self
            .net
            .iter()
            .filter(|e| e.addr == addr && e.port == port)
            .count();
        let odd = self.net.iter().filter(|e| !common_port(e.port)).count();
        let mut values = [
            rate_scale(self.net.len(), window_ms),
            if self.net.len() > 1 {
                same as f64 / n
            } else {
                0.0
            },
            0.0,
            odd as f64 / n,
        ];
        let signal = self.beacons.strongest(addr, port);
        values[2] = signal.strength();
        let external = !addr.is_loopback() && !addr.is_unspecified();
        let beacon = signal.is_beacon(common_port(port));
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
    use crate::types::{ProcessIdentity, ProcessKey};

    fn event(at: u64, kind: EventKind) -> SecurityEvent {
        SecurityEvent {
            process: ProcessKey {
                pid: 1,
                start_time: 1,
            },
            ppid: 0,
            timestamp_ms: at,
            binary: "x".into(),
            identity: ProcessIdentity::default(),
            parent_binary: None,
            kind,
        }
    }

    fn rules(window_ms: u64) -> Rules {
        Rules {
            window_ms,
            beacon_history_ms: Rules::default().beacon_history_ms.max(window_ms),
            ..Rules::default()
        }
    }

    fn write(path: &str, entropy: f32, magic_mismatch: bool) -> EventKind {
        EventKind::FileWrite {
            path: path.into(),
            entropy,
            bytes: 10,
            magic_mismatch,
        }
    }

    fn connect(addr: &str, port: u16) -> EventKind {
        EventKind::NetConnect {
            addr: addr.parse().unwrap(),
            port,
        }
    }

    /// Feeds connections at the given times and returns whether the last was risky.
    fn beacon(times: &[u64], dest: impl Fn(usize) -> EventKind) -> bool {
        let mut w = ProcessWindow::default();
        let r = rules(10_000);
        let mut risky = false;
        for (i, &t) in times.iter().enumerate() {
            risky = w.observe(&event(t, dest(i)), &r).risky;
        }
        risky
    }

    /// Times `period_ms` apart with deterministic jitter of up to `jitter` (0 to 1).
    fn jittered(count: usize, period_ms: u64, jitter: f64) -> Vec<u64> {
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut at = 1_000_000;
        (0..count)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let unit = (x % 10_000) as f64 / 10_000.0 * 2.0 - 1.0;
                at += (period_ms as f64 * (1.0 + unit * jitter)) as u64;
                at
            })
            .collect()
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
            let v = w.observe(
                &event(i * 10, EventKind::FileDelete { path }),
                &rules(10_000),
            );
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
            risky = w.observe(&event(i * 10, kind), &rules(10_000)).risky;
        }
        assert!(risky);
    }

    #[test]
    fn single_compressed_write_is_not_risky() {
        let mut w = ProcessWindow::default();
        let v = w.observe(&event(1000, write("a.zip", 7.9, false)), &rules(10_000));
        assert!(!v.risky);
    }

    #[test]
    fn encryption_sweep_is_risky() {
        let mut w = ProcessWindow::default();
        let mut last = None;
        for i in 0..5 {
            let path = format!("f{i}.docx.locked");
            last = Some(w.observe(
                &event(1000 + i * 20, write(&path, 7.95, false)),
                &rules(10_000),
            ));
        }
        assert!(last.unwrap().risky);
    }

    #[test]
    fn encryption_in_place_that_keeps_names_is_risky() {
        // Moderate entropy (intermittent encryption) and unchanged names, but
        // the documents no longer start with their format's signature.
        let mut w = ProcessWindow::default();
        let mut risky = false;
        for i in 0..4 {
            let path = format!("f{i}.pdf");
            risky = w
                .observe(
                    &event(1000 + i * 20, write(&path, 6.1, true)),
                    &rules(10_000),
                )
                .risky;
        }
        assert!(risky);
    }

    #[test]
    fn regular_beacon_on_an_odd_port_is_risky_quickly() {
        let times: Vec<u64> = (0..5).map(|i| 1000 + i * 5000).collect();
        assert!(beacon(&times, |_| connect("203.0.113.9", 4444)));
    }

    #[test]
    fn beacons_on_https_are_judged_too() {
        // Version 0.1.0 could never flag port 443.
        let times: Vec<u64> = (0..10).map(|i| 1000 + i * 5000).collect();
        assert!(beacon(&times, |_| connect("203.0.113.9", 443)));
        // A few even connections to a web host are not enough on a common port.
        assert!(!beacon(&times[..6], |_| connect("203.0.113.9", 443)));
    }

    #[test]
    fn slow_jittered_beacons_are_found() {
        // Every 30 s with 25 percent jitter, over HTTPS: outside the old
        // 60 second window and above its jitter tolerance.
        let times = jittered(12, 30_000, 0.25);
        assert!(beacon(&times, |_| connect("203.0.113.9", 443)));
    }

    #[test]
    fn rotating_hosts_and_ports_are_grouped() {
        let times: Vec<u64> = (0..10).map(|i| 1000 + i * 20_000).collect();
        // A new address in the same /24 each time.
        assert!(beacon(&times, |i| connect(
            &format!("203.0.113.{}", 10 + i),
            443
        )));
        // The same host on a new high port each time.
        assert!(beacon(&times, |i| connect(
            "203.0.113.9",
            40_000 + i as u16
        )));
    }

    #[test]
    fn browsing_is_not_a_beacon() {
        // Many sites at random times, like a browser.
        let times = jittered(200, 700, 0.95);
        assert!(!beacon(&times, |i| {
            let host = (i * 37) % 200;
            connect(&format!("198.51.{}.{}", host % 7, host), 443)
        }));
        // One busy API host at random times.
        assert!(!beacon(&times, |_| connect("198.51.100.7", 443)));
    }

    #[test]
    fn loopback_is_never_a_beacon() {
        let times: Vec<u64> = (0..12).map(|i| 1000 + i * 5000).collect();
        assert!(!beacon(&times, |_| connect("127.0.0.1", 4444)));
    }

    #[test]
    fn beacon_history_is_bounded() {
        let mut w = ProcessWindow::default();
        let r = rules(10_000);
        for i in 0..5000u64 {
            let addr = format!("10.{}.{}.{}", i % 250, (i / 250) % 250, i % 7);
            w.observe(&event(i * 10, connect(&addr, 1000 + (i % 3000) as u16)), &r);
        }
        assert!(w.beacons.hits.len() <= MAX_DESTINATIONS);
        assert!(w.beacons.all.len() <= MAX_HISTORY);
        assert!(w.beacons.hits.values().all(|t| t.len() <= MAX_HITS));
    }

    #[test]
    fn old_entries_expire() {
        let mut w = ProcessWindow::default();
        w.observe(
            &event(0, EventKind::FileDelete { path: "a".into() }),
            &rules(1000),
        );
        w.observe(
            &event(5000, EventKind::FileDelete { path: "b".into() }),
            &rules(1000),
        );
        assert_eq!(w.fs.len(), 1);
    }
}
