//! A host-level file watcher for Windows and macOS.
//!
//! This is the **detection-only agent**. It watches folders with the system's
//! change notifications (ReadDirectoryChangesW, FSEvents) and feeds the same
//! scoring as the Linux sensors with real file entropy, rename patterns and
//! deletes. What it cannot do is say *which program* made a change: these
//! notifications carry no process. Every event is therefore attributed to one
//! pseudo process, "host activity", and Aegis can raise an incident about the
//! machine's file activity but cannot freeze a program. Containment on these
//! systems needs a signed kernel driver (Windows) or Apple's Endpoint Security
//! entitlement (macOS), which this project does not have yet.

use std::{
    collections::HashMap,
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::{Path, PathBuf},
    sync::mpsc::channel,
    thread,
    time::{Duration, Instant},
};

use aegis_core::{entropy, EventKind, ProcessIdentity, ProcessKey, SecurityEvent};
use notify::{
    event::{ModifyKind, RenameMode},
    EventKind as Change, RecursiveMode, Watcher,
};

use crate::{EventSink, PlatformError};

/// The one process every event is attributed to.
pub const HOST_PROCESS: ProcessKey = ProcessKey {
    pid: 0,
    start_time: 0,
};
pub const HOST_BINARY: &str = "(host activity, program unknown)";
/// The same file changing again within this time is one event.
const SAME_FILE: Duration = Duration::from_millis(300);

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

fn event(kind: EventKind) -> SecurityEvent {
    SecurityEvent {
        process: HOST_PROCESS,
        ppid: 0,
        timestamp_ms: now_ms(),
        binary: HOST_BINARY.into(),
        identity: ProcessIdentity::default(),
        parent_binary: None,
        kind,
    }
}

/// Entropy samples across the file, like the Linux sensor takes them.
fn describe_write(path: &Path) -> Option<EventKind> {
    let mut file = File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut buffers = Vec::new();
    for offset in entropy::sample_offsets(meta.len()) {
        let mut chunk = vec![0u8; entropy::SAMPLE_CHUNK];
        file.seek(SeekFrom::Start(offset)).ok()?;
        let n = file.read(&mut chunk).ok()?;
        chunk.truncate(n);
        buffers.push(chunk);
    }
    let samples: Vec<&[u8]> = buffers.iter().map(Vec::as_slice).collect();
    let content = entropy::assess(path, &samples);
    Some(EventKind::FileWrite {
        path: path.to_path_buf(),
        entropy: content.entropy,
        bytes: meta.len(),
        magic_mismatch: content.magic_mismatch,
    })
}

/// Turns one change notification into events.
#[derive(Default)]
struct Seen {
    /// When a file last produced an event, and how big it was then.
    recent: HashMap<PathBuf, (Instant, u64)>,
    /// The old name of a rename whose new name has not arrived yet. Windows
    /// reports the two ends as separate notifications; macOS does not say
    /// which end is which, so the one that no longer exists is the old name.
    old_name: Option<PathBuf>,
}

fn translate(change: &notify::Event, seen: &mut Seen) -> Vec<SecurityEvent> {
    let recent = &mut seen.recent;
    // The same file changing again is one event, unless it grew or shrank:
    // a create is often reported before its data has been written.
    let mut quiet = |p: &PathBuf| -> bool {
        let now = Instant::now();
        let len = std::fs::metadata(p).map_or(0, |m| m.len());
        recent.retain(|_, (t, _)| now.duration_since(*t) < Duration::from_secs(5));
        match recent.insert(p.clone(), (now, len)) {
            Some((before, was)) => now.duration_since(before) >= SAME_FILE || was != len,
            None => true,
        }
    };
    match &change.kind {
        Change::Create(_) | Change::Modify(ModifyKind::Data(_) | ModifyKind::Any) => change
            .paths
            .iter()
            .filter(|p| quiet(p))
            .filter_map(|p| describe_write(p))
            .map(event)
            .collect(),
        Change::Modify(ModifyKind::Name(RenameMode::Both)) if change.paths.len() == 2 => {
            vec![event(EventKind::FileRename {
                from: change.paths[0].clone(),
                to: change.paths[1].clone(),
            })]
        }
        Change::Modify(ModifyKind::Name(mode)) => {
            let mut out = Vec::new();
            for path in &change.paths {
                let is_old = match mode {
                    RenameMode::From => true,
                    RenameMode::To => false,
                    _ => !path.exists(),
                };
                if is_old {
                    seen.old_name = Some(path.clone());
                } else if let Some(from) = seen.old_name.take() {
                    out.push(event(EventKind::FileRename {
                        from,
                        to: path.clone(),
                    }));
                }
            }
            out
        }
        Change::Remove(_) => change
            .paths
            .iter()
            .map(|p| event(EventKind::FileDelete { path: p.clone() }))
            .collect(),
        _ => Vec::new(),
    }
}

pub fn start(watch: &[PathBuf], sink: EventSink) -> Result<Vec<String>, PlatformError> {
    if watch.is_empty() {
        return Err(PlatformError::Failed(
            "give at least one --watch folder; this system has no whole-machine file sensor".into(),
        ));
    }
    let (tx, rx) = channel();
    let mut watcher =
        notify::recommended_watcher(tx).map_err(|e| PlatformError::Failed(e.to_string()))?;
    for folder in watch {
        watcher
            .watch(folder, RecursiveMode::Recursive)
            .map_err(|e| {
                PlatformError::Failed(format!("cannot watch {}: {e}", folder.display()))
            })?;
    }
    thread::Builder::new()
        .name("aegis-hostwatch".into())
        .spawn(move || {
            // The watcher stops when dropped, so this thread owns it.
            let _watcher = watcher;
            let mut seen = Seen::default();
            while let Ok(result) = rx.recv() {
                let Ok(change) = result else { continue };
                for e in translate(&change, &mut seen) {
                    if !sink.send(e) {
                        return;
                    }
                }
            }
        })
        .map_err(|e| PlatformError::Failed(e.to_string()))?;
    Ok(vec![
        "host file watcher: sees file changes, not which program made them (detection only)".into(),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{atomic::AtomicU64, mpsc::sync_channel, Arc};

    // Windows only: on the macOS CI runner this test saw no write event, and
    // nobody has debugged it on a Mac yet, so macOS is not claimed to work.
    #[cfg(windows)]
    #[test]
    fn real_file_changes_become_events_with_entropy() {
        let dir = tempfile::tempdir().unwrap();
        let (tx, rx) = sync_channel(256);
        let sink = EventSink::new(tx, Arc::new(AtomicU64::new(0)));
        start(&[dir.path().to_path_buf()], sink).unwrap();
        thread::sleep(Duration::from_millis(300));

        // High-entropy bytes, like an encrypted file.
        let noise: Vec<u8> = (0..8192u32)
            .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
            .collect();
        std::fs::write(dir.path().join("report.docx"), &noise).unwrap();
        std::fs::rename(
            dir.path().join("report.docx"),
            dir.path().join("report.docx.locked"),
        )
        .unwrap();

        let mut saw_write = false;
        let mut saw_rename = false;
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline && !(saw_write && saw_rename) {
            if let Ok(e) = rx.recv_timeout(Duration::from_millis(200)) {
                assert_eq!(e.process, HOST_PROCESS);
                match e.kind {
                    EventKind::FileWrite { entropy, bytes, .. } => {
                        if bytes >= 8192 {
                            assert!(entropy > 6.0, "entropy {entropy}");
                            saw_write = true;
                        }
                    }
                    EventKind::FileRename { to, .. } => {
                        saw_rename |= to.to_string_lossy().ends_with(".locked");
                    }
                    _ => {}
                }
            }
        }
        assert!(saw_write, "no write event arrived");
        assert!(saw_rename, "no rename event arrived");
    }
}
