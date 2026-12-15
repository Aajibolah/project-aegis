use std::{
    fs::{self, File},
    os::{
        fd::{AsRawFd, BorrowedFd},
        unix::fs::FileExt,
    },
    path::PathBuf,
    thread,
};

use aegis_core::{entropy, EventKind, SecurityEvent};
use nix::sys::fanotify::{EventFFlags, Fanotify, InitFlags, MarkFlags, MaskFlags};

use super::{now_ms, process_info};
use crate::{EventSink, PlatformError};

/// Needs CAP_SYS_ADMIN. Whole mounts are marked and filtered to `watch`.
pub(super) fn start(watch: Vec<PathBuf>, sink: EventSink) -> Result<(), PlatformError> {
    let fail = |what: &str, e: nix::errno::Errno| {
        PlatformError::Failed(format!("{what}: {e} (is the daemon running as root?)"))
    };
    let fan = Fanotify::init(
        InitFlags::FAN_CLASS_NOTIF | InitFlags::FAN_CLOEXEC,
        EventFFlags::O_RDONLY | EventFFlags::O_LARGEFILE | EventFFlags::O_CLOEXEC,
    )
    .map_err(|e| fail("fanotify_init", e))?;
    for path in &watch {
        fan.mark(
            MarkFlags::FAN_MARK_ADD | MarkFlags::FAN_MARK_MOUNT,
            MaskFlags::FAN_CLOSE_WRITE,
            None,
            Some(path.as_path()),
        )
        .map_err(|e| fail("fanotify_mark", e))?;
    }
    thread::Builder::new()
        .name("aegis-fanotify".into())
        .spawn(move || {
            let own = std::process::id();
            let mut sample = vec![0u8; entropy::SAMPLE_CHUNK * entropy::SAMPLE_COUNT];
            loop {
                let events = match fan.read_events() {
                    Ok(events) => events,
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(e) => {
                        tracing::error!("file sensor stopped: {e}");
                        return;
                    }
                };
                for ev in events {
                    let pid = ev.pid();
                    let Some(fd) = ev.fd() else { continue };
                    if pid <= 0 || pid as u32 == own {
                        continue;
                    }
                    let Some(event) = describe(pid as u32, fd, &watch, &mut sample) else {
                        continue;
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

fn describe(
    pid: u32,
    fd: BorrowedFd<'_>,
    watch: &[PathBuf],
    sample: &mut [u8],
) -> Option<SecurityEvent> {
    let path = fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).ok()?;
    if !watch.iter().any(|w| path.starts_with(w)) {
        return None;
    }
    // A process that has already exited cannot be contained, so skip it.
    let info = process_info(pid)?;
    let file = File::from(fd.try_clone_to_owned().ok()?);
    let meta = file.metadata().ok()?;
    if !meta.is_file() {
        return None;
    }
    // Several samples across the file, not only its first bytes, so that
    // intermittent encryption behind a readable header is still seen.
    let mut taken = Vec::new();
    for (chunk, offset) in sample
        .chunks_mut(entropy::SAMPLE_CHUNK)
        .zip(entropy::sample_offsets(meta.len()))
    {
        let n = file.read_at(chunk, offset).ok()?;
        taken.push(&chunk[..n]);
    }
    let content = entropy::assess(&path, &taken);
    Some(SecurityEvent {
        process: info.key,
        ppid: info.ppid,
        timestamp_ms: now_ms(),
        binary: info.binary,
        identity: info.identity,
        parent_binary: info.parent_binary,
        kind: EventKind::FileWrite {
            path,
            entropy: content.entropy,
            bytes: meta.len(),
            magic_mismatch: content.magic_mismatch,
        },
    })
}
