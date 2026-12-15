//! Inline guard. A fanotify group that asks for permission before a file is
//! opened, so a suspicious program can be stopped, or its files saved, before
//! it touches them rather than after.
//!
//! Safety rules, because a permission group can stall the whole machine:
//! * Programs that are not in the guard table are answered at once.
//! * The daemon's own opens are always allowed, so it cannot deadlock on itself.
//! * A copy that would take long is abandoned and the open is allowed.
//! * Every event gets an answer. If the daemon dies, the kernel allows what is
//!   still waiting when the group closes.

use std::{
    fs::{self, File},
    path::PathBuf,
    sync::{
        mpsc::{sync_channel, SyncSender, TrySendError},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

use aegis_core::ProcessKey;
use nix::sys::fanotify::{
    EventFFlags, Fanotify, FanotifyEvent, FanotifyResponse, InitFlags, MarkFlags, MaskFlags,
    Response,
};

use super::{process_info, stat};
use crate::{
    guard::{GuardMode, GuardTable},
    vault::{self, Vault},
    PlatformError,
};

/// How long a copy may hold up an open before it is let through.
const COPY_LIMIT: Duration = Duration::from_secs(2);
/// Opens waiting for a copy; past this, new ones are let through uncopied.
const BACKLOG: usize = 64;

struct Job {
    event: FanotifyEvent,
    key: ProcessKey,
    path: PathBuf,
}

fn answer(fan: &Fanotify, event: &FanotifyEvent, verdict: Response) {
    if let Some(fd) = event.fd() {
        if let Err(e) = fan.write_response(FanotifyResponse::new(fd, verdict)) {
            tracing::warn!("cannot answer the kernel: {e}");
        }
    }
}

/// What to do with an open by `pid`, given the table. `None` means allow.
fn lookup(table: &GuardTable, pid: u32) -> Option<(ProcessKey, GuardMode)> {
    let (key, mode) = table.get(pid)?;
    // The pid may belong to a newer process by now.
    match stat(pid) {
        Some(s) if s.start_time == key.start_time => Some((key, mode)),
        _ => {
            table.clear(key);
            None
        }
    }
}

pub(super) fn start(
    watch: Vec<PathBuf>,
    table: GuardTable,
    vault: Option<Arc<Mutex<Vault>>>,
) -> Result<(), PlatformError> {
    let fail = |what: &str, e: nix::errno::Errno| {
        PlatformError::Failed(format!(
            "{what}: {e} (needs root and a kernel with fanotify permission events)"
        ))
    };
    let fan = Fanotify::init(
        InitFlags::FAN_CLASS_CONTENT | InitFlags::FAN_CLOEXEC,
        EventFFlags::O_RDONLY | EventFFlags::O_LARGEFILE | EventFFlags::O_CLOEXEC,
    )
    .map_err(|e| fail("fanotify_init", e))?;
    for path in &watch {
        fan.mark(
            MarkFlags::FAN_MARK_ADD | MarkFlags::FAN_MARK_MOUNT,
            MaskFlags::FAN_OPEN_PERM,
            None,
            Some(path.as_path()),
        )
        .map_err(|e| fail("fanotify_mark", e))?;
    }
    let fan = Arc::new(fan);

    let (jobs, queue) = sync_channel::<Job>(BACKLOG);
    {
        let fan = fan.clone();
        thread::Builder::new()
            .name("aegis-vault".into())
            .spawn(move || {
                for job in queue {
                    copy_then_allow(&fan, vault.as_ref(), job);
                }
            })
            .map_err(|e| PlatformError::Failed(e.to_string()))?;
    }

    thread::Builder::new()
        .name("aegis-guard".into())
        .spawn(move || {
            let own = std::process::id();
            loop {
                let events = match fan.read_events() {
                    Ok(events) => events,
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(e) => {
                        tracing::error!("inline guard stopped: {e}");
                        return;
                    }
                };
                for event in events {
                    if !event.mask().contains(MaskFlags::FAN_OPEN_PERM) {
                        continue;
                    }
                    decide(&fan, &table, &watch, own, &jobs, event);
                }
            }
        })
        .map_err(|e| PlatformError::Failed(e.to_string()))?;
    Ok(())
}

fn decide(
    fan: &Fanotify,
    table: &GuardTable,
    watch: &[PathBuf],
    own: u32,
    jobs: &SyncSender<Job>,
    event: FanotifyEvent,
) {
    let pid = event.pid() as u32;
    if pid == own {
        return answer(fan, &event, Response::FAN_ALLOW);
    }
    let Some((key, mode)) = lookup(table, pid) else {
        return answer(fan, &event, Response::FAN_ALLOW);
    };
    let Some(fd) = event.fd() else { return };
    let regular = File::from(match fd.try_clone_to_owned() {
        Ok(fd) => fd,
        Err(_) => return answer(fan, &event, Response::FAN_ALLOW),
    })
    .metadata()
    .is_ok_and(|m| m.is_file());
    let path = fs::read_link(format!(
        "/proc/self/fd/{}",
        std::os::fd::AsRawFd::as_raw_fd(&fd)
    ));
    let Ok(path) = path else {
        return answer(fan, &event, Response::FAN_ALLOW);
    };
    if !regular || !watch.iter().any(|w| path.starts_with(w)) {
        return answer(fan, &event, Response::FAN_ALLOW);
    }
    match mode {
        GuardMode::Deny => answer(fan, &event, Response::FAN_DENY),
        GuardMode::Vault => match jobs.try_send(Job { event, key, path }) {
            Ok(()) => {}
            // Too many waiting: let it through rather than stall the machine.
            Err(TrySendError::Full(job) | TrySendError::Disconnected(job)) => {
                answer(fan, &job.event, Response::FAN_ALLOW);
            }
        },
    }
}

fn copy_then_allow(fan: &Fanotify, vault: Option<&Arc<Mutex<Vault>>>, job: Job) {
    if let (Some(vault), Some(fd)) = (vault, job.event.fd()) {
        if let (Ok(dup), Some(info)) = (
            fd.try_clone_to_owned(),
            process_info(job.event.pid() as u32),
        ) {
            let mut file = File::from(dup);
            if let Ok(meta) = file.metadata() {
                let owner = vault::owner(&job.key);
                let mut vault = vault.lock().unwrap_or_else(|p| p.into_inner());
                if let Err(e) = vault.store(
                    &owner,
                    &info.binary,
                    &job.path,
                    &mut file,
                    meta.len(),
                    Instant::now() + COPY_LIMIT,
                ) {
                    tracing::warn!("cannot save a copy of {}: {e}", job.path.display());
                }
            }
        }
    }
    answer(fan, &job.event, Response::FAN_ALLOW);
}
