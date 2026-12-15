//! Renames and deletes. These arrive through a second fanotify group that
//! reports a directory handle and a name instead of an open file. Needs Linux
//! 5.17 or later and a filesystem that supports file handles.

use std::{
    ffi::{CString, OsStr},
    fs::{self, File},
    io,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    },
    path::PathBuf,
    thread,
};

use aegis_core::{EventKind, SecurityEvent};

use super::{now_ms, process_info};
use crate::{
    dirents::{self, Entry},
    EventSink, PlatformError,
};

const REPORT_DIR_FID_NAME: libc::c_uint = 0x400 | 0x800;
const MARK_ADD: libc::c_uint = 0x1;
const MARK_FILESYSTEM: libc::c_uint = 0x100;

/// An open directory on each watched filesystem, used to resolve handles.
struct Mount {
    fsid: [u8; 8],
    dir: File,
}

#[repr(C)]
struct Handle {
    bytes: u32,
    kind: i32,
    data: [u8; 128],
}

fn failed(what: &str) -> PlatformError {
    PlatformError::Failed(format!("{what}: {}", io::Error::last_os_error()))
}

fn fsid_of(path: &CString) -> Result<[u8; 8], PlatformError> {
    // SAFETY: `statfs` fills a zeroed struct for a NUL-terminated path.
    let mut info: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(path.as_ptr(), &mut info) } != 0 {
        return Err(failed("statfs"));
    }
    // SAFETY: `fsid_t` is two 32-bit integers with private field names.
    Ok(unsafe { std::mem::transmute::<libc::fsid_t, [u8; 8]>(info.f_fsid) })
}

pub(super) fn start(watch: Vec<PathBuf>, sink: EventSink) -> Result<(), PlatformError> {
    // SAFETY: plain syscall; the returned descriptor is owned below.
    let fd = unsafe {
        libc::fanotify_init(
            libc::FAN_CLOEXEC | libc::FAN_CLASS_NOTIF | REPORT_DIR_FID_NAME,
            libc::O_RDONLY as libc::c_uint,
        )
    };
    if fd < 0 {
        return Err(failed("fanotify_init"));
    }
    // SAFETY: `fd` is a fresh descriptor that nothing else owns.
    let fan = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut mounts = Vec::new();
    for path in &watch {
        let c = CString::new(path.as_os_str().as_bytes())
            .map_err(|e| PlatformError::Failed(e.to_string()))?;
        // SAFETY: valid descriptor and NUL-terminated path.
        let marked = unsafe {
            libc::fanotify_mark(
                fan.as_raw_fd(),
                MARK_ADD | MARK_FILESYSTEM,
                dirents::RENAME | dirents::DELETE,
                libc::AT_FDCWD,
                c.as_ptr(),
            )
        };
        if marked != 0 {
            return Err(failed("fanotify_mark"));
        }
        mounts.push(Mount {
            fsid: fsid_of(&c)?,
            dir: File::open(path).map_err(|e| PlatformError::Failed(e.to_string()))?,
        });
    }
    thread::Builder::new()
        .name("aegis-fanotify-names".into())
        .spawn(move || run(fan, mounts, watch, sink))
        .map_err(|e| PlatformError::Failed(e.to_string()))?;
    Ok(())
}

fn run(fan: OwnedFd, mounts: Vec<Mount>, watch: Vec<PathBuf>, sink: EventSink) {
    let own = std::process::id();
    let mut buffer = vec![0u8; 16 * 1024];
    loop {
        // SAFETY: reads at most `buffer.len()` bytes into `buffer`.
        let n = unsafe { libc::read(fan.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
        if n < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            tracing::error!("rename and delete sensor stopped: {error}");
            return;
        }
        for event in dirents::parse(&buffer[..n as usize]) {
            if event.mask & dirents::OVERFLOW != 0 {
                tracing::warn!("kernel queue overflowed; some renames or deletes were lost");
                continue;
            }
            if event.pid <= 0 || event.pid as u32 == own {
                continue;
            }
            let Some(kind) = describe(&event, &mounts, &watch) else {
                continue;
            };
            // A process that has already exited cannot be contained.
            let Some(info) = process_info(event.pid as u32) else {
                continue;
            };
            let sent = sink.send(SecurityEvent {
                process: info.key,
                ppid: info.ppid,
                timestamp_ms: now_ms(),
                binary: info.binary,
                identity: info.identity,
                parent_binary: info.parent_binary,
                kind,
            });
            if !sent {
                return;
            }
        }
    }
}

/// Builds the event if either end of the operation is inside a watched path.
fn describe(event: &dirents::DirEvent, mounts: &[Mount], watch: &[PathBuf]) -> Option<EventKind> {
    let watched = |p: &PathBuf| watch.iter().any(|w| p.starts_with(w));
    let from = event.from.as_ref().and_then(|e| resolve(e, mounts));
    if event.mask & dirents::RENAME != 0 {
        let from = from?;
        let to = resolve(event.to.as_ref()?, mounts)?;
        (watched(&from) || watched(&to)).then_some(EventKind::FileRename { from, to })
    } else {
        let path = from?;
        watched(&path).then_some(EventKind::FileDelete { path })
    }
}

/// Returns `None` if the directory has itself disappeared in the meantime.
fn resolve(entry: &Entry, mounts: &[Mount]) -> Option<PathBuf> {
    let mount = mounts.iter().find(|m| m.fsid == entry.fsid)?;
    let mut handle = Handle {
        bytes: u32::try_from(entry.handle.len()).ok()?,
        kind: entry.handle_type,
        data: [0; 128],
    };
    handle
        .data
        .get_mut(..entry.handle.len())?
        .copy_from_slice(&entry.handle);
    // SAFETY: `handle` has the layout of `struct file_handle` and its length
    // field does not exceed the buffer. Needs CAP_DAC_READ_SEARCH.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_open_by_handle_at,
            mount.dir.as_raw_fd(),
            &handle as *const Handle,
            libc::O_PATH | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return None;
    }
    // SAFETY: a fresh descriptor returned by the kernel.
    let dir = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    let parent = fs::read_link(format!("/proc/self/fd/{}", dir.as_raw_fd())).ok()?;
    Some(parent.join(OsStr::from_bytes(&entry.name)))
}
