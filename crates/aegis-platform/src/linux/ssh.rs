//! Follows sshd's log: `/var/log/auth.log` or `/var/log/secure` where they
//! exist, otherwise the journal. Lines are handed on unparsed; the engine
//! decides what they mean.

use std::{
    fs::{self, File},
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    os::unix::fs::MetadataExt,
    path::PathBuf,
    process::{Command, Stdio},
    sync::mpsc::{SyncSender, TrySendError},
    thread,
    time::Duration,
};

use crate::PlatformError;

const FILES: [&str; 2] = ["/var/log/auth.log", "/var/log/secure"];
/// Longest line read, so a hostile login name cannot use up memory.
const LINE_LIMIT: u64 = 4096;

/// Passes a line on if sshd wrote it. False when the daemon is shutting down.
fn pass(sender: &SyncSender<String>, line: &str) -> bool {
    if !line.contains("sshd") {
        return true;
    }
    !matches!(
        sender.try_send(line.trim_end().to_string()),
        Err(TrySendError::Disconnected(_))
    )
}

fn follow_file(path: PathBuf, sender: SyncSender<String>) {
    // Only what happens from now on.
    let (mut inode, mut offset) = fs::metadata(&path).map_or((0, 0), |m| (m.ino(), m.len()));
    let mut partial = String::new();
    loop {
        thread::sleep(Duration::from_millis(500));
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        // Rotated or emptied: start the new file from its beginning.
        if meta.ino() != inode || meta.len() < offset {
            (inode, offset) = (meta.ino(), 0);
            partial.clear();
        }
        if meta.len() == offset {
            continue;
        }
        let Ok(mut file) = File::open(&path) else {
            continue;
        };
        if file.seek(SeekFrom::Start(offset)).is_err() {
            continue;
        }
        let mut reader = BufReader::new(file);
        loop {
            let mut raw = Vec::new();
            match reader.by_ref().take(LINE_LIMIT).read_until(b'\n', &mut raw) {
                Ok(0) | Err(_) => break,
                Ok(n) => offset += n as u64,
            }
            partial.push_str(&String::from_utf8_lossy(&raw));
            if partial.ends_with('\n') || partial.len() as u64 >= LINE_LIMIT {
                if !pass(&sender, &partial) {
                    return;
                }
                partial.clear();
            }
        }
    }
}

pub(crate) fn start(sender: SyncSender<String>) -> Result<String, PlatformError> {
    let spawn = |job: Box<dyn FnOnce() + Send>| {
        thread::Builder::new()
            .name("aegis-ssh".into())
            .spawn(job)
            .map(|_| ())
            .map_err(|e| PlatformError::Failed(e.to_string()))
    };
    if let Some(path) = FILES
        .iter()
        .map(PathBuf::from)
        .find(|p| File::open(p).is_ok())
    {
        let note = format!("SSH logins from {}", path.display());
        spawn(Box::new(move || follow_file(path, sender)))?;
        return Ok(note);
    }
    let mut child = Command::new("journalctl")
        .args([
            "-f",
            "-n",
            "0",
            "-o",
            "short",
            "-t",
            "sshd",
            "-t",
            "sshd-session",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| PlatformError::Failed(format!("no auth log and no journalctl: {e}")))?;
    let out = child
        .stdout
        .take()
        .ok_or_else(|| PlatformError::Failed("journalctl gave no output".into()))?;
    spawn(Box::new(move || {
        let mut reader = BufReader::new(out);
        loop {
            let mut raw = Vec::new();
            match reader.by_ref().take(LINE_LIMIT).read_until(b'\n', &mut raw) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
            if !pass(&sender, &String::from_utf8_lossy(&raw)) {
                break;
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    }))?;
    Ok("SSH logins from the journal".into())
}
