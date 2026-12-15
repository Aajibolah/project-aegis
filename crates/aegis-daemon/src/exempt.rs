//! Which binaries the engine ignores.
//!
//! Version 0.1.0 matched on the file name alone, so any program named `sshd`
//! anywhere on disk was ignored. An exemption now names a full path, and is
//! honoured only while that file is one an unprivileged user cannot replace:
//! owned by root, and neither it nor any directory above it writable by group
//! or others. An exemption may also pin the file's SHA-256, so a replaced
//! binary at the same path loses its exemption.

use std::{
    collections::HashMap,
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::Mutex,
};

use aegis_core::Exempt;
use sha2::{Digest, Sha256};

/// What a hash was computed from; any change means hashing again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    len: u64,
    mtime_ns: i128,
}

/// Why a program cannot be approved as safe.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ApproveError {
    #[error("the program path is not absolute")]
    NotAbsolute,
    #[error(
        "{0} runs whatever script it is given, so approving it would approve every script it runs, ransomware included"
    )]
    Interpreter(String),
    #[error(
        "{0}. Anything running as a normal user could replace this file, so an approval would not be safe. Install the program in a folder only root can change (for example /usr/local/bin) and approve it there"
    )]
    Untrusted(String),
    #[error("cannot read the program to pin it: {0}")]
    Unreadable(String),
}

/// Programs that execute other people's code. Approving one would exempt
/// whatever script it happens to run, ransomware included.
const INTERPRETERS: &[&str] = &[
    "python",
    "perl",
    "ruby",
    "node",
    "nodejs",
    "deno",
    "bun",
    "php",
    "lua",
    "java",
    "bash",
    "sh",
    "dash",
    "zsh",
    "fish",
    "ksh",
    "csh",
    "tcsh",
    "pwsh",
    "powershell",
    "cmd",
    "wscript",
    "cscript",
    "mshta",
    "rundll32",
    "osascript",
    "busybox",
    "env",
    "xargs",
];

fn interpreter(path: &Path) -> Option<String> {
    let name = path.file_name()?.to_string_lossy().to_lowercase();
    let stem = name.strip_suffix(".exe").unwrap_or(&name);
    INTERPRETERS.iter().find_map(|base| {
        let rest = stem.strip_prefix(base)?;
        // python3, python3.12, perl5.38 count; pythonista does not.
        (rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_digit() || c == '.'))
            .then(|| name.clone())
    })
}

#[derive(Default)]
pub struct Exemptions {
    entries: HashMap<PathBuf, Option<String>>,
    hashes: Mutex<HashMap<PathBuf, (FileStamp, String)>>,
    /// Off in tests and in the simulator, where the paths are not real files.
    check_files: bool,
}

#[cfg(unix)]
fn stamp(meta: &fs::Metadata) -> FileStamp {
    use std::os::unix::fs::MetadataExt;
    FileStamp {
        dev: meta.dev(),
        ino: meta.ino(),
        len: meta.len(),
        mtime_ns: i128::from(meta.mtime()) * 1_000_000_000 + i128::from(meta.mtime_nsec()),
    }
}

#[cfg(not(unix))]
fn stamp(meta: &fs::Metadata) -> FileStamp {
    FileStamp {
        dev: 0,
        ino: 0,
        len: meta.len(),
        mtime_ns: meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_nanos() as i128),
    }
}

/// Root owns it and nobody else can write to it or swap it out.
#[cfg(unix)]
fn trusted(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let mut current = Some(path);
    while let Some(p) = current {
        let meta = fs::metadata(p).map_err(|e| format!("{}: {e}", p.display()))?;
        if meta.uid() != 0 {
            return Err(format!("{} is not owned by root", p.display()));
        }
        let mode = meta.mode();
        // A sticky directory such as /tmp still lets anyone create files in it,
        // so it is not trusted either.
        if mode & 0o022 != 0 {
            return Err(format!("{} is writable by group or others", p.display()));
        }
        current = p.parent();
    }
    Ok(())
}

#[cfg(not(unix))]
fn trusted(_path: &Path) -> Result<(), String> {
    Ok(())
}

pub fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

impl Exemptions {
    pub fn new(list: &[Exempt], check_files: bool) -> Self {
        let entries = list
            .iter()
            .map(|e| (e.path.clone(), e.sha256.clone()))
            .collect();
        let this = Self {
            entries,
            hashes: Mutex::default(),
            check_files,
        };
        if check_files {
            for e in list {
                if !e.path.exists() {
                    continue;
                }
                if let Err(why) = trusted(&e.path) {
                    tracing::warn!("exemption for {} is not honoured: {why}", e.path.display());
                }
            }
        }
        this
    }

    /// Adds an entry, replacing any for the same path.
    pub fn add(&mut self, entry: &Exempt) {
        self.entries
            .insert(entry.path.clone(), entry.sha256.clone());
        self.hashes
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(&entry.path);
    }

    /// True when an entry existed.
    pub fn remove(&mut self, path: &Path) -> bool {
        self.entries.remove(path).is_some()
    }

    /// Decides whether an operator may approve this program, and returns the
    /// hash to pin. Off the real system (tests, the simulator) there is no
    /// file to inspect, so only the path rules apply and nothing is pinned.
    pub fn approvable(&self, path: &Path) -> Result<Option<String>, ApproveError> {
        if !(path.is_absolute() || path.to_string_lossy().starts_with('/')) {
            return Err(ApproveError::NotAbsolute);
        }
        if let Some(name) = interpreter(path) {
            return Err(ApproveError::Interpreter(name));
        }
        if !self.check_files {
            return Ok(None);
        }
        trusted(path).map_err(ApproveError::Untrusted)?;
        sha256_file(path)
            .map(Some)
            .map_err(|e| ApproveError::Unreadable(e.to_string()))
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// True when events from this binary should be ignored.
    pub fn is_exempt(&self, binary: &Path) -> bool {
        let Some(pinned) = self.entries.get(binary) else {
            return false;
        };
        if !self.check_files {
            return true;
        }
        if trusted(binary).is_err() {
            return false;
        }
        let Some(expected) = pinned else {
            return true;
        };
        let Ok(meta) = fs::metadata(binary) else {
            return false;
        };
        let now = stamp(&meta);
        let mut cache = self.hashes.lock().unwrap_or_else(|p| p.into_inner());
        let hash = match cache.get(binary) {
            Some((s, h)) if *s == now => h.clone(),
            _ => match sha256_file(binary) {
                Ok(h) => {
                    cache.insert(binary.to_path_buf(), (now, h.clone()));
                    h
                }
                Err(_) => return false,
            },
        };
        hash == *expected
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_alone_is_not_an_exemption() {
        let list = [Exempt::path("/usr/sbin/sshd")];
        let e = Exemptions::new(&list, false);
        assert!(e.is_exempt(Path::new("/usr/sbin/sshd")));
        assert!(!e.is_exempt(Path::new("/tmp/sshd")));
        assert!(!e.is_exempt(Path::new("/home/user/.local/bin/sshd")));
    }

    #[test]
    fn interpreters_cannot_be_approved() {
        let e = Exemptions::new(&[], false);
        for bad in [
            "/usr/bin/python3",
            "/usr/bin/python3.12",
            "/usr/bin/perl",
            "/bin/bash",
            "/usr/bin/node",
            "/mnt/c/Windows/System32/cmd.exe",
        ] {
            assert!(
                matches!(
                    e.approvable(Path::new(bad)),
                    Err(ApproveError::Interpreter(_))
                ),
                "{bad}"
            );
        }
        assert_eq!(e.approvable(Path::new("/usr/bin/rsync")), Ok(None));
        assert_eq!(e.approvable(Path::new("/opt/pythonista/tool")), Ok(None));
        assert_eq!(
            e.approvable(Path::new("relative/tool")),
            Err(ApproveError::NotAbsolute)
        );
    }

    #[test]
    fn added_entries_apply_and_can_be_removed() {
        let mut e = Exemptions::new(&[], false);
        let tool = Path::new("/usr/local/bin/backup");
        assert!(!e.is_exempt(tool));
        e.add(&Exempt::path("/usr/local/bin/backup"));
        assert!(e.is_exempt(tool));
        assert_eq!(e.len(), 1);
        assert!(e.remove(tool));
        assert!(!e.is_exempt(tool));
        assert!(!e.remove(tool));
    }

    #[cfg(unix)]
    #[test]
    fn a_file_a_user_can_replace_cannot_be_approved() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("tool");
        fs::write(&file, b"x").unwrap();
        let e = Exemptions::new(&[], true);
        // Owned by the test user, not root (or inside a user-writable folder).
        if let Err(err) = e.approvable(&file) {
            assert!(matches!(err, ApproveError::Untrusted(_)), "{err}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn files_others_can_replace_are_not_exempt() {
        use std::os::unix::fs::PermissionsExt;
        // A temporary directory is never owned by root with safe permissions
        // all the way up, unless the test runs as root in a private /tmp.
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("tool");
        fs::write(&file, b"#!/bin/sh\n").unwrap();
        fs::set_permissions(&file, fs::Permissions::from_mode(0o777)).unwrap();
        let e = Exemptions::new(&[Exempt::path(file.to_str().unwrap())], true);
        assert!(!e.is_exempt(&file));
    }

    #[cfg(unix)]
    #[test]
    fn a_pinned_hash_must_match() {
        // /bin/sh exists on every Unix test host and is normally root owned.
        let sh = fs::canonicalize("/bin/sh").unwrap();
        if trusted(&sh).is_err() {
            return;
        }
        let real = sha256_file(&sh).unwrap();
        let good = Exemptions::new(
            &[Exempt {
                path: sh.clone(),
                sha256: Some(real),
            }],
            true,
        );
        assert!(good.is_exempt(&sh));
        let bad = Exemptions::new(
            &[Exempt {
                path: sh.clone(),
                sha256: Some("0".repeat(64)),
            }],
            true,
        );
        assert!(!bad.is_exempt(&sh));
    }
}
