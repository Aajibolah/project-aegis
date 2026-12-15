//! A store of safe copies, taken just before a suspicious program opens a
//! file, so that what it then damages can be put back.
//!
//! Each program that is being watched closely gets a folder of its own. Files
//! are copied once per program, are never larger than a limit, and the whole
//! store stays inside a size budget, so a runaway program cannot fill the disk
//! through it. Old folders are removed after a retention period.

use std::{
    collections::HashSet,
    fs,
    io::{self, BufRead, Read, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde::{Deserialize, Serialize};

const INDEX: &str = "index.jsonl";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    pub original: PathBuf,
    /// File name inside the owner's folder.
    pub stored: String,
    pub size: u64,
    pub taken_at: u64,
    /// The program that was about to open it.
    pub binary: PathBuf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Stored,
    /// This program already has a copy of that file.
    Duplicate,
    TooBig,
    OverBudget,
    /// Copying took too long, so the open was let through without a copy.
    TookTooLong,
}

pub struct Vault {
    root: PathBuf,
    max_file: u64,
    budget: u64,
    used: u64,
    seen: HashSet<(String, PathBuf)>,
    counter: u64,
}

/// The folder name that holds a program's copies.
pub fn owner(process: &aegis_core::ProcessKey) -> String {
    format!("{}-{}", process.pid, process.start_time)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Only plain characters reach the file system as a folder name.
fn clean(owner: &str) -> String {
    owner
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// The ordinary name parts of a path, without a root, drive or `..`.
fn relative(path: &Path) -> Vec<std::ffi::OsString> {
    path.components()
        .filter_map(|c| match c {
            std::path::Component::Normal(n) => Some(n.to_os_string()),
            _ => None,
        })
        .collect()
}

fn dir_size(dir: &Path) -> u64 {
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| match e.metadata() {
            Ok(m) if m.is_dir() => dir_size(&e.path()),
            Ok(m) => m.len(),
            Err(_) => 0,
        })
        .sum()
}

impl Vault {
    pub fn open(root: &Path, max_file: u64, budget: u64) -> io::Result<Self> {
        fs::create_dir_all(root)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(root, fs::Permissions::from_mode(0o700))?;
        }
        Ok(Self {
            root: root.to_path_buf(),
            max_file,
            budget,
            used: dir_size(root),
            seen: HashSet::new(),
            counter: 0,
        })
    }

    pub fn used(&self) -> u64 {
        self.used
    }

    fn dir(&self, owner: &str) -> PathBuf {
        self.root.join(clean(owner))
    }

    /// Copies up to `size` bytes from `source` unless a limit says no. The copy
    /// is abandoned, and removed, if it runs past `deadline`.
    pub fn store(
        &mut self,
        owner: &str,
        binary: &Path,
        original: &Path,
        source: &mut dyn Read,
        size: u64,
        deadline: Instant,
    ) -> io::Result<Outcome> {
        let key = (clean(owner), original.to_path_buf());
        if self.seen.contains(&key) {
            return Ok(Outcome::Duplicate);
        }
        if size > self.max_file {
            return Ok(Outcome::TooBig);
        }
        if self.used.saturating_add(size) > self.budget {
            return Ok(Outcome::OverBudget);
        }
        let dir = self.dir(owner);
        fs::create_dir_all(&dir)?;
        self.counter += 1;
        let stored = format!("{}-{:06}", now_secs(), self.counter);
        let target = dir.join(&stored);
        let mut out = fs::File::create(&target)?;
        let mut buf = vec![0u8; 256 * 1024];
        let mut copied = 0u64;
        loop {
            if Instant::now() > deadline {
                drop(out);
                let _ = fs::remove_file(&target);
                return Ok(Outcome::TookTooLong);
            }
            let n = match source.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => {
                    drop(out);
                    let _ = fs::remove_file(&target);
                    return Err(e);
                }
            };
            copied += n as u64;
            if copied > self.max_file {
                drop(out);
                let _ = fs::remove_file(&target);
                return Ok(Outcome::TooBig);
            }
            out.write_all(&buf[..n])?;
        }
        out.sync_all()?;
        let entry = Entry {
            original: original.to_path_buf(),
            stored,
            size: copied,
            taken_at: now_secs(),
            binary: binary.to_path_buf(),
        };
        let mut index = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(dir.join(INDEX))?;
        writeln!(index, "{}", serde_json::to_string(&entry)?)?;
        self.used += copied;
        self.seen.insert(key);
        Ok(Outcome::Stored)
    }

    pub fn owners(&self) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(&self.root)
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.path().is_dir())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    pub fn entries(&self, owner: &str) -> io::Result<Vec<Entry>> {
        let path = self.dir(owner).join(INDEX);
        let file = match fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e),
        };
        Ok(io::BufReader::new(file)
            .lines()
            .map_while(Result::ok)
            .filter_map(|l| serde_json::from_str(&l).ok())
            .collect())
    }

    /// Puts the copies back. With `to`, they go under that folder, keeping
    /// their original paths; without it they overwrite the originals. Returns
    /// how many files were restored.
    pub fn restore(&self, owner: &str, to: Option<&Path>) -> io::Result<usize> {
        let dir = self.dir(owner);
        let mut restored = 0;
        // Oldest first, so that if a file was saved twice the earliest copy,
        // which is the cleanest, is what ends up in place.
        for entry in self.entries(owner)?.iter().rev() {
            let dest = match to {
                Some(base) => relative(&entry.original)
                    .into_iter()
                    .fold(base.to_path_buf(), |p, part| p.join(part)),
                None => entry.original.clone(),
            };
            if let Some(parent) = dest.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(dir.join(&entry.stored), &dest)?;
            restored += 1;
        }
        Ok(restored)
    }

    /// Removes folders whose newest copy is older than `max_age`.
    pub fn purge_older_than(&mut self, max_age: Duration) -> usize {
        let limit = now_secs().saturating_sub(max_age.as_secs());
        let mut removed = 0;
        for owner in self.owners() {
            let newest = self
                .entries(&owner)
                .unwrap_or_default()
                .iter()
                .map(|e| e.taken_at)
                .max()
                .unwrap_or(0);
            if newest < limit && fs::remove_dir_all(self.dir(&owner)).is_ok() {
                self.seen.retain(|(o, _)| *o != owner);
                removed += 1;
            }
        }
        self.used = dir_size(&self.root);
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(5)
    }

    fn put(v: &mut Vault, owner: &str, path: &str, data: &[u8]) -> Outcome {
        v.store(
            owner,
            Path::new("/tmp/bad"),
            Path::new(path),
            &mut &data[..],
            data.len() as u64,
            soon(),
        )
        .unwrap()
    }

    #[test]
    fn copies_once_and_restores_elsewhere_or_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::open(&dir.path().join("vault"), 1000, 10_000).unwrap();
        let original = dir.path().join("doc.txt");
        fs::write(&original, b"precious").unwrap();
        let path = original.to_str().unwrap();
        assert_eq!(put(&mut v, "p1-2", path, b"precious"), Outcome::Stored);
        assert_eq!(put(&mut v, "p1-2", path, b"changed"), Outcome::Duplicate);
        assert_eq!(v.entries("p1-2").unwrap().len(), 1);

        // The program then damages the file.
        fs::write(&original, b"\x00\x01garbage").unwrap();
        let elsewhere = dir.path().join("back");
        assert_eq!(v.restore("p1-2", Some(&elsewhere)).unwrap(), 1);
        let copy = relative(&original)
            .into_iter()
            .fold(elsewhere.clone(), |p, part| p.join(part));
        assert_eq!(fs::read(copy).unwrap(), b"precious");
        assert_eq!(fs::read(&original).unwrap(), b"\x00\x01garbage");

        assert_eq!(v.restore("p1-2", None).unwrap(), 1);
        assert_eq!(fs::read(&original).unwrap(), b"precious");
    }

    #[test]
    fn limits_hold() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::open(&dir.path().join("vault"), 10, 15).unwrap();
        assert_eq!(put(&mut v, "a", "/x/big", &[0u8; 11]), Outcome::TooBig);
        assert_eq!(put(&mut v, "a", "/x/one", &[1u8; 10]), Outcome::Stored);
        assert_eq!(put(&mut v, "a", "/x/two", &[2u8; 10]), Outcome::OverBudget);
        assert_eq!(v.used(), 10);
    }

    #[test]
    fn a_slow_copy_is_abandoned_and_leaves_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::open(&dir.path().join("vault"), 1000, 10_000).unwrap();
        let outcome = v
            .store(
                "a",
                Path::new("/b"),
                Path::new("/x/f"),
                &mut &b"data"[..],
                4,
                Instant::now() - Duration::from_secs(1),
            )
            .unwrap();
        assert_eq!(outcome, Outcome::TookTooLong);
        assert!(v.entries("a").unwrap().is_empty());
        assert_eq!(dir_size(&dir.path().join("vault")), 0);
    }

    #[test]
    fn owner_names_cannot_escape_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::open(&dir.path().join("vault"), 1000, 10_000).unwrap();
        put(&mut v, "../../etc", "/x/f", b"d");
        assert!(v
            .owners()
            .iter()
            .all(|o| !o.contains('/') && !o.contains('.')));
    }

    #[test]
    fn old_folders_are_purged() {
        let dir = tempfile::tempdir().unwrap();
        let mut v = Vault::open(&dir.path().join("vault"), 1000, 10_000).unwrap();
        put(&mut v, "a", "/x/f", b"d");
        assert_eq!(v.purge_older_than(Duration::from_secs(3600)), 0);
        assert_eq!(
            v.purge_older_than(Duration::ZERO),
            0,
            "same second is not older"
        );
        assert_eq!(v.owners().len(), 1);
    }
}
