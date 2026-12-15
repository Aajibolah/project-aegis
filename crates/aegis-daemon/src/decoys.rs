//! Decoy files: bait that no ordinary program has a reason to change.
//!
//! Ransomware walks folders and encrypts what looks valuable, so Aegis leaves a
//! few attractive files where it will walk. A program that writes to, renames
//! or deletes one is suspended at once, with no learning period and no streak.
//!
//! The decoys carry realistic names and file signatures, and are recorded by
//! exact path in the state folder rather than by a telltale name, so a program
//! cannot learn to skip them by pattern. They are owned by the folder's owner,
//! because a decoy a user cannot write to would never be tested by an attacker
//! running as that user.

use std::{
    collections::HashMap,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

use sha2::{Digest, Sha256};

/// Names that ransomware likes. Files are planted from this list in turn.
const BAIT: &[(&str, Kind)] = &[
    ("Tax-Return-2025.pdf", Kind::Pdf),
    ("Passwords.xlsx", Kind::Zip),
    ("Family-Photos-Archive.zip", Kind::Zip),
    ("Insurance-Policy.docx", Kind::Zip),
    ("Bank-Statements.pdf", Kind::Pdf),
    ("Business-Plan-Draft.docx", Kind::Zip),
];
/// Most folders decoys are planted in, however many are watched.
const MAX_FOLDERS: usize = 60;
/// Decoys placed in each folder.
const PER_FOLDER: usize = 3;

#[derive(Clone, Copy)]
enum Kind {
    Pdf,
    Zip,
}

/// Low entropy, correct signature: it passes a type check until it is changed.
fn content(kind: Kind, seed: u8) -> Vec<u8> {
    let mut out = match kind {
        Kind::Pdf => b"%PDF-1.4\n".to_vec(),
        Kind::Zip => b"PK\x03\x04\x14\x00\x00\x00\x08\x00".to_vec(),
    };
    let line = format!("This document was prepared for review. Reference {seed:03}.\n");
    while out.len() < 16 * 1024 {
        out.extend_from_slice(line.as_bytes());
    }
    if matches!(kind, Kind::Pdf) {
        out.extend_from_slice(b"%%EOF\n");
    }
    out
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[derive(Default)]
pub struct Decoys {
    /// Where each decoy is, and the hash of what was planted there.
    files: HashMap<PathBuf, String>,
}

/// Folders worth baiting under a watched folder: the folder itself, its first
/// level (user home folders under /home), and Documents and Desktop in those.
fn bait_folders(watch: &[PathBuf], extra: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut add = |p: PathBuf| {
        if p.is_dir() && !out.contains(&p) && out.len() < MAX_FOLDERS {
            out.push(p);
        }
    };
    for root in watch {
        add(root.clone());
        let Ok(entries) = fs::read_dir(root) else {
            continue;
        };
        let mut subs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_dir()
                    && !p
                        .file_name()
                        .is_some_and(|n| n.to_string_lossy().starts_with('.'))
            })
            .collect();
        subs.sort();
        for sub in subs {
            for inner in ["Documents", "Desktop"] {
                add(sub.join(inner));
            }
            add(sub);
        }
    }
    for e in extra {
        add(e.clone());
    }
    out
}

#[cfg(unix)]
fn match_owner(file: &Path, folder: &Path) {
    use std::os::unix::fs::MetadataExt;
    if let Ok(meta) = fs::metadata(folder) {
        let _ = std::os::unix::fs::chown(file, Some(meta.uid()), Some(meta.gid()));
    }
}

#[cfg(not(unix))]
fn match_owner(_file: &Path, _folder: &Path) {}

impl Decoys {
    /// For tests and the simulator, where nothing exists on disk.
    pub fn from_paths(paths: &[&str]) -> Self {
        Self {
            files: paths
                .iter()
                .map(|p| (PathBuf::from(p), String::new()))
                .collect(),
        }
    }

    /// Plants decoys, or reuses ones already there. Returns how many exist.
    pub fn plant(watch: &[PathBuf], extra: &[PathBuf], salt: &str) -> io::Result<Self> {
        let mut decoys = Self::default();
        let start = salt
            .bytes()
            .fold(0usize, |a, b| a.wrapping_mul(31).wrapping_add(b as usize));
        for (n, folder) in bait_folders(watch, extra).into_iter().enumerate() {
            for i in 0..PER_FOLDER {
                let (name, kind) = BAIT[(start + n * 2 + i) % BAIT.len()];
                let path = folder.join(name);
                let bytes = content(kind, (n + i) as u8);
                if path.exists() {
                    // Never overwrite a real file that has this name.
                    if fs::read(&path).map(|b| digest(&b)).ok() != Some(digest(&bytes)) {
                        continue;
                    }
                } else {
                    let mut f = fs::File::create(&path)?;
                    f.write_all(&bytes)?;
                    f.sync_all()?;
                    match_owner(&path, &folder);
                }
                decoys.files.insert(path, digest(&bytes));
            }
        }
        Ok(decoys)
    }

    pub fn is_decoy(&self, path: &Path) -> bool {
        self.files.contains_key(path)
    }

    pub fn len(&self) -> usize {
        self.files.len()
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    pub fn paths(&self) -> Vec<PathBuf> {
        let mut list: Vec<PathBuf> = self.files.keys().cloned().collect();
        list.sort();
        list
    }

    /// Rewrites decoys that were removed or changed, so the bait stays in
    /// place after an incident. Returns how many were repaired.
    pub fn repair(&self) -> usize {
        let mut fixed = 0;
        for (path, hash) in &self.files {
            if hash.is_empty() {
                continue;
            }
            let intact = fs::read(path).map(|b| digest(&b) == *hash).unwrap_or(false);
            if intact {
                continue;
            }
            // The file name picks the kind again.
            let kind = BAIT
                .iter()
                .find(|(n, _)| path.file_name().is_some_and(|f| f == *n))
                .map_or(Kind::Zip, |(_, k)| *k);
            let Some(parent) = path.parent() else {
                continue;
            };
            // Recover the seed from the expected hash by trying the few values used.
            let bytes = (0..=255u8)
                .map(|s| content(kind, s))
                .find(|b| digest(b) == *hash);
            if let Some(bytes) = bytes {
                if fs::write(path, &bytes).is_ok() {
                    match_owner(path, parent);
                    fixed += 1;
                }
            }
        }
        fixed
    }

    /// Removes every decoy that is still unchanged. Returns how many.
    pub fn remove(&self) -> usize {
        self.files
            .iter()
            .filter(|(p, h)| {
                h.is_empty() || fs::read(p).map(|b| digest(&b) == **h).unwrap_or(false)
            })
            .filter(|(p, _)| fs::remove_file(p).is_ok())
            .count()
    }

    /// The list that is saved between runs.
    pub fn saved(&self) -> Vec<(PathBuf, String)> {
        self.paths()
            .into_iter()
            .map(|p| {
                let h = self.files[&p].clone();
                (p, h)
            })
            .collect()
    }

    pub fn restore(list: Vec<(PathBuf, String)>) -> Self {
        Self {
            files: list.into_iter().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plants_bait_where_files_live_and_never_overwrites_real_files() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("alice");
        fs::create_dir_all(home.join("Documents")).unwrap();
        // A real file that happens to share a bait name.
        fs::write(home.join("Passwords.xlsx"), b"mine").unwrap();
        let d = Decoys::plant(&[dir.path().to_path_buf()], &[], "m1").unwrap();
        assert!(d.len() >= PER_FOLDER, "{}", d.len());
        assert_eq!(fs::read(home.join("Passwords.xlsx")).unwrap(), b"mine");
        assert!(!d.is_decoy(&home.join("Passwords.xlsx")));
        let some = d.paths().into_iter().next().unwrap();
        assert!(d.is_decoy(&some));
        assert!(fs::metadata(&some).unwrap().len() > 10_000);
        // Planting twice reuses the same files.
        let again = Decoys::plant(&[dir.path().to_path_buf()], &[], "m1").unwrap();
        assert_eq!(again.paths(), d.paths());
    }

    #[test]
    fn damaged_decoys_are_repaired_and_removed_on_request() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("bob")).unwrap();
        let d = Decoys::plant(&[dir.path().to_path_buf()], &[], "m2").unwrap();
        let victim = d.paths().remove(0);
        fs::write(&victim, b"\x8f\x12 encrypted").unwrap();
        let gone = d.paths().remove(1);
        fs::remove_file(&gone).unwrap();
        assert_eq!(d.repair(), 2);
        assert!(fs::read(&victim).unwrap().len() > 10_000);
        assert!(gone.exists());
        // One is changed again: removal leaves it as evidence.
        fs::write(&victim, b"changed").unwrap();
        let total = d.len();
        assert_eq!(d.remove(), total - 1);
        assert!(victim.exists());
    }

    #[test]
    fn saved_lists_round_trip() {
        let d = Decoys::from_paths(&["/home/demo/a.pdf"]);
        let back = Decoys::restore(d.saved());
        assert!(back.is_decoy(Path::new("/home/demo/a.pdf")));
    }
}
