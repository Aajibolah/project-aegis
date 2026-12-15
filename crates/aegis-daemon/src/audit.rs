//! A tamper-evident record of what Aegis decided and what operators did.
//!
//! One JSON line per entry. Each line holds the HMAC-SHA256 of its own fields
//! and of the previous line's checksum, so changing, removing or reordering a
//! line in the middle breaks every line after it, and `aegisd audit verify`
//! says where. The key is the one that signs the saved baseline (and can be
//! sealed to the TPM).
//!
//! Limits, stated plainly: someone who can read the key can write a fresh,
//! valid log, and cutting entries off the *end* of the file cannot be seen
//! from the file alone. `verify` prints the last checksum so it can be copied
//! somewhere the attacker cannot reach (a SIEM, a ticket, a printout) and
//! checked later with `--expect-last`.

use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::PathBuf,
};

use anyhow::{Context, Result};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

pub const FILE: &str = "audit.log";
const GENESIS: &str = "genesis";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    pub seq: u64,
    pub at: u64,
    pub kind: String,
    pub detail: String,
    pub prev: String,
    pub mac: String,
}

fn checksum(key: &[u8], e: &Entry) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
    // Lengths are included so fields cannot be shifted into each other.
    for part in [e.kind.as_str(), e.detail.as_str(), e.prev.as_str()] {
        mac.update(&(part.len() as u64).to_le_bytes());
        mac.update(part.as_bytes());
    }
    mac.update(&e.seq.to_le_bytes());
    mac.update(&e.at.to_le_bytes());
    hex::encode(mac.finalize().into_bytes())
}

pub struct AuditLog {
    path: PathBuf,
    key: Vec<u8>,
    seq: u64,
    last: String,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Verified {
    pub entries: u64,
    pub last: String,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Broken {
    #[error("line {line}: {why}")]
    At { line: usize, why: String },
    #[error("the log ends at {found}, not at the checksum you expected; entries were removed from the end or the log was replaced")]
    Truncated { found: String },
}

/// Checks a log from its text. `expect_last` is a checksum recorded earlier.
pub fn verify_text(key: &[u8], text: &str, expect_last: Option<&str>) -> Result<Verified, Broken> {
    let (mut prev, mut seq) = (GENESIS.to_string(), 0u64);
    for (i, line) in text.lines().enumerate() {
        let at = |why: &str| Broken::At {
            line: i + 1,
            why: why.into(),
        };
        let e: Entry = serde_json::from_str(line).map_err(|_| at("not a valid entry"))?;
        if e.seq != seq + 1 {
            return Err(at("an entry is missing or out of order"));
        }
        if e.prev != prev {
            return Err(at("does not follow the entry before it"));
        }
        if checksum(key, &e) != e.mac {
            return Err(at("the checksum does not match; this entry was changed"));
        }
        (prev, seq) = (e.mac, e.seq);
    }
    if let Some(want) = expect_last {
        if want != prev {
            return Err(Broken::Truncated { found: prev });
        }
    }
    Ok(Verified {
        entries: seq,
        last: prev,
    })
}

impl AuditLog {
    /// Opens the log, continuing the chain. A log that does not verify is not
    /// continued: it is set aside and a new chain starts, saying why.
    pub fn open(state: &crate::state::StateDir) -> Result<Self> {
        let key = state.integrity_key()?;
        let path = state.file(FILE);
        let text = fs::read_to_string(&path).unwrap_or_default();
        let mut log = match verify_text(&key, &text, None) {
            Ok(v) => Self {
                path,
                key,
                seq: v.entries,
                last: v.last,
            },
            Err(why) => {
                let aside = path.with_extension(format!("broken-{}", crate::unix_secs()));
                fs::rename(&path, &aside)
                    .with_context(|| format!("cannot move {}", path.display()))?;
                let mut fresh = Self {
                    path,
                    key,
                    seq: 0,
                    last: GENESIS.into(),
                };
                fresh.append(
                    "log_replaced",
                    &format!(
                        "the old log failed its check ({why}) and was kept as {}",
                        aside.display()
                    ),
                )?;
                fresh
            }
        };
        if log.seq == 0 {
            log.append("log_started", "audit log created")?;
        }
        Ok(log)
    }

    pub fn append(&mut self, kind: &str, detail: &str) -> Result<()> {
        let mut e = Entry {
            seq: self.seq + 1,
            at: crate::unix_secs(),
            kind: kind.into(),
            detail: detail.chars().take(2000).collect(),
            prev: self.last.clone(),
            mac: String::new(),
        };
        e.mac = checksum(&self.key, &e);
        let mut line = serde_json::to_string(&e)?;
        line.push('\n');
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        file.write_all(line.as_bytes())?;
        file.sync_data()?;
        (self.seq, self.last) = (e.seq, e.mac);
        Ok(())
    }
}

/// For `aegisd audit verify`.
pub fn verify_file(
    state: &crate::state::StateDir,
    expect_last: Option<&str>,
) -> Result<Result<Verified, Broken>> {
    let key = state.integrity_key()?;
    let text = fs::read_to_string(state.file(FILE)).context("no audit log yet")?;
    Ok(verify_text(&key, &text, expect_last))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make(key: &[u8], n: u64) -> String {
        let (mut prev, mut out) = (GENESIS.to_string(), String::new());
        for seq in 1..=n {
            let mut e = Entry {
                seq,
                at: 100 + seq,
                kind: "k".into(),
                detail: format!("d{seq}"),
                prev: prev.clone(),
                mac: String::new(),
            };
            e.mac = checksum(key, &e);
            prev = e.mac.clone();
            out.push_str(&serde_json::to_string(&e).unwrap());
            out.push('\n');
        }
        out
    }

    #[test]
    fn a_clean_log_verifies() {
        let v = verify_text(b"key-key-key-key-1", &make(b"key-key-key-key-1", 5), None).unwrap();
        assert_eq!(v.entries, 5);
    }

    #[test]
    fn changing_removing_or_swapping_a_line_is_found() {
        let key = b"key-key-key-key-1";
        let text = make(key, 5);
        let edited = text.replace("d3", "dX");
        assert!(matches!(
            verify_text(key, &edited, None),
            Err(Broken::At { line: 3, .. })
        ));
        let lines: Vec<&str> = text.lines().collect();
        let removed = [lines[0], lines[1], lines[3], lines[4]].join("\n");
        assert!(matches!(
            verify_text(key, &removed, None),
            Err(Broken::At { line: 3, .. })
        ));
        let swapped = [lines[0], lines[2], lines[1], lines[3], lines[4]].join("\n");
        assert!(verify_text(key, &swapped, None).is_err());
        // A different key cannot produce lines that pass.
        assert!(verify_text(b"another-key-here!", &text, None).is_err());
    }

    #[test]
    fn cutting_the_end_is_found_with_a_recorded_checksum() {
        let key = b"key-key-key-key-1";
        let full = make(key, 5);
        let last = verify_text(key, &full, None).unwrap().last;
        let cut: String = full.lines().take(3).map(|l| format!("{l}\n")).collect();
        assert!(
            verify_text(key, &cut, None).is_ok(),
            "the file alone cannot tell"
        );
        assert!(matches!(
            verify_text(key, &cut, Some(&last)),
            Err(Broken::Truncated { .. })
        ));
        assert!(verify_text(key, &full, Some(&last)).is_ok());
    }

    #[test]
    fn open_continues_the_chain_and_sets_a_broken_log_aside() {
        let dir = tempfile::tempdir().unwrap();
        let state = crate::state::StateDir(dir.path().to_path_buf());
        let mut log = AuditLog::open(&state).unwrap();
        log.append("incident", "one").unwrap();
        drop(log);
        let mut log = AuditLog::open(&state).unwrap();
        log.append("incident", "two").unwrap();
        let v = verify_file(&state, None).unwrap().unwrap();
        assert_eq!(v.entries, 3);
        let path = state.file(FILE);
        fs::write(
            &path,
            fs::read_to_string(&path).unwrap().replace("one", "uno"),
        )
        .unwrap();
        assert!(verify_file(&state, None).unwrap().is_err());
        let log = AuditLog::open(&state).unwrap();
        drop(log);
        assert!(verify_file(&state, None).unwrap().is_ok());
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("log_replaced"));
    }
}
