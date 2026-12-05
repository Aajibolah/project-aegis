use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::types::ThreatTier;

#[derive(Debug, thiserror::Error)]
pub enum RulesError {
    #[error("invalid rules file: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid rules: {0}")]
    Invalid(&'static str),
}

/// Tunable policy. Defaults mirror `policy/default-rules.toml`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default, deny_unknown_fields)]
pub struct Rules {
    /// Scores below this are benign and train the baseline.
    pub benign_below: f64,
    pub tier1_at: f64,
    pub tier2_at: f64,
    pub tier3_at: f64,
    /// Anomalous events from one process needed before containment.
    pub streak_threshold: u32,
    /// Samples each model must learn before it may trigger anything.
    pub warmup_events: u64,
    /// Length of the per-process sliding window.
    pub window_ms: u64,
    /// Executable names that are never contained.
    pub exempt_processes: Vec<String>,
}

impl Default for Rules {
    fn default() -> Self {
        Self {
            benign_below: 0.35,
            tier1_at: 0.50,
            tier2_at: 0.75,
            tier3_at: 0.90,
            streak_threshold: 3,
            warmup_events: 2000,
            window_ms: 10_000,
            exempt_processes: [
                "systemd",
                "init",
                "sshd",
                "aegisd",
                "dbus-daemon",
                "journald",
                "systemd-journald",
            ]
            .map(String::from)
            .to_vec(),
        }
    }
}

impl Rules {
    pub fn from_toml(text: &str) -> Result<Self, RulesError> {
        let rules: Rules = toml::from_str(text)?;
        rules.validate()?;
        Ok(rules)
    }

    pub fn validate(&self) -> Result<(), RulesError> {
        let ordered = 0.0 < self.benign_below
            && self.benign_below <= self.tier1_at
            && self.tier1_at < self.tier2_at
            && self.tier2_at < self.tier3_at
            && self.tier3_at <= 1.0;
        if !ordered {
            return Err(RulesError::Invalid(
                "thresholds must satisfy 0 < benign <= tier1 < tier2 < tier3 <= 1",
            ));
        }
        if self.streak_threshold == 0 {
            return Err(RulesError::Invalid("streak_threshold must be at least 1"));
        }
        if self.window_ms < 1000 {
            return Err(RulesError::Invalid("window_ms must be at least 1000"));
        }
        Ok(())
    }

    pub fn tier_for(&self, score: f64) -> ThreatTier {
        if score >= self.tier3_at {
            ThreatTier::Lockdown
        } else if score >= self.tier2_at {
            ThreatTier::TransportWrap
        } else if score >= self.tier1_at {
            ThreatTier::ShadowQuarantine
        } else {
            ThreatTier::Clean
        }
    }

    pub fn is_exempt(&self, binary: &Path) -> bool {
        binary
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|name| self.exempt_processes.iter().any(|e| e == name))
    }
}

/// Directories whose contents Aegis never modifies.
const PROTECTED: &[&str] = &[
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib64",
    "/proc",
    "/sbin",
    "/sys",
    "/usr",
    "/var/lib/aegis",
    "/System",
    "/Library",
    "c:/windows",
    "c:/program files",
    "c:/program files (x86)",
    "c:/programdata",
];

/// True for paths that must never be sealed. Pass a canonicalized path.
pub fn is_protected_path(path: &Path) -> bool {
    let mut text = path.to_string_lossy().replace('\\', "/");
    if let Some(stripped) = text.strip_prefix("//?/") {
        text = stripped.to_string();
    }
    let windows = text.as_bytes().get(1) == Some(&b':');
    if windows {
        text = text.to_ascii_lowercase();
    }
    if text.ends_with(".wal") || text.ends_with(".aegis-lock") {
        return true;
    }
    let candidate = PathBuf::from(&text);
    // A filesystem root is protected too.
    if candidate.parent().is_none() || text == "/" || (windows && text.len() <= 3) {
        return true;
    }
    PROTECTED.iter().any(|p| candidate.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shipped_rules_match_defaults() {
        let text = include_str!("../../../policy/default-rules.toml");
        assert_eq!(Rules::from_toml(text).unwrap(), Rules::default());
    }

    #[test]
    fn rejects_bad_thresholds_and_unknown_keys() {
        assert!(Rules::from_toml("tier2_at = 0.2").is_err());
        assert!(Rules::from_toml("streak_threshold = 0").is_err());
        assert!(Rules::from_toml("tier_one = 0.5").is_err());
    }

    #[test]
    fn tiers() {
        let r = Rules::default();
        assert_eq!(r.tier_for(0.49), ThreatTier::Clean);
        assert_eq!(r.tier_for(0.50), ThreatTier::ShadowQuarantine);
        assert_eq!(r.tier_for(0.75), ThreatTier::TransportWrap);
        assert_eq!(r.tier_for(0.90), ThreatTier::Lockdown);
    }

    #[test]
    fn protected_paths() {
        for p in [
            "/etc/passwd",
            "/usr/bin/ls",
            "/",
            r"C:\WINDOWS\system32\a.dll",
            r"\\?\C:\Windows\x",
            "/home/a/db.wal",
        ] {
            assert!(is_protected_path(Path::new(p)), "{p}");
        }
        for p in [
            "/home/a/report.docx",
            "/etcetera/file",
            r"C:\Users\a\file.txt",
            "/tmp/x",
        ] {
            assert!(!is_protected_path(Path::new(p)), "{p}");
        }
    }
}
