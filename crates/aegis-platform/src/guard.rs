//! Who the inline guard should act on.
//!
//! The engine writes this table as it learns about suspicious processes; the
//! kernel-facing thread reads it on every file open, so a lookup must be cheap
//! and must never block for long.

use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

use aegis_core::ProcessKey;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardMode {
    /// Keep a safe copy of each file the process opens, then let it proceed.
    Vault,
    /// Refuse the open. For processes that are being, or have been, contained.
    Deny,
}

/// Shared between the engine and the sensor thread.
#[derive(Clone, Default)]
pub struct GuardTable(Arc<RwLock<HashMap<u32, (ProcessKey, GuardMode)>>>);

impl GuardTable {
    pub fn set(&self, process: ProcessKey, mode: GuardMode) {
        self.0
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(process.pid, (process, mode));
    }

    pub fn clear(&self, process: ProcessKey) {
        let mut map = self.0.write().unwrap_or_else(|p| p.into_inner());
        // A reused pid belongs to another process; leave its entry alone.
        if map.get(&process.pid).is_some_and(|(k, _)| *k == process) {
            map.remove(&process.pid);
        }
    }

    /// The entry for a pid, if any. The caller must check that the process is
    /// still the one that was recorded, because pids are reused.
    pub fn get(&self, pid: u32) -> Option<(ProcessKey, GuardMode)> {
        self.0
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .get(&pid)
            .copied()
    }

    pub fn retain(&self, mut keep: impl FnMut(&ProcessKey) -> bool) {
        self.0
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|_, (k, _)| keep(k));
    }

    pub fn len(&self) -> usize {
        self.0.read().unwrap_or_else(|p| p.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(pid: u32, start: u64) -> ProcessKey {
        ProcessKey {
            pid,
            start_time: start,
        }
    }

    #[test]
    fn entries_are_per_process_and_survive_pid_reuse() {
        let t = GuardTable::default();
        t.set(key(10, 1), GuardMode::Vault);
        assert_eq!(t.get(10), Some((key(10, 1), GuardMode::Vault)));
        t.set(key(10, 1), GuardMode::Deny);
        assert_eq!(t.get(10).unwrap().1, GuardMode::Deny);
        // Clearing an old process must not clear a newer one with the same pid.
        t.set(key(10, 2), GuardMode::Vault);
        t.clear(key(10, 1));
        assert_eq!(t.get(10), Some((key(10, 2), GuardMode::Vault)));
        t.clear(key(10, 2));
        assert!(t.is_empty());
    }

    #[test]
    fn retain_drops_what_the_engine_no_longer_tracks() {
        let t = GuardTable::default();
        t.set(key(1, 1), GuardMode::Vault);
        t.set(key(2, 1), GuardMode::Deny);
        t.retain(|k| k.pid == 2);
        assert_eq!(t.len(), 1);
        assert!(t.get(1).is_none());
    }
}
