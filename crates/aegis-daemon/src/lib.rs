//! The Aegis daemon: engine, persisted state and local API.

pub mod api;
pub mod audit;
pub mod decoys;
pub mod engine;
pub mod exempt;
pub mod fleet;
pub mod notify;
pub mod oidc;
pub mod run;
pub mod state;
pub mod telemetry;

pub use engine::{Engine, Incident, IncidentKind, IncidentStatus, Mode};
pub use state::{generate_keys, KeySource, StateDir};

pub fn unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

pub fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}
