//! The Aegis daemon: engine, persisted state and local API.

pub mod api;
pub mod engine;
pub mod run;
pub mod state;

pub use engine::{Engine, Incident, IncidentStatus, Mode};
pub use state::StateDir;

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
