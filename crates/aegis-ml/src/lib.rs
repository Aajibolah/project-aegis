//! Streaming anomaly detection: Half-Space Trees plus Welford variance.

pub mod detector;
pub mod forest;
pub mod hst;
pub mod welford;

pub use detector::{Detector, Scores};
