//! Platform-independent types, feature extraction and policy rules.

pub mod dns;
pub mod entropy;
pub mod features;
pub mod rules;
pub mod signals;
pub mod snapshot;
pub mod ssh;
pub mod tls;
pub mod types;

pub use features::{FeatureVector, Model, ProcessWindow, DIMS};
pub use rules::is_protected_path;
pub use rules::{Egress, Exempt, Notify, Rules, Telemetry};
pub use types::{EventKind, ProcessIdentity, ProcessKey, SecurityEvent, ThreatTier};
