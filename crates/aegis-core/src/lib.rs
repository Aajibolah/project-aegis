//! Platform-independent types, feature extraction and policy rules.

pub mod entropy;
pub mod features;
pub mod rules;
pub mod types;

pub use features::{FeatureVector, Model, ProcessWindow, DIMS};
pub use rules::is_protected_path;
pub use rules::Rules;
pub use types::{EventKind, ProcessKey, SecurityEvent, ThreatTier};
