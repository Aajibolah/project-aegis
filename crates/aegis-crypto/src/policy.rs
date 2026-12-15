//! Signed policy: a rules file that agents accept only if the operator signed it.
//!
//! A fleet server can store and hand out policy, but it holds no signing key,
//! so a hacked server cannot change what the agents do. Each policy carries a
//! version that must go up, so an old signed policy cannot be replayed to
//! undo a newer one.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

const CONTEXT: &[u8] = b"aegis-policy-v1\0";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("policy is malformed")]
    Malformed,
    #[error("policy signature does not match the operator key")]
    BadSignature,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyBody {
    /// Must be higher than the version an agent already applied.
    pub version: u64,
    pub issued_at: u64,
    /// The rules file, as text.
    pub rules_toml: String,
}

/// The signature covers `payload` exactly as transmitted.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedPolicy {
    pub payload: String,
    pub signature: String,
}

impl SignedPolicy {
    pub fn sign(key: &SigningKey, version: u64, issued_at: u64, rules_toml: &str) -> Self {
        let payload = serde_json::to_string(&PolicyBody {
            version,
            issued_at,
            rules_toml: rules_toml.into(),
        })
        .expect("plain struct serializes");
        let message = [CONTEXT, payload.as_bytes()].concat();
        let signature = hex::encode(key.sign(&message).to_bytes());
        Self { payload, signature }
    }

    pub fn verify(&self, key: &VerifyingKey) -> Result<PolicyBody, PolicyError> {
        let mut bytes = [0u8; 64];
        hex::decode_to_slice(&self.signature, &mut bytes).map_err(|_| PolicyError::Malformed)?;
        key.verify_strict(
            &[CONTEXT, self.payload.as_bytes()].concat(),
            &Signature::from_bytes(&bytes),
        )
        .map_err(|_| PolicyError::BadSignature)?;
        serde_json::from_str(&self.payload).map_err(|_| PolicyError::Malformed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::OsRng;

    #[test]
    fn only_the_operator_can_sign_and_edits_are_found() {
        let key = SigningKey::generate(&mut OsRng);
        let policy = SignedPolicy::sign(&key, 3, 100, "streak_threshold = 4\n");
        let body = policy.verify(&key.verifying_key()).unwrap();
        assert_eq!(
            (body.version, body.rules_toml.as_str()),
            (3, "streak_threshold = 4\n")
        );
        let other = SigningKey::generate(&mut OsRng);
        assert_eq!(
            policy.verify(&other.verifying_key()),
            Err(PolicyError::BadSignature)
        );
        let edited = SignedPolicy {
            payload: policy.payload.replace("= 4", "= 1"),
            ..policy.clone()
        };
        assert_eq!(
            edited.verify(&key.verifying_key()),
            Err(PolicyError::BadSignature)
        );
        // A token signed for unlocking is not a policy.
        let token = crate::UnlockToken::issue(&key, "x", "m", 1, 60);
        let as_policy = SignedPolicy {
            payload: token.payload,
            signature: token.signature,
        };
        assert!(as_policy.verify(&key.verifying_key()).is_err());
    }
}
