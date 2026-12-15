//! Signed commands that release containment.

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};

use crate::sshsig::{self, SshKey};

/// Longest lifetime a token may claim.
pub const MAX_LIFETIME_SECS: u64 = 3600;
const CLOCK_SKEW_SECS: u64 = 120;
/// A different context, so a token signed to release an incident can never be
/// replayed as an approval of the program behind it, or the other way round.
const EXEMPT_CONTEXT: &[u8] = b"aegis-exempt-v1\0";
const CONTEXT: &[u8] = b"aegis-unlock-v1\0";

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum TokenError {
    #[error("token is malformed")]
    Malformed,
    #[error("signature does not match the operator key")]
    BadSignature,
    #[error("token was issued for a different machine")]
    WrongMachine,
    #[error("token was issued for a different incident")]
    WrongIncident,
    #[error("token has expired")]
    Expired,
    #[error("token is dated in the future or claims too long a lifetime")]
    BadLifetime,
    #[error("token has already been used")]
    Replayed,
    #[error("SSH signature refused: {0}")]
    Ssh(sshsig::SshError),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UnlockRequest {
    pub incident_id: String,
    pub machine_id: String,
    pub issued_at: u64,
    pub expires_at: u64,
    pub nonce: String,
}

/// The signature covers `payload` exactly as transmitted.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlockToken {
    pub payload: String,
    pub signature: String,
}

fn message(context: &[u8], payload: &str) -> Vec<u8> {
    [context, payload.as_bytes()].concat()
}

impl UnlockToken {
    pub fn issue(
        key: &SigningKey,
        incident_id: &str,
        machine_id: &str,
        now: u64,
        lifetime: u64,
    ) -> Self {
        Self::sign(CONTEXT, key, incident_id, machine_id, now, lifetime)
    }

    /// A token that approves the program behind an incident as safe.
    pub fn issue_exempt(
        key: &SigningKey,
        incident_id: &str,
        machine_id: &str,
        now: u64,
        lifetime: u64,
    ) -> Self {
        Self::sign(EXEMPT_CONTEXT, key, incident_id, machine_id, now, lifetime)
    }

    fn sign(
        context: &[u8],
        key: &SigningKey,
        incident_id: &str,
        machine_id: &str,
        now: u64,
        lifetime: u64,
    ) -> Self {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let request = UnlockRequest {
            incident_id: incident_id.into(),
            machine_id: machine_id.into(),
            issued_at: now,
            expires_at: now + lifetime.min(MAX_LIFETIME_SECS),
            nonce: hex::encode(nonce),
        };
        let payload = serde_json::to_string(&request).expect("plain struct serializes");
        let signature = hex::encode(key.sign(&message(context, &payload)).to_bytes());
        Self { payload, signature }
    }

    /// Checks signature and lifetime without consuming the token.
    pub fn verify(
        &self,
        key: &VerifyingKey,
        machine_id: &str,
        now: u64,
    ) -> Result<UnlockRequest, TokenError> {
        self.check(CONTEXT, key, &[], machine_id, now)
    }

    /// Like `verify`, but a signature from one of the SSH keys (including a
    /// hardware key) is accepted too.
    pub fn verify_with(
        &self,
        key: &VerifyingKey,
        ssh: &[SshKey],
        machine_id: &str,
        now: u64,
    ) -> Result<UnlockRequest, TokenError> {
        self.check(CONTEXT, key, ssh, machine_id, now)
    }

    /// The same, for a token made with `issue_exempt`.
    pub fn verify_exempt_with(
        &self,
        key: &VerifyingKey,
        ssh: &[SshKey],
        machine_id: &str,
        now: u64,
    ) -> Result<UnlockRequest, TokenError> {
        self.check(EXEMPT_CONTEXT, key, ssh, machine_id, now)
    }

    /// A fresh request to be signed elsewhere, such as by `ssh-keygen -Y sign`
    /// with a hardware key. Returns the payload text to sign.
    pub fn new_payload(incident_id: &str, machine_id: &str, now: u64, lifetime: u64) -> String {
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        serde_json::to_string(&UnlockRequest {
            incident_id: incident_id.into(),
            machine_id: machine_id.into(),
            issued_at: now,
            expires_at: now + lifetime.min(MAX_LIFETIME_SECS),
            nonce: hex::encode(nonce),
        })
        .expect("plain struct serializes")
    }

    /// Wraps a payload and an armored SSH signature of it as a token.
    pub fn from_ssh(payload: String, armored_signature: String) -> Self {
        Self {
            payload,
            signature: armored_signature,
        }
    }

    /// The SSH namespaces the two purposes must be signed under.
    pub const NS_UNLOCK: &'static str = "aegis-unlock-v1";
    pub const NS_EXEMPT: &'static str = "aegis-exempt-v1";

    /// Like `verify`, for a token made with `issue_exempt`.
    pub fn verify_exempt(
        &self,
        key: &VerifyingKey,
        machine_id: &str,
        now: u64,
    ) -> Result<UnlockRequest, TokenError> {
        self.check(EXEMPT_CONTEXT, key, &[], machine_id, now)
    }

    fn check(
        &self,
        context: &[u8],
        key: &VerifyingKey,
        ssh: &[SshKey],
        machine_id: &str,
        now: u64,
    ) -> Result<UnlockRequest, TokenError> {
        if sshsig::is_ssh_signature(&self.signature) {
            let namespace = if context == EXEMPT_CONTEXT {
                Self::NS_EXEMPT
            } else {
                Self::NS_UNLOCK
            };
            sshsig::verify(ssh, namespace, self.payload.as_bytes(), &self.signature)
                .map_err(TokenError::Ssh)?;
        } else {
            let mut bytes = [0u8; 64];
            hex::decode_to_slice(&self.signature, &mut bytes).map_err(|_| TokenError::Malformed)?;
            key.verify_strict(
                &message(context, &self.payload),
                &Signature::from_bytes(&bytes),
            )
            .map_err(|_| TokenError::BadSignature)?;
        }
        let r: UnlockRequest =
            serde_json::from_str(&self.payload).map_err(|_| TokenError::Malformed)?;
        if r.machine_id != machine_id {
            return Err(TokenError::WrongMachine);
        }
        if r.issued_at > now + CLOCK_SKEW_SECS
            || r.expires_at < r.issued_at
            || r.expires_at - r.issued_at > MAX_LIFETIME_SECS
        {
            return Err(TokenError::BadLifetime);
        }
        if now > r.expires_at {
            return Err(TokenError::Expired);
        }
        Ok(r)
    }
}

/// Nonces of accepted tokens, kept until they would have expired anyway.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UsedNonces(BTreeMap<String, u64>);

impl UsedNonces {
    pub fn consume(&mut self, request: &UnlockRequest, now: u64) -> Result<(), TokenError> {
        self.0.retain(|_, expires| *expires >= now);
        if self
            .0
            .insert(request.nonce.clone(), request.expires_at)
            .is_some()
        {
            return Err(TokenError::Replayed);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OperatorKeys;

    #[test]
    fn accepts_valid_and_rejects_everything_else() {
        let keys = OperatorKeys::generate();
        let public = keys.signing.verifying_key();
        let token = UnlockToken::issue(&keys.signing, "inc-1", "host-a", 1000, 300);

        let request = token.verify(&public, "host-a", 1100).unwrap();
        assert_eq!(request.incident_id, "inc-1");
        assert_eq!(
            token.verify(&public, "host-b", 1100),
            Err(TokenError::WrongMachine)
        );
        assert_eq!(
            token.verify(&public, "host-a", 2000),
            Err(TokenError::Expired)
        );
        assert_eq!(
            token.verify(&public, "host-a", 10),
            Err(TokenError::BadLifetime)
        );
        let other = OperatorKeys::generate().signing.verifying_key();
        assert_eq!(
            token.verify(&other, "host-a", 1100),
            Err(TokenError::BadSignature)
        );
        let mut tampered = token.clone();
        tampered.payload = tampered.payload.replace("inc-1", "inc-2");
        assert_eq!(
            tampered.verify(&public, "host-a", 1100),
            Err(TokenError::BadSignature)
        );

        let mut used = UsedNonces::default();
        used.consume(&request, 1100).unwrap();
        assert_eq!(used.consume(&request, 1101), Err(TokenError::Replayed));
    }

    #[test]
    fn an_unlock_token_is_not_an_approval_and_the_reverse() {
        let keys = OperatorKeys::generate();
        let public = keys.signing.verifying_key();
        let unlock = UnlockToken::issue(&keys.signing, "inc-1", "host-a", 1000, 300);
        let approve = UnlockToken::issue_exempt(&keys.signing, "inc-1", "host-a", 1000, 300);
        assert!(unlock.verify(&public, "host-a", 1100).is_ok());
        assert!(approve.verify_exempt(&public, "host-a", 1100).is_ok());
        assert_eq!(
            unlock.verify_exempt(&public, "host-a", 1100),
            Err(TokenError::BadSignature)
        );
        assert_eq!(
            approve.verify(&public, "host-a", 1100),
            Err(TokenError::BadSignature)
        );
    }
}
