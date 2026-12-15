//! Operator approval from an SSH key, including a hardware key.
//!
//! `ssh-keygen -Y sign` produces an SSHSIG signature. With a FIDO2 key
//! (`ssh-keygen -t ed25519-sk`, a YubiKey or similar) the private key never
//! leaves the device, and each signature needs a touch. Aegis checks that
//! signature itself; it does not call ssh.
//!
//! Supported: `ssh-ed25519` and `sk-ssh-ed25519@openssh.com`. For hardware keys
//! the "user present" flag (the touch) must be set. Other key types (RSA,
//! ECDSA, `sk-ecdsa`) are refused rather than half-checked.
//!
//! The signature is made over the token's payload with the namespace that
//! names its purpose (`aegis-unlock-v1` or `aegis-exempt-v1`), so one cannot
//! stand in for the other.

use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256, Sha512};

const MAGIC: &[u8] = b"SSHSIG";
const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----";
const END: &str = "-----END SSH SIGNATURE-----";
const PLAIN: &str = "ssh-ed25519";
const SK: &str = "sk-ssh-ed25519@openssh.com";
const FLAG_USER_PRESENT: u8 = 0x01;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SshError {
    #[error("not a valid SSH public key line")]
    BadKey,
    #[error("not a valid SSH signature")]
    BadSignature,
    #[error("this kind of SSH key is not supported (use ed25519 or ed25519-sk)")]
    Unsupported,
    #[error("the signature was made with a key that is not authorized")]
    UnknownKey,
    #[error("the signature was made for a different purpose")]
    WrongNamespace,
    #[error("the hardware key was not touched (user presence flag is not set)")]
    NotTouched,
    #[error("the signature does not match")]
    Mismatch,
}

/// An authorized SSH public key, as one line of an `authorized_keys`-style file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshKey {
    blob: Vec<u8>,
    pub comment: String,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }
    fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    fn string(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    fn byte(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn done(&self) -> bool {
        self.0.is_empty()
    }
}

fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u32).to_be_bytes());
    out.extend(bytes);
}

/// The key a blob holds: its type, the 32 key bytes and (for hardware keys) the application.
fn parse_blob(blob: &[u8]) -> Result<(String, VerifyingKey, Option<Vec<u8>>), SshError> {
    let mut r = Reader(blob);
    let kind = std::str::from_utf8(r.string().ok_or(SshError::BadKey)?)
        .map_err(|_| SshError::BadKey)?
        .to_string();
    let key: [u8; 32] = r
        .string()
        .and_then(|k| k.try_into().ok())
        .ok_or(SshError::BadKey)?;
    let app = match kind.as_str() {
        PLAIN => None,
        SK => Some(r.string().ok_or(SshError::BadKey)?.to_vec()),
        _ => return Err(SshError::Unsupported),
    };
    if !r.done() {
        return Err(SshError::BadKey);
    }
    let key = VerifyingKey::from_bytes(&key).map_err(|_| SshError::BadKey)?;
    Ok((kind, key, app))
}

impl SshKey {
    /// Reads `ssh-ed25519 AAAA... comment` or the `sk-ssh-ed25519@openssh.com` form.
    pub fn parse(line: &str) -> Result<Self, SshError> {
        let mut parts = line.split_whitespace();
        // Options may come first in an authorized_keys file; this takes the
        // plain `type base64 [comment]` form that `ssh-keygen` writes to .pub files.
        let kind = parts.next().ok_or(SshError::BadKey)?;
        let b64 = parts.next().ok_or(SshError::BadKey)?;
        let blob = STANDARD.decode(b64).map_err(|_| SshError::BadKey)?;
        let (found, _, _) = parse_blob(&blob)?;
        if found != kind {
            return Err(SshError::BadKey);
        }
        Ok(Self {
            blob,
            comment: parts.collect::<Vec<_>>().join(" "),
        })
    }

    /// Reads every key in a file; blank lines and `#` comments are skipped.
    pub fn parse_file(text: &str) -> Result<Vec<Self>, SshError> {
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(Self::parse)
            .collect()
    }
}

fn unarmor(text: &str) -> Result<Vec<u8>, SshError> {
    let text = text.trim();
    let body = text
        .strip_prefix(BEGIN)
        .and_then(|t| t.strip_suffix(END))
        .ok_or(SshError::BadSignature)?;
    let joined: String = body.split_whitespace().collect();
    STANDARD.decode(joined).map_err(|_| SshError::BadSignature)
}

/// True when a token's signature field holds an SSH signature.
pub fn is_ssh_signature(text: &str) -> bool {
    text.trim_start().starts_with(BEGIN)
}

/// Checks `armored` as a signature over `message` made for `namespace` by one
/// of `allowed`. Returns the comment of the key that signed.
pub fn verify(
    allowed: &[SshKey],
    namespace: &str,
    message: &[u8],
    armored: &str,
) -> Result<String, SshError> {
    let raw = unarmor(armored)?;
    let mut r = Reader(&raw);
    if r.take(MAGIC.len()) != Some(MAGIC) || r.u32() != Some(1) {
        return Err(SshError::BadSignature);
    }
    let blob = r.string().ok_or(SshError::BadSignature)?;
    let ns = r.string().ok_or(SshError::BadSignature)?;
    let reserved = r.string().ok_or(SshError::BadSignature)?;
    let hash_name = r.string().ok_or(SshError::BadSignature)?;
    let sig_blob = r.string().ok_or(SshError::BadSignature)?;
    if !r.done() {
        return Err(SshError::BadSignature);
    }
    if ns != namespace.as_bytes() {
        return Err(SshError::WrongNamespace);
    }
    let allowed_key = allowed
        .iter()
        .find(|k| k.blob == blob)
        .ok_or(SshError::UnknownKey)?;
    let (kind, key, app) = parse_blob(blob)?;

    let digest: Vec<u8> = match hash_name {
        b"sha256" => Sha256::digest(message).to_vec(),
        b"sha512" => Sha512::digest(message).to_vec(),
        _ => return Err(SshError::Unsupported),
    };
    let mut signed = Vec::from(MAGIC);
    put(&mut signed, ns);
    put(&mut signed, reserved);
    put(&mut signed, hash_name);
    put(&mut signed, &digest);

    let mut s = Reader(sig_blob);
    let sig_kind = s.string().ok_or(SshError::BadSignature)?;
    let sig: [u8; 64] = s
        .string()
        .and_then(|b| b.try_into().ok())
        .ok_or(SshError::BadSignature)?;
    if sig_kind != kind.as_bytes() {
        return Err(SshError::BadSignature);
    }
    let data = match app {
        None => {
            if !s.done() {
                return Err(SshError::BadSignature);
            }
            signed
        }
        Some(app) => {
            let flags = s.byte().ok_or(SshError::BadSignature)?;
            let counter = s.u32().ok_or(SshError::BadSignature)?;
            if !s.done() {
                return Err(SshError::BadSignature);
            }
            if flags & FLAG_USER_PRESENT == 0 {
                return Err(SshError::NotTouched);
            }
            let mut d = Sha256::digest(&app).to_vec();
            d.push(flags);
            d.extend(counter.to_be_bytes());
            d.extend(Sha256::digest(&signed));
            d
        }
    };
    key.verify_strict(&data, &Signature::from_bytes(&sig))
        .map_err(|_| SshError::Mismatch)?;
    Ok(allowed_key.comment.clone())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;

    fn pub_blob(key: &SigningKey, app: Option<&str>) -> Vec<u8> {
        let mut b = Vec::new();
        put(
            &mut b,
            if app.is_some() {
                SK.as_bytes()
            } else {
                PLAIN.as_bytes()
            },
        );
        put(&mut b, key.verifying_key().as_bytes());
        if let Some(a) = app {
            put(&mut b, a.as_bytes());
        }
        b
    }

    fn line(blob: &[u8], kind: &str) -> String {
        format!("{kind} {} me@laptop", STANDARD.encode(blob))
    }

    fn armor(raw: &[u8]) -> String {
        format!("{BEGIN}\n{}\n{END}\n", STANDARD.encode(raw))
    }

    /// Builds an SSHSIG the way ssh-keygen does.
    fn sign(key: &SigningKey, app: Option<&str>, ns: &str, msg: &[u8], flags: u8) -> String {
        let blob = pub_blob(key, app);
        let mut signed = Vec::from(MAGIC);
        put(&mut signed, ns.as_bytes());
        put(&mut signed, b"");
        put(&mut signed, b"sha512");
        put(&mut signed, &Sha512::digest(msg));
        let (kind, data, tail) = match app {
            None => (PLAIN, signed, Vec::new()),
            Some(a) => {
                let mut d = Sha256::digest(a.as_bytes()).to_vec();
                d.push(flags);
                d.extend(7u32.to_be_bytes());
                d.extend(Sha256::digest(&signed));
                let mut tail = vec![flags];
                tail.extend(7u32.to_be_bytes());
                (SK, d, tail)
            }
        };
        let mut sig_blob = Vec::new();
        put(&mut sig_blob, kind.as_bytes());
        put(&mut sig_blob, &key.sign(&data).to_bytes());
        sig_blob.extend(tail);
        let mut raw = Vec::from(MAGIC);
        raw.extend(1u32.to_be_bytes());
        put(&mut raw, &blob);
        put(&mut raw, ns.as_bytes());
        put(&mut raw, b"");
        put(&mut raw, b"sha512");
        put(&mut raw, &sig_blob);
        armor(&raw)
    }

    #[test]
    fn a_plain_ssh_key_signature_verifies() {
        let key = SigningKey::generate(&mut OsRng);
        let allowed = [SshKey::parse(&line(&pub_blob(&key, None), PLAIN)).unwrap()];
        let sig = sign(&key, None, "aegis-unlock-v1", b"payload", 0);
        assert_eq!(
            verify(&allowed, "aegis-unlock-v1", b"payload", &sig).unwrap(),
            "me@laptop"
        );
        assert_eq!(
            verify(&allowed, "aegis-unlock-v1", b"other", &sig),
            Err(SshError::Mismatch)
        );
        assert_eq!(
            verify(&allowed, "aegis-exempt-v1", b"payload", &sig),
            Err(SshError::WrongNamespace)
        );
        let stranger = SigningKey::generate(&mut OsRng);
        let theirs = sign(&stranger, None, "aegis-unlock-v1", b"payload", 0);
        assert_eq!(
            verify(&allowed, "aegis-unlock-v1", b"payload", &theirs),
            Err(SshError::UnknownKey)
        );
    }

    #[test]
    fn a_hardware_key_needs_the_touch() {
        let key = SigningKey::generate(&mut OsRng);
        let allowed = [SshKey::parse(&line(&pub_blob(&key, Some("ssh:")), SK)).unwrap()];
        let touched = sign(&key, Some("ssh:"), "aegis-unlock-v1", b"p", 0x01);
        assert!(verify(&allowed, "aegis-unlock-v1", b"p", &touched).is_ok());
        let untouched = sign(&key, Some("ssh:"), "aegis-unlock-v1", b"p", 0x00);
        assert_eq!(
            verify(&allowed, "aegis-unlock-v1", b"p", &untouched),
            Err(SshError::NotTouched)
        );
    }

    #[test]
    fn garbage_and_other_key_types_are_refused() {
        assert_eq!(
            SshKey::parse("ssh-rsa AAAAB3NzaC1yc2E me"),
            Err(SshError::BadKey)
        );
        assert!(verify(&[], "n", b"m", "hello").is_err());
        assert!(verify(&[], "n", b"m", &armor(b"SSHSIG")).is_err());
        assert!(is_ssh_signature(&format!("\n{BEGIN}\nabc")));
        assert!(!is_ssh_signature("deadbeef"));
    }

    /// The real thing: a signature made by OpenSSH itself. Skipped when
    /// `ssh-keygen` is not installed.
    #[test]
    fn openssh_signatures_verify() {
        use std::process::Command;
        let dir = tempfile::tempdir().unwrap();
        let key = dir.path().join("k");
        let made = Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-C", "test-key", "-f"])
            .arg(&key)
            .status();
        if !matches!(made, Ok(s) if s.success()) {
            eprintln!("ssh-keygen not available; skipping");
            return;
        }
        let payload = dir.path().join("payload");
        std::fs::write(&payload, b"{\"hello\":\"world\"}").unwrap();
        let ok = Command::new("ssh-keygen")
            .args(["-Y", "sign", "-n", "aegis-unlock-v1", "-f"])
            .arg(&key)
            .arg(&payload)
            .status()
            .unwrap()
            .success();
        assert!(ok);
        let sig = std::fs::read_to_string(dir.path().join("payload.sig")).unwrap();
        let public = std::fs::read_to_string(dir.path().join("k.pub")).unwrap();
        let allowed = SshKey::parse_file(&public).unwrap();
        assert_eq!(
            verify(&allowed, "aegis-unlock-v1", b"{\"hello\":\"world\"}", &sig).unwrap(),
            "test-key"
        );
    }
}
