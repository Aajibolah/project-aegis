//! Key files. Secrets belong to the operator and should be moved off the
//! protected machine; the daemon only needs the public halves.

use std::{fs, io::Write, path::Path};

use ed25519_dalek::{SigningKey, VerifyingKey};
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("cannot access key file {0}: {1}")]
    Io(String, std::io::Error),
    #[error("key file {0} does not contain a valid key")]
    Invalid(String),
}

/// Signs unlock tokens.
pub struct OperatorKeys {
    pub signing: SigningKey,
}

/// Opens sealed files.
pub struct RecoveryKeys {
    pub secret: StaticSecret,
}

impl OperatorKeys {
    pub fn generate() -> Self {
        Self {
            signing: SigningKey::generate(&mut OsRng),
        }
    }

    pub fn save(&self, secret: &Path, public: &Path) -> Result<(), KeyError> {
        write_secret(secret, &Zeroizing::new(self.signing.to_bytes()))?;
        write_public(public, self.signing.verifying_key().as_bytes())
    }

    pub fn load(secret: &Path) -> Result<Self, KeyError> {
        Ok(Self {
            signing: SigningKey::from_bytes(&*read_key(secret)?),
        })
    }

    pub fn load_public(public: &Path) -> Result<VerifyingKey, KeyError> {
        VerifyingKey::from_bytes(&*read_key(public)?)
            .map_err(|_| KeyError::Invalid(public.display().to_string()))
    }
}

impl RecoveryKeys {
    pub fn generate() -> Self {
        Self {
            secret: StaticSecret::random_from_rng(OsRng),
        }
    }

    pub fn public(&self) -> PublicKey {
        PublicKey::from(&self.secret)
    }

    pub fn save(&self, secret: &Path, public: &Path) -> Result<(), KeyError> {
        write_secret(secret, &Zeroizing::new(self.secret.to_bytes()))?;
        write_public(public, self.public().as_bytes())
    }

    pub fn load(secret: &Path) -> Result<Self, KeyError> {
        Ok(Self {
            secret: StaticSecret::from(*read_key(secret)?),
        })
    }

    pub fn load_public(public: &Path) -> Result<PublicKey, KeyError> {
        Ok(PublicKey::from(*read_key(public)?))
    }
}

fn read_key(path: &Path) -> Result<Zeroizing<[u8; 32]>, KeyError> {
    let name = path.display().to_string();
    let text = Zeroizing::new(fs::read_to_string(path).map_err(|e| KeyError::Io(name.clone(), e))?);
    let mut out = Zeroizing::new([0u8; 32]);
    hex::decode_to_slice(text.trim(), out.as_mut_slice()).map_err(|_| KeyError::Invalid(name))?;
    Ok(out)
}

/// Creates an owner-only file. Never overwrites an existing key.
pub fn write_private_file(path: &Path, contents: &[u8]) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

fn write_secret(path: &Path, key: &[u8; 32]) -> Result<(), KeyError> {
    let text = Zeroizing::new(hex::encode(key));
    write_private_file(path, text.as_bytes())
        .map_err(|e| KeyError::Io(path.display().to_string(), e))
}

fn write_public(path: &Path, key: &[u8; 32]) -> Result<(), KeyError> {
    fs::write(path, hex::encode(key)).map_err(|e| KeyError::Io(path.display().to_string(), e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_no_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let (s, p) = (dir.path().join("k"), dir.path().join("k.pub"));
        let keys = OperatorKeys::generate();
        keys.save(&s, &p).unwrap();
        assert_eq!(
            OperatorKeys::load(&s).unwrap().signing.to_bytes(),
            keys.signing.to_bytes()
        );
        assert_eq!(
            OperatorKeys::load_public(&p).unwrap(),
            keys.signing.verifying_key()
        );
        assert!(OperatorKeys::generate().save(&s, &p).is_err());
    }
}
