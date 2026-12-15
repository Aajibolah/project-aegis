//! Files the daemon keeps between runs.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use aegis_crypto::{keys::write_private_file, OperatorKeys, RecoveryKeys};
use anyhow::{bail, Context, Result};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::Sha256;

#[derive(Debug, Clone)]
pub struct StateDir(pub PathBuf);

/// Where the operator's keys come from at `init`.
pub enum KeySource<'a> {
    /// Public keys made elsewhere with `aegisd keygen`. The recovery key is
    /// optional; without it `seal` is unavailable.
    Provided {
        operator_pub: &'a Path,
        recovery_pub: Option<&'a Path>,
    },
    /// Make both key pairs here and write the secrets to `keys_out`, as
    /// version 0.1.0 did. Meant for demos and tests.
    GenerateHere { keys_out: &'a Path },
}

/// Makes operator and recovery key pairs in `dir`, which should be on a
/// machine other than the one Aegis protects.
pub fn generate_keys(dir: &Path) -> Result<()> {
    create_private_dir(dir)?;
    for name in [
        "operator.key",
        "operator.pub",
        "recovery.key",
        "recovery.pub",
    ] {
        if dir.join(name).exists() {
            bail!(
                "{} already exists; refusing to overwrite a key",
                dir.join(name).display()
            );
        }
    }
    OperatorKeys::generate().save(&dir.join("operator.key"), &dir.join("operator.pub"))?;
    RecoveryKeys::generate().save(&dir.join("recovery.key"), &dir.join("recovery.pub"))?;
    Ok(())
}

fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

impl StateDir {
    pub fn default_path() -> PathBuf {
        if cfg!(windows) {
            let base = std::env::var_os("ProgramData")
                .map_or_else(|| PathBuf::from(r"C:\ProgramData"), PathBuf::from);
            base.join("aegis")
        } else {
            PathBuf::from("/var/lib/aegis")
        }
    }

    pub fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    pub fn is_initialized(&self) -> bool {
        self.file("machine.id").exists()
    }

    /// Creates identity and API token and installs the operator's public
    /// keys. Only public keys are needed here: a secret key on the machine it
    /// protects could be used by an intruder to sign their own unlock.
    pub fn initialize(&self, keys: KeySource<'_>) -> Result<()> {
        if self.is_initialized() {
            bail!("{} is already initialized", self.0.display());
        }
        create_private_dir(&self.0)?;
        match keys {
            KeySource::Provided {
                operator_pub,
                recovery_pub,
            } => {
                OperatorKeys::load_public(operator_pub)?;
                fs::copy(operator_pub, self.file("operator.pub"))
                    .with_context(|| format!("cannot copy {}", operator_pub.display()))?;
                if let Some(recovery) = recovery_pub {
                    RecoveryKeys::load_public(recovery)?;
                    fs::copy(recovery, self.file("recovery.pub"))
                        .with_context(|| format!("cannot copy {}", recovery.display()))?;
                }
            }
            KeySource::GenerateHere { keys_out } => {
                create_private_dir(keys_out)?;
                OperatorKeys::generate()
                    .save(&keys_out.join("operator.key"), &self.file("operator.pub"))?;
                RecoveryKeys::generate()
                    .save(&keys_out.join("recovery.key"), &self.file("recovery.pub"))?;
            }
        }
        write_private_file(&self.file("api.token"), random_hex(32).as_bytes())?;
        // Written last: its presence marks a complete initialization.
        fs::write(self.file("machine.id"), random_hex(16))?;
        Ok(())
    }

    pub fn read_text(&self, name: &str) -> Result<String> {
        let path = self.file(name);
        let text = fs::read_to_string(&path).with_context(|| {
            format!(
                "cannot read {} (run `aegisd init`, and check permissions)",
                path.display()
            )
        })?;
        Ok(text.trim().to_string())
    }

    /// `None` when the file does not exist. A damaged file is an error rather
    /// than silently discarded state.
    pub fn load_json<T: DeserializeOwned>(&self, name: &str) -> Result<Option<T>> {
        let path = self.file(name);
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice(&bytes)
                .map(Some)
                .with_context(|| format!("{} is damaged", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
        }
    }

    pub fn save_json<T: Serialize>(&self, name: &str, value: &T) -> Result<()> {
        let temp = self.file(&format!("{name}.{}.tmp", random_hex(4)));
        let mut file =
            fs::File::create(&temp).with_context(|| format!("cannot write {}", temp.display()))?;
        file.write_all(&serde_json::to_vec(value)?)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, self.file(name))?;
        Ok(())
    }
}

/// A file with a keyed checksum, so a change made while Aegis was not
/// running is noticed. `body` is the exact JSON text that was signed.
#[derive(Serialize, Deserialize)]
struct Envelope {
    body: String,
    mac: String,
}

/// What reading a signed file found.
#[derive(Debug, PartialEq)]
pub enum Signed<T> {
    Missing,
    Valid(T),
    /// Written by a version without checksums. Accepted once, then signed.
    Legacy(T),
    /// The checksum does not match, or cannot be checked.
    Tampered(String),
}

fn mac_of(key: &[u8], body: &str) -> Hmac<Sha256> {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(body.as_bytes());
    mac
}

impl StateDir {
    /// The key that signs saved state. A systemd credential named
    /// `baseline.key` wins, because it can be sealed to the machine's TPM and
    /// then never sits on disk in the clear; otherwise a root-only file here.
    pub fn integrity_key(&self) -> Result<Vec<u8>> {
        if let Some(dir) = std::env::var_os("CREDENTIALS_DIRECTORY") {
            let path = Path::new(&dir).join("baseline.key");
            if let Ok(bytes) = fs::read(&path) {
                if bytes.len() >= 16 {
                    return Ok(bytes);
                }
                bail!("{} is shorter than 16 bytes", path.display());
            }
        }
        let path = self.file("baseline.key");
        match fs::read_to_string(&path) {
            Ok(text) => {
                hex::decode(text.trim()).with_context(|| format!("{} is damaged", path.display()))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut key = [0u8; 32];
                OsRng.fill_bytes(&mut key);
                write_private_file(&path, hex::encode(key).as_bytes())?;
                Ok(key.to_vec())
            }
            Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
        }
    }

    pub fn save_signed<T: Serialize>(&self, name: &str, value: &T) -> Result<()> {
        let key = self.integrity_key()?;
        let body = serde_json::to_string(value)?;
        let mac = hex::encode(mac_of(&key, &body).finalize().into_bytes());
        self.save_json(name, &Envelope { body, mac })
    }

    pub fn load_signed<T: DeserializeOwned>(&self, name: &str) -> Result<Signed<T>> {
        let path = self.file(name);
        let bytes = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Signed::Missing),
            Err(e) => return Err(e).with_context(|| format!("cannot read {}", path.display())),
        };
        let Ok(envelope) = serde_json::from_slice::<Envelope>(&bytes) else {
            // No checksum: what version 0.2 wrote.
            return Ok(match serde_json::from_slice::<T>(&bytes) {
                Ok(value) => Signed::Legacy(value),
                Err(e) => Signed::Tampered(format!("{} is damaged: {e}", path.display())),
            });
        };
        // A missing key with a signed file present means the key was removed.
        let key_present = self.file("baseline.key").exists()
            || std::env::var_os("CREDENTIALS_DIRECTORY")
                .is_some_and(|d| Path::new(&d).join("baseline.key").exists());
        if !key_present {
            return Ok(Signed::Tampered(format!(
                "{} is signed but the signing key is gone",
                path.display()
            )));
        }
        let key = self.integrity_key()?;
        let given = hex::decode(&envelope.mac).unwrap_or_default();
        if mac_of(&key, &envelope.body).verify_slice(&given).is_err() {
            return Ok(Signed::Tampered(format!(
                "{} does not match its checksum",
                path.display()
            )));
        }
        serde_json::from_str(&envelope.body)
            .map(Signed::Valid)
            .or_else(|e| {
                Ok(Signed::Tampered(format!(
                    "{} is damaged: {e}",
                    path.display()
                )))
            })
    }
}

fn create_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path).with_context(|| format!("cannot create {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn init_with_public_keys_leaves_no_secret_on_the_host() {
        let offline = tempfile::tempdir().unwrap();
        generate_keys(offline.path()).unwrap();
        assert!(
            generate_keys(offline.path()).is_err(),
            "must not overwrite keys"
        );

        let host = tempfile::tempdir().unwrap();
        let state = StateDir(host.path().join("state"));
        state
            .initialize(KeySource::Provided {
                operator_pub: &offline.path().join("operator.pub"),
                recovery_pub: Some(&offline.path().join("recovery.pub")),
            })
            .unwrap();
        assert!(state.is_initialized());
        let names: Vec<String> = fs::read_dir(&state.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(!names.iter().any(|n| n.ends_with(".key")), "{names:?}");
        assert!(state.file("operator.pub").exists());
    }

    #[test]
    fn signed_files_detect_edits_and_a_removed_key() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir(dir.path().to_path_buf());
        assert_eq!(
            state.load_signed::<Vec<u32>>("x.json").unwrap(),
            Signed::Missing
        );
        state.save_signed("x.json", &vec![1u32, 2, 3]).unwrap();
        assert_eq!(
            state.load_signed::<Vec<u32>>("x.json").unwrap(),
            Signed::Valid(vec![1, 2, 3])
        );

        // Editing the body while leaving the checksum is noticed.
        let text = fs::read_to_string(state.file("x.json")).unwrap();
        fs::write(state.file("x.json"), text.replace("1,2,3", "9,9,9")).unwrap();
        assert!(matches!(
            state.load_signed::<Vec<u32>>("x.json").unwrap(),
            Signed::Tampered(_)
        ));

        // A different key cannot vouch for it either.
        state.save_signed("x.json", &vec![1u32]).unwrap();
        fs::remove_file(state.file("baseline.key")).unwrap();
        assert!(matches!(
            state.load_signed::<Vec<u32>>("x.json").unwrap(),
            Signed::Tampered(_)
        ));
    }

    #[test]
    fn plain_files_from_version_0_2_are_accepted_once() {
        let dir = tempfile::tempdir().unwrap();
        let state = StateDir(dir.path().to_path_buf());
        state.save_json("old.json", &vec![7u32]).unwrap();
        assert_eq!(
            state.load_signed::<Vec<u32>>("old.json").unwrap(),
            Signed::Legacy(vec![7])
        );
        fs::write(state.file("old.json"), b"{not json").unwrap();
        assert!(matches!(
            state.load_signed::<Vec<u32>>("old.json").unwrap(),
            Signed::Tampered(_)
        ));
    }

    #[test]
    fn init_rejects_a_file_that_is_not_a_key() {
        let dir = tempfile::tempdir().unwrap();
        let bogus = dir.path().join("operator.pub");
        fs::write(&bogus, "not a key").unwrap();
        let state = StateDir(dir.path().join("state"));
        assert!(state
            .initialize(KeySource::Provided {
                operator_pub: &bogus,
                recovery_pub: None,
            })
            .is_err());
        assert!(!state.is_initialized());
    }
}
