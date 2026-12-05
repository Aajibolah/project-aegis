//! Files the daemon keeps between runs.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
};

use aegis_crypto::{keys::write_private_file, OperatorKeys, RecoveryKeys};
use anyhow::{bail, Context, Result};
use rand::{rngs::OsRng, RngCore};
use serde::{de::DeserializeOwned, Serialize};

#[derive(Debug, Clone)]
pub struct StateDir(pub PathBuf);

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

    /// Creates identity, API token and operator keys. Secrets go to `keys_out`,
    /// which the operator should move off this machine.
    pub fn initialize(&self, keys_out: &Path) -> Result<()> {
        if self.is_initialized() {
            bail!("{} is already initialized", self.0.display());
        }
        create_private_dir(&self.0)?;
        create_private_dir(keys_out)?;
        OperatorKeys::generate()
            .save(&keys_out.join("operator.key"), &self.file("operator.pub"))?;
        RecoveryKeys::generate()
            .save(&keys_out.join("recovery.key"), &self.file("recovery.pub"))?;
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

fn create_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path).with_context(|| format!("cannot create {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}
