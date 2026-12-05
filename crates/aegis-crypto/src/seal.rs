//! Crash-safe file sealing.
//!
//! A fresh data key per file is wrapped to the operator's X25519 recovery key,
//! so the protected machine cannot reopen what it sealed. Ciphertext is written
//! to a new file and synced before the original is removed. Content is handled
//! in chunks, and each chunk authenticates its position and whether it is last.
//!
//! Layout: magic (8) | ephemeral public key (32) | wrapped data key (48) |
//! nonce prefix (7) | chunks.

use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
};

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use hkdf::Hkdf;
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey, StaticSecret};
use zeroize::Zeroizing;

pub const SUFFIX: &str = ".aegis-lock";
const MAGIC: &[u8; 8] = b"AEGISEL1";
const CHUNK: usize = 64 * 1024;
const TAG: usize = 16;

#[derive(Debug, thiserror::Error)]
pub enum SealError {
    #[error("{0} is on the protected list")]
    Protected(PathBuf),
    #[error("{0} is not a regular file")]
    NotRegular(PathBuf),
    #[error("{0} already exists")]
    Exists(PathBuf),
    #[error("file is not a sealed Aegis file")]
    Format,
    #[error("wrong recovery key, or the sealed file is damaged")]
    Crypto,
    #[error(transparent)]
    Io(#[from] io::Error),
}

fn wrapping_cipher(shared: &[u8; 32], ephemeral: &PublicKey, recipient: &PublicKey) -> Aes256Gcm {
    let salt = [ephemeral.as_bytes().as_slice(), recipient.as_bytes()].concat();
    let mut key = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(&salt), shared)
        .expand(b"aegis-seal-kek-v1", key.as_mut_slice())
        .expect("32 bytes is a valid HKDF length");
    Aes256Gcm::new(key.as_slice().into())
}

fn chunk_nonce(prefix: &[u8; 7], counter: u32, last: bool) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..7].copy_from_slice(prefix);
    n[7..11].copy_from_slice(&counter.to_be_bytes());
    n[11] = u8::from(last);
    n
}

/// Fills `buf` as far as the reader allows.
fn read_full(r: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(m) => n += m,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

fn pump(
    input: &mut impl Read,
    output: &mut impl Write,
    cipher: &Aes256Gcm,
    prefix: &[u8; 7],
    encrypting: bool,
) -> Result<(), SealError> {
    let size = if encrypting { CHUNK } else { CHUNK + TAG };
    let mut current = Zeroizing::new(vec![0u8; size]);
    let mut next = Zeroizing::new(vec![0u8; size]);
    let mut len = read_full(input, &mut current)?;
    let mut counter = 0u32;
    loop {
        let next_len = if len == size {
            read_full(input, &mut next)?
        } else {
            0
        };
        let last = next_len == 0;
        let nonce = chunk_nonce(prefix, counter, last);
        let nonce = Nonce::from_slice(&nonce);
        let result = if encrypting {
            cipher.encrypt(nonce, &current[..len])
        } else {
            cipher.decrypt(nonce, &current[..len])
        };
        output.write_all(&Zeroizing::new(result.map_err(|_| SealError::Crypto)?))?;
        if last {
            return Ok(());
        }
        std::mem::swap(&mut current, &mut next);
        len = next_len;
        counter = counter.checked_add(1).ok_or(SealError::Format)?;
    }
}

/// Writes through a sibling temporary file, then moves it into place without
/// replacing anything. The temporary file is removed on failure.
fn write_new(
    target: &Path,
    body: impl FnOnce(&mut File) -> Result<(), SealError>,
) -> Result<(), SealError> {
    if target.symlink_metadata().is_ok() {
        return Err(SealError::Exists(target.into()));
    }
    let mut name: OsString = target.as_os_str().into();
    name.push(format!(".{:016x}.tmp", OsRng.next_u64()));
    let temp = PathBuf::from(name);
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let result = (|| {
        let mut file = options.open(&temp)?;
        body(&mut file)?;
        file.sync_all()?;
        drop(file);
        // A hard link fails if the target appeared meanwhile; rename would not.
        match fs::hard_link(&temp, target) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                return Err(SealError::Exists(target.into()))
            }
            Err(_) => fs::rename(&temp, target)?,
        }
        sync_parent(target)?;
        Ok(())
    })();
    let _ = fs::remove_file(&temp);
    result
}

fn sync_parent(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    if let Some(dir) = path.parent() {
        File::open(dir)?.sync_all()?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn regular_file(path: &Path) -> Result<fs::Metadata, SealError> {
    let meta = path.symlink_metadata()?;
    if !meta.is_file() {
        return Err(SealError::NotRegular(path.into()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.nlink() > 1 {
            return Err(SealError::NotRegular(path.into()));
        }
    }
    Ok(meta)
}

/// Seals `path` into `path.aegis-lock` and removes the original.
///
/// `protected` is consulted with the canonical path.
pub fn seal(
    path: &Path,
    recipient: &PublicKey,
    protected: impl Fn(&Path) -> bool,
) -> Result<PathBuf, SealError> {
    let meta = regular_file(path)?;
    let canonical = path.canonicalize()?;
    if protected(&canonical) {
        return Err(SealError::Protected(canonical));
    }
    let mut name: OsString = canonical.as_os_str().into();
    name.push(SUFFIX);
    let target = PathBuf::from(name);

    let ephemeral = EphemeralSecret::random_from_rng(OsRng);
    let ephemeral_public = PublicKey::from(&ephemeral);
    let shared = ephemeral.diffie_hellman(recipient);
    let mut data_key = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(data_key.as_mut_slice());
    // The wrapping key is unique per file, so a fixed nonce is safe here.
    let wrapped = wrapping_cipher(shared.as_bytes(), &ephemeral_public, recipient)
        .encrypt(Nonce::from_slice(&[0; 12]), data_key.as_slice())
        .map_err(|_| SealError::Crypto)?;
    let mut prefix = [0u8; 7];
    OsRng.fill_bytes(&mut prefix);
    let cipher = Aes256Gcm::new(data_key.as_slice().into());

    let mut input = File::open(&canonical)?;
    write_new(&target, |out| {
        out.write_all(MAGIC)?;
        out.write_all(ephemeral_public.as_bytes())?;
        out.write_all(&wrapped)?;
        out.write_all(&prefix)?;
        pump(&mut input, out, &cipher, &prefix, true)
    })?;
    drop(input);
    // If the file changed while it was being read, keep the original.
    let after = canonical.symlink_metadata()?;
    if after.len() != meta.len() || after.modified().ok() != meta.modified().ok() {
        fs::remove_file(&target)?;
        return Err(SealError::Io(io::Error::other(
            "file changed while being sealed",
        )));
    }
    fs::remove_file(&canonical)?;
    sync_parent(&canonical)?;
    Ok(target)
}

/// Restores a sealed file. The sealed copy is kept.
pub fn unseal(sealed: &Path, secret: &StaticSecret) -> Result<PathBuf, SealError> {
    regular_file(sealed)?;
    let target = sealed
        .to_str()
        .and_then(|s| s.strip_suffix(SUFFIX))
        .map(PathBuf::from)
        .ok_or(SealError::Format)?;
    let mut input = File::open(sealed)?;
    let mut header = [0u8; 8 + 32 + 48 + 7];
    input
        .read_exact(&mut header)
        .map_err(|_| SealError::Format)?;
    if &header[..8] != MAGIC {
        return Err(SealError::Format);
    }
    let ephemeral = PublicKey::from(<[u8; 32]>::try_from(&header[8..40]).expect("fixed slice"));
    let shared = secret.diffie_hellman(&ephemeral);
    let data_key = Zeroizing::new(
        wrapping_cipher(shared.as_bytes(), &ephemeral, &PublicKey::from(secret))
            .decrypt(Nonce::from_slice(&[0; 12]), &header[40..88])
            .map_err(|_| SealError::Crypto)?,
    );
    let prefix: [u8; 7] = header[88..95].try_into().expect("fixed slice");
    let cipher = Aes256Gcm::new_from_slice(&data_key).map_err(|_| SealError::Crypto)?;
    write_new(&target, |out| {
        pump(&mut input, out, &cipher, &prefix, false)
    })?;
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RecoveryKeys;

    fn never(_: &Path) -> bool {
        false
    }

    #[test]
    fn round_trips_across_chunk_boundaries() {
        let keys = RecoveryKeys::generate();
        let dir = tempfile::tempdir().unwrap();
        for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK] {
            let path = dir.path().join(format!("f{len}"));
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            fs::write(&path, &data).unwrap();
            let sealed = seal(&path, &keys.public(), never).unwrap();
            assert!(!path.exists());
            unseal(&sealed, &keys.secret).unwrap();
            assert_eq!(fs::read(&path).unwrap(), data, "len {len}");
        }
        assert!(fs::read_dir(dir.path()).unwrap().all(|e| !e
            .unwrap()
            .path()
            .to_string_lossy()
            .ends_with(".tmp")));
    }

    #[test]
    fn rejects_wrong_key_tampering_and_truncation() {
        let keys = RecoveryKeys::generate();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("doc");
        fs::write(&path, vec![9u8; 2 * CHUNK]).unwrap();
        let sealed = seal(&path, &keys.public(), never).unwrap();
        assert!(matches!(
            unseal(&sealed, &RecoveryKeys::generate().secret),
            Err(SealError::Crypto)
        ));
        let original = fs::read(&sealed).unwrap();
        // Dropping the final chunk must not yield a shorter "valid" file.
        fs::write(&sealed, &original[..95 + CHUNK + TAG]).unwrap();
        assert!(matches!(
            unseal(&sealed, &keys.secret),
            Err(SealError::Crypto)
        ));
        let mut flipped = original;
        *flipped.last_mut().unwrap() ^= 1;
        fs::write(&sealed, flipped).unwrap();
        assert!(matches!(
            unseal(&sealed, &keys.secret),
            Err(SealError::Crypto)
        ));
        assert!(!path.exists(), "no partial plaintext is left behind");
    }

    #[test]
    fn refuses_protected_and_never_overwrites() {
        let keys = RecoveryKeys::generate();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("doc");
        fs::write(&path, b"keep").unwrap();
        assert!(matches!(
            seal(&path, &keys.public(), |_| true),
            Err(SealError::Protected(_))
        ));
        fs::write(dir.path().join("doc.aegis-lock"), b"older").unwrap();
        assert!(matches!(
            seal(&path, &keys.public(), never),
            Err(SealError::Exists(_))
        ));
        assert_eq!(fs::read(&path).unwrap(), b"keep");
    }
}
