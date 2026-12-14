//! Secrets: the [`Secrets`] lookup every module uses, and an encrypted store.
//!
//! - **Master key.** 256 bits, from the `SOC_MASTER_KEY` environment variable
//!   (64 hex characters or base64) or from a key file. With neither, a key
//!   file is created on first start, readable only by its owner. Keep the key
//!   apart from the data: a backup of `secrets.json` alone cannot be read.
//! - **Encryption.** XChaCha20-Poly1305 with a random 192-bit nonce per value.
//!   The secret's name is authenticated with it, so an encrypted value cannot
//!   be moved to another name. Wrong keys and tampering are detected.
//! - **Store.** `secrets.json` (mode 0600), replaced atomically. It records
//!   a key id, so starting with a different key fails clearly instead of
//!   reading garbage.
//! - **Lookup.** [`SecretStore::get`] returns the stored value, else the
//!   environment variable of the same name, so existing setups keep working.
//!
//! Values are never logged and never returned by the API; only names are listed.
//! Text that leaves the server goes through [`redact`] first.

pub mod redact;
pub use redact::{redact, redact_json};

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use base64::Engine;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Where credentials come from. Implemented by [`EnvSecrets`] and [`SecretStore`].
pub trait Secrets: Send + Sync {
    fn get(&self, name: &str) -> Option<String>;
}

/// Environment variables only.
pub struct EnvSecrets;

impl Secrets for EnvSecrets {
    fn get(&self, name: &str) -> Option<String> {
        std::env::var(name).ok().filter(|v| !v.is_empty())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum SecretError {
    #[error("master key: {0}")]
    Key(String),
    #[error("{0}")]
    Invalid(String),
    #[error("secret {0} could not be decrypted (wrong key or tampered file)")]
    Decrypt(String),
    #[error("secrets file: {0}")]
    Io(String),
}

impl From<std::io::Error> for SecretError {
    fn from(e: std::io::Error) -> Self {
        SecretError::Io(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, SecretError>;

const PREFIX: &str = "enc:v1:";

/// Encrypts and decrypts short values with the master key.
pub struct Cipher {
    aead: XChaCha20Poly1305,
    key_id: String,
}

impl std::fmt::Debug for Cipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Cipher")
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).expect("the OS random source is available");
    b
}

impl Cipher {
    pub fn from_key(key: [u8; 32]) -> Self {
        let id = Sha256::new_with_prefix(b"rust-soc master key id\0")
            .chain_update(key)
            .finalize();
        Self {
            aead: XChaCha20Poly1305::new(&Key::from(key)),
            key_id: hex::encode(&id[..8]),
        }
    }

    /// Short fingerprint of the key (not secret), stored next to encrypted data.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// `enc:v1:<hex nonce || ciphertext>`, bound to `context` (e.g. the secret's name).
    pub fn encrypt(&self, context: &str, plaintext: &str) -> String {
        let nonce: [u8; 24] = random();
        let ct = self
            .aead
            .encrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: plaintext.as_bytes(),
                    aad: context.as_bytes(),
                },
            )
            .expect("encryption of a short value does not fail");
        let mut out = nonce.to_vec();
        out.extend(ct);
        format!("{PREFIX}{}", hex::encode(out))
    }

    pub fn decrypt(&self, context: &str, sealed: &str) -> Result<String> {
        let fail = || SecretError::Decrypt(context.to_string());
        let raw = hex::decode(sealed.strip_prefix(PREFIX).ok_or_else(fail)?).map_err(|_| fail())?;
        if raw.len() < 24 + 16 {
            return Err(fail());
        }
        let (nonce, ct) = raw.split_at(24);
        let nonce: [u8; 24] = nonce.try_into().map_err(|_| fail())?;
        let pt = self
            .aead
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: ct,
                    aad: context.as_bytes(),
                },
            )
            .map_err(|_| fail())?;
        String::from_utf8(pt).map_err(|_| fail())
    }

    /// True for values written by [`Cipher::encrypt`].
    pub fn is_sealed(value: &str) -> bool {
        value.starts_with(PREFIX)
    }
}

/// Where the master key comes from.
#[derive(Debug, Clone)]
pub struct KeySource {
    /// Environment variable holding the key; used when set.
    pub env: String,
    /// Key file used otherwise; created when missing and `create` is on.
    pub file: PathBuf,
    pub create: bool,
}

fn parse_key(text: &str, origin: &str) -> Result<[u8; 32]> {
    let t = text.trim();
    let bytes = if t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        hex::decode(t).ok()
    } else {
        base64::engine::general_purpose::STANDARD.decode(t).ok()
    };
    bytes
        .and_then(|b| <[u8; 32]>::try_from(b).ok())
        .ok_or_else(|| SecretError::Key(format!("{origin} must hold 32 bytes as 64 hex characters or base64 (e.g. `openssl rand -hex 32`)")))
}

impl KeySource {
    /// Loads the key, creating the key file on first start if allowed.
    pub fn load(&self) -> Result<Cipher> {
        if let Some(v) = std::env::var(&self.env)
            .ok()
            .filter(|v| !v.trim().is_empty())
        {
            return Ok(Cipher::from_key(parse_key(&v, &self.env)?));
        }
        match std::fs::read_to_string(&self.file) {
            Ok(text) => Ok(Cipher::from_key(parse_key(
                &text,
                &self.file.display().to_string(),
            )?)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && self.create => {
                let key: [u8; 32] = random();
                write_private(&self.file, format!("{}\n", hex::encode(key)).as_bytes())?;
                tracing::warn!(
                    file = %self.file.display(),
                    "created a new master key; back it up apart from the data directory, or set {} instead",
                    self.env
                );
                Ok(Cipher::from_key(key))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Err(SecretError::Key(format!(
                "set {} or create {}",
                self.env,
                self.file.display()
            ))),
            Err(e) => Err(e.into()),
        }
    }
}

/// A secret's metadata, as the API lists it. Never the value.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SecretInfo {
    pub name: String,
    pub created: DateTime<Utc>,
    pub updated: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    value: String,
    created: DateTime<Utc>,
    updated: DateTime<Utc>,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct File {
    version: u32,
    #[serde(default)]
    key_id: Option<String>,
    #[serde(default)]
    secrets: BTreeMap<String, Entry>,
}

/// Encrypted secrets in one file; lookups fall back to environment variables.
#[derive(Clone)]
pub struct SecretStore {
    path: Option<PathBuf>,
    cipher: Arc<Cipher>,
    entries: Arc<RwLock<BTreeMap<String, Entry>>>,
}

/// Names are letters, digits, `_ . -`, so they double as env var names.
pub fn check_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 128
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c));
    if ok {
        Ok(())
    } else {
        Err(SecretError::Invalid(
            "secret names are 1-128 characters: letters, digits and _ . -".into(),
        ))
    }
}

impl SecretStore {
    pub fn open(path: impl AsRef<Path>, cipher: Arc<Cipher>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file: File = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b)
                .map_err(|e| SecretError::Io(format!("{}: {e}", path.display())))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => File::default(),
            Err(e) => return Err(e.into()),
        };
        if let Some(id) = &file.key_id
            && !file.secrets.is_empty()
            && id != cipher.key_id()
        {
            return Err(SecretError::Key(format!(
                "{} was written with a different master key (key id {id}, loaded {})",
                path.display(),
                cipher.key_id()
            )));
        }
        Ok(Self {
            path: Some(path),
            cipher,
            entries: Arc::new(RwLock::new(file.secrets)),
        })
    }

    pub fn in_memory(cipher: Arc<Cipher>) -> Self {
        Self {
            path: None,
            cipher,
            entries: Arc::default(),
        }
    }

    pub fn cipher(&self) -> Arc<Cipher> {
        self.cipher.clone()
    }

    fn persist(&self, entries: &BTreeMap<String, Entry>) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let file = File {
            version: 1,
            key_id: Some(self.cipher.key_id().to_string()),
            secrets: entries.clone(),
        };
        write_private(
            path,
            &serde_json::to_vec_pretty(&file).expect("file serializes"),
        )?;
        Ok(())
    }

    /// Adds or replaces a secret; returns the `updated` time it stored, so a
    /// caller can tell this write from any later one.
    pub fn set(&self, name: &str, value: &str) -> Result<DateTime<Utc>> {
        check_name(name)?;
        if value.is_empty() {
            return Err(SecretError::Invalid("the value is empty".into()));
        }
        let mut g = self.entries.write().expect("secrets lock");
        let mut next = g.clone();
        // Each write to a secret gets a later time than the one before, even
        // on a clock that does not advance between them, so a caller holding
        // the time of one write can tell it from any later one.
        let prev = next.get(name).map(|e| e.updated);
        let clock = Utc::now();
        let now = match prev {
            Some(p) if clock <= p => p + chrono::Duration::nanoseconds(1),
            _ => clock,
        };
        let created = next.get(name).map(|e| e.created).unwrap_or(now);
        next.insert(
            name.to_string(),
            Entry {
                value: self.cipher.encrypt(name, value),
                created,
                updated: now,
            },
        );
        self.persist(&next)?;
        *g = next;
        Ok(now)
    }

    /// Removes a secret; returns whether it existed.
    pub fn delete(&self, name: &str) -> Result<bool> {
        let mut g = self.entries.write().expect("secrets lock");
        let mut next = g.clone();
        let existed = next.remove(name).is_some();
        if existed {
            self.persist(&next)?;
            *g = next;
        }
        Ok(existed)
    }

    pub fn list(&self) -> Vec<SecretInfo> {
        self.entries
            .read()
            .expect("secrets lock")
            .iter()
            .map(|(n, e)| SecretInfo {
                name: n.clone(),
                created: e.created,
                updated: e.updated,
            })
            .collect()
    }

    /// The stored value only (no environment fallback).
    pub fn get_stored(&self, name: &str) -> Result<Option<String>> {
        let sealed = self
            .entries
            .read()
            .expect("secrets lock")
            .get(name)
            .map(|e| e.value.clone());
        sealed.map(|s| self.cipher.decrypt(name, &s)).transpose()
    }
}

impl Secrets for SecretStore {
    fn get(&self, name: &str) -> Option<String> {
        match self.get_stored(name) {
            Ok(Some(v)) => Some(v),
            Ok(None) => EnvSecrets.get(name),
            Err(e) => {
                tracing::error!(error = %e, "reading secret");
                None
            }
        }
    }
}

/// Writes a file only its owner can read, atomically.
pub fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension("tmp");
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts.open(&tmp)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    std::fs::rename(tmp, path)
}

#[cfg(test)]
mod tests;
