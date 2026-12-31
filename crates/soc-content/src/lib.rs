//! Signed content packs (ADR 0046).
//!
//! A pack is one file (`<name>-<version>.socpack`): gzip-compressed JSON
//! holding the pack's name, version, creation time and its files by path
//! (`rules/...yml`, `checks/...yml`, `mappings.yml`, `parsers/...vrl`, `replays/...`). Next to
//! it, `<file>.sig` holds an ed25519 signature of the pack's exact bytes and
//! the signing public key. A server installs a pack only when its signature
//! verifies with one of the keys in `[content] trusted_keys`.
//!
//! Installed packs live in `<data_dir>/content/packs/<name>/` with a
//! `pack.json` (name, version, SHA-256 of the pack, key, install time) beside
//! their files. The server loads their rules at start, new ones in test
//! mode, and adds their mappings after the bundled ones.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Largest pack, compressed or not: content is text, so this is generous
/// and keeps a hostile archive from filling memory.
pub const MAX_PACK_BYTES: u64 = 64 * 1024 * 1024;
/// Most files in one pack.
pub const MAX_FILES: usize = 20_000;
/// The file name extension of packs.
pub const EXTENSION: &str = "socpack";
const SIG_HEADER: &str = "rust-soc content pack signature v1";
const FORMAT: u32 = 1;
const FOLDERS: [&str; 4] = ["rules", "checks", "parsers", "replays"];

#[derive(Debug, thiserror::Error)]
pub enum ContentError {
    #[error("{0}")]
    Invalid(String),
    #[error("signature: {0}")]
    Signature(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, ContentError>;

fn invalid<T>(msg: impl Into<String>) -> Result<T> {
    Err(ContentError::Invalid(msg.into()))
}

/// A content pack: text files by relative path.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pack {
    pub format: u32,
    pub name: String,
    pub version: String,
    pub created: DateTime<Utc>,
    #[serde(default)]
    pub description: String,
    pub files: BTreeMap<String, String>,
}

/// Whether a pack or file name is safe as one path component.
fn check_name(what: &str, s: &str) -> Result<()> {
    if s.is_empty()
        || s.len() > 64
        || !s
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        || s.starts_with('.')
    {
        return invalid(format!(
            "{what} {s:?}: use 1-64 letters, digits, '-', '_' or '.', not starting with '.'"
        ));
    }
    Ok(())
}

/// A file path inside a pack: relative, `/`-separated, no `..`, under one
/// of the known folders.
pub fn check_path(p: &str) -> Result<()> {
    let ok_top = p == "mappings.yml"
        || p == "README.md"
        || p.split_once('/')
            .is_some_and(|(top, _)| FOLDERS.contains(&top));
    if !ok_top {
        return invalid(format!(
            "{p}: files go in rules/, checks/, parsers/ or replays/, or are mappings.yml or README.md"
        ));
    }
    if p.contains('\\') || p.contains('\0') || p.len() > 300 {
        return invalid(format!("{p}: not a plain relative path"));
    }
    for part in p.split('/') {
        if part.is_empty() || part == "." || part == ".." || part.starts_with('.') {
            return invalid(format!("{p}: not a plain relative path"));
        }
    }
    Ok(())
}

impl Pack {
    /// Builds a pack from a folder laid out as a pack (`rules/`, `checks/`,
    /// `parsers/`, `replays/`, `mappings.yml`, `README.md`). Other files
    /// and hidden files are left out; every file must be UTF-8 text.
    pub fn from_dir(dir: &Path, name: &str, version: &str, description: &str) -> Result<Pack> {
        check_name("name", name)?;
        check_name("version", version)?;
        let mut files = BTreeMap::new();
        let mut total = 0u64;
        collect(dir, dir, &mut files, &mut total)?;
        let content = |p: &String| p.starts_with("rules/") || p.starts_with("checks/");
        if !files.keys().any(content) {
            return invalid(format!("{}: nothing in rules/ or checks/", dir.display()));
        }
        let pack = Pack {
            format: FORMAT,
            name: name.into(),
            version: version.into(),
            created: Utc::now(),
            description: description.into(),
            files,
        };
        pack.check()?;
        Ok(pack)
    }

    fn check(&self) -> Result<()> {
        if self.format != FORMAT {
            return invalid(format!("pack format {} is not supported", self.format));
        }
        check_name("name", &self.name)?;
        check_name("version", &self.version)?;
        if self.files.len() > MAX_FILES {
            return invalid(format!("more than {MAX_FILES} files"));
        }
        for p in self.files.keys() {
            check_path(p)?;
        }
        Ok(())
    }

    /// The pack file's bytes: gzip-compressed JSON.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let json = serde_json::to_vec(self).map_err(|e| ContentError::Invalid(e.to_string()))?;
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
        gz.write_all(&json)?;
        Ok(gz.finish()?)
    }

    /// Reads a pack file, refusing one larger than [`MAX_PACK_BYTES`]
    /// once decompressed, with paths outside the pack's folders, or in an
    /// unknown format.
    pub fn decode(bytes: &[u8]) -> Result<Pack> {
        if bytes.len() as u64 > MAX_PACK_BYTES {
            return invalid("the pack is too large");
        }
        let mut json = Vec::new();
        flate2::read::GzDecoder::new(bytes)
            .take(MAX_PACK_BYTES + 1)
            .read_to_end(&mut json)
            .map_err(|e| ContentError::Invalid(format!("not a content pack: {e}")))?;
        if json.len() as u64 > MAX_PACK_BYTES {
            return invalid("the pack is too large once decompressed");
        }
        let pack: Pack = serde_json::from_slice(&json)
            .map_err(|e| ContentError::Invalid(format!("not a content pack: {e}")))?;
        pack.check()?;
        Ok(pack)
    }

    /// The file name the pack is published under.
    pub fn file_name(&self) -> String {
        format!("{}-{}.{EXTENSION}", self.name, self.version)
    }

    /// Rule files (`rules/...`).
    pub fn rules(&self) -> impl Iterator<Item = (&String, &String)> {
        self.yaml_in("rules/")
    }

    /// Check files (`checks/...`).
    pub fn checks(&self) -> impl Iterator<Item = (&String, &String)> {
        self.yaml_in("checks/")
    }

    fn yaml_in(&self, folder: &'static str) -> impl Iterator<Item = (&String, &String)> {
        self.files
            .iter()
            .filter(move |(p, _)| p.starts_with(folder) && is_yaml(p))
    }
}

fn is_yaml(p: &str) -> bool {
    p.ends_with(".yml") || p.ends_with(".yaml")
}

fn collect(
    root: &Path,
    dir: &Path,
    out: &mut BTreeMap<String, String>,
    total: &mut u64,
) -> Result<()> {
    let mut entries: Vec<_> = std::fs::read_dir(dir)?.collect::<std::io::Result<_>>()?;
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let name = e.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let path = e.path();
        let ft = e.file_type()?;
        if ft.is_symlink() {
            continue;
        }
        let rel = path
            .strip_prefix(root)
            .expect("under root")
            .components()
            .map(|c| c.as_os_str().to_string_lossy().to_string())
            .collect::<Vec<_>>()
            .join("/");
        if ft.is_dir() {
            if dir == root && !FOLDERS.contains(&name.as_str()) {
                continue;
            }
            collect(root, &path, out, total)?;
        } else if check_path(&rel).is_ok() {
            *total += e.metadata()?.len();
            if *total > MAX_PACK_BYTES {
                return invalid("the folder holds more than the pack size limit");
            }
            let text = std::fs::read_to_string(&path).map_err(|_| {
                ContentError::Invalid(format!("{}: not UTF-8 text", path.display()))
            })?;
            out.insert(rel, text);
        }
    }
    Ok(())
}

/// SHA-256 of bytes, as hex.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

// ---- keys and signatures ----

/// A new signing key: (secret, public), both base64. Keep the secret out
/// of the repository; publish the public key.
pub fn keygen() -> Result<(String, String)> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| ContentError::Signature(e.to_string()))?;
    let key = SigningKey::from_bytes(&seed);
    Ok((B64.encode(seed), B64.encode(key.verifying_key().to_bytes())))
}

fn signing_key(secret: &str) -> Result<SigningKey> {
    let bytes = B64
        .decode(secret.trim())
        .map_err(|_| ContentError::Signature("the secret key is not base64".into()))?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ContentError::Signature("the secret key is not 32 bytes".into()))?;
    Ok(SigningKey::from_bytes(&seed))
}

fn verifying_key(public: &str) -> Result<VerifyingKey> {
    let bytes = B64
        .decode(public.trim())
        .map_err(|_| ContentError::Signature(format!("public key {public:?} is not base64")))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| ContentError::Signature(format!("public key {public:?} is not 32 bytes")))?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|_| ContentError::Signature(format!("public key {public:?} is not valid")))
}

/// The public key of a secret key, base64.
pub fn public_key(secret: &str) -> Result<String> {
    Ok(B64.encode(signing_key(secret)?.verifying_key().to_bytes()))
}

/// The `.sig` file for a pack's bytes.
pub fn sign(pack_bytes: &[u8], secret: &str) -> Result<String> {
    let key = signing_key(secret)?;
    let sig = key.sign(pack_bytes);
    Ok(format!(
        "{SIG_HEADER}\nkey: {}\nsha256: {}\nsignature: {}\n",
        B64.encode(key.verifying_key().to_bytes()),
        sha256_hex(pack_bytes),
        B64.encode(sig.to_bytes())
    ))
}

/// Checks a `.sig` file against the pack's bytes and the trusted public
/// keys; returns the key that signed it.
pub fn verify(pack_bytes: &[u8], sig_text: &str, trusted: &[String]) -> Result<String> {
    let mut lines = sig_text.lines();
    if lines.next().map(str::trim) != Some(SIG_HEADER) {
        return Err(ContentError::Signature(
            "not a rust-soc pack signature".into(),
        ));
    }
    let mut fields = BTreeMap::new();
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            fields.insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    let (Some(key), Some(sig)) = (fields.get("key"), fields.get("signature")) else {
        return Err(ContentError::Signature("key or signature missing".into()));
    };
    if !trusted.iter().any(|t| t.trim() == key) {
        return Err(ContentError::Signature(format!(
            "signed by {key}, which is not in [content] trusted_keys"
        )));
    }
    let vk = verifying_key(key)?;
    let sig_bytes = B64
        .decode(sig)
        .map_err(|_| ContentError::Signature("the signature is not base64".into()))?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|_| ContentError::Signature("the signature is malformed".into()))?;
    vk.verify_strict(pack_bytes, &sig)
        .map_err(|_| ContentError::Signature("does not match the pack: it was changed".into()))?;
    Ok(key.clone())
}

// ---- installed packs and differences ----

/// `pack.json` of an installed pack.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Installed {
    pub name: String,
    pub version: String,
    pub sha256: String,
    pub key: String,
    pub installed: DateTime<Utc>,
    pub files: Vec<String>,
}

/// What an update does to one file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ChangeKind {
    Added,
    Changed,
    Removed,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Change {
    pub path: String,
    pub kind: ChangeKind,
    /// For rules: the Sigma `title`, read from the new (or removed) file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
}

/// The rule's `title:` line, without a YAML parser.
fn title_of(text: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.strip_prefix("title:"))
        .map(|t| t.trim().trim_matches(['\'', '"']).to_string())
        .filter(|t| !t.is_empty())
}

/// The installed packs' folder under a data folder.
pub fn packs_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("content").join("packs")
}

/// The installed copy of a pack, if any: its `pack.json` and files.
pub fn read_installed(
    packs: &Path,
    name: &str,
) -> Result<Option<(Installed, BTreeMap<String, String>)>> {
    check_name("name", name)?;
    let dir = packs.join(name);
    let meta = match std::fs::read(dir.join("pack.json")) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let meta: Installed = serde_json::from_slice(&meta)
        .map_err(|e| ContentError::Invalid(format!("{}/pack.json: {e}", dir.display())))?;
    let mut files = BTreeMap::new();
    for p in &meta.files {
        check_path(p)?;
        files.insert(p.clone(), std::fs::read_to_string(dir.join(p))?);
    }
    Ok(Some((meta, files)))
}

/// Puts back a pack whose install stopped between its two renames: a
/// `.<name>.old` folder with no `<name>` beside it is the last whole
/// version, so it is renamed back.
pub fn recover(packs: &Path) -> Result<()> {
    let entries = match std::fs::read_dir(packs) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    for e in entries {
        let e = e?;
        let file = e.file_name().to_string_lossy().to_string();
        let Some(name) = file.strip_prefix('.').and_then(|f| f.strip_suffix(".old")) else {
            continue;
        };
        if check_name("name", name).is_err() || !e.file_type()?.is_dir() {
            continue;
        }
        let dest = packs.join(name);
        if !dest.exists() {
            std::fs::rename(e.path(), &dest)?;
        }
    }
    Ok(())
}

/// Orders two pack versions: dot- or dash-separated parts, numbers
/// compared as numbers (`1.10` > `1.9`), other parts as text. What follows
/// a dash after a dotted version is a pre-release, which comes before the
/// version itself (`1.0.0-rc1` < `1.0.0`), and `rc2` comes before `rc10`.
pub fn version_cmp(a: &str, b: &str) -> std::cmp::Ordering {
    fn parts(a: &str, b: &str) -> std::cmp::Ordering {
        /// `rc10` → (`rc`, 10); a plain number has no text and sorts first.
        fn key(p: &str) -> (&str, u64) {
            let text = p.trim_end_matches(|c: char| c.is_ascii_digit());
            match p[text.len()..].parse() {
                Ok(n) => (text, n),
                Err(_) => (p, 0),
            }
        }
        let split = |v| str::split(v, ['.', '-']);
        for (x, y) in split(a).zip(split(b)) {
            let o = key(x).cmp(&key(y));
            if o.is_ne() {
                return o;
            }
        }
        split(a).count().cmp(&split(b).count())
    }
    /// The version, its pre-release and its build (`1.0.0-rc1+42`).
    fn split(v: &str) -> (&str, Option<&str>, Option<&str>) {
        let v = v.trim_start_matches(['v', 'V']);
        let (v, build) = match v.split_once('+') {
            Some((v, b)) => (v, Some(b)),
            None => (v, None),
        };
        match v.split_once('-') {
            // Not `2026-12-19`, whose dashes separate its parts.
            Some((core, pre)) if core.contains('.') => (core, Some(pre), build),
            _ => (v, None, build),
        }
    }
    let ((a, a_pre, a_build), (b, b_pre, b_build)) = (split(a), split(b));
    parts(a, b)
        .then_with(|| match (a_pre, b_pre) {
            (Some(x), Some(y)) => parts(x, y),
            // None: the release itself, the later one.
            _ => a_pre.is_none().cmp(&b_pre.is_none()),
        })
        .then_with(|| match (a_build, b_build) {
            (Some(x), Some(y)) => parts(x, y),
            _ => a_build.is_some().cmp(&b_build.is_some()),
        })
}

/// Every installed pack's `pack.json` (after [`recover`]).
pub fn list_installed(packs: &Path) -> Result<Vec<Installed>> {
    recover(packs)?;
    let mut out = Vec::new();
    let entries = match std::fs::read_dir(packs) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(out),
        Err(e) => return Err(e.into()),
    };
    for e in entries {
        let e = e?;
        let name = e.file_name().to_string_lossy().to_string();
        if check_name("name", &name).is_err() || !e.file_type()?.is_dir() {
            continue;
        }
        if let Some((m, _)) = read_installed(packs, &name)? {
            out.push(m);
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Files added, changed and removed going from `old` to `new`.
pub fn diff(old: &BTreeMap<String, String>, new: &Pack) -> Vec<Change> {
    let mut out = Vec::new();
    for (p, text) in &new.files {
        let kind = match old.get(p) {
            None => ChangeKind::Added,
            Some(o) if o != text => ChangeKind::Changed,
            Some(_) => continue,
        };
        out.push(Change {
            path: p.clone(),
            kind,
            title: is_yaml(p).then(|| title_of(text)).flatten(),
        });
    }
    for (p, text) in old {
        if !new.files.contains_key(p) {
            out.push(Change {
                path: p.clone(),
                kind: ChangeKind::Removed,
                title: is_yaml(p).then(|| title_of(text)).flatten(),
            });
        }
    }
    out.sort_by(|a, b| a.path.cmp(&b.path));
    out
}

/// Installs a verified pack: writes it to a new folder beside the old one
/// and swaps them. A crash between the two renames leaves only
/// `.<name>.old`, which [`recover`] puts back, so the old or the new pack
/// is always whole.
pub fn install(packs: &Path, pack: &Pack, pack_bytes: &[u8], key: &str) -> Result<Installed> {
    pack.check()?;
    std::fs::create_dir_all(packs)?;
    recover(packs)?;
    let dest = packs.join(&pack.name);
    let tmp = packs.join(format!(".{}.new", pack.name));
    let old = packs.join(format!(".{}.old", pack.name));
    for d in [&tmp, &old] {
        if d.exists() {
            std::fs::remove_dir_all(d)?;
        }
    }
    std::fs::create_dir_all(&tmp)?;
    for (p, text) in &pack.files {
        let target = tmp.join(p);
        // check_path refused anything that could leave the folder.
        debug_assert!(
            target
                .components()
                .all(|c| !matches!(c, Component::ParentDir))
        );
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&target, text)?;
    }
    let meta = Installed {
        name: pack.name.clone(),
        version: pack.version.clone(),
        sha256: sha256_hex(pack_bytes),
        key: key.to_string(),
        installed: Utc::now(),
        files: pack.files.keys().cloned().collect(),
    };
    std::fs::write(
        tmp.join("pack.json"),
        serde_json::to_vec_pretty(&meta).expect("serializes"),
    )?;
    if dest.exists() {
        std::fs::rename(&dest, &old)?;
    }
    std::fs::rename(&tmp, &dest)?;
    if old.exists() {
        std::fs::remove_dir_all(&old)?;
    }
    Ok(meta)
}

/// Rule files of every installed pack: (`pack/<name>/<path>`, text).
pub fn installed_rules(packs: &Path) -> Result<Vec<(String, String)>> {
    installed_in(packs, "rules/")
}

/// Check files of every installed pack: (`pack/<name>/<path>`, text).
pub fn installed_checks(packs: &Path) -> Result<Vec<(String, String)>> {
    installed_in(packs, "checks/")
}

fn installed_in(packs: &Path, folder: &str) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for m in list_installed(packs)? {
        for p in m
            .files
            .iter()
            .filter(|p| p.starts_with(folder) && is_yaml(p))
        {
            let text = std::fs::read_to_string(packs.join(&m.name).join(p))?;
            out.push((format!("pack/{}/{p}", m.name), text));
        }
    }
    Ok(out)
}

/// `mappings.yml` of every installed pack that has one: (pack, text).
pub fn installed_mappings(packs: &Path) -> Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for m in list_installed(packs)? {
        if m.files.iter().any(|p| p == "mappings.yml") {
            let text = std::fs::read_to_string(packs.join(&m.name).join("mappings.yml"))?;
            out.push((m.name.clone(), text));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
