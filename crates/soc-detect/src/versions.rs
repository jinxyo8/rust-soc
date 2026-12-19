//! Every version of every rule (ADR 0037).
//!
//! A change to a rule's definition (a custom rule through the API, a
//! managed rule when its file changes, a restore or a mode change) appends
//! one line to `rule_versions.jsonl` beside `alert_rules.json`: the version
//! number, a hash of the definition, who made it, when, and the whole
//! definition. Switching a rule on or off is not a version. The file is
//! only appended to; it is read once at start.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use soc_notify::Severity;

use crate::rules::{AlertRule, RuleMode};

/// What a rule does: everything a version records.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Definition {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub sql: String,
    pub interval_secs: u64,
    pub threshold: usize,
    pub severity: Severity,
    pub channels: Vec<String>,
    pub throttle_secs: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_by: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_types: Vec<String>,
    #[serde(default)]
    pub mode: RuleMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation: Option<soc_sigma::correlation::Plan>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_terms: Option<crate::rules::NewTerms>,
}

impl Definition {
    pub fn of(r: &AlertRule) -> Self {
        Self {
            name: r.name.clone(),
            description: r.description.clone(),
            sql: r.sql.clone(),
            interval_secs: r.interval_secs,
            threshold: r.threshold,
            severity: r.severity,
            channels: r.channels.clone(),
            throttle_secs: r.throttle_secs,
            group_by: r.group_by.clone(),
            attack: r.attack.clone(),
            tags: r.tags.clone(),
            source_types: r.source_types.clone(),
            mode: r.mode,
            correlation: r.correlation.clone(),
            new_terms: r.new_terms.clone(),
        }
    }

    /// SHA-256 of the definition's JSON, hex, first 16 characters.
    pub fn hash(&self) -> String {
        let json = serde_json::to_vec(self).unwrap_or_default();
        hex::encode(Sha256::digest(&json))[..16].to_string()
    }
}

/// Why a version was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Created,
    Updated,
    Restored,
    /// The rule's file changed (managed rules).
    Synced,
    /// The mode changed (test or live).
    Mode,
    /// The rule existed before versions were kept.
    Existing,
}

/// One version of one rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleVersion {
    pub rule_id: String,
    pub version: u64,
    pub hash: String,
    pub by: String,
    pub at: DateTime<Utc>,
    pub change: Change,
    /// For a restore: the version brought back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restored_from: Option<u64>,
    pub definition: Definition,
}

/// The versions file.
#[derive(Clone)]
pub struct Versions {
    path: Option<PathBuf>,
    by_rule: Arc<Mutex<BTreeMap<String, Vec<RuleVersion>>>>,
}

impl Versions {
    /// Reads `path`; a missing file is empty. Lines that cannot be read
    /// (a torn last line after a crash) are skipped.
    pub fn open(path: impl Into<PathBuf>) -> std::io::Result<Self> {
        let path = path.into();
        let mut by_rule: BTreeMap<String, Vec<RuleVersion>> = BTreeMap::new();
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                for line in text.lines().filter(|l| !l.trim().is_empty()) {
                    match serde_json::from_str::<RuleVersion>(line) {
                        Ok(v) => by_rule.entry(v.rule_id.clone()).or_default().push(v),
                        Err(e) => tracing::warn!(error = %e, "skipping an unreadable rule version"),
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        Ok(Self {
            path: Some(path),
            by_rule: Arc::new(Mutex::new(by_rule)),
        })
    }

    pub fn in_memory() -> Self {
        Self {
            path: None,
            by_rule: Arc::default(),
        }
    }

    /// A rule's versions, oldest first.
    pub fn of(&self, rule_id: &str) -> Vec<RuleVersion> {
        self.by_rule
            .lock()
            .expect("versions lock")
            .get(rule_id)
            .cloned()
            .unwrap_or_default()
    }

    /// One version.
    pub fn get(&self, rule_id: &str, version: u64) -> Option<RuleVersion> {
        self.of(rule_id).into_iter().find(|v| v.version == version)
    }

    /// Appends versions; kept in memory only once written.
    pub fn append(&self, versions: Vec<RuleVersion>) -> std::io::Result<()> {
        if versions.is_empty() {
            return Ok(());
        }
        let mut g = self.by_rule.lock().expect("versions lock");
        if let Some(path) = &self.path {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let mut buf = Vec::new();
            for v in &versions {
                serde_json::to_writer(&mut buf, v).map_err(std::io::Error::other)?;
                buf.push(b'\n');
            }
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)?;
            f.write_all(&buf)?;
            f.sync_data()?;
        }
        for v in versions {
            g.entry(v.rule_id.clone()).or_default().push(v);
        }
        Ok(())
    }
}

/// A version record for `rule` as it is now.
pub fn record(
    rule: &AlertRule,
    by: &str,
    change: Change,
    restored_from: Option<u64>,
) -> RuleVersion {
    let definition = Definition::of(rule);
    RuleVersion {
        rule_id: rule.id.clone(),
        version: rule.version,
        hash: definition.hash(),
        by: by.to_string(),
        at: rule.updated,
        change,
        restored_from,
        definition,
    }
}
