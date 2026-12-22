//! Alert rules and their run state, each kept in one JSON file and replaced
//! atomically on change.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use soc_notify::Severity;

/// A scheduled-query alert rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct AlertRule {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Checked SQL. May use `$window_start` and `$window_end`.
    pub sql: String,
    /// How often the rule runs.
    pub interval_secs: u64,
    /// Fire when the query returns more than this many rows.
    pub threshold: usize,
    pub severity: Severity,
    /// Channel names from the server config.
    pub channels: Vec<String>,
    /// After firing, do not notify again for this long (0 = never hold back).
    pub throttle_secs: u64,
    pub enabled: bool,
    pub created: DateTime<Utc>,
    pub updated: DateTime<Utc>,
    /// Where a managed rule comes from (e.g. a Sigma file). Managed rules are
    /// changed by changing their source; through the API they can only be
    /// switched on or off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    /// For a Sigma correlation rule: the query returns the base rules'
    /// events and this plan decides which groups alert (see
    /// `soc_sigma::correlation`). Managed rules only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<Object>)]
    pub correlation: Option<soc_sigma::correlation::Plan>,
    /// How a single-event rule splits a run's rows into alerts (ADR 0031).
    /// Unset: one alert per entity (host, session, user, source address, in
    /// that order, as automatic cases use) when `threshold` is 0, and one
    /// alert per run for a rule with a threshold (a volume rule). Empty: one
    /// alert per run. Otherwise kinds (`host`, `session`, `user`, `ip`) or
    /// result columns: one alert per distinct value, and a threshold then
    /// counts the rows of each group. Correlations group by their own
    /// `group-by`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_by: Option<Vec<String>>,
    /// MITRE ATT&CK technique ids (`T1059.004`) and tactic short names
    /// (`persistence`) the rule looks for (ADR 0036). A Sigma rule's come
    /// from its `attack.*` tags; a correlation has its base rules' too.
    /// Copied onto each alert the rule raises.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack: Vec<String>,
    /// Free tags: a Sigma rule's `tags` as written.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// The event `source_type`s the rule reads, so coverage can tell a rule
    /// whose logs stopped coming. A Sigma rule's come from its `logsource`
    /// through the mappings; empty when not known.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_types: Vec<String>,
    /// Live, or test: a test rule's alerts are marked `test`, notify no
    /// one, open no case and are left out of automatic triage, so its
    /// noise can be measured before it goes live (ADR 0037).
    #[serde(default)]
    pub mode: RuleMode,
    /// For a managed rule: the mode an analyst chose, which a later sync
    /// keeps (a managed rule otherwise takes its mode from its file).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode_override: Option<RuleMode>,
    /// Bumped on every change of the rule's definition; each alert records
    /// the version it came from. 0 only in files written before versions.
    #[serde(default)]
    pub version: u64,
    /// Set for a first-seen rule (ADR 0038): of the rows the query returns,
    /// only those whose key is new for the history window count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_terms: Option<NewTerms>,
}

/// A first-seen rule's key and memory (ADR 0038).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
pub struct NewTerms {
    /// Result columns that together make the key, such as
    /// `["actor_user_name", "api_operation"]`.
    pub fields: Vec<String>,
    /// A key not seen for this many days is new again.
    #[serde(default = "default_history_days")]
    pub history_days: u32,
}

fn default_history_days() -> u32 {
    30
}

/// The most fields a new-terms key has.
pub const MAX_TERM_FIELDS: usize = 5;

/// Whether a rule's alerts are real.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum RuleMode {
    #[default]
    Live,
    Test,
}

/// Fields a client sends to create or replace a rule.
#[derive(Debug, Clone, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct RuleInput {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    pub sql: String,
    #[serde(default = "default_interval")]
    pub interval_secs: u64,
    #[serde(default)]
    pub threshold: usize,
    #[serde(default)]
    pub severity: Severity,
    #[serde(default)]
    pub channels: Vec<String>,
    #[serde(default)]
    pub throttle_secs: u64,
    #[serde(default = "yes")]
    pub enabled: bool,
    /// See [`AlertRule::group_by`].
    #[serde(default)]
    pub group_by: Option<Vec<String>>,
    /// See [`AlertRule::attack`]: `T1059.004` or `persistence`; cleaned
    /// and checked against the ATT&CK matrix.
    #[serde(default)]
    pub attack: Vec<String>,
    /// See [`AlertRule::tags`].
    #[serde(default)]
    pub tags: Vec<String>,
    /// See [`AlertRule::source_types`].
    #[serde(default)]
    pub source_types: Vec<String>,
    /// See [`AlertRule::mode`]. Unset: live for a new rule, unchanged for
    /// a replaced one.
    #[serde(default)]
    pub mode: Option<RuleMode>,
    /// See [`AlertRule::new_terms`].
    #[serde(default)]
    pub new_terms: Option<NewTerms>,
}

fn default_interval() -> u64 {
    300
}

/// A custom rule as an export writes it (one JSON object per line) and an
/// import reads it: the fields of [`RuleInput`] and the rule's id (ADR 0041).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, utoipa::ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ExportedRule {
    /// Kept across export and import, so the same rule is updated, not
    /// copied. Left out: a new rule with a new id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub sql: String,
    #[serde(default = "default_interval")]
    pub interval_secs: u64,
    #[serde(default)]
    pub threshold: usize,
    #[serde(default)]
    pub severity: Severity,
    #[serde(default)]
    pub channels: Vec<String>,
    #[serde(default)]
    pub throttle_secs: u64,
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group_by: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_types: Vec<String>,
    /// Live or test (ADR 0037); live when left out.
    #[serde(default)]
    pub mode: RuleMode,
    /// First-seen key (ADR 0038).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_terms: Option<NewTerms>,
}

impl From<&AlertRule> for ExportedRule {
    fn from(r: &AlertRule) -> Self {
        Self {
            id: Some(r.id.clone()),
            name: r.name.clone(),
            description: r.description.clone(),
            sql: r.sql.clone(),
            interval_secs: r.interval_secs,
            threshold: r.threshold,
            severity: r.severity,
            channels: r.channels.clone(),
            throttle_secs: r.throttle_secs,
            enabled: r.enabled,
            group_by: r.group_by.clone(),
            attack: r.attack.clone(),
            tags: r.tags.clone(),
            source_types: r.source_types.clone(),
            mode: r.mode,
            new_terms: r.new_terms.clone(),
        }
    }
}

impl ExportedRule {
    pub fn input(&self) -> RuleInput {
        RuleInput {
            name: self.name.clone(),
            description: self.description.clone(),
            sql: self.sql.clone(),
            interval_secs: self.interval_secs,
            threshold: self.threshold,
            severity: self.severity,
            channels: self.channels.clone(),
            throttle_secs: self.throttle_secs,
            enabled: self.enabled,
            group_by: self.group_by.clone(),
            attack: self.attack.clone(),
            tags: self.tags.clone(),
            source_types: self.source_types.clone(),
            mode: Some(self.mode),
            new_terms: self.new_terms.clone(),
        }
    }

    /// The same rule as a stored one would hold it (name and SQL trimmed,
    /// ATT&CK ids and tags cleaned as on save), to tell an unchanged rule
    /// from a changed one.
    pub fn normalized(&self) -> Self {
        let mut r = self.clone();
        r.name = r.name.trim().to_string();
        r.sql = r.sql.trim().trim_end_matches(';').trim().to_string();
        if let Ok(a) = soc_coverage::normalize_attack(&r.attack, soc_coverage::Matrix::bundled()) {
            r.attack = a;
        }
        r.tags = crate::clean_tags(std::mem::take(&mut r.tags));
        r.source_types = crate::clean_tags(std::mem::take(&mut r.source_types));
        r
    }
}

/// What an import does, or would do, with each rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "lowercase")]
pub enum ImportAction {
    Create,
    Update,
    Unchanged,
    Error,
}

/// One line of an import.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct ImportItem {
    /// The line of the input, from 1.
    pub line: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub name: String,
    pub action: ImportAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// The outcome of an import. Nothing is changed unless `applied`: a dry run
/// (the default) or any error leaves every rule as it was.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct ImportReport {
    pub applied: bool,
    pub create: usize,
    pub update: usize,
    pub unchanged: usize,
    pub errors: usize,
    pub rules: Vec<ImportItem>,
}

/// The most rules one import takes.
pub const MAX_IMPORT: usize = 1000;

fn yes() -> bool {
    true
}

pub const MIN_INTERVAL_SECS: u64 = 60;
pub const MAX_INTERVAL_SECS: u64 = 86_400;
pub const MAX_THROTTLE_SECS: u64 = 7 * 86_400;

/// What happened the last times a rule ran. Shown in the API and health page.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RuleState {
    pub last_run: Option<DateTime<Utc>>,
    /// End of the last `$window_start`/`$window_end` window; the next starts here.
    pub last_window_end: Option<DateTime<Utc>>,
    pub last_fired: Option<DateTime<Utc>>,
    pub last_row_count: Option<usize>,
    pub last_error: Option<String>,
    pub consecutive_errors: u32,
    pub runs: u64,
    pub fires: u64,
    /// Matches held back: by the throttle, or (correlation rules) because
    /// they continued a burst that already alerted.
    pub suppressed: u64,
    /// Correlation rules: the bursts last reported, per group (see
    /// [`Burst`]); keeps one burst from alerting on every run.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub bursts: std::collections::BTreeMap<String, Burst>,
    /// Single-event rules: the entities (groups) that alerted lately, so
    /// activity that goes on adds evidence to the open alert instead of
    /// raising a new one (ADR 0031). Keyed by the group (`host:web01`).
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub entities: std::collections::BTreeMap<String, EntitySeen>,
    /// For a first-seen rule: where its warm-up from history ended, so its
    /// key memory covers everything before (ADR 0038). Unset until then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terms_from: Option<DateTime<Utc>>,
    /// The longest window the rule reads at a time, in seconds, while there
    /// are more events than it can read in a whole one. Unset otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub piece_secs: Option<i64>,
    /// The last run read only the first part of its window: the rule goes on
    /// with the rest without waiting for its interval.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub behind: bool,
}

/// Whether a managed rule comes from `[decoys]`. Such a rule can be removed
/// in the config only, never silenced through the API.
pub(crate) fn is_decoy_origin(origin: &str) -> bool {
    origin.starts_with("decoy:")
}

/// An entity a single-event rule alerted on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntitySeen {
    /// The alert its activity is added to: its own, or the run's summary
    /// alert when the run went over the cap.
    pub alert_id: String,
    /// When that alert was raised.
    pub alerted: DateTime<Utc>,
    /// The last run that matched it.
    pub seen: DateTime<Utc>,
}

/// A group's burst that a correlation rule already alerted on.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Burst {
    /// When the alert for this burst was raised.
    pub alerted: DateTime<Utc>,
    /// The newest event time of the latest match that continued it.
    pub last: DateTime<Utc>,
    /// The alert raised for it, which later matches add their evidence to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert_id: Option<String>,
    /// The burst's evidence so far, as its alert row shows it: oldest event
    /// time, events, distinct values (value_count) and sampled event ids.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first: Option<DateTime<Utc>>,
    #[serde(default)]
    pub events: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distinct: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uids: Vec<String>,
}

/// A JSON file holding a value, written atomically (temp file, then rename).
#[derive(Clone)]
pub(crate) struct JsonFile<T> {
    path: Option<PathBuf>,
    value: Arc<Mutex<T>>,
}

impl<T: Serialize + DeserializeOwned + Default + Clone> JsonFile<T> {
    pub fn open(path: impl AsRef<Path>) -> std::io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let value = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).map_err(std::io::Error::other)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => T::default(),
            Err(e) => return Err(e),
        };
        Ok(Self {
            path: Some(path),
            value: Arc::new(Mutex::new(value)),
        })
    }

    pub fn in_memory() -> Self {
        Self {
            path: None,
            value: Arc::default(),
        }
    }

    pub fn get(&self) -> T {
        self.value.lock().expect("json file lock").clone()
    }

    /// Changes the value and persists it; the change is kept only if the write succeeds.
    pub fn update<R>(&self, f: impl FnOnce(&mut T) -> R) -> std::io::Result<R> {
        let mut g = self.value.lock().expect("json file lock");
        let mut next = g.clone();
        let r = f(&mut next);
        if let Some(path) = &self.path {
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let tmp = path.with_extension("tmp");
            std::fs::write(
                &tmp,
                serde_json::to_vec_pretty(&next).map_err(std::io::Error::other)?,
            )?;
            std::fs::rename(tmp, path)?;
        }
        *g = next;
        Ok(r)
    }
}

pub(crate) type Rules = JsonFile<Vec<AlertRule>>;
pub(crate) type States = JsonFile<BTreeMap<String, RuleState>>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_file_persists_and_reloads() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("x.json");
        let f: JsonFile<Vec<u32>> = JsonFile::open(&p).unwrap();
        f.update(|v| v.push(7)).unwrap();
        assert_eq!(JsonFile::<Vec<u32>>::open(&p).unwrap().get(), vec![7]);
    }

    #[test]
    fn input_defaults() {
        let i: RuleInput = serde_json::from_str(r#"{"name":"n","sql":"SELECT 1"}"#).unwrap();
        assert_eq!(i.interval_secs, 300);
        assert_eq!(i.threshold, 0);
        assert_eq!(i.severity, Severity::Medium);
        assert!(i.enabled);
        assert!(serde_json::from_str::<RuleInput>(r#"{"name":"n","sql":"x","bogus":1}"#).is_err());
    }

    #[test]
    fn exported_rules_keep_their_first_seen_key() {
        let e: ExportedRule = serde_json::from_str(
            r#"{"name":"n","sql":"SELECT 1","new_terms":{"fields":["actor_user_name"]}}"#,
        )
        .unwrap();
        let nt = e.input().new_terms.unwrap();
        assert_eq!(nt.fields, vec!["actor_user_name".to_string()]);
        assert_eq!(nt.history_days, 30);
        let back = serde_json::to_value(&e).unwrap();
        assert_eq!(back["new_terms"]["history_days"], 30);
    }
}
