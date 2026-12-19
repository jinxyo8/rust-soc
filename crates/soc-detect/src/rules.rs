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
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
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
    /// MITRE ATT&CK techniques (`T1059.004`) and tactics (`persistence`)
    /// the rule detects (ADR 0036). A Sigma rule takes them from its
    /// `attack.*` tags, a correlation from its own and its base rules'.
    /// Copied onto every alert the rule raises.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack: Vec<String>,
    /// Free-form tags; a Sigma rule's `tags` as written.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// The `source_type`s the rule's events come from: a Sigma rule's
    /// log source through the mappings; for a custom rule, the
    /// `source_type = '...'` and `source_type IN (...)` its SQL names.
    /// Empty when not known. Coverage uses it to tell whether the rule can
    /// see anything (ADR 0036).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub source_types: Vec<String>,
}

/// Fields a client sends to create or replace a rule.
#[derive(Debug, Clone, Deserialize)]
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
    /// ATT&CK technique ids or tactic names; see [`AlertRule::attack`].
    /// `attack.t1059.004` and `t1059.004` are read as `T1059.004`.
    #[serde(default)]
    pub attack: Vec<String>,
    /// See [`AlertRule::tags`].
    #[serde(default)]
    pub tags: Vec<String>,
}

/// The most ATT&CK references and tags a rule may have, and the longest tag.
pub const MAX_TAGS: usize = 64;
pub const MAX_TAG_LEN: usize = 128;

/// Checks a custom rule's ATT&CK references and tags; returns them in the
/// stored form, each once.
pub fn check_metadata(
    attack: &[String],
    tags: &[String],
) -> Result<(Vec<String>, Vec<String>), String> {
    if attack.len() > MAX_TAGS || tags.len() > MAX_TAGS {
        return Err(format!(
            "a rule has at most {MAX_TAGS} ATT&CK references and {MAX_TAGS} tags"
        ));
    }
    let mut a: Vec<String> = Vec::new();
    for r in attack {
        let r = soc_attack::check_ref(r)?;
        if !a.contains(&r) {
            a.push(r);
        }
    }
    let mut t: Vec<String> = Vec::new();
    for tag in tags {
        let tag = tag.trim();
        if tag.is_empty() || tag.len() > MAX_TAG_LEN || tag.chars().any(char::is_control) {
            return Err(format!(
                "a tag is 1 to {MAX_TAG_LEN} characters with no control characters"
            ));
        }
        if !t.iter().any(|x| x == tag) {
            t.push(tag.to_string());
        }
    }
    Ok((a, t))
}

/// The `source_type` values a rule's SQL compares with: `source_type =
/// 'x'` and `source_type IN ('x', 'y')`, any case, optionally quoted or
/// qualified. A rule naming none gets an empty list (any source).
pub fn source_types_in(sql: &str) -> Vec<String> {
    let lower = sql.to_ascii_lowercase();
    let bytes = sql.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut from = 0;
    while let Some(i) = lower[from..].find("source_type") {
        let start = from + i;
        from = start + "source_type".len();
        // A whole word: not part of `xsource_type` or `source_type_x`.
        let before = start.checked_sub(1).map(|j| bytes[j]);
        if before.is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_') {
            continue;
        }
        let mut j = from;
        if bytes.get(j) == Some(&b'"') {
            j += 1;
        }
        if bytes
            .get(j)
            .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
        {
            continue;
        }
        while bytes.get(j).is_some_and(u8::is_ascii_whitespace) {
            j += 1;
        }
        let values = if bytes.get(j) == Some(&b'=') {
            j += 1;
            literals(sql, j, false)
        } else if lower[j..].starts_with("in") {
            j += 2;
            while bytes.get(j).is_some_and(u8::is_ascii_whitespace) {
                j += 1;
            }
            if bytes.get(j) != Some(&b'(') {
                continue;
            }
            literals(sql, j + 1, true)
        } else {
            continue;
        };
        for v in values {
            if !out.contains(&v) {
                out.push(v);
            }
        }
    }
    out
}

/// String literals from `at`: one, or (`list`) a comma-separated list up to `)`.
fn literals(sql: &str, mut at: usize, list: bool) -> Vec<String> {
    let b = sql.as_bytes();
    let mut out = Vec::new();
    loop {
        while b.get(at).is_some_and(u8::is_ascii_whitespace) {
            at += 1;
        }
        if b.get(at) != Some(&b'\'') {
            return out;
        }
        at += 1;
        let mut v = String::new();
        loop {
            match sql[at..].chars().next() {
                None => return out,
                Some('\'') if b.get(at + 1) == Some(&b'\'') => {
                    v.push('\'');
                    at += 2;
                }
                Some('\'') => {
                    at += 1;
                    break;
                }
                Some(c) => {
                    v.push(c);
                    at += c.len_utf8();
                }
            }
        }
        out.push(v);
        if !list {
            return out;
        }
        while b.get(at).is_some_and(u8::is_ascii_whitespace) {
            at += 1;
        }
        if b.get(at) != Some(&b',') {
            return out;
        }
        at += 1;
    }
}

fn default_interval() -> u64 {
    300
}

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
    fn rules_saved_before_attack_metadata_still_load() {
        let old = r#"[{"id":"r","name":"n","sql":"SELECT 1","interval_secs":300,"threshold":0,
            "severity":"high","channels":[],"throttle_secs":0,"enabled":true,
            "created":"2026-12-01T00:00:00Z","updated":"2026-12-01T00:00:00Z"}]"#;
        let v: Vec<AlertRule> = serde_json::from_str(old).unwrap();
        assert!(v[0].attack.is_empty() && v[0].tags.is_empty() && v[0].source_types.is_empty());
        let back = serde_json::to_string(&v[0]).unwrap();
        assert!(!back.contains("attack") && !back.contains("source_types"));
    }

    #[test]
    fn metadata_is_checked_and_normalized() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let (a, t) = check_metadata(
            &s(&["attack.t1059.004", "T1059.004", "privilege_escalation"]),
            &s(&[" team:web ", "team:web"]),
        )
        .unwrap();
        assert_eq!(a, s(&["T1059.004", "privilege-escalation"]));
        assert_eq!(t, s(&["team:web"]));
        assert!(check_metadata(&s(&["T12"]), &[]).is_err());
        assert!(check_metadata(&[], &s(&[""])).is_err());
        assert!(check_metadata(&[], &s(&["a\nb"])).is_err());
    }

    #[test]
    fn source_types_are_read_from_sql() {
        assert_eq!(
            source_types_in(
                "SELECT * FROM events WHERE source_type = 'linux:auditd' AND x = 1 \
                 OR \"source_type\" IN ('aws:cloudtrail', 'it''s') OR e.SOURCE_TYPE='linux:auditd'"
            ),
            ["linux:auditd", "aws:cloudtrail", "it's"]
        );
        assert!(source_types_in("SELECT source_type, count(*) FROM events GROUP BY 1").is_empty());
        assert!(
            source_types_in("SELECT 1 WHERE my_source_type = 'x' OR source_types = 'y'").is_empty()
        );
        assert!(source_types_in("WHERE source_type = 'unterminated").is_empty());
    }
}
