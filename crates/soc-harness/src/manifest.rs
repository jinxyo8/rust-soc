//! A campaign manifest: which operations make up a scored campaign, over
//! what period, and how their events are labelled.
//!
//! ```json
//! {"campaign": "discovery-replay",
//!  "title": "Caldera Discovery replay",
//!  "period": {"from": "2026-12-03T00:00:00Z", "to": "2026-12-04T00:00:00Z"},
//!  "operations": [
//!    {"id": "lab-discovery-replay", "event_log": "event-logs.json",
//!     "labels": "process-lineage"}]}
//! ```
//!
//! A campaign is one or more Caldera operations (a stage a day, for
//! example) scored together; each operation keeps its own event log. The
//! step ids in a report are `<operation id>#<step number>`. The period is
//! the stretch of time whose alerts are all counted, whether or not an
//! operation ran in it, and a campaign may have no operation at all (a
//! benign-only interval). `labels` says how events are tied to steps:
//! `process-lineage` (see [`crate::labels`]), `listed` (written down in the
//! file `label_file` names, for records with no process, such as cloud and
//! MCP call logs) or, left out, `off`.
//!
//! The manifest is for scoring only. Detection never reads it.
//!
//! 戰役清單：哪些演練組成一個被評分的戰役、評分的期間，以及如何標註事件。
//! 只用於評分，偵測從不讀取。

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::caldera::{Operation, parse_time};

/// How a campaign's events are tied to its steps.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LabelMethod {
    /// No labels: a step's command, host and time are all there is.
    #[default]
    Off,
    /// Processes the step started, and what they wrote.
    ProcessLineage,
    /// The log lines the operation's `label_file` gives to the step.
    Listed,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub campaign: String,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub period: Option<ManifestPeriod>,
    #[serde(default)]
    pub operations: Vec<ManifestOperation>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestPeriod {
    pub from: String,
    pub to: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestOperation {
    pub id: String,
    /// The operation's event logs, a path relative to the manifest.
    pub event_log: String,
    #[serde(default)]
    pub labels: LabelMethod,
    /// For `listed`: a JSON object from a log line (`"<file>:<line>"`, the
    /// first line is 1) to the number of the step it belongs to. A path
    /// relative to the manifest.
    #[serde(default)]
    pub label_file: Option<String>,
}

/// A stretch of time: from (included) to (excluded).
pub type Period = (DateTime<Utc>, DateTime<Utc>);

/// What the scorer scores: operations over a period.
#[derive(Debug, Clone, Default)]
pub struct Campaign {
    pub id: Option<String>,
    pub title: Option<String>,
    /// Every alert in this period counts, whether or not an operation ran.
    /// `None` scores the runs and their tails only.
    pub period: Option<Period>,
    pub operations: Vec<Operation>,
    /// For each operation, how its events are labelled.
    pub labels: Vec<LabelMethod>,
    /// For each operation labelled `listed`, the step of each log line
    /// (`<file>:<line>`), by the operation's position.
    pub listed: BTreeMap<usize, BTreeMap<String, usize>>,
}

impl Campaign {
    /// One operation read on its own: no period, no labels.
    pub fn single(op: Operation) -> Self {
        Campaign {
            operations: vec![op],
            labels: vec![LabelMethod::Off],
            ..Default::default()
        }
    }
}

/// Ids end up in reports and file names: letters, digits, `.`, `_`, `-`.
fn valid_id(id: &str) -> bool {
    (1..=64).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// A path under the manifest's folder, with no way out of it.
fn valid_path(p: &str) -> bool {
    !p.is_empty()
        && !p.starts_with('/')
        && !p.contains('\\')
        && p.split('/').all(|c| !c.is_empty() && c != "." && c != "..")
}

impl Manifest {
    pub fn parse(text: &str) -> Result<Self, String> {
        let m: Manifest =
            serde_json::from_str(text).map_err(|e| format!("manifest is not valid: {e}"))?;
        if !valid_id(&m.campaign) {
            return Err(format!(
                "campaign id {:?}: use 1 to 64 letters, digits, '.', '_' or '-'",
                m.campaign
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for op in &m.operations {
            if !valid_id(&op.id) {
                return Err(format!(
                    "operation id {:?}: use 1 to 64 letters, digits, '.', '_' or '-'",
                    op.id
                ));
            }
            if !seen.insert(op.id.as_str()) {
                return Err(format!("operation id {} is used twice", op.id));
            }
            if !valid_path(&op.event_log) {
                return Err(format!(
                    "event_log {:?} of operation {}: use a path inside the manifest's folder",
                    op.event_log, op.id
                ));
            }
            match (&op.label_file, op.labels) {
                (Some(f), LabelMethod::Listed) if !valid_path(f) => {
                    return Err(format!(
                        "label_file {f:?} of operation {}: use a path inside the manifest's folder",
                        op.id
                    ));
                }
                (None, LabelMethod::Listed) => {
                    return Err(format!(
                        "operation {} has listed labels and needs a label_file",
                        op.id
                    ));
                }
                (Some(_), m) if m != LabelMethod::Listed => {
                    return Err(format!(
                        "operation {} has a label_file, which only listed labels read",
                        op.id
                    ));
                }
                _ => {}
            }
        }
        m.period()?;
        Ok(m)
    }

    fn period(&self) -> Result<Option<Period>, String> {
        let Some(p) = &self.period else {
            return Ok(None);
        };
        let t = |what: &str, s: &str| {
            parse_time(s).ok_or_else(|| format!("period {what} {s:?} is not a time"))
        };
        let (from, to) = (t("from", &p.from)?, t("to", &p.to)?);
        if from >= to {
            return Err(format!("period must end after it starts ({from} to {to})"));
        }
        Ok(Some((from, to)))
    }

    /// Reads each operation's event log through `read` (given the path
    /// from the manifest) and makes the campaign.
    pub fn campaign(
        &self,
        mut read: impl FnMut(&str) -> Result<String, String>,
    ) -> Result<Campaign, String> {
        let mut c = Campaign {
            id: Some(self.campaign.clone()),
            title: self.title.clone(),
            period: self.period()?,
            ..Default::default()
        };
        for (i, m) in self.operations.iter().enumerate() {
            let text = read(&m.event_log)?;
            let mut op = Operation::from_event_logs(&text)
                .map_err(|e| format!("{} ({}): {e}", m.event_log, m.id))?;
            op.id = m.id.clone();
            if let Some(f) = &m.label_file {
                let lines: BTreeMap<String, usize> =
                    serde_json::from_str(&read(f)?).map_err(|e| format!("{f} ({}): {e}", m.id))?;
                if let Some((line, n)) = lines
                    .iter()
                    .find(|(_, n)| !op.steps.iter().any(|s| s.n == **n))
                {
                    return Err(format!(
                        "{f} ({}): {line} names step {n}, which is not in {}",
                        m.id, m.event_log
                    ));
                }
                c.listed.insert(i, lines);
            }
            c.operations.push(op);
            c.labels.push(m.labels);
        }
        Ok(c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GOOD: &str = r#"{"campaign": "c1", "title": "T",
        "period": {"from": "2026-12-03T00:00:00Z", "to": "2026-12-04T00:00:00Z"},
        "operations": [
          {"id": "op-a", "event_log": "a.json", "labels": "process-lineage"},
          {"id": "op-b", "event_log": "logs/b.json"}]}"#;

    #[test]
    fn reads_a_campaign_and_its_operations() {
        let m = Manifest::parse(GOOD).unwrap();
        let log = |name: &str| {
            Ok(format!(
                r#"[{{"command": "{name}", "delegated_timestamp": "2026-12-03T06:00:00Z",
                     "operation_metadata": {{"operation_name": "caldera name"}}}}]"#
            ))
        };
        let c = m.campaign(log).unwrap();
        assert_eq!(c.id.as_deref(), Some("c1"));
        assert_eq!(c.title.as_deref(), Some("T"));
        let (from, to) = c.period.unwrap();
        assert_eq!(to - from, chrono::Duration::days(1));
        let ids: Vec<&str> = c.operations.iter().map(|o| o.id.as_str()).collect();
        assert_eq!(ids, ["op-a", "op-b"], "the manifest names the operations");
        assert_eq!(c.operations[0].name.as_deref(), Some("caldera name"));
        assert_eq!(c.labels, [LabelMethod::ProcessLineage, LabelMethod::Off]);
        // A bare operation has no period and no labels.
        let single = Campaign::single(c.operations[0].clone());
        assert_eq!((single.period, single.id), (None, None));
        assert_eq!(single.labels, [LabelMethod::Off]);
    }

    #[test]
    fn listed_labels_come_from_their_file() {
        let m = Manifest::parse(
            r#"{"campaign": "c", "operations": [
                {"id": "a", "event_log": "a.json", "labels": "listed", "label_file": "labels.json"}]}"#,
        )
        .unwrap();
        let read = |labels: &'static str| {
            move |p: &str| {
                Ok(match p {
                    "labels.json" => labels.to_string(),
                    _ => r#"[{"command": "x", "delegated_timestamp": "2026-12-03T06:00:00Z"}]"#
                        .to_string(),
                })
            }
        };
        let c = m.campaign(read(r#"{"mcp.log:3": 1}"#)).unwrap();
        assert_eq!(c.labels, [LabelMethod::Listed]);
        assert_eq!(c.listed[&0]["mcp.log:3"], 1);
        // A step the operation does not have is a mistake in the file.
        let e = m.campaign(read(r#"{"mcp.log:3": 2}"#)).unwrap_err();
        assert!(e.contains("step 2"), "{e}");
        assert!(m.campaign(read("[]")).is_err());
    }

    #[test]
    fn a_campaign_may_have_no_operation() {
        let m = Manifest::parse(
            r#"{"campaign": "quiet", "period": {"from": "2026-12-03T09:00:00Z", "to": "2026-12-03T11:00:00Z"}}"#,
        )
        .unwrap();
        let c = m.campaign(|_| Err("no file".into())).unwrap();
        assert!(c.operations.is_empty() && c.period.is_some());
    }

    #[test]
    fn rejects_what_would_mislead_or_escape() {
        let bad = |text: &str| Manifest::parse(text).unwrap_err();
        assert!(bad("[]").contains("not valid"));
        assert!(bad(r#"{"campaign": "c", "extra": 1}"#).contains("not valid"));
        assert!(bad(r#"{"campaign": "has space"}"#).contains("campaign id"));
        assert!(
            bad(r#"{"campaign": "c", "operations": [{"id": "a b", "event_log": "x"}]}"#)
                .contains("operation id")
        );
        assert!(bad(
            r#"{"campaign": "c", "operations": [{"id": "a", "event_log": "x"}, {"id": "a", "event_log": "y"}]}"#
        )
        .contains("used twice"));
        for path in ["/etc/passwd", "../x.json", "a/../../x", "a//b", "a\\b", ""] {
            let text = format!(
                r#"{{"campaign": "c", "operations": [{{"id": "a", "event_log": {path:?}}}]}}"#
            );
            assert!(bad(&text).contains("event_log"), "{path}");
        }
        assert!(
            bad(r#"{"campaign": "c", "period": {"from": "nope", "to": "2026-12-04T00:00:00Z"}}"#)
                .contains("not a time")
        );
        assert!(bad(
            r#"{"campaign": "c", "period": {"from": "2026-12-04T00:00:00Z", "to": "2026-12-03T00:00:00Z"}}"#
        )
        .contains("end after"));
        assert!(bad(r#"{"campaign": "c", "operations": [{"id": "a", "event_log": "x", "labels": "magic"}]}"#)
            .contains("not valid"));
        for (op, why) in [
            (r#""labels": "listed""#, "needs a label_file"),
            (r#""labels": "listed", "label_file": "../l.json""#, "inside"),
            (r#""label_file": "l.json""#, "only listed labels"),
        ] {
            let text = format!(
                r#"{{"campaign": "c", "operations": [{{"id": "a", "event_log": "x", {op}}}]}}"#
            );
            assert!(bad(&text).contains(why), "{op}");
        }
        let m =
            Manifest::parse(r#"{"campaign": "c", "operations": [{"id": "a", "event_log": "x"}]}"#)
                .unwrap();
        assert!(
            m.campaign(|_| Ok("not json".into()))
                .unwrap_err()
                .contains("a")
        );
    }
}
