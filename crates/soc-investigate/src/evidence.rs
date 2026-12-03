//! Citations of raw events, checked in Rust at no model cost.
//!
//! The agents end each finding with the ids of the events that support it,
//! as `[evt:<uid>]`. A finding counts as verified only when every id it
//! cites passes two checks:
//!
//! 1. **Shown.** The id was in a `uid` (or `event_uids`) column of the alert
//!    or of a query result the model was shown. An id it never saw is made
//!    up.
//! 2. **Stored.** A query built here, not by the model, finds the id in the
//!    events table. The model writes its own queries, so a result can hold
//!    any text it chose (`SELECT 'x' AS uid`); only the store says an event
//!    exists.
//!
//! A finding with no citation stays a hypothesis. Unverified and uncited
//! findings stay in the report, marked, but never count as evidence: they
//! cannot support a dismissal or an escalation.

use std::collections::BTreeSet;
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use soc_query::QueryEngine;

static CITE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"evt:\s*([A-Za-z0-9][A-Za-z0-9._:\-]{0,127})").unwrap());

/// Column names whose values are event ids.
pub fn is_id_column(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "uid" | "event_uid" | "event_uids"
    )
}

/// The event ids in one cell of an id column: a string (comma-separated
/// for `event_uids`), or a list of strings.
pub fn ids_in(cell: &Value) -> Vec<String> {
    match cell {
        Value::String(s) => s
            .split(',')
            .map(str::trim)
            .filter(|s| is_plain_id(s))
            .map(str::to_string)
            .collect(),
        Value::Array(items) => items.iter().flat_map(ids_in).collect(),
        _ => Vec::new(),
    }
}

/// Ids that can be put in a query as a literal: letters, digits, `.`, `_`,
/// `:` and `-`, at most 128 characters.
fn is_plain_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}

/// The ids a text cites, in order, without repeats.
pub fn cited(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for c in CITE.captures_iter(text) {
        let id = c[1].trim_end_matches(['.', ':', '-']).to_string();
        if is_plain_id(&id) && !out.contains(&id) {
            out.push(id);
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Support {
    /// Every cited event was shown to the model and is in the store.
    Verified,
    /// It cites events, but not all of them check out.
    Unverified,
    /// It cites no event: a hypothesis.
    Uncited,
}

/// A finding with its citations and what the checks found.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CheckedFinding {
    pub text: String,
    pub cites: Vec<String>,
    pub support: Support,
    /// Cited ids that were never shown to the model or are not stored.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failed: Vec<String>,
}

/// Ids a model can cite at most per investigation; the rest are not checked.
const MAX_CHECKED: usize = 100;

/// Checks the citations of `findings` against the ids the model was shown
/// (`shown`) and the store. When the store cannot be asked, nothing is
/// verified.
pub async fn check(
    findings: &[String],
    shown: &BTreeSet<String>,
    engine: &QueryEngine,
) -> Vec<CheckedFinding> {
    let cites: Vec<Vec<String>> = findings.iter().map(|f| cited(f)).collect();
    let wanted: BTreeSet<&String> = cites
        .iter()
        .flatten()
        .filter(|id| shown.contains(*id))
        .take(MAX_CHECKED)
        .collect();
    let stored = stored_ids(&wanted, engine).await;
    findings
        .iter()
        .zip(cites)
        .map(|(text, cites)| {
            let failed: Vec<String> = cites
                .iter()
                .filter(|id| !(shown.contains(*id) && stored.contains(*id)))
                .cloned()
                .collect();
            let support = if cites.is_empty() {
                Support::Uncited
            } else if failed.is_empty() {
                Support::Verified
            } else {
                Support::Unverified
            };
            CheckedFinding {
                text: text.clone(),
                cites,
                support,
                failed,
            }
        })
        .collect()
}

/// Which of `ids` are in the events table, over the longest range the query
/// limits allow. The query is built here from plain ids only.
async fn stored_ids(ids: &BTreeSet<&String>, engine: &QueryEngine) -> BTreeSet<String> {
    if ids.is_empty() {
        return BTreeSet::new();
    }
    let list = ids
        .iter()
        .filter(|id| is_plain_id(id))
        .map(|id| format!("'{id}'"))
        .collect::<Vec<_>>()
        .join(", ");
    // A minute inside the limit, so the check never trips on it.
    let secs = engine
        .limits()
        .max_range
        .as_secs()
        .saturating_sub(60)
        .max(60);
    let sql = format!(
        "SELECT uid FROM events WHERE time > now() - INTERVAL '{secs} seconds' AND uid IN ({list})"
    );
    match engine.run(&sql).await {
        Ok(out) => out
            .result
            .rows
            .iter()
            .filter_map(|r| r.first().and_then(Value::as_str).map(str::to_string))
            .collect(),
        Err(e) => {
            tracing::warn!(error = %e, "could not check the events the AI cited");
            BTreeSet::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn citations_are_read_from_the_text() {
        assert_eq!(
            cited("root stopped logging [evt:0193-ab] [evt:0193-cd, evt:0193-ab]."),
            vec!["0193-ab", "0193-cd"]
        );
        assert_eq!(cited("evt:abc. then"), vec!["abc"]);
        assert!(cited("no ids; evt:'; DROP").is_empty());
    }

    #[test]
    fn ids_come_from_strings_lists_and_joined_lists() {
        assert_eq!(ids_in(&json!("a,b ,c")), vec!["a", "b", "c"]);
        assert_eq!(ids_in(&json!(["a", ["b"]])), vec!["a", "b"]);
        assert!(ids_in(&json!("x' OR '1'='1")).is_empty());
        assert!(ids_in(&json!(3)).is_empty());
    }
}
