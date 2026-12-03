//! Citations of raw events, checked in Rust at no model cost.
//!
//! The agents end each finding with the ids of the events that support it,
//! as `[evt:<uid>]` (several in one bracket: `[evt:a, evt:b]`). A finding
//! counts as verified only when every citation in it is well formed and
//! every id it cites passes two checks:
//!
//! 1. **Shown.** The id was in a `uid` (or `event_uids`) column of the alert
//!    or of a query result the model was shown. An id it never saw is made
//!    up.
//! 2. **Stored.** A query built here, not by the model, finds the id in the
//!    events table. The model writes its own queries, so a result can hold
//!    any text it chose (`SELECT 'x' AS uid`); only the store says an event
//!    exists. The same query reads what the store holds about each cited
//!    event (time, source, operation, user, address, host), and reports show
//!    it next to the finding, so an analyst sees at once whether the event
//!    says what the finding claims.
//!
//! Verified does not mean true: Rust cannot tell whether an event supports a
//! claim. So what a verified citation unlocks is narrow:
//!
//! - **A dismissal** needs a verified finding that cites an event besides
//!   the subject's own that shares its user, address or host ("root signs in
//!   from this address every day [evt:...]"). Citing the alert's own event
//!   to dismiss it proves nothing, and neither does an unrelated event.
//! - **An escalation** needs a verified finding that cites the subject's own
//!   events or related ones.
//!
//! A finding with no citation stays a hypothesis. Unverified and uncited
//! findings stay in the report, marked, but never count as evidence.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use chrono::{DateTime, Utc};
use serde::Serialize;
use serde_json::Value;
use soc_query::QueryEngine;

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

/// Citations one finding may make; the rest count as malformed.
pub const MAX_CITES_PER_FINDING: usize = 20;

/// The citations in a finding.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Citations {
    /// Well-formed ids, in order, without repeats.
    pub ids: Vec<String>,
    /// Citations that are not `[evt:<id>]` (cut to 60 characters).
    pub malformed: Vec<String>,
}

/// Reads the `[evt:<id>]` brackets of a finding. Inside a bracket, ids are
/// separated by commas and may repeat the `evt:` prefix. Anything else in a
/// bracket, a bracket that does not close, or more than
/// [`MAX_CITES_PER_FINDING`] ids makes the finding's citations malformed.
/// `evt:` outside brackets is not a citation. Linear in the text.
pub fn citations(text: &str) -> Citations {
    let mut out = Citations::default();
    let mut seen: HashSet<&str> = HashSet::new();
    let cut = |s: &str| s.chars().take(60).collect::<String>();
    let mut rest = text;
    while let Some(i) = rest.find("[evt:") {
        let inner_start = &rest[i + 1..];
        let Some(end) = inner_start.find(']') else {
            out.malformed.push(cut(inner_start));
            break;
        };
        for item in inner_start[..end].split(',') {
            let item = item.trim();
            let id = item.strip_prefix("evt:").unwrap_or(item).trim();
            if !is_plain_id(id) {
                out.malformed.push(cut(item));
            } else if seen.contains(id) {
                // A repeat is harmless, even at the cap.
            } else if out.ids.len() >= MAX_CITES_PER_FINDING {
                out.malformed.push(cut(item));
            } else {
                seen.insert(id);
                out.ids.push(id.to_string());
            }
        }
        rest = &inner_start[end + 1..];
    }
    out
}

/// The ids a text cites, in order, without repeats.
pub fn cited(text: &str) -> Vec<String> {
    citations(text).ids
}

/// What the investigation is about: its own events, and the users,
/// addresses and hosts they name.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Subject {
    pub events: BTreeSet<String>,
    /// `user:<name>`, `ip:<address>`, `host:<name>`, lowercased.
    pub entities: BTreeSet<String>,
}

/// What the store holds about one cited event, read by Rust, not the model.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct EventFacts {
    pub uid: String,
    pub time: String,
    pub source: String,
    /// The API operation, else the HTTP method and URL, else the message.
    pub operation: String,
    pub user: String,
    pub ip: String,
    pub host: String,
    /// The operation for a notification: the API operation, else the HTTP
    /// method and URL path. No query string (it can carry tokens, such as
    /// a password-reset link) and no free message text.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub page_operation: String,
}

impl EventFacts {
    /// Its users, addresses and hosts, as in [`Subject::entities`].
    fn entities(&self) -> impl Iterator<Item = String> + '_ {
        [("user", &self.user), ("ip", &self.ip), ("host", &self.host)]
            .into_iter()
            .filter(|(_, v)| !v.is_empty() && *v != "-")
            .map(|(k, v)| format!("{k}:{}", v.to_lowercase()))
    }

    /// One line for a report.
    pub fn line(&self) -> String {
        [
            &self.time,
            &self.source,
            &self.operation,
            &self.user,
            &self.ip,
            &self.host,
        ]
        .into_iter()
        .filter(|v| !v.is_empty())
        .map(|v| v.chars().take(100).collect::<String>())
        .collect::<Vec<_>>()
        .join(" · ")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Support {
    /// Every citation is well formed, and every cited event was shown to
    /// the model and is in the store.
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
    /// Cited ids that were never shown to the model or are not stored, and
    /// malformed citations.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub failed: Vec<String>,
    /// It cites one of the subject's own events.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own: bool,
    /// It cites an event besides the subject's own that shares its user,
    /// address or host.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub related: bool,
    /// The cited ids that are the subject's own events or related ones:
    /// only these may go into an escalation. A finding that also cites an
    /// unrelated event does not carry that event along.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub backing: Vec<String>,
}

impl CheckedFinding {
    /// Whether it can back a benign or false-positive verdict: verified,
    /// citing related events beyond the subject's own.
    pub fn backs_dismissal(&self) -> bool {
        self.support == Support::Verified && self.related
    }

    /// Whether it can back an escalation: verified, citing the subject's own
    /// events or related ones.
    pub fn backs_escalation(&self) -> bool {
        self.support == Support::Verified && (self.own || self.related)
    }
}

/// [`check`]'s result.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Checked {
    pub findings: Vec<CheckedFinding>,
    /// The stored events the findings cite, in citation order.
    pub events: Vec<EventFacts>,
}

/// Ids a model can cite at most per investigation; the rest are not checked.
const MAX_CHECKED: usize = 100;

/// Store queries per check at most (one per day of ingest time).
const MAX_LOOKUPS: usize = 8;

/// Checks the citations of `findings` against the ids the model was shown
/// (`shown`) and the store, and relates them to `subject`. When the store
/// cannot be asked, nothing is verified.
pub async fn check(
    findings: &[String],
    shown: &BTreeSet<String>,
    subject: &Subject,
    engine: &QueryEngine,
) -> Checked {
    let cites: Vec<Citations> = findings.iter().map(|f| citations(f)).collect();
    let mut wanted: Vec<String> = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    for id in cites.iter().flat_map(|c| c.ids.iter()) {
        if wanted.len() >= MAX_CHECKED {
            break;
        }
        if shown.contains(id) && seen.insert(id) {
            wanted.push(id.clone());
        }
    }
    let stored = lookup(&wanted, engine).await;
    let findings = findings
        .iter()
        .zip(cites)
        .map(|(text, c)| {
            let mut failed: Vec<String> = c
                .ids
                .iter()
                .filter(|id| !(shown.contains(*id) && stored.contains_key(*id)))
                .cloned()
                .collect();
            failed.extend(c.malformed.iter().map(|m| format!("malformed: {m}")));
            let support = if c.ids.is_empty() && c.malformed.is_empty() {
                Support::Uncited
            } else if failed.is_empty() {
                Support::Verified
            } else {
                Support::Unverified
            };
            let is_related = |id: &String| {
                !subject.events.contains(id)
                    && stored
                        .get(id)
                        .is_some_and(|f| f.entities().any(|e| subject.entities.contains(&e)))
            };
            let own = c.ids.iter().any(|id| subject.events.contains(id));
            let related = c.ids.iter().any(is_related);
            let backing = if support == Support::Verified {
                c.ids
                    .iter()
                    .filter(|id| subject.events.contains(*id) || is_related(id))
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };
            CheckedFinding {
                text: text.clone(),
                cites: c.ids,
                support,
                failed,
                own,
                related,
                backing,
            }
        })
        .collect();
    let events = wanted
        .iter()
        .filter_map(|id| stored.get(id).cloned())
        .collect();
    Checked { findings, events }
}

/// The ingest time (ms since 1970) a UUIDv7 carries; `None` for other ids
/// (sources that make stable ids, such as buckets and M365, use UUIDv5).
fn v7_millis(id: &str) -> Option<i64> {
    let b = id.as_bytes();
    // Hyphens exactly at 8, 13, 18 and 23, hex digits everywhere else: so
    // the 12 digits sliced below are always there.
    let shaped = b.len() == 36
        && b.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        });
    if !shaped || b[14] != b'7' {
        return None;
    }
    let hex: String = id.chars().filter(|c| *c != '-').collect();
    let ms = i64::from_str_radix(&hex[..12], 16).ok()?;
    // 2020 to a day from now: anything else is not an ingest time.
    let now = Utc::now().timestamp_millis();
    (1_577_836_800_000..now + 86_400_000)
        .contains(&ms)
        .then_some(ms)
}

/// What the store holds about `ids`. Ids that carry their ingest time are
/// looked for from a little less than the query range limit before that
/// day (late logs) to an hour after it (clock skew), one query per day;
/// others over the longest range the limits allow, back from now. The
/// queries are built here from plain ids only.
async fn lookup(ids: &[String], engine: &QueryEngine) -> BTreeMap<String, EventFacts> {
    let mut out = BTreeMap::new();
    if ids.is_empty() {
        return out;
    }
    let max = engine.limits().max_range.as_secs() as i64;
    let day = 86_400_000i64;
    let mut by_day: BTreeMap<i64, Vec<&String>> = BTreeMap::new();
    let mut other: Vec<&String> = Vec::new();
    for id in ids.iter().filter(|id| is_plain_id(id)) {
        match v7_millis(id).filter(|_| max >= 2 * 86_400) {
            Some(ms) => by_day.entry(ms.div_euclid(day)).or_default().push(id),
            None => other.push(id),
        }
    }
    let lit = |ms: i64| {
        DateTime::<Utc>::from_timestamp_millis(ms)
            .map(|t| format!("'{}'", t.format("%Y-%m-%dT%H:%M:%S%.3fZ")))
            .unwrap_or_default()
    };
    let mut queries: Vec<(String, Vec<&String>)> = Vec::new();
    for (i, (d, ids)) in by_day.into_iter().enumerate() {
        if i >= MAX_LOOKUPS {
            other.extend(ids);
            continue;
        }
        let back = (max - 2 * 86_400) * 1000;
        let range = format!(
            "time >= {} AND time < {}",
            lit(d * day - back),
            lit((d + 1) * day + 3_600_000)
        );
        queries.push((range, ids));
    }
    if !other.is_empty() {
        // A minute inside the limit, so the check never trips on it.
        let secs = (max - 60).max(60);
        queries.push((format!("time > now() - INTERVAL '{secs} seconds'"), other));
    }
    for (range, ids) in queries {
        let list = ids
            .iter()
            .map(|id| format!("'{id}'"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT uid, time, source_type, api_operation, http_request_method, http_request_url, \
             message, actor_user_name, src_endpoint_ip, device_hostname \
             FROM events WHERE {range} AND uid IN ({list})"
        );
        match engine.run(&sql).await {
            Ok(res) => {
                for r in &res.result.rows {
                    let f = facts(r);
                    if !f.uid.is_empty() {
                        out.insert(f.uid.clone(), f);
                    }
                }
            }
            Err(e) => {
                tracing::warn!(error = %e, "could not check the events the AI cited");
            }
        }
    }
    out
}

/// One row of [`lookup`]'s query as facts.
fn facts(r: &[Value]) -> EventFacts {
    let text = |i: usize| match r.get(i) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Null) | None => String::new(),
        Some(v) => v.to_string(),
    };
    let time = match r.get(1) {
        Some(Value::Number(n)) => n
            .as_i64()
            .and_then(DateTime::<Utc>::from_timestamp_millis)
            .map(|t| t.to_rfc3339())
            .unwrap_or_default(),
        _ => text(1),
    };
    let short = |s: String| -> String {
        let s = s.trim().to_string();
        if s.chars().count() > 120 {
            s.chars().take(120).collect::<String>() + "…"
        } else {
            s
        }
    };
    let operation = [text(3), format!("{} {}", text(4), text(5)), text(6)]
        .into_iter()
        .map(|s| s.trim().to_string())
        .find(|s| !s.is_empty())
        .unwrap_or_default();
    let path = |u: String| -> String { u.split(['?', '#']).next().unwrap_or_default().to_string() };
    let page_operation = [text(3), format!("{} {}", text(4), path(text(5)))]
        .into_iter()
        .map(|s| s.trim().to_string())
        .find(|s| !s.is_empty())
        .unwrap_or_default();
    EventFacts {
        page_operation: short(page_operation),
        uid: text(0),
        time,
        source: short(text(2)),
        operation: short(operation),
        user: short(text(7)),
        ip: short(text(8)),
        host: short(text(9)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn citations_are_read_from_brackets_only() {
        assert_eq!(
            cited("root stopped logging [evt:0193-ab] [evt:0193-cd, evt:0193-ab]."),
            vec!["0193-ab", "0193-cd"]
        );
        assert_eq!(cited("two ids [evt:a, b]"), vec!["a", "b"]);
        // Outside brackets it is not a citation.
        assert!(cited("evt:abc. then").is_empty());
        let c = citations("no ids [evt:'; DROP]");
        assert!(c.ids.is_empty() && c.malformed == vec!["evt:'; DROP"]);
        // A trailing dot is not dropped to make an id fit.
        assert_eq!(citations("[evt:abc.]").ids, vec!["abc."]);
        let c = citations("[evt:abc] and [evt:def");
        assert_eq!(c.ids, vec!["abc"]);
        assert_eq!(c.malformed, vec!["evt:def"]);
        let c = citations("[evt:a b]");
        assert!(c.ids.is_empty() && c.malformed.len() == 1);
    }

    #[test]
    fn citations_are_bounded_and_linear() {
        let many: Vec<String> = (0..50).map(|i| format!("evt:id{i}")).collect();
        let c = citations(&format!("[{}]", many.join(", ")));
        assert_eq!(c.ids.len(), MAX_CITES_PER_FINDING);
        assert_eq!(c.malformed.len(), 50 - MAX_CITES_PER_FINDING);
        // Repeating a cited id at the cap is not an error.
        let at_cap: Vec<String> = (0..MAX_CITES_PER_FINDING)
            .map(|i| format!("evt:id{i}"))
            .collect();
        let c = citations(&format!("[{}] again [evt:id0]", at_cap.join(", ")));
        assert!(c.malformed.is_empty() && c.ids.len() == MAX_CITES_PER_FINDING);
        // A huge finding of repeated citations is read in one pass.
        let big = "[evt:x] ".repeat(200_000);
        let started = std::time::Instant::now();
        assert_eq!(citations(&big).ids, vec!["x"]);
        assert!(started.elapsed() < std::time::Duration::from_secs(5));
    }

    #[test]
    fn ids_come_from_strings_lists_and_joined_lists() {
        assert_eq!(ids_in(&json!("a,b ,c")), vec!["a", "b", "c"]);
        assert_eq!(ids_in(&json!(["a", ["b"]])), vec!["a", "b"]);
        assert!(ids_in(&json!("x' OR '1'='1")).is_empty());
        assert!(ids_in(&json!(3)).is_empty());
    }

    #[test]
    fn v7_ids_carry_their_ingest_time() {
        let id = uuid::Uuid::now_v7().to_string();
        let ms = v7_millis(&id).unwrap();
        assert!((Utc::now().timestamp_millis() - ms).abs() < 60_000);
        let v5 = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, b"m365/1").to_string();
        assert_eq!(v7_millis(&v5), None);
        assert_eq!(v7_millis("not-a-uuid"), None);
        // Hyphens where hex digits belong: refused, not a panic.
        let hyphens = format!("{}7{}", "-".repeat(14), "-".repeat(21));
        assert_eq!(hyphens.len(), 36);
        assert_eq!(v7_millis(&hyphens), None);
        assert_eq!(v7_millis("0190aaaa-0000-7000-8000-00000-000000"), None);
        assert_eq!(v7_millis("0190aaaa-0000-7000-8000-00000000000é"), None);
    }

    #[test]
    fn findings_back_dismissals_only_with_related_context() {
        let f = |own, related, support| CheckedFinding {
            text: String::new(),
            cites: vec!["x".into()],
            support,
            failed: vec![],
            own,
            related,
            backing: vec![],
        };
        assert!(!f(true, false, Support::Verified).backs_dismissal());
        assert!(f(true, false, Support::Verified).backs_escalation());
        assert!(f(false, true, Support::Verified).backs_dismissal());
        assert!(!f(false, true, Support::Unverified).backs_dismissal());
        assert!(!f(false, false, Support::Verified).backs_escalation());
    }
}
