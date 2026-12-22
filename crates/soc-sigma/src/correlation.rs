//! Sigma correlation rules (<https://github.com/SigmaHQ/sigma-specification>,
//! "Sigma Correlation Rules").
//!
//! A correlation rule joins events that other rules (its base rules) match:
//!
//! - `event_count`: at least N matching events per group in the timespan
//!   (a burst of failed logins from one source);
//! - `value_count`: at least N distinct values of a field per group (one
//!   source trying many accounts; 20 different commands on one host in a
//!   minute);
//! - `temporal`: every base rule matched for the group within the timespan,
//!   in any order;
//! - `temporal_ordered`: the same, in the order the rules are listed (a
//!   login, then an allowed authorization, then an admin action in the same
//!   session).
//!
//! `group-by` fields are read per base rule, through that rule's log source
//! mapping, so one name can join different log types; `aliases` give a
//! field a different name in each base rule (`request_id` is
//! `httpRequest.requestId` in AWS WAF and `request_id` in the app log).
//!
//! Translation makes one SQL query that returns every event of any base
//! rule, with its group values; [`evaluate`] then slides the timespan over
//! each group's events in time order. Doing the windowing in Rust keeps the
//! SQL plain (no window functions or self-joins, which the query checks and
//! both stores would have to support) and lets one engine do all four types.

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, NaiveDateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_yaml_ng::Value as Yaml;

use crate::{Ctx, LoadedRule, Mappings, Result, SigmaError};

/// The kind of correlation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    EventCount,
    ValueCount,
    Temporal,
    TemporalOrdered,
}

/// A comparison in a correlation `condition`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Cmp {
    Gt,
    Gte,
    Lt,
    Lte,
    Eq,
}

impl Cmp {
    fn holds(self, n: u64, v: u64) -> bool {
        match self {
            Cmp::Gt => n > v,
            Cmp::Gte => n >= v,
            Cmp::Lt => n < v,
            Cmp::Lte => n <= v,
            Cmp::Eq => n == v,
        }
    }
}

/// A Sigma correlation rule as written.
#[derive(Debug, Clone, Deserialize)]
pub struct CorrelationRule {
    pub title: String,
    #[serde(default)]
    pub id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub level: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    pub correlation: Spec,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Spec {
    #[serde(rename = "type")]
    pub kind: Kind,
    /// Base rules, by `id`, `name` or file name without `.yml`.
    pub rules: Vec<String>,
    #[serde(rename = "group-by", default)]
    pub group_by: Vec<String>,
    pub timespan: String,
    #[serde(default)]
    pub condition: Option<BTreeMap<String, Yaml>>,
    /// alias → base rule → that rule's field name.
    #[serde(default)]
    pub aliases: BTreeMap<String, BTreeMap<String, String>>,
    /// Whether the base rules also alert on their own. Default `false`, as
    /// Sigma specifies: a rule used only as a building block stays quiet.
    #[serde(default)]
    pub generate: bool,
}

/// Whether a rule file is a correlation rule.
pub fn is_correlation(yaml: &str) -> bool {
    serde_yaml_ng::from_str::<Yaml>(yaml).is_ok_and(|v| v.get("correlation").is_some())
}

pub fn parse_correlation(yaml: &str) -> Result<CorrelationRule> {
    let r: CorrelationRule =
        serde_yaml_ng::from_str(yaml).map_err(|e| SigmaError::Parse(e.to_string()))?;
    if r.correlation.rules.is_empty() {
        return Err(SigmaError::Parse("correlation names no rules".into()));
    }
    Ok(r)
}

/// `30s`, `5m`, `1h`, `2d` in seconds.
pub fn timespan_secs(s: &str) -> Result<u64> {
    let s = s.trim();
    let (num, unit) = s.split_at(s.len().saturating_sub(1));
    let n: u64 = num
        .parse()
        .map_err(|_| SigmaError::Parse(format!("bad timespan {s:?}")))?;
    let mult = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return Err(SigmaError::Parse(format!("bad timespan unit in {s:?}"))),
    };
    let secs = n * mult;
    if secs == 0 || secs > 7 * 86_400 {
        return Err(SigmaError::Unsupported(format!(
            "timespan {s} must be between 1s and 7d"
        )));
    }
    Ok(secs)
}

/// What the scheduler needs to evaluate a correlation; stored with the alert
/// rule.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Plan {
    pub kind: Kind,
    pub timespan_secs: u64,
    /// Base rule titles, in order.
    pub rules: Vec<String>,
    pub group_by: Vec<String>,
    /// For `value_count`: the field whose distinct values are counted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// All must hold. Empty for the temporal types.
    #[serde(default)]
    pub condition: Vec<(Cmp, u64)>,
}

/// A correlation turned into SQL plus a [`Plan`].
#[derive(Debug, Clone, PartialEq)]
pub struct TranslatedCorrelation {
    pub plan: Plan,
    /// How late the base rules' logs can arrive: the longest
    /// [`SourceMap::delay`](crate::SourceMap::delay) of their log sources.
    pub lag_secs: u64,
    /// `SELECT ... FROM events WHERE <base conditions>`; add bounds with
    /// [`TranslatedCorrelation::sql`].
    select: String,
}

/// How late logs can arrive when their mapping does not say.
pub const DEFAULT_DELAY_SECS: u64 = 3600;

/// Columns of the correlation query, before the group-by columns.
pub const FIXED_COLUMNS: &[&str] = &["time", "received_time", "uid", "sigma_rules"];

impl TranslatedCorrelation {
    /// The query with extra `AND` bounds (time range, window). Newest
    /// first: when the row limit cuts the result, the oldest events (the
    /// context) are the ones left out, never the new ones that complete a
    /// group. [`evaluate`] puts each group back in time order. The order is
    /// total (rows it leaves tied are the same event), so the scheduler can
    /// read the query in pages (`soc_query::QueryEngine::run_paged`).
    pub fn sql(&self, bounds: &str) -> String {
        format!(
            "{} AND {bounds} ORDER BY time DESC, uid DESC, received_time DESC",
            self.select
        )
    }

    /// The query for the alert scheduler. It reads events received before
    /// the window's end whose time reaches back one timespan, plus
    /// [`lag_secs`](Self::lag_secs) for logs that arrive late, before the
    /// window's start; [`evaluate`] then only reports groups with an event
    /// from this window.
    pub fn detection_sql(&self) -> String {
        let back = self.plan.timespan_secs + self.lag_secs;
        self.sql(&format!(
            "time > now() - INTERVAL '8 days' AND received_time < $window_end \
             AND time >= CAST($window_start AS TIMESTAMP) - INTERVAL '{back} seconds'"
        ))
    }
}

/// Resolves base rules and builds the query.
pub fn translate_correlation(
    c: &CorrelationRule,
    loaded: &[LoadedRule],
    mappings: &Mappings,
) -> Result<TranslatedCorrelation> {
    let spec = &c.correlation;
    let timespan_secs = timespan_secs(&spec.timespan)?;
    let mut base = Vec::new();
    for name in &spec.rules {
        let r = find_rule(loaded, name).ok_or_else(|| {
            SigmaError::Invalid(format!(
                "correlation names rule {name}, which is not loaded"
            ))
        })?;
        base.push((name.as_str(), r));
    }
    let (field, condition) = condition(spec)?;
    if spec.kind == Kind::ValueCount && field.is_none() {
        return Err(SigmaError::Parse(
            "value_count needs condition.field".into(),
        ));
    }
    if base.len() > 32 {
        return Err(SigmaError::Unsupported(
            "a correlation may name at most 32 rules".into(),
        ));
    }
    if matches!(spec.kind, Kind::Temporal | Kind::TemporalOrdered) && base.len() < 2 {
        return Err(SigmaError::Parse(
            "temporal correlations need at least two rules".into(),
        ));
    }

    // Per base rule: its condition, and each group-by (and value) field read
    // through its own mapping.
    let field_for = |alias: &str, rule_ref: &str, r: &LoadedRule| -> String {
        spec.aliases
            .get(alias)
            .and_then(|m| {
                m.get(rule_ref)
                    .or_else(|| r.rule.id.as_ref().and_then(|id| m.get(id)))
                    .or_else(|| r.rule.name.as_ref().and_then(|n| m.get(n)))
            })
            .cloned()
            .unwrap_or_else(|| alias.to_string())
    };
    let mut when_rule = Vec::new();
    let mut groups: Vec<Vec<String>> = vec![Vec::new(); spec.group_by.len()];
    let mut values = Vec::new();
    let mut lag_secs = 0;
    for (i, (rule_ref, r)) in base.iter().enumerate() {
        let map = mappings.find(&r.rule.logsource)?;
        lag_secs = lag_secs.max(map.delay_secs()?);
        let cx = Ctx {
            map,
            lists: &mappings.lists,
        };
        let cond = &r.translated.condition;
        // A bit per base rule: one event can match several.
        when_rule.push(format!(
            "(CASE WHEN ({cond}) THEN {} ELSE 0 END)",
            1u64 << i
        ));
        for (g, name) in spec.group_by.iter().enumerate() {
            let expr = cx.field(&field_for(name, rule_ref, r))?;
            groups[g].push(format!("WHEN ({cond}) THEN CAST({expr} AS VARCHAR)"));
        }
        if let Some(f) = &field {
            let expr = cx.field(&field_for(f, rule_ref, r))?;
            values.push(format!("WHEN ({cond}) THEN CAST({expr} AS VARCHAR)"));
        }
    }
    let mut cols = vec![
        "time".to_string(),
        "received_time".to_string(),
        "uid".to_string(),
        format!("({}) AS sigma_rules", when_rule.join(" + ")),
    ];
    for (g, parts) in groups.iter().enumerate() {
        cols.push(format!("CASE {} END AS group_{g}", parts.join(" ")));
    }
    if !values.is_empty() {
        cols.push(format!("CASE {} END AS sigma_value", values.join(" ")));
    }
    let any = crate::balanced(
        &base
            .iter()
            .map(|(_, r)| format!("({})", r.translated.condition))
            .collect::<Vec<_>>(),
        " OR ",
    );
    Ok(TranslatedCorrelation {
        plan: Plan {
            kind: spec.kind,
            timespan_secs,
            rules: base.iter().map(|(_, r)| r.rule.title.clone()).collect(),
            group_by: spec.group_by.clone(),
            field,
            condition,
        },
        lag_secs,
        select: format!("SELECT {} FROM events WHERE ({any})", cols.join(", ")),
    })
}

/// A base rule by id, `name`, or file name without its folder and `.yml`.
pub fn find_rule<'a>(loaded: &'a [LoadedRule], name: &str) -> Option<&'a LoadedRule> {
    let stem = |o: &str| {
        o.rsplit('/')
            .next()
            .unwrap_or(o)
            .trim_end_matches(".yml")
            .trim_end_matches(".yaml")
            .to_string()
    };
    loaded.iter().find(|r| {
        r.rule.id.as_deref() == Some(name)
            || r.rule.name.as_deref() == Some(name)
            || stem(&r.origin) == name
    })
}

/// The counted field, and the comparisons that must all hold.
type Conditions = (Option<String>, Vec<(Cmp, u64)>);

fn condition(spec: &Spec) -> Result<Conditions> {
    let mut field = None;
    let mut out = Vec::new();
    let Some(c) = &spec.condition else {
        return match spec.kind {
            Kind::Temporal | Kind::TemporalOrdered => Ok((None, out)),
            _ => Err(SigmaError::Parse(
                "event_count and value_count need a condition".into(),
            )),
        };
    };
    for (k, v) in c {
        let n = || {
            v.as_u64()
                .ok_or_else(|| SigmaError::Parse(format!("condition {k} must be a whole number")))
        };
        match k.as_str() {
            "field" => field = v.as_str().map(str::to_string),
            "gt" => out.push((Cmp::Gt, n()?)),
            "gte" => out.push((Cmp::Gte, n()?)),
            "lt" => out.push((Cmp::Lt, n()?)),
            "lte" => out.push((Cmp::Lte, n()?)),
            "eq" => out.push((Cmp::Eq, n()?)),
            other => {
                return Err(SigmaError::Unsupported(format!(
                    "correlation condition {other} is not supported"
                )));
            }
        }
    }
    if out.is_empty() && !matches!(spec.kind, Kind::Temporal | Kind::TemporalOrdered) {
        return Err(SigmaError::Parse("condition has no comparison".into()));
    }
    Ok((field, out))
}

/// One group that met the correlation.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Match {
    pub group: Vec<Option<String>>,
    pub first: DateTime<Utc>,
    pub last: DateTime<Utc>,
    /// Events in the matching span (for event_count, the count compared).
    pub events: usize,
    /// For value_count: distinct values in the span.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distinct: Option<usize>,
    /// Ids of the events in the span (at most [`MAX_UIDS`]: the first and
    /// the last ones of a longer span).
    pub uids: Vec<String>,
    /// Events in the span received at or after `new_since` (all of them
    /// without it): what this run adds to a burst already reported.
    #[serde(skip)]
    pub new_events: usize,
}

/// At most [`MAX_UIDS`] of `uids`: all of them, or the first and the last
/// halves, so a long burst keeps how it began and what it does now.
pub fn sample_uids(uids: impl IntoIterator<Item = String>) -> Vec<String> {
    let all: Vec<String> = uids.into_iter().collect();
    if all.len() <= MAX_UIDS {
        return all;
    }
    let half = MAX_UIDS / 2;
    let mut out = all[..half].to_vec();
    out.extend_from_slice(&all[all.len() - (MAX_UIDS - half)..]);
    out
}

/// Event ids kept per match.
pub const MAX_UIDS: usize = 50;

struct Row {
    time: DateTime<Utc>,
    received: DateTime<Utc>,
    uid: String,
    /// Bit i set: base rule i matched this event.
    rules: u64,
    value: Option<String>,
}

impl Row {
    fn has(&self, rule: usize) -> bool {
        self.rules & (1 << rule) != 0
    }
}

/// Parses a timestamp cell: RFC 3339, `YYYY-MM-DD[T ]HH:MM:SS[.fff]` (UTC)
/// or milliseconds since the epoch.
pub fn parse_time(v: &serde_json::Value) -> Option<DateTime<Utc>> {
    match v {
        serde_json::Value::Number(n) => DateTime::from_timestamp_millis(n.as_i64()?),
        serde_json::Value::String(s) => DateTime::parse_from_rfc3339(s)
            .map(|t| t.with_timezone(&Utc))
            .ok()
            .or_else(|| {
                let s = s.trim_end_matches('Z').replace(' ', "T");
                NaiveDateTime::parse_from_str(&s, "%Y-%m-%dT%H:%M:%S%.f")
                    .ok()
                    .map(|n| n.and_utc())
            }),
        _ => None,
    }
}

/// Finds the groups that meet `plan` in the rows of [`TranslatedCorrelation::sql`]
/// (columns: [`FIXED_COLUMNS`], one per group-by field, then the value for
/// `value_count`). With `new_since`, a group counts only if its matching
/// span holds an event received at or after it, so each scheduler run
/// reports what new events completed.
///
/// For event_count and value_count, a match is a whole burst: every window
/// that meets the condition, joined while they overlap or follow each other
/// within one timespan, so a match holds all of the burst's events and two
/// bursts apart from each other are two matches. Temporal kinds give one
/// match per group: the first span that meets the condition.
pub fn evaluate(
    plan: &Plan,
    rows: &[Vec<serde_json::Value>],
    new_since: Option<DateTime<Utc>>,
) -> Vec<Match> {
    let ng = plan.group_by.len();
    let mut groups: BTreeMap<Vec<Option<String>>, Vec<Row>> = BTreeMap::new();
    // An event stored twice (a replay the store had already taken) counts
    // once.
    let mut seen: std::collections::HashSet<&str> = std::collections::HashSet::new();
    for r in rows {
        if let Some(uid) = r.get(2).and_then(|v| v.as_str()).filter(|u| !u.is_empty())
            && !seen.insert(uid)
        {
            continue;
        }
        let (Some(time), Some(received)) = (
            r.first().and_then(parse_time),
            r.get(1).and_then(parse_time),
        ) else {
            continue;
        };
        let Some(rules) = r.get(3).and_then(|v| v.as_u64()).filter(|b| *b != 0) else {
            continue;
        };
        let text = |v: &serde_json::Value| match v {
            serde_json::Value::Null => None,
            serde_json::Value::String(s) if s.is_empty() => None,
            serde_json::Value::String(s) => Some(s.clone()),
            other => Some(other.to_string()),
        };
        let key: Vec<Option<String>> = (0..ng).map(|g| r.get(4 + g).and_then(text)).collect();
        // Events without the group-by values cannot be joined.
        if ng > 0 && key.iter().any(Option::is_none) {
            continue;
        }
        groups.entry(key).or_default().push(Row {
            time,
            received,
            uid: r.get(2).and_then(|v| v.as_str()).unwrap_or("").to_string(),
            rules,
            value: r.get(4 + ng).and_then(text),
        });
    }
    let span = chrono::Duration::seconds(plan.timespan_secs as i64);
    let mut out = Vec::new();
    for (key, mut rows) in groups {
        rows.sort_by_key(|r| r.time);
        let found = match plan.kind {
            Kind::EventCount | Kind::ValueCount => count_bursts(plan, &rows, span, new_since),
            Kind::Temporal => temporal(plan, &rows, span, new_since, false)
                .into_iter()
                .collect(),
            Kind::TemporalOrdered => temporal(plan, &rows, span, new_since, true)
                .into_iter()
                .collect(),
        };
        for (idx, distinct) in found {
            let first = rows[idx[0]].time;
            let last = rows[*idx.last().expect("non-empty")].time;
            out.push(Match {
                group: key.clone(),
                first,
                last,
                events: idx.len(),
                distinct,
                uids: sample_uids(idx.iter().map(|i| rows[*i].uid.clone())),
                new_events: idx
                    .iter()
                    .filter(|i| new_since.is_none_or(|t| rows[**i].received >= t))
                    .count(),
            });
        }
    }
    out
}

/// Rows of a base rule's event that [`evaluate`] leaves out because a
/// group-by value is empty: such events cannot be joined. Audit records
/// without a host (`node=`) are the usual cause. With `new_since`, only
/// events received at or after it count, so each run reports its own.
pub fn ungrouped(
    plan: &Plan,
    rows: &[Vec<serde_json::Value>],
    new_since: Option<DateTime<Utc>>,
) -> usize {
    let ng = plan.group_by.len();
    if ng == 0 {
        return 0;
    }
    rows.iter()
        .filter(|r| r.get(3).and_then(|v| v.as_u64()).is_some_and(|b| b != 0))
        .filter(|r| {
            new_since.is_none_or(|t| r.get(1).and_then(parse_time).is_some_and(|rt| rt >= t))
        })
        .filter(|r| {
            (0..ng).any(|g| match r.get(4 + g) {
                None | Some(serde_json::Value::Null) => true,
                Some(serde_json::Value::String(s)) => s.is_empty(),
                Some(_) => false,
            })
        })
        .count()
}

fn is_new(rows: &[Row], idx: &[usize], new_since: Option<DateTime<Utc>>) -> bool {
    new_since.is_none_or(|t| idx.iter().any(|i| rows[*i].received >= t))
}

/// event_count / value_count: the bursts, each the rows from the first to
/// the last window that meets the condition, joining windows that overlap
/// or follow within `span`; only bursts with a new event.
fn count_bursts(
    plan: &Plan,
    rows: &[Row],
    span: chrono::Duration,
    new_since: Option<DateTime<Utc>>,
) -> Vec<(Vec<usize>, Option<usize>)> {
    let mut bursts: Vec<(usize, usize)> = Vec::new();
    for (start, end) in count_windows(plan, rows, span) {
        match bursts.last_mut() {
            Some((_, e)) if start <= *e || rows[start].time - rows[*e].time <= span => {
                *e = end;
            }
            _ => bursts.push((start, end)),
        }
    }
    bursts
        .into_iter()
        .map(|(s, e)| (s..=e).collect::<Vec<usize>>())
        .filter(|idx| is_new(rows, idx, new_since))
        .map(|idx| {
            let distinct = (plan.kind == Kind::ValueCount).then(|| {
                idx.iter()
                    .filter_map(|i| rows[*i].value.as_deref())
                    .collect::<std::collections::HashSet<_>>()
                    .len()
            });
            (idx, distinct)
        })
        .collect()
}

/// event_count / value_count: every window, ending at an event, that meets
/// the condition, as (first row, last row).
fn count_windows(plan: &Plan, rows: &[Row], span: chrono::Duration) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for end in 0..rows.len() {
        if let Some(v) = rows[end].value.as_deref() {
            *counts.entry(v).or_default() += 1;
        }
        while rows[end].time - rows[start].time > span {
            if let Some(v) = rows[start].value.as_deref()
                && let Some(c) = counts.get_mut(v)
            {
                *c -= 1;
                if *c == 0 {
                    counts.remove(v);
                }
            }
            start += 1;
        }
        let n = match plan.kind {
            Kind::ValueCount => counts.len() as u64,
            _ => (end - start + 1) as u64,
        };
        if plan.condition.iter().all(|(c, v)| c.holds(n, *v)) {
            out.push((start, end));
        }
    }
    out
}

/// temporal / temporal_ordered: every base rule within one timespan. The
/// first event of each rule from a start on (in order: from the step before
/// it on) only moves forward as the start does, so one pointer per rule
/// reads the group once, however many events a flood puts into it.
fn temporal(
    plan: &Plan,
    rows: &[Row],
    span: chrono::Duration,
    new_since: Option<DateTime<Utc>>,
    ordered: bool,
) -> Option<(Vec<usize>, Option<usize>)> {
    let n = plan.rules.len();
    // Per rule: the row that stands for it, from the current start.
    let mut at = vec![0usize; n];
    for start in 0..rows.len() {
        if ordered && !rows[start].has(0) {
            continue;
        }
        let mut from = start;
        for (rule, p) in at.iter_mut().enumerate() {
            *p = (*p).max(from);
            while *p < rows.len() && !rows[*p].has(rule) {
                *p += 1;
            }
            if *p == rows.len() {
                // No event of this rule is left for a later start either.
                return None;
            }
            // An event may stand for several consecutive steps.
            if ordered {
                from = *p;
            }
        }
        let last = at.iter().copied().max().unwrap_or(start);
        if rows[last].time - rows[start].time > span {
            continue;
        }
        let mut idx = at.clone();
        idx.sort_unstable();
        idx.dedup();
        if is_new(rows, &idx, new_since) {
            return Some((idx, None));
        }
    }
    None
}

/// Column names of [`Match`] rows as an alert shows them.
pub fn match_columns(plan: &Plan) -> Vec<String> {
    let mut c: Vec<String> = plan.group_by.clone();
    c.extend(
        ["first_time", "last_time", "events"]
            .iter()
            .map(|s| s.to_string()),
    );
    if plan.kind == Kind::ValueCount {
        c.push(format!(
            "distinct_{}",
            plan.field.as_deref().unwrap_or("values")
        ));
    }
    c.push("event_uids".into());
    c
}

/// A [`Match`] as an alert row, in [`match_columns`] order.
pub fn match_row(plan: &Plan, m: &Match) -> Vec<serde_json::Value> {
    let mut r: Vec<serde_json::Value> = m
        .group
        .iter()
        .map(|g| g.clone().map_or(serde_json::Value::Null, Into::into))
        .collect();
    r.push(m.first.to_rfc3339().into());
    r.push(m.last.to_rfc3339().into());
    r.push(m.events.into());
    if plan.kind == Kind::ValueCount {
        r.push(m.distinct.unwrap_or(0).into());
    }
    r.push(m.uids.join(",").into());
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn plan(kind: Kind, rules: usize, secs: u64, cond: Vec<(Cmp, u64)>) -> Plan {
        Plan {
            kind,
            timespan_secs: secs,
            rules: (0..rules).map(|i| format!("r{i}")).collect(),
            group_by: vec!["host".into()],
            field: (kind == Kind::ValueCount).then(|| "cmd".into()),
            condition: cond,
        }
    }

    /// (seconds after 10:00, received second, rule bits, host, value)
    fn rows(spec: &[(i64, i64, u64, &str, &str)]) -> Vec<Vec<serde_json::Value>> {
        let t = |s: i64| {
            (DateTime::parse_from_rfc3339("2026-12-03T10:00:00Z").unwrap()
                + chrono::Duration::seconds(s))
            .format("%Y-%m-%dT%H:%M:%S%.3f")
            .to_string()
        };
        spec.iter()
            .enumerate()
            .map(|(i, (at, rx, bits, host, v))| {
                vec![
                    json!(t(*at)),
                    json!(t(*rx)),
                    json!(format!("e{i}")),
                    json!(bits),
                    json!(host),
                    json!(v),
                ]
            })
            .collect()
    }

    /// [`temporal`] as it was first written: from each start, look at every
    /// later event of the timespan.
    fn temporal_plain(
        n: usize,
        rows: &[Row],
        span: chrono::Duration,
        new_since: Option<DateTime<Utc>>,
        ordered: bool,
    ) -> Option<Vec<usize>> {
        let all = (1u64 << n) - 1;
        for start in 0..rows.len() {
            if ordered && !rows[start].has(0) {
                continue;
            }
            let (mut idx, mut seen, mut next) = (Vec::new(), 0u64, 0);
            for (j, r) in rows.iter().enumerate().skip(start) {
                if r.time - rows[start].time > span || seen == all || next == n {
                    break;
                }
                let before = next;
                while ordered && next < n && r.has(next) {
                    next += 1;
                }
                if next > before || (!ordered && r.rules & !seen != 0) {
                    idx.push(j);
                }
                if !ordered {
                    seen |= r.rules;
                }
            }
            if (seen == all || next == n) && is_new(rows, &idx, new_since) {
                return Some(idx);
            }
        }
        None
    }

    /// The one-pass search finds the same events as looking at every pair.
    #[test]
    fn temporal_finds_what_a_plain_search_finds() {
        let base = DateTime::from_timestamp(1_796_000_000, 0).unwrap();
        // A small generator, so a failure repeats.
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut rnd = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let mut found = 0;
        for _ in 0..20_000 {
            let n = 2 + rnd(3) as usize;
            let mut at = 0;
            let rows: Vec<Row> = (0..rnd(12))
                .map(|i| {
                    at += rnd(5) as i64;
                    Row {
                        time: base + chrono::Duration::seconds(at),
                        received: base + chrono::Duration::seconds(rnd(40) as i64),
                        uid: i.to_string(),
                        rules: 1 + rnd((1 << n) - 1),
                        value: None,
                    }
                })
                .collect();
            let span = chrono::Duration::seconds(rnd(12) as i64);
            let since = (rnd(2) == 0).then(|| base + chrono::Duration::seconds(20));
            for ordered in [false, true] {
                let p = plan(
                    if ordered {
                        Kind::TemporalOrdered
                    } else {
                        Kind::Temporal
                    },
                    n,
                    1,
                    vec![],
                );
                let got = temporal(&p, &rows, span, since, ordered).map(|(i, _)| i);
                assert_eq!(got, temporal_plain(n, &rows, span, since, ordered));
                found += usize::from(got.is_some());
            }
        }
        assert!(found > 1000, "the cases must include matches: {found}");
    }

    /// A flood of one step in one group, which never completes, is read
    /// once and not once per event.
    #[test]
    fn a_flood_in_one_group_does_not_take_quadratic_time() {
        let base = DateTime::from_timestamp(1_796_000_000, 0).unwrap();
        let rows: Vec<Row> = (0..200_000)
            .map(|i| Row {
                time: base + chrono::Duration::milliseconds(i),
                received: base,
                uid: String::new(),
                // The second step came only before the first.
                rules: if i == 0 { 2 } else { 1 },
                value: None,
            })
            .collect();
        let span = chrono::Duration::hours(1);
        let started = std::time::Instant::now();
        let p = plan(Kind::TemporalOrdered, 2, 3600, vec![]);
        assert!(temporal(&p, &rows, span, None, true).is_none());
        let p = plan(Kind::Temporal, 3, 3600, vec![]);
        assert!(temporal(&p, &rows, span, None, false).is_none());
        // Every pair is 2 * 10^10 steps: minutes even when optimized.
        assert!(started.elapsed().as_secs() < 20, "{:?}", started.elapsed());
    }

    /// An event stored twice (same id) counts once.
    #[test]
    fn an_event_stored_twice_counts_once() {
        let p = plan(Kind::EventCount, 1, 60, vec![(Cmp::Gte, 3)]);
        let mut r = rows(&[(0, 0, 1, "h", ""), (10, 10, 1, "h", "")]);
        assert!(evaluate(&p, &r, None).is_empty());
        r.push(r[1].clone());
        assert!(
            evaluate(&p, &r, None).is_empty(),
            "the copy is not a third event"
        );
        r.extend(
            rows(&[(0, 0, 1, "h", ""), (0, 0, 1, "h", ""), (20, 20, 1, "h", "")]).split_off(2),
        );
        let m = evaluate(&p, &r, None);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].events, 3);
    }

    #[test]
    fn timespans_parse() {
        assert_eq!(timespan_secs("30s").unwrap(), 30);
        assert_eq!(timespan_secs("15m").unwrap(), 900);
        assert_eq!(timespan_secs("2h").unwrap(), 7200);
        assert!(timespan_secs("0m").is_err());
        assert!(timespan_secs("8d").is_err());
        assert!(timespan_secs("5x").is_err());
    }

    #[test]
    fn value_count_slides_the_window() {
        let p = plan(Kind::ValueCount, 1, 60, vec![(Cmp::Gte, 3)]);
        // a: 3 distinct in 70 s (only 2 within any 60 s); b: 3 distinct in 20 s.
        let r = rows(&[
            (0, 0, 1, "a", "x"),
            (35, 35, 1, "a", "y"),
            (70, 70, 1, "a", "z"),
            (0, 0, 1, "b", "x"),
            (10, 10, 1, "b", "x"),
            (15, 15, 1, "b", "y"),
            (20, 20, 1, "b", "z"),
        ]);
        let m = evaluate(&p, &r, None);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].group, vec![Some("b".to_string())]);
        assert_eq!(m[0].distinct, Some(3));
        assert_eq!(m[0].events, 4);
    }

    #[test]
    fn event_count_and_newness() {
        let p = plan(Kind::EventCount, 1, 60, vec![(Cmp::Gte, 3)]);
        let r = rows(&[(0, 0, 1, "a", ""), (5, 5, 1, "a", ""), (9, 9, 1, "a", "")]);
        assert_eq!(evaluate(&p, &r, None).len(), 1);
        // All three were received before this run's window: already reported.
        let since = parse_time(&json!("2026-12-03T10:01:00.000")).unwrap();
        assert!(evaluate(&p, &r, Some(since)).is_empty());
        // A late event (old time, received now) completes it this run.
        let r = rows(&[(0, 0, 1, "a", ""), (5, 5, 1, "a", ""), (9, 70, 1, "a", "")]);
        assert_eq!(evaluate(&p, &r, Some(since)).len(), 1);
    }

    #[test]
    fn temporal_ordered_needs_the_order_and_one_event_can_be_two_steps() {
        let p = plan(Kind::TemporalOrdered, 2, 600, vec![]);
        // Wrong order: rule 1 then rule 0.
        assert!(evaluate(&p, &rows(&[(0, 0, 2, "h", ""), (5, 5, 1, "h", "")]), None).is_empty());
        // Right order.
        let m = evaluate(&p, &rows(&[(0, 0, 1, "h", ""), (5, 5, 2, "h", "")]), None);
        assert_eq!(m[0].uids, vec!["e0", "e1"]);
        // Too far apart.
        assert!(
            evaluate(
                &p,
                &rows(&[(0, 0, 1, "h", ""), (700, 700, 2, "h", "")]),
                None
            )
            .is_empty()
        );
        // Step 0 alone, then an event matching both rules.
        let m = evaluate(&p, &rows(&[(0, 0, 1, "h", ""), (5, 5, 3, "h", "")]), None);
        assert_eq!(m.len(), 1);
    }

    #[test]
    fn temporal_any_order_and_groups_stay_apart() {
        let p = plan(Kind::Temporal, 2, 600, vec![]);
        let m = evaluate(
            &p,
            &rows(&[
                (0, 0, 2, "h1", ""),
                (5, 5, 1, "h1", ""),
                (6, 6, 1, "h2", ""),
            ]),
            None,
        );
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].group, vec![Some("h1".to_string())]);
    }

    #[test]
    fn rows_without_group_values_are_skipped() {
        let p = plan(Kind::EventCount, 1, 60, vec![(Cmp::Gte, 1)]);
        let mut r = rows(&[(0, 0, 1, "a", "")]);
        r[0][4] = serde_json::Value::Null;
        assert!(evaluate(&p, &r, None).is_empty());
    }
}
