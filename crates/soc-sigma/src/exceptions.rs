//! Rule exceptions: events a deployment leaves out of a rule without editing
//! the rule file.
//!
//! A bundled rule cannot know that `ci-01` is a build server, that the
//! `zabbix` account runs custom checks, or that one backup script searches
//! for key files. An exception names the rules it applies to, why, until
//! when, and a Sigma selection (`when`) for the events to leave out. Rule
//! files stay as shipped, so updates keep applying, and every exception
//! carries its reason and is shown on the rules it changes.
//!
//! For a single-event rule the selection is added as `AND NOT (...)`. For a
//! correlation rule it is added to each base rule *inside that correlation
//! only*: the events are not counted for it, but other rules built on the
//! same base still see them. Fields are read through each rule's own log
//! source, as in the rule itself. An exception past its `expires` date is
//! skipped and reported, so a temporary exclusion cannot quietly become
//! permanent.
//!
//! 規則例外：部署端在不修改規則檔的情況下，把特定事件排除在某些規則之外。每個例外
//! 都要寫明原因，可設定到期日，到期後自動失效並回報。

use std::collections::BTreeMap;

use chrono::NaiveDate;
use serde::{Deserialize, Serialize};

use crate::correlation::{self, CorrelationRule};
use crate::{
    Ctx, LoadedCorrelation, LoadedRule, Mappings, Result, SigmaError, SigmaRule, Translated,
};

/// One exception, as written in the config (`[[detections.exceptions]]`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Exception {
    /// Rules it applies to: each by `id`, `name` or file name without
    /// `.yml`. Correlation rules can be named too.
    pub rules: Vec<String>,
    /// Why these events are left out; shown on the rule.
    pub reason: String,
    /// Last day the exception applies (inclusive, UTC). Afterwards it is
    /// skipped and reported.
    #[serde(default)]
    pub expires: Option<NaiveDate>,
    /// A Sigma selection: fields with modifiers (`CommandLine|contains`)
    /// and a value or a list of values. Events it matches are left out.
    pub when: serde_yaml_ng::Mapping,
}

/// What applying exceptions did, for logs and the health endpoint.
#[derive(Debug, Default, Clone, PartialEq, Serialize)]
pub struct Applied {
    /// (exception index, rule origin) for each rule an exception changed.
    pub changed: Vec<(usize, String)>,
    /// (exception index, problem): unknown rule, bad selection, expired.
    pub problems: Vec<(usize, String)>,
}

fn stem(origin: &str) -> &str {
    let base = origin.rsplit('/').next().unwrap_or(origin);
    base.strip_suffix(".yml")
        .or_else(|| base.strip_suffix(".yaml"))
        .unwrap_or(base)
}

fn names_rule(name: &str, id: Option<&str>, rule_name: Option<&str>, origin: &str) -> bool {
    id == Some(name) || rule_name == Some(name) || stem(origin) == name
}

/// The SQL of an exception's selection under a rule's log source.
fn excluded(e: &Exception, rule: &SigmaRule, mappings: &Mappings) -> Result<String> {
    if e.when.is_empty() {
        return Err(SigmaError::Parse(
            "an exception needs a `when` selection".into(),
        ));
    }
    if e.reason.trim().is_empty() {
        return Err(SigmaError::Parse("an exception needs a reason".into()));
    }
    let map = mappings.find(&rule.logsource)?;
    Ctx { map }.field_map(&e.when)
}

fn with_exclusions(t: &Translated, sql: &[String]) -> Translated {
    let mut out = t.clone();
    for s in sql {
        out.condition = format!("{} AND NOT ({s})", out.condition);
    }
    out
}

/// Exceptions in force on `today`, by index; the rest are reported.
fn in_force(exceptions: &[Exception], today: NaiveDate, applied: &mut Applied) -> Vec<usize> {
    let mut out = Vec::new();
    for (i, e) in exceptions.iter().enumerate() {
        match e.expires {
            Some(d) if d < today => applied
                .problems
                .push((i, format!("expired on {d}; it no longer applies"))),
            _ => out.push(i),
        }
    }
    out
}

/// Applies `exceptions` to rules loaded with [`crate::load_all`]. An
/// exception on a single rule adds `AND NOT (...)` to it, wherever it is
/// used, correlations included. An exception on a correlation rule leaves
/// the events out of that correlation only.
pub fn apply(
    loaded: &mut crate::Loaded,
    exceptions: &[Exception],
    mappings: &Mappings,
    today: NaiveDate,
) -> Applied {
    let mut applied = Applied::default();
    let live = in_force(exceptions, today, &mut applied);
    let mut matched = vec![false; exceptions.len()];

    let mut changed_base = std::collections::HashSet::new();
    for r in &mut loaded.rules {
        let mut sql = Vec::new();
        for i in &live {
            let e = &exceptions[*i];
            if !e
                .rules
                .iter()
                .any(|n| names_rule(n, r.rule.id.as_deref(), r.rule.name.as_deref(), &r.origin))
            {
                continue;
            }
            matched[*i] = true;
            match excluded(e, &r.rule, mappings) {
                Ok(s) => {
                    sql.push(s);
                    applied.changed.push((*i, r.origin.clone()));
                }
                Err(err) => applied.problems.push((*i, format!("{}: {err}", r.origin))),
            }
        }
        if !sql.is_empty() {
            r.translated = with_exclusions(&r.translated, &sql);
            changed_base.insert(r.origin.clone());
        }
    }

    let base: &[LoadedRule] = &loaded.rules;
    let mut rebuilt: Vec<(usize, LoadedCorrelation)> = Vec::new();
    for (ci, c) in loaded.correlations.iter().enumerate() {
        let mine: Vec<usize> =
            live.iter()
                .copied()
                .filter(|i| {
                    exceptions[*i].rules.iter().any(|n| {
                        names_rule(n, c.rule.id.as_deref(), c.rule.name.as_deref(), &c.origin)
                    })
                })
                .collect();
        for i in &mine {
            matched[*i] = true;
        }
        let base_changed = c.rule.correlation.rules.iter().any(|n| {
            correlation::find_rule(base, n).is_some_and(|r| changed_base.contains(&r.origin))
        });
        if mine.is_empty() && !base_changed {
            continue;
        }
        match rebuild(c, base, &mine, exceptions, mappings) {
            Ok(n) => {
                for i in &mine {
                    applied.changed.push((*i, c.origin.clone()));
                }
                rebuilt.push((ci, n));
            }
            Err((i, e)) => applied.problems.push((i, format!("{}: {e}", c.origin))),
        }
    }
    for (ci, n) in rebuilt {
        loaded.correlations[ci] = n;
    }
    for i in live {
        if !matched[i] {
            applied.problems.push((
                i,
                format!("names no loaded rule ({})", exceptions[i].rules.join(", ")),
            ));
        }
    }
    applied.changed.sort();
    applied.problems.sort();
    applied
}

/// A correlation translated again over copies of its base rules that leave
/// out what the exceptions `mine` select.
fn rebuild(
    c: &LoadedCorrelation,
    base: &[LoadedRule],
    mine: &[usize],
    exceptions: &[Exception],
    mappings: &Mappings,
) -> std::result::Result<LoadedCorrelation, (usize, SigmaError)> {
    let rule: &CorrelationRule = &c.rule;
    let mut copies = Vec::new();
    for name in &rule.correlation.rules {
        let Some(r) = correlation::find_rule(base, name) else {
            continue; // translate_correlation reports it
        };
        let mut sql = Vec::new();
        for i in mine {
            sql.push(excluded(&exceptions[*i], &r.rule, mappings).map_err(|e| (*i, e))?);
        }
        copies.push(LoadedRule {
            origin: r.origin.clone(),
            rule: r.rule.clone(),
            translated: with_exclusions(&r.translated, &sql),
        });
    }
    let translated = correlation::translate_correlation(rule, &copies, mappings)
        .map_err(|e| (mine.first().copied().unwrap_or(0), e))?;
    Ok(LoadedCorrelation {
        origin: c.origin.clone(),
        rule: rule.clone(),
        translated,
    })
}

/// The reasons of the exceptions that changed each rule, by origin, for
/// rule descriptions.
pub fn reasons(exceptions: &[Exception], applied: &Applied) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (i, origin) in &applied.changed {
        let e = &exceptions[*i];
        let mut text = e.reason.trim().to_string();
        if let Some(d) = e.expires {
            text.push_str(&format!(" (until {d})"));
        }
        out.entry(origin.clone()).or_default().push(text);
    }
    out
}
