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
//! For a single-event rule the selection is added as
//! `AND NOT COALESCE((...), FALSE)`: an event the selection cannot be decided
//! on (a field it names is missing or null) is kept, as with Sigma's own
//! `not`, and only events the selection matches are left out. For a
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
    /// Who answers for it (a person or team); shown on the rule. Required
    /// when the policy says so.
    #[serde(default)]
    pub owner: Option<String>,
    /// Last day the exception applies (inclusive, UTC). Afterwards it is
    /// skipped and reported.
    #[serde(default)]
    pub expires: Option<NaiveDate>,
    /// A Sigma selection: fields with modifiers (`CommandLine|contains`)
    /// and a value or a list of values. Events it matches are left out.
    pub when: serde_yaml_ng::Mapping,
}

/// Rules every exception must follow; an exception that breaks one is not
/// applied and is reported, like an expired one.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    /// An `expires` date is required, at most this many days after today.
    pub max_days: Option<u32>,
    /// An `owner` is required.
    pub require_owner: bool,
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
    Ctx {
        map,
        lists: &mappings.lists,
    }
    .field_map(&e.when)
}

fn with_exclusions(t: &Translated, sql: &[String]) -> Translated {
    let mut out = t.clone();
    for s in sql {
        // A plain `NOT (...)` is NULL when a field the selection reads is
        // missing, and the row would be dropped with the excluded ones.
        out.condition = format!("{} AND NOT COALESCE(({s}), FALSE)", out.condition);
    }
    out
}

/// Why `e` cannot apply on `today` under `policy`, if it cannot.
fn refused(e: &Exception, today: NaiveDate, policy: &Policy) -> Option<String> {
    if let Some(d) = e.expires
        && d < today
    {
        return Some(format!("expired on {d}; it no longer applies"));
    }
    if policy.require_owner && e.owner.as_deref().is_none_or(|o| o.trim().is_empty()) {
        return Some("has no owner, which the policy requires".into());
    }
    if let Some(max) = policy.max_days {
        let latest = today + chrono::Days::new(u64::from(max));
        match e.expires {
            None => {
                return Some(format!(
                    "has no expires date; the policy requires one at most {max} days ahead"
                ));
            }
            Some(d) if d > latest => {
                return Some(format!(
                    "expires on {d}, more than {max} days ahead (latest allowed {latest})"
                ));
            }
            _ => {}
        }
    }
    None
}

/// Exceptions in force on `today`, by index; the rest are reported.
fn in_force(
    exceptions: &[Exception],
    today: NaiveDate,
    policy: &Policy,
    applied: &mut Applied,
) -> Vec<usize> {
    let mut out = Vec::new();
    for (i, e) in exceptions.iter().enumerate() {
        match refused(e, today, policy) {
            Some(why) => applied.problems.push((i, why)),
            None => out.push(i),
        }
    }
    out
}

/// The exceptions that may apply on `today` under `policy`, by index. When
/// this changes from one day to the next (one expired, or came within the
/// policy's window), a long-running server loads its rules again.
pub fn live(exceptions: &[Exception], today: NaiveDate, policy: &Policy) -> Vec<usize> {
    (0..exceptions.len())
        .filter(|i| refused(&exceptions[*i], today, policy).is_none())
        .collect()
}

/// Applies `exceptions` to rules loaded with [`crate::load_all`]. An
/// exception on a single rule adds `AND NOT COALESCE((...), FALSE)` to it,
/// wherever it is used, correlations included. An exception on a correlation rule leaves
/// the events out of that correlation only.
pub fn apply(
    loaded: &mut crate::Loaded,
    exceptions: &[Exception],
    mappings: &Mappings,
    today: NaiveDate,
) -> Applied {
    apply_with(loaded, exceptions, mappings, today, &Policy::default())
}

/// [`apply`], refusing exceptions that break `policy`.
pub fn apply_with(
    loaded: &mut crate::Loaded,
    exceptions: &[Exception],
    mappings: &Mappings,
    today: NaiveDate,
    policy: &Policy,
) -> Applied {
    let mut applied = Applied::default();
    let live = in_force(exceptions, today, policy, &mut applied);
    // Which of each exception's names matched a loaded rule.
    let mut matched: Vec<Vec<bool>> = exceptions
        .iter()
        .map(|e| vec![false; e.rules.len()])
        .collect();

    let mut changed_base = std::collections::HashSet::new();
    for r in &mut loaded.rules {
        let mut sql = Vec::new();
        for i in &live {
            let e = &exceptions[*i];
            let mut hit = false;
            for (k, n) in e.rules.iter().enumerate() {
                if names_rule(n, r.rule.id.as_deref(), r.rule.name.as_deref(), &r.origin) {
                    matched[*i][k] = true;
                    hit = true;
                }
            }
            if !hit {
                continue;
            }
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
        let mut mine: Vec<usize> = Vec::new();
        for i in &live {
            let mut hit = false;
            for (k, n) in exceptions[*i].rules.iter().enumerate() {
                if names_rule(n, c.rule.id.as_deref(), c.rule.name.as_deref(), &c.origin) {
                    matched[*i][k] = true;
                    hit = true;
                }
            }
            if hit {
                mine.push(*i);
            }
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
        let unknown: Vec<&str> = exceptions[i]
            .rules
            .iter()
            .zip(&matched[i])
            .filter(|(_, m)| !**m)
            .map(|(n, _)| n.as_str())
            .collect();
        if exceptions[i].rules.is_empty() {
            applied
                .problems
                .push((i, "names no rule (`rules` is empty)".into()));
        } else if !unknown.is_empty() {
            applied
                .problems
                .push((i, format!("names no loaded rule: {}", unknown.join(", "))));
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
        if let Some(o) = e.owner.as_deref().map(str::trim).filter(|o| !o.is_empty()) {
            text.push_str(&format!(" [owner: {o}]"));
        }
        if let Some(d) = e.expires {
            text.push_str(&format!(" (until {d})"));
        }
        out.entry(origin.clone()).or_default().push(text);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ex(rules: &[&str], owner: Option<&str>, expires: Option<&str>) -> Exception {
        Exception {
            rules: rules.iter().map(|s| s.to_string()).collect(),
            reason: "tuning".into(),
            owner: owner.map(Into::into),
            expires: expires.map(|d| d.parse().unwrap()),
            when: serde_yaml_ng::from_str("User: root").unwrap(),
        }
    }

    fn bundled() -> crate::Loaded {
        crate::load_all(
            crate::BUNDLED_RULES
                .iter()
                .map(|(n, y)| (n.to_string(), y.to_string())),
            &Mappings::bundled(),
        )
    }

    #[test]
    fn the_policy_refuses_exceptions_without_owner_or_a_near_expiry() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 4).unwrap();
        let policy = Policy {
            max_days: Some(90),
            require_owner: true,
        };
        let r = ["linux_discovery_command"];
        let exceptions = vec![
            ex(&r, Some("platform team"), Some("2027-03-01")), // 0: fine
            ex(&r, None, Some("2027-03-01")),                  // 1: no owner
            ex(&r, Some(" "), Some("2027-03-01")),             // 2: blank owner
            ex(&r, Some("ops"), None),                         // 3: no expiry
            ex(&r, Some("ops"), Some("2027-03-05")),           // 4: 90 days + 1
            ex(&r, Some("ops"), Some("2027-03-04")),           // 5: exactly 90 days
        ];
        let mut loaded = bundled();
        let applied = apply_with(
            &mut loaded,
            &exceptions,
            &Mappings::bundled(),
            today,
            &policy,
        );
        let refused: Vec<usize> = applied.problems.iter().map(|p| p.0).collect();
        assert_eq!(refused, [1, 2, 3, 4], "{:?}", applied.problems);
        assert!(applied.problems[0].1.contains("owner"));
        assert!(applied.problems[2].1.contains("no expires"));
        assert!(applied.problems[3].1.contains("latest allowed 2027-03-04"));
        let changed: Vec<usize> = applied.changed.iter().map(|c| c.0).collect();
        assert!(changed.contains(&0) && changed.contains(&5));
        assert!(!changed.iter().any(|i| [1, 2, 3, 4].contains(i)));

        // Without a policy the same exceptions all apply.
        let mut loaded = bundled();
        let applied = apply(&mut loaded, &exceptions, &Mappings::bundled(), today);
        assert!(applied.problems.is_empty(), "{:?}", applied.problems);

        let reasons = reasons(
            &exceptions,
            &apply_with(
                &mut bundled(),
                &exceptions[..1],
                &Mappings::bundled(),
                today,
                &policy,
            ),
        );
        assert_eq!(
            reasons["linux_discovery_command.yml"],
            ["tuning [owner: platform team] (until 2027-03-01)"]
        );
    }

    #[test]
    fn every_name_must_match_a_rule() {
        let today = NaiveDate::from_ymd_opt(2026, 12, 4).unwrap();
        let exceptions = vec![
            ex(
                &["linux_discovery_command", "linux_discovery_comand"],
                None,
                None,
            ),
            ex(&[], None, None),
        ];
        let mut loaded = bundled();
        let applied = apply(&mut loaded, &exceptions, &Mappings::bundled(), today);
        // The known name still applies; the typo is reported.
        assert!(
            applied
                .changed
                .contains(&(0, "linux_discovery_command.yml".to_string()))
        );
        assert_eq!(
            applied.problems,
            [
                (
                    0,
                    "names no loaded rule: linux_discovery_comand".to_string()
                ),
                (1, "names no rule (`rules` is empty)".to_string()),
            ]
        );
    }

    #[test]
    fn live_changes_the_day_after_an_expiry() {
        let r = ["x"];
        let exceptions = vec![ex(&r, None, Some("2026-12-24")), ex(&r, None, None)];
        let p = Policy::default();
        let day = |d: u32| NaiveDate::from_ymd_opt(2026, 12, d).unwrap();
        assert_eq!(live(&exceptions, day(24), &p), [0, 1]);
        assert_eq!(live(&exceptions, day(25), &p), [1]);
    }
}
