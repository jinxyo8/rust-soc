//! MITRE ATT&CK: the Enterprise matrix, the ATT&CK references on rules, and
//! detection coverage (ADR 0036).
//!
//! - [`Matrix`] is the pinned Enterprise matrix in
//!   `content/attack/enterprise-attack.json`, made from MITRE's STIX bundle
//!   by `scripts/attack/gen_matrix.py`. It keeps tactics in matrix order,
//!   live techniques and sub-techniques, the techniques MITRE revoked with
//!   their replacements, and tactics older versions had.
//! - [`from_tags`] reads ATT&CK references from Sigma tags: `attack.t1059.004`
//!   is the technique `T1059.004` and `attack.privilege_escalation` the
//!   tactic `privilege-escalation`. Group and software tags (`attack.g0007`,
//!   `attack.s0002`) are not references and are skipped.
//! - [`coverage`] turns the rules, their alert counts and when their log
//!   sources last sent events into a level per technique: **covered** (an
//!   enabled rule whose log source sent events lately), **blind** (rules
//!   exist, but none is enabled with a live source), or **none**.
//! - [`navigator`] writes the result as an ATT&CK Navigator layer.
//! - [`replays`] keeps what emulation replays detected per technique.
//!
//! MITRE ATT&CK® is a registered trademark of The MITRE Corporation; the
//! matrix is reproduced with its permission (see the content file's
//! `attribution`).

pub mod navigator;
pub mod replays;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

/// A tactic, as the matrix lists it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Tactic {
    /// `TA0003`.
    pub id: String,
    /// `persistence`: what technique tactics and Sigma tags use.
    pub short: String,
    pub name: String,
}

/// A technique or sub-technique.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Technique {
    /// `T1059` or `T1059.004`.
    pub id: String,
    pub name: String,
    /// Tactic short names.
    pub tactics: Vec<String>,
}

impl Technique {
    /// The parent technique's id, for a sub-technique.
    pub fn parent(&self) -> Option<&str> {
        self.id.split_once('.').map(|(p, _)| p)
    }
}

/// The pinned ATT&CK matrix.
#[derive(Debug, Clone, Deserialize)]
pub struct Matrix {
    /// `enterprise-attack`.
    pub domain: String,
    /// The ATT&CK release, such as `20.1`.
    pub version: String,
    /// The notice MITRE's terms of use ask for.
    pub attribution: String,
    /// In matrix order.
    pub tactics: Vec<Tactic>,
    /// Sorted by id; sub-techniques follow their parent.
    pub techniques: Vec<Technique>,
    /// Revoked technique id to the id that replaced it.
    #[serde(default)]
    pub revoked: BTreeMap<String, String>,
    /// Tactics older releases had, to the tactics that took their
    /// techniques (`defense-evasion` became `stealth` and
    /// `defense-impairment` in v20).
    #[serde(default)]
    pub tactic_aliases: BTreeMap<String, Vec<String>>,
    #[serde(skip)]
    index: BTreeMap<String, usize>,
}

impl Matrix {
    /// Reads a matrix file written by `scripts/attack/gen_matrix.py`.
    pub fn from_json(text: &str) -> Result<Self, String> {
        let mut m: Matrix = serde_json::from_str(text).map_err(|e| e.to_string())?;
        for (i, t) in m.techniques.iter().enumerate() {
            if !is_technique(&t.id) {
                return Err(format!("{} is not a technique id", t.id));
            }
            if m.index.insert(t.id.clone(), i).is_some() {
                return Err(format!("{} is listed twice", t.id));
            }
        }
        Ok(m)
    }

    /// The bundled Enterprise matrix.
    pub fn bundled() -> &'static Matrix {
        static M: OnceLock<Matrix> = OnceLock::new();
        M.get_or_init(|| {
            Matrix::from_json(include_str!(
                "../../../content/attack/enterprise-attack.json"
            ))
            .expect("bundled ATT&CK matrix is valid")
        })
    }

    /// The technique with exactly this id.
    pub fn technique(&self, id: &str) -> Option<&Technique> {
        self.index.get(id).map(|&i| &self.techniques[i])
    }

    /// The technique an id stands for now: itself, or the technique that
    /// replaced it when MITRE revoked it.
    pub fn resolve(&self, id: &str) -> Option<&Technique> {
        let mut id = id;
        for _ in 0..8 {
            if let Some(t) = self.technique(id) {
                return Some(t);
            }
            id = self.revoked.get(id)?;
        }
        None
    }

    /// The tactics a short name stands for now: itself, or the tactics that
    /// replaced an older one. Empty when unknown.
    pub fn tactics_for(&self, short: &str) -> Vec<&Tactic> {
        if let Some(t) = self.tactics.iter().find(|t| t.short == short) {
            return vec![t];
        }
        self.tactic_aliases
            .get(short)
            .map(|v| {
                v.iter()
                    .filter_map(|s| self.tactics.iter().find(|t| &t.short == s))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// The sub-techniques of a technique.
    pub fn subtechniques<'a>(&'a self, id: &'a str) -> impl Iterator<Item = &'a Technique> + 'a {
        self.techniques
            .iter()
            .filter(move |t| t.parent() == Some(id))
    }
}

/// `T1059` or `T1059.004`.
pub fn is_technique(s: &str) -> bool {
    let b = s.as_bytes();
    let digits = |r: &[u8]| r.iter().all(u8::is_ascii_digit);
    match b.len() {
        5 => b[0] == b'T' && digits(&b[1..5]),
        9 => b[0] == b'T' && digits(&b[1..5]) && b[5] == b'.' && digits(&b[6..9]),
        _ => false,
    }
}

/// A tactic short name: lowercase words joined by `-`.
fn is_tactic(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && !s.ends_with('-')
        && !s.contains("--")
        && s.bytes().all(|c| c.is_ascii_lowercase() || c == b'-')
}

/// The ATT&CK reference in one Sigma tag (`attack.t1059.004` gives
/// `T1059.004`, `attack.privilege_escalation` gives `privilege-escalation`),
/// or `None` for any other tag, including group and software ids.
pub fn parse_tag(tag: &str) -> Option<String> {
    let t = tag.trim().to_ascii_lowercase();
    let rest = t.strip_prefix("attack.")?;
    let up = rest.to_ascii_uppercase();
    if is_technique(&up) {
        return Some(up);
    }
    let tactic = rest.replace('_', "-");
    is_tactic(&tactic).then_some(tactic)
}

/// The ATT&CK references in Sigma tags, in order, each once.
pub fn from_tags(tags: &[String]) -> Vec<String> {
    let mut seen = BTreeSet::new();
    tags.iter()
        .filter_map(|t| parse_tag(t))
        .filter(|r| seen.insert(r.clone()))
        .collect()
}

/// Checks one reference a client sends for a custom rule: a technique id
/// (`T1059.004`, any case) or a tactic short name (`persistence`), with or
/// without Sigma's `attack.` prefix. Returns it in the stored form.
pub fn check_ref(s: &str) -> Result<String, String> {
    let s = s.trim();
    let tagged = if s.to_ascii_lowercase().starts_with("attack.") {
        s.to_string()
    } else {
        format!("attack.{s}")
    };
    parse_tag(&tagged).ok_or_else(|| {
        format!(
            "`{s}` is not an ATT&CK technique id (such as T1059.004) or tactic (such as persistence)"
        )
    })
}

/// How well a technique is watched.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// No rule.
    None,
    /// Rules exist, but none is enabled with a log source that sent events
    /// lately.
    Blind,
    /// An enabled rule whose log source sent events lately.
    Covered,
}

impl Level {
    /// The ATT&CK Navigator score: 2, 1 or 0.
    pub fn score(self) -> u8 {
        self as u8
    }
}

/// What coverage needs to know of one rule.
#[derive(Debug, Clone, Default)]
pub struct RuleFacts {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub origin: Option<String>,
    /// Technique ids and tactic short names.
    pub attack: Vec<String>,
    /// The `source_type`s its events come from; empty when not known (a
    /// custom rule whose SQL names none), which counts as any source.
    pub source_types: Vec<String>,
    /// Alerts in the window, and those closed as true positives.
    pub alerts: usize,
    pub true_positives: usize,
}

/// Everything [`coverage`] reads.
#[derive(Debug, Clone)]
pub struct CoverageInput<'a> {
    pub matrix: &'a Matrix,
    pub rules: Vec<RuleFacts>,
    /// Newest `received_time` per `source_type` in the last `active_days`.
    pub last_seen: BTreeMap<String, DateTime<Utc>>,
    pub now: DateTime<Utc>,
    /// The window alerts were counted over.
    pub days: u32,
    pub from: DateTime<Utc>,
    /// A log source is live when it sent an event this many days back.
    pub active_days: u32,
    /// What replays found, by technique id (see [`replays`]).
    pub replays: BTreeMap<String, replays::Replay>,
}

/// Why a rule does not cover its techniques.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BlindReason {
    Disabled,
    /// Its log sources sent nothing in the last `active_days`.
    NoEvents,
}

/// One rule, as a technique lists it.
#[derive(Debug, Clone, Serialize)]
pub struct RuleCoverage {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    pub source_types: Vec<String>,
    /// The newest event from its log sources in the last `active_days`.
    pub last_event: Option<DateTime<Utc>>,
    /// Set when the rule does not count as covering.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blind: Option<BlindReason>,
    pub alerts: usize,
    pub true_positives: usize,
    /// The id the rule's tag gave, when MITRE has since replaced it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tagged_as: Option<String>,
}

/// One technique or sub-technique.
#[derive(Debug, Clone, Serialize)]
pub struct TechniqueCoverage {
    pub id: String,
    pub name: String,
    pub tactics: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// From the rules tagged with this id.
    pub level: Level,
    /// For a technique, the best of its own level and its sub-techniques';
    /// for a sub-technique, its level. What the matrix cell shows.
    pub rollup: Level,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<RuleCoverage>,
    pub alerts: usize,
    pub true_positives: usize,
    /// The latest emulation replay of this technique, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replay: Option<replays::Replay>,
}

/// One tactic column.
#[derive(Debug, Clone, Serialize)]
pub struct TacticCoverage {
    pub id: String,
    pub short: String,
    pub name: String,
    /// Techniques (not sub-techniques) under it, by their rollup level.
    pub techniques: usize,
    pub covered: usize,
    pub blind: usize,
    /// Rules tagged with this tactic (or a tactic it replaced) but no
    /// technique under it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tactic_only_rules: Vec<String>,
}

/// Counts over techniques (not sub-techniques), by rollup level.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Summary {
    pub techniques: usize,
    pub covered: usize,
    pub blind: usize,
    pub none: usize,
    pub rules: usize,
    /// Rules with no ATT&CK technique.
    pub rules_without_technique: usize,
}

/// A rule's reference the matrix does not know.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Unknown {
    pub rule_id: String,
    pub reference: String,
}

/// A rule, briefly.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct RuleRef {
    pub id: String,
    pub name: String,
    pub enabled: bool,
}

/// Detection coverage over the ATT&CK matrix.
#[derive(Debug, Clone, Serialize)]
pub struct Coverage {
    pub domain: String,
    pub attack_version: String,
    pub attribution: String,
    /// Alerts are counted from `from` to `to` (`days` days).
    pub days: u32,
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub active_days: u32,
    pub summary: Summary,
    /// In matrix order.
    pub tactics: Vec<TacticCoverage>,
    /// Every technique and sub-technique, sorted by id.
    pub techniques: Vec<TechniqueCoverage>,
    /// Rules with no ATT&CK technique.
    pub without_technique: Vec<RuleRef>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub unknown: Vec<Unknown>,
}

/// Works out the level of every technique.
pub fn coverage(input: CoverageInput<'_>) -> Coverage {
    let m = input.matrix;
    let since = input.now - Duration::days(i64::from(input.active_days));
    let live: BTreeMap<&str, DateTime<Utc>> = input
        .last_seen
        .iter()
        .filter(|(_, t)| **t >= since)
        .map(|(s, t)| (s.as_str(), *t))
        .collect();
    let newest_any = live.values().max().copied();

    let mut by_tech: BTreeMap<String, Vec<RuleCoverage>> = BTreeMap::new();
    let mut by_tactic: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut without = Vec::new();
    let mut unknown = Vec::new();
    for r in &input.rules {
        let last_event = if r.source_types.is_empty() {
            newest_any
        } else {
            r.source_types
                .iter()
                .filter_map(|s| live.get(s.as_str()).copied())
                .max()
        };
        let blind = if !r.enabled {
            Some(BlindReason::Disabled)
        } else if last_event.is_none() {
            Some(BlindReason::NoEvents)
        } else {
            None
        };
        let mut has_technique = false;
        for a in &r.attack {
            if is_technique(a) {
                let Some(t) = m.resolve(a) else {
                    unknown.push(Unknown {
                        rule_id: r.id.clone(),
                        reference: a.clone(),
                    });
                    continue;
                };
                has_technique = true;
                let list = by_tech.entry(t.id.clone()).or_default();
                if list.iter().any(|x| x.id == r.id) {
                    continue;
                }
                list.push(RuleCoverage {
                    id: r.id.clone(),
                    name: r.name.clone(),
                    enabled: r.enabled,
                    origin: r.origin.clone(),
                    source_types: r.source_types.clone(),
                    last_event,
                    blind,
                    alerts: r.alerts,
                    true_positives: r.true_positives,
                    tagged_as: (t.id != *a).then(|| a.clone()),
                });
            } else {
                let tactics = m.tactics_for(a);
                if tactics.is_empty() {
                    unknown.push(Unknown {
                        rule_id: r.id.clone(),
                        reference: a.clone(),
                    });
                }
                for t in tactics {
                    let v = by_tactic.entry(t.short.clone()).or_default();
                    if !v.contains(&r.id) {
                        v.push(r.id.clone());
                    }
                }
            }
        }
        if !has_technique {
            without.push(RuleRef {
                id: r.id.clone(),
                name: r.name.clone(),
                enabled: r.enabled,
            });
        }
    }

    let level_of = |rules: Option<&Vec<RuleCoverage>>| match rules {
        None => Level::None,
        Some(v) if v.iter().any(|r| r.blind.is_none()) => Level::Covered,
        Some(v) if v.is_empty() => Level::None,
        Some(_) => Level::Blind,
    };
    let mut techniques: Vec<TechniqueCoverage> = m
        .techniques
        .iter()
        .map(|t| {
            let rules = by_tech.remove(&t.id).unwrap_or_default();
            let level = level_of(Some(&rules));
            TechniqueCoverage {
                id: t.id.clone(),
                name: t.name.clone(),
                tactics: t.tactics.clone(),
                parent: t.parent().map(str::to_string),
                level,
                rollup: level,
                alerts: rules.iter().map(|r| r.alerts).sum(),
                true_positives: rules.iter().map(|r| r.true_positives).sum(),
                rules,
                replay: input.replays.get(&t.id).cloned(),
            }
        })
        .collect();
    let mut best: BTreeMap<String, Level> = BTreeMap::new();
    for t in &techniques {
        if let Some(p) = &t.parent {
            let e = best.entry(p.clone()).or_insert(Level::None);
            *e = (*e).max(t.level);
        }
    }
    for t in techniques.iter_mut().filter(|t| t.parent.is_none()) {
        if let Some(b) = best.get(&t.id) {
            t.rollup = t.rollup.max(*b);
        }
    }

    let parents = || techniques.iter().filter(|t| t.parent.is_none());
    let tactics = m
        .tactics
        .iter()
        .map(|tac| {
            let under: Vec<&TechniqueCoverage> = parents()
                .filter(|t| t.tactics.contains(&tac.short))
                .collect();
            TacticCoverage {
                id: tac.id.clone(),
                short: tac.short.clone(),
                name: tac.name.clone(),
                techniques: under.len(),
                covered: under.iter().filter(|t| t.rollup == Level::Covered).count(),
                blind: under.iter().filter(|t| t.rollup == Level::Blind).count(),
                tactic_only_rules: by_tactic.remove(&tac.short).unwrap_or_default(),
            }
        })
        .collect();
    let count = |l: Level| parents().filter(|t| t.rollup == l).count();
    let summary = Summary {
        techniques: parents().count(),
        covered: count(Level::Covered),
        blind: count(Level::Blind),
        none: count(Level::None),
        rules: input.rules.len(),
        rules_without_technique: without.len(),
    };
    Coverage {
        domain: m.domain.clone(),
        attack_version: m.version.clone(),
        attribution: m.attribution.clone(),
        days: input.days,
        from: input.from,
        to: input.now,
        active_days: input.active_days,
        summary,
        tactics,
        techniques,
        without_technique: without,
        unknown,
    }
}
