//! What changed between two saved readings of a cloud scope (ADR 0050).
//!
//! Reads what earlier runs saved and nothing else: it contacts nobody,
//! writes nothing, and opens, changes or closes no finding. Both readings
//! are judged by the settings of today, each at its own time, so a
//! difference is one in the inventories and not in the settings.
//!
//! Two readings are compared only over inventories that both read in full.
//! What a failed reading would have shown is unknown, never "no change".

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, TimeDelta, Utc};
use serde::Serialize;

use crate::config::ChecksConfig;
use crate::evaluate::{Bucket, Counts, HidsStatus, RunData, judge};
use crate::file::Mode;
use crate::finding::{CheckId, FindingState, Severity};
use crate::model::*;
use crate::pattern::{Pattern, Subject, patterns};
use crate::store::{Asset, State};

/// Agents whose last heartbeats are this close went silent together.
const TOGETHER: TimeDelta = TimeDelta::minutes(10);
/// The most hosts one list names; the counts are always of all.
pub const MAX_LISTED: usize = 500;

/// One saved reading of the cloud scope.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Reading {
    pub run_id: String,
    pub observed_at: DateTime<Utc>,
    /// Why it cannot be compared: `no_hids`, `hids_incomplete` or
    /// `sources_apart`. None when it can.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    /// The agent inventories that run did not read in full.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lacks: Vec<String>,
}

/// In the order they are listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// Healthy before, silent or offline now.
    WentOffline,
    /// An agent was matched before; now none is, and that is proven.
    LostAgent,
    /// An agent was matched before; now that cannot be told.
    IdentityUnclear,
    NewHost,
    /// No longer listed, which does not prove that it was removed.
    Gone,
    Terminated,
    /// Any other move between the states.
    Other,
    /// Healthy now, not before.
    NowHealthy,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Standing {
    pub bucket: Bucket,
    pub reason: String,
    /// Of the one agent matched, if one is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heartbeat: Option<DateTime<Utc>>,
}

impl Standing {
    fn new(s: &HidsStatus) -> Self {
        Self {
            bucket: s.bucket,
            reason: s.reason.clone(),
            heartbeat: match s.agents.as_slice() {
                [a] => a.heartbeat,
                _ => None,
            },
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Host {
    pub asset_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

/// A finding that is open now, whatever the two readings show.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FindingLink {
    pub id: String,
    pub check: CheckId,
    pub severity: Severity,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HostChange {
    pub kind: ChangeKind,
    #[serde(flatten)]
    pub host: Host,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub before: Option<Standing>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub after: Option<Standing>,
    pub findings: Vec<FindingLink>,
}

/// Agents that went silent since the earlier reading, close together.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SilentTogether {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    /// Of all of them; `hosts` may be cut.
    pub count: usize,
    pub hosts: Vec<Host>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SeveralFindings {
    #[serde(flatten)]
    pub host: Host,
    pub findings: Vec<FindingLink>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Side {
    pub run_id: String,
    pub observed_at: DateTime<Utc>,
    pub counts: Counts,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Comparison {
    pub before: Side,
    pub after: Side,
    /// The inventories both readings hold, which is what was compared.
    pub inventories: Vec<String>,
    pub by_kind: BTreeMap<ChangeKind, usize>,
    pub unchanged: usize,
    pub changes: Vec<HostChange>,
    pub silent_together: Vec<SilentTogether>,
    /// What hosts in one bad state have in common in the later reading,
    /// whether they changed or not.
    pub patterns: Vec<Pattern>,
    /// Hosts with more than one open finding: how many, and the first.
    pub several_findings_count: usize,
    pub several_findings: Vec<SeveralFindings>,
    /// Open findings about the whole scope.
    pub scope_findings: Vec<FindingLink>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Report {
    pub scope: String,
    pub synthetic: bool,
    /// The saved readings of the scope, newest first.
    pub readings: Vec<Reading>,
    /// None without two readings that can be compared.
    pub comparison: Option<Comparison>,
}

/// The saved readings of a cloud scope, newest first. Opens no file.
pub(crate) fn readings(
    s: &State,
    scope: &str,
    scopes: &BTreeMap<String, ScopeInfo>,
    cfg: &ChecksConfig,
) -> Vec<Reading> {
    let covering: Vec<&ScopeInfo> = scopes.values().filter(|h| h.covers(scope)).collect();
    let of = |id: &str, run: &str| {
        let refs = s.snapshots.get(id).map_or(&[][..], Vec::as_slice);
        refs.iter().find(|r| r.run_id == run)
    };
    let refs = s.snapshots.get(scope).map_or(&[][..], Vec::as_slice);
    refs.iter()
        .rev()
        .map(|r| {
            let read: Vec<_> = (covering.iter())
                .map(|h| (&h.id, of(&h.id, &r.run_id)))
                .collect();
            let lacks: Vec<String> = (read.iter())
                .filter(|(_, x)| x.is_none())
                .map(|(id, _)| id.to_string())
                .collect();
            let apart = (read.iter().filter_map(|(_, x)| *x))
                .any(|x| (x.observed_at - r.observed_at).abs() > cfg.max_skew());
            Reading {
                run_id: r.run_id.clone(),
                observed_at: r.observed_at,
                reason: if covering.is_empty() {
                    Some("no_hids")
                } else if !lacks.is_empty() {
                    Some("hids_incomplete")
                } else if apart {
                    Some("sources_apart")
                } else {
                    None
                },
                lacks,
            }
        })
        .collect()
}

/// What the state knows that a comparison needs, taken in one go so that a
/// run which ends meanwhile does not mix in.
pub(crate) struct Known {
    /// Of the scope, and every other one an analyst confirmed an agent for.
    assets: BTreeMap<String, Asset>,
    /// Scopes both runs read in full.
    pub scopes: Vec<String>,
    /// When each run judged what it read.
    judged_at: BTreeMap<String, DateTime<Utc>>,
    open: BTreeMap<String, Vec<FindingLink>>,
    scope_findings: Vec<FindingLink>,
}

pub(crate) fn known(s: &State, scope: &str, before: &str, after: &str) -> Known {
    let has = |refs: &[crate::store::SnapshotRef], run: &str| refs.iter().any(|r| r.run_id == run);
    let mut open: BTreeMap<String, Vec<FindingLink>> = BTreeMap::new();
    let mut scope_findings = Vec::new();
    for (id, f) in &s.findings {
        if f.scope != scope || f.state != FindingState::Open || s.mode(&f.check) != Mode::Live {
            continue;
        }
        let link = FindingLink {
            id: id.clone(),
            check: f.check.clone(),
            severity: f.severity(),
        };
        match &f.asset_id {
            Some(a) => open.entry(a.clone()).or_default().push(link),
            None => scope_findings.push(link),
        }
    }
    for v in open.values_mut().chain([&mut scope_findings]) {
        v.sort_by(|a, b| a.check.cmp(&b.check));
    }
    Known {
        assets: (s.assets.iter())
            .filter(|(_, a)| a.scope == scope || a.confirmation.is_some())
            .map(|(id, a)| (id.clone(), a.clone()))
            .collect(),
        scopes: (s.snapshots.iter())
            .filter(|(_, refs)| has(refs, before) && has(refs, after))
            .map(|(id, _)| id.clone())
            .collect(),
        judged_at: (s.runs.iter())
            .filter_map(|r| Some((r.id.clone(), r.finished_at?)))
            .collect(),
        open,
        scope_findings,
    }
}

/// One reading, judged by the settings of today at its own time.
struct Judged {
    side: Side,
    /// Instances that are not terminated.
    hosts: BTreeMap<String, (Host, Standing)>,
    /// Those that need an agent.
    subjects: Vec<Subject>,
    terminated: BTreeSet<String>,
}

fn judged(
    scope: &str,
    snapshots: &BTreeMap<String, Snapshot>,
    known: &Known,
    scopes: &BTreeMap<String, ScopeInfo>,
    cfg: &ChecksConfig,
    owner: &dyn Fn(&Instance) -> Option<String>,
) -> Result<Judged, String> {
    let cloud = &snapshots[scope];
    let Records::Instances(instances) = &cloud.records else {
        return Err(format!("{scope} is not a cloud scope"));
    };
    let read_at = snapshots.values().map(|s| s.observed_at);
    let read_at = read_at.fold(cloud.observed_at, DateTime::max);
    let now = known.judged_at.get(&cloud.run_id).copied();
    let now = now.unwrap_or(read_at).max(read_at);

    // The instances as this reading has them, with what is known of them.
    let mut assets = known.assets.clone();
    for a in assets.values_mut().filter(|a| a.scope == scope) {
        a.present = false;
    }
    for i in instances {
        let id = i.asset_id();
        let a = assets.entry(id.clone()).or_insert_with(|| Asset {
            id,
            scope: scope.into(),
            instance: i.clone(),
            first_seen: cloud.observed_at,
            last_seen: cloud.observed_at,
            last_run: cloud.run_id.clone(),
            present: true,
            missing_since: None,
            synthetic: cloud.synthetic,
            baseline: false,
            accepted: None,
            known_public: None,
            hids: None,
            confirmation: None,
        });
        a.instance = i.clone();
        a.present = true;
    }
    let selected: BTreeSet<String> = snapshots.keys().cloned().collect();
    let data = RunData {
        run_id: &cloud.run_id,
        now,
        cfg,
        scopes,
        selected: &selected,
        complete: snapshots,
        files: Vec::new(),
        owner: &|_| None,
    };
    let (counts, mut standing) = judge(&data, cloud, &mut assets)?;
    let mut hosts = BTreeMap::new();
    let mut subjects = Vec::new();
    let mut terminated = BTreeSet::new();
    for i in instances {
        let id = i.asset_id();
        if i.state == InstanceState::Terminated {
            terminated.insert(id);
        } else if let Some(s) = standing.remove(&id) {
            if !matches!(s.bucket, Bucket::Excluded | Bucket::Undetermined) {
                let tag = || i.tags.get(cfg.owner_tag.as_ref()?).cloned();
                subjects.push(Subject::new(s.bucket, i, owner(i).or_else(tag)));
            }
            let host = Host {
                asset_id: id.clone(),
                name: i.name.clone(),
            };
            hosts.insert(id, (host, Standing::new(&s)));
        }
    }
    Ok(Judged {
        side: Side {
            run_id: cloud.run_id.clone(),
            observed_at: cloud.observed_at,
            counts,
        },
        hosts,
        subjects,
        terminated,
    })
}

fn kind(before: Bucket, after: Bucket) -> Option<ChangeKind> {
    use Bucket::*;
    let matched = matches!(before, Healthy | Offline | InstalledUnknown);
    Some(match after {
        _ if before == after => return None,
        Healthy => ChangeKind::NowHealthy,
        Offline if before == Healthy => ChangeKind::WentOffline,
        Missing if matched => ChangeKind::LostAgent,
        Likely | Unresolved | Unknown if matched => ChangeKind::IdentityUnclear,
        _ => ChangeKind::Other,
    })
}

/// Groups of at least two hosts, each no longer than [`TOGETHER`].
fn silent_together(changes: &[HostChange]) -> Vec<SilentTogether> {
    let mut silent: Vec<(DateTime<Utc>, &Host)> = (changes.iter())
        .filter(|c| c.kind == ChangeKind::WentOffline)
        .filter_map(|c| Some((c.after.as_ref()?.heartbeat?, &c.host)))
        .collect();
    silent.sort_by(|a, b| (a.0, &a.1.asset_id).cmp(&(b.0, &b.1.asset_id)));
    let mut out = Vec::new();
    let mut rest = silent.as_slice();
    while let Some((from, _)) = rest.first() {
        let n = rest.partition_point(|(t, _)| *t - *from <= TOGETHER);
        let (group, later) = rest.split_at(n);
        if n > 1 {
            out.push(SilentTogether {
                from: *from,
                to: group[n - 1].0,
                count: n,
                hosts: (group.iter().take(MAX_LISTED))
                    .map(|(_, h)| (*h).clone())
                    .collect(),
            });
        }
        rest = later;
    }
    out
}

/// Compares two readings; both maps hold the same scopes, and `scope`.
pub(crate) fn compare(
    scope: &str,
    before: &BTreeMap<String, Snapshot>,
    after: &BTreeMap<String, Snapshot>,
    known: Known,
    scopes: &BTreeMap<String, ScopeInfo>,
    cfg: &ChecksConfig,
    owner: &dyn Fn(&Instance) -> Option<String>,
) -> Result<Comparison, String> {
    let old = judged(scope, before, &known, scopes, cfg, owner)?;
    let new = judged(scope, after, &known, scopes, cfg, owner)?;
    let mut open = known.open;
    let mut changes = Vec::new();
    let mut unchanged = 0;
    let mut push = |kind, host: &Host, before: Option<&Standing>, after: Option<&Standing>| {
        changes.push(HostChange {
            kind,
            host: host.clone(),
            before: before.cloned(),
            after: after.cloned(),
            findings: open.get(&host.asset_id).cloned().unwrap_or_default(),
        });
    };
    for (id, (host, now)) in &new.hosts {
        match old.hosts.get(id) {
            None => push(ChangeKind::NewHost, host, None, Some(now)),
            Some((_, was)) => match kind(was.bucket, now.bucket) {
                Some(k) => push(k, host, Some(was), Some(now)),
                None => unchanged += 1,
            },
        }
    }
    for (id, (host, was)) in &old.hosts {
        if !new.hosts.contains_key(id) {
            let k = if new.terminated.contains(id) {
                ChangeKind::Terminated
            } else {
                ChangeKind::Gone
            };
            push(k, host, Some(was), None);
        }
    }
    let mut by_kind = BTreeMap::new();
    for c in &changes {
        *by_kind.entry(c.kind).or_default() += 1;
    }
    changes.sort_by(|a, b| {
        (a.kind, &a.host.name, &a.host.asset_id).cmp(&(b.kind, &b.host.name, &b.host.asset_id))
    });
    let silent_together = silent_together(&changes);
    changes.truncate(MAX_LISTED);

    open.retain(|id, v| v.len() > 1 && new.hosts.contains_key(id));
    let several_findings_count = open.len();
    let mut several: Vec<_> = (open.into_iter())
        .map(|(id, findings)| SeveralFindings {
            host: new.hosts[&id].0.clone(),
            findings,
        })
        .collect();
    several.sort_by_key(|s| std::cmp::Reverse(s.findings.len()));
    several.truncate(MAX_LISTED);
    Ok(Comparison {
        inventories: after.keys().cloned().collect(),
        before: old.side,
        after: new.side,
        by_kind,
        unchanged,
        changes,
        silent_together,
        patterns: patterns(&new.subjects),
        several_findings_count,
        several_findings: several,
        scope_findings: known.scope_findings,
    })
}
