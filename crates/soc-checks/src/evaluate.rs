//! The checks. They compare inventories of one run only, so a fresh cloud
//! list is never held against an old agent list.
//!
//! What the checks refuse to conclude matters most: a missing agent needs
//! every inventory that should hold it, read in full, in the same run, with
//! the mapping shown to work. Anything less is unknown.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::config::ChecksConfig;
use crate::file::{FileCheck, Mode};
use crate::finding::*;
use crate::matching::{Agents, By, Match, Seen, confirmed, shared};
use crate::model::*;
use crate::store::{Asset, State, mode_in};

/// A heartbeat this far ahead of our clock is not believed.
const MAX_AHEAD: TimeDelta = TimeDelta::minutes(5);

/// Where an instance stands on HIDS coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Bucket {
    /// Not a running production Linux instance past its grace time.
    Excluded,
    /// Whether it is one cannot be told.
    Undetermined,
    Healthy,
    Offline,
    /// The agent is there; whether it reports cannot be told.
    InstalledUnknown,
    Missing,
    /// Eligible, and one agent has its network card and private address.
    /// Not proof, so not covered.
    Likely,
    /// Eligible, and an agent points at it, but not provably: only a name or
    /// address matches, or the claims contradict each other.
    Unresolved,
    /// Eligible, no agent points at it, and the inventories do not prove
    /// that it has none.
    Unknown,
}

/// The coverage verdict of one instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HidsStatus {
    pub bucket: Bucket,
    pub reason: String,
    pub detail: String,
    pub agents: Vec<AgentRef>,
    pub run_id: String,
    pub observed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentRef {
    pub connector: String,
    pub agent_id: String,
    pub hostname: Option<String>,
    pub state: AgentState,
    pub heartbeat: Option<DateTime<Utc>>,
    /// What ties it to the instance; empty in older files.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub matched_by: Vec<By>,
    /// Addresses and network cards both have.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub shared: BTreeSet<String>,
}

/// Counts of one cloud scope. Every instance is in exactly one of them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counts {
    pub total: usize,
    pub excluded: usize,
    pub undetermined: usize,
    pub healthy: usize,
    pub offline: usize,
    pub installed_unknown: usize,
    pub missing: usize,
    #[serde(default)]
    pub likely: usize,
    /// Not in state files written before this count existed: there these
    /// instances are among `unknown`.
    #[serde(default)]
    pub unresolved: usize,
    pub unknown: usize,
    /// Those of the matched ones that rest on an analyst's word.
    #[serde(default)]
    pub confirmed: usize,
}

impl Counts {
    fn add(&mut self, b: Bucket) {
        self.total += 1;
        *match b {
            Bucket::Excluded => &mut self.excluded,
            Bucket::Undetermined => &mut self.undetermined,
            Bucket::Healthy => &mut self.healthy,
            Bucket::Offline => &mut self.offline,
            Bucket::InstalledUnknown => &mut self.installed_unknown,
            Bucket::Missing => &mut self.missing,
            Bucket::Likely => &mut self.likely,
            Bucket::Unresolved => &mut self.unresolved,
            Bucket::Unknown => &mut self.unknown,
        } += 1;
    }

    pub fn plus(&mut self, o: &Counts) {
        self.total += o.total;
        self.excluded += o.excluded;
        self.undetermined += o.undetermined;
        self.healthy += o.healthy;
        self.offline += o.offline;
        self.installed_unknown += o.installed_unknown;
        self.missing += o.missing;
        self.likely += o.likely;
        self.confirmed += o.confirmed;
        self.unresolved += o.unresolved;
        self.unknown += o.unknown;
    }

    /// Instances whose agent was matched, reporting or not.
    pub fn verified(&self) -> usize {
        self.healthy + self.offline + self.installed_unknown
    }

    /// The denominator: running production Linux past its grace time.
    pub fn eligible(&self) -> usize {
        self.verified() + self.missing + self.open()
    }

    /// Eligible instances of which it is not known whether they have an
    /// agent.
    pub fn open(&self) -> usize {
        self.likely + self.unresolved + self.unknown
    }
}

/// The last coverage that could be worked out for a cloud scope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Coverage {
    pub scope: String,
    pub run_id: String,
    /// The older of the inventories it rests on.
    pub observed_at: DateTime<Utc>,
    /// The agent inventories that cover it.
    pub hids_scopes: Vec<String>,
    /// Every inventory that had a say in it.
    #[serde(default)]
    pub sources: Vec<Source>,
    /// See [`settings`]; none for a count saved before it was kept.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<String>,
    pub counts: Counts,
}

/// How often each outcome came up in a run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckSummary {
    pub check: CheckId,
    pub version: u32,
    pub pass: usize,
    pub fail: usize,
    pub unknown: usize,
    pub not_applicable: usize,
}

/// What a run changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Changes {
    pub opened: usize,
    pub reopened: usize,
    pub resolved: usize,
    pub retired: usize,
}

/// A verdict: outcome, reason code and sentence.
struct Verdict {
    outcome: Outcome,
    reason: &'static str,
    detail: String,
}

fn verdict(outcome: Outcome, reason: &'static str, detail: impl Into<String>) -> Verdict {
    Verdict {
        outcome,
        reason,
        detail: detail.into(),
    }
}

/// Whether an instance is one the HIDS checks ask about.
enum Eligible {
    Yes,
    No(&'static str, String),
    CannotTell(&'static str, String),
}

fn eligible(a: &Asset, cfg: &ChecksConfig, now: DateTime<Utc>) -> Eligible {
    let i = &a.instance;
    let mut unclear = None;
    match i.state {
        InstanceState::Running => {}
        InstanceState::Unknown => {
            unclear = Some((
                "state_unknown",
                "The inventory does not say whether it runs.",
            ))
        }
        _ => return Eligible::No("not_running", "The instance is not running.".into()),
    }
    match i.os.family {
        OsFamily::Linux => {}
        OsFamily::Windows => return Eligible::No("not_linux", "The instance runs Windows.".into()),
        OsFamily::Unknown => {
            unclear = unclear.or(Some((
                "os_unknown",
                "The inventory does not say which operating system it runs.",
            )))
        }
    }
    if let Some(env) = &cfg.environment {
        match i.tags.get(&env.tag) {
            Some(v) if env.values.contains(v) => {}
            Some(v) => {
                return Eligible::No(
                    "other_environment",
                    format!("Its {} tag is {v}, which is not checked.", env.tag),
                );
            }
            None => {
                unclear = unclear.or(Some((
                    "environment_unknown",
                    "It has no environment tag, so it may or may not be production.",
                )))
            }
        }
    }
    // A stopped and started instance gets a new launch time; when it was
    // first seen still counts.
    let since = i.launched_at.map_or(a.first_seen, |l| l.min(a.first_seen));
    if now - since < cfg.grace() {
        return Eligible::No(
            "in_grace",
            format!(
                "It is younger than the {} h an instance has to get its agent.",
                cfg.enrollment_grace_hours
            ),
        );
    }
    match unclear {
        Some((code, text)) => Eligible::CannotTell(code, text.into()),
        None => Eligible::Yes,
    }
}

/// Whether the agent reports.
fn health(a: &Agent, cfg: &ChecksConfig, now: DateTime<Utc>) -> (Bucket, Verdict) {
    use Outcome::*;
    let stale = cfg.heartbeat_stale();
    if a.state == AgentState::Offline {
        return (
            Bucket::Offline,
            verdict(Fail, "agent_offline", "The HIDS says the agent is offline."),
        );
    }
    let Some(beat) = a.heartbeat else {
        return (
            Bucket::InstalledUnknown,
            verdict(
                Unknown,
                "heartbeat_missing",
                "The HIDS gives no last heartbeat, so its state cannot be confirmed.",
            ),
        );
    };
    if beat > now + MAX_AHEAD {
        return (
            Bucket::InstalledUnknown,
            verdict(
                Unknown,
                "heartbeat_in_future",
                "The last heartbeat is in the future; a clock is wrong.",
            ),
        );
    }
    if now - beat > stale {
        return (
            Bucket::Offline,
            verdict(
                Fail,
                "heartbeat_stale",
                format!(
                    "The last heartbeat is older than {} minutes.",
                    cfg.heartbeat_stale_minutes
                ),
            ),
        );
    }
    match a.state {
        AgentState::Online => (
            Bucket::Healthy,
            verdict(
                Pass,
                "agent_online",
                "The agent is online and its heartbeat is recent.",
            ),
        ),
        _ => (
            Bucket::InstalledUnknown,
            verdict(
                Unknown,
                "agent_state_unknown",
                "The HIDS does not say whether the agent is online.",
            ),
        ),
    }
}

/// The agent inventories a cloud scope is compared with.
struct Compared<'a> {
    /// All covering scopes, read in this run.
    snapshots: Vec<&'a Snapshot>,
    /// The cloud scopes that show that their ids work.
    proofs: Vec<&'a Snapshot>,
    /// Why absence cannot be concluded, if so.
    no_absence: Option<(&'static str, String)>,
}

/// Fingerprint of the configuration a built-in check goes by, or none if it
/// goes by none. What it found with another one has to be found again. How
/// agents are read and which scopes each inventory covers belongs to it.
///
/// It is only ever compared with one made the same way, so any text that
/// changes when a setting does will do.
pub(crate) fn settings(
    c: &CheckDef,
    cfg: &ChecksConfig,
    scopes: &BTreeMap<String, ScopeInfo>,
) -> Option<String> {
    if !c.needs_agents {
        return None;
    }
    let beats = c.id == AGENT_OFFLINE.id || c.id == UNCONFIRMED_AGENTS.id;
    let hids: Vec<_> = (scopes.values().filter(|s| s.kind == ScopeKind::Hids))
        .map(|s| {
            let read = cfg.connectors.iter().find(|c| c.id == s.connector);
            (&s.id, &s.covers, read)
        })
        .collect();
    let text = format!(
        "{:?}",
        (
            &cfg.environment,
            cfg.enrollment_grace_hours,
            cfg.max_unmapped_percent,
            cfg.max_source_skew_secs,
            beats.then_some(cfg.heartbeat_stale_minutes),
            hids,
        )
    );
    Some(hex::encode(&Sha256::digest(text.as_bytes())[..8]))
}

/// The one of a coverage, which goes by all of them.
pub(crate) fn coverage_settings(
    cfg: &ChecksConfig,
    scopes: &BTreeMap<String, ScopeInfo>,
) -> Option<String> {
    settings(&AGENT_OFFLINE, cfg, scopes)
}

/// Everything a run read.
pub struct RunData<'a> {
    pub run_id: &'a str,
    pub now: DateTime<Utc>,
    pub cfg: &'a ChecksConfig,
    /// Every configured scope.
    pub scopes: &'a BTreeMap<String, ScopeInfo>,
    /// The scopes this run was asked to read.
    pub selected: &'a BTreeSet<String>,
    /// Those it read in full.
    pub complete: &'a BTreeMap<String, Snapshot>,
    /// The checks from files that are switched on and have their settings.
    pub files: Vec<&'a FileCheck>,
    /// Who the `assets` list names for an instance.
    pub owner: &'a dyn Fn(&Instance) -> Option<String>,
}

impl<'a> RunData<'a> {
    fn covering(&self, cloud: &str) -> Vec<&'a ScopeInfo> {
        self.scopes.values().filter(|s| s.covers(cloud)).collect()
    }

    /// The agent inventories to hold `cloud` against, or why there is no
    /// comparison. `Ok(None)`: this run was not asked for one.
    fn compared(
        &self,
        cloud: &'a Snapshot,
        agents: &Agents<'a>,
    ) -> Result<Option<Compared<'a>>, (&'static str, String)> {
        let covering = self.covering(&cloud.scope);
        if !covering.iter().any(|s| self.selected.contains(&s.id)) {
            return Ok(None);
        }
        let mut snapshots = Vec::new();
        for s in &covering {
            match self.complete.get(&s.id) {
                Some(snap) => snapshots.push(snap),
                None => {
                    return Err((
                        "hids_incomplete",
                        format!(
                            "The agent inventory {} was not read in full in this run.",
                            s.id
                        ),
                    ));
                }
            }
        }
        for s in &snapshots {
            if (s.observed_at - cloud.observed_at).abs() > self.cfg.max_skew() {
                return Err((
                    "sources_apart",
                    format!(
                        "The cloud and agent inventories were read more than {} s apart.",
                        self.cfg.max_source_skew_secs
                    ),
                ));
            }
        }
        let (mut total, mut unmapped) = (0, 0);
        for s in &snapshots {
            let Records::Agents(a) = &s.records else {
                continue;
            };
            total += a.len();
            let nowhere = |a: &&'a Agent| agents.cloud(&s.connector, a).is_none();
            unmapped += a.iter().filter(nowhere).count();
        }
        let mut proofs = Vec::new();
        let mut unproven = None;
        for s in snapshots.iter().filter(|s| !s.records.is_empty()) {
            match self.proof(s, cloud, agents) {
                Some(p) => proofs.push(p),
                None => unproven = unproven.or(Some(s)),
            }
        }
        if proofs.is_empty() {
            unproven = unproven.or(snapshots.first());
        }
        let no_absence = if let Some(s) = unproven {
            Some((
                "mapping_unproven",
                format!(
                    "No agent of {} maps to any instance it is declared to cover here, so a \
                     missing one proves nothing.",
                    s.scope
                ),
            ))
        } else if unmapped * 100 > total * usize::from(self.cfg.max_unmapped_percent) {
            Some((
                "too_many_unmapped",
                format!(
                    "{unmapped} of {total} agents have no cloud identity; one of them may be this instance's."
                ),
            ))
        } else {
            None
        };
        Ok(Some(Compared {
            snapshots,
            proofs,
            no_absence,
        }))
    }

    /// Where the ids an agent inventory gives are seen to work: a scope it
    /// covers, of the same provider as `cloud` and that one if it can be,
    /// with an instance one of its agents maps to. A list of agents none of
    /// which does is more likely mapped wrong than proof that no instance has
    /// one, and what another inventory or another provider's ids show says
    /// nothing about it.
    fn proof(
        &self,
        hids: &Snapshot,
        cloud: &'a Snapshot,
        agents: &Agents<'a>,
    ) -> Option<&'a Snapshot> {
        let provider = |s: &Snapshot| match &s.records {
            Records::Instances(v) => v.first().map(|i| i.provider),
            Records::Agents(_) => None,
        };
        let covers = self.scopes.get(&hids.scope)?;
        // An analyst's word maps one agent. It shows nothing about ids the
        // others give, so it counts only where none gives any.
        let gives_ids = match &hids.records {
            Records::Agents(v) => v.iter().any(|a| a.cloud.is_some()),
            Records::Instances(_) => false,
        };
        let own = |i: &Instance| {
            matches!(agents.of(i), Match::Agent(s, _)
                if s.connector == hids.connector && s.agent.cloud.is_some() == gives_ids)
        };
        std::iter::once(cloud)
            .chain(self.complete.values())
            .filter(|s| covers.covers(&s.scope) && provider(s) == provider(cloud))
            .find(|s| match &s.records {
                Records::Instances(v) => v.iter().any(own),
                Records::Agents(_) => false,
            })
    }
}

/// The bucket of one instance, HIDS-001, HIDS-002 and the agents involved.
type HidsVerdicts = (Bucket, Verdict, Verdict, Vec<AgentRef>);

/// One answer to both HIDS checks.
fn same(b: Bucket, o: Outcome, code: &'static str, text: String) -> HidsVerdicts {
    (
        b,
        verdict(o, code, text.clone()),
        verdict(o, code, text),
        Vec::new(),
    )
}

/// The two HIDS verdicts and the bucket of one instance, and the scope check
/// that would be about it, were it certain that it is eligible.
fn hids_verdicts(
    a: &Asset,
    cmp: &Compared<'_>,
    agents: &Agents<'_>,
    cfg: &ChecksConfig,
    now: DateTime<Utc>,
) -> (HidsVerdicts, Option<&'static CheckDef>) {
    match eligible(a, cfg, now) {
        Eligible::No(code, text) => (
            same(Bucket::Excluded, Outcome::NotApplicable, code, text),
            None,
        ),
        Eligible::CannotTell(code, text) => {
            let (bucket, missing, ..) = coverage_of(a, cmp, agents, cfg, now);
            (
                same(Bucket::Undetermined, Outcome::Unknown, code, text),
                scope_check(bucket, missing.reason),
            )
        }
        Eligible::Yes => (coverage_of(a, cmp, agents, cfg, now), None),
    }
}

/// Of the two verdicts, the one that says why an instance is in its bucket.
fn telling<'a>(bucket: Bucket, missing: &'a Verdict, offline: &'a Verdict) -> &'a Verdict {
    match bucket {
        Bucket::Missing | Bucket::Likely | Bucket::Unresolved | Bucket::Unknown => missing,
        _ => offline,
    }
}

/// The coverage of every instance of one reading, as [`evaluate`] works it
/// out, without recording anything. Confirmations that do not hold in this
/// reading end in `assets`, which is the caller's copy.
pub(crate) fn judge(
    d: &RunData<'_>,
    cloud: &Snapshot,
    assets: &mut BTreeMap<String, Asset>,
) -> Result<(Counts, BTreeMap<String, HidsStatus>), String> {
    let pairs = (assets.values_mut())
        .filter_map(|a| Some((&a.instance, a.present, a.confirmation.as_mut()?)));
    let confirmed = confirmed(pairs, d.complete, d.now);
    let agents = Agents::new(d.complete, &confirmed);
    let compared = d.compared(cloud, &agents).map_err(|(_, text)| text)?;
    let compared = compared.ok_or("No agent inventory covers the scope.")?;
    let mut counts = Counts::default();
    let mut out = BTreeMap::new();
    let Records::Instances(instances) = &cloud.records else {
        return Err("Not a cloud inventory.".into());
    };
    for id in instances.iter().map(Instance::asset_id) {
        if out.contains_key(&id) {
            continue;
        }
        let ((bucket, missing, offline, refs), _) =
            hids_verdicts(&assets[&id], &compared, &agents, d.cfg, d.now);
        counts.add(bucket);
        let word = refs.iter().any(|r| r.matched_by.contains(&By::Confirmed));
        counts.confirmed += usize::from(word && missing.outcome == Outcome::Pass);
        let shown = telling(bucket, &missing, &offline);
        let status = HidsStatus {
            bucket,
            reason: shown.reason.into(),
            detail: shown.detail.clone(),
            agents: refs,
            run_id: d.run_id.into(),
            observed_at: cloud.observed_at,
        };
        out.insert(id, status);
    }
    Ok((counts, out))
}

/// The verdicts of an instance that must have an agent.
fn coverage_of(
    a: &Asset,
    cmp: &Compared<'_>,
    agents: &Agents<'_>,
    cfg: &ChecksConfig,
    now: DateTime<Utc>,
) -> HidsVerdicts {
    use Outcome::*;
    let refs =
        |v: &[Seen<'_>]| -> Vec<AgentRef> { v.iter().map(|s| agent_ref(s, &a.instance)).collect() };
    match agents.of(&a.instance) {
        Match::Agent(seen, state) => {
            let agent = Agent {
                state,
                ..seen.agent.clone()
            };
            let (bucket, v) = health(&agent, cfg, now);
            let mut r = agent_ref(&seen, &a.instance);
            r.state = state;
            let installed = if r.matched_by.contains(&By::Confirmed) {
                verdict(
                    Pass,
                    "agent_confirmed",
                    "An analyst confirmed that this agent runs on the instance, and neither has \
                     changed since.",
                )
            } else {
                verdict(
                    Pass,
                    "agent_installed",
                    "An agent reports this instance's cloud id.",
                )
            };
            (bucket, installed, v, vec![r])
        }
        Match::Likely(seen) => {
            let mut r = same(
                Bucket::Likely,
                Unknown,
                "likely_match",
                "One agent has this instance's network card and private address, and no other \
                 instance has. That makes it likely its agent, and proves nothing: the agent \
                 does not give its cloud instance id."
                    .into(),
            );
            r.3 = refs(&[seen]);
            r
        }
        Match::Conflict(code, seen) => {
            let text = match code {
                "several_agents" => "Several agents claim this instance.",
                "agent_id_reused" => "An agent id claims more than one instance.",
                "identity_ambiguous" => {
                    "The agent does not name its account, and two instances have this id."
                }
                _ => "The agent's cloud identity contradicts the inventory.",
            };
            let mut r = same(Bucket::Unresolved, Unknown, code, text.into());
            r.3 = refs(&seen);
            r
        }
        Match::Hint(seen) => {
            let mut r = same(
                Bucket::Unresolved,
                Unknown,
                "hint_only",
                "Only a hostname or address points at an agent, which does not prove it is this \
                 instance's. The agent's cloud instance id is missing."
                    .into(),
            );
            r.3 = refs(&seen);
            r
        }
        Match::None => match &cmp.no_absence {
            Some((code, text)) => same(Bucket::Unknown, Unknown, code, text.clone()),
            None => (
                Bucket::Missing,
                verdict(
                    Fail,
                    "no_agent",
                    "No agent in any inventory that covers it reports this instance's cloud id.",
                ),
                verdict(
                    NotApplicable,
                    "no_agent",
                    "There is no agent; HIDS-001 reports that.",
                ),
                Vec::new(),
            ),
        },
    }
}

/// The names a scope's evidence lists for one reason.
const MAX_NAMED: usize = 20;

/// Instances a scope check is about, by the reason each one gave.
#[derive(Default)]
struct Affected(BTreeMap<&'static str, (usize, Vec<String>)>);

impl Affected {
    fn add(&mut self, reason: &'static str, i: &Instance) {
        let (n, names) = self.0.entry(reason).or_default();
        *n += 1;
        if names.len() < MAX_NAMED {
            names.push(match &i.name {
                Some(name) => format!("{name} ({})", i.instance_id),
                None => i.instance_id.clone(),
            });
        }
    }

    fn count(&self) -> usize {
        self.0.values().map(|(n, _)| n).sum()
    }

    fn facts(&self, of: usize) -> Vec<Fact> {
        let mut out = vec![fact("affected", format!("{}/{of}", self.count()))];
        out.extend(self.0.iter().map(|(reason, (n, names))| {
            let more = match n - names.len() {
                0 => String::new(),
                m => format!(" and {m} more"),
            };
            fact(reason, format!("{n}: {}{more}", names.join(", ")))
        }));
        out
    }
}

/// The check about its whole scope that an instance in this state belongs
/// to. Every eligible instance without a settled answer has exactly one, so
/// no gap in the coverage is without a finding.
fn scope_check(b: Bucket, reason: &str) -> Option<&'static CheckDef> {
    match b {
        Bucket::Unresolved if reason != "hint_only" => Some(&CONFLICTING_AGENTS),
        Bucket::Likely | Bucket::Unresolved | Bucket::Unknown => Some(&UNMATCHED_AGENTS),
        Bucket::InstalledUnknown => Some(&UNCONFIRMED_AGENTS),
        _ => None,
    }
}

const SCOPE_CHECKS: [&CheckDef; 3] = [&UNMATCHED_AGENTS, &CONFLICTING_AGENTS, &UNCONFIRMED_AGENTS];

/// What a scope check says about `n` of the `of` instances it asks about,
/// when `perhaps` more would be affected if they turn out to be eligible.
fn scope_verdict(check: &CheckDef, n: usize, of: usize, perhaps: usize) -> Verdict {
    use Outcome::*;
    if n == 0 && perhaps > 0 {
        return verdict(
            Unknown,
            "eligibility_unknown",
            format!(
                "No instance known to be eligible is affected, but {perhaps} more would be if \
                 they are, and the inventory does not say whether they are."
            ),
        );
    }
    if of == 0 {
        return verdict(
            NotApplicable,
            "none_to_check",
            "The scope has no instance this check asks about.",
        );
    }
    if n == 0 {
        return verdict(
            Pass,
            "none_affected",
            "No instance of the scope is affected.",
        );
    }
    let (reason, text) = if check.id == UNMATCHED_AGENTS.id {
        (
            "agents_unmatched",
            "eligible instances cannot be matched with an agent: the agents give no cloud \
             instance id, or none that is in this inventory. Whether these instances are covered \
             is not known until the HIDS reports the ids of the hosts it covers.",
        )
    } else if check.id == CONFLICTING_AGENTS.id {
        (
            "agents_conflicting",
            "eligible instances have agents whose cloud identities contradict each other or the \
             inventory. Cloned machines and agents left over from an earlier instance are the \
             usual causes.",
        )
    } else {
        (
            "agents_unconfirmed",
            "instances with an agent have one whose heartbeat or state cannot be used, so an \
             agent that stopped would not be noticed there.",
        )
    };
    verdict(Fail, reason, format!("{n} of {of} {text}"))
}

fn agent_ref(s: &Seen<'_>, i: &Instance) -> AgentRef {
    let a = s.agent;
    AgentRef {
        connector: s.connector.into(),
        matched_by: s.by(i),
        shared: shared(i, a),
        agent_id: a.agent_id.clone(),
        hostname: a.hostname.clone(),
        state: a.state,
        heartbeat: a.heartbeat,
    }
}

fn new_instance(a: &Asset) -> Verdict {
    use Outcome::*;
    if a.instance.state == InstanceState::Terminated {
        verdict(NotApplicable, "terminated", "The instance is terminated.")
    } else if a.baseline {
        verdict(
            Pass,
            "in_baseline",
            "It was in the first complete inventory.",
        )
    } else if a.accepted.is_some() {
        verdict(Pass, "accepted", "An analyst accepted it.")
    } else {
        verdict(
            Fail,
            "new_instance",
            "It was not in the first complete inventory of its scope, and nobody accepted it yet.",
        )
    }
}

fn public_address(a: &Asset) -> Verdict {
    use Outcome::*;
    if a.instance.state != InstanceState::Running {
        return verdict(NotApplicable, "not_running", "The instance is not running.");
    }
    let Some(known) = &a.known_public else {
        return verdict(
            NotApplicable,
            "first_seen",
            "First time seen running, so there is nothing to compare with.",
        );
    };
    // Counted, not compared one by one: a restart may give an instance
    // another address without exposing it more.
    if a.instance.public_addresses.len() > known.len() {
        verdict(
            Fail,
            "public_address_added",
            "It has more public addresses than when it was last accepted or passed.",
        )
    } else {
        verdict(Pass, "no_new_address", "It gained no public address.")
    }
}

fn join(v: &BTreeSet<String>) -> String {
    v.iter().cloned().collect::<Vec<_>>().join(", ")
}

fn state_word<T: Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(String::from))
        .unwrap_or_default()
}

fn instance_facts(a: &Asset) -> Vec<Fact> {
    let i = &a.instance;
    let mut out = vec![
        fact("instance_id", &i.instance_id),
        fact("instance_state", state_word(&i.state)),
        fact(
            "os",
            match i.os.field.as_str() {
                "" => "not given".into(),
                f => format!("{} ({f}: {})", state_word(&i.os.family), i.os.value),
            },
        ),
        fact("first_seen", a.first_seen.to_rfc3339()),
    ];
    if let Some(n) = &i.name {
        out.insert(0, fact("name", n));
    }
    if let Some(t) = i.launched_at {
        out.push(fact("launched_at", t.to_rfc3339()));
    }
    out
}

fn agent_facts(v: &[AgentRef]) -> Vec<Fact> {
    v.iter()
        .take(10)
        .map(|a| {
            fact(
                "agent",
                format!(
                    "{} in {}: {}, last heartbeat {}",
                    a.agent_id,
                    a.connector,
                    state_word(&a.state),
                    a.heartbeat.map_or("not given".into(), |t| {
                        t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
                    })
                ),
            )
        })
        .collect()
}

/// Runs the checks a run can answer and records what they say.
pub fn evaluate(s: &mut State, d: &RunData<'_>) -> (Vec<CheckSummary>, Changes) {
    let mut summary: BTreeMap<CheckId, CheckSummary> = BTreeMap::new();
    let mut changes = Changes::default();
    let pairs = s.assets.values_mut().filter_map(|a| {
        let gone = !a.present || a.instance.state == InstanceState::Terminated;
        Some((&a.instance, !gone, a.confirmation.as_mut()?))
    });
    let confirmed = confirmed(pairs, d.complete, d.now);
    // Claims count wherever they come from, also from an inventory that is
    // not declared to cover the instance's scope.
    let agents = Agents::new(d.complete, &confirmed);
    let settings: BTreeMap<&CheckId, String> = (BUILT_IN.iter())
        .filter_map(|c| Some((&c.id, settings(c, d.cfg, d.scopes)?)))
        .collect();

    for snap in d.complete.values() {
        let Records::Instances(instances) = &snap.records else {
            continue;
        };
        let source = |s: &Snapshot| Source {
            scope: s.scope.clone(),
            run_id: d.run_id.into(),
            observed_at: s.observed_at,
        };
        let cloud = source(snap);
        let compared = d.compared(snap, &agents);
        let mut both = vec![cloud.clone()];
        if let Ok(Some(c)) = &compared {
            // Every agent inventory of the run was searched for the agents of
            // this scope, so a newer one may change what follows, also where
            // nothing was found in it.
            let mut say = agents.sharing(snap);
            say.extend(c.proofs.iter().map(|p| p.scope.as_str()));
            both.extend(
                (d.complete.values())
                    .filter(|s| s.scope != snap.scope)
                    .filter(|s| {
                        matches!(s.records, Records::Agents(_)) || say.contains(s.scope.as_str())
                    })
                    .map(source),
            );
        }
        let mut counts = Counts::default();
        let mut affected: BTreeMap<&CheckId, Affected> = BTreeMap::new();
        // Instances a scope check would be about if they are eligible, which
        // cannot be told.
        let mut perhaps: BTreeMap<&CheckId, usize> = BTreeMap::new();
        let mut record = |s: &mut State,
                          check: &CheckDef,
                          definition: Option<&str>,
                          asset: Option<&str>,
                          v: Verdict,
                          facts,
                          sources| {
            let sum = summary.entry(check.id.clone()).or_insert(CheckSummary {
                check: check.id.clone(),
                version: check.version,
                pass: 0,
                fail: 0,
                unknown: 0,
                not_applicable: 0,
            });
            *match v.outcome {
                Outcome::Pass => &mut sum.pass,
                Outcome::Fail => &mut sum.fail,
                Outcome::Unknown => &mut sum.unknown,
                Outcome::NotApplicable => &mut sum.not_applicable,
            } += 1;
            let e = Evidence {
                run_id: d.run_id.into(),
                at: d.now,
                check_version: check.version,
                definition: definition.map(Into::into),
                settings: settings.get(&check.id).cloned(),
                outcome: v.outcome,
                reason: v.reason.into(),
                detail: v.detail,
                facts,
                sources,
            };
            apply(
                s,
                check,
                &snap.scope,
                asset,
                snap.synthetic,
                e,
                &mut changes,
            );
        };
        // An instance twice in one answer is one instance.
        let mut done = BTreeSet::new();
        for i in instances {
            let id = i.asset_id();
            if !done.insert(id.clone()) {
                continue;
            }
            let a = s.assets[&id].clone();
            let mut facts = instance_facts(&a);
            match &compared {
                Ok(None) => {}
                Err((code, text)) => {
                    for c in [&MISSING_AGENT, &AGENT_OFFLINE] {
                        let v = verdict(Outcome::Unknown, code, text);
                        record(s, c, None, Some(&id), v, facts.clone(), both.clone());
                    }
                }
                Ok(Some(cmp)) => {
                    let ((bucket, missing, offline, agents), maybe) =
                        hids_verdicts(&a, cmp, &agents, d.cfg, d.now);
                    counts.add(bucket);
                    if let Some(c) = maybe {
                        *perhaps.entry(&c.id).or_default() += 1;
                    }
                    let word = agents.iter().any(|r| r.matched_by.contains(&By::Confirmed));
                    let matched = missing.outcome == Outcome::Pass;
                    counts.confirmed += usize::from(word && matched);
                    let shown = telling(bucket, &missing, &offline);
                    if let Some(c) = scope_check(bucket, shown.reason) {
                        affected.entry(&c.id).or_default().add(shown.reason, i);
                    }
                    s.assets.get_mut(&id).expect("cloned above").hids = Some(HidsStatus {
                        bucket,
                        reason: shown.reason.into(),
                        detail: shown.detail.clone(),
                        agents: agents.clone(),
                        run_id: d.run_id.into(),
                        observed_at: snap.observed_at,
                    });
                    let mut f = facts.clone();
                    f.extend(agent_facts(&agents));
                    if let Some(c) = a.confirmation.as_ref().filter(|_| word) {
                        f.push(fact("confirmed_by", format!("{}: {}", c.by, c.reason)));
                        f.push(fact("confirmed_until", c.expires_at.to_rfc3339()));
                    }
                    record(
                        s,
                        &MISSING_AGENT,
                        None,
                        Some(&id),
                        missing,
                        f.clone(),
                        both.clone(),
                    );
                    record(s, &AGENT_OFFLINE, None, Some(&id), offline, f, both.clone());
                }
            }
            facts.push(fact(
                "public_addresses",
                match join(&i.public_addresses) {
                    v if v.is_empty() => "none".into(),
                    v => v,
                },
            ));
            let alone = vec![cloud.clone()];
            record(
                s,
                &NEW_INSTANCE,
                None,
                Some(&id),
                new_instance(&a),
                facts.clone(),
                alone.clone(),
            );
            facts.push(fact(
                "known_public_addresses",
                match a.known_public.as_ref().map(join) {
                    None => "not seen running before".into(),
                    Some(v) if v.is_empty() => "none".into(),
                    Some(v) => v,
                },
            ));
            let v = public_address(&a);
            if v.outcome == Outcome::Pass || v.reason == "first_seen" {
                s.assets.get_mut(&id).expect("cloned above").known_public =
                    Some(i.public_addresses.clone());
            }
            record(s, &PUBLIC_ADDRESS, None, Some(&id), v, facts, alone.clone());
            for c in &d.files {
                let (outcome, reason, detail) = c.look_at(i, || (d.owner)(i), d.cfg);
                let mut f = instance_facts(&a);
                f.extend(c.facts(i));
                let v = verdict(outcome, reason, detail);
                record(
                    s,
                    &c.def,
                    Some(&c.definition),
                    Some(&id),
                    v,
                    f,
                    alone.clone(),
                );
            }
        }
        for c in SCOPE_CHECKS {
            let (v, facts) = match &compared {
                Ok(None) => break,
                Err((code, text)) => (verdict(Outcome::Unknown, code, text), Vec::new()),
                Ok(Some(_)) => {
                    let of = if c.id == UNCONFIRMED_AGENTS.id {
                        counts.verified()
                    } else {
                        counts.eligible()
                    };
                    let a = affected.remove(&c.id).unwrap_or_default();
                    let perhaps = perhaps.remove(&c.id).unwrap_or_default();
                    let mut facts = a.facts(of);
                    if perhaps > 0 {
                        facts.push(fact("perhaps_affected", perhaps.to_string()));
                    }
                    (scope_verdict(c, a.count(), of, perhaps), facts)
                }
            };
            record(s, c, None, None, v, facts, both.clone());
        }
        if let Ok(Some(c)) = &compared {
            s.coverage.insert(
                snap.scope.clone(),
                Coverage {
                    scope: snap.scope.clone(),
                    run_id: d.run_id.into(),
                    observed_at: (both.iter().map(|x| x.observed_at))
                        .fold(snap.observed_at, DateTime::min),
                    hids_scopes: c.snapshots.iter().map(|h| h.scope.clone()).collect(),
                    sources: both,
                    settings: coverage_settings(d.cfg, d.scopes),
                    counts,
                },
            );
        }
        gone(s, d, &snap.scope, &cloud, &mut changes);
    }
    (summary.into_values().collect(), changes)
}

fn apply(
    s: &mut State,
    check: &CheckDef,
    scope: &str,
    asset: Option<&str>,
    synthetic: bool,
    e: Evidence,
    changes: &mut Changes,
) {
    let id = finding_id(check, scope, asset);
    let change = match s.findings.get_mut(&id) {
        Some(f) => f.check_again(check, e),
        None if e.outcome == Outcome::Fail => {
            s.findings
                .insert(id.clone(), Finding::open(check, scope, asset, synthetic, e));
            Change::Opened
        }
        None => Change::None,
    };
    // What a check on trial finds is no news.
    if s.mode(&check.id) != Mode::Live {
        return;
    }
    match change {
        Change::None => {}
        Change::Opened | Change::Reopened => {
            if change == Change::Opened {
                changes.opened += 1;
            } else {
                changes.reopened += 1;
            }
            s.pending_alerts.insert(id);
        }
        Change::Resolved => changes.resolved += 1,
        Change::Retired => changes.retired += 1,
    }
}

/// Open findings of instances that are terminated or no longer listed. Only
/// the provider's word that an instance is terminated retires one; an
/// instance that just vanished may have moved or be hidden.
fn gone(s: &mut State, d: &RunData<'_>, scope: &str, cloud: &Source, changes: &mut Changes) {
    for f in s
        .findings
        .values_mut()
        .filter(|f| f.scope == scope && f.state == FindingState::Open)
    {
        let Some(a) = f.asset_id.as_ref().and_then(|id| s.assets.get(id)) else {
            continue;
        };
        let terminated = a.present && a.instance.state == InstanceState::Terminated;
        if a.present && !terminated {
            continue;
        }
        let (reason, detail) = if terminated {
            (
                "terminated",
                "The provider says the instance is terminated.",
            )
        } else {
            (
                "asset_gone",
                "The instance is no longer in the complete inventory. That does not prove it was \
                 fixed or removed.",
            )
        };
        let e = Evidence {
            run_id: d.run_id.into(),
            at: d.now,
            // No check ran on it.
            check_version: f.latest.check_version,
            definition: f.latest.definition.clone(),
            settings: f.latest.settings.clone(),
            outcome: if terminated {
                Outcome::NotApplicable
            } else {
                Outcome::Unknown
            },
            reason: reason.into(),
            detail: detail.into(),
            facts: instance_facts(a),
            sources: vec![cloud.clone()],
        };
        if !terminated {
            f.apply(e);
            continue;
        }
        // The checks already recorded that they do not apply.
        f.close(FindingState::Retired, ClosedHow::Terminated, d.now, Some(e));
        changes.retired += usize::from(mode_in(&s.modes, &f.check) == Mode::Live);
    }
}
