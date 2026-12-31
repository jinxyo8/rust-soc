//! How far the results can be trusted right now. Worked out when asked,
//! from local state: a source that failed or evidence that got old (check
//! SOC-001) is a warning here, never a finding and never a reason to call a
//! provider.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::config::ChecksConfig;
use crate::evaluate::{Counts, Coverage, coverage_settings};
use crate::file::Mode;
use crate::finding::{CheckId, FindingState, Outcome, Source};
use crate::model::{ScopeInfo, ScopeKind};
use crate::run::RunStatus;
use crate::store::{Attempt, SnapshotRef, State};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OverviewState {
    /// No scope was ever tried.
    NeverRun,
    /// Every scope was read in full on its last try, recently.
    Complete,
    /// The last try of some scope failed, or it was never read.
    Partial,
    /// Everything was read in full, but some of it is old by now.
    Stale,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeState {
    NeverRead,
    Complete,
    Incomplete,
    Stale,
}

#[derive(Debug, Clone, Serialize)]
pub struct ScopeView {
    pub scope: String,
    pub kind: ScopeKind,
    pub connector: String,
    pub enabled: bool,
    pub synthetic: bool,
    pub state: ScopeState,
    pub last_complete: Option<SnapshotRef>,
    pub last_attempt: Option<Attempt>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CoverageView {
    #[serde(flatten)]
    pub coverage: Coverage,
    pub eligible: usize,
    pub verified: usize,
    /// Not backed by the latest try of every inventory it rests on.
    pub stale: bool,
}

/// All enabled cloud scopes together.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Totals {
    pub counts: Counts,
    pub eligible: usize,
    pub verified: usize,
    /// Verified agents among eligible instances. None while any scope is
    /// missing or stale, any eligible instance could not be settled, or it is
    /// not known of some instance whether it is eligible: 0 % would read as
    /// "nothing is protected" when the truth is "not known".
    pub percent: Option<f64>,
    /// Why there is no share, as `code scope`.
    pub withheld: Vec<Warning>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Warning {
    pub code: &'static str,
    pub scope: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct RunBrief {
    pub id: String,
    pub status: RunStatus,
    pub operator: String,
    pub started_at: DateTime<Utc>,
    pub finished_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Overview {
    pub state: OverviewState,
    pub at: DateTime<Utc>,
    /// Some of it is made-up data.
    pub synthetic: bool,
    pub max_evidence_age_secs: u64,
    pub last_run: Option<RunBrief>,
    pub scopes: Vec<ScopeView>,
    pub coverage: Vec<CoverageView>,
    pub totals: Totals,
    /// Open findings by check, without those of checks in test mode.
    pub open: BTreeMap<CheckId, usize>,
    /// Open findings the latest run could not confirm.
    pub open_unconfirmed: usize,
    /// Open findings of checks in test mode.
    pub open_test: BTreeMap<CheckId, usize>,
    /// SOC-001.
    pub warnings: Vec<Warning>,
}

pub(crate) fn scope_state(
    s: &State,
    id: &str,
    cfg: &ChecksConfig,
    now: DateTime<Utc>,
) -> ScopeState {
    let last = s.snapshots.get(id).and_then(|v| v.last());
    match (s.attempts.get(id), last) {
        (Some(a), _) if a.error.is_some() => ScopeState::Incomplete,
        (_, None) => ScopeState::NeverRead,
        (_, Some(l)) if now - l.observed_at > cfg.max_age() => ScopeState::Stale,
        _ => ScopeState::Complete,
    }
}

/// Whether `sources` are the newest readings of scopes that are switched on,
/// and recent. A newer one that was not part of the comparison may already
/// say something else.
pub(crate) fn newest(
    s: &State,
    sources: &[Source],
    scopes: &BTreeMap<String, ScopeInfo>,
    cfg: &ChecksConfig,
    now: DateTime<Utc>,
) -> bool {
    let current = |x: &Source| {
        let on = (scopes.get(&x.scope)).is_some_and(|c| !s.disabled.contains(&c.connector));
        let last = s.snapshots.get(&x.scope).and_then(|v| v.last());
        on && last.is_some_and(|l| l.run_id == x.run_id)
            && now - x.observed_at <= cfg.max_age()
            && scope_state(s, &x.scope, cfg, now) == ScopeState::Complete
    };
    !sources.is_empty() && sources.iter().all(current)
}

/// Why the instances of a compared scope that were not settled allow no share.
fn not_settled(scope: &str, c: &Counts) -> Vec<Warning> {
    let mut out = Vec::new();
    if c.undetermined > 0 {
        out.push(Warning {
            code: "eligibility_unknown",
            scope: scope.into(),
            text: format!(
                "For {} of {} instances the inventory does not say whether they are running \
                 production Linux, so how many must have an agent is not known.",
                c.undetermined, c.total
            ),
        });
    }
    if c.unresolved + c.likely > 0 {
        out.push(Warning {
            code: "identity_unresolved",
            scope: scope.into(),
            text: format!(
                "{} of {} eligible instances may have an agent, but no agent's cloud identity \
                 proves it.",
                c.unresolved + c.likely,
                c.eligible()
            ),
        });
    }
    if c.unknown > 0 {
        out.push(Warning {
            code: "absence_unproven",
            scope: scope.into(),
            text: format!(
                "{} of {} eligible instances have no known agent, and the agent inventory does \
                 not prove that they have none.",
                c.unknown,
                c.eligible()
            ),
        });
    }
    out
}

pub(crate) fn overview(
    s: &State,
    scopes: &BTreeMap<String, ScopeInfo>,
    cfg: &ChecksConfig,
    now: DateTime<Utc>,
) -> Overview {
    let views: Vec<ScopeView> = scopes
        .values()
        .map(|i| ScopeView {
            scope: i.id.clone(),
            kind: i.kind,
            connector: i.connector.clone(),
            enabled: !s.disabled.contains(&i.connector),
            synthetic: i.synthetic,
            state: scope_state(s, &i.id, cfg, now),
            last_complete: s.snapshots.get(&i.id).and_then(|v| v.last()).cloned(),
            last_attempt: s.attempts.get(&i.id).cloned(),
        })
        .collect();
    let on: Vec<&ScopeView> = views.iter().filter(|v| v.enabled).collect();
    let any = |st| on.iter().any(|v| v.state == st);
    let state = if on.iter().all(|v| v.last_attempt.is_none()) {
        OverviewState::NeverRun
    } else if any(ScopeState::Incomplete) || any(ScopeState::NeverRead) {
        OverviewState::Partial
    } else if any(ScopeState::Stale) {
        OverviewState::Stale
    } else {
        OverviewState::Complete
    };

    let warn = |code, scope: &str, text: String| Warning {
        code,
        scope: scope.into(),
        text,
    };
    let mut warnings = Vec::new();
    for v in &on {
        match v.state {
            ScopeState::Complete => {}
            ScopeState::NeverRead => warnings.push(warn(
                "never_read",
                &v.scope,
                "This source was never read.".into(),
            )),
            ScopeState::Stale => warnings.push(warn(
                "evidence_expired",
                &v.scope,
                "The last complete reading is older than the freshness limit.".into(),
            )),
            ScopeState::Incomplete => warnings.push(warn(
                "source_failed",
                &v.scope,
                match v.last_attempt.as_ref().and_then(|a| a.error.as_ref()) {
                    Some(e) => format!("The last try did not finish: {e}."),
                    None => "The last try did not finish.".into(),
                },
            )),
        }
    }

    // Made-up scopes do not count beside real ones.
    let real = on.iter().any(|v| !v.synthetic);
    let mut totals = Totals::default();
    let mut coverage = Vec::new();
    let settings = coverage_settings(cfg, scopes);
    for v in on.iter().filter(|v| v.kind == ScopeKind::Cloud) {
        let covering: Vec<&ScopeView> = views
            .iter()
            .filter(|h| scopes[&h.scope].covers(&v.scope))
            .collect();
        let counts = !(real && v.synthetic);
        let mut why = Vec::new();
        if v.state != ScopeState::Complete {
            why.push(warn(
                "cloud_not_current",
                &v.scope,
                "The cloud inventory is missing, incomplete or old.".into(),
            ));
        }
        if covering.is_empty() {
            why.push(warn(
                "no_hids",
                &v.scope,
                "No agent inventory is declared to cover it.".into(),
            ));
        }
        for h in &covering {
            if !h.enabled || h.state != ScopeState::Complete {
                why.push(warn(
                    "hids_not_current",
                    &h.scope,
                    "The agent inventory is switched off, missing, incomplete or old.".into(),
                ));
            }
        }
        let c = s.coverage.get(&v.scope);
        // What covers the scope is among the settings.
        let compared =
            c.is_some_and(|c| c.settings == settings && newest(s, &c.sources, scopes, cfg, now));
        if why.is_empty() && !compared {
            why.push(warn(
                "not_compared",
                &v.scope,
                "The latest readings of the cloud and agent inventories were not compared with \
                 each other, by the settings as they are now: read them together in one run."
                    .into(),
            ));
        }
        if let Some(c) = c {
            coverage.push(CoverageView {
                eligible: c.counts.eligible(),
                verified: c.counts.verified(),
                stale: !why.is_empty() || now - c.observed_at > cfg.max_age(),
                coverage: c.clone(),
            });
            // Old counts already have a reason above.
            if why.is_empty() {
                why.extend(not_settled(&v.scope, &c.counts));
            }
            if counts {
                totals.counts.plus(&c.counts);
            }
        }
        if counts {
            for w in why {
                if !totals.withheld.contains(&w) {
                    totals.withheld.push(w);
                }
            }
        }
    }
    totals.eligible = totals.counts.eligible();
    totals.verified = totals.counts.verified();
    if totals.withheld.is_empty() && totals.eligible > 0 {
        totals.percent =
            Some((totals.verified as f64 * 1000.0 / totals.eligible as f64).round() / 10.0);
    }

    let mut open: BTreeMap<CheckId, usize> = BTreeMap::new();
    let mut open_test: BTreeMap<CheckId, usize> = BTreeMap::new();
    let mut open_unconfirmed = 0;
    for f in s
        .findings
        .values()
        .filter(|f| f.state == FindingState::Open)
    {
        if s.mode(&f.check) != Mode::Live {
            *open_test.entry(f.check.clone()).or_default() += 1;
            continue;
        }
        *open.entry(f.check.clone()).or_default() += 1;
        open_unconfirmed += usize::from(f.latest.outcome != Outcome::Fail);
    }
    Overview {
        state,
        at: now,
        synthetic: on.iter().any(|v| v.synthetic),
        max_evidence_age_secs: cfg.max_evidence_age_secs,
        last_run: s.runs.last().map(|r| RunBrief {
            id: r.id.clone(),
            status: r.status,
            operator: r.operator.clone(),
            started_at: r.started_at,
            finished_at: r.finished_at,
        }),
        scopes: views,
        coverage,
        totals,
        open,
        open_unconfirmed,
        open_test,
        warnings,
    }
}
