//! Findings: what a check concluded about one asset, over time.
//!
//! A finding's id comes from the check, the scope, the asset and the part
//! of it that was checked, so a repeated run updates it. Only a pass from
//! comparable evidence resolves one. When it fails again it reopens as a new
//! occurrence, with the earlier ones kept.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Check {
    #[serde(rename = "HIDS-001")]
    MissingAgent,
    #[serde(rename = "HIDS-002")]
    AgentOffline,
    #[serde(rename = "CLOUD-001")]
    NewInstance,
    #[serde(rename = "CLOUD-002")]
    PublicAddress,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
}

impl Check {
    pub fn id(self) -> &'static str {
        match self {
            Check::MissingAgent => "HIDS-001",
            Check::AgentOffline => "HIDS-002",
            Check::NewInstance => "CLOUD-001",
            Check::PublicAddress => "CLOUD-002",
        }
    }

    /// Raised when what the check concludes from the same records changes.
    pub fn version(self) -> u32 {
        1
    }

    pub fn title(self) -> &'static str {
        match self {
            Check::MissingAgent => "Running Linux instance without a HIDS agent",
            Check::AgentOffline => "HIDS agent offline or silent",
            Check::NewInstance => "Instance appeared after the baseline",
            Check::PublicAddress => "Instance gained a public address",
        }
    }

    pub fn severity(self) -> Severity {
        match self {
            Check::MissingAgent => Severity::High,
            Check::AgentOffline | Check::PublicAddress => Severity::Medium,
            Check::NewInstance => Severity::Low,
        }
    }

    /// The part of the asset the check looks at, for the finding's id.
    fn dimension(self) -> &'static str {
        match self {
            Check::MissingAgent => "hids_agent",
            Check::AgentOffline => "hids_heartbeat",
            Check::NewInstance => "existence",
            Check::PublicAddress => "public_address",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Pass,
    Fail,
    /// The evidence does not say. Never read as a pass or a failure.
    Unknown,
    NotApplicable,
}

/// One value a conclusion rests on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Fact {
    pub name: String,
    pub value: String,
}

pub fn fact(name: &str, value: impl Into<String>) -> Fact {
    Fact {
        name: name.into(),
        value: value.into(),
    }
}

/// An inventory a conclusion rests on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Source {
    pub scope: String,
    pub run_id: String,
    pub observed_at: DateTime<Utc>,
}

/// One evaluation. Holds the facts themselves, so it outlives the snapshots
/// it came from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Evidence {
    pub run_id: String,
    pub at: DateTime<Utc>,
    pub check_version: u32,
    pub outcome: Outcome,
    /// Why, as a fixed code.
    pub reason: String,
    /// Why, as a sentence: also what is missing when unknown.
    pub detail: String,
    pub facts: Vec<Fact>,
    pub sources: Vec<Source>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingState {
    Open,
    /// A later comparable run passed, or an analyst accepted the change.
    Resolved,
    /// The asset is gone for good. Not the same as fixed.
    Retired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClosedHow {
    Passed,
    Accepted,
    /// The provider says the instance is terminated.
    Terminated,
    /// An analyst confirmed that a vanished instance was removed.
    ConfirmedGone,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Closed {
    pub at: DateTime<Utc>,
    pub how: ClosedHow,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// What showed it; none when a person decided.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<Evidence>,
}

/// One time the finding was open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Occurrence {
    pub number: u32,
    pub alert_id: String,
    pub opened_at: DateTime<Utc>,
    pub last_seen_at: DateTime<Utc>,
    /// Runs that found it.
    pub seen: u32,
    pub first: Evidence,
    pub last: Evidence,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closed: Option<Closed>,
}

/// The occurrences kept; older ones are counted in their numbers.
const MAX_OCCURRENCES: usize = 50;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub check: Check,
    pub scope: String,
    pub asset_id: String,
    pub state: FindingState,
    pub updated_at: DateTime<Utc>,
    #[serde(default)]
    pub synthetic: bool,
    /// The latest evaluation, whatever it said.
    pub latest: Evidence,
    /// The one before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous: Option<Evidence>,
    /// Oldest first, never empty.
    pub occurrences: Vec<Occurrence>,
}

/// What an evaluation did to a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Change {
    None,
    Opened,
    Reopened,
    Resolved,
    Retired,
}

pub fn finding_id(check: Check, scope: &str, asset_id: &str) -> String {
    let mut h = Sha256::new();
    for part in [check.id(), scope, asset_id, check.dimension()] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    hex::encode(&h.finalize()[..16])
}

/// Namespace of the alert ids.
const ALERT_NS: uuid::Uuid = uuid::Uuid::from_u128(0x8c4e_12b7_5a90_4d1f_9e36_0b7d_c2f1_64a8);

/// The same occurrence always gets the same alert id, so an alert raised
/// again after a crash is recognized.
fn alert_id(finding: &str, occurrence: u32) -> String {
    uuid::Uuid::new_v5(&ALERT_NS, format!("{finding}/{occurrence}").as_bytes()).to_string()
}

fn occurrence(finding: &str, number: u32, e: Evidence) -> Occurrence {
    Occurrence {
        number,
        alert_id: alert_id(finding, number),
        opened_at: e.at,
        last_seen_at: e.at,
        seen: 1,
        first: e.clone(),
        last: e,
        closed: None,
    }
}

impl Finding {
    pub fn open(check: Check, scope: &str, asset_id: &str, synthetic: bool, e: Evidence) -> Self {
        let id = finding_id(check, scope, asset_id);
        Self {
            occurrences: vec![occurrence(&id, 1, e.clone())],
            id,
            check,
            scope: scope.into(),
            asset_id: asset_id.into(),
            state: FindingState::Open,
            updated_at: e.at,
            synthetic,
            latest: e,
            previous: None,
        }
    }

    pub fn current(&self) -> &Occurrence {
        self.occurrences.last().expect("never empty")
    }

    fn current_mut(&mut self) -> &mut Occurrence {
        self.occurrences.last_mut().expect("never empty")
    }

    /// Takes in a new evaluation.
    pub fn apply(&mut self, e: Evidence) -> Change {
        self.updated_at = e.at;
        self.previous = Some(std::mem::replace(&mut self.latest, e.clone()));
        match (e.outcome, self.state) {
            (Outcome::Fail, FindingState::Open) => {
                let o = self.current_mut();
                o.last_seen_at = e.at;
                o.seen += 1;
                o.last = e;
                Change::None
            }
            (Outcome::Fail, _) => {
                let next = occurrence(&self.id, self.current().number + 1, e);
                self.occurrences.push(next);
                let excess = self.occurrences.len().saturating_sub(MAX_OCCURRENCES);
                self.occurrences.drain(..excess);
                self.state = FindingState::Open;
                Change::Reopened
            }
            (Outcome::Pass, FindingState::Open) => {
                self.close(FindingState::Resolved, ClosedHow::Passed, e.at, Some(e));
                Change::Resolved
            }
            // Unknown and not applicable say nothing about whether it was
            // fixed.
            _ => Change::None,
        }
    }

    pub fn close(
        &mut self,
        state: FindingState,
        how: ClosedHow,
        at: DateTime<Utc>,
        evidence: Option<Evidence>,
    ) {
        self.state = state;
        self.updated_at = at;
        self.current_mut().closed = Some(Closed {
            at,
            how,
            by: None,
            reason: None,
            evidence,
        });
    }

    /// Closes it on a person's word.
    pub fn close_by(
        &mut self,
        state: FindingState,
        how: ClosedHow,
        at: DateTime<Utc>,
        by: &str,
        reason: &str,
    ) {
        self.close(state, how, at, None);
        let c = self.current_mut().closed.as_mut().expect("just closed");
        c.by = Some(by.into());
        c.reason = Some(reason.into());
    }
}
