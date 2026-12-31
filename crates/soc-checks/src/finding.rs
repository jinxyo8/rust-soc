//! Findings: what a check concluded about one asset, or about a scope as a
//! whole, over time.
//!
//! A finding's id comes from the check, the scope, the asset if it has one
//! and the part that was checked, so a repeated run updates it. Only a pass from
//! comparable evidence resolves one. When it fails again it reopens as a new
//! occurrence, with the earlier ones kept.

use std::borrow::Cow;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A check's id, like `HIDS-001`. It is text and not a fixed list, so a
/// finding stays readable when this version no longer has its check.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CheckId(Cow<'static, str>);

impl CheckId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for CheckId {
    type Error = String;

    /// Capital letters and digits in parts joined by hyphens.
    fn try_from(s: String) -> Result<Self, String> {
        let part = |p: &str| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
        };
        if s.len() > 40 || !s.contains('-') || !s.split('-').all(part) {
            return Err("a check id looks like HIDS-001".into());
        }
        Ok(Self(Cow::Owned(s)))
    }
}

impl From<CheckId> for String {
    fn from(c: CheckId) -> Self {
        c.0.into_owned()
    }
}

impl std::fmt::Display for CheckId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
}

/// A check: a built-in one, or the head of one from a file.
#[derive(Debug, Clone)]
pub struct CheckDef {
    pub id: CheckId,
    /// Raised when what it concludes from the same records changes.
    pub version: u32,
    pub title: Cow<'static, str>,
    pub severity: Severity,
    /// It compares instances with an agent inventory.
    pub needs_agents: bool,
    /// The part of its subject the check looks at, for the finding's id.
    pub(crate) dimension: &'static str,
}

macro_rules! checks {
    ($($name:ident = $id:literal v $version:literal $severity:ident, $agents:literal, $dimension:literal, $title:literal;)*) => {
        $(pub static $name: CheckDef = CheckDef {
            id: CheckId(Cow::Borrowed($id)),
            version: $version,
            title: Cow::Borrowed($title),
            severity: Severity::$severity,
            needs_agents: $agents,
            dimension: $dimension,
        };)*
        /// Every built-in check, in the order a run lists them.
        pub static BUILT_IN: &[&CheckDef] = &[$(&$name),*];
    };
}

checks! {
    MISSING_AGENT = "HIDS-001" v 1 High, true, "hids_agent",
        "Running Linux instance without a HIDS agent";
    AGENT_OFFLINE = "HIDS-002" v 1 Medium, true, "hids_heartbeat",
        "HIDS agent offline or silent";
    // The next three are about a scope: one finding for all its instances.
    UNMATCHED_AGENTS = "HIDS-003" v 1 Medium, true, "agent_identity",
        "Agents cannot be matched to instances by cloud id";
    CONFLICTING_AGENTS = "HIDS-004" v 1 Medium, true, "agent_claims",
        "Agents with conflicting cloud identities";
    UNCONFIRMED_AGENTS = "HIDS-005" v 1 Low, true, "agent_state",
        "Agents whose state cannot be confirmed";
    NEW_INSTANCE = "CLOUD-001" v 1 Low, false, "existence",
        "Instance appeared after the baseline";
    PUBLIC_ADDRESS = "CLOUD-002" v 1 Medium, false, "public_address",
        "Instance gained a public address";
}

pub fn built_in(id: &CheckId) -> Option<&'static CheckDef> {
    BUILT_IN.iter().copied().find(|c| &c.id == id)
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

/// An inventory a conclusion rests on, also by what was not in it.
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
    /// Fingerprint of a check from a file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition: Option<String>,
    /// Fingerprint of the configuration a built-in check went by, if it goes
    /// by any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings: Option<String>,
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
    /// Closed, but not fixed: its asset is gone for good, or it is no longer
    /// checked the way it was.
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
    /// It passed, but by a later version of the check than found it.
    CheckChanged,
    /// This server does not have the check any more.
    CheckRemoved,
    /// An analyst switched the check off.
    CheckOff,
    /// The scope, or the agent inventory that covered it, is no longer set
    /// up.
    ScopeRemoved,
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
    pub check: CheckId,
    pub scope: String,
    /// None when it is about the scope as a whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asset_id: Option<String>,
    /// How its check is called, when that is not built in: a file can go
    /// away before its findings do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub named: Option<Named>,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Named {
    pub title: String,
    pub severity: Severity,
}

impl Named {
    fn of(c: &CheckDef) -> Option<Self> {
        built_in(&c.id).is_none().then(|| Self {
            title: c.title.to_string(),
            severity: c.severity,
        })
    }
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

/// Never change what goes in: findings are recognized by it across versions.
pub fn finding_id(check: &CheckDef, scope: &str, asset_id: Option<&str>) -> String {
    let mut h = Sha256::new();
    // No asset id is empty.
    let asset_id = asset_id.unwrap_or_default();
    for part in [check.id.as_str(), scope, asset_id, check.dimension] {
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
    pub fn open(
        check: &CheckDef,
        scope: &str,
        asset_id: Option<&str>,
        synthetic: bool,
        e: Evidence,
    ) -> Self {
        let id = finding_id(check, scope, asset_id);
        Self {
            occurrences: vec![occurrence(&id, 1, e.clone())],
            id,
            check: check.id.clone(),
            scope: scope.into(),
            asset_id: asset_id.map(Into::into),
            named: Named::of(check),
            state: FindingState::Open,
            updated_at: e.at,
            synthetic,
            latest: e,
            previous: None,
        }
    }

    pub fn title(&self) -> &str {
        match (built_in(&self.check), &self.named) {
            (Some(c), _) => &c.title,
            (None, Some(n)) => &n.title,
            (None, None) => "A check this version does not have",
        }
    }

    pub fn severity(&self) -> Severity {
        let named = self.named.as_ref().map(|n| n.severity);
        let severity = built_in(&self.check).map(|c| c.severity).or(named);
        severity.unwrap_or(Severity::Low)
    }

    /// What it is about: the asset, or else the scope.
    pub fn subject(&self) -> &str {
        self.asset_id.as_deref().unwrap_or(&self.scope)
    }

    pub fn current(&self) -> &Occurrence {
        self.occurrences.last().expect("never empty")
    }

    fn current_mut(&mut self) -> &mut Occurrence {
        self.occurrences.last_mut().expect("never empty")
    }

    /// Takes in a new evaluation by `check`.
    pub fn check_again(&mut self, check: &CheckDef, e: Evidence) -> Change {
        self.named = Named::of(check);
        self.apply(e)
    }

    /// Takes in what is known of it now.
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
            // Another version of the check may only ask less.
            (Outcome::Pass, FindingState::Open)
                if (e.check_version, &e.definition)
                    != (
                        self.current().last.check_version,
                        &self.current().last.definition,
                    ) =>
            {
                self.close(
                    FindingState::Retired,
                    ClosedHow::CheckChanged,
                    e.at,
                    Some(e),
                );
                Change::Retired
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
