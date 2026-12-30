//! Normalized records. Connectors turn what a provider returns into these
//! and drop the rest, so nothing below this layer sees a raw payload.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Version of the normalized records, stored with every snapshot.
pub const SNAPSHOT_SCHEMA: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    Aws,
    Gcp,
}

impl Provider {
    pub fn as_str(self) -> &'static str {
        match self {
            Provider::Aws => "aws",
            Provider::Gcp => "gcp",
        }
    }

    /// Reads what an inventory calls a cloud. Unknown names are `None`, not
    /// a guess.
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "aws" | "ec2" | "amazon" => Some(Provider::Aws),
            "gcp" | "gce" | "google" => Some(Provider::Gcp),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InstanceState {
    Running,
    /// Stopped, suspended, or on its way there.
    Stopped,
    /// Deleted for good: the only state that proves decommissioning.
    Terminated,
    /// Starting up.
    Starting,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OsFamily {
    Linux,
    Windows,
    /// The inventory does not say. Never read as Linux.
    Unknown,
}

/// Which field said what the operating system is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsEvidence {
    pub family: OsFamily,
    /// The provider's field, e.g. `platformDetails`.
    pub field: String,
    pub value: String,
}

impl OsEvidence {
    pub fn unknown() -> Self {
        Self {
            family: OsFamily::Unknown,
            field: String::new(),
            value: String::new(),
        }
    }
}

/// One cloud instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Instance {
    pub provider: Provider,
    /// AWS account id or GCP project id.
    pub account: String,
    /// AWS region or GCP zone.
    pub location: String,
    /// The provider's immutable id (`i-0abc...`, or GCP's numeric id).
    pub instance_id: String,
    #[serde(default)]
    pub name: Option<String>,
    pub state: InstanceState,
    #[serde(default)]
    pub launched_at: Option<DateTime<Utc>>,
    pub os: OsEvidence,
    #[serde(default)]
    pub private_addresses: BTreeSet<String>,
    #[serde(default)]
    pub public_addresses: BTreeSet<String>,
    /// Approved tags only.
    #[serde(default)]
    pub tags: BTreeMap<String, String>,
}

/// `aws/111122223333/us-east-1`.
pub fn cloud_scope(provider: Provider, account: &str, location: &str) -> String {
    format!("{}/{account}/{location}", provider.as_str())
}

impl Instance {
    pub fn scope(&self) -> String {
        cloud_scope(self.provider, &self.account, &self.location)
    }

    /// The stable identity: provider, account, location and instance id.
    pub fn asset_id(&self) -> String {
        format!("{}/{}", self.scope(), self.instance_id)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentState {
    Online,
    Offline,
    Unknown,
}

/// The cloud instance an agent says it runs on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudIdentity {
    #[serde(default)]
    pub provider: Option<Provider>,
    #[serde(default)]
    pub account: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
    pub instance_id: String,
}

/// One HIDS agent. Its identity is kept apart from the instance's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Agent {
    pub agent_id: String,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub addresses: BTreeSet<String>,
    #[serde(default)]
    pub cloud: Option<CloudIdentity>,
    pub state: AgentState,
    #[serde(default)]
    pub heartbeat: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", content = "records", rename_all = "snake_case")]
pub enum Records {
    Instances(Vec<Instance>),
    Agents(Vec<Agent>),
}

impl Records {
    pub fn len(&self) -> usize {
        match self {
            Records::Instances(v) => v.len(),
            Records::Agents(v) => v.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Adds another page; `false` when the page holds the other type.
    pub fn extend(&mut self, other: Records) -> bool {
        match (self, other) {
            (Records::Instances(a), Records::Instances(b)) => a.extend(b),
            (Records::Agents(a), Records::Agents(b)) => a.extend(b),
            _ => return false,
        }
        true
    }
}

/// A complete reading of one scope. An incomplete one is never stored.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    pub schema: u32,
    pub connector: String,
    pub scope: String,
    pub run_id: String,
    /// When reading began: the records are at least this fresh.
    pub observed_at: DateTime<Utc>,
    pub complete: bool,
    /// Made-up data from a fixture connector.
    #[serde(default)]
    pub synthetic: bool,
    #[serde(flatten)]
    pub records: Records,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeKind {
    Cloud,
    Hids,
}

/// One thing a run can read, and exactly what reading it would do.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ScopeInfo {
    pub id: String,
    pub connector: String,
    pub kind: ScopeKind,
    /// AWS account, GCP project, or the HIDS connector's id.
    pub account: String,
    /// Region, zone or agent group.
    pub location: String,
    /// The fixed operations this scope calls.
    pub operations: Vec<String>,
    /// The fields kept from each record; everything else is dropped.
    pub fields: Vec<&'static str>,
    pub synthetic: bool,
    /// For a HIDS scope: the cloud scopes it is declared to cover, by path
    /// prefix (`aws/111122223333`).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub covers: Vec<String>,
}

impl ScopeInfo {
    /// Whether this HIDS inventory is declared to hold the agents of a
    /// cloud scope.
    pub fn covers(&self, scope: &str) -> bool {
        self.kind == ScopeKind::Hids
            && self
                .covers
                .iter()
                .any(|p| scope == p || scope.strip_prefix(p).is_some_and(|r| r.starts_with('/')))
    }
}

pub const INSTANCE_FIELDS: &[&str] = &[
    "account",
    "location",
    "instance id",
    "name",
    "state",
    "launch time",
    "OS evidence",
    "private and public addresses",
    "approved tags",
];

pub const AGENT_FIELDS: &[&str] = &[
    "agent id",
    "cloud identity",
    "hostname",
    "addresses",
    "agent state",
    "last heartbeat",
];
