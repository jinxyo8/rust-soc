//! Runs: what an operator asked to read, and how each scope went.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::connector::ReadError;
use crate::evaluate::{Changes, CheckSummary};
use crate::finding::CheckId;
use crate::model::ScopeInfo;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    Running,
    /// Every selected scope was read in full.
    Complete,
    /// Some scopes were read in full, others not.
    Partial,
    /// No scope was read in full.
    Failed,
    Canceled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeStatus {
    Running,
    Complete,
    /// Not read in full; `error` says why. Nothing of it is kept.
    Incomplete,
}

/// How reading one scope went.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScopeResult {
    pub scope: String,
    pub connector: String,
    pub status: ScopeStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<DateTime<Utc>>,
    /// Requests sent, retries included.
    pub requests: u32,
    pub retries: u32,
    pub pages: u32,
    /// Records read, also of a scope that then failed.
    pub records: usize,
    pub elapsed_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ReadError>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Run {
    pub id: String,
    pub operator: String,
    pub status: RunStatus,
    pub started_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    /// Checks this run evaluates, with their versions.
    pub checks: Vec<CheckRef>,
    /// How often each outcome came up.
    #[serde(default)]
    pub outcomes: Vec<CheckSummary>,
    #[serde(default)]
    pub changes: Changes,
    pub scopes: Vec<ScopeResult>,
    /// Connectors that read with credentials given for this run only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub credentials_for: Vec<String>,
    /// Made-up data.
    #[serde(default)]
    pub synthetic: bool,
    /// SHA-256 of its report. None for a run that kept nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<String>,
    /// Why the run as a whole did not finish.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ReadError>,
}

impl Run {
    pub fn active(&self) -> bool {
        self.status == RunStatus::Running
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckRef {
    pub id: CheckId,
    pub version: u32,
}

/// Something a selection cannot answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Note {
    pub code: &'static str,
    pub scope: String,
    pub text: String,
}

/// What a run would do, shown before it starts. Making one reads nothing.
#[derive(Debug, Clone, Serialize)]
pub struct Preview {
    pub scopes: Vec<ScopeInfo>,
    pub checks: Vec<CheckRef>,
    pub budget: Budget,
    /// What this selection cannot answer.
    pub notes: Vec<Note>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Budget {
    /// The most requests one scope can cost, retries included.
    pub max_requests_per_scope: usize,
    pub max_requests: usize,
    pub concurrent_requests_per_connector: usize,
    pub request_timeout_secs: u64,
    pub run_timeout_secs: u64,
    pub max_records_per_scope: usize,
}
