//! AI agent activity monitoring (ADR 0047).
//!
//! rust-soc treats AI agents as entities of their own: coding agent CLIs
//! and MCP servers on watched hosts, and the keys and cloud identities they
//! use. This crate holds what the pipeline needs to know about them:
//!
//! - [`catalog`]: which program starts are agents.
//! - [`AgentTagger`]: a pipeline [`Transform`] that sets an event's
//!   `agent_id` and adds an `agent` object to its `unmapped` fields, the
//!   stored form of the normalised `agent_activity` event
//!   ([`soc_schema::agent::AgentActivity`]), so rules, the entity page and
//!   the AI read one shape whatever the log source. It follows the
//!   processes an agent starts (the `descendant` role), the credential
//!   files they read, where they connect (with names learned from DNS, TLS
//!   and HTTP logs, and the model API list in [`models`]), the cloud
//!   identities agents act as, and MCP tool calls.
//! - [`directory::Directory`]: the agents seen so far, declared or not.
//! - [`sql`]: how SQL reads the stored fields.
//!
//! Declared agents are rows of the reserved list `agents`
//! ([`soc_lists::agents`]); an agent that starts and matches no row is
//! "undeclared" (shadow AI), and the server's rule "Undeclared AI agent"
//! alerts on it once a day per agent.

pub mod catalog;
pub mod credentials;
pub mod directory;
pub mod keys;
pub mod models;
pub mod sql;
pub mod state;
mod tagger;

use serde::{Deserialize, Serialize};
use soc_lists::agents::valid_id;
use soc_notify::Severity;

pub use directory::{Directory, SeenAgent, Sighting};
pub use tagger::{AgentTagger, ProcessStart, Tag};

/// `[agents]` in the config.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentsConfig {
    /// Tag agent activity and run the agent rules.
    #[serde(default = "yes")]
    pub enabled: bool,
    /// More program names that are coding agents, besides the ones rust-soc
    /// knows (`claude`, `codex`, `gemini`, `aider`, ...).
    #[serde(default)]
    pub programs: Vec<String>,
    /// Program starts that are not agents although their name says so
    /// (a user's own `node ./gemini`): a program name, or a pattern with
    /// `*` matched against the program path or the command line. Rows of
    /// the `agents` list still match.
    #[serde(default)]
    pub ignore_programs: Vec<String>,
    /// Log types whose program starts are read (`Image`, `CommandLine`,
    /// `ProcessId`, `ParentProcessId`, `User` in the raw record).
    #[serde(default = "default_process_types")]
    pub process_source_types: Vec<String>,
    /// The severity of "Undeclared AI agent".
    #[serde(default = "default_severity")]
    pub severity: Severity,
    /// How often the agent rules run.
    #[serde(default = "default_interval")]
    pub interval_secs: u64,
    /// Channels told; empty uses `[detections]`'s.
    #[serde(default)]
    pub channels: Vec<String>,
    /// One "Undeclared AI agent" alert per agent in this many hours.
    #[serde(default = "default_throttle")]
    pub undeclared_throttle_hours: u64,
    /// More path patterns of credential files (`/vault/token`).
    #[serde(default)]
    pub credential_paths: Vec<String>,
    /// Programs whose reads of credential files are their job (`ssh`,
    /// `aws`, ...); replaces the built-in list when set.
    #[serde(default)]
    pub credential_readers: Option<Vec<String>>,
    /// More model API domains, as `domain` or `domain=provider`.
    #[serde(default)]
    pub model_domains: Vec<String>,
    /// Amazon Bedrock: its endpoints count as model APIs, and Bedrock calls
    /// in CloudTrail are model calls (and find the identities that make
    /// them). Off until confirmed for a deployment.
    #[serde(default)]
    pub bedrock: bool,
    /// Google Vertex AI, the same way, from Cloud Audit Logs (data access
    /// logs must be on for aiplatform.googleapis.com).
    #[serde(default)]
    pub vertex_ai: bool,
    /// Follow agent lineage through Qingteng HIDS process records too
    /// (`pid`, `ppid`, `path`, `cmd`, `user` in the raw record). Off until
    /// the records are confirmed to carry the parent process id.
    #[serde(default)]
    pub qingteng_lineage: bool,
    /// Mask model API keys found in stored text (rule 4 still sees them).
    #[serde(default = "yes")]
    pub redact_keys: bool,
    /// "Undeclared AI agent" notifies and opens cases. Off, its hits are
    /// kept in test mode only (discovery without alerts) until the agents
    /// on your hosts are known and declared.
    #[serde(default)]
    pub alert_undeclared: bool,
    /// "Runaway agent": tool and model calls in 5 minutes above this many
    /// times the agent's 7-day median...
    #[serde(default = "default_runaway_factor")]
    pub runaway_factor: u32,
    /// ...and at least this many.
    #[serde(default = "default_runaway_min")]
    pub runaway_min_calls: u32,
    /// The source type of Qingteng records.
    #[serde(default = "default_qingteng_type")]
    pub qingteng_source_type: String,
}

fn yes() -> bool {
    true
}
fn default_process_types() -> Vec<String> {
    ["linux:auditd", "ecs:process", "wazuh:audit"]
        .map(String::from)
        .to_vec()
}
fn default_severity() -> Severity {
    Severity::Medium
}
fn default_interval() -> u64 {
    300
}
fn default_throttle() -> u64 {
    24
}
fn default_runaway_factor() -> u32 {
    10
}

fn default_runaway_min() -> u32 {
    100
}

fn default_qingteng_type() -> String {
    "qingteng".into()
}

impl Default for AgentsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            programs: Vec::new(),
            ignore_programs: Vec::new(),
            process_source_types: default_process_types(),
            severity: default_severity(),
            interval_secs: default_interval(),
            channels: Vec::new(),
            undeclared_throttle_hours: default_throttle(),
            credential_paths: Vec::new(),
            credential_readers: None,
            model_domains: Vec::new(),
            bedrock: false,
            vertex_ai: false,
            qingteng_lineage: false,
            qingteng_source_type: default_qingteng_type(),
            redact_keys: true,
            alert_undeclared: false,
            runaway_factor: default_runaway_factor(),
            runaway_min_calls: default_runaway_min(),
        }
    }
}

/// The id given to an agent that no row of the `agents` list names:
/// `program:user@host` (lower case, other characters as `_`).
pub fn discovered_id(program: &str, user: Option<&str>, host: Option<&str>) -> String {
    let clean = |s: &str| -> String {
        s.trim()
            .to_lowercase()
            .chars()
            .map(|c| {
                if c.is_ascii_lowercase() || c.is_ascii_digit() || "-_.".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .collect()
    };
    let mut id = clean(program);
    if let Some(u) = user.filter(|u| !u.trim().is_empty()) {
        id = format!("{id}:{}", clean(u));
    }
    if let Some(h) = host.filter(|h| !h.trim().is_empty()) {
        id = format!("{id}@{}", clean(h));
    }
    id.truncate(128);
    debug_assert!(valid_id(&id));
    id
}

#[cfg(test)]
mod tests;
