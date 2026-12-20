//! AI agent activity monitoring (ADR 0047).
//!
//! rust-soc treats AI agents as entities of their own: coding agent CLIs
//! and MCP servers on watched hosts, and the keys and cloud identities they
//! use. This crate holds what the pipeline needs to know about them:
//!
//! - [`catalog`]: which program starts are agents.
//! - [`AgentTagger`]: a pipeline [`Transform`] that sets an event's
//!   `agent_id` and adds an `agent` object to its `unmapped` fields
//!   (`role`, `status`, `kind`, `program`, `action`), so rules, the entity
//!   page and the AI read one shape whatever the log source.
//! - [`directory::Directory`]: the agents seen so far, declared or not.
//!
//! Declared agents are rows of the reserved list `agents`
//! ([`soc_lists::agents`]); an agent that starts and matches no row is
//! "undeclared" (shadow AI), and the server's rule "Undeclared AI agent"
//! alerts on it once a day per agent.

pub mod catalog;
pub mod directory;

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use soc_lists::ListStore;
use soc_lists::agents::{AgentKind, valid_id};
use soc_notify::Severity;
use soc_pipeline::Transform;
use soc_schema::Event;

pub use directory::{Directory, SeenAgent, Sighting};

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

impl Default for AgentsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            programs: Vec::new(),
            process_source_types: default_process_types(),
            severity: default_severity(),
            interval_secs: default_interval(),
            channels: Vec::new(),
            undeclared_throttle_hours: default_throttle(),
        }
    }
}

/// What the tagger decided about one event, as stored under
/// `unmapped.agent`. Every value is text, so SQL reads it with
/// `json_get_string` on every store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tag {
    pub agent_id: String,
    pub kind: AgentKind,
    /// `self` (the agent's own process).
    pub role: &'static str,
    /// `declared` or `undeclared`.
    pub declared: bool,
    pub program: Option<String>,
    /// The account it runs as.
    pub user: Option<String>,
    /// `process_spawn`, ...
    pub action: &'static str,
}

impl Tag {
    fn json(&self) -> Value {
        let mut o = json!({
            "role": self.role,
            "status": if self.declared { "declared" } else { "undeclared" },
            "kind": self.kind.label(),
            "action": self.action,
        });
        if let Some(p) = &self.program {
            o["program"] = p.clone().into();
        }
        o
    }

    /// Sets `agent_id` and `unmapped.agent` on `e`.
    pub fn apply(&self, e: &mut Event) {
        e.agent_id = Some(self.agent_id.clone());
        let agent = self.json();
        match &mut e.unmapped {
            Some(Value::Object(m)) => {
                m.insert("agent".into(), agent);
            }
            Some(_) => {} // not an object: leave it as the parser made it
            None => {
                let mut m = Map::new();
                m.insert("agent".into(), agent);
                e.unmapped = Some(Value::Object(m));
            }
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

/// A program start, read from a process log type's raw record.
#[derive(Debug, Default)]
pub struct ProcessStart {
    pub image: Option<String>,
    pub command_line: Option<String>,
    pub pid: Option<String>,
    pub ppid: Option<String>,
    pub user: Option<String>,
}

fn text(v: &Value, k: &str) -> Option<String> {
    match v.get(k)? {
        Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

impl ProcessStart {
    /// The program start an event records, if it is one: a raw record
    /// with `Image` (the process parsers set it on starts only).
    pub fn of(e: &Event) -> Option<ProcessStart> {
        let raw = e.raw_data.as_deref()?;
        if !raw.contains("\"Image\"") {
            return None;
        }
        let v: Value = serde_json::from_str(raw).ok()?;
        let image = text(&v, "Image")?;
        Some(ProcessStart {
            image: Some(image),
            command_line: text(&v, "CommandLine"),
            pid: text(&v, "ProcessId"),
            ppid: text(&v, "ParentProcessId"),
            user: text(&v, "User").or_else(|| e.actor_user_name.clone()),
        })
    }
}

/// Tags agent activity as events pass through the pipeline.
pub struct AgentTagger {
    cfg: AgentsConfig,
    lists: ListStore,
    directory: Arc<Directory>,
}

impl AgentTagger {
    pub fn new(cfg: AgentsConfig, lists: ListStore, directory: Arc<Directory>) -> Self {
        Self {
            cfg,
            lists,
            directory,
        }
    }

    /// What `e` is, as agent activity; `None` for anything else.
    pub fn tag(&self, e: &Event) -> Option<Tag> {
        if !self
            .cfg
            .process_source_types
            .iter()
            .any(|t| t == &e.source_type)
        {
            return None;
        }
        let p = ProcessStart::of(e)?;
        let names = catalog::names(p.image.as_deref(), p.command_line.as_deref());
        let host = e.device_hostname.as_deref();
        let user = p.user.as_deref();
        let inv = self.lists.inventory();
        // A declared agent first: its programs, hosts and users.
        for d in inv.agents() {
            if let Some(n) = names.iter().find(|n| d.runs(n, host, user)) {
                return Some(Tag {
                    agent_id: d.agent.clone(),
                    kind: d.kind.unwrap_or(AgentKind::CodingCli),
                    role: "self",
                    declared: true,
                    program: Some(n.clone()),
                    user: p.user.clone(),
                    action: "process_spawn",
                });
            }
        }
        let r = catalog::recognise(
            p.image.as_deref(),
            p.command_line.as_deref(),
            &names,
            &self.cfg.programs,
        )?;
        Some(Tag {
            agent_id: discovered_id(&r.program, user, host),
            kind: r.kind,
            role: "self",
            declared: false,
            program: Some(r.program),
            user: p.user.clone(),
            action: "process_spawn",
        })
    }

    pub fn directory(&self) -> &Arc<Directory> {
        &self.directory
    }
}

impl Transform for AgentTagger {
    fn apply(&self, e: &mut Event) {
        if !self.cfg.enabled {
            return;
        }
        let Some(tag) = self.tag(e) else {
            return;
        };
        let product = tag.program.as_deref().and_then(|p| {
            catalog::KNOWN
                .iter()
                .find(|k| k.program == p)
                .map(|k| k.product)
        });
        self.directory.saw(
            &tag.agent_id,
            tag.kind,
            tag.declared,
            e.time,
            Sighting {
                program: tag.program.as_deref(),
                product,
                host: e.device_hostname.as_deref(),
                user: tag.user.as_deref(),
                start: tag.action == "process_spawn",
            },
        );
        tag.apply(e);
    }
}

#[cfg(test)]
mod tests;
