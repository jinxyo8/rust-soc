//! The normalised `agent_activity` event (ADR 0047).
//!
//! Agent activity is stored in the events table like any other event: the
//! agent's id in the `agent_id` column and the rest in `unmapped.agent`,
//! all text, so SQL reads it with `json_get_string(parse_json(unmapped),
//! 'agent.<field>')` on every store. [`AgentActivity::of`] gives code the
//! same view as one struct, whatever the log source was.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::Event;

/// One thing an agent did.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentActivity {
    pub time: DateTime<Utc>,
    pub agent_id: String,
    /// `self`, `descendant`, `identity` or `caller`.
    pub role: String,
    /// `declared` or `undeclared`.
    pub status: String,
    /// `coding_cli`, `mcp_server`, `api_key` or `cloud_identity`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// `process_spawn`, `cred_read`, `net_connect`, `model_call`,
    /// `tool_call`, `cloud_api` or `other`.
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_allowed: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<String>,
    /// The event it was read from.
    pub uid: String,
    pub source_type: String,
}

impl AgentActivity {
    /// The agent activity `e` records, if the agent tagger marked it.
    pub fn of(e: &Event) -> Option<AgentActivity> {
        let agent_id = e.agent_id.clone()?;
        let a = e.unmapped.as_ref()?.get("agent")?;
        let s = |k: &str| a.get(k).and_then(Value::as_str).map(str::to_string);
        Some(AgentActivity {
            time: e.time,
            agent_id,
            role: s("role")?,
            status: s("status").unwrap_or_default(),
            kind: s("kind"),
            action: s("action")?,
            host: e.device_hostname.clone(),
            user: s("user"),
            program: s("program"),
            process: s("process"),
            target: s("target"),
            domain: s("domain"),
            provider: s("provider"),
            egress: s("egress"),
            tool: s("tool"),
            tool_allowed: s("tool_allowed"),
            outcome: s("outcome"),
            uid: e.uid.clone(),
            source_type: e.source_type.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_the_tagged_form() {
        let mut e = Event::new(Utc::now(), "audit", "linux:auditd");
        assert_eq!(AgentActivity::of(&e), None);
        e.agent_id = Some("reviewer".into());
        e.device_hostname = Some("ci01".into());
        e.unmapped = Some(json!({"agent": {"role": "descendant", "status": "declared",
            "action": "cred_read", "target": "/root/.aws/credentials"}}));
        let a = AgentActivity::of(&e).unwrap();
        assert_eq!(a.role, "descendant");
        assert_eq!(a.action, "cred_read");
        assert_eq!(a.host.as_deref(), Some("ci01"));
        assert_eq!(a.target.as_deref(), Some("/root/.aws/credentials"));
        assert_eq!(a.tool, None);
    }
}
