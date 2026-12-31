//! HIDS agents, read through a read-only tool of an MCP server
//! (`[[mcp.servers]]`): the one way in for any HIDS, so no product's API is
//! built in. The config says which tool, with which fixed arguments, and
//! where in its answer the fields are.

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde_json::Value;
use soc_mcp::{McpError, Server};

use crate::config::{HeartbeatFormat, HidsMcpConfig};
use crate::connector::{Connector, ErrorKind, Page, ReadError};
use crate::http::refused;
use crate::model::*;

pub struct HidsMcp {
    id: String,
    cfg: HidsMcpConfig,
    server: Arc<Server>,
}

/// The value at a JSON pointer (`/cloud/instance_id`), as in `mcp` sources.
fn at<'a>(v: &'a Value, pointer: &str) -> Option<&'a Value> {
    v.pointer(pointer).filter(|v| !v.is_null())
}

/// A text, number or boolean as text; empty is none.
fn text(v: &Value) -> Option<String> {
    let s = match v {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => return None,
    };
    (!s.is_empty()).then_some(s)
}

/// A list of texts, or one text with commas or spaces between.
fn list(r: &Value, pointer: &Option<String>) -> Vec<String> {
    match pointer.as_deref().and_then(|p| at(r, p)) {
        Some(Value::Array(a)) => a.iter().filter_map(text).collect(),
        Some(v) => text(v)
            .iter()
            .flat_map(|s| s.split([',', ' ', ';']))
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect(),
        None => Vec::new(),
    }
}

fn bad(detail: &str) -> ReadError {
    ReadError::new(ErrorKind::BadResponse, detail)
}

impl HidsMcp {
    pub fn new(id: &str, cfg: HidsMcpConfig, server: Arc<Server>) -> Result<Self, String> {
        if !server.config().tools.contains(&cfg.tool) {
            return Err(format!(
                "tool {} is not in `tools` of MCP server {}",
                cfg.tool, cfg.server
            ));
        }
        Ok(Self {
            id: id.into(),
            cfg,
            server,
        })
    }

    fn agent(&self, r: &Value) -> Option<Agent> {
        let f = &self.cfg.fields;
        let get = |path: &Option<String>| path.as_deref().and_then(|p| text(at(r, p)?));
        let word = get(&f.state).map(|s| s.to_lowercase());
        let is = |list: &BTreeSet<String>| {
            word.as_ref()
                .is_some_and(|w| list.iter().any(|x| x.to_lowercase() == *w))
        };
        Some(Agent {
            agent_id: text(at(r, &f.agent_id)?)?,
            hostname: get(&f.hostname),
            addresses: list(r, &f.addresses).into_iter().collect(),
            macs: list(r, &f.macs).iter().filter_map(|m| mac(m)).collect(),
            cloud: get(&f.instance_id).map(|instance_id| CloudIdentity {
                provider: get(&f.provider).and_then(|p| Provider::parse(&p)),
                account: get(&f.account),
                location: get(&f.location),
                instance_id,
            }),
            state: if is(&self.cfg.online) {
                AgentState::Online
            } else if is(&self.cfg.offline) {
                AgentState::Offline
            } else {
                AgentState::Unknown
            },
            // A time that cannot be read counts as not given.
            heartbeat: get(&f.heartbeat).and_then(|t| heartbeat(&t, self.cfg.heartbeat_format)),
        })
    }
}

fn heartbeat(t: &str, format: HeartbeatFormat) -> Option<DateTime<Utc>> {
    match format {
        HeartbeatFormat::Rfc3339 => DateTime::parse_from_rfc3339(t)
            .ok()
            .map(|t| t.with_timezone(&Utc)),
        HeartbeatFormat::UnixS => DateTime::from_timestamp(t.parse().ok()?, 0),
        HeartbeatFormat::UnixMs => DateTime::from_timestamp_millis(t.parse().ok()?),
    }
}

/// The error without the server's words.
fn refusal(e: &McpError, server: &str) -> ReadError {
    match e {
        McpError::Http { status, .. } => refused(*status, None),
        McpError::Timeout(_) => {
            ReadError::new(ErrorKind::Timeout, "the MCP server did not answer in time")
        }
        McpError::Transport(_) => ReadError::new(
            ErrorKind::Unreachable,
            "no connection to the MCP server: check that it runs, the network, VPN and TLS trust",
        ),
        McpError::Rpc { code, .. } => ReadError::new(
            ErrorKind::Provider,
            format!("the MCP server refused the call (code {code})"),
        ),
        McpError::Config(_) | McpError::Refused(_) => ReadError::new(
            ErrorKind::Config,
            format!(
                "the tool cannot be used: it is missing or does not say it is read-only; \
                 `soc-server mcp tools {server}` shows why"
            ),
        ),
    }
}

#[async_trait]
impl Connector for HidsMcp {
    fn scopes(&self) -> Vec<ScopeInfo> {
        vec![ScopeInfo {
            id: format!("hids/{}/{}", self.id, self.cfg.group),
            connector: self.id.clone(),
            kind: ScopeKind::Hids,
            account: self.id.clone(),
            location: self.cfg.group.clone(),
            operations: vec![format!("MCP {}: {}", self.cfg.server, self.cfg.tool)],
            fields: AGENT_FIELDS.to_vec(),
            synthetic: self.cfg.synthetic,
            covers: self.cfg.covers.clone(),
        }]
    }

    async fn page(&self, _: &ScopeInfo, token: Option<&str>) -> Result<Page, ReadError> {
        let mut args = self.cfg.arguments.clone();
        if let Some(t) = token {
            let name = self.cfg.next_token_arg.as_ref().ok_or_else(|| {
                bad("there are more pages, and next_token_arg is not set, so they cannot be read")
            })?;
            args.insert(name.clone(), Value::String(t.into()));
        }
        let r = self
            .server
            .call(&self.cfg.tool, args)
            .await
            .map_err(|e| refusal(&e, &self.cfg.server))?;
        if r.is_error {
            return Err(ReadError::new(
                ErrorKind::Provider,
                "the MCP tool says it failed",
            ));
        }
        let v = r
            .json()
            .ok_or_else(|| bad("the tool's answer is not JSON"))?;
        let Some(Value::Array(records)) = at(&v, &self.cfg.records) else {
            return Err(bad("the tool's answer has no list where `records` points"));
        };
        if let Some(p) = &self.cfg.truncated
            && !matches!(at(&v, p), None | Some(Value::Bool(false)))
        {
            return Err(ReadError::new(
                ErrorKind::Limit,
                "the tool says its answer is cut off",
            ));
        }
        let total = match &self.cfg.total {
            None => None,
            Some(p) => Some(
                at(&v, p)
                    .and_then(Value::as_u64)
                    .ok_or_else(|| bad("the tool's answer has no number where `total` points"))?,
            ),
        };
        Ok(Page {
            records: Records::Agents(
                records
                    .iter()
                    .map(|r| self.agent(r))
                    .collect::<Option<_>>()
                    .ok_or_else(|| bad("an agent has no id where `agent_id` points"))?,
            ),
            next: self
                .cfg
                .next_token
                .as_deref()
                .and_then(|p| text(at(&v, p)?)),
            total,
        })
    }
}
