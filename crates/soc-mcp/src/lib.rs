//! A small client for the Model Context Protocol (MCP), used to read cloud
//! data through the MCP servers that cloud providers publish (Google Cloud
//! Logging, AWS CloudTrail and others).
//!
//! It does three things only: find a server's tools (`tools/list`), call a
//! tool (`tools/call`), and nothing else. It offers the server no
//! capabilities: no sampling (a server may not use rust-soc's AI), no
//! elicitation, no roots. A server that asks for any of these gets an error.
//!
//! Read-only, in layers:
//!
//! 1. The cloud account the server signs in with should be read-only. That
//!    is the real limit, and it is the operator's to set (see ADR 0025).
//! 2. Only tools listed in `tools` can be called, by exact name.
//! 3. A tool whose annotations say it changes things (`readOnlyHint: false`
//!    or `destructiveHint: true`) is refused even when listed, and one
//!    without `readOnlyHint: true` is refused unless the server is marked
//!    `trust_unannotated`.
//! 4. AI investigators get only `agent_tools`, with arguments checked
//!    against `allow_args` and overridden by `fixed_args`, and a budget of
//!    `agent_calls_per_hour`.
//!
//! Protocol versions: `2026-07-28` (stateless: every request carries its
//! version in `_meta`, no `initialize`) and the older `2025-11-25`,
//! `2025-06-18` and `2025-03-26` (an `initialize` handshake, and on HTTP a
//! session id). Over stdio the client offers the old handshake first, as
//! servers of the new version answer it with an error; over HTTP it sends
//! a new-style request first and falls back, as the specification says.

mod http;
mod proto;
mod stdio;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Deserialize;
use serde_json::{Map, Value, json};
use soc_secrets::Secrets;
use tokio::sync::Mutex;

pub use proto::{LEGACY_VERSIONS, PROTOCOL_VERSION};

/// MCP errors.
#[derive(Debug, thiserror::Error)]
pub enum McpError {
    #[error("config: {0}")]
    Config(String),
    #[error("{0}")]
    Transport(String),
    /// A JSON-RPC error from the server.
    #[error("server error {code}: {message}")]
    Rpc {
        code: i64,
        message: String,
        data: Option<Value>,
    },
    /// An HTTP status other than success, with the start of the body.
    #[error("HTTP {status}: {body}")]
    Http { status: u16, body: String },
    #[error("timed out after {0} s")]
    Timeout(u64),
    #[error("{0}")]
    Refused(String),
}

pub type Result<T> = std::result::Result<T, McpError>;

/// `[mcp]` in the config file.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpConfig {
    #[serde(default)]
    pub servers: Vec<ServerConfig>,
}

/// One `[[mcp.servers]]` entry.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// How sources and investigators name the server.
    pub name: String,
    /// A local server: the program to start (no shell).
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    /// Environment of the program. It gets only `PATH`, `HOME` and these,
    /// never the server's own environment (which holds rust-soc's keys).
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// More environment variables, each taken from the named secret.
    #[serde(default)]
    pub env_secrets: BTreeMap<String, String>,
    /// A remote server: its Streamable HTTP endpoint (https, or http to
    /// this machine).
    #[serde(default)]
    pub url: Option<String>,
    /// Secret holding a bearer token for `url`.
    #[serde(default)]
    pub token_secret: Option<String>,
    /// A program that prints a bearer token for `url` (for example
    /// `["gcloud", "auth", "print-access-token"]`), run again every
    /// `token_refresh_minutes` and after a 401.
    #[serde(default)]
    pub token_command: Vec<String>,
    #[serde(default = "default_refresh")]
    pub token_refresh_minutes: u64,
    /// The tools that may be called at all, by exact name.
    pub tools: Vec<String>,
    /// The tools AI investigators may call; each must be in `tools`.
    #[serde(default)]
    pub agent_tools: Vec<String>,
    /// Arguments set on every investigator call of a tool, whatever the
    /// model asked (for example the one project it may read).
    #[serde(default)]
    pub fixed_args: BTreeMap<String, Map<String, Value>>,
    /// Patterns that string arguments of an investigator call must match in
    /// full, by tool and argument name.
    #[serde(default)]
    pub allow_args: BTreeMap<String, BTreeMap<String, String>>,
    /// Allow listed tools that do not say they are read-only. Only for a
    /// server whose account is read-only.
    #[serde(default)]
    pub trust_unannotated: bool,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// Largest message read from the server.
    #[serde(default = "default_max_kb")]
    pub max_response_kb: usize,
    /// Investigator calls of this server per hour, all tools together.
    #[serde(default = "default_calls")]
    pub agent_calls_per_hour: usize,
}

fn default_refresh() -> u64 {
    30
}
fn default_timeout() -> u64 {
    60
}
fn default_max_kb() -> usize {
    4096
}
fn default_calls() -> usize {
    60
}

/// Largest arguments object an investigator may send, serialized.
pub const MAX_AGENT_ARGS: usize = 8 * 1024;

fn valid_name(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/'))
}

fn valid_env(s: &str) -> bool {
    !s.is_empty()
        && !s.as_bytes()[0].is_ascii_digit()
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

impl ServerConfig {
    /// Checks the entry; the server does not start with a bad one.
    pub fn check(&self) -> std::result::Result<(), String> {
        let n = &self.name;
        if !valid_name(n, 32) || n.contains(['.', '/']) {
            return Err(format!(
                "server {n:?}: the name must be 1-32 letters, digits, - or _"
            ));
        }
        let bad = |m: String| Err(format!("server {n}: {m}"));
        match (&self.command, &self.url) {
            (Some(c), None) => {
                if c.trim().is_empty() {
                    return bad("command is empty".into());
                }
                if self.token_secret.is_some() || !self.token_command.is_empty() {
                    return bad("token_secret and token_command are for a `url` server".into());
                }
            }
            (None, Some(u)) => {
                check_url(u).or_else(bad)?;
                if !self.args.is_empty() || !self.env.is_empty() || !self.env_secrets.is_empty() {
                    return bad("args, env and env_secrets are for a `command` server".into());
                }
                if self.token_secret.is_some() && !self.token_command.is_empty() {
                    return bad("set token_secret or token_command, not both".into());
                }
                if !(1..=720).contains(&self.token_refresh_minutes) {
                    return bad("token_refresh_minutes must be 1 to 720".into());
                }
            }
            _ => return bad("set exactly one of `command` or `url`".into()),
        }
        for k in self.env.keys().chain(self.env_secrets.keys()) {
            if !valid_env(k) {
                return bad(format!("{k:?} is not an environment variable name"));
            }
        }
        if let Some(k) = self.env.keys().find(|k| self.env_secrets.contains_key(*k)) {
            return bad(format!("{k} is in both env and env_secrets"));
        }
        if self.tools.is_empty() {
            return bad("`tools` is empty: list the tools it may call".into());
        }
        let mut seen = std::collections::HashSet::new();
        for t in &self.tools {
            if !valid_name(t, 64) {
                return bad(format!(
                    "tool {t:?}: names are letters, digits, _ - . / (no wildcards)"
                ));
            }
            if !seen.insert(t) {
                return bad(format!("tool {t} is listed twice"));
            }
        }
        for t in &self.agent_tools {
            if !self.tools.contains(t) {
                return bad(format!("agent tool {t} is not in `tools`"));
            }
        }
        for t in self.fixed_args.keys().chain(self.allow_args.keys()) {
            if !self.agent_tools.contains(t) {
                return bad(format!(
                    "fixed_args and allow_args are for agent tools; {t} is not one"
                ));
            }
        }
        for (t, args) in &self.allow_args {
            for (a, re) in args {
                regex::Regex::new(&format!("^(?:{re})$"))
                    .map_err(|e| format!("server {n}: allow_args.{t}.{a}: {e}"))?;
            }
        }
        if !(1..=600).contains(&self.timeout_secs) {
            return bad("timeout_secs must be 1 to 600".into());
        }
        if !(1..=65_536).contains(&self.max_response_kb) {
            return bad("max_response_kb must be 1 to 65536".into());
        }
        if self.agent_calls_per_hour == 0 && !self.agent_tools.is_empty() {
            return bad("agent_calls_per_hour is 0 but agent_tools are listed".into());
        }
        Ok(())
    }
}

/// `https://...`, or `http://` to this machine only (a token sent in clear
/// text over a network can be read by anyone on the way).
fn check_url(u: &str) -> std::result::Result<(), String> {
    let parsed = reqwest::Url::parse(u).map_err(|e| format!("url: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("url: put credentials in token_secret, not in the URL".into());
    }
    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            let local = match parsed.host() {
                Some(url::Host::Domain(d)) => d == "localhost",
                Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
                Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
                None => false,
            };
            if local {
                Ok(())
            } else {
                Err("url: use https (http only to this machine)".into())
            }
        }
        s => Err(format!("url: unsupported scheme {s}")),
    }
}

/// A tool as the server describes it.
#[derive(Debug, Clone, PartialEq)]
pub struct ToolInfo {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    /// `annotations.readOnlyHint`, when given.
    pub read_only: Option<bool>,
    /// `annotations.destructiveHint`, when given.
    pub destructive: Option<bool>,
}

impl ToolInfo {
    fn from_value(v: &Value) -> Option<Self> {
        let name = v.get("name")?.as_str()?.to_string();
        let ann = v.get("annotations");
        let hint = |k: &str| ann.and_then(|a| a.get(k)).and_then(Value::as_bool);
        Some(Self {
            name,
            description: v
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            input_schema: v.get("inputSchema").cloned().unwrap_or(Value::Null),
            read_only: hint("readOnlyHint"),
            destructive: hint("destructiveHint"),
        })
    }

    /// Why this tool may not be called, if it says it changes things.
    pub fn refusal(&self, trust_unannotated: bool) -> Option<String> {
        if self.read_only == Some(false) || self.destructive == Some(true) {
            return Some(format!(
                "tool {} says it changes things (readOnlyHint false or destructiveHint true); \
                 rust-soc calls read-only tools only",
                self.name
            ));
        }
        if self.read_only != Some(true) && !trust_unannotated {
            return Some(format!(
                "tool {} does not say it is read-only (no readOnlyHint: true); \
                 if the server's account is read-only, set trust_unannotated = true",
                self.name
            ));
        }
        None
    }

    /// Argument names the input schema declares, if it declares any.
    pub fn arg_names(&self) -> Option<Vec<String>> {
        let props = self.input_schema.get("properties")?.as_object()?;
        Some(props.keys().cloned().collect())
    }
}

/// What a tool call returned.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ToolResult {
    /// The tool said the call failed (`isError`).
    pub is_error: bool,
    /// Its text content, joined; other content is named, not included.
    pub text: String,
    /// Its `structuredContent`, when given.
    pub structured: Option<Value>,
}

impl ToolResult {
    fn from_value(v: &Value) -> Result<Self> {
        if v.get("resultType").and_then(Value::as_str) == Some("input_required") {
            return Err(McpError::Refused(
                "the server asked for input (sampling, elicitation or roots), which rust-soc never gives"
                    .into(),
            ));
        }
        let mut text = String::new();
        for c in v
            .get("content")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let kind = c.get("type").and_then(Value::as_str).unwrap_or("?");
            if !text.is_empty() {
                text.push('\n');
            }
            match (kind, c.get("text").and_then(Value::as_str)) {
                ("text", Some(t)) => text.push_str(t),
                _ => text.push_str(&format!("[{kind} content not shown]")),
            }
        }
        Ok(Self {
            is_error: v.get("isError").and_then(Value::as_bool).unwrap_or(false),
            text,
            structured: v.get("structuredContent").cloned(),
        })
    }

    /// The JSON value of the result: `structuredContent`, or else the text
    /// parsed as JSON.
    pub fn json(&self) -> Option<Value> {
        self.structured
            .clone()
            .or_else(|| serde_json::from_str(self.text.trim()).ok())
    }

    /// The result as text for a model: the text content, or else the
    /// structured content.
    pub fn for_model(&self) -> String {
        if self.text.trim().is_empty()
            && let Some(s) = &self.structured
        {
            return s.to_string();
        }
        self.text.clone()
    }
}

/// One configured server: a connection made on first use and made again
/// after it breaks.
pub struct Server {
    cfg: ServerConfig,
    secrets: Arc<dyn Secrets>,
    conn: Mutex<Option<proto::Conn>>,
    /// The allowlisted tools, as the server described them, once checked.
    tools: Mutex<Option<Vec<ToolInfo>>>,
    allow: HashMap<String, Vec<(String, regex::Regex)>>,
    agent_calls: std::sync::Mutex<VecDeque<Instant>>,
}

impl Server {
    pub fn new(cfg: ServerConfig, secrets: Arc<dyn Secrets>) -> Result<Self> {
        cfg.check().map_err(McpError::Config)?;
        let allow = cfg
            .allow_args
            .iter()
            .map(|(t, args)| {
                let res = args
                    .iter()
                    .map(|(a, re)| {
                        (
                            a.clone(),
                            regex::Regex::new(&format!("^(?:{re})$")).expect("checked"),
                        )
                    })
                    .collect();
                (t.clone(), res)
            })
            .collect();
        Ok(Self {
            cfg,
            secrets,
            conn: Mutex::new(None),
            tools: Mutex::new(None),
            allow,
            agent_calls: Default::default(),
        })
    }

    pub fn name(&self) -> &str {
        &self.cfg.name
    }

    pub fn config(&self) -> &ServerConfig {
        &self.cfg
    }

    /// Sends one request, connecting first if needed. A broken connection
    /// is dropped, so the next request connects again; an expired HTTP
    /// session is renewed once.
    async fn rpc(&self, method: &str, params: Value) -> Result<Value> {
        let timeout = Duration::from_secs(self.cfg.timeout_secs);
        let mut guard = self.conn.lock().await;
        for attempt in 0..2 {
            if guard.is_none() {
                let c = tokio::time::timeout(
                    timeout,
                    proto::Conn::open(&self.cfg, self.secrets.clone()),
                )
                .await
                .map_err(|_| McpError::Timeout(self.cfg.timeout_secs))??;
                *guard = Some(c);
            }
            let conn = guard.as_mut().expect("connected above");
            let res = tokio::time::timeout(timeout, conn.request(method, params.clone())).await;
            match res {
                Ok(Ok(v)) => return Ok(v),
                Ok(Err(proto::ConnError::SessionExpired)) if attempt == 0 => {
                    *guard = None;
                    continue;
                }
                Ok(Err(proto::ConnError::SessionExpired)) => {
                    *guard = None;
                    return Err(McpError::Transport("the server's session expired".into()));
                }
                Ok(Err(proto::ConnError::Broken(e))) => {
                    *guard = None;
                    return Err(e);
                }
                Ok(Err(proto::ConnError::Mcp(e))) => return Err(e),
                Err(_) => {
                    // The request may still be running on the server; a
                    // stdio pipe would now hold its late answer, so start
                    // over.
                    *guard = None;
                    return Err(McpError::Timeout(self.cfg.timeout_secs));
                }
            }
        }
        unreachable!("the loop returns on its second pass")
    }

    /// All the server's tools, as it lists them (`soc-server mcp tools`).
    pub async fn list_all(&self) -> Result<Vec<ToolInfo>> {
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..20 {
            let mut params = Map::new();
            if let Some(c) = &cursor {
                params.insert("cursor".into(), Value::String(c.clone()));
            }
            let v = self.rpc("tools/list", Value::Object(params)).await?;
            for t in v
                .get("tools")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if let Some(info) = ToolInfo::from_value(t) {
                    out.push(info);
                }
                if out.len() > 1000 {
                    return Err(McpError::Transport(
                        "the server lists more than 1000 tools".into(),
                    ));
                }
            }
            cursor = v
                .get("nextCursor")
                .and_then(Value::as_str)
                .map(str::to_string);
            if cursor.is_none() {
                return Ok(out);
            }
        }
        Err(McpError::Transport(
            "the server's tool list did not end after 20 pages".into(),
        ))
    }

    /// The allowlisted tools, checked: each must exist and not say it
    /// changes things. Checked once per process (and again after a failure).
    pub async fn tools(&self) -> Result<Vec<ToolInfo>> {
        let mut g = self.tools.lock().await;
        if let Some(t) = g.as_ref() {
            return Ok(t.clone());
        }
        let all = self.list_all().await?;
        let mut picked = Vec::new();
        for name in &self.cfg.tools {
            let t = all.iter().find(|t| &t.name == name).ok_or_else(|| {
                McpError::Config(format!(
                    "server {}: it has no tool {name} (it has: {})",
                    self.cfg.name,
                    all.iter()
                        .map(|t| t.name.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                ))
            })?;
            if let Some(why) = t.refusal(self.cfg.trust_unannotated) {
                return Err(McpError::Refused(format!(
                    "server {}: {why}",
                    self.cfg.name
                )));
            }
            picked.push(t.clone());
        }
        *g = Some(picked.clone());
        Ok(picked)
    }

    /// Calls an allowlisted tool with arguments from the config (sources).
    pub async fn call(&self, tool: &str, args: Map<String, Value>) -> Result<ToolResult> {
        if !self.cfg.tools.iter().any(|t| t == tool) {
            return Err(McpError::Refused(format!(
                "server {}: tool {tool} is not in its `tools`",
                self.cfg.name
            )));
        }
        // Checks the tool's annotations before its first call.
        self.tools().await?;
        let v = self
            .rpc("tools/call", json!({"name": tool, "arguments": args}))
            .await?;
        ToolResult::from_value(&v)
    }

    /// Calls a tool for an AI investigator: only `agent_tools`, arguments
    /// the tool declares, `allow_args` patterns, `fixed_args` on top, and
    /// within `agent_calls_per_hour`. Returns what the model may read, or
    /// why the call was refused or failed.
    pub async fn agent_call(&self, tool: &str, args: Value) -> std::result::Result<String, String> {
        if !self.cfg.agent_tools.iter().any(|t| t == tool) {
            return Err(format!(
                "{}.{tool} is not a tool you may call",
                self.cfg.name
            ));
        }
        let mut args = match args {
            Value::Object(m) => m,
            Value::Null => Map::new(),
            _ => return Err("arguments must be a JSON object".into()),
        };
        let tools = self.tools().await.map_err(|e| e.to_string())?;
        let info = tools
            .iter()
            .find(|t| t.name == tool)
            .ok_or_else(|| format!("{}.{tool} is not available", self.cfg.name))?;
        if let Some(names) = info.arg_names()
            && let Some(k) = args.keys().find(|k| !names.contains(k))
        {
            return Err(format!(
                "{tool} has no argument {k:?} (it takes: {})",
                names.join(", ")
            ));
        }
        let size = Value::Object(args.clone()).to_string().len();
        if size > MAX_AGENT_ARGS {
            return Err(format!(
                "the arguments are {size} bytes; at most {MAX_AGENT_ARGS}"
            ));
        }
        for (k, v) in self.cfg.fixed_args.get(tool).into_iter().flatten() {
            args.insert(k.clone(), v.clone());
        }
        for (k, re) in self.allow.get(tool).into_iter().flatten() {
            let ok = match args.get(k) {
                None => true,
                Some(Value::String(s)) => re.is_match(s),
                Some(Value::Array(a)) => {
                    a.iter().all(|x| x.as_str().is_some_and(|s| re.is_match(s)))
                }
                Some(_) => false,
            };
            if !ok {
                return Err(format!(
                    "argument {k} of {tool} is not allowed here (it must match {})",
                    re.as_str()
                ));
            }
        }
        {
            let mut calls = self.agent_calls.lock().expect("calls lock");
            let now = Instant::now();
            while calls
                .front()
                .is_some_and(|t| now.duration_since(*t) > Duration::from_secs(3600))
            {
                calls.pop_front();
            }
            if calls.len() >= self.cfg.agent_calls_per_hour {
                return Err(format!(
                    "{} was called {} times in the last hour, its limit; use the log store",
                    self.cfg.name, self.cfg.agent_calls_per_hour
                ));
            }
            calls.push_back(now);
        }
        match self.call(tool, args).await {
            Ok(r) if r.is_error => Err(format!("the tool failed: {}", r.for_model())),
            Ok(r) => Ok(r.for_model()),
            Err(e) => Err(e.to_string()),
        }
    }
}

/// All configured servers by name.
#[derive(Clone, Default)]
pub struct Servers {
    map: Arc<BTreeMap<String, Arc<Server>>>,
}

impl Servers {
    pub fn new(cfg: &McpConfig, secrets: Arc<dyn Secrets>) -> Result<Self> {
        let mut map = BTreeMap::new();
        for s in &cfg.servers {
            let name = s.name.clone();
            if map
                .insert(
                    name.clone(),
                    Arc::new(Server::new(s.clone(), secrets.clone())?),
                )
                .is_some()
            {
                return Err(McpError::Config(format!(
                    "server {name} is configured twice"
                )));
            }
        }
        Ok(Self { map: Arc::new(map) })
    }

    pub fn get(&self, name: &str) -> Option<Arc<Server>> {
        self.map.get(name).cloned()
    }

    pub fn all(&self) -> impl Iterator<Item = &Arc<Server>> {
        self.map.values()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

#[cfg(test)]
mod tests;
