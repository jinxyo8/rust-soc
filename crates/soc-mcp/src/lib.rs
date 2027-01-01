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
//! session id). It sends `server/discover` first and falls back to
//! `initialize` on the answers the specification gives for older servers.

mod http;
mod proto;
mod stdio;

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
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
    /// The secret with the server's token is not set; nothing was sent.
    #[error("config: {0}")]
    NoToken(String),
    /// `token_command` gave no token; nothing was sent.
    #[error("{0}")]
    TokenCommand(String),
    /// The server does not have a tool the config allows.
    #[error("config: {0}")]
    NoTool(String),
    /// The server speaks another version of MCP, or asks for what rust-soc
    /// never gives.
    #[error("refused: {0}")]
    Protocol(String),
    /// Nothing answers at the server's address.
    #[error("{0}")]
    Unreachable(String),
    /// The server's program does not start.
    #[error("{0}")]
    NotStarted(String),
    /// The connection or what came over it failed.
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
    /// Allow `http://host.docker.internal`, the computer that runs this
    /// container under Docker Desktop: the request does not leave it. Not
    /// for a Docker host elsewhere.
    #[serde(default)]
    pub allow_docker_host: bool,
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
                if self.allow_docker_host {
                    return bad("allow_docker_host is for a `url` server".into());
                }
            }
            (None, Some(u)) => {
                check_url(u, self.allow_docker_host).or_else(bad)?;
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
        for (t, args) in &self.fixed_args {
            if Value::Object(args.clone()).to_string().len() > MAX_AGENT_ARGS / 2 {
                return bad(format!(
                    "fixed_args.{t} is over {} bytes",
                    MAX_AGENT_ARGS / 2
                ));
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

/// Programs that start another as a different user or in a sandbox.
const SEPARATORS: &[&str] = &[
    "sudo",
    "doas",
    "runuser",
    "setpriv",
    "systemd-run",
    "bwrap",
    "firejail",
    "nsjail",
    "docker",
    "podman",
];

impl ServerConfig {
    /// Whether this is a local server started directly, so it runs as the
    /// rust-soc user and can read rust-soc's own files (the master key, the
    /// secret store). Its environment is clean; its file access is not.
    pub fn runs_as_soc_user(&self) -> bool {
        self.command.as_deref().is_some_and(|c| {
            let base = std::path::Path::new(c)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or(c);
            !SEPARATORS.contains(&base)
        })
    }
}

/// How a container under Docker Desktop calls the computer it runs on.
pub(crate) const DOCKER_HOST: &str = "host.docker.internal";

/// `https://...`, or `http://` to this machine only (a token sent in clear
/// text over a network can be read by anyone on the way).
fn check_url(u: &str, docker_host: bool) -> std::result::Result<(), String> {
    let parsed = reqwest::Url::parse(u).map_err(|e| format!("url: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("url: put credentials in token_secret, not in the URL".into());
    }
    match parsed.scheme() {
        "https" => Ok(()),
        "http" => {
            let local = match parsed.host() {
                Some(url::Host::Domain(d)) => d == "localhost" || (docker_host && d == DOCKER_HOST),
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

/// An argument a tool mirrors into an `Mcp-Param-{name}` HTTP header
/// (`x-mcp-header` in its input schema, 2026-07-28).
#[derive(Debug, Clone, PartialEq)]
pub struct ParamHeader {
    /// Property names from the arguments object down to the value.
    pub path: Vec<String>,
    pub name: String,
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
    /// Arguments sent as headers too.
    pub headers: Vec<ParamHeader>,
    /// Why its `x-mcp-header` annotations are invalid, if they are; such a
    /// tool may not be used over HTTP.
    pub header_error: Option<String>,
}

fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn count_header_marks(v: &Value) -> usize {
    match v {
        Value::Object(m) => {
            usize::from(m.contains_key("x-mcp-header"))
                + m.values().map(count_header_marks).sum::<usize>()
        }
        Value::Array(a) => a.iter().map(count_header_marks).sum(),
        _ => 0,
    }
}

/// The `x-mcp-header` annotations of an input schema, checked as the
/// specification says: on properties reached through `properties` only,
/// of type string, integer or boolean, a token name, unique ignoring case.
fn param_headers(schema: &Value) -> std::result::Result<Vec<ParamHeader>, String> {
    fn walk(
        s: &Value,
        path: &mut Vec<String>,
        out: &mut Vec<ParamHeader>,
        depth: usize,
    ) -> std::result::Result<(), String> {
        let Some(props) = s.get("properties").and_then(Value::as_object) else {
            return Ok(());
        };
        if depth > 16 {
            return Err("the schema is nested too deep".into());
        }
        for (k, ps) in props {
            path.push(k.clone());
            if let Some(h) = ps.get("x-mcp-header") {
                let name = h.as_str().unwrap_or_default();
                if name.is_empty() || !name.bytes().all(is_tchar) {
                    return Err(format!("{}: {h} is not a header name", path.join(".")));
                }
                let ty = ps.get("type").and_then(Value::as_str).unwrap_or_default();
                if !matches!(ty, "string" | "integer" | "boolean") {
                    return Err(format!(
                        "{}: only string, integer and boolean arguments can be headers",
                        path.join(".")
                    ));
                }
                if out.iter().any(|o| o.name.eq_ignore_ascii_case(name)) {
                    return Err(format!("header {name} is named twice"));
                }
                out.push(ParamHeader {
                    path: path.clone(),
                    name: name.to_string(),
                });
            }
            walk(ps, path, out, depth + 1)?;
            path.pop();
        }
        Ok(())
    }
    let mut out = Vec::new();
    walk(schema, &mut Vec::new(), &mut out, 0)?;
    if out.len() != count_header_marks(schema) {
        return Err("x-mcp-header is used where it may not be (items, anyOf, $ref …)".into());
    }
    Ok(out)
}

impl ToolInfo {
    fn from_value(v: &Value) -> Option<Self> {
        let name = v.get("name")?.as_str()?.to_string();
        let ann = v.get("annotations");
        let hint = |k: &str| ann.and_then(|a| a.get(k)).and_then(Value::as_bool);
        let input_schema = v.get("inputSchema").cloned().unwrap_or(Value::Null);
        let (headers, header_error) = match param_headers(&input_schema) {
            Ok(h) => (h, None),
            Err(e) => (Vec::new(), Some(e)),
        };
        Some(Self {
            name,
            description: v
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
            input_schema,
            read_only: hint("readOnlyHint"),
            destructive: hint("destructiveHint"),
            headers,
            header_error,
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

    /// Argument names the input schema declares (none when it declares no
    /// `properties`).
    pub fn arg_names(&self) -> Vec<String> {
        self.input_schema
            .get("properties")
            .and_then(Value::as_object)
            .map(|p| p.keys().cloned().collect())
            .unwrap_or_default()
    }

    /// The `Mcp-Param-*` headers for these arguments: values given and not
    /// null, encoded as the specification says.
    pub fn header_values(&self, args: &Map<String, Value>) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for h in &self.headers {
            let mut v = args.get(&h.path[0]);
            for k in &h.path[1..] {
                v = v.and_then(|x| x.get(k));
            }
            let text = match v {
                Some(Value::String(s)) => http::header_value(s),
                Some(Value::Bool(b)) => b.to_string(),
                Some(Value::Number(n)) if n.is_i64() || n.is_u64() => n.to_string(),
                _ => continue,
            };
            out.push((h.name.clone(), text));
        }
        out
    }
}

fn type_matches(v: &Value, t: &str) -> bool {
    match t {
        "string" => v.is_string(),
        "integer" => v.is_i64() || v.is_u64() || v.as_f64().is_some_and(|f| f.fract() == 0.0),
        "number" => v.is_number(),
        "boolean" => v.is_boolean(),
        "object" => v.is_object(),
        "array" => v.is_array(),
        "null" => v.is_null(),
        _ => true,
    }
}

/// Checks investigator arguments against the tool's input schema: types,
/// `enum`, `const`, `required`, and no field the schema does not declare,
/// at any depth. (A subset of JSON Schema; what it does not know, such as
/// `anyOf`, it does not check, and the server still does.)
fn check_schema(
    v: &Value,
    schema: &Value,
    path: &str,
    depth: usize,
) -> std::result::Result<(), String> {
    if depth > 16 {
        return Err(format!("{path} is nested too deep"));
    }
    let Some(s) = schema.as_object() else {
        return Ok(());
    };
    let types: Vec<&str> = match s.get("type") {
        Some(Value::String(t)) => vec![t.as_str()],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    if !types.is_empty() && !types.iter().any(|t| type_matches(v, t)) {
        return Err(format!("{path} must be {}", types.join(" or ")));
    }
    if let Some(Value::Array(e)) = s.get("enum")
        && !e.contains(v)
    {
        return Err(format!("{path} must be one of {}", Value::Array(e.clone())));
    }
    if let Some(c) = s.get("const")
        && c != v
    {
        return Err(format!("{path} must be {c}"));
    }
    match v {
        Value::Object(m) => {
            let props = s.get("properties").and_then(Value::as_object);
            for (k, x) in m {
                let p = format!("{path}.{k}");
                match (
                    props.and_then(|ps| ps.get(k)),
                    s.get("additionalProperties"),
                ) {
                    (Some(ps), _) => check_schema(x, ps, &p, depth + 1)?,
                    (None, Some(extra @ Value::Object(_))) => {
                        check_schema(x, extra, &p, depth + 1)?
                    }
                    _ => return Err(format!("{path} has no field {k:?}")),
                }
            }
            for r in s
                .get("required")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                if !m.contains_key(r) {
                    return Err(format!("{path}.{r} is required"));
                }
            }
        }
        Value::Array(a) => {
            if let Some(items) = s.get("items") {
                for (i, x) in a.iter().enumerate() {
                    check_schema(x, items, &format!("{path}[{i}]"), depth + 1)?;
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// What a tool returned.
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
            return Err(McpError::Protocol(
                "the server asked for input (sampling, elicitation or roots), which rust-soc never gives"
                    .into(),
            ));
        }
        let content = match v.get("content") {
            Some(Value::Array(a)) => a.as_slice(),
            None if v.get("structuredContent").is_some() => &[],
            _ => {
                return Err(McpError::Transport(
                    "the tool's answer has no content array".into(),
                ));
            }
        };
        let mut text = String::new();
        for c in content {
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

/// What an investigator's call did.
#[derive(Debug, Clone, PartialEq)]
pub struct AgentCall {
    /// The arguments as sent, after `fixed_args`; `None` when the call was
    /// refused before it was sent.
    pub sent: Option<Value>,
    /// What the model may read, or why the call was refused or failed.
    pub result: std::result::Result<String, String>,
}

/// How long a checked tool list is trusted before it is listed again.
const VETTED_FOR: Duration = Duration::from_secs(600);

/// The allowlisted tools, as the server described them on one connection.
struct Vetted {
    generation: u64,
    at: Instant,
    tools: Vec<ToolInfo>,
}

struct Slot {
    generation: u64,
    conn: proto::Conn,
}

/// Why a request was not answered.
enum Fail {
    /// The connection was made again since the tools were checked: check
    /// them again before calling one.
    Stale,
    Mcp(McpError),
}

impl From<McpError> for Fail {
    fn from(e: McpError) -> Self {
        Fail::Mcp(e)
    }
}

/// One configured server: a connection made on first use and made again
/// after it breaks.
pub struct Server {
    cfg: ServerConfig,
    secrets: Arc<dyn Secrets>,
    conn: Mutex<Option<Slot>>,
    /// What `token_command` gave to [`token_ready`](Self::token_ready), for
    /// the next connection: the program may ask somebody, so it runs once.
    ready: std::sync::Mutex<Option<http::Token>>,
    /// Counts connections; a tool check holds for one connection only.
    generations: AtomicU64,
    /// The allowlisted tools, checked, for one connection.
    tools: Mutex<Option<Vetted>>,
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
            ready: Default::default(),
            generations: AtomicU64::new(0),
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

    /// Whether the secrets it signs in with are set; not that they work.
    /// Asks nobody, and runs no `token_command`.
    pub fn has_token(&self) -> bool {
        (self.cfg.token_secret.iter())
            .chain(self.cfg.env_secrets.values())
            .all(|name| self.secrets.get(name).is_some_and(|v| !v.is_empty()))
    }

    /// Whether there is a token to sign in with, without contacting the
    /// server. Runs `token_command` when that is what gives it.
    pub async fn token_ready(&self) -> Result<()> {
        if !self.has_token() {
            return Err(McpError::NoToken(format!(
                "server {}: a secret it needs is not set",
                self.cfg.name
            )));
        }
        if self.cfg.token_command.is_empty() {
            return Ok(());
        }
        let token = http::run_token_command(&self.cfg.token_command)
            .await
            .map_err(|e| {
                McpError::TokenCommand(format!("server {}: token_command: {e}", self.cfg.name))
            })?;
        *self.ready.lock().unwrap() = Some((token, Instant::now()));
        Ok(())
    }

    /// Sends one request within `timeout_secs`, waiting for the connection,
    /// connecting and answering included. With `expect`, a request that
    /// would go over another connection than that one is not sent.
    async fn rpc(
        &self,
        method: &str,
        params: Value,
        headers: &[(String, String)],
        expect: Option<u64>,
    ) -> std::result::Result<(u64, Value), Fail> {
        let secs = self.cfg.timeout_secs;
        tokio::time::timeout(
            Duration::from_secs(secs),
            self.rpc_inner(method, params, headers, expect),
        )
        .await
        .unwrap_or(Err(Fail::Mcp(McpError::Timeout(secs))))
    }

    async fn rpc_inner(
        &self,
        method: &str,
        params: Value,
        headers: &[(String, String)],
        expect: Option<u64>,
    ) -> std::result::Result<(u64, Value), Fail> {
        let mut guard = self.conn.lock().await;
        for attempt in 0..2 {
            // A caller stopped while its request was under way (its task
            // was cancelled or timed out): the pipe may hold half a
            // message or a late answer, so start over.
            if guard.as_ref().is_some_and(|s| s.conn.busy) {
                *guard = None;
            }
            if guard.is_none() {
                let token = self.ready.lock().unwrap().take();
                let conn = proto::Conn::open(&self.cfg, self.secrets.clone(), token).await?;
                let generation = self.generations.fetch_add(1, Ordering::SeqCst) + 1;
                *guard = Some(Slot { generation, conn });
            }
            let slot = guard.as_mut().expect("connected above");
            if expect.is_some_and(|g| g != slot.generation) {
                return Err(Fail::Stale);
            }
            let generation = slot.generation;
            slot.conn.busy = true;
            let res = slot.conn.request(method, params.clone(), headers).await;
            slot.conn.busy = false;
            match res {
                Ok(v) => return Ok((generation, v)),
                Err(proto::ConnError::SessionExpired) if attempt == 0 => {
                    *guard = None;
                    continue;
                }
                Err(proto::ConnError::SessionExpired) => {
                    *guard = None;
                    return Err(McpError::Transport("the server's session expired".into()).into());
                }
                Err(proto::ConnError::Broken(e)) => {
                    *guard = None;
                    return Err(e.into());
                }
                Err(proto::ConnError::Mcp(e)) => return Err(e.into()),
            }
        }
        unreachable!("the loop returns on its second pass")
    }

    /// All the server's tools, as it lists them (`soc-server mcp tools`).
    pub async fn list_all(&self) -> Result<Vec<ToolInfo>> {
        self.list_on_one_connection().await.map(|(_, t)| t)
    }

    /// The whole tool list, every page from one connection.
    async fn list_on_one_connection(&self) -> Result<(u64, Vec<ToolInfo>)> {
        'again: for _ in 0..3 {
            let mut out: Vec<ToolInfo> = Vec::new();
            let mut cursor: Option<String> = None;
            let mut generation = None;
            for _ in 0..20 {
                let mut params = Map::new();
                if let Some(c) = &cursor {
                    params.insert("cursor".into(), Value::String(c.clone()));
                }
                let (g, v) = match self
                    .rpc("tools/list", Value::Object(params), &[], generation)
                    .await
                {
                    Ok(x) => x,
                    Err(Fail::Stale) => continue 'again,
                    Err(Fail::Mcp(e)) => return Err(e),
                };
                generation = Some(g);
                let tools = v.get("tools").and_then(Value::as_array).ok_or_else(|| {
                    McpError::Transport("the server's tools/list answer has no tools array".into())
                })?;
                for t in tools {
                    let Some(info) = ToolInfo::from_value(t) else {
                        continue;
                    };
                    if out.iter().any(|o| o.name == info.name) {
                        if self.cfg.tools.contains(&info.name) {
                            return Err(McpError::Refused(format!(
                                "server {}: it lists two tools named {}; which one would be called is unclear",
                                self.cfg.name, info.name
                            )));
                        }
                        continue;
                    }
                    out.push(info);
                    if out.len() > 1000 {
                        return Err(McpError::Transport(
                            "the server lists more than 1000 tools".into(),
                        ));
                    }
                }
                cursor = match v.get("nextCursor") {
                    None | Some(Value::Null) => None,
                    Some(Value::String(c)) => Some(c.clone()),
                    Some(_) => {
                        return Err(McpError::Transport(
                            "the server's nextCursor is not a string".into(),
                        ));
                    }
                };
                if cursor.is_none() {
                    return Ok((g, out));
                }
            }
            return Err(McpError::Transport(
                "the server's tool list did not end after 20 pages".into(),
            ));
        }
        Err(McpError::Transport(
            "the server kept reconnecting while its tools were listed".into(),
        ))
    }

    /// The allowlisted tools, checked: each must exist once, not say it
    /// changes things, and (over HTTP) have valid header annotations. A
    /// check holds for one connection and ten minutes; a server could
    /// change a tool's description at any time, which is why the account's
    /// own read-only role remains the real limit.
    pub async fn tools(&self) -> Result<Vec<ToolInfo>> {
        Ok(self.vetted().await?.1)
    }

    /// [`tools`](Self::tools), asked of the server now and not remembered
    /// from an earlier check.
    pub async fn tools_now(&self) -> Result<Vec<ToolInfo>> {
        *self.tools.lock().await = None;
        self.tools().await
    }

    async fn vetted(&self) -> Result<(u64, Vec<ToolInfo>)> {
        let mut g = self.tools.lock().await;
        let live = self.generations.load(Ordering::SeqCst);
        if let Some(v) = g.as_ref()
            && v.generation == live
            && v.at.elapsed() < VETTED_FOR
        {
            return Ok((v.generation, v.tools.clone()));
        }
        *g = None;
        let (generation, all) = self.list_on_one_connection().await?;
        let mut picked = Vec::new();
        for name in &self.cfg.tools {
            let t = all.iter().find(|t| &t.name == name).ok_or_else(|| {
                McpError::NoTool(format!(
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
            if self.cfg.url.is_some()
                && let Some(why) = &t.header_error
            {
                return Err(McpError::Refused(format!(
                    "server {}: tool {name} has an invalid x-mcp-header annotation ({why}); \
                     the specification says to leave such a tool out",
                    self.cfg.name
                )));
            }
            let declared = t.arg_names();
            if let Some(k) = self
                .cfg
                .fixed_args
                .get(name)
                .into_iter()
                .flatten()
                .map(|(k, _)| k)
                .find(|k| !declared.contains(k))
            {
                return Err(McpError::Config(format!(
                    "server {}: fixed_args.{name}.{k}: the tool has no such argument (it takes: {})",
                    self.cfg.name,
                    declared.join(", ")
                )));
            }
            picked.push(t.clone());
        }
        *g = Some(Vetted {
            generation,
            at: Instant::now(),
            tools: picked.clone(),
        });
        Ok((generation, picked))
    }

    /// Calls an allowlisted tool with arguments from the config (sources).
    /// The tool is checked on the connection the call goes over.
    pub async fn call(&self, tool: &str, args: Map<String, Value>) -> Result<ToolResult> {
        if !self.cfg.tools.iter().any(|t| t == tool) {
            return Err(McpError::Refused(format!(
                "server {}: tool {tool} is not in its `tools`",
                self.cfg.name
            )));
        }
        let mut last = None;
        for _ in 0..3 {
            let (generation, tools) = self.vetted().await?;
            let info = tools.iter().find(|t| t.name == tool).expect("vetted");
            let headers = info.header_values(&args);
            match self
                .rpc(
                    "tools/call",
                    json!({"name": tool, "arguments": args}),
                    &headers,
                    Some(generation),
                )
                .await
            {
                Ok((_, v)) => return ToolResult::from_value(&v),
                Err(Fail::Stale) => continue,
                // The tool's headers changed: list it again, then retry,
                // as the specification says.
                Err(Fail::Mcp(e @ McpError::Rpc { code, .. }))
                    if code == proto::HEADER_MISMATCH =>
                {
                    *self.tools.lock().await = None;
                    last = Some(e);
                    continue;
                }
                Err(Fail::Mcp(e)) => return Err(e),
            }
        }
        Err(last.unwrap_or_else(|| {
            McpError::Transport(format!(
                "server {}: the connection kept changing; tool {tool} was not called",
                self.cfg.name
            ))
        }))
    }

    /// Calls a tool for an AI investigator: only `agent_tools`, arguments
    /// the tool's schema allows, `fixed_args` on top, every `allow_args`
    /// argument present and matching, and within `agent_calls_per_hour`.
    pub async fn agent_call(&self, tool: &str, args: Value) -> AgentCall {
        let refuse = |m: String| AgentCall {
            sent: None,
            result: Err(m),
        };
        if !self.cfg.agent_tools.iter().any(|t| t == tool) {
            return refuse(format!(
                "{}.{tool} is not a tool you may call",
                self.cfg.name
            ));
        }
        let mut args = match args {
            Value::Object(m) => m,
            Value::Null => Map::new(),
            _ => return refuse("arguments must be a JSON object".into()),
        };
        let tools = match self.tools().await {
            Ok(t) => t,
            Err(e) => return refuse(e.to_string()),
        };
        let Some(info) = tools.iter().find(|t| t.name == tool) else {
            return refuse(format!("{}.{tool} is not available", self.cfg.name));
        };
        let names = info.arg_names();
        if let Some(k) = args.keys().find(|k| !names.contains(k)) {
            return refuse(format!(
                "{tool} has no argument {k:?} (it takes: {})",
                if names.is_empty() {
                    "none".to_string()
                } else {
                    names.join(", ")
                }
            ));
        }
        for (k, v) in self.cfg.fixed_args.get(tool).into_iter().flatten() {
            args.insert(k.clone(), v.clone());
        }
        let size = Value::Object(args.clone()).to_string().len();
        if size > MAX_AGENT_ARGS {
            return refuse(format!(
                "the arguments are {size} bytes; at most {MAX_AGENT_ARGS}"
            ));
        }
        let all = Value::Object(args.clone());
        if let Err(e) = check_schema(&all, &info.input_schema, "arguments", 0) {
            return refuse(format!("{tool}: {e}"));
        }
        for (k, re) in self.allow.get(tool).into_iter().flatten() {
            // A restricted argument must be given: leaving out a filter
            // would read everything.
            let ok = match args.get(k) {
                Some(Value::String(s)) => !s.is_empty() && re.is_match(s),
                Some(Value::Array(a)) => {
                    !a.is_empty() && a.iter().all(|x| x.as_str().is_some_and(|s| re.is_match(s)))
                }
                Some(v @ (Value::Number(_) | Value::Bool(_))) => re.is_match(&v.to_string()),
                _ => false,
            };
            if !ok {
                return refuse(format!(
                    "argument {k} of {tool} is required and must match {}",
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
                return refuse(format!(
                    "{} was called {} times in the last hour, its limit; use the log store",
                    self.cfg.name, self.cfg.agent_calls_per_hour
                ));
            }
            calls.push_back(now);
        }
        let result = match self.call(tool, args).await {
            Ok(r) if r.is_error => Err(format!("the tool failed: {}", r.for_model())),
            Ok(r) => Ok(r.for_model()),
            Err(e) => Err(e.to_string()),
        };
        AgentCall {
            sent: Some(all),
            result,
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
