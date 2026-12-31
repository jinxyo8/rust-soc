//! JSON-RPC messages, version negotiation and the connection to one server.

use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value, json};
use soc_secrets::Secrets;

use crate::http::Http;
use crate::stdio::Stdio;
use crate::{McpError, ServerConfig};

/// The newest protocol version: stateless, no handshake.
pub const PROTOCOL_VERSION: &str = "2026-07-28";
/// Older versions spoken through an `initialize` handshake, newest first.
pub const LEGACY_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26"];

/// The server does not know the method.
pub const METHOD_NOT_FOUND: i64 = -32601;
/// The server does not speak the requested version (2026-07-28).
pub const UNSUPPORTED_VERSION: i64 = -32022;
/// The HTTP headers do not match the body (2026-07-28).
pub const HEADER_MISMATCH: i64 = -32020;

/// How long a stdio server may take to answer `server/discover` before it
/// is taken for an older server that ignores unknown requests.
const DISCOVER_WAIT: Duration = Duration::from_secs(10);

/// How a request failed.
#[derive(Debug)]
pub enum ConnError {
    /// The connection cannot be used again (process gone, stream corrupt).
    Broken(McpError),
    /// The HTTP session of an older server is gone: initialize again.
    SessionExpired,
    /// The server answered with an error; the connection is fine.
    Mcp(McpError),
}

impl From<McpError> for ConnError {
    fn from(e: McpError) -> Self {
        ConnError::Mcp(e)
    }
}

/// Which protocol the connection speaks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// 2026-07-28: every request carries its version in `_meta`.
    Stateless,
    /// An older version agreed in `initialize`.
    Session(String),
}

impl Mode {
    /// Older versions let a server send requests (only `ping` is answered);
    /// 2026-07-28 forbids them, and forbids the client's answers.
    pub fn answers_requests(&self) -> bool {
        matches!(self, Mode::Session(_))
    }
}

pub fn client_info() -> Value {
    json!({"name": "rust-soc", "version": env!("CARGO_PKG_VERSION")})
}

/// `params` with the `_meta` a 2026-07-28 request carries.
pub fn with_meta(params: Value) -> Value {
    let mut m = match params {
        Value::Object(m) => m,
        _ => Map::new(),
    };
    m.insert(
        "_meta".into(),
        json!({
            "io.modelcontextprotocol/protocolVersion": PROTOCOL_VERSION,
            // No sampling, elicitation or roots: nothing to offer.
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": client_info(),
        }),
    );
    Value::Object(m)
}

pub fn request(id: u64, method: &str, params: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
}

/// What one message from the server is.
pub enum Incoming {
    /// The answer to request `id`.
    Response {
        id: Value,
        outcome: Result<Value, McpError>,
    },
    /// A request from the server: answered with an error (or, for `ping`,
    /// an empty result) by older versions, dropped by 2026-07-28.
    Request { id: Value, method: String },
    /// A notification (progress, log message): ignored.
    Notification,
    /// Not a JSON-RPC 2.0 message.
    Invalid,
}

/// Every message in `msg`: one, or the members of a batch (2025-03-26).
pub fn classify_all(msg: &Value) -> Vec<Incoming> {
    match msg {
        Value::Array(a) => a.iter().map(classify).collect(),
        m => vec![classify(m)],
    }
}

pub fn classify(msg: &Value) -> Incoming {
    if msg.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Incoming::Invalid;
    }
    let method = msg.get("method").and_then(Value::as_str);
    match (msg.get("id"), method) {
        (Some(id), Some(m)) => Incoming::Request {
            id: id.clone(),
            method: m.to_string(),
        },
        (None, Some(_)) => Incoming::Notification,
        (Some(id), None) => {
            let outcome = match (msg.get("result"), msg.get("error")) {
                (Some(r @ Value::Object(_)), None) => Ok(r.clone()),
                (None, Some(e)) if e.is_object() => Err(McpError::Rpc {
                    code: e.get("code").and_then(Value::as_i64).unwrap_or(0),
                    message: cut(e.get("message").and_then(Value::as_str).unwrap_or(""), 500),
                    data: e.get("data").cloned(),
                }),
                // An answer must have exactly one of the two, and an MCP
                // result is always an object.
                _ => Err(McpError::Transport(
                    "the server sent a malformed answer (no result object or error)".into(),
                )),
            };
            Incoming::Response {
                id: id.clone(),
                outcome,
            }
        }
        (None, None) => Incoming::Invalid,
    }
}

/// The reply to a request from an older server.
pub fn answer(id: &Value, method: &str) -> Value {
    if method == "ping" {
        return json!({"jsonrpc": "2.0", "id": id, "result": {}});
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {"code": METHOD_NOT_FOUND, "message": format!("rust-soc does not offer {method}")},
    })
}

pub fn cut(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect()
}

fn speaks_none(sup: &[String]) -> McpError {
    McpError::Protocol(format!(
        "the server speaks MCP {} only; rust-soc speaks {PROTOCOL_VERSION} and {}",
        sup.join(", "),
        LEGACY_VERSIONS.join(", ")
    ))
}

/// A transport: one request, its answer.
pub enum Transport {
    Stdio(Stdio),
    Http(Http),
}

impl Transport {
    async fn send(
        &mut self,
        mode: Option<&Mode>,
        method: &str,
        params: Value,
        headers: &[(String, String)],
    ) -> Result<Value, ConnError> {
        match self {
            Transport::Stdio(s) => s.request(mode, method, params).await,
            Transport::Http(h) => h.request(mode, method, params, headers).await,
        }
    }

    async fn notify(&mut self, mode: &Mode, method: &str) -> Result<(), ConnError> {
        match self {
            Transport::Stdio(s) => s.notify(method).await,
            Transport::Http(h) => h.notify(mode, method).await,
        }
    }
}

/// A connection with its agreed protocol version.
pub struct Conn {
    transport: Transport,
    mode: Mode,
    /// Set while a request is under way. A caller dropped mid-request (its
    /// task cancelled) leaves it set, and the connection is then thrown
    /// away instead of reused with half a message on the pipe.
    pub busy: bool,
}

fn open_transport(
    cfg: &ServerConfig,
    secrets: &Arc<dyn Secrets>,
    token: Option<crate::http::Token>,
) -> crate::Result<Transport> {
    let max = cfg.max_response_kb * 1024;
    Ok(if let Some(cmd) = &cfg.command {
        Transport::Stdio(Stdio::spawn(cmd, &cfg.args, cfg, secrets.as_ref(), max)?)
    } else {
        let url = cfg.url.as_deref().expect("checked: command or url");
        Transport::Http(Http::new(url, cfg, secrets.clone(), max, token)?)
    })
}

fn conn_err(e: ConnError) -> McpError {
    match e {
        ConnError::Broken(e) | ConnError::Mcp(e) => e,
        ConnError::SessionExpired => {
            McpError::Transport("the server dropped the session while starting".into())
        }
    }
}

impl Conn {
    /// Starts or reaches the server and agrees on a version: `server/discover`
    /// first, as the 2026-07-28 specification says for clients that speak
    /// both eras, then `initialize` for an older server.
    pub(crate) async fn open(
        cfg: &ServerConfig,
        secrets: Arc<dyn Secrets>,
        token: Option<crate::http::Token>,
    ) -> crate::Result<Self> {
        let mut transport = open_transport(cfg, &secrets, token)?;
        let wait = match transport {
            // A third of the budget at most: a fresh process and the
            // older handshake must still fit in it.
            Transport::Stdio(_) => DISCOVER_WAIT
                .min(Duration::from_secs(cfg.timeout_secs) / 3)
                .max(Duration::from_millis(500)),
            Transport::Http(_) => Duration::from_secs(cfg.timeout_secs),
        };
        let mode = match discover(&mut transport, wait).await.map_err(conn_err)? {
            Era::Modern => Mode::Stateless,
            Era::Legacy => initialize(&mut transport).await.map_err(conn_err)?,
            Era::Silent if matches!(transport, Transport::Stdio(_)) => {
                // An older server that ignores requests before its
                // handshake. Its late answer could still arrive, so start
                // a fresh process for the handshake.
                drop(transport);
                transport = open_transport(cfg, &secrets, None)?;
                initialize(&mut transport).await.map_err(conn_err)?
            }
            Era::Silent => return Err(McpError::Timeout(cfg.timeout_secs)),
        };
        tracing::info!(server = %cfg.name, mode = ?mode, "MCP server connected");
        Ok(Self {
            transport,
            mode,
            busy: false,
        })
    }

    pub async fn request(
        &mut self,
        method: &str,
        params: Value,
        headers: &[(String, String)],
    ) -> Result<Value, ConnError> {
        let params = match self.mode {
            Mode::Stateless => with_meta(params),
            Mode::Session(_) => params,
        };
        let v = self
            .transport
            .send(Some(&self.mode), method, params, headers)
            .await?;
        // Checked for every method: rust-soc never gives input.
        if v.get("resultType").and_then(Value::as_str) == Some("input_required") {
            return Err(ConnError::Mcp(McpError::Protocol(
                "the server asked for input (sampling, elicitation or roots), which rust-soc never gives"
                    .into(),
            )));
        }
        Ok(v)
    }
}

/// What `server/discover` showed about a server.
#[derive(Debug, PartialEq)]
enum Era {
    /// It speaks 2026-07-28.
    Modern,
    /// An older server: use `initialize`.
    Legacy,
    /// No answer in time.
    Silent,
}

async fn discover(t: &mut Transport, wait: Duration) -> Result<Era, ConnError> {
    let is_http = matches!(t, Transport::Http(_));
    let sent = tokio::time::timeout(
        wait,
        t.send(
            Some(&Mode::Stateless),
            "server/discover",
            with_meta(json!({})),
            &[],
        ),
    )
    .await;
    let Ok(res) = sent else {
        return Ok(Era::Silent);
    };
    match res {
        Ok(v) => {
            let sup = strings(v.get("supportedVersions"));
            if sup.is_empty() {
                return Err(ConnError::Broken(McpError::Transport(
                    "the server's server/discover answer lists no supportedVersions".into(),
                )));
            }
            if sup.iter().any(|v| v == PROTOCOL_VERSION) {
                Ok(Era::Modern)
            } else if sup.iter().any(|v| LEGACY_VERSIONS.contains(&v.as_str())) {
                Ok(Era::Legacy)
            } else {
                Err(ConnError::Mcp(speaks_none(&sup)))
            }
        }
        Err(ConnError::Mcp(e)) => match &e {
            McpError::Rpc { code, data, .. } if *code == UNSUPPORTED_VERSION => {
                let sup = strings(data.as_ref().and_then(|d| d.get("supported")));
                if sup.iter().any(|v| LEGACY_VERSIONS.contains(&v.as_str())) {
                    Ok(Era::Legacy)
                } else {
                    Err(ConnError::Mcp(speaks_none(&sup)))
                }
            }
            // A modern server telling us our request was wrong: an error.
            McpError::Rpc { code, .. } if *code == HEADER_MISMATCH => Err(ConnError::Mcp(e)),
            // Older servers answer an unknown method or a request without
            // a session with errors of their own choosing.
            McpError::Rpc { .. } => Ok(Era::Legacy),
            // On HTTP, an older server's 400, 404 or 405 without a
            // JSON-RPC body. Sign-in failures (401, 403) and server errors
            // stay errors.
            McpError::Http { status, .. } if is_http && matches!(status, 400 | 404 | 405) => {
                Ok(Era::Legacy)
            }
            _ => Err(ConnError::Mcp(e)),
        },
        Err(e) => Err(e),
    }
}

async fn initialize(t: &mut Transport) -> Result<Mode, ConnError> {
    let v = t
        .send(
            None,
            "initialize",
            json!({
                "protocolVersion": LEGACY_VERSIONS[0],
                "capabilities": {},
                "clientInfo": client_info(),
            }),
            &[],
        )
        .await?;
    let version = v
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if !LEGACY_VERSIONS.contains(&version.as_str()) {
        return Err(ConnError::Broken(McpError::Protocol(format!(
            "the server speaks MCP {version:?}; rust-soc speaks {PROTOCOL_VERSION} and {}",
            LEGACY_VERSIONS.join(", ")
        ))));
    }
    let mode = Mode::Session(version);
    t.notify(&mode, "notifications/initialized").await?;
    Ok(mode)
}

#[cfg(test)]
pub async fn negotiate_for_test(t: &mut Transport) -> Result<Mode, ConnError> {
    match discover(t, DISCOVER_WAIT).await? {
        Era::Modern => Ok(Mode::Stateless),
        Era::Legacy => initialize(t).await,
        Era::Silent => Err(ConnError::Broken(McpError::Timeout(10))),
    }
}

#[cfg(test)]
impl Conn {
    pub fn for_test(transport: Transport, mode: Mode) -> Self {
        Self {
            transport,
            mode,
            busy: false,
        }
    }
}
