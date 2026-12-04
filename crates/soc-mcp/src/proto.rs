//! JSON-RPC messages, version negotiation and the connection to one server.

use std::sync::Arc;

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
    /// an empty result) and otherwise ignored.
    Request { id: Value, method: String },
    /// A notification (progress, log message): ignored.
    Notification,
}

pub fn classify(msg: &Value) -> Option<Incoming> {
    let method = msg.get("method").and_then(Value::as_str);
    match (msg.get("id"), method) {
        (Some(id), Some(m)) => Some(Incoming::Request {
            id: id.clone(),
            method: m.to_string(),
        }),
        (None, Some(_)) => Some(Incoming::Notification),
        (Some(id), None) => {
            let outcome = if let Some(e) = msg.get("error") {
                Err(McpError::Rpc {
                    code: e.get("code").and_then(Value::as_i64).unwrap_or(0),
                    message: cut(e.get("message").and_then(Value::as_str).unwrap_or(""), 500),
                    data: e.get("data").cloned(),
                })
            } else {
                Ok(msg.get("result").cloned().unwrap_or(Value::Null))
            };
            Some(Incoming::Response {
                id: id.clone(),
                outcome,
            })
        }
        (None, None) => None,
    }
}

/// The reply to a request from the server.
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

/// Versions a server says it supports, from an unsupported-version error.
fn supported(e: &McpError) -> Vec<String> {
    match e {
        McpError::Rpc {
            data: Some(d),
            code,
            ..
        } if *code == UNSUPPORTED_VERSION || d.get("supported").is_some() => d
            .get("supported")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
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
    ) -> Result<Value, ConnError> {
        match self {
            Transport::Stdio(s) => s.request(method, params).await,
            Transport::Http(h) => h.request(mode, method, params).await,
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
}

impl Conn {
    /// Starts or reaches the server and agrees on a version.
    pub async fn open(cfg: &ServerConfig, secrets: Arc<dyn Secrets>) -> crate::Result<Self> {
        let max = cfg.max_response_kb * 1024;
        let (mut transport, stateless_first) = if let Some(cmd) = &cfg.command {
            (
                Transport::Stdio(Stdio::spawn(cmd, &cfg.args, cfg, secrets.as_ref(), max)?),
                false,
            )
        } else {
            let url = cfg.url.as_deref().expect("checked: command or url");
            (Transport::Http(Http::new(url, cfg, secrets, max)?), true)
        };
        let mode = negotiate(&mut transport, stateless_first)
            .await
            .map_err(|e| match e {
                ConnError::Broken(e) | ConnError::Mcp(e) => e,
                ConnError::SessionExpired => {
                    McpError::Transport("the server dropped the session while starting".into())
                }
            })?;
        tracing::info!(server = %cfg.name, mode = ?mode, "MCP server connected");
        Ok(Self { transport, mode })
    }

    pub async fn request(&mut self, method: &str, params: Value) -> Result<Value, ConnError> {
        let params = match self.mode {
            Mode::Stateless => with_meta(params),
            Mode::Session(_) => params,
        };
        self.transport.send(Some(&self.mode), method, params).await
    }
}

async fn negotiate(t: &mut Transport, stateless_first: bool) -> Result<Mode, ConnError> {
    if stateless_first {
        match discover(t).await {
            Ok(m) => Ok(m),
            Err(ConnError::Mcp(e)) => {
                let sup = supported(&e);
                // A new server that speaks none of our versions.
                if !sup.is_empty() && !sup.iter().any(|v| LEGACY_VERSIONS.contains(&v.as_str())) {
                    return Err(ConnError::Mcp(McpError::Refused(format!(
                        "the server speaks MCP {} only; rust-soc speaks {PROTOCOL_VERSION} and {}",
                        sup.join(", "),
                        LEGACY_VERSIONS.join(", ")
                    ))));
                }
                // An older server: a 4xx without a JSON-RPC body, or an
                // error naming older versions.
                initialize(t).await
            }
            // Some older servers answer an unknown request with a body
            // we cannot match (a JSON-RPC error without our id, or a
            // page); try the older handshake before giving up.
            Err(_) => initialize(t).await,
        }
    } else {
        match initialize(t).await {
            Ok(m) => Ok(m),
            // A 2026-07-28 server has no initialize.
            Err(ConnError::Mcp(McpError::Rpc { .. })) => discover(t).await,
            Err(e) => Err(e),
        }
    }
}

async fn discover(t: &mut Transport) -> Result<Mode, ConnError> {
    let mode = Mode::Stateless;
    t.send(Some(&mode), "server/discover", with_meta(json!({})))
        .await?;
    Ok(mode)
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
        )
        .await?;
    let version = v
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    if version == PROTOCOL_VERSION {
        return Ok(Mode::Stateless);
    }
    if !LEGACY_VERSIONS.contains(&version.as_str()) {
        return Err(ConnError::Broken(McpError::Refused(format!(
            "the server speaks MCP {version:?}; rust-soc speaks {PROTOCOL_VERSION} and {}",
            LEGACY_VERSIONS.join(", ")
        ))));
    }
    let mode = Mode::Session(version);
    t.notify(&mode, "notifications/initialized").await?;
    Ok(mode)
}

#[cfg(test)]
pub async fn negotiate_for_test(
    t: &mut Transport,
    stateless_first: bool,
) -> Result<Mode, ConnError> {
    negotiate(t, stateless_first).await
}

#[cfg(test)]
impl Conn {
    pub fn for_test(transport: Transport, mode: Mode) -> Self {
        Self { transport, mode }
    }
}
