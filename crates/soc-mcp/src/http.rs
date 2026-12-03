//! The Streamable HTTP transport: one POST per message; the answer comes
//! back as JSON or as a server-sent event stream.

use std::sync::Arc;
use std::time::{Duration, Instant};

use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderValue};
use serde_json::{Value, json};
use soc_secrets::Secrets;

use crate::proto::{ConnError, Incoming, Mode, PROTOCOL_VERSION, classify, cut, request};
use crate::{McpError, ServerConfig};

enum Auth {
    None,
    Secret(String),
    Command {
        argv: Vec<String>,
        refresh: Duration,
        token: Option<(String, Instant)>,
    },
}

pub struct Http {
    client: reqwest::Client,
    url: String,
    auth: Auth,
    secrets: Arc<dyn Secrets>,
    /// The session of an older server (`Mcp-Session-Id`).
    session: Option<String>,
    next_id: u64,
    max: usize,
    name: String,
}

fn broken(e: impl std::fmt::Display) -> ConnError {
    ConnError::Broken(McpError::Transport(e.to_string()))
}

impl Http {
    pub fn new(
        url: &str,
        cfg: &ServerConfig,
        secrets: Arc<dyn Secrets>,
        max: usize,
    ) -> crate::Result<Self> {
        let client = reqwest::Client::builder()
            // A redirect would carry the token to another address.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(cfg.timeout_secs))
            .user_agent(concat!("rust-soc/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| McpError::Transport(e.to_string()))?;
        let auth = match (&cfg.token_secret, cfg.token_command.is_empty()) {
            (Some(s), _) => Auth::Secret(s.clone()),
            (None, false) => Auth::Command {
                argv: cfg.token_command.clone(),
                refresh: Duration::from_secs(cfg.token_refresh_minutes * 60),
                token: None,
            },
            (None, true) => Auth::None,
        };
        Ok(Self {
            client,
            url: url.to_string(),
            auth,
            secrets,
            session: None,
            next_id: 0,
            max,
            name: cfg.name.clone(),
        })
    }

    async fn token(&mut self, fresh: bool) -> Result<Option<String>, ConnError> {
        match &mut self.auth {
            Auth::None => Ok(None),
            Auth::Secret(name) => {
                let t = self
                    .secrets
                    .get(name)
                    .filter(|t| !t.is_empty())
                    .ok_or_else(|| {
                        ConnError::Broken(McpError::Config(format!(
                            "server {}: secret {name} is not set",
                            self.name
                        )))
                    })?;
                Ok(Some(t))
            }
            Auth::Command {
                argv,
                refresh,
                token,
            } => {
                if !fresh
                    && let Some((t, at)) = token.as_ref()
                    && at.elapsed() < *refresh
                {
                    return Ok(Some(t.clone()));
                }
                let t = run_token_command(argv).await.map_err(|e| {
                    ConnError::Broken(McpError::Transport(format!(
                        "server {}: token_command: {e}",
                        self.name
                    )))
                })?;
                *token = Some((t.clone(), Instant::now()));
                Ok(Some(t))
            }
        }
    }

    fn headers(&self, mode: Option<&Mode>, method: &str, params: &Value) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        h.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        let version = match mode {
            Some(Mode::Stateless) => Some(PROTOCOL_VERSION),
            Some(Mode::Session(v)) => Some(v.as_str()),
            None => None,
        };
        if let Some(v) = version.and_then(|v| HeaderValue::from_str(v).ok()) {
            h.insert("mcp-protocol-version", v);
        }
        if mode == Some(&Mode::Stateless) {
            if let Ok(v) = HeaderValue::from_str(method) {
                h.insert("mcp-method", v);
            }
            // Tool names are checked to be plain ASCII in the config.
            if let Some(v) = params
                .get("name")
                .and_then(Value::as_str)
                .and_then(|n| HeaderValue::from_str(n).ok())
            {
                h.insert("mcp-name", v);
            }
        }
        if let Some(v) = self
            .session
            .as_deref()
            .and_then(|s| HeaderValue::from_str(s).ok())
        {
            h.insert("mcp-session-id", v);
        }
        h
    }

    async fn post(
        &mut self,
        mode: Option<&Mode>,
        body: &Value,
        method: &str,
        params: &Value,
    ) -> Result<reqwest::Response, ConnError> {
        for attempt in 0..2 {
            let mut req = self
                .client
                .post(&self.url)
                .headers(self.headers(mode, method, params))
                .body(body.to_string());
            if let Some(t) = self.token(attempt == 1).await? {
                req = req.bearer_auth(t);
            }
            let resp = req.send().await.map_err(|e| {
                broken(format!(
                    "reaching {}: {}",
                    self.name,
                    // reqwest errors name the URL, never the token.
                    e
                ))
            })?;
            if resp.status() == reqwest::StatusCode::UNAUTHORIZED
                && attempt == 0
                && matches!(self.auth, Auth::Command { .. })
            {
                continue;
            }
            return Ok(resp);
        }
        unreachable!("the loop returns on its second pass")
    }

    async fn read_body(&self, mut resp: reqwest::Response) -> Result<Vec<u8>, ConnError> {
        let mut out = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(broken)? {
            if out.len() + chunk.len() > self.max {
                return Err(broken(format!(
                    "{} sent a message over {} KiB",
                    self.name,
                    self.max / 1024
                )));
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    pub async fn request(
        &mut self,
        mode: Option<&Mode>,
        method: &str,
        params: Value,
    ) -> Result<Value, ConnError> {
        self.next_id += 1;
        let id = self.next_id;
        let body = request(id, method, params.clone());
        let resp = self.post(mode, &body, method, &params).await?;
        let status = resp.status();
        if method == "initialize"
            && let Some(s) = resp
                .headers()
                .get("mcp-session-id")
                .and_then(|v| v.to_str().ok())
        {
            self.session = Some(s.to_string());
        }
        let is_sse = resp
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|c| c.starts_with("text/event-stream"));
        if !status.is_success() {
            // An older server forgot the session: start again.
            if status == reqwest::StatusCode::NOT_FOUND && self.session.is_some() {
                return Err(ConnError::SessionExpired);
            }
            let body = self.read_body(resp).await.unwrap_or_default();
            // A JSON-RPC error in the body (an unsupported version, an
            // unknown method) says more than the status.
            if let Ok(msg) = serde_json::from_slice::<Value>(&body)
                && let Some(Incoming::Response {
                    outcome: Err(e), ..
                }) = classify(&msg)
            {
                return Err(ConnError::Mcp(e));
            }
            return Err(ConnError::Mcp(McpError::Http {
                status: status.as_u16(),
                body: cut(String::from_utf8_lossy(&body).trim(), 300),
            }));
        }
        if is_sse {
            return self.read_events(resp, id).await;
        }
        let body = self.read_body(resp).await?;
        let msg: Value = serde_json::from_slice(&body)
            .map_err(|e| broken(format!("{} sent JSON that does not parse: {e}", self.name)))?;
        let msgs = match msg {
            Value::Array(a) => a,
            m => vec![m],
        };
        for m in &msgs {
            if let Some(Incoming::Response { id: got, outcome }) = classify(m)
                && got == json!(id)
            {
                return outcome.map_err(ConnError::Mcp);
            }
        }
        Err(broken(format!(
            "{} sent no answer to the request",
            self.name
        )))
    }

    /// Reads server-sent events until the answer to `id`; other messages
    /// (progress, log messages, requests of older servers) are skipped.
    async fn read_events(&self, mut resp: reqwest::Response, id: u64) -> Result<Value, ConnError> {
        let mut parser = SseParser::default();
        let mut total = 0usize;
        while let Some(chunk) = resp.chunk().await.map_err(broken)? {
            total += chunk.len();
            if total > self.max {
                return Err(broken(format!(
                    "{} sent an event stream over {} KiB",
                    self.name,
                    self.max / 1024
                )));
            }
            for data in parser.push(&chunk) {
                let Ok(msg) = serde_json::from_str::<Value>(&data) else {
                    continue;
                };
                match classify(&msg) {
                    Some(Incoming::Response { id: got, outcome }) if got == json!(id) => {
                        return outcome.map_err(ConnError::Mcp);
                    }
                    Some(Incoming::Request { method, .. }) => {
                        // rust-soc offered no capabilities, so a request
                        // here is not answered.
                        tracing::debug!(server = %self.name, %method, "MCP server request ignored");
                    }
                    _ => {}
                }
            }
        }
        Err(broken(format!(
            "{} closed the event stream without an answer",
            self.name
        )))
    }

    pub async fn notify(&mut self, mode: &Mode, method: &str) -> Result<(), ConnError> {
        let body = json!({"jsonrpc": "2.0", "method": method});
        let resp = self.post(Some(mode), &body, method, &Value::Null).await?;
        let status = resp.status();
        if status.is_success() {
            Ok(())
        } else {
            Err(ConnError::Mcp(McpError::Http {
                status: status.as_u16(),
                body: String::new(),
            }))
        }
    }
}

/// Runs the token program (no shell, environment `PATH` and `HOME` only)
/// and returns the one line it prints.
async fn run_token_command(argv: &[String]) -> Result<String, String> {
    let (prog, args) = argv.split_first().ok_or("empty")?;
    let mut cmd = tokio::process::Command::new(prog);
    cmd.args(args)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    for k in ["PATH", "HOME"] {
        if let Some(v) = std::env::var_os(k) {
            cmd.env(k, v);
        }
    }
    let out = tokio::time::timeout(Duration::from_secs(30), cmd.output())
        .await
        .map_err(|_| "did not finish in 30 s".to_string())?
        .map_err(|e| format!("starting {prog}: {e}"))?;
    if !out.status.success() {
        // Its error text can help (expired sign-in); it holds no token.
        return Err(format!(
            "{prog} failed ({}): {}",
            out.status,
            cut(String::from_utf8_lossy(&out.stderr).trim(), 300)
        ));
    }
    let token = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if token.is_empty() || token.len() > 8192 || token.contains(['\n', '\r', ' ']) {
        return Err(format!("{prog} did not print one token"));
    }
    Ok(token)
}

/// Splits a server-sent event stream into the `data` of each event.
#[derive(Default)]
pub struct SseParser {
    buf: Vec<u8>,
    data: Vec<String>,
}

impl SseParser {
    pub fn push(&mut self, chunk: &[u8]) -> Vec<String> {
        self.buf.extend_from_slice(chunk);
        let mut events = Vec::new();
        while let Some(i) = self.buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = self.buf.drain(..=i).collect();
            let line = String::from_utf8_lossy(&line);
            let line = line.trim_end_matches(['\n', '\r']);
            if line.is_empty() {
                if !self.data.is_empty() {
                    events.push(self.data.join("\n"));
                    self.data.clear();
                }
            } else if let Some(d) = line.strip_prefix("data:") {
                self.data.push(d.strip_prefix(' ').unwrap_or(d).to_string());
            }
            // Comments (`:`), `event:`, `id:` and `retry:` lines are not
            // needed.
        }
        events
    }
}
