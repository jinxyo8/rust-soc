//! The Streamable HTTP transport: one POST per message; the answer comes
//! back as JSON or as a server-sent event stream.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use reqwest::header::{ACCEPT, CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use serde_json::{Value, json};
use soc_secrets::Secrets;
use tokio::io::AsyncReadExt;

use crate::proto::{
    ConnError, Incoming, Mode, PROTOCOL_VERSION, answer, classify_all, cut, request,
};
use crate::{McpError, ServerConfig};

/// A token and when `token_command` printed it.
pub(crate) type Token = (String, Instant);

enum Auth {
    None,
    Secret(String),
    Command {
        argv: Vec<String>,
        refresh: Duration,
        token: Option<Token>,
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
    timeout_secs: u64,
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
        token: Option<Token>,
    ) -> crate::Result<Self> {
        let mut builder = reqwest::Client::builder()
            // A redirect would carry the token to another address.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(cfg.timeout_secs))
            .user_agent(concat!("rust-soc/", env!("CARGO_PKG_VERSION")));
        let parsed = url::Url::parse(url).map_err(|e| McpError::Config(format!("url: {e}")))?;
        let port = parsed.port_or_known_default().unwrap_or(80);
        let loopback = match parsed.host() {
            Some(url::Host::Ipv4(ip)) => ip.is_loopback(),
            Some(url::Host::Ipv6(ip)) => ip.is_loopback(),
            Some(url::Host::Domain(d)) => {
                d == "localhost" || (cfg.allow_docker_host && d == crate::DOCKER_HOST)
            }
            None => false,
        };
        if loopback {
            // A server on this machine is reached directly: a proxy from
            // the environment (HTTP_PROXY) would carry the token, in clear
            // text for http://, to another machine. And `localhost` is
            // this machine, whatever the resolver says.
            builder = builder.no_proxy().resolve(
                "localhost",
                SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            );
        }
        let client = builder
            .build()
            .map_err(|e| McpError::Transport(e.to_string()))?;
        let auth = match (&cfg.token_secret, cfg.token_command.is_empty()) {
            (Some(s), _) => Auth::Secret(s.clone()),
            (None, false) => Auth::Command {
                argv: cfg.token_command.clone(),
                refresh: Duration::from_secs(cfg.token_refresh_minutes * 60),
                token,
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
            timeout_secs: cfg.timeout_secs,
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
                        ConnError::Broken(McpError::NoToken(format!(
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
                    ConnError::Broken(McpError::TokenCommand(format!(
                        "server {}: token_command: {e}",
                        self.name
                    )))
                })?;
                *token = Some((t.clone(), Instant::now()));
                Ok(Some(t))
            }
        }
    }

    fn headers(
        &self,
        mode: Option<&Mode>,
        method: &str,
        params: &Value,
        extra: &[(String, String)],
    ) -> HeaderMap {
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
            if !method.is_empty()
                && let Ok(v) = HeaderValue::from_str(method)
            {
                h.insert("mcp-method", v);
            }
            if let Some(v) = params
                .get("name")
                .and_then(Value::as_str)
                .and_then(|n| HeaderValue::from_str(&header_value(n)).ok())
            {
                h.insert("mcp-name", v);
            }
            // Arguments a tool mirrors into headers (`x-mcp-header`).
            for (name, value) in extra {
                if let (Ok(k), Ok(v)) = (
                    HeaderName::from_bytes(format!("mcp-param-{name}").as_bytes()),
                    HeaderValue::from_str(value),
                ) {
                    h.insert(k, v);
                }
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
        extra: &[(String, String)],
    ) -> Result<reqwest::Response, ConnError> {
        for attempt in 0..2 {
            let mut req = self
                .client
                .post(&self.url)
                .headers(self.headers(mode, method, params, extra))
                .body(body.to_string());
            if let Some(t) = self.token(attempt == 1).await? {
                req = req.bearer_auth(t);
            }
            let resp = req.send().await.map_err(|e| {
                if e.is_timeout() {
                    return ConnError::Broken(McpError::Timeout(self.timeout_secs));
                }
                // reqwest errors name the URL, never the token.
                let text = format!("reaching {}: {e}", self.name);
                ConnError::Broken(if e.is_connect() {
                    McpError::Unreachable(text)
                } else {
                    McpError::Transport(text)
                })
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
        extra: &[(String, String)],
    ) -> Result<Value, ConnError> {
        self.next_id += 1;
        let id = self.next_id;
        let body = request(id, method, params.clone());
        let resp = self.post(mode, &body, method, &params, extra).await?;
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
                && let Some(e) = classify_all(&msg).into_iter().find_map(|m| match m {
                    Incoming::Response {
                        outcome: Err(e @ McpError::Rpc { .. }),
                        ..
                    } => Some(e),
                    _ => None,
                })
            {
                return Err(ConnError::Mcp(e));
            }
            return Err(ConnError::Mcp(McpError::Http {
                status: status.as_u16(),
                body: cut(String::from_utf8_lossy(&body).trim(), 300),
            }));
        }
        if is_sse {
            return self.read_events(resp, id, mode).await;
        }
        let body = self.read_body(resp).await?;
        let msg: Value = serde_json::from_slice(&body)
            .map_err(|e| broken(format!("{} sent JSON that does not parse: {e}", self.name)))?;
        let single = !msg.is_array();
        for m in classify_all(&msg) {
            if let Incoming::Response { id: got, outcome } = m {
                // The body answers our one request; an error the server
                // could not tie to it carries a null id (JSON-RPC 2.0).
                if got == json!(id) || (single && got.is_null() && outcome.is_err()) {
                    return outcome.map_err(ConnError::Mcp);
                }
            }
        }
        Err(broken(format!(
            "{} sent no answer to the request",
            self.name
        )))
    }

    /// Sends a message that is not a request (an answer to an older
    /// server's `ping`), expecting 202.
    async fn reply(&mut self, mode: Option<&Mode>, msg: &Value) -> Result<(), ConnError> {
        let resp = self.post(mode, msg, "", &Value::Null, &[]).await?;
        if !resp.status().is_success() {
            tracing::debug!(server = %self.name, status = %resp.status(), "MCP answer to a server request refused");
        }
        Ok(())
    }

    /// Reopens an older server's event stream after it closed it before the
    /// answer (2025-11-25 servers may, sending an event id to resume from).
    async fn resume(
        &mut self,
        mode: Option<&Mode>,
        last: &str,
    ) -> Result<reqwest::Response, ConnError> {
        let mut h = self.headers(mode, "", &Value::Null, &[]);
        h.remove(CONTENT_TYPE);
        h.insert(ACCEPT, HeaderValue::from_static("text/event-stream"));
        if let Ok(v) = HeaderValue::from_str(last) {
            h.insert("last-event-id", v);
        }
        let mut req = self.client.get(&self.url).headers(h);
        if let Some(t) = self.token(false).await? {
            req = req.bearer_auth(t);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| broken(format!("reaching {}: {e}", self.name)))?;
        if !resp.status().is_success() {
            return Err(broken(format!(
                "{} refused to resume its event stream (HTTP {})",
                self.name,
                resp.status().as_u16()
            )));
        }
        Ok(resp)
    }

    /// Reads server-sent events until the answer to `id`; notifications are
    /// skipped, requests of older servers answered (only `ping` gets a
    /// result) and those of 2026-07-28 servers, which may not send any,
    /// dropped.
    async fn read_events(
        &mut self,
        mut resp: reqwest::Response,
        id: u64,
        mode: Option<&Mode>,
    ) -> Result<Value, ConnError> {
        let mut parser = SseParser::default();
        let mut total = 0usize;
        let legacy = matches!(mode, Some(Mode::Session(_)));
        let mut resumed = 0;
        loop {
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
                    for m in classify_all(&msg) {
                        match m {
                            Incoming::Response { id: got, outcome } if got == json!(id) => {
                                return outcome.map_err(ConnError::Mcp);
                            }
                            Incoming::Request { id: rid, method } if legacy => {
                                tracing::debug!(server = %self.name, %method, "MCP server request refused");
                                self.reply(mode, &answer(&rid, &method)).await?;
                            }
                            Incoming::Request { method, .. } => {
                                tracing::debug!(server = %self.name, %method, "MCP server request dropped (2026-07-28)");
                            }
                            _ => {}
                        }
                    }
                }
            }
            match parser.last_id.clone() {
                Some(last) if legacy && resumed < 5 => {
                    resumed += 1;
                    let wait = parser.retry_ms.unwrap_or(1000).min(5000);
                    tokio::time::sleep(Duration::from_millis(wait)).await;
                    resp = self.resume(mode, &last).await?;
                    parser.restart();
                }
                _ => {
                    return Err(broken(format!(
                        "{} closed the event stream without an answer",
                        self.name
                    )));
                }
            }
        }
    }

    pub async fn notify(&mut self, mode: &Mode, method: &str) -> Result<(), ConnError> {
        let body = json!({"jsonrpc": "2.0", "method": method});
        let resp = self
            .post(Some(mode), &body, method, &Value::Null, &[])
            .await?;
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

/// A header value as 2026-07-28 encodes it: as is when it is plain
/// printable ASCII, else `=?base64?…?=` of its UTF-8 bytes.
pub fn header_value(s: &str) -> String {
    let plain = s.bytes().all(|b| (0x20..0x7f).contains(&b))
        && s.trim() == s
        && !(s.starts_with("=?base64?") && s.ends_with("?="));
    if plain {
        s.to_string()
    } else {
        format!(
            "=?base64?{}?=",
            base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
        )
    }
}

/// Largest token a token program may print.
const MAX_TOKEN: usize = 8192;

/// Runs the token program (no shell, environment `PATH` and `HOME` only)
/// and returns the one line it prints. Its error output is not read: it is
/// not shown to anyone (it could end up in an AI prompt), so a failure
/// names only the exit status.
pub(crate) async fn run_token_command(argv: &[String]) -> Result<String, String> {
    let (prog, args) = argv.split_first().ok_or("empty")?;
    let mut cmd = tokio::process::Command::new(prog);
    cmd.args(args)
        .env_clear()
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    for k in ["PATH", "HOME"] {
        if let Some(v) = std::env::var_os(k) {
            cmd.env(k, v);
        }
    }
    let mut child = cmd.spawn().map_err(|e| format!("starting {prog}: {e}"))?;
    let mut stdout = child.stdout.take().expect("piped");
    let run = async {
        let mut out = Vec::new();
        // Never more than the limit in memory; a longer output kills it.
        let read = (&mut stdout)
            .take(MAX_TOKEN as u64 + 1)
            .read_to_end(&mut out)
            .await;
        if read.is_err() || out.len() > MAX_TOKEN {
            return Err(format!("{prog} did not print one token"));
        }
        let status = child.wait().await.map_err(|e| format!("{prog}: {e}"))?;
        Ok((status, out))
    };
    let (status, out) = tokio::time::timeout(Duration::from_secs(30), run)
        .await
        .map_err(|_| format!("{prog} did not finish in 30 s"))??;
    if !status.success() {
        return Err(format!(
            "{prog} failed ({status}); run it by hand as the rust-soc user to see why"
        ));
    }
    let token = String::from_utf8_lossy(&out).trim().to_string();
    if token.is_empty() || token.contains(['\n', '\r', ' ']) {
        return Err(format!("{prog} did not print one token"));
    }
    Ok(token)
}

/// Splits a server-sent event stream into the `data` of each event, as the
/// HTML standard describes: lines end in CR, LF or CRLF, a byte order mark
/// may start the stream, and the last event id and retry time are kept.
#[derive(Default)]
pub struct SseParser {
    buf: Vec<u8>,
    data: Vec<String>,
    started: bool,
    /// The last line ended in CR; an LF right after it is part of it.
    after_cr: bool,
    pub last_id: Option<String>,
    pub retry_ms: Option<u64>,
}

impl SseParser {
    /// For a resumed stream: the event id and retry time are kept.
    pub fn restart(&mut self) {
        self.buf.clear();
        self.data.clear();
        self.started = false;
        self.after_cr = false;
    }

    pub fn push(&mut self, chunk: &[u8]) -> Vec<String> {
        self.buf.extend_from_slice(chunk);
        if !self.started {
            if self.buf.len() < 3 && b"\xEF\xBB\xBF".starts_with(&self.buf) {
                return Vec::new();
            }
            if self.buf.starts_with(b"\xEF\xBB\xBF") {
                self.buf.drain(..3);
            }
            self.started = true;
        }
        let mut events = Vec::new();
        loop {
            if self.after_cr {
                match self.buf.first() {
                    None => break,
                    Some(b'\n') => {
                        self.buf.remove(0);
                    }
                    Some(_) => {}
                }
                self.after_cr = false;
            }
            let Some(i) = self.buf.iter().position(|&b| b == b'\n' || b == b'\r') else {
                break;
            };
            self.after_cr = self.buf[i] == b'\r';
            let line: Vec<u8> = self.buf.drain(..=i).collect();
            let line = String::from_utf8_lossy(&line[..i]).into_owned();
            self.line(&line, &mut events);
        }
        events
    }

    fn line(&mut self, line: &str, events: &mut Vec<String>) {
        if line.is_empty() {
            if !self.data.is_empty() {
                events.push(self.data.join("\n"));
                self.data.clear();
            }
            return;
        }
        if line.starts_with(':') {
            return;
        }
        let (field, value) = match line.split_once(':') {
            Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
            None => (line, ""),
        };
        match field {
            "data" => self.data.push(value.to_string()),
            "id" if !value.contains('\0') => self.last_id = Some(value.to_string()),
            "retry" => {
                if let Ok(ms) = value.parse() {
                    self.retry_ms = Some(ms);
                }
            }
            _ => {}
        }
    }
}
