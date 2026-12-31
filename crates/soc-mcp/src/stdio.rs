//! The stdio transport: a child process, one JSON-RPC message per line.

use std::process::Stdio as StdioPipe;

use serde_json::{Value, json};
use soc_secrets::Secrets;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};

use crate::proto::{ConnError, Incoming, Mode, answer, classify_all, request};
use crate::{McpError, ServerConfig};

type Reader = BufReader<Box<dyn AsyncRead + Unpin + Send>>;
type Writer = Box<dyn AsyncWrite + Unpin + Send>;

pub struct Stdio {
    reader: Reader,
    writer: Writer,
    /// Killed when the connection is dropped.
    _child: Option<Child>,
    next_id: u64,
    max: usize,
}

fn broken(what: &str, e: impl std::fmt::Display) -> ConnError {
    ConnError::Broken(McpError::Transport(format!("{what}: {e}")))
}

impl Stdio {
    /// Starts the server program. Its environment is `PATH`, `HOME`, `env`
    /// and `env_secrets` only: never rust-soc's own (API keys, the master
    /// key). Standard error is logged.
    pub fn spawn(
        program: &str,
        args: &[String],
        cfg: &ServerConfig,
        secrets: &dyn Secrets,
        max: usize,
    ) -> crate::Result<Self> {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .env_clear()
            .stdin(StdioPipe::piped())
            .stdout(StdioPipe::piped())
            .stderr(StdioPipe::piped())
            .kill_on_drop(true);
        for k in ["PATH", "HOME"] {
            if let Some(v) = std::env::var_os(k) {
                cmd.env(k, v);
            }
        }
        cmd.envs(&cfg.env);
        for (var, secret) in &cfg.env_secrets {
            let v = secrets
                .get(secret)
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    McpError::NoToken(format!(
                        "server {}: secret {secret} (for {var}) is not set",
                        cfg.name
                    ))
                })?;
            cmd.env(var, v);
        }
        let mut child = cmd.spawn().map_err(|e| {
            McpError::Unreachable(format!("server {}: starting {program}: {e}", cfg.name))
        })?;
        let stdout = child.stdout.take().expect("piped");
        let stdin = child.stdin.take().expect("piped");
        let stderr = child.stderr.take().expect("piped");
        tokio::spawn(log_stderr(stderr, cfg.name.clone()));
        let mut s = Self::from_io(Box::new(stdout), Box::new(stdin), max);
        s._child = Some(child);
        Ok(s)
    }

    /// A connection over any pipe pair (tests).
    pub fn from_io(reader: Box<dyn AsyncRead + Unpin + Send>, writer: Writer, max: usize) -> Self {
        Self {
            reader: BufReader::new(reader),
            writer,
            _child: None,
            next_id: 0,
            max,
        }
    }

    async fn write(&mut self, msg: &Value) -> Result<(), ConnError> {
        let mut line = msg.to_string();
        line.push('\n');
        self.writer
            .write_all(line.as_bytes())
            .await
            .map_err(|e| broken("writing to the server", e))?;
        self.writer
            .flush()
            .await
            .map_err(|e| broken("writing to the server", e))
    }

    /// One line, at most `max` bytes; a longer one breaks the connection
    /// (its end cannot be found without reading it all).
    async fn read_line(&mut self) -> Result<Vec<u8>, ConnError> {
        let mut out = Vec::new();
        loop {
            let buf = self
                .reader
                .fill_buf()
                .await
                .map_err(|e| broken("reading from the server", e))?;
            if buf.is_empty() {
                return Err(broken("the server", "closed its output (it exited)"));
            }
            let (take, done) = match buf.iter().position(|&b| b == b'\n') {
                Some(i) => (i + 1, true),
                None => (buf.len(), false),
            };
            if out.len() + take > self.max + 1 {
                return Err(broken(
                    "the server",
                    format!("sent a message over {} KiB", self.max / 1024),
                ));
            }
            out.extend_from_slice(&buf[..take]);
            self.reader.consume(take);
            if done {
                return Ok(out);
            }
        }
    }

    /// Sends a request and reads until its answer. `mode` is `None` during
    /// the older handshake.
    pub async fn request(
        &mut self,
        mode: Option<&Mode>,
        method: &str,
        params: Value,
    ) -> Result<Value, ConnError> {
        self.next_id += 1;
        let id = self.next_id;
        self.write(&request(id, method, params)).await?;
        // 2026-07-28 servers may not send requests, nor may the client
        // answer them; older servers get an answer.
        let answers = mode.is_none_or(Mode::answers_requests);
        let mut skipped = 0;
        loop {
            let line = self.read_line().await?;
            let text = String::from_utf8_lossy(&line);
            if text.trim().is_empty() {
                continue;
            }
            let Ok(msg) = serde_json::from_str::<Value>(text.trim()) else {
                // Servers must write only messages to stdout; some print
                // a banner. Skip a few lines, not forever.
                skipped += 1;
                if skipped > 20 {
                    return Err(broken("the server", "writes text that is not JSON-RPC"));
                }
                continue;
            };
            let mut found = None;
            for m in classify_all(&msg) {
                match m {
                    Incoming::Response { id: got, outcome } if got == json!(id) => {
                        found = Some(outcome);
                    }
                    Incoming::Request { id, method } if answers => {
                        tracing::debug!(%method, "MCP server request refused");
                        self.write(&answer(&id, &method)).await?;
                    }
                    Incoming::Request { method, .. } => {
                        tracing::debug!(%method, "MCP server request dropped (2026-07-28)");
                    }
                    // Late answers to timed-out requests never happen (the
                    // connection is dropped on a timeout); notifications
                    // and anything else are skipped.
                    _ => {}
                }
            }
            if let Some(outcome) = found {
                return outcome.map_err(ConnError::Mcp);
            }
        }
    }

    pub async fn notify(&mut self, method: &str) -> Result<(), ConnError> {
        self.write(&json!({"jsonrpc": "2.0", "method": method}))
            .await
    }
}

/// Logs a server's standard error at debug level: at most 200 lines of
/// at most 300 bytes each, read in fixed-size pieces so a line without an
/// end cannot fill memory. The rest is read and thrown away.
async fn log_stderr(mut stderr: impl AsyncRead + Unpin, name: String) {
    const LINE: usize = 300;
    let mut buf = [0u8; 4096];
    let mut line = Vec::with_capacity(LINE);
    let mut logged = 0usize;
    let flush = |line: &mut Vec<u8>, logged: &mut usize| {
        if *logged < 200 && !line.is_empty() {
            tracing::debug!(server = %name, "MCP server: {}", String::from_utf8_lossy(line));
            *logged += 1;
        }
        line.clear();
    };
    while let Ok(n) = stderr.read(&mut buf).await {
        if n == 0 {
            break;
        }
        for &b in &buf[..n] {
            if b == b'\n' {
                flush(&mut line, &mut logged);
            } else if line.len() < LINE && logged < 200 {
                line.push(b);
            }
        }
    }
    flush(&mut line, &mut logged);
}
