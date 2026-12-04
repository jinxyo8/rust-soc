//! Polls a tool of an MCP server (`[[mcp.servers]]`) for log records: Google
//! Cloud Logging's `list_log_entries`, AWS CloudTrail's `lookup_events`, or
//! any tool that takes a time range and returns records as JSON.
//!
//! How it reads:
//!
//! 1. Each poll covers `[cursor - overlap, now - lag)` in windows of at most
//!    `window_minutes`. The arguments in config are filled in for each
//!    window: `{from}` and `{to}` become RFC 3339 times, `{from_epoch}` and
//!    `{to_epoch}` seconds since 1970 (a number when the whole value is the
//!    placeholder).
//! 2. The records are the array at `records` (a JSON pointer) in the tool's
//!    structured result, or in its text parsed as JSON. With `record`, each
//!    item's value at that pointer is the record (a string holding JSON,
//!    such as CloudTrail's `CloudTrailEvent`, is taken as it is).
//! 3. While the result has a token at `next_token`, the tool is called again
//!    with it as `next_token_arg`.
//! 4. Records go to the parser and the WAL; then their ids (`id`) are kept
//!    as seen, so the overlap does not store them twice, and the cursor
//!    moves to the window's end.
//!
//! A window with more than `max_pages` pages is split in half and read
//! again (records already stored are skipped by id).

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{Map, Value};

use crate::parsers::Parser;
use crate::registry::{BuildEnv, SourceConfig};
use crate::{IngestError, Result, Source, SourceContext};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Options {
    /// The `[[mcp.servers]]` entry.
    server: String,
    tool: String,
    #[serde(default)]
    arguments: Map<String, Value>,
    parser: String,
    /// JSON pointer to the array of records in the result ("" = the
    /// result itself).
    #[serde(default)]
    records: String,
    /// JSON pointer to the record within each item ("" = the item).
    #[serde(default)]
    record: String,
    /// JSON pointer to a unique id within each item, to skip records read
    /// again in the overlap.
    #[serde(default)]
    id: Option<String>,
    /// JSON pointer to the next page's token in the result.
    #[serde(default)]
    next_token: Option<String>,
    /// Argument that takes that token.
    #[serde(default)]
    next_token_arg: Option<String>,
    #[serde(default = "default_interval")]
    poll_interval_secs: u64,
    /// How far back the first poll reads.
    #[serde(default = "default_lookback")]
    lookback_hours: u64,
    #[serde(default = "default_overlap")]
    overlap_minutes: u64,
    /// Records reach the provider's API some minutes after they happen.
    #[serde(default = "default_lag")]
    lag_minutes: u64,
    #[serde(default = "default_window")]
    window_minutes: u64,
    #[serde(default = "default_pages")]
    max_pages: usize,
}

fn default_interval() -> u64 {
    300
}
fn default_lookback() -> u64 {
    24
}
fn default_overlap() -> u64 {
    15
}
fn default_lag() -> u64 {
    5
}
fn default_window() -> u64 {
    60
}
fn default_pages() -> usize {
    50
}

/// Ids kept as seen at most; more means the overlap holds more records
/// than this, and some may be stored twice.
const MAX_SEEN: usize = 50_000;

pub struct McpSource {
    name: String,
    opts: Options,
    parser: Arc<dyn Parser>,
    server: Arc<soc_mcp::Server>,
    /// The window now in use: halved when a window has too many pages.
    window: std::sync::Mutex<chrono::Duration>,
}

pub(crate) fn build(cfg: &SourceConfig, env: &BuildEnv) -> Result<Arc<dyn Source>> {
    Ok(Arc::new(McpSource::from_config(cfg, env)?))
}

fn pointer_ok(p: &str) -> bool {
    p.is_empty() || p.starts_with('/')
}

impl McpSource {
    pub fn from_config(cfg: &SourceConfig, env: &BuildEnv) -> Result<Self> {
        let opts: Options = cfg.options()?;
        let bad = |m: String| IngestError::Config(format!("source {}: {m}", cfg.name));
        let server = env
            .mcp
            .get(&opts.server)
            .ok_or_else(|| bad(format!("no [[mcp.servers]] entry named {:?}", opts.server)))?;
        if !server.config().tools.contains(&opts.tool) {
            return Err(bad(format!(
                "tool {} is not in the `tools` of MCP server {}",
                opts.tool, opts.server
            )));
        }
        let parser = env
            .parsers
            .get(&opts.parser)
            .ok_or_else(|| bad(format!("unknown parser {}", opts.parser)))?;
        for (what, p) in [
            ("records", Some(&opts.records)),
            ("record", Some(&opts.record)),
            ("id", opts.id.as_ref()),
            ("next_token", opts.next_token.as_ref()),
        ] {
            if let Some(p) = p
                && !pointer_ok(p)
            {
                return Err(bad(format!(
                    "{what} must be a JSON pointer such as \"/entries\""
                )));
            }
        }
        if opts.next_token.is_some() != opts.next_token_arg.is_some() {
            return Err(bad(
                "set both next_token and next_token_arg, or neither".into()
            ));
        }
        if !opts.arguments.values().any(mentions_time) {
            return Err(bad(
                "no argument holds {from} or {to}: every poll would read the same records".into(),
            ));
        }
        if opts.window_minutes == 0 || opts.max_pages == 0 || opts.poll_interval_secs < 30 {
            return Err(bad(
                "window_minutes and max_pages must be at least 1, poll_interval_secs at least 30"
                    .into(),
            ));
        }
        let window = chrono::Duration::minutes(opts.window_minutes as i64);
        Ok(Self {
            name: cfg.name.clone(),
            opts,
            parser,
            server,
            window: std::sync::Mutex::new(window),
        })
    }

    fn arguments(
        &self,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        token: Option<&str>,
    ) -> Map<String, Value> {
        let mut args: Map<String, Value> = self
            .opts
            .arguments
            .iter()
            .map(|(k, v)| (k.clone(), fill(v, from, to)))
            .collect();
        if let (Some(arg), Some(t)) = (&self.opts.next_token_arg, token) {
            args.insert(arg.clone(), Value::String(t.to_string()));
        }
        args
    }

    fn load_seen(&self, ctx: &SourceContext) -> BTreeMap<String, String> {
        ctx.checkpoints
            .get(&self.name, "seen")
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    /// Reads one window. `Ok(None)` when it has more than `max_pages`
    /// pages (nothing is marked done; the caller splits it).
    async fn read_window(
        &self,
        ctx: &SourceContext,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        seen: &mut BTreeMap<String, String>,
    ) -> Result<Option<usize>> {
        let mut token: Option<String> = None;
        let mut sent = 0;
        let mut new_ids = Vec::new();
        for _ in 0..self.opts.max_pages {
            let args = self.arguments(from, to, token.as_deref());
            let r = self
                .server
                .call(&self.opts.tool, args)
                .await
                .map_err(|e| match e {
                    // A mistake or a tool rust-soc will not call stops
                    // the source rather than retrying forever.
                    soc_mcp::McpError::Config(m) | soc_mcp::McpError::Refused(m) => {
                        IngestError::Config(format!("MCP {}: {m}", self.opts.server))
                    }
                    e => IngestError::Other(format!("MCP {}: {e}", self.opts.server)),
                })?;
            if r.is_error {
                return Err(IngestError::Other(format!(
                    "MCP {}.{}: the tool failed: {}",
                    self.opts.server,
                    self.opts.tool,
                    soc_mcp_cut(&r.text)
                )));
            }
            let Some(result) = r.json() else {
                return Err(IngestError::Other(format!(
                    "MCP {}.{}: the result is not JSON: {}",
                    self.opts.server,
                    self.opts.tool,
                    soc_mcp_cut(&r.text)
                )));
            };
            ctx.metrics
                .bytes
                .fetch_add(result.to_string().len() as u64, Ordering::Relaxed);
            let items = match result.pointer(&self.opts.records) {
                Some(Value::Array(a)) => a.clone(),
                // An empty page often leaves the array out.
                None | Some(Value::Null) => Vec::new(),
                Some(_) => {
                    return Err(IngestError::Config(format!(
                        "source {}: {:?} in the result is not an array",
                        self.name, self.opts.records
                    )));
                }
            };
            let mut events = Vec::new();
            for (i, item) in items.iter().enumerate() {
                let id = self
                    .opts
                    .id
                    .as_deref()
                    .and_then(|p| item.pointer(p))
                    .map(|v| match v {
                        Value::String(s) => s.clone(),
                        v => v.to_string(),
                    });
                if let Some(id) = &id
                    && (seen.contains_key(id) || new_ids.contains(id))
                {
                    continue;
                }
                let text = match item.pointer(&self.opts.record) {
                    Some(Value::String(s)) => s.clone(),
                    Some(v) => v.to_string(),
                    None => {
                        ctx.parse_failed(
                            &format!("{}#{i}", self.opts.tool),
                            &format!("no {:?} in the item", self.opts.record),
                            &item.to_string(),
                        );
                        continue;
                    }
                };
                match self.parser.parse(&self.name, &text) {
                    Ok(ev) => events.extend(ev),
                    Err(e) => ctx.parse_failed(&format!("{}#{i}", self.opts.tool), &e.0, &text),
                }
                if let Some(id) = id {
                    new_ids.push(id);
                }
            }
            sent += events.len();
            ctx.out.send(events).await?;
            token = self
                .opts
                .next_token
                .as_deref()
                .and_then(|p| result.pointer(p))
                .and_then(Value::as_str)
                .filter(|t| !t.is_empty())
                .map(str::to_string);
            if token.is_none() {
                // Seen only once the WAL has the events.
                let at = to.to_rfc3339_opts(SecondsFormat::Secs, true);
                for id in new_ids {
                    seen.insert(id, at.clone());
                }
                return Ok(Some(sent));
            }
        }
        // Too many pages: what was read is stored, but the window is not
        // done. Its ids are kept so a re-read skips them.
        let at = to.to_rfc3339_opts(SecondsFormat::Secs, true);
        for id in new_ids {
            seen.insert(id, at.clone());
        }
        Ok(None)
    }

    /// Reads up to `now - lag`. Returns events sent.
    pub async fn poll_once(&self, ctx: &SourceContext, now: DateTime<Utc>) -> Result<usize> {
        let overlap = chrono::Duration::minutes(self.opts.overlap_minutes as i64);
        let until = now - chrono::Duration::minutes(self.opts.lag_minutes as i64);
        let cursor = ctx
            .checkpoints
            .get(&self.name, "cursor")
            .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(|| now - chrono::Duration::hours(self.opts.lookback_hours as i64));
        let mut start = cursor - overlap;
        let mut seen = self.load_seen(ctx);
        let full = chrono::Duration::minutes(self.opts.window_minutes as i64);
        let mut sent = 0;
        while start < until && !ctx.shutdown.is_cancelled() {
            let window = *self.window.lock().expect("window lock");
            let end = (start + window).min(until);
            match self.read_window(ctx, start, end, &mut seen).await? {
                Some(n) => {
                    sent += n;
                    // Forget ids the next overlap cannot return.
                    let keep_after = (end - overlap - chrono::Duration::hours(1))
                        .to_rfc3339_opts(SecondsFormat::Secs, true);
                    seen.retain(|_, at| *at >= keep_after);
                    if seen.len() > MAX_SEEN {
                        tracing::warn!(source = %self.name, "more than {MAX_SEEN} records in the overlap; some may be stored twice");
                        let drop: Vec<String> =
                            seen.keys().take(seen.len() - MAX_SEEN).cloned().collect();
                        for k in drop {
                            seen.remove(&k);
                        }
                    }
                    ctx.checkpoints.set(
                        &self.name,
                        "seen",
                        &serde_json::to_string(&seen).expect("map serializes"),
                    )?;
                    // Never move back: the overlap re-reads the start.
                    if end > cursor {
                        ctx.checkpoints.set(
                            &self.name,
                            "cursor",
                            &end.to_rfc3339_opts(SecondsFormat::Secs, true),
                        )?;
                    }
                    start = end;
                    let mut w = self.window.lock().expect("window lock");
                    *w = (*w * 2).min(full);
                }
                None => {
                    ctx.checkpoints.set(
                        &self.name,
                        "seen",
                        &serde_json::to_string(&seen).expect("map serializes"),
                    )?;
                    let mut w = self.window.lock().expect("window lock");
                    if *w <= chrono::Duration::minutes(1) {
                        return Err(IngestError::Other(format!(
                            "one minute from {start} has more than {} pages; raise max_pages",
                            self.opts.max_pages
                        )));
                    }
                    *w = (*w / 2).max(chrono::Duration::minutes(1));
                    tracing::info!(source = %self.name, window_secs = w.num_seconds(), "window had too many pages; reading smaller windows");
                }
            }
        }
        Ok(sent)
    }
}

fn soc_mcp_cut(s: &str) -> String {
    let t: String = s.chars().take(300).collect();
    if t.len() < s.len() {
        format!("{t}…")
    } else {
        t
    }
}

fn mentions_time(v: &Value) -> bool {
    match v {
        Value::String(s) => ["{from}", "{to}", "{from_epoch}", "{to_epoch}"]
            .iter()
            .any(|p| s.contains(p)),
        Value::Array(a) => a.iter().any(mentions_time),
        Value::Object(m) => m.values().any(mentions_time),
        _ => false,
    }
}

/// Fills the time placeholders in string values.
fn fill(v: &Value, from: DateTime<Utc>, to: DateTime<Utc>) -> Value {
    match v {
        Value::String(s) => {
            match s.as_str() {
                "{from_epoch}" => return Value::from(from.timestamp()),
                "{to_epoch}" => return Value::from(to.timestamp()),
                _ => {}
            }
            Value::String(
                s.replace("{from}", &from.to_rfc3339_opts(SecondsFormat::Secs, true))
                    .replace("{to}", &to.to_rfc3339_opts(SecondsFormat::Secs, true))
                    .replace("{from_epoch}", &from.timestamp().to_string())
                    .replace("{to_epoch}", &to.timestamp().to_string()),
            )
        }
        Value::Array(a) => Value::Array(a.iter().map(|x| fill(x, from, to)).collect()),
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, x)| (k.clone(), fill(x, from, to)))
                .collect(),
        ),
        v => v.clone(),
    }
}

#[async_trait]
impl Source for McpSource {
    fn name(&self) -> &str {
        &self.name
    }

    async fn run(&self, ctx: SourceContext) -> Result<()> {
        let every = Duration::from_secs(self.opts.poll_interval_secs);
        tracing::info!(source = %self.name, server = %self.opts.server, tool = %self.opts.tool, "MCP source polling");
        loop {
            match self.poll_once(&ctx, Utc::now()).await {
                Ok(_) => {}
                // A tool that changes things, a missing secret or a wrong
                // pointer will not fix itself.
                Err(e @ IngestError::Config(_)) => return Err(e),
                Err(e) => {
                    ctx.metrics.errors.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(source = %self.name, error = %e, "MCP poll failed; will retry");
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(every) => {}
                _ = ctx.shutdown.cancelled() => return Ok(()),
            }
        }
    }
}

#[cfg(test)]
mod tests;
