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
//!    placeholder). Both ends of the range must be in the arguments.
//! 2. The records are the array at `records` (a JSON pointer) in the tool's
//!    structured result, or in its text parsed as JSON. With `record`, each
//!    item's value at that pointer is the record (a string holding JSON,
//!    such as CloudTrail's `CloudTrailEvent`, is taken as it is). A result
//!    without that array counts as an empty page only when it holds no
//!    arrays or objects at all; otherwise the window is read again, so a
//!    renamed field cannot pass for "no records".
//! 3. While the result has a token at `next_token` (a string; anything else
//!    is an error), the tool is called again with it as `next_token_arg`.
//! 4. Each page's records go to the parser and the WAL; then their keys are
//!    kept as seen, so the overlap, a retry after a failed page and a split
//!    window do not store them twice. A record's key is its values at the
//!    `id` pointers (one or several, as typed JSON), or, without them, a
//!    hash of the whole record. A record that fails to parse is not marked.
//! 5. The cursor moves to a window's end once the window is read in full.
//!
//! A window with more than `max_pages` pages is split in half and read
//! again.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, SecondsFormat, Utc};
use serde::Deserialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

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
    /// JSON pointer(s) to what identifies an item, to skip records read
    /// again: one pointer, or several whose values together are unique
    /// (Cloud Logging: `["/logName", "/timestamp", "/insertId"]`).
    #[serde(default)]
    id: Option<IdSpec>,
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

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum IdSpec {
    One(String),
    Many(Vec<String>),
}

impl IdSpec {
    fn pointers(&self) -> Vec<String> {
        match self {
            IdSpec::One(p) => vec![p.clone()],
            IdSpec::Many(v) => v.clone(),
        }
    }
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

/// Keys kept as seen at most (the newest are kept); more means the overlap
/// holds more records than this, and some may be stored twice.
const MAX_SEEN: usize = 50_000;

/// A key longer than this is kept as its hash.
const MAX_KEY: usize = 200;

/// How a window's reading ended.
#[derive(Debug, PartialEq)]
enum WindowEnd {
    Done,
    /// More than `max_pages` pages: split it.
    TooManyPages,
    /// The server is stopping.
    Stopped,
}

fn hash_key(s: &str) -> String {
    let d = Sha256::digest(s.as_bytes());
    let hex: String = d[..16].iter().map(|b| format!("{b:02x}")).collect();
    format!("h:{hex}")
}

/// Whether a result without the records array can be an empty page: it
/// holds no arrays or objects (only a token, counts and the like).
fn looks_empty(v: &Value) -> bool {
    match v {
        Value::Object(m) => m.values().all(|x| !x.is_array() && !x.is_object()),
        Value::Null => true,
        _ => false,
    }
}

pub struct McpSource {
    name: String,
    opts: Options,
    parser: Arc<dyn Parser>,
    server: Arc<soc_mcp::Server>,
    /// The window now in use: halved when a window has too many pages.
    window: std::sync::Mutex<chrono::Duration>,
    ids: Vec<String>,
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
        let ids = opts.id.as_ref().map(IdSpec::pointers).unwrap_or_default();
        if opts.id.is_some() && ids.is_empty() {
            return Err(bad("id is an empty list".into()));
        }
        for (what, p) in [("records", &opts.records), ("record", &opts.record)]
            .into_iter()
            .chain(ids.iter().map(|p| ("id", p)))
            .chain(opts.next_token.iter().map(|p| ("next_token", p)))
        {
            if !pointer_ok(p) {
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
        if let Some(a) = &opts.next_token_arg
            && opts.arguments.contains_key(a)
        {
            return Err(bad(format!(
                "next_token_arg {a} is also in arguments: the page token would replace it"
            )));
        }
        let has = |marks: &[&str]| opts.arguments.values().any(|v| mentions(v, marks));
        if !has(&["{from}", "{from_epoch}"]) || !has(&["{to}", "{to_epoch}"]) {
            return Err(bad(
                "the arguments must hold both ends of the time range ({from} or {from_epoch}, \
                 and {to} or {to_epoch}): without them every poll, and every split window, \
                 reads the same records"
                    .into(),
            ));
        }
        let limits = [
            ("poll_interval_secs", opts.poll_interval_secs, 30, 86_400),
            ("lookback_hours", opts.lookback_hours, 0, 24 * 90),
            ("overlap_minutes", opts.overlap_minutes, 0, 1440),
            ("lag_minutes", opts.lag_minutes, 0, 1440),
            ("window_minutes", opts.window_minutes, 1, 1440),
            ("max_pages", opts.max_pages as u64, 1, 1000),
        ];
        for (what, v, lo, hi) in limits {
            if !(lo..=hi).contains(&v) {
                return Err(bad(format!("{what} must be {lo} to {hi}")));
            }
        }
        let window = chrono::Duration::minutes(opts.window_minutes as i64);
        Ok(Self {
            name: cfg.name.clone(),
            opts,
            parser,
            server,
            window: std::sync::Mutex::new(window),
            ids,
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

    /// Saves the seen keys, the newest `MAX_SEEN` of them.
    fn save_seen(&self, ctx: &SourceContext, seen: &mut BTreeMap<String, String>) -> Result<()> {
        if seen.len() > MAX_SEEN {
            tracing::warn!(source = %self.name, "more than {MAX_SEEN} records in the overlap; some may be stored twice");
            let mut all: Vec<(String, String)> = std::mem::take(seen).into_iter().collect();
            all.sort_by(|a, b| b.1.cmp(&a.1));
            all.truncate(MAX_SEEN);
            seen.extend(all);
        }
        ctx.checkpoints.set(
            &self.name,
            "seen",
            &serde_json::to_string(seen).expect("map serializes"),
        )
    }

    /// What identifies an item: its values at the `id` pointers, typed
    /// (`1` and `"1"` differ), or a hash of the whole item when there are
    /// none or one is missing, null or empty.
    fn key(&self, item: &Value) -> String {
        if !self.ids.is_empty() {
            let vals: Option<Vec<&Value>> = self
                .ids
                .iter()
                .map(|p| {
                    item.pointer(p)
                        .filter(|v| !v.is_null() && v.as_str() != Some(""))
                })
                .collect();
            if let Some(vals) = vals {
                let k = serde_json::to_string(&vals).expect("values serialize");
                return if k.len() <= MAX_KEY {
                    format!("i:{k}")
                } else {
                    hash_key(&k)
                };
            }
        }
        hash_key(&item.to_string())
    }

    fn records<'a>(&self, result: &'a Value) -> Result<&'a [Value]> {
        match result.pointer(&self.opts.records) {
            Some(Value::Array(a)) => Ok(a),
            // Cloud Logging leaves `entries` out of an empty page.
            None | Some(Value::Null) if looks_empty(result) => Ok(&[]),
            None | Some(Value::Null) => {
                let keys = result
                    .as_object()
                    .map(|m| m.keys().cloned().collect::<Vec<_>>().join(", "))
                    .unwrap_or_default();
                Err(IngestError::Other(format!(
                    "source {}: the result has no {:?} array (it has: {keys}); the window will be read again",
                    self.name, self.opts.records
                )))
            }
            Some(_) => Err(IngestError::Config(format!(
                "source {}: {:?} in the result is not an array",
                self.name, self.opts.records
            ))),
        }
    }

    fn next_token(&self, result: &Value) -> Result<Option<String>> {
        let Some(p) = &self.opts.next_token else {
            return Ok(None);
        };
        match result.pointer(p) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(t)) if t.is_empty() => Ok(None),
            Some(Value::String(t)) => Ok(Some(t.clone())),
            Some(v) => Err(IngestError::Other(format!(
                "source {}: the page token at {p:?} is {}, not a string; the window will be read again",
                self.name,
                soc_mcp_cut(&v.to_string())
            ))),
        }
    }

    /// Reads one window, page by page; each page's keys are added to
    /// `seen` once the WAL has its events. Returns the events sent and how
    /// the reading ended.
    async fn read_window(
        &self,
        ctx: &SourceContext,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        seen: &mut BTreeMap<String, String>,
    ) -> Result<(usize, WindowEnd)> {
        let at = to.to_rfc3339_opts(SecondsFormat::Secs, true);
        let mut token: Option<String> = None;
        let mut sent = 0;
        for page in 0..self.opts.max_pages {
            if page > 0 && ctx.shutdown.is_cancelled() {
                return Ok((sent, WindowEnd::Stopped));
            }
            let args = self.arguments(from, to, token.as_deref());
            let r = self
                .server
                .call(&self.opts.tool, args)
                .await
                .map_err(|e| match e {
                    // A mistake or a tool rust-soc will not call stops
                    // the source rather than retrying forever.
                    soc_mcp::McpError::Config(m)
                    | soc_mcp::McpError::NoToken(m)
                    | soc_mcp::McpError::NoTool(m)
                    | soc_mcp::McpError::Protocol(m)
                    | soc_mcp::McpError::Refused(m) => {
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
            let items = self.records(&result)?;
            // Checked before anything is stored, so a bad token cannot end
            // the window early.
            let next = self.next_token(&result)?;
            let mut events = Vec::new();
            let mut keys = HashSet::new();
            for (i, item) in items.iter().enumerate() {
                let key = self.key(item);
                if seen.contains_key(&key) || keys.contains(&key) {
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
                    Ok(ev) => {
                        events.extend(ev);
                        keys.insert(key);
                    }
                    // Not marked: a corrected record with the same id in
                    // the overlap is still read.
                    Err(e) => ctx.parse_failed(&format!("{}#{i}", self.opts.tool), &e.0, &text),
                }
            }
            sent += events.len();
            ctx.out.send(events).await?;
            // In the WAL now: a retry or a split window skips them.
            for k in keys {
                seen.insert(k, at.clone());
            }
            token = next;
            if token.is_none() {
                return Ok((sent, WindowEnd::Done));
            }
        }
        Ok((sent, WindowEnd::TooManyPages))
    }

    /// Reads up to `now - lag`. Returns events sent.
    pub async fn poll_once(&self, ctx: &SourceContext, now: DateTime<Utc>) -> Result<usize> {
        let overlap = chrono::Duration::minutes(self.opts.overlap_minutes as i64);
        let until = now - chrono::Duration::minutes(self.opts.lag_minutes as i64);
        let mut seen = self.load_seen(ctx);
        // Seen keys belong to one feed; a source that now reads another
        // server or tool starts them afresh.
        let feed = format!("{}/{}", self.opts.server, self.opts.tool);
        match ctx.checkpoints.get(&self.name, "feed") {
            Some(f) if f == feed => {}
            old => {
                if let Some(old) = old {
                    tracing::warn!(source = %self.name, was = %old, now = %feed, "source reads another feed; its seen records are forgotten, its position kept");
                    seen.clear();
                    self.save_seen(ctx, &mut seen)?;
                }
                ctx.checkpoints.set(&self.name, "feed", &feed)?;
            }
        }
        let cursor = match ctx
            .checkpoints
            .get(&self.name, "cursor")
            .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
        {
            Some(d) => d.with_timezone(&Utc),
            None => {
                // Fixed on the first poll, before any call, so failures
                // or a lag do not move the start of the backfill.
                let c = now - chrono::Duration::hours(self.opts.lookback_hours as i64);
                ctx.checkpoints.set(
                    &self.name,
                    "cursor",
                    &c.to_rfc3339_opts(SecondsFormat::Secs, true),
                )?;
                c
            }
        };
        let mut start = cursor - overlap;
        let full = chrono::Duration::minutes(self.opts.window_minutes as i64);
        let mut sent = 0;
        while start < until && !ctx.shutdown.is_cancelled() {
            let window = *self.window.lock().expect("window lock");
            let end = (start + window).min(until);
            let (n, how) = match self.read_window(ctx, start, end, &mut seen).await {
                Ok(x) => x,
                Err(e) => {
                    // Pages already stored are skipped on the retry.
                    self.save_seen(ctx, &mut seen)?;
                    return Err(e);
                }
            };
            sent += n;
            match how {
                WindowEnd::Done => {
                    // Forget keys the next overlap cannot return.
                    let keep_after = (end - overlap - chrono::Duration::hours(1))
                        .to_rfc3339_opts(SecondsFormat::Secs, true);
                    seen.retain(|_, at| *at >= keep_after);
                    self.save_seen(ctx, &mut seen)?;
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
                WindowEnd::Stopped => {
                    self.save_seen(ctx, &mut seen)?;
                    break;
                }
                WindowEnd::TooManyPages => {
                    self.save_seen(ctx, &mut seen)?;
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

fn mentions(v: &Value, marks: &[&str]) -> bool {
    match v {
        Value::String(s) => marks.iter().any(|p| s.contains(p)),
        Value::Array(a) => a.iter().any(|x| mentions(x, marks)),
        Value::Object(m) => m.values().any(|x| mentions(x, marks)),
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
