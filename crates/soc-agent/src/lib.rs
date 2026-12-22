//! Collection agent.
//!
//! `soc-agent` runs on the hosts whose logs you want. It follows files
//! (`/var/log/auth.log`, `/var/log/nginx/access.log*`, ...) like `tail -F`,
//! sends new lines in batches to an HTTP source on the rust-soc server
//! (`POST /api/v1/ingest/{source}` with the source's token), and remembers
//! how far it got in each file.
//!
//! Delivery is at least once: the server answers only after the events are in
//! its write-ahead log, and the agent moves its saved position forward only
//! after that answer. If the agent stops between the two, those lines are sent
//! again. Rotated files are read to the end before they are let go, truncated
//! files are read again from the start, and new files matching a pattern are
//! picked up on the next poll.
//!
//! Unix only: files are told apart by device and inode.

use std::collections::{BTreeMap, HashMap};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

#[cfg(test)]
mod tests;

/// Agent configuration (TOML).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Server base URL, e.g. `https://soc.example.com`.
    pub server: String,
    /// Where positions are kept.
    #[serde(default = "default_state")]
    pub state_file: PathBuf,
    #[serde(default = "default_poll_ms")]
    pub poll_interval_ms: u64,
    /// Lines per request at most.
    #[serde(default = "default_max_lines")]
    pub max_lines: usize,
    /// Bytes per request at most (the server takes up to 2 MB).
    #[serde(default = "default_max_bytes")]
    pub max_bytes: usize,
    /// Longer lines are cut to this many bytes.
    #[serde(default = "default_max_line")]
    pub max_line_bytes: usize,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// Allow `http://` to a server that is not on this host. Tokens then
    /// travel in clear text; use only on a network you trust.
    #[serde(default)]
    pub allow_insecure_http: bool,
    /// The host name put on audit records that name none, for
    /// `format = "auditd"` inputs. auditd writes `node=` only when
    /// `name_format` is set in auditd.conf (the default is `NONE`), and
    /// without it the server cannot tell which machine ran a command, so
    /// rules grouped by host never fire. Default: this machine's name.
    #[serde(default)]
    pub host: Option<String>,
    pub inputs: Vec<Input>,
}

fn default_state() -> PathBuf {
    "soc-agent.state.json".into()
}
fn default_poll_ms() -> u64 {
    1000
}
fn default_max_lines() -> usize {
    1000
}
fn default_max_bytes() -> usize {
    1024 * 1024
}
fn default_max_line() -> usize {
    64 * 1024
}
fn default_timeout() -> u64 {
    30
}

/// Files that go to one HTTP source on the server.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    /// The HTTP source's name on the server; its parser reads the lines.
    pub source: String,
    /// File paths; `*`, `?` and `[...]` patterns allowed.
    pub paths: Vec<String>,
    /// Environment variable holding the source's token.
    #[serde(default)]
    pub token_env: Option<String>,
    /// Read files found at first start from the beginning instead of the end.
    #[serde(default)]
    pub from_beginning: bool,
    /// Paths to leave out, as patterns on the full path or the file name
    /// (`*.1`, `/var/log/nginx/error*`). Compressed files (`.gz`, `.bz2`,
    /// `.xz`, `.zst`, `.zip`, `.lz4`) are always left out.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// How lines are sent. `auditd` joins the records of one audit event
    /// (same `msg=audit(time:serial)`) into one line, for the server's
    /// `auditd` parser.
    #[serde(default)]
    pub format: Format,
}

/// How an input's lines are sent.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    /// One line, one record.
    #[default]
    Lines,
    /// `/var/log/audit/audit.log`: the records of one event on one line.
    Auditd,
}

/// Joins the records of one audit event (separated by 0x1E).
const AUDIT_RECORD_SEPARATOR: char = '\u{1e}';

/// The event stamp of an audit record: `audit(1796180520.101:9911)`, with
/// the `node=` prefix if any, so two hosts' events never merge.
fn audit_stamp(line: &str) -> Option<(&str, &str)> {
    let node = line
        .strip_prefix("node=")
        .and_then(|n| n.split(' ').next())
        .unwrap_or("");
    let i = line.find("msg=audit(")?;
    let rest = &line[i + 4..];
    let end = rest.find(')')?;
    Some((node, &rest[..=end]))
}

/// Joins consecutive audit records of the same event into one line.
/// auditd writes an event's records together, so they arrive in a row; an
/// event cut by a batch boundary is sent as two parts, and the server makes
/// an event of each. Bare records (starting with `type=`, as auditd writes
/// them with its default `name_format = NONE`) get `node=<host>` when `host`
/// is given, so the server knows the machine. Records that name a node, and
/// records wrapped in a syslog header (which names the host), are sent as
/// they are.
pub fn group_audit(lines: &[String], host: Option<&str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut last: Option<(String, String)> = None;
    for line in lines {
        let line = match host {
            Some(h) if line.starts_with("type=") && audit_stamp(line).is_some() => {
                format!("node={h} {line}")
            }
            _ => line.clone(),
        };
        let stamp = audit_stamp(&line).map(|(n, s)| (n.to_string(), s.to_string()));
        match (&stamp, &last, out.last_mut()) {
            (Some(s), Some(l), Some(prev)) if s == l => {
                prev.push(AUDIT_RECORD_SEPARATOR);
                prev.push_str(&line);
            }
            _ => out.push(line),
        }
        last = stamp;
    }
    out
}

/// An agent id the server takes in [`ORIGIN_HEADER`].
fn is_origin_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
}

/// A host name that can go into `node=`: letters, digits, `-`, `.`, `_`.
fn is_host_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
}

/// This machine's host name, as the kernel has it.
fn local_host_name() -> Option<String> {
    ["/proc/sys/kernel/hostname", "/etc/hostname"]
        .iter()
        .find_map(|p| {
            let s = std::fs::read_to_string(p).ok()?;
            let s = s.trim();
            is_host_name(s).then(|| s.to_string())
        })
}

/// Rotated logs that were compressed are never followed.
const COMPRESSED: &[&str] = &["gz", "bz2", "xz", "zst", "zip", "lz4"];

impl Input {
    fn excludes(&self, path: &std::path::Path) -> bool {
        if path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| COMPRESSED.contains(&e.to_ascii_lowercase().as_str()))
        {
            return true;
        }
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        self.exclude.iter().any(|p| {
            glob::Pattern::new(p).is_ok_and(|pat| pat.matches_path(path) || pat.matches(name))
        })
    }
}

impl Config {
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        let c: Config = toml::from_str(text)?;
        anyhow::ensure!(!c.inputs.is_empty(), "add at least one [[inputs]]");
        for i in &c.inputs {
            anyhow::ensure!(!i.paths.is_empty(), "input `{}` has no paths", i.source);
            anyhow::ensure!(
                i.source
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
                "source `{}` must be letters, digits, - or _",
                i.source
            );
        }
        anyhow::ensure!(
            c.server.starts_with("http://") || c.server.starts_with("https://"),
            "server must start with http:// or https://"
        );
        if let Some(h) = &c.host {
            anyhow::ensure!(
                is_host_name(h),
                "host `{h}` must be letters, digits, -, . or _ (at most 253)"
            );
        }
        for i in &c.inputs {
            for p in &i.exclude {
                glob::Pattern::new(p).map_err(|e| anyhow::anyhow!("exclude pattern `{p}`: {e}"))?;
            }
        }
        if let Some(rest) = c.server.strip_prefix("http://") {
            let host = rest.split(['/', '?']).next().unwrap_or("");
            let host = host
                .rsplit_once(':')
                .filter(|(h, port)| !h.is_empty() && port.chars().all(|c| c.is_ascii_digit()))
                .map_or(host, |(h, _)| h);
            let bare = host.trim_start_matches('[').trim_end_matches(']');
            let local = host.eq_ignore_ascii_case("localhost")
                || bare
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback());
            anyhow::ensure!(
                local || c.allow_insecure_http,
                "server uses http://, so source tokens would travel in clear text; use https://, or set allow_insecure_http = true on a network you trust"
            );
        }
        Ok(c)
    }

    /// The host name for audit records without `node=`: `host`, or this
    /// machine's name. `None` when no input reads audit logs.
    pub fn audit_host(&self) -> anyhow::Result<Option<String>> {
        if !self.inputs.iter().any(|i| i.format == Format::Auditd) {
            return Ok(None);
        }
        match &self.host {
            Some(h) => Ok(Some(h.clone())),
            None => local_host_name().map(Some).ok_or_else(|| {
                anyhow::anyhow!(
                    "cannot read this machine's host name for audit records; set host = \"<name>\" in the agent config"
                )
            }),
        }
    }
}

/// A file is its device and inode; a path can point to another file later.
type FileId = (u64, u64);

/// Saved position in one file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Position {
    path: PathBuf,
    dev: u64,
    ino: u64,
    offset: u64,
    /// When the file was created, where the file system says: an inode
    /// reused by a new file has a different one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    created: Option<(u64, u32)>,
    /// The rest of an over-long line is being skipped from `offset` on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    skipping: bool,
    /// For a file that left every pattern: when (Unix seconds). Kept for
    /// [`FORGET_AFTER`] in case it comes back.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    left: Option<u64>,
}

/// How long the position of a file that left every pattern is kept.
const FORGET_AFTER: u64 = 7 * 24 * 3600;

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A file's creation time, where available.
fn created(m: &std::fs::Metadata) -> Option<(u64, u32)> {
    m.created()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .map(|d| (d.as_secs(), d.subsec_nanos()))
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    files: Vec<Position>,
    /// This agent's id in [`ORIGIN_HEADER`]. Made on the first start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    agent_id: Option<String>,
}

/// The request header that says where each line came from:
/// `v1 <agent id> <dev>:<inode>@<offset>+<records> ...`, one entry per file
/// in the batch, in body order. A file's records start at that byte offset.
/// When a batch is sent again (the answer was lost), it starts at the same
/// offsets, so the server gives its events the same ids and stores them
/// once.
pub const ORIGIN_HEADER: &str = "x-soc-origin";

/// A new agent id: unique enough to tell this agent's files from another
/// host's with the same device and inode numbers.
fn new_agent_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!("{:016x}{:08x}", nanos as u64, std::process::id())
}

/// A file being followed.
struct Tracked {
    file: File,
    path: PathBuf,
    /// Up to here, lines were sent and stored.
    committed: u64,
    /// Up to here, lines are in the batch being sent.
    read: u64,
    /// No longer at its path (rotated or deleted): drop once read to the end.
    detached: bool,
    input: usize,
    /// The bytes just before `read`. If they change, the file was truncated
    /// and written again, even when it grew past the old position.
    mark: Vec<u8>,
    /// The rest of an over-long line is being skipped up to its newline.
    skipping: bool,
    /// `skipping` as it was at `committed`, to go back to after a failure.
    committed_skipping: bool,
    /// When this file was first followed, in polls; breaks ties so a
    /// rotated file's last lines go before the new file's.
    since: u64,
}

/// Bytes kept to recognise the text before the read position.
const MARK: usize = 64;

impl Tracked {
    /// True when the bytes before `read` are still what was read there.
    fn mark_matches(&mut self) -> bool {
        if self.mark.is_empty() || self.read < self.mark.len() as u64 {
            return true;
        }
        let mut now = vec![0u8; self.mark.len()];
        let ok = self
            .file
            .seek(SeekFrom::Start(self.read - self.mark.len() as u64))
            .is_ok()
            && self.file.read_exact(&mut now).is_ok();
        !ok || now == self.mark
    }
}

/// What one poll found to send for one input.
#[derive(Debug, Default)]
struct Batch {
    lines: Vec<String>,
    /// (file, offset its lines start at, how many lines), in line order.
    segments: Vec<(FileId, u64, usize)>,
    bytes: usize,
    /// (file, offset, skipping there): committed when the batch is stored.
    upto: Vec<(FileId, u64, bool)>,
}

/// Counters for logs and tests.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Stats {
    pub lines_sent: u64,
    pub batches_sent: u64,
    pub send_errors: u64,
}

pub struct Agent {
    cfg: Config,
    http: reqwest::Client,
    tokens: Vec<Option<String>>,
    files: HashMap<FileId, Tracked>,
    /// Positions from the state file, for files not opened yet.
    saved: HashMap<FileId, Position>,
    first_start: bool,
    /// Counts files as they are first followed.
    opened: u64,
    /// Inputs the server refused (4xx), paused until a time, with the
    /// current wait.
    paused: HashMap<usize, (std::time::Instant, Duration)>,
    /// Put on audit records without `node=`.
    audit_host: Option<String>,
    /// See [`ORIGIN_HEADER`].
    agent_id: String,
    /// Inputs whose batches the server found too large (413), with the
    /// bytes per request that they get now. Kept until the agent restarts.
    byte_limits: HashMap<usize, usize>,
    /// The last poll stopped at a byte limit: more is waiting.
    more: bool,
    pub stats: Stats,
}

/// Why a batch was not stored.
#[derive(Debug, Clone)]
struct SendError {
    /// The server is unreachable or busy (connection error, 5xx, 429):
    /// stop this poll and back off. Otherwise (other 4xx) only this input
    /// is paused.
    transient: bool,
    /// The request was larger than the server, or a proxy before it, takes
    /// (413): the same lines go again in smaller batches.
    too_large: bool,
    message: String,
}

/// Batches are not made smaller than this after a 413.
const MIN_BATCH_BYTES: usize = 4096;

/// A line's text: invalid UTF-8 replaced, at most `max` bytes. The limit is
/// on the text, since a replacement character is three times as long as the
/// byte it stands for.
fn line_text(raw: &[u8], max: usize) -> String {
    let mut s = String::from_utf8_lossy(&raw[..raw.len().min(max)]).into_owned();
    s.truncate(s.floor_char_boundary(max));
    s
}

/// First and longest pause for an input the server refuses.
const PAUSE_FIRST: Duration = Duration::from_secs(30);
const PAUSE_MAX: Duration = Duration::from_secs(600);

impl Agent {
    pub fn new(cfg: Config) -> anyhow::Result<Self> {
        let tokens = cfg
            .inputs
            .iter()
            .map(|i| {
                i.token_env
                    .as_ref()
                    .and_then(|v| std::env::var(v).ok())
                    .filter(|t| !t.is_empty())
            })
            .collect();
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(cfg.timeout_secs.max(1)))
            .user_agent(concat!("soc-agent/", env!("CARGO_PKG_VERSION")))
            .build()?;
        let mut agent_id = None;
        let (saved, first_start) = match std::fs::read(&cfg.state_file) {
            Ok(b) => {
                let s: State = serde_json::from_slice(&b)?;
                agent_id = s.agent_id.clone();
                // A file that was followed but is not found again counts as
                // let go from now on.
                let now = now_secs();
                (
                    s.files
                        .into_iter()
                        .map(|mut p| {
                            p.left.get_or_insert(now);
                            ((p.dev, p.ino), p)
                        })
                        .collect(),
                    false,
                )
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (HashMap::new(), true),
            Err(e) => return Err(e.into()),
        };
        let audit_host = cfg.audit_host()?;
        Ok(Self {
            audit_host,
            agent_id: agent_id
                .filter(|a| is_origin_token(a))
                .unwrap_or_else(new_agent_id),
            cfg,
            http,
            tokens,
            files: HashMap::new(),
            saved,
            first_start,
            opened: 0,
            paused: HashMap::new(),
            byte_limits: HashMap::new(),
            more: false,
            stats: Stats::default(),
        })
    }

    fn url(&self, input: usize) -> String {
        format!(
            "{}/api/v1/ingest/{}",
            self.cfg.server.trim_end_matches('/'),
            self.cfg.inputs[input].source
        )
    }

    /// Sends an empty batch to each input's source: checks the address,
    /// the source name and the token without sending data.
    pub async fn check(&self) -> Vec<(String, Result<(), String>)> {
        let mut out = Vec::new();
        for (i, input) in self.cfg.inputs.iter().enumerate() {
            out.push((
                input.source.clone(),
                self.send(i, "").await.map_err(|e| e.message),
            ));
        }
        out
    }

    async fn send(&self, input: usize, body: &str) -> Result<(), SendError> {
        self.send_from(input, body, None).await
    }

    async fn send_from(
        &self,
        input: usize,
        body: &str,
        origin: Option<&str>,
    ) -> Result<(), SendError> {
        let mut req = self.http.post(self.url(input)).body(body.to_string());
        if let Some(o) = origin {
            req = req.header(ORIGIN_HEADER, o);
        }
        if let Some(t) = &self.tokens[input] {
            req = req.bearer_auth(t);
        }
        let resp = req.send().await.map_err(|e| SendError {
            transient: true,
            too_large: false,
            message: format!("cannot reach the server: {e}"),
        })?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let text = resp.text().await.unwrap_or_default();
        Err(SendError {
            transient: status.is_server_error() || status.as_u16() == 429,
            too_large: status == reqwest::StatusCode::PAYLOAD_TOO_LARGE,
            message: format!(
                "server answered {status}: {}",
                text.chars().take(300).collect::<String>()
            ),
        })
    }

    /// Finds files for every input and opens new ones. A file renamed to a
    /// name that still matches (logrotate's `access.log.1`) is the same
    /// file: it keeps its position. A file that no longer matches any
    /// pattern is read to the end and then let go.
    fn discover(&mut self) {
        let mut seen: std::collections::HashSet<FileId> = std::collections::HashSet::new();
        for (idx, input) in self.cfg.inputs.iter().enumerate() {
            for pattern in &input.paths {
                let paths: Vec<PathBuf> = match glob::glob(pattern) {
                    Ok(g) => g.filter_map(|p| p.ok()).collect(),
                    Err(e) => {
                        tracing::warn!(pattern, error = %e, "bad path pattern");
                        continue;
                    }
                };
                for path in paths {
                    if input.excludes(&path) {
                        continue;
                    }
                    let Ok(meta) = std::fs::metadata(&path) else {
                        continue;
                    };
                    if !meta.is_file() {
                        continue;
                    }
                    let id = (meta.dev(), meta.ino());
                    // Matched by two patterns or inputs: the first wins.
                    if !seen.insert(id) {
                        continue;
                    }
                    if let Some(t) = self.files.get_mut(&id) {
                        if t.path != path {
                            tracing::info!(from = %t.path.display(), to = %path.display(), "file renamed; still following it");
                            t.path = path;
                        }
                        t.detached = false;
                        continue;
                    }
                    let Ok(file) = File::open(&path) else {
                        continue;
                    };
                    // A known file resumes where it was; a new one starts at
                    // the end on first start (unless asked), else at 0.
                    // A saved position for a different file that got the same
                    // inode (created at another time) does not apply.
                    let saved =
                        self.saved
                            .remove(&id)
                            .filter(|p| match (p.created, created(&meta)) {
                                (Some(was), Some(now)) => was == now,
                                _ => true,
                            });
                    let (offset, skipping) = match saved {
                        Some(p) if p.offset <= meta.len() => (p.offset, p.skipping),
                        Some(_) => (0, false),
                        None if self.first_start && !input.from_beginning => (meta.len(), false),
                        None => (0, false),
                    };
                    tracing::info!(path = %path.display(), offset, "following file");
                    self.opened += 1;
                    self.files.insert(
                        id,
                        Tracked {
                            file,
                            path,
                            committed: offset,
                            read: offset,
                            detached: false,
                            input: idx,
                            mark: Vec::new(),
                            skipping,
                            committed_skipping: skipping,
                            since: self.opened,
                        },
                    );
                }
            }
        }
        for (id, t) in self.files.iter_mut() {
            if !seen.contains(id) && !t.detached {
                tracing::info!(path = %t.path.display(), "file removed or no longer matches; reading it to the end");
                t.detached = true;
            }
        }
        self.first_start = false;
    }

    /// Reads new complete lines from each input's files, up to the batch
    /// limits. Positions do not move until the batch is stored.
    fn collect(&mut self) -> BTreeMap<usize, Batch> {
        let mut batches: BTreeMap<usize, Batch> = BTreeMap::new();
        let max_lines = self.cfg.max_lines.max(1);
        let mut more = false;
        let now = std::time::Instant::now();
        let mut ids: Vec<(bool, std::time::SystemTime, u64, FileId)> = self
            .files
            .iter()
            .filter(|(_, t)| {
                self.paused
                    .get(&t.input)
                    .is_none_or(|(until, _)| now >= *until)
            })
            .map(|(id, t)| {
                let mtime = t
                    .file
                    .metadata()
                    .and_then(|m| m.modified())
                    .unwrap_or(std::time::UNIX_EPOCH);
                (!t.detached, mtime, t.since, *id)
            })
            .collect();
        // Let-go files first, then oldest first (by last write, then by
        // when followed): a rotated file's last lines go before the new
        // file's first.
        ids.sort();
        for (_, _, _, id) in ids {
            let t = self.files.get_mut(&id).expect("tracked");
            let b = batches.entry(t.input).or_default();
            let max_bytes = self
                .byte_limits
                .get(&t.input)
                .copied()
                .unwrap_or(self.cfg.max_bytes.max(1024));
            let max_line = self.cfg.max_line_bytes.clamp(1, max_bytes);
            // What each audit record grows by when it gets its `node=`.
            let extra = match (self.cfg.inputs[t.input].format, &self.audit_host) {
                (Format::Auditd, Some(h)) => "node= ".len() + h.len(),
                _ => 0,
            };
            if b.lines.len() >= max_lines || b.bytes >= max_bytes {
                continue;
            }
            let len = match t.file.metadata() {
                Ok(m) => m.len(),
                Err(_) => continue,
            };
            if len < t.read || !t.mark_matches() {
                // Truncated in place (copytruncate): start again.
                tracing::info!(path = %t.path.display(), "file was truncated; reading from the start");
                t.committed = 0;
                t.read = 0;
                t.mark.clear();
                t.skipping = false;
                t.committed_skipping = false;
            }
            if len == t.read {
                continue;
            }
            let room = (max_bytes - b.bytes).min((len - t.read) as usize);
            let mut buf = vec![0u8; room];
            if t.file.seek(SeekFrom::Start(t.read)).is_err() {
                continue;
            }
            let n = match t.file.read(&mut buf) {
                Ok(n) => n,
                Err(_) => continue,
            };
            buf.truncate(n);
            let mut consumed = 0usize;
            let (start, first_line) = (t.read, b.lines.len());
            if t.skipping {
                // The rest of a line that was cut: drop it up to its newline.
                match buf.iter().position(|c| *c == b'\n') {
                    Some(nl) => {
                        consumed = nl + 1;
                        t.skipping = false;
                    }
                    None => consumed = n,
                }
            }
            // The next line does not fit into this batch any more.
            let mut full = false;
            while let Some(nl) = buf[consumed..].iter().position(|c| *c == b'\n') {
                if b.lines.len() >= max_lines {
                    break;
                }
                let raw = &buf[consumed..consumed + nl];
                let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
                let line = line_text(raw, max_line);
                if line.trim().is_empty() {
                    consumed += nl + 1;
                    continue;
                }
                let bytes = line.len() + 1 + extra;
                if !b.lines.is_empty() && b.bytes + bytes > max_bytes {
                    full = true;
                    break;
                }
                consumed += nl + 1;
                b.bytes += bytes;
                b.lines.push(line);
            }
            // A line longer than the whole read buffer: send its start and
            // skip the rest up to its newline.
            if consumed == 0 && !full && n == room && room >= max_line && !t.skipping {
                let line = line_text(&buf, max_line);
                b.bytes += line.len() + 1 + extra;
                b.lines.push(line);
                consumed = n;
                t.skipping = true;
            }
            // A rotated file is not written to any more: its last line may
            // have no newline.
            if t.detached
                && !full
                && consumed < n
                && t.read + n as u64 == len
                && b.lines.len() < max_lines
            {
                let line = line_text(&buf[consumed..n], max_line);
                let bytes = line.len() + 1 + extra;
                if line.trim().is_empty() {
                    consumed = n;
                } else if b.lines.is_empty() || b.bytes + bytes <= max_bytes {
                    b.bytes += bytes;
                    b.lines.push(line);
                    consumed = n;
                } else {
                    full = true;
                }
            }
            more |= full || n == room && room < (len - t.read) as usize;
            if consumed > 0 {
                let keep = consumed.min(MARK);
                if keep < MARK {
                    // Keep what was there before too, up to MARK bytes.
                    let old = std::mem::take(&mut t.mark);
                    let from = old.len().saturating_sub(MARK - keep);
                    t.mark = old[from..].to_vec();
                } else {
                    t.mark.clear();
                }
                t.mark.extend_from_slice(&buf[consumed - keep..consumed]);
                t.read += consumed as u64;
                b.upto.push((id, t.read, t.skipping));
                if b.lines.len() > first_line {
                    b.segments.push((id, start, b.lines.len() - first_line));
                }
            }
        }
        batches.retain(|_, b| !b.upto.is_empty());
        self.more = more;
        batches
    }

    /// One poll: discover, read, send, commit. Returns lines stored. Fails
    /// when the server could not be reached; an input the server refuses
    /// (wrong token, unknown source) is paused on its own and the others go
    /// on.
    pub async fn poll_once(&mut self) -> anyhow::Result<usize> {
        self.discover();
        let batches = self.collect();
        let mut stored = 0;
        let mut down = false;
        for (input, batch) in batches {
            // Only skipped bytes (the rest of a long line): nothing to send.
            if batch.lines.is_empty() {
                for (id, upto, skipping) in &batch.upto {
                    if let Some(t) = self.files.get_mut(id) {
                        t.committed = *upto;
                        t.committed_skipping = *skipping;
                    }
                }
                continue;
            }
            // Each file's lines on their own, so an audit event never joins
            // lines of two files and each record has one origin.
            let mut records: Vec<String> = Vec::with_capacity(batch.lines.len());
            let mut origin = format!("v1 {}", self.agent_id);
            let mut at = 0;
            for ((dev, ino), start, n) in &batch.segments {
                let lines = &batch.lines[at..at + n];
                at += n;
                let before = records.len();
                match self.cfg.inputs[input].format {
                    Format::Lines => records.extend(lines.iter().cloned()),
                    Format::Auditd => {
                        records.extend(group_audit(lines, self.audit_host.as_deref()))
                    }
                }
                origin.push_str(&format!(" {dev}:{ino}@{start}+{}", records.len() - before));
            }
            let mut body = records.join("\n");
            body.push('\n');
            let result = if down {
                Err(SendError {
                    transient: true,
                    too_large: false,
                    message: "the server is not reachable".into(),
                })
            } else {
                self.send_from(input, &body, Some(&origin)).await
            };
            match result {
                Ok(()) => {
                    for (id, upto, skipping) in &batch.upto {
                        if let Some(t) = self.files.get_mut(id) {
                            t.committed = *upto;
                            t.committed_skipping = *skipping;
                        }
                    }
                    if self.paused.remove(&input).is_some() {
                        tracing::info!(source = %self.cfg.inputs[input].source, "the server takes this source again");
                    }
                    stored += batch.lines.len();
                    self.stats.lines_sent += batch.lines.len() as u64;
                    self.stats.batches_sent += 1;
                }
                Err(e) => {
                    let source = self.cfg.inputs[input].source.clone();
                    if e.transient {
                        if !down {
                            tracing::warn!(%source, error = %e.message, "sending failed; will retry");
                            self.stats.send_errors += 1;
                        }
                        down = true;
                    } else if e.too_large && body.len() > MIN_BATCH_BYTES {
                        let limit = (body.len() / 2).max(MIN_BATCH_BYTES);
                        tracing::warn!(%source, bytes = body.len(), limit, error = %e.message,
                            "the server refused a batch as too large; sending smaller ones");
                        self.byte_limits.insert(input, limit);
                        self.stats.send_errors += 1;
                    } else {
                        let wait = self
                            .paused
                            .get(&input)
                            .map_or(PAUSE_FIRST, |(_, w)| (*w * 2).min(PAUSE_MAX));
                        self.paused
                            .insert(input, (std::time::Instant::now() + wait, wait));
                        self.stats.send_errors += 1;
                        tracing::error!(%source, error = %e.message, retry_in_secs = wait.as_secs(),
                            "the server refused this source; check its name and token. Other sources go on");
                    }
                    // Read again from the last stored position next time.
                    for (id, _, _) in &batch.upto {
                        if let Some(t) = self.files.get_mut(id) {
                            t.read = t.committed;
                            t.mark.clear();
                            // Back to the skip state at that position, so the
                            // rest of a cut line is not sent as a line.
                            t.skipping = t.committed_skipping;
                        }
                    }
                }
            }
        }
        // Let go of files that left every pattern once they are read; keep
        // their position in case they come back.
        let done: Vec<FileId> = self
            .files
            .iter()
            .filter(|(_, t)| {
                t.detached && t.committed >= t.file.metadata().map(|m| m.len()).unwrap_or(0)
            })
            .map(|(id, _)| *id)
            .collect();
        for id in done {
            if let Some(t) = self.files.remove(&id) {
                let meta = t.file.metadata().ok();
                // A deleted file cannot come back; forget it, or a new file
                // that gets its inode would start at its old position.
                if meta.as_ref().is_none_or(|m| m.nlink() == 0) {
                    continue;
                }
                self.saved.insert(
                    id,
                    Position {
                        path: t.path,
                        dev: id.0,
                        ino: id.1,
                        offset: t.committed,
                        created: meta.as_ref().and_then(created),
                        skipping: t.committed_skipping,
                        left: Some(now_secs()),
                    },
                );
            }
        }
        let now = now_secs();
        self.saved
            .retain(|_, p| p.left.is_none_or(|l| now.saturating_sub(l) < FORGET_AFTER));
        self.save()?;
        if down {
            anyhow::bail!("sending failed");
        }
        Ok(stored)
    }

    /// Writes the positions of followed files and of files let go, so a file
    /// that comes back after a restart resumes too.
    fn save(&self) -> std::io::Result<()> {
        let mut files: Vec<Position> = self
            .files
            .iter()
            .map(|((dev, ino), t)| Position {
                path: t.path.clone(),
                dev: *dev,
                ino: *ino,
                offset: t.committed,
                created: t.file.metadata().ok().as_ref().and_then(created),
                skipping: t.committed_skipping,
                left: None,
            })
            .chain(self.saved.values().cloned())
            .collect();
        files.sort_by_key(|p| (p.dev, p.ino));
        let state = State {
            files,
            agent_id: Some(self.agent_id.clone()),
        };
        let path = &self.cfg.state_file;
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("tmp");
        std::fs::write(
            &tmp,
            serde_json::to_vec_pretty(&state).map_err(std::io::Error::other)?,
        )?;
        std::fs::rename(&tmp, path)
    }

    /// Polls until `shutdown`, backing off (up to a minute) while the server
    /// cannot take data.
    pub async fn run(mut self, shutdown: CancellationToken) {
        let poll = Duration::from_millis(self.cfg.poll_interval_ms.max(50));
        let mut backoff = poll;
        loop {
            let wait = match self.poll_once().await {
                Ok(n) => {
                    backoff = poll;
                    // More may be waiting when a batch was full.
                    if n >= self.cfg.max_lines || (n > 0 && self.more) {
                        Duration::ZERO
                    } else {
                        poll
                    }
                }
                Err(_) => {
                    backoff = (backoff * 2).min(Duration::from_secs(60));
                    backoff
                }
            };
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(wait) => {}
            }
        }
    }

    /// Files followed now, for status output.
    pub fn following(&self) -> Vec<(PathBuf, u64)> {
        let mut v: Vec<(PathBuf, u64)> = self
            .files
            .values()
            .map(|t| (t.path.clone(), t.committed))
            .collect();
        v.sort();
        v
    }
}
