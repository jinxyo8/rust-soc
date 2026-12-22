//! One generic source for logs that land in cloud buckets: CloudTrail,
//! AWS WAF, GCP logs exported to Cloud Storage, and later Cloudflare Logpush.
//!
//! It has three swappable parts:
//!
//! - **Notifier**: how new files are found. `poll` lists the bucket on an
//!   interval and also runs backfills (`since`). `sqs` (S3 event
//!   notifications, direct, via SNS or via EventBridge) and `pubsub` (Cloud
//!   Storage notifications) read each new object within seconds; a full
//!   listing still runs every `sweep_interval_secs` to catch anything a
//!   queue missed. Queue messages are deleted or acknowledged only after
//!   their objects' events are in the WAL.
//! - **Reader**: S3 (`s3://`), Cloud Storage (`gs://`) or a local folder
//!   (`file://`), all through the `object_store` crate. Credentials come
//!   from the standard environment (`AWS_*`, `GOOGLE_*`) or the secrets store.
//! - **Parser**: chosen by name (`aws_waf`, `cloudtrail`, `gcp_cloud_armor`).
//!
//! Each file is processed once: its name and version (etag) go into the
//! checkpoint store only after the WAL has stored its events. A crash in the
//! middle of a file re-reads that file. Event ids are derived from the file
//! version and record position, so a re-read produces the same ids and can
//! be de-duplicated downstream.
//!
//! A file that cannot be downloaded is tried again after a minute, then after
//! twice as long each time, up to an hour, and always after the files that
//! have not failed: a folder of unreadable ones does not hold up the rest. A
//! file with a damaged part keeps the records before it.

use std::collections::HashMap;
use std::io::{self, BufRead, Read};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use futures::TryStreamExt;
use object_store::path::Path as ObjPath;
use object_store::{ObjectMeta, ObjectStore, ObjectStoreExt};
use serde::Deserialize;

use crate::parsers::{Parsed, Parser};
use crate::registry::{BuildEnv, SourceConfig};
use crate::sources::bucket_events::{
    EventQueue, ObjectRef, PubSubQueue, QueueMessage, SqsQueue, region_from_queue_url,
};
use crate::{IngestError, Result, Source, SourceContext};

/// How new files are discovered.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Notify {
    Poll,
    Sqs,
    Pubsub,
}

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Compression {
    /// Gzip when the name ends in `.gz`.
    #[default]
    Auto,
    Gzip,
    None,
}

/// How a file is split into records.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "snake_case")]
pub enum Framing {
    /// One record per line (JSON lines, text logs).
    #[default]
    JsonLines,
    /// The whole file is one record (CloudTrail's `{"Records": [...]}`).
    Document,
}

#[derive(Debug, Deserialize)]
struct Options {
    url: String,
    parser: String,
    #[serde(default = "default_notify")]
    notify: Notify,
    #[serde(default = "default_interval")]
    poll_interval_secs: u64,
    #[serde(default)]
    compression: Compression,
    #[serde(default)]
    framing: Framing,
    /// Skip files last modified before this time (backfill start).
    #[serde(default)]
    since: Option<DateTime<Utc>>,
    /// Skip files last modified after this time (backfill end).
    #[serde(default)]
    until: Option<DateTime<Utc>>,
    /// Most files processed per poll, as a simple rate limit.
    #[serde(default = "default_max_files")]
    max_files_per_poll: usize,
    /// Most bytes read from one file, unpacked. The rest of a larger one is
    /// skipped, with a note in the dead letters.
    #[serde(default = "default_max_file_bytes")]
    max_file_bytes: u64,
    /// Only keys ending with this suffix, e.g. ".json.gz".
    #[serde(default)]
    suffix: Option<String>,
    /// `notify = "sqs"`: the queue receiving the bucket's S3 event notifications.
    #[serde(default)]
    queue_url: Option<String>,
    /// AWS region of the queue; read from the queue URL when it can be.
    #[serde(default)]
    region: Option<String>,
    /// `notify = "pubsub"`: `projects/<project>/subscriptions/<name>`.
    #[serde(default)]
    subscription: Option<String>,
    #[serde(default = "default_pubsub_endpoint")]
    pubsub_endpoint: String,
    /// With a queue, also list the whole bucket this often (0: never).
    #[serde(default = "default_sweep")]
    sweep_interval_secs: u64,
}

fn default_pubsub_endpoint() -> String {
    "https://pubsub.googleapis.com".into()
}
fn default_sweep() -> u64 {
    3600
}

fn default_notify() -> Notify {
    Notify::Poll
}
fn default_interval() -> u64 {
    60
}
fn default_max_files() -> usize {
    100
}
fn default_max_file_bytes() -> u64 {
    512 * 1024 * 1024
}

/// Longest line of a `json_lines` file. A longer one goes to the dead
/// letters.
const MAX_LINE: usize = 16 * 1024 * 1024;

/// Wait before a file that failed is tried again: this long, doubling.
const RETRY_FIRST: Duration = Duration::from_secs(60);
const RETRY_MAX: Duration = Duration::from_secs(3600);

/// Events per WAL write while reading a large file.
const CHUNK: usize = 5000;

/// Bucket source.
pub struct ObjectStoreSource {
    name: String,
    store: Arc<dyn ObjectStore>,
    prefix: ObjPath,
    /// The bucket in `url`; events for other buckets are ignored.
    bucket: Option<String>,
    parser: Arc<dyn Parser>,
    opts: Options,
    queue: Option<Arc<dyn EventQueue>>,
    /// Files that could not be downloaded: how often, and when to try again.
    failing: Mutex<HashMap<String, (u32, Instant)>>,
}

/// Opens the bucket named by a URL (`s3://`, `gs://`, `file://`).
pub fn open_store(url: &str) -> Result<(Arc<dyn ObjectStore>, ObjPath)> {
    let parsed =
        url::Url::parse(url).map_err(|e| IngestError::Config(format!("url {url}: {e}")))?;
    let prefix = ObjPath::from(parsed.path().trim_start_matches('/'));
    let store: Arc<dyn ObjectStore> = match parsed.scheme() {
        "s3" => Arc::new(
            object_store::aws::AmazonS3Builder::from_env()
                .with_url(url)
                .build()?,
        ),
        "gs" => Arc::new(
            object_store::gcp::GoogleCloudStorageBuilder::from_env()
                .with_url(url)
                .build()?,
        ),
        "file" => {
            let root = parsed
                .to_file_path()
                .map_err(|_| IngestError::Config(format!("bad file url {url}")))?;
            std::fs::create_dir_all(&root)?;
            let fs = object_store::local::LocalFileSystem::new_with_prefix(&root)?;
            return Ok((Arc::new(fs), ObjPath::default()));
        }
        other => {
            return Err(IngestError::Config(format!(
                "unsupported scheme {other}:// (use s3, gs or file)"
            )));
        }
    };
    Ok((store, prefix))
}

pub(crate) fn build(cfg: &SourceConfig, env: &BuildEnv) -> Result<Arc<dyn Source>> {
    Ok(Arc::new(ObjectStoreSource::from_config(cfg, env)?))
}

impl ObjectStoreSource {
    pub fn from_config(cfg: &SourceConfig, env: &BuildEnv) -> Result<Self> {
        let opts: Options = cfg.options()?;
        let parser = env.parsers.get(&opts.parser).ok_or_else(|| {
            IngestError::Config(format!(
                "source {}: unknown parser {}",
                cfg.name, opts.parser
            ))
        })?;
        let (store, prefix) = open_store(&opts.url)?;
        let parsed = url::Url::parse(&opts.url).ok();
        let scheme = parsed
            .as_ref()
            .map(|u| u.scheme().to_string())
            .unwrap_or_default();
        let bucket = parsed
            .as_ref()
            .filter(|_| scheme == "s3" || scheme == "gs")
            .and_then(|u| u.host_str().map(str::to_string));
        let bad = |m: &str| IngestError::Config(format!("source {}: {m}", cfg.name));
        let queue: Option<Arc<dyn EventQueue>> = match opts.notify {
            Notify::Poll => None,
            Notify::Sqs => {
                let q = opts
                    .queue_url
                    .as_deref()
                    .ok_or_else(|| bad("notify = \"sqs\" needs queue_url"))?;
                if scheme != "s3" {
                    return Err(bad("notify = \"sqs\" needs an s3:// url"));
                }
                let region = opts
                    .region
                    .clone()
                    .or_else(|| region_from_queue_url(q))
                    .or_else(|| std::env::var("AWS_REGION").ok())
                    .or_else(|| std::env::var("AWS_DEFAULT_REGION").ok())
                    .ok_or_else(|| bad("set region for the SQS queue"))?;
                let s3 = object_store::aws::AmazonS3Builder::from_env()
                    .with_url(&opts.url)
                    .build()?;
                Some(Arc::new(SqsQueue::new(
                    q,
                    &region,
                    s3.credentials().clone(),
                )?))
            }
            Notify::Pubsub => {
                let sub = opts
                    .subscription
                    .as_deref()
                    .ok_or_else(|| bad("notify = \"pubsub\" needs subscription"))?;
                if scheme != "gs" {
                    return Err(bad("notify = \"pubsub\" needs a gs:// url"));
                }
                let gcs = object_store::gcp::GoogleCloudStorageBuilder::from_env()
                    .with_url(&opts.url)
                    .build()?;
                Some(Arc::new(PubSubQueue::new(
                    &opts.pubsub_endpoint,
                    sub,
                    gcs.credentials().clone(),
                )?))
            }
        };
        Ok(ObjectStoreSource {
            name: cfg.name.clone(),
            store,
            prefix,
            bucket,
            parser,
            opts,
            queue,
            failing: Mutex::default(),
        })
    }

    /// Uses `queue` for new-object events (tests and add-ons bring their own).
    pub fn with_queue(mut self, queue: Arc<dyn EventQueue>) -> Self {
        self.queue = Some(queue);
        self
    }
}

fn version_of(meta: &ObjectMeta) -> String {
    meta.e_tag
        .clone()
        .or_else(|| meta.version.clone())
        .unwrap_or_else(|| format!("{}-{}", meta.last_modified.timestamp_millis(), meta.size))
}

/// One line of a file, or why there is none to parse.
enum Line {
    Text(Vec<u8>),
    /// Longer than [`MAX_LINE`]; its first bytes.
    TooLong(Vec<u8>),
}

/// The next line without its end; `None` at the end of the file.
fn next_line(r: &mut dyn BufRead) -> io::Result<Option<Line>> {
    let mut line = Vec::new();
    let mut long = false;
    let mut read = false;
    loop {
        let buf = r.fill_buf()?;
        if buf.is_empty() {
            break;
        }
        read = true;
        let end = buf.iter().position(|b| *b == b'\n');
        let part = &buf[..end.unwrap_or(buf.len())];
        let room = MAX_LINE - line.len();
        long |= part.len() > room;
        line.extend_from_slice(&part[..part.len().min(room)]);
        let used = end.map_or(buf.len(), |e| e + 1);
        r.consume(used);
        if end.is_some() {
            break;
        }
    }
    if !read {
        return Ok(None);
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(Some(if long {
        Line::TooLong(line)
    } else {
        Line::Text(line)
    }))
}

impl ObjectStoreSource {
    /// Lists files that still need processing: those that have not failed
    /// first, then oldest key first.
    async fn pending(&self, ctx: &SourceContext) -> Result<Vec<ObjectMeta>> {
        let prefix = (!self.prefix.as_ref().is_empty()).then_some(&self.prefix);
        let mut all: Vec<ObjectMeta> = self.store.list(prefix).try_collect().await?;
        all.retain(|m| {
            let key = m.location.as_ref();
            self.opts
                .suffix
                .as_ref()
                .is_none_or(|s| key.ends_with(s.as_str()))
                && self.opts.since.is_none_or(|t| m.last_modified >= t)
                && self.opts.until.is_none_or(|t| m.last_modified <= t)
                && ctx.checkpoints.get(&self.name, key).as_deref() != Some(version_of(m).as_str())
        });
        let mut failing = self.failing.lock().expect("failing files lock");
        if !failing.is_empty() {
            let listed: std::collections::HashSet<&str> =
                all.iter().map(|m| m.location.as_ref()).collect();
            failing.retain(|key, _| listed.contains(key.as_str()));
            let now = Instant::now();
            all.retain(|m| {
                failing
                    .get(m.location.as_ref())
                    .is_none_or(|(_, next)| *next <= now)
            });
        }
        all.sort_by(|a, b| {
            let failed = |m: &ObjectMeta| failing.contains_key(m.location.as_ref());
            (failed(a), &a.location).cmp(&(failed(b), &b.location))
        });
        all.truncate(self.opts.max_files_per_poll);
        Ok(all)
    }

    /// Notes a failed download; returns the wait before the next try.
    fn failed(&self, key: &str) -> Duration {
        let mut failing = self.failing.lock().expect("failing files lock");
        let f = failing
            .entry(key.to_string())
            .or_insert((0, Instant::now()));
        let wait = RETRY_FIRST.saturating_mul(1 << f.0.min(10)).min(RETRY_MAX);
        *f = (f.0 + 1, Instant::now() + wait);
        wait
    }

    /// Reads, parses and stores one file, then checkpoints it.
    pub async fn process(&self, ctx: &SourceContext, meta: &ObjectMeta) -> Result<usize> {
        let key = meta.location.to_string();
        let version = version_of(meta);
        // One byte past the limit tells a file of exactly that size from a
        // larger one.
        let limit = self.opts.max_file_bytes.saturating_add(1);
        let bytes = if meta.size > limit {
            self.store.get_range(&meta.location, 0..limit).await?
        } else {
            self.store.get(&meta.location).await?.bytes().await?
        };
        self.failing
            .lock()
            .expect("failing files lock")
            .remove(&key);
        ctx.metrics
            .bytes
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        let gz = match self.opts.compression {
            Compression::Gzip => true,
            Compression::None => false,
            Compression::Auto => key.ends_with(".gz"),
        };
        // Unpacked as it is parsed, so that a small file that unpacks to a
        // huge one does not fill the memory.
        let bytes = io::Cursor::new(bytes);
        let data: Box<dyn Read + Send> = if gz {
            Box::new(flate2::read::MultiGzDecoder::new(bytes))
        } else {
            Box::new(bytes)
        };
        let mut data = io::BufReader::with_capacity(64 * 1024, data.take(limit));

        let mut sent = 0;
        let mut buf = Vec::new();
        for i in 0.. {
            let rec = match self.opts.framing {
                Framing::JsonLines => next_line(&mut data),
                Framing::Document if i > 0 => break,
                Framing::Document => {
                    let mut all = Vec::new();
                    data.read_to_end(&mut all).map(|_| Some(Line::Text(all)))
                }
            };
            // The limit of `take` is used up: the file went on.
            let too_large = data.get_ref().limit() == 0 && data.buffer().is_empty();
            let rec = match rec {
                Ok(_) if too_large => {
                    ctx.metrics.errors.fetch_add(1, Ordering::Relaxed);
                    let why = format!(
                        "larger than max_file_bytes ({}); read up to line {i}",
                        self.opts.max_file_bytes
                    );
                    tracing::warn!(source = %self.name, file = %key, "{why}");
                    ctx.parse_failed(&key, &why, "");
                    break;
                }
                Ok(None) => break,
                Ok(Some(Line::Text(rec))) => rec,
                Ok(Some(Line::TooLong(start))) => {
                    ctx.parse_failed(
                        &format!("{key}:{}", i + 1),
                        &format!("line longer than {MAX_LINE} bytes"),
                        &String::from_utf8_lossy(&start[..start.len().min(4096)]),
                    );
                    continue;
                }
                // The file will not get better: keep what came before.
                Err(e) => {
                    let what = if gz { "gzip: " } else { "" };
                    ctx.parse_failed(&key, &format!("{what}{e}; read up to line {i}"), "");
                    break;
                }
            };
            let rec = String::from_utf8_lossy(&rec);
            if rec.trim().is_empty() {
                continue;
            }
            match self.parser.parse_each(&self.name, &rec) {
                Ok(Parsed { events, failed }) => {
                    for (err, text) in failed {
                        ctx.parse_failed(&format!("{key}:{}", i + 1), &err.0, &text);
                    }
                    for (j, mut e) in events.into_iter().enumerate() {
                        let id = format!("{}/{key}@{version}#{i}.{j}", self.name);
                        e.uid = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, id.as_bytes())
                            .to_string();
                        buf.push(e);
                    }
                }
                Err(err) => ctx.parse_failed(&format!("{key}:{}", i + 1), &err.0, &rec),
            }
            if buf.len() >= CHUNK {
                sent += buf.len();
                ctx.out.send(std::mem::take(&mut buf)).await?;
            }
        }
        sent += buf.len();
        ctx.out.send(buf).await?;
        // Only now is the file safe to mark done.
        ctx.checkpoints.set(&self.name, &key, &version)?;
        Ok(sent)
    }

    /// Whether an event's object belongs to this source.
    fn wanted(&self, o: &ObjectRef) -> bool {
        self.bucket.as_ref().is_none_or(|b| *b == o.bucket)
            && o.key.starts_with(self.prefix.as_ref())
            && self
                .opts
                .suffix
                .as_ref()
                .is_none_or(|s| o.key.ends_with(s.as_str()))
    }

    /// Reads the objects named by queue messages; acknowledges each message
    /// once all its objects are stored (or need no reading). Returns events sent.
    pub async fn handle_messages(
        &self,
        ctx: &SourceContext,
        msgs: Vec<QueueMessage>,
    ) -> Result<usize> {
        let mut sent = 0;
        let mut done = Vec::new();
        'msg: for m in msgs {
            if let Some(why) = &m.unreadable {
                // A message we cannot read will not get better; keep it and move on.
                ctx.parse_failed("queue", why, &m.raw);
                done.push(m.handle);
                continue;
            }
            for o in m.objects.iter().filter(|o| self.wanted(o)) {
                let path = ObjPath::from(o.key.as_str());
                let meta = match self.store.head(&path).await {
                    Ok(meta) => meta,
                    Err(object_store::Error::NotFound { .. }) => {
                        tracing::info!(source = %self.name, key = %o.key, "object in event no longer exists");
                        continue;
                    }
                    Err(e) => {
                        ctx.metrics.errors.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(source = %self.name, key = %o.key, error = %e, "reading object failed; message will be redelivered");
                        continue 'msg;
                    }
                };
                // Duplicate notification, or already read by a sweep.
                if ctx.checkpoints.get(&self.name, &o.key).as_deref()
                    == Some(version_of(&meta).as_str())
                {
                    continue;
                }
                match self.process(ctx, &meta).await {
                    Ok(n) => sent += n,
                    Err(e) => {
                        ctx.metrics.errors.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(source = %self.name, key = %o.key, error = %e, "object failed; message will be redelivered");
                        continue 'msg;
                    }
                }
            }
            done.push(m.handle);
        }
        if let Some(q) = &self.queue {
            q.ack(&done).await?;
        }
        Ok(sent)
    }

    /// One poll: processes every pending file. Returns events sent.
    pub async fn poll_once(&self, ctx: &SourceContext) -> Result<usize> {
        let mut total = 0;
        for meta in self.pending(ctx).await? {
            if ctx.shutdown.is_cancelled() {
                break;
            }
            match self.process(ctx, &meta).await {
                Ok(n) => total += n,
                Err(IngestError::ObjectStore(e)) => {
                    ctx.metrics.errors.fetch_add(1, Ordering::Relaxed);
                    let wait = self.failed(meta.location.as_ref());
                    tracing::warn!(source = %self.name, file = %meta.location, error = %e, retry_secs = wait.as_secs(), "file failed; will retry");
                }
                // The WAL or the checkpoints cannot be written: no fault of
                // the file, and the next one would fail as well.
                Err(e) => return Err(e),
            }
        }
        Ok(total)
    }
}

impl ObjectStoreSource {
    async fn run_with_queue(&self, ctx: &SourceContext, queue: &dyn EventQueue) -> Result<()> {
        tracing::info!(source = %self.name, url = %self.opts.url, notify = ?self.opts.notify, "bucket source reading queue events");
        let sweep = (self.opts.sweep_interval_secs > 0)
            .then(|| Duration::from_secs(self.opts.sweep_interval_secs));
        // The first sweep runs at start, catching anything that landed while stopped.
        let mut next_sweep = tokio::time::Instant::now();
        loop {
            if let Some(every) = sweep
                && tokio::time::Instant::now() >= next_sweep
            {
                if let Err(e) = self.poll_once(ctx).await {
                    ctx.metrics.errors.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(source = %self.name, error = %e, "bucket sweep failed");
                }
                next_sweep = tokio::time::Instant::now() + every;
            }
            let received = tokio::select! {
                r = queue.receive() => r,
                _ = ctx.shutdown.cancelled() => return Ok(()),
            };
            match received {
                Ok(msgs) if !msgs.is_empty() => {
                    if let Err(e) = self.handle_messages(ctx, msgs).await {
                        ctx.metrics.errors.fetch_add(1, Ordering::Relaxed);
                        tracing::warn!(source = %self.name, error = %e, "acknowledging queue messages failed");
                    }
                }
                Ok(_) => {}
                Err(e) => {
                    ctx.metrics.errors.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(source = %self.name, error = %e, "reading the queue failed; retrying");
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(5)) => {}
                        _ = ctx.shutdown.cancelled() => return Ok(()),
                    }
                }
            }
        }
    }
}

#[async_trait]
impl Source for ObjectStoreSource {
    fn name(&self) -> &str {
        &self.name
    }

    async fn run(&self, ctx: SourceContext) -> Result<()> {
        if let Some(queue) = &self.queue {
            return self.run_with_queue(&ctx, queue.as_ref()).await;
        }
        let every = Duration::from_secs(self.opts.poll_interval_secs.max(1));
        tracing::info!(source = %self.name, url = %self.opts.url, "bucket source polling");
        loop {
            if let Err(e) = self.poll_once(&ctx).await {
                ctx.metrics.errors.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(source = %self.name, error = %e, "reading the bucket failed; will retry");
            }
            tokio::select! {
                _ = tokio::time::sleep(every) => {}
                _ = ctx.shutdown.cancelled() => return Ok(()),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::ParserRegistry;
    use soc_schema::decode_event;
    use soc_wal::{Wal, WalOptions};
    use std::io::Write;

    fn gz(text: &str) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        e.write_all(text.as_bytes()).unwrap();
        e.finish().unwrap()
    }

    fn source(dir: &std::path::Path, parser: &str, framing: &str) -> ObjectStoreSource {
        let cfg: SourceConfig = serde_json::from_value(serde_json::json!({
            "name": "bucket", "type": "object_store",
            "url": format!("file://{}", dir.display()),
            "parser": parser, "framing": framing,
        }))
        .unwrap();
        let env = BuildEnv {
            parsers: ParserRegistry::with_builtins(),
            http: Default::default(),
            mcp: Default::default(),
        };
        ObjectStoreSource::from_config(&cfg, &env).unwrap()
    }

    fn wal() -> Wal {
        let dir = tempfile::tempdir().unwrap().keep();
        Wal::open(
            dir,
            WalOptions {
                sync: false,
                ..Default::default()
            },
        )
        .unwrap()
    }

    fn ids(wal: &Wal) -> Vec<String> {
        wal.reader_from(1)
            .next_batch(1000)
            .unwrap()
            .into_iter()
            .map(|(_, p)| decode_event(&p).unwrap().uid)
            .collect()
    }

    #[tokio::test]
    async fn reads_gzip_waf_files_once() {
        let bucket = tempfile::tempdir().unwrap();
        let day = bucket.path().join("AWSLogs/2026/11/25");
        std::fs::create_dir_all(&day).unwrap();
        let waf = include_str!("../../testdata/aws_waf.jsonl");
        std::fs::write(day.join("a.log.gz"), gz(&format!("{waf}{{broken\n"))).unwrap();

        let src = source(bucket.path(), "aws_waf", "json_lines");
        let wal = wal();
        let ctx = SourceContext::for_test("bucket", wal.clone());
        assert_eq!(src.poll_once(&ctx).await.unwrap(), 2);
        assert_eq!(ctx.dead_letter.count(), 1);
        // Duplicate input: the same file is not read twice.
        assert_eq!(src.poll_once(&ctx).await.unwrap(), 0);
        assert_eq!(wal.last_seq(), 2);
    }

    /// A store whose keys containing `locked` can be listed but not read.
    #[derive(Debug)]
    struct Locked(object_store::memory::InMemory);

    impl std::fmt::Display for Locked {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("locked")
        }
    }

    #[async_trait]
    impl ObjectStore for Locked {
        async fn put_opts(
            &self,
            p: &ObjPath,
            v: object_store::PutPayload,
            o: object_store::PutOptions,
        ) -> object_store::Result<object_store::PutResult> {
            self.0.put_opts(p, v, o).await
        }
        async fn put_multipart_opts(
            &self,
            p: &ObjPath,
            o: object_store::PutMultipartOptions,
        ) -> object_store::Result<Box<dyn object_store::MultipartUpload>> {
            self.0.put_multipart_opts(p, o).await
        }
        async fn get_opts(
            &self,
            p: &ObjPath,
            o: object_store::GetOptions,
        ) -> object_store::Result<object_store::GetResult> {
            if p.as_ref().contains("locked") {
                return Err(object_store::Error::Generic {
                    store: "locked",
                    source: "no access to the key".into(),
                });
            }
            self.0.get_opts(p, o).await
        }
        fn delete_stream(
            &self,
            l: futures::stream::BoxStream<'static, object_store::Result<ObjPath>>,
        ) -> futures::stream::BoxStream<'static, object_store::Result<ObjPath>> {
            self.0.delete_stream(l)
        }
        fn list(
            &self,
            p: Option<&ObjPath>,
        ) -> futures::stream::BoxStream<'static, object_store::Result<ObjectMeta>> {
            self.0.list(p)
        }
        async fn list_with_delimiter(
            &self,
            p: Option<&ObjPath>,
        ) -> object_store::Result<object_store::ListResult> {
            self.0.list_with_delimiter(p).await
        }
        async fn copy_opts(
            &self,
            a: &ObjPath,
            b: &ObjPath,
            o: object_store::CopyOptions,
        ) -> object_store::Result<()> {
            self.0.copy_opts(a, b, o).await
        }
    }

    /// Files that cannot be read wait their turn behind the others.
    #[tokio::test]
    async fn unreadable_files_do_not_hold_up_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let mut src = source(dir.path(), "json", "json_lines");
        let store = Locked(object_store::memory::InMemory::new());
        for i in 0..150 {
            let p = ObjPath::from(format!("a/locked-{i:03}.json"));
            store.put(&p, "{}".into()).await.unwrap();
        }
        let good = ObjPath::from("z/good.json");
        store.put(&good, "{\"msg\":\"a\"}\n".into()).await.unwrap();
        src.store = Arc::new(store);
        let ctx = SourceContext::for_test("bucket", wal());
        // The first hundred fail, then the rest are reached.
        assert_eq!(src.poll_once(&ctx).await.unwrap(), 0);
        assert_eq!(src.poll_once(&ctx).await.unwrap(), 1);
        assert_eq!(ctx.metrics.errors.load(Ordering::Relaxed), 150);
        // Nothing is tried again before its time.
        assert_eq!(src.poll_once(&ctx).await.unwrap(), 0);
        assert_eq!(ctx.metrics.errors.load(Ordering::Relaxed), 150);
        let waits: Vec<u64> = (0..8).map(|_| src.failed("x").as_secs()).collect();
        assert_eq!(waits, [60, 120, 240, 480, 960, 1920, 3600, 3600]);
    }

    #[tokio::test]
    async fn a_damaged_gzip_keeps_what_came_before() {
        let bucket = tempfile::tempdir().unwrap();
        let lines: String = (0..20_000)
            .map(|i| format!("{{\"msg\":\"m{}\"}}\n", i * 7919))
            .collect();
        let mut packed = gz(&lines);
        let n = packed.len();
        packed.truncate(n / 2);
        std::fs::write(bucket.path().join("a.json.gz"), packed).unwrap();
        // One byte that is not UTF-8 costs its character, not the file.
        let mut latin = flate2::write::GzEncoder::new(Vec::new(), Default::default());
        latin.write_all(b"{\"msg\":\"caf\xe9\"}\n").unwrap();
        std::fs::write(bucket.path().join("b.json.gz"), latin.finish().unwrap()).unwrap();
        let src = source(bucket.path(), "json", "json_lines");
        let ctx = SourceContext::for_test("bucket", wal());
        let n = src.poll_once(&ctx).await.unwrap();
        assert!((5_000..19_000).contains(&n), "{n}");
        assert_eq!(ctx.dead_letter.count(), 1);
        assert_eq!(src.poll_once(&ctx).await.unwrap(), 0, "marked as read");
    }

    #[tokio::test]
    async fn a_file_is_read_up_to_the_limit() {
        let bucket = tempfile::tempdir().unwrap();
        let line = "{\"msg\":\"0123456789\"}\n";
        std::fs::write(bucket.path().join("a.json.gz"), gz(&line.repeat(100_000))).unwrap();
        std::fs::write(bucket.path().join("b.json"), line.repeat(100_000)).unwrap();
        std::fs::write(bucket.path().join("c.json"), line.repeat(10)).unwrap();
        let mut src = source(bucket.path(), "json", "json_lines");
        src.opts.max_file_bytes = 10 * line.len() as u64;
        let ctx = SourceContext::for_test("bucket", wal());
        assert_eq!(src.poll_once(&ctx).await.unwrap(), 30);
        assert_eq!(ctx.dead_letter.count(), 2, "a and b, not c");
    }

    /// One bad record in a CloudTrail file is set aside alone.
    #[tokio::test]
    async fn a_bad_cloudtrail_record_leaves_the_others() {
        let bucket = tempfile::tempdir().unwrap();
        let mut ct: serde_json::Value =
            serde_json::from_str(include_str!("../../testdata/cloudtrail.json")).unwrap();
        ct["Records"][1]
            .as_object_mut()
            .unwrap()
            .remove("eventTime");
        std::fs::write(bucket.path().join("ct.json"), ct.to_string()).unwrap();
        let src = source(bucket.path(), "cloudtrail", "document");
        let ctx = SourceContext::for_test("bucket", wal());
        assert_eq!(src.poll_once(&ctx).await.unwrap(), 2);
        assert_eq!(ctx.dead_letter.count(), 1);
    }

    #[tokio::test]
    async fn changed_file_is_read_again() {
        let bucket = tempfile::tempdir().unwrap();
        let src = source(bucket.path(), "json", "json_lines");
        let wal = wal();
        let ctx = SourceContext::for_test("bucket", wal.clone());
        std::fs::write(bucket.path().join("x.json"), "{\"msg\":\"a\"}\n").unwrap();
        assert_eq!(src.poll_once(&ctx).await.unwrap(), 1);
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(
            bucket.path().join("x.json"),
            "{\"msg\":\"a\"}\n{\"msg\":\"b\"}\n",
        )
        .unwrap();
        assert_eq!(src.poll_once(&ctx).await.unwrap(), 2);
    }

    #[tokio::test]
    async fn cloudtrail_documents_and_stable_ids_after_crash() {
        let bucket = tempfile::tempdir().unwrap();
        let ct = include_str!("../../testdata/cloudtrail.json");
        std::fs::write(bucket.path().join("ct.json.gz"), gz(ct)).unwrap();
        let src = source(bucket.path(), "cloudtrail", "document");

        // First run "crashes" after the WAL write but before the checkpoint:
        // simulate by using fresh checkpoints for the second run.
        let wal1 = wal();
        let ctx1 = SourceContext::for_test("bucket", wal1.clone());
        assert_eq!(src.poll_once(&ctx1).await.unwrap(), 3);
        let wal2 = wal();
        let ctx2 = SourceContext::for_test("bucket", wal2.clone());
        assert_eq!(src.poll_once(&ctx2).await.unwrap(), 3);
        assert_eq!(ids(&wal1), ids(&wal2));
    }

    #[tokio::test]
    async fn late_events_keep_their_event_time() {
        let bucket = tempfile::tempdir().unwrap();
        let ct = include_str!("../../testdata/cloudtrail.json");
        std::fs::write(bucket.path().join("ct.json"), ct).unwrap();
        let src = source(bucket.path(), "cloudtrail", "document");
        let wal = wal();
        let ctx = SourceContext::for_test("bucket", wal.clone());
        src.poll_once(&ctx).await.unwrap();
        let (_, p) = wal.reader_from(1).next_batch(1).unwrap().remove(0);
        let e = decode_event(&p).unwrap();
        assert_eq!(e.time.to_rfc3339(), "2026-11-25T09:12:01+00:00");
        assert!(e.received_time > e.time);
    }

    // ---- queue notifications ----

    use crate::sources::bucket_events::{PubSubQueue, SqsQueue};
    use axum::extract::State as AxState;
    use axum::http::HeaderMap;
    use std::collections::VecDeque;
    use std::sync::Mutex;

    #[derive(Default)]
    struct FakeQueue {
        pending: Mutex<VecDeque<serde_json::Value>>,
        acked: Mutex<Vec<String>>,
        auth: Mutex<Vec<String>>,
    }

    async fn sqs_handler(
        AxState(q): AxState<Arc<FakeQueue>>,
        h: HeaderMap,
        body: String,
    ) -> axum::Json<serde_json::Value> {
        q.auth
            .lock()
            .unwrap()
            .push(h["authorization"].to_str().unwrap().to_string());
        assert!(h.contains_key("x-amz-date"));
        let req: serde_json::Value = serde_json::from_str(&body).unwrap();
        match h["x-amz-target"].to_str().unwrap() {
            "AmazonSQS.ReceiveMessage" => {
                let msgs: Vec<_> = q.pending.lock().unwrap().drain(..).collect();
                axum::Json(serde_json::json!({ "Messages": msgs }))
            }
            "AmazonSQS.DeleteMessageBatch" => {
                for e in req["Entries"].as_array().unwrap() {
                    q.acked
                        .lock()
                        .unwrap()
                        .push(e["ReceiptHandle"].as_str().unwrap().to_string());
                }
                axum::Json(serde_json::json!({ "Successful": [], "Failed": [] }))
            }
            other => panic!("unexpected action {other}"),
        }
    }

    async fn pubsub_handler(
        AxState(q): AxState<Arc<FakeQueue>>,
        axum::extract::Path(rest): axum::extract::Path<String>,
        h: HeaderMap,
        body: String,
    ) -> axum::Json<serde_json::Value> {
        q.auth
            .lock()
            .unwrap()
            .push(h["authorization"].to_str().unwrap().to_string());
        let req: serde_json::Value = serde_json::from_str(&body).unwrap();
        if rest.ends_with(":pull") {
            let msgs: Vec<_> = q.pending.lock().unwrap().drain(..).collect();
            return axum::Json(serde_json::json!({ "receivedMessages": msgs }));
        }
        assert!(rest.ends_with(":acknowledge"), "{rest}");
        for id in req["ackIds"].as_array().unwrap() {
            q.acked
                .lock()
                .unwrap()
                .push(id.as_str().unwrap().to_string());
        }
        axum::Json(serde_json::json!({}))
    }

    async fn serve(app: axum::Router) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        url
    }

    fn s3_msg(handle: &str, key: &str) -> serde_json::Value {
        let body = serde_json::json!({"Records": [{"eventName": "ObjectCreated:Put", "s3": {"bucket": {"name": "logs"}, "object": {"key": key}}}]});
        serde_json::json!({"MessageId": handle, "ReceiptHandle": handle, "Body": body.to_string()})
    }

    fn bucket_with_files() -> tempfile::TempDir {
        let bucket = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(bucket.path().join("AWSLogs")).unwrap();
        std::fs::write(
            bucket.path().join("AWSLogs/a b.jsonl"),
            "{\"msg\":\"one\"}\n{\"msg\":\"two\"}\n",
        )
        .unwrap();
        std::fs::write(bucket.path().join("AWSLogs/skip.txt"), "not json\n").unwrap();
        bucket
    }

    fn json_source(dir: &std::path::Path) -> ObjectStoreSource {
        let cfg: SourceConfig = serde_json::from_value(serde_json::json!({
            "name": "bucket", "type": "object_store",
            "url": format!("file://{}", dir.display()),
            "parser": "json", "suffix": ".jsonl",
        }))
        .unwrap();
        let env = BuildEnv {
            parsers: ParserRegistry::with_builtins(),
            http: Default::default(),
            mcp: Default::default(),
        };
        ObjectStoreSource::from_config(&cfg, &env).unwrap()
    }

    #[tokio::test]
    async fn sqs_events_read_each_object_once_and_ack_after_storing() {
        let bucket = bucket_with_files();
        let fake = Arc::new(FakeQueue::default());
        let url = serve(
            axum::Router::new()
                .route("/", axum::routing::post(sqs_handler))
                .with_state(fake.clone()),
        )
        .await;
        let creds = Arc::new(object_store::StaticCredentialProvider::new(
            object_store::aws::AwsCredential {
                key_id: "AKIDTEST".into(),
                secret_key: "secret".into(),
                token: None,
            },
        ));
        let queue = Arc::new(
            SqsQueue::new(&format!("{url}/123456789012/waf"), "us-east-1", creds).unwrap(),
        );
        let src = json_source(bucket.path()).with_queue(queue.clone());
        let wal = wal();
        let ctx = SourceContext::for_test("bucket", wal.clone());

        fake.pending.lock().unwrap().extend([
            s3_msg("m1", "AWSLogs/a+b.jsonl"),  // URL-encoded space
            s3_msg("m2", "AWSLogs/a+b.jsonl"),  // duplicate notification
            s3_msg("m3", "AWSLogs/skip.txt"),   // filtered by suffix
            s3_msg("m4", "AWSLogs/gone.jsonl"), // deleted before we read it
            serde_json::json!({"ReceiptHandle": "m5", "Body": "{oops"}), // unreadable
            serde_json::json!({"ReceiptHandle": "m6", "Body": "{\"Event\":\"s3:TestEvent\"}"}),
        ]);
        let msgs = queue.receive().await.unwrap();
        assert_eq!(src.handle_messages(&ctx, msgs).await.unwrap(), 2);
        assert_eq!(
            wal.last_seq(),
            2,
            "the object is read once despite two notifications"
        );
        assert_eq!(
            *fake.acked.lock().unwrap(),
            vec!["m1", "m2", "m3", "m4", "m5", "m6"]
        );
        assert_eq!(ctx.dead_letter.count(), 1);
        // Every request is signed with SigV4 for SQS in the queue's region.
        for a in fake.auth.lock().unwrap().iter() {
            assert!(
                a.starts_with("AWS4-HMAC-SHA256 Credential=AKIDTEST/")
                    && a.contains("/us-east-1/sqs/aws4_request"),
                "{a}"
            );
        }
        // A sweep later finds nothing new: the object is checkpointed.
        assert_eq!(src.poll_once(&ctx).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn pubsub_events_and_run_loop_with_startup_sweep() {
        let bucket = bucket_with_files();
        std::fs::write(
            bucket.path().join("AWSLogs/later.jsonl"),
            "{\"msg\":\"three\"}\n",
        )
        .unwrap();
        let fake = Arc::new(FakeQueue::default());
        let url = serve(
            axum::Router::new()
                .route(
                    "/v1/projects/p/subscriptions/{rest}",
                    axum::routing::post(pubsub_handler),
                )
                .with_state(fake.clone()),
        )
        .await;
        let creds = Arc::new(object_store::StaticCredentialProvider::new(
            object_store::gcp::GcpCredential {
                bearer: "gcp-test-token".into(),
            },
        ));
        let queue = Arc::new(PubSubQueue::new(&url, "projects/p/subscriptions/s", creds).unwrap());
        let src = Arc::new(json_source(bucket.path()).with_queue(queue));
        let wal = wal();
        let ctx = SourceContext::for_test("bucket", wal.clone());

        let attrs = |t: &str, key: &str| serde_json::json!({"ackId": format!("{t}:{key}"), "message": {"attributes": {"eventType": t, "bucketId": "armor", "objectId": key}}});
        fake.pending.lock().unwrap().extend([
            attrs("OBJECT_FINALIZE", "AWSLogs/later.jsonl"),
            attrs("OBJECT_DELETE", "AWSLogs/old.jsonl"),
            serde_json::json!({"ackId": "x", "message": {"data": "aGk="}}),
        ]);
        let (run_src, run_ctx) = (src.clone(), ctx.clone());
        let task = tokio::spawn(async move { run_src.run(run_ctx).await });
        // Startup sweep reads both existing .jsonl files (3 events); the
        // FINALIZE event for an already-read object adds nothing.
        for _ in 0..100 {
            if fake.acked.lock().unwrap().len() == 3 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        ctx.shutdown.cancel();
        task.await.unwrap().unwrap();
        assert_eq!(wal.last_seq(), 3);
        assert_eq!(fake.acked.lock().unwrap().len(), 3);
        assert_eq!(ctx.dead_letter.count(), 1);
        assert!(
            fake.auth
                .lock()
                .unwrap()
                .iter()
                .all(|a| a == "Bearer gcp-test-token")
        );
    }

    #[test]
    fn queue_settings_are_checked() {
        let env = BuildEnv {
            parsers: ParserRegistry::with_builtins(),
            http: Default::default(),
            mcp: Default::default(),
        };
        for extra in [
            serde_json::json!({"notify": "sqs"}),
            serde_json::json!({"notify": "sqs", "queue_url": "https://sqs.us-east-1.amazonaws.com/1/q"}),
            serde_json::json!({"notify": "pubsub"}),
            serde_json::json!({"notify": "pubsub", "subscription": "projects/p/subscriptions/s"}),
        ] {
            let mut cfg = serde_json::json!({"name": "b", "type": "object_store", "url": "file:///tmp/x", "parser": "json"});
            cfg.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            let cfg: SourceConfig = serde_json::from_value(cfg).unwrap();
            // Missing queue settings, or a file:// url where s3:// or gs:// is needed.
            assert!(build(&cfg, &env).is_err(), "{extra}");
        }
    }
}
