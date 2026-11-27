//! One generic source for logs that land in cloud buckets: CloudTrail,
//! AWS WAF, GCP logs exported to Cloud Storage, and later Cloudflare Logpush.
//!
//! It has three swappable parts:
//!
//! - **Notifier**: how new files are found. `poll` lists the bucket on an
//!   interval and also runs backfills (`since`). SQS and Pub/Sub notifiers
//!   are planned behind the same option.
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

use std::io::Read;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use futures::TryStreamExt;
use object_store::path::Path as ObjPath;
use object_store::{ObjectMeta, ObjectStore, ObjectStoreExt};
use serde::Deserialize;

use crate::parsers::Parser;
use crate::registry::{BuildEnv, SourceConfig};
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
    /// Only keys ending with this suffix, e.g. ".json.gz".
    #[serde(default)]
    suffix: Option<String>,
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

/// Events per WAL write while reading a large file.
const CHUNK: usize = 5000;

/// Bucket source.
pub struct ObjectStoreSource {
    name: String,
    store: Arc<dyn ObjectStore>,
    prefix: ObjPath,
    parser: Arc<dyn Parser>,
    opts: Options,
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
        if opts.notify != Notify::Poll {
            return Err(IngestError::Config(format!(
                "source {}: notify = {:?} is not available yet; use notify = \"poll\"",
                cfg.name, opts.notify
            )));
        }
        let parser = env.parsers.get(&opts.parser).ok_or_else(|| {
            IngestError::Config(format!(
                "source {}: unknown parser {}",
                cfg.name, opts.parser
            ))
        })?;
        let (store, prefix) = open_store(&opts.url)?;
        Ok(ObjectStoreSource {
            name: cfg.name.clone(),
            store,
            prefix,
            parser,
            opts,
        })
    }
}

fn version_of(meta: &ObjectMeta) -> String {
    meta.e_tag
        .clone()
        .or_else(|| meta.version.clone())
        .unwrap_or_else(|| format!("{}-{}", meta.last_modified.timestamp_millis(), meta.size))
}

impl ObjectStoreSource {
    /// Lists files that still need processing, oldest key first.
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
        all.sort_by(|a, b| a.location.cmp(&b.location));
        all.truncate(self.opts.max_files_per_poll);
        Ok(all)
    }

    /// Reads, parses and stores one file, then checkpoints it.
    pub async fn process(&self, ctx: &SourceContext, meta: &ObjectMeta) -> Result<usize> {
        let key = meta.location.to_string();
        let version = version_of(meta);
        let bytes = self.store.get(&meta.location).await?.bytes().await?;
        ctx.metrics
            .bytes
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        let gz = match self.opts.compression {
            Compression::Gzip => true,
            Compression::None => false,
            Compression::Auto => key.ends_with(".gz"),
        };
        let text = if gz {
            let mut s = String::new();
            if let Err(e) = flate2::read::MultiGzDecoder::new(&bytes[..]).read_to_string(&mut s) {
                ctx.parse_failed(&key, &format!("gzip: {e}"), "");
                ctx.checkpoints.set(&self.name, &key, &version)?;
                return Ok(0);
            }
            s
        } else {
            String::from_utf8_lossy(&bytes).into_owned()
        };

        let records: Vec<&str> = match self.opts.framing {
            Framing::JsonLines => text.lines().collect(),
            Framing::Document => vec![text.as_str()],
        };
        let mut sent = 0;
        let mut buf = Vec::new();
        for (i, rec) in records.iter().enumerate() {
            if rec.trim().is_empty() {
                continue;
            }
            match self.parser.parse(&self.name, rec) {
                Ok(events) => {
                    for (j, mut e) in events.into_iter().enumerate() {
                        let id = format!("{}/{key}@{version}#{i}.{j}", self.name);
                        e.uid = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, id.as_bytes())
                            .to_string();
                        buf.push(e);
                    }
                }
                Err(err) => ctx.parse_failed(&format!("{key}:{}", i + 1), &err.0, rec),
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

    /// One poll: processes every pending file. Returns events sent.
    pub async fn poll_once(&self, ctx: &SourceContext) -> Result<usize> {
        let mut total = 0;
        for meta in self.pending(ctx).await? {
            if ctx.shutdown.is_cancelled() {
                break;
            }
            match self.process(ctx, &meta).await {
                Ok(n) => total += n,
                Err(e) => {
                    ctx.metrics.errors.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(source = %self.name, file = %meta.location, error = %e, "file failed; will retry");
                }
            }
        }
        Ok(total)
    }
}

#[async_trait]
impl Source for ObjectStoreSource {
    fn name(&self) -> &str {
        &self.name
    }

    async fn run(&self, ctx: SourceContext) -> Result<()> {
        let every = Duration::from_secs(self.opts.poll_interval_secs.max(1));
        tracing::info!(source = %self.name, url = %self.opts.url, "bucket source polling");
        loop {
            if let Err(e) = self.poll_once(&ctx).await {
                ctx.metrics.errors.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(source = %self.name, error = %e, "bucket listing failed");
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

    #[test]
    fn sqs_is_rejected_for_now() {
        let cfg: SourceConfig = serde_json::from_value(serde_json::json!({
            "name": "b", "type": "object_store", "url": "file:///tmp/x", "parser": "json", "notify": "sqs"
        }))
        .unwrap();
        let env = BuildEnv {
            parsers: ParserRegistry::with_builtins(),
            http: Default::default(),
        };
        assert!(build(&cfg, &env).is_err());
    }
}
