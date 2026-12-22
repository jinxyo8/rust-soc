//! Core services every source receives instead of building its own.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chrono::Utc;
use serde::Serialize;
use soc_schema::{Event, encode_event};
use soc_wal::Wal;
use tokio_util::sync::CancellationToken;

use crate::Result;

/// What a source gets from the platform.
#[derive(Clone)]
pub struct SourceContext {
    /// Name of the source instance this context belongs to.
    pub source_name: String,
    /// Where events go. `send` returns once the WAL has stored them.
    pub out: EventSink,
    /// Progress markers ("file X processed", "offset Y"), shared by all sources.
    pub checkpoints: Checkpoints,
    /// Credentials, never read from config files directly.
    pub secrets: Arc<dyn Secrets>,
    /// Lag, errors and event rate for the health page.
    pub metrics: Arc<SourceMetrics>,
    /// Input that could not be parsed.
    pub dead_letter: DeadLetter,
    /// Cancelled when the server shuts down.
    pub shutdown: CancellationToken,
}

/// Hands events to the WAL.
#[derive(Clone)]
pub struct EventSink {
    wal: Wal,
    metrics: Option<Arc<SourceMetrics>>,
}

impl EventSink {
    pub fn new(wal: Wal) -> Self {
        Self { wal, metrics: None }
    }

    /// The same sink, counting into `metrics`.
    pub fn with_metrics(&self, metrics: Arc<SourceMetrics>) -> Self {
        Self {
            wal: self.wal.clone(),
            metrics: Some(metrics),
        }
    }

    /// Hands events to the WAL, on their way from every source. One whose own
    /// time cannot be right gets the arrival time ([`Event::bound_time`]).
    ///
    /// Stores events durably. Sets `received_time` to now. Returns only after
    /// the WAL has synced them; ack your input after this, never before.
    /// On an error the events are still the caller's, to send again.
    pub async fn send_batch(&self, events: &mut [Event]) -> Result<()> {
        if events.is_empty() {
            return Ok(());
        }
        let now = Utc::now();
        let mut newest = i64::MIN;
        let payloads = events
            .iter_mut()
            .map(|e| {
                e.received_time = now;
                e.bound_time();
                newest = newest.max(e.time.timestamp_millis());
                encode_event(e)
            })
            .collect();
        self.wal.append_async(payloads).await?;
        if let Some(m) = &self.metrics {
            m.events.fetch_add(events.len() as u64, Ordering::Relaxed);
            m.last_event_time_ms.fetch_max(newest, Ordering::Relaxed);
            m.last_received_ms
                .store(now.timestamp_millis(), Ordering::Relaxed);
        }
        Ok(())
    }

    /// [`send_batch`](Self::send_batch) for a source that reads its input
    /// again when this fails.
    pub async fn send(&self, mut events: Vec<Event>) -> Result<()> {
        self.send_batch(&mut events).await
    }
}

/// Counters for one source.
#[derive(Debug, Default, Serialize)]
pub struct SourceMetrics {
    pub events: AtomicU64,
    pub bytes: AtomicU64,
    pub parse_errors: AtomicU64,
    pub errors: AtomicU64,
    /// The WAL refused the last write, and the source holds its events until
    /// it takes them.
    pub stalled: AtomicBool,
    /// Newest event time seen (ms since epoch); lag = received - this.
    pub last_event_time_ms: AtomicI64,
    pub last_received_ms: AtomicI64,
}

/// Durable key-value progress markers, namespaced by source.
///
/// Stored as one JSON file that is replaced atomically on every change.
#[derive(Clone)]
pub struct Checkpoints {
    inner: Arc<Mutex<CheckpointsInner>>,
}

struct CheckpointsInner {
    path: Option<PathBuf>,
    map: HashMap<String, String>,
}

impl Checkpoints {
    /// Opens (or creates) the checkpoint file. A damaged one is an error:
    /// taken as empty, every bucket would be read again from the start.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let map = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| {
                crate::IngestError::Other(format!(
                    "{} is damaged ({e}): restore it from a backup, or move it away to read every bucket again from the start",
                    path.display()
                ))
            })?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => HashMap::new(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self {
            inner: Arc::new(Mutex::new(CheckpointsInner {
                path: Some(path),
                map,
            })),
        })
    }

    /// Checkpoints that live only in memory (tests).
    pub fn in_memory() -> Self {
        Self {
            inner: Arc::new(Mutex::new(CheckpointsInner {
                path: None,
                map: HashMap::new(),
            })),
        }
    }

    fn key(source: &str, key: &str) -> String {
        format!("{source}/{key}")
    }

    pub fn get(&self, source: &str, key: &str) -> Option<String> {
        let g = self.inner.lock().expect("checkpoint lock");
        g.map.get(&Self::key(source, key)).cloned()
    }

    pub fn contains(&self, source: &str, key: &str) -> bool {
        self.get(source, key).is_some()
    }

    /// Saves a marker durably.
    pub fn set(&self, source: &str, key: &str, value: &str) -> Result<()> {
        let mut g = self.inner.lock().expect("checkpoint lock");
        g.map.insert(Self::key(source, key), value.to_string());
        g.persist()
    }
}

impl CheckpointsInner {
    fn persist(&self) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp = path.with_extension("tmp");
        {
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(&serde_json::to_vec(&self.map).expect("map serializes"))?;
            f.sync_all()?;
        }
        std::fs::rename(tmp, path)?;
        Ok(())
    }
}

/// Where credentials come from: the encrypted secret store in the server,
/// environment variables in tests.
pub use soc_secrets::{EnvSecrets, Secrets};

/// Records input that failed to parse, one JSON line per item.
#[derive(Clone)]
pub struct DeadLetter {
    dir: Option<PathBuf>,
    lock: Arc<Mutex<()>>,
    count: Arc<AtomicU64>,
}

#[derive(Serialize)]
struct DeadLetterEntry<'a> {
    time: String,
    source: &'a str,
    origin: &'a str,
    reason: &'a str,
    input: &'a str,
}

impl DeadLetter {
    pub fn new(dir: impl AsRef<Path>) -> Self {
        Self {
            dir: Some(dir.as_ref().to_path_buf()),
            lock: Arc::default(),
            count: Arc::default(),
        }
    }

    /// Dead letter that only counts (tests).
    pub fn counting() -> Self {
        Self {
            dir: None,
            lock: Arc::default(),
            count: Arc::default(),
        }
    }

    /// Records one failed input. `origin` says where it came from (a file
    /// name and line, a peer address).
    pub fn record(&self, source: &str, origin: &str, reason: &str, input: &str) {
        self.count.fetch_add(1, Ordering::Relaxed);
        let Some(dir) = &self.dir else {
            return;
        };
        let entry = DeadLetterEntry {
            time: Utc::now().to_rfc3339(),
            source,
            origin,
            reason,
            input,
        };
        let _g = self.lock.lock().expect("dead letter lock");
        let res = std::fs::create_dir_all(dir).and_then(|_| {
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join(format!("{source}.jsonl")))?;
            let mut line = serde_json::to_vec(&entry).expect("entry serializes");
            line.push(b'\n');
            f.write_all(&line)
        });
        if let Err(e) = res {
            tracing::error!(error = %e, source, "could not write dead letter");
        }
    }

    pub fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }
}

impl SourceContext {
    /// A context for tests: in-memory checkpoints, counting dead letter.
    pub fn for_test(source_name: &str, wal: Wal) -> Self {
        let metrics = Arc::new(SourceMetrics::default());
        Self {
            source_name: source_name.to_string(),
            out: EventSink::new(wal).with_metrics(metrics.clone()),
            checkpoints: Checkpoints::in_memory(),
            secrets: Arc::new(EnvSecrets),
            metrics,
            dead_letter: DeadLetter::counting(),
            shutdown: CancellationToken::new(),
        }
    }

    /// Records a parse failure in metrics and the dead letter.
    pub fn parse_failed(&self, origin: &str, reason: &str, input: &str) {
        self.metrics.parse_errors.fetch_add(1, Ordering::Relaxed);
        self.dead_letter
            .record(&self.source_name, origin, reason, input);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression: a sender's impossible time went into the WAL as it was,
    /// and into the newest event time the health page's lag is made from.
    #[tokio::test]
    async fn an_impossible_event_time_becomes_the_arrival_time() {
        use crate::parsers::ParserRegistry;
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(dir.path(), Default::default()).unwrap();
        let ctx = SourceContext::for_test("sys", wal.clone());
        let parsers = ParserRegistry::with_builtins();
        let mut events = Vec::new();
        for (parser, record) in [
            (
                "syslog",
                "<13>1 9999-12-31T23:59:59Z web1 app - - - far future",
            ),
            (
                "syslog",
                "<13>1 0001-01-01T00:00:00+14:00 web1 app - - - far past",
            ),
            ("json", r#"{"time":8210266876799,"msg":"epoch, year 2230"}"#),
            (
                "json",
                r#"{"time":8210266876799999,"msg":"epoch, out of range"}"#,
            ),
        ] {
            events.extend(parsers.get(parser).unwrap().parse("sys", record).unwrap());
        }
        let before = Utc::now();
        ctx.out.send(events).await.unwrap();
        let after = Utc::now();
        let stored = wal.reader().next_batch(10).unwrap();
        assert_eq!(stored.len(), 4);
        for (_, payload) in stored {
            let e = soc_schema::decode_event(&payload).unwrap();
            assert!(e.time >= before && e.time <= after, "{e:?}");
            assert_eq!(e.time, e.received_time);
        }
        assert!(ctx.metrics.last_event_time_ms.load(Ordering::Relaxed) <= after.timestamp_millis());
    }

    #[test]
    fn a_damaged_checkpoint_file_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("cp.json");
        std::fs::write(&p, "{\"s3/file-a\": \"et").unwrap();
        let e = Checkpoints::open(&p).err().unwrap().to_string();
        assert!(e.contains("cp.json is damaged"), "{e}");
        assert!(p.exists(), "left for whoever looks");
    }

    #[test]
    fn checkpoints_survive_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("cp.json");
        let c = Checkpoints::open(&p).unwrap();
        c.set("s3", "file-a", "etag1").unwrap();
        let c = Checkpoints::open(&p).unwrap();
        assert_eq!(c.get("s3", "file-a").as_deref(), Some("etag1"));
        assert!(!c.contains("other", "file-a"));
    }

    #[test]
    fn dead_letter_writes_jsonl() {
        let dir = tempfile::tempdir().unwrap();
        let d = DeadLetter::new(dir.path());
        d.record("waf", "file.gz:3", "bad json", "{oops");
        assert_eq!(d.count(), 1);
        let text = std::fs::read_to_string(dir.path().join("waf.jsonl")).unwrap();
        assert!(text.contains("bad json"));
    }
}
