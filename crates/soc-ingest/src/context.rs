//! Core services every source receives instead of building its own.

use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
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
    late: Option<Arc<LateWatch>>,
}

/// Log type of the platform's own notices about events that came in with a
/// time far in the past ([`EventSink::watching_late`]).
pub const LATE_EVENTS_TYPE: &str = "rust-soc:late-events";
/// Detection rules read events whose own time is at most seven days old. An
/// event this much older than its arrival is about to be, or already is, out
/// of their sight.
const LATE_AFTER: chrono::TimeDelta = chrono::TimeDelta::days(6);
/// One notice per host in this time.
const LATE_NOTICE_EVERY: chrono::TimeDelta = chrono::TimeDelta::hours(1);
/// Hosts remembered; past it all are forgotten, which repeats notices early.
const MAX_LATE_HOSTS: usize = 10_000;

/// Watches a live source (syslog, a forwarder) for events far behind.
struct LateWatch {
    source: String,
    /// When each host's last notice was made.
    told: Mutex<HashMap<String, DateTime<Utc>>>,
}

impl LateWatch {
    /// Notices for the hosts whose late events were not reported lately.
    fn notices(&self, events: &[Event], now: DateTime<Utc>) -> Vec<Event> {
        let mut late: std::collections::BTreeMap<&str, (usize, DateTime<Utc>)> = Default::default();
        for e in events.iter().filter(|e| now - e.time > LATE_AFTER) {
            let host = e.device_hostname.as_deref().unwrap_or("");
            let l = late.entry(host).or_insert((0, e.time));
            *l = (l.0 + 1, l.1.min(e.time));
        }
        if late.is_empty() {
            return Vec::new();
        }
        let told = self.told.lock().expect("late events lock");
        late.retain(|h, _| told.get(*h).is_none_or(|t| now - *t >= LATE_NOTICE_EVERY));
        drop(told);
        late.into_iter()
            .map(|(host, (n, oldest))| {
                let mut e = Event::new(now, &self.source, LATE_EVENTS_TYPE);
                e.received_time = now;
                e.severity_id = soc_schema::ocsf::severity::LOW;
                e.device_hostname = (!host.is_empty()).then(|| host.to_string());
                e.message = Some(format!(
                    "events from {} arrived up to {} days after their own time; detection rules only read events at most 7 days old",
                    if host.is_empty() { "an unnamed host" } else { host },
                    (now - oldest).num_days()
                ));
                e.unmapped = Some(serde_json::json!({
                    "events": n,
                    "oldest": oldest.to_rfc3339(),
                    "behind_secs": (now - oldest).num_seconds(),
                }));
                e
            })
            .collect()
    }

    fn told(&self, notices: &[Event], now: DateTime<Utc>) {
        let mut told = self.told.lock().expect("late events lock");
        if told.len() >= MAX_LATE_HOSTS {
            told.clear();
        }
        for n in notices {
            told.insert(n.device_hostname.clone().unwrap_or_default(), now);
        }
    }
}

impl EventSink {
    pub fn new(wal: Wal) -> Self {
        Self {
            wal,
            metrics: None,
            late: None,
        }
    }

    /// The same sink for a source that hears of things as they happen. Such
    /// events carry the time of their arrival, give or take a delay. One
    /// that is days behind (a host clock set back, a sender that makes its
    /// times up) is stored as it is, but no rule would ever look at it, so a
    /// notice goes in beside it, at the time of arrival.
    pub fn watching_late(&self, source: &str) -> Self {
        Self {
            late: Some(Arc::new(LateWatch {
                source: source.to_string(),
                told: Mutex::default(),
            })),
            ..self.clone()
        }
    }

    /// The same sink, counting into `metrics`.
    pub fn with_metrics(&self, metrics: Arc<SourceMetrics>) -> Self {
        Self {
            metrics: Some(metrics),
            ..self.clone()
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
        let mut payloads: Vec<Vec<u8>> = events
            .iter_mut()
            .map(|e| {
                e.received_time = now;
                e.bound_time();
                newest = newest.max(e.time.timestamp_millis());
                encode_event(e)
            })
            .collect();
        let notices = match &self.late {
            Some(l) => l.notices(events, now),
            None => Vec::new(),
        };
        payloads.extend(notices.iter().map(encode_event));
        self.wal.append_async(payloads).await?;
        if let Some(l) = self.late.as_ref().filter(|_| !notices.is_empty()) {
            l.told(&notices, now);
        }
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
        let map = serde_json::to_vec(&self.map).expect("map serializes");
        Ok(soc_files::replace(path, &map)?)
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
    max_bytes: u64,
}

/// A source's dead letters move to a second file at this size, and what was
/// there goes: a sender of rubbish must not fill the disk.
const MAX_DEAD_FILE: u64 = 64 * 1024 * 1024;
/// Most of one input kept, in bytes.
const MAX_DEAD_INPUT: usize = 1024 * 1024;

#[derive(Serialize)]
struct DeadLetterEntry<'a> {
    time: String,
    source: &'a str,
    origin: &'a str,
    reason: &'a str,
    input: &'a str,
    /// The input's whole length, when only its start is kept.
    #[serde(skip_serializing_if = "Option::is_none")]
    input_bytes: Option<usize>,
}

impl DeadLetter {
    pub fn new(dir: impl AsRef<Path>) -> Self {
        Self {
            dir: Some(dir.as_ref().to_path_buf()),
            lock: Arc::default(),
            count: Arc::default(),
            max_bytes: MAX_DEAD_FILE,
        }
    }

    /// Dead letter that only counts (tests).
    pub fn counting() -> Self {
        Self {
            dir: None,
            lock: Arc::default(),
            count: Arc::default(),
            max_bytes: MAX_DEAD_FILE,
        }
    }

    /// Records one failed input. `origin` says where it came from (a file
    /// name and line, a peer address).
    pub fn record(&self, source: &str, origin: &str, reason: &str, input: &str) {
        self.count.fetch_add(1, Ordering::Relaxed);
        let Some(dir) = &self.dir else {
            return;
        };
        // Enough to see what it was; a whole file can be one record.
        let end = input.floor_char_boundary(MAX_DEAD_INPUT);
        let entry = DeadLetterEntry {
            time: Utc::now().to_rfc3339(),
            source,
            origin,
            reason,
            input: &input[..end],
            input_bytes: (end < input.len()).then_some(input.len()),
        };
        let _g = self.lock.lock().expect("dead letter lock");
        let path = dir.join(format!("{source}.jsonl"));
        let res = soc_files::rotate(&path, self.max_bytes, 1).and_then(|_| {
            let mut f = soc_files::append(&path)?;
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

    /// Events days behind their arrival are stored as they are, with one
    /// notice per host and hour that rules can see.
    #[tokio::test]
    async fn events_far_behind_get_a_notice_beside_them() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(dir.path(), Default::default()).unwrap();
        let ctx = SourceContext::for_test("sys", wal.clone());
        let ev = |host: &str, days: i64| {
            let mut e = Event::new(Utc::now() - chrono::TimeDelta::days(days), "sys", "syslog");
            e.device_hostname = Some(host.into());
            e
        };
        let mut reader = wal.reader();
        let mut stored = || -> Vec<Event> {
            reader
                .next_batch(100)
                .unwrap()
                .iter()
                .map(|(_, p)| soc_schema::decode_event(p).unwrap())
                .collect()
        };
        // A bucket or a cloud API reads old logs on purpose: no notice.
        ctx.out.send(vec![ev("old", 30)]).await.unwrap();
        assert_eq!(stored().len(), 1);

        let live = ctx.out.watching_late("sys");
        live.send(vec![
            ev("web1", 0),
            ev("web2", 30),
            ev("web2", 400),
            ev("web3", 5),
        ])
        .await
        .unwrap();
        let got = stored();
        assert_eq!(got.len(), 5);
        assert!(Utc::now() - got[2].time > chrono::TimeDelta::days(399));
        let n = &got[4];
        assert_eq!(n.source_type, LATE_EVENTS_TYPE);
        assert_eq!(n.device_hostname.as_deref(), Some("web2"));
        assert_eq!(n.time, n.received_time);
        assert_eq!(n.unmapped.as_ref().unwrap()["events"], 2);
        assert!(n.message.as_ref().unwrap().contains("400 days"), "{n:?}");
        // Told once; another host is news.
        live.send(vec![ev("web2", 30)]).await.unwrap();
        assert_eq!(stored().len(), 1);
        live.send(vec![ev("web9", 30)]).await.unwrap();
        assert_eq!(stored().len(), 2);
    }

    #[test]
    fn dead_letters_stop_growing() {
        let dir = tempfile::tempdir().unwrap();
        let d = DeadLetter {
            max_bytes: 3 * MAX_DEAD_INPUT as u64,
            ..DeadLetter::new(dir.path())
        };
        // Two bytes a character: cut between characters.
        let long = "é".repeat(MAX_DEAD_INPUT);
        for _ in 0..12 {
            d.record("web", "peer", "bad", &long);
        }
        let size = |n: &str| std::fs::metadata(dir.path().join(n)).unwrap().len();
        assert!(size("web.jsonl") + size("web.jsonl.1") < 9 * MAX_DEAD_INPUT as u64);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
        let text = std::fs::read_to_string(dir.path().join("web.jsonl")).unwrap();
        let e: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
        assert_eq!(e["input"].as_str().unwrap().len(), MAX_DEAD_INPUT);
        assert_eq!(e["input_bytes"], 2 * MAX_DEAD_INPUT);
        assert_eq!(d.count(), 12);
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
