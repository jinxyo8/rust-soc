//! Moves events from the WAL into storage.
//!
//! The pipeline reads WAL records in order, decodes them into events, applies
//! [`Transform`]s, converts them into one Arrow batch and writes it to the
//! [`Store`]. Only after the store confirms does it commit the WAL, so a
//! crash replays the uncommitted records instead of losing them. A failed
//! store write is retried with backoff and never skipped. A write that may
//! repeat one already done (a retry, a replay) first asks the store which
//! ids it holds, so each event is stored once.

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::Duration;

use std::collections::{HashSet, VecDeque};

use soc_schema::{Event, decode_event, is_stable_uid, to_record_batch};
use soc_store::Store;
use soc_wal::{Wal, WalReader};
use tokio_util::sync::CancellationToken;

/// A change applied to every event before storage (enrichment, defaults).
pub trait Transform: Send + Sync {
    fn apply(&self, event: &mut Event);
}

/// Pipeline options.
#[derive(Debug, Clone)]
pub struct PipelineOptions {
    /// Most events in one storage write.
    pub batch_size: usize,
    /// How long to wait for more events before writing a partial batch.
    pub flush_interval: Duration,
    /// Longest wait between retries of a failed store write.
    pub max_backoff: Duration,
}

impl Default for PipelineOptions {
    fn default() -> Self {
        Self {
            batch_size: 1000,
            flush_interval: Duration::from_secs(1),
            max_backoff: Duration::from_secs(30),
        }
    }
}

/// Counters for the health page.
#[derive(Debug, Default)]
pub struct PipelineMetrics {
    pub events_written: AtomicU64,
    pub batches_written: AtomicU64,
    pub decode_errors: AtomicU64,
    /// Events left out because the store already held them (a retried or
    /// replayed batch, a forwarder's resend).
    pub duplicates_dropped: AtomicU64,
    pub store_errors: AtomicU64,
    /// The last write failed and is being retried.
    pub store_failing: std::sync::atomic::AtomicBool,
    /// The last write error, for the health page.
    pub last_store_error: std::sync::Mutex<Option<String>>,
    /// Milliseconds since the epoch of the latest moment the pipeline was
    /// caught up: every record that was durable in the WAL at that moment is
    /// now in the store. 0 until the first time it catches up.
    pub caught_up_ms: AtomicI64,
}

impl PipelineMetrics {
    /// The latest moment every record then in the WAL had reached the store,
    /// or `None` before the pipeline first caught up. Detections must not
    /// look at events received after this, because they may not be stored
    /// yet (see `soc_detect::DetectOptions::stored_through`).
    pub fn caught_up(&self) -> Option<chrono::DateTime<chrono::Utc>> {
        match self.caught_up_ms.load(Ordering::Acquire) {
            0 => None,
            ms => chrono::DateTime::from_timestamp_millis(ms),
        }
    }
}

/// The WAL-to-store pipeline.
pub struct Pipeline {
    wal: Wal,
    store: Arc<dyn Store>,
    opts: PipelineOptions,
    transforms: Vec<Box<dyn Transform>>,
    metrics: Arc<PipelineMetrics>,
    recent: std::sync::Mutex<RecentUids>,
}

impl Pipeline {
    pub fn new(wal: Wal, store: Arc<dyn Store>, opts: PipelineOptions) -> Self {
        Self {
            wal,
            store,
            opts,
            transforms: Vec::new(),
            metrics: Arc::default(),
            recent: Default::default(),
        }
    }

    /// Adds a transform. Transforms run in the order they were added.
    pub fn with_transform(mut self, t: impl Transform + 'static) -> Self {
        self.transforms.push(Box::new(t));
        self
    }

    pub fn metrics(&self) -> Arc<PipelineMetrics> {
        self.metrics.clone()
    }

    /// Runs until `shutdown` is cancelled, then flushes what it has read.
    ///
    /// The WAL checkpoint only ever covers a contiguous prefix of stored
    /// records: once a batch ends without being stored, the pipeline stops
    /// reading, so no later commit can acknowledge it. It stays in the WAL
    /// and replays on the next start.
    pub async fn run(self, shutdown: CancellationToken) {
        let mut reader = self.wal.reader();
        let run = RunInfo {
            replay_until: self.wal.last_seq(),
            cold_until: std::time::Instant::now() + COLD_START,
        };
        tracing::info!(
            from = reader.position(),
            replay_until = run.replay_until,
            "pipeline started"
        );
        'run: loop {
            // Everything durable at `sampled` has a sequence number up to
            // `target`. Once the reader is past it and the batch is stored,
            // the store holds every event received before `sampled`.
            let sampled = chrono::Utc::now();
            let target = self.wal.last_seq();
            let records = self.collect(&mut reader, &shutdown).await;
            if !records.is_empty() && self.flush(records, &shutdown, &run).await == Flush::Stopped {
                break;
            }
            if reader.position() > target {
                self.metrics
                    .caught_up_ms
                    .fetch_max(sampled.timestamp_millis(), Ordering::AcqRel);
            }
            if shutdown.is_cancelled() {
                // Drain what is already durable, then stop.
                loop {
                    let rest = reader.next_batch(self.opts.batch_size).unwrap_or_default();
                    if rest.is_empty() || self.flush(rest, &shutdown, &run).await == Flush::Stopped
                    {
                        break 'run;
                    }
                }
            }
        }
        tracing::info!(committed = self.wal.committed(), "pipeline stopped");
    }

    /// Reads up to one batch, waiting at most `flush_interval` for it to fill.
    async fn collect(
        &self,
        reader: &mut WalReader,
        shutdown: &CancellationToken,
    ) -> Vec<(u64, Vec<u8>)> {
        let deadline = tokio::time::Instant::now() + self.opts.flush_interval;
        let mut out = Vec::new();
        loop {
            match reader.next_batch(self.opts.batch_size - out.len()) {
                Ok(b) => out.extend(b),
                Err(e) => {
                    tracing::error!(error = %e, "WAL read failed");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
            }
            if out.len() >= self.opts.batch_size || shutdown.is_cancelled() {
                return out;
            }
            let seen = reader.position().saturating_sub(1);
            tokio::select! {
                _ = self.wal.wait_for(seen) => {}
                _ = tokio::time::sleep_until(deadline) => return out,
                _ = shutdown.cancelled() => return out,
            }
        }
    }

    /// Stores one batch and commits it. Retries with backoff until the store
    /// confirms, so it returns [`Flush::Stopped`] only on shutdown; the
    /// caller must then not read or commit anything after this batch.
    ///
    /// Each event is stored once. Before a write that may repeat one already
    /// done (a retry after a failed write, which may have stored part of the
    /// batch; records replayed after a restart, which may have been stored
    /// before it), the pipeline asks the store which ids it already holds
    /// and leaves those out. Events a forwarder sent again (same
    /// [`stable_uid`](soc_schema::stable_uid)) are left out when they were
    /// stored in the last hour, or, in the first minutes after a start, when
    /// the store already holds them.
    async fn flush(
        &self,
        records: Vec<(u64, Vec<u8>)>,
        shutdown: &CancellationToken,
        run: &RunInfo,
    ) -> Flush {
        let last_seq = records.last().map(|(s, _)| *s).unwrap_or(0);
        let mut events = Vec::with_capacity(records.len());
        // Ids to look up in the store before the first write.
        let mut check: HashSet<String> = HashSet::new();
        let cold = std::time::Instant::now() < run.cold_until;
        {
            let recent = self.recent.lock().expect("recent ids lock");
            let mut seen: HashSet<String> = HashSet::new();
            for (seq, payload) in &records {
                match decode_event(payload) {
                    Ok(mut e) => {
                        // The ingest side does this too; records written to
                        // the WAL by an older version still need it.
                        e.bound_time();
                        for t in &self.transforms {
                            t.apply(&mut e);
                        }
                        let stable = is_stable_uid(&e.uid);
                        if (stable && recent.contains(&e.uid)) || !seen.insert(e.uid.clone()) {
                            self.metrics
                                .duplicates_dropped
                                .fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        if *seq <= run.replay_until || (stable && cold) {
                            check.insert(e.uid.clone());
                        }
                        events.push(e);
                    }
                    Err(err) => {
                        // Sources only write valid events, so this means disk
                        // corruption the CRC missed or a schema change. Skip it.
                        self.metrics.decode_errors.fetch_add(1, Ordering::Relaxed);
                        tracing::error!(seq, error = %err, "undecodable WAL record skipped");
                    }
                }
            }
        }
        if !events.is_empty() {
            let mut backoff = Duration::from_millis(200);
            // Built once and reused across write retries (cloning shares the
            // column buffers); built again when stored events are left out.
            let mut built: Option<soc_store::RecordBatch> = None;
            loop {
                let result = match self.leave_out_stored(&mut events, &check).await {
                    Err(e) => Err(format!("could not check for stored events: {e}")),
                    Ok(dropped) => {
                        if dropped > 0 {
                            built = None;
                        }
                        check.clear();
                        if events.is_empty() {
                            break;
                        }
                        // A batch that cannot be built is held and retried like
                        // a failed write, never skipped: it stays in the WAL.
                        let batch = match &built {
                            Some(b) => Ok(b.clone()),
                            None => to_record_batch(&events)
                                .map_err(|e| format!("could not build batch: {e}")),
                        };
                        match batch {
                            Ok(b) => {
                                built = Some(b.clone());
                                self.store.write(b).await.map_err(|e| e.to_string())
                            }
                            Err(e) => Err(e),
                        }
                    }
                };
                match result {
                    Ok(()) => {
                        self.metrics.store_failing.store(false, Ordering::Relaxed);
                        break;
                    }
                    Err(e) => {
                        // The write may have stored part of the batch (a
                        // backend that writes in chunks, a cut-off answer):
                        // check every event before writing again.
                        check = events.iter().map(|e| e.uid.clone()).collect();
                        self.metrics.store_errors.fetch_add(1, Ordering::Relaxed);
                        self.metrics.store_failing.store(true, Ordering::Relaxed);
                        if let Ok(mut last) = self.metrics.last_store_error.lock() {
                            *last = Some(e.chars().take(500).collect());
                        }
                        tracing::warn!(error = %e, retry_in = ?backoff, "store write failed");
                        // On shutdown, stop retrying; the WAL replays on restart.
                        tokio::select! {
                            _ = tokio::time::sleep(backoff) => {}
                            _ = shutdown.cancelled() => {
                                tracing::warn!(
                                    from = records.first().map(|(s, _)| *s),
                                    to = last_seq,
                                    "batch not stored before shutdown; it replays on restart"
                                );
                                return Flush::Stopped;
                            }
                        }
                        backoff = (backoff * 2).min(self.opts.max_backoff);
                    }
                }
            }
            if !events.is_empty() {
                self.metrics
                    .events_written
                    .fetch_add(events.len() as u64, Ordering::Relaxed);
                self.metrics.batches_written.fetch_add(1, Ordering::Relaxed);
                let mut recent = self.recent.lock().expect("recent ids lock");
                for e in &events {
                    if is_stable_uid(&e.uid) {
                        recent.insert(e.uid.clone());
                    }
                }
            }
        }
        if let Err(e) = self.wal.commit(last_seq) {
            // The data is stored, so a later commit covers these records.
            tracing::error!(error = %e, "WAL commit failed; records will replay");
        }
        Flush::Committed
    }

    /// Removes from `events` those in `check` that the store already holds;
    /// returns how many.
    async fn leave_out_stored(
        &self,
        events: &mut Vec<Event>,
        check: &HashSet<String>,
    ) -> soc_store::Result<usize> {
        if check.is_empty() {
            return Ok(0);
        }
        let (mut from, mut to) = (None, None);
        let mut uids = Vec::with_capacity(check.len());
        for e in events.iter().filter(|e| check.contains(&e.uid)) {
            from = Some(from.map_or(e.time, |f: chrono::DateTime<chrono::Utc>| f.min(e.time)));
            to = Some(to.map_or(e.time, |t: chrono::DateTime<chrono::Utc>| t.max(e.time)));
            uids.push(e.uid.clone());
        }
        let (Some(from), Some(to)) = (from, to) else {
            return Ok(0);
        };
        // A forwarder's resend is parsed again; a record without its own
        // time gets the time it arrived, so its copy can differ by minutes.
        let margin = chrono::Duration::hours(1);
        let stored = self
            .store
            .stored_uids(&uids, from - margin, to + margin)
            .await?;
        if stored.is_empty() {
            return Ok(0);
        }
        let before = events.len();
        events.retain(|e| !stored.contains(&e.uid));
        let dropped = before - events.len();
        self.metrics
            .duplicates_dropped
            .fetch_add(dropped as u64, Ordering::Relaxed);
        tracing::info!(dropped, "left out events the store already holds");
        Ok(dropped)
    }
}

/// What a run of the pipeline knows from its start.
struct RunInfo {
    /// Records up to here were in the WAL, not committed, when the run
    /// started: the last run may have stored them before it stopped.
    replay_until: u64,
    /// Until then, forwarded events (stable ids) are also looked up in the
    /// store: the ids stored before the start are not in memory.
    cold_until: std::time::Instant,
}

/// How long forwarded events are looked up in the store after a start.
const COLD_START: Duration = Duration::from_secs(600);

/// The stable ids stored in the last hour (at most [`RECENT_MAX`]), so a
/// forwarder's resend is stored once.
#[derive(Default)]
struct RecentUids {
    set: HashSet<String>,
    order: VecDeque<(std::time::Instant, String)>,
}

const RECENT_FOR: Duration = Duration::from_secs(3600);
const RECENT_MAX: usize = 500_000;

impl RecentUids {
    fn contains(&self, uid: &str) -> bool {
        self.set.contains(uid)
    }

    fn insert(&mut self, uid: String) {
        let now = std::time::Instant::now();
        while let Some((t, _)) = self.order.front() {
            if self.order.len() < RECENT_MAX && now.duration_since(*t) < RECENT_FOR {
                break;
            }
            let (_, old) = self.order.pop_front().expect("front");
            self.set.remove(&old);
        }
        if self.set.insert(uid.clone()) {
            self.order.push_back((now, uid));
        }
    }
}

/// How [`Pipeline::flush`] ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flush {
    /// The store accepted the batch (or it held only undecodable records)
    /// and the WAL was asked to commit it.
    Committed,
    /// Shutdown came before the store accepted the batch. Nothing was
    /// committed and nothing after it may be.
    Stopped,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;

    use async_trait::async_trait;
    use chrono::Utc;
    use soc_schema::encode_event;
    use soc_store::{QueryResult, StoreError};
    use soc_wal::WalOptions;

    /// A store that fails the first `fail` writes and records row counts.
    #[derive(Default)]
    struct FakeStore {
        fail: AtomicUsize,
        rows: Mutex<Vec<usize>>,
    }

    #[async_trait]
    impl Store for FakeStore {
        fn name(&self) -> &'static str {
            "fake"
        }
        async fn init(&self) -> soc_store::Result<()> {
            Ok(())
        }
        async fn write(&self, batch: soc_store::RecordBatch) -> soc_store::Result<()> {
            if self.fail.load(Ordering::SeqCst) > 0 {
                self.fail.fetch_sub(1, Ordering::SeqCst);
                return Err(StoreError::Write("down".into()));
            }
            self.rows.lock().unwrap().push(batch.num_rows());
            Ok(())
        }
        async fn query(&self, _: &str, _: usize) -> soc_store::Result<QueryResult> {
            Ok(QueryResult::default())
        }
        async fn health(&self) -> soc_store::Result<()> {
            Ok(())
        }
    }

    struct Tag;
    impl Transform for Tag {
        fn apply(&self, e: &mut Event) {
            e.product_name = Some("tagged".into());
        }
    }

    fn events(n: usize) -> Vec<Vec<u8>> {
        (0..n)
            .map(|_| encode_event(&Event::new(Utc::now(), "t", "syslog")))
            .collect()
    }

    fn opts() -> PipelineOptions {
        PipelineOptions {
            batch_size: 4,
            flush_interval: Duration::from_millis(50),
            max_backoff: Duration::from_millis(50),
        }
    }

    async fn wait_until(f: impl Fn() -> bool) {
        for _ in 0..200 {
            if f() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("condition not met");
    }

    #[tokio::test]
    async fn writes_batches_and_commits() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(
            dir.path(),
            WalOptions {
                sync: false,
                ..Default::default()
            },
        )
        .unwrap();
        let store = Arc::new(FakeStore::default());
        let p = Pipeline::new(wal.clone(), store.clone(), opts()).with_transform(Tag);
        let metrics = p.metrics();
        let stop = CancellationToken::new();
        let h = tokio::spawn(p.run(stop.clone()));
        wal.append(&events(10)).unwrap();
        wait_until(|| wal.committed() == 10).await;
        assert_eq!(store.rows.lock().unwrap().iter().sum::<usize>(), 10);
        assert!(store.rows.lock().unwrap().iter().all(|n| *n <= 4));
        assert_eq!(metrics.events_written.load(Ordering::Relaxed), 10);
        stop.cancel();
        h.await.unwrap();
    }

    #[tokio::test]
    async fn retries_until_store_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(
            dir.path(),
            WalOptions {
                sync: false,
                ..Default::default()
            },
        )
        .unwrap();
        let store = Arc::new(FakeStore::default());
        store.fail.store(3, Ordering::SeqCst);
        let p = Pipeline::new(wal.clone(), store.clone(), opts());
        let metrics = p.metrics();
        let stop = CancellationToken::new();
        let h = tokio::spawn(p.run(stop.clone()));
        wal.append(&events(2)).unwrap();
        // While writes fail, health can say so, with the error.
        wait_until(|| metrics.store_failing.load(Ordering::Relaxed)).await;
        assert!(metrics.last_store_error.lock().unwrap().is_some());
        wait_until(|| wal.committed() == 2).await;
        assert_eq!(store.rows.lock().unwrap().as_slice(), &[2]);
        assert!(!metrics.store_failing.load(Ordering::Relaxed), "recovered");
        assert_eq!(metrics.store_errors.load(Ordering::Relaxed), 3);
        stop.cancel();
        h.await.unwrap();
    }

    /// A store that records event uids and fails every write holding a
    /// uid in `fail_uids`. The first failed write is reported on `failed`.
    struct UidStore {
        fail_uids: Mutex<Vec<String>>,
        stored: Mutex<Vec<String>>,
        failed: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    }

    impl UidStore {
        fn new(fail: &[&str]) -> (Arc<Self>, tokio::sync::oneshot::Receiver<()>) {
            let (tx, rx) = tokio::sync::oneshot::channel();
            let store = Arc::new(Self {
                fail_uids: Mutex::new(fail.iter().map(|s| s.to_string()).collect()),
                stored: Mutex::default(),
                failed: Mutex::new(Some(tx)),
            });
            (store, rx)
        }
    }

    #[async_trait]
    impl Store for UidStore {
        fn name(&self) -> &'static str {
            "uids"
        }
        async fn init(&self) -> soc_store::Result<()> {
            Ok(())
        }
        async fn write(&self, batch: soc_store::RecordBatch) -> soc_store::Result<()> {
            let col = batch.column_by_name("uid").expect("uid column");
            let uids: Vec<String> = (0..batch.num_rows())
                .map(|i| arrow::util::display::array_value_to_string(col, i).unwrap())
                .collect();
            let fail = self.fail_uids.lock().unwrap();
            if uids.iter().any(|u| fail.contains(u)) {
                if let Some(tx) = self.failed.lock().unwrap().take() {
                    let _ = tx.send(());
                }
                return Err(StoreError::Write("down".into()));
            }
            self.stored.lock().unwrap().extend(uids);
            Ok(())
        }
        async fn query(&self, _: &str, _: usize) -> soc_store::Result<QueryResult> {
            Ok(QueryResult::default())
        }
        async fn health(&self) -> soc_store::Result<()> {
            Ok(())
        }
    }

    /// Events with the given stable uids.
    fn events_with_uids(uids: &[&str]) -> Vec<Vec<u8>> {
        uids.iter()
            .map(|u| {
                let mut e = Event::new(Utc::now(), "t", "syslog");
                e.uid = u.to_string();
                encode_event(&e)
            })
            .collect()
    }

    fn open_wal(dir: &std::path::Path) -> Wal {
        Wal::open(
            dir,
            WalOptions {
                sync: false,
                ..Default::default()
            },
        )
        .unwrap()
    }

    fn opts_batch(batch_size: usize) -> PipelineOptions {
        PipelineOptions {
            batch_size,
            // Long enough that only shutdown ends the first retry wait.
            flush_interval: Duration::from_millis(50),
            max_backoff: Duration::from_secs(60),
        }
    }

    /// Regression: a batch whose write was still failing at shutdown must
    /// not be acknowledged by the commit of a later batch that the
    /// shutdown drain wrote successfully.
    #[tokio::test]
    async fn failed_batch_at_shutdown_is_not_committed_past() {
        let dir = tempfile::tempdir().unwrap();
        {
            let wal = open_wal(dir.path());
            wal.append(&events_with_uids(&["1", "2", "3", "4"]))
                .unwrap();
            // Writes holding event 1 fail; the batch [3, 4] would succeed.
            let (store, failed) = UidStore::new(&["1"]);
            let p = Pipeline::new(wal.clone(), store.clone(), opts_batch(2));
            let stop = CancellationToken::new();
            let h = tokio::spawn(p.run(stop.clone()));
            // Shut down while the first batch waits for its retry.
            failed.await.unwrap();
            stop.cancel();
            h.await.unwrap();
            assert_eq!(wal.committed(), 0, "checkpoint must not move");
            assert!(
                store.stored.lock().unwrap().is_empty(),
                "nothing after the failed batch is written before it"
            );
        }
        // Every record is still pending, in order.
        let wal = open_wal(dir.path());
        assert_eq!(wal.committed(), 0);
        let replay: Vec<String> = wal
            .reader()
            .next_batch(10)
            .unwrap()
            .iter()
            .map(|(_, p)| decode_event(p).unwrap().uid)
            .collect();
        assert_eq!(replay, ["1", "2", "3", "4"]);
        // A healthy restart stores each event once and commits all four.
        let (store, _) = UidStore::new(&[]);
        let p = Pipeline::new(wal.clone(), store.clone(), opts_batch(2));
        let stop = CancellationToken::new();
        let h = tokio::spawn(p.run(stop.clone()));
        wait_until(|| wal.committed() == 4).await;
        stop.cancel();
        h.await.unwrap();
        assert_eq!(
            store.stored.lock().unwrap().as_slice(),
            ["1", "2", "3", "4"]
        );
        assert_eq!(wal.committed(), 4);
    }

    /// Regression: the same holds when the failing batch is a later one
    /// that the shutdown drain reads: the checkpoint stays at the end of the
    /// last stored batch and everything after it replays in order.
    #[tokio::test]
    async fn failed_drain_batch_keeps_checkpoint_at_last_stored() {
        let dir = tempfile::tempdir().unwrap();
        {
            let wal = open_wal(dir.path());
            wal.append(&events_with_uids(&["1", "2", "3", "4", "5", "6"]))
                .unwrap();
            // [1, 2] is stored, [3, 4] fails, [5, 6] would succeed.
            let (store, _) = UidStore::new(&["3"]);
            let p = Pipeline::new(wal.clone(), store.clone(), opts_batch(2));
            let stop = CancellationToken::new();
            // Shutdown is already requested, so [3, 4] fails in the drain.
            stop.cancel();
            p.run(stop).await;
            assert_eq!(wal.committed(), 2, "checkpoint stays after [1, 2]");
            assert_eq!(store.stored.lock().unwrap().as_slice(), ["1", "2"]);
        }
        let wal = open_wal(dir.path());
        assert_eq!(wal.committed(), 2);
        let replay: Vec<String> = wal
            .reader()
            .next_batch(10)
            .unwrap()
            .iter()
            .map(|(_, p)| decode_event(p).unwrap().uid)
            .collect();
        assert_eq!(replay, ["3", "4", "5", "6"]);
        let (store, _) = UidStore::new(&[]);
        let p = Pipeline::new(wal.clone(), store.clone(), opts_batch(2));
        let stop = CancellationToken::new();
        let h = tokio::spawn(p.run(stop.clone()));
        wait_until(|| wal.committed() == 6).await;
        stop.cancel();
        h.await.unwrap();
        assert_eq!(
            store.stored.lock().unwrap().as_slice(),
            ["3", "4", "5", "6"]
        );
    }

    /// Shutdown with a healthy store drains everything already in the WAL.
    #[tokio::test]
    async fn shutdown_drains_healthy_backlog() {
        let dir = tempfile::tempdir().unwrap();
        let wal = open_wal(dir.path());
        wal.append(&events_with_uids(&["1", "2", "3", "4", "5"]))
            .unwrap();
        let (store, _) = UidStore::new(&[]);
        let p = Pipeline::new(wal.clone(), store.clone(), opts_batch(2));
        let stop = CancellationToken::new();
        stop.cancel();
        p.run(stop).await;
        assert_eq!(wal.committed(), 5);
        assert_eq!(
            store.stored.lock().unwrap().as_slice(),
            ["1", "2", "3", "4", "5"]
        );
    }

    /// Regression: one record with an impossible time, already in the WAL
    /// from an older version, held up everything behind it. After a restart
    /// (or a failed write) the pipeline asks the store which of a batch's
    /// events it holds, by their time; the store could not take that time,
    /// so the batch was retried forever, or the task panicked.
    #[tokio::test]
    async fn an_impossible_time_does_not_hold_up_the_log() {
        use soc_store::local::LocalStore;
        for claimed in [
            "2300-01-01T00:00:00Z",
            "9999-12-31T23:59:59Z",
            "0001-01-01T00:00:00Z",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let wal = open_wal(&dir.path().join("wal"));
            let mut bad = Event::new(claimed.parse().unwrap(), "t", "syslog");
            bad.message = Some("bad".into());
            let good = Event::new(Utc::now(), "t", "syslog");
            // Both are in the WAL before the pipeline starts: a replay.
            wal.append(&[encode_event(&bad), encode_event(&good)])
                .unwrap();
            let store = Arc::new(LocalStore::new(dir.path().join("store")));
            store.init().await.unwrap();
            let p = Pipeline::new(wal.clone(), store.clone(), opts());
            let stop = CancellationToken::new();
            let h = tokio::spawn(p.run(stop.clone()));
            let done = tokio::time::timeout(Duration::from_secs(20), async {
                while wal.committed() < 2 {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            })
            .await;
            assert!(done.is_ok(), "{claimed}: the batch is not stored");
            stop.cancel();
            h.await.unwrap();
            let r = store
                .query(
                    "SELECT message FROM events WHERE time > now() - INTERVAL '1 hour' \
                     AND unmapped LIKE '%event_time_original%'",
                    10,
                )
                .await
                .unwrap();
            assert_eq!(r.rows, [[serde_json::json!("bad")]], "{claimed}");
        }
    }

    /// Each logical event once (trustworthy pilot item 5).
    mod once {
        use super::*;
        use soc_store::local::LocalStore;

        /// A local store whose first `cut` writes store the first half of
        /// the batch and then fail, as a backend that writes in chunks does
        /// when a later chunk fails.
        struct CutStore {
            inner: LocalStore,
            cut: AtomicUsize,
        }

        #[async_trait]
        impl Store for CutStore {
            fn name(&self) -> &'static str {
                "cut"
            }
            async fn init(&self) -> soc_store::Result<()> {
                self.inner.init().await
            }
            async fn write(&self, batch: soc_store::RecordBatch) -> soc_store::Result<()> {
                if self.cut.load(Ordering::SeqCst) > 0 {
                    self.cut.fetch_sub(1, Ordering::SeqCst);
                    let half = batch.num_rows() / 2;
                    self.inner.write(batch.slice(0, half)).await?;
                    return Err(StoreError::Write("second chunk failed".into()));
                }
                self.inner.write(batch).await
            }
            async fn query(&self, sql: &str, max: usize) -> soc_store::Result<QueryResult> {
                self.inner.query(sql, max).await
            }
            async fn health(&self) -> soc_store::Result<()> {
                Ok(())
            }
        }

        async fn store(dir: &std::path::Path, cut: usize) -> Arc<CutStore> {
            let s = Arc::new(CutStore {
                inner: LocalStore::new(dir.join("store")),
                cut: AtomicUsize::new(cut),
            });
            s.init().await.unwrap();
            s
        }

        /// (rows, distinct ids) in the store.
        async fn counts(s: &CutStore) -> (i64, i64) {
            let r = s
                .query("SELECT count(*), count(DISTINCT uid) FROM events", 1)
                .await
                .unwrap();
            (
                r.rows[0][0].as_i64().unwrap(),
                r.rows[0][1].as_i64().unwrap(),
            )
        }

        fn quick() -> PipelineOptions {
            PipelineOptions {
                batch_size: 10,
                flush_interval: Duration::from_millis(20),
                max_backoff: Duration::from_millis(20),
            }
        }

        async fn run_until(
            wal: &Wal,
            store: Arc<CutStore>,
            committed: u64,
        ) -> Arc<PipelineMetrics> {
            let p = Pipeline::new(wal.clone(), store, quick());
            let m = p.metrics();
            let stop = CancellationToken::new();
            let h = tokio::spawn(p.run(stop.clone()));
            wait_until(|| wal.committed() >= committed).await;
            stop.cancel();
            h.await.unwrap();
            m
        }

        /// The first half of a batch is stored, then the write fails; the
        /// retry stores only the rest.
        #[tokio::test]
        async fn a_write_cut_off_midway_is_retried_without_storing_twice() {
            let dir = tempfile::tempdir().unwrap();
            let wal = open_wal(&dir.path().join("wal"));
            wal.append(&events(10)).unwrap();
            let s = store(dir.path(), 1).await;
            let m = run_until(&wal, s.clone(), 10).await;
            assert_eq!(counts(&s).await, (10, 10));
            assert_eq!(m.duplicates_dropped.load(Ordering::Relaxed), 5);
            assert_eq!(m.store_errors.load(Ordering::Relaxed), 1);
        }

        /// The server stopped after the store took a batch but before the
        /// WAL committed it: on the next start the batch replays, and only
        /// what the store does not hold is written.
        #[tokio::test]
        async fn records_stored_before_a_restart_are_not_stored_again() {
            let dir = tempfile::tempdir().unwrap();
            let s = store(dir.path(), 0).await;
            {
                let wal = open_wal(&dir.path().join("wal"));
                let recs = events(10);
                wal.append(&recs).unwrap();
                let stored: Vec<Event> =
                    recs[..6].iter().map(|r| decode_event(r).unwrap()).collect();
                s.inner
                    .write(to_record_batch(&stored).unwrap())
                    .await
                    .unwrap();
                assert_eq!(wal.committed(), 0);
            }
            let wal = open_wal(&dir.path().join("wal"));
            let m = run_until(&wal, s.clone(), 10).await;
            assert_eq!(counts(&s).await, (10, 10));
            assert_eq!(m.duplicates_dropped.load(Ordering::Relaxed), 6);
        }

        /// A forwarder that did not hear the answer sends the same lines
        /// again; they carry the same stable ids and are stored once, also
        /// when the resend comes after a restart.
        #[tokio::test]
        async fn a_forwarders_resend_is_stored_once() {
            let dir = tempfile::tempdir().unwrap();
            let s = store(dir.path(), 0).await;
            let sent = |lines: &[&str]| -> Vec<Vec<u8>> {
                lines
                    .iter()
                    .map(|l| {
                        let mut e = Event::new(Utc::now(), "agent", "syslog");
                        e.uid = soc_schema::stable_uid(&["agent", "host-1", "7:42", "0", l]);
                        e.message = Some(l.to_string());
                        encode_event(&e)
                    })
                    .collect()
            };
            let wal = open_wal(&dir.path().join("wal"));
            wal.append(&sent(&["a", "b", "c"])).unwrap();
            // The resend, in the same run.
            wal.append(&sent(&["a", "b", "c", "d"])).unwrap();
            let m = run_until(&wal, s.clone(), 7).await;
            assert_eq!(counts(&s).await, (4, 4));
            assert_eq!(m.duplicates_dropped.load(Ordering::Relaxed), 3);
            // The resend after a restart: the store is asked.
            wal.append(&sent(&["c", "d", "e"])).unwrap();
            let m = run_until(&wal, s.clone(), 10).await;
            assert_eq!(counts(&s).await, (5, 5));
            assert_eq!(m.duplicates_dropped.load(Ordering::Relaxed), 2);
        }
    }

    #[tokio::test]
    async fn uncommitted_records_replay_after_restart() {
        let dir = tempfile::tempdir().unwrap();
        {
            let wal = Wal::open(
                dir.path(),
                WalOptions {
                    sync: false,
                    ..Default::default()
                },
            )
            .unwrap();
            wal.append(&events(3)).unwrap();
            // Store is down for good: nothing is committed before shutdown.
            let store = Arc::new(FakeStore::default());
            store.fail.store(usize::MAX, Ordering::SeqCst);
            let p = Pipeline::new(wal.clone(), store, opts());
            let stop = CancellationToken::new();
            let h = tokio::spawn(p.run(stop.clone()));
            tokio::time::sleep(Duration::from_millis(150)).await;
            stop.cancel();
            h.await.unwrap();
            assert_eq!(wal.committed(), 0);
        }
        let wal = Wal::open(
            dir.path(),
            WalOptions {
                sync: false,
                ..Default::default()
            },
        )
        .unwrap();
        let store = Arc::new(FakeStore::default());
        let p = Pipeline::new(wal.clone(), store.clone(), opts());
        let stop = CancellationToken::new();
        let h = tokio::spawn(p.run(stop.clone()));
        wait_until(|| wal.committed() == 3).await;
        assert_eq!(store.rows.lock().unwrap().iter().sum::<usize>(), 3);
        stop.cancel();
        h.await.unwrap();
    }

    #[tokio::test]
    async fn caught_up_moves_only_while_the_store_keeps_up() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(
            dir.path(),
            WalOptions {
                sync: false,
                ..Default::default()
            },
        )
        .unwrap();
        wal.append(&events(3)).unwrap();
        let store = Arc::new(FakeStore::default());
        store.fail.store(usize::MAX, Ordering::SeqCst);
        let p = Pipeline::new(wal.clone(), store.clone(), opts());
        let m = p.metrics();
        let stop = CancellationToken::new();
        let started = chrono::Utc::now();
        let h = tokio::spawn(p.run(stop.clone()));
        // The store is down: the backlog is not stored, so not caught up.
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(m.caught_up(), None);
        // It recovers: once the backlog is stored the mark is set, and it
        // keeps moving while the pipeline is idle. The first mark is the
        // time the batch that was retried was read, which is after the
        // pipeline started (so it covers the backlog) but may be well
        // before the store recovered: the retries took that long. Before,
        // this asserted a mark within a second of the recovery, which a
        // loaded machine (slow sleeps and retries) broke.
        store.fail.store(0, Ordering::SeqCst);
        wait_until(|| wal.committed() == 3).await;
        wait_until(|| m.caught_up().is_some()).await;
        let first = m.caught_up().unwrap();
        assert!(
            first >= started - chrono::Duration::milliseconds(1),
            "{first} {started}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(m.caught_up().unwrap() > first);
        stop.cancel();
        h.await.unwrap();
    }
}
