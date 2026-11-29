//! Moves events from the WAL into storage.
//!
//! The pipeline reads WAL records in order, decodes them into events, applies
//! [`Transform`]s, converts them into one Arrow batch and writes it to the
//! [`Store`]. Only after the store confirms does it commit the WAL, so a
//! crash replays the uncommitted records instead of losing them. A failed
//! store write is retried with backoff and never skipped.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use soc_schema::{Event, decode_event, to_record_batch};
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
    pub store_errors: AtomicU64,
    /// The last write failed and is being retried.
    pub store_failing: std::sync::atomic::AtomicBool,
    /// The last write error, for the health page.
    pub last_store_error: std::sync::Mutex<Option<String>>,
}

/// The WAL-to-store pipeline.
pub struct Pipeline {
    wal: Wal,
    store: Arc<dyn Store>,
    opts: PipelineOptions,
    transforms: Vec<Box<dyn Transform>>,
    metrics: Arc<PipelineMetrics>,
}

impl Pipeline {
    pub fn new(wal: Wal, store: Arc<dyn Store>, opts: PipelineOptions) -> Self {
        Self {
            wal,
            store,
            opts,
            transforms: Vec::new(),
            metrics: Arc::default(),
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
    pub async fn run(self, shutdown: CancellationToken) {
        let mut reader = self.wal.reader();
        tracing::info!(from = reader.position(), "pipeline started");
        loop {
            let records = self.collect(&mut reader, &shutdown).await;
            if !records.is_empty() {
                self.flush(records, &shutdown).await;
            }
            if shutdown.is_cancelled() {
                // Drain what is already durable, then stop.
                let rest = reader.next_batch(self.opts.batch_size).unwrap_or_default();
                if rest.is_empty() {
                    break;
                }
                self.flush(rest, &shutdown).await;
            }
        }
        tracing::info!("pipeline stopped");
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

    async fn flush(&self, records: Vec<(u64, Vec<u8>)>, shutdown: &CancellationToken) {
        let last_seq = records.last().map(|(s, _)| *s).unwrap_or(0);
        let mut events = Vec::with_capacity(records.len());
        for (seq, payload) in &records {
            match decode_event(payload) {
                Ok(mut e) => {
                    for t in &self.transforms {
                        t.apply(&mut e);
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
        if !events.is_empty() {
            let batch = match to_record_batch(&events) {
                Ok(b) => b,
                Err(e) => {
                    tracing::error!(error = %e, "could not build batch; records stay in the WAL");
                    return;
                }
            };
            let mut backoff = Duration::from_millis(200);
            loop {
                match self.store.write(batch.clone()).await {
                    Ok(()) => {
                        self.metrics.store_failing.store(false, Ordering::Relaxed);
                        break;
                    }
                    Err(e) => {
                        self.metrics.store_errors.fetch_add(1, Ordering::Relaxed);
                        self.metrics.store_failing.store(true, Ordering::Relaxed);
                        if let Ok(mut last) = self.metrics.last_store_error.lock() {
                            *last = Some(e.to_string().chars().take(500).collect());
                        }
                        tracing::warn!(error = %e, retry_in = ?backoff, "store write failed");
                        // On shutdown, stop retrying; the WAL replays on restart.
                        tokio::select! {
                            _ = tokio::time::sleep(backoff) => {}
                            _ = shutdown.cancelled() => return,
                        }
                        backoff = (backoff * 2).min(self.opts.max_backoff);
                    }
                }
            }
            self.metrics
                .events_written
                .fetch_add(events.len() as u64, Ordering::Relaxed);
            self.metrics.batches_written.fetch_add(1, Ordering::Relaxed);
        }
        if let Err(e) = self.wal.commit(last_seq) {
            tracing::error!(error = %e, "WAL commit failed; records will replay");
        }
    }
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
}
