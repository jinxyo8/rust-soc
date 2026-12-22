//! Built-in sources.

pub mod bucket_events;
pub mod http;
pub mod m365;
pub mod mcp;
pub mod object_store;
pub mod syslog;

use std::sync::atomic::Ordering;
use std::time::Duration;

use serde::Deserialize;
use soc_schema::Event;

use crate::parsers::zone::Zone;
use crate::{IngestError, Result, SourceContext};

/// Options about event times, for the sources that are sent logs as they
/// happen (syslog, http).
#[derive(Debug, Deserialize)]
pub(crate) struct Times {
    /// Zone of times that carry none, such as `Asia/Taipei`. Without it they
    /// are read as UTC.
    #[serde(default)]
    timezone: Option<String>,
    /// Report hosts whose events arrive days after their own time.
    #[serde(default = "yes")]
    pub late_notices: bool,
}

fn yes() -> bool {
    true
}

impl Times {
    pub fn zone(&self, source: &str) -> Result<Option<Zone>> {
        self.timezone
            .as_deref()
            .map(|z| {
                Zone::parse(z).ok_or_else(|| {
                    IngestError::Config(format!(
                        "source {source}: unknown timezone {z:?} (use a name such as \"Asia/Taipei\")"
                    ))
                })
            })
            .transpose()
    }
}

/// Collects events and sends them to the WAL in batches.
pub(crate) struct Batcher {
    buf: Vec<Event>,
    /// Bytes of input the events in `buf` were made from.
    bytes: usize,
    max: usize,
}

/// A batch is full at this much input too, however few events it made.
const MAX_BATCH_BYTES: usize = 1024 * 1024;

impl Batcher {
    pub fn new(max: usize) -> Self {
        Self {
            buf: Vec::with_capacity(max),
            bytes: 0,
            max,
        }
    }

    /// Adds the events made from `bytes` bytes of input.
    pub fn push(&mut self, events: Vec<Event>, bytes: usize) {
        self.buf.extend(events);
        self.bytes += bytes;
    }

    pub fn is_full(&self) -> bool {
        self.buf.len() >= self.max || self.bytes >= MAX_BATCH_BYTES
    }

    /// Stores the buffered events. On an error they stay in the buffer.
    async fn flush(&mut self, ctx: &SourceContext) -> Result<()> {
        if !self.buf.is_empty() {
            ctx.out.send_batch(&mut self.buf).await?;
            self.buf.clear();
        }
        self.bytes = 0;
        Ok(())
    }

    /// Stores the buffered events, however long the WAL refuses them (a full
    /// disk). A source without a sender that repeats must not drop them. The
    /// source reads nothing meanwhile, so what comes in waits in the socket
    /// or at the sender, and the buffer does not grow. Gives up only when the
    /// server shuts down.
    pub async fn flush_until_stored(&mut self, ctx: &SourceContext) {
        let mut wait = RETRY_FIRST;
        loop {
            let last_try = ctx.shutdown.is_cancelled();
            let Err(e) = self.flush(ctx).await else {
                ctx.metrics.stalled.store(false, Ordering::Relaxed);
                return;
            };
            ctx.metrics.errors.fetch_add(1, Ordering::Relaxed);
            ctx.metrics.stalled.store(true, Ordering::Relaxed);
            let (source, events) = (&ctx.source_name, self.buf.len());
            if last_try {
                tracing::error!(%source, events, error = %e, "events lost: the WAL refuses them and the server is stopping");
                return;
            }
            tracing::warn!(%source, events, error = %e, retry_in = ?wait, "the WAL refuses events; holding them");
            tokio::select! {
                _ = tokio::time::sleep(wait) => {}
                _ = ctx.shutdown.cancelled() => {}
            }
            wait = (wait * 2).min(RETRY_MAX);
        }
    }
}

/// First and longest wait before events the WAL refused are sent again.
const RETRY_FIRST: Duration = Duration::from_millis(200);
const RETRY_MAX: Duration = Duration::from_secs(5);

/// How often push sources flush partial batches.
pub(crate) const FLUSH_EVERY: Duration = Duration::from_millis(200);
