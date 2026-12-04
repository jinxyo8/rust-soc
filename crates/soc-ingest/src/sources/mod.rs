//! Built-in sources.

pub mod bucket_events;
pub mod http;
pub mod m365;
pub mod mcp;
pub mod object_store;
pub mod syslog;

use std::time::Duration;

use soc_schema::Event;

use crate::{Result, SourceContext};

/// Collects events and sends them to the WAL in batches.
pub(crate) struct Batcher {
    buf: Vec<Event>,
    max: usize,
}

impl Batcher {
    pub fn new(max: usize) -> Self {
        Self {
            buf: Vec::with_capacity(max),
            max,
        }
    }

    pub fn push(&mut self, events: Vec<Event>) {
        self.buf.extend(events);
    }

    pub fn is_full(&self) -> bool {
        self.buf.len() >= self.max
    }

    pub async fn flush(&mut self, ctx: &SourceContext) -> Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let events = std::mem::take(&mut self.buf);
        ctx.out.send(events).await
    }
}

/// How often push sources flush partial batches.
pub(crate) const FLUSH_EVERY: Duration = Duration::from_millis(200);
