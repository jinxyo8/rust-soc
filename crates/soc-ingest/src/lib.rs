//! Ingest: the [`Source`] trait, the shared [`SourceContext`], parsers and
//! the built-in sources.
//!
//! A source turns some input (a socket, an HTTP body, files in a bucket) into
//! OCSF events and hands them to [`EventSink::send`], which returns once the
//! WAL has stored them. Only then does the source mark its input done (save a
//! checkpoint, ack a message). A crash therefore means input is read again,
//! never lost.
//!
//! Adding a source means one new file plus one line in
//! [`registry::SourceRegistry::with_builtins`]. Adding a bucket log type is a
//! config entry plus a parser, with no new source code.

pub mod context;
pub mod parsers;
pub mod registry;
pub mod sources;

use async_trait::async_trait;

pub use context::{
    Checkpoints, DeadLetter, EventSink, LATE_EVENTS_TYPE, Secrets, SourceContext, SourceMetrics,
};
pub use parsers::{ParseError, Parser};
pub use registry::{SourceConfig, SourceRegistry};

/// Ingest errors.
#[derive(Debug, thiserror::Error)]
pub enum IngestError {
    #[error("config error: {0}")]
    Config(String),
    #[error("WAL error: {0}")]
    Wal(#[from] soc_wal::WalError),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("object store error: {0}")]
    ObjectStore(#[from] object_store::Error),
    #[error("{0}")]
    Other(String),
}

pub type Result<T> = std::result::Result<T, IngestError>;

/// Something that produces events.
#[async_trait]
pub trait Source: Send + Sync {
    /// Configured name of this source instance.
    fn name(&self) -> &str;

    /// Runs until `ctx.shutdown` is cancelled.
    async fn run(&self, ctx: SourceContext) -> Result<()>;
}
