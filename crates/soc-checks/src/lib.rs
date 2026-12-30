//! On-demand security checks (ADR 0048): an operator picks what to read,
//! read-only connectors fetch the few fields the checks need, and the
//! result is kept as assets and findings beside the event store, not in it.
//!
//! - [`model`]: the normalized records.
//! - [`connector`]: what a source of inventory must do; [`fixture`] is the
//!   offline one.
//! - [`reader`]: reads one scope to its end, with the same limits for all.
//! - [`matching`] and [`evaluate`]: the checks. [`finding`]: what they
//!   concluded, over time. [`overview`]: how far that can be trusted now.
//! - [`store`]: durable state.
//! - [`service`]: runs, and the answers from local state.

pub mod config;
pub mod connector;
pub mod evaluate;
pub mod finding;
pub mod fixture;
pub mod matching;
pub mod model;
pub mod overview;
pub mod reader;
pub mod run;
pub mod service;
pub mod store;

pub use config::ChecksConfig;
pub use service::{Builder, Checks, ChecksError};

#[cfg(test)]
mod tests;
