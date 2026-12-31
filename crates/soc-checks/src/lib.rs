//! On-demand security checks (ADR 0048): an operator picks what to read,
//! read-only connectors fetch the few fields the checks need, and the
//! result is kept as assets and findings beside the event store, not in it.
//!
//! - [`model`]: the normalized records.
//! - [`connector`]: what a source of inventory must do. [`aws`], [`gcp`] and
//!   [`hids`] read real ones, [`fixture`] a file.
//! - [`reader`]: reads one scope to its end, with the same limits for all.
//! - [`matching`] and [`evaluate`]: the checks, and [`file`] those that are
//!   files. [`finding`]: what they concluded, over time. [`overview`]: how far that can be trusted now.
//! - [`compare`]: what changed between two saved readings, and [`pattern`]:
//!   what hosts in one state have in common.
//! - [`store`]: durable state.
//! - `report`: a run as a page to keep.
//! - [`service`]: runs, and the answers from local state.

pub mod aws;
pub mod compare;
pub mod config;
pub mod connector;
pub mod evaluate;
pub mod file;
pub mod finding;
pub mod fixture;
pub mod gcp;
pub mod hids;
mod http;
pub mod matching;
pub mod model;
pub mod overview;
pub mod pattern;
pub mod reader;
mod report;
pub mod run;
pub mod service;
pub mod store;

pub use config::ChecksConfig;
pub use service::{Builder, Checks, ChecksError};

#[cfg(test)]
mod tests;
