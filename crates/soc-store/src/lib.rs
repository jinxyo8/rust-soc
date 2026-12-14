//! Storage behind one trait.
//!
//! The pipeline writes Arrow batches of events (see `soc-schema`) and the
//! query layer runs read-only SQL that it has already checked. Two backends
//! ship in the core:
//!
//! - [`greptime::GreptimeStore`]: GreptimeDB over its HTTP SQL API, the
//!   production backend (ADR 0002).
//! - [`local::LocalStore`]: Parquet files queried with DataFusion, for
//!   development, tests and small air-gapped installs.
//!
//! Other backends (a clustered store in an add-on, for example) implement
//! [`Store`] and register in `soc-server`; nothing else changes.

use async_trait::async_trait;
use datafusion::arrow::array::Array;
use datafusion::arrow::datatypes::DataType;
use datafusion::arrow::util::display::{ArrayFormatter, FormatOptions};
use serde::{Deserialize, Serialize};

pub use datafusion::arrow::array::RecordBatch;
pub use functions::SqlFunction;

pub mod functions;
pub mod greptime;
pub mod local;

/// Storage errors.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("query failed: {0}")]
    Query(String),
    #[error("write failed: {0}")]
    Write(String),
    #[error("backend unavailable: {0}")]
    Unavailable(String),
    /// The stored data does not fit this version and cannot be upgraded in
    /// place.
    #[error("{0}")]
    Schema(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, StoreError>;

/// One column of a query result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ColumnInfo {
    pub name: String,
    pub data_type: String,
}

/// Rows returned by a query, in a backend-neutral JSON form.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct QueryResult {
    pub columns: Vec<ColumnInfo>,
    pub rows: Vec<Vec<serde_json::Value>>,
    /// True when the row limit cut the result short.
    pub truncated: bool,
}

/// Where events are stored and searched.
#[async_trait]
pub trait Store: Send + Sync + 'static {
    /// Short backend name for logs and the health page.
    fn name(&self) -> &'static str;

    /// Creates tables if needed. Called once at startup.
    async fn init(&self) -> Result<()>;

    /// Stores a batch with the `soc-schema` events schema. Returns only once
    /// the batch is durable in the backend, so the pipeline can commit the WAL.
    async fn write(&self, batch: RecordBatch) -> Result<()>;

    /// Runs a read-only SQL query that the query layer has checked, returning
    /// at most `max_rows` rows.
    async fn query(&self, sql: &str, max_rows: usize) -> Result<QueryResult>;

    /// Which of `uids` are already stored, among events whose `time` is
    /// between `from` and `to` (inclusive). The pipeline asks before it
    /// writes a batch that may have been stored already (a retry after a
    /// failed or cut-off write, records replayed after a crash), so a row
    /// is stored once.
    async fn stored_uids(
        &self,
        uids: &[String],
        from: chrono::DateTime<chrono::Utc>,
        to: chrono::DateTime<chrono::Utc>,
    ) -> Result<std::collections::HashSet<String>> {
        let mut out = std::collections::HashSet::new();
        let lit = |t: chrono::DateTime<chrono::Utc>| {
            format!(
                "CAST('{}' AS TIMESTAMP)",
                t.format("%Y-%m-%dT%H:%M:%S%.3fZ")
            )
        };
        for chunk in uids.chunks(500) {
            let list = chunk
                .iter()
                .map(|u| format!("'{}'", u.replace('\'', "''")))
                .collect::<Vec<_>>()
                .join(", ");
            let sql = format!(
                "SELECT uid FROM {} WHERE time >= {} AND time <= {} AND uid IN ({list})",
                soc_schema::EVENTS_TABLE,
                lit(from),
                lit(to)
            );
            let r = self.query(&sql, chunk.len() * 4).await?;
            out.extend(
                r.rows
                    .into_iter()
                    .filter_map(|row| row.into_iter().next())
                    .filter_map(|v| v.as_str().map(str::to_string)),
            );
        }
        Ok(out)
    }

    /// The functions from [`functions::BACKEND_FUNCTIONS`] this backend can
    /// run. Checked SQL may call these; the query layer refuses the others.
    fn functions(&self) -> &'static [SqlFunction] {
        &[]
    }

    /// Checks that the backend can be reached.
    async fn health(&self) -> Result<()>;
}

/// Converts Arrow batches into a [`QueryResult`].
pub fn batches_to_result(batches: &[RecordBatch], max_rows: usize) -> Result<QueryResult> {
    let mut result = QueryResult::default();
    let Some(first) = batches.first() else {
        return Ok(result);
    };
    result.columns = first
        .schema()
        .fields()
        .iter()
        .map(|f| ColumnInfo {
            name: f.name().clone(),
            data_type: f.data_type().to_string(),
        })
        .collect();
    let opts = FormatOptions::default().with_null("");
    'outer: for batch in batches {
        let formatters = batch
            .columns()
            .iter()
            .map(|c| ArrayFormatter::try_new(c.as_ref(), &opts))
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|e| StoreError::Query(e.to_string()))?;
        for row in 0..batch.num_rows() {
            if result.rows.len() >= max_rows {
                result.truncated = true;
                break 'outer;
            }
            let mut out = Vec::with_capacity(batch.num_columns());
            for (col, fmt) in batch.columns().iter().zip(&formatters) {
                out.push(cell_value(col.as_ref(), row, fmt));
            }
            result.rows.push(out);
        }
    }
    Ok(result)
}

fn cell_value(col: &dyn Array, row: usize, fmt: &ArrayFormatter) -> serde_json::Value {
    if col.is_null(row) {
        return serde_json::Value::Null;
    }
    let text = fmt.value(row).to_string();
    match col.data_type() {
        DataType::Int8
        | DataType::Int16
        | DataType::Int32
        | DataType::Int64
        | DataType::UInt8
        | DataType::UInt16
        | DataType::UInt32
        | DataType::UInt64 => text
            .parse::<i128>()
            .ok()
            .and_then(|v| serde_json::Number::from_i128(v).map(serde_json::Value::Number))
            .unwrap_or(serde_json::Value::String(text)),
        DataType::Float16 | DataType::Float32 | DataType::Float64 => text
            .parse::<f64>()
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(serde_json::Value::Number)
            .unwrap_or(serde_json::Value::String(text)),
        DataType::Boolean => serde_json::Value::Bool(text == "true"),
        _ => serde_json::Value::String(text),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use soc_schema::{Event, to_record_batch};

    #[test]
    fn converts_batches_with_limit() {
        let mut e = Event::new(Utc::now(), "t", "syslog");
        e.src_endpoint_port = Some(22);
        let batch = to_record_batch(&[e.clone(), e.clone(), e]).unwrap();
        let r = batches_to_result(&[batch], 2).unwrap();
        assert_eq!(r.rows.len(), 2);
        assert!(r.truncated);
        let port = r
            .columns
            .iter()
            .position(|c| c.name == "src_endpoint_port")
            .unwrap();
        assert_eq!(r.rows[0][port], serde_json::json!(22));
        let msg = r.columns.iter().position(|c| c.name == "message").unwrap();
        assert_eq!(r.rows[0][msg], serde_json::Value::Null);
    }
}
