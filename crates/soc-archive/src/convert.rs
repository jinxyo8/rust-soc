//! Query rows (backend-neutral JSON) back into Arrow batches with the
//! events schema, so any backend's rows can be written as Parquet.

use std::sync::Arc;

use chrono::{DateTime, NaiveDateTime, Utc};
use datafusion::arrow::array::{
    ArrayRef, Int32Builder, RecordBatch, StringBuilder, TimestampMillisecondBuilder, UInt16Builder,
    UInt32Builder,
};
use datafusion::arrow::datatypes::{DataType, TimeUnit};
use serde_json::Value;
use soc_schema::arrow_schema;
use soc_store::QueryResult;

use crate::{ArchiveError, Result};

/// Builds one batch with [`arrow_schema`] from a query that selected every
/// schema column by name. A value that does not fit its column fails the
/// whole batch: an archive must not drop data quietly.
pub fn rows_to_batch(result: &QueryResult) -> Result<RecordBatch> {
    let schema = arrow_schema();
    let n = result.rows.len();
    let mut columns: Vec<ArrayRef> = Vec::with_capacity(schema.fields().len());
    for field in schema.fields() {
        let idx = result
            .columns
            .iter()
            .position(|c| c.name == *field.name())
            .ok_or_else(|| ArchiveError::Convert(format!("column {} missing", field.name())))?;
        let values = result
            .rows
            .iter()
            .map(|r| r.get(idx).unwrap_or(&Value::Null));
        let bad = |v: &Value| {
            ArchiveError::Convert(format!(
                "{}: {v} is not a {}",
                field.name(),
                field.data_type()
            ))
        };
        let array: ArrayRef = match field.data_type() {
            DataType::Utf8 => {
                let mut b = StringBuilder::with_capacity(n, n * 16);
                for v in values {
                    match v {
                        Value::Null => b.append_null(),
                        Value::String(s) => b.append_value(s),
                        other => b.append_value(other.to_string()),
                    }
                }
                Arc::new(b.finish())
            }
            DataType::Timestamp(TimeUnit::Millisecond, _) => {
                let mut b = TimestampMillisecondBuilder::with_capacity(n).with_timezone("UTC");
                for v in values {
                    match v {
                        Value::Null => b.append_null(),
                        other => b.append_value(timestamp_ms(other).ok_or_else(|| bad(other))?),
                    }
                }
                Arc::new(b.finish())
            }
            DataType::UInt32 => {
                let mut b = UInt32Builder::with_capacity(n);
                for v in values {
                    match v {
                        Value::Null => b.append_null(),
                        other => b.append_value(
                            int(other)
                                .and_then(|x| u32::try_from(x).ok())
                                .ok_or_else(|| bad(other))?,
                        ),
                    }
                }
                Arc::new(b.finish())
            }
            DataType::Int32 => {
                let mut b = Int32Builder::with_capacity(n);
                for v in values {
                    match v {
                        Value::Null => b.append_null(),
                        other => b.append_value(
                            int(other)
                                .and_then(|x| i32::try_from(x).ok())
                                .ok_or_else(|| bad(other))?,
                        ),
                    }
                }
                Arc::new(b.finish())
            }
            DataType::UInt16 => {
                let mut b = UInt16Builder::with_capacity(n);
                for v in values {
                    match v {
                        Value::Null => b.append_null(),
                        other => b.append_value(
                            int(other)
                                .and_then(|x| u16::try_from(x).ok())
                                .ok_or_else(|| bad(other))?,
                        ),
                    }
                }
                Arc::new(b.finish())
            }
            other => {
                return Err(ArchiveError::Convert(format!(
                    "{}: type {other} is not handled",
                    field.name()
                )));
            }
        };
        columns.push(array);
    }
    RecordBatch::try_new(schema, columns).map_err(|e| ArchiveError::Convert(e.to_string()))
}

fn int(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

/// RFC 3339 text (both backends show timestamps this way), a naive UTC
/// time, or epoch milliseconds.
fn timestamp_ms(v: &Value) -> Option<i64> {
    match v {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => {
            let s = s.trim();
            if let Ok(t) = DateTime::parse_from_rfc3339(s) {
                return Some(t.with_timezone(&Utc).timestamp_millis());
            }
            ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"]
                .iter()
                .find_map(|f| NaiveDateTime::parse_from_str(s, f).ok())
                .map(|t| t.and_utc().timestamp_millis())
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reads_timestamps_in_each_form() {
        for (v, want) in [
            (json!("2026-11-24T10:00:00Z"), 1_795_514_400_000),
            (json!("2026-11-24T10:00:00.000+00:00"), 1_795_514_400_000),
            (json!("2026-11-24 10:00:00"), 1_795_514_400_000),
            (json!(1_795_514_400_000i64), 1_795_514_400_000),
        ] {
            assert_eq!(timestamp_ms(&v), Some(want), "{v}");
        }
        assert_eq!(timestamp_ms(&json!("yesterday")), None);
    }
}
