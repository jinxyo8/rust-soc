//! GreptimeDB backend over the HTTP SQL API (`POST /v1/sql`).
//!
//! The events table is created with `append_mode`, a full-text index on the
//! `message` and `raw_data` columns, and `time` as the time index. Writes are
//! multi-row `INSERT` statements; GreptimeDB treats backslashes in string
//! literals as plain characters, so only single quotes need escaping.
//! A gRPC bulk writer can replace this later behind the same trait if
//! ingest rate checks in Phase 1 call for it.

use std::time::Duration;

use async_trait::async_trait;
use datafusion::arrow::array::{Array, AsArray, RecordBatch};
use datafusion::arrow::datatypes::{
    DataType, Int32Type, TimeUnit, TimestampMillisecondType, UInt16Type, UInt32Type,
};
use serde::Deserialize;
use soc_schema::{EVENTS_TABLE, FIELDS, FieldKind};

use crate::functions::{JSON_GET_STRING, MATCHES, MATCHES_TERM, PARSE_JSON, SqlFunction};
use crate::{ColumnInfo, QueryResult, Result, Store, StoreError};

/// Rows per INSERT statement.
const INSERT_CHUNK: usize = 500;

/// Connection settings for GreptimeDB.
#[derive(Debug, Clone)]
pub struct GreptimeConfig {
    /// Base URL of the HTTP API, for example `http://127.0.0.1:4000`.
    pub url: String,
    pub database: String,
    /// Basic auth, when GreptimeDB has users configured.
    pub username: Option<String>,
    pub password: Option<String>,
    pub timeout: Duration,
}

impl Default for GreptimeConfig {
    fn default() -> Self {
        Self {
            url: "http://127.0.0.1:4000".into(),
            database: "public".into(),
            username: None,
            password: None,
            timeout: Duration::from_secs(30),
        }
    }
}

/// GreptimeDB store.
pub struct GreptimeStore {
    cfg: GreptimeConfig,
    http: reqwest::Client,
}

#[derive(Debug, Deserialize)]
struct SqlResponse {
    #[serde(default)]
    output: Vec<SqlOutput>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SqlOutput {
    #[serde(default)]
    records: Option<Records>,
}

#[derive(Debug, Deserialize)]
struct Records {
    schema: RecordsSchema,
    #[serde(default)]
    rows: Vec<Vec<serde_json::Value>>,
}

#[derive(Debug, Deserialize)]
struct RecordsSchema {
    column_schemas: Vec<ColumnSchema>,
}

#[derive(Debug, Deserialize)]
struct ColumnSchema {
    name: String,
    data_type: String,
}

impl GreptimeStore {
    pub fn new(cfg: GreptimeConfig) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(cfg.timeout)
            .build()
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        Ok(Self { cfg, http })
    }

    async fn sql(&self, sql: &str) -> Result<SqlResponse> {
        let url = format!("{}/v1/sql", self.cfg.url.trim_end_matches('/'));
        let mut req = self
            .http
            .post(url)
            .query(&[("db", self.cfg.database.as_str())])
            .form(&[("sql", sql)]);
        if let Some(user) = &self.cfg.username {
            req = req.basic_auth(user, self.cfg.password.as_ref());
        }
        let resp = req
            .send()
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        let status = resp.status();
        let body: SqlResponse = resp
            .json()
            .await
            .map_err(|e| StoreError::Query(format!("bad response ({status}): {e}")))?;
        if let Some(err) = body.error.clone() {
            return Err(StoreError::Query(err));
        }
        if !status.is_success() {
            return Err(StoreError::Query(format!("http status {status}")));
        }
        Ok(body)
    }
}

/// The `CREATE TABLE` statement for the events table.
pub fn create_table_sql() -> String {
    let mut cols = Vec::new();
    for f in FIELDS {
        let ty = match (f.name, f.kind) {
            ("src_endpoint_port" | "dst_endpoint_port", _) => "SMALLINT UNSIGNED",
            (_, FieldKind::Timestamp) => "TIMESTAMP(3)",
            (_, FieldKind::String) => "STRING",
            (_, FieldKind::Int) => "INT",
            (_, FieldKind::UInt) => "INT UNSIGNED",
        };
        // Quoted: `time` is a keyword next to `TIME INDEX`.
        let mut col = format!("  \"{}\" {}", f.name, ty);
        if f.name == "time" {
            col.push_str(" NOT NULL TIME INDEX");
        } else if !f.nullable {
            col.push_str(" NOT NULL");
        }
        if matches!(f.name, "message" | "raw_data") {
            col.push_str(" FULLTEXT INDEX WITH (analyzer = 'English', case_sensitive = 'false')");
        }
        cols.push(col);
    }
    cols.push("  PRIMARY KEY (\"source_type\", \"source_name\")".into());
    format!(
        "CREATE TABLE IF NOT EXISTS {EVENTS_TABLE} (\n{}\n) WITH ('append_mode' = 'true')",
        cols.join(",\n")
    )
}

fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Renders a batch as `INSERT` statements of at most `chunk` rows.
pub fn insert_statements(batch: &RecordBatch, chunk: usize) -> Result<Vec<String>> {
    let schema = batch.schema();
    let names: Vec<&str> = schema.fields().iter().map(|f| f.name().as_str()).collect();
    let head = format!("INSERT INTO {EVENTS_TABLE} ({}) VALUES ", names.join(", "));
    let mut out = Vec::new();
    let mut row = 0;
    while row < batch.num_rows() {
        let end = (row + chunk).min(batch.num_rows());
        let mut sql = head.clone();
        for r in row..end {
            if r > row {
                sql.push_str(", ");
            }
            sql.push('(');
            for (i, col) in batch.columns().iter().enumerate() {
                if i > 0 {
                    sql.push_str(", ");
                }
                sql.push_str(&literal(col.as_ref(), r)?);
            }
            sql.push(')');
        }
        out.push(sql);
        row = end;
    }
    Ok(out)
}

fn literal(col: &dyn Array, row: usize) -> Result<String> {
    if col.is_null(row) {
        return Ok("NULL".into());
    }
    Ok(match col.data_type() {
        DataType::Utf8 => quote(col.as_string::<i32>().value(row)),
        DataType::Timestamp(TimeUnit::Millisecond, _) => col
            .as_primitive::<TimestampMillisecondType>()
            .value(row)
            .to_string(),
        DataType::Int32 => col.as_primitive::<Int32Type>().value(row).to_string(),
        DataType::UInt32 => col.as_primitive::<UInt32Type>().value(row).to_string(),
        DataType::UInt16 => col.as_primitive::<UInt16Type>().value(row).to_string(),
        other => {
            return Err(StoreError::Write(format!(
                "unsupported column type {other}"
            )));
        }
    })
}

fn epoch_to_rfc3339(n: i64, unit: &str) -> String {
    let dt = match unit {
        "Second" => chrono::DateTime::from_timestamp(n, 0),
        "Microsecond" => chrono::DateTime::from_timestamp_micros(n),
        "Nanosecond" => Some(chrono::DateTime::from_timestamp_nanos(n)),
        _ => chrono::DateTime::from_timestamp_millis(n),
    };
    dt.map(|d| d.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
        .unwrap_or_else(|| n.to_string())
}

#[async_trait]
impl Store for GreptimeStore {
    fn name(&self) -> &'static str {
        "greptimedb"
    }

    async fn init(&self) -> Result<()> {
        self.sql(&create_table_sql()).await?;
        Ok(())
    }

    async fn write(&self, batch: RecordBatch) -> Result<()> {
        for stmt in insert_statements(&batch, INSERT_CHUNK)? {
            self.sql(&stmt)
                .await
                .map_err(|e| StoreError::Write(e.to_string()))?;
        }
        Ok(())
    }

    async fn query(&self, sql: &str, max_rows: usize) -> Result<QueryResult> {
        let resp = self.sql(sql).await?;
        let Some(records) = resp.output.into_iter().find_map(|o| o.records) else {
            return Ok(QueryResult::default());
        };
        let mut rows = records.rows;
        // GreptimeDB returns timestamps as epoch numbers; show them as RFC 3339
        // like the local backend does.
        for (i, c) in records.schema.column_schemas.iter().enumerate() {
            if let Some(unit) = c.data_type.strip_prefix("Timestamp") {
                for row in rows.iter_mut() {
                    if let Some(v) = row.get_mut(i)
                        && let Some(n) = v.as_i64()
                    {
                        *v = serde_json::Value::String(epoch_to_rfc3339(n, unit));
                    }
                }
            }
        }
        let truncated = rows.len() > max_rows;
        rows.truncate(max_rows);
        Ok(QueryResult {
            columns: records
                .schema
                .column_schemas
                .into_iter()
                .map(|c| ColumnInfo {
                    name: c.name,
                    data_type: c.data_type,
                })
                .collect(),
            rows,
            truncated,
        })
    }

    fn functions(&self) -> &'static [SqlFunction] {
        &[MATCHES_TERM, MATCHES, PARSE_JSON, JSON_GET_STRING]
    }

    async fn health(&self) -> Result<()> {
        let url = format!("{}/health", self.cfg.url.trim_end_matches('/'));
        let resp = self
            .http
            .get(url)
            .send()
            .await
            .map_err(|e| StoreError::Unavailable(e.to_string()))?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(StoreError::Unavailable(format!("status {}", resp.status())))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use soc_schema::{Event, to_record_batch};

    fn sample(n: usize) -> RecordBatch {
        let events: Vec<Event> = (0..n)
            .map(|i| {
                let mut e = Event::new(Utc::now(), "test", "syslog");
                e.message = Some(format!("it's line {i} with C:\\path"));
                e.src_endpoint_port = Some(514);
                e
            })
            .collect();
        to_record_batch(&events).unwrap()
    }

    #[test]
    fn ddl_has_time_index_and_fulltext() {
        let ddl = create_table_sql();
        assert!(ddl.contains("\"time\" TIMESTAMP(3) NOT NULL TIME INDEX"));
        assert!(ddl.contains("\"raw_data\" STRING FULLTEXT INDEX"));
        assert!(ddl.contains("append_mode"));
    }

    #[test]
    fn inserts_are_chunked_and_escaped() {
        let stmts = insert_statements(&sample(5), 2).unwrap();
        assert_eq!(stmts.len(), 3);
        assert!(stmts[0].contains("'it''s line 0 with C:\\path'"));
        assert!(stmts[0].contains("NULL"));
    }

    /// Runs against a real GreptimeDB when `SOC_GREPTIME_URL` is set, e.g.
    /// `docker run -p 4000:4000 greptime/greptimedb standalone start --http-addr 0.0.0.0:4000`.
    #[tokio::test]
    async fn greptime_round_trip() {
        let Ok(url) = std::env::var("SOC_GREPTIME_URL") else {
            eprintln!("SOC_GREPTIME_URL not set; skipping");
            return;
        };
        let db = format!("soc_test_{}", std::process::id());
        let admin = GreptimeStore::new(GreptimeConfig {
            url: url.clone(),
            ..Default::default()
        })
        .unwrap();
        admin
            .sql(&format!("CREATE DATABASE IF NOT EXISTS {db}"))
            .await
            .unwrap();
        let store = GreptimeStore::new(GreptimeConfig {
            url,
            database: db.clone(),
            ..Default::default()
        })
        .unwrap();
        store.health().await.unwrap();
        store.init().await.unwrap();
        store.write(sample(3)).await.unwrap();
        let r = store
            .query(
                "SELECT count(*) AS n, max(src_endpoint_port) AS p FROM events \
                 WHERE time > now() - INTERVAL '1 hour'",
                10,
            )
            .await
            .unwrap();
        assert_eq!(r.rows[0][0], serde_json::json!(3));
        assert_eq!(r.rows[0][1], serde_json::json!(514));
        let r = store
            .query(
                "SELECT message FROM events WHERE matches_term(message, 'line') ORDER BY message LIMIT 1",
                10,
            )
            .await
            .unwrap();
        assert_eq!(r.rows[0][0], serde_json::json!("it's line 0 with C:\\path"));
        let r = store
            .query("SELECT time FROM events LIMIT 1", 10)
            .await
            .unwrap();
        assert!(r.rows[0][0].as_str().unwrap().ends_with('Z'));
        admin.sql(&format!("DROP DATABASE {db}")).await.unwrap();
    }
}
