//! Local backend: Parquet files queried with DataFusion.
//!
//! Each written batch becomes one Parquet file under
//! `<root>/events/dt=<YYYY-MM-DD>/`, split by event date, so retention can drop
//! whole days. Queries scan the directory through a DataFusion listing table.
//! Small files are not compacted yet; that is fine for development and small
//! installs, and GreptimeDB is the backend for real volumes.
//!
//! Of GreptimeDB's full-text functions, `matches_term` is implemented here
//! (a scan, there is no index); `matches` is not.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, NaiveDate, Utc};
use datafusion::arrow::array::BooleanArray;
use datafusion::arrow::array::{Array, RecordBatch, TimestampMillisecondArray};
use datafusion::arrow::compute::filter_record_batch;
use datafusion::datasource::file_format::parquet::ParquetFormat;
use datafusion::datasource::listing::{
    ListingOptions, ListingTable, ListingTableConfig, ListingTableUrl,
};
use datafusion::parquet::arrow::ArrowWriter;
use datafusion::parquet::basic::{Compression, ZstdLevel};
use datafusion::parquet::file::properties::WriterProperties;
use datafusion::prelude::{SessionConfig, SessionContext};
use soc_schema::{EVENTS_TABLE, arrow_schema};

use crate::functions::{
    IPV4_IN_RANGE, IPV6_IN_RANGE, JSON_GET_STRING, MATCHES_TERM, PARSE_JSON, SqlFunction, ip_udfs,
    json_udfs, matches_term_udf,
};
use crate::{QueryResult, Result, Store, StoreError, batches_to_result};

/// Parquet-on-disk store.
#[derive(Clone)]
pub struct LocalStore {
    root: PathBuf,
}

impl LocalStore {
    pub fn new(root: impl AsRef<Path>) -> Self {
        Self {
            root: root.as_ref().to_path_buf(),
        }
    }

    fn events_dir(&self) -> PathBuf {
        self.root.join(EVENTS_TABLE)
    }

    /// Deletes what was stored more than `days` ago, from days older than
    /// that. An event that says it is older than it is (a wrong clock, or
    /// someone who wants it gone) stays as long as any other that came in
    /// with it. Returns how many days were removed.
    pub fn apply_retention(&self, days: u32, now: DateTime<Utc>) -> Result<usize> {
        let cutoff = now.date_naive() - chrono::Duration::days(days as i64);
        let mut removed = 0;
        for day in self.days()?.into_iter().filter(|d| *d < cutoff) {
            let dir = self
                .events_dir()
                .join(format!("dt={}", day.format("%Y-%m-%d")));
            let mut kept = false;
            for entry in std::fs::read_dir(&dir)? {
                let path = entry?.path();
                if stored_on(&path).is_some_and(|d| d >= cutoff) {
                    kept = true;
                } else {
                    std::fs::remove_file(&path)?;
                }
            }
            if !kept {
                // Not with its contents: a file may have come in just now.
                match std::fs::remove_dir(&dir) {
                    Ok(()) => removed += 1,
                    Err(e) if e.kind() == std::io::ErrorKind::DirectoryNotEmpty => {}
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Ok(removed)
    }

    /// Deletes day folders older than `days`, whenever their events came in,
    /// except the days `hold` names. For use with an archive, which holds a
    /// day before it goes and reads the hot days as one unbroken range.
    pub fn apply_retention_except(
        &self,
        days: u32,
        now: DateTime<Utc>,
        hold: impl Fn(NaiveDate) -> bool,
    ) -> Result<usize> {
        let cutoff = now.date_naive() - chrono::Duration::days(days as i64);
        let mut removed = 0;
        for day in self.days()? {
            if day < cutoff && !hold(day) {
                let dir = self
                    .events_dir()
                    .join(format!("dt={}", day.format("%Y-%m-%d")));
                std::fs::remove_dir_all(dir)?;
                removed += 1;
            }
        }
        Ok(removed)
    }

    /// The days that have a folder, oldest first.
    pub fn days(&self) -> Result<Vec<NaiveDate>> {
        let dir = self.events_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            if let Some(day) = entry?
                .file_name()
                .to_str()
                .and_then(|s| s.strip_prefix("dt="))
                .and_then(|s| NaiveDate::parse_from_str(s, "%Y-%m-%d").ok())
            {
                out.push(day);
            }
        }
        out.sort();
        Ok(out)
    }

    /// The folder holding the day folders.
    pub fn events_path(&self) -> PathBuf {
        self.events_dir()
    }

    fn write_file(path: &Path, batch: &RecordBatch) -> Result<()> {
        let tmp = path.with_extension("parquet.tmp");
        let file = std::fs::File::create(&tmp)?;
        let props = WriterProperties::builder()
            .set_compression(Compression::ZSTD(ZstdLevel::default()))
            .build();
        let mut w = ArrowWriter::try_new(file, batch.schema(), Some(props))
            .map_err(|e| StoreError::Write(e.to_string()))?;
        w.write(batch)
            .map_err(|e| StoreError::Write(e.to_string()))?;
        let file = w
            .into_inner()
            .map_err(|e| StoreError::Write(e.to_string()))?;
        file.sync_all()?;
        // Rename last so a query never sees a half-written file.
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

/// The day a file was written, from its name (a version 7 UUID starts with
/// the time) or else from the file system.
fn stored_on(path: &Path) -> Option<NaiveDate> {
    let named = path
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| n.split('.').next())
        .and_then(|n| uuid::Uuid::parse_str(n).ok())
        .and_then(|u| u.get_timestamp())
        .and_then(|t| DateTime::from_timestamp(t.to_unix().0 as i64, 0));
    named
        .or_else(|| Some(path.metadata().ok()?.modified().ok()?.into()))
        .map(|t: DateTime<Utc>| t.date_naive())
}

/// Splits a batch into one batch per event date (`time` column, UTC).
fn split_by_day(batch: &RecordBatch) -> Result<Vec<(NaiveDate, RecordBatch)>> {
    let idx = batch
        .schema()
        .index_of("time")
        .map_err(|e| StoreError::Write(e.to_string()))?;
    let times = batch
        .column(idx)
        .as_any()
        .downcast_ref::<TimestampMillisecondArray>()
        .ok_or_else(|| StoreError::Write("time column is not a millisecond timestamp".into()))?;
    let days: Vec<NaiveDate> = (0..times.len())
        .map(|i| {
            DateTime::<Utc>::from_timestamp_millis(times.value(i))
                .unwrap_or_default()
                .date_naive()
        })
        .collect();
    let mut unique = days.clone();
    unique.sort();
    unique.dedup();
    if unique.len() == 1 {
        return Ok(vec![(unique[0], batch.clone())]);
    }
    unique
        .into_iter()
        .map(|d| {
            let mask = BooleanArray::from(days.iter().map(|x| *x == d).collect::<Vec<_>>());
            filter_record_batch(batch, &mask)
                .map(|b| (d, b))
                .map_err(|e| StoreError::Write(e.to_string()))
        })
        .collect()
}

#[async_trait]
impl Store for LocalStore {
    fn name(&self) -> &'static str {
        "local"
    }

    async fn init(&self) -> Result<()> {
        tokio::fs::create_dir_all(self.events_dir()).await?;
        Ok(())
    }

    async fn write(&self, batch: RecordBatch) -> Result<()> {
        if batch.num_rows() == 0 {
            return Ok(());
        }
        let parts = split_by_day(&batch)?;
        let root = self.events_dir();
        tokio::task::spawn_blocking(move || {
            for (day, part) in parts {
                let dir = root.join(format!("dt={}", day.format("%Y-%m-%d")));
                std::fs::create_dir_all(&dir)?;
                let path = dir.join(format!("{}.parquet", uuid::Uuid::now_v7()));
                LocalStore::write_file(&path, &part)?;
            }
            Ok::<_, StoreError>(())
        })
        .await
        .map_err(|e| StoreError::Write(e.to_string()))?
    }

    async fn query(&self, sql: &str, max_rows: usize) -> Result<QueryResult> {
        let ctx =
            SessionContext::new_with_config(SessionConfig::new().with_information_schema(false));
        let dir = self.events_dir();
        tokio::fs::create_dir_all(&dir).await?;
        let url = ListingTableUrl::parse(format!("{}/", dir.display()))
            .map_err(|e| StoreError::Query(e.to_string()))?;
        // Day folders are named `dt=...` so the listing descends into them.
        let opts =
            ListingOptions::new(Arc::new(ParquetFormat::default())).with_file_extension(".parquet");
        let config = ListingTableConfig::new(url)
            .with_listing_options(opts)
            .with_schema(arrow_schema());
        let table = ListingTable::try_new(config).map_err(|e| StoreError::Query(e.to_string()))?;
        ctx.register_table(EVENTS_TABLE, Arc::new(table))
            .map_err(|e| StoreError::Query(e.to_string()))?;
        ctx.register_udf(matches_term_udf());
        for udf in json_udfs().into_iter().chain(ip_udfs()) {
            ctx.register_udf(udf);
        }
        let df = ctx
            .sql(sql)
            .await
            .map_err(|e| StoreError::Query(e.to_string()))?;
        let df = df
            .limit(0, Some(max_rows + 1))
            .map_err(|e| StoreError::Query(e.to_string()))?;
        let batches = df
            .collect()
            .await
            .map_err(|e| StoreError::Query(e.to_string()))?;
        batches_to_result(&batches, max_rows)
    }

    /// `matches_term` runs here with GreptimeDB's rules, without an index.
    /// GreptimeDB's `matches` query syntax is not implemented.
    fn functions(&self) -> &'static [SqlFunction] {
        &[
            MATCHES_TERM,
            PARSE_JSON,
            JSON_GET_STRING,
            IPV4_IN_RANGE,
            IPV6_IN_RANGE,
        ]
    }

    async fn health(&self) -> Result<()> {
        if self.root.exists() {
            Ok(())
        } else {
            Err(StoreError::Unavailable(format!(
                "{} does not exist",
                self.root.display()
            )))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;
    use soc_schema::{Event, ocsf, to_record_batch};

    fn ev(day: u32, op: &str, user: &str) -> Event {
        let t = Utc.with_ymd_and_hms(2026, 11, day, 10, 0, 0).unwrap();
        let mut e = Event::new(t, "ct", "aws:cloudtrail")
            .with_class(ocsf::class::API_ACTIVITY, ocsf::activity::api_operation(op));
        e.api_operation = Some(op.into());
        e.actor_user_name = Some(user.into());
        e
    }

    #[tokio::test]
    async fn write_then_query() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::new(dir.path());
        store.init().await.unwrap();
        let batch = to_record_batch(&[
            ev(24, "CreateAccessKey", "alice"),
            ev(25, "CreateAccessKey", "bob"),
            ev(25, "CreateAccessKey", "alice"),
            ev(25, "ListBuckets", "carol"),
        ])
        .unwrap();
        store.write(batch).await.unwrap();
        // Split into two day folders.
        assert_eq!(std::fs::read_dir(store.events_dir()).unwrap().count(), 2);

        let r = store
            .query(
                "SELECT actor_user_name, count(*) AS n FROM events \
                 WHERE api_operation = 'CreateAccessKey' \
                 AND time >= TIMESTAMP '2026-11-20T00:00:00Z' \
                 GROUP BY 1 ORDER BY n DESC, 1",
                100,
            )
            .await
            .unwrap();
        assert_eq!(r.rows.len(), 2);
        assert_eq!(r.rows[0][0], serde_json::json!("alice"));
        assert_eq!(r.rows[0][1], serde_json::json!(2));
    }

    /// Files written before a column was added (ADR 0047 added
    /// `agent_id`) still read; the new column is empty in them.
    #[tokio::test]
    async fn files_without_a_newer_column_still_read() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::new(dir.path());
        store.init().await.unwrap();
        let full = to_record_batch(&[ev(25, "CreateAccessKey", "alice")]).unwrap();
        let last = full.num_columns() - 1;
        assert_eq!(full.schema().field(last).name(), "agent_id");
        store
            .write(full.project(&(0..last).collect::<Vec<_>>()).unwrap())
            .await
            .unwrap();
        let mut e = ev(25, "ListBuckets", "bob");
        e.agent_id = Some("ci-bot".into());
        store.write(to_record_batch(&[e]).unwrap()).await.unwrap();
        let r = store
            .query(
                "SELECT actor_user_name, agent_id FROM events \
                 WHERE time >= TIMESTAMP '2026-11-20T00:00:00Z' ORDER BY 1",
                100,
            )
            .await
            .unwrap();
        assert_eq!(
            r.rows,
            [
                vec![serde_json::json!("alice"), serde_json::Value::Null],
                vec![serde_json::json!("bob"), serde_json::json!("ci-bot")],
            ]
        );
    }

    #[tokio::test]
    async fn runs_matches_term() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::new(dir.path());
        store.init().await.unwrap();
        let mut events = vec![ev(25, "A", "a"), ev(25, "B", "b"), ev(25, "C", "c")];
        events[0].message = Some("Failed password for root".into());
        events[1].message = Some("unfailed".into());
        let t = "time >= TIMESTAMP '2026-11-20T00:00:00Z'";
        store
            .write(to_record_batch(&events).unwrap())
            .await
            .unwrap();
        for (cond, want) in [
            ("matches_term(message, 'Failed')", 1),
            ("matches_term(message, 'failed')", 0),
            ("matches_term(lower(message), 'failed')", 1),
            ("matches_term(message, 'password for')", 1),
            ("matches_term(message, actor_user_name)", 0),
        ] {
            let r = store
                .query(
                    &format!("SELECT count(*) FROM events WHERE {t} AND {cond}"),
                    10,
                )
                .await
                .unwrap();
            assert_eq!(r.rows[0][0], serde_json::json!(want), "{cond}");
        }
        // NULL text gives NULL, not false.
        let r = store
            .query(
                &format!(
                    "SELECT count(*) FROM events WHERE {t} AND matches_term(message, 'x') IS NULL"
                ),
                10,
            )
            .await
            .unwrap();
        assert_eq!(r.rows[0][0], serde_json::json!(1));
    }

    #[tokio::test]
    async fn empty_store_query_works() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::new(dir.path());
        store.init().await.unwrap();
        let r = store
            .query("SELECT count(*) FROM events", 10)
            .await
            .unwrap();
        assert_eq!(r.rows, vec![vec![serde_json::json!(0)]]);
    }

    #[tokio::test]
    async fn retention_drops_old_days() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::new(dir.path());
        store.init().await.unwrap();
        store
            .write(to_record_batch(&[ev(1, "A", "a"), ev(25, "B", "b")]).unwrap())
            .await
            .unwrap();
        let count = async || {
            let r = store.query("SELECT count(*) FROM events", 10).await;
            r.unwrap().rows[0][0].as_i64().unwrap()
        };
        let now = Utc.with_ymd_and_hms(2026, 11, 26, 0, 0, 0).unwrap();
        assert_eq!(store.apply_retention_except(7, now, |_| true).unwrap(), 0);
        assert_eq!(count().await, 2);
        assert_eq!(store.apply_retention_except(7, now, |_| false).unwrap(), 1);
        assert_eq!(count().await, 1);
    }

    /// An event that says it is a year old goes with the others that came in
    /// on the same day, not at the next retention pass.
    #[tokio::test]
    async fn a_backdated_event_is_kept_as_long_as_the_others() {
        let dir = tempfile::tempdir().unwrap();
        let store = LocalStore::new(dir.path());
        store.init().await.unwrap();
        let now = Utc::now();
        let mut old = ev(1, "A", "a");
        old.time = now - chrono::Duration::days(365);
        let mut new = ev(1, "B", "b");
        new.time = now;
        store
            .write(to_record_batch(&[old, new]).unwrap())
            .await
            .unwrap();
        let count = async || {
            let r = store.query("SELECT count(*) FROM events", 10).await;
            r.unwrap().rows[0][0].as_i64().unwrap()
        };
        assert_eq!(store.apply_retention(7, now).unwrap(), 0);
        assert_eq!(count().await, 2);
        let later = |days| now + chrono::Duration::days(days);
        assert_eq!(store.apply_retention(7, later(7)).unwrap(), 0);
        assert_eq!(count().await, 2);
        assert_eq!(store.apply_retention(7, later(9)).unwrap(), 2);
        assert_eq!(count().await, 0);
    }
}
