//! Searching the archive in place with DataFusion.
//!
//! A search is checked first, which gives its time range; only the
//! manifests of the days in that range are read. `events` is then a view:
//! the archived files of those days, plus the local backend's hot days when
//! there are any. Archived days the hot store still holds are read from the
//! hot store only, so no row is counted twice.

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Duration, NaiveDate, Utc};
use datafusion::datasource::MemTable;
use datafusion::datasource::file_format::parquet::ParquetFormat;
use datafusion::datasource::listing::{
    ListingOptions, ListingTable, ListingTableConfig, ListingTableUrl,
};
use datafusion::prelude::{SessionConfig, SessionContext};
use serde::Serialize;
use soc_query::{QueryEngine, QueryError, QueryFrontend, QueryLimits, QueryOutput};
use soc_schema::{EVENTS_TABLE, arrow_schema};
use soc_store::functions::{
    IPV4_IN_RANGE, IPV6_IN_RANGE, JSON_GET_STRING, MATCHES_TERM, PARSE_JSON, SqlFunction, ip_udfs,
    json_udfs, matches_term_udf,
};
use soc_store::{QueryResult, Store, StoreError, batches_to_result};

use crate::Archive;

/// What an archive search read.
#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct Coverage {
    /// Archived days read from object storage.
    pub archived_days: usize,
    /// Files read from object storage.
    pub files: usize,
    /// First day the hot store holds, when hot days were included.
    pub hot_from: Option<NaiveDate>,
    /// Set when part of the range is in neither place the search read.
    pub note: Option<String>,
}

/// A [`Store`] over a fixed set of archived files and, optionally, the
/// local backend's hot days. Read-only.
pub struct ArchiveStore {
    archive: Option<Arc<Archive>>,
    files: Vec<String>,
    hot: Option<(PathBuf, NaiveDate)>,
}

impl ArchiveStore {
    /// No files: for checking queries.
    pub fn empty() -> Self {
        Self {
            archive: None,
            files: Vec::new(),
            hot: None,
        }
    }

    async fn context(&self) -> Result<SessionContext, StoreError> {
        let ctx =
            SessionContext::new_with_config(SessionConfig::new().with_information_schema(false));
        if let Some((url, store)) = self.archive.as_ref().and_then(|a| a.registry()) {
            ctx.register_object_store(&url, store);
        }
        let q = |e: datafusion::error::DataFusionError| StoreError::Query(e.to_string());
        let opts = || {
            ListingOptions::new(Arc::new(ParquetFormat::default())).with_file_extension(".parquet")
        };
        let cols = arrow_schema()
            .fields()
            .iter()
            .map(|f| format!("\"{}\"", f.name()))
            .collect::<Vec<_>>()
            .join(", ");
        let mut parts = Vec::new();
        if self.files.is_empty() {
            let empty = MemTable::try_new(arrow_schema(), vec![vec![]]).map_err(q)?;
            ctx.register_table("archive_files", Arc::new(empty))
                .map_err(q)?;
        } else {
            let urls = self
                .files
                .iter()
                .map(ListingTableUrl::parse)
                .collect::<Result<Vec<_>, _>>()
                .map_err(q)?;
            let config = ListingTableConfig::new_with_multi_paths(urls)
                .with_listing_options(opts())
                .with_schema(arrow_schema());
            let table = ListingTable::try_new(config).map_err(q)?;
            ctx.register_table("archive_files", Arc::new(table))
                .map_err(q)?;
        }
        match &self.hot {
            Some((dir, from)) => {
                let url = ListingTableUrl::parse(format!("{}/", dir.display())).map_err(q)?;
                let config = ListingTableConfig::new(url)
                    .with_listing_options(opts())
                    .with_schema(arrow_schema());
                let table = ListingTable::try_new(config).map_err(q)?;
                ctx.register_table("hot_events", Arc::new(table))
                    .map_err(q)?;
                parts.push(format!(
                    "SELECT {cols} FROM archive_files WHERE time < CAST('{}T00:00:00.000Z' AS TIMESTAMP)",
                    from.format("%Y-%m-%d")
                ));
                parts.push(format!("SELECT {cols} FROM hot_events"));
            }
            None => parts.push(format!("SELECT {cols} FROM archive_files")),
        }
        let view = parts.join(" UNION ALL ");
        let plan = ctx
            .state()
            .create_logical_plan(&view)
            .await
            .map_err(|e| StoreError::Query(e.to_string()))?;
        let view = datafusion::datasource::ViewTable::new(plan, None);
        ctx.register_table(EVENTS_TABLE, Arc::new(view))
            .map_err(q)?;
        ctx.register_udf(matches_term_udf());
        for udf in json_udfs().into_iter().chain(ip_udfs()) {
            ctx.register_udf(udf);
        }
        Ok(ctx)
    }
}

#[async_trait]
impl Store for ArchiveStore {
    fn name(&self) -> &'static str {
        "archive"
    }

    async fn init(&self) -> soc_store::Result<()> {
        Ok(())
    }

    async fn write(&self, _: soc_store::RecordBatch) -> soc_store::Result<()> {
        Err(StoreError::Write("the archive search is read-only".into()))
    }

    async fn query(&self, sql: &str, max_rows: usize) -> soc_store::Result<QueryResult> {
        let ctx = self.context().await?;
        let q = |e: datafusion::error::DataFusionError| StoreError::Query(e.to_string());
        let df = ctx.sql(sql).await.map_err(q)?;
        let df = df.limit(0, Some(max_rows + 1)).map_err(q)?;
        let batches = df.collect().await.map_err(q)?;
        batches_to_result(&batches, max_rows)
    }

    fn functions(&self) -> &'static [SqlFunction] {
        &[
            MATCHES_TERM,
            PARSE_JSON,
            JSON_GET_STRING,
            IPV4_IN_RANGE,
            IPV6_IN_RANGE,
        ]
    }

    async fn health(&self) -> soc_store::Result<()> {
        Ok(())
    }
}

/// Runs searches over the archive (and the local backend's hot days).
pub struct ArchiveSearch {
    pub archive: Arc<Archive>,
    /// The local backend's events folder; None for GreptimeDB, whose hot
    /// days cannot join a DataFusion query.
    pub hot_dir: Option<PathBuf>,
    /// Days the hot store keeps.
    pub hot_days: u32,
    pub limits: QueryLimits,
}

impl ArchiveSearch {
    /// An engine for checking queries against the archive's limits.
    pub fn checker(&self) -> QueryEngine {
        QueryEngine::new(Arc::new(ArchiveStore::empty()), self.limits.clone())
    }

    /// Checks `input` with `frontend`, then runs it over the days its time
    /// range covers.
    pub async fn run(
        &self,
        frontend: &dyn QueryFrontend,
        input: &str,
    ) -> Result<(QueryOutput, Coverage), QueryError> {
        let checker = self.checker();
        let checked = frontend.to_sql(input, &checker).await?;
        let (store, coverage) = self.store_for(checked.from, checked.to, checker.now());
        let engine = QueryEngine::new(Arc::new(store), self.limits.clone());
        let out = engine.run(&checked.sql).await?;
        Ok((out, coverage))
    }

    /// The store and coverage for a range.
    pub fn store_for(
        &self,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        now: DateTime<Utc>,
    ) -> (ArchiveStore, Coverage) {
        let mut coverage = Coverage::default();
        let hot = self.hot_dir.as_ref().map(|dir| {
            let first = oldest_hot_day(dir).unwrap_or_else(|| now.date_naive() + Duration::days(1));
            (dir.clone(), first)
        });
        let last_archived = match &hot {
            Some((_, first)) => (*first - Duration::days(1)).min(to.date_naive()),
            None => to.date_naive(),
        };
        let manifests = self
            .archive
            .manifests_between(from.date_naive(), last_archived);
        let files: Vec<String> = manifests
            .iter()
            .flat_map(|m| m.files.iter().map(|f| self.archive.file_url(&f.path)))
            .collect();
        coverage.archived_days = manifests.len();
        coverage.files = files.len();
        coverage.hot_from = hot.as_ref().map(|(_, d)| *d);
        if hot.is_none() {
            let newest = self.archive.days().last().copied();
            let hot_start = now.date_naive() - Duration::days(self.hot_days as i64);
            if newest.is_none_or(|n| to.date_naive() > n) && to.date_naive() >= hot_start {
                coverage.note = Some(format!(
                    "The archive holds days up to {}; newer events are only in the main store: \
                     search them without the archive. / 封存只到 {}；較新的事件請不勾選封存搜尋。",
                    newest.map_or("none".to_string(), |d| d.to_string()),
                    newest.map_or("無".to_string(), |d| d.to_string()),
                ));
            }
        }
        (
            ArchiveStore {
                archive: Some(Arc::clone(&self.archive)),
                files,
                hot,
            },
            coverage,
        )
    }
}

/// The oldest `dt=` folder of the local backend.
fn oldest_hot_day(dir: &std::path::Path) -> Option<NaiveDate> {
    std::fs::read_dir(dir)
        .ok()?
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            e.file_name()
                .to_str()
                .and_then(|s| s.strip_prefix("dt="))
                .and_then(|s| NaiveDate::parse_from_str(s, "%Y-%m-%d").ok())
        })
        .min()
}
