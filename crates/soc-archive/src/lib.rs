//! Archive of old events in object storage (S3, GCS or a local folder).
//!
//! Before retention removes a day of events, the archiver reads the day
//! from the store and writes it as Parquet under
//! `<url>/dt=<YYYY-MM-DD>/source_type=<name>/<uuid>.parquet`, then writes
//! `<url>/dt=<YYYY-MM-DD>/manifest.json` with every file's row count, size
//! and SHA-256. The manifest is written last and is the only list of a
//! day's files that search reads, so a half-written day is never seen and
//! files a crash left behind are ignored (and removed on the next pass).
//! Days older than `keep_days` are deleted.
//!
//! [`search::ArchiveSearch`] runs the usual query frontends over the
//! archive with DataFusion, unioned with the local backend's hot days.

pub mod convert;
pub mod search;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use chrono::{DateTime, Duration, NaiveDate, Utc};
use datafusion::parquet::arrow::ArrowWriter;
use datafusion::parquet::basic::{Compression, ZstdLevel};
use datafusion::parquet::file::properties::WriterProperties;
use futures::TryStreamExt;
use object_store::path::Path;
use object_store::{ObjectStore, ObjectStoreExt, PutPayload};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use soc_schema::{EVENTS_TABLE, arrow_schema};
use soc_store::Store;

pub use search::{ArchiveSearch, ArchiveStore, Coverage};

#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("archive config: {0}")]
    Config(String),
    #[error("object storage: {0}")]
    Object(#[from] object_store::Error),
    #[error("reading events: {0}")]
    Store(#[from] soc_store::StoreError),
    #[error("converting rows: {0}")]
    Convert(String),
    #[error("writing parquet: {0}")]
    Parquet(String),
    #[error("manifest: {0}")]
    Manifest(String),
}

pub type Result<T> = std::result::Result<T, ArchiveError>;

/// `[archive]` in the server config.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveConfig {
    /// `s3://bucket/prefix`, `gs://bucket/prefix` or `file:///path`.
    /// Credentials come from the environment, as for object-storage sources.
    pub url: String,
    /// Days of archive to keep.
    #[serde(default = "default_keep")]
    pub keep_days: u32,
    /// Longest time range one archive search may cover.
    #[serde(default = "default_range")]
    pub max_range_days: u64,
    /// Extra object_store settings, such as `aws_region` or `aws_endpoint`.
    #[serde(default)]
    pub options: BTreeMap<String, String>,
}

fn default_keep() -> u32 {
    365
}
fn default_range() -> u64 {
    366
}

/// Rows per Parquet file at most.
const FILE_ROWS: usize = 50_000;
/// Rows read from the store per query.
const PAGE_ROWS: usize = 10_000;

/// One archived file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ArchivedFile {
    /// Path relative to the archive root.
    pub path: String,
    pub source_type: String,
    pub rows: u64,
    pub bytes: u64,
    pub sha256: String,
}

/// What one archived day holds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Manifest {
    pub day: NaiveDate,
    pub written_at: DateTime<Utc>,
    pub rows: u64,
    pub files: Vec<ArchivedFile>,
}

impl Manifest {
    pub fn bytes(&self) -> u64 {
        self.files.iter().map(|f| f.bytes).sum()
    }
}

/// A file whose bytes no longer match its manifest.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Problem {
    pub day: NaiveDate,
    pub path: String,
    pub problem: String,
}

/// What one archive pass did.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RunReport {
    pub archived: Vec<NaiveDate>,
    pub rows: u64,
    pub pruned: Vec<NaiveDate>,
}

/// The archive's state for the API and health page.
#[derive(Debug, Clone, Serialize)]
pub struct Status {
    /// Scheme and bucket only: the prefix can name the company.
    pub location: String,
    pub keep_days: u32,
    pub days: usize,
    pub rows: u64,
    pub bytes: u64,
    pub oldest: Option<NaiveDate>,
    pub newest: Option<NaiveDate>,
    pub last_run: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
}

#[derive(Default)]
struct State {
    days: BTreeMap<NaiveDate, Manifest>,
    last_run: Option<DateTime<Utc>>,
    last_error: Option<String>,
}

/// The archive in one object store.
pub struct Archive {
    store: Arc<dyn ObjectStore>,
    /// `s3://bucket` or `gs://bucket`; None for `file://`, which DataFusion
    /// reads without a registered store.
    registry_url: Option<url::Url>,
    /// Table URLs are this plus an object path.
    base_url: String,
    prefix: Path,
    keep_days: u32,
    location: String,
    state: Mutex<State>,
    /// One pass at a time.
    running: tokio::sync::Mutex<()>,
}

impl Archive {
    /// Opens the archive and reads the manifests already there.
    pub async fn open(cfg: &ArchiveConfig) -> Result<Self> {
        let parsed = url::Url::parse(&cfg.url)
            .map_err(|e| ArchiveError::Config(format!("url {}: {e}", cfg.url)))?;
        if cfg.keep_days == 0 {
            return Err(ArchiveError::Config("keep_days must be at least 1".into()));
        }
        let (store, registry_url, base_url, prefix): (Arc<dyn ObjectStore>, _, _, _) = match parsed
            .scheme()
        {
            "s3" | "gs" => {
                let host = parsed
                    .host_str()
                    .ok_or_else(|| ArchiveError::Config("the url names no bucket".into()))?;
                let bucket = format!("{}://{host}", parsed.scheme());
                let store: Arc<dyn ObjectStore> = if parsed.scheme() == "s3" {
                    let mut b = object_store::aws::AmazonS3Builder::from_env().with_url(&cfg.url);
                    for (k, v) in &cfg.options {
                        let key = k
                            .parse()
                            .map_err(|e| ArchiveError::Config(format!("option {k}: {e}")))?;
                        b = b.with_config(key, v);
                    }
                    Arc::new(b.build()?)
                } else {
                    let mut b =
                        object_store::gcp::GoogleCloudStorageBuilder::from_env().with_url(&cfg.url);
                    for (k, v) in &cfg.options {
                        let key = k
                            .parse()
                            .map_err(|e| ArchiveError::Config(format!("option {k}: {e}")))?;
                        b = b.with_config(key, v);
                    }
                    Arc::new(b.build()?)
                };
                let registry =
                    url::Url::parse(&bucket).map_err(|e| ArchiveError::Config(e.to_string()))?;
                (
                    store,
                    Some(registry),
                    format!("{bucket}/"),
                    Path::from(parsed.path().trim_matches('/')),
                )
            }
            "file" => {
                if !cfg.options.is_empty() {
                    return Err(ArchiveError::Config(
                        "options apply to s3:// and gs:// only".into(),
                    ));
                }
                let root = parsed
                    .to_file_path()
                    .map_err(|_| ArchiveError::Config(format!("bad file url {}", cfg.url)))?;
                std::fs::create_dir_all(&root).map_err(|e| {
                    ArchiveError::Config(format!("creating {}: {e}", root.display()))
                })?;
                let prefix = Path::from_absolute_path(&root)
                    .map_err(|e| ArchiveError::Config(format!("{}: {e}", root.display())))?;
                (
                    Arc::new(object_store::local::LocalFileSystem::new()),
                    None,
                    "file:///".to_string(),
                    prefix,
                )
            }
            other => {
                return Err(ArchiveError::Config(format!(
                    "url scheme {other}: use s3://, gs:// or file://"
                )));
            }
        };
        let location = match parsed.scheme() {
            "file" => "file://".to_string(),
            s => format!("{s}://{}", parsed.host_str().unwrap_or_default()),
        };
        let archive = Self {
            store,
            registry_url,
            base_url,
            prefix,
            keep_days: cfg.keep_days,
            location,
            state: Mutex::default(),
            running: tokio::sync::Mutex::new(()),
        };
        archive.load_manifests().await?;
        Ok(archive)
    }

    fn day_dir(&self, day: NaiveDate) -> Path {
        self.prefix
            .clone()
            .join(format!("dt={}", day.format("%Y-%m-%d")))
    }

    fn manifest_path(&self, day: NaiveDate) -> Path {
        self.day_dir(day).join("manifest.json")
    }

    /// The object path of a file named in a manifest.
    fn object(&self, rel: &str) -> Path {
        let mut p = self.prefix.clone();
        for part in rel.split('/') {
            p = p.join(part);
        }
        p
    }

    /// The URL DataFusion reads a manifest file from.
    pub(crate) fn file_url(&self, rel: &str) -> String {
        format!("{}{}", self.base_url, self.object(rel))
    }

    async fn load_manifests(&self) -> Result<()> {
        let listed = self.store.list_with_delimiter(Some(&self.prefix)).await?;
        let mut days = BTreeMap::new();
        for dir in listed.common_prefixes {
            let Some(day) = dir
                .filename()
                .and_then(|n| n.strip_prefix("dt="))
                .and_then(|d| NaiveDate::parse_from_str(d, "%Y-%m-%d").ok())
            else {
                continue;
            };
            match self.read_manifest(day).await {
                Ok(Some(m)) => {
                    days.insert(day, m);
                }
                Ok(None) => {}
                Err(e) => tracing::warn!(%day, error = %e, "archive manifest unreadable"),
            }
        }
        self.state.lock().unwrap().days = days;
        Ok(())
    }

    async fn read_manifest(&self, day: NaiveDate) -> Result<Option<Manifest>> {
        match self.store.get(&self.manifest_path(day)).await {
            Ok(r) => {
                let bytes = r.bytes().await?;
                serde_json::from_slice(&bytes)
                    .map(Some)
                    .map_err(|e| ArchiveError::Manifest(format!("{day}: {e}")))
            }
            Err(object_store::Error::NotFound { .. }) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// The manifest of an archived day.
    pub fn manifest(&self, day: NaiveDate) -> Option<Manifest> {
        self.state.lock().unwrap().days.get(&day).cloned()
    }

    /// Archived days, oldest first.
    pub fn days(&self) -> Vec<NaiveDate> {
        self.state.lock().unwrap().days.keys().copied().collect()
    }

    pub(crate) fn manifests_between(&self, from: NaiveDate, to: NaiveDate) -> Vec<Manifest> {
        self.state
            .lock()
            .unwrap()
            .days
            .range(from..=to)
            .map(|(_, m)| m.clone())
            .collect()
    }

    pub(crate) fn registry(&self) -> Option<(url::Url, Arc<dyn ObjectStore>)> {
        self.registry_url
            .clone()
            .map(|u| (u, Arc::clone(&self.store)))
    }

    pub fn status(&self) -> Status {
        let s = self.state.lock().unwrap();
        Status {
            location: self.location.clone(),
            keep_days: self.keep_days,
            days: s.days.len(),
            rows: s.days.values().map(|m| m.rows).sum(),
            bytes: s.days.values().map(Manifest::bytes).sum(),
            oldest: s.days.keys().next().copied(),
            newest: s.days.keys().next_back().copied(),
            last_run: s.last_run,
            last_error: s.last_error.clone(),
        }
    }

    /// One pass: archives each of `candidates` that holds events and is not
    /// archived yet, or holds more events than its manifest says (events
    /// that arrived late), then deletes days older than `keep_days`.
    /// Stops at the first day that fails; the error is kept for health.
    pub async fn run(
        &self,
        store: &dyn Store,
        candidates: &[NaiveDate],
        now: DateTime<Utc>,
    ) -> Result<RunReport> {
        let _one = self.running.lock().await;
        let out = self.run_inner(store, candidates, now).await;
        let mut s = self.state.lock().unwrap();
        s.last_run = Some(now);
        s.last_error = out.as_ref().err().map(|e| e.to_string());
        out
    }

    async fn run_inner(
        &self,
        store: &dyn Store,
        candidates: &[NaiveDate],
        now: DateTime<Utc>,
    ) -> Result<RunReport> {
        let mut report = RunReport::default();
        let oldest_kept = now.date_naive() - Duration::days(self.keep_days as i64);
        for &day in candidates {
            if day < oldest_kept {
                continue;
            }
            let rows = count_day(store, day).await?;
            let archived = self.manifest(day).map(|m| m.rows);
            if rows == 0 || archived.is_some_and(|a| a >= rows) {
                continue;
            }
            let m = self.archive_day(store, day, now).await?;
            report.rows += m.rows;
            report.archived.push(day);
            tracing::info!(%day, rows = m.rows, files = m.files.len(), "day archived");
        }
        for day in self.days() {
            if day < oldest_kept {
                self.delete_day(day).await?;
                report.pruned.push(day);
            }
        }
        Ok(report)
    }

    /// Reads one day from the store and writes it to the archive, replacing
    /// any earlier copy of that day.
    pub async fn archive_day(
        &self,
        store: &dyn Store,
        day: NaiveDate,
        now: DateTime<Utc>,
    ) -> Result<Manifest> {
        let mut files = Vec::new();
        for source_type in source_types(store, day).await? {
            let dir = format!(
                "dt={}/source_type={}",
                day.format("%Y-%m-%d"),
                path_safe(&source_type)
            );
            let mut pending: Vec<datafusion::arrow::array::RecordBatch> = Vec::new();
            let mut pending_rows = 0;
            let mut after: Option<(String, String)> = None;
            loop {
                let page = read_page(store, day, &source_type, after.as_ref()).await?;
                let n = page.rows.len();
                if n > 0 {
                    after = last_key(&page);
                    let batch = convert::rows_to_batch(&page)?;
                    pending_rows += batch.num_rows();
                    pending.push(batch);
                }
                if pending_rows >= FILE_ROWS || (n < PAGE_ROWS && pending_rows > 0) {
                    let rel = format!("{dir}/{}.parquet", uuid::Uuid::now_v7());
                    files.push(self.write_file(&rel, &source_type, &pending).await?);
                    pending.clear();
                    pending_rows = 0;
                }
                if n < PAGE_ROWS {
                    break;
                }
            }
        }
        let manifest = Manifest {
            day,
            written_at: now,
            rows: files.iter().map(|f| f.rows).sum(),
            files,
        };
        let body = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| ArchiveError::Manifest(e.to_string()))?;
        self.store
            .put(&self.manifest_path(day), PutPayload::from(body))
            .await?;
        self.state
            .lock()
            .unwrap()
            .days
            .insert(day, manifest.clone());
        self.remove_strays(day, &manifest).await?;
        Ok(manifest)
    }

    async fn write_file(
        &self,
        rel: &str,
        source_type: &str,
        batches: &[datafusion::arrow::array::RecordBatch],
    ) -> Result<ArchivedFile> {
        let props = WriterProperties::builder()
            .set_compression(Compression::ZSTD(ZstdLevel::default()))
            .build();
        let mut buf = Vec::new();
        let mut w = ArrowWriter::try_new(&mut buf, arrow_schema(), Some(props))
            .map_err(|e| ArchiveError::Parquet(e.to_string()))?;
        let mut rows = 0u64;
        for b in batches {
            rows += b.num_rows() as u64;
            w.write(b)
                .map_err(|e| ArchiveError::Parquet(e.to_string()))?;
        }
        w.close()
            .map_err(|e| ArchiveError::Parquet(e.to_string()))?;
        let bytes = Bytes::from(buf);
        let file = ArchivedFile {
            path: rel.to_string(),
            source_type: source_type.to_string(),
            rows,
            bytes: bytes.len() as u64,
            sha256: hex::encode(Sha256::digest(&bytes)),
        };
        self.store
            .put(&self.object(rel), PutPayload::from(bytes))
            .await?;
        Ok(file)
    }

    /// Deletes files under a day that its manifest does not name: an older
    /// copy of the day, or a file from a pass that failed before its
    /// manifest was written.
    async fn remove_strays(&self, day: NaiveDate, m: &Manifest) -> Result<()> {
        let keep: std::collections::HashSet<Path> =
            m.files.iter().map(|f| self.object(&f.path)).collect();
        let manifest = self.manifest_path(day);
        let listed: Vec<_> = self
            .store
            .list(Some(&self.day_dir(day)))
            .try_collect()
            .await?;
        for o in listed {
            if o.location != manifest && !keep.contains(&o.location) {
                self.store.delete(&o.location).await?;
            }
        }
        Ok(())
    }

    async fn delete_day(&self, day: NaiveDate) -> Result<()> {
        // The manifest first, so search stops reading the day.
        match self.store.delete(&self.manifest_path(day)).await {
            Ok(()) | Err(object_store::Error::NotFound { .. }) => {}
            Err(e) => return Err(e.into()),
        }
        self.state.lock().unwrap().days.remove(&day);
        let listed: Vec<_> = self
            .store
            .list(Some(&self.day_dir(day)))
            .try_collect()
            .await?;
        for o in listed {
            self.store.delete(&o.location).await?;
        }
        Ok(())
    }

    /// Reads every file of the given days (all days when empty) and checks
    /// it against its manifest: present, same size, same SHA-256.
    pub async fn verify(&self, days: &[NaiveDate]) -> Result<Vec<Problem>> {
        let manifests: Vec<Manifest> = {
            let s = self.state.lock().unwrap();
            s.days
                .values()
                .filter(|m| days.is_empty() || days.contains(&m.day))
                .cloned()
                .collect()
        };
        let mut problems = Vec::new();
        for m in manifests {
            for f in &m.files {
                let problem = match self.store.get(&self.object(&f.path)).await {
                    Err(object_store::Error::NotFound { .. }) => Some("missing".to_string()),
                    Err(e) => return Err(e.into()),
                    Ok(r) => {
                        let bytes = r.bytes().await?;
                        if bytes.len() as u64 != f.bytes {
                            Some(format!("{} bytes, manifest says {}", bytes.len(), f.bytes))
                        } else if hex::encode(Sha256::digest(&bytes)) != f.sha256 {
                            Some("checksum differs from the manifest".to_string())
                        } else {
                            None
                        }
                    }
                };
                if let Some(problem) = problem {
                    problems.push(Problem {
                        day: m.day,
                        path: f.path.clone(),
                        problem,
                    });
                }
            }
        }
        Ok(problems)
    }
}

/// Days the archive pass should look at: complete days that retention will
/// remove within a day. With `hot_days` of retention, day D leaves the store
/// once it is older than `hot_days`; it is archived from `hot_days - 1` on.
pub fn due_before(hot_days: u32, now: DateTime<Utc>) -> NaiveDate {
    now.date_naive() - Duration::days(hot_days.saturating_sub(1).max(1) as i64)
}

fn day_bounds(day: NaiveDate) -> (String, String) {
    let lit = |d: NaiveDate| {
        format!(
            "CAST('{}T00:00:00.000Z' AS TIMESTAMP)",
            d.format("%Y-%m-%d")
        )
    };
    (lit(day), lit(day + Duration::days(1)))
}

fn sql_str(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

async fn count_day(store: &dyn Store, day: NaiveDate) -> Result<u64> {
    let (from, to) = day_bounds(day);
    let r = store
        .query(
            &format!(
                "SELECT count(*) AS n FROM {EVENTS_TABLE} WHERE time >= {from} AND time < {to}"
            ),
            1,
        )
        .await?;
    Ok(r.rows
        .first()
        .and_then(|r| r.first())
        .and_then(|v| {
            v.as_u64()
                .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
        })
        .unwrap_or(0))
}

async fn source_types(store: &dyn Store, day: NaiveDate) -> Result<Vec<String>> {
    let (from, to) = day_bounds(day);
    let r = store
        .query(
            &format!(
                "SELECT DISTINCT source_type FROM {EVENTS_TABLE} \
                 WHERE time >= {from} AND time < {to} ORDER BY source_type"
            ),
            100_000,
        )
        .await?;
    Ok(r.rows
        .into_iter()
        .filter_map(|r| r.into_iter().next())
        .filter_map(|v| v.as_str().map(str::to_string))
        .collect())
}

/// One page of a day's events of one source type, in (time, uid) order,
/// after the key of the previous page.
async fn read_page(
    store: &dyn Store,
    day: NaiveDate,
    source_type: &str,
    after: Option<&(String, String)>,
) -> Result<soc_store::QueryResult> {
    let (from, to) = day_bounds(day);
    let cols = arrow_schema()
        .fields()
        .iter()
        .map(|f| f.name().clone())
        .collect::<Vec<_>>()
        .join(", ");
    let after = after
        .map(|(t, uid)| {
            let t = format!("CAST({} AS TIMESTAMP)", sql_str(t));
            format!(
                " AND (time > {t} OR (time = {t} AND uid > {}))",
                sql_str(uid)
            )
        })
        .unwrap_or_default();
    let sql = format!(
        "SELECT {cols} FROM {EVENTS_TABLE} WHERE time >= {from} AND time < {to} \
         AND source_type = {}{after} ORDER BY time, uid LIMIT {PAGE_ROWS}",
        sql_str(source_type)
    );
    Ok(store.query(&sql, PAGE_ROWS).await?)
}

fn last_key(page: &soc_store::QueryResult) -> Option<(String, String)> {
    let t = page.columns.iter().position(|c| c.name == "time")?;
    let u = page.columns.iter().position(|c| c.name == "uid")?;
    let row = page.rows.last()?;
    Some((
        row.get(t)?.as_str()?.to_string(),
        row.get(u)?.as_str()?.to_string(),
    ))
}

/// A source type as one path segment: `aws:cloudtrail` -> `aws_cloudtrail`.
fn path_safe(s: &str) -> String {
    let out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() || out.starts_with('.') {
        format!("_{out}")
    } else {
        out
    }
}

#[cfg(test)]
mod tests;
