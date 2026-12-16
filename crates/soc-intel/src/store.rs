//! Each feed's last good copy, its refresh state, and the indicators
//! waiting for a look-back.
//!
//! A copy is kept on disk (`<data_dir>/intel/<feed>.json`) so a restart
//! matches at once without the network, and so only indicators the feed
//! did not have before count as new. A feed that fails keeps its last good
//! copy until it is `expire_after_days` old; then it is no longer matched,
//! because old indicators (a reassigned cloud address) cause false alerts.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::SystemTime;

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::Notify;

use crate::matcher::Hit;
use crate::parse::Parsed;
use crate::{FeedConfig, Indicator, IntelConfig, Kind, Matcher};

/// Indicators waiting for a look-back, at most; older batches are dropped
/// past it (and health says so).
pub const MAX_PENDING: usize = 5_000_000;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct FeedData {
    #[serde(default)]
    last_attempt: Option<DateTime<Utc>>,
    #[serde(default)]
    last_ok: Option<DateTime<Utc>>,
    #[serde(default)]
    last_error: Option<String>,
    #[serde(default)]
    skipped: usize,
    #[serde(default)]
    indicators: Vec<Indicator>,
    #[serde(skip)]
    file_mtime: Option<SystemTime>,
}

/// New indicators of one refresh, to be looked for in the events before
/// `added_at`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Batch {
    pub id: u64,
    pub feed: String,
    pub added_at: DateTime<Utc>,
    pub indicators: Vec<Indicator>,
}

/// One feed as the API and health show it.
#[derive(Debug, Clone, Serialize)]
pub struct FeedStatus {
    pub name: String,
    pub source: String,
    pub format: crate::Format,
    pub enabled: bool,
    pub refresh_secs: u64,
    pub indicators: usize,
    pub by_kind: BTreeMap<Kind, usize>,
    pub skipped: usize,
    pub last_attempt: Option<DateTime<Utc>>,
    pub last_ok: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
    /// Matched now: enabled, and refreshed within `expire_after_days`.
    pub active: bool,
}

/// Every feed, the look-back queue and problems.
#[derive(Debug, Clone, Serialize)]
pub struct Status {
    pub feeds: Vec<FeedStatus>,
    /// Indicators matched now.
    pub indicators: usize,
    pub lookback_days: u64,
    pub pending_batches: usize,
    pub pending_indicators: usize,
    pub problems: Vec<String>,
}

/// The matcher and the (version, 10-minute slot) it was built for.
type CachedMatcher = ((u64, i64), Arc<Matcher>);

struct Inner {
    dir: Option<PathBuf>,
    configs: Vec<FeedConfig>,
    lookback_days: u64,
    feeds: Mutex<HashMap<String, FeedData>>,
    pending: Mutex<Vec<Batch>>,
    version: Mutex<u64>,
    /// (version, 10-minute slot) it was built for, and the matcher.
    matcher: RwLock<Option<CachedMatcher>>,
    refresh_now: Mutex<HashSet<String>>,
    wake: Notify,
    /// Problems the matching runs found, by a key that replaces them.
    notes: Mutex<BTreeMap<String, String>>,
}

/// The feeds' data, shared by the refresh task, the detection rules and
/// the API.
#[derive(Clone)]
pub struct IntelStore(Arc<Inner>);

impl std::fmt::Debug for IntelStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IntelStore")
    }
}

fn read_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Option<T> {
    let bytes = std::fs::read(path).ok()?;
    match serde_json::from_slice(&bytes) {
        Ok(v) => Some(v),
        Err(e) => {
            tracing::warn!(file = %path.display(), error = %e, "threat-intel copy unreadable; starting it afresh");
            None
        }
    }
}

fn write_json<T: Serialize>(path: &Path, v: &T) -> std::io::Result<()> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, serde_json::to_vec(v)?)?;
    std::fs::rename(&tmp, path)
}

impl IntelStore {
    /// Opens the copies in `dir` (none in memory only) for the feeds in
    /// `cfg`. Copies of feeds no longer configured are left on disk.
    pub fn open(dir: Option<PathBuf>, cfg: &IntelConfig) -> std::io::Result<Self> {
        let mut feeds = HashMap::new();
        let mut pending: Vec<Batch> = Vec::new();
        if let Some(d) = &dir {
            std::fs::create_dir_all(d)?;
            for f in &cfg.feeds {
                if let Some(data) = read_json::<FeedData>(&d.join(format!("{}.json", f.name))) {
                    feeds.insert(f.name.clone(), data);
                }
            }
            pending = read_json(&d.join("pending.json")).unwrap_or_default();
        }
        let names: HashSet<&str> = cfg.feeds.iter().map(|f| f.name.as_str()).collect();
        pending.retain(|b| names.contains(b.feed.as_str()));
        if cfg.lookback_days == 0 {
            pending.clear();
        }
        Ok(Self(Arc::new(Inner {
            dir,
            configs: cfg.feeds.clone(),
            lookback_days: cfg.lookback_days,
            feeds: Mutex::new(feeds),
            pending: Mutex::new(pending),
            version: Mutex::new(1),
            matcher: RwLock::new(None),
            refresh_now: Mutex::new(HashSet::new()),
            wake: Notify::new(),
            notes: Mutex::new(BTreeMap::new()),
        })))
    }

    pub fn in_memory(cfg: &IntelConfig) -> Self {
        Self::open(None, cfg).expect("no files in memory")
    }

    pub fn configs(&self) -> &[FeedConfig] {
        &self.0.configs
    }

    pub fn config(&self, name: &str) -> Option<&FeedConfig> {
        self.0.configs.iter().find(|f| f.name == name)
    }

    pub fn lookback_days(&self) -> u64 {
        self.0.lookback_days
    }

    /// The enabled feeds to read now: never read, due, asked for, or (a
    /// file) changed since it was read.
    pub fn due(
        &self,
        now: DateTime<Utc>,
        mtime: impl Fn(&FeedConfig) -> Option<SystemTime>,
    ) -> Vec<FeedConfig> {
        let asked: HashSet<String> = std::mem::take(&mut *self.0.refresh_now.lock().unwrap());
        let feeds = self.0.feeds.lock().unwrap();
        self.0
            .configs
            .iter()
            .filter(|f| f.enabled)
            .filter(|f| {
                let d = feeds.get(&f.name);
                let last = d.and_then(|d| d.last_attempt);
                asked.contains(&f.name)
                    || last.is_none_or(|t| now >= t + Duration::seconds(f.refresh_secs as i64))
                    || (f.path.is_some()
                        && d.is_some_and(|d| d.last_ok.is_some())
                        && mtime(f).is_some_and(|m| d.and_then(|d| d.file_mtime) != Some(m)))
            })
            .cloned()
            .collect()
    }

    /// Asks the refresh task to read `name` now; false for an unknown feed.
    pub fn request_refresh(&self, name: &str) -> bool {
        if self.config(name).is_none() {
            return false;
        }
        self.0.refresh_now.lock().unwrap().insert(name.to_string());
        self.0.wake.notify_one();
        true
    }

    /// Wakes when a refresh is asked for.
    pub async fn asked(&self) {
        self.0.wake.notified().await
    }

    /// Records one read of `name`. A good read replaces the copy and, with
    /// the look-back on, queues the indicators the copy did not have; a
    /// failed read keeps the copy.
    pub fn update(
        &self,
        name: &str,
        result: Result<Parsed, String>,
        now: DateTime<Utc>,
        mtime: Option<SystemTime>,
    ) -> std::io::Result<()> {
        let mut feeds = self.0.feeds.lock().unwrap();
        let data = feeds.entry(name.to_string()).or_default();
        data.last_attempt = Some(now);
        let mut changed = false;
        match result {
            Ok(p) => {
                if self.0.lookback_days > 0 {
                    let old: HashSet<(Kind, &str)> =
                        data.indicators.iter().map(Indicator::key).collect();
                    let new: Vec<Indicator> = p
                        .indicators
                        .iter()
                        .filter(|i| !old.contains(&i.key()))
                        .cloned()
                        .collect();
                    if !new.is_empty() {
                        self.queue(name, new, now)?;
                    }
                }
                changed = data.indicators != p.indicators || data.last_ok.is_none();
                data.indicators = p.indicators;
                data.skipped = p.skipped;
                data.last_ok = Some(now);
                data.last_error = None;
                data.file_mtime = mtime;
            }
            Err(e) => {
                tracing::warn!(feed = name, error = %e, "threat-intel feed not refreshed");
                data.last_error = Some(e);
            }
        }
        if let Some(d) = &self.0.dir {
            write_json(&d.join(format!("{name}.json")), data)?;
        }
        drop(feeds);
        if changed {
            *self.0.version.lock().unwrap() += 1;
        }
        Ok(())
    }

    fn queue(
        &self,
        feed: &str,
        indicators: Vec<Indicator>,
        now: DateTime<Utc>,
    ) -> std::io::Result<()> {
        let mut pending = self.0.pending.lock().unwrap();
        let id = pending.iter().map(|b| b.id).max().unwrap_or(0) + 1;
        pending.push(Batch {
            id,
            feed: feed.to_string(),
            added_at: now,
            indicators,
        });
        let mut total: usize = pending.iter().map(|b| b.indicators.len()).sum();
        while total > MAX_PENDING && pending.len() > 1 {
            let b = pending.remove(0);
            total -= b.indicators.len();
            tracing::warn!(feed = %b.feed, indicators = b.indicators.len(), "threat-intel look-back queue full; oldest batch dropped");
            self.note(
                "lookback-dropped",
                Some(format!(
                    "the threat-intel look-back queue was full: {} new indicators of {} were not looked for in older events",
                    b.indicators.len(),
                    b.feed
                )),
            );
        }
        self.save_pending(&pending)
    }

    fn save_pending(&self, pending: &[Batch]) -> std::io::Result<()> {
        match &self.0.dir {
            Some(d) => write_json(&d.join("pending.json"), &pending),
            None => Ok(()),
        }
    }

    /// The oldest batch waiting for a look-back.
    pub fn next_batch(&self) -> Option<Batch> {
        self.0.pending.lock().unwrap().first().cloned()
    }

    /// Removes a batch whose look-back is done.
    pub fn finish_batch(&self, id: u64) {
        let mut pending = self.0.pending.lock().unwrap();
        let before = pending.len();
        pending.retain(|b| b.id != id);
        if pending.len() != before
            && let Err(e) = self.save_pending(&pending)
        {
            tracing::error!(error = %e, "saving the threat-intel look-back queue");
        }
    }

    fn is_active(f: &FeedConfig, d: Option<&FeedData>, now: DateTime<Utc>) -> bool {
        f.enabled
            && d.and_then(|d| d.last_ok)
                .is_some_and(|t| now - t < Duration::days(f.expire_after_days as i64))
    }

    /// The indicators of the active feeds. Rebuilt after a feed changes,
    /// and every ten minutes for expiry.
    pub fn matcher(&self, now: DateTime<Utc>) -> Arc<Matcher> {
        let key = (
            *self.0.version.lock().unwrap(),
            now.timestamp().div_euclid(600),
        );
        if let Some((k, m)) = &*self.0.matcher.read().unwrap()
            && *k == key
        {
            return m.clone();
        }
        let feeds = self.0.feeds.lock().unwrap();
        let m = Arc::new(Matcher::build(
            self.0.configs.iter().filter_map(|f| {
                let d = feeds.get(&f.name);
                Self::is_active(f, d, now).then(|| {
                    (
                        f.name.as_str(),
                        d.map(|d| d.indicators.as_slice()).unwrap_or(&[]),
                    )
                })
            }),
            now,
        ));
        drop(feeds);
        *self.0.matcher.write().unwrap() = Some((key, m.clone()));
        m
    }

    /// The feeds that list `value` (any kind).
    pub fn check(&self, value: &str, now: DateTime<Utc>) -> Vec<Hit> {
        self.matcher(now)
            .check_any(value)
            .into_iter()
            .map(|h| (*h).clone())
            .collect()
    }

    /// Sets (or with `None` clears) a problem a matching run found.
    pub fn note(&self, key: &str, problem: Option<String>) {
        let mut notes = self.0.notes.lock().unwrap();
        match problem {
            Some(p) => {
                notes.insert(key.to_string(), p);
            }
            None => {
                notes.remove(key);
            }
        }
    }

    pub fn status(&self, now: DateTime<Utc>) -> Status {
        let feeds = self.0.feeds.lock().unwrap();
        let mut problems = Vec::new();
        let mut list = Vec::new();
        let mut total = 0;
        for f in &self.0.configs {
            let d = feeds.get(&f.name);
            let active = Self::is_active(f, d, now);
            let mut by_kind = BTreeMap::new();
            for i in d.map(|d| d.indicators.as_slice()).unwrap_or(&[]) {
                *by_kind.entry(i.kind).or_insert(0) += 1;
            }
            let count = d.map_or(0, |d| d.indicators.len());
            if active {
                total += count;
            }
            if f.enabled {
                let last_ok = d.and_then(|d| d.last_ok);
                let error = d.and_then(|d| d.last_error.clone());
                let late = Duration::seconds((2 * f.refresh_secs).max(3600) as i64);
                match (last_ok, &error) {
                    (None, Some(e)) => problems.push(format!("threat-intel feed {} has never been read: {e}", f.name)),
                    (Some(t), _) if !active => problems.push(format!(
                        "threat-intel feed {} has not refreshed since {}; its indicators are no longer matched{}",
                        f.name,
                        t.format("%Y-%m-%d %H:%M UTC"),
                        error.as_deref().map(|e| format!(": {e}")).unwrap_or_default()
                    )),
                    (Some(t), Some(e)) if now - t > late => problems.push(format!(
                        "threat-intel feed {} has not refreshed since {}: {e}",
                        f.name,
                        t.format("%Y-%m-%d %H:%M UTC")
                    )),
                    (Some(_), None) if count == 0 => {
                        problems.push(format!("threat-intel feed {} has no indicators", f.name))
                    }
                    _ => {}
                }
            }
            list.push(FeedStatus {
                name: f.name.clone(),
                source: f.source(),
                format: f.format,
                enabled: f.enabled,
                refresh_secs: f.refresh_secs,
                indicators: count,
                by_kind,
                skipped: d.map_or(0, |d| d.skipped),
                last_attempt: d.and_then(|d| d.last_attempt),
                last_ok: d.and_then(|d| d.last_ok),
                last_error: d.and_then(|d| d.last_error.clone()),
                active,
            });
        }
        drop(feeds);
        problems.extend(self.0.notes.lock().unwrap().values().cloned());
        let pending = self.0.pending.lock().unwrap();
        Status {
            feeds: list,
            indicators: total,
            lookback_days: self.0.lookback_days,
            pending_batches: pending.len(),
            pending_indicators: pending.iter().map(|b| b.indicators.len()).sum(),
            problems,
        }
    }
}
