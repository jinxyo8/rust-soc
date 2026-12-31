//! Reads one scope to its end, or says why it could not: paging, retries,
//! limits, the deadline and cancellation, the same for every connector.

use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use tokio::sync::Semaphore;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

use crate::config::ChecksConfig;
use crate::connector::{Connector, ErrorKind, Page, ReadError};
use crate::model::{Records, ScopeInfo, ScopeKind};
use crate::run::{ScopeResult, ScopeStatus};
use crate::service::Clock;

/// Requests one connector may have under way at once, over all runs.
pub const CONCURRENT_REQUESTS: usize = 2;
/// The longest wait before a retry, whatever the provider asks.
const MAX_BACKOFF: Duration = Duration::from_secs(10);
/// Longest page token kept and sent back.
const MAX_TOKEN: usize = 8 * 1024;

/// A connector with its limits and counters.
pub struct Slot {
    pub connector: Arc<dyn Connector>,
    pub permits: Semaphore,
    /// Requests sent since the server started: lets an operator see that an
    /// idle server sends none.
    pub requests: AtomicU64,
}

impl Slot {
    pub fn new(connector: Arc<dyn Connector>) -> Self {
        Self {
            connector,
            permits: Semaphore::new(CONCURRENT_REQUESTS),
            requests: AtomicU64::new(0),
        }
    }
}

/// When a run must be over. Both clocks count: the steady one stops while a
/// laptop sleeps, and the wall clock shows the sleep afterwards.
#[derive(Clone)]
pub struct Deadline {
    at: Instant,
    wall: DateTime<Utc>,
    clock: Clock,
}

impl Deadline {
    pub fn new(clock: Clock, limit: Duration) -> Self {
        Self {
            at: Instant::now() + limit,
            wall: clock() + chrono::TimeDelta::from_std(limit).unwrap_or(chrono::TimeDelta::MAX),
            clock,
        }
    }

    fn check(&self) -> Result<(), ReadError> {
        if Instant::now() >= self.at || (self.clock)() >= self.wall {
            return Err(deadline());
        }
        Ok(())
    }
}

fn deadline() -> ReadError {
    ReadError::new(
        ErrorKind::Deadline,
        "the run's time was up before this scope was read (or the computer slept)",
    )
}

pub fn canceled() -> ReadError {
    ReadError::new(ErrorKind::Canceled, "the run was canceled")
}

pub struct Reader<'a> {
    pub slot: &'a Slot,
    /// The slot's own, or the same with credentials for this run.
    pub connector: &'a dyn Connector,
    pub scope: &'a ScopeInfo,
    pub cfg: &'a ChecksConfig,
    pub deadline: Deadline,
    pub cancel: CancellationToken,
    pub kept_tags: &'a BTreeSet<String>,
}

impl Reader<'_> {
    pub async fn read(&self) -> (ScopeResult, Option<Records>) {
        let began = Instant::now();
        let mut r = ScopeResult {
            scope: self.scope.id.clone(),
            connector: self.scope.connector.clone(),
            status: ScopeStatus::Running,
            observed_at: Some((self.deadline.clock)()),
            requests: 0,
            retries: 0,
            pages: 0,
            records: 0,
            elapsed_ms: 0,
            error: None,
        };
        let out = tokio::select! {
            // A canceled run drops the request under way and sends no more.
            _ = self.cancel.cancelled() => Err(canceled()),
            _ = tokio::time::sleep_until(self.deadline.at) => Err(deadline()),
            out = self.pages(&mut r) => out,
        };
        r.elapsed_ms = began.elapsed().as_millis() as u64;
        let records = match out {
            Ok(records) => {
                r.status = ScopeStatus::Complete;
                Some(records)
            }
            Err(e) => {
                r.status = ScopeStatus::Incomplete;
                r.error = Some(e);
                None
            }
        };
        tracing::info!(
            scope = %r.scope, status = ?r.status, requests = r.requests, retries = r.retries,
            pages = r.pages, records = r.records, elapsed_ms = r.elapsed_ms,
            error = r.error.as_ref().map(|e| format!("{:?}", e.kind)),
            "inventory read"
        );
        (r, records)
    }

    async fn pages(&self, r: &mut ScopeResult) -> Result<Records, ReadError> {
        if self.connector.identifies() {
            self.with_retries(r, || self.connector.identify(self.scope))
                .await?;
        }
        let mut all = match self.scope.kind {
            ScopeKind::Cloud => Records::Instances(Vec::new()),
            ScopeKind::Hids => Records::Agents(Vec::new()),
        };
        let mut token: Option<String> = None;
        let mut used: HashSet<String> = HashSet::new();
        loop {
            if r.pages as usize >= self.cfg.max_pages {
                return Err(ReadError::new(
                    ErrorKind::Limit,
                    format!("more than {} pages (max_pages)", self.cfg.max_pages),
                ));
            }
            let mut page: Page = self
                .with_retries(r, || self.connector.page(self.scope, token.as_deref()))
                .await?;
            r.pages += 1;
            r.records += page.records.len();
            if r.records > self.cfg.max_records {
                return Err(ReadError::new(
                    ErrorKind::Limit,
                    format!("more than {} records (max_records)", self.cfg.max_records),
                ));
            }
            if let Records::Instances(v) = &mut page.records {
                for i in v {
                    if i.scope() != self.scope.id {
                        return Err(ReadError::new(
                            ErrorKind::WrongAccount,
                            "the answer holds an instance of another account or location",
                        ));
                    }
                    i.tags.retain(|k, _| self.kept_tags.contains(k));
                }
            }
            if !all.extend(page.records) {
                return Err(ReadError::new(
                    ErrorKind::Internal,
                    "the connector returned the wrong type of records",
                ));
            }
            match page.next {
                None => {
                    if let Some(total) = page.total
                        && total != all.len() as u64
                    {
                        return Err(ReadError::new(
                            ErrorKind::BadResponse,
                            format!("read {} of {total} records", all.len()),
                        ));
                    }
                    return Ok(all);
                }
                Some(t) => {
                    if t.len() > MAX_TOKEN {
                        return Err(ReadError::new(
                            ErrorKind::BadResponse,
                            "the page token is too long",
                        ));
                    }
                    if !used.insert(t.clone()) {
                        return Err(ReadError::new(
                            ErrorKind::BadResponse,
                            "the provider named the same page twice, so its pages would never end",
                        ));
                    }
                    token = Some(t);
                }
            }
        }
    }

    /// Sends one request, and again after a passing failure.
    async fn with_retries<T, F>(
        &self,
        r: &mut ScopeResult,
        mut send: impl FnMut() -> F,
    ) -> Result<T, ReadError>
    where
        F: Future<Output = Result<T, ReadError>>,
    {
        let mut tries = 0;
        loop {
            self.deadline.check()?;
            let res = {
                let _permit = self
                    .slot
                    .permits
                    .acquire()
                    .await
                    .expect("the semaphore is never closed");
                self.deadline.check()?;
                r.requests += 1;
                self.slot.requests.fetch_add(1, Ordering::Relaxed);
                tokio::time::timeout(self.cfg.request_timeout(), send())
                    .await
                    .unwrap_or_else(|_| {
                        Err(ReadError::new(
                            ErrorKind::Timeout,
                            format!("no answer within {} s", self.cfg.request_timeout_secs),
                        ))
                    })
            };
            // An answer that arrives after a sleep is as old as the sleep.
            self.deadline.check()?;
            match res {
                Err(e) if e.transient() && tries < self.cfg.max_retries => {
                    tries += 1;
                    r.retries += 1;
                    let backoff = Duration::from_millis(500 << tries.min(4));
                    tokio::time::sleep(e.retry_after.unwrap_or(backoff).min(MAX_BACKOFF)).await;
                }
                other => return other,
            }
        }
    }
}
