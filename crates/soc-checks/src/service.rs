//! The checks service: starts and cancels runs, keeps their results and
//! answers what is known. Only [`Checks::start`] and [`Checks::test`] reach
//! a provider; everything else, startup included, reads local state.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use crate::config::{ChecksConfig, ConnectorKind};
use crate::connector::{Connector, ErrorKind, ReadError};
use crate::fixture::Fixture;
use crate::model::*;
use crate::reader::{CONCURRENT_REQUESTS, Deadline, Reader, Slot};
use crate::run::*;
use crate::store::{Asset, SnapshotRef, State, Store};

/// Says what time it is; tests bring their own.
pub type Clock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// The most scopes one run may read.
pub const MAX_RUN_SCOPES: usize = 100;

#[derive(Debug, thiserror::Error)]
pub enum ChecksError {
    #[error("{0}")]
    Invalid(String),
    #[error("no such {0}")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("saving the checks' state: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, ChecksError>;

/// A connector as shown to people. No secret names or addresses.
#[derive(Debug, Clone, Serialize)]
pub struct ConnectorView {
    pub id: String,
    pub kind: &'static str,
    pub enabled: bool,
    pub synthetic: bool,
    pub scopes: Vec<ScopeInfo>,
    /// Requests sent since the server started, runs and tests together.
    pub requests_since_start: u64,
}

/// The result of a connection test.
#[derive(Debug, Clone, Serialize)]
pub struct TestOutcome {
    pub connector: String,
    pub scope: String,
    pub ok: bool,
    pub requests: u32,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ReadError>,
}

struct Active {
    cancel: CancellationToken,
    scopes: BTreeSet<String>,
}

type OnFinished = Arc<dyn Fn(&Run) + Send + Sync>;

struct Inner {
    cfg: ChecksConfig,
    kinds: BTreeMap<String, &'static str>,
    slots: BTreeMap<String, Slot>,
    /// Every configured scope, by id.
    scopes: BTreeMap<String, ScopeInfo>,
    store: Store,
    active: Mutex<HashMap<String, Active>>,
    clock: Clock,
    on_finished: Option<OnFinished>,
}

#[derive(Clone)]
pub struct Checks {
    inner: Arc<Inner>,
}

/// Builds the connectors named in the config.
pub fn build_connectors(cfg: &ChecksConfig) -> Vec<(String, &'static str, Arc<dyn Connector>)> {
    cfg.connectors
        .iter()
        .map(|c| {
            let conn: Arc<dyn Connector> = match c.kind.clone() {
                ConnectorKind::FixtureCloud {
                    provider,
                    account,
                    location,
                    file,
                } => Arc::new(Fixture::cloud(&c.id, provider, &account, &location, file)),
                ConnectorKind::FixtureHids {
                    group,
                    covers,
                    file,
                } => Arc::new(Fixture::hids(&c.id, &group, covers, file)),
            };
            (c.id.clone(), c.kind.name(), conn)
        })
        .collect()
}

pub struct Builder {
    cfg: ChecksConfig,
    connectors: Vec<(String, &'static str, Arc<dyn Connector>)>,
    store: Store,
    clock: Clock,
    on_finished: Option<OnFinished>,
}

impl Builder {
    pub fn new(cfg: ChecksConfig, store: Store) -> Self {
        Self {
            connectors: build_connectors(&cfg),
            cfg,
            store,
            clock: Arc::new(Utc::now),
            on_finished: None,
        }
    }

    /// Opens the state under `<data_dir>/checks`.
    pub fn open(cfg: ChecksConfig, data_dir: &Path) -> std::io::Result<Self> {
        let store = Store::open(&data_dir.join("checks"))?;
        Ok(Self::new(cfg, store))
    }

    /// For add-ons and tests that bring their own connectors.
    pub fn connector(mut self, id: &str, kind: &'static str, c: Arc<dyn Connector>) -> Self {
        self.connectors.push((id.into(), kind, c));
        self
    }

    pub fn clock(mut self, c: Clock) -> Self {
        self.clock = c;
        self
    }

    /// Called once with each run that ended (for the audit log).
    pub fn on_finished(mut self, f: impl Fn(&Run) + Send + Sync + 'static) -> Self {
        self.on_finished = Some(Arc::new(f));
        self
    }

    /// Checks the setup and finishes what an earlier stop left, from local
    /// state only.
    pub fn build(self) -> Result<Checks> {
        self.cfg.check().map_err(ChecksError::Invalid)?;
        let mut scopes = BTreeMap::new();
        let mut slots = BTreeMap::new();
        let mut kinds = BTreeMap::new();
        for (id, kind, c) in self.connectors {
            for s in c.scopes() {
                if let Some(other) = scopes.insert(s.id.clone(), s) {
                    return Err(ChecksError::Invalid(format!(
                        "scope {} is served by two connectors ({} and {id}); read it with one",
                        other.id, other.connector
                    )));
                }
            }
            kinds.insert(id.clone(), kind);
            slots.insert(id, Slot::new(c));
        }
        let checks = Checks {
            inner: Arc::new(Inner {
                cfg: self.cfg,
                kinds,
                slots,
                scopes,
                store: self.store,
                active: Mutex::default(),
                clock: self.clock,
                on_finished: self.on_finished,
            }),
        };
        checks.recover()?;
        Ok(checks)
    }
}

impl Checks {
    fn now(&self) -> DateTime<Utc> {
        (self.inner.clock)()
    }

    pub fn config(&self) -> &ChecksConfig {
        &self.inner.cfg
    }

    /// Marks runs a stop interrupted. They are not resumed: an operator
    /// starts a new one.
    fn recover(&self) -> Result<()> {
        let now = self.now();
        if self.inner.store.read(|s| s.runs.iter().any(|r| r.active())) {
            let ended = self.inner.store.update(|s| {
                let mut ended = Vec::new();
                for r in s.runs.iter_mut().filter(|r| r.active()) {
                    end_early(
                        r,
                        RunStatus::Failed,
                        ReadError::new(
                            ErrorKind::Interrupted,
                            "the server stopped during this run; nothing of it was kept",
                        ),
                        now,
                    );
                    ended.push(r.clone());
                }
                ended
            })?;
            for r in &ended {
                self.finished(r);
            }
        }
        Ok(())
    }

    fn finished(&self, r: &Run) {
        tracing::info!(
            run = %r.id, status = ?r.status,
            requests = r.scopes.iter().map(|s| s.requests).sum::<u32>(),
            "check run ended"
        );
        if let Some(f) = &self.inner.on_finished {
            f(r);
        }
    }

    pub fn connectors(&self) -> Vec<ConnectorView> {
        let disabled = self.inner.store.read(|s| s.disabled.clone());
        self.inner
            .slots
            .iter()
            .map(|(id, slot)| {
                let scopes = slot.connector.scopes();
                ConnectorView {
                    id: id.clone(),
                    kind: self.inner.kinds[id],
                    enabled: !disabled.contains(id),
                    synthetic: scopes.iter().any(|s| s.synthetic),
                    scopes,
                    requests_since_start: slot.requests.load(Ordering::Relaxed),
                }
            })
            .collect()
    }

    /// Switches a connector on or off for later runs.
    pub fn set_enabled(&self, id: &str, enabled: bool) -> Result<ConnectorView> {
        if !self.inner.slots.contains_key(id) {
            return Err(ChecksError::NotFound(format!("connector {id}")));
        }
        self.inner.store.update(|s| {
            if enabled {
                s.disabled.remove(id);
            } else {
                s.disabled.insert(id.to_string());
            }
        })?;
        Ok(self
            .connectors()
            .into_iter()
            .find(|c| c.id == id)
            .expect("checked above"))
    }

    /// One bounded read of one scope (the connector's first unless named).
    /// Its records are dropped: no snapshot, no findings.
    pub async fn test(&self, id: &str, scope: Option<&str>) -> Result<TestOutcome> {
        let slot = self
            .inner
            .slots
            .get(id)
            .ok_or_else(|| ChecksError::NotFound(format!("connector {id}")))?;
        let scopes = slot.connector.scopes();
        let scope = match scope {
            Some(want) => scopes.iter().find(|s| s.id == want),
            None => scopes.first(),
        }
        .ok_or_else(|| ChecksError::NotFound(format!("scope in connector {id}")))?;
        let began = std::time::Instant::now();
        let res = {
            let _permit = slot
                .permits
                .acquire()
                .await
                .expect("the semaphore is never closed");
            slot.requests.fetch_add(1, Ordering::Relaxed);
            tokio::time::timeout(self.inner.cfg.request_timeout(), slot.connector.test(scope))
                .await
                .unwrap_or_else(|_| {
                    Err(ReadError::new(
                        ErrorKind::Timeout,
                        format!("no answer within {} s", self.inner.cfg.request_timeout_secs),
                    ))
                })
        };
        Ok(TestOutcome {
            connector: id.to_string(),
            scope: scope.id.clone(),
            ok: res.is_ok(),
            requests: 1,
            elapsed_ms: began.elapsed().as_millis() as u64,
            error: res.err(),
        })
    }

    /// The scopes a run may read, in the order asked for.
    fn select(&self, ids: &[String]) -> Result<Vec<ScopeInfo>> {
        if ids.is_empty() {
            return Err(ChecksError::Invalid("select at least one scope".into()));
        }
        if ids.len() > MAX_RUN_SCOPES {
            return Err(ChecksError::Invalid(format!(
                "at most {MAX_RUN_SCOPES} scopes in one run"
            )));
        }
        let disabled = self.inner.store.read(|s| s.disabled.clone());
        let mut out: Vec<ScopeInfo> = Vec::new();
        for id in ids {
            if out.iter().any(|s| &s.id == id) {
                continue;
            }
            let s = self
                .inner
                .scopes
                .get(id)
                .ok_or_else(|| ChecksError::NotFound(format!("scope {id}")))?;
            if disabled.contains(&s.connector) {
                return Err(ChecksError::Conflict(format!(
                    "connector {} is switched off",
                    s.connector
                )));
            }
            out.push(s.clone());
        }
        if out.iter().any(|s| s.synthetic != out[0].synthetic) {
            return Err(ChecksError::Invalid(
                "fixture data and real inventories cannot be read in one run".into(),
            ));
        }
        Ok(out)
    }

    /// What a run over `scopes` would read. Contacts nothing.
    pub fn preview(&self, scopes: &[String]) -> Result<Preview> {
        let scopes = self.select(scopes)?;
        let cfg = &self.inner.cfg;
        let tries = 1 + cfg.max_retries as usize;
        let per_scope = (cfg.max_pages + 1) * tries;
        Ok(Preview {
            budget: Budget {
                max_requests_per_scope: per_scope,
                max_requests: per_scope * scopes.len(),
                concurrent_requests_per_connector: CONCURRENT_REQUESTS,
                request_timeout_secs: cfg.request_timeout_secs,
                run_timeout_secs: cfg.run_timeout_secs,
                max_records_per_scope: cfg.max_records,
            },
            checks: Vec::new(),
            notes: Vec::new(),
            scopes,
        })
    }

    /// Starts a run and returns at once; the reading goes on in the
    /// background. Refused while another run reads one of the scopes.
    pub fn start(&self, scopes: &[String], operator: &str) -> Result<Run> {
        let scopes = self.select(scopes)?;
        let ids: BTreeSet<String> = scopes.iter().map(|s| s.id.clone()).collect();
        let cancel = CancellationToken::new();
        let run = Run {
            id: uuid::Uuid::now_v7().to_string(),
            operator: operator.to_string(),
            status: RunStatus::Running,
            started_at: self.now(),
            finished_at: None,
            checks: Vec::new(),
            scopes: scopes
                .iter()
                .map(|s| ScopeResult {
                    scope: s.id.clone(),
                    connector: s.connector.clone(),
                    status: ScopeStatus::Running,
                    observed_at: None,
                    requests: 0,
                    retries: 0,
                    pages: 0,
                    records: 0,
                    elapsed_ms: 0,
                    error: None,
                })
                .collect(),
            synthetic: scopes[0].synthetic,
            error: None,
        };
        {
            // Held while the run is saved, so two requests cannot both
            // find the scope free.
            let mut active = self.inner.active.lock().expect("active runs lock");
            if let Some((other, a)) = active.iter().find(|(_, a)| !a.scopes.is_disjoint(&ids)) {
                return Err(ChecksError::Conflict(format!(
                    "run {other} is reading {}; wait for it or cancel it",
                    a.scopes
                        .intersection(&ids)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                )));
            }
            self.inner.store.update(|s| s.runs.push(run.clone()))?;
            active.insert(
                run.id.clone(),
                Active {
                    cancel: cancel.clone(),
                    scopes: ids,
                },
            );
        }
        let me = self.clone();
        let (id, started) = (run.id.clone(), run.started_at);
        tokio::spawn(async move {
            let task = {
                let (me, id) = (me.clone(), id.clone());
                tokio::spawn(async move { me.execute(&id, started, scopes, cancel).await })
            };
            let ended = match task.await {
                Ok(Ok(run)) => Ok(run),
                Ok(Err(e)) => Err(e.to_string()),
                Err(e) => Err(format!("the run's task stopped: {e}")),
            };
            let ended = ended.or_else(|e| {
                tracing::error!(run = %id, error = %e, "check run failed");
                me.end(
                    &id,
                    RunStatus::Failed,
                    ReadError::new(
                        ErrorKind::Internal,
                        "the result could not be saved; the server log says why",
                    ),
                )
            });
            // Only now may another run read these scopes.
            me.inner
                .active
                .lock()
                .expect("active runs lock")
                .remove(&id);
            if let Ok(run) = ended {
                me.finished(&run);
            }
        });
        Ok(run)
    }

    async fn execute(
        &self,
        id: &str,
        started: DateTime<Utc>,
        scopes: Vec<ScopeInfo>,
        cancel: CancellationToken,
    ) -> Result<Run> {
        let deadline = Deadline::new(self.inner.clock.clone(), self.inner.cfg.run_timeout());
        let reads = scopes.iter().map(|scope| {
            let reader = Reader {
                slot: &self.inner.slots[&scope.connector],
                scope,
                cfg: &self.inner.cfg,
                deadline: deadline.clone(),
                cancel: cancel.clone(),
            };
            async move { reader.read().await }
        });
        let read = futures::future::join_all(reads).await;
        let (me, id) = (self.clone(), id.to_string());
        tokio::task::spawn_blocking(move || me.publish(&id, started, scopes, read, &cancel))
            .await
            .map_err(|e| ChecksError::Io(std::io::Error::other(e)))?
    }

    /// Keeps the complete scopes of a run and what follows from them, in
    /// one save.
    fn publish(
        &self,
        id: &str,
        started: DateTime<Utc>,
        scopes: Vec<ScopeInfo>,
        read: Vec<(ScopeResult, Option<Records>)>,
        cancel: &CancellationToken,
    ) -> Result<Run> {
        let (results, records): (Vec<_>, Vec<_>) = read.into_iter().unzip();
        if cancel.is_cancelled() {
            return Ok(self.inner.store.update(|s| {
                let r = run_mut(s, id);
                r.scopes = results;
                end_early(
                    r,
                    RunStatus::Canceled,
                    crate::reader::canceled(),
                    self.now(),
                );
                r.clone()
            })?);
        }
        let snapshots: Vec<Snapshot> = scopes
            .iter()
            .zip(&results)
            .zip(records)
            .filter_map(|((scope, r), records)| {
                Some(Snapshot {
                    schema: SNAPSHOT_SCHEMA,
                    connector: scope.connector.clone(),
                    scope: scope.id.clone(),
                    run_id: id.to_string(),
                    observed_at: r.observed_at.unwrap_or(started),
                    complete: true,
                    synthetic: scope.synthetic,
                    records: records?,
                })
            })
            .collect();
        for s in &snapshots {
            self.inner.store.write_snapshot(s)?;
        }
        let now = self.now();
        let run = self.inner.store.update(|s| {
            for snap in &snapshots {
                publish_snapshot(s, snap, self.inner.cfg.keep_snapshots);
            }
            let r = run_mut(s, id);
            let complete = results
                .iter()
                .filter(|r| r.status == ScopeStatus::Complete)
                .count();
            r.status = if complete == results.len() {
                RunStatus::Complete
            } else if complete > 0 {
                RunStatus::Partial
            } else {
                RunStatus::Failed
            };
            r.scopes = results;
            r.finished_at = Some(now);
            let run = r.clone();
            let excess = s.runs.len().saturating_sub(self.inner.cfg.keep_runs);
            let mut dropped = 0;
            s.runs.retain(|r| {
                let drop = dropped < excess && !r.active() && r.id != run.id;
                dropped += usize::from(drop);
                !drop
            });
            run
        })?;
        self.inner.store.remove_leftovers();
        Ok(run)
    }

    fn end(&self, id: &str, status: RunStatus, why: ReadError) -> Result<Run> {
        let now = self.now();
        Ok(self.inner.store.update(|s| {
            let r = run_mut(s, id);
            end_early(r, status, why, now);
            r.clone()
        })?)
    }

    /// Asks a run to stop. It ends as canceled, keeps nothing it read and
    /// changes no finding.
    pub fn cancel(&self, id: &str) -> Result<()> {
        let active = self.inner.active.lock().expect("active runs lock");
        match active.get(id) {
            Some(a) => {
                a.cancel.cancel();
                Ok(())
            }
            None if self.run(id).is_ok() => {
                Err(ChecksError::Conflict(format!("run {id} has ended")))
            }
            None => Err(ChecksError::NotFound(format!("run {id}"))),
        }
    }

    pub fn run(&self, id: &str) -> Result<Run> {
        self.inner
            .store
            .read(|s| s.runs.iter().find(|r| r.id == id).cloned())
            .ok_or_else(|| ChecksError::NotFound(format!("run {id}")))
    }

    /// Newest first.
    pub fn runs(&self, limit: usize) -> Vec<Run> {
        self.inner
            .store
            .read(|s| s.runs.iter().rev().take(limit).cloned().collect())
    }

    pub fn assets(&self) -> Vec<Asset> {
        self.inner
            .store
            .read(|s| s.assets.values().cloned().collect())
    }
}

fn run_mut<'a>(s: &'a mut State, id: &str) -> &'a mut Run {
    s.runs
        .iter_mut()
        .rfind(|r| r.id == id)
        .expect("a run is saved before it is executed and not dropped while active")
}

fn end_early(r: &mut Run, status: RunStatus, why: ReadError, now: DateTime<Utc>) {
    r.status = status;
    r.finished_at = Some(now);
    for s in r
        .scopes
        .iter_mut()
        .filter(|s| s.status == ScopeStatus::Running)
    {
        s.status = ScopeStatus::Incomplete;
        s.error = Some(why.clone());
    }
    r.error = Some(why);
}

/// Makes a complete snapshot the current one of its scope.
fn publish_snapshot(s: &mut State, snap: &Snapshot, keep: usize) {
    let refs = s.snapshots.entry(snap.scope.clone()).or_default();
    refs.push(SnapshotRef {
        run_id: snap.run_id.clone(),
        observed_at: snap.observed_at,
        records: snap.records.len(),
        synthetic: snap.synthetic,
    });
    let excess = refs.len().saturating_sub(keep);
    refs.drain(..excess);
    let Records::Instances(instances) = &snap.records else {
        return;
    };
    let seen: BTreeSet<String> = instances.iter().map(|i| i.asset_id()).collect();
    for a in s.assets.values_mut() {
        if a.scope == snap.scope && !seen.contains(&a.id) && a.present {
            a.present = false;
            a.missing_since = Some(snap.observed_at);
        }
    }
    for i in instances {
        let id = i.asset_id();
        let a = s.assets.entry(id.clone()).or_insert_with(|| Asset {
            id,
            scope: snap.scope.clone(),
            instance: i.clone(),
            first_seen: snap.observed_at,
            last_seen: snap.observed_at,
            last_run: snap.run_id.clone(),
            present: true,
            missing_since: None,
            synthetic: snap.synthetic,
        });
        a.instance = i.clone();
        a.last_seen = snap.observed_at;
        a.last_run = snap.run_id.clone();
        a.present = true;
        a.missing_since = None;
    }
}
