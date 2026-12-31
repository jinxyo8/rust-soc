//! The checks service: starts and cancels runs, keeps their results and
//! answers what is known. Only [`Checks::start`] and [`Checks::test`] reach
//! a provider; everything else, startup included, reads local state.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::Serialize;
use soc_mcp::Servers;
use soc_secrets::{EnvSecrets, Secrets};
use tokio_util::sync::CancellationToken;

use crate::aws::Aws;
use crate::compare::{self, Report};
use crate::config::{ChecksConfig, ConnectorConfig, ConnectorKind};
use crate::connector::{Connector, CredentialField, ErrorKind, Given, Passed, ReadError, Stage};
use crate::evaluate::{AgentRef, RunData, evaluate, settings};
use crate::file::{self, FileCheck, Mode, Refused};
use crate::finding::*;
use crate::fixture::Fixture;
use crate::gcp::Gcp;
use crate::hids::HidsMcp;
use crate::matching::{By, Confirmation, Ended, EndedWhy};
use crate::model::*;
use crate::overview::{self, Overview, ScopeState};
use crate::reader::{CONCURRENT_REQUESTS, Deadline, Reader, Slot};
use crate::report;
use crate::run::*;
use crate::store::{Asset, Attempt, Decision, SnapshotRef, State, Store, mode_in};

type Modes = BTreeMap<CheckId, Mode>;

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
    /// What it takes for one run in place of the stored credentials.
    pub credential_fields: &'static [CredentialField],
    /// The credentials it uses otherwise are stored; not that they work.
    pub has_credentials: bool,
}

/// The result of a connection test.
#[derive(Debug, Clone, Serialize)]
pub struct TestOutcome {
    pub connector: String,
    pub scope: String,
    pub ok: bool,
    pub requests: u32,
    pub elapsed_ms: u64,
    /// How far it got; empty for a connector without stages.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub stages: Vec<StageOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ReadError>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct StageOutcome {
    pub stage: Stage,
    pub state: StageState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StageState {
    Ok,
    Failed,
    /// The test ended before it.
    NotTested,
}

/// The alert that stands for one occurrence of a finding.
#[derive(Debug, Clone, Serialize)]
pub struct CheckAlert {
    pub id: String,
    pub finding: Finding,
    /// The asset's name, for people. None for a scope.
    pub name: Option<String>,
}

/// A case an alert is in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CaseRef {
    pub id: String,
    pub closed: bool,
}

/// The server's alert queue and cases. All of it is local.
pub trait Workflow: Send + Sync {
    /// Puts the alert in the queue, once: an alert already there stays as
    /// it is.
    fn raise(&self, a: &CheckAlert) -> std::io::Result<()>;
    fn case_of(&self, alert_id: &str) -> Option<CaseRef>;
    /// Adds the alert to case `join`, or opens a case for it.
    fn open_case(
        &self,
        a: &CheckAlert,
        join: Option<&str>,
        by: &str,
    ) -> std::result::Result<String, String>;
    /// Proposes the playbooks that name the alert's check, each once for an
    /// alert. They wait for an analyst; nothing runs from here.
    fn offer(&self, _: &CheckAlert) -> std::io::Result<()> {
        Ok(())
    }
}

/// A check as shown to people.
#[derive(Debug, Clone, Serialize)]
pub struct CheckView {
    pub id: CheckId,
    pub version: u32,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    /// `built-in`, or where its file is from.
    pub origin: String,
    pub mode: Mode,
    /// The setting of `[checks]` it waits for; it does not run without.
    pub waits_for: Option<&'static str>,
    /// Open findings.
    pub open: usize,
}

struct Active {
    cancel: CancellationToken,
    scopes: BTreeSet<String>,
}

type OnFinished = Arc<dyn Fn(&Run) + Send + Sync>;
type ListedOwner = Arc<dyn Fn(&Instance) -> Option<String> + Send + Sync>;

struct Inner {
    cfg: ChecksConfig,
    kinds: BTreeMap<String, &'static str>,
    slots: BTreeMap<String, Slot>,
    /// Every configured scope, by id.
    scopes: BTreeMap<String, ScopeInfo>,
    /// Checks from files, and the files that could not be used.
    files: Vec<FileCheck>,
    refused: Vec<Refused>,
    owner: ListedOwner,
    store: Store,
    active: Mutex<HashMap<String, Active>>,
    clock: Clock,
    on_finished: Option<OnFinished>,
    workflow: Option<Arc<dyn Workflow>>,
    /// Held while a run writes its snapshots and names them.
    publishing: Mutex<()>,
    /// Held while alerts are written and cases opened, so two requests do
    /// not open two cases for one finding.
    filing: Mutex<()>,
}

#[derive(Clone)]
pub struct Checks {
    inner: Arc<Inner>,
}

type Named = (String, &'static str, Arc<dyn Connector>);

/// Builds the connectors named in the config. Contacts nobody.
fn build_connectors(
    cfg: &ChecksConfig,
    secrets: &Arc<dyn Secrets>,
    mcp: &Servers,
) -> std::result::Result<Vec<Named>, String> {
    let build = |c: &ConnectorConfig| -> std::result::Result<Arc<dyn Connector>, String> {
        Ok(match c.kind.clone() {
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
            ConnectorKind::AwsEc2(a) => Arc::new(Aws::new(&c.id, a, secrets.clone())?),
            ConnectorKind::GcpCompute(g) => Arc::new(Gcp::new(&c.id, g, secrets.clone())?),
            ConnectorKind::HidsMcp(h) => {
                let server = mcp
                    .get(&h.server)
                    .ok_or_else(|| format!("no [[mcp.servers]] entry is named {}", h.server))?;
                Arc::new(HidsMcp::new(&c.id, *h, server)?)
            }
        })
    };
    cfg.connectors
        .iter()
        .map(|c| {
            let conn = build(c).map_err(|e| format!("connector {:?}: {e}", c.id))?;
            Ok((c.id.clone(), c.kind.name(), conn))
        })
        .collect()
}

pub struct Builder {
    cfg: ChecksConfig,
    connectors: Vec<Named>,
    secrets: Arc<dyn Secrets>,
    mcp: Servers,
    files: Vec<(String, String)>,
    owner: ListedOwner,
    store: Store,
    clock: Clock,
    on_finished: Option<OnFinished>,
    workflow: Option<Arc<dyn Workflow>>,
}

impl Builder {
    pub fn new(cfg: ChecksConfig, store: Store) -> Self {
        Self {
            connectors: Vec::new(),
            secrets: Arc::new(EnvSecrets),
            mcp: Servers::default(),
            cfg,
            files: Vec::new(),
            owner: Arc::new(|_| None),
            store,
            clock: Arc::new(Utc::now),
            on_finished: None,
            workflow: None,
        }
    }

    /// Opens the state under `<data_dir>/checks`.
    pub fn open(cfg: ChecksConfig, data_dir: &Path) -> std::io::Result<Self> {
        let store = Store::open(&data_dir.join("checks"))?;
        Ok(Self::new(cfg, store))
    }

    /// Where the connectors' credentials are; without it, the environment.
    pub fn secrets(mut self, s: Arc<dyn Secrets>) -> Self {
        self.secrets = s;
        self
    }

    /// The `[[mcp.servers]]` that `hids_mcp` connectors name.
    pub fn mcp(mut self, m: Servers) -> Self {
        self.mcp = m;
        self
    }

    /// Checks written as files: (origin, text).
    pub fn files(mut self, f: impl IntoIterator<Item = (String, String)>) -> Self {
        self.files.extend(f);
        self
    }

    /// Who the `assets` list names for an instance.
    pub fn listed_owner(
        mut self,
        f: impl Fn(&Instance) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        self.owner = Arc::new(f);
        self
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

    /// Where findings become alerts and cases.
    pub fn workflow(mut self, w: Arc<dyn Workflow>) -> Self {
        self.workflow = Some(w);
        self
    }

    /// Checks the setup and finishes what an earlier stop left, from local
    /// state only.
    pub fn build(self) -> Result<Checks> {
        self.cfg.check().map_err(ChecksError::Invalid)?;
        let mut connectors =
            build_connectors(&self.cfg, &self.secrets, &self.mcp).map_err(ChecksError::Invalid)?;
        connectors.extend(self.connectors);
        let mut scopes = BTreeMap::new();
        let mut slots = BTreeMap::new();
        let mut kinds = BTreeMap::new();
        for (id, kind, c) in connectors {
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
        let (files, refused) = file::load(self.files, &self.cfg);
        for r in &refused {
            tracing::warn!(file = %r.origin, error = %r.error, "check file not used");
        }
        let checks = Checks {
            inner: Arc::new(Inner {
                cfg: self.cfg,
                kinds,
                slots,
                scopes,
                files,
                refused,
                owner: self.owner,
                store: self.store,
                active: Mutex::default(),
                clock: self.clock,
                on_finished: self.on_finished,
                workflow: self.workflow,
                publishing: Mutex::new(()),
                filing: Mutex::new(()),
            }),
        };
        checks.recover()?;
        checks.close_orphans()?;
        checks.file_alerts();
        Ok(checks)
    }
}

impl Checks {
    /// Every run has ended and filed its alerts.
    #[cfg(test)]
    pub(crate) fn idle(&self) -> bool {
        self.inner.active.lock().unwrap().is_empty()
    }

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
                for r in &ended {
                    note_attempts(s, r);
                }
                ended
            })?;
            for r in &ended {
                self.finished(r);
            }
        }
        Ok(())
    }

    /// Closes open findings that no run will look at again, and says why.
    /// Left open they would count as problems for ever, and nothing showed
    /// them to be fixed. One that is found again reopens.
    fn close_orphans(&self) -> Result<()> {
        let scopes = &self.inner.scopes;
        let why = |modes: &Modes, f: &Finding| {
            if f.state != FindingState::Open {
                return None;
            }
            let needs_agents = match built_in(&f.check) {
                Some(c) => c.needs_agents,
                None if self.running(modes).any(|c| c.def.id == f.check) => false,
                None => return Some(ClosedHow::CheckRemoved),
            };
            let covered = || scopes.values().any(|h| h.covers(&f.scope));
            let looked_at = scopes.contains_key(&f.scope) && (!needs_agents || covered());
            (!looked_at).then_some(ClosedHow::ScopeRemoved)
        };
        let store = &self.inner.store;
        if !store.read(|s| s.findings.values().any(|f| why(&s.modes, f).is_some())) {
            return Ok(());
        }
        let now = self.now();
        Ok(store.update(|s| {
            for f in s.findings.values_mut() {
                if let Some(how) = why(&s.modes, f) {
                    f.close(FindingState::Retired, how, now, None);
                }
            }
        })?)
    }

    /// The checks from files that run: switched on, and with their settings.
    fn running<'a>(&'a self, modes: &'a Modes) -> impl Iterator<Item = &'a FileCheck> {
        self.inner
            .files
            .iter()
            .filter(|c| c.waits_for.is_none() && mode_in(modes, &c.def.id) != Mode::Off)
    }

    pub fn mode(&self, check: &CheckId) -> Mode {
        self.inner.store.read(|s| s.mode(check))
    }

    /// Every check, and the files that could not be used.
    pub fn list(&self) -> (Vec<CheckView>, Vec<Refused>) {
        let i = &self.inner;
        let checks = i.store.read(|s| {
            let mut open: BTreeMap<&CheckId, usize> = BTreeMap::new();
            for f in s
                .findings
                .values()
                .filter(|f| f.state == FindingState::Open)
            {
                *open.entry(&f.check).or_default() += 1;
            }
            let view = |c: &CheckDef, file: Option<&FileCheck>| CheckView {
                id: c.id.clone(),
                version: c.version,
                title: c.title.to_string(),
                description: file.map(|f| f.description.clone()).unwrap_or_default(),
                severity: c.severity,
                origin: file.map_or("built-in".into(), |f| f.origin.clone()),
                mode: s.mode(&c.id),
                waits_for: file.and_then(|f| f.waits_for),
                open: open.get(&c.id).copied().unwrap_or_default(),
            };
            let built_in = BUILT_IN.iter().map(|c| view(c, None));
            built_in
                .chain(i.files.iter().map(|f| view(&f.def, Some(f))))
                .collect()
        });
        (checks, i.refused.clone())
    }

    /// Changes how a check from a file runs. Its open findings get their
    /// alerts when it goes live, and are closed when it is switched off.
    pub fn set_mode(&self, id: &str, mode: Mode) -> Result<CheckView> {
        let known = self.inner.files.iter().find(|c| c.def.id.as_str() == id);
        let Some(c) = known else {
            return Err(match BUILT_IN.iter().any(|c| c.id.as_str() == id) {
                true => ChecksError::Conflict(format!("{id} is built in and always live")),
                false => ChecksError::NotFound(format!("check {id}")),
            });
        };
        let id = &c.def.id;
        let now = self.now();
        self.inner.store.update(|s| {
            s.modes.insert(id.clone(), mode);
            for f in s.findings.values_mut() {
                if &f.check != id || f.state != FindingState::Open {
                    continue;
                }
                match mode {
                    // One that has its alert keeps it: filing again adds none.
                    Mode::Live => {
                        s.pending_alerts.insert(f.id.clone());
                    }
                    Mode::Test => {
                        s.pending_alerts.remove(&f.id);
                    }
                    Mode::Off => {
                        s.pending_alerts.remove(&f.id);
                        f.close(FindingState::Retired, ClosedHow::CheckOff, now, None);
                    }
                }
            }
        })?;
        self.file_alerts();
        let (all, _) = self.list();
        Ok(all.into_iter().find(|v| &v.id == id).expect("known above"))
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
                    credential_fields: slot.connector.credential_fields(),
                    has_credentials: slot.connector.has_credentials(),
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
        let began = tokio::time::Instant::now();
        let passed = Passed::default();
        let res = {
            let _permit = slot
                .permits
                .acquire()
                .await
                .expect("the semaphore is never closed");
            slot.requests.fetch_add(1, Ordering::Relaxed);
            let test = slot.connector.test(scope, &passed);
            tokio::time::timeout(self.inner.cfg.request_timeout(), test)
                .await
                .unwrap_or_else(|_| {
                    let mut e = ReadError::new(
                        ErrorKind::Timeout,
                        format!("no answer within {} s", self.inner.cfg.request_timeout_secs),
                    );
                    let at = slot.connector.stages().get(passed.count());
                    e.cause = at.map(|s| s.timed_out());
                    Err(e)
                })
        };
        let stages = slot.connector.stages().iter().enumerate();
        let stages = stages.map(|(n, stage)| StageOutcome {
            stage: *stage,
            state: match n.cmp(&passed.count()) {
                _ if res.is_ok() => StageState::Ok,
                std::cmp::Ordering::Less => StageState::Ok,
                std::cmp::Ordering::Equal => StageState::Failed,
                std::cmp::Ordering::Greater => StageState::NotTested,
            },
        });
        Ok(TestOutcome {
            connector: id.to_string(),
            scope: scope.id.clone(),
            ok: res.is_ok(),
            requests: 1,
            elapsed_ms: began.elapsed().as_millis() as u64,
            stages: stages.collect(),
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
            checks: self.checks_for(&scopes),
            notes: self.notes(&scopes),
            scopes,
        })
    }

    /// The checks a run over `scopes` evaluates.
    fn checks_for(&self, scopes: &[ScopeInfo]) -> Vec<CheckRef> {
        let clouds: Vec<&ScopeInfo> = scopes
            .iter()
            .filter(|s| s.kind == ScopeKind::Cloud)
            .collect();
        let agents = clouds
            .iter()
            .any(|c| scopes.iter().any(|h| h.covers(&c.id)));
        let modes = self.inner.store.read(|s| s.modes.clone());
        BUILT_IN
            .iter()
            .copied()
            .chain(self.running(&modes).map(|c| &c.def))
            .filter(|c| !clouds.is_empty() && (agents || !c.needs_agents))
            .map(|c| CheckRef {
                id: c.id.clone(),
                version: c.version,
            })
            .collect()
    }

    /// What reading only `scopes` leaves open.
    fn notes(&self, scopes: &[ScopeInfo]) -> Vec<Note> {
        let picked = |id: &str| scopes.iter().any(|s| s.id == id);
        let mut out = Vec::new();
        let mut note = |code, scope: &str, text: String| {
            out.push(Note {
                code,
                scope: scope.into(),
                text,
            })
        };
        for c in scopes.iter().filter(|s| s.kind == ScopeKind::Cloud) {
            let covering: Vec<&ScopeInfo> = self
                .inner
                .scopes
                .values()
                .filter(|h| h.covers(&c.id))
                .collect();
            if covering.is_empty() {
                note(
                    "no_hids",
                    &c.id,
                    "No agent inventory is declared to cover it, so agents are not checked.".into(),
                );
            } else if !covering.iter().any(|h| picked(&h.id)) {
                note(
                    "hids_not_selected",
                    &c.id,
                    "No agent inventory that covers it is selected, so agents are not checked."
                        .into(),
                );
            } else {
                for h in covering.iter().filter(|h| !picked(&h.id)) {
                    note(
                        "hids_partly_selected",
                        &c.id,
                        format!(
                            "{} also covers it and is not selected, so agent checks end as unknown.",
                            h.id
                        ),
                    );
                }
            }
            if !self.inner.store.read(|s| s.baselines.contains_key(&c.id)) {
                note(
                    "baseline",
                    &c.id,
                    "This is its first complete reading: it becomes the baseline for changes, \
                     and reports none."
                        .into(),
                );
            }
        }
        for h in scopes.iter().filter(|s| s.kind == ScopeKind::Hids) {
            if !scopes.iter().any(|c| h.covers(&c.id)) {
                note(
                    "nothing_to_compare",
                    &h.id,
                    "No cloud scope it covers is selected, so its agents are compared with nothing."
                        .into(),
                );
            }
        }
        out
    }

    /// Starts a run and returns at once; the reading goes on in the
    /// background. Refused while another run reads one of the scopes.
    pub fn start(&self, scopes: &[String], operator: &str) -> Result<Run> {
        self.start_with(scopes, operator, &BTreeMap::new())
    }

    /// The same, with credentials for this run by connector. They live in
    /// memory only and are dropped once everything is read.
    pub fn start_with(
        &self,
        scopes: &[String],
        operator: &str,
        given: &BTreeMap<String, Given>,
    ) -> Result<Run> {
        let scopes = self.select(scopes)?;
        let mut own = BTreeMap::new();
        for (id, g) in given {
            if !scopes.iter().any(|s| &s.connector == id) {
                return Err(ChecksError::Invalid(
                    "credentials were given for a connector that this run does not read".into(),
                ));
            }
            let c = self.inner.slots[id].connector.with_credentials(g);
            let c = c.map_err(|e| ChecksError::Invalid(format!("connector {id}: {e}")))?;
            own.insert(id.clone(), c);
        }
        let ids: BTreeSet<String> = scopes.iter().map(|s| s.id.clone()).collect();
        let cancel = CancellationToken::new();
        let run = Run {
            id: uuid::Uuid::now_v7().to_string(),
            operator: operator.to_string(),
            status: RunStatus::Running,
            started_at: self.now(),
            finished_at: None,
            checks: self.checks_for(&scopes),
            outcomes: Vec::new(),
            changes: Default::default(),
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
            credentials_for: own.keys().cloned().collect(),
            synthetic: scopes[0].synthetic,
            report: None,
            error: None,
        };
        {
            // Held while the run is saved, so two requests cannot both
            // find the scope free.
            let mut active = self.inner.active.lock().expect("active runs lock");
            // A run whose result is saved may still be filing its alerts:
            // it reads nothing more.
            let reading = |id: &String| self.run(id).is_ok_and(|r| r.active());
            if let Some((other, a)) = active
                .iter()
                .find(|(id, a)| !a.scopes.is_disjoint(&ids) && reading(id))
            {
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
                tokio::spawn(async move { me.execute(&id, started, scopes, own, cancel).await })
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
        own: BTreeMap<String, Arc<dyn Connector>>,
        cancel: CancellationToken,
    ) -> Result<Run> {
        let deadline = Deadline::new(self.inner.clock.clone(), self.inner.cfg.run_timeout());
        let kept_tags = self.inner.cfg.kept_tags();
        let reads = scopes.iter().map(|scope| {
            let slot = &self.inner.slots[&scope.connector];
            let reader = Reader {
                slot,
                connector: &**own.get(&scope.connector).unwrap_or(&slot.connector),
                scope,
                cfg: &self.inner.cfg,
                deadline: deadline.clone(),
                cancel: cancel.clone(),
                kept_tags: &kept_tags,
            };
            async move { reader.read().await }
        });
        let read = futures::future::join_all(reads).await;
        drop(own);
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
        // One run at a time from here: the clean-up at the end removes every
        // file the state does not name, and another run's are not named yet.
        let publishing = self.inner.publishing.lock().expect("publishing lock");
        for s in &snapshots {
            self.inner.store.write_snapshot(s)?;
        }
        let now = self.now();
        let selected: BTreeSet<String> = scopes.iter().map(|s| s.id.clone()).collect();
        let complete: BTreeMap<String, Snapshot> = snapshots
            .into_iter()
            .map(|s| (s.scope.clone(), s))
            .collect();
        let expired = self.expired(now);
        let run = self.inner.store.update(|s| {
            for snap in complete.values() {
                publish_snapshot(s, snap, self.inner.cfg.keep_snapshots);
            }
            let modes = s.modes.clone();
            let (outcomes, changes) = evaluate(
                s,
                &RunData {
                    run_id: id,
                    now,
                    cfg: &self.inner.cfg,
                    scopes: &self.inner.scopes,
                    selected: &selected,
                    complete: &complete,
                    files: self.running(&modes).collect(),
                    owner: &*self.inner.owner,
                },
            );
            prune(s, &expired, now - self.inner.cfg.keep_resolved());
            let r = run_mut(s, id);
            r.outcomes = outcomes;
            r.changes = changes;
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
            let mut run = r.clone();
            note_attempts(s, &run);
            let html = report::render(&report::Source {
                state: s,
                run: &run,
                scopes: &self.inner.scopes,
                cfg: &self.inner.cfg,
                owner: &*self.inner.owner,
            });
            // The result matters more than its report.
            run.report = (self.inner.store.write_report(id, &html)).unwrap_or_else(|e| {
                tracing::error!(run = id, error = %e, "writing the run's report");
                None
            });
            run_mut(s, id).report = run.report.clone();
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
        drop(publishing);
        self.file_alerts();
        Ok(run)
    }

    /// Closed findings past their time that no case refers to.
    fn expired(&self, now: DateTime<Utc>) -> Vec<String> {
        let before = now - self.inner.cfg.keep_resolved();
        let old: Vec<(String, Vec<String>)> = self.inner.store.read(|s| {
            s.findings
                .values()
                .filter(|f| f.state != FindingState::Open && f.updated_at < before)
                .map(|f| {
                    let alerts = f.occurrences.iter().map(|o| o.alert_id.clone());
                    (f.id.clone(), alerts.collect())
                })
                .collect()
        });
        old.into_iter()
            .filter(|(_, alerts)| {
                let w = self.inner.workflow.as_ref();
                !alerts
                    .iter()
                    .any(|a| w.is_some_and(|w| w.case_of(a).is_some()))
            })
            .map(|(id, _)| id)
            .collect()
    }

    fn check_alert(&self, finding: &str) -> Option<CheckAlert> {
        self.inner.store.read(|s| {
            let f = s.findings.get(finding)?;
            Some(CheckAlert {
                id: f.current().alert_id.clone(),
                name: f
                    .asset_id
                    .as_ref()
                    .and_then(|id| s.assets.get(id)?.instance.name.clone()),
                finding: f.clone(),
            })
        })
    }

    /// Writes the alerts that findings still wait for, and offers each to the
    /// playbooks. What cannot be written now is tried again after the next
    /// run and at the next start.
    fn file_alerts(&self) {
        let Some(w) = &self.inner.workflow else {
            return;
        };
        let _filing = self.inner.filing.lock().expect("filing lock");
        let waiting = self.inner.store.read(|s| s.pending_alerts.clone());
        let mut filed = Vec::new();
        for id in waiting {
            let Some(a) = self.check_alert(&id) else {
                filed.push((id, None));
                continue;
            };
            match w.raise(&a).and_then(|()| w.offer(&a)) {
                Ok(()) => filed.push((id, Some(a.id))),
                Err(e) => tracing::error!(finding = %id, error = %e, "writing a check's alert"),
            }
        }
        if filed.is_empty() {
            return;
        }
        let r = self.inner.store.update(|s| {
            for (id, alert) in &filed {
                // It may have reopened meanwhile, with another alert.
                let same = s.findings.get(id).map(|f| &f.current().alert_id) == alert.as_ref();
                if same {
                    s.pending_alerts.remove(id);
                }
            }
        });
        if let Err(e) = r {
            tracing::error!(error = %e, "saving that the checks' alerts are written");
        }
    }

    fn end(&self, id: &str, status: RunStatus, why: ReadError) -> Result<Run> {
        let now = self.now();
        Ok(self.inner.store.update(|s| {
            let r = run_mut(s, id);
            end_early(r, status, why, now);
            let r = r.clone();
            note_attempts(s, &r);
            r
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

    /// The page a run wrote when it ended.
    pub fn report(&self, id: &str) -> Result<String> {
        let none =
            || ChecksError::NotFound(format!("report: run {id} has not ended, or kept nothing"));
        let sha256 = self.run(id)?.report.ok_or_else(none)?;
        let read = self.inner.store.read_report(id, &sha256);
        read.map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => none(),
            _ => ChecksError::Conflict(e.to_string()),
        })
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

    pub fn asset(&self, id: &str) -> Option<Asset> {
        self.inner.store.read(|s| s.assets.get(id).cloned())
    }

    /// Scopes whose evidence is not current.
    pub fn stale_scopes(&self) -> BTreeSet<String> {
        let now = self.now();
        self.inner.store.read(|s| {
            s.snapshots
                .keys()
                .filter(|id| {
                    overview::scope_state(s, id, &self.inner.cfg, now) != ScopeState::Complete
                })
                .cloned()
                .collect()
        })
    }

    pub fn overview(&self) -> Overview {
        let now = self.now();
        self.inner
            .store
            .read(|s| overview::overview(s, &self.inner.scopes, &self.inner.cfg, now))
    }

    /// Open ones first, then the latest changed.
    /// What changed in a cloud scope between two saved readings, by run id:
    /// by default the newest that can be compared and the one before it.
    /// Reads files, so not for an async worker.
    pub fn compare(
        &self,
        scope: &str,
        before: Option<&str>,
        after: Option<&str>,
    ) -> Result<Report> {
        let inner = &self.inner;
        if !inner.cfg.compare_readings {
            return Err(ChecksError::NotFound(
                "comparison: set [checks] compare_readings = true in the config file".into(),
            ));
        }
        let info = (inner.scopes.get(scope))
            .filter(|s| s.kind == ScopeKind::Cloud)
            .ok_or_else(|| ChecksError::NotFound(format!("cloud scope {scope}")))?;
        let readings =
            (inner.store).read(|s| compare::readings(s, scope, &inner.scopes, &inner.cfg));
        let find = |run: &str| {
            let n = readings.iter().position(|r| r.run_id == run);
            let n = n.ok_or_else(|| ChecksError::NotFound(format!("saved reading {run}")))?;
            match readings[n].reason {
                None => Ok(n),
                Some(why) => Err(ChecksError::Conflict(format!(
                    "the reading of run {run} cannot be compared: {why}"
                ))),
            }
        };
        let usable = |from: usize| (from..readings.len()).find(|n| readings[*n].reason.is_none());
        let after = match after {
            Some(run) => Some(find(run)?),
            None => usable(0),
        };
        let before = match (before, after) {
            (Some(run), _) => Some(find(run)?),
            (None, Some(n)) => usable(n + 1),
            (None, None) => None,
        };
        let comparison = match (before, after) {
            (Some(b), Some(a)) if b <= a => {
                return Err(ChecksError::Invalid(
                    "the first reading must be the older one".into(),
                ));
            }
            (Some(b), Some(a)) => {
                let (b, a) = (&readings[b].run_id, &readings[a].run_id);
                let known = inner.store.read(|s| compare::known(s, scope, b, a));
                let load = |run: &str| -> Result<BTreeMap<String, Snapshot>> {
                    let one = |id: &String| Ok((id.clone(), inner.store.read_snapshot(id, run)?));
                    known.scopes.iter().map(one).collect()
                };
                let (old, new) = (load(b)?, load(a)?);
                let c = compare::compare(
                    scope,
                    &old,
                    &new,
                    known,
                    &inner.scopes,
                    &inner.cfg,
                    &*inner.owner,
                );
                Some(c.map_err(ChecksError::Conflict)?)
            }
            _ => None,
        };
        Ok(Report {
            scope: scope.into(),
            synthetic: info.synthetic,
            readings,
            comparison,
        })
    }

    pub fn findings(&self) -> Vec<Finding> {
        let mut v: Vec<Finding> = self
            .inner
            .store
            .read(|s| s.findings.values().cloned().collect());
        v.sort_by_key(|f| {
            (
                f.state != FindingState::Open,
                std::cmp::Reverse(f.updated_at),
                f.check.clone(),
                f.asset_id.clone(),
            )
        });
        v
    }

    pub fn finding(&self, id: &str) -> Result<Finding> {
        self.inner
            .store
            .read(|s| s.findings.get(id).cloned())
            .ok_or_else(|| ChecksError::NotFound(format!("finding {id}")))
    }

    /// Whether the finding behind an alert is still open and rests on the
    /// newest reading of every inventory its check needs, by the check as it
    /// is now. Asked before anything is done about it: what was wrong when
    /// the alert was raised may be fixed by now.
    pub fn still_stands(&self, alert_id: &str) -> Result<()> {
        let now = self.now();
        self.inner.store.read(|s| {
            let f = (s.findings.values())
                .find(|f| f.current().alert_id == alert_id && f.state == FindingState::Open);
            let Some(f) = f else {
                return Err(ChecksError::Conflict(
                    "this finding is not open any more, so there is nothing to respond to".into(),
                ));
            };
            let needs_agents = built_in(&f.check).is_some_and(|c| c.needs_agents);
            let read = |h: &ScopeInfo| f.latest.sources.iter().any(|x| x.scope == h.id);
            let mut covering = (self.inner.scopes.values()).filter(|h| h.covers(&f.scope));
            let current = self.current(s, f, now) && (!needs_agents || covering.all(read));
            if f.latest.outcome != Outcome::Fail || !current {
                return Err(ChecksError::Conflict(format!(
                    "the newest readings of {} do not show this finding; run the check again \
                     first, with {}",
                    f.scope,
                    if needs_agents {
                        "the cloud inventory and every agent inventory that covers it in one run"
                    } else {
                        "its cloud inventory"
                    }
                )));
            }
            Ok(())
        })
    }

    /// [`still_stands`](Self::still_stands) for whoever acts on the alerts.
    /// Does not keep the checks alive.
    pub fn guard(&self) -> impl Fn(&str) -> std::result::Result<(), String> + Send + Sync + use<> {
        let inner = Arc::downgrade(&self.inner);
        move |alert_id| match inner.upgrade() {
            Some(inner) => (Checks { inner }.still_stands(alert_id)).map_err(|e| e.to_string()),
            None => Err("the server is stopping".into()),
        }
    }

    /// Whether a finding was last looked at by its check as it is now, with
    /// the settings as they are now, in the newest readings of everything it
    /// rests on.
    fn current(&self, s: &State, f: &Finding, now: DateTime<Utc>) -> bool {
        let (i, e) = (&self.inner, &f.latest);
        let same_check = match built_in(&f.check) {
            Some(c) => c.version == e.check_version && settings(c, &i.cfg, &i.scopes) == e.settings,
            None => self.running(&s.modes).any(|c| {
                c.def.id == f.check
                    && c.def.version == e.check_version
                    && Some(&c.definition) == e.definition.as_ref()
            }),
        };
        same_check && overview::newest(s, &e.sources, &i.scopes, &i.cfg, now)
    }

    /// Whether what was last said of an open finding may be out of date: there
    /// are newer readings, or the check or its settings changed.
    pub fn is_stale(&self, f: &Finding) -> bool {
        let now = self.now();
        self.inner
            .store
            .read(|s| f.state == FindingState::Open && !self.current(s, f, now))
    }

    /// The case of the finding's current occurrence.
    pub fn case_of(&self, f: &Finding) -> Option<CaseRef> {
        self.inner.workflow.as_ref()?.case_of(&f.current().alert_id)
    }

    /// The finding's case; opened when there is none. A finding that came
    /// back joins its earlier case while that is open. The second value is
    /// true when this call linked it.
    pub fn open_case(&self, id: &str, by: &str) -> Result<(String, bool)> {
        let w = self
            .inner
            .workflow
            .as_ref()
            .ok_or_else(|| ChecksError::Conflict("this server keeps no cases".into()))?;
        let _filing = self.inner.filing.lock().expect("filing lock");
        let a = self
            .check_alert(id)
            .ok_or_else(|| ChecksError::NotFound(format!("finding {id}")))?;
        if let Some(c) = w.case_of(&a.id) {
            return Ok((c.id, false));
        }
        // It may still wait to be written, or be rotated out of the history.
        w.raise(&a)?;
        let earlier = a
            .finding
            .occurrences
            .iter()
            .rev()
            .skip(1)
            .filter_map(|o| w.case_of(&o.alert_id))
            .find(|c| !c.closed);
        w.open_case(&a, earlier.as_ref().map(|c| c.id.as_str()), by)
            .map(|id| (id, true))
            .map_err(ChecksError::Conflict)
    }

    /// Keeps an analyst's word that an agent runs on an instance, for an
    /// agent the last comparison showed beside it and that reports no cloud
    /// id. It counts from the next run on, while both sides look as they do
    /// now.
    pub fn confirm_agent(
        &self,
        asset: &str,
        connector: &str,
        agent_id: &str,
        by: &str,
        reason: &str,
    ) -> Result<Asset> {
        let reason = reason_given(reason)?;
        let now = self.now();
        let days = i64::from(self.inner.cfg.confirmation_days);
        self.inner.store.update(|s| {
            let taken = s.assets.values().find(|a| {
                let same = |c: &Confirmation| {
                    // One past its time only waits for a run to end it.
                    c.active()
                        && now < c.expires_at
                        && c.connector == connector
                        && c.agent_id == agent_id
                };
                a.id != asset && a.confirmation.as_ref().is_some_and(same)
            });
            if let Some(other) = taken {
                return Err(ChecksError::Conflict(format!(
                    "this agent is confirmed for {}; withdraw that first",
                    other.id
                )));
            }
            let a = s
                .assets
                .get_mut(asset)
                .ok_or_else(|| ChecksError::NotFound(format!("asset {asset}")))?;
            let r = candidate(a, connector, agent_id).ok_or_else(|| {
                ChecksError::Conflict(
                    "the last run did not show this agent as a possible one of this instance"
                        .into(),
                )
            })?;
            if r.matched_by.is_empty() {
                return Err(ChecksError::Conflict(
                    "the last run did not keep what ties this agent to the instance; run the \
                     checks again first"
                        .into(),
                ));
            }
            if r.matched_by.contains(&By::CloudId) {
                return Err(ChecksError::Conflict(
                    "this agent reports a cloud id, which decides".into(),
                ));
            }
            a.confirmation = Some(Confirmation {
                connector: connector.into(),
                agent_id: agent_id.into(),
                at: now,
                by: by.into(),
                reason: reason.into(),
                expires_at: now + chrono::TimeDelta::days(days),
                hostname: r.hostname.clone(),
                name: a.instance.name.clone(),
                shared: r.shared.clone(),
                ended: None,
            });
            Ok(a.clone())
        })?
    }

    /// Takes such a word back, from the next run on.
    pub fn withdraw_agent(&self, asset: &str, by: &str) -> Result<Asset> {
        let now = self.now();
        self.inner.store.update(|s| {
            let a = s
                .assets
                .get_mut(asset)
                .ok_or_else(|| ChecksError::NotFound(format!("asset {asset}")))?;
            let c = a.confirmation.as_mut().filter(|c| c.active());
            let c = c.ok_or_else(|| {
                ChecksError::Conflict("no agent is confirmed for this instance".into())
            })?;
            c.ended = Some(Ended {
                at: now,
                why: EndedWhy::Withdrawn,
                by: Some(by.into()),
            });
            Ok(a.clone())
        })?
    }

    /// Closes an open finding on an analyst's word. A change becomes the
    /// new normal. Any finding whose instance vanished can be closed as
    /// removed. A missing or silent agent cannot be accepted away, nor can
    /// one that cannot be told: only a run that finds it in order resolves
    /// that.
    pub fn accept(&self, id: &str, by: &str, reason: &str) -> Result<Finding> {
        let reason = reason_given(reason)?;
        let now = self.now();
        self.inner.store.update(|s| {
            let f = s
                .findings
                .get_mut(id)
                .ok_or_else(|| ChecksError::NotFound(format!("finding {id}")))?;
            if f.state != FindingState::Open {
                return Err(ChecksError::Conflict("the finding is not open".into()));
            }
            let only_a_run = || {
                Err(ChecksError::Conflict(
                    "only a run that finds it in order resolves this".into(),
                ))
            };
            let Some(asset) = &f.asset_id else {
                return only_a_run();
            };
            match s.assets.get_mut(asset) {
                Some(a) if a.present && f.check == NEW_INSTANCE.id => {
                    a.accepted = Some(Decision {
                        at: now,
                        by: by.into(),
                        reason: reason.into(),
                    })
                }
                Some(a) if a.present && f.check == PUBLIC_ADDRESS.id => {
                    a.known_public = Some(a.instance.public_addresses.clone())
                }
                Some(a) if a.present => return only_a_run(),
                _ => {
                    f.close_by(
                        FindingState::Retired,
                        ClosedHow::ConfirmedGone,
                        now,
                        by,
                        reason,
                    );
                    return Ok(f.clone());
                }
            }
            f.close_by(FindingState::Resolved, ClosedHow::Accepted, now, by, reason);
            Ok(f.clone())
        })?
    }
}

/// The agent among those the last comparison showed for an asset.
fn candidate<'a>(a: &'a Asset, connector: &str, agent_id: &str) -> Option<&'a AgentRef> {
    let mut all = a.hids.iter().flat_map(|h| &h.agents);
    all.find(|r| r.connector == connector && r.agent_id == agent_id)
}

fn reason_given(reason: &str) -> Result<&str> {
    let reason = reason.trim();
    if reason.is_empty() || reason.chars().count() > 1000 {
        return Err(ChecksError::Invalid(
            "give a reason of 1 to 1000 characters".into(),
        ));
    }
    Ok(reason)
}

/// Remembers how the run's scopes went, for the freshness warnings.
fn note_attempts(s: &mut State, r: &Run) {
    for sc in &r.scopes {
        s.attempts.insert(
            sc.scope.clone(),
            Attempt {
                run_id: r.id.clone(),
                at: r.finished_at.unwrap_or(r.started_at),
                // A canceled run keeps nothing, also of a scope it had read.
                error: sc.error.clone().or_else(|| r.error.clone()),
            },
        );
    }
}

/// Drops closed findings past their time, and instances gone as long that
/// no finding mentions.
fn prune(s: &mut State, findings: &[String], before: DateTime<Utc>) {
    for id in findings {
        // It may have reopened since it was looked up.
        if s.findings
            .get(id)
            .is_some_and(|f| f.state != FindingState::Open)
        {
            s.findings.remove(id);
        }
    }
    let named: BTreeSet<&String> = s
        .findings
        .values()
        .filter_map(|f| f.asset_id.as_ref())
        .collect();
    s.assets.retain(|id, a| {
        a.present || a.missing_since.is_none_or(|t| t >= before) || named.contains(id)
    });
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
    let baseline = !s.baselines.contains_key(&snap.scope);
    if baseline {
        s.baselines.insert(snap.scope.clone(), snap.observed_at);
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
            baseline,
            accepted: None,
            known_public: None,
            hids: None,
            confirmation: None,
        });
        a.instance = i.clone();
        a.last_seen = snap.observed_at;
        a.last_run = snap.run_id.clone();
        a.present = true;
        a.missing_since = None;
    }
}
