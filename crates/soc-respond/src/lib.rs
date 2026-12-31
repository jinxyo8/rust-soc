//! Response playbooks.
//!
//! A playbook is a list of steps from config (`[[playbooks]]`): notify a
//! channel, open a case for the alert, or comment on the alert's case. When an
//! alert fires that a playbook's `when` matches, a run is *proposed*; an
//! analyst can also propose any playbook for any alert. Nothing happens until
//! an analyst approves the run. Then the steps run in order and each result is
//! kept with the run, along with who proposed, approved or rejected it. A step
//! that was cut off is kept as unknown, and nothing is tried again by itself.
//!
//! Steps that act on outside systems (disabling users, blocking IPs) run
//! external programs an admin listed in `[[actions]]` (see [`external`]),
//! behind the same approval.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use soc_cases::{CaseService, NewCase};
use soc_detect::{AlertHistory, HistoryEntry, HistoryPos};
use soc_notify::{Alert, Channels, RetryPolicy, Severity};
use tokio_util::sync::CancellationToken;

pub mod cond;
pub mod enrich;
pub mod external;
#[cfg(test)]
mod tests;

pub use cond::Condition;
pub use enrich::{EnrichConfig, Enricher, Finding};
pub use external::{Ended, ExternalAction, SecretLookup};

#[derive(Debug, thiserror::Error)]
pub enum RespondError {
    #[error("{0}")]
    Invalid(String),
    #[error("{0} not found")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Something went wrong inside the responder, not with the request.
    #[error("{0}")]
    Internal(String),
}

pub type Result<T> = std::result::Result<T, RespondError>;

/// Which alerts a playbook is proposed for. Every condition given must hold;
/// a playbook without `when` is only run when an analyst picks it.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Match {
    /// Exact rule ids.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_ids: Vec<String>,
    /// Rule origin prefix, e.g. `sigma:` for all Sigma detections.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_prefix: Option<String>,
    /// Case-insensitive text in the rule name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_name_contains: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_severity: Option<Severity>,
}

/// One step. Text may use `{rule_name}`, `{severity}`, `{alert_id}`,
/// `{row_count}` and `{fired_at}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    /// Send the alert to a configured channel (webhook or email).
    Notify { channel: String },
    /// Open a case with the alert in it (skipped when it is in a case already).
    OpenCase {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        title: Option<String>,
    },
    /// Comment on the alert's case.
    CaseComment { text: String },
    /// Run an external program from `[[actions]]`. `params` values may use
    /// the placeholders too; the program gets them on stdin.
    Run {
        name: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        params: BTreeMap<String, String>,
    },
    /// Look up the alert's IPs, domains, hashes, users and hosts (ADR
    /// 0044). Read-only: it runs when the run is proposed, before
    /// approval; afterwards it adds the findings to the alert's case.
    /// Empty `providers` asks every configured one.
    Enrich {
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        providers: Vec<String>,
    },
}

/// A playbook step with an optional condition: `if = "enrich.abuseipdb.score >= 80"`
/// (see [`cond`]). A step whose condition is false is skipped.
#[derive(Debug, Clone, PartialEq)]
pub struct PlaybookStep {
    pub step: Step,
    pub when: Option<Condition>,
}

impl From<Step> for PlaybookStep {
    fn from(step: Step) -> Self {
        Self { step, when: None }
    }
}

impl Serialize for PlaybookStep {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        let mut v = serde_json::to_value(&self.step).map_err(serde::ser::Error::custom)?;
        if let (Some(c), Some(m)) = (&self.when, v.as_object_mut()) {
            m.insert("if".into(), serde_json::Value::String(c.text().to_string()));
        }
        v.serialize(s)
    }
}

impl<'de> Deserialize<'de> for PlaybookStep {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let mut v = serde_json::Value::deserialize(d)?;
        let when = match v.as_object_mut().and_then(|m| m.remove("if")) {
            None => None,
            Some(serde_json::Value::String(t)) => {
                Some(Condition::parse(&t).map_err(serde::de::Error::custom)?)
            }
            Some(_) => return Err(serde::de::Error::custom("`if` is a text condition")),
        };
        let step = Step::deserialize(v).map_err(serde::de::Error::custom)?;
        Ok(Self { step, when })
    }
}

impl Step {
    fn describe(&self) -> String {
        match self {
            Step::Notify { channel } => format!("notify {channel}"),
            Step::OpenCase { .. } => "open a case".into(),
            Step::CaseComment { .. } => "comment on the case".into(),
            Step::Run { name, .. } => format!("run {name}"),
            Step::Enrich { providers } if providers.is_empty() => "enrich".into(),
            Step::Enrich { providers } => format!("enrich with {}", providers.join(", ")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Playbook {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<Match>,
    pub steps: Vec<PlaybookStep>,
}

impl Playbook {
    /// The providers its `enrich` steps ask (empty: all), if it has any.
    fn enrich_providers(&self) -> Option<Vec<String>> {
        let mut any = false;
        let mut out: Vec<String> = Vec::new();
        for s in &self.steps {
            if let Step::Enrich { providers } = &s.step {
                if providers.is_empty() {
                    return Some(Vec::new());
                }
                any = true;
                for p in providers {
                    if !out.contains(p) {
                        out.push(p.clone());
                    }
                }
            }
        }
        any.then_some(out)
    }
}

impl Playbook {
    fn matches(&self, rule_origin: Option<&str>, a: &Alert) -> bool {
        let Some(m) = &self.when else { return false };
        // An on-demand check speaks of our own coverage, not of an attack: a
        // playbook written for alerts in general is not meant for it.
        if a.rule_id.starts_with(soc_detect::CHECK_RULE_PREFIX) && !m.rule_ids.contains(&a.rule_id)
        {
            return false;
        }
        (m.rule_ids.is_empty() || m.rule_ids.contains(&a.rule_id))
            && m.origin_prefix
                .as_deref()
                .is_none_or(|p| rule_origin.is_some_and(|o| o.starts_with(p)))
            && m.rule_name_contains
                .as_deref()
                .is_none_or(|t| a.rule_name.to_lowercase().contains(&t.to_lowercase()))
            && m.min_severity.is_none_or(|s| a.severity >= s)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunStatus {
    /// Waiting for an analyst.
    Pending,
    /// Approved; steps are running.
    Running,
    /// Every step succeeded.
    Done,
    /// A step failed; later steps did not run.
    Failed,
    /// A step was cut off, so it may or may not have taken effect; later
    /// steps did not run.
    Unknown,
    Rejected,
    /// Nobody decided within the pending time limit.
    Expired,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct StepResult {
    pub step: String,
    pub ok: bool,
    /// Cut off: neither done nor failed for certain. `ok` is false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unknown: bool,
    pub detail: String,
    pub at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Run {
    pub id: String,
    pub playbook: String,
    pub alert_id: String,
    pub rule_name: String,
    pub severity: Severity,
    pub status: RunStatus,
    /// `auto` when a playbook's `when` matched, else the analyst.
    pub proposed_by: String,
    pub proposed: DateTime<Utc>,
    /// What will run, for the analyst deciding.
    pub plan: Vec<String>,
    /// The playbook's steps as they were when `plan` was made, so an
    /// approval of these steps does not run others.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub steps: Option<serde_json::Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decided: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Saved as each step ends.
    #[serde(default)]
    pub results: Vec<StepResult>,
    /// The step that has started and not ended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub doing: Option<String>,
    /// What the playbook's `enrich` steps found, before approval (ADR 0044).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub enrichment: Vec<Finding>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enriched_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RunFilter {
    pub status: Option<RunStatus>,
    pub alert_id: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

fn default_limit() -> usize {
    100
}

/// The newest alerts already looked at, so each is matched once.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Cursor {
    at: Option<DateTime<Utc>>,
    /// Alerts fired exactly at `at` that were seen.
    ids: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Db {
    #[serde(default)]
    runs: Vec<Run>,
    #[serde(default)]
    cursor: Cursor,
}

/// Runs kept: the newest, plus every pending one.
const KEEP_RUNS: usize = 5_000;

/// Finds a rule's origin by rule id.
type OriginLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

/// Proposes, approves and runs playbooks.
#[derive(Clone)]
pub struct Responder {
    playbooks: Arc<Vec<Playbook>>,
    channels: Channels,
    cases: CaseService,
    history: AlertHistory,
    /// Rule id to origin, for `origin_prefix`.
    origins: OriginLookup,
    db: JsonFile<Db>,
    /// How far scans have read the alert history; `None` until the first
    /// scan, which reads it all once.
    read_pos: Arc<Mutex<Option<HistoryPos>>>,
    retry: RetryPolicy,
    /// Called when a run is approved, before its steps run.
    approved: RunHook,
    /// Called once when an approved run has finished, for the audit log.
    finished: RunHook,
    /// Pending runs older than this expire.
    pending_ttl: chrono::Duration,
    /// Programs `run` steps may start, by name.
    actions: Arc<BTreeMap<String, ExternalAction>>,
    secrets: SecretLookup,
    /// How long `approve` waits for the steps before it returns the run as
    /// running.
    approve_wait: Duration,
    /// Lookups for `enrich` steps; none without `[enrich]`.
    enricher: Option<Arc<Enricher>>,
    guard: Arc<OnceLock<Guard>>,
}

/// Whether the finding behind an on-demand check's alert, by the alert's id,
/// still stands; if not, why.
type Guard = Box<dyn Fn(&str) -> std::result::Result<(), String> + Send + Sync>;

/// `approve` waits this long for the steps by default: less than a reverse
/// proxy's usual read timeout (60 s).
pub const DEFAULT_APPROVE_WAIT: Duration = Duration::from_secs(20);

type RunHook = Arc<dyn Fn(&Run) + Send + Sync>;

/// Pending runs expire after this long by default.
pub const DEFAULT_PENDING_DAYS: i64 = 7;

impl Responder {
    /// Checks the playbooks: unique names, at least one step, known channels.
    pub fn new(
        playbooks: Vec<Playbook>,
        channels: Channels,
        cases: CaseService,
        history: AlertHistory,
        dir: Option<&Path>,
    ) -> Result<Self> {
        let mut names = std::collections::HashSet::new();
        for p in &playbooks {
            if p.name.trim().is_empty() || !names.insert(p.name.clone()) {
                return Err(RespondError::Invalid(format!(
                    "playbook names must be unique and not empty: `{}`",
                    p.name
                )));
            }
            if p.steps.is_empty() {
                return Err(RespondError::Invalid(format!(
                    "playbook `{}` has no steps",
                    p.name
                )));
            }
            for s in &p.steps {
                if let Step::Notify { channel } = &s.step
                    && !channels.contains(channel)
                {
                    return Err(RespondError::Invalid(format!(
                        "playbook `{}`: no notification channel named `{channel}`",
                        p.name
                    )));
                }
                if let Step::Enrich { providers } = &s.step
                    && let Some(bad) = providers
                        .iter()
                        .find(|x| !enrich::PROVIDERS.contains(&x.as_str()))
                {
                    return Err(RespondError::Invalid(format!(
                        "playbook `{}`: no enrichment provider `{bad}` (use {})",
                        p.name,
                        enrich::PROVIDERS.join(", ")
                    )));
                }
            }
        }
        let db: JsonFile<Db> = match dir {
            Some(d) => JsonFile::open(d.join("responses.json"))?,
            None => JsonFile::in_memory(),
        };
        // A run cut off by a restart may have done some steps; say so rather
        // than run it again.
        db.update(|db| {
            for r in db
                .runs
                .iter_mut()
                .filter(|r| r.status == RunStatus::Running)
            {
                r.status = RunStatus::Unknown;
                r.results.push(match r.doing.take() {
                    Some(step) => unknown(
                        &step,
                        "the server stopped during this step, which may have taken effect; \
                         check before running it again"
                            .into(),
                    ),
                    None => unknown(
                        "run",
                        "the server stopped while this response was running; check what was \
                         done before running it again"
                            .into(),
                    ),
                });
            }
            Ok::<_, RespondError>(())
        })??;
        Ok(Self {
            playbooks: Arc::new(playbooks),
            channels,
            cases,
            history,
            origins: Arc::new(|_| None),
            db,
            read_pos: Arc::default(),
            retry: RetryPolicy::default(),
            approved: Arc::new(|_| {}),
            finished: Arc::new(|_| {}),
            pending_ttl: chrono::Duration::days(DEFAULT_PENDING_DAYS),
            actions: Arc::default(),
            secrets: Arc::new(|_| None),
            approve_wait: DEFAULT_APPROVE_WAIT,
            enricher: None,
            guard: Arc::default(),
        })
    }

    /// Asked before anything is done about the alert of an on-demand check:
    /// when a response is proposed, when it is approved and before each of
    /// its steps, because a step can take long enough for the finding to be
    /// fixed. Set once, after the checks are up, as they in turn offer their
    /// alerts to this responder. Without it such responses are refused.
    pub fn set_guard(
        &self,
        f: impl Fn(&str) -> std::result::Result<(), String> + Send + Sync + 'static,
    ) {
        let _ = self.guard.set(Box::new(f));
    }

    /// Any other alert is a record of what happened, and passes.
    fn still_stands(&self, a: &Alert) -> std::result::Result<(), String> {
        if !a.rule_id.starts_with(soc_detect::CHECK_RULE_PREFIX) {
            return Ok(());
        }
        match self.guard.get() {
            Some(f) => f(&a.id),
            None => Err(
                "on-demand checks are off, so nothing shows whether this finding still stands"
                    .into(),
            ),
        }
    }

    /// Lookups for `enrich` steps (ADR 0044).
    pub fn with_enricher(mut self, e: Arc<Enricher>) -> Self {
        self.enricher = Some(e);
        self
    }

    /// Runs the enrichment of a proposed run, if its playbook has `enrich`
    /// steps, and stores the findings on the run. Read-only, so it needs no
    /// approval. Does nothing for a run already enriched.
    pub async fn enrich_run(&self, id: &str) -> Result<Run> {
        let run = self.run(id)?;
        let Some(p) = self.playbooks.iter().find(|p| p.name == run.playbook) else {
            return Ok(run);
        };
        let (Some(providers), Some(e)) = (p.enrich_providers(), self.enricher.clone()) else {
            return Ok(run);
        };
        if run.enriched_at.is_some() {
            return Ok(run);
        }
        let entry = self.find_alert(&run.alert_id)?;
        let observables = soc_cases::workflow::extract(std::slice::from_ref(&entry));
        let findings = e.enrich(&observables, &providers).await;
        let now = Utc::now();
        self.db.update(|db| {
            let r = db
                .runs
                .iter_mut()
                .find(|r| r.id == id)
                .ok_or_else(|| RespondError::NotFound(format!("response {id}")))?;
            r.enrichment = findings.clone();
            r.enriched_at = Some(now);
            Ok::<_, RespondError>(r.clone())
        })?
    }

    /// How long `approve` waits for the steps before returning the run as
    /// running.
    pub fn with_approve_wait(mut self, wait: Duration) -> Self {
        self.approve_wait = wait;
        self
    }

    /// The programs `run` steps may start, and where their secrets come
    /// from. Checks each action and that every `run` step names one.
    pub fn with_actions(
        mut self,
        actions: Vec<ExternalAction>,
        secrets: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
    ) -> Result<Self> {
        let mut by_name = BTreeMap::new();
        for a in actions {
            a.check().map_err(RespondError::Invalid)?;
            let name = a.name.clone();
            if by_name.insert(name.clone(), a).is_some() {
                return Err(RespondError::Invalid(format!(
                    "action names must be unique: `{name}`"
                )));
            }
        }
        self.actions = Arc::new(by_name);
        self.secrets = Arc::new(secrets);
        self.check_run_steps()?;
        Ok(self)
    }

    fn check_run_steps(&self) -> Result<()> {
        for p in self.playbooks.iter() {
            for s in &p.steps {
                if let Step::Run { name, .. } = &s.step
                    && !self.actions.contains_key(name)
                {
                    return Err(RespondError::Invalid(format!(
                        "playbook `{}`: no action named `{name}` in [[actions]]",
                        p.name
                    )));
                }
            }
        }
        Ok(())
    }

    /// How to find a rule's origin (for `origin_prefix`).
    pub fn with_origins(
        mut self,
        f: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        self.origins = Arc::new(f);
        self
    }

    /// Called when an analyst approves a run, before any step runs, so the
    /// decision is on record even if the server stops part-way.
    pub fn on_approved(mut self, f: impl Fn(&Run) + Send + Sync + 'static) -> Self {
        self.approved = Arc::new(f);
        self
    }

    /// Called once for each approved run when its steps are done, even if
    /// whoever approved it has gone away. Use it to write the audit log.
    pub fn on_finished(mut self, f: impl Fn(&Run) + Send + Sync + 'static) -> Self {
        self.finished = Arc::new(f);
        self
    }

    /// How long a proposal may wait for a decision before it expires.
    pub fn with_pending_ttl(mut self, ttl: chrono::Duration) -> Self {
        self.pending_ttl = ttl;
        self
    }

    pub fn with_retry(mut self, retry: RetryPolicy) -> Self {
        self.retry = retry;
        self
    }

    pub fn playbooks(&self) -> &[Playbook] {
        &self.playbooks
    }

    pub fn runs(&self, f: &RunFilter) -> Vec<Run> {
        self.expire_or_log();
        let mut v: Vec<Run> = self.db.read(|db| {
            db.runs
                .iter()
                .filter(|r| f.status.is_none_or(|s| r.status == s))
                .filter(|r| f.alert_id.as_deref().is_none_or(|a| r.alert_id == a))
                .cloned()
                .collect()
        });
        v.sort_by_key(|r| std::cmp::Reverse(r.proposed));
        v.truncate(f.limit.clamp(1, 1000));
        v
    }

    pub fn run(&self, id: &str) -> Result<Run> {
        self.expire_or_log();
        self.db
            .read(|db| db.runs.iter().find(|r| r.id == id).cloned())
            .ok_or_else(|| RespondError::NotFound(format!("response {id}")))
    }

    pub fn pending_count(&self) -> usize {
        self.expire_or_log();
        self.db.read(|db| {
            db.runs
                .iter()
                .filter(|r| r.status == RunStatus::Pending)
                .count()
        })
    }

    /// A playbook's steps with the programs they start, to tell whether they
    /// changed. Not the filled-in text: an alert that goes on changes that.
    fn definition(&self, p: &Playbook) -> serde_json::Value {
        let programs: Vec<String> = (p.steps.iter())
            .filter_map(|ps| match &ps.step {
                Step::Run { name, .. } => self.actions.get(name).map(|x| x.shown()),
                _ => None,
            })
            .collect();
        serde_json::json!({ "steps": p.steps, "programs": programs })
    }

    /// Puts the current steps on a pending run whose playbook has changed
    /// since it was proposed, and says so instead of running them.
    fn check_steps(&self, id: &str) -> Result<()> {
        let run = self.run(id)?;
        let Some(p) = (self.playbooks.iter()).find(|p| p.name == run.playbook) else {
            return Err(RespondError::Conflict(format!(
                "playbook `{}` is no longer in the config; reject this response",
                run.playbook
            )));
        };
        let now = self.definition(p);
        if run.status != RunStatus::Pending || run.steps.as_ref() == Some(&now) {
            return Ok(());
        }
        let plan = self.plan(p, &self.find_alert(&run.alert_id)?.alert);
        // Proposed by a version that did not keep the steps.
        if run.steps.is_none() && run.plan == plan {
            return Ok(());
        }
        self.db.update(|db| {
            if let Some(r) = db.runs.iter_mut().find(|r| r.id == id) {
                r.plan = plan;
                r.steps = Some(now);
            }
            Ok::<_, RespondError>(())
        })??;
        Err(RespondError::Conflict(format!(
            "playbook `{}` has changed since this response was proposed; it now shows the new \
             steps. Check them and approve again",
            run.playbook
        )))
    }

    fn plan(&self, p: &Playbook, a: &Alert) -> Vec<String> {
        p.steps
            .iter()
            .map(|ps| (ps, &ps.step))
            .map(|(ps, s)| {
                (
                    ps,
                    match s {
                        Step::Run { name, params } => {
                            let cmd = self
                                .actions
                                .get(name)
                                .map(|x| format!(" ({})", x.shown()))
                                .unwrap_or_default();
                            let params = fill_params(params, a);
                            if params.is_empty() {
                                format!("run {name}{cmd}")
                            } else {
                                let ps: Vec<String> =
                                    params.iter().map(|(k, v)| format!("{k}={v}")).collect();
                                format!("run {name}{cmd} with {}", ps.join(", "))
                            }
                        }
                        Step::Notify { .. } => s.describe(),
                        Step::OpenCase { title } => format!(
                            "open a case: {}",
                            fill(title.as_deref().unwrap_or("{rule_name}"), a)
                        ),
                        Step::CaseComment { text } => {
                            format!("comment on the case: {}", fill(text, a))
                        }
                        Step::Enrich { .. } => {
                            format!("{} (read-only, runs before approval)", s.describe())
                        }
                    },
                )
            })
            .map(|(ps, line)| match &ps.when {
                Some(c) => format!("if {}: {line}", c.text()),
                None => line,
            })
            .collect()
    }

    fn new_run(&self, p: &Playbook, a: &Alert, by: &str) -> Run {
        Run {
            id: uuid::Uuid::now_v7().to_string(),
            playbook: p.name.clone(),
            alert_id: a.id.clone(),
            rule_name: a.rule_name.clone(),
            severity: a.severity,
            status: RunStatus::Pending,
            proposed_by: by.to_string(),
            proposed: Utc::now(),
            plan: self.plan(p, a),
            steps: Some(self.definition(p)),
            decided_by: None,
            decided: None,
            reason: None,
            results: Vec::new(),
            doing: None,
            enrichment: Vec::new(),
            enriched_at: None,
        }
    }

    /// An analyst proposes a playbook for an alert.
    pub fn propose(&self, alert_id: &str, playbook: &str, by: &str) -> Result<Run> {
        self.propose_after(alert_id, playbook, by, false)
    }

    /// As [`propose`](Self::propose). `checked`: the analyst looked up what
    /// an earlier run with an unknown result did, and wants another one.
    pub fn propose_after(
        &self,
        alert_id: &str,
        playbook: &str,
        by: &str,
        checked: bool,
    ) -> Result<Run> {
        self.expire()?;
        let p = self
            .playbooks
            .iter()
            .find(|p| p.name == playbook)
            .ok_or_else(|| RespondError::NotFound(format!("playbook {playbook}")))?;
        let entry = self.find_alert(alert_id)?;
        (self.still_stands(&entry.alert)).map_err(RespondError::Conflict)?;
        let run = self.new_run(p, &entry.alert, by);
        self.db.update(|db| {
            let earlier = || {
                let mine = |r: &&Run| r.alert_id == alert_id && r.playbook == playbook;
                db.runs.iter().filter(mine)
            };
            let refuse = |why: &str| Err(RespondError::Conflict(format!("`{playbook}` {why}")));
            if earlier().any(|r| r.status == RunStatus::Pending) {
                return refuse("is already waiting for approval on this alert");
            }
            if earlier().any(|r| r.status == RunStatus::Running) {
                return refuse("is running on this alert; wait for its result");
            }
            let last = (earlier())
                .filter(|r| {
                    use RunStatus::*;
                    matches!(r.status, Done | Failed | Unknown)
                })
                .max_by_key(|r| r.decided);
            if !checked && last.is_some_and(|r| r.status == RunStatus::Unknown) {
                return refuse(
                    "last ended with an unknown result on this alert: it may have taken effect. \
                     Look up what it did, then propose it again and say that you checked",
                );
            }
            db.runs.push(run.clone());
            Ok(())
        })??;
        Ok(run)
    }

    /// Proposes the playbooks that name an on-demand check, for the alert of
    /// one of its findings (ADR 0049). Whoever writes the alert calls this,
    /// so it does not depend on scans. A playbook that was ever proposed for
    /// the alert is not proposed again. Returns the new proposals.
    pub fn offer(&self, a: &Alert) -> Result<Vec<Run>> {
        let origin = (self.origins)(&a.rule_id);
        let missing = |db: &Db| -> Vec<&Playbook> {
            (self.playbooks.iter())
                .filter(|p| p.matches(origin.as_deref(), a))
                .filter(|p| !(db.runs.iter()).any(|r| r.alert_id == a.id && r.playbook == p.name))
                .collect()
        };
        if self.db.read(|db| missing(db).is_empty()) {
            return Ok(Vec::new());
        }
        let proposed = self.db.update(|db| {
            let new: Vec<Run> = (missing(db).into_iter())
                .map(|p| self.new_run(p, a, "auto"))
                .collect();
            db.runs.extend(new.iter().cloned());
            prune(&mut db.runs);
            Ok::<_, RespondError>(new)
        })??;
        log_proposed(&proposed);
        Ok(proposed)
    }

    fn find_alert(&self, id: &str) -> Result<HistoryEntry> {
        self.history
            .find(id)?
            .ok_or_else(|| RespondError::NotFound(format!("alert {id}")))
    }

    /// Looks at alerts fired since the last call and proposes the playbooks
    /// whose `when` matches. On the first call it only notes where it is, so
    /// old alerts get no proposals. Returns the new proposals.
    pub fn scan(&self) -> Result<Vec<Run>> {
        // Only alerts appended since the last scan (all of them the first
        // time), oldest first. The cursor below still decides what is new,
        // so nothing is matched twice even after a restart.
        let start = *self.read_pos.lock().expect("read position lock");
        let (entries, next) = self.history.read_since(start)?;
        let entries = self.scan_entries(entries)?;
        *self.read_pos.lock().expect("read position lock") = Some(next);
        Ok(entries)
    }

    fn scan_entries(&self, entries: Vec<HistoryEntry>) -> Result<Vec<Run>> {
        let cursor = self.db.get().cursor;
        let newest = entries.iter().map(|e| e.alert.fired_at).max();
        let Some(at) = cursor.at else {
            // First start: begin after what is already there.
            self.db.update(|db| {
                // With no history yet there is nothing old to skip: any alert
                // that appears is new, even one stamped before this scan.
                db.cursor = Cursor {
                    at: Some(newest.unwrap_or(DateTime::<Utc>::MIN_UTC)),
                    ids: entries
                        .iter()
                        .filter(|e| Some(e.alert.fired_at) == newest)
                        .map(|e| e.alert.id.clone())
                        .collect(),
                };
                Ok::<_, RespondError>(())
            })??;
            return Ok(Vec::new());
        };
        self.expire()?;
        let fresh: Vec<&HistoryEntry> = entries
            .iter()
            .filter(|e| {
                e.alert.fired_at > at
                    || (e.alert.fired_at == at && !cursor.ids.contains(&e.alert.id))
            })
            .collect();
        if fresh.is_empty() {
            return Ok(Vec::new());
        }
        let mut proposed = Vec::new();
        // A rule in test mode proposes no response (ADR 0037), and an
        // on-demand check's alert is offered when it is written.
        for e in fresh.iter().filter(|e| {
            !e.alert.test && !e.alert.rule_id.starts_with(soc_detect::CHECK_RULE_PREFIX)
        }) {
            let origin = (self.origins)(&e.alert.rule_id);
            for p in self
                .playbooks
                .iter()
                .filter(|p| p.matches(origin.as_deref(), &e.alert))
            {
                proposed.push(self.new_run(p, &e.alert, "auto"));
            }
        }
        let new_at = fresh
            .iter()
            .map(|e| e.alert.fired_at)
            .max()
            .expect("not empty")
            .max(at);
        let mut new_ids: Vec<String> = entries
            .iter()
            .filter(|e| e.alert.fired_at == new_at)
            .map(|e| e.alert.id.clone())
            .collect();
        if new_at == at {
            new_ids.extend(cursor.ids);
        }
        self.db.update(|db| {
            db.runs.extend(proposed.iter().cloned());
            db.cursor = Cursor {
                at: Some(new_at),
                ids: new_ids,
            };
            prune(&mut db.runs);
            Ok::<_, RespondError>(())
        })??;
        log_proposed(&proposed);
        Ok(proposed)
    }

    pub fn reject(&self, id: &str, by: &str, reason: Option<String>) -> Result<Run> {
        self.expire()?;
        self.db.update(|db| {
            let r = db
                .runs
                .iter_mut()
                .find(|r| r.id == id)
                .ok_or_else(|| RespondError::NotFound(format!("response {id}")))?;
            if r.status != RunStatus::Pending {
                return Err(RespondError::Conflict(
                    format!("this response is {:?}, not pending", r.status).to_lowercase(),
                ));
            }
            r.status = RunStatus::Rejected;
            r.decided_by = Some(by.to_string());
            r.decided = Some(Utc::now());
            r.reason = reason
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            Ok(r.clone())
        })?
    }

    /// Approves a pending run and runs its steps in order, stopping at the
    /// first failure. Cases are opened and commented on as `by`. Returns the
    /// finished run, or the run as `Running` when the steps take longer than
    /// the approve wait (they still finish and are recorded).
    pub async fn approve(&self, id: &str, by: &str) -> Result<Run> {
        self.expire()?;
        self.check_steps(id)?;
        let run = self.run(id)?;
        // Without its alert it fails below, with that as the reason.
        if run.status == RunStatus::Pending
            && let Ok(entry) = self.find_alert(&run.alert_id)
        {
            (self.still_stands(&entry.alert)).map_err(RespondError::Conflict)?;
        }
        // Pending to running under the lock, so a run is never run twice.
        let run = self.db.update(|db| {
            let r = db
                .runs
                .iter_mut()
                .find(|r| r.id == id)
                .ok_or_else(|| RespondError::NotFound(format!("response {id}")))?;
            if r.status != RunStatus::Pending {
                return Err(RespondError::Conflict(
                    format!("this response is {:?}, not pending", r.status).to_lowercase(),
                ));
            }
            r.status = RunStatus::Running;
            r.decided_by = Some(by.to_string());
            r.decided = Some(Utc::now());
            Ok(r.clone())
        })??;
        (self.approved)(&run);
        // The steps run in their own task, so they finish and are recorded
        // even if the caller (an HTTP request) goes away part-way. A run that
        // takes longer than `approve_wait` is returned as running; it
        // finishes in the background and the caller looks it up later.
        let me = self.clone();
        let by = by.to_string();
        let running = run.clone();
        let task = tokio::spawn(async move { me.finish(run, &by).await });
        match tokio::time::timeout(self.approve_wait, task).await {
            Ok(joined) => joined
                .map_err(|e| RespondError::Internal(format!("the response task stopped: {e}")))?,
            Err(_) => Ok(running),
        }
    }

    async fn finish(&self, run: Run, by: &str) -> Result<Run> {
        let results = match self.playbooks.iter().find(|p| p.name == run.playbook) {
            None => vec![result(
                "playbook",
                false,
                "this playbook is no longer in the config".into(),
            )],
            Some(p) => match self.find_alert(&run.alert_id) {
                Err(e) => vec![result("alert", false, e.to_string())],
                Ok(entry) => self.execute(&run.id, p, &entry.alert, by).await,
            },
        };
        let done = completed(run, results);
        let stored = self.store(&done);
        // The steps have run: audit them even if storing the results failed.
        (self.finished)(&done);
        stored.map(|_| done)
    }

    /// Stores a finished run's results. A run that is no longer in the list
    /// is put back rather than lost.
    #[cfg(test)]
    fn record(&self, run: Run, results: Vec<StepResult>) -> Result<Run> {
        let done = completed(run, results);
        self.store(&done)?;
        Ok(done)
    }

    fn store(&self, run: &Run) -> Result<()> {
        self.db.update(|db| {
            match db.runs.iter_mut().find(|r| r.id == run.id) {
                Some(r) => {
                    r.results = run.results.clone();
                    r.doing = None;
                    r.status = run.status;
                }
                None => db.runs.push(run.clone()),
            }
            Ok::<_, RespondError>(())
        })??;
        Ok(())
    }

    /// Saves what is done and what starts now, so that a crash leaves on
    /// record which step it cut off.
    fn starting(&self, run_id: &str, step: &str, done: &[StepResult]) -> Result<()> {
        self.db.update(|db| {
            if let Some(r) = db.runs.iter_mut().find(|r| r.id == run_id) {
                r.results = done.to_vec();
                r.doing = Some(step.to_string());
            }
            Ok::<_, RespondError>(())
        })?
    }

    /// Reads show no proposal as open that is past its time. A failed write
    /// does not fail the read: approving tries again, and refuses.
    fn expire_or_log(&self) {
        if let Err(e) = self.expire() {
            tracing::warn!(error = %e, "expiring old response proposals");
        }
    }

    /// Pending runs nobody decided on in time expire.
    fn expire(&self) -> Result<()> {
        let cutoff = Utc::now() - self.pending_ttl;
        let late = |r: &Run| r.status == RunStatus::Pending && r.proposed < cutoff;
        if !self.db.read(|db| db.runs.iter().any(late)) {
            return Ok(());
        }
        let days = self.pending_ttl.num_days();
        self.db.update(|db| {
            for r in db.runs.iter_mut().filter(|r| late(r)) {
                r.status = RunStatus::Expired;
                r.reason = Some(format!("not decided within {days} days"));
            }
            Ok::<_, RespondError>(())
        })??;
        Ok(())
    }

    async fn execute(&self, run_id: &str, p: &Playbook, a: &Alert, by: &str) -> Vec<StepResult> {
        let mut out = Vec::new();
        // Enrichment normally ran at proposal; a run proposed before
        // `[enrich]` was set, or whose lookups never ran, gets it now.
        let findings = match self.enrich_run(run_id).await {
            Ok(r) => r.enrichment,
            Err(_) => Vec::new(),
        };
        for ps in &p.steps {
            let step = &ps.step;
            if let Some(c) = &ps.when
                && !c.holds(a, &findings)
            {
                out.push(result(
                    &step.describe(),
                    true,
                    format!("skipped: `{}` is not true", c.text()),
                ));
                continue;
            }
            // The steps before this one and the lookups took their time.
            if let Err(why) = self.still_stands(a) {
                out.push(result(
                    &step.describe(),
                    false,
                    format!("not started: {why}"),
                ));
                break;
            }
            if let Err(e) = self.starting(run_id, &step.describe(), &out) {
                out.push(result(
                    &step.describe(),
                    false,
                    format!("not started, because its start could not be saved: {e}"),
                ));
                break;
            }
            let (ok, detail) = match step {
                Step::Enrich { providers } => {
                    if self.enricher.is_none() {
                        (
                            false,
                            "no [enrich] providers are set up on this server".to_string(),
                        )
                    } else {
                        let mine: Vec<Finding> = findings
                            .iter()
                            .filter(|f| providers.is_empty() || providers.contains(&f.provider))
                            .cloned()
                            .collect();
                        let n = mine.iter().filter(|f| f.found).count();
                        match self.cases.alert(&a.id).map(|i| i.triage.case_id) {
                            Ok(Some(case_id)) => {
                                let tags: Vec<(String, String, Vec<String>)> = mine
                                    .iter()
                                    .filter(|f| !f.tags.is_empty())
                                    .map(|f| (f.kind.clone(), f.value.clone(), f.tags.clone()))
                                    .collect();
                                let text = enrich::comment(&p.name, &mine);
                                match self.cases.tag_observables(
                                    &case_id,
                                    &tags,
                                    text.as_deref(),
                                    by,
                                ) {
                                    Ok(_) => (
                                        true,
                                        format!(
                                            "{} lookups, {n} with findings; added to case {case_id}",
                                            mine.len()
                                        ),
                                    ),
                                    Err(e) => (false, e.to_string()),
                                }
                            }
                            Ok(None) => (
                                true,
                                format!(
                                    "{} lookups, {n} with findings; the alert is in no case",
                                    mine.len()
                                ),
                            ),
                            Err(e) => (false, e.to_string()),
                        }
                    }
                }
                Step::Notify { channel } => match self.channels.get(channel) {
                    None => (false, format!("no channel named `{channel}`")),
                    Some(n) => {
                        let mut sent = a.clone();
                        sent.description = Some(match &a.description {
                            Some(d) => format!("Playbook {} (approved by {by}). {d}", p.name),
                            None => format!("Playbook {} (approved by {by}).", p.name),
                        });
                        let (d, perhaps) =
                            soc_notify::deliver_once(n.as_ref(), &sent, &self.retry).await;
                        let why = d.error.unwrap_or_else(|| "not delivered".into());
                        if perhaps {
                            out.push(unknown(
                                &step.describe(),
                                format!("{why}; look at the channel before sending it again"),
                            ));
                            break;
                        }
                        match d.ok {
                            true => (true, format!("sent after {} attempt(s)", d.attempts)),
                            false => (false, why),
                        }
                    }
                },
                Step::OpenCase { title } => match self.cases.alert(&a.id) {
                    Err(e) => (false, e.to_string()),
                    Ok(item) if item.triage.case_id.is_some() => (
                        true,
                        format!(
                            "already in case {}",
                            item.triage.case_id.unwrap_or_default()
                        ),
                    ),
                    Ok(_) => {
                        let n = NewCase {
                            title: fill(title.as_deref().unwrap_or("{rule_name}"), a),
                            description: format!("Opened by playbook {}.", p.name),
                            severity: None,
                            assignee: None,
                            alert_ids: vec![a.id.clone()],
                        };
                        match self.cases.create_case(n, by) {
                            Ok(c) => (true, format!("opened case {}", c.id)),
                            Err(e) => (false, e.to_string()),
                        }
                    }
                },
                Step::Run { name, params } => match self.actions.get(name) {
                    None => (false, format!("no action named `{name}` in [[actions]]")),
                    Some(action) => {
                        let input = external::RunInput {
                            run_id,
                            playbook: &p.name,
                            approved_by: by,
                            params: fill_params(params, a),
                            alert: a,
                        };
                        match action.run(&input, &self.secrets).await {
                            Ended::Done(d) => (true, d),
                            Ended::Failed(d) => (false, d),
                            Ended::Unknown(d) => {
                                out.push(unknown(&step.describe(), d));
                                break;
                            }
                        }
                    }
                },
                Step::CaseComment { text } => {
                    match self.cases.alert(&a.id).map(|i| i.triage.case_id) {
                        Err(e) => (false, e.to_string()),
                        Ok(None) => (
                            false,
                            "the alert is in no case; put an open_case step first".into(),
                        ),
                        Ok(Some(case_id)) => {
                            let text = format!("[playbook {}] {}", p.name, fill(text, a));
                            match self.cases.comment(&case_id, &text, by) {
                                Ok(_) => (true, format!("commented on case {case_id}")),
                                Err(e) => (false, e.to_string()),
                            }
                        }
                    }
                }
            };
            let failed = !ok;
            out.push(result(&step.describe(), ok, detail));
            if failed {
                break;
            }
        }
        out
    }

    /// Scans for new alerts every `every` until `shutdown`.
    pub async fn watch(self, every: Duration, shutdown: CancellationToken) {
        let mut tick = tokio::time::interval(every);
        loop {
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tick.tick() => {
                    // Reading the history file blocks; keep it off the runtime.
                    let me = self.clone();
                    match tokio::task::spawn_blocking(move || me.scan()).await {
                        Ok(Err(e)) => tracing::warn!(error = %e, "looking for alerts to respond to"),
                        Err(e) => tracing::warn!(error = %e, "alert scan stopped"),
                        Ok(Ok(proposed)) => {
                            // Read-only lookups run before anyone approves.
                            for r in proposed {
                                if let Err(e) = self.enrich_run(&r.id).await {
                                    tracing::warn!(error = %e, run = %r.id, "enrichment failed");
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

/// A run with its step results and final status.
fn completed(mut run: Run, results: Vec<StepResult>) -> Run {
    run.doing = None;
    run.status = if results.iter().any(|r| r.unknown) {
        RunStatus::Unknown
    } else if results.iter().all(|r| r.ok) {
        RunStatus::Done
    } else {
        RunStatus::Failed
    };
    run.results = results;
    run
}

fn result(step: &str, ok: bool, detail: String) -> StepResult {
    StepResult {
        step: step.to_string(),
        ok,
        unknown: false,
        detail,
        at: Utc::now(),
    }
}

/// A step that was cut off.
fn unknown(step: &str, detail: String) -> StepResult {
    StepResult {
        unknown: true,
        ..result(step, false, detail)
    }
}

fn log_proposed(runs: &[Run]) {
    for r in runs {
        tracing::info!(playbook = %r.playbook, alert = %r.alert_id, "response proposed; waiting for approval");
    }
}

/// Keeps every pending or running run and the newest others.
fn prune(runs: &mut Vec<Run>) {
    if runs.len() <= KEEP_RUNS {
        return;
    }
    runs.sort_by_key(|r| std::cmp::Reverse(r.proposed));
    let mut kept = 0;
    runs.retain(|r| {
        kept += 1;
        matches!(r.status, RunStatus::Pending | RunStatus::Running) || kept <= KEEP_RUNS
    });
}

/// Fills `{rule_name}`, `{severity}`, `{alert_id}`, `{row_count}`, `{fired_at}`.
/// A step's params with the placeholders filled.
fn fill_params(params: &BTreeMap<String, String>, a: &Alert) -> BTreeMap<String, String> {
    params
        .iter()
        .map(|(k, v)| (k.clone(), fill(v, a)))
        .collect()
}

pub fn fill(template: &str, a: &Alert) -> String {
    let vars: BTreeMap<&str, String> = BTreeMap::from([
        ("{rule_name}", a.rule_name.clone()),
        ("{severity}", format!("{:?}", a.severity).to_lowercase()),
        ("{alert_id}", a.id.clone()),
        ("{row_count}", a.row_count.to_string()),
        (
            "{fired_at}",
            a.fired_at.format("%Y-%m-%d %H:%M UTC").to_string(),
        ),
    ]);
    let mut s = template.to_string();
    for (k, v) in vars {
        s = s.replace(k, &v);
    }
    s
}

/// A JSON file holding a value, written atomically (temp file, then rename).
#[derive(Clone)]
struct JsonFile<T> {
    path: Option<PathBuf>,
    value: Arc<Mutex<T>>,
}

impl<T: Serialize + DeserializeOwned + Default + Clone> JsonFile<T> {
    fn open(path: PathBuf) -> std::io::Result<Self> {
        let value = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).map_err(std::io::Error::other)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => T::default(),
            Err(e) => return Err(e),
        };
        Ok(Self {
            path: Some(path),
            value: Arc::new(Mutex::new(value)),
        })
    }

    fn in_memory() -> Self {
        Self {
            path: None,
            value: Arc::default(),
        }
    }

    fn get(&self) -> T {
        self.read(T::clone)
    }

    fn read<R>(&self, f: impl FnOnce(&T) -> R) -> R {
        f(&self.value.lock().expect("json file lock"))
    }

    /// Changes the value and saves it; kept only if `f` and the write succeed.
    fn update<R, E>(
        &self,
        f: impl FnOnce(&mut T) -> std::result::Result<R, E>,
    ) -> std::io::Result<std::result::Result<R, E>> {
        let mut g = self.value.lock().expect("json file lock");
        let mut next = g.clone();
        let r = match f(&mut next) {
            Ok(r) => r,
            Err(e) => return Ok(Err(e)),
        };
        if let Some(path) = &self.path {
            soc_files::replace(
                path,
                &serde_json::to_vec_pretty(&next).map_err(std::io::Error::other)?,
            )?;
        }
        *g = next;
        Ok(Ok(r))
    }
}
