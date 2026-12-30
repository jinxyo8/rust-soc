//! Detection, phase 1: scheduled-query alert rules.
//!
//! A rule is checked SQL that runs on a schedule. When it returns more rows
//! than the rule's threshold, an [`Alert`] goes to the rule's channels
//! (see `soc-notify`) and into the alert history.
//!
//! ## Windows: each event checked once
//!
//! A rule can use two placeholders, replaced on every run:
//!
//! - `$window_start`: where the previous run's window ended;
//! - `$window_end`: now, minus a short settle delay.
//!
//! Filtering `received_time >= $window_start AND received_time < $window_end`
//! looks at every newly arrived event exactly once, with no gaps or overlaps,
//! across restarts and for logs that arrive late (bucket logs often lag by
//! minutes). The settle delay leaves time for events the WAL accepted to
//! reach storage, and with [`DetectOptions::stored_through`] set (the server
//! sets it) `$window_end` also never passes the point the pipeline has
//! stored: while the store is slow or down, windowed rules wait
//! ([`Outcome::Waiting`]) instead of closing windows over events that are
//! not stored yet. Rules still need a bound on `time`, like every query.
//!
//! A fired alert goes into the history before it is delivered, so triage
//! and the responder start without waiting for slow channels; the delivery
//! results are added when they are known.
//!
//! Without placeholders a rule is a plain lookback search, such as
//! `time > now() - INTERVAL '15 minutes'`; use `throttle_secs` to avoid
//! repeated alerts for the same events.

pub mod entity;
pub mod history;
pub mod retrohunt;
pub mod rules;
pub mod terms;
pub mod versions;

use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;
use soc_notify::{Alert, Channels, Delivery, MAX_SAMPLE_ROWS, RetryPolicy, deliver};
use soc_query::{QueryEngine, QueryError, QueryOutput};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

pub use history::{
    AlertHead, AlertHistory, EvidenceNote, HistoryEntry, HistoryPos, KeptAlerts, merge_rows,
};
pub use retrohunt::{HuntRun, HuntState, Retrohunts};
pub use rules::{
    AlertRule, EntitySeen, ExportedRule, ImportAction, ImportItem, ImportReport, NewTerms,
    RuleInput, RuleMode, RuleState,
};
use rules::{MAX_INTERVAL_SECS, MAX_THROTTLE_SECS, MIN_INTERVAL_SECS, Rules, States};
pub use terms::TermStore;
pub use versions::{Change, Definition, RuleVersion, Versions};

pub const WINDOW_START: &str = "$window_start";
pub const WINDOW_END: &str = "$window_end";
/// The delivery error shown while an alert is still being delivered.
pub const DELIVERING: &str = "delivering";

#[derive(Debug, thiserror::Error)]
pub enum DetectError {
    #[error("{0}")]
    Invalid(String),
    #[error(transparent)]
    Query(#[from] QueryError),
    #[error("no alert rule with id {0}")]
    NotFound(String),
    /// A run could not read all of its input.
    #[error("{0}")]
    Incomplete(String),
    #[error("saving alert rules: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, DetectError>;

#[derive(Debug, Clone)]
pub struct DetectOptions {
    /// How often the scheduler looks for due rules.
    pub tick: Duration,
    /// `$window_end` is this far behind now, so stored data has settled.
    pub settle: Duration,
    /// A rule that was down longer than this resumes from `now - max_catch_up`.
    pub max_catch_up: Duration,
    pub retry: RetryPolicy,
    /// How far the store is complete. When set, `$window_end` never passes
    /// it (minus `settle`), so a window does not close over events that the
    /// WAL accepted but the pipeline has not stored yet (a slow or failing
    /// store). `None` trusts `settle` alone.
    pub stored_through: Option<StoredThrough>,
    /// The most events a correlation rule reads in one run. Its query is
    /// read in pages of the query row limit until every event is in; with
    /// more than this, it reads its window in shorter parts. A partial input
    /// could miss groups without anyone knowing, so a part of ten seconds
    /// that still has more is not evaluated, and an alert says so.
    pub max_correlation_events: usize,
    /// The most rows one run of another rule reads. Past it the run's
    /// alerts are marked truncated.
    pub max_rule_rows: usize,
    /// The most alerts one run of a single-event rule raises, one per
    /// entity; past it the other entities share one summary alert
    /// (ADR 0031). 0 means no limit.
    pub max_entity_alerts: usize,
    /// When a run raises several alerts, each channel gets one digest of
    /// them instead of one message per alert.
    pub digest: bool,
    /// What the inventory says about an alert's entity (ADR 0033), added
    /// to the alert as it fires. `None`: no inventory.
    pub context: Option<EntityLookup>,
    /// Fills placeholders that depend on data outside the rule, such as
    /// threat-intel matches (ADR 0034), before each run.
    pub expander: Option<Expander>,
}

/// Fills placeholders in a rule's SQL that only a run can fill, such as
/// the threat-intel indicators seen in the run's window (ADR 0034).
#[async_trait::async_trait]
pub trait SqlExpander: Send + Sync {
    /// Whether `sql` has placeholders this expander fills.
    fn handles(&self, sql: &str) -> bool;
    /// `sql` with its placeholders replaced by constants that match
    /// nothing, for checking a rule when it is saved.
    fn placeholders(&self, sql: &str) -> String;
    /// Fills the placeholders for one run whose window is `from` to `to`
    /// (`$window_start` and `$window_end` are already filled). An error
    /// fails the run, which keeps its window and tries again.
    async fn expand(
        &self,
        engine: &QueryEngine,
        rule_id: &str,
        sql: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> std::result::Result<Expanded, String>;
    /// The run that used `token` saved its alerts and state.
    fn committed(&self, _token: u64) {}
}

/// A rule's SQL with its placeholders filled.
#[derive(Debug, Clone)]
pub struct Expanded {
    pub sql: String,
    /// Passed back to [`SqlExpander::committed`] once the run is saved.
    pub token: Option<u64>,
}

/// A shared [`SqlExpander`].
#[derive(Clone)]
pub struct Expander(pub Arc<dyn SqlExpander>);

impl std::fmt::Debug for Expander {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Expander")
    }
}

/// Looks an entity (`host:web01`) up in the asset and identity inventory.
#[derive(Clone)]
pub struct EntityLookup(Arc<LookupFn>);

type LookupFn = dyn Fn(&str) -> Option<soc_notify::EntityContext> + Send + Sync;

impl EntityLookup {
    pub fn new(
        f: impl Fn(&str) -> Option<soc_notify::EntityContext> + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(f))
    }

    pub fn get(&self, entity: &str) -> Option<soc_notify::EntityContext> {
        (self.0)(entity)
    }
}

impl std::fmt::Debug for EntityLookup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EntityLookup")
    }
}

/// The default [`DetectOptions::max_correlation_events`].
pub const MAX_CORRELATION_EVENTS: usize = 250_000;

/// The default [`DetectOptions::max_rule_rows`].
pub const MAX_RULE_ROWS: usize = 100_000;

/// A window with too many events to read is halved until it fits, down to
/// this length.
const MIN_PIECE: chrono::Duration = chrono::Duration::seconds(10);

/// How many parts of a window one rule reads before the other due rules
/// have their turn.
const PIECES_PER_TURN: usize = 8;

/// Stands for "this rule was not evaluated" among a rule's entities.
const NOT_EVALUATED: &str = "\u{1f}not-evaluated";

/// Whether a rule looks at a window that can be read in parts.
fn splits_window(rule: &AlertRule) -> bool {
    rule.sql.contains(WINDOW_START) && rule.sql.contains(WINDOW_END)
}

/// What [`AlertService::fire`] needs to know of a run, should it fail.
struct Run {
    /// The rule's state before it.
    before: RuleState,
    now: DateTime<Utc>,
    from: DateTime<Utc>,
    uses_window: bool,
}

/// How a run's query is to be answered.
enum Read {
    Rows(QueryOutput),
    /// More than one run can read: only a shorter window helps.
    TooMany,
}

impl Default for DetectOptions {
    fn default() -> Self {
        Self {
            tick: Duration::from_secs(10),
            settle: Duration::from_secs(60),
            max_catch_up: Duration::from_secs(86_400),
            retry: RetryPolicy::default(),
            stored_through: None,
            max_correlation_events: MAX_CORRELATION_EVENTS,
            max_rule_rows: MAX_RULE_ROWS,
            max_entity_alerts: MAX_ENTITY_ALERTS,
            digest: true,
            context: None,
            expander: None,
        }
    }
}

/// Reports the time up to which every received event is in the store, or
/// `None` while that is not known yet (the pipeline has not caught up since
/// start). The server wires it to the pipeline.
#[derive(Clone)]
pub struct StoredThrough(Arc<dyn Fn() -> Option<DateTime<Utc>> + Send + Sync>);

impl StoredThrough {
    pub fn new(f: impl Fn() -> Option<DateTime<Utc>> + Send + Sync + 'static) -> Self {
        Self(Arc::new(f))
    }

    pub fn get(&self) -> Option<DateTime<Utc>> {
        (self.0)()
    }
}

impl std::fmt::Debug for StoredThrough {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("StoredThrough").field(&self.get()).finish()
    }
}

/// A rule with its run state, as the API shows it.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
pub struct RuleView {
    #[serde(flatten)]
    pub rule: AlertRule,
    /// Where the rule's windows stand, its last run and its errors.
    #[schema(value_type = Object)]
    pub state: RuleState,
    /// For a first-seen rule: how many keys it remembers (ADR 0038).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seen_keys: Option<usize>,
}

/// A rule defined outside the API (for example by a Sigma file).
#[derive(Debug, Clone)]
pub struct ManagedRule {
    /// Stable id, e.g. the Sigma rule's id.
    pub id: String,
    /// Where it comes from; also the prefix `sync_managed` matches on.
    pub origin: String,
    pub name: String,
    pub description: Option<String>,
    pub sql: String,
    pub severity: soc_notify::Severity,
    pub interval_secs: u64,
    pub channels: Vec<String>,
    pub throttle_secs: u64,
    /// Whether a rule seen for the first time starts enabled.
    pub enabled_when_new: bool,
    /// Set for Sigma correlation rules.
    pub correlation: Option<soc_sigma::correlation::Plan>,
    /// See [`AlertRule::group_by`]; a Sigma rule's `group-by` key.
    pub group_by: Option<Vec<String>>,
    /// See [`AlertRule::attack`].
    pub attack: Vec<String>,
    /// See [`AlertRule::tags`].
    pub tags: Vec<String>,
    /// See [`AlertRule::source_types`].
    pub source_types: Vec<String>,
    /// The mode the source asks for (a Sigma rule's `status`, see
    /// `[detections] experimental`); an analyst's choice
    /// ([`AlertRule::mode_override`]) wins.
    pub mode: RuleMode,
    /// See [`AlertRule::new_terms`]; a Sigma rule's `x-rust-soc: new_terms`.
    pub new_terms: Option<NewTerms>,
}

/// What `sync_managed` did.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SyncReport {
    pub added: usize,
    pub updated: usize,
    pub removed: usize,
    /// (origin, reason) for rules that were skipped.
    pub failed: Vec<(String, String)>,
}

/// Result of a dry run: what the rule would do now, without notifying.
#[derive(Debug, Clone, Serialize)]
pub struct TestResult {
    pub would_fire: bool,
    pub row_count: usize,
    pub truncated: bool,
    pub columns: Vec<String>,
    pub rows: Vec<Vec<serde_json::Value>>,
    /// The SQL that ran, with placeholders filled in.
    pub sql: String,
    pub elapsed_ms: u64,
}

/// What one scheduled evaluation did.
#[derive(Debug, Clone, PartialEq)]
pub enum Outcome {
    NoMatch {
        rows: usize,
    },
    Fired {
        alert_id: String,
        deliveries: Vec<Delivery>,
        /// Further alerts the same run raised: a correlation raises one per
        /// group (and burst) that met it.
        also: Vec<String>,
    },
    Suppressed {
        rows: usize,
    },
    /// The store is behind (see [`DetectOptions::stored_through`]); the
    /// window did not move and the rule runs again on the next tick.
    Waiting,
    Error(String),
}

/// Rules, their state, the scheduler and the history.
#[derive(Clone)]
pub struct AlertService {
    engine: QueryEngine,
    channels: Channels,
    rules: Rules,
    states: States,
    history: AlertHistory,
    versions: Versions,
    terms: TermStore,
    opts: DetectOptions,
    /// When this service was made, by the engine's clock: a rule is not
    /// called behind before it had three intervals to catch up.
    started: DateTime<Utc>,
    outbox: Outbox,
}

/// Alerts on their way to their channels, sent by a task of their own while
/// [`AlertService::run`] runs, so a channel that does not answer holds up no
/// rule. They are in the history as "delivering" before they come here.
#[derive(Clone, Default)]
struct Outbox {
    queue: Arc<std::sync::OnceLock<Queue>>,
    /// Alerts queued or being sent: a run that is repeated must not send
    /// them a second time.
    ids: Arc<std::sync::Mutex<std::collections::HashSet<String>>>,
}

type Queue = tokio::sync::mpsc::Sender<Vec<Pending>>;

/// Runs whose alerts wait to be sent at most; past it the rules wait.
const MAX_QUEUED: usize = 1000;
/// Runs whose alerts are sent at a time.
const MAX_SENDING: usize = 32;
/// Time to finish sending at a stop. The rest goes out at the next start.
const SEND_AT_STOP: Duration = Duration::from_millis(if cfg!(test) { 200 } else { 10_000 });

impl AlertService {
    /// Rules, state and history live in `dir`.
    pub fn open(
        engine: QueryEngine,
        channels: Channels,
        dir: &std::path::Path,
        opts: DetectOptions,
    ) -> Result<Self> {
        let s = Self {
            channels,
            rules: Rules::open(dir.join("alert_rules.json"))?,
            states: States::open(dir.join("alert_state.json"))?,
            history: AlertHistory::open(dir.join("alert_history.jsonl")),
            versions: Versions::open(dir.join("rule_versions.jsonl"))?,
            terms: TermStore::open(dir.join("first_seen.jsonl"))?,
            opts,
            started: engine.now(),
            outbox: Outbox::default(),
            engine,
        };
        s.baseline_versions()?;
        Ok(s)
    }

    /// Rules saved before versions were kept become version 1.
    fn baseline_versions(&self) -> Result<()> {
        let records = self.rules.update(|v| {
            let mut out = Vec::new();
            for r in v.iter_mut().filter(|r| r.version == 0) {
                r.version = 1;
                out.push(versions::record(r, "rust-soc", Change::Existing, None));
            }
            out
        })?;
        self.versions.append(records)?;
        Ok(())
    }

    /// A rule's versions, oldest first.
    pub fn versions(&self, id: &str) -> Result<Vec<RuleVersion>> {
        self.get(id)?;
        Ok(self.versions.of(id))
    }

    pub fn in_memory(engine: QueryEngine, channels: Channels, opts: DetectOptions) -> Self {
        Self {
            channels,
            rules: Rules::in_memory(),
            states: States::in_memory(),
            history: AlertHistory::in_memory(),
            versions: Versions::in_memory(),
            terms: TermStore::in_memory(),
            opts,
            started: engine.now(),
            outbox: Outbox::default(),
            engine,
        }
    }

    pub fn channels(&self) -> &Channels {
        &self.channels
    }

    pub fn history(&self) -> &AlertHistory {
        &self.history
    }

    pub fn list(&self) -> Vec<RuleView> {
        let states = self.states.get();
        self.rules
            .get()
            .into_iter()
            .map(|r| RuleView {
                state: states.get(&r.id).cloned().unwrap_or_default(),
                first_seen_keys: r.new_terms.as_ref().map(|_| self.terms.count(&r.id)),
                rule: r,
            })
            .collect()
    }

    pub fn get(&self, id: &str) -> Result<RuleView> {
        self.list()
            .into_iter()
            .find(|v| v.rule.id == id)
            .ok_or_else(|| DetectError::NotFound(id.into()))
    }

    /// Checks the input: limits, known channels, and SQL that passes the query guard.
    async fn validate(&self, i: &RuleInput) -> Result<String> {
        if i.name.trim().is_empty() {
            return Err(DetectError::Invalid("name is required".into()));
        }
        if !(MIN_INTERVAL_SECS..=MAX_INTERVAL_SECS).contains(&i.interval_secs) {
            return Err(DetectError::Invalid(format!(
                "interval_secs must be between {MIN_INTERVAL_SECS} and {MAX_INTERVAL_SECS}"
            )));
        }
        if let Some(g) = &i.group_by {
            entity::check_group_by(g).map_err(DetectError::Invalid)?;
        }
        if i.throttle_secs > MAX_THROTTLE_SECS {
            return Err(DetectError::Invalid(format!(
                "throttle_secs may be at most {MAX_THROTTLE_SECS}"
            )));
        }
        for c in &i.channels {
            if !self.channels.contains(c) {
                return Err(DetectError::Invalid(format!(
                    "no notification channel named `{c}`"
                )));
            }
        }
        let has_start = i.sql.contains(WINDOW_START);
        if has_start != i.sql.contains(WINDOW_END) {
            return Err(DetectError::Invalid(format!(
                "use both {WINDOW_START} and {WINDOW_END}, or neither"
            )));
        }
        if let Some(nt) = &i.new_terms {
            self.check_new_terms(nt, &i.sql, false)
                .map_err(DetectError::Invalid)?;
        }
        // Check with a sample window so placeholders do not trip the parser.
        let now = Utc::now();
        let sample = self.placeholders(fill_window(
            &i.sql,
            now - chrono::Duration::seconds(i.interval_secs as i64),
            now,
        ));
        self.engine.check(&sample).await?;
        Ok(i.sql.trim().trim_end_matches(';').trim().to_string())
    }

    /// Checks a first-seen rule's key and window (ADR 0038).
    fn check_new_terms(
        &self,
        nt: &NewTerms,
        sql: &str,
        correlation: bool,
    ) -> std::result::Result<(), String> {
        if correlation {
            return Err("a correlation cannot be a first-seen (new_terms) rule".into());
        }
        if nt.fields.is_empty() || nt.fields.len() > rules::MAX_TERM_FIELDS {
            return Err(format!(
                "new_terms needs 1 to {} fields",
                rules::MAX_TERM_FIELDS
            ));
        }
        for (n, f) in nt.fields.iter().enumerate() {
            let ok = !f.is_empty()
                && f.len() <= 64
                && f.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            if !ok {
                return Err(format!(
                    "new_terms field `{f}` must be a result column name (letters, digits, _)"
                ));
            }
            if nt.fields[..n].contains(f) {
                return Err(format!("new_terms names field `{f}` twice"));
            }
        }
        let max =
            ((self.engine.limits().max_range.as_secs() / 86_400).saturating_sub(1) as u32).max(1);
        if nt.history_days == 0 || nt.history_days > max {
            return Err(format!(
                "new_terms history_days must be 1 to {max} ([query] max_range_days minus one)"
            ));
        }
        if !sql.contains(WINDOW_START) {
            return Err(format!(
                "a first-seen rule reads each window once: its SQL needs {WINDOW_START} and {WINDOW_END}"
            ));
        }
        Ok(())
    }

    pub async fn create(&self, i: RuleInput) -> Result<AlertRule> {
        self.create_as(i, "api").await
    }

    /// [`create`](Self::create), recording who made it.
    pub async fn create_as(&self, i: RuleInput, by: &str) -> Result<AlertRule> {
        self.create_with(None, i, by).await
    }

    /// Creates a rule with `id` when given (an import keeps ids).
    async fn create_with(&self, id: Option<String>, i: RuleInput, by: &str) -> Result<AlertRule> {
        let sql = self.validate(&i).await?;
        let attack = soc_coverage::normalize_attack(&i.attack, soc_coverage::Matrix::bundled())
            .map_err(DetectError::Invalid)?;
        let now = Utc::now();
        let rule = AlertRule {
            id: id.unwrap_or_else(|| uuid::Uuid::now_v7().to_string()),
            name: i.name.trim().to_string(),
            description: i.description,
            sql,
            interval_secs: i.interval_secs,
            threshold: i.threshold,
            severity: i.severity,
            channels: i.channels,
            throttle_secs: i.throttle_secs,
            enabled: i.enabled,
            created: now,
            updated: now,
            origin: None,
            correlation: None,
            group_by: i.group_by,
            attack,
            tags: clean_tags(i.tags),
            source_types: clean_tags(i.source_types),
            mode: i.mode.unwrap_or_default(),
            mode_override: None,
            version: 1,
            new_terms: i.new_terms,
        };
        let r = rule.clone();
        self.rules.update(|v| v.push(r))?;
        self.save_versions(vec![versions::record(&rule, by, Change::Created, None)]);
        Ok(rule)
    }

    /// Versions are a record, not the rule itself: a failed write is
    /// logged and the change stands.
    fn save_versions(&self, v: Vec<RuleVersion>) {
        if let Err(e) = self.versions.append(v) {
            tracing::error!(error = %e, "saving rule versions");
        }
    }

    /// Replaces a rule's settings. Its run state (and window position) is kept.
    pub async fn replace(&self, id: &str, i: RuleInput) -> Result<AlertRule> {
        self.replace_as(id, i, "api").await
    }

    /// [`replace`](Self::replace), recording who changed it.
    pub async fn replace_as(&self, id: &str, i: RuleInput, by: &str) -> Result<AlertRule> {
        self.replace_with(id, i, by, Change::Updated, None).await
    }

    async fn replace_with(
        &self,
        id: &str,
        i: RuleInput,
        by: &str,
        change: Change,
        restored_from: Option<u64>,
    ) -> Result<AlertRule> {
        self.refuse_managed(id, "changed")?;
        let sql = self.validate(&i).await?;
        let attack = soc_coverage::normalize_attack(&i.attack, soc_coverage::Matrix::bundled())
            .map_err(DetectError::Invalid)?;
        let mut terms_changed = false;
        let out = self
            .rules
            .update(|v| {
                let r = v.iter_mut().find(|r| r.id == id)?;
                let old = versions::Definition::of(r);
                r.name = i.name.trim().to_string();
                r.description = i.description;
                r.sql = sql;
                r.interval_secs = i.interval_secs;
                r.threshold = i.threshold;
                r.severity = i.severity;
                r.channels = i.channels;
                r.throttle_secs = i.throttle_secs;
                r.enabled = i.enabled;
                r.group_by = i.group_by;
                r.attack = attack;
                r.tags = clean_tags(i.tags);
                r.source_types = clean_tags(i.source_types);
                r.mode = i.mode.unwrap_or(r.mode);
                if r.new_terms != i.new_terms {
                    terms_changed = true;
                    r.new_terms = i.new_terms;
                }
                let before = r.version;
                if versions::Definition::of(r) != old {
                    r.version = before.max(1) + 1;
                }
                r.updated = Utc::now();
                Some((r.clone(), r.version != before))
            })?
            .ok_or_else(|| DetectError::NotFound(id.into()))
            .map(|(r, bumped)| {
                if bumped {
                    self.save_versions(vec![versions::record(&r, by, change, restored_from)]);
                }
                r
            })?;
        if terms_changed {
            self.reset_terms(std::slice::from_ref(&out.id))?;
        }
        Ok(out)
    }

    /// A first-seen rule whose key changed starts its memory again, with a
    /// fresh warm-up (ADR 0038).
    fn reset_terms(&self, ids: &[String]) -> Result<()> {
        for id in ids {
            self.terms.forget(id)?;
        }
        self.states.update(|s| {
            for id in ids {
                if let Some(st) = s.get_mut(id) {
                    st.terms_from = None;
                }
            }
        })?;
        Ok(())
    }

    /// Brings back an earlier version of a custom rule, as a new version.
    /// Managed rules change through their file.
    pub async fn restore(&self, id: &str, version: u64, by: &str) -> Result<AlertRule> {
        self.refuse_managed(id, "restored")?;
        let cur = self.get(id)?.rule;
        let v = self
            .versions
            .get(id, version)
            .ok_or_else(|| DetectError::Invalid(format!("rule {id} has no version {version}")))?;
        let d = v.definition;
        let i = RuleInput {
            name: d.name,
            description: d.description,
            sql: d.sql,
            interval_secs: d.interval_secs,
            threshold: d.threshold,
            severity: d.severity,
            channels: d.channels,
            throttle_secs: d.throttle_secs,
            enabled: cur.enabled,
            group_by: d.group_by,
            attack: d.attack,
            tags: d.tags,
            source_types: d.source_types,
            mode: Some(d.mode),
            new_terms: d.new_terms,
        };
        self.replace_with(id, i, by, Change::Restored, Some(version))
            .await
    }

    /// Puts a rule in test or live mode. For a managed rule the choice is
    /// kept across syncs (promoting an experimental Sigma rule). A decoy
    /// stays live: test mode would silence it as switching it off would.
    pub fn set_mode(&self, id: &str, mode: RuleMode, by: &str) -> Result<AlertRule> {
        if mode == RuleMode::Test && self.is_decoy(id) {
            return Err(DetectError::Invalid(
                "a decoy cannot be put in test mode; remove it from [decoys] in the config".into(),
            ));
        }
        let (r, bumped) = self
            .rules
            .update(|v| {
                let r = v.iter_mut().find(|r| r.id == id)?;
                if r.origin.is_some() {
                    r.mode_override = Some(mode);
                }
                let bumped = r.mode != mode;
                if bumped {
                    r.mode = mode;
                    r.version = r.version.max(1) + 1;
                    r.updated = Utc::now();
                }
                Some((r.clone(), bumped))
            })?
            .ok_or_else(|| DetectError::NotFound(id.into()))?;
        if bumped {
            self.save_versions(vec![versions::record(&r, by, Change::Mode, None)]);
        }
        Ok(r)
    }

    /// The custom rules (made through the API, not from Sigma files, decoys
    /// or other managed sources), for `rules export`.
    pub fn export(&self) -> Vec<rules::ExportedRule> {
        self.rules
            .get()
            .iter()
            .filter(|r| r.origin.is_none())
            .map(rules::ExportedRule::from)
            .collect()
    }

    /// Checks each rule and says what importing it would do: create (with
    /// its id when given), update the custom rule with its id, or nothing.
    /// With `apply` and no errors, does it; otherwise changes nothing.
    /// Managed rules stay file-driven: an id of one is an error.
    pub async fn import(
        &self,
        input: Vec<rules::ExportedRule>,
        apply: bool,
        by: &str,
    ) -> Result<rules::ImportReport> {
        use rules::{ImportAction, ImportItem};
        if input.len() > rules::MAX_IMPORT {
            return Err(DetectError::Invalid(format!(
                "at most {} rules in one import",
                rules::MAX_IMPORT
            )));
        }
        let current = self.rules.get();
        let mut seen = std::collections::HashSet::new();
        let mut items = Vec::with_capacity(input.len());
        for (n, r) in input.iter().enumerate() {
            let mut item = ImportItem {
                line: n + 1,
                id: r.id.clone(),
                name: r.name.trim().to_string(),
                action: ImportAction::Create,
                error: None,
            };
            let existing =
                r.id.as_ref()
                    .and_then(|id| current.iter().find(|c| &c.id == id));
            let problem = if let Some(id) = &r.id
                && !seen.insert(id.clone())
            {
                Some(format!("the id {id} appears twice"))
            } else if let Some(c) = existing {
                if let Some(origin) = &c.origin {
                    Some(format!(
                        "rule {} comes from {origin}; managed rules stay file-driven",
                        c.id
                    ))
                } else if rules::ExportedRule::from(c) == r.normalized() {
                    item.action = ImportAction::Unchanged;
                    None
                } else {
                    item.action = ImportAction::Update;
                    None
                }
            } else if let Some(id) = &r.id
                && (id.is_empty()
                    || id.len() > 100
                    || !id
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "-_.:".contains(c)))
            {
                Some("an id is 1 to 100 letters, digits, '-', '_', '.' or ':'".into())
            } else if r
                .id
                .as_ref()
                .is_some_and(|id| id.starts_with(CHECK_RULE_PREFIX))
            {
                // Its alerts would pass for a check's and skip AI triage.
                Some(format!(
                    "ids starting with '{CHECK_RULE_PREFIX}' are for on-demand checks"
                ))
            } else {
                None
            };
            item.error = match problem {
                Some(p) => Some(p),
                None if item.action == ImportAction::Unchanged => None,
                None => self.validate(&r.input()).await.err().map(|e| e.to_string()),
            };
            if item.error.is_some() {
                item.action = ImportAction::Error;
            }
            items.push(item);
        }
        let count = |a| items.iter().filter(|i| i.action == a).count();
        let errors = count(ImportAction::Error);
        let applied = apply && errors == 0;
        if applied {
            for (item, r) in items.iter().zip(&input) {
                match item.action {
                    ImportAction::Create => {
                        self.create_with(r.id.clone(), r.input(), by).await?;
                    }
                    ImportAction::Update => {
                        let id = r.id.as_deref().expect("updates have an id");
                        self.replace_as(id, r.input(), by).await?;
                    }
                    _ => {}
                }
            }
        }
        Ok(rules::ImportReport {
            applied,
            create: count(ImportAction::Create),
            update: count(ImportAction::Update),
            unchanged: count(ImportAction::Unchanged),
            errors,
            rules: items,
        })
    }

    /// Switches a rule on or off. Decoy rules (origin `decoy:`) cannot be
    /// switched off here: a decoy is removed from the config, where the
    /// change is reviewed, not silenced through the API.
    pub fn set_enabled(&self, id: &str, enabled: bool) -> Result<AlertRule> {
        if !enabled && self.is_decoy(id) {
            return Err(DetectError::Invalid(
                "a decoy cannot be switched off here; remove it from [decoys] in the config".into(),
            ));
        }
        self.rules
            .update(|v| {
                let r = v.iter_mut().find(|r| r.id == id)?;
                r.enabled = enabled;
                r.updated = Utc::now();
                Some(r.clone())
            })?
            .ok_or_else(|| DetectError::NotFound(id.into()))
    }

    fn is_decoy(&self, id: &str) -> bool {
        self.rules
            .get()
            .iter()
            .any(|r| r.id == id && r.origin.as_deref().is_some_and(rules::is_decoy_origin))
    }

    pub fn delete(&self, id: &str) -> Result<()> {
        self.refuse_managed(id, "deleted")?;
        let removed = self.rules.update(|v| {
            let before = v.len();
            v.retain(|r| r.id != id);
            v.len() != before
        })?;
        if !removed {
            return Err(DetectError::NotFound(id.into()));
        }
        self.states.update(|s| s.remove(id))?;
        self.terms.forget(id)?;
        Ok(())
    }

    fn refuse_managed(&self, id: &str, what: &str) -> Result<()> {
        if let Some(origin) = self
            .rules
            .get()
            .into_iter()
            .find(|r| r.id == id)
            .and_then(|r| r.origin)
        {
            return Err(DetectError::Invalid(format!(
                "this rule comes from {origin} and cannot be {what} here; change its source, or disable the rule"
            )));
        }
        Ok(())
    }

    /// Why `m` cannot be used (an unknown channel, or SQL that fails the
    /// query checks), without changing anything.
    pub async fn check_managed(&self, m: &ManagedRule) -> std::result::Result<(), String> {
        if let Some(c) = m.channels.iter().find(|c| !self.channels.contains(c)) {
            return Err(format!("no notification channel named `{c}`"));
        }
        if let Some(g) = &m.group_by {
            entity::check_group_by(g)?;
        }
        if let Some(nt) = &m.new_terms {
            self.check_new_terms(nt, &m.sql, m.correlation.is_some())?;
        }
        let now = self.engine.now();
        let interval = m.interval_secs.clamp(MIN_INTERVAL_SECS, MAX_INTERVAL_SECS);
        let sample = self.placeholders(fill_window(
            &m.sql,
            now - chrono::Duration::seconds(interval as i64),
            now,
        ));
        self.engine
            .check(&sample)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    /// Makes the managed rules whose origin starts with `prefix` match `rules`:
    /// adds new ones, updates changed ones (keeping whether each is enabled,
    /// and its run state), and removes the ones no longer there. Rules that
    /// fail the query checks or name an unknown channel are skipped and returned.
    pub async fn sync_managed(&self, prefix: &str, rules: Vec<ManagedRule>) -> Result<SyncReport> {
        let mut report = SyncReport::default();
        let mut good = Vec::new();
        let now = Utc::now();
        for mut m in rules {
            m.interval_secs = m.interval_secs.clamp(MIN_INTERVAL_SECS, MAX_INTERVAL_SECS);
            m.throttle_secs = m.throttle_secs.min(MAX_THROTTLE_SECS);
            if let Err(e) = self.check_managed(&m).await {
                report.failed.push((m.origin.clone(), e));
                continue;
            }
            good.push(m);
        }
        let keep: std::collections::HashSet<String> = good.iter().map(|m| m.id.clone()).collect();
        let mut logic_changed: Vec<String> = Vec::new();
        let mut records: Vec<RuleVersion> = Vec::new();
        let mut terms_changed: Vec<String> = Vec::new();
        let removed_ids = self.rules.update(|v| {
            let mut removed = Vec::new();
            v.retain(|r| {
                let managed_here = r.origin.as_deref().is_some_and(|o| o.starts_with(prefix));
                if managed_here && !keep.contains(&r.id) {
                    removed.push(r.id.clone());
                    false
                } else {
                    true
                }
            });
            for m in &good {
                match v.iter_mut().find(|r| r.id == m.id) {
                    Some(r) => {
                        // An earlier version let a decoy be put in test mode.
                        if rules::is_decoy_origin(&m.origin) {
                            r.mode_override = None;
                        }
                        let old = versions::Definition::of(r);
                        let changed = r.sql != m.sql
                            || r.name != m.name
                            || r.severity != m.severity
                            || r.description != m.description
                            || r.interval_secs != m.interval_secs
                            || r.channels != m.channels
                            || r.throttle_secs != m.throttle_secs
                            || r.origin.as_deref() != Some(&m.origin)
                            || r.correlation != m.correlation
                            || r.group_by != m.group_by
                            || r.attack != m.attack
                            || r.tags != m.tags
                            || r.source_types != m.source_types
                            || r.mode != r.mode_override.unwrap_or(m.mode)
                            || r.new_terms != m.new_terms;
                        if r.new_terms != m.new_terms {
                            terms_changed.push(r.id.clone());
                        }
                        if r.sql != m.sql
                            || r.correlation != m.correlation
                            || r.group_by != m.group_by
                        {
                            logic_changed.push(r.id.clone());
                        }
                        if changed {
                            r.name = m.name.clone();
                            r.description = m.description.clone();
                            r.sql = m.sql.clone();
                            r.severity = m.severity;
                            r.interval_secs = m.interval_secs;
                            r.channels = m.channels.clone();
                            r.throttle_secs = m.throttle_secs;
                            r.origin = Some(m.origin.clone());
                            r.correlation = m.correlation.clone();
                            r.group_by = m.group_by.clone();
                            r.attack = m.attack.clone();
                            r.tags = m.tags.clone();
                            r.source_types = m.source_types.clone();
                            r.mode = r.mode_override.unwrap_or(m.mode);
                            r.new_terms = m.new_terms.clone();
                            r.updated = now;
                            if versions::Definition::of(r) != old {
                                r.version = r.version.max(1) + 1;
                                records.push(versions::record(r, &m.origin, Change::Synced, None));
                            }
                            report.updated += 1;
                        }
                    }
                    None => {
                        let r = AlertRule {
                            id: m.id.clone(),
                            name: m.name.clone(),
                            description: m.description.clone(),
                            sql: m.sql.clone(),
                            interval_secs: m.interval_secs,
                            threshold: 0,
                            severity: m.severity,
                            channels: m.channels.clone(),
                            throttle_secs: m.throttle_secs,
                            enabled: m.enabled_when_new,
                            created: now,
                            updated: now,
                            origin: Some(m.origin.clone()),
                            correlation: m.correlation.clone(),
                            group_by: m.group_by.clone(),
                            attack: m.attack.clone(),
                            tags: m.tags.clone(),
                            source_types: m.source_types.clone(),
                            mode: m.mode,
                            mode_override: None,
                            version: 1,
                            new_terms: m.new_terms.clone(),
                        };
                        records.push(versions::record(&r, &m.origin, Change::Created, None));
                        v.push(r);
                        report.added += 1;
                    }
                }
            }
            removed
        })?;
        self.save_versions(records);
        report.removed = removed_ids.len();
        // A burst remembered under the old logic must not hold back the
        // first alert of the new one.
        if !logic_changed.is_empty() {
            self.states.update(|s| {
                for id in &logic_changed {
                    if let Some(st) = s.get_mut(id) {
                        st.bursts.clear();
                        st.entities.clear();
                    }
                }
            })?;
        }
        if !removed_ids.is_empty() {
            self.states.update(|s| {
                for id in &removed_ids {
                    s.remove(id);
                }
            })?;
        }
        self.reset_terms(&terms_changed)?;
        for id in &removed_ids {
            self.terms.forget(id)?;
        }
        Ok(report)
    }

    /// The window the next run of `rule` covers, or `None` when it cannot
    /// move yet: the store has not caught up past where the last window
    /// ended (see [`DetectOptions::stored_through`]).
    fn window(
        &self,
        rule: &AlertRule,
        state: &RuleState,
        now: DateTime<Utc>,
    ) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
        let settle = chrono::Duration::from_std(self.opts.settle).unwrap_or_default();
        let mut end = now - settle;
        // Never close a window over events that may not be stored yet.
        if let Some(st) = &self.opts.stored_through {
            // Before the pipeline first catches up nothing is known to be stored.
            end = end.min(st.get()?.checked_sub_signed(settle)?);
        }
        let earliest = end - chrono::Duration::from_std(self.opts.max_catch_up).unwrap_or_default();
        let start = match state.last_window_end {
            // Nothing new is known to be stored. Moving the end back would
            // re-check events, so wait instead.
            Some(prev) if end <= prev => return None,
            Some(prev) if prev < earliest => {
                tracing::warn!(rule = %rule.name, missed_from = %prev, "alert rule was behind by more than the catch-up limit; skipping ahead");
                earliest
            }
            Some(prev) => prev,
            None => end - chrono::Duration::seconds(rule.interval_secs as i64),
        };
        Some((start, end))
    }

    /// Runs a rule's query. A correlation reads every event of its window
    /// (in pages), or none: it groups the events itself, so a cut input
    /// would miss groups without saying so. Another rule's rows are read
    /// whole too, or the ones past the limit would never be looked at. With
    /// `can_split`, a rule that gives a row per event gets a shorter window
    /// instead of a longer read.
    async fn query(&self, rule: &AlertRule, sql: &str, can_split: bool) -> Result<Read> {
        if rule.correlation.is_some() {
            let max = self.opts.max_correlation_events;
            let out = self.engine.run_paged(sql, max).await?;
            return Ok(if out.result.truncated {
                Read::TooMany
            } else {
                Read::Rows(out)
            });
        }
        if can_split && rule.threshold == 0 && soc_query::one_row_per_event(sql) {
            let out = self.engine.run(sql).await?;
            return Ok(if out.result.truncated {
                Read::TooMany
            } else {
                Read::Rows(out)
            });
        }
        let max = self.opts.max_rule_rows;
        Ok(Read::Rows(self.engine.run_whole(sql, max).await?))
    }

    /// Reads a run's window, or as much of its start as fits. Returns where
    /// the part it read ends. A correlation with too many events even in the
    /// shortest part gets [`Read::TooMany`] for that part.
    async fn read_window(
        &self,
        rule: &AlertRule,
        state: &mut RuleState,
        from: DateTime<Utc>,
        mut to: DateTime<Utc>,
        token: &mut Option<u64>,
    ) -> Result<(DateTime<Utc>, Read)> {
        let splits = splits_window(rule);
        let whole = to;
        if splits && let Some(s) = state.piece_secs {
            to = to.min(from + chrono::Duration::seconds(s));
        }
        loop {
            let shorter = ((to - from) / 2).max(MIN_PIECE);
            let can_split = splits && shorter < to - from;
            let (sql, t) = self
                .expand(rule, fill_window(&rule.sql, from, to), from, to)
                .await
                .map_err(DetectError::Incomplete)?;
            *token = t;
            let read = match self.query(rule, &sql, can_split).await {
                Ok(r) => r,
                Err(e) => {
                    // The next try reads less.
                    if can_split && matches!(e, DetectError::Query(QueryError::Timeout(_))) {
                        state.piece_secs = Some(shorter.num_seconds());
                    }
                    return Err(e);
                }
            };
            if matches!(read, Read::TooMany) && can_split {
                to = from + shorter;
                state.piece_secs = Some(shorter.num_seconds());
                continue;
            }
            // It fits: try twice as much next time, until whole windows do.
            if matches!(read, Read::Rows(_))
                && let Some(s) = state.piece_secs
            {
                let next = s.saturating_mul(2);
                state.piece_secs = (next < rule.interval_secs as i64).then_some(next);
            }
            state.behind = to < whole;
            return Ok((to, read));
        }
    }

    /// Runs a rule once without notifying or changing its state.
    pub async fn test(&self, id: &str) -> Result<TestResult> {
        let v = self.get(id)?;
        // A test while the store is behind checks the last interval instead.
        let now = self.engine.now();
        let (from, to) = self.window(&v.rule, &v.state, now).unwrap_or_else(|| {
            let end = v.state.last_window_end.unwrap_or(now);
            (
                end - chrono::Duration::seconds(v.rule.interval_secs as i64),
                end,
            )
        });
        let sql = match self
            .expand(&v.rule, fill_window(&v.rule.sql, from, to), from, to)
            .await
        {
            Ok((sql, _)) => sql,
            Err(e) => return Err(DetectError::Incomplete(e)),
        };
        let out = match &v.rule.correlation {
            // A test shows a cut input (truncated) instead of failing.
            Some(_) => {
                self.engine
                    .run_paged(&sql, self.opts.max_correlation_events)
                    .await?
            }
            None => self.engine.run(&sql).await?,
        };
        let (columns, rows) = match &v.rule.correlation {
            Some(plan) => {
                use soc_sigma::correlation::{evaluate, match_columns, match_row};
                let m = evaluate(plan, &out.result.rows, Some(from));
                (
                    match_columns(plan),
                    m.iter().map(|m| match_row(plan, m)).collect::<Vec<_>>(),
                )
            }
            None => (
                out.result.columns.into_iter().map(|c| c.name).collect(),
                out.result.rows,
            ),
        };
        Ok(TestResult {
            would_fire: rows.len() > v.rule.threshold,
            row_count: rows.len(),
            truncated: out.result.truncated,
            columns,
            rows: rows.into_iter().take(MAX_SAMPLE_ROWS).collect(),
            sql,
            elapsed_ms: out.elapsed_ms,
        })
    }

    fn is_due(rule: &AlertRule, state: &RuleState, now: DateTime<Utc>) -> bool {
        rule.enabled
            && (state.behind
                || state.last_run.is_none_or(|t| {
                    now >= t + chrono::Duration::seconds(rule.interval_secs as i64)
                }))
    }

    /// Runs every due rule, one at a time so rules never pile up on the store.
    /// A rule that reads its window in parts runs several times, with an
    /// outcome each.
    pub async fn run_due(&self, now: DateTime<Utc>) -> Vec<(String, Outcome)> {
        let states = self.states.get();
        let mut out = Vec::new();
        for rule in self.rules.get() {
            let mut state = states.get(&rule.id).cloned().unwrap_or_default();
            for _ in 0..PIECES_PER_TURN {
                if !Self::is_due(&rule, &state, now) {
                    break;
                }
                let o = self.evaluate(&rule, state, now).await;
                let stop = matches!(o, Outcome::Error(_) | Outcome::Waiting);
                out.push((rule.id.clone(), o));
                if stop {
                    break;
                }
                state = self.states.get().get(&rule.id).cloned().unwrap_or_default();
            }
        }
        out
    }

    /// `sql` with any placeholders of the expander filled by constants.
    fn placeholders(&self, sql: String) -> String {
        match &self.opts.expander {
            Some(x) if x.0.handles(&sql) => x.0.placeholders(&sql),
            _ => sql,
        }
    }

    /// `sql` with any placeholders of the expander filled for this run.
    async fn expand(
        &self,
        rule: &AlertRule,
        sql: String,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> std::result::Result<(String, Option<u64>), String> {
        match &self.opts.expander {
            Some(x) if x.0.handles(&sql) => {
                x.0.expand(&self.engine, &rule.id, &sql, from, to)
                    .await
                    .map(|e| (e.sql, e.token))
            }
            _ => Ok((sql, None)),
        }
    }

    async fn evaluate(&self, rule: &AlertRule, state: RuleState, now: DateTime<Utc>) -> Outcome {
        let mut token = None;
        let mut seen = Vec::new();
        let outcome = self
            .evaluate_run(rule, state, now, &mut token, &mut seen)
            .await;
        let saved = !matches!(outcome, Outcome::Error(_) | Outcome::Waiting);
        if let (Some(x), Some(t)) = (&self.opts.expander, token)
            && saved
        {
            x.0.committed(t);
        }
        // A first-seen rule remembers this run's keys only once the run is
        // saved: a run repeated after a failure finds them new again.
        if let Some(nt) = &rule.new_terms
            && saved
            && let Err(e) = self.terms.record(&rule.id, nt, &seen)
        {
            tracing::error!(rule = %rule.name, error = %e, "saving first-seen keys");
        }
        outcome
    }

    /// Fills a first-seen rule's memory from the `history_days` before
    /// `from`, a day at a time, so its first run does not alert on every
    /// key that already existed (ADR 0038).
    async fn warm_terms(&self, rule: &AlertRule, nt: &NewTerms, from: DateTime<Utc>) -> Result<()> {
        // A day at a time; a day with more rows than one query returns is
        // read again an hour at a time, and an hour that is still too big
        // in five-minute pieces.
        let steps = [
            chrono::Duration::days(1),
            chrono::Duration::hours(1),
            chrono::Duration::minutes(5),
        ];
        let mut todo = vec![(
            from - chrono::Duration::days(i64::from(nt.history_days)),
            from,
            0usize,
        )];
        let mut seen: Vec<(u64, DateTime<Utc>)> = Vec::new();
        let mut cut = 0usize;
        while let Some((start, end, level)) = todo.pop() {
            let mut a = start;
            while a < end {
                let b = (a + steps[level]).min(end);
                let out = self.engine.run(&fill_window(&rule.sql, a, b)).await?;
                if out.result.truncated && level + 1 < steps.len() {
                    todo.push((a, b, level + 1));
                    a = b;
                    continue;
                }
                if out.result.truncated {
                    cut += 1;
                }
                // An empty result may name no columns.
                if out.result.rows.is_empty() {
                    a = b;
                    continue;
                }
                let cols: Vec<String> = out.result.columns.iter().map(|c| c.name.clone()).collect();
                let idx = term_columns(nt, &cols).map_err(DetectError::Incomplete)?;
                for row in &out.result.rows {
                    if let Some(k) = term_key(nt, &idx, row) {
                        seen.push((k, b));
                    }
                }
                a = b;
            }
        }
        if cut > 0 {
            tracing::warn!(rule = %rule.name, pieces = cut, "first-seen warm-up read only part of some five-minute pieces; some old keys may alert once");
        }
        let n = seen.len();
        self.terms.record(&rule.id, nt, &seen)?;
        tracing::info!(rule = %rule.name, rows = n, keys = self.terms.count(&rule.id), days = nt.history_days, "first-seen warm-up done");
        Ok(())
    }

    async fn evaluate_run(
        &self,
        rule: &AlertRule,
        mut state: RuleState,
        now: DateTime<Utc>,
        token: &mut Option<u64>,
        seen: &mut Vec<(u64, DateTime<Utc>)>,
    ) -> Outcome {
        let uses_window = rule.sql.contains(WINDOW_START);
        let (from, to) = match self.window(rule, &state, now) {
            Some(w) => w,
            // A lookback rule does not use the window; it runs regardless.
            None if !uses_window => (now, now),
            // last_run stays, so the rule is due again on the next tick.
            None => return Outcome::Waiting,
        };
        // As it was before this run: saved with the error if the alerts
        // cannot be written, so the window is tried again.
        let before = state.clone();
        state.last_run = Some(now);
        state.runs += 1;

        // A first-seen rule learns the keys of its history first.
        let warm = match (&rule.new_terms, state.terms_from) {
            (Some(nt), None) if uses_window => self.warm_terms(rule, nt, from).await.map(|_| {
                state.terms_from = Some(from);
            }),
            _ => Ok(()),
        };
        let output = match warm {
            Err(e) => Err(e),
            Ok(()) => self.read_window(rule, &mut state, from, to, token).await,
        };
        let (to, output) = match output {
            Ok(o) => o,
            Err(e) => {
                // Wait for the interval before the next try.
                state.behind = false;
                // The window does not move, so the next run retries these events.
                // On a first run, pin where the window starts so none are skipped.
                if uses_window && state.last_window_end.is_none() {
                    state.last_window_end = Some(from);
                }
                state.last_error = Some(e.to_string());
                state.consecutive_errors += 1;
                tracing::warn!(rule = %rule.name, error = %e, "alert rule failed");
                self.save_state(&rule.id, state);
                return Outcome::Error(e.to_string());
            }
        };
        state.last_error = None;
        state.consecutive_errors = 0;
        if uses_window {
            state.last_window_end = Some(to);
        }
        let output = match output {
            Read::Rows(o) => o,
            Read::TooMany if splits_window(rule) => {
                return self.not_evaluated(rule, state, before, now, from, to).await;
            }
            // A rule without a window has nothing to move past.
            Read::TooMany => {
                let e = self.too_many(from, to);
                state.last_error = Some(e.clone());
                state.consecutive_errors += 1;
                self.save_state(&rule.id, state);
                return Outcome::Error(e);
            }
        };
        // A correlation's query returns its base rules' events; the plan
        // turns them into one row per group that met it, counting only
        // groups this window's events completed.
        let mut output = output;
        let mut columns: Vec<String> = std::mem::take(&mut output.result.columns)
            .into_iter()
            .map(|c| c.name)
            .collect();
        let (window_from, window_to) = if uses_window {
            (from, to)
        } else {
            (output.query.from, output.query.to)
        };
        let throttle = chrono::Duration::seconds(rule.throttle_secs as i64);
        // The alerts to raise: one per entity (or group) for a single-event
        // rule, one per new burst for a correlation.
        let mut raise: Vec<Raise>;
        let rows;
        if let Some(plan) = &rule.correlation {
            use soc_sigma::correlation::{
                evaluate as correlate, match_columns, match_row, ungrouped,
            };
            // Only this window's events, so one such event is reported once.
            let skipped = ungrouped(plan, &output.result.rows, uses_window.then_some(from));
            if skipped > 0 {
                tracing::warn!(
                    rule = %rule.name,
                    events = skipped,
                    group_by = ?plan.group_by,
                    "correlation events without a group-by value were left out; audit records need a host (node=, which soc-agent adds)"
                );
            }
            let matches = correlate(plan, &output.result.rows, uses_window.then_some(from));
            rows = matches.len();
            columns = match_columns(plan);
            state.last_row_count = Some(rows);
            if rows <= rule.threshold {
                self.save_state(&rule.id, state);
                return Outcome::NoMatch { rows };
            }
            // A throttled group still tracks its burst and adds evidence;
            // other groups are not held back (ADR 0031).
            let (fresh, continued) =
                track_bursts(plan, matches, &mut state, now, throttle, |key| {
                    alert_id(&rule.id, window_from, window_to, key)
                });
            // A burst that goes on adds its new events to its alert, and
            // notifies no one again.
            for (id, m) in &continued {
                if let Err(e) =
                    self.history
                        .update_evidence(id, vec![match_row(plan, m)], 1, window_to)
                {
                    tracing::error!(error = %e, "writing alert evidence");
                }
            }
            raise = fresh
                .iter()
                .map(|(id, m)| Raise {
                    id: id.clone(),
                    rows: vec![match_row(plan, m)],
                    row_count: 1,
                    entity: entity::of_group(&plan.group_by, &m.group),
                    summary_of: None,
                })
                .collect();
            if raise.is_empty() {
                self.save_state(&rule.id, state);
                return if rows == 0 {
                    Outcome::NoMatch { rows }
                } else {
                    Outcome::Suppressed { rows }
                };
            }
        } else {
            // A first-seen rule keeps only rows whose key is new.
            if let Some(nt) = &rule.new_terms
                && !output.result.rows.is_empty()
            {
                let idx = match term_columns(nt, &columns) {
                    Ok(i) => i,
                    Err(e) => {
                        state.last_error = Some(e.clone());
                        state.consecutive_errors += 1;
                        if let Some(prev) = before.last_window_end {
                            state.last_window_end = Some(prev);
                        } else {
                            state.last_window_end = Some(from);
                        }
                        self.save_state(&rule.id, state);
                        return Outcome::Error(e);
                    }
                };
                let all = std::mem::take(&mut output.result.rows);
                let mut fresh_keys = std::collections::HashSet::new();
                for row in all {
                    let Some(k) = term_key(nt, &idx, &row) else {
                        continue;
                    };
                    seen.push((k, window_to));
                    let new = fresh_keys.contains(&k)
                        || self.terms.last_seen(&rule.id, nt, k, window_to).is_none();
                    if new {
                        fresh_keys.insert(k);
                        output.result.rows.push(row);
                    }
                }
            }
            rows = output.result.rows.len();
            state.last_row_count = Some(rows);
            let groups = split(rule, &columns, std::mem::take(&mut output.result.rows));
            // A rule that names its groups counts its threshold per group;
            // otherwise the threshold counts the run's rows.
            let per_group = rule.group_by.as_ref().is_some_and(|g| !g.is_empty());
            let groups: Vec<(String, Vec<Row>)> = if per_group {
                groups
                    .into_iter()
                    .filter(|(_, r)| r.len() > rule.threshold)
                    .collect()
            } else if rows > rule.threshold {
                groups
            } else {
                Vec::new()
            };
            if groups.is_empty() {
                self.save_state(&rule.id, state);
                return Outcome::NoMatch { rows };
            }
            let quiet =
                chrono::Duration::seconds((rule.interval_secs * 2) as i64).max(ENTITY_QUIET);
            let planned = plan_entities(
                groups,
                &mut state,
                now,
                quiet,
                throttle,
                self.opts.max_entity_alerts,
                |key| alert_id(&rule.id, window_from, window_to, key),
            );
            // An entity that goes on adds its rows to its open alert, and
            // notifies no one again. A windowed rule sees each event once, so
            // the rows are added; a lookback rule sees the same events again,
            // so its latest look replaces them.
            // Entities that share an alert (a summary) write one line for
            // the run: a line repeated for one window counts once.
            let mut by_alert: Vec<(String, Vec<Row>)> = Vec::new();
            for (id, rows) in planned.continued {
                match by_alert.iter_mut().find(|(a, _)| *a == id) {
                    Some((_, r)) => r.extend(rows),
                    None => by_alert.push((id, rows)),
                }
            }
            for (id, rows) in by_alert {
                let n = rows.len();
                let w = if uses_window {
                    self.history.add_evidence(&id, rows, n, window_to)
                } else {
                    let mut sample = rows;
                    sample.truncate(MAX_SAMPLE_ROWS);
                    self.history.update_evidence(&id, sample, n, window_to)
                };
                if let Err(e) = w {
                    tracing::error!(error = %e, "writing alert evidence");
                }
            }
            raise = planned
                .fresh
                .into_iter()
                .map(|(key, id, rows)| Raise {
                    id,
                    row_count: rows.len(),
                    rows,
                    entity: (!key.is_empty()).then_some(key),
                    summary_of: None,
                })
                .collect();
            if let Some((id, over)) = planned.summary {
                raise.push(Raise {
                    id,
                    row_count: over.iter().map(|(_, r)| r.len()).sum(),
                    rows: over
                        .iter()
                        .filter_map(|(_, r)| r.first().cloned())
                        .collect(),
                    entity: None,
                    summary_of: Some(over.len()),
                });
            }
            if raise.is_empty() {
                self.save_state(&rule.id, state);
                return Outcome::Suppressed { rows };
            }
        }

        let cap = self.opts.max_entity_alerts;
        let alerts: Vec<Alert> = raise
            .into_iter()
            .map(|r| {
                let context = r
                    .entity
                    .as_deref()
                    .and_then(|e| self.opts.context.as_ref().and_then(|c| c.get(e)));
                (r, context)
            })
            .map(|(r, context)| Alert {
                id: r.id,
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                // Something new on an important host or user matters more
                // (ADR 0038).
                severity: match (&rule.new_terms, &context) {
                    (Some(_), Some(c))
                        if matches!(
                            c.importance,
                            soc_notify::Importance::High | soc_notify::Importance::Critical
                        ) =>
                    {
                        raise_severity(rule.severity)
                    }
                    _ => rule.severity,
                },
                description: match r.summary_of {
                    Some(n) => Some(summary_text(n, cap, rule.description.as_deref())),
                    None => rule.description.clone(),
                },
                fired_at: now,
                window_from,
                window_to,
                row_count: r.row_count,
                truncated: output.result.truncated,
                columns: columns.clone(),
                rows: r.rows.into_iter().take(MAX_SAMPLE_ROWS).collect(),
                sql: rule.sql.clone(),
                context,
                entity: r.entity,
                summary_of: r.summary_of,
                digest_of: Vec::new(),
                attack: rule.attack.clone(),
                test: rule.mode == RuleMode::Test,
                rule_version: (rule.version > 0).then_some(rule.version),
            })
            .collect();
        let run = Run {
            before,
            now,
            from,
            uses_window,
        };
        self.fire(rule, state, run, alerts).await
    }

    /// Why a correlation's window could not be evaluated.
    fn too_many(&self, from: DateTime<Utc>, to: DateTime<Utc>) -> String {
        format!(
            "correlation not evaluated from {} to {}: more than {} matching events. Narrow the \
             rule, add exceptions, or raise [alerts] max_correlation_events",
            from.format("%Y-%m-%d %H:%M:%S"),
            to.format("%Y-%m-%d %H:%M:%S UTC"),
            self.opts.max_correlation_events
        )
    }

    /// Even the shortest part of the window holds more events than a
    /// correlation can read. Waiting would only make the window longer, so
    /// the rule moves past this part, and says so in an alert of its own:
    /// a flood is also a way to hide from the rule.
    async fn not_evaluated(
        &self,
        rule: &AlertRule,
        mut state: RuleState,
        before: RuleState,
        now: DateTime<Utc>,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Outcome {
        let why = self.too_many(from, to);
        tracing::warn!(rule = %rule.name, "{why}");
        state.last_error = Some(why.clone());
        state.consecutive_errors += 1;
        let row: Row = vec![
            from.to_rfc3339().into(),
            to.to_rfc3339().into(),
            self.opts.max_correlation_events.into(),
        ];
        let quiet = chrono::Duration::seconds((rule.interval_secs * 2) as i64).max(ENTITY_QUIET);
        let planned = plan_entities(
            vec![(NOT_EVALUATED.to_string(), vec![row])],
            &mut state,
            now,
            quiet,
            chrono::Duration::zero(),
            0,
            |key| alert_id(&rule.id, from, to, key),
        );
        for (id, rows) in planned.continued {
            if let Err(e) = self.history.add_evidence(&id, rows, 1, to) {
                tracing::error!(error = %e, "writing alert evidence");
            }
        }
        let alerts: Vec<Alert> = (planned.fresh.into_iter())
            .map(|(_, id, rows)| Alert {
                id,
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                severity: rule.severity,
                description: Some(format!(
                    "This rule could not be evaluated: {why}. Anything it would have found in \
                     that time is missing. Look at what sends so many events: a flood can be \
                     meant to hide something.\n\
                     此規則無法評估：符合的事件超過上限（[alerts] max_correlation_events = {}）。\
                     該時段內本應發現的活動可能遺漏。請查看是什麼送出這麼多事件：大量事件可能是\
                     為了掩蓋某些行為。",
                    self.opts.max_correlation_events
                )),
                fired_at: now,
                window_from: from,
                window_to: to,
                row_count: rows.len(),
                truncated: true,
                columns: ["not_evaluated_from", "not_evaluated_to", "max_events"]
                    .map(String::from)
                    .to_vec(),
                rows,
                sql: rule.sql.clone(),
                context: None,
                entity: None,
                summary_of: None,
                digest_of: Vec::new(),
                attack: rule.attack.clone(),
                test: rule.mode == RuleMode::Test,
                rule_version: (rule.version > 0).then_some(rule.version),
            })
            .collect();
        if alerts.is_empty() {
            self.save_state(&rule.id, state);
            return Outcome::Suppressed { rows: 1 };
        }
        let run = Run {
            before,
            now,
            from,
            uses_window: true,
        };
        self.fire(rule, state, run, alerts).await
    }

    /// Writes a run's alerts and state, and sends the alerts out.
    async fn fire(
        &self,
        rule: &AlertRule,
        mut state: RuleState,
        run: Run,
        alerts: Vec<Alert>,
    ) -> Outcome {
        let now = run.now;
        // A rule in test mode keeps its alerts and notifies no one
        // (ADR 0037).
        let channels: &[String] = if rule.mode == RuleMode::Test {
            &[]
        } else {
            &rule.channels
        };
        // Into the history first, then the state, then out to the channels.
        // A stop before the state is saved repeats this run, which makes
        // the same alert ids, so the alerts already written are not written
        // again; a stop before delivery leaves them "delivering", and the
        // next start delivers them (`resume_deliveries`). Before, the state
        // was saved first, and a stop or a failed write in between lost the
        // alerts with their window.
        // 先寫入告警歷史，再存狀態，最後送出通知。
        let mut new_ids = std::collections::HashSet::new();
        for alert in &alerts {
            match self.history.contains(&alert.id) {
                Ok(true) => continue,
                Ok(false) => {}
                Err(e) => {
                    return self.history_failed(
                        rule,
                        run.before,
                        now,
                        run.from,
                        run.uses_window,
                        e,
                    );
                }
            }
            // Into the history before delivering: triage and the responder
            // read it, and should not wait for slow channels and their retries.
            let pending: Vec<Delivery> = channels.iter().map(|c| delivering(c)).collect();
            if let Err(e) = self.history.append(&HistoryEntry {
                alert: alert.clone(),
                deliveries: pending,
            }) {
                return self.history_failed(rule, run.before, now, run.from, run.uses_window, e);
            }
            new_ids.insert(alert.id.clone());
        }
        state.last_fired = Some(now);
        state.fires += alerts.len() as u64;
        self.save_state(&rule.id, state);

        // Every alert of the run goes out together, so a channel gets one
        // digest instead of one message per entity. An alert written by a
        // run that stopped, or failed, before saving its state goes to the
        // channels still waiting.
        let mut batch: Vec<Pending> = Vec::with_capacity(alerts.len());
        // Already sent everywhere, or gone: nothing to deliver.
        let mut quiet: Vec<String> = Vec::new();
        for alert in alerts {
            if new_ids.contains(&alert.id) {
                batch.push(Pending {
                    waiting: channels.to_vec(),
                    done: Vec::new(),
                    alert,
                });
                continue;
            }
            match self.history.find(&alert.id) {
                Ok(Some(e)) => {
                    let p = Pending::of(e);
                    if p.waiting.is_empty() {
                        quiet.push(p.alert.id);
                    } else {
                        batch.push(p);
                    }
                }
                Ok(None) => quiet.push(alert.id),
                Err(e) => {
                    tracing::error!(error = %e, alert = %alert.id, "reading a written alert");
                    quiet.push(alert.id);
                }
            }
        }
        let mut fired = match self.outbox.queue.get() {
            Some(queue) => {
                let waiting = (batch.iter())
                    .map(|p| {
                        let wait = p.waiting.iter().map(|c| delivering(c));
                        (p.alert.id.clone(), wait.collect())
                    })
                    .collect();
                self.enqueue(queue, batch).await;
                waiting
            }
            None => self.deliver_batch(batch).await,
        };
        for (id, d) in &fired {
            tracing::info!(rule = %rule.name, alert = %id, channels = d.len(), "alert fired");
        }
        fired.extend(quiet.into_iter().map(|id| (id, Vec::new())));
        let mut fired = fired.into_iter();
        let (alert_id, deliveries) = fired.next().expect("at least one alert");
        Outcome::Fired {
            alert_id,
            deliveries,
            also: fired.map(|(id, _)| id).collect(),
        }
    }

    /// The alerts of a run could not be written: the run counts as failed,
    /// with its state as it was before, so its window is tried again.
    fn history_failed(
        &self,
        rule: &AlertRule,
        mut state: RuleState,
        now: DateTime<Utc>,
        from: DateTime<Utc>,
        uses_window: bool,
        e: std::io::Error,
    ) -> Outcome {
        let msg = format!("could not write the alert history; the run will be repeated: {e}");
        tracing::error!(rule = %rule.name, error = %e, "writing alert history");
        state.last_run = Some(now);
        state.runs += 1;
        if uses_window && state.last_window_end.is_none() {
            state.last_window_end = Some(from);
        }
        state.last_error = Some(msg.clone());
        state.consecutive_errors += 1;
        self.save_state(&rule.id, state);
        Outcome::Error(msg)
    }

    /// Delivers the alerts that a stop left "delivering" (written to the
    /// history, not yet sent), for alerts fired within `max_age`, to the
    /// channels still waiting. The scheduler calls it when it starts. The
    /// alerts of one run go out together, as a digest where there are
    /// several. Returns how many alerts it delivered.
    pub async fn resume_deliveries(&self, max_age: chrono::Duration) -> usize {
        let mut done = 0;
        for batch in self.undelivered(max_age) {
            done += self.deliver_batch(batch).await.len();
        }
        done
    }

    /// The alerts of the last `max_age` with channels still waiting, by run.
    fn undelivered(&self, max_age: chrono::Duration) -> Vec<Vec<Pending>> {
        let since = self.engine.now() - max_age;
        let entries = match self.history.recent(usize::MAX, None) {
            Ok(e) => e,
            Err(e) => {
                tracing::error!(error = %e, "reading alert history to resume deliveries");
                return Vec::new();
            }
        };
        // By run: rule and window.
        let mut runs: std::collections::BTreeMap<_, Vec<Pending>> = Default::default();
        for e in entries.into_iter().rev() {
            if e.alert.fired_at < since {
                continue;
            }
            let p = Pending::of(e);
            if p.waiting.is_empty() {
                continue;
            }
            let key = (
                p.alert.rule_id.clone(),
                p.alert.window_from,
                p.alert.window_to,
            );
            runs.entry(key).or_default().push(p);
        }
        for batch in runs.values() {
            let ids: Vec<&str> = batch.iter().map(|p| p.alert.id.as_str()).collect();
            tracing::info!(alerts = ?ids, "delivering alerts a stop had cut short");
        }
        runs.into_values().collect()
    }

    /// Hands a run's alerts to the sending task.
    async fn enqueue(&self, queue: &Queue, mut batch: Vec<Pending>) {
        batch.retain(|p| !p.waiting.is_empty());
        {
            let mut ids = self.outbox.ids.lock().expect("outbox lock");
            batch.retain(|p| ids.insert(p.alert.id.clone()));
        }
        // An error means the server is stopping; the history still has them.
        if !batch.is_empty() {
            let _ = queue.send(batch).await;
        }
    }

    /// Sends what is queued, several runs' alerts at a time, until `stop`.
    async fn send_queued(
        self,
        mut queue: tokio::sync::mpsc::Receiver<Vec<Pending>>,
        stop: CancellationToken,
    ) {
        let send = |sending: &mut JoinSet<()>, batch: Vec<Pending>| {
            let me = self.clone();
            sending.spawn(async move {
                for (id, _) in me.deliver_batch(batch).await {
                    me.outbox.ids.lock().expect("outbox lock").remove(&id);
                }
            });
        };
        let mut sending = JoinSet::new();
        loop {
            tokio::select! {
                _ = stop.cancelled() => break,
                Some(_) = sending.join_next() => {}
                b = queue.recv(), if sending.len() < MAX_SENDING => match b {
                    Some(b) => send(&mut sending, b),
                    None => break,
                },
            }
        }
        let finish = async {
            loop {
                while sending.len() < MAX_SENDING
                    && let Ok(b) = queue.try_recv()
                {
                    send(&mut sending, b);
                }
                if sending.join_next().await.is_none() {
                    return;
                }
            }
        };
        if tokio::time::timeout(SEND_AT_STOP, finish).await.is_err() {
            tracing::warn!(
                "stopped before every alert was sent; the rest goes out at the next start"
            );
        }
    }

    /// Sends a run's alerts to the channels each is waiting for, and
    /// records the results. A channel waited for by several alerts gets one
    /// digest of them (`[alerts] digest`), so a run that raised an alert per
    /// host sends one message per channel; channels go out at once, so one
    /// slow channel does not delay the others. Returns each alert's id with
    /// all its deliveries, in the order given.
    async fn deliver_batch(&self, batch: Vec<Pending>) -> Vec<(String, Vec<Delivery>)> {
        let mut channels: Vec<String> = batch.iter().flat_map(|p| p.waiting.clone()).collect();
        channels.sort();
        channels.dedup();
        let mut sent: Vec<Vec<Delivery>> = vec![Vec::new(); batch.len()];
        let mut set = JoinSet::new();
        for name in channels {
            let members: Vec<usize> = (0..batch.len())
                .filter(|i| batch[*i].waiting.contains(&name))
                .collect();
            let Some(n) = self.channels.get(&name).cloned() else {
                // The channel was removed from config after the rule was saved.
                for i in members {
                    sent[i].push(Delivery {
                        channel: name.clone(),
                        ok: false,
                        attempts: 0,
                        error: Some("channel is not configured".into()),
                    });
                }
                continue;
            };
            let p = self.opts.retry.clone();
            if self.opts.digest && members.len() > 1 {
                let d = digest(members.iter().map(|i| &batch[*i].alert));
                set.spawn(async move { (members, deliver(n.as_ref(), &d, &p).await) });
            } else {
                for i in members {
                    let (n, a, p) = (n.clone(), batch[i].alert.clone(), p.clone());
                    set.spawn(async move { (vec![i], deliver(n.as_ref(), &a, &p).await) });
                }
            }
        }
        for (members, d) in set.join_all().await {
            for i in members {
                sent[i].push(d.clone());
            }
        }
        let mut out = Vec::with_capacity(batch.len());
        for (p, mut sent) in batch.into_iter().zip(sent) {
            let waited = !p.waiting.is_empty();
            let mut all = p.done;
            all.append(&mut sent);
            all.sort_by(|a, b| a.channel.cmp(&b.channel));
            if waited && let Err(e) = self.history.update_deliveries(&p.alert.id, &all) {
                tracing::error!(error = %e, "writing alert delivery results");
            }
            out.push((p.alert.id, all));
        }
        out
    }

    fn save_state(&self, id: &str, s: RuleState) {
        if let Err(e) = self.states.update(|m| m.insert(id.to_string(), s)) {
            tracing::error!(error = %e, "saving alert rule state");
        }
    }

    /// Enabled windowed rules whose last window ended more than three
    /// intervals (plus the settle time) ago (ADR 0037), with how far behind
    /// they are in seconds. A rule that has not run yet is not behind, nor
    /// is one within three intervals of the service starting (a restart
    /// after a stop catches up on its first run).
    fn lagging(
        views: &[RuleView],
        now: DateTime<Utc>,
        started: DateTime<Utc>,
        settle: Duration,
    ) -> Vec<serde_json::Value> {
        let settle = chrono::Duration::from_std(settle).unwrap_or_default();
        views
            .iter()
            .filter(|v| v.rule.enabled && v.rule.sql.contains(WINDOW_START))
            .filter_map(|v| {
                let end = v.state.last_window_end?;
                let behind = now - settle - end;
                let limit = chrono::Duration::seconds(3 * v.rule.interval_secs as i64);
                (behind > limit && now - started > limit).then(|| {
                    serde_json::json!({
                        "id": v.rule.id,
                        "name": v.rule.name,
                        "behind_secs": behind.num_seconds(),
                    })
                })
            })
            .collect()
    }

    /// Summary for the health page.
    pub fn health(&self) -> serde_json::Value {
        let views = self.list();
        // A disabled rule does not run, so its last error never clears:
        // only enabled rules count as failing.
        let failing: Vec<&str> = views
            .iter()
            .filter(|v| v.rule.enabled && v.state.last_error.is_some())
            .map(|v| v.rule.name.as_str())
            .collect();
        let lagging = Self::lagging(&views, self.engine.now(), self.started, self.opts.settle);
        serde_json::json!({
            "rules": views.len(),
            "enabled": views.iter().filter(|v| v.rule.enabled).count(),
            "failing": failing,
            "lagging": lagging,
            "channels": self.channels.list().len(),
        })
    }

    /// The scheduler loop. Stops when `shutdown` is cancelled.
    pub async fn run(self, shutdown: CancellationToken) {
        tracing::info!(rules = self.rules.get().len(), "alert scheduler started");
        let (tx, rx) = tokio::sync::mpsc::channel(MAX_QUEUED);
        let stop = CancellationToken::new();
        let sender = self
            .outbox
            .queue
            .set(tx)
            .is_ok()
            .then(|| tokio::spawn(self.clone().send_queued(rx, stop.clone())));
        if let Some(queue) = self.outbox.queue.get() {
            for batch in self.undelivered(chrono::Duration::hours(24)) {
                self.enqueue(queue, batch).await;
            }
        }
        while !shutdown.is_cancelled() {
            self.run_due(self.engine.now()).await;
            tokio::select! {
                _ = tokio::time::sleep(self.opts.tick) => {}
                _ = shutdown.cancelled() => {}
            }
        }
        stop.cancel();
        if let Some(sender) = sender {
            let _ = sender.await;
        }
    }
}

/// The positions of a first-seen rule's key fields among `columns`.
fn term_columns(nt: &NewTerms, columns: &[String]) -> std::result::Result<Vec<usize>, String> {
    nt.fields
        .iter()
        .map(|f| {
            columns
                .iter()
                .position(|c| c.eq_ignore_ascii_case(f))
                .ok_or_else(|| {
                    format!(
                        "new_terms field `{f}` is not a column of the rule's result ({})",
                        columns.join(", ")
                    )
                })
        })
        .collect()
}

/// A row's key, or `None` when every key field is empty.
fn term_key(nt: &NewTerms, idx: &[usize], row: &[serde_json::Value]) -> Option<u64> {
    let null = serde_json::Value::Null;
    let values: Vec<&serde_json::Value> =
        idx.iter().map(|i| row.get(*i).unwrap_or(&null)).collect();
    if values
        .iter()
        .all(|v| v.is_null() || v.as_str().is_some_and(|s| s.is_empty()))
    {
        return None;
    }
    Some(terms::key_hash(nt, &values))
}

/// One severity level up.
fn raise_severity(s: soc_notify::Severity) -> soc_notify::Severity {
    use soc_notify::Severity::*;
    match s {
        Info => Low,
        Low => Medium,
        Medium => High,
        High | Critical => Critical,
    }
}

/// How long one sustained burst stays a single alert before it alerts again.
pub const BURST_REALERT: chrono::Duration = chrono::Duration::hours(1);

/// Keeps one burst from alerting on every run, and keeps its evidence.
/// Each run slides the correlation window over events it has already seen,
/// so a group that keeps meeting the condition (a busy host, a long script,
/// an unattended upgrade) matches again and again. A match whose first
/// event comes no later than one timespan after the previous match's newest
/// event continues that burst: it raises no new alert and notifies no one,
/// but its new events are added to the burst's alert (returned in the
/// second list, with the alert's id and the whole burst so far). A group
/// alerts again when it was quiet for a timespan, or when a burst has gone
/// on for [`BURST_REALERT`]. Other groups are never held back. While the
/// rule's `throttle` holds after a group's alert, the group's matches add
/// to that alert too (ADR 0031: the throttle is per group, and a throttled
/// run still tracks its bursts).
///
/// Returns the matches to raise, each with the id its alert gets, and the
/// bursts that went on, each with its alert's id.
type Tracked = Vec<(String, soc_sigma::correlation::Match)>;
fn track_bursts(
    plan: &soc_sigma::correlation::Plan,
    matches: Vec<soc_sigma::correlation::Match>,
    state: &mut RuleState,
    now: DateTime<Utc>,
    throttle: chrono::Duration,
    id_for: impl Fn(&str) -> String,
) -> (Tracked, Tracked) {
    use soc_sigma::correlation::sample_uids;
    let span = chrono::Duration::seconds(plan.timespan_secs as i64);
    let mut fresh = Vec::new();
    let mut continued = Vec::new();
    for m in matches {
        let key = m
            .group
            .iter()
            .map(|g| g.as_deref().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\u{1f}");
        match state.bursts.get_mut(&key) {
            Some(b)
                if (m.first <= b.last + span && now < b.alerted + BURST_REALERT)
                    || now < b.alerted + throttle =>
            {
                state.suppressed += 1;
                b.last = b.last.max(m.last);
                let Some(id) = b.alert_id.clone() else {
                    // Remembered by a version that kept no evidence.
                    continue;
                };
                let mut uids = b.uids.clone();
                for u in &m.uids {
                    if !uids.contains(u) {
                        uids.push(u.clone());
                    }
                }
                b.uids = sample_uids(uids);
                b.first = Some(b.first.map_or(m.first, |f| f.min(m.first)));
                b.events += m.new_events;
                b.distinct = match (b.distinct, m.distinct) {
                    (Some(a), Some(c)) => Some(a.max(c)),
                    (a, c) => a.or(c),
                };
                let whole = soc_sigma::correlation::Match {
                    group: m.group.clone(),
                    first: b.first.unwrap_or(m.first),
                    last: b.last,
                    events: b.events,
                    distinct: b.distinct,
                    uids: b.uids.clone(),
                    new_events: m.new_events,
                };
                continued.push((id, whole));
            }
            _ => {
                // One group can have two bursts in one run: the burst's
                // first event tells them apart.
                let id = id_for(&format!("{key}\u{1f}{}", m.first.timestamp_millis()));
                state.bursts.insert(
                    key,
                    crate::rules::Burst {
                        alerted: now,
                        last: m.last,
                        alert_id: Some(id.clone()),
                        first: Some(m.first),
                        events: m.events,
                        distinct: m.distinct,
                        uids: m.uids.clone(),
                    },
                );
                fresh.push((id, m));
            }
        }
    }
    // Forget bursts that have ended: kept for the re-alert period after its
    // alert or its newest event, whichever is later.
    state.bursts.retain(|_, b| {
        now < (b.last.max(b.alerted) + BURST_REALERT.max(span * 2)).max(b.alerted + throttle)
    });
    (fresh, continued)
}

/// One row of a query result.
type Row = Vec<serde_json::Value>;

/// An alert a run raises, before it becomes an [`Alert`].
struct Raise {
    id: String,
    rows: Vec<Row>,
    row_count: usize,
    entity: Option<String>,
    summary_of: Option<usize>,
}

/// An alert on its way to the channels it is waiting for.
struct Pending {
    alert: Alert,
    /// Deliveries already done, kept as they are.
    done: Vec<Delivery>,
    /// Channels still to send to.
    waiting: Vec<String>,
}

/// A channel an alert is still to be sent to.
fn delivering(channel: &str) -> Delivery {
    Delivery {
        channel: channel.into(),
        ok: false,
        attempts: 0,
        error: Some(DELIVERING.into()),
    }
}

impl Pending {
    /// A written alert: the channels still marked "delivering" wait.
    fn of(e: HistoryEntry) -> Self {
        let (waiting, done): (Vec<Delivery>, Vec<Delivery>) = e
            .deliveries
            .into_iter()
            .partition(|d| !d.ok && d.error.as_deref() == Some(DELIVERING));
        Self {
            alert: e.alert,
            done,
            waiting: waiting.into_iter().map(|d| d.channel).collect(),
        }
    }
}

/// An entity that stops matching for this long (or twice the rule's
/// interval, if longer) is quiet: its next match raises a new alert.
pub const ENTITY_QUIET: chrono::Duration = chrono::Duration::minutes(15);

/// Entities a single-event rule remembers at most; the least recently seen
/// are forgotten first.
pub const MAX_TRACKED_ENTITIES: usize = 10_000;

/// The default [`DetectOptions::max_entity_alerts`].
pub const MAX_ENTITY_ALERTS: usize = 50;

/// Splits a single-event rule's rows by entity (ADR 0031), keeping the
/// order in which each group first appears. The empty key collects rows
/// about no entity, and every row of a rule that alerts once per run.
fn split(rule: &AlertRule, columns: &[String], rows: Vec<Row>) -> Vec<(String, Vec<Row>)> {
    let auto = match &rule.group_by {
        Some(g) if g.is_empty() => return vec![(String::new(), rows)],
        Some(_) => false,
        // A volume rule counts the run's rows: one alert.
        None if rule.threshold > 0 => return vec![(String::new(), rows)],
        None => true,
    };
    let cols = entity::lower(columns);
    let mut index: std::collections::HashMap<String, usize> = Default::default();
    let mut out: Vec<(String, Vec<Row>)> = Vec::new();
    for row in rows {
        let key = if auto {
            entity::of_row(&cols, &row)
        } else {
            entity::of_row_by(&cols, &row, rule.group_by.as_deref().unwrap_or_default())
        }
        .unwrap_or_default();
        match index.get(&key) {
            Some(i) => out[*i].1.push(row),
            None => {
                index.insert(key.clone(), out.len());
                out.push((key, vec![row]));
            }
        }
    }
    out
}

/// Rows by group: the group's key and its rows.
type Groups = Vec<(String, Vec<Row>)>;

/// What a single-event run does with its groups.
#[derive(Default)]
struct EntityPlan {
    /// New alerts: group, alert id, rows.
    fresh: Vec<(String, String, Vec<Row>)>,
    /// Activity that goes on: the alert it adds to, and its rows.
    continued: Vec<(String, Vec<Row>)>,
    /// Over the cap: the summary alert's id and the groups it stands for.
    summary: Option<(String, Groups)>,
}

/// Decides, per entity, whether a run raises a new alert or adds to the
/// open one, and keeps the cap (ADR 0031). An entity's activity goes on,
/// adding evidence and notifying no one, while it was seen within `quiet`
/// and its alert is younger than [`BURST_REALERT`], or while its alert is
/// within the rule's throttle. Past the cap, the remaining entities share
/// one summary alert, and their later activity adds to it.
fn plan_entities(
    groups: Vec<(String, Vec<Row>)>,
    state: &mut RuleState,
    now: DateTime<Utc>,
    quiet: chrono::Duration,
    throttle: chrono::Duration,
    cap: usize,
    id_for: impl Fn(&str) -> String,
) -> EntityPlan {
    let goes_on = |e: &rules::EntitySeen| {
        now < e.alerted + throttle || (now <= e.seen + quiet && now < e.alerted + BURST_REALERT)
    };
    let mut plan = EntityPlan::default();
    let mut new = Vec::new();
    for (key, rows) in groups {
        match state.entities.get_mut(&key) {
            Some(e) if goes_on(e) => {
                e.seen = now;
                state.suppressed += 1;
                plan.continued.push((e.alert_id.clone(), rows));
            }
            _ => new.push((key, rows)),
        }
    }
    // By name, so a run repeated after a stop picks the same ones.
    new.sort_by(|a, b| a.0.cmp(&b.0));
    let over = if cap > 0 && new.len() > cap {
        new.split_off(cap)
    } else {
        Vec::new()
    };
    let seen = |id: &str| rules::EntitySeen {
        alert_id: id.to_string(),
        alerted: now,
        seen: now,
    };
    for (key, rows) in new {
        let id = id_for(&key);
        state.entities.insert(key.clone(), seen(&id));
        plan.fresh.push((key, id, rows));
    }
    if !over.is_empty() {
        let id = id_for("\u{1f}summary");
        for (key, _) in &over {
            state.entities.insert(key.clone(), seen(&id));
        }
        plan.summary = Some((id, over));
    }
    // Forget entities whose alert can no longer be added to.
    state.entities.retain(|_, e| {
        now < (e.alerted + throttle).max((e.seen + quiet).min(e.alerted + BURST_REALERT))
    });
    if state.entities.len() > MAX_TRACKED_ENTITIES {
        let mut by_seen: Vec<(DateTime<Utc>, String)> = state
            .entities
            .iter()
            .map(|(k, e)| (e.seen, k.clone()))
            .collect();
        by_seen.sort();
        let drop = by_seen.len() - MAX_TRACKED_ENTITIES;
        for (_, k) in by_seen.into_iter().take(drop) {
            state.entities.remove(&k);
        }
    }
    plan
}

/// The description of a summary alert.
fn summary_text(n: usize, cap: usize, description: Option<&str>) -> String {
    let mut s = format!(
        "Summary: {n} more hosts, users or IPs matched in this run, over the limit of {cap} \
         alerts per run; the first row of each is shown. Narrow the rule or add exceptions.\n\
         摘要：本次執行另有 {n} 個主機、使用者或 IP 符合，超過每次執行 {cap} 則告警的上限；\
         每個只列出第一筆。請縮小規則範圍或加入例外。"
    );
    if let Some(d) = description.filter(|d| !d.trim().is_empty()) {
        s.push_str("\n\n");
        s.push_str(d);
    }
    s
}

/// Trimmed, without empties and repeats, in the order given.
pub(crate) fn clean_tags(v: Vec<String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for t in v {
        let t = t.trim();
        if !t.is_empty() && !out.iter().any(|o| o == t) {
            out.push(t.to_string());
        }
    }
    out
}

/// Namespace of digest ids.
const DIGEST_ID_NS: uuid::Uuid = uuid::Uuid::from_u128(0x7c41_d0a2_93be_4f15_8e6a_02d7_b5c3_19e4);

/// One notification for several alerts of one run: a row per alert with
/// its entity, row count and id (ADR 0031). Never kept in the history.
fn digest<'a>(alerts: impl Iterator<Item = &'a Alert>) -> Alert {
    let alerts: Vec<&Alert> = alerts.collect();
    let first = alerts[0];
    let ids: Vec<String> = alerts.iter().map(|a| a.id.clone()).collect();
    let n = alerts.len();
    let rows: Vec<Row> = alerts
        .iter()
        .take(MAX_SAMPLE_ROWS)
        .map(|a| {
            let what = match (&a.entity, a.summary_of) {
                (_, Some(k)) => format!("{k} more (summary)"),
                (Some(e), None) => e.clone(),
                (None, None) => "-".into(),
            };
            vec![
                serde_json::Value::from(what),
                serde_json::Value::from(a.row_count),
                serde_json::Value::from(a.id.clone()),
            ]
        })
        .collect();
    Alert {
        id: uuid::Uuid::new_v5(&DIGEST_ID_NS, ids.join("\u{1f}").as_bytes()).to_string(),
        rule_id: first.rule_id.clone(),
        rule_name: first.rule_name.clone(),
        severity: alerts.iter().map(|a| a.severity).max().unwrap_or_default(),
        description: Some(format!(
            "{n} alerts from one run of this rule, one per host, user or IP. Each is in rust-soc with its events.\n\
             本次執行產生 {n} 則告警（每個主機、使用者或 IP 一則），各自的事件請在 rust-soc 查看。"
        )),
        fired_at: first.fired_at,
        window_from: alerts
            .iter()
            .map(|a| a.window_from)
            .min()
            .unwrap_or(first.window_from),
        window_to: alerts
            .iter()
            .map(|a| a.window_to)
            .max()
            .unwrap_or(first.window_to),
        row_count: n,
        truncated: alerts.iter().any(|a| a.truncated),
        columns: vec!["entity".into(), "rows".into(), "alert_id".into()],
        rows,
        sql: first.sql.clone(),
        entity: None,
        summary_of: None,
        digest_of: ids,
        context: None,
        attack: {
            let mut a: Vec<String> = Vec::new();
            for x in alerts.iter().flat_map(|a| &a.attack) {
                if !a.contains(x) {
                    a.push(x.clone());
                }
            }
            a
        },
        test: first.test,
        rule_version: first.rule_version,
    }
}

/// Rule ids of alerts raised by on-demand checks (ADR 0048). Their evidence
/// is an inventory, not events, so nothing that works on events (automatic AI
/// triage, playbooks) takes them.
pub const CHECK_RULE_PREFIX: &str = "check:";

/// Namespace of [`alert_id`]s.
const ALERT_ID_NS: uuid::Uuid = uuid::Uuid::from_u128(0x2f0b_91c4_7d3e_4a85_b6d2_59e1_0c7a_43f8);

/// An alert's id, made from its rule, its window and its group (empty for a
/// single-event rule): a run repeated after a stop gives its alerts the
/// same ids. A version 5 UUID.
pub fn alert_id(rule_id: &str, from: DateTime<Utc>, to: DateTime<Utc>, group: &str) -> String {
    let name = format!(
        "{rule_id}\u{1f}{}\u{1f}{}\u{1f}{group}",
        from.timestamp_millis(),
        to.timestamp_millis()
    );
    uuid::Uuid::new_v5(&ALERT_ID_NS, name.as_bytes()).to_string()
}

/// Replaces `$window_start` / `$window_end` with timestamp literals.
pub fn fill_window(sql: &str, from: DateTime<Utc>, to: DateTime<Utc>) -> String {
    let lit = |t: DateTime<Utc>| format!("'{}'", t.format("%Y-%m-%dT%H:%M:%S%.3fZ"));
    sql.replace(WINDOW_START, &lit(from))
        .replace(WINDOW_END, &lit(to))
}

#[cfg(test)]
mod tests;
