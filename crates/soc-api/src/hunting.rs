//! AI threat hunting: the investigation agent searches the logs for what a
//! hypothesis describes, with no alert to start from, on a schedule
//! (`[[hunting.hunts]]`) or when an analyst asks.
//!
//! - **The hypothesis is the task.** It comes from the SOC's staff (the
//!   config file), so it goes to the model outside the data markers; the
//!   logs the model reads stay data, as in every investigation.
//! - **A lead, not a verdict.** When the hunter reports a true positive
//!   backed by verified citations (each cited event was shown to it and is
//!   in the store), Rust files a lead: an alert at low or medium severity
//!   whose rows are the cited events as the store holds them, never model
//!   text, plus the hunter's report as a note. It then goes through the
//!   queue like any alert: automatic triage, with its own checks, may
//!   escalate it; nothing pages because of the hunter alone.
//! - **Once per event.** Events already in an earlier lead of the same hunt
//!   are left out, and a lead with none left is not filed.
//! - **Limits.** Scheduled hunts share the investigator with analysts and
//!   automatic triage: at most `per_hour` runs an hour, never in the last
//!   free slot, one hunt per check. A hunt an analyst runs counts against
//!   that analyst's own limit.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use utoipa_axum::{router::OpenApiRouter, routes};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use soc_auth::Principal;
use soc_cases::{CaseService, TriageUpdate};
use soc_detect::{AlertHistory, HistoryEntry};
use soc_investigate::evidence::{EventFacts, Support};
use soc_investigate::{Brief, Investigation, Investigator, Specialist, Verdict};
use soc_notify::{Alert, Severity};
use soc_query::QueryEngine;
use tokio_util::sync::CancellationToken;

use crate::{ApiError, ApiResult, AppState, AuditLog};

/// Who scheduled hunts run as. Not a valid username (it has a space).
pub const ACTOR: &str = "AI hunting";

/// Leads' rule ids are this and the hunt's name.
pub const RULE_PREFIX: &str = "hunt:";

/// Events in one lead at most.
pub const MAX_LEAD_EVENTS: usize = 20;

/// Earlier leads of a hunt read to leave their events out.
const PAST_LEADS: usize = 200;

pub const MAX_HUNTS: usize = 100;
/// Queries one hunt may run at most, as for an investigation.
pub const MAX_STEPS: usize = soc_investigate::MAX_STEPS;
/// After a run that did not finish (the provider was down), a scheduled
/// hunt is tried again this soon rather than a whole interval later.
const RETRY_AFTER: TimeDelta = TimeDelta::hours(1);
const MAX_HYPOTHESIS: usize = 2_000;
const MAX_EVERY_HOURS: u64 = 24 * 7;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HuntingConfig {
    /// Scheduled runs an hour at most, all hunts together; 0 runs hunts
    /// only when an analyst asks.
    #[serde(default = "default_per_hour")]
    pub per_hour: usize,
    /// Queries a hunt may run; default: the investigator's.
    #[serde(default)]
    pub steps: Option<usize>,
    #[serde(default)]
    pub hunts: Vec<Hunt>,
}

impl Default for HuntingConfig {
    fn default() -> Self {
        Self {
            per_hour: default_per_hour(),
            steps: None,
            hunts: Vec::new(),
        }
    }
}

fn default_per_hour() -> usize {
    2
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hunt {
    pub name: String,
    /// What to look for, in plain words.
    pub hypothesis: String,
    /// Hours between scheduled runs; 0 runs it only when an analyst asks.
    #[serde(default = "default_every")]
    pub every_hours: u64,
    /// Hours of logs each run searches.
    #[serde(default = "default_lookback")]
    pub lookback_hours: u64,
    /// The lead's severity: low or medium. A lead is checked by triage
    /// before anything pages.
    #[serde(default = "default_severity")]
    pub severity: Severity,
}

fn default_every() -> u64 {
    24
}

fn default_lookback() -> u64 {
    24
}

fn default_severity() -> Severity {
    Severity::Low
}

impl HuntingConfig {
    /// Checks the hunts; `max_lookback_hours` is the query time limit.
    pub fn check(&self, max_lookback_hours: u64) -> Result<(), String> {
        if let Some(n) = self.steps
            && !(1..=MAX_STEPS).contains(&n)
        {
            return Err(format!("hunting.steps must be 1 to {MAX_STEPS}"));
        }
        if self.hunts.len() > MAX_HUNTS {
            return Err(format!("at most {MAX_HUNTS} hunts"));
        }
        let mut names = HashSet::new();
        for h in &self.hunts {
            let n = h.name.trim();
            if n.is_empty() || n.chars().count() > 100 || n.chars().any(char::is_control) {
                return Err("a hunt needs a name of 1 to 100 printable characters".into());
            }
            if !names.insert(n.to_lowercase()) {
                return Err(format!("two hunts are named {n}"));
            }
            if h.hypothesis.trim().is_empty() || h.hypothesis.chars().count() > MAX_HYPOTHESIS {
                return Err(format!(
                    "hunt {n}: the hypothesis needs 1 to {MAX_HYPOTHESIS} characters"
                ));
            }
            if h.every_hours > MAX_EVERY_HOURS {
                return Err(format!(
                    "hunt {n}: every_hours is at most {MAX_EVERY_HOURS}"
                ));
            }
            if h.lookback_hours == 0 || h.lookback_hours > max_lookback_hours {
                return Err(format!(
                    "hunt {n}: lookback_hours must be 1 to {max_lookback_hours} (the query time limit)"
                ));
            }
            if h.severity > Severity::Medium {
                return Err(format!(
                    "hunt {n}: a lead is at most medium; automatic triage escalates it when the events bear it out"
                ));
            }
        }
        Ok(())
    }
}

/// The last run of a hunt.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HuntRun {
    pub at: DateTime<Utc>,
    pub by: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict: Option<Verdict>,
    pub finished: bool,
    /// The lead filed, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lead: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Text written to instruct an AI was in what the hunter read, so no
    /// lead was filed: the model may have been steered. An analyst should
    /// read the run (`POST /hunts/{name}/run` shows it in full).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub review: bool,
}

/// The investigator in use; `None` when AI is off.
pub type AgentSource = Arc<dyn Fn() -> Option<Arc<Investigator>> + Send + Sync>;

/// Runs hunts and keeps their last runs.
#[derive(Clone)]
pub struct Hunter {
    agent: AgentSource,
    cfg: Arc<HuntingConfig>,
    cases: CaseService,
    history: AlertHistory,
    engine: QueryEngine,
    audit: AuditLog,
    runs: Arc<Mutex<BTreeMap<String, HuntRun>>>,
    /// Where the last runs are kept; `None` keeps them in memory.
    path: Option<PathBuf>,
    /// Held while a lead is checked against earlier ones and filed, so two
    /// runs of a hunt never file the same event twice.
    filing: Arc<tokio::sync::Mutex<()>>,
}

impl Hunter {
    pub fn new(
        agent: impl Fn() -> Option<Arc<Investigator>> + Send + Sync + 'static,
        cfg: HuntingConfig,
        cases: CaseService,
        history: AlertHistory,
        engine: QueryEngine,
        audit: AuditLog,
        path: Option<PathBuf>,
    ) -> Self {
        let runs = match path.as_ref().map(std::fs::read) {
            None => BTreeMap::new(),
            Some(Err(e)) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Some(Err(e)) => {
                tracing::error!(error = %e, "AI hunting: reading the last runs; every hunt is due");
                BTreeMap::new()
            }
            Some(Ok(b)) => serde_json::from_slice::<BTreeMap<String, HuntRun>>(&b)
                .unwrap_or_else(|e| {
                    tracing::error!(error = %e, "AI hunting: the last runs file is damaged; every hunt is due");
                    BTreeMap::new()
                })
                .into_iter()
                // Hunts no longer in the config are forgotten.
                .filter(|(n, _)| cfg.hunts.iter().any(|h| &h.name == n))
                .collect(),
        };
        Self {
            agent: Arc::new(agent),
            cfg: Arc::new(cfg),
            cases,
            history,
            engine,
            audit,
            runs: Arc::new(Mutex::new(runs)),
            path,
            filing: Default::default(),
        }
    }

    pub fn hunts(&self) -> &[Hunt] {
        &self.cfg.hunts
    }

    pub fn last_run(&self, name: &str) -> Option<HuntRun> {
        self.runs.lock().expect("hunt lock").get(name).cloned()
    }

    /// Runs the first scheduled hunt that is due, until `shutdown`,
    /// checking every `every`. A check that panics is logged.
    pub async fn run(self, every: Duration, shutdown: CancellationToken) {
        if self.cfg.per_hour == 0 || !self.cfg.hunts.iter().any(|h| h.every_hours > 0) {
            return;
        }
        loop {
            let me = self.clone();
            let stop = shutdown.clone();
            if let Err(e) = tokio::spawn(async move { me.tick(&stop).await }).await {
                tracing::error!(error = %e, "AI hunting: a check stopped; the next check runs as usual");
            }
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = tokio::time::sleep(every) => {}
            }
        }
    }

    /// Runs the scheduled hunt that has waited longest, if one is due and
    /// a slot and the budget allow. Returns whether one ran.
    pub async fn tick(&self, shutdown: &CancellationToken) -> bool {
        let now = Utc::now();
        let due = {
            let runs = self.runs.lock().expect("hunt lock");
            self.cfg
                .hunts
                .iter()
                .filter(|h| h.every_hours > 0)
                .filter_map(|h| {
                    let run = runs.get(&h.name);
                    let last = run.map(|r| r.at);
                    let mut wait = TimeDelta::hours(h.every_hours as i64);
                    // A run that did not finish covered nothing: try again
                    // soon, not a whole interval later.
                    if run.is_some_and(|r| !r.finished) {
                        wait = wait.min(RETRY_AFTER);
                    }
                    last.is_none_or(|t| now - t >= wait).then_some((last, h))
                })
                .min_by_key(|(last, _)| *last)
                .map(|(_, h)| h.clone())
        };
        let Some(hunt) = due else { return false };
        let Some(agent) = (self.agent)() else {
            return false;
        };
        if self.cfg.per_hour == 0 {
            return false;
        }
        let Ok(_slot) = agent.admit_background(ACTOR, self.cfg.per_hour) else {
            return false;
        };
        tokio::select! {
            _ = shutdown.cancelled() => false,
            _ = self.hunt(&agent, &hunt, ACTOR) => true,
        }
    }

    /// Runs `hunt` as `by` (the caller holds a slot), files a lead when the
    /// result bears one out, and records the run.
    pub async fn hunt(
        &self,
        agent: &Investigator,
        hunt: &Hunt,
        by: &str,
    ) -> (Investigation, HuntRun) {
        let to = Utc::now();
        let from = to - TimeDelta::hours(hunt.lookback_hours as i64);
        let brief = Brief {
            text: format!(
                "Hypothesis: {}\n\nTime range: the last {} hours, from {} to {} (UTC). Search only in that range.",
                hunt.hypothesis.trim(),
                hunt.lookback_hours,
                from.format("%Y-%m-%dT%H:%M:%SZ"),
                to.format("%Y-%m-%dT%H:%M:%SZ"),
            ),
            ..Default::default()
        };
        let inv = agent
            .investigate_as(
                Specialist::Hunter,
                self.cfg.steps,
                &format!("hunt: {}", hunt.name),
                &brief,
                &self.engine,
                Some(by),
            )
            .await;
        let mut run = HuntRun {
            at: to,
            by: by.to_string(),
            verdict: Some(inv.verdict),
            finished: inv.finished,
            lead: None,
            error: None,
            review: false,
        };
        if !inv.suspected_injection.is_empty() || !inv.injection_in_results.is_empty() {
            // The logs it read tried to instruct the model, so its choice of
            // events may be the attacker's: an analyst reads the run.
            run.review = true;
            tracing::warn!(hunt = %hunt.name, "AI hunting: text written to instruct an AI in what the hunter read; no lead filed");
        } else {
            match self.file_lead(hunt, &inv, from, to, by).await {
                Ok(lead) => run.lead = lead,
                Err(e) => {
                    tracing::warn!(hunt = %hunt.name, error = %e, "AI hunting: filing a lead");
                    run.error = Some(e);
                }
            }
        }
        self.audit.record(
            "hunt.run",
            Some(by),
            json!({ "hunt": hunt.name, "verdict": inv.verdict, "finished": inv.finished,
                    "steps": inv.steps.len(), "lead": run.lead, "review": run.review,
                    "injection_in_results": inv.injection_in_results.len() }),
        );
        self.remember(&hunt.name, run.clone());
        (inv, run)
    }

    async fn file_lead(
        &self,
        hunt: &Hunt,
        inv: &Investigation,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        by: &str,
    ) -> Result<Option<String>, String> {
        let _filing = self.filing.lock().await;
        let rule_id = format!("{RULE_PREFIX}{}", hunt.name);
        let history = self.history.clone();
        let rid = rule_id.clone();
        let earlier = tokio::task::spawn_blocking(move || history.recent(PAST_LEADS, Some(&rid)))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        let seen: HashSet<String> = earlier.iter().flat_map(|e| lead_events(&e.alert)).collect();
        let Some(alert) = lead(hunt, inv, &seen, from, to) else {
            return Ok(None);
        };
        let id = alert.id.clone();
        let entry = HistoryEntry {
            alert,
            deliveries: Vec::new(),
        };
        let history = self.history.clone();
        tokio::task::spawn_blocking(move || history.append(&entry))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        // The report as a note, so the analyst sees why; marked as model
        // output, so a later investigation leaves it out of its brief.
        let note = TriageUpdate {
            note: Some(inv.report(&format!("{by} / AI 狩獵"))),
            ..Default::default()
        };
        let cases = self.cases.clone();
        let lead_id = id.clone();
        let noted = tokio::task::spawn_blocking(move || cases.triage(&lead_id, note, ACTOR)).await;
        if !matches!(noted, Ok(Ok(_))) {
            tracing::warn!(lead = %id, "AI hunting: adding the report to the lead");
        }
        Ok(Some(id))
    }

    fn remember(&self, name: &str, run: HuntRun) {
        let mut runs = self.runs.lock().expect("hunt lock");
        runs.insert(name.to_string(), run);
        if let Some(path) = &self.path {
            let r = serde_json::to_vec_pretty(&*runs)
                .map_err(std::io::Error::other)
                .and_then(|b| save(path, &b));
            if let Err(e) = r {
                tracing::error!(error = %e, "AI hunting: saving the last runs");
            }
        }
    }
}

/// Writes `bytes` to `path` through a new temporary file of its own
/// (never one that is already there, such as a planted link), readable by
/// the server's user only, synced before it replaces `path`.
fn save(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = path.with_extension(format!("tmp.{}", uuid::Uuid::new_v4().simple()));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let r = o.open(&tmp).and_then(|mut f| {
        f.write_all(bytes)?;
        f.sync_all()
    });
    let r = r.and_then(|()| std::fs::rename(&tmp, path));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

/// An event time as the store gives it (RFC 3339, or `YYYY-MM-DD HH:MM:SS`
/// in UTC).
fn event_time(t: &str) -> Option<DateTime<Utc>> {
    if let Ok(d) = DateTime::parse_from_rfc3339(t) {
        return Some(d.with_timezone(&Utc));
    }
    ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"]
        .iter()
        .find_map(|f| chrono::NaiveDateTime::parse_from_str(t.trim_end_matches('Z'), f).ok())
        .map(|n| n.and_utc())
}

/// Lead columns: event columns, so a brief of the lead finds its events,
/// users, addresses and hosts like those of any alert.
const LEAD_COLUMNS: [&str; 7] = [
    "time",
    "source_type",
    "api_operation",
    "actor_user_name",
    "src_endpoint_ip",
    "device_hostname",
    "uid",
];

/// The event ids in a lead.
fn lead_events(a: &Alert) -> Vec<String> {
    let Some(i) = a.columns.iter().position(|c| c == "uid") else {
        return Vec::new();
    };
    a.rows
        .iter()
        .filter_map(|r| r.get(i).and_then(|v| v.as_str()).map(str::to_string))
        .collect()
}

/// The lead `inv` bears out, if any: a true positive with verified
/// citations of events not in an earlier lead (`seen`). Its rows are the
/// stored facts of those events; no model text goes in it.
pub fn lead(
    hunt: &Hunt,
    inv: &Investigation,
    seen: &HashSet<String>,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
) -> Option<Alert> {
    if !inv.finished || inv.verdict != Verdict::TruePositive {
        return None;
    }
    let mut ids: Vec<&str> = Vec::new();
    let mut verified = 0;
    for f in inv
        .checked
        .iter()
        .filter(|f| f.support == Support::Verified)
    {
        verified += 1;
        for c in &f.cites {
            if !seen.contains(c) && !ids.contains(&c.as_str()) && ids.len() < MAX_LEAD_EVENTS {
                ids.push(c);
            }
        }
    }
    // Only events of the hunt's time range: the range is in the prompt,
    // but the model writes its own queries.
    let facts: Vec<&EventFacts> = ids
        .iter()
        .filter_map(|id| inv.cited_events.iter().find(|e| e.uid == *id))
        .filter(|e| event_time(&e.time).is_some_and(|t| t >= from && t <= to))
        .collect();
    if facts.is_empty() {
        return None;
    }
    let clean = |v: &str| -> serde_json::Value {
        if soc_investigate::guard::scan([v]).is_empty() {
            v.chars().take(200).collect::<String>().into()
        } else {
            "(withheld: text written to instruct an AI / 已隱藏：試圖向 AI 下指令的文字)".into()
        }
    };
    let rows: Vec<Vec<serde_json::Value>> = facts
        .iter()
        .map(|e| {
            vec![
                clean(&e.time),
                clean(&e.source),
                clean(&e.page_operation),
                clean(&e.user),
                clean(&e.ip),
                clean(&e.host),
                // A verified uid: an id the store holds.
                e.uid.clone().into(),
            ]
        })
        .collect();
    let uids: BTreeSet<&str> = facts.iter().map(|e| e.uid.as_str()).collect();
    let list = uids
        .iter()
        .map(|u| format!("'{}'", u.replace('\'', "''")))
        .collect::<Vec<_>>()
        .join(", ");
    Some(Alert {
        id: uuid::Uuid::now_v7().to_string(),
        rule_id: format!("{RULE_PREFIX}{}", hunt.name),
        rule_name: format!("AI hunt lead / AI 狩獵線索: {}", hunt.name),
        severity: hunt.severity.min(Severity::Medium),
        description: Some(format!(
            "Hypothesis / 假設: {}\n\nFound by AI hunting: a lead to check, not a verdict. The rows are the cited events as stored; \
             the hunter's report is a note. 由 AI 狩獵找到：待查證的線索，並非結論。列出的是所引用事件的儲存內容，狩獵報告在備註中。\n\
             Confidence / 置信度: {:?} · verified findings / 已核驗發現: {verified}",
            hunt.hypothesis.trim(),
            inv.confidence,
        )),
        fired_at: Utc::now(),
        window_from: from,
        window_to: to,
        row_count: rows.len(),
        truncated: false,
        columns: LEAD_COLUMNS.iter().map(|c| c.to_string()).collect(),
        rows,
        sql: format!(
            "SELECT {} FROM events WHERE time >= TIMESTAMP '{}' AND time <= TIMESTAMP '{}' AND uid IN ({list})",
            LEAD_COLUMNS.join(", "),
            from.format("%Y-%m-%dT%H:%M:%S%.3fZ"),
            to.format("%Y-%m-%dT%H:%M:%S%.3fZ"),
        ),
        ..Default::default()
    })
}

/// `GET /hunts`: the hunts and their last runs. `POST /hunts/{name}/run`:
/// run one now, as the analyst.
pub(crate) fn read_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list))
}

pub(crate) fn write_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(run_now))
}

#[utoipa::path(
    get,
    path = "/hunts",
    tag = "hunting",
    operation_id = "hunting_list",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn list(State(s): State<AppState>) -> ApiResult<serde_json::Value> {
    let hunts: Vec<_> = s
        .hunter
        .hunts()
        .iter()
        .map(|h| json!({ "hunt": h, "last_run": s.hunter.last_run(&h.name) }))
        .collect();
    Ok(Json(json!(hunts)))
}

#[utoipa::path(
    post,
    path = "/hunts/{name}/run",
    tag = "hunting",
    operation_id = "hunting_run_now",
    params(("name" = String, Path)),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn run_now(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(name): Path<String>,
) -> ApiResult<serde_json::Value> {
    let hunt = s
        .hunter
        .hunts()
        .iter()
        .find(|h| h.name == name)
        .cloned()
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("no hunt named {name}")))?;
    let agent = s.ai.investigator().ok_or_else(|| {
        ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "AI investigation is not configured; an admin can set it up under Settings".into(),
        )
    })?;
    let _slot = agent
        .admit(&p.username)
        .map_err(|b| ApiError(StatusCode::TOO_MANY_REQUESTS, b.to_string()))?;
    let (inv, run) = s.hunter.hunt(&agent, &hunt, &p.username).await;
    Ok(Json(json!({ "investigation": inv, "run": run })))
}
