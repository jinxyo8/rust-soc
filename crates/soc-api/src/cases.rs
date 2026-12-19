//! Alert triage and case routes.
//!
//! | Method | Path | Purpose |
//! |---|---|---|
//! | GET | `/alerts/fired?status=&severity=&assignee=&rule_id=&case_id=&limit=&after=` | Fired alerts with their triage, newest first; `X-Total-Count` is the match count before `limit`; `X-Next-Cursor`, passed as `after`, gives the next page, which alerts fired meanwhile do not shift |
//! | GET | `/alerts/fired/{id}` | One fired alert with its triage |
//! | POST | `/alerts/fired/{id}/triage` | Change status, assignee or disposition, or add a note |
//! | GET | `/alerts/summary` | Alert counts by status and open cases |
//! | GET | `/alerts/volume?days=14&tz=UTC` | Alerts per rule per day (1 to 90 days, an IANA time zone), with how they were closed |
//! | GET/POST | `/cases?status=&open=&assignee=&limit=` | List or open cases; `open=true` leaves out closed ones |
//! | GET/PATCH | `/cases/{id}` | Read or change a case |
//! | POST | `/cases/{id}/comments` | Comment `{ "text": ... }` |
//! | POST | `/cases/{id}/alerts` | `{ "add": [...], "remove": [...] }` alert ids |
//! | GET | `/cases/metrics?days=30` | Cases opened in the last days (1 to 365) by severity: opened, closed, time to acknowledge and to close, tasks |
//! | GET | `/case-templates` | The response plans from `[[case_templates]]` |
//! | GET | `/cases/{id}/observables` | IPs, users, hosts, hashes and domains from its alerts, with threat-intel matches and other cases that hold them |
//! | GET | `/cases/{id}/report` | The case as a Markdown report (a download) |
//! | POST | `/cases/{id}/tasks` | Add a task `{ "title": ... }` |
//! | PATCH | `/cases/{id}/tasks/{task}` | Change a task's `status` (`todo`, `in_progress`, `done`, `skipped`) or `owner` |
//! | POST | `/cases/{id}/template` | Apply a response plan by hand `{ "name": ... }` |
//! | POST | `/alerts/fired/{id}/investigate` | Run the AI investigation agent; its report becomes a note |
//! | POST | `/cases/{id}/investigate` | The same for a case; the report becomes a comment |
//!
//! `assignee=none` lists unassigned alerts or cases. Viewers read; analysts change.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::json;
use soc_auth::Principal;
use soc_cases::volume::{DEFAULT_DAYS, RuleInfo, Volume, VolumeQuery};
use soc_cases::{
    Case, CaseError, CaseFilter, CaseUpdate, NewCase, QueueFilter, QueueItem, Summary, TriageUpdate,
};

use crate::{ApiError, ApiResult, AppState};

impl From<CaseError> for ApiError {
    fn from(e: CaseError) -> Self {
        let status = match e {
            CaseError::Invalid(_) => StatusCode::BAD_REQUEST,
            CaseError::NotFound(_) => StatusCode::NOT_FOUND,
            CaseError::Conflict(_) => StatusCode::CONFLICT,
            CaseError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        ApiError(status, e.to_string())
    }
}

/// Who may be assigned alerts and cases: enabled accounts, or anyone before
/// the first account exists.
pub fn assignees(
    auth: soc_auth::AuthService,
) -> impl Fn() -> Option<Vec<String>> + Send + Sync + 'static {
    move || {
        auth.has_users().then(|| {
            auth.list_users()
                .into_iter()
                .filter(|u| !u.disabled)
                .map(|u| u.username)
                .collect()
        })
    }
}

pub(crate) fn read_routes() -> Router<AppState> {
    Router::new()
        .route("/alerts/fired", get(queue))
        .route("/alerts/fired/{id}", get(alert))
        .route("/alerts/summary", get(summary))
        .route("/alerts/volume", get(volume))
        .route("/cases", get(list_cases))
        .route("/cases/metrics", get(metrics))
        .route("/case-templates", get(templates))
        .route("/cases/{id}", get(read_case))
        .route("/cases/{id}/observables", get(observables))
        .route("/cases/{id}/report", get(report))
}

pub(crate) fn write_routes() -> Router<AppState> {
    Router::new()
        .route("/alerts/fired/{id}/triage", post(triage))
        .route("/cases", post(create_case))
        .route("/cases/{id}", axum::routing::patch(update_case))
        .route("/cases/{id}/comments", post(comment))
        .route("/cases/{id}/alerts", post(change_alerts))
        .route("/cases/{id}/tasks", post(add_task))
        .route(
            "/cases/{id}/tasks/{task}",
            axum::routing::patch(update_task),
        )
        .route("/cases/{id}/template", post(apply_template))
        .route("/alerts/fired/{id}/investigate", post(investigate_alert))
        .route("/cases/{id}/investigate", post(investigate_case))
}

/// Header carrying how many rows matched before `limit` cut the list.
/// 回應標頭：套用 `limit` 前符合條件的總筆數。
const TOTAL_HEADER: &str = "x-total-count";

fn total_header(total: usize) -> [(&'static str, String); 1] {
    [(TOTAL_HEADER, total.to_string())]
}

async fn queue(
    State(s): State<AppState>,
    Query(f): Query<QueueFilter>,
) -> Result<(axum::http::HeaderMap, Json<Vec<QueueItem>>), ApiError> {
    let page = s.cases.queue_page(&f)?;
    let mut h = axum::http::HeaderMap::new();
    let [(name, value)] = total_header(page.total);
    h.insert(name, value.parse().expect("a number"));
    if let Some(next) = page.next.as_deref().and_then(|n| n.parse().ok()) {
        h.insert(NEXT_HEADER, next);
    }
    Ok((h, Json(page.items)))
}

/// The cursor for the next page of `/alerts/fired`: pass it as `after`.
const NEXT_HEADER: &str = "x-next-cursor";

async fn alert(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<QueueItem> {
    Ok(Json(s.cases.alert(&id)?))
}

async fn summary(State(s): State<AppState>) -> ApiResult<Summary> {
    Ok(Json(s.cases.summary()?))
}

#[derive(Deserialize)]
struct VolumeParams {
    days: Option<u32>,
    tz: Option<String>,
}

async fn volume(State(s): State<AppState>, Query(p): Query<VolumeParams>) -> ApiResult<Volume> {
    let q = VolumeQuery::new(
        p.days.unwrap_or(DEFAULT_DAYS),
        p.tz.as_deref().unwrap_or("UTC"),
    )?;
    let rules: Vec<RuleInfo> = s
        .alerts
        .list()
        .into_iter()
        .map(|v| RuleInfo {
            id: v.rule.id,
            name: v.rule.name,
            severity: v.rule.severity,
            enabled: v.rule.enabled,
            created: v.rule.created,
        })
        .collect();
    Ok(Json(s.cases.volume(&q, &rules, chrono::Utc::now())?))
}

async fn triage(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    Json(u): Json<TriageUpdate>,
) -> ApiResult<QueueItem> {
    let item = s.cases.triage(&id, u, &p.username)?;
    s.audit.record(
        "alert.triage",
        Some(&p.username),
        json!({ "id": id, "status": item.triage.status, "assignee": item.triage.assignee,
                "disposition": item.triage.disposition }),
    );
    Ok(Json(item))
}

async fn list_cases(
    State(s): State<AppState>,
    Query(f): Query<CaseFilter>,
) -> ([(&'static str, String); 1], Json<Vec<Case>>) {
    let (cases, total) = s.cases.cases_page(&f);
    (total_header(total), Json(cases))
}

async fn read_case(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Case> {
    Ok(Json(s.cases.case(&id)?))
}

async fn create_case(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Json(n): Json<NewCase>,
) -> Result<(StatusCode, Json<Case>), ApiError> {
    let c = s.cases.create_case(n, &p.username)?;
    s.audit.record(
        "case.create",
        Some(&p.username),
        json!({ "id": c.id, "title": c.title, "alerts": c.alerts.len() }),
    );
    Ok((StatusCode::CREATED, Json(c)))
}

async fn update_case(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    Json(u): Json<CaseUpdate>,
) -> ApiResult<Case> {
    let c = s.cases.update_case(&id, u, &p.username)?;
    s.audit.record(
        "case.update",
        Some(&p.username),
        json!({ "id": c.id, "status": c.status, "assignee": c.assignee, "disposition": c.disposition }),
    );
    Ok(Json(c))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CommentBody {
    text: String,
}

async fn comment(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    Json(b): Json<CommentBody>,
) -> ApiResult<Case> {
    let c = s.cases.comment(&id, &b.text, &p.username)?;
    s.audit
        .record("case.comment", Some(&p.username), json!({ "id": id }));
    Ok(Json(c))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AlertsBody {
    #[serde(default)]
    add: Vec<String>,
    #[serde(default)]
    remove: Vec<String>,
}

async fn change_alerts(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    Json(b): Json<AlertsBody>,
) -> ApiResult<Case> {
    let c = s.cases.change_alerts(&id, &b.add, &b.remove, &p.username)?;
    s.audit.record(
        "case.alerts",
        Some(&p.username),
        json!({ "id": id, "add": b.add, "remove": b.remove }),
    );
    Ok(Json(c))
}

#[derive(Deserialize)]
struct MetricsParams {
    #[serde(default = "default_metric_days")]
    days: u32,
}

fn default_metric_days() -> u32 {
    30
}

async fn metrics(
    State(s): State<AppState>,
    Query(p): Query<MetricsParams>,
) -> ApiResult<soc_cases::CaseMetrics> {
    if !(1..=365).contains(&p.days) {
        return Err(ApiError(StatusCode::BAD_REQUEST, "days is 1 to 365".into()));
    }
    Ok(Json(s.cases.metrics(p.days, chrono::Utc::now())))
}

async fn templates(State(s): State<AppState>) -> Json<Vec<soc_cases::CaseTemplate>> {
    Json(s.cases.templates())
}

async fn observables(
    State(s): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    let found = s.cases.observables(&id)?;
    let elsewhere = s.cases.seen_elsewhere(&id);
    let now = chrono::Utc::now();
    let out: Vec<serde_json::Value> = found
        .into_iter()
        .map(|o| {
            let intel: Vec<serde_json::Value> = s
                .intel
                .check(&o.value, now)
                .into_iter()
                .map(|h| json!({ "feed": h.feed, "indicator": h.indicator, "note": h.note }))
                .collect();
            let other_cases = elsewhere
                .get(&format!("{}:{}", o.kind, o.value))
                .cloned()
                .unwrap_or_default();
            json!({
                "kind": o.kind,
                "value": o.value,
                "alerts": o.alerts,
                "tags": o.tags,
                "intel": intel,
                "other_cases": other_cases,
            })
        })
        .collect();
    Ok(Json(json!(out)))
}

async fn report(
    State(s): State<AppState>,
    Path(id): Path<String>,
) -> Result<axum::response::Response, ApiError> {
    use axum::response::IntoResponse;
    s.cases.observables(&id)?;
    let case = s.cases.case(&id)?;
    let md = soc_cases::workflow::report(&case);
    Ok((
        [
            ("content-type", "text/markdown; charset=utf-8".to_string()),
            (
                "content-disposition",
                format!("attachment; filename=\"case-{}.md\"", case.id),
            ),
        ],
        md,
    )
        .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskBody {
    title: String,
}

async fn add_task(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    Json(b): Json<TaskBody>,
) -> ApiResult<Case> {
    let c = s.cases.add_task(&id, &b.title, &p.username)?;
    s.audit.record(
        "case.task",
        Some(&p.username),
        json!({ "id": id, "added": b.title }),
    );
    Ok(Json(c))
}

async fn update_task(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path((id, task)): Path<(String, u32)>,
    Json(u): Json<soc_cases::TaskUpdate>,
) -> ApiResult<Case> {
    let c = s.cases.update_task(&id, task, u, &p.username)?;
    let t = c.tasks.iter().find(|t| t.id == task);
    s.audit.record(
        "case.task",
        Some(&p.username),
        json!({ "id": id, "task": task, "status": t.map(|t| t.status), "owner": t.and_then(|t| t.owner.clone()) }),
    );
    Ok(Json(c))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TemplateBody {
    name: String,
}

async fn apply_template(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    Json(b): Json<TemplateBody>,
) -> ApiResult<Case> {
    let c = s.cases.apply_template_by_name(&id, &b.name, &p.username)?;
    s.audit.record(
        "case.template",
        Some(&p.username),
        json!({ "id": id, "template": b.name }),
    );
    Ok(Json(c))
}

fn investigator(s: &AppState) -> Result<std::sync::Arc<soc_investigate::Investigator>, ApiError> {
    s.ai.investigator().ok_or_else(|| {
        ApiError(
            StatusCode::SERVICE_UNAVAILABLE,
            "AI investigation is not configured; an admin can set it up under Settings".into(),
        )
    })
}

/// Runs the agent on one alert and adds its report as a note. The alert's
/// status, assignee and verdict do not change.
async fn investigate_alert(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    let agent = investigator(&s)?;
    let item = s.cases.alert(&id)?;
    let _slot = agent
        .admit(&p.username)
        .map_err(|b| ApiError(StatusCode::TOO_MANY_REQUESTS, b.to_string()))?;
    let notes: Vec<String> = item.triage.notes.iter().map(|n| n.text.clone()).collect();
    let mut brief = soc_investigate::alert_brief(&item.entry.alert, &notes);
    crate::entities::Entities::from_state(&s).add_to_brief(
        &mut brief,
        item.entry.alert.entity.as_deref(),
        std::slice::from_ref(&item.entry.alert.id),
        chrono::Utc::now(),
    );
    let inv = agent
        .investigate(
            &item.entry.alert.rule_name,
            &brief,
            &s.engine,
            Some(&p.username),
        )
        .await;
    let note = TriageUpdate {
        note: Some(inv.report(&p.username)),
        ..Default::default()
    };
    let item = s.cases.triage(&id, note, &p.username)?;
    s.audit.record(
        "alert.investigate",
        Some(&p.username),
        json!({ "id": id, "steps": inv.steps.len(), "verdict": inv.verdict, "finished": inv.finished,
                "suspected_injection": inv.suspected_injection.len() }),
    );
    Ok(Json(json!({ "investigation": inv, "alert": item })))
}

/// Runs the agent on a case and adds its report as a comment.
async fn investigate_case(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> ApiResult<serde_json::Value> {
    let agent = investigator(&s)?;
    let case = s.cases.case(&id)?;
    let _slot = agent
        .admit(&p.username)
        .map_err(|b| ApiError(StatusCode::TOO_MANY_REQUESTS, b.to_string()))?;
    // Alerts that left the history file are described from the case's copy.
    let alerts: Vec<soc_notify::Alert> = case
        .alerts
        .iter()
        .map(|a| match s.cases.alert(&a.id) {
            Ok(item) => item.entry.alert,
            Err(_) => soc_notify::Alert {
                id: a.id.clone(),
                rule_id: a.rule_id.clone(),
                rule_name: a.rule_name.clone(),
                severity: a.severity,
                description: None,
                fired_at: a.fired_at,
                window_from: a.fired_at,
                window_to: a.fired_at,
                row_count: a.row_count,
                truncated: false,
                columns: vec![],
                rows: vec![],
                sql: String::new(),
                ..Default::default()
            },
        })
        .collect();
    let comments: Vec<String> = case
        .timeline
        .iter()
        .filter_map(|e| match &e.event {
            soc_cases::CaseEvent::Comment { text } => Some(text.clone()),
            _ => None,
        })
        .collect();
    let mut brief = soc_investigate::case_brief(&case.title, &case.description, &alerts, &comments);
    let own: Vec<String> = case
        .alerts
        .iter()
        .map(|a| a.id.clone())
        .chain(std::iter::once(case.id.clone()))
        .collect();
    crate::entities::Entities::from_state(&s).add_to_brief(
        &mut brief,
        case.entities.first().map(String::as_str),
        &own,
        chrono::Utc::now(),
    );
    let inv = agent
        .investigate(&case.title, &brief, &s.engine, Some(&p.username))
        .await;
    let case = s
        .cases
        .comment(&id, &inv.report(&p.username), &p.username)?;
    s.audit.record(
        "case.investigate",
        Some(&p.username),
        json!({ "id": id, "steps": inv.steps.len(), "verdict": inv.verdict, "finished": inv.finished,
                "suspected_injection": inv.suspected_injection.len() }),
    );
    Ok(Json(json!({ "investigation": inv, "case": case })))
}
