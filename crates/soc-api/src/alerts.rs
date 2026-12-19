//! Alert rule routes, under `/api/v1/alerts`.
//!
//! | Method | Path | Purpose |
//! |---|---|---|
//! | GET | `/alerts/rules` | Rules with their run state |
//! | POST | `/alerts/rules` | Create a rule |
//! | GET/PUT/DELETE | `/alerts/rules/{id}` | Read, replace or delete a rule |
//! | POST | `/alerts/rules/{id}/enable` / `/disable` | Switch a rule on or off |
//! | POST | `/alerts/rules/{id}/test` | Run once now; no notification, no state change |
//! | GET | `/alerts/rules/{id}/versions` | The rule's versions, oldest first (ADR 0037) |
//! | POST | `/alerts/rules/{id}/versions/{n}/restore` | Bring version `n` back (custom rules) |
//! | POST | `/alerts/rules/{id}/mode` | `{"mode":"test"|"live"}` |
//! | POST | `/alerts/rules/{id}/retrohunt` | `{"from","to"}`: run the rule over a past range |
//! | GET | `/retrohunts`, `/retrohunts/{id}` | Retrohunt runs, and one with its alerts |
//! | POST | `/retrohunts/{id}/cancel` | Stop a running retrohunt |
//! | GET | `/alerts/history?limit=&rule_id=` | Fired alerts, newest first |
//! | GET | `/alerts/channels` | Configured channel names and types |
//! | GET | `/alerts/rules/export` | Custom rules as NDJSON, one per line |
//! | POST | `/alerts/rules/import?apply=` | Check (default) or apply NDJSON rules |

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use soc_auth::Principal;
use soc_detect::{
    AlertRule, DetectError, ExportedRule, HistoryEntry, HuntRun, ImportReport, RuleInput, RuleMode,
    RuleVersion, RuleView, TestResult,
};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{ApiError, ApiResult, AppState};

impl From<DetectError> for ApiError {
    fn from(e: DetectError) -> Self {
        match e {
            DetectError::Invalid(m) => ApiError(StatusCode::BAD_REQUEST, m),
            DetectError::Query(q) => q.into(),
            DetectError::NotFound(_) => ApiError(StatusCode::NOT_FOUND, e.to_string()),
            DetectError::Io(_) | DetectError::Incomplete(_) => {
                ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
            }
        }
    }
}

/// Viewers may read rules, history and channels.
pub(crate) fn read_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list))
        .routes(routes!(export))
        .routes(routes!(read))
        .routes(routes!(history))
        .routes(routes!(channels))
        .routes(routes!(versions))
        .routes(routes!(retrohunts))
        .routes(routes!(retrohunt))
}

/// Analysts may change and test rules.
pub(crate) fn write_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(create))
        .routes(routes!(import))
        .routes(routes!(replace, remove))
        .routes(routes!(enable))
        .routes(routes!(disable))
        .routes(routes!(test))
        .routes(routes!(restore))
        .routes(routes!(set_mode))
        .routes(routes!(start_retrohunt))
        .routes(routes!(cancel_retrohunt))
}

#[utoipa::path(
    get,
    path = "/alerts/rules",
    tag = "alerts",
    operation_id = "alerts_list",
    responses((status = 200, description = "The rules with their run state", body = Vec<RuleView>), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn list(State(s): State<AppState>) -> Json<Vec<RuleView>> {
    Json(s.alerts.list())
}

#[utoipa::path(
    get,
    path = "/alerts/rules/{id}",
    tag = "alerts",
    operation_id = "alerts_read",
    params(("id" = String, Path)),
    responses((status = 200, description = "The rule with its run state", body = RuleView), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn read(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<RuleView> {
    Ok(Json(s.alerts.get(&id)?))
}

#[utoipa::path(
    post,
    path = "/alerts/rules",
    tag = "alerts",
    operation_id = "alerts_create",
    request_body = RuleInput,
    responses((status = 201, description = "The new rule", body = AlertRule), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn create(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Json(i): Json<RuleInput>,
) -> Result<(StatusCode, Json<AlertRule>), ApiError> {
    let r = s.alerts.create_as(i, &p.username).await?;
    s.audit.record(
        "alert_rule.create",
        Some(&p.username),
        json!({ "id": r.id, "name": r.name, "sql": r.sql }),
    );
    Ok((StatusCode::CREATED, Json(r)))
}

#[utoipa::path(
    put,
    path = "/alerts/rules/{id}",
    tag = "alerts",
    operation_id = "alerts_replace",
    params(("id" = String, Path)),
    request_body = RuleInput,
    responses((status = 200, description = "The rule as saved", body = AlertRule), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn replace(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    Json(i): Json<RuleInput>,
) -> ApiResult<AlertRule> {
    let r = s.alerts.replace_as(&id, i, &p.username).await?;
    s.audit.record(
        "alert_rule.update",
        Some(&p.username),
        json!({ "id": r.id, "name": r.name, "sql": r.sql }),
    );
    Ok(Json(r))
}

#[utoipa::path(
    delete,
    path = "/alerts/rules/{id}",
    tag = "alerts",
    operation_id = "alerts_remove",
    params(("id" = String, Path)),
    responses((status = 204, description = "Deleted"), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn remove(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    s.alerts.delete(&id)?;
    s.audit
        .record("alert_rule.delete", Some(&p.username), json!({ "id": id }));
    Ok(StatusCode::NO_CONTENT)
}

async fn set_enabled(s: &AppState, p: &Principal, id: &str, on: bool) -> ApiResult<AlertRule> {
    let r = s.alerts.set_enabled(id, on)?;
    s.audit.record(
        if on {
            "alert_rule.enable"
        } else {
            "alert_rule.disable"
        },
        Some(&p.username),
        json!({ "id": id }),
    );
    Ok(Json(r))
}

#[utoipa::path(
    post,
    path = "/alerts/rules/{id}/enable",
    tag = "alerts",
    operation_id = "alerts_enable",
    params(("id" = String, Path)),
    responses((status = 200, description = "The rule", body = AlertRule), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn enable(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> ApiResult<AlertRule> {
    set_enabled(&s, &p, &id, true).await
}

#[utoipa::path(
    post,
    path = "/alerts/rules/{id}/disable",
    tag = "alerts",
    operation_id = "alerts_disable",
    params(("id" = String, Path)),
    responses((status = 200, description = "The rule", body = AlertRule), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn disable(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> ApiResult<AlertRule> {
    set_enabled(&s, &p, &id, false).await
}

#[utoipa::path(
    post,
    path = "/alerts/rules/{id}/test",
    tag = "alerts",
    operation_id = "alerts_test",
    params(("id" = String, Path)),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn test(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<TestResult> {
    Ok(Json(s.alerts.test(&id).await?))
}

#[utoipa::path(
    get,
    path = "/alerts/rules/{id}/versions",
    tag = "alerts",
    operation_id = "alerts_versions",
    params(("id" = String, Path)),
    responses((status = 200, description = "Every version of the rule, oldest first", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn versions(
    State(s): State<AppState>,
    Path(id): Path<String>,
) -> ApiResult<Vec<RuleVersion>> {
    Ok(Json(s.alerts.versions(&id)?))
}

#[utoipa::path(
    post,
    path = "/alerts/rules/{id}/versions/{n}/restore",
    tag = "alerts",
    operation_id = "alerts_restore",
    params(("id" = String, Path), ("n" = u64, Path, description = "The version to restore")),
    responses((status = 200, description = "The rule as restored", body = AlertRule), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn restore(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path((id, n)): Path<(String, u64)>,
) -> ApiResult<AlertRule> {
    let r = s.alerts.restore(&id, n, &p.username).await?;
    s.audit.record(
        "alert_rule.restore",
        Some(&p.username),
        json!({ "id": id, "restored": n, "version": r.version }),
    );
    Ok(Json(r))
}

#[derive(Deserialize, utoipa::ToSchema)]
struct ModeBody {
    mode: RuleMode,
}

#[utoipa::path(
    post,
    path = "/alerts/rules/{id}/mode",
    tag = "alerts",
    operation_id = "alerts_set_mode",
    params(("id" = String, Path)),
    request_body = ModeBody,
    responses((status = 200, description = "The rule", body = AlertRule), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn set_mode(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    Json(b): Json<ModeBody>,
) -> ApiResult<AlertRule> {
    let r = s.alerts.set_mode(&id, b.mode, &p.username)?;
    s.audit.record(
        "alert_rule.mode",
        Some(&p.username),
        json!({ "id": id, "mode": b.mode, "version": r.version }),
    );
    Ok(Json(r))
}

#[derive(Deserialize, utoipa::ToSchema)]
struct RetrohuntBody {
    from: DateTime<Utc>,
    to: DateTime<Utc>,
}

#[utoipa::path(
    post,
    path = "/alerts/rules/{id}/retrohunt",
    tag = "alerts",
    operation_id = "alerts_start_retrohunt",
    params(("id" = String, Path)),
    request_body = RetrohuntBody,
    responses((status = 202, description = "The retrohunt, started", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn start_retrohunt(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    Json(b): Json<RetrohuntBody>,
) -> Result<(StatusCode, Json<HuntRun>), ApiError> {
    let run = s
        .retrohunts
        .start(&s.alerts, &id, b.from, b.to, &p.username)?;
    s.audit.record(
        "alert_rule.retrohunt",
        Some(&p.username),
        json!({ "id": id, "run": run.id, "from": b.from, "to": b.to }),
    );
    Ok((StatusCode::ACCEPTED, Json(run)))
}

#[utoipa::path(
    get,
    path = "/retrohunts",
    tag = "alerts",
    operation_id = "alerts_retrohunts",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn retrohunts(State(s): State<AppState>) -> Json<Vec<HuntRun>> {
    Json(s.retrohunts.list())
}

#[utoipa::path(
    get,
    path = "/retrohunts/{id}",
    tag = "alerts",
    operation_id = "alerts_retrohunt",
    params(("id" = String, Path)),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn retrohunt(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<HuntRun> {
    s.retrohunts
        .get(&id)
        .map(Json)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("no retrohunt {id}")))
}

#[utoipa::path(
    post,
    path = "/retrohunts/{id}/cancel",
    tag = "alerts",
    operation_id = "alerts_cancel_retrohunt",
    params(("id" = String, Path)),
    responses((status = 202, description = "Cancelling"), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn cancel_retrohunt(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    if !s.retrohunts.cancel(&id) {
        return Err(ApiError(
            StatusCode::CONFLICT,
            format!("retrohunt {id} is not running"),
        ));
    }
    s.audit.record(
        "alert_rule.retrohunt_cancel",
        Some(&p.username),
        json!({ "run": id }),
    );
    Ok(StatusCode::ACCEPTED)
}

#[derive(Deserialize)]
struct HistoryParams {
    #[serde(default = "default_limit")]
    limit: usize,
    rule_id: Option<String>,
}

fn default_limit() -> usize {
    50
}

#[utoipa::path(
    get,
    path = "/alerts/history",
    tag = "alerts",
    operation_id = "alerts_history",
    params(("limit" = Option<usize>, Query, description = "At most this many, newest first"), ("rule_id" = Option<String>, Query)),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn history(
    State(s): State<AppState>,
    Query(p): Query<HistoryParams>,
) -> ApiResult<Vec<HistoryEntry>> {
    s.alerts
        .history()
        .recent(p.limit.min(500), p.rule_id.as_deref())
        .map(Json)
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

#[utoipa::path(
    get,
    path = "/alerts/channels",
    tag = "alerts",
    operation_id = "alerts_channels",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn channels(State(s): State<AppState>) -> Json<Value> {
    let list: Vec<Value> = s
        .alerts
        .channels()
        .list()
        .into_iter()
        .map(|(name, kind)| json!({ "name": name, "type": kind }))
        .collect();
    Json(json!(list))
}

/// The custom rules (made in the API, not from Sigma files or other managed
/// sources) as NDJSON, one rule per line, for `POST /alerts/rules/import`
/// or `soc-server rules import` (ADR 0041).
#[utoipa::path(
    get,
    path = "/alerts/rules/export",
    tag = "alerts",
    operation_id = "alerts_export",
    responses(
        (status = 200, description = "One rule per line", content_type = "application/x-ndjson", body = ExportedRule),
        (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody)
    )
)]
async fn export(State(s): State<AppState>) -> axum::response::Response {
    use axum::response::IntoResponse;
    let mut out = String::new();
    for r in s.alerts.export() {
        out.push_str(&serde_json::to_string(&r).expect("a rule serializes"));
        out.push('\n');
    }
    (
        [(axum::http::header::CONTENT_TYPE, "application/x-ndjson")],
        out,
    )
        .into_response()
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct ImportParams {
    /// Make the changes. Without it, only say what would change.
    #[serde(default)]
    apply: bool,
}

/// Checks NDJSON rules (as the export writes them) and says what each would
/// do: create, update the custom rule with its id, or nothing. With
/// `apply=true` and no errors, does it; any error changes nothing.
#[utoipa::path(
    post,
    path = "/alerts/rules/import",
    tag = "alerts",
    operation_id = "alerts_import",
    params(ImportParams),
    request_body(content = String, content_type = "application/x-ndjson", description = "One rule (ExportedRule) per line"),
    responses(
        (status = 200, description = "What happened, or would happen, to each rule", body = ImportReport),
        (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody)
    )
)]
async fn import(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Query(q): Query<ImportParams>,
    body: String,
) -> ApiResult<ImportReport> {
    let mut rules = Vec::new();
    let mut lines = Vec::new();
    for (n, line) in body.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let r: ExportedRule = serde_json::from_str(line)
            .map_err(|e| ApiError(StatusCode::BAD_REQUEST, format!("line {}: {e}", n + 1)))?;
        rules.push(r);
        lines.push(n + 1);
    }
    let mut report = s.alerts.import(rules, q.apply, &p.username).await?;
    for item in &mut report.rules {
        item.line = lines[item.line - 1];
    }
    if report.applied && report.create + report.update > 0 {
        s.audit.record(
            "alert_rule.import",
            Some(&p.username),
            json!({ "create": report.create, "update": report.update, "unchanged": report.unchanged }),
        );
    }
    Ok(Json(report))
}
