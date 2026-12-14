//! Alert rule routes, under `/api/v1/alerts`.
//!
//! | Method | Path | Purpose |
//! |---|---|---|
//! | GET | `/alerts/rules` | Rules with their run state |
//! | POST | `/alerts/rules` | Create a rule |
//! | GET/PUT/DELETE | `/alerts/rules/{id}` | Read, replace or delete a rule |
//! | POST | `/alerts/rules/{id}/enable` / `/disable` | Switch a rule on or off |
//! | POST | `/alerts/rules/{id}/test` | Run once now; no notification, no state change |
//! | GET | `/alerts/history?limit=&rule_id=` | Fired alerts, newest first |
//! | GET | `/alerts/channels` | Configured channel names and types |

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post, put};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use soc_auth::Principal;
use soc_detect::{AlertRule, DetectError, HistoryEntry, RuleInput, RuleView, TestResult};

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
pub(crate) fn read_routes() -> Router<AppState> {
    Router::new()
        .route("/alerts/rules", get(list))
        .route("/alerts/rules/{id}", get(read))
        .route("/alerts/history", get(history))
        .route("/alerts/channels", get(channels))
}

/// Analysts may change and test rules.
pub(crate) fn write_routes() -> Router<AppState> {
    Router::new()
        .route("/alerts/rules", post(create))
        .route("/alerts/rules/{id}", put(replace).delete(remove))
        .route("/alerts/rules/{id}/enable", post(enable))
        .route("/alerts/rules/{id}/disable", post(disable))
        .route("/alerts/rules/{id}/test", post(test))
}

async fn list(State(s): State<AppState>) -> Json<Vec<RuleView>> {
    Json(s.alerts.list())
}

async fn read(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<RuleView> {
    Ok(Json(s.alerts.get(&id)?))
}

async fn create(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Json(i): Json<RuleInput>,
) -> Result<(StatusCode, Json<AlertRule>), ApiError> {
    let r = s.alerts.create(i).await?;
    s.audit.record(
        "alert_rule.create",
        Some(&p.username),
        json!({ "id": r.id, "name": r.name, "sql": r.sql }),
    );
    Ok((StatusCode::CREATED, Json(r)))
}

async fn replace(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    Json(i): Json<RuleInput>,
) -> ApiResult<AlertRule> {
    let r = s.alerts.replace(&id, i).await?;
    s.audit.record(
        "alert_rule.update",
        Some(&p.username),
        json!({ "id": r.id, "name": r.name, "sql": r.sql }),
    );
    Ok(Json(r))
}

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

async fn enable(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> ApiResult<AlertRule> {
    set_enabled(&s, &p, &id, true).await
}

async fn disable(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> ApiResult<AlertRule> {
    set_enabled(&s, &p, &id, false).await
}

async fn test(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<TestResult> {
    Ok(Json(s.alerts.test(&id).await?))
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
