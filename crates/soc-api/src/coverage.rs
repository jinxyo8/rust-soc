//! MITRE ATT&CK coverage under `/api/v1/coverage` (ADR 0036).
//!
//! | Method | Path | Role | Purpose |
//! |---|---|---|---|
//! | GET | `/coverage?days=30` | viewer | Per technique: rules, their log sources, alerts and true positives in the window, replay results and a level (`covered`, `blind`, `none`) |
//! | GET | `/coverage/navigator?days=30` | viewer | The same as an ATT&CK Navigator layer (scores 2, 1, 0) |
//! | GET | `/coverage/matrix` | viewer | The pinned ATT&CK matrix (tactics, techniques, names) |
//!
//! A technique is `covered` when an enabled rule names it and one of the
//! rule's log sources sent events in the last seven days (a rule that does
//! not say which log sources it reads counts as covered, marked
//! `unknown_source`); `blind` when rules name it but each is disabled or its
//! log sources were silent; `none` when no rule names it. The log-source
//! check is one grouped query over seven days.

use std::collections::BTreeMap;

use axum::Json;
use axum::extract::{Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::Value;
use soc_coverage::{AlertInfo, Inputs, Matrix, Report, RuleInfo};

use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{ApiError, AppState};

pub(crate) fn read_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(report))
        .routes(routes!(navigator))
        .routes(routes!(matrix))
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct Window {
    /// The window for alerts and true positives, in days (default 30).
    #[serde(default = "default_days")]
    days: i64,
}

fn default_days() -> i64 {
    30
}

/// The SQL for when each `source_type` last sent events.
pub fn sources_sql() -> String {
    format!(
        "SELECT source_type, max(received_time) AS last FROM events \
         WHERE \"time\" > now() - INTERVAL '{d} days' AND received_time > now() - INTERVAL '{d} days' \
         GROUP BY source_type",
        d = soc_coverage::DATA_DAYS
    )
}

async fn source_seen(s: &AppState) -> Result<BTreeMap<String, DateTime<Utc>>, ApiError> {
    let out = s.engine.run(&sources_sql()).await?;
    let mut seen = BTreeMap::new();
    for row in &out.result.rows {
        let (Some(st), Some(t)) = (
            row.first().and_then(Value::as_str),
            row.get(1).and_then(Value::as_str),
        ) else {
            continue;
        };
        if let Ok(t) = t.parse::<DateTime<Utc>>() {
            seen.insert(st.to_string(), t);
        }
    }
    Ok(seen)
}

/// Builds the coverage report from the rules, the alert history, triage
/// and the store.
pub async fn build(s: &AppState, days: i64) -> Result<Report, ApiError> {
    if !(1..=365).contains(&days) {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "days must be from 1 to 365".into(),
        ));
    }
    let now = Utc::now();
    let rules: Vec<RuleInfo> = s
        .alerts
        .list()
        .into_iter()
        .map(|v| RuleInfo {
            id: v.rule.id,
            name: v.rule.name,
            enabled: v.rule.enabled,
            attack: v.rule.attack,
            source_types: v.rule.source_types,
            origin: v.rule.origin,
        })
        .collect();
    let since = now - chrono::Duration::days(days);
    let tps = s.cases.true_positive_alerts();
    let alerts: Vec<AlertInfo> = s
        .alerts
        .history()
        .kept()
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .alerts
        .into_iter()
        .filter(|a| a.fired_at >= since && !a.attack.is_empty())
        .map(|a| AlertInfo {
            true_positive: tps.contains(&a.id),
            rule_id: a.rule_id,
            attack: a.attack,
        })
        .collect();
    let seen = source_seen(s).await?;
    let replays = s
        .coverage_replays
        .as_deref()
        .map(soc_coverage::read_replays)
        .unwrap_or_default();
    Ok(soc_coverage::coverage(&Inputs {
        matrix: Matrix::bundled(),
        rules: &rules,
        alerts: &alerts,
        source_seen: &seen,
        replays: &replays,
        now,
        days,
    }))
}

#[utoipa::path(
    get,
    path = "/coverage",
    tag = "coverage",
    operation_id = "coverage_report",
    params(Window),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn report(
    State(s): State<AppState>,
    Query(w): Query<Window>,
) -> Result<Json<Report>, ApiError> {
    Ok(Json(build(&s, w.days).await?))
}

#[utoipa::path(
    get,
    path = "/coverage/navigator",
    tag = "coverage",
    operation_id = "coverage_navigator",
    params(Window),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn navigator(
    State(s): State<AppState>,
    Query(w): Query<Window>,
) -> Result<Response, ApiError> {
    let r = build(&s, w.days).await?;
    let layer = soc_coverage::navigator_layer(&r, "rust-soc coverage");
    let name = format!("rust-soc-coverage-{}.json", r.generated.format("%Y%m%d"));
    Ok((
        [(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"{name}\""),
        )],
        Json(layer),
    )
        .into_response())
}

#[utoipa::path(
    get,
    path = "/coverage/matrix",
    tag = "coverage",
    operation_id = "coverage_matrix",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn matrix() -> Json<&'static Matrix> {
    Json(Matrix::bundled())
}
