//! Event archive under `/api/v1/archive` (ADR 0042).
//!
//! | Method | Path | Role | Purpose |
//! |---|---|---|---|
//! | GET | `/archive` | viewer | Whether an archive is set, its days, size and last pass |
//! | POST | `/archive/verify` | admin | Check archived files against their manifests (audited) |
//!
//! Searches take `"archive": true` on `POST /query` and `/query/pipe`.

use axum::extract::State;
use axum::{Extension, Json};
use chrono::NaiveDate;
use serde::Deserialize;
use serde_json::{Value, json};
use soc_auth::Principal;

use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{ApiError, ApiResult, AppState};

pub(crate) fn read_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(status))
}

pub(crate) fn write_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(verify))
}

#[utoipa::path(
    get,
    path = "/archive",
    tag = "archive",
    operation_id = "archive_status",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn status(State(s): State<AppState>) -> Json<Value> {
    match &s.archive {
        None => Json(json!({ "configured": false })),
        Some(a) => Json(json!({
            "configured": true,
            "status": a.archive.status(),
            "max_range_days": a.limits.max_range.as_secs() / 86_400,
            "hot_days": a.hot_days,
            "joins_hot_days": a.hot_dir.is_some(),
        })),
    }
}

#[derive(Deserialize, Default, utoipa::ToSchema)]
struct VerifyBody {
    /// Days to check; all days when empty.
    #[serde(default)]
    days: Vec<NaiveDate>,
}

#[utoipa::path(
    post,
    path = "/archive/verify",
    tag = "archive",
    operation_id = "archive_verify",
    request_body(content = Option<VerifyBody>),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn verify(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    body: Option<Json<VerifyBody>>,
) -> ApiResult<Value> {
    let a = configured(&s)?;
    let days = body.map(|b| b.0.days).unwrap_or_default();
    let problems = a
        .archive
        .verify(&days)
        .await
        .map_err(|e| ApiError(axum::http::StatusCode::BAD_GATEWAY, e.to_string()))?;
    s.audit.record(
        "archive.verify",
        Some(&p.username),
        json!({ "days": days, "problems": problems.len() }),
    );
    Ok(Json(
        json!({ "ok": problems.is_empty(), "problems": problems }),
    ))
}

pub(crate) fn configured(s: &AppState) -> Result<&soc_archive::ArchiveSearch, ApiError> {
    s.archive.as_deref().ok_or_else(|| {
        ApiError(
            axum::http::StatusCode::BAD_REQUEST,
            "no archive is set up: add [archive] to the server config".into(),
        )
    })
}
