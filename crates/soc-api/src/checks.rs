//! On-demand security checks under `/api/v1` (ADR 0048).
//!
//! | Method | Path | Role | Purpose |
//! |---|---|---|---|
//! | GET | `/connectors` | viewer | Connectors, their scopes and how many requests they sent |
//! | PUT | `/connectors/{id}` | admin | Switch a connector on or off |
//! | POST | `/connectors/{id}/test` | admin | One bounded read; creates nothing |
//! | GET | `/runs` | viewer | Recent runs |
//! | POST | `/runs/preview` | analyst | What a run would read; contacts nothing |
//! | POST | `/runs` | analyst | Start a run |
//! | GET | `/runs/{id}` | viewer | A run and how each scope went |
//! | POST | `/runs/{id}/cancel` | analyst | Stop a run; nothing it read is kept |
//! | GET | `/assets` | viewer | Instances seen in complete snapshots |
//!
//! Only `POST /runs` and the connection test reach a provider. Every other
//! route answers from local state.

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{Value, json};
use soc_auth::Principal;
use soc_checks::{Checks, ChecksError};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{ApiError, ApiResult, AppState};

pub(crate) fn read_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(connectors))
        .routes(routes!(runs))
        .routes(routes!(run))
        .routes(routes!(assets))
}

pub(crate) fn write_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(preview))
        .routes(routes!(start))
        .routes(routes!(cancel))
}

pub(crate) fn admin_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(set_connector))
        .routes(routes!(test_connector))
}

impl From<ChecksError> for ApiError {
    fn from(e: ChecksError) -> Self {
        let status = match e {
            ChecksError::Invalid(_) => StatusCode::BAD_REQUEST,
            ChecksError::NotFound(_) => StatusCode::NOT_FOUND,
            ChecksError::Conflict(_) => StatusCode::CONFLICT,
            ChecksError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        ApiError(status, e.to_string())
    }
}

/// The service, or why there is none.
fn service(s: &AppState) -> Result<&Checks, ApiError> {
    s.checks.as_ref().ok_or_else(|| {
        ApiError(
            StatusCode::NOT_FOUND,
            "on-demand checks are off; set [checks] enabled = true in the config file".into(),
        )
    })
}

fn to_json(v: impl serde::Serialize) -> Json<Value> {
    Json(serde_json::to_value(v).expect("serializes"))
}

/// Runs a call that writes the state file away from the async workers.
async fn blocking<R: Send + 'static>(
    f: impl FnOnce() -> Result<R, ChecksError> + Send + 'static,
) -> Result<R, ApiError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .map_err(Into::into)
}

/// `{"enabled": false}` when checks are off, so the page can hide them.
#[utoipa::path(
    get,
    path = "/connectors",
    tag = "checks",
    operation_id = "checks_connectors",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn connectors(State(s): State<AppState>) -> Json<Value> {
    Json(match &s.checks {
        Some(c) => json!({ "enabled": true, "connectors": c.connectors() }),
        None => json!({ "enabled": false, "connectors": [] }),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetConnector {
    enabled: bool,
}

#[utoipa::path(
    put,
    path = "/connectors/{id}",
    tag = "checks",
    operation_id = "checks_set_connector",
    params(("id" = String, Path)),
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn set_connector(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    Json(b): Json<SetConnector>,
) -> ApiResult<Value> {
    let c = service(&s)?.clone();
    let view = {
        let id = id.clone();
        blocking(move || c.set_enabled(&id, b.enabled)).await?
    };
    s.audit.record(
        "checks.connector.update",
        Some(&p.username),
        json!({ "id": id, "enabled": b.enabled }),
    );
    Ok(to_json(view))
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TestBody {
    /// Which of its scopes; default the first.
    #[serde(default)]
    scope: Option<String>,
}

#[utoipa::path(
    post,
    path = "/connectors/{id}/test",
    tag = "checks",
    operation_id = "checks_test_connector",
    params(("id" = String, Path)),
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn test_connector(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    Json(b): Json<TestBody>,
) -> ApiResult<Value> {
    let out = service(&s)?.test(&id, b.scope.as_deref()).await?;
    s.audit.record(
        "checks.connector.test",
        Some(&p.username),
        json!({ "id": id, "scope": out.scope, "ok": out.ok, "requests": out.requests,
                "elapsed_ms": out.elapsed_ms, "error": out.error.as_ref().map(|e| e.kind) }),
    );
    Ok(to_json(out))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunBody {
    /// Scope ids, from `GET /connectors`.
    scopes: Vec<String>,
}

#[utoipa::path(
    post,
    path = "/runs/preview",
    tag = "checks",
    operation_id = "checks_preview_run",
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn preview(State(s): State<AppState>, Json(b): Json<RunBody>) -> ApiResult<Value> {
    Ok(to_json(service(&s)?.preview(&b.scopes)?))
}

#[utoipa::path(
    post,
    path = "/runs",
    tag = "checks",
    operation_id = "checks_start_run",
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn start(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Json(b): Json<RunBody>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let run = service(&s)?.start(&b.scopes, &p.username)?;
    s.audit.record(
        "checks.run.start",
        Some(&p.username),
        json!({ "id": run.id, "scopes": b.scopes }),
    );
    Ok((StatusCode::ACCEPTED, to_json(run)))
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct RunsQuery {
    /// At most this many, newest first (default 20).
    #[serde(default)]
    limit: Option<usize>,
}

#[utoipa::path(
    get,
    path = "/runs",
    tag = "checks",
    operation_id = "checks_list_runs",
    params(RunsQuery),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn runs(State(s): State<AppState>, Query(q): Query<RunsQuery>) -> ApiResult<Value> {
    Ok(to_json(service(&s)?.runs(q.limit.unwrap_or(20).min(1000))))
}

#[utoipa::path(
    get,
    path = "/runs/{id}",
    tag = "checks",
    operation_id = "checks_get_run",
    params(("id" = String, Path)),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn run(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Value> {
    Ok(to_json(service(&s)?.run(&id)?))
}

#[utoipa::path(
    post,
    path = "/runs/{id}/cancel",
    tag = "checks",
    operation_id = "checks_cancel_run",
    params(("id" = String, Path)),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn cancel(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    service(&s)?.cancel(&id)?;
    s.audit
        .record("checks.run.cancel", Some(&p.username), json!({ "id": id }));
    Ok(StatusCode::ACCEPTED)
}

const MAX_PAGE: usize = 1000;

/// One page of `items`, with how many there are in `X-Total-Count`.
fn paged<T: serde::Serialize>(
    items: Vec<T>,
    limit: Option<usize>,
    offset: Option<usize>,
) -> (HeaderMap, Json<Value>) {
    let total = items.len();
    let page: Vec<T> = items
        .into_iter()
        .skip(offset.unwrap_or(0))
        .take(limit.unwrap_or(200).min(MAX_PAGE))
        .collect();
    let mut h = HeaderMap::new();
    h.insert("x-total-count", HeaderValue::from(total));
    (h, to_json(page))
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct AssetsQuery {
    /// Only this cloud scope.
    #[serde(default)]
    scope: Option<String>,
    /// Text in the id, the name, an address or the owner.
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    offset: Option<usize>,
}

/// The number of matching assets is in `X-Total-Count`.
#[utoipa::path(
    get,
    path = "/assets",
    tag = "checks",
    operation_id = "checks_list_assets",
    params(AssetsQuery),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn assets(
    State(s): State<AppState>,
    Query(q): Query<AssetsQuery>,
) -> Result<(HeaderMap, Json<Value>), ApiError> {
    let text = q.q.unwrap_or_default().trim().to_lowercase();
    let items: Vec<_> = service(&s)?
        .assets()
        .into_iter()
        .filter(|a| q.scope.as_ref().is_none_or(|w| w == &a.scope))
        .filter(|a| {
            text.is_empty()
                || a.id.to_lowercase().contains(&text)
                || a.instance
                    .name
                    .iter()
                    .chain(&a.instance.private_addresses)
                    .chain(&a.instance.public_addresses)
                    .any(|v| v.to_lowercase().contains(&text))
        })
        .collect();
    Ok(paged(items, q.limit, q.offset))
}
