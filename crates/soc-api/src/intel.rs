//! Threat-intel feeds under `/api/v1/intel` (ADR 0034).
//!
//! | Method | Path | Role | Purpose |
//! |---|---|---|---|
//! | GET | `/intel` | viewer | Each feed's state, the look-back queue and problems |
//! | GET | `/intel/check?value=` | viewer | The feeds that list an address, domain, URL or hash |
//! | POST | `/intel/feeds/{name}/refresh` | admin | Read a feed again now (audited) |
//!
//! Feeds are set in `[[intel.feeds]]` in the config, so the server never
//! downloads from an address someone typed on the web.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use soc_auth::Principal;

use crate::{ApiError, ApiResult, AppState};

pub(crate) fn read_routes() -> Router<AppState> {
    Router::new()
        .route("/intel", get(status))
        .route("/intel/check", get(check))
}

pub(crate) fn write_routes() -> Router<AppState> {
    Router::new().route("/intel/feeds/{name}/refresh", post(refresh))
}

async fn status(State(s): State<AppState>) -> Json<Value> {
    Json(serde_json::to_value(s.intel.status(chrono::Utc::now())).expect("status serializes"))
}

#[derive(Deserialize)]
struct CheckQuery {
    value: String,
}

async fn check(State(s): State<AppState>, Query(q): Query<CheckQuery>) -> ApiResult<Value> {
    let value = q.value.trim();
    if value.is_empty() || value.len() > 2048 {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            "give a value of 1 to 2048 characters".into(),
        ));
    }
    let hits: Vec<Value> = s
        .intel
        .check(value, chrono::Utc::now())
        .into_iter()
        .map(|h| {
            json!({
                "feed": h.feed,
                "kind": h.kind,
                "indicator": h.indicator,
                "note": h.note,
            })
        })
        .collect();
    Ok(Json(json!({ "value": value, "hits": hits })))
}

async fn refresh(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(name): Path<String>,
) -> ApiResult<Value> {
    if !s.intel.request_refresh(&name) {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("no threat-intel feed named {name}"),
        ));
    }
    s.audit
        .record("intel.refresh", Some(&p.username), json!({ "feed": name }));
    Ok(Json(json!({ "feed": name, "refresh": "asked" })))
}
