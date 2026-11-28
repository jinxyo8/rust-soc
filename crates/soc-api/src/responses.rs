//! Response playbooks and their runs.
//!
//! | Method | Path | Purpose |
//! |---|---|---|
//! | GET | `/playbooks` | Playbooks from the config |
//! | GET | `/responses?status=&alert_id=&limit=` | Runs, newest first |
//! | GET | `/responses/{id}` | One run |
//! | POST | `/responses` | Propose `{ "alert_id", "playbook" }`; it waits for approval |
//! | POST | `/responses/{id}/approve` | Approve and run it |
//! | POST | `/responses/{id}/reject` | Reject it `{ "reason"? }` |
//!
//! Viewers read; analysts propose, approve and reject.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::json;
use soc_auth::Principal;
use soc_respond::{Playbook, RespondError, Run, RunFilter};

use crate::{ApiError, ApiResult, AppState};

impl From<RespondError> for ApiError {
    fn from(e: RespondError) -> Self {
        let status = match e {
            RespondError::Invalid(_) => StatusCode::BAD_REQUEST,
            RespondError::NotFound(_) => StatusCode::NOT_FOUND,
            RespondError::Conflict(_) => StatusCode::CONFLICT,
            RespondError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        ApiError(status, e.to_string())
    }
}

pub(crate) fn read_routes() -> Router<AppState> {
    Router::new()
        .route("/playbooks", get(playbooks))
        .route("/responses", get(list))
        .route("/responses/{id}", get(read))
}

pub(crate) fn write_routes() -> Router<AppState> {
    Router::new()
        .route("/responses", post(propose))
        .route("/responses/{id}/approve", post(approve))
        .route("/responses/{id}/reject", post(reject))
}

async fn playbooks(State(s): State<AppState>) -> Json<Vec<Playbook>> {
    Json(s.responder.playbooks().to_vec())
}

async fn list(State(s): State<AppState>, Query(f): Query<RunFilter>) -> Json<Vec<Run>> {
    Json(s.responder.runs(&f))
}

async fn read(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Run> {
    Ok(Json(s.responder.run(&id)?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProposeBody {
    alert_id: String,
    playbook: String,
}

async fn propose(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Json(b): Json<ProposeBody>,
) -> Result<(StatusCode, Json<Run>), ApiError> {
    let run = s.responder.propose(&b.alert_id, &b.playbook, &p.username)?;
    s.audit.record(
        "response.propose",
        Some(&p.username),
        json!({ "id": run.id, "playbook": run.playbook, "alert_id": run.alert_id }),
    );
    Ok((StatusCode::CREATED, Json(run)))
}

async fn approve(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> ApiResult<Run> {
    let run = s.responder.approve(&id, &p.username).await?;
    s.audit.record(
        "response.approve",
        Some(&p.username),
        json!({ "id": run.id, "playbook": run.playbook, "alert_id": run.alert_id, "status": run.status, "results": run.results }),
    );
    Ok(Json(run))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RejectBody {
    reason: Option<String>,
}

async fn reject(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    body: Option<Json<RejectBody>>,
) -> ApiResult<Run> {
    let reason = body.and_then(|Json(b)| b.reason);
    let run = s.responder.reject(&id, &p.username, reason)?;
    s.audit.record(
        "response.reject",
        Some(&p.username),
        json!({ "id": run.id, "playbook": run.playbook, "reason": run.reason }),
    );
    Ok(Json(run))
}
