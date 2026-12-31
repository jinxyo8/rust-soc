//! Response playbooks and their runs.
//!
//! | Method | Path | Purpose |
//! |---|---|---|
//! | GET | `/playbooks` | Playbooks from the config |
//! | GET | `/responses?status=&alert_id=&limit=` | Runs, newest first |
//! | GET | `/responses/{id}` | One run |
//! | POST | `/responses` | Propose `{ "alert_id", "playbook" }`; it waits for approval |
//! | POST | `/responses/{id}/approve` | Approve and run it (the finished run, or `running` after 20 s) |
//! | POST | `/responses/{id}/reject` | Reject it `{ "reason"? }` |
//!
//! Viewers read; analysts propose, approve and reject. A response to an
//! on-demand check is proposed and approved only while its finding is open and
//! rests on a current reading (ADR 0049).

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::json;
use soc_auth::Principal;
use soc_cases::CaseError;
use soc_detect::CHECK_RULE_PREFIX;
use soc_respond::{Playbook, RespondError, Run, RunFilter, RunStatus};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{ApiError, ApiResult, AppState};

impl From<RespondError> for ApiError {
    fn from(e: RespondError) -> Self {
        let status = match e {
            RespondError::Invalid(_) => StatusCode::BAD_REQUEST,
            RespondError::NotFound(_) => StatusCode::NOT_FOUND,
            RespondError::Conflict(_) => StatusCode::CONFLICT,
            RespondError::Io(_) | RespondError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        ApiError(status, e.to_string())
    }
}

pub(crate) fn read_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(playbooks))
        .routes(routes!(list))
        .routes(routes!(read))
}

pub(crate) fn write_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(propose))
        .routes(routes!(approve))
        .routes(routes!(reject))
}

#[utoipa::path(
    get,
    path = "/playbooks",
    tag = "responses",
    operation_id = "responses_playbooks",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn playbooks(State(s): State<AppState>) -> Json<Vec<Playbook>> {
    Json(s.responder.playbooks().to_vec())
}

#[utoipa::path(
    get,
    path = "/responses",
    tag = "responses",
    operation_id = "responses_list",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn list(State(s): State<AppState>, Query(f): Query<RunFilter>) -> Json<Vec<Run>> {
    Json(s.responder.runs(&f))
}

#[utoipa::path(
    get,
    path = "/responses/{id}",
    tag = "responses",
    operation_id = "responses_read",
    params(("id" = String, Path)),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn read(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Run> {
    Ok(Json(s.responder.run(&id)?))
}

/// Refuses a response to an on-demand check whose finding is closed, or is not
/// shown by a current reading. Any other alert is a record of what happened,
/// and passes.
fn check_still_stands(s: &AppState, alert_id: &str) -> Result<(), ApiError> {
    match s.cases.alert(alert_id) {
        Ok(i) if i.entry.alert.rule_id.starts_with(CHECK_RULE_PREFIX) => match &s.checks {
            Some(c) => Ok(c.still_stands(alert_id)?),
            None => Err(ApiError(
                StatusCode::CONFLICT,
                "on-demand checks are off, so nothing shows whether this finding still stands"
                    .into(),
            )),
        },
        // An alert that is gone is for the responder to refuse.
        Ok(_) | Err(CaseError::NotFound(_)) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProposeBody {
    alert_id: String,
    playbook: String,
}

#[utoipa::path(
    post,
    path = "/responses",
    tag = "responses",
    operation_id = "responses_propose",
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn propose(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Json(b): Json<ProposeBody>,
) -> Result<(StatusCode, Json<Run>), ApiError> {
    check_still_stands(&s, &b.alert_id)?;
    let run = s.responder.propose(&b.alert_id, &b.playbook, &p.username)?;
    // Lookups run before anyone approves (ADR 0044); a failed lookup is
    // noted on the run, never a reason to refuse it.
    let run = s.responder.enrich_run(&run.id).await.unwrap_or(run);
    s.audit.record(
        "response.propose",
        Some(&p.username),
        json!({ "id": run.id, "playbook": run.playbook, "alert_id": run.alert_id }),
    );
    Ok((StatusCode::CREATED, Json(run)))
}

#[utoipa::path(
    post,
    path = "/responses/{id}/approve",
    tag = "responses",
    operation_id = "responses_approve",
    params(("id" = String, Path)),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn approve(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> ApiResult<Run> {
    let run = s.responder.run(&id)?;
    if run.status == RunStatus::Pending {
        check_still_stands(&s, &run.alert_id)?;
    }
    // The responder writes the audit record when the steps finish, so it is
    // kept even if this request is cut off.
    let run = s.responder.approve(&id, &p.username).await?;
    Ok(Json(run))
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RejectBody {
    reason: Option<String>,
}

#[utoipa::path(
    post,
    path = "/responses/{id}/reject",
    tag = "responses",
    operation_id = "responses_reject",
    params(("id" = String, Path)),
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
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
