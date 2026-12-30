//! Secret management, admin only, under `/api/v1/secrets`.
//!
//! | Method | Path | Purpose |
//! |---|---|---|
//! | GET | `/secrets` | Names and dates; never values |
//! | PUT | `/secrets/{name}` | `{ "value": "..." }`: add or replace |
//! | DELETE | `/secrets/{name}` | Remove |
//!
//! A secret's name is what config refers to (`client_secret_env`,
//! `password_env`, `secret_env`, `api_key_env`, `token_env`). Stored secrets
//! take precedence over environment variables of the same name. Most modules
//! read secrets at startup, so restart after a change; the M365 source reads
//! its secret at each sign-in, the connectors of on-demand checks read theirs
//! at each request, and the AI key applies at once. Changes are audited by
//! name, never value.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::json;
use soc_auth::Principal;
use soc_secrets::{SecretError, SecretInfo};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{ApiError, AppState};

impl From<SecretError> for ApiError {
    fn from(e: SecretError) -> Self {
        let status = match e {
            SecretError::Invalid(_) => StatusCode::BAD_REQUEST,
            _ => StatusCode::INTERNAL_SERVER_ERROR,
        };
        ApiError(status, e.to_string())
    }
}

pub(crate) fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list))
        .routes(routes!(set, remove))
}

#[utoipa::path(
    get,
    path = "/secrets",
    tag = "secrets",
    operation_id = "secrets_list",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn list(State(s): State<AppState>) -> Json<Vec<SecretInfo>> {
    Json(s.secrets.list())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetBody {
    value: String,
}

#[utoipa::path(
    put,
    path = "/secrets/{name}",
    tag = "secrets",
    operation_id = "secrets_set",
    params(("name" = String, Path)),
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn set(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(name): Path<String>,
    Json(b): Json<SetBody>,
) -> Result<StatusCode, ApiError> {
    s.secrets.set(&name, &b.value)?;
    reload_ai(&s, &name);
    s.audit
        .record("secret.set", Some(&p.username), json!({ "name": name }));
    Ok(StatusCode::NO_CONTENT)
}

#[utoipa::path(
    delete,
    path = "/secrets/{name}",
    tag = "secrets",
    operation_id = "secrets_remove",
    params(("name" = String, Path)),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn remove(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    if !s.secrets.delete(&name)? {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("no stored secret named {name}"),
        ));
    }
    reload_ai(&s, &name);
    s.audit
        .record("secret.delete", Some(&p.username), json!({ "name": name }));
    Ok(StatusCode::NO_CONTENT)
}

/// The AI key is read when the provider is built, so build it again.
fn reload_ai(s: &AppState, name: &str) {
    if name == s.ai.key_env()
        && let Err(e) = s.ai.reload()
    {
        tracing::error!(error = %e, "rebuilding the AI provider after a key change");
    }
}
