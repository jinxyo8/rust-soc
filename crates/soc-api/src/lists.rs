//! Named lists and lookup tables under `/api/v1/lists`.
//!
//! | Method | Path | Role | Purpose |
//! |---|---|---|---|
//! | GET | `/lists` | viewer | Every list without its rows, and lists that could not be read |
//! | GET | `/lists/{name}` | viewer | One list with up to `limit` rows (default 1,000) |
//! | PUT | `/lists/{name}` | admin | Create or replace: `{ "description", "text", "format": "csv" \| "json" \| "lines" }` or `{ "description", "columns", "rows" }` |
//! | DELETE | `/lists/{name}` | admin | Remove a list no rule uses |
//!
//! A list's first column is its values: Sigma rules use them with
//! `expand` (`%name%`), and pipes add its other columns with `lookup`.
//! Lists from `[[lists]]` in the config are read-only here. Every change
//! is audited and makes the server translate Sigma rules again.

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{Value, json};
use soc_auth::Principal;
use soc_lists::ListError;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{ApiError, ApiResult, AppState};

impl From<ListError> for ApiError {
    fn from(e: ListError) -> Self {
        let status = match e {
            ListError::Invalid(_) => StatusCode::BAD_REQUEST,
            ListError::ReadOnly(_) => StatusCode::CONFLICT,
            ListError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };
        ApiError(status, e.to_string())
    }
}

pub(crate) fn read_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list))
        .routes(routes!(show))
}

pub(crate) fn write_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(put, remove))
        // A list can be far larger than the usual request.
        .layer(axum::extract::DefaultBodyLimit::max(MAX_TEXT + 1024 * 1024))
}

#[utoipa::path(
    get,
    path = "/lists",
    tag = "lists",
    operation_id = "lists_list",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn list(State(s): State<AppState>) -> Json<Value> {
    let used = (s.lists_in_use)();
    let lists: Vec<Value> = s
        .lists
        .summaries()
        .into_iter()
        .map(|l| {
            let mut v = serde_json::to_value(&l).expect("summary serializes");
            v["used_by"] = json!(used.get(&l.name).cloned().unwrap_or_default());
            v
        })
        .collect();
    let problems: Vec<Value> = s
        .lists
        .problems()
        .into_iter()
        .map(|(n, e)| json!({ "list": n, "error": e }))
        .collect();
    Json(json!({ "lists": lists, "problems": problems }))
}

#[derive(Deserialize)]
struct ShowQuery {
    limit: Option<usize>,
}

#[utoipa::path(
    get,
    path = "/lists/{name}",
    tag = "lists",
    operation_id = "lists_show",
    params(("name" = String, Path)),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn show(
    State(s): State<AppState>,
    Path(name): Path<String>,
    Query(q): Query<ShowQuery>,
) -> ApiResult<Value> {
    let Some(l) = s.lists.get(&name) else {
        return Err(not_found(&name));
    };
    let limit = q.limit.unwrap_or(1000).min(soc_lists::MAX_ROWS);
    let mut v = serde_json::to_value(l.summary()).expect("summary serializes");
    v["rows"] = json!(l.rows.len());
    v["values"] = json!(l.rows.iter().take(limit).collect::<Vec<_>>());
    v["truncated"] = json!(l.rows.len() > limit);
    v["used_by"] = json!((s.lists_in_use)().get(&name).cloned().unwrap_or_default());
    Ok(Json(v))
}

fn not_found(name: &str) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, format!("no list named {name}"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PutBody {
    #[serde(default)]
    description: String,
    /// The list as text in `format`.
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    format: Option<String>,
    /// Or as columns and rows.
    #[serde(default)]
    columns: Option<Vec<String>>,
    #[serde(default)]
    rows: Option<Vec<Vec<String>>>,
}

/// Text a PUT may carry: a little over the largest list.
const MAX_TEXT: usize = 32 * 1024 * 1024;

#[utoipa::path(
    put,
    path = "/lists/{name}",
    tag = "lists",
    operation_id = "lists_put",
    params(("name" = String, Path)),
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn put(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(name): Path<String>,
    Json(b): Json<PutBody>,
) -> ApiResult<Value> {
    let bad = |m: &str| ApiError(StatusCode::BAD_REQUEST, m.to_string());
    let (columns, rows) = match (b.text, b.columns, b.rows) {
        (Some(text), None, None) => {
            if text.len() > MAX_TEXT {
                return Err(bad("the list text is too large"));
            }
            match b.format.as_deref().unwrap_or("csv") {
                "csv" => soc_lists::parse_csv(&text)?,
                "json" => soc_lists::parse_json(&text)?,
                "lines" => soc_lists::parse_lines(&text),
                other => {
                    return Err(bad(&format!("format {other:?} is not csv, json or lines")));
                }
            }
        }
        (None, Some(c), Some(r)) => (c, r),
        _ => return Err(bad("give text (with format), or columns and rows")),
    };
    let existed = s.lists.get(&name).is_some();
    let l = s
        .lists
        .put(&name, &b.description, columns, rows, Some(&p.username))?;
    s.audit.record(
        if existed {
            "list.replace"
        } else {
            "list.create"
        },
        Some(&p.username),
        json!({ "name": name, "columns": l.columns, "rows": l.rows.len() }),
    );
    Ok(Json(
        serde_json::to_value(l.summary()).expect("summary serializes"),
    ))
}

#[utoipa::path(
    delete,
    path = "/lists/{name}",
    tag = "lists",
    operation_id = "lists_remove",
    params(("name" = String, Path)),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn remove(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(name): Path<String>,
) -> Result<StatusCode, ApiError> {
    if let Some(rules) = (s.lists_in_use)().get(&name) {
        return Err(ApiError(
            StatusCode::CONFLICT,
            format!(
                "rules use the list {name}, and would stop loading without it: {}",
                rules.iter().cloned().collect::<Vec<_>>().join(", ")
            ),
        ));
    }
    if !s.lists.delete(&name)? {
        return Err(not_found(&name));
    }
    s.audit
        .record("list.delete", Some(&p.username), json!({ "name": name }));
    Ok(StatusCode::NO_CONTENT)
}
