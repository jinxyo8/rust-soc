//! Filter mode: a Discover page in the style of Kibana.
//!
//! | Method | Path | Purpose |
//! |---|---|---|
//! | POST | `/discover/search` | Events, total count and a count histogram for a KQL-style query and filters |
//! | POST | `/discover/values` | The most common values of one field, for the field list |
//!
//! Both take `{ "query", "filters": [{ "field", "value", "negate"?, "disabled"? }], "from", "to" }`.
//! The query and filters compile to a SQL condition (see `soc_pipes::filter_condition`),
//! and every statement goes through the query checker like any other search.

use axum::extract::State;
use axum::http::StatusCode;
use axum::{Extension, Json};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{Value, json};
use soc_auth::Principal;
use soc_pipes::{Filter, Options, filter_condition};
use soc_schema::{FIELDS, FieldKind};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{ApiError, ApiResult, AppState};

pub(crate) fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(search))
        .routes(routes!(values))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Body {
    #[serde(default)]
    query: String,
    #[serde(default)]
    filters: Vec<Filter>,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    /// Events to return (search), at most 500.
    #[serde(default = "default_limit")]
    limit: usize,
    /// The field to count values of (values).
    #[serde(default)]
    field: Option<String>,
}

fn default_limit() -> usize {
    100
}

fn bad(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, msg.into())
}

/// The WHERE clause for a request: its time range, query and filters.
fn condition(s: &AppState, b: &Body) -> Result<String, ApiError> {
    if b.to <= b.from {
        return Err(bad("`to` must be after `from`"));
    }
    let opts = Options {
        full_text: s.engine.catalog().has_function("matches_term"),
        ..Default::default()
    };
    let filter = filter_condition(&b.query, &b.filters, &opts).map_err(|e| bad(e.0))?;
    let ts = |t: DateTime<Utc>| format!("'{}'", t.format("%Y-%m-%dT%H:%M:%S%.3fZ"));
    let mut c = format!("\"time\" >= {} AND \"time\" < {}", ts(b.from), ts(b.to));
    if let Some(f) = filter {
        c.push_str(&format!(" AND ({f})"));
    }
    Ok(c)
}

fn columns() -> String {
    FIELDS
        .iter()
        .map(|f| format!("\"{}\"", f.name))
        .collect::<Vec<_>>()
        .join(", ")
}

#[utoipa::path(
    post,
    path = "/discover/search",
    tag = "discover",
    operation_id = "discover_search",
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn search(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Json(b): Json<Body>,
) -> ApiResult<Value> {
    let cond = condition(&s, &b)?;
    let limit = b.limit.clamp(1, 500);
    let interval = crate::dashboards::bucket(b.from, b.to);
    let hits_sql = format!(
        "SELECT {} FROM events WHERE {cond} ORDER BY \"time\" DESC LIMIT {limit}",
        columns()
    );
    let count_sql = format!("SELECT count(*) AS total FROM events WHERE {cond}");
    let hist_sql = format!(
        "SELECT date_bin(INTERVAL '{interval}', \"time\") AS \"time\", count(*) AS events \
         FROM events WHERE {cond} GROUP BY 1 ORDER BY 1"
    );
    let (hits, count, hist) = tokio::join!(
        s.engine.run(&hits_sql),
        s.engine.run(&count_sql),
        s.engine.run(&hist_sql)
    );
    s.audit.record(
        "query",
        Some(&p.username),
        json!({ "discover": b.query, "filters": b.filters.len(), "sql": hits_sql, "ok": hits.is_ok() }),
    );
    let (hits, count, hist) = (hits?, count?, hist?);
    let total = count
        .result
        .rows
        .first()
        .and_then(|r| r.first())
        .cloned()
        .unwrap_or(json!(0));
    Ok(Json(json!({
        "total": total,
        "hits": hits.result,
        "elapsed_ms": hits.elapsed_ms,
        "histogram": hist.result,
        "interval": interval,
        "sql": hits_sql,
    })))
}

#[utoipa::path(
    post,
    path = "/discover/values",
    tag = "discover",
    operation_id = "discover_values",
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn values(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Json(b): Json<Body>,
) -> ApiResult<Value> {
    let name = b.field.as_deref().ok_or_else(|| bad("give a `field`"))?;
    let def = FIELDS
        .iter()
        .find(|f| f.name == name)
        .ok_or_else(|| ApiError(StatusCode::NOT_FOUND, format!("no field named `{name}`")))?;
    if def.kind == FieldKind::Timestamp {
        return Err(bad("time fields have no top values; use the histogram"));
    }
    let cond = condition(&s, &b)?;
    let sql = format!(
        "SELECT CAST(\"{name}\" AS VARCHAR) AS value, count(*) AS count FROM events \
         WHERE {cond} AND \"{name}\" IS NOT NULL GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 5"
    );
    let present = format!("SELECT count(\"{name}\") AS n FROM events WHERE {cond}");
    let (top, n) = tokio::join!(s.engine.run(&sql), s.engine.run(&present));
    s.audit.record(
        "query",
        Some(&p.username),
        json!({ "discover_values": name, "query": b.query, "filters": b.filters.len(), "sql": sql, "ok": top.is_ok() }),
    );
    let (top, n) = (top?, n?);
    Ok(Json(json!({
        "field": name,
        "present": n.result.rows.first().and_then(|r| r.first()).cloned().unwrap_or(json!(0)),
        "values": top.result.rows.iter().map(|r| json!({ "value": r[0], "count": r[1] })).collect::<Vec<_>>(),
    })))
}
