//! Dashboards: named sets of panels, each a checked SQL query.
//!
//! | Method | Path | Purpose |
//! |---|---|---|
//! | GET | `/dashboards` | Dashboards, the built-in ones first |
//! | POST | `/dashboards` | Create `{ "name", "description"?, "panels": [...] }` |
//! | GET/PUT/DELETE | `/dashboards/{id}` | Read, replace or delete (built-in ones are read-only) |
//! | POST | `/dashboards/{id}/panels/{n}/run` | Run panel `n` for `{ "from", "to" }` |
//!
//! Panel SQL may use `$from` and `$to` (the chosen time range, as timestamps)
//! and `$bucket` (an interval that splits the range into about 60 steps, for
//! `date_bin($bucket, time)`). The server fills them in, so a panel is checked
//! and run like any other query. Viewers read and run; analysts change.

use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, Mutex};
use utoipa_axum::{router::OpenApiRouter, routes};

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::{Extension, Json};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use soc_auth::Principal;
use soc_query::{QueryEngine, QueryOutput};

use crate::{ApiError, ApiResult, AppState};

/// How a panel shows its result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Viz {
    /// A chart when the result's shape allows one, else a table.
    #[default]
    Auto,
    Table,
    /// The first value of the first row, large.
    Stat,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Panel {
    pub title: String,
    pub sql: String,
    #[serde(default)]
    pub viz: Viz,
    /// Columns out of 3.
    #[serde(default = "one")]
    pub width: u8,
}

fn one() -> u8 {
    1
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Dashboard {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub panels: Vec<Panel>,
    /// Shipped with rust-soc; cannot be changed or deleted.
    #[serde(default)]
    pub builtin: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DashboardInput {
    pub name: String,
    pub description: Option<String>,
    #[serde(default)]
    pub panels: Vec<Panel>,
}

const MAX_PANELS: usize = 24;
const MAX_SQL: usize = 20_000;
const MAX_NAME: usize = 100;

/// Dashboards that ship with rust-soc.
const BUILTIN: &[&str] = &[include_str!("../../../content/dashboards/overview.json")];

/// Stored dashboards in one JSON file, plus the built-in ones.
#[derive(Clone)]
pub struct Dashboards {
    path: Option<PathBuf>,
    items: Arc<Mutex<Vec<Dashboard>>>,
    builtin: Arc<Vec<Dashboard>>,
}

fn builtin() -> Vec<Dashboard> {
    BUILTIN
        .iter()
        .map(|t| {
            let mut d: Dashboard = serde_json::from_str(t).expect("built-in dashboard is valid");
            d.builtin = true;
            d
        })
        .collect()
}

impl Dashboards {
    pub fn open(path: impl AsRef<FsPath>) -> std::io::Result<Self> {
        let path = path.as_ref().to_path_buf();
        let items = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).map_err(std::io::Error::other)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
            Err(e) => return Err(e),
        };
        Ok(Self {
            path: Some(path),
            items: Arc::new(Mutex::new(items)),
            builtin: Arc::new(builtin()),
        })
    }

    pub fn in_memory() -> Self {
        Self {
            path: None,
            items: Arc::default(),
            builtin: Arc::new(builtin()),
        }
    }

    pub fn list(&self) -> Vec<Dashboard> {
        let mut v = self.builtin.as_ref().clone();
        let mut mine = self.items.lock().expect("dashboards lock").clone();
        mine.sort_by_key(|d| d.name.to_lowercase());
        v.extend(mine);
        v
    }

    pub fn get(&self, id: &str) -> Option<Dashboard> {
        self.list().into_iter().find(|d| d.id == id)
    }

    fn change<R>(
        &self,
        f: impl FnOnce(&mut Vec<Dashboard>) -> Result<R, ApiError>,
    ) -> Result<R, ApiError> {
        let mut g = self.items.lock().expect("dashboards lock");
        let mut next = g.clone();
        let r = f(&mut next)?;
        if let Some(path) = &self.path {
            let write = || -> std::io::Result<()> {
                if let Some(dir) = path.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                let tmp = path.with_extension("tmp");
                std::fs::write(
                    &tmp,
                    serde_json::to_vec_pretty(&next).map_err(std::io::Error::other)?,
                )?;
                std::fs::rename(&tmp, path)
            };
            write().map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        }
        *g = next;
        Ok(r)
    }

    fn refuse_builtin(&self, id: &str) -> Result<(), ApiError> {
        if self.builtin.iter().any(|d| d.id == id) {
            return Err(bad(
                StatusCode::FORBIDDEN,
                "built-in dashboards cannot be changed; copy the panels into a new one",
            ));
        }
        Ok(())
    }
}

fn bad(status: StatusCode, msg: impl Into<String>) -> ApiError {
    ApiError(status, msg.into())
}

/// An interval that splits `from..to` into about 60 steps, rounded to a
/// readable size.
pub fn bucket(from: DateTime<Utc>, to: DateTime<Utc>) -> &'static str {
    const STEPS: &[(i64, &str)] = &[
        (60, "1 minute"),
        (300, "5 minutes"),
        (900, "15 minutes"),
        (1800, "30 minutes"),
        (3600, "1 hour"),
        (3 * 3600, "3 hours"),
        (6 * 3600, "6 hours"),
        (12 * 3600, "12 hours"),
        (86_400, "1 day"),
    ];
    let want = (to - from).num_seconds().max(60) / 60;
    STEPS
        .iter()
        .find(|(secs, _)| *secs >= want)
        .map(|(_, s)| *s)
        .unwrap_or("1 day")
}

/// Fills `$from`, `$to` and `$bucket` into panel SQL.
pub fn fill(sql: &str, from: DateTime<Utc>, to: DateTime<Utc>) -> String {
    let ts = |t: DateTime<Utc>| format!("'{}'", t.format("%Y-%m-%dT%H:%M:%S%.3fZ"));
    sql.replace("$bucket", &format!("INTERVAL '{}'", bucket(from, to)))
        .replace("$from", &ts(from))
        .replace("$to", &ts(to))
}

/// Checks a dashboard: its name, and every panel's SQL for the last day.
async fn validate(engine: &QueryEngine, i: &DashboardInput) -> Result<(), ApiError> {
    let name = i.name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME {
        return Err(bad(
            StatusCode::BAD_REQUEST,
            format!("name must be 1 to {MAX_NAME} characters"),
        ));
    }
    if i.panels.len() > MAX_PANELS {
        return Err(bad(
            StatusCode::BAD_REQUEST,
            format!("at most {MAX_PANELS} panels"),
        ));
    }
    let to = Utc::now();
    let from = to - Duration::days(1);
    for (n, p) in i.panels.iter().enumerate() {
        let label = format!("panel {} ({})", n + 1, p.title);
        if p.title.trim().is_empty() {
            return Err(bad(
                StatusCode::BAD_REQUEST,
                format!("panel {} has no title", n + 1),
            ));
        }
        if !(1..=3).contains(&p.width) {
            return Err(bad(
                StatusCode::BAD_REQUEST,
                format!("{label}: width is 1, 2 or 3"),
            ));
        }
        if p.sql.len() > MAX_SQL {
            return Err(bad(
                StatusCode::BAD_REQUEST,
                format!("{label}: SQL is longer than {MAX_SQL} bytes"),
            ));
        }
        engine
            .check(&fill(&p.sql, from, to))
            .await
            .map_err(|e| bad(StatusCode::BAD_REQUEST, format!("{label}: {e}")))?;
    }
    Ok(())
}

pub(crate) fn read_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(list))
        .routes(routes!(read))
        .routes(routes!(run_panel))
}

pub(crate) fn write_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(create))
        .routes(routes!(replace, remove))
}

#[utoipa::path(
    get,
    path = "/dashboards",
    tag = "dashboards",
    operation_id = "dashboards_list",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn list(State(s): State<AppState>) -> Json<Vec<Dashboard>> {
    Json(s.dashboards.list())
}

#[utoipa::path(
    get,
    path = "/dashboards/{id}",
    tag = "dashboards",
    operation_id = "dashboards_read",
    params(("id" = String, Path)),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn read(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Dashboard> {
    s.dashboards
        .get(&id)
        .map(Json)
        .ok_or_else(|| bad(StatusCode::NOT_FOUND, format!("dashboard {id} not found")))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RunBody {
    from: DateTime<Utc>,
    to: DateTime<Utc>,
}

#[utoipa::path(
    post,
    path = "/dashboards/{id}/panels/{n}/run",
    tag = "dashboards",
    operation_id = "dashboards_run_panel",
    params(("id" = String, Path), ("n" = String, Path)),
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn run_panel(
    State(s): State<AppState>,
    Path((id, n)): Path<(String, usize)>,
    Json(b): Json<RunBody>,
) -> ApiResult<QueryOutput> {
    if b.to <= b.from {
        return Err(bad(StatusCode::BAD_REQUEST, "`to` must be after `from`"));
    }
    let d = s
        .dashboards
        .get(&id)
        .ok_or_else(|| bad(StatusCode::NOT_FOUND, format!("dashboard {id} not found")))?;
    let p = d.panels.get(n).ok_or_else(|| {
        bad(
            StatusCode::NOT_FOUND,
            format!("dashboard {id} has no panel {n}"),
        )
    })?;
    Ok(Json(s.engine.run(&fill(&p.sql, b.from, b.to)).await?))
}

fn build(id: String, i: DashboardInput, by: &str) -> Dashboard {
    Dashboard {
        id,
        name: i.name.trim().to_string(),
        description: i
            .description
            .map(|d| d.trim().to_string())
            .filter(|d| !d.is_empty()),
        panels: i
            .panels
            .into_iter()
            .map(|p| Panel {
                title: p.title.trim().to_string(),
                ..p
            })
            .collect(),
        builtin: false,
        updated_by: Some(by.to_string()),
        updated: Some(Utc::now()),
    }
}

#[utoipa::path(
    post,
    path = "/dashboards",
    tag = "dashboards",
    operation_id = "dashboards_create",
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn create(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Json(i): Json<DashboardInput>,
) -> Result<(StatusCode, Json<Dashboard>), ApiError> {
    validate(&s.engine, &i).await?;
    let d = build(uuid::Uuid::now_v7().to_string(), i, &p.username);
    s.dashboards.change(|v| {
        v.push(d.clone());
        Ok(())
    })?;
    s.audit.record(
        "dashboard.create",
        Some(&p.username),
        json!({ "id": d.id, "name": d.name }),
    );
    Ok((StatusCode::CREATED, Json(d)))
}

#[utoipa::path(
    put,
    path = "/dashboards/{id}",
    tag = "dashboards",
    operation_id = "dashboards_replace",
    params(("id" = String, Path)),
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn replace(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    Json(i): Json<DashboardInput>,
) -> ApiResult<Dashboard> {
    s.dashboards.refuse_builtin(&id)?;
    validate(&s.engine, &i).await?;
    let d = build(id.clone(), i, &p.username);
    s.dashboards.change(|v| {
        let slot = v
            .iter_mut()
            .find(|x| x.id == id)
            .ok_or_else(|| bad(StatusCode::NOT_FOUND, format!("dashboard {id} not found")))?;
        *slot = d.clone();
        Ok(())
    })?;
    s.audit.record(
        "dashboard.update",
        Some(&p.username),
        json!({ "id": d.id, "name": d.name, "panels": d.panels.len() }),
    );
    Ok(Json(d))
}

#[utoipa::path(
    delete,
    path = "/dashboards/{id}",
    tag = "dashboards",
    operation_id = "dashboards_remove",
    params(("id" = String, Path)),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn remove(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    s.dashboards.refuse_builtin(&id)?;
    s.dashboards.change(|v| {
        let before = v.len();
        v.retain(|d| d.id != id);
        if v.len() == before {
            return Err(bad(
                StatusCode::NOT_FOUND,
                format!("dashboard {id} not found"),
            ));
        }
        Ok(())
    })?;
    s.audit
        .record("dashboard.delete", Some(&p.username), json!({ "id": id }));
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod unit {
    use super::*;

    #[test]
    fn buckets_and_fill() {
        let to = Utc::now();
        assert_eq!(bucket(to - Duration::hours(1), to), "1 minute");
        assert_eq!(bucket(to - Duration::hours(24), to), "30 minutes");
        assert_eq!(bucket(to - Duration::days(7), to), "3 hours");
        assert_eq!(bucket(to - Duration::days(90), to), "1 day");
        let sql = fill(
            "SELECT date_bin($bucket, time) FROM events WHERE time >= $from AND time < $to",
            to - Duration::hours(1),
            to,
        );
        assert!(sql.contains("date_bin(INTERVAL '1 minute', time)"), "{sql}");
        assert!(!sql.contains('$'));
    }

    #[test]
    fn builtin_dashboards_parse() {
        let b = builtin();
        assert!(!b.is_empty() && b.iter().all(|d| d.builtin && !d.panels.is_empty()));
    }
}
