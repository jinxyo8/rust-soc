//! Versioned REST API (`/api/v1`) and the built-in search page.
//!
//! | Method | Path | Purpose |
//! |---|---|---|
//! | GET | `/` | Search page (ask, SQL editor, results, saved searches) |
//! | GET | `/api/v1/health` | Store, WAL, pipeline and source status; only `status` without a sign-in |
//! | GET | `/api/v1/catalog` | Tables, fields and backend functions |
//! | POST | `/api/v1/query` | Check and run SQL `{ "sql": ... }` |
//! | POST | `/api/v1/query/check` | Check SQL without running it |
//! | POST | `/api/v1/query/pipe` | Compile a piped search `{ "pipe": ... }` to SQL, check and run it |
//! | POST | `/api/v1/query/pipe/check` | Compile and check a piped search without running it |
//! | POST | `/api/v1/ask` | Question to SQL `{ "question": ... }`; does not run it |
//! | GET/POST | `/api/v1/saved-searches` | List or save a search (SQL only) |
//! | DELETE | `/api/v1/saved-searches/{id}` | Delete a saved search |
//! | POST | `/api/v1/ingest/{source}` | Push events to an HTTP source |
//! | * | `/api/v1/alerts/...` | Scheduled-query alert rules and history; see [`alerts`] |
//! | * | `/api/v1/alerts/fired/...`, `/api/v1/cases/...` | Alert triage and cases; see [`cases`] |
//! | GET | `/api/v1/coverage`, `/api/v1/coverage/navigator` | MITRE ATT&CK coverage and its Navigator layer; see [`coverage`] |
//! | * | `/api/v1/dashboards/...` | Dashboards of checked SQL panels; see [`dashboards`] |
//! | * | `/api/v1/connectors`, `/api/v1/runs/...`, `/api/v1/assets` | On-demand checks over read-only inventories; see [`checks`] |
//! | POST | `/api/v1/discover/...` | Filter mode: KQL-style query, filters, histogram, field values; see [`discover`] |
//! | * | `/api/v1/playbooks`, `/api/v1/responses/...` | Response playbooks and their runs; see [`responses`] |
//!
//! | * | `/api/v1/auth/...`, `/api/v1/users/...` | Sign-in, MFA, sessions, users; see [`auth`] |
//! | * | `/api/v1/secrets/...` | Encrypted secrets, admin only, values never returned; see [`secrets`] |
//! | * | `/api/v1/settings/...` | Settings changed on the web (the AI provider), admin only; see [`settings`] |
//!
//! Every route except `health`, `ingest` (per-source tokens) and sign-in needs
//! a session (cookie or bearer) or the API token. Roles:
//!
//! - **viewer**: search, catalog, saved searches, alert rules, history, triage and cases (read);
//! - **analyst**: also AI ask, save or delete searches, create and change alert rules,
//!   triage alerts and work on cases;
//! - **admin**: also manage users, secrets and settings.

pub mod agents;
pub mod alerts;
pub mod archive;
pub mod audit;
pub mod auth;
pub mod autotriage;
pub mod cases;
pub mod checks;
pub mod coverage;
pub mod dashboards;
pub mod discover;
pub mod entities;
pub mod hunting;
pub mod intel;
pub mod lists;
pub mod mcp_server;
pub mod openapi;
pub mod responses;
pub mod saved;
pub mod secrets;
pub mod settings;

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Extension, Json, Router};
use serde::Deserialize;
use serde_json::{Value, json};
use soc_ai::AiError;
use soc_auth::{AuthService, Principal, Role};
use soc_ingest::sources::http::HttpReceivers;
use soc_query::{QueryEngine, QueryError};
use utoipa::OpenApi;
use utoipa_axum::{router::OpenApiRouter, routes};

pub use audit::AuditLog;
pub use saved::{SavedSearch, SavedSearches};

/// Supplies the health page with status from modules the API does not own.
pub type HealthFn = Arc<dyn Fn() -> Value + Send + Sync>;

/// Shared state for handlers.
#[derive(Clone)]
pub struct AppState {
    pub engine: QueryEngine,
    /// AI ask mode and investigation agent; an admin can change them on the web.
    pub ai: settings::AiRuntime,
    pub http_sources: HttpReceivers,
    pub saved: SavedSearches,
    pub alerts: soc_detect::AlertService,
    /// Triage of fired alerts and cases.
    pub cases: soc_cases::CaseService,
    /// Response playbooks; runs wait for an analyst's approval.
    pub responder: soc_respond::Responder,
    pub dashboards: dashboards::Dashboards,
    pub audit: AuditLog,
    pub health: HealthFn,
    /// Service credential with the admin role (`SOC_API_TOKEN`).
    pub api_token: Option<String>,
    /// Whether the ingest route takes the API token as well as a source's
    /// own token. Off on a reachable server in the production profile, so
    /// forwarders never hold a credential that can query events.
    pub ingest_takes_api_token: bool,
    pub auth: AuthService,
    /// Limits password checks (sign-ins above all).
    pub sign_ins: auth::SignInGate,
    /// Mark the session cookie `Secure` (serve over HTTPS).
    pub cookie_secure: bool,
    /// Single sign-on through an OpenID Connect provider (ADR 0039).
    pub oidc: Option<Arc<soc_auth::oidc::Oidc>>,
    /// Encrypted secret store (admin API; values are never returned).
    pub secrets: soc_secrets::SecretStore,
    /// AI threat hunts and their last runs.
    pub hunter: hunting::Hunter,
    /// Named lists and lookup tables.
    pub lists: soc_lists::ListStore,
    /// AI agents seen in events (ADR 0047).
    pub agents: std::sync::Arc<soc_agentmon::Directory>,
    /// Where the MCP server's tool calls are recorded as events (ADR 0047).
    pub mcp_calls: Option<mcp_server::CallLog>,
    /// Threat-intel feeds (ADR 0034).
    pub intel: soc_intel::IntelStore,
    /// The rules (and exceptions) naming each list in a `%placeholder%`.
    pub lists_in_use: ListsInUseFn,
    /// Where replays of emulated attacks record what they detected, per
    /// ATT&CK technique (ADR 0036); `None` shows no replay results.
    pub coverage_replays: Option<std::path::PathBuf>,
    /// Rules run over past time ranges (ADR 0037).
    pub retrohunts: soc_detect::Retrohunts,
    /// Searches over archived days (ADR 0042); `None` without `[archive]`.
    pub archive: Option<Arc<soc_archive::ArchiveSearch>>,
    /// On-demand checks (ADR 0048); `None` without `[checks]`.
    pub checks: Option<soc_checks::Checks>,
    /// The MCP server at `/mcp` (ADR 0040).
    pub mcp_server: mcp_server::Options,
}

/// Which rules use each list, by list name.
pub type ListsInUseFn = Arc<
    dyn Fn() -> std::collections::BTreeMap<String, std::collections::BTreeSet<String>>
        + Send
        + Sync,
>;

/// API errors as `{ "error": "..." }` with a fitting status.
pub struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

impl From<QueryError> for ApiError {
    fn from(e: QueryError) -> Self {
        let status = match e {
            QueryError::Timeout(_) => StatusCode::GATEWAY_TIMEOUT,
            QueryError::Execution(_) => StatusCode::BAD_GATEWAY,
            _ => StatusCode::BAD_REQUEST,
        };
        ApiError(status, e.to_string())
    }
}

type ApiResult<T> = Result<Json<T>, ApiError>;

/// The REST API under `/api/v1`, before sign-in is added: the routes that
/// need a principal, the open ones, and the OpenAPI document of both. Each
/// route is added with `routes!`, which takes its method and path from the
/// handler's `#[utoipa::path]`, so the document cannot miss a route.
fn api_parts() -> (Router<AppState>, Router<AppState>, utoipa::openapi::OpenApi) {
    let role = |min: Role| {
        middleware::from_fn(move |p: Extension<Principal>, req, next| {
            auth::require(min, p, req, next)
        })
    };
    let viewer = OpenApiRouter::new()
        .routes(routes!(catalog))
        .routes(routes!(run_query))
        .routes(routes!(check_query))
        .routes(routes!(run_pipe))
        .routes(routes!(check_pipe))
        .routes(routes!(list_saved))
        .merge(agents::read_routes())
        .merge(alerts::read_routes())
        .merge(archive::read_routes())
        .merge(cases::read_routes())
        .merge(checks::read_routes())
        .merge(coverage::read_routes())
        .merge(dashboards::read_routes())
        .merge(discover::routes())
        .merge(entities::read_routes())
        .merge(hunting::read_routes())
        .merge(intel::read_routes())
        .merge(lists::read_routes())
        .merge(responses::read_routes())
        .route_layer(role(Role::Viewer));
    let analyst = OpenApiRouter::new()
        .routes(routes!(ask))
        .routes(routes!(create_saved))
        .routes(routes!(delete_saved))
        .merge(alerts::write_routes())
        .merge(cases::write_routes())
        .merge(checks::write_routes())
        .merge(dashboards::write_routes())
        .merge(hunting::write_routes())
        .merge(responses::write_routes())
        .route_layer(role(Role::Analyst));
    let admin = auth::admin_routes()
        .merge(checks::admin_routes())
        .merge(secrets::routes())
        .merge(settings::routes())
        .merge(lists::write_routes())
        .merge(intel::write_routes())
        .merge(archive::write_routes())
        .route_layer(role(Role::Admin));
    let (protected, mut doc) = OpenApiRouter::with_openapi(openapi::ApiDoc::openapi())
        .nest(
            "/api/v1",
            auth::self_routes()
                .merge(viewer)
                .merge(analyst)
                .merge(admin),
        )
        .split_for_parts();
    let (open, open_doc) = OpenApiRouter::new()
        .nest(
            "/api/v1",
            OpenApiRouter::new()
                .routes(routes!(health))
                .routes(routes!(ingest))
                .merge(auth::public_routes()),
        )
        .split_for_parts();
    doc.merge(open_doc);
    (protected, open, doc)
}

/// The OpenAPI document of the REST API (ADR 0041), as served at
/// `/api/v1/openapi.json` and committed in `docs/api/openapi.json`.
pub fn openapi() -> utoipa::openapi::OpenApi {
    api_parts().2
}

/// Builds the router.
pub fn router(state: AppState) -> Router {
    let (protected, open, doc) = api_parts();
    // Role layers run inside authentication, which sets the principal.
    let protected = protected.route_layer(middleware::from_fn_with_state(
        state.clone(),
        auth::authenticate,
    ));
    // The MCP server signs in like the API; it then checks for a personal key.
    let mcp = Router::new()
        .route(
            "/mcp",
            post(mcp_server::handle)
                .get(mcp_server::not_offered)
                .delete(mcp_server::not_offered),
        )
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            auth::authenticate,
        ));
    let doc = Arc::new(doc.to_json().expect("the OpenAPI document serializes"));
    Router::new()
        .route("/", get(index))
        // For probes: that the process answers and its status word, no more.
        .route("/health", get(status_only))
        .route(
            "/api/v1/openapi.json",
            get(move || {
                let doc = doc.clone();
                async move {
                    (
                        [(header::CONTENT_TYPE, "application/json")],
                        doc.as_str().to_owned(),
                    )
                }
            }),
        )
        .merge(mcp)
        .merge(protected)
        .merge(open)
        .with_state(state)
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .strip_prefix("Bearer ")
}

fn ct_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

const UI_CSS: &str = concat!(include_str!("ui/style.css"), include_str!("ui/motion.css"));
const UI_JS: &str = concat!(
    include_str!("ui/js/01-i18n.js"),
    include_str!("ui/js/02-theme.js"),
    include_str!("ui/js/03-modal.js"),
    include_str!("ui/js/04-markdown.js"),
    include_str!("ui/js/05-auth-nav.js"),
    include_str!("ui/js/06-search.js"),
    include_str!("ui/js/07-charts.js"),
    include_str!("ui/js/08-shared-helpers.js"),
    include_str!("ui/js/09-alerts.js"),
    include_str!("ui/js/10-cases.js"),
    include_str!("ui/js/11-hunting.js"),
    include_str!("ui/js/12-rules.js"),
    include_str!("ui/js/13-alert-volume.js"),
    include_str!("ui/js/14-dashboards.js"),
    include_str!("ui/js/15-discover.js"),
    include_str!("ui/js/16-settings.js"),
    include_str!("ui/js/17-health.js"),
    include_str!("ui/js/18-motion.js"),
    include_str!("ui/js/19-entity.js"),
    include_str!("ui/js/20-coverage.js"),
    include_str!("ui/js/21-rule-lifecycle.js"),
    include_str!("ui/js/22-case-workflow.js"),
    "const CHECK_LABELS = ",
    include_str!("../../soc-checks/src/labels.json"),
    ";\n",
    include_str!("ui/js/23-checks.js"),
);

/// The search page, with a link to this server's source code: the AGPL asks
/// that users of a network service can get its source. A modified build
/// should set `repository` in the workspace `Cargo.toml` to its own source.
fn index_source() -> String {
    // The page is edited as separate files (ui/style.css, ui/motion.css, ui/js/*.js) and joined here into the one
    // response, so the per-response label key still reaches every script.
    // 頁面以多個檔案維護（ui/style.css、ui/motion.css、ui/js/*.js），在此合併為單一回應，因此每次回應的標籤金鑰仍涵蓋所有腳本。
    include_str!("ui/index.html")
        .replace("<!--@css-->", UI_CSS.trim_end_matches('\n'))
        .replace("<!--@js-->", UI_JS.trim_end_matches('\n'))
        .replace("__SOURCE_URL__", env!("CARGO_PKG_REPOSITORY"))
        .replace("__VERSION__", env!("CARGO_PKG_VERSION"))
}

/// What this server was built from: the version, and the commit where the
/// build knew it (build.rs), else null.
/// 本伺服器的建置來源：版本，以及建置時已知的提交（build.rs），未知時為 null。
fn build_info() -> Value {
    let commit = Some(env!("SOC_BUILD_COMMIT")).filter(|c| !c.is_empty());
    json!({ "version": env!("CARGO_PKG_VERSION"), "commit": commit })
}

/// True for the Chinese half of an "English / 中文" label.
/// 「English / 中文」標籤中的中文字元。
fn is_cjk(c: char) -> bool {
    matches!(c, '\u{2e80}'..='\u{9fff}' | '\u{ff00}'..='\u{ffef}')
}

/// Marks every UI label separator (" / " followed by Chinese on the same line)
/// as " /<key> ". The page script switches language only on marked text, so
/// event data that happens to contain "text / 中文" is never rewritten, and an
/// attacker who controls log data cannot guess the per-response key.
/// 把介面標籤的分隔符（同一行中其後接中文的「 / 」）改為「 /<key> 」。頁面腳本只切換已標記的文字，
/// 因此含有「text / 中文」的事件資料不會被改寫，且控制日誌內容的攻擊者無法猜到每次回應不同的金鑰。
fn mark_labels(src: &str, key: &str) -> String {
    let mut out = String::with_capacity(src.len() + 4096);
    for line in src.split_inclusive('\n') {
        let mut rest = line;
        while let Some(i) = rest.find(" / ") {
            let after = &rest[i + 3..];
            // The same rule as the page script's `isStart`: Chinese within 24 characters, and no
            // other " / " before it. Otherwise "pgaudit / MySQL) / 資料庫" would get its English
            // slash marked too, and the script would show the key as text.
            // 與頁面腳本 `isStart` 相同：24 字元內出現中文，且其前沒有另一個「 / 」；否則英文內的斜線
            // 也會被標記，腳本便把金鑰當文字顯示出來。
            let window: String = after.chars().take(24).take_while(|c| *c != '\n').collect();
            let labelled = window.find(is_cjk).is_some_and(|at| {
                let before = &window[..at];
                // A separator sits inside a string, so the Chinese that follows is in the same string:
                // the quotes crossed on the way must pair up. `hr / 24), "d", "天"` crosses three, so
                // that slash is code (a division), not a label.
                // 分隔符位於字串內，其後的中文也在同一字串：途中跨過的引號必須成對。
                // `hr / 24), "d", "天"` 跨過三個引號，代表該斜線是程式碼（除法），不是標籤。
                let quotes = before.chars().filter(|c| matches!(c, '"' | '`')).count();
                !before.contains(" / ") && quotes % 2 == 0
            });
            out.push_str(&rest[..i]);
            if labelled {
                out.push_str(" /");
                out.push_str(key);
                out.push(' ');
            } else {
                out.push_str(" / ");
            }
            rest = after;
        }
        out.push_str(rest);
    }
    out.replace("__I18N_KEY__", key)
}

fn render_index() -> String {
    mark_labels(&index_source(), &uuid::Uuid::new_v4().simple().to_string())
}

async fn index() -> impl IntoResponse {
    let mut headers = HeaderMap::new();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    (headers, Html(render_index()))
}

#[utoipa::path(
    get,
    path = "/health",
    tag = "search",
    operation_id = "search_health",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody)),
    security(())
)]
async fn health(State(s): State<AppState>, headers: HeaderMap) -> Json<Value> {
    let mut full = (s.health)();
    full["build"] = build_info();
    // Load balancers and uptime checks need the status only. The rest
    // names sources, silent hosts, failing rules and decoys, which would
    // tell an intruder where nobody looks.
    Json(if auth::is_known(&s, &headers) {
        full
    } else {
        json!({ "status": full["status"] })
    })
}

/// The status word, whoever asks.
async fn status_only(State(s): State<AppState>) -> Json<Value> {
    Json(json!({ "status": (s.health)()["status"] }))
}

#[utoipa::path(
    get,
    path = "/catalog",
    tag = "search",
    operation_id = "search_catalog",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn catalog(State(s): State<AppState>) -> Json<Value> {
    Json(json!({
        "schema_version": soc_schema::SCHEMA_VERSION,
        "tables": [{ "name": soc_schema::EVENTS_TABLE, "fields": s.engine.catalog().fields() }],
        "functions": s.engine.catalog().functions(),
        "pipe_commands": soc_pipes::COMMANDS.iter().map(|(usage, what)| json!({ "usage": usage, "description": what })).collect::<Vec<_>>(),
        "ai_enabled": s.ai.ask().is_some(),
        "investigate_enabled": s.ai.investigator().is_some(),
    }))
}

#[derive(Deserialize)]
struct SqlBody {
    sql: String,
    /// Search the archive too (ADR 0042).
    #[serde(default)]
    archive: bool,
}

#[utoipa::path(
    post,
    path = "/query",
    tag = "search",
    operation_id = "search_run_query",
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn run_query(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Json(b): Json<SqlBody>,
) -> ApiResult<Value> {
    if b.archive {
        let a = archive::configured(&s)?;
        let out = a.run(&soc_query::SqlFrontend, &b.sql).await;
        s.audit.record(
            "query",
            Some(&p.username),
            json!({ "sql": b.sql, "archive": true, "ok": out.is_ok() }),
        );
        return Ok(Json(with_coverage(out?)));
    }
    let out = s.engine.run(&b.sql).await;
    s.audit.record(
        "query",
        Some(&p.username),
        json!({ "sql": b.sql, "ok": out.is_ok() }),
    );
    Ok(Json(serde_json::to_value(out?).expect("output serializes")))
}

/// An archive search's output with what it read under `archive`.
fn with_coverage((out, coverage): (soc_query::QueryOutput, soc_archive::Coverage)) -> Value {
    let mut v = serde_json::to_value(out).expect("output serializes");
    v["archive"] = serde_json::to_value(coverage).expect("coverage serializes");
    v
}

#[utoipa::path(
    post,
    path = "/query/check",
    tag = "search",
    operation_id = "search_check_query",
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn check_query(State(s): State<AppState>, Json(b): Json<SqlBody>) -> ApiResult<Value> {
    let q = s.engine.check(&b.sql).await?;
    Ok(Json(serde_json::to_value(q).expect("query serializes")))
}

#[derive(Deserialize)]
struct PipeBody {
    pipe: String,
    #[serde(default)]
    archive: bool,
}

fn pipe_frontend(s: &AppState) -> soc_pipes::PipeFrontend {
    soc_pipes::PipeFrontend {
        options: soc_pipes::Options {
            lists: Arc::new(s.lists.snapshot()),
            ..Default::default()
        },
    }
}

/// The output carries the compiled SQL in `query.sql`, so it can be saved or
/// edited as SQL.
#[utoipa::path(
    post,
    path = "/query/pipe",
    tag = "search",
    operation_id = "search_run_pipe",
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn run_pipe(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Json(b): Json<PipeBody>,
) -> ApiResult<Value> {
    if b.archive {
        let a = archive::configured(&s)?;
        let out = a.run(&pipe_frontend(&s), &b.pipe).await;
        s.audit.record(
            "query",
            Some(&p.username),
            json!({ "pipe": b.pipe, "sql": out.as_ref().ok().map(|o| o.0.query.sql.clone()), "archive": true, "ok": out.is_ok() }),
        );
        return Ok(Json(with_coverage(out?)));
    }
    let out = s.engine.run_frontend(&pipe_frontend(&s), &b.pipe).await;
    s.audit.record(
        "query",
        Some(&p.username),
        json!({ "pipe": b.pipe, "sql": out.as_ref().ok().map(|o| o.query.sql.clone()), "ok": out.is_ok() }),
    );
    Ok(Json(serde_json::to_value(out?).expect("output serializes")))
}

#[utoipa::path(
    post,
    path = "/query/pipe/check",
    tag = "search",
    operation_id = "search_check_pipe",
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn check_pipe(State(s): State<AppState>, Json(b): Json<PipeBody>) -> ApiResult<Value> {
    use soc_query::QueryFrontend;
    let q = pipe_frontend(&s).to_sql(&b.pipe, &s.engine).await?;
    Ok(Json(serde_json::to_value(q).expect("query serializes")))
}

#[derive(Deserialize)]
struct AskBody {
    question: String,
}

#[utoipa::path(
    post,
    path = "/ask",
    tag = "search",
    operation_id = "search_ask",
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn ask(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Json(b): Json<AskBody>,
) -> ApiResult<Value> {
    let Some(ask) = s.ai.ask() else {
        return Err(ApiError(
            StatusCode::NOT_IMPLEMENTED,
            "no AI model is configured; use the SQL editor".into(),
        ));
    };
    match ask.ask(&b.question, &s.engine, Some(&p.username)).await {
        Ok(r) => Ok(Json(serde_json::to_value(r).expect("result serializes"))),
        Err(AiError::Provider(e)) => Err(ApiError(
            StatusCode::BAD_GATEWAY,
            format!("AI provider error: {e}"),
        )),
        Err(e) => Err(ApiError(StatusCode::UNPROCESSABLE_ENTITY, e.to_string())),
    }
}

#[utoipa::path(
    get,
    path = "/saved-searches",
    tag = "search",
    operation_id = "search_list_saved",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn list_saved(State(s): State<AppState>) -> Json<Vec<SavedSearch>> {
    Json(s.saved.list())
}

#[derive(Deserialize)]
struct SaveBody {
    name: String,
    sql: String,
    #[serde(default)]
    description: Option<String>,
}

#[utoipa::path(
    post,
    path = "/saved-searches",
    tag = "search",
    operation_id = "search_create_saved",
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn create_saved(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Json(b): Json<SaveBody>,
) -> Result<(StatusCode, Json<SavedSearch>), ApiError> {
    if b.name.trim().is_empty() {
        return Err(ApiError(StatusCode::BAD_REQUEST, "name is required".into()));
    }
    // Saved searches hold SQL that passes the same checks as a live query.
    let checked = s.engine.check(&b.sql).await?;
    let saved = s
        .saved
        .add(b.name.trim(), &checked.sql, b.description)
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    s.audit.record(
        "saved_search.create",
        Some(&p.username),
        json!({ "id": saved.id, "name": saved.name }),
    );
    Ok((StatusCode::CREATED, Json(saved)))
}

#[utoipa::path(
    delete,
    path = "/saved-searches/{id}",
    tag = "search",
    operation_id = "search_delete_saved",
    params(("id" = String, Path)),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn delete_saved(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    match s.saved.remove(&id) {
        Ok(true) => {
            s.audit.record(
                "saved_search.delete",
                Some(&p.username),
                json!({ "id": id }),
            );
            Ok(StatusCode::NO_CONTENT)
        }
        Ok(false) => Err(ApiError(
            StatusCode::NOT_FOUND,
            "no such saved search".into(),
        )),
        Err(e) => Err(ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string())),
    }
}

#[utoipa::path(
    post,
    path = "/ingest/{source}",
    tag = "search",
    operation_id = "search_ingest",
    params(("source" = String, Path)),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody)),
    security(())
)]
async fn ingest(
    State(s): State<AppState>,
    Path(source): Path<String>,
    headers: HeaderMap,
    body: String,
) -> ApiResult<Value> {
    let Some(r) = s.http_sources.get(&source) else {
        return Err(ApiError(
            StatusCode::NOT_FOUND,
            format!("no HTTP source named {source}"),
        ));
    };
    // The whole server is open only with no users and no API token.
    let open = s.api_token.is_none() && !s.auth.has_users();
    let api_token = s.api_token.as_deref().filter(|_| s.ingest_takes_api_token);
    match r.authorize(bearer(&headers), api_token, open) {
        Ok(()) => {}
        Err(soc_ingest::sources::http::Refused::WrongToken) => {
            return Err(ApiError(
                StatusCode::UNAUTHORIZED,
                if api_token.is_some() {
                    "missing or wrong token: send the source's token or the API token as Authorization: Bearer".into()
                } else {
                    "missing or wrong token: send the source's own token (token_secret) as Authorization: Bearer".into()
                },
            ));
        }
        Err(soc_ingest::sources::http::Refused::NoTokenConfigured) => {
            return Err(ApiError(
                StatusCode::UNAUTHORIZED,
                format!(
                    "source {source} has no token: set token_secret on it, set the API token, or allow_anonymous = true"
                ),
            ));
        }
    }
    // The reply is sent only after the WAL stored the events.
    let origin = headers.get("x-soc-origin").and_then(|v| v.to_str().ok());
    let summary = r
        .ingest_from(&body, origin)
        .await
        .map_err(|e| ApiError(StatusCode::SERVICE_UNAVAILABLE, e.to_string()))?;
    Ok(Json(
        serde_json::to_value(summary).expect("summary serializes"),
    ))
}

#[cfg(test)]
mod tests;
