//! On-demand security checks under `/api/v1` (ADR 0048).
//!
//! | Method | Path | Role | Purpose |
//! |---|---|---|---|
//! | GET | `/connectors` | viewer | Connectors, their scopes and how many requests they sent |
//! | PUT | `/connectors/{id}` | admin | Switch a connector on or off |
//! | POST | `/connectors/{id}/test` | admin | One bounded read; creates nothing |
//! | GET | `/runs` | viewer | Recent runs |
//! | POST | `/runs/preview` | analyst | What a run would read; contacts nothing |
//! | POST | `/runs` | analyst | Start a run, if wanted with credentials for it alone |
//! | GET | `/runs/{id}` | viewer | A run and how each scope went |
//! | GET | `/runs/{id}/report` | viewer | The run as one page to keep, as it was when the run ended |
//! | POST | `/runs/{id}/cancel` | analyst | Stop a run; nothing it read is kept |
//! | GET | `/assets` | viewer | Instances seen in complete snapshots |
//! | POST | `/assets/confirm-agent` | analyst | Say which agent runs on an instance |
//! | POST | `/assets/withdraw-agent` | analyst | Take that back |
//! | GET | `/findings` | viewer | What the checks found, open ones first |
//! | GET | `/findings/{id}` | viewer | One finding with its evidence and history |
//! | POST | `/findings/{id}/case` | analyst | Open its case, or make one |
//! | POST | `/findings/{id}/accept` | analyst | Accept a change, or confirm a removed instance |
//! | GET | `/checks/overview` | viewer | Coverage, freshness and warnings |
//! | GET | `/checks/changes` | viewer | What changed between two saved readings of a scope |
//! | GET | `/checks` | viewer | Every check, how it runs and what it waits for |
//! | PUT | `/checks/{id}` | analyst | Switch a check from a file to test mode, live or off |
//!
//! Only `POST /runs` and the connection test reach a provider. Every other
//! route answers from local state.

use std::collections::{BTreeMap, BTreeSet};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::Html;
use axum::{Extension, Json};
use serde::Deserialize;
use serde_json::{Value, json};
use soc_auth::Principal;
use soc_cases::{CaseService, CaseStatus, NewCase};
use soc_checks::connector::Given;
use soc_checks::file::Mode;
use soc_checks::finding::{CheckId, Finding, FindingState, Severity};
use soc_checks::model::Instance;
use soc_checks::service::{CaseRef, CheckAlert, Workflow};
use soc_checks::store::Asset;
use soc_checks::{Checks, ChecksError};
use soc_detect::{AlertHistory, HistoryEntry};
use soc_respond::Responder;
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::{ApiError, ApiResult, AppState};

pub(crate) fn read_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(connectors))
        .routes(routes!(runs))
        .routes(routes!(run))
        .routes(routes!(report))
        .routes(routes!(assets))
        .routes(routes!(findings))
        .routes(routes!(finding))
        .routes(routes!(overview))
        .routes(routes!(changes))
        .routes(routes!(list))
}

pub(crate) fn write_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(preview))
        .routes(routes!(start))
        .routes(routes!(cancel))
        .routes(routes!(confirm_agent))
        .routes(routes!(withdraw_agent))
        .routes(routes!(open_case))
        .routes(routes!(accept))
        .routes(routes!(set_mode))
}

pub(crate) fn admin_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(set_connector))
        .routes(routes!(test_connector))
}

/// Puts findings into this server's alert queue and cases.
pub struct AlertsAndCases {
    pub history: AlertHistory,
    pub cases: CaseService,
    pub responder: Responder,
}

fn alert_severity(s: Severity) -> soc_notify::Severity {
    match s {
        Severity::Low => soc_notify::Severity::Low,
        Severity::Medium => soc_notify::Severity::Medium,
        Severity::High => soc_notify::Severity::High,
    }
}

/// The alert of a finding's current occurrence. Its rows are the facts the
/// check used; it has no query and names no event.
fn alert(a: &CheckAlert) -> soc_notify::Alert {
    let f = &a.finding;
    let o = f.current();
    let mut rows = vec![
        vec![json!("finding"), json!(f.id)],
        vec![json!("scope"), json!(f.scope)],
        vec![json!("reason"), json!(o.first.reason)],
    ];
    rows.extend(
        o.first
            .facts
            .iter()
            .map(|x| vec![json!(x.name), json!(x.value)]),
    );
    rows.truncate(soc_notify::MAX_SAMPLE_ROWS);
    let seen = o.first.sources.iter().map(|s| s.observed_at);
    soc_notify::Alert {
        id: a.id.clone(),
        rule_id: format!("{}{}", soc_detect::CHECK_RULE_PREFIX, f.check),
        rule_name: f.title().into(),
        severity: alert_severity(f.severity()),
        description: Some(if f.synthetic {
            format!("{} (Made-up fixture data.)", o.first.detail)
        } else {
            o.first.detail.clone()
        }),
        fired_at: o.opened_at,
        window_from: seen.min().unwrap_or(o.opened_at),
        window_to: o.opened_at,
        row_count: rows.len(),
        truncated: false,
        columns: vec!["fact".into(), "value".into()],
        rows,
        sql: String::new(),
        entity: Some(match &f.asset_id {
            Some(a) => format!("asset:{a}"),
            None => format!("scope:{}", f.scope),
        }),
        summary_of: None,
        digest_of: Vec::new(),
        context: None,
        attack: Vec::new(),
        test: false,
        rule_version: Some(o.first.check_version.into()),
    }
}

impl Workflow for AlertsAndCases {
    fn raise(&self, a: &CheckAlert) -> std::io::Result<()> {
        self.history
            .append_once(&HistoryEntry {
                alert: alert(a),
                deliveries: Vec::new(),
            })
            .map(|_| ())
    }

    fn case_of(&self, alert_id: &str) -> Option<CaseRef> {
        self.cases.case_of(alert_id).map(|c| CaseRef {
            closed: c.status == CaseStatus::Closed,
            id: c.id,
        })
    }

    fn open_case(&self, a: &CheckAlert, join: Option<&str>, by: &str) -> Result<String, String> {
        let ids = vec![a.id.clone()];
        let f = &a.finding;
        let case = match join {
            Some(id) => self.cases.change_alerts(id, &ids, &[], by),
            None => self.cases.create_case(
                NewCase {
                    title: format!(
                        "{}: {}",
                        f.title(),
                        a.name.as_deref().unwrap_or(f.subject())
                    )
                    .chars()
                    .take(soc_cases::MAX_TITLE)
                    .collect(),
                    description: format!(
                        "Check {} on {}\n{}\nFinding {}",
                        f.check,
                        f.subject(),
                        f.current().first.detail,
                        f.id
                    ),
                    severity: None,
                    assignee: None,
                    alert_ids: ids,
                },
                by,
            ),
        };
        case.map(|c| c.id).map_err(|e| e.to_string())
    }

    fn offer(&self, a: &CheckAlert) -> std::io::Result<()> {
        let proposed = (self.responder.offer(&alert(a))).map_err(std::io::Error::other)?;
        // Read-only lookups run before anyone approves (ADR 0044).
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            for run in proposed {
                let responder = self.responder.clone();
                rt.spawn(async move {
                    if let Err(e) = responder.enrich_run(&run.id).await {
                        tracing::warn!(error = %e, run = %run.id, "enrichment failed");
                    }
                });
            }
        }
        Ok(())
    }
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
        Some(c) => json!({
            "enabled": true, "connectors": c.connectors(),
            "compare_readings": c.config().compare_readings,
        }),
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StartBody {
    scopes: Vec<String>,
    /// For this run only, by connector and field (`credential_fields` of
    /// `GET /connectors`). Kept in memory until it ends.
    #[serde(default, deserialize_with = "credentials")]
    credentials: BTreeMap<String, Given>,
}

/// Refuses with a text of its own: serde's would quote what was sent.
fn credentials<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<BTreeMap<String, Given>, D::Error> {
    serde_json::from_value(Value::deserialize(d)?).map_err(|_| {
        serde::de::Error::custom("credentials must be {\"<connector>\": {\"<field>\": \"<text>\"}}")
    })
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
    Json(b): Json<StartBody>,
) -> Result<(StatusCode, Json<Value>), ApiError> {
    let run = service(&s)?.start_with(&b.scopes, &p.username, &b.credentials)?;
    s.audit.record(
        "checks.run.start",
        Some(&p.username),
        json!({ "id": run.id, "scopes": b.scopes, "credentials_for": run.credentials_for }),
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
    get,
    path = "/runs/{id}/report",
    tag = "checks",
    operation_id = "checks_get_run_report",
    params(("id" = String, Path)),
    responses((status = 200, description = "A page in English and Chinese", content_type = "text/html", body = String), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn report(
    State(s): State<AppState>,
    Path(id): Path<String>,
) -> Result<(HeaderMap, Html<String>), ApiError> {
    let checks = service(&s)?.clone();
    let run = id.clone();
    let html = blocking(move || checks.report(&run)).await?;
    let mut headers = HeaderMap::new();
    let mut set = |name, value: &str| {
        let value = HeaderValue::from_str(value).expect("a run id is plain text");
        headers.insert(name, value);
    };
    // The page holds no script; this keeps it so in a browser too.
    set(
        header::CONTENT_SECURITY_POLICY,
        "sandbox; default-src 'none'; style-src 'unsafe-inline'",
    );
    set(header::CACHE_CONTROL, "no-store");
    let file = format!("attachment; filename=\"rust-soc-run-{id}.html\"");
    set(header::CONTENT_DISPOSITION, &file);
    Ok((headers, Html(html)))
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
fn page<T>(items: Vec<T>, limit: Option<usize>, offset: Option<usize>) -> (HeaderMap, Vec<T>) {
    let total = items.len();
    let page: Vec<T> = items
        .into_iter()
        .skip(offset.unwrap_or(0))
        .take(limit.unwrap_or(200).min(MAX_PAGE))
        .collect();
    let mut h = HeaderMap::new();
    h.insert("x-total-count", HeaderValue::from(total));
    (h, page)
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
    /// A coverage state: `healthy`, `offline`, `installed_unknown`,
    /// `missing`, `likely`, `unresolved`, `unknown`, `undetermined` or `excluded`.
    #[serde(default)]
    coverage: Option<String>,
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
    let c = service(&s)?;
    let text = q.q.unwrap_or_default().trim().to_lowercase();
    let owners = Owners::new(&s);
    let items: Vec<(Asset, Option<Owner>)> = c
        .assets()
        .into_iter()
        .filter(|a| q.scope.as_ref().is_none_or(|w| w == &a.scope))
        .filter(|a| {
            q.coverage
                .as_ref()
                .is_none_or(|w| a.hids.as_ref().is_some_and(|h| &json!(h.bucket) == w))
        })
        .map(|a| {
            let owner = owners.of(&a);
            (a, owner)
        })
        .filter(|(a, o)| text.is_empty() || asset_mentions(a, o.as_ref(), &text))
        .collect();
    let stale = c.stale_scopes();
    // The scopes whose newest readings were not compared with each other.
    let compared = c.overview().coverage;
    let uncompared: BTreeSet<&str> = (compared.iter().filter(|v| v.stale))
        .map(|v| v.coverage.scope.as_str())
        .collect();
    let (h, page) = page(items, q.limit, q.offset);
    let page: Vec<Value> = page
        .into_iter()
        .map(|(a, owner)| {
            let old = stale.contains(&a.scope)
                || a.hids.is_some() && uncompared.contains(a.scope.as_str());
            let mut v = json!(a);
            v["owner"] = json!(owner);
            v["stale"] = json!(old);
            v
        })
        .collect();
    Ok((h, Json(json!(page))))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmAgent {
    asset_id: String,
    connector: String,
    agent_id: String,
    reason: String,
}

/// For an agent that reports no cloud id and that the last run showed beside
/// the instance. It counts from the next run on, until it expires
/// (`confirmation_days`) or either side changes.
#[utoipa::path(
    post,
    path = "/assets/confirm-agent",
    tag = "checks",
    operation_id = "checks_confirm_agent",
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn confirm_agent(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Json(b): Json<ConfirmAgent>,
) -> ApiResult<Value> {
    let c = service(&s)?.clone();
    let by = p.username.clone();
    let what = json!({ "asset": b.asset_id, "connector": b.connector, "agent": b.agent_id });
    let a =
        blocking(move || c.confirm_agent(&b.asset_id, &b.connector, &b.agent_id, &by, &b.reason))
            .await?;
    s.audit
        .record("checks.agent.confirm", Some(&p.username), what);
    Ok(to_json(a.confirmation))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WithdrawAgent {
    asset_id: String,
}

#[utoipa::path(
    post,
    path = "/assets/withdraw-agent",
    tag = "checks",
    operation_id = "checks_withdraw_agent",
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn withdraw_agent(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Json(b): Json<WithdrawAgent>,
) -> ApiResult<Value> {
    let c = service(&s)?.clone();
    let (id, by) = (b.asset_id.clone(), p.username.clone());
    let a = blocking(move || c.withdraw_agent(&id, &by)).await?;
    s.audit.record(
        "checks.agent.withdraw",
        Some(&p.username),
        json!({ "asset": b.asset_id }),
    );
    Ok(to_json(a.confirmation))
}

fn asset_mentions(a: &Asset, owner: Option<&Owner>, text: &str) -> bool {
    a.id.to_lowercase().contains(text)
        || a.instance
            .name
            .iter()
            .chain(&a.instance.private_addresses)
            .chain(&a.instance.public_addresses)
            .chain(owner.map(|o| &o.name))
            .any(|v| v.to_lowercase().contains(text))
}

/// Who follows up on an asset, and what says so.
#[derive(Clone, serde::Serialize)]
struct Owner {
    name: String,
    /// `inventory` (the `assets` list) or `tag`.
    source: &'static str,
}

/// Who the `assets` list names for an instance, by its name or a private
/// address.
pub fn listed_owner(inventory: &soc_lists::inventory::Inventory, i: &Instance) -> Option<String> {
    let host = i.name.iter().map(|n| format!("host:{n}"));
    let ips = i.private_addresses.iter().map(|ip| format!("ip:{ip}"));
    host.chain(ips).find_map(|e| inventory.context(&e)?.owner)
}

/// Looks owners up when asked, so a changed list counts at once.
struct Owners {
    inventory: std::sync::Arc<soc_lists::inventory::Inventory>,
    tag: Option<String>,
}

impl Owners {
    fn new(s: &AppState) -> Self {
        Self {
            inventory: s.lists.inventory(),
            tag: s.checks.as_ref().and_then(|c| c.config().owner_tag.clone()),
        }
    }

    fn of(&self, a: &Asset) -> Option<Owner> {
        let i = &a.instance;
        let listed = listed_owner(&self.inventory, i).map(|name| Owner {
            name,
            source: "inventory",
        });
        listed.or_else(|| {
            Some(Owner {
                name: i.tags.get(self.tag.as_ref()?)?.clone(),
                source: "tag",
            })
        })
    }
}

/// A finding with what people need beside it. Its `asset_id` is null when it
/// is about the scope as a whole.
fn finding_view(c: &Checks, owners: &Owners, stale: &BTreeSet<String>, f: &Finding) -> Value {
    let asset = f.asset_id.as_ref().and_then(|id| c.asset(id));
    json!({
        "id": f.id,
        "check": f.check,
        "title": f.title(),
        "severity": f.severity(),
        "state": f.state,
        "scope": f.scope,
        "asset_id": f.asset_id,
        "asset_name": asset.as_ref().and_then(|a| a.instance.name.clone()),
        "owner": asset.as_ref().and_then(|a| owners.of(a)),
        "opened_at": f.current().opened_at,
        "last_seen_at": f.current().last_seen_at,
        "updated_at": f.updated_at,
        "occurrence": f.current().number,
        "latest_outcome": f.latest.outcome,
        "latest_reason": f.latest.reason,
        "synthetic": f.synthetic,
        "test": c.mode(&f.check) != Mode::Live,
        "stale": stale.contains(&f.scope) || c.is_stale(f),
        "case": c.case_of(f),
    })
}

#[derive(Deserialize, utoipa::IntoParams)]
#[into_params(parameter_in = Query)]
struct FindingsQuery {
    /// `open`, `resolved` or `retired`.
    #[serde(default)]
    state: Option<String>,
    /// E.g. `HIDS-001`.
    #[serde(default)]
    check: Option<String>,
    #[serde(default)]
    scope: Option<String>,
    /// Exactly this asset id. Findings about a whole scope have none.
    #[serde(default)]
    asset: Option<String>,
    /// Text in the asset's id, name, an address or the owner, or in the
    /// scope of a finding about one.
    #[serde(default)]
    q: Option<String>,
    #[serde(default)]
    limit: Option<usize>,
    #[serde(default)]
    offset: Option<usize>,
}

/// The number of matching findings is in `X-Total-Count`.
#[utoipa::path(
    get,
    path = "/findings",
    tag = "checks",
    operation_id = "checks_list_findings",
    params(FindingsQuery),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn findings(
    State(s): State<AppState>,
    Query(q): Query<FindingsQuery>,
) -> Result<(HeaderMap, Json<Value>), ApiError> {
    let c = service(&s)?;
    let bad = |what: &str| ApiError(StatusCode::BAD_REQUEST, format!("no such {what}"));
    let state: Option<FindingState> = q
        .state
        .map(|v| serde_json::from_value(json!(v)).map_err(|_| bad("state")))
        .transpose()?;
    let check: Option<CheckId> = q
        .check
        .map(|v| serde_json::from_value(json!(v)).map_err(|_| bad("check")))
        .transpose()?;
    let text = q.q.unwrap_or_default().trim().to_lowercase();
    let owners = Owners::new(&s);
    let items: Vec<Finding> = c
        .findings()
        .into_iter()
        .filter(|f| state.is_none_or(|w| w == f.state))
        .filter(|f| check.as_ref().is_none_or(|w| w == &f.check))
        .filter(|f| q.scope.as_ref().is_none_or(|w| w == &f.scope))
        .filter(|f| q.asset.is_none() || q.asset == f.asset_id)
        .filter(|f| {
            text.is_empty()
                || f.subject().to_lowercase().contains(&text)
                || f.asset_id
                    .as_ref()
                    .and_then(|id| c.asset(id))
                    .is_some_and(|a| asset_mentions(&a, owners.of(&a).as_ref(), &text))
        })
        .collect();
    let stale = c.stale_scopes();
    let (h, page) = page(items, q.limit, q.offset);
    let page: Vec<Value> = page
        .iter()
        .map(|f| finding_view(c, &owners, &stale, f))
        .collect();
    Ok((h, Json(json!(page))))
}

#[utoipa::path(
    get,
    path = "/findings/{id}",
    tag = "checks",
    operation_id = "checks_get_finding",
    params(("id" = String, Path)),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn finding(State(s): State<AppState>, Path(id): Path<String>) -> ApiResult<Value> {
    let c = service(&s)?;
    let f = c.finding(&id)?;
    let mut v = finding_view(c, &Owners::new(&s), &c.stale_scopes(), &f);
    v["latest"] = json!(f.latest);
    v["previous"] = json!(f.previous);
    v["occurrences"] = json!(f.occurrences);
    Ok(Json(v))
}

/// Answers with the case and whether this call linked it.
#[utoipa::path(
    post,
    path = "/findings/{id}/case",
    tag = "checks",
    operation_id = "checks_open_case",
    params(("id" = String, Path)),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn open_case(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
) -> ApiResult<Value> {
    let c = service(&s)?.clone();
    let (case_id, linked) = {
        let (id, by) = (id.clone(), p.username.clone());
        blocking(move || c.open_case(&id, &by)).await?
    };
    if linked {
        s.audit.record(
            "checks.finding.case",
            Some(&p.username),
            json!({ "id": id, "case_id": case_id }),
        );
    }
    Ok(Json(json!({ "case_id": case_id, "linked": linked })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AcceptBody {
    reason: String,
}

#[utoipa::path(
    post,
    path = "/findings/{id}/accept",
    tag = "checks",
    operation_id = "checks_accept_finding",
    params(("id" = String, Path)),
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn accept(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    Json(b): Json<AcceptBody>,
) -> ApiResult<Value> {
    let c = service(&s)?.clone();
    let f = {
        let (id, by) = (id.clone(), p.username.clone());
        blocking(move || c.accept(&id, &by, &b.reason)).await?
    };
    s.audit.record(
        "checks.finding.accept",
        Some(&p.username),
        json!({ "id": id, "check": f.check, "asset": f.asset_id, "scope": f.scope, "state": f.state }),
    );
    Ok(to_json(f))
}

/// Coverage with its denominator, how fresh each source is, and SOC-001
/// warnings. Reads local state only.
#[utoipa::path(
    get,
    path = "/checks/overview",
    tag = "checks",
    operation_id = "checks_overview",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn overview(State(s): State<AppState>) -> ApiResult<Value> {
    Ok(to_json(service(&s)?.overview()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ChangesQuery {
    scope: String,
    /// Run ids; without them the newest reading that can be compared and the
    /// one before it.
    before: Option<String>,
    after: Option<String>,
}

/// What changed in a cloud scope between two saved readings. Reads local
/// files only and changes nothing. Needs `[checks] compare_readings = true`.
#[utoipa::path(
    get,
    path = "/checks/changes",
    tag = "checks",
    operation_id = "checks_changes",
    params(
        ("scope" = String, Query, description = "A cloud scope, from `GET /connectors`"),
        ("before" = Option<String>, Query, description = "Run id of the older reading"),
        ("after" = Option<String>, Query, description = "Run id of the newer reading"),
    ),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn changes(State(s): State<AppState>, Query(q): Query<ChangesQuery>) -> ApiResult<Value> {
    let c = service(&s)?.clone();
    let report =
        blocking(move || c.compare(&q.scope, q.before.as_deref(), q.after.as_deref())).await?;
    Ok(to_json(report))
}

/// `refused` names the check files that could not be used, and why.
#[utoipa::path(
    get,
    path = "/checks",
    tag = "checks",
    operation_id = "checks_list",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn list(State(s): State<AppState>) -> ApiResult<Value> {
    let (checks, refused) = service(&s)?.list();
    Ok(Json(json!({ "checks": checks, "refused": refused })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SetMode {
    mode: Mode,
}

/// `{"mode": "test"}`, `"live"` or `"off"`. Built-in checks are always live.
#[utoipa::path(
    put,
    path = "/checks/{id}",
    tag = "checks",
    operation_id = "checks_set_mode",
    params(("id" = String, Path)),
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn set_mode(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Path(id): Path<String>,
    Json(b): Json<SetMode>,
) -> ApiResult<Value> {
    let c = service(&s)?.clone();
    let view = {
        let id = id.clone();
        blocking(move || c.set_mode(&id, b.mode)).await?
    };
    s.audit.record(
        "checks.check.mode",
        Some(&p.username),
        json!({ "id": id, "mode": b.mode }),
    );
    Ok(to_json(view))
}
