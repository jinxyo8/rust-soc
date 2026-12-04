use std::sync::atomic::{AtomicBool, AtomicU32};
use std::sync::{Arc, Mutex as StdMutex};

use axum::extract::{Form, Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::json;
use soc_wal::{Wal, WalOptions};

use super::*;
use crate::parsers::ParserRegistry;

const TENANT: &str = "7d2f6a4e-0000-4c1b-9a1e-5f3e2a1b0c9d";
const SAMPLE: &str = include_str!("../../../testdata/m365_audit.jsonl");

/// A stand-in for the token endpoint and the Management Activity API.
#[derive(Default)]
struct Api {
    base: StdMutex<String>,
    token_calls: AtomicU32,
    valid: StdMutex<String>,
    /// Make the token expire on the first blob download.
    expire_once: AtomicBool,
    starts: StdMutex<Vec<String>>,
    listings: StdMutex<Vec<String>>,
    downloads: StdMutex<Vec<String>>,
}

type S = State<Arc<Api>>;

fn authorized(api: &Api, h: &HeaderMap) -> bool {
    h.get("authorization").and_then(|v| v.to_str().ok())
        == Some(&format!("Bearer {}", api.valid.lock().unwrap()))
}

async fn token(
    State(api): S,
    Path(tenant): Path<String>,
    Form(f): Form<std::collections::HashMap<String, String>>,
) -> Response {
    assert_eq!(tenant, TENANT);
    assert_eq!(f["grant_type"], "client_credentials");
    assert!(f["scope"].ends_with("/.default"));
    if f["client_secret"] != "s3cret" {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid_client", "error_description": "AADSTS7000215: Invalid client secret provided."}))).into_response();
    }
    let n = api.token_calls.fetch_add(1, Ordering::SeqCst) + 1;
    *api.valid.lock().unwrap() = format!("tok-{n}");
    Json(json!({"access_token": format!("tok-{n}"), "expires_in": 3599, "token_type": "Bearer"}))
        .into_response()
}

async fn start(State(api): S, h: HeaderMap, RawQuery(q): RawQuery) -> Response {
    assert!(authorized(&api, &h));
    let q = q.unwrap_or_default();
    api.starts.lock().unwrap().push(q.clone());
    if q.contains("Audit.Exchange") {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": {"code": "AF20024", "message": "The subscription is already enabled. No property change."}}))).into_response();
    }
    Json(json!({"contentType": "Audit.AzureActiveDirectory", "status": "enabled"})).into_response()
}

async fn content(State(api): S, h: HeaderMap, RawQuery(q): RawQuery) -> Response {
    if !authorized(&api, &h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let q = q.unwrap_or_default();
    api.listings.lock().unwrap().push(q.clone());
    let base = api.base.lock().unwrap().clone();
    let blob = |id: &str| json!({"contentType": "Audit.AzureActiveDirectory", "contentId": id, "contentUri": format!("{base}/blobs/{id}"), "contentCreated": Utc::now().to_rfc3339(), "contentExpiration": "2026-12-04T00:00:00.000Z"});
    if !q.contains("Audit.AzureActiveDirectory") {
        return Json(json!([])).into_response();
    }
    if q.contains("page=2") {
        return Json(json!([blob("b2")])).into_response();
    }
    // The next page link has no PublisherIdentifier; the client must add it.
    let next = format!(
        "{base}/api/v1.0/{TENANT}/activity/feed/subscriptions/content?contentType=Audit.AzureActiveDirectory&page=2"
    );
    ([("NextPageUri", next)], Json(json!([blob("b1")]))).into_response()
}

async fn blob(State(api): S, h: HeaderMap, Path(id): Path<String>) -> Response {
    if api.expire_once.swap(false, Ordering::SeqCst) {
        *api.valid.lock().unwrap() = "expired".into();
    }
    if !authorized(&api, &h) {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    api.downloads.lock().unwrap().push(id.clone());
    let lines: Vec<&str> = SAMPLE.lines().collect();
    let records: Vec<Value> = match id.as_str() {
        "b1" => vec![
            serde_json::from_str(lines[0]).unwrap(),
            serde_json::from_str(lines[1]).unwrap(),
        ],
        _ => vec![
            serde_json::from_str(lines[2]).unwrap(),
            json!({"no": "operation"}),
        ],
    };
    Json(records).into_response()
}

async fn mock() -> (String, Arc<Api>) {
    let api = Arc::new(Api::default());
    let app = Router::new()
        .route("/{tenant}/oauth2/v2.0/token", post(token))
        .route(
            "/api/v1.0/{tenant}/activity/feed/subscriptions/start",
            post(start),
        )
        .route(
            "/api/v1.0/{tenant}/activity/feed/subscriptions/content",
            get(content),
        )
        .route("/blobs/{id}", get(blob))
        .with_state(api.clone());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", l.local_addr().unwrap());
    *api.base.lock().unwrap() = base.clone();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (base, api)
}

fn source(base: &str, secret_env: &str, extra: Value) -> Result<M365Source> {
    let mut cfg = json!({
        "name": "m365", "type": "m365",
        "tenant_id": TENANT, "client_id": "app-1", "client_secret_env": secret_env,
        "api_url": base, "login_url": base,
        "content_types": ["Audit.AzureActiveDirectory", "Audit.Exchange"],
    });
    cfg.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    let cfg: SourceConfig = serde_json::from_value(cfg).unwrap();
    let env = BuildEnv {
        parsers: ParserRegistry::with_builtins(),
        http: Default::default(),
        mcp: Default::default(),
    };
    M365Source::from_config(&cfg, &env)
}

fn wal() -> Wal {
    Wal::open(
        tempfile::tempdir().unwrap().keep(),
        WalOptions {
            sync: false,
            ..Default::default()
        },
    )
    .unwrap()
}

fn set_secret(var: &str) {
    // SAFETY: each test uses its own variable name.
    unsafe { std::env::set_var(var, "s3cret") };
}

#[tokio::test]
async fn reads_new_content_once() {
    let (base, api) = mock().await;
    set_secret("SOC_TEST_M365_SECRET_1");
    let src = source(&base, "SOC_TEST_M365_SECRET_1", json!({})).unwrap();
    api.expire_once.store(true, Ordering::SeqCst);
    let wal = wal();
    let ctx = SourceContext::for_test("m365", wal.clone());
    let now = Utc::now();

    // b1 has two records, b2 one good record and one without an Operation.
    assert_eq!(src.poll_once(&ctx, now).await.unwrap(), 3);
    assert_eq!(wal.last_seq(), 3);
    assert_eq!(ctx.dead_letter.count(), 1);
    // The token expired mid-poll; the source signed in again once.
    assert_eq!(api.token_calls.load(Ordering::SeqCst), 2);
    // Both feeds started; "already enabled" for Exchange is fine.
    assert_eq!(api.starts.lock().unwrap().len(), 2);
    // Every listing page carries the publisher id and UTC times without a zone.
    let listings = api.listings.lock().unwrap().clone();
    assert!(
        listings
            .iter()
            .all(|q| q.contains(&format!("PublisherIdentifier={TENANT}"))),
        "{listings:?}"
    );
    assert!(
        listings[0].contains("startTime=") && !listings[0].contains('Z'),
        "{}",
        listings[0]
    );
    assert_eq!(
        ctx.checkpoints
            .get("m365", "cursor/Audit.AzureActiveDirectory"),
        Some(now.to_rfc3339())
    );

    // The next poll lists the overlap again but downloads nothing twice.
    let downloads = api.downloads.lock().unwrap().len();
    assert_eq!(
        src.poll_once(&ctx, now + chrono::Duration::minutes(5))
            .await
            .unwrap(),
        0
    );
    assert_eq!(api.downloads.lock().unwrap().len(), downloads);
    assert_eq!(wal.last_seq(), 3);
    // Subscriptions are started only once per run.
    assert_eq!(api.starts.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn long_backfill_is_split_into_24_hour_windows() {
    let (base, api) = mock().await;
    set_secret("SOC_TEST_M365_SECRET_2");
    let src = source(
        &base,
        "SOC_TEST_M365_SECRET_2",
        json!({"lookback_hours": 48, "content_types": ["Audit.AzureActiveDirectory"]}),
    )
    .unwrap();
    let wal = wal();
    let ctx = SourceContext::for_test("m365", wal.clone());
    src.poll_once(&ctx, Utc::now()).await.unwrap();
    let first_pages: Vec<String> = api
        .listings
        .lock()
        .unwrap()
        .iter()
        .filter(|q| !q.contains("page=2"))
        .cloned()
        .collect();
    // 48 hours plus the 30 minute overlap: three windows of at most 24 hours.
    assert_eq!(first_pages.len(), 3, "{first_pages:?}");
    // The mock returns the same blobs for every window; each is read once.
    assert_eq!(wal.last_seq(), 3);
}

#[tokio::test]
async fn sign_in_problems_are_reported() {
    let (base, _api) = mock().await;
    let src = source(&base, "SOC_TEST_M365_SECRET_UNSET", json!({})).unwrap();
    let ctx = SourceContext::for_test("m365", wal());
    let e = src.poll_once(&ctx, Utc::now()).await.unwrap_err();
    assert!(matches!(e, IngestError::Config(_)), "{e}");
    assert!(e.to_string().contains("SOC_TEST_M365_SECRET_UNSET"));

    // SAFETY: test-only variable.
    unsafe { std::env::set_var("SOC_TEST_M365_SECRET_WRONG", "nope") };
    let src = source(&base, "SOC_TEST_M365_SECRET_WRONG", json!({})).unwrap();
    let e = src.poll_once(&ctx, Utc::now()).await.unwrap_err();
    assert!(e.to_string().contains("AADSTS7000215"), "{e}");
    assert!(
        !e.to_string().contains("nope"),
        "the secret must not appear in errors"
    );
}

#[test]
fn config_is_checked() {
    let base = "http://127.0.0.1:1";
    assert!(source(base, "X", json!({"content_types": ["Audit.Everything"]})).is_err());
    assert!(source(base, "X", json!({"content_types": []})).is_err());
    assert!(source(base, "X", json!({"lookback_hours": 200})).is_err());
    assert!(source(base, "X", json!({"tenant_id": " "})).is_err());
    assert!(source(base, "X", json!({"clientid": "typo"})).is_err());
    assert!(source(base, "X", json!({"content_types": ["DLP.All"]})).is_ok());
}
