use std::sync::Mutex as StdMutex;

use axum::Router;
use axum::response::IntoResponse;
use axum::routing::post;
use serde_json::json;
use soc_wal::{Wal, WalOptions};

use super::*;
use crate::registry::SourceRegistry;

/// A stand-in for Cloud Logging's MCP server: `list_log_entries` returns
/// the stored entries whose timestamp is in the filter's range, a page at
/// a time; `lookup_events` returns the same entries the CloudTrail way
/// (each record a JSON string in a field).
#[derive(Default)]
struct Logs {
    entries: StdMutex<Vec<Value>>,
    calls: StdMutex<Vec<Value>>,
}

fn entry(id: &str, at: &str) -> Value {
    json!({
        "protoPayload": {
            "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
            "authenticationInfo": {"principalEmail": "ops@example.com"},
            "requestMetadata": {"callerIp": "198.51.100.30"},
            "serviceName": "iam.googleapis.com",
            "methodName": "google.iam.admin.v1.CreateServiceAccountKey",
            "resourceName": "projects/-/serviceAccounts/123"
        },
        "insertId": id,
        "resource": {"type": "service_account", "labels": {"project_id": "p1"}},
        "timestamp": at,
        "logName": "projects/p1/logs/cloudaudit.googleapis.com%2Factivity"
    })
}

fn list(logs: &Logs, name: &str, args: &Value) -> Value {
    logs.calls.lock().unwrap().push(args.clone());
    let (from, to) = if name == "lookup_events" {
        (
            args["StartTime"].as_i64().unwrap(),
            args["EndTime"].as_i64().unwrap(),
        )
    } else {
        let f = args["filter"].as_str().unwrap();
        let re = regex_lite(f);
        (re.0, re.1)
    };
    let size = args["pageSize"].as_u64().unwrap_or(2) as usize;
    let skip: usize = args
        .get("pageToken")
        .or(args.get("NextToken"))
        .and_then(Value::as_str)
        .map(|t| t.parse().unwrap())
        .unwrap_or(0);
    let all: Vec<Value> = logs
        .entries
        .lock()
        .unwrap()
        .iter()
        .filter(|e| {
            let t = DateTime::parse_from_rfc3339(e["timestamp"].as_str().unwrap())
                .unwrap()
                .timestamp();
            t >= from && t < to
        })
        .cloned()
        .collect();
    let page: Vec<Value> = all.iter().skip(skip).take(size).cloned().collect();
    let next = (skip + size < all.len()).then(|| (skip + size).to_string());
    if name == "lookup_events" {
        let events: Vec<Value> = page
            .iter()
            .map(|e| json!({"EventId": e["insertId"], "CloudTrailEvent": e.to_string()}))
            .collect();
        json!({"Events": events, "NextToken": next})
    } else {
        let mut r = json!({"entries": page});
        if let Some(n) = next {
            r["nextPageToken"] = json!(n);
        }
        r
    }
}

/// The two times in `timestamp>="A" AND timestamp<"B"`, as seconds.
fn regex_lite(f: &str) -> (i64, i64) {
    let times: Vec<i64> = f
        .split('"')
        .filter_map(|p| DateTime::parse_from_rfc3339(p).ok())
        .map(|d| d.timestamp())
        .collect();
    (times[0], times[1])
}

async fn fake(logs: Arc<Logs>) -> String {
    let app = Router::new().route(
        "/mcp",
        post(move |body: String| {
            let logs = logs.clone();
            async move {
                let msg: Value = serde_json::from_str(&body).unwrap();
                let id = msg["id"].clone();
                let result = match msg["method"].as_str().unwrap() {
                    "server/discover" => json!({}),
                    "tools/list" => json!({"tools": [
                        {"name": "list_log_entries", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": true}},
                        {"name": "lookup_events", "inputSchema": {"type": "object"}, "annotations": {"readOnlyHint": true}},
                    ]}),
                    "tools/call" => {
                        let name = msg["params"]["name"].as_str().unwrap();
                        let r = list(&logs, name, &msg["params"]["arguments"]);
                        // Cloud Logging answers with text; CloudTrail with structured content.
                        if name == "lookup_events" {
                            json!({"content": [], "structuredContent": r})
                        } else {
                            json!({"content": [{"type": "text", "text": r.to_string()}]})
                        }
                    }
                    m => panic!("unexpected {m}"),
                };
                (
                    [("content-type", "application/json")],
                    json!({"jsonrpc": "2.0", "id": id, "result": result}).to_string(),
                )
                    .into_response()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}/mcp")
}

fn registry(url: &str) -> SourceRegistry {
    let servers = soc_mcp::Servers::new(
        &serde_json::from_value(json!({"servers": [{
            "name": "gcp", "url": url,
            "tools": ["list_log_entries", "lookup_events"],
        }]}))
        .unwrap(),
        Arc::new(soc_secrets::EnvSecrets),
    )
    .unwrap();
    let mut r = SourceRegistry::with_builtins();
    r.set_mcp(servers);
    r
}

fn gcp_source(extra: Value) -> SourceConfig {
    let mut v = json!({
        "name": "gcp-audit", "type": "mcp", "server": "gcp", "tool": "list_log_entries",
        "parser": "gcp_audit", "records": "/entries", "id": "/insertId",
        "next_token": "/nextPageToken", "next_token_arg": "pageToken",
        "arguments": {
            "resourceNames": ["projects/p1"],
            "filter": "logName:\"cloudaudit\" AND timestamp>=\"{from}\" AND timestamp<\"{to}\"",
            "pageSize": 2,
        },
        "lookback_hours": 2, "overlap_minutes": 15, "lag_minutes": 5,
    });
    for (k, x) in extra.as_object().unwrap() {
        v[k] = x.clone();
    }
    serde_json::from_value(v).unwrap()
}

fn t(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

fn wal() -> (tempfile::TempDir, Wal) {
    let dir = tempfile::tempdir().unwrap();
    let wal = Wal::open(
        dir.path(),
        WalOptions {
            sync: false,
            ..Default::default()
        },
    )
    .unwrap();
    (dir, wal)
}

#[tokio::test]
async fn reads_pages_and_skips_the_overlap_on_the_next_poll() {
    let logs = Arc::new(Logs::default());
    *logs.entries.lock().unwrap() = vec![
        entry("a", "2026-12-03T08:30:00Z"),
        entry("b", "2026-12-03T09:00:00Z"),
        entry("c", "2026-12-03T09:40:00Z"),
        entry("d", "2026-12-03T09:50:00Z"),
        // Later than now - lag: not read yet.
        entry("e", "2026-12-03T09:58:00Z"),
        // Older than the first poll's lookback.
        entry("old", "2026-12-03T06:00:00Z"),
    ];
    let url = fake(logs.clone()).await;
    let src =
        McpSource::from_config(&gcp_source(json!({})), registry(&url).env_for_test()).unwrap();
    let (_d, wal) = wal();
    let ctx = SourceContext::for_test("gcp-audit", wal.clone());
    let n = src
        .poll_once(&ctx, t("2026-12-03T10:00:00Z"))
        .await
        .unwrap();
    assert_eq!(n, 4);
    assert_eq!(wal.last_seq(), 4);
    assert_eq!(
        ctx.checkpoints.get("gcp-audit", "cursor").as_deref(),
        Some("2026-12-03T09:55:00Z")
    );
    // A late record lands inside the overlap; `e` is now old enough.
    logs.entries
        .lock()
        .unwrap()
        .push(entry("late", "2026-12-03T09:45:00Z"));
    let n = src
        .poll_once(&ctx, t("2026-12-03T10:10:00Z"))
        .await
        .unwrap();
    assert_eq!(n, 2, "late and e, not c and d again");
    assert_eq!(wal.last_seq(), 6);
    // The time range was filled in, and pages were followed.
    let calls = logs.calls.lock().unwrap();
    assert!(
        calls[0]["filter"]
            .as_str()
            .unwrap()
            .contains("timestamp>=\"2026-12-03T07:45:00Z\"")
    );
    assert!(calls.iter().any(|c| c.get("pageToken").is_some()));
    assert_eq!(calls[0]["resourceNames"], json!(["projects/p1"]));
}

#[tokio::test]
async fn a_window_with_too_many_pages_is_split() {
    let logs = Arc::new(Logs::default());
    let entries: Vec<Value> = (0..12)
        .map(|i| entry(&format!("x{i}"), &format!("2026-12-03T09:{:02}:00Z", i * 4)))
        .collect();
    *logs.entries.lock().unwrap() = entries;
    let url = fake(logs.clone()).await;
    let cfg = gcp_source(
        json!({"max_pages": 2, "window_minutes": 60, "lookback_hours": 1, "overlap_minutes": 0, "lag_minutes": 0}),
    );
    let src = McpSource::from_config(&cfg, registry(&url).env_for_test()).unwrap();
    let (_d, wal) = wal();
    let ctx = SourceContext::for_test("gcp-audit", wal.clone());
    src.poll_once(&ctx, t("2026-12-03T10:00:00Z"))
        .await
        .unwrap();
    // Every record once, although the first windows were read in part.
    assert_eq!(wal.last_seq(), 12);
    assert_eq!(
        ctx.checkpoints.get("gcp-audit", "cursor").as_deref(),
        Some("2026-12-03T10:00:00Z")
    );
}

#[tokio::test]
async fn records_held_as_json_strings_are_read() {
    let logs = Arc::new(Logs::default());
    *logs.entries.lock().unwrap() = vec![entry("k1", "2026-12-03T09:30:00Z")];
    let url = fake(logs.clone()).await;
    let cfg: SourceConfig = serde_json::from_value(json!({
        "name": "trail", "type": "mcp", "server": "gcp", "tool": "lookup_events",
        "parser": "gcp_audit", "records": "/Events", "record": "/CloudTrailEvent", "id": "/EventId",
        "next_token": "/NextToken", "next_token_arg": "NextToken",
        "arguments": {"StartTime": "{from_epoch}", "EndTime": "{to_epoch}", "pageSize": 1},
    }))
    .unwrap();
    let src = McpSource::from_config(&cfg, registry(&url).env_for_test()).unwrap();
    let (_d, wal) = wal();
    let ctx = SourceContext::for_test("trail", wal.clone());
    assert_eq!(
        src.poll_once(&ctx, t("2026-12-03T10:00:00Z"))
            .await
            .unwrap(),
        1
    );
    // 24 hours and the 15-minute overlap before now.
    assert_eq!(logs.calls.lock().unwrap()[0]["StartTime"], 1796204700);
}

#[tokio::test]
async fn bad_configs_are_refused() {
    let r = registry("http://127.0.0.1:9/mcp");
    let err = |extra: Value| {
        r.build(&gcp_source(extra))
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default()
    };
    assert!(err(json!({"server": "nope"})).contains("no [[mcp.servers]]"));
    assert!(err(json!({"tool": "delete_logs"})).contains("not in the `tools`"));
    assert!(err(json!({"parser": "nope"})).contains("unknown parser"));
    assert!(err(json!({"records": "entries"})).contains("JSON pointer"));
    assert!(err(json!({"next_token_arg": null})).contains("both"));
    assert!(err(json!({"arguments": {"filter": "x"}})).contains("{from}"));
    assert!(err(json!({"poll_interval_secs": 5})).contains("at least"));
    assert!(err(json!({})).is_empty());
}

#[test]
fn placeholders_are_filled() {
    let from = t("2026-12-03T01:00:00Z");
    let to = from + chrono::Duration::hours(1);
    let v = json!({
        "filter": "timestamp>=\"{from}\" AND timestamp<\"{to}\"",
        "start": "{from_epoch}",
        "range": ["{from}", "{to_epoch}s"],
        "n": 5,
    });
    let f = fill(&v, from, to);
    assert_eq!(
        f["filter"],
        "timestamp>=\"2026-12-03T01:00:00Z\" AND timestamp<\"2026-12-03T02:00:00Z\""
    );
    assert_eq!(f["start"], 1796259600);
    assert_eq!(f["range"][1], "1796263200s");
    assert_eq!(f["n"], 5);
    assert!(mentions_time(&v));
    assert!(!mentions_time(&json!({"a": ["x"]})));
}
