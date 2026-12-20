//! End to end: events arrive over HTTP, an alert rule matches them, and a
//! signed webhook reaches a receiver. A second run sees no new events, so it
//! does not fire again.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::http::HeaderMap;
use axum::routing::post;
use serde_json::{Value, json};
use soc_server::{Config, start};

type Seen = Arc<Mutex<Vec<(HeaderMap, Value)>>>;

async fn webhook_receiver() -> (String, Seen) {
    let seen: Seen = Arc::default();
    let s = seen.clone();
    let app = axum::Router::new().route(
        "/alerts",
        post(move |h: HeaderMap, b: Bytes| {
            let s = s.clone();
            async move {
                s.lock()
                    .unwrap()
                    .push((h, serde_json::from_slice(&b).unwrap()));
                "ok"
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/alerts", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (url, seen)
}

#[tokio::test(flavor = "multi_thread")]
async fn rule_fires_signed_webhook_once() {
    let dir = tempfile::tempdir().unwrap();
    let (hook, seen) = webhook_receiver().await;
    // SAFETY: test-only variable name, set before the server reads it.
    unsafe { std::env::set_var("SOC_TEST_ALERT_SECRET", "e2e-secret") };
    let cfg = Config::from_toml(&format!(
        r#"
data_dir = "{data}"
[api]
listen = "127.0.0.1:0"
token_env = "SOC_TEST_TOKEN_UNSET"
[wal]
sync = false
[pipeline]
batch_size = 100
flush_interval_ms = 50
[alerts]
tick_secs = 1
settle_secs = 0
# Only the rule this test creates.
[detections]
enabled = false
[agents]
enabled = false

[[sources]]
name = "app"
type = "http"

[[notify]]
name = "hook"
type = "webhook"
url = "{hook}"
secret_env = "SOC_TEST_ALERT_SECRET"

# Proposed when the root rule fires; runs only after approval.
[[playbooks]]
name = "root-case"
when = {{ rule_name_contains = "root", min_severity = "high" }}
steps = [{{ action = "open_case", title = "Root: {{rule_name}}" }}]
"#,
        data = dir.path().display()
    ))
    .unwrap();
    let server = start(cfg).await.unwrap();
    let base = format!("http://{}", server.addr);
    let http = reqwest::Client::new();

    // Three failed root logins arrive.
    let body: String = (0..3)
        .map(|i| json!({"time": chrono::Utc::now().to_rfc3339(), "message": format!("Failed password for root attempt {i}"), "user": "root"}).to_string() + "\n")
        .collect();
    let r = http
        .post(format!("{base}/api/v1/ingest/app"))
        .body(body)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
    // Wait until the pipeline has stored them.
    for _ in 0..100 {
        let v: Value = http
            .post(format!("{base}/api/v1/query"))
            .json(&json!({"sql": "SELECT count(*) FROM events WHERE time > now() - INTERVAL '1 hour'"}))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if v["rows"][0][0] == json!(3) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let rule = json!({
        "name": "Root login failures",
        "sql": "SELECT actor_user_name, count(*) AS failures FROM events \
                WHERE time > now() - INTERVAL '1 day' \
                AND received_time >= $window_start AND received_time < $window_end \
                AND actor_user_name = 'root' GROUP BY actor_user_name",
        "interval_secs": 60,
        "severity": "high",
        "channels": ["hook"]
    });
    let r = http
        .post(format!("{base}/api/v1/alerts/rules"))
        .json(&rule)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201, "{}", r.text().await.unwrap());
    let rule: Value = r.json().await.unwrap();
    let id = rule["id"].as_str().unwrap();

    // The scheduler runs a new rule on its next tick.
    for _ in 0..50 {
        if !seen.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let (headers, payload) = seen
        .lock()
        .unwrap()
        .first()
        .cloned()
        .expect("webhook received");
    assert_eq!(payload["type"], "alert.fired");
    assert_eq!(payload["alert"]["rule_name"], "Root login failures");
    assert_eq!(payload["alert"]["severity"], "high");
    assert_eq!(payload["alert"]["rows"], json!([["root", 3]]));

    // The signature checks out against the exact bytes sent.
    let ts: i64 = headers["x-soc-timestamp"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    let sent = serde_json::to_vec(&payload).unwrap();
    assert_eq!(
        headers["x-soc-signature"].to_str().unwrap(),
        soc_notify::webhook::sign("e2e-secret", ts, &sent)
    );

    // History and state agree.
    let h: Value = http
        .get(format!("{base}/api/v1/alerts/history"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        h[0]["deliveries"],
        json!([{"channel": "hook", "ok": true, "attempts": 1}])
    );
    let v: Value = http
        .get(format!("{base}/api/v1/alerts/rules/{id}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v["state"]["fires"], 1);
    let health: Value = http
        .get(format!("{base}/api/v1/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["alerts"]["rules"], 1);

    // The fired alert got a proposal from the playbook, and nothing ran.
    let mut runs = Value::Null;
    for _ in 0..50 {
        runs = http
            .get(format!("{base}/api/v1/responses?status=pending"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if runs.as_array().is_some_and(|r| !r.is_empty()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(runs[0]["playbook"], "root-case", "{runs}");
    assert_eq!(runs[0]["proposed_by"], "auto");
    let cases: Value = http
        .get(format!("{base}/api/v1/cases"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cases, json!([]), "no case until approved");

    // A dry run now covers only events after the first window: nothing new.
    let t: Value = http
        .post(format!("{base}/api/v1/alerts/rules/{id}/test"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(t["would_fire"], false, "{t}");
    assert_eq!(seen.lock().unwrap().len(), 1);

    // Approving runs the steps, and the audit log gets both records: the
    // approval with its plan, then the outcome with each step's result.
    let run_id = runs[0]["id"].as_str().unwrap();
    let r = http
        .post(format!("{base}/api/v1/responses/{run_id}/approve"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200, "{}", r.text().await.unwrap());
    let run: Value = r.json().await.unwrap();
    assert_eq!(run["status"], "done", "{run}");
    let cases: Value = http
        .get(format!("{base}/api/v1/cases"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(cases[0]["title"], "Root: Root login failures", "{cases}");
    let audit: Vec<Value> = std::fs::read_to_string(dir.path().join("audit.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let entry = |action: &str| {
        let found: Vec<&Value> = audit.iter().filter(|e| e["action"] == action).collect();
        assert_eq!(found.len(), 1, "one {action} record: {audit:?}");
        found[0].clone()
    };
    let approved = entry("response.approve");
    let finished = entry("response.finished");
    for e in [&approved, &finished] {
        assert_eq!(e["detail"]["id"], run_id);
        assert_eq!(e["detail"]["playbook"], "root-case");
        assert_eq!(e["user"], run["decided_by"]);
    }
    assert_eq!(approved["detail"]["plan"], run["plan"]);
    assert_eq!(finished["detail"]["status"], "done");
    assert_eq!(finished["detail"]["results"], run["results"]);
    let pos = |action: &str| audit.iter().position(|e| e["action"] == action).unwrap();
    assert!(pos("response.approve") < pos("response.finished"));

    server.stop().await;
}
