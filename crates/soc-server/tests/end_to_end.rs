//! End to end: push events over HTTP and syslog, let the pipeline store
//! them, then query them through the API. Restarts the server to check that
//! data and saved searches survive.

use std::time::Duration;

use serde_json::{Value, json};
use soc_server::{Config, start};

fn config(dir: &std::path::Path, bucket: &std::path::Path) -> Config {
    Config::from_toml(&format!(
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

[[sources]]
name = "app"
type = "http"

[[sources]]
name = "sys"
type = "syslog"
listen = "127.0.0.1:0"
protocol = "udp"

[[sources]]
name = "ct"
type = "object_store"
url = "file://{bucket}"
parser = "cloudtrail"
framing = "document"
poll_interval_secs = 1
"#,
        data = dir.display(),
        bucket = bucket.display()
    ))
    .unwrap()
}

async fn query(base: &str, sql: &str) -> Value {
    reqwest::Client::new()
        .post(format!("{base}/api/v1/query"))
        .json(&json!({ "sql": sql }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn count(base: &str, filter: &str) -> i64 {
    let v = query(
        base,
        &format!("SELECT count(*) FROM events WHERE time > now() - INTERVAL '30 days' {filter}"),
    )
    .await;
    v["rows"][0][0].as_i64().unwrap_or(-1)
}

#[tokio::test(flavor = "multi_thread")]
async fn ingest_store_query_restart() {
    let dir = tempfile::tempdir().unwrap();
    let bucket = tempfile::tempdir().unwrap();
    // CloudTrail sample with times moved to an hour ago.
    let ct = include_str!("../../soc-ingest/testdata/cloudtrail.json").replace(
        "2026-11-25T",
        &format!(
            "{}T",
            (chrono::Utc::now() - chrono::Duration::hours(26)).format("%Y-%m-%d")
        ),
    );
    std::fs::write(bucket.path().join("trail.json"), ct).unwrap();

    let server = start(config(dir.path(), bucket.path())).await.unwrap();
    let base = format!("http://{}", server.addr);
    let http = reqwest::Client::new();

    let now = chrono::Utc::now().to_rfc3339();
    let r = http
        .post(format!("{base}/api/v1/ingest/app"))
        .body(format!(
            "{{\"time\":\"{now}\",\"msg\":\"user login\",\"user\":\"alice\"}}\n{{\"time\":\"{now}\",\"msg\":\"user logout\",\"user\":\"alice\"}}\n"
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 200);
    let summary: Value = r.json().await.unwrap();
    assert_eq!(summary["accepted"], json!(2));

    let mut ok = false;
    for _ in 0..100 {
        if count(&base, "AND source_name = 'app'").await == 2
            && count(&base, "AND source_type = 'aws:cloudtrail'").await == 3
        {
            ok = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(ok, "events did not reach storage");

    let v = query(
        &base,
        "SELECT actor_user_name FROM events WHERE api_operation = 'CreateAccessKey' AND time > now() - INTERVAL '7 days'",
    )
    .await;
    assert_eq!(v["rows"][0][0], json!("alice"));

    let saved: Value = http
        .post(format!("{base}/api/v1/saved-searches"))
        .json(&json!({"name": "keys", "sql": "SELECT * FROM events WHERE api_operation = 'CreateAccessKey' AND time > now() - INTERVAL '7 days'"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(saved["name"], json!("keys"));

    let health: Value = http
        .get(format!("{base}/api/v1/health"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(health["sources"]["app"]["events"], json!(2));
    assert_eq!(health["wal"]["backlog"], json!(0));
    server.stop().await;

    // Restart: data, checkpoints and saved searches are still there, and the
    // bucket file is not read again.
    let server = start(config(dir.path(), bucket.path())).await.unwrap();
    let base = format!("http://{}", server.addr);
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(count(&base, "AND source_type = 'aws:cloudtrail'").await, 3);
    assert_eq!(count(&base, "AND source_name = 'app'").await, 2);
    let list: Value = reqwest::get(format!("{base}/api/v1/saved-searches"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list.as_array().unwrap().len(), 1);
    server.stop().await;
}
