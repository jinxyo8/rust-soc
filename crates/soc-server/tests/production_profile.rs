//! The production profile (trustworthy pilot item 7): a server other
//! machines can reach does not start with unsafe authentication settings,
//! forwarder tokens can push events but not read them, and problems that
//! stop work show as `degraded` health.

use std::time::Duration;

use serde_json::{Value, json};
use soc_server::{Config, open_secrets, start};

const API_TOKEN: &str = "api-0123456789abcdef0123456789abcdef0123456789";
const FORWARDER_TOKEN: &str = "fwd-0123456789abcdef0123456789";

fn config(dir: &std::path::Path, listen: &str, extra: &str) -> Config {
    Config::from_toml(&format!(
        r#"
data_dir = "{data}"
[api]
listen = "{listen}"
token_env = "SOC_T7_API_TOKEN"
{extra}
[wal]
sync = false
[pipeline]
batch_size = 100
flush_interval_ms = 50
[alerts]
enabled = false
"#,
        data = dir.display(),
    ))
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_open_api_on_a_reachable_address_does_not_start() {
    let dir = tempfile::tempdir().unwrap();
    let err = match start(config(dir.path(), "0.0.0.0:0", "")).await {
        Ok(_) => panic!("an open API on 0.0.0.0 started"),
        Err(e) => format!("{e:#}"),
    };
    assert!(err.contains("refusing to start"), "{err}");
    assert!(err.contains("the API is open"), "{err}");
    assert!(err.contains("profile = \"lab\""), "{err}");

    // An anonymous HTTP source is refused too, even with a good API token.
    let sources = "[[sources]]\nname = \"app\"\ntype = \"http\"\nallow_anonymous = true\n";
    let cfg = config(dir.path(), "0.0.0.0:0", sources);
    open_secrets(&cfg)
        .unwrap()
        .set("SOC_T7_API_TOKEN", API_TOKEN)
        .unwrap();
    let err = match start(cfg).await {
        Ok(_) => panic!("an anonymous source on 0.0.0.0 started"),
        Err(e) => format!("{e:#}"),
    };
    assert!(err.contains("source app takes events from anyone"), "{err}");

    // The lab profile starts and only warns; loopback is always fine.
    let lab = format!("profile = \"lab\"\n\n{sources}");
    start(config(dir.path(), "0.0.0.0:0", &lab))
        .await
        .unwrap()
        .stop()
        .await;
    start(config(dir.path(), "127.0.0.1:0", sources))
        .await
        .unwrap()
        .stop()
        .await;
}

#[tokio::test(flavor = "multi_thread")]
async fn forwarder_tokens_push_events_but_cannot_read_them() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(
        dir.path(),
        "0.0.0.0:0",
        "[[sources]]\nname = \"app\"\ntype = \"http\"\nparser = \"json\"\ntoken_secret = \"SOC_T7_FWD\"\n",
    );
    let secrets = open_secrets(&cfg).unwrap();
    secrets.set("SOC_T7_API_TOKEN", API_TOKEN).unwrap();
    secrets.set("SOC_T7_FWD", FORWARDER_TOKEN).unwrap();
    drop(secrets);
    let server = start(cfg).await.unwrap();
    let base = format!("http://127.0.0.1:{}/api/v1", server.addr.port());
    let http = reqwest::Client::new();
    let push = |token: &'static str| {
        http.post(format!("{base}/ingest/app"))
            .bearer_auth(token)
            .body(r#"{"message":"forwarded line","host":"web-1"}"#)
            .send()
    };

    assert_eq!(push(FORWARDER_TOKEN).await.unwrap().status(), 200);
    // The admin token is not a forwarder credential on this server.
    let r = push(API_TOKEN).await.unwrap();
    assert_eq!(r.status(), 401);
    assert!(r.text().await.unwrap().contains("source's own token"));

    // Nothing but ingest takes the forwarder token.
    let reads = [
        http.post(format!("{base}/query")).json(
            &json!({ "sql": "SELECT message FROM events WHERE time > now() - INTERVAL '1 day'" }),
        ),
        http.post(format!("{base}/discover/search"))
            .json(&json!({ "q": "forwarded" })),
        http.get(format!("{base}/alerts/fired")),
        http.get(format!("{base}/cases")),
        http.get(format!("{base}/catalog")),
        http.get(format!("{base}/secrets")),
    ];
    for req in reads {
        let r = req.bearer_auth(FORWARDER_TOKEN).send().await.unwrap();
        assert_eq!(r.status(), 401, "{:?}", r.url().path());
    }

    // The API token reads what the forwarder sent.
    let mut rows = Value::Null;
    for _ in 0..100 {
        rows = http
            .post(format!("{base}/query"))
            .bearer_auth(API_TOKEN)
            .json(&json!({ "sql": "SELECT message FROM events WHERE time > now() - INTERVAL '1 day'" }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if rows["rows"].as_array().is_some_and(|r| !r.is_empty()) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(rows["rows"][0][0], json!("forwarded line"), "{rows}");
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_source_and_a_skipped_rule_degrade_health() {
    let dir = tempfile::tempdir().unwrap();
    let rules = tempfile::tempdir().unwrap();
    // A rule with no detection section cannot be translated.
    std::fs::write(
        rules.path().join("broken.yml"),
        "title: Broken\nid: 5d1c0a4e-0000-4000-8000-000000000007\nlogsource:\n  product: linux\nlevel: high\n",
    )
    .unwrap();
    let extra = format!(
        "[detections]\nbundled = false\ndirs = [\"{}\"]\n\n\
         [[sources]]\nname = \"app\"\ntype = \"http\"\ntoken_secret = \"SOC_T7_NEVER_SET\"\n",
        rules.path().display()
    );
    let server = start(config(dir.path(), "127.0.0.1:0", &extra))
        .await
        .unwrap();
    let url = format!("http://{}/api/v1/health", server.addr);
    let mut health = Value::Null;
    for _ in 0..100 {
        health = reqwest::get(&url).await.unwrap().json().await.unwrap();
        if health["stopped_sources"]["app"].is_string() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(health["status"], json!("degraded"), "{health}");
    let problems = health["problems"].to_string();
    assert!(
        problems.contains("source app stopped with an error"),
        "{problems}"
    );
    assert!(
        problems.contains("SOC_T7_NEVER_SET is not set"),
        "{problems}"
    );
    assert!(
        problems.contains("1 Sigma rule(s) could not be loaded"),
        "{problems}"
    );
    assert_eq!(health["wal"]["backlog_limit"], json!(100_000));
    server.stop().await;
}
