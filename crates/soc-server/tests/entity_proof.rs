//! v0.7 proof, end to end through a real server. 21 hosts match a rule in
//! one run and give 21 alerts, one per host (ADR 0031), and one
//! notification per channel (a digest). A second rule about the same
//! failures (no channel) gives each host a second alert, and automatic
//! grouping opens 21 cases, one per host, instead of one case about the
//! first row's host. An inventory host's case gets its priority from its
//! importance (ADR 0033), and the entity page shows the host (ADR 0035).

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::routing::post;
use serde_json::{Value, json};
use soc_server::{Config, start};

type Seen = Arc<Mutex<Vec<Value>>>;

async fn webhook_receiver() -> (String, Seen) {
    let seen: Seen = Arc::default();
    let s = seen.clone();
    let app = axum::Router::new().route(
        "/alerts",
        post(move |b: Bytes| {
            let s = s.clone();
            async move {
                s.lock().unwrap().push(serde_json::from_slice(&b).unwrap());
                "ok"
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/alerts", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (url, seen)
}

async fn get(http: &reqwest::Client, url: String) -> Value {
    http.get(url).send().await.unwrap().json().await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn twenty_one_hosts_give_twenty_one_alerts_and_cases_and_one_notification() {
    let dir = tempfile::tempdir().unwrap();
    let (hook, seen) = webhook_receiver().await;
    let assets = dir.path().join("assets.csv");
    std::fs::write(
        &assets,
        "host,ip,importance,owner,role\nweb07,,critical,web-team,payments\n",
    )
    .unwrap();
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
[cases]
auto_group = true
# Only the rule this test creates.
[detections]
enabled = false

[[sources]]
name = "app"
type = "http"

[[lists]]
name = "assets"
file = "{assets}"

[[notify]]
name = "hook"
type = "webhook"
url = "{hook}"
"#,
        data = dir.path().display(),
        assets = assets.display(),
    ))
    .unwrap();
    let server = start(cfg).await.unwrap();
    let base = format!("http://{}", server.addr);
    let http = reqwest::Client::new();

    // Two failed logins on each of 21 hosts.
    let now = chrono::Utc::now().to_rfc3339();
    let body: String = (0..21)
        .flat_map(|h| (0..2).map(move |i| (h, i)))
        .map(|(h, i)| {
            json!({"time": now, "host": format!("web{h:02}"), "user": "root",
                   "message": format!("Failed password for root attempt {i}")})
            .to_string()
                + "\n"
        })
        .collect();
    let r = http
        .post(format!("{base}/api/v1/ingest/app"))
        .body(body)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success());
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
        if v["rows"][0][0] == json!(42) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let rule = json!({
        "name": "Root login failures",
        "sql": "SELECT device_hostname, actor_user_name, message FROM events \
                WHERE time > now() - INTERVAL '1 day' \
                AND received_time >= $window_start AND received_time < $window_end \
                AND actor_user_name = 'root'",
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
    let quiet = json!({
        "name": "Failed passwords per host",
        "sql": "SELECT device_hostname, message FROM events \
                WHERE time > now() - INTERVAL '1 day' \
                AND received_time >= $window_start AND received_time < $window_end \
                AND message LIKE 'Failed password%'",
        "interval_secs": 60,
        "severity": "medium",
        "channels": []
    });
    let r = http
        .post(format!("{base}/api/v1/alerts/rules"))
        .json(&quiet)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 201, "{}", r.text().await.unwrap());

    // The first runs raises the alerts and sends the digest; the case task
    // then groups them.
    let mut cases = Value::Null;
    for _ in 0..100 {
        cases = get(&http, format!("{base}/api/v1/cases")).await;
        if !seen.lock().unwrap().is_empty() && cases.as_array().is_some_and(|c| c.len() >= 21) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // Give a second notification, if one were coming, time to arrive.
    tokio::time::sleep(Duration::from_secs(2)).await;

    let fired = get(&http, format!("{base}/api/v1/alerts/fired?limit=100")).await;
    let fired: Vec<&Value> = fired
        .as_array()
        .expect("alerts")
        .iter()
        .filter(|a| a["alert"]["rule_name"] == "Root login failures")
        .collect();
    assert_eq!(fired.len(), 21, "one alert per host");
    let mut entities: Vec<&str> = fired
        .iter()
        .map(|a| a["alert"]["entity"].as_str().unwrap())
        .collect();
    entities.sort();
    entities.dedup();
    assert_eq!(entities.len(), 21);
    assert_eq!(entities[0], "host:web00");
    assert!(fired.iter().all(|a| a["alert"]["row_count"] == 2));
    assert!(fired.iter().all(|a| a["deliveries"][0]["ok"] == true));

    let cases = cases.as_array().expect("cases");
    assert_eq!(cases.len(), 21, "one case per host: {cases:?}");
    for c in cases {
        assert_eq!(c["entities"].as_array().unwrap().len(), 1, "{c}");
        assert_eq!(c["alerts"].as_array().unwrap().len(), 2, "{c}");
    }
    let critical = cases
        .iter()
        .find(|c| {
            c["entities"]
                .as_array()
                .unwrap()
                .contains(&json!("host:web07"))
        })
        .expect("the inventory host's case");
    assert_eq!(critical["priority"], 1, "high severity on a critical asset");

    let sent = seen.lock().unwrap().clone();
    assert_eq!(sent.len(), 1, "one notification for the run: {sent:?}");
    assert_eq!(sent[0]["alert"]["digest_of"].as_array().unwrap().len(), 21);

    let page = get(&http, format!("{base}/api/v1/entities/host/web07")).await;
    assert_eq!(page["inventory"]["importance"], "critical", "{page}");
    assert_eq!(page["alerts_24h"], 2);
    assert_eq!(page["open_cases"], 1);
    assert_eq!(page["activity"]["events_24h"], 2);
}
