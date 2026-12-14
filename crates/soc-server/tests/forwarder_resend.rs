//! A forwarder that does not hear the server's answer sends the batch
//! again (trustworthy pilot item 5): each line is stored once, also after
//! the agent restarts, and a rule that counts the lines counts each once.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::{
    Router,
    body::Bytes,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    routing::post,
};
use serde_json::{Value, json};
use soc_server::{Config, start};

/// Passes requests to the server, and for the first `lose` of them throws
/// the server's answer away and answers 502, as a dropped connection or a
/// proxy timeout would.
#[derive(Clone)]
struct Lossy {
    server: String,
    lose: Arc<AtomicUsize>,
    passed: Arc<AtomicUsize>,
}

async fn forward(
    State(l): State<Lossy>,
    Path(source): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let mut req = reqwest::Client::new()
        .post(format!("{}/api/v1/ingest/{source}", l.server))
        .body(body);
    if let Some(o) = headers.get(soc_agent::ORIGIN_HEADER) {
        req = req.header(soc_agent::ORIGIN_HEADER, o.to_str().unwrap());
    }
    let status = req.send().await.unwrap().status();
    assert!(status.is_success(), "{status}");
    l.passed.fetch_add(1, Ordering::SeqCst);
    if l.lose.load(Ordering::SeqCst) > 0 {
        l.lose.fetch_sub(1, Ordering::SeqCst);
        return StatusCode::BAD_GATEWAY;
    }
    StatusCode::OK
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

#[tokio::test(flavor = "multi_thread")]
async fn a_lost_answer_does_not_store_lines_twice() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config::from_toml(&format!(
        r#"
data_dir = "{}"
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
"#,
        dir.path().join("data").display()
    ))
    .unwrap();
    let server = start(cfg).await.unwrap();
    let base = format!("http://{}", server.addr);

    let lossy = Lossy {
        server: base.clone(),
        lose: Arc::new(AtomicUsize::new(1)),
        passed: Arc::default(),
    };
    let app = Router::new()
        .route("/api/v1/ingest/{source}", post(forward))
        .with_state(lossy.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    // Twenty lines; two are the same text, as repeated log lines are.
    let log = dir.path().join("app.log");
    let now = chrono::Utc::now().to_rfc3339();
    let line = |i: usize| {
        format!(
            "{{\"time\":\"{now}\",\"msg\":\"step {}\",\"user\":\"alice\"}}",
            i.min(18)
        )
    };
    let text: String = (0..20).map(|i| line(i) + "\n").collect();
    std::fs::write(&log, &text).unwrap();
    let agent_cfg = || {
        soc_agent::Config::from_toml(&format!(
            r#"
server = "{proxy}"
state_file = "{}"
[[inputs]]
source = "app"
paths = ["{}"]
from_beginning = true
"#,
            dir.path().join("agent.state.json").display(),
            log.display()
        ))
        .unwrap()
    };

    // The server stores the batch, the agent hears 502 and keeps its place.
    let mut agent = soc_agent::Agent::new(agent_cfg()).unwrap();
    assert!(agent.poll_once().await.is_err());
    // A restarted agent sends the same lines again.
    let mut agent = soc_agent::Agent::new(agent_cfg()).unwrap();
    assert_eq!(agent.poll_once().await.unwrap(), 20);
    assert_eq!(
        lossy.passed.load(Ordering::SeqCst),
        2,
        "the server got the batch twice"
    );
    // Five more lines, after the first twenty.
    let more: String = (20..25)
        .map(|i| format!("{{\"time\":\"{now}\",\"msg\":\"late {i}\"}}\n"))
        .collect();
    std::fs::write(&log, text + &more).unwrap();
    assert_eq!(agent.poll_once().await.unwrap(), 5);

    let counts = "SELECT count(*), count(DISTINCT uid), count(DISTINCT message) FROM events \
                  WHERE time > now() - INTERVAL '1 day' AND source_name = 'app'";
    let mut got = Value::Null;
    for _ in 0..100 {
        got = query(&base, counts).await["rows"][0].clone();
        // Every line is in once the pipeline has caught up with them all.
        if got[0].as_i64() >= Some(25) && server_caught_up(&base).await {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // 25 lines, 24 different texts: the repeated line is kept, the resend is not.
    assert_eq!(got, json!([25, 25, 24]), "rows, ids, texts");
    server.stop().await;
}

async fn server_caught_up(base: &str) -> bool {
    let h: Value = reqwest::get(format!("{base}/api/v1/health"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    h["wal"]["backlog"] == json!(0)
}
