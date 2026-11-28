use std::io::Write;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::{Path as AxPath, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;

use super::*;

/// A stand-in for the server's ingest endpoint: checks the token, records
/// lines per source, and can be told to fail.
#[derive(Clone, Default)]
struct Server {
    lines: Arc<Mutex<Vec<(String, String)>>>,
    down: Arc<AtomicBool>,
}

async fn start(s: Server) -> String {
    let app = axum::Router::new()
        .route(
            "/api/v1/ingest/{source}",
            post(
                |State(s): State<Server>,
                 AxPath(source): AxPath<String>,
                 h: HeaderMap,
                 body: String| async move {
                    if h.get("authorization").and_then(|v| v.to_str().ok()) != Some("Bearer t0ken")
                    {
                        return (
                            StatusCode::UNAUTHORIZED,
                            "missing or wrong source token".to_string(),
                        );
                    }
                    if s.down.load(Ordering::SeqCst) {
                        return (StatusCode::SERVICE_UNAVAILABLE, "WAL full".to_string());
                    }
                    let mut v = s.lines.lock().unwrap();
                    for l in body.lines() {
                        v.push((source.clone(), l.to_string()));
                    }
                    (StatusCode::OK, "{}".to_string())
                },
            ),
        )
        .with_state(s);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    url
}

fn config(url: &str, dir: &std::path::Path, from_beginning: bool) -> Config {
    // SAFETY: test-only variable, set before any agent reads it.
    unsafe { std::env::set_var("SOC_AGENT_TEST_TOKEN", "t0ken") };
    Config::from_toml(&format!(
        r#"
server = "{url}"
state_file = "{state}"
max_lines = 3
[[inputs]]
source = "web"
paths = ["{dir}/access.log*"]
token_env = "SOC_AGENT_TEST_TOKEN"
from_beginning = {from_beginning}
[[inputs]]
source = "auth"
paths = ["{dir}/auth.log"]
token_env = "SOC_AGENT_TEST_TOKEN"
from_beginning = {from_beginning}
"#,
        state = dir.join("state.json").display(),
        dir = dir.display(),
    ))
    .unwrap()
}

fn append(path: &std::path::Path, text: &str) {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
}

fn sent(s: &Server) -> Vec<String> {
    s.lines
        .lock()
        .unwrap()
        .iter()
        .map(|(src, l)| format!("{src}:{l}"))
        .collect()
}

/// Polls until nothing is left to send.
async fn drain(a: &mut Agent) {
    for _ in 0..20 {
        if a.poll_once().await.unwrap() == 0 {
            return;
        }
    }
    panic!("still sending after 20 polls");
}

#[tokio::test]
async fn follows_files_resumes_and_does_not_resend() {
    let s = Server::default();
    let url = start(s.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("access.log");
    append(&log, "old 1\nold 2\n");
    // First start: existing lines are not sent.
    let mut a = Agent::new(config(&url, dir.path(), false)).unwrap();
    drain(&mut a).await;
    assert!(sent(&s).is_empty());
    append(&log, "new 1\nnew 2\nnew 3\nnew 4\n\n");
    append(&dir.path().join("auth.log"), "sshd: Failed password\n");
    drain(&mut a).await;
    // In order within each source; sources may interleave.
    let web: Vec<String> = sent(&s)
        .into_iter()
        .filter(|l| l.starts_with("web:"))
        .collect();
    assert_eq!(web, ["web:new 1", "web:new 2", "web:new 3", "web:new 4"]);
    assert!(sent(&s).contains(&"auth:sshd: Failed password".to_string()));
    assert_eq!(
        a.stats.batches_sent, 3,
        "max_lines = 3 splits web into two batches"
    );
    // A partial line waits for its newline.
    append(&log, "half");
    drain(&mut a).await;
    assert_eq!(sent(&s).len(), 5);
    append(&log, " done\n");
    drain(&mut a).await;
    assert_eq!(sent(&s).last().unwrap(), "web:half done");
    drop(a);

    // A restart resumes where it was: nothing is sent twice.
    append(&log, "after restart\n");
    let mut a = Agent::new(config(&url, dir.path(), false)).unwrap();
    drain(&mut a).await;
    assert_eq!(sent(&s)[6..], ["web:after restart"]);
    assert_eq!(sent(&s).len(), 7);
}

#[tokio::test]
async fn rotation_truncation_and_from_beginning() {
    let s = Server::default();
    let url = start(s.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("access.log");
    append(&log, "a1\n");
    let mut a = Agent::new(config(&url, dir.path(), true)).unwrap();
    drain(&mut a).await;
    assert_eq!(sent(&s), ["web:a1"], "from_beginning reads what is there");

    // Written, then rotated before the agent looked: nothing is lost, and the
    // old file's lines come first. Its last line has no newline.
    append(&log, "a2\na3");
    std::fs::rename(&log, dir.path().join("rotated.old")).unwrap();
    append(&log, "b1\n");
    drain(&mut a).await;
    assert_eq!(sent(&s), ["web:a1", "web:a2", "web:a3", "web:b1"]);
    assert_eq!(
        a.following().len(),
        1,
        "the rotated file was let go: {:?}",
        a.following()
    );

    // Truncated in place (copytruncate): read again from the start.
    std::fs::write(&log, "").unwrap();
    drain(&mut a).await;
    append(&log, "c1\n");
    drain(&mut a).await;
    assert_eq!(sent(&s).last().unwrap(), "web:c1");
    // Truncated and written past the old position between two polls: the
    // text before the position changed, so it is read from the start.
    std::fs::write(&log, "").unwrap();
    append(&log, "d1 is longer than before\n");
    drain(&mut a).await;
    assert_eq!(sent(&s).last().unwrap(), "web:d1 is longer than before");
}

#[tokio::test]
async fn nothing_is_lost_while_the_server_is_down() {
    let s = Server::default();
    let url = start(s.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let log = dir.path().join("auth.log");
    append(&log, "");
    let mut a = Agent::new(config(&url, dir.path(), false)).unwrap();
    drain(&mut a).await;
    s.down.store(true, Ordering::SeqCst);
    append(&log, "x1\nx2\n");
    assert!(a.poll_once().await.is_err());
    assert!(a.poll_once().await.is_err());
    assert_eq!(a.stats.send_errors, 2);
    assert!(sent(&s).is_empty());
    s.down.store(false, Ordering::SeqCst);
    drain(&mut a).await;
    assert_eq!(sent(&s), ["auth:x1", "auth:x2"], "sent once, in order");
}

#[tokio::test]
async fn check_reports_bad_tokens_and_config_errors_are_clear() {
    let s = Server::default();
    let url = start(s.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let a = Agent::new(config(&url, dir.path(), false)).unwrap();
    assert!(a.check().await.iter().all(|(_, r)| r.is_ok()));
    let mut cfg = config(&url, dir.path(), false);
    cfg.inputs[0].token_env = Some("SOC_AGENT_TEST_TOKEN_UNSET".into());
    let a = Agent::new(cfg).unwrap();
    let results = a.check().await;
    assert!(
        results[0].1.as_ref().unwrap_err().contains("401"),
        "{results:?}"
    );
    let a = Agent::new(Config {
        server: "http://127.0.0.1:1".into(),
        ..config(&url, dir.path(), false)
    })
    .unwrap();
    assert!(
        a.check().await[0]
            .1
            .as_ref()
            .unwrap_err()
            .contains("cannot reach")
    );

    assert!(
        Config::from_toml("server = \"ftp://x\"\n[[inputs]]\nsource = \"a\"\npaths = [\"/x\"]")
            .is_err()
    );
    assert!(Config::from_toml("server = \"http://x\"\ninputs = []").is_err());
    assert!(
        Config::from_toml("server = \"http://x\"\n[[inputs]]\nsource = \"a/b\"\npaths = [\"/x\"]")
            .is_err()
    );
    assert!(
        Config::from_toml(
            "server = \"http://x\"\nbogus = 1\n[[inputs]]\nsource = \"a\"\npaths = [\"/x\"]"
        )
        .is_err()
    );
}

#[test]
fn example_config_parses() {
    let c = Config::from_toml(include_str!("../../../config/soc-agent.example.toml")).unwrap();
    assert_eq!(c.inputs.len(), 2);
    assert_eq!(c.inputs[0].source, "web");
}
