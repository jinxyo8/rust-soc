use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
    /// Bodies longer than this are refused with 413 (0: no own limit, only
    /// axum's 2 MB, which the real server has too).
    max_body: Arc<AtomicUsize>,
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
                    let max = s.max_body.load(Ordering::SeqCst);
                    if max > 0 && body.len() > max {
                        return (StatusCode::PAYLOAD_TOO_LARGE, "too large".to_string());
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

/// Polls until nothing is left to send (three quiet polls in a row).
async fn drain(a: &mut Agent) {
    let mut quiet = 0;
    for _ in 0..30 {
        if a.poll_once().await.unwrap() == 0 {
            quiet += 1;
            if quiet == 3 {
                return;
            }
        } else {
            quiet = 0;
        }
    }
    panic!("still sending after 30 polls");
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

/// The review's case: logrotate naming that still matches `access.log*`,
/// twice, with compression. Every line is sent exactly once.
#[tokio::test]
async fn logrotate_naming_does_not_resend_rotated_files() {
    let s = Server::default();
    let url = start(s.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let log = d.join("access.log");
    let mut a = Agent::new(config(&url, d, true)).unwrap();
    append(&log, "l1\nl2\n");
    drain(&mut a).await;
    // Rotation 1: access.log -> access.log.1, a new access.log. A line
    // written to the old file just before the rename is not lost either.
    append(&log, "l3\n");
    std::fs::rename(&log, d.join("access.log.1")).unwrap();
    append(&log, "n1\n");
    drain(&mut a).await;
    // Rotation 2: .1 is compressed to .2.gz, access.log -> .1, new file.
    std::fs::write(d.join("access.log.2.gz"), b"\x1f\x8b binary\n").unwrap();
    std::fs::remove_file(d.join("access.log.1")).unwrap();
    std::fs::rename(&log, d.join("access.log.1")).unwrap();
    append(&log, "m1\n");
    drain(&mut a).await;
    drain(&mut a).await;
    let web: Vec<String> = sent(&s)
        .into_iter()
        .filter(|l| l.starts_with("web:"))
        .collect();
    assert_eq!(web, ["web:l1", "web:l2", "web:l3", "web:n1", "web:m1"]);
    // A restart remembers the rotated file too.
    drop(a);
    let mut a = Agent::new(config(&url, d, true)).unwrap();
    drain(&mut a).await;
    assert_eq!(
        sent(&s).iter().filter(|l| l.starts_with("web:")).count(),
        5,
        "{:?}",
        sent(&s)
    );
}

/// The review's case: a refused input (wrong token) does not stop others.
#[tokio::test]
async fn a_refused_input_is_paused_and_others_go_on() {
    let s = Server::default();
    let url = start(s.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(&url, dir.path(), true);
    cfg.inputs[0].token_env = Some("SOC_AGENT_TEST_TOKEN_UNSET".into());
    let mut a = Agent::new(cfg).unwrap();
    append(&dir.path().join("access.log"), "w1\n");
    append(&dir.path().join("auth.log"), "a1\n");
    for _ in 0..3 {
        assert!(
            a.poll_once().await.is_ok(),
            "a refused source is not a server outage"
        );
    }
    append(&dir.path().join("auth.log"), "a2\n");
    a.poll_once().await.unwrap();
    assert_eq!(sent(&s), ["auth:a1", "auth:a2"]);
    assert_eq!(
        a.stats.send_errors, 1,
        "paused after one 401, not retried every poll"
    );
}

#[test]
fn plain_http_is_only_for_this_host_unless_allowed() {
    let cfg = |server: &str, allow: bool| {
        Config::from_toml(&format!(
            "server = \"{server}\"\nallow_insecure_http = {allow}\n[[inputs]]\nsource = \"a\"\npaths = [\"/x\"]"
        ))
    };
    assert!(
        cfg("http://soc.example.com", false)
            .unwrap_err()
            .to_string()
            .contains("clear text")
    );
    assert!(cfg("http://soc.example.com:8080/", false).is_err());
    assert!(cfg("http://soc.example.com", true).is_ok());
    for ok in [
        "http://127.0.0.1:8080",
        "http://localhost",
        "http://[::1]:80",
        "https://soc.example.com",
    ] {
        assert!(cfg(ok, false).is_ok(), "{ok}");
    }
    assert!(Config::from_toml("server = \"https://x\"\n[[inputs]]\nsource = \"a\"\npaths = [\"/x\"]\nexclude = [\"[\"]").is_err());
}

#[tokio::test]
async fn long_lines_are_cut_and_their_rest_skipped_and_excludes_apply() {
    let s = Server::default();
    let url = start(s.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(&url, dir.path(), true);
    cfg.max_line_bytes = 16;
    cfg.max_bytes = 1024;
    cfg.inputs[0].exclude = vec!["*.old".into()];
    let mut a = Agent::new(cfg).unwrap();
    append(
        &dir.path().join("access.log"),
        &format!("{}\nnext\n", "x".repeat(3000)),
    );
    append(&dir.path().join("access.log.old"), "excluded\n");
    drain(&mut a).await;
    assert_eq!(sent(&s), ["web:xxxxxxxxxxxxxxxx", "web:next"]);
}

/// Review of #22, follow-up 2: a failed send while the rest of a cut line
/// is being skipped must not send that rest as a line later.
#[tokio::test]
async fn a_failed_send_keeps_skipping_the_rest_of_a_cut_line() {
    let s = Server::default();
    let url = start(s.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(&url, dir.path(), true);
    cfg.max_line_bytes = 8;
    cfg.max_bytes = 1024;
    let mut a = Agent::new(cfg).unwrap();
    let log = dir.path().join("access.log");
    append(&log, &"A".repeat(2000));
    a.poll_once().await.unwrap(); // sends the first 8 bytes, then skips
    s.down.store(true, Ordering::SeqCst);
    append(&log, "\nnext\n");
    assert!(a.poll_once().await.is_err());
    s.down.store(false, Ordering::SeqCst);
    drain(&mut a).await;
    assert_eq!(sent(&s), ["web:AAAAAAAA", "web:next"]);
}

/// Review of #22, follow-up 1: a deleted file's position is not kept, and
/// a kept position does not apply to another file that got the same inode.
#[tokio::test]
async fn deleted_files_are_forgotten_and_reused_inodes_start_fresh() {
    let s = Server::default();
    let url = start(s.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let mut a = Agent::new(config(&url, dir.path(), true)).unwrap();
    let log = dir.path().join("access.log");
    append(&log, "x1\n");
    drain(&mut a).await;
    let meta = std::fs::metadata(&log).unwrap();
    let id = (meta.dev(), meta.ino());
    std::fs::remove_file(&log).unwrap();
    drain(&mut a).await;
    assert!(
        !a.saved.contains_key(&id),
        "a deleted file's position is dropped"
    );

    // A saved position from another file (another creation time) that now
    // has this inode is ignored: the new file is read from the start.
    append(&log, "new1\nnew2\n");
    let meta = std::fs::metadata(&log).unwrap();
    if meta.created().is_ok() {
        a.saved.insert(
            (meta.dev(), meta.ino()),
            Position {
                path: log.clone(),
                dev: meta.dev(),
                ino: meta.ino(),
                offset: 3,
                created: Some((1, 0)),
                skipping: false,
                left: None,
            },
        );
    }
    drain(&mut a).await;
    let web: Vec<String> = sent(&s)
        .into_iter()
        .filter(|l| l.starts_with("web:"))
        .collect();
    assert_eq!(web, ["web:x1", "web:new1", "web:new2"]);
}

#[test]
fn loopback_means_a_loopback_address() {
    let cfg = |server: &str| {
        Config::from_toml(&format!(
            "server = \"{server}\"\n[[inputs]]\nsource = \"a\"\npaths = [\"/x\"]"
        ))
    };
    assert!(
        cfg("http://127.example.com").is_err(),
        "a name starting with 127. is not loopback"
    );
    assert!(cfg("http://127.0.0.2:9000").is_ok());
    assert!(cfg("http://LOCALHOST").is_ok());
    assert!(cfg("http://[::1]:8080/x").is_ok());
}

/// Review of #29, nit 1: a restart while the rest of a cut line is being
/// skipped keeps skipping it.
#[tokio::test]
async fn a_restart_keeps_skipping_the_rest_of_a_cut_line() {
    let s = Server::default();
    let url = start(s.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = || {
        let mut c = config(&url, dir.path(), true);
        c.max_line_bytes = 8;
        c.max_bytes = 1024;
        c
    };
    let log = dir.path().join("access.log");
    let mut a = Agent::new(cfg()).unwrap();
    append(&log, &"A".repeat(2000));
    a.poll_once().await.unwrap(); // sends the first 8 bytes, then skips
    drop(a);
    append(&log, "\nnext\n");
    let mut a = Agent::new(cfg()).unwrap();
    drain(&mut a).await;
    assert_eq!(sent(&s), ["web:AAAAAAAA", "web:next"]);
}

/// Review of #29, nit 2: a file that left every pattern and comes back
/// after a restart resumes where it was.
#[tokio::test]
async fn a_file_let_go_resumes_after_a_restart() {
    let s = Server::default();
    let url = start(s.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let log = d.join("access.log");
    let mut a = Agent::new(config(&url, d, true)).unwrap();
    append(&log, "c1\nc2\n");
    drain(&mut a).await;
    std::fs::rename(&log, d.join("moved.txt")).unwrap();
    drain(&mut a).await;
    drop(a);
    let mut a = Agent::new(config(&url, d, true)).unwrap();
    drain(&mut a).await;
    std::fs::rename(d.join("moved.txt"), d.join("access.log.1")).unwrap();
    append(&d.join("access.log.1"), "c3\n");
    drain(&mut a).await;
    let web: Vec<String> = sent(&s)
        .into_iter()
        .filter(|l| l.starts_with("web:"))
        .collect();
    assert_eq!(web, ["web:c1", "web:c2", "web:c3"]);
}

/// Positions of files let go are forgotten after a week, and old state
/// files (no `left`, no `skipping`) still load.
#[tokio::test]
async fn old_let_go_positions_are_forgotten() {
    let s = Server::default();
    let url = start(s.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state.json");
    std::fs::write(
        &state,
        r#"{"files":[
            {"path":"/gone/a.log","dev":1,"ino":2,"offset":10,"left":1},
            {"path":"/gone/b.log","dev":1,"ino":3,"offset":20}
        ]}"#,
    )
    .unwrap();
    let mut a = Agent::new(config(&url, dir.path(), true)).unwrap();
    a.poll_once().await.unwrap();
    assert_eq!(a.saved.keys().copied().collect::<Vec<_>>(), [(1, 3)]);
    let written: super::State = serde_json::from_slice(&std::fs::read(&state).unwrap()).unwrap();
    assert_eq!(written.files.len(), 1);
    assert_eq!(written.files[0].offset, 20);
    assert!(
        written.files[0].left.is_some(),
        "not found again: let go from now"
    );
}

#[test]
fn audit_records_of_one_event_go_on_one_line() {
    let l = |s: &str| s.to_string();
    let lines = vec![
        l("type=SYSCALL msg=audit(1796180520.101:9911): syscall=59 uid=33"),
        l("type=EXECVE msg=audit(1796180520.101:9911): argc=1 a0=\"id\""),
        l("type=EOE msg=audit(1796180520.101:9911): "),
        l("type=EXECVE msg=audit(1796180521.000:9912): argc=1 a0=\"w\""),
        // Same stamp from another host stays apart.
        l("node=b type=EXECVE msg=audit(1796180521.000:9912): argc=1 a0=\"w\""),
        l("not an audit line"),
    ];
    let g = group_audit(&lines, None);
    assert_eq!(g.len(), 4, "{g:?}");
    assert_eq!(g[0].matches('\u{1e}').count(), 2);
    assert!(g[0].starts_with("type=SYSCALL") && g[0].contains("a0=\"id\""));
    assert_eq!(g[3], "not an audit line");

    // auditd's default name_format (NONE) writes no node=: the agent's host
    // goes on every record, so the server knows the machine. Records that
    // name a node keep it, and other lines stay as they are.
    let g = group_audit(&lines, Some("web01"));
    assert_eq!(g.len(), 4, "{g:?}");
    assert_eq!(
        g[0],
        "node=web01 type=SYSCALL msg=audit(1796180520.101:9911): syscall=59 uid=33\u{1e}\
         node=web01 type=EXECVE msg=audit(1796180520.101:9911): argc=1 a0=\"id\"\u{1e}\
         node=web01 type=EOE msg=audit(1796180520.101:9911): "
    );
    assert!(g[1].starts_with("node=web01 type=EXECVE"));
    assert!(g[2].starts_with("node=b type=EXECVE"), "{}", g[2]);
    assert_eq!(g[3], "not an audit line");

    // A record forwarded through syslog names its host in the header; a
    // node= in front of the header would make the line unreadable.
    let wrapped = l(
        "<85>1 2026-12-02T03:02:03Z web02 audisp-syslog - - - type=EXECVE msg=audit(1796180523.101:9913): argc=1 a0=\"id\"",
    );
    assert_eq!(
        group_audit(std::slice::from_ref(&wrapped), Some("web01")),
        vec![wrapped]
    );
}

#[test]
fn the_audit_host_is_checked_and_defaults_to_this_machine() {
    let cfg = |extra: &str, format: &str| {
        Config::from_toml(&format!(
            "server = \"https://soc.example.com\"\n{extra}\n[[inputs]]\nsource = \"audit\"\npaths = [\"/x\"]\n{format}\n"
        ))
    };
    assert!(cfg("host = \"web 01\"", "").is_err());
    assert!(cfg("host = \"web01;x\"", "").is_err());
    let c = cfg("host = \"web01.example.com\"", "format = \"auditd\"").unwrap();
    assert_eq!(
        c.audit_host().unwrap().as_deref(),
        Some("web01.example.com")
    );
    // No audit input: no host needed.
    assert_eq!(cfg("", "").unwrap().audit_host().unwrap(), None);
    // Default: the kernel's host name (Linux test hosts have one).
    if std::path::Path::new("/proc/sys/kernel/hostname").exists() {
        let c = cfg("", "format = \"auditd\"").unwrap();
        assert!(!c.audit_host().unwrap().unwrap().is_empty());
    }
}

#[tokio::test]
async fn auditd_input_sends_one_line_per_event() {
    let dir = tempfile::tempdir().unwrap();
    let s = Server::default();
    let url = start(s.clone()).await;
    // SAFETY: test-only variable, set before any agent reads it.
    unsafe { std::env::set_var("SOC_AGENT_TEST_TOKEN", "t0ken") };
    let cfg = Config::from_toml(&format!(
        r#"
server = "{url}"
state_file = "{state}"
host = "web01"
[[inputs]]
source = "audit"
paths = ["{dir}/audit.log"]
token_env = "SOC_AGENT_TEST_TOKEN"
from_beginning = true
format = "auditd"
"#,
        state = dir.path().join("state.json").display(),
        dir = dir.path().display(),
    ))
    .unwrap();
    append(
        &dir.path().join("audit.log"),
        "type=SYSCALL msg=audit(1.0:1): uid=33\ntype=EXECVE msg=audit(1.0:1): argc=1 a0=\"id\"\ntype=EXECVE msg=audit(2.0:2): argc=1 a0=\"w\"\n",
    );
    let mut a = Agent::new(cfg).unwrap();
    drain(&mut a).await;
    let got = sent(&s);
    assert_eq!(
        got,
        [
            "audit:node=web01 type=SYSCALL msg=audit(1.0:1): uid=33\u{1e}node=web01 type=EXECVE msg=audit(1.0:1): argc=1 a0=\"id\"",
            "audit:node=web01 type=EXECVE msg=audit(2.0:2): argc=1 a0=\"w\""
        ]
    );
}

/// Invalid UTF-8 grows threefold when it is replaced: a batch is counted by
/// what is sent, so a log full of such bytes does not outgrow the server's
/// limit and stop.
#[tokio::test]
async fn invalid_utf8_does_not_make_a_batch_too_large() {
    let s = Server::default();
    let url = start(s.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(&url, dir.path(), true);
    cfg.max_lines = 1000;
    let mut a = Agent::new(cfg).unwrap();
    let mut raw = Vec::new();
    for _ in 0..40 {
        raw.extend(std::iter::repeat_n(0xffu8, 60 * 1024));
        raw.push(b'\n');
    }
    raw.extend(b"after\n");
    std::fs::write(dir.path().join("auth.log"), &raw).unwrap();
    // The stand-in server has the real server's 2 MB limit.
    drain(&mut a).await;
    let got = sent(&s);
    assert_eq!(got.len(), 41);
    assert_eq!(got.last().unwrap(), "auth:after");
    assert!(got.iter().all(|l| l.len() <= 64 * 1024 + "auth:".len()));
    assert_eq!(a.stats.send_errors, 0);
}

/// A server, or a proxy before it, that takes less than `max_bytes`: the
/// batch is made smaller until it fits, and nothing is lost or repeated.
#[tokio::test]
async fn a_batch_refused_as_too_large_goes_in_smaller_ones() {
    let s = Server::default();
    s.max_body.store(20_000, Ordering::SeqCst);
    let url = start(s.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(&url, dir.path(), true);
    cfg.max_lines = 1000;
    let mut a = Agent::new(cfg).unwrap();
    let lines: Vec<String> = (0..100)
        .map(|i| format!("{i} {}", "x".repeat(996)))
        .collect();
    append(&dir.path().join("auth.log"), &(lines.join("\n") + "\n"));
    // Each refused try halves the batch and stores nothing.
    for _ in 0..3 {
        assert_eq!(a.poll_once().await.unwrap(), 0);
    }
    drain(&mut a).await;
    let want: Vec<String> = lines.iter().map(|l| format!("auth:{l}")).collect();
    assert_eq!(sent(&s), want);
    // One line that is too large on its own is cut, and the next one goes.
    append(
        &dir.path().join("auth.log"),
        &format!("{}\nnext\n", "y".repeat(30_000)),
    );
    drain(&mut a).await;
    assert_eq!(a.stats.send_errors, 3, "the smaller size is kept");
    assert_eq!(sent(&s).len(), 102);
    assert_eq!(sent(&s).last().unwrap(), "auth:next");
}

/// A rotated file whose last line does not fit any more keeps it for the
/// next batch, whole.
#[tokio::test]
async fn a_full_batch_does_not_cut_a_rotated_files_last_lines() {
    let s = Server::default();
    let url = start(s.clone()).await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = config(&url, dir.path(), true);
    cfg.max_lines = 1000;
    cfg.max_bytes = 1024;
    let mut a = Agent::new(cfg).unwrap();
    let log = dir.path().join("auth.log");
    append(&log, "");
    a.poll_once().await.unwrap();
    let mut raw = vec![0xffu8; 300];
    raw.push(b'\n');
    raw.extend(vec![0xfeu8; 300]);
    raw.push(b'\n');
    raw.extend(b"last");
    std::fs::write(&log, &raw).unwrap();
    std::fs::rename(&log, dir.path().join("gone")).unwrap();
    drain(&mut a).await;
    let got = sent(&s);
    assert_eq!(got.len(), 3, "{got:?}");
    assert_eq!(got[2], "auth:last");
}
