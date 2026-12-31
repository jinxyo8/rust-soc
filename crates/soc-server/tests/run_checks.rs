//! `scripts/local/run_checks.py` against a stand-in for the server and for
//! the `aws` program. A schedule sends what the script prints to a log, so
//! nothing the programs say may be in it, and its exit code is all a schedule
//! looks at.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use axum::Router;
use axum::extract::State;
use axum::http::{StatusCode, Uri};
use serde_json::{Value, json};

const REPORT: &str = "<html>report</html>";
/// Its SHA-256.
const REPORT_SUM: &str = "d4504aee5c2043441a539d48f507840f27087655d44e319b85885bf920e52ab0";

/// How the run ends, and what the server says to a run it does not start.
#[derive(Clone, Default)]
struct Answers {
    status: &'static str,
    report: Option<String>,
    refuse: Option<&'static str>,
    /// What was asked to be started.
    asked: Arc<Mutex<Vec<Value>>>,
}

async fn serve(a: Answers) -> String {
    let answer = |State(a): State<Answers>, uri: Uri, body: String| async move {
        let ok = |v: Value| (StatusCode::OK, v.to_string());
        match uri.path() {
            "/health" => ok(json!("ok")),
            "/api/v1/connectors" => ok(json!({ "connectors": [
                { "enabled": true, "scopes": [{ "id": "aws/1/us-east-1" }] } ] })),
            "/api/v1/runs/preview" => ok(json!({ "budget": { "run_timeout_secs": 5 } })),
            "/api/v1/runs" => {
                a.asked
                    .lock()
                    .unwrap()
                    .push(serde_json::from_str(&body).unwrap());
                match a.refuse {
                    Some(why) => (StatusCode::BAD_REQUEST, json!({ "error": why }).to_string()),
                    None => ok(json!({
                        "id": "r1", "started_at": "2026-12-31T01:00:00Z", "status": a.status,
                        "scopes": [{ "scope": "aws/1/us-east-1", "status": a.status, "records": 1 }],
                        "changes": { "opened": 0, "reopened": 0, "resolved": 0, "retired": 0 },
                        "report": a.report,
                    })),
                }
            }
            "/api/v1/runs/r1/report" => (StatusCode::OK, REPORT.to_string()),
            p => (StatusCode::NOT_FOUND, json!({ "error": p }).to_string()),
        }
    };
    let app = Router::new().fallback(answer).with_state(a);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    url
}

/// The exit code and everything it printed. `aws` is a shell script.
async fn run(url: &str, dir: &Path, aws: &str, key: &str, args: &[&str]) -> (i32, String) {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let file = bin.join("aws");
    std::fs::write(&file, format!("#!/bin/sh\n{aws}\n")).unwrap();
    std::fs::set_permissions(&file, PermissionsExt::from_mode(0o755)).unwrap();
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../scripts/local/run_checks.py"
    );
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let out = tokio::process::Command::new("python3")
        .arg("-B")
        .arg(script)
        .args(args)
        .env("PATH", path)
        .env("SOC_URL", url)
        .env("SOC_API_KEY", key)
        .output()
        .await
        .unwrap();
    let text = [out.stdout, out.stderr].concat();
    (out.status.code().unwrap(), String::from_utf8(text).unwrap())
}

#[tokio::test]
async fn nothing_the_cloud_programs_say_is_printed() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let good = Answers {
        status: "complete",
        ..Default::default()
    };
    let asked = good.asked.clone();
    let url = serve(good).await;
    let keys = r#"{"AccessKeyId":"AKIACANARY","SecretAccessKey":"canary-secret","SessionToken":"canary-token"}"#;
    let from = ["--aws", "cloud=ro"];

    // It works, and is chatty: AWS_DEBUG or a sign-in helper would be.
    let aws = format!("echo 'debug canary-stderr' >&2; echo '{keys}'");
    let (code, text) = run(&url, dir, &aws, "soc_canary_key", &from).await;
    assert_eq!(code, 0, "{text}");
    assert!(
        !text.contains("canary") && !text.contains("CANARY"),
        "{text}"
    );
    let sent = asked.lock().unwrap().remove(0);
    assert_eq!(
        sent["credentials"]["cloud"]["session_token"],
        "canary-token"
    );

    // It fails, or answers something else.
    let no_keys = "aws gave no credentials";
    for (aws, why) in [
        (
            "echo canary-stderr >&2; echo canary-stdout; exit 255",
            "aws ended with code 255; run it by hand",
        ),
        ("echo 'canary-stdout'", no_keys),
        ("echo '{\"canary\": 1}'", no_keys),
        ("echo '[\"canary\"]'", no_keys),
    ] {
        let (code, text) = run(&url, dir, aws, "soc_canary_key", &from).await;
        assert_eq!(code, 2, "{text}");
        assert!(text.contains(why), "{text}");
        assert!(!text.contains("canary"), "{text}");
    }
    assert!(asked.lock().unwrap().is_empty());

    // The server repeats what it was sent.
    let url = serve(Answers {
        refuse: Some("cannot use canary-secret"),
        ..Default::default()
    })
    .await;
    let aws = format!("echo '{keys}'");
    let (code, text) = run(&url, dir, &aws, "soc_canary_key", &from).await;
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("refused /api/v1/runs: 400"), "{text}");
    assert!(!text.contains("canary"), "{text}");
    // Without keys in the request, its words help.
    let (_, text) = run(&url, dir, &aws, "soc_key", &[]).await;
    assert!(text.contains("cannot use"), "{text}");

    // Python's own error would show the API key.
    let (code, text) = run(&url, dir, &aws, "soc_canary\nkey", &[]).await;
    assert_eq!(code, 2, "{text}");
    assert!(!text.contains("canary"), "{text}");
}

#[tokio::test]
async fn a_report_that_was_not_saved_is_not_a_success() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let to = dir.join("reports");
    let to = to.to_str().unwrap();
    let blocked = dir.join("a-file");
    std::fs::write(&blocked, "x").unwrap();
    let blocked = blocked.to_str().unwrap();
    let right = Some(REPORT_SUM.to_string());
    for (status, report, folder, want) in [
        ("complete", right.clone(), None, 0),
        ("complete", None, None, 0),
        ("complete", right.clone(), Some(to), 0),
        // Saved already: the file is not written over.
        ("complete", right.clone(), Some(to), 3),
        ("complete", None, Some(to), 3),
        ("complete", Some("0".repeat(64)), Some(to), 3),
        ("complete", right.clone(), Some(blocked), 3),
        ("partial", None, Some(to), 1),
    ] {
        let url = serve(Answers {
            status,
            report: report.clone(),
            ..Default::default()
        })
        .await;
        let args: Vec<&str> = folder.iter().flat_map(|f| ["--reports", f]).collect();
        let (code, text) = run(&url, dir, "exit 1", "soc_key", &args).await;
        assert_eq!(code, want, "{status} {report:?} {folder:?}: {text}");
        let told = text.contains("the report was not saved");
        assert_eq!(told, folder.is_some() && want != 0, "{text}");
    }
}
