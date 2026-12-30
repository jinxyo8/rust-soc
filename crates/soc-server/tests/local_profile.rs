//! The profile for on-demand checks on one computer (`config/soc.local.toml`,
//! ADR 0048): it starts with no log source, no event and no request to a
//! provider, and an operator's run over the offline fixtures finishes.

use std::path::Path;
use std::time::Duration;

use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use soc_server::{Config, open_secrets, start};

const API_TOKEN: &str = "api-0123456789abcdef0123456789abcdef0123456789";

/// The shipped file with only its container paths replaced.
fn config(dir: &Path) -> Config {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text = std::fs::read_to_string(root.join("config/soc.local.toml")).unwrap();
    let put = |s: String, from: &str, to: &str| {
        assert!(s.contains(from), "{from} is not in soc.local.toml");
        s.replace(from, to)
    };
    let text = put(text, "/var/lib/soc", dir.to_str().unwrap());
    let text = put(text, "0.0.0.0:8080", "127.0.0.1:0");
    let text = put(
        text,
        "/etc/soc/fixtures",
        root.join("config/fixtures").to_str().unwrap(),
    );
    Config::from_toml(&text).unwrap()
}

/// The example connectors, in place of the fixtures as the guide says,
/// make a config the server takes. Nothing is contacted.
#[test]
fn the_example_connectors_fit_the_local_profile() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../config");
    let read = |f: &str| std::fs::read_to_string(root.join(f)).unwrap();
    let local = read("soc.local.toml");
    let (base, _) = local.split_once("[[checks.connectors]]").unwrap();
    let cfg =
        Config::from_toml(&format!("{base}{}", read("checks-connectors.example.toml"))).unwrap();
    let checks = soc_checks::Builder::new(cfg.checks, soc_checks::store::Store::in_memory())
        .mcp(soc_mcp::Servers::new(&cfg.mcp, std::sync::Arc::new(soc_secrets::EnvSecrets)).unwrap())
        .build()
        .unwrap();
    let scopes: Vec<String> = checks
        .connectors()
        .into_iter()
        .flat_map(|c| c.scopes)
        .map(|s| s.id)
        .collect();
    assert_eq!(
        scopes,
        [
            "aws/111122223333/us-east-1",
            "aws/111122223333/ap-east-1",
            "gcp/example-project/asia-east1-a",
            "gcp/example-project/asia-east1-b",
            "hids/hids/production",
        ]
    );
}

struct Client(String);

impl Client {
    async fn call(&self, m: Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut r = reqwest::Client::new()
            .request(m, format!("{}{path}", self.0))
            .bearer_auth(API_TOKEN);
        if let Some(b) = body {
            r = r.json(&b);
        }
        let r = r.send().await.unwrap();
        (r.status(), r.json().await.unwrap_or(Value::Null))
    }

    async fn get(&self, path: &str) -> Value {
        let (s, v) = self.call(Method::GET, path, None).await;
        assert_eq!(s, 200, "{path}: {v}");
        v
    }

    /// Requests the connectors sent since the server started.
    async fn requests(&self) -> u64 {
        self.get("/connectors").await["connectors"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["requests_since_start"].as_u64().unwrap())
            .sum()
    }

    async fn run(&self) -> Value {
        let scopes = json!({ "scopes": [
            "aws/111122223333/us-east-1", "hids/fixture-hids/production",
        ]});
        let (s, run) = self.call(Method::POST, "/runs", Some(scopes)).await;
        assert_eq!(s, 202, "{run}");
        let path = format!("/runs/{}", run["id"].as_str().unwrap());
        for _ in 0..200 {
            let r = self.get(&path).await;
            if r["status"] != "running" {
                return r;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("the run did not end");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_local_profile_works_offline_with_no_events() {
    // SAFETY: no other test of this binary reads this variable, and this one
    // sets it before it starts a thread that does.
    unsafe { std::env::set_var("SOC_MASTER_KEY", "ab".repeat(32)) };
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(dir.path());
    assert!(cfg.sources.is_empty());
    open_secrets(&cfg)
        .unwrap()
        .set("SOC_API_TOKEN", API_TOKEN)
        .unwrap();

    let server = start(cfg).await.unwrap();
    let root = format!("http://{}", server.addr);
    let health = reqwest::get(format!("{root}/health")).await.unwrap();
    assert_eq!(
        health.json::<Value>().await.unwrap(),
        json!({ "status": "ok" })
    );
    let c = Client(format!("{root}/api/v1"));
    // Looking at what is known reads no provider, and neither did starting.
    assert_eq!(c.get("/runs").await, json!([]));
    assert_eq!(c.get("/assets").await, json!([]));
    assert_eq!(c.requests().await, 0);

    let run = c.run().await;
    assert_eq!(run["status"], "complete", "{run}");
    assert_eq!(run["synthetic"], true);
    assert_eq!(c.get("/assets").await.as_array().unwrap().len(), 6);
    assert_eq!(c.requests().await, 4, "two pages each");
    server.stop().await;

    // The key is not on the data volume, and a restart keeps the result
    // without a request.
    assert!(!dir.path().join("master.key").exists());
    let server = start(config(dir.path())).await.unwrap();
    let c = Client(format!("http://{}/api/v1", server.addr));
    assert_eq!(c.get("/runs").await[0]["id"], run["id"]);
    assert_eq!(c.get("/assets").await.as_array().unwrap().len(), 6);
    assert_eq!(c.requests().await, 0);
    server.stop().await;
}
