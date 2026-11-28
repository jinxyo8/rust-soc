//! `[[actions]]` from config: the playbooks' `run` steps are checked at
//! start, and the plan shows the program.

use serde_json::Value;
use soc_server::{Config, start};

fn config(dir: &std::path::Path, actions: &str) -> Config {
    Config::from_toml(&format!(
        r#"
data_dir = "{data}"
[api]
listen = "127.0.0.1:0"
token_env = "SOC_TEST_TOKEN_UNSET"
[wal]
sync = false
[detections]
enabled = false

[[playbooks]]
name = "block"
steps = [{{ action = "run", name = "block_ip", params = {{ rule = "{{rule_name}}" }} }}]
{actions}
"#,
        data = dir.display()
    ))
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn run_steps_must_name_a_listed_action() {
    let dir = tempfile::tempdir().unwrap();
    let err = match start(config(dir.path(), "")).await {
        Ok(_) => panic!("started with a run step naming no action"),
        Err(e) => format!("{e:#}"),
    };
    assert!(
        err.contains("checking [[actions]]") && err.contains("block_ip"),
        "{err}"
    );

    let dir = tempfile::tempdir().unwrap();
    let server = start(config(
        dir.path(),
        r#"
[[actions]]
name = "block_ip"
command = ["python3", "content/actions/example_block_ip.py"]
timeout_secs = 30
secrets = ["FIREWALL_TOKEN"]
"#,
    ))
    .await
    .unwrap();
    let base = format!("http://{}", server.addr);
    let p: Value = reqwest::get(format!("{base}/api/v1/playbooks"))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(p[0]["steps"][0]["action"], "run", "{p}");
    assert_eq!(p[0]["steps"][0]["name"], "block_ip");
    server.stop().await;
}
