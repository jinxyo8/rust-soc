//! `[[mcp.servers]]` and `mcp` sources from config: mistakes stop the
//! server, and a source reads a server's tool into the store.

use std::time::Duration;

use serde_json::{Value, json};
use soc_server::{Config, start};

/// A stdio MCP server in sh, of the 2025 kind: it answers `initialize`,
/// lists one read-only tool, and returns one Cloud Logging entry (time
/// from `$TS`) whatever the range, as Cloud Logging's tool would in text.
const FAKE: &str = r#"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"server/discover"'*) printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"Method not found"}}\n' "$id" ;;
    *'"method":"initialize"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-11-25","capabilities":{}}}\n' "$id" ;;
    *'"method":"tools/list"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"list_log_entries","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}]}}\n' "$id" ;;
    *'"method":"tools/call"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"{\\"entries\\":[{\\"insertId\\":\\"i1\\",\\"timestamp\\":\\"%s\\",\\"logName\\":\\"projects/p1/logs/cloudaudit.googleapis.com%%2Factivity\\",\\"resource\\":{\\"labels\\":{\\"project_id\\":\\"p1\\"}},\\"protoPayload\\":{\\"serviceName\\":\\"iam.googleapis.com\\",\\"methodName\\":\\"google.iam.admin.v1.CreateServiceAccountKey\\",\\"authenticationInfo\\":{\\"principalEmail\\":\\"ops@example.com\\"}}}]}"}]}}\n' "$id" "$TS" ;;
  esac
done
"#;

fn config(dir: &std::path::Path, extra: &str) -> Result<Config, String> {
    let ts = (chrono::Utc::now() - chrono::Duration::minutes(30))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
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

[[mcp.servers]]
name = "gcp"
command = "sh"
args = ["-c", '''{FAKE}''']
env = {{ TS = "{ts}" }}
tools = ["list_log_entries"]
agent_tools = ["list_log_entries"]
{extra}
"#,
        data = dir.display()
    ))
    .map_err(|e| format!("{e:#}"))
}

const SOURCE: &str = r#"
[[sources]]
name = "gcp-audit"
type = "mcp"
server = "gcp"
tool = "list_log_entries"
parser = "gcp_audit"
records = "/entries"
id = "/insertId"
lookback_hours = 2
[sources.arguments]
resourceNames = ["projects/p1"]
filter = 'timestamp>="{from}" AND timestamp<"{to}"'
"#;

async fn start_err(cfg: Config) -> String {
    match start(cfg).await {
        Ok(_) => panic!("started with a bad [mcp] or source"),
        Err(e) => format!("{e:#}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn mistakes_stop_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let e = start_err(
        config(
            dir.path(),
            "[[mcp.servers]]\nname = \"x\"\nurl = \"http://example.com/mcp\"\ntools = [\"t\"]",
        )
        .unwrap(),
    )
    .await;
    assert!(e.contains("[mcp]") && e.contains("https"), "{e}");
    let e = start_err(
        config(
            dir.path(),
            &SOURCE.replace("server = \"gcp\"", "server = \"aws\""),
        )
        .unwrap(),
    )
    .await;
    assert!(e.contains("no [[mcp.servers]] entry named \"aws\""), "{e}");
    let e = start_err(
        config(
            dir.path(),
            &SOURCE.replace("tool = \"list_log_entries\"", "tool = \"delete_sink\""),
        )
        .unwrap(),
    )
    .await;
    assert!(e.contains("not in the `tools`"), "{e}");
    // A misspelled key is named, not ignored.
    let e = config(dir.path(), "[mcp]\nserver = []").unwrap_err();
    assert!(e.contains("server"), "{e}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_source_reads_a_tool_into_the_store_once() {
    let dir = tempfile::tempdir().unwrap();
    let server = start(config(dir.path(), SOURCE).unwrap()).await.unwrap();
    let base = format!("http://{}", server.addr);
    let http = reqwest::Client::new();
    let mut events = Value::Null;
    for _ in 0..100 {
        let health: Value = http
            .get(format!("{base}/api/v1/health"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        events = health["sources"]["gcp-audit"]["events"].clone();
        if events == json!(1) && health["wal"]["backlog"] == json!(0) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    // Every window returned the same entry; its id stored it once.
    assert_eq!(events, json!(1));
    let v: Value = http
        .post(format!("{base}/api/v1/query"))
        .json(&json!({"sql": "SELECT api_operation, cloud_account_uid FROM events WHERE time > now() - INTERVAL '1 day'"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        v["rows"],
        json!([["google.iam.admin.v1.CreateServiceAccountKey", "p1"]]),
        "{v}"
    );
    server.stop().await;
}
