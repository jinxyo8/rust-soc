//! Lua add-ons from config: a Lua parser, a built-in parser with a Lua
//! transform, config mistakes, and events going through an HTTP source.

use std::time::Duration;

use serde_json::{Value, json};
use soc_server::{Config, build_registry, start};

const SCRIPTS: &str = r#"
[[scripts]]
name = "kv"
source = '''
function parse(record, data)
  local user = string.match(record, "user=(%S+)")
  if user == nil then return nil end
  return { class_uid = 3002, activity_id = 1, actor_user_name = user, message = record }
end
'''

[[scripts]]
name = "tag_admins"
time_ms = 50
memory_mb = 8
source = '''
function transform(e)
  if e.actor_user_name == "healthcheck" then return nil end
  if e.actor_user_name == "root" then e.severity_id = 4 end
  return e
end
'''

[[parsers]]
name = "kv_auth"
script = "kv"
source_type = "app:kv"

[[parsers]]
name = "json_tagged"
base = "json"
transforms = ["tag_admins"]

[[parsers]]
name = "kv_tagged"
base = "kv_auth"
transforms = ["tag_admins"]
"#;

fn cfg(extra: &str) -> Config {
    Config::from_toml(&format!(
        "data_dir = \"/tmp/unused\"\n[api]\nlisten = \"127.0.0.1:0\"\n{extra}"
    ))
    .unwrap()
}

#[test]
fn lua_parsers_and_transforms_from_config() {
    let r = build_registry(&cfg(SCRIPTS)).unwrap();
    let p = r.parsers();
    let e = &p
        .get("kv_auth")
        .unwrap()
        .parse("s", "ok user=alice")
        .unwrap()[0];
    assert_eq!(e.actor_user_name.as_deref(), Some("alice"));
    assert_eq!(e.source_type, "app:kv");

    let json = p.get("json_tagged").unwrap();
    assert_eq!(
        json.source_type(),
        "json",
        "a transformed parser keeps its base's type"
    );
    let e = &json.parse("s", r#"{"user":"root"}"#).unwrap()[0];
    assert_eq!(e.severity_id, 4);
    assert!(
        json.parse("s", r#"{"user":"healthcheck"}"#)
            .unwrap()
            .is_empty()
    );

    let e = &p.get("kv_tagged").unwrap().parse("s", "user=root").unwrap()[0];
    assert_eq!((e.severity_id, e.source_type.as_str()), (4, "app:kv"));
}

#[test]
fn config_mistakes_are_named() {
    let err = |extra: &str| build_registry(&cfg(extra)).err().unwrap().to_string();
    let s = "[[scripts]]\nname = \"t\"\nsource = 'function transform(e) return e end'\n";
    assert!(err(&format!("{s}[[parsers]]\nname = \"p\"\nscript = \"t\"")).contains("no `parse`"));
    assert!(
        err("[[parsers]]\nname = \"p\"\nscript = \"nope\"")
            .contains("no [[scripts]] entry named `nope`")
    );
    assert!(err("[[parsers]]\nname = \"p\"\nbase = \"nope\"").contains("no parser named `nope`"));
    assert!(
        err("[[parsers]]\nname = \"p\"\nbase = \"json\"\nsource = \".a = 1\"")
            .contains("exactly one")
    );
    assert!(
        err("[[parsers]]\nname = \"p\"\nbase = \"json\"\nsource_type = \"x\"")
            .contains("base parser")
    );
    assert!(err(&format!("{s}{s}")).contains("used twice"));
    assert!(
        err("[[scripts]]\nname = \"bad\"\nsource = 'function parse(r) return {'")
            .contains("script bad")
    );
    let with = |line: &str| s.replace("name = \"t\"", &format!("name = \"t\"\n{line}"));
    assert!(err(&with("time_ms = 5000")).contains("time_ms must be 1 to 1000"));
    assert!(err(&with("memory_mb = 0")).contains("memory_mb must be 1 to 256"));
    assert!(
        err(&format!(
            "{s}[[parsers]]\nname = \"p\"\nbase = \"json\"\ntransforms = [\"nope\"]"
        ))
        .contains("`nope`")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn events_go_through_a_transformed_http_source() {
    let dir = tempfile::tempdir().unwrap();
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
[detections]
enabled = false

[[sources]]
name = "app"
type = "http"
parser = "json_tagged"
{SCRIPTS}
"#,
        data = dir.path().display()
    ))
    .unwrap();
    let server = start(cfg).await.unwrap();
    let base = format!("http://{}", server.addr);
    let http = reqwest::Client::new();
    let now = chrono::Utc::now().to_rfc3339();
    let body = [
        json!({"time": now, "user": "root", "message": "a"}),
        json!({"time": now, "user": "healthcheck", "message": "b"}),
        json!({"time": now, "user": "alice", "message": "c"}),
    ]
    .iter()
    .map(|v| v.to_string() + "\n")
    .collect::<String>();
    let r = http
        .post(format!("{base}/api/v1/ingest/app"))
        .body(body)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    let sql = "SELECT actor_user_name, severity_id FROM events \
               WHERE time > now() - INTERVAL '1 hour' ORDER BY actor_user_name";
    let mut rows = Value::Null;
    for _ in 0..100 {
        let v: Value = http
            .post(format!("{base}/api/v1/query"))
            .json(&json!({ "sql": sql }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        rows = v["rows"].clone();
        if rows.as_array().is_some_and(|r| r.len() == 2) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        rows,
        json!([["alice", 1], ["root", 4]]),
        "healthcheck dropped, root raised"
    );
    server.stop().await;
}
