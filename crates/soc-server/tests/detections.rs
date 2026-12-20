//! Sigma detections end to end: the bundled rules become alert rules at
//! startup, a CloudTrail root login in a bucket matches its rule, the rules
//! cannot be edited through the API, and turning a rule off survives a restart.

use serde_json::{Value, json};
use soc_server::{Config, start};

fn config(dir: &std::path::Path, bucket: &std::path::Path, detections: &str) -> Config {
    Config::from_toml(&format!(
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
# Rules are run by hand with /test below, so no scheduler.
[alerts]
enabled = false
settle_secs = 0
# Only Sigma rules (and decoys below).
[agents]
enabled = false
[detections]
{detections}

[[sources]]
name = "ct"
type = "object_store"
url = "file://{bucket}"
parser = "cloudtrail"
framing = "document"
poll_interval_secs = 1
"#,
        data = dir.display(),
        bucket = bucket.display()
    ))
    .unwrap()
}

async fn get(http: &reqwest::Client, url: String) -> Value {
    http.get(url).send().await.unwrap().json().await.unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn bundled_sigma_rules_run_as_managed_alert_rules() {
    let dir = tempfile::tempdir().unwrap();
    let bucket = tempfile::tempdir().unwrap();
    let now = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ");
    std::fs::write(
        bucket.path().join("root.json"),
        json!({"Records": [{
            "eventVersion": "1.08", "eventTime": now.to_string(), "eventSource": "signin.amazonaws.com",
            "eventName": "ConsoleLogin", "awsRegion": "us-east-1", "sourceIPAddress": "203.0.113.9",
            "userIdentity": {"type": "Root", "arn": "arn:aws:iam::111122223333:root", "accountId": "111122223333"},
            "eventType": "AwsConsoleSignIn", "responseElements": {"ConsoleLogin": "Success"},
            "additionalEventData": {"MFAUsed": "Yes"}, "recipientAccountId": "111122223333"
        }]})
        .to_string(),
    )
    .unwrap();

    let server = start(config(dir.path(), bucket.path(), "")).await.unwrap();
    let base = format!("http://{}/api/v1", server.addr);
    let http = reqwest::Client::new();

    let health = get(&http, format!("{base}/health")).await;
    assert_eq!(
        health["detections"]["rules"],
        // All but the quiet building blocks of correlations
        // (linux_process_start, net_vpcflow_rejected,
        // web_post_to_server_page, linux_discovery_command,
        // linux_shell_from_daemon).
        json!(soc_sigma::BUNDLED_RULES.len() - 5),
        "{health}"
    );
    assert_eq!(health["detections"]["failed"], json!([]));

    let rules = get(&http, format!("{base}/alerts/rules")).await;
    let rules = rules.as_array().expect("rule list");
    let root = rules
        .iter()
        .find(|r| r["origin"] == "sigma:bundled/aws_root_account_usage.yml")
        .expect("root rule listed");
    let id = root["id"].as_str().unwrap().to_string();
    assert_eq!(root["severity"], "high");
    // The six first-seen starter rules (ADR 0038) load, with their keys.
    let first = rules
        .iter()
        .find(|r| r["origin"] == "sigma:bundled/aws_first_iam_write_by_principal.yml")
        .expect("first-seen rule listed");
    assert_eq!(
        first["new_terms"],
        json!({"fields": ["term_useridentity_arn"], "history_days": 30})
    );
    assert_eq!(
        rules.iter().filter(|r| r["new_terms"].is_object()).count(),
        6
    );
    assert_eq!(root["enabled"], true);

    // The event is ingested, then the rule finds it.
    let mut fired = Value::Null;
    for _ in 0..50 {
        fired = http
            .post(format!("{base}/alerts/rules/{id}/test"))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if fired["would_fire"] == true {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert_eq!(fired["would_fire"], true, "{fired}");
    assert_eq!(fired["row_count"], 1, "{fired}");
    // A login with MFA is not a "console login without MFA".
    let no_mfa = rules
        .iter()
        .find(|r| r["origin"] == "sigma:bundled/aws_console_login_without_mfa.yml")
        .unwrap();
    let t: Value = http
        .post(format!(
            "{base}/alerts/rules/{}/test",
            no_mfa["id"].as_str().unwrap()
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(t["would_fire"], false, "{t}");

    // Managed rules can be switched off but not edited or deleted.
    let r = http
        .put(format!("{base}/alerts/rules/{id}"))
        .json(&json!({"name": "mine now", "sql": "SELECT 1 FROM events", "interval_secs": 300}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_client_error(), "{}", r.status());
    assert!(
        r.text()
            .await
            .unwrap()
            .contains("sigma:bundled/aws_root_account_usage.yml")
    );
    let r = http
        .delete(format!("{base}/alerts/rules/{id}"))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_client_error(), "{}", r.status());
    let r = http
        .post(format!("{base}/alerts/rules/{id}/disable"))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());
    server.stop().await;

    // After a restart the rule is still off.
    let server = start(config(dir.path(), bucket.path(), "")).await.unwrap();
    let base = format!("http://{}/api/v1", server.addr);
    let v = get(&http, format!("{base}/alerts/rules/{id}")).await;
    assert_eq!(v["enabled"], false, "{v}");
    server.stop().await;

    // Turning detections off removes them.
    let server = start(config(dir.path(), bucket.path(), "enabled = false"))
        .await
        .unwrap();
    let base = format!("http://{}/api/v1", server.addr);
    let rules = get(&http, format!("{base}/alerts/rules")).await;
    assert_eq!(rules, json!([]));
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_decoy_key_in_any_event_alerts() {
    let dir = tempfile::tempdir().unwrap();
    let bucket = tempfile::tempdir().unwrap();
    let now = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ");
    std::fs::write(
        bucket.path().join("key.json"),
        json!({"Records": [{
            "eventVersion": "1.08", "eventTime": now.to_string(), "eventSource": "sts.amazonaws.com",
            "eventName": "GetCallerIdentity", "awsRegion": "us-east-1", "sourceIPAddress": "198.51.100.7",
            "userIdentity": {"type": "IAMUser", "userName": "backup", "accessKeyId": "AKIA2E0A8F3B244C9986",
                             "accountId": "111122223333"},
            "recipientAccountId": "111122223333"
        }]})
        .to_string(),
    )
    .unwrap();
    let decoys = "enabled = false\n\n[decoys]\n[[decoys.items]]\nname = \"backup key\"\nkind = \"text\"\n\
                  value = \"akia2e0a8f3b244c9986\"\nnote = \"in /srv/app/.env on web01\"\n\
                  [[decoys.items]]\nname = \"old vault\"\nkind = \"ip\"\nvalue = \"10.0.9.9\"\n";
    let server = start(config(dir.path(), bucket.path(), decoys))
        .await
        .unwrap();
    let base = format!("http://{}/api/v1", server.addr);
    let http = reqwest::Client::new();
    let health = get(&http, format!("{base}/health")).await;
    assert_eq!(health["decoys"]["rules"], 2, "{health}");
    let rules = get(&http, format!("{base}/alerts/rules")).await;
    let rule = |origin: &str| {
        rules
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["origin"] == origin)
            .unwrap_or_else(|| panic!("{origin} listed"))
            .clone()
    };
    let key = rule("decoy:backup key");
    assert_eq!(key["severity"], "critical");
    let fire = |id: String| {
        let http = http.clone();
        let base = base.clone();
        async move {
            http.post(format!("{base}/alerts/rules/{id}/test"))
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap()
        }
    };
    let mut fired = Value::Null;
    for _ in 0..50 {
        fired = fire(key["id"].as_str().unwrap().to_string()).await;
        if fired["would_fire"] == true {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    }
    assert_eq!(fired["would_fire"], true, "{fired}");
    // The address decoy is not in the event.
    let ip = fire(rule("decoy:old vault")["id"].as_str().unwrap().to_string()).await;
    assert_eq!(ip["would_fire"], false, "{ip}");
    // Decoy rules are changed in the config, not through the API.
    let r = http
        .put(format!(
            "{base}/alerts/rules/{}",
            key["id"].as_str().unwrap()
        ))
        .json(&json!({"name": "x", "sql": "SELECT 1"}))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_client_error(), "{}", r.status());
    // Nor switched off: a silenced decoy looks just like quiet.
    let r = http
        .post(format!(
            "{base}/alerts/rules/{}/disable",
            key["id"].as_str().unwrap()
        ))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_client_error(), "{}", r.status());
    server.stop().await;

    // A decoy naming a channel that does not exist stops the server.
    let bad = decoys.replacen("[decoys]\n", "[decoys]\nchannels = [\"nowhere\"]\n", 1);
    let e = start(config(dir.path(), bucket.path(), &bad))
        .await
        .err()
        .expect("refused");
    assert!(format!("{e:#}").contains("nowhere"), "{e:#}");
}
