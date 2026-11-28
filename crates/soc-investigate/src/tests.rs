use std::collections::VecDeque;
use std::sync::Mutex;

use async_trait::async_trait;
use chrono::Duration;
use soc_ai::NoAudit;
use soc_schema::Event;
use soc_store::Store;

use super::*;

/// Replies from a list and keeps every prompt it was sent.
struct Scripted {
    replies: Mutex<VecDeque<String>>,
    seen: Mutex<Vec<Prompt>>,
}

impl Scripted {
    fn new(replies: &[&str]) -> Arc<Self> {
        Arc::new(Self {
            replies: Mutex::new(replies.iter().map(|r| r.to_string()).collect()),
            seen: Mutex::default(),
        })
    }
    fn all_sent(&self) -> String {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .flat_map(|p| p.messages.iter())
            .map(|m| m.content.clone())
            .collect::<Vec<_>>()
            .join("\n")
    }
    fn last_user(&self) -> String {
        let seen = self.seen.lock().unwrap();
        seen.last()
            .unwrap()
            .messages
            .last()
            .unwrap()
            .content
            .clone()
    }
}

#[async_trait]
impl LlmProvider for Scripted {
    fn name(&self) -> String {
        "scripted".into()
    }
    async fn complete(&self, req: Prompt) -> soc_ai::Result<String> {
        self.seen.lock().unwrap().push(req);
        Ok(self
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| "I am not sure.".into()))
    }
}

async fn engine() -> (QueryEngine, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(soc_store::local::LocalStore::new(dir.path().join("store")));
    store.init().await.unwrap();
    let now = Utc::now();
    let mut events = Vec::new();
    for (i, (user, op)) in [
        ("root", "ConsoleLogin"),
        ("root", "CreateAccessKey"),
        ("root", "StopLogging"),
        ("alice", "ListBuckets"),
    ]
    .iter()
    .enumerate()
    {
        let mut e = Event::new(now - Duration::minutes(i as i64), "t", "aws:cloudtrail");
        e.actor_user_name = Some(user.to_string());
        e.api_operation = Some(op.to_string());
        e.src_endpoint_ip = Some(
            if *user == "root" {
                "203.0.113.9"
            } else {
                "10.1.2.3"
            }
            .into(),
        );
        e.message = Some(format!("{op} by {user}"));
        events.push(e);
    }
    store
        .write(soc_schema::to_record_batch(&events).unwrap())
        .await
        .unwrap();
    (QueryEngine::new(store, Default::default()), dir)
}

const BRIEF: &str = "Alert: AWS Root Account Used. Source IP 203.0.113.9, account 111122223333.";

#[tokio::test]
async fn investigates_step_by_step_with_masking() {
    let (engine, _dir) = engine().await;
    let model = Scripted::new(&[
        // The model only knows the placeholder.
        "```json\n{\"action\": \"query\", \"reason\": \"What did IP_1 do?\", \"pipe\": \"src=IP_1 | stats count by api_operation | sort api_operation\"}\n```",
        "{\"action\": \"query\", \"reason\": \"bad one\", \"sql\": \"SELECT * FROM events\"}",
        "Sure! {\"action\": \"finish\", \"summary\": \"Root signed in from IP_1, created an access key and stopped CloudTrail logging.\", \
         \"verdict\": \"true_positive\", \"confidence\": \"high\", \"findings\": [\"StopLogging from IP_1\"], \"next_steps\": [\"Disable the new key\"]}",
    ]);
    let inv = Investigator::new(model.clone(), Arc::new(NoAudit), Options::default())
        .investigate("AWS Root Account Used", BRIEF, &engine, Some("ann"))
        .await;
    assert!(inv.finished, "{inv:?}");
    assert_eq!(inv.verdict, Verdict::TruePositive);
    assert_eq!(inv.confidence, Confidence::High);
    assert_eq!(inv.steps.len(), 2);
    // The query ran with the real IP, and found root's three actions.
    assert_eq!(
        inv.steps[0].query,
        "src=203.0.113.9 | stats count by api_operation | sort api_operation"
    );
    assert_eq!(inv.steps[0].rows, 3);
    assert!(
        inv.steps[0]
            .sql
            .as_deref()
            .unwrap()
            .contains("'203.0.113.9'")
    );
    // The bad query failed the checks and the model was told why.
    assert!(
        inv.steps[1]
            .error
            .as_deref()
            .unwrap()
            .contains("time range"),
        "{:?}",
        inv.steps[1]
    );
    // Real values never reached the model; the report has them back.
    let sent = model.all_sent();
    assert!(
        !sent.contains("203.0.113.9") && !sent.contains("111122223333"),
        "leaked: {sent}"
    );
    assert!(sent.contains("IP_1") && sent.contains("ACCOUNT_1"));
    assert!(
        sent.contains("StopLogging"),
        "the model saw the result rows"
    );
    assert!(sent.contains("Query 2 failed"));
    assert_eq!(
        inv.summary,
        "Root signed in from 203.0.113.9, created an access key and stopped CloudTrail logging."
    );
    assert_eq!(inv.findings, vec!["StopLogging from 203.0.113.9"]);
    let report = inv.report("ann");
    assert!(
        report.contains("true positive")
            && report.contains("requested by ann")
            && report.contains("1. [pipe] src=203.0.113.9")
    );
}

#[tokio::test]
async fn step_limit_and_bad_replies_end_the_run() {
    let (engine, _dir) = engine().await;
    let q = "{\"action\": \"query\", \"reason\": \"more\", \"pipe\": \"* | stats count\"}";
    // Two steps allowed; the model keeps querying, is told to finish, and does not.
    let model = Scripted::new(&[q, q, q, q, q, q, q, q, q, q, q, q, q, q]);
    let opts = Options {
        max_steps: 2,
        ..Default::default()
    };
    let inv = Investigator::new(model.clone(), Arc::new(NoAudit), opts)
        .investigate("x", "brief", &engine, None)
        .await;
    assert!(!inv.finished);
    assert_eq!(inv.steps.len(), 2, "no queries run past the limit");
    assert_eq!(inv.verdict, Verdict::Unknown);
    assert!(model.all_sent().contains("You have used all your queries"));
    assert!(inv.report("bo").contains("stopped before finishing"));

    // A model that never uses the protocol gives up after three tries.
    let model = Scripted::new(&["hello", "still no json", "nope"]);
    let inv = Investigator::new(model.clone(), Arc::new(NoAudit), Options::default())
        .investigate("x", "brief", &engine, None)
        .await;
    assert!(!inv.finished && inv.steps.is_empty());
    assert!(inv.summary.contains("JSON protocol"), "{}", inv.summary);
    assert!(model.last_user().contains("Reply with one JSON object"));
}

#[tokio::test]
async fn masking_is_off_for_local_models() {
    struct Local(Arc<Scripted>);
    #[async_trait]
    impl LlmProvider for Local {
        fn name(&self) -> String {
            "local".into()
        }
        fn is_external(&self) -> bool {
            false
        }
        async fn complete(&self, req: Prompt) -> soc_ai::Result<String> {
            self.0.complete(req).await
        }
    }
    let (engine, _dir) = engine().await;
    let inner = Scripted::new(&[
        "{\"action\": \"finish\", \"summary\": \"ok\", \"verdict\": \"unknown\", \"confidence\": \"low\"}",
    ]);
    let inv = Investigator::new(
        Arc::new(Local(inner.clone())),
        Arc::new(NoAudit),
        Options::default(),
    )
    .investigate("x", BRIEF, &engine, None)
    .await;
    assert!(!inv.masked && inv.finished);
    assert!(inner.all_sent().contains("203.0.113.9"));
}

#[test]
fn briefs_carry_the_alert() {
    let now = Utc::now();
    let a = soc_notify::Alert {
        id: "a1".into(),
        rule_id: "r".into(),
        rule_name: "AWS Root Account Used".into(),
        severity: soc_notify::Severity::High,
        description: Some("Root used".into()),
        fired_at: now,
        window_from: now,
        window_to: now,
        row_count: 1,
        truncated: false,
        columns: vec!["src_endpoint_ip".into()],
        rows: vec![vec![serde_json::json!("203.0.113.9")]],
        sql: "SELECT 1".into(),
    };
    let b = alert_brief(&a, &["checked with ops".into()]);
    assert!(
        b.contains("AWS Root Account Used")
            && b.contains("[\"203.0.113.9\"]")
            && b.contains("Analyst note: checked with ops")
    );
    let c = case_brief("Root use", "desc", &[a.clone(), a], &["comment".into()]);
    assert!(c.contains("Alert 2 of 2") && c.contains("Analyst comment: comment"));
}
