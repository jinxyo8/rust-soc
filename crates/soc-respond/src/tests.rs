use async_trait::async_trait;
use soc_notify::{Notifier, NotifyError};

use super::*;

/// A channel that records what it was sent.
#[derive(Default)]
struct Recorder {
    sent: Mutex<Vec<Alert>>,
}

#[async_trait]
impl Notifier for Recorder {
    fn name(&self) -> &str {
        "soc-webhook"
    }
    fn kind(&self) -> &'static str {
        "webhook"
    }
    async fn send(&self, a: &Alert) -> std::result::Result<(), NotifyError> {
        self.sent.lock().unwrap().push(a.clone());
        Ok(())
    }
}

fn alert(id: &str, rule: &str, severity: Severity, ago_secs: i64) -> HistoryEntry {
    let t = Utc::now() - chrono::Duration::seconds(ago_secs);
    HistoryEntry {
        alert: Alert {
            id: id.into(),
            rule_id: format!("rule-{rule}"),
            rule_name: rule.into(),
            severity,
            description: None,
            fired_at: t,
            window_from: t,
            window_to: t,
            row_count: 2,
            truncated: false,
            columns: vec![],
            rows: vec![],
            sql: "SELECT 1".into(),
        },
        deliveries: vec![],
    }
}

/// The same playbooks as in a `[[playbooks]]` config.
fn playbooks() -> Vec<Playbook> {
    serde_json::from_value(serde_json::json!([
        { "name": "root-response", "description": "Open a case and tell the on-call channel",
          "when": { "rule_name_contains": "root", "min_severity": "high" },
          "steps": [
            { "action": "open_case", "title": "Root use: {rule_name}" },
            { "action": "case_comment", "text": "{row_count} matching events; check with the account owner." },
            { "action": "notify", "channel": "soc-webhook" } ] },
        { "name": "manual-notify", "steps": [ { "action": "notify", "channel": "soc-webhook" } ] }
    ]))
    .unwrap()
}

fn setup() -> (Responder, AlertHistory, CaseService, Arc<Recorder>) {
    let history = AlertHistory::in_memory();
    let cases = CaseService::in_memory(history.clone());
    let rec = Arc::new(Recorder::default());
    let mut channels = Channels::default();
    channels.insert(rec.clone());
    let r = Responder::new(playbooks(), channels, cases.clone(), history.clone(), None)
        .unwrap()
        .with_retry(RetryPolicy {
            attempts: 1,
            first_backoff: Duration::from_millis(1),
        });
    (r, history, cases, rec)
}

#[test]
fn playbooks_are_checked() {
    let bad_channel = vec![Playbook {
        name: "x".into(),
        description: None,
        when: None,
        steps: vec![Step::Notify {
            channel: "nope".into(),
        }],
    }];
    let e = Responder::new(
        bad_channel,
        Channels::default(),
        CaseService::in_memory(AlertHistory::in_memory()),
        AlertHistory::in_memory(),
        None,
    );
    assert!(
        e.err()
            .unwrap()
            .to_string()
            .contains("no notification channel named `nope`")
    );
    let empty = vec![Playbook {
        name: "x".into(),
        description: None,
        when: None,
        steps: vec![],
    }];
    let e = Responder::new(
        empty,
        Channels::default(),
        CaseService::in_memory(AlertHistory::in_memory()),
        AlertHistory::in_memory(),
        None,
    );
    assert!(e.err().unwrap().to_string().contains("no steps"));
    let unknown = serde_json::from_value::<Step>(
        serde_json::json!({"action": "disable_user", "user": "bob"}),
    );
    assert!(unknown.is_err(), "only the three actions exist");
}

#[tokio::test]
async fn matching_alerts_are_proposed_once_and_run_only_when_approved() {
    let (r, history, cases, rec) = setup();
    history
        .append(&alert(
            "old",
            "AWS Root Account Used",
            Severity::Critical,
            600,
        ))
        .unwrap();
    // The first scan only notes where history ends.
    assert!(r.scan().unwrap().is_empty());
    history
        .append(&alert("a1", "AWS Root Account Used", Severity::High, 0))
        .unwrap();
    history
        .append(&alert("a2", "AWS Root Account Used", Severity::Low, 0))
        .unwrap();
    history
        .append(&alert("a3", "Web Scanner", Severity::Critical, 0))
        .unwrap();
    let proposed = r.scan().unwrap();
    assert_eq!(proposed.len(), 1, "{proposed:?}");
    let run = &proposed[0];
    assert_eq!(
        (run.alert_id.as_str(), run.playbook.as_str(), run.status),
        ("a1", "root-response", RunStatus::Pending)
    );
    assert_eq!(run.plan[0], "open a case: Root use: AWS Root Account Used");
    assert!(r.scan().unwrap().is_empty(), "each alert is matched once");
    // Nothing has happened yet.
    assert!(rec.sent.lock().unwrap().is_empty());
    assert!(cases.alert("a1").unwrap().triage.case_id.is_none());
    assert_eq!(r.pending_count(), 1);

    let done = r.approve(&run.id, "ann").await.unwrap();
    assert_eq!(done.status, RunStatus::Done, "{:?}", done.results);
    assert_eq!(done.decided_by.as_deref(), Some("ann"));
    assert_eq!(done.results.len(), 3);
    let case_id = cases.alert("a1").unwrap().triage.case_id.unwrap();
    let case = cases.case(&case_id).unwrap();
    assert_eq!(case.title, "Root use: AWS Root Account Used");
    assert_eq!(case.created_by, "ann");
    assert!(case.timeline.iter().any(|e| matches!(&e.event, soc_cases::CaseEvent::Comment { text } if text.starts_with("[playbook root-response] 2 matching events"))));
    let sent = rec.sent.lock().unwrap().clone();
    assert_eq!(sent.len(), 1);
    assert!(
        sent[0]
            .description
            .as_deref()
            .unwrap()
            .starts_with("Playbook root-response (approved by ann)")
    );
    // A run is never run twice.
    assert!(matches!(
        r.approve(&run.id, "bo").await,
        Err(RespondError::Conflict(_))
    ));
    assert_eq!(r.pending_count(), 0);
}

#[tokio::test]
async fn failures_stop_the_run_and_rejections_are_kept() {
    let (r, history, cases, rec) = setup();
    history
        .append(&alert("a1", "Anything", Severity::Low, 0))
        .unwrap();
    // A comment needs a case: this playbook fails at its first step.
    let p = Playbook {
        name: "comment-only".into(),
        description: None,
        when: None,
        steps: vec![
            Step::CaseComment { text: "x".into() },
            Step::Notify {
                channel: "soc-webhook".into(),
            },
        ],
    };
    let mut channels = Channels::default();
    channels.insert(rec.clone());
    let r2 = Responder::new(vec![p], channels, cases.clone(), history.clone(), None).unwrap();
    let run = r2.propose("a1", "comment-only", "ann").unwrap();
    let out = r2.approve(&run.id, "ann").await.unwrap();
    assert_eq!(out.status, RunStatus::Failed);
    assert_eq!(out.results.len(), 1, "later steps did not run");
    assert!(out.results[0].detail.contains("in no case"));
    assert!(rec.sent.lock().unwrap().is_empty());

    // Manual proposals, duplicates and rejection.
    let run = r.propose("a1", "manual-notify", "bo").unwrap();
    assert_eq!(run.proposed_by, "bo");
    assert!(matches!(
        r.propose("a1", "manual-notify", "bo"),
        Err(RespondError::Conflict(_))
    ));
    assert!(matches!(
        r.propose("a1", "nope", "bo"),
        Err(RespondError::NotFound(_))
    ));
    assert!(matches!(
        r.propose("zz", "manual-notify", "bo"),
        Err(RespondError::NotFound(_))
    ));
    let rej = r
        .reject(&run.id, "ann", Some(" not needed ".into()))
        .unwrap();
    assert_eq!(
        (rej.status, rej.reason.as_deref()),
        (RunStatus::Rejected, Some("not needed"))
    );
    assert!(matches!(
        r.approve(&run.id, "ann").await,
        Err(RespondError::Conflict(_))
    ));
    assert!(rec.sent.lock().unwrap().is_empty());
    assert_eq!(
        r.runs(&RunFilter {
            status: Some(RunStatus::Rejected),
            limit: 10,
            ..Default::default()
        })
        .len(),
        1
    );
}

#[tokio::test]
async fn state_survives_restart_and_interrupted_runs_are_marked() {
    let dir = tempfile::tempdir().unwrap();
    let history = AlertHistory::in_memory();
    history
        .append(&alert("a1", "Root", Severity::High, 0))
        .unwrap();
    let cases = CaseService::in_memory(history.clone());
    let rec = Arc::new(Recorder::default());
    let mut channels = Channels::default();
    channels.insert(rec.clone());
    let r = Responder::new(
        playbooks(),
        channels.clone(),
        cases.clone(),
        history.clone(),
        Some(dir.path()),
    )
    .unwrap();
    let run = r.propose("a1", "manual-notify", "ann").unwrap();
    // Pretend the server stopped halfway through a run.
    r.db.update(|db| {
        db.runs[0].status = RunStatus::Running;
        Ok::<_, RespondError>(())
    })
    .unwrap()
    .unwrap();
    let r = Responder::new(playbooks(), channels, cases, history, Some(dir.path())).unwrap();
    let got = r.run(&run.id).unwrap();
    assert_eq!(got.status, RunStatus::Failed);
    assert!(
        got.results
            .last()
            .unwrap()
            .detail
            .contains("server stopped")
    );
}

#[test]
fn templates_fill_in_alert_fields() {
    let a = alert("a9", "Rule X", Severity::Critical, 0).alert;
    assert_eq!(
        fill("{rule_name}/{severity}/{alert_id}/{row_count}", &a),
        "Rule X/critical/a9/2"
    );
}

#[test]
fn a_fresh_install_proposes_for_its_first_alert() {
    let (r, history, _, _) = setup();
    // No history at all when the server starts.
    assert!(r.scan().unwrap().is_empty());
    history
        .append(&alert("first", "Root", Severity::High, 0))
        .unwrap();
    let proposed = r.scan().unwrap();
    assert_eq!(proposed.len(), 1, "the first alert after start is matched");
}
