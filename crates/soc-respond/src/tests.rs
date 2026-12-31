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
            ..Default::default()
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
        steps: vec![
            Step::Notify {
                channel: "nope".into(),
            }
            .into(),
        ],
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
            Step::CaseComment { text: "x".into() }.into(),
            Step::Notify {
                channel: "soc-webhook".into(),
            }
            .into(),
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
    let old = r.propose("a1", "manual-notify", "ann").unwrap();
    let run = r.propose("a1", "root-response", "ann").unwrap();
    // Pretend the server stopped halfway through both; an earlier version
    // did not save which step it was at.
    r.db.update(|db| {
        for run in &mut db.runs {
            run.status = RunStatus::Running;
        }
        Ok::<_, RespondError>(())
    })
    .unwrap()
    .unwrap();
    let opened = result("open a case", true, "opened case c1".into());
    r.starting(&run.id, "comment on the case", &[opened])
        .unwrap();
    let r = Responder::new(playbooks(), channels, cases, history, Some(dir.path())).unwrap();
    for (id, step, results) in [(&old.id, "run", 1), (&run.id, "comment on the case", 2)] {
        let got = r.run(id).unwrap();
        assert_eq!((got.status, got.doing), (RunStatus::Unknown, None));
        assert_eq!(got.results.len(), results);
        let last = got.results.last().unwrap();
        assert_eq!(
            (last.step.as_str(), last.ok, last.unknown),
            (step, false, true)
        );
        assert!(last.detail.contains("server stopped"), "{}", last.detail);
    }
}

#[tokio::test]
async fn a_check_is_answered_only_by_a_playbook_that_names_it() {
    let (_, history, cases, _) = setup();
    let p: Vec<Playbook> = serde_json::from_value(serde_json::json!([
        { "name": "any-high", "when": { "min_severity": "low" }, "steps": [{ "action": "open_case" }] },
        { "name": "exposed", "when": { "rule_ids": ["check:CLOUD-002"], "min_severity": "medium" },
          "steps": [{ "action": "open_case" }] }
    ]))
    .unwrap();
    let r = Responder::new(p, Channels::default(), cases, history.clone(), None).unwrap();
    r.scan().unwrap();
    let check = |id: &str, check: &str, s: Severity| {
        let mut e = alert(id, "A check", s, 0);
        e.alert.rule_id = format!("check:{check}");
        history.append(&e).unwrap();
        e.alert
    };
    assert!(
        r.offer(&check("c1", "HIDS-001", Severity::High))
            .unwrap()
            .is_empty()
    );
    assert!(
        r.offer(&check("c2", "CLOUD-002", Severity::Low))
            .unwrap()
            .is_empty(),
        "the other conditions still hold"
    );
    let a = check("c3", "CLOUD-002", Severity::High);
    let new = r.offer(&a).unwrap();
    assert_eq!(new.len(), 1);
    assert_eq!(
        (new[0].playbook.as_str(), new[0].proposed_by.as_str()),
        ("exposed", "auto")
    );
    assert_eq!(new[0].status, RunStatus::Pending, "it waits like any other");
    // Once for an alert, whatever was decided, and scans add nothing.
    assert!(r.offer(&a).unwrap().is_empty());
    r.reject(&new[0].id, "ann", None).unwrap();
    assert!(r.offer(&a).unwrap().is_empty());
    assert!(r.scan().unwrap().is_empty());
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

/// A channel that takes a while, like a webhook with retries.
struct Slow(Arc<Recorder>);

#[async_trait]
impl Notifier for Slow {
    fn name(&self) -> &str {
        "soc-webhook"
    }
    fn kind(&self) -> &'static str {
        "webhook"
    }
    async fn send(&self, a: &Alert) -> std::result::Result<(), NotifyError> {
        tokio::time::sleep(Duration::from_millis(200)).await;
        self.0.send(a).await
    }
}

#[tokio::test]
async fn an_approved_run_finishes_and_is_audited_even_if_the_caller_goes_away() {
    let history = AlertHistory::in_memory();
    history
        .append(&alert("a1", "Root", Severity::High, 0))
        .unwrap();
    let rec = Arc::new(Recorder::default());
    let mut channels = Channels::default();
    channels.insert(Arc::new(Slow(rec.clone())));
    let audited = Arc::new(Mutex::new(Vec::new()));
    let r = Responder::new(
        playbooks(),
        channels,
        CaseService::in_memory(history.clone()),
        history,
        None,
    )
    .unwrap()
    .on_finished({
        let audited = audited.clone();
        move |run| audited.lock().unwrap().push((run.id.clone(), run.status))
    });
    let run = r.propose("a1", "manual-notify", "ann").unwrap();
    // The caller (an HTTP request) is dropped while the step runs.
    let r2 = r.clone();
    let id = run.id.clone();
    let caller = tokio::spawn(async move { r2.approve(&id, "ann").await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    caller.abort();
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(rec.sent.lock().unwrap().len(), 1, "the step finished");
    assert_eq!(r.run(&run.id).unwrap().status, RunStatus::Done);
    assert_eq!(
        audited.lock().unwrap().clone(),
        vec![(run.id.clone(), RunStatus::Done)],
        "audited once"
    );
}

#[test]
fn pruning_keeps_running_runs_and_results_are_never_lost() {
    let (r, history, _, _) = setup();
    history
        .append(&alert("a1", "Root", Severity::High, 0))
        .unwrap();
    let running = r.propose("a1", "manual-notify", "ann").unwrap();
    r.db.update(|db| {
        db.runs[0].status = RunStatus::Running;
        db.runs[0].proposed = Utc::now() - chrono::Duration::days(30);
        let template = db.runs[0].clone();
        for i in 0..KEEP_RUNS + 1 {
            let mut done = template.clone();
            done.id = format!("done-{i}");
            done.status = RunStatus::Done;
            done.proposed = Utc::now();
            db.runs.push(done);
        }
        prune(&mut db.runs);
        Ok::<_, RespondError>(())
    })
    .unwrap()
    .unwrap();
    assert_eq!(
        r.run(&running.id).unwrap().status,
        RunStatus::Running,
        "a running run is kept"
    );
    // Even if a run is gone when its steps finish, the result is stored.
    r.db.update(|db| {
        db.runs.retain(|x| x.id != running.id);
        Ok::<_, RespondError>(())
    })
    .unwrap()
    .unwrap();
    let stored = r
        .record(
            running.clone(),
            vec![result("notify soc-webhook", true, "sent".into())],
        )
        .unwrap();
    assert_eq!(stored.status, RunStatus::Done);
    assert_eq!(r.run(&running.id).unwrap().results.len(), 1);
}

#[test]
fn first_start_matches_alerts_stamped_before_the_scan() {
    let (r, history, _, _) = setup();
    assert!(r.scan().unwrap().is_empty());
    // The scheduler stamps fired_at at its tick, which can be before the
    // first scan, and appends the alert later.
    history
        .append(&alert("early", "Root", Severity::High, 30))
        .unwrap();
    assert_eq!(r.scan().unwrap().len(), 1);
}

#[test]
fn undecided_proposals_expire() {
    let (r, history, _, _) = setup();
    history
        .append(&alert("a1", "Root", Severity::High, 0))
        .unwrap();
    let old = r.propose("a1", "manual-notify", "ann").unwrap();
    let r = r.with_pending_ttl(chrono::Duration::days(7));
    r.db.update(|db| {
        db.runs[0].proposed = Utc::now() - chrono::Duration::days(8);
        Ok::<_, RespondError>(())
    })
    .unwrap()
    .unwrap();
    // Nothing scans on a server without alert rules, so reads see to it.
    assert_eq!(r.pending_count(), 0);
    let got = r.run(&old.id).unwrap();
    assert_eq!(got.status, RunStatus::Expired);
    assert_eq!(got.reason.as_deref(), Some("not decided within 7 days"));
    // It is not in the way of a new proposal.
    r.propose("a1", "manual-notify", "ann").unwrap();
}

#[tokio::test]
async fn an_expired_proposal_cannot_be_approved() {
    let (r, history, _, rec) = setup();
    history
        .append(&alert("a1", "Root", Severity::High, 0))
        .unwrap();
    let run = r.propose("a1", "manual-notify", "ann").unwrap();
    let r = r.with_pending_ttl(chrono::Duration::zero());
    let e = r.approve(&run.id, "bo").await.unwrap_err();
    assert!(e.to_string().contains("expired, not pending"), "{e}");
    assert!(rec.sent.lock().unwrap().is_empty());
}

/// A channel that notes what the state file says while it sends.
struct ReadsState {
    file: std::path::PathBuf,
    seen: Arc<Mutex<Vec<serde_json::Value>>>,
}

#[async_trait]
impl Notifier for ReadsState {
    fn name(&self) -> &str {
        "soc-webhook"
    }
    fn kind(&self) -> &'static str {
        "webhook"
    }
    async fn send(&self, _: &Alert) -> std::result::Result<(), NotifyError> {
        let v: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&self.file).unwrap()).unwrap();
        self.seen.lock().unwrap().push(v["runs"][0].clone());
        Ok(())
    }
}

#[tokio::test]
async fn each_step_is_on_record_before_it_starts() {
    let dir = tempfile::tempdir().unwrap();
    let history = AlertHistory::in_memory();
    history
        .append(&alert("a1", "Root", Severity::High, 0))
        .unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut channels = Channels::default();
    channels.insert(Arc::new(ReadsState {
        file: dir.path().join("responses.json"),
        seen: seen.clone(),
    }));
    let cases = CaseService::in_memory(history.clone());
    let r = Responder::new(playbooks(), channels, cases, history, Some(dir.path())).unwrap();
    let run = r.propose("a1", "root-response", "ann").unwrap();
    let done = r.approve(&run.id, "bo").await.unwrap();
    assert_eq!((done.status, done.results.len()), (RunStatus::Done, 3));
    let seen = seen.lock().unwrap();
    assert_eq!(seen[0]["status"], "running");
    assert_eq!(seen[0]["doing"], "notify soc-webhook");
    assert_eq!(seen[0]["results"].as_array().unwrap().len(), 2);
    let stored = r.run(&run.id).unwrap();
    assert_eq!((stored.doing, stored.results.len()), (None, 3));
}

#[tokio::test]
async fn a_step_that_cannot_be_put_on_record_does_not_start() {
    let dir = tempfile::tempdir().unwrap();
    let history = AlertHistory::in_memory();
    history
        .append(&alert("a1", "Root", Severity::High, 0))
        .unwrap();
    let rec = Arc::new(Recorder::default());
    let mut channels = Channels::default();
    channels.insert(rec.clone());
    let cases = CaseService::in_memory(history.clone());
    let blocker = dir.path().join("responses.json.tmp");
    let results = Arc::new(Mutex::new(Vec::new()));
    let r = Responder::new(playbooks(), channels, cases, history, Some(dir.path()))
        .unwrap()
        .on_approved(move |_| std::fs::create_dir_all(&blocker).unwrap())
        .on_finished({
            let results = results.clone();
            move |run| results.lock().unwrap().extend(run.results.clone())
        });
    let run = r.propose("a1", "manual-notify", "ann").unwrap();
    assert!(r.approve(&run.id, "bo").await.is_err());
    assert!(rec.sent.lock().unwrap().is_empty(), "nothing was sent");
    let results = results.lock().unwrap();
    assert_eq!((results.len(), results[0].unknown), (1, false));
    assert!(results[0].detail.starts_with("not started"));
}

/// A channel whose send breaks the state file's next write, so the step
/// succeeds and storing its result fails.
struct BreaksStorage {
    blocker: std::path::PathBuf,
    rec: Arc<Recorder>,
}

#[async_trait]
impl Notifier for BreaksStorage {
    fn name(&self) -> &str {
        "soc-webhook"
    }
    fn kind(&self) -> &'static str {
        "webhook"
    }
    async fn send(&self, a: &Alert) -> std::result::Result<(), NotifyError> {
        std::fs::create_dir_all(&self.blocker).unwrap();
        self.rec.send(a).await
    }
}

#[tokio::test]
async fn approval_and_finish_are_both_audited_even_if_storing_fails() {
    let dir = tempfile::tempdir().unwrap();
    let history = AlertHistory::in_memory();
    history
        .append(&alert("a1", "Root", Severity::High, 0))
        .unwrap();
    let rec = Arc::new(Recorder::default());
    let mut channels = Channels::default();
    // The temp file's path becomes a directory, so the write fails.
    channels.insert(Arc::new(BreaksStorage {
        blocker: dir.path().join("responses.json.tmp"),
        rec: rec.clone(),
    }));
    let log = Arc::new(Mutex::new(Vec::<String>::new()));
    let r = Responder::new(
        playbooks(),
        channels,
        CaseService::in_memory(history.clone()),
        history,
        Some(dir.path()),
    )
    .unwrap()
    .on_approved({
        let log = log.clone();
        move |run| {
            log.lock().unwrap().push(format!(
                "approved {:?} by {}",
                run.status,
                run.decided_by.as_deref().unwrap_or("")
            ))
        }
    })
    .on_finished({
        let log = log.clone();
        move |run| {
            log.lock()
                .unwrap()
                .push(format!("finished {:?} {}", run.status, run.results.len()))
        }
    });
    let run = r.propose("a1", "manual-notify", "ann").unwrap();
    let out = r.approve(&run.id, "bo").await;
    assert!(out.is_err(), "storing the result failed");
    assert_eq!(rec.sent.lock().unwrap().len(), 1, "the step ran");
    assert_eq!(
        *log.lock().unwrap(),
        ["approved Running by bo", "finished Done 1"],
        "both on record, in order"
    );
}

// ---- external programs (`run` steps) ----

/// A responder whose only playbook runs `actions` in order.
fn with_programs(
    steps: serde_json::Value,
    actions: serde_json::Value,
) -> (Responder, AlertHistory) {
    let history = AlertHistory::in_memory();
    let cases = CaseService::in_memory(history.clone());
    let p: Vec<Playbook> =
        serde_json::from_value(serde_json::json!([{ "name": "ext", "steps": steps }])).unwrap();
    let actions: Vec<ExternalAction> = serde_json::from_value(actions).unwrap();
    let r = Responder::new(p, Channels::default(), cases, history.clone(), None)
        .unwrap()
        .with_actions(actions, |name| {
            (name == "TICKET_TOKEN").then(|| "s3cret".to_string())
        })
        .unwrap();
    history
        .append(&alert("a1", "AWS Root Account Used", Severity::High, 0))
        .unwrap();
    (r, history)
}

const PY_ACTION: &str = r#"
import json, os, sys
req = json.load(sys.stdin)
leaked = [k for k in os.environ if k.startswith("SOC_TEST_SERVER_")]
print(json.dumps({"detail": "ticket for %s (%s) by %s, ip=%s, token=%s, leaked=%s, run=%s" % (
    req["alert"]["rule_name"], req["alert"]["id"], req["approved_by"], req["params"]["ip"],
    os.environ.get("TICKET_TOKEN"), leaked, os.environ["SOC_RUN_ID"] == req["run_id"])}))
"#;

#[tokio::test]
async fn a_run_step_starts_a_program_with_the_alert_on_stdin() {
    // SAFETY: test-only variable; the program must not see it.
    unsafe { std::env::set_var("SOC_TEST_SERVER_SECRET", "do-not-leak") };
    let (r, _) = with_programs(
        serde_json::json!([{ "action": "run", "name": "ticket", "params": { "ip": "{rule_name}" } }]),
        serde_json::json!([{ "name": "ticket", "command": ["python3", "-c", PY_ACTION],
                             "secrets": ["TICKET_TOKEN"], "timeout_secs": 20 }]),
    );
    let run = r.propose("a1", "ext", "ann").unwrap();
    assert!(
        run.plan[0].starts_with("run ticket (python3 -c")
            && run.plan[0].ends_with("with ip=AWS Root Account Used"),
        "{:?}",
        run.plan
    );
    let done = r.approve(&run.id, "bo").await.unwrap();
    assert_eq!(done.status, RunStatus::Done, "{:?}", done.results);
    assert_eq!(
        done.results[0].detail,
        "ticket for AWS Root Account Used (a1) by bo, ip=AWS Root Account Used, token=s3cret, leaked=[], run=True"
    );
}

#[tokio::test]
async fn a_failing_program_fails_the_run_and_stops_it() {
    let (r, _) = with_programs(
        serde_json::json!([
            { "action": "run", "name": "boom" },
            { "action": "run", "name": "never" } ]),
        serde_json::json!([
            { "name": "boom", "command": ["python3", "-c", "import sys; sys.stdout.write('partial'); sys.exit('KeyError: ip')"] },
            { "name": "never", "command": ["python3", "-c", "print('ran')"] } ]),
    );
    let run = r.propose("a1", "ext", "ann").unwrap();
    let done = r.approve(&run.id, "bo").await.unwrap();
    assert_eq!(done.status, RunStatus::Failed);
    assert_eq!(done.results.len(), 1, "later steps do not run");
    assert_eq!(done.results[0].detail, "exited with 1: KeyError: ip");

    let (r, _) = with_programs(
        serde_json::json!([{ "action": "run", "name": "missing" }]),
        serde_json::json!([{ "name": "missing", "command": ["/nonexistent/program"] }]),
    );
    let run = r.propose("a1", "ext", "ann").unwrap();
    let done = r.approve(&run.id, "bo").await.unwrap();
    assert!(
        done.results[0]
            .detail
            .starts_with("cannot start `/nonexistent/program`")
    );

    let (r, _) = with_programs(
        serde_json::json!([{ "action": "run", "name": "needs" }]),
        serde_json::json!([{ "name": "needs", "command": ["python3", "-c",
            "import os; print('UNSET_TOKEN' in os.environ, os.environ['TICKET_TOKEN'])"],
            "secrets": ["UNSET_TOKEN", "TICKET_TOKEN"] }]),
    );
    let run = r.propose("a1", "ext", "ann").unwrap();
    let done = r.approve(&run.id, "bo").await.unwrap();
    assert_eq!(
        done.results[0].detail, "False s3cret",
        "a secret that is not set is left out"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_program_that_runs_too_long_is_stopped_with_what_it_started() {
    let dir = tempfile::tempdir().unwrap();
    let pidfile = dir.path().join("child.pid");
    let script = format!("sleep 60 & echo $! > {}; wait", pidfile.display());
    let (r, _) = with_programs(
        serde_json::json!([{ "action": "run", "name": "slow" }, { "action": "open_case" }]),
        serde_json::json!([{ "name": "slow", "command": ["sh", "-c", script], "timeout_secs": 1 }]),
    );
    let run = r.propose("a1", "ext", "ann").unwrap();
    let started = std::time::Instant::now();
    let done = r.approve(&run.id, "bo").await.unwrap();
    assert!(started.elapsed() < Duration::from_secs(10));
    // What it did before that is not known, so it did not simply fail.
    assert_eq!((done.status, done.results.len()), (RunStatus::Unknown, 1));
    assert_eq!(
        done.results[0].detail,
        "stopped after 1 s (timeout_secs); it may have taken effect"
    );
    let child: i32 = std::fs::read_to_string(&pidfile)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    // The grandchild got SIGKILL with its group; wait for it to be reaped.
    let mut alive = true;
    for _ in 0..50 {
        // SAFETY: signal 0 only checks whether the process exists.
        alive = unsafe { libc::kill(child, 0) } == 0
            && !std::fs::read_to_string(format!("/proc/{child}/stat"))
                .is_ok_and(|s| s.contains(") Z "));
        if !alive {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(!alive, "the program's own child was stopped too");
}

#[test]
fn actions_are_checked() {
    let history = AlertHistory::in_memory();
    let cases = CaseService::in_memory(history.clone());
    let make = |steps: serde_json::Value, actions: serde_json::Value| {
        let p: Vec<Playbook> =
            serde_json::from_value(serde_json::json!([{ "name": "ext", "steps": steps }])).unwrap();
        Responder::new(p, Channels::default(), cases.clone(), history.clone(), None)
            .unwrap()
            .with_actions(serde_json::from_value(actions).unwrap(), |_| None)
            .err()
            .map(|e| e.to_string())
    };
    let run = serde_json::json!([{ "action": "run", "name": "x" }]);
    assert!(
        make(run.clone(), serde_json::json!([]))
            .unwrap()
            .contains("no action named `x`")
    );
    assert!(
        make(
            run.clone(),
            serde_json::json!([{ "name": "x", "command": ["a"] }, { "name": "x", "command": ["b"] }])
        )
        .unwrap()
        .contains("unique")
    );
    assert!(
        make(
            run.clone(),
            serde_json::json!([{ "name": "x", "command": [] }])
        )
        .unwrap()
        .contains("empty")
    );
    assert_eq!(
        make(run, serde_json::json!([{ "name": "x", "command": ["a"] }])),
        None
    );
}

#[tokio::test]
async fn the_example_python_action_works() {
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../content/actions/example_block_ip.py"
    );
    let history = AlertHistory::in_memory();
    let cases = CaseService::in_memory(history.clone());
    let p: Vec<Playbook> = serde_json::from_value(serde_json::json!([
        { "name": "dry", "steps": [{ "action": "run", "name": "block_ip",
          "params": { "column": "src_endpoint_ip", "allow": "198.51.100.0/24" } }] },
        { "name": "live", "steps": [{ "action": "run", "name": "block_ip", "params": { "dry_run": "false" } }] }
    ]))
    .unwrap();
    let actions: Vec<ExternalAction> = serde_json::from_value(serde_json::json!([
        { "name": "block_ip", "command": ["python3", script], "secrets": ["FIREWALL_TOKEN"] }
    ]))
    .unwrap();
    let r = Responder::new(p, Channels::default(), cases, history.clone(), None)
        .unwrap()
        .with_actions(actions, |_| None)
        .unwrap();
    let mut e = alert("a1", "Web Scanner", Severity::High, 0);
    e.alert.columns = vec!["src_endpoint_ip".into(), "hits".into()];
    e.alert.rows = vec![
        vec!["1.2.3.4".into(), 40.into()],
        vec!["1.2.3.4".into(), 3.into()],
        vec!["not-an-ip".into(), 1.into()],
        vec!["2a00:1450::1".into(), 9.into()],
        vec!["2001:db8::1".into(), 9.into()],
        // Forged or internal sources are never blocked; a short row is skipped.
        vec!["10.0.0.5".into(), 2.into()],
        vec!["127.0.0.1".into(), 2.into()],
        vec!["198.51.100.7".into(), 2.into()],
        vec!["100.64.1.1".into(), 2.into()],
        vec![],
    ];
    history.append(&e).unwrap();
    let run = r.propose("a1", "dry", "ann").unwrap();
    let done = r.approve(&run.id, "bo").await.unwrap();
    assert_eq!(done.status, RunStatus::Done, "{:?}", done.results);
    assert_eq!(
        done.results[0].detail,
        "dry run: would block 1.2.3.4, 2a00:1450::1; not blocked: 2001:db8::1 (private), 10.0.0.5 (private), 127.0.0.1 (loopback), 198.51.100.7 (allowed), 100.64.1.1 (not global)"
    );
    // Live mode needs its secret; without it the program fails, and its
    // stderr is the detail.
    let run = r.propose("a1", "live", "ann").unwrap();
    let done = r.approve(&run.id, "bo").await.unwrap();
    assert_eq!(done.status, RunStatus::Failed);
    assert_eq!(
        done.results[0].detail,
        "exited with 2: FIREWALL_TOKEN is not set"
    );
}

/// Review of #35: the program's exit ends the step, even when a process it
/// left behind holds its output open.
#[cfg(unix)]
#[tokio::test]
async fn a_program_that_exits_is_done_even_if_its_children_hold_the_output() {
    let dir = tempfile::tempdir().unwrap();
    let escaped = dir.path().join("escaped.pid");
    let (r, _) = with_programs(
        serde_json::json!([{ "action": "run", "name": "bg" }, { "action": "run", "name": "away" }]),
        serde_json::json!([
            // A child in the program's group: killed when the program exits.
            { "name": "bg", "command": ["sh", "-c", "sleep 30 & echo started"], "timeout_secs": 10 },
            // A child in its own session escapes the group kill (best effort):
            // the step still ends one grace period after the program exits.
            { "name": "away", "command": ["sh", "-c",
                format!("setsid sh -c 'echo $$ > {}; exec sleep 30' & sleep 0.2; echo left", escaped.display())],
              "timeout_secs": 10 } ]),
    );
    let run = r.propose("a1", "ext", "ann").unwrap();
    let started = std::time::Instant::now();
    let done = r.approve(&run.id, "bo").await.unwrap();
    assert_eq!(done.status, RunStatus::Done, "{:?}", done.results);
    assert_eq!(done.results[0].detail, "started");
    assert_eq!(done.results[1].detail, "left");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    if let Ok(pid) = std::fs::read_to_string(&escaped) {
        // SAFETY: stops the test's own leftover process.
        unsafe { libc::kill(pid.trim().parse().unwrap(), libc::SIGKILL) };
    }
}

/// Review of #35: approval does not wait longer than `approve_wait`; a slow
/// run comes back as running and finishes in the background.
#[tokio::test]
async fn a_slow_run_is_returned_as_running_and_finishes_later() {
    let (r, _) = with_programs(
        serde_json::json!([{ "action": "run", "name": "slow" }]),
        serde_json::json!([{ "name": "slow", "command": ["python3", "-c", "import time; time.sleep(1); print('finally')"] }]),
    );
    let r = r.with_approve_wait(Duration::from_millis(100));
    let run = r.propose("a1", "ext", "ann").unwrap();
    let back = r.approve(&run.id, "bo").await.unwrap();
    assert_eq!(back.status, RunStatus::Running);
    assert_eq!(back.decided_by.as_deref(), Some("bo"));
    let mut now = back;
    for _ in 0..100 {
        now = r.run(&run.id).unwrap();
        if now.status != RunStatus::Running {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(now.status, RunStatus::Done, "{:?}", now.results);
    assert_eq!(now.results[0].detail, "finally");
}

/// Review of #38: a process left holding stdin, with more input than a pipe
/// buffer, does not turn a finished step into a timeout.
#[cfg(unix)]
#[tokio::test]
async fn a_leftover_process_holding_stdin_does_not_stall_the_step() {
    let big = "x".repeat(200 * 1024);
    let (r, _) = with_programs(
        serde_json::json!([{ "action": "run", "name": "hold", "params": { "big": big } }]),
        serde_json::json!([{ "name": "hold",
            "command": ["sh", "-c", "exec 3<&0; sleep 30 <&3 & echo started"], "timeout_secs": 10 }]),
    );
    let run = r.propose("a1", "ext", "ann").unwrap();
    let started = std::time::Instant::now();
    let done = r.approve(&run.id, "bo").await.unwrap();
    assert_eq!(done.status, RunStatus::Done, "{:?}", done.results);
    assert_eq!(done.results[0].detail, "started");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn enrichment_runs_before_approval_and_conditions_branch() {
    let history = AlertHistory::in_memory();
    let cases = CaseService::in_memory(history.clone());
    let rec = Arc::new(Recorder::default());
    let mut channels = Channels::default();
    channels.insert(rec.clone());
    let p: Vec<Playbook> = serde_json::from_value(serde_json::json!([
        { "name": "enrich-then-page", "steps": [
            { "action": "open_case" },
            { "action": "enrich", "providers": ["lists"] },
            { "action": "notify", "channel": "soc-webhook", "if": "enrich.lists.found >= 1" },
            { "action": "case_comment", "text": "critical!", "if": "severity >= critical" } ] }
    ]))
    .unwrap();
    // The condition survives a round trip through the config format.
    let back: Vec<Playbook> = serde_json::from_value(serde_json::to_value(&p).unwrap()).unwrap();
    assert_eq!(back, p);
    let enricher = Enricher::new(
        EnrichConfig::default(),
        Arc::new(|_| None),
        Arc::new(|kind, value| {
            if kind == "user" && value == "alice" {
                vec!["identity:critical".into()]
            } else {
                vec![]
            }
        }),
    )
    .unwrap();
    let r = Responder::new(p, channels, cases.clone(), history.clone(), None)
        .unwrap()
        .with_enricher(Arc::new(enricher))
        .with_retry(RetryPolicy {
            attempts: 1,
            first_backoff: Duration::from_millis(1),
        });
    let mut e = alert("a1", "Odd login", Severity::High, 0);
    e.alert.columns = vec!["src_endpoint_ip".into(), "actor_user_name".into()];
    e.alert.rows = vec![vec!["198.51.100.7".into(), "alice".into()]];
    history.append(&e).unwrap();

    let run = r.propose("a1", "enrich-then-page", "ann").unwrap();
    assert!(
        run.plan[2].starts_with("if enrich.lists.found >= 1: notify"),
        "{:?}",
        run.plan
    );
    let run = r.enrich_run(&run.id).await.unwrap();
    assert!(run.enriched_at.is_some());
    assert!(
        run.enrichment.iter().any(|f| f.found && f.value == "alice"),
        "{:?}",
        run.enrichment
    );
    assert!(
        rec.sent.lock().unwrap().is_empty(),
        "nothing acted before approval"
    );

    let done = r.approve(&run.id, "ann").await.unwrap();
    assert_eq!(done.status, RunStatus::Done, "{:?}", done.results);
    assert_eq!(rec.sent.lock().unwrap().len(), 1, "the condition held");
    assert!(
        done.results[3].detail.starts_with("skipped"),
        "{:?}",
        done.results
    );
    let case_id = cases.alert("a1").unwrap().triage.case_id.unwrap();
    let c = cases.case(&case_id).unwrap();
    let alice = c.observables.iter().find(|o| o.value == "alice").unwrap();
    assert_eq!(alice.tags, vec!["identity:critical"]);
    assert!(c.timeline.iter().any(|t| matches!(&t.event, soc_cases::CaseEvent::Comment { text } if text.contains("Enrichment"))));
}

#[test]
fn bad_conditions_and_providers_are_refused() {
    let bad_if: std::result::Result<Vec<Playbook>, _> = serde_json::from_value(serde_json::json!([
        { "name": "x", "steps": [ { "action": "open_case", "if": "enrich.shodan.score > 1" } ] }
    ]));
    assert!(bad_if.unwrap_err().to_string().contains("shodan"));
    let p: Vec<Playbook> = serde_json::from_value(serde_json::json!([
        { "name": "x", "steps": [ { "action": "enrich", "providers": ["shodan"] } ] }
    ]))
    .unwrap();
    let e = Responder::new(
        p,
        Channels::default(),
        CaseService::in_memory(AlertHistory::in_memory()),
        AlertHistory::in_memory(),
        None,
    );
    assert!(e.err().unwrap().to_string().contains("shodan"));
}

/// Approving steps runs those steps: when the config changed in between, the
/// run shows the new ones and asks again.
#[tokio::test]
async fn steps_that_changed_are_not_run_on_an_old_approval() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("responses.json");
    let history = AlertHistory::in_memory();
    history
        .append(&alert("a1", "Rule", Severity::High, 0))
        .unwrap();
    let cases = CaseService::in_memory(history.clone());
    let open = |comment: &str, name: &str| {
        let p = Playbook {
            name: name.into(),
            description: None,
            when: None,
            steps: vec![
                Step::OpenCase { title: None }.into(),
                Step::CaseComment {
                    text: format!("{comment} ({{row_count}})"),
                }
                .into(),
            ],
        };
        Responder::new(
            vec![p],
            Channels::default(),
            cases.clone(),
            history.clone(),
            Some(&path),
        )
        .unwrap()
    };
    let run = open("look", "p").propose("a1", "p", "ann").unwrap();

    // The server restarts with another config.
    let r = open("wipe the host", "p");
    let e = r.approve(&run.id, "ann").await.unwrap_err();
    assert!(matches!(e, RespondError::Conflict(_)), "{e}");
    assert!(e.to_string().contains("has changed"), "{e}");
    let now = r.run(&run.id).unwrap();
    assert_eq!(now.status, RunStatus::Pending);
    assert!(now.results.is_empty());
    assert!(now.plan[1].contains("wipe the host"), "{:?}", now.plan);
    // An alert that went on is no change of the steps.
    history
        .update_evidence("a1", Vec::new(), 7, Utc::now())
        .unwrap();
    assert_eq!(
        r.approve(&run.id, "ann").await.unwrap().status,
        RunStatus::Done
    );

    let gone = open("look", "p").propose("a1", "p", "ann").unwrap();
    let e = open("look", "q").approve(&gone.id, "ann").await;
    assert!(
        e.unwrap_err()
            .to_string()
            .contains("no longer in the config")
    );
}

// ---- alerts of on-demand checks ----

/// A channel that takes its time, and one whose answers get lost.
struct SlowTell {
    /// Set while the message is on its way, as a fix elsewhere would.
    fixed: Arc<std::sync::atomic::AtomicBool>,
    fails: Mutex<Vec<NotifyError>>,
    tries: std::sync::atomic::AtomicUsize,
}

#[async_trait]
impl Notifier for SlowTell {
    fn name(&self) -> &str {
        "slow"
    }
    fn kind(&self) -> &'static str {
        "test"
    }
    async fn send(&self, _: &Alert) -> std::result::Result<(), NotifyError> {
        use std::sync::atomic::Ordering::SeqCst;
        self.tries.fetch_add(1, SeqCst);
        tokio::time::sleep(Duration::from_millis(20)).await;
        self.fixed.store(true, SeqCst);
        let mut fails = self.fails.lock().unwrap();
        if fails.is_empty() {
            return Ok(());
        }
        Err(fails.remove(0))
    }
}

/// One playbook: tell the slow channel, then open a case. The alert is a
/// check's.
fn check_setup(fails: Vec<NotifyError>) -> (Responder, CaseService, Arc<SlowTell>) {
    let history = AlertHistory::in_memory();
    let cases = CaseService::in_memory(history.clone());
    let slow = Arc::new(SlowTell {
        fixed: Arc::default(),
        fails: Mutex::new(fails),
        tries: Default::default(),
    });
    let mut channels = Channels::default();
    channels.insert(slow.clone());
    let p: Vec<Playbook> = serde_json::from_value(serde_json::json!([
        { "name": "tell", "steps": [
            { "action": "notify", "channel": "slow" }, { "action": "open_case" } ] }
    ]))
    .unwrap();
    let r = Responder::new(p, channels, cases.clone(), history.clone(), None)
        .unwrap()
        .with_retry(RetryPolicy {
            attempts: 3,
            first_backoff: Duration::from_millis(1),
        });
    let mut e = alert("c1", "No HIDS agent", Severity::High, 0);
    e.alert.rule_id = "check:HIDS-001".into();
    history.append(&e).unwrap();
    history
        .append(&alert("a1", "AWS Root Account Used", Severity::High, 0))
        .unwrap();
    (r, cases, slow)
}

/// The finding was fixed while the first step ran: the rest of an approved
/// response does not happen.
#[tokio::test]
async fn a_finding_fixed_during_a_response_stops_its_next_step() {
    use std::sync::atomic::Ordering::SeqCst;
    let (r, cases, slow) = check_setup(vec![]);
    // Nobody to ask: nothing is done about the check, other alerts go on.
    let e = r.propose("c1", "tell", "ann").unwrap_err();
    assert!(e.to_string().contains("on-demand checks are off"), "{e}");
    let other = r.propose("a1", "tell", "ann").unwrap();

    let fixed = slow.fixed.clone();
    r.set_guard(move |id| {
        assert_eq!(id, "c1", "only check alerts are asked about");
        match fixed.load(SeqCst) {
            true => Err("not open any more".into()),
            false => Ok(()),
        }
    });
    let run = r.propose("c1", "tell", "ann").unwrap();
    let done = r.approve(&run.id, "bo").await.unwrap();
    assert_eq!(done.status, RunStatus::Failed);
    let what: Vec<_> = (done.results.iter())
        .map(|x| (x.ok, x.unknown, x.detail.as_str()))
        .collect();
    assert_eq!(
        what,
        [
            (true, false, "sent after 1 attempt(s)"),
            (false, false, "not started: not open any more")
        ]
    );
    assert!(cases.alert("c1").unwrap().triage.case_id.is_none());
    // Nor is a new one proposed, or one that waits approved.
    assert!(matches!(
        r.propose("c1", "tell", "ann"),
        Err(RespondError::Conflict(_))
    ));
    slow.fixed.store(false, SeqCst);
    let waits = r.propose("c1", "tell", "ann").unwrap();
    slow.fixed.store(true, SeqCst);
    assert!(matches!(
        r.approve(&waits.id, "bo").await,
        Err(RespondError::Conflict(_))
    ));
    assert_eq!(r.run(&waits.id).unwrap().status, RunStatus::Pending);
    assert_eq!(slow.tries.load(SeqCst), 1);
    // What happened in a log stays true.
    let done = r.approve(&other.id, "bo").await.unwrap();
    assert_eq!(done.status, RunStatus::Done, "{:?}", done.results);
}

/// The message may have arrived: it is not sent again, the response does not
/// go on, and doing it all again takes somebody who looked.
#[tokio::test]
async fn an_unclear_delivery_is_unknown_and_not_repeated_unseen() {
    use std::sync::atomic::Ordering::SeqCst;
    let (r, cases, slow) = check_setup(vec![
        NotifyError::Transient("no connection".into()),
        NotifyError::Uncertain("timed out".into()),
    ]);
    let run = r.propose("a1", "tell", "ann").unwrap();
    let done = r.approve(&run.id, "bo").await.unwrap();
    assert_eq!(slow.tries.load(SeqCst), 2);
    assert_eq!(done.status, RunStatus::Unknown);
    assert_eq!(done.results.len(), 1);
    let detail = &done.results[0].detail;
    assert!(
        detail.contains("timed out; look at the channel"),
        "{detail}"
    );
    assert!(cases.alert("a1").unwrap().triage.case_id.is_none());

    let e = r.propose("a1", "tell", "ann").unwrap_err().to_string();
    assert!(e.contains("unknown result"), "{e}");
    // Somebody looked, but the proposal was rejected: still nobody knows.
    let again = r.propose_after("a1", "tell", "ann", true).unwrap();
    r.reject(&again.id, "bo", None).unwrap();
    r.propose("a1", "tell", "ann").unwrap_err();
    // Once a later run ended clearly, that is what counts.
    let again = r.propose_after("a1", "tell", "ann", true).unwrap();
    let done = r.approve(&again.id, "bo").await.unwrap();
    assert_eq!(done.status, RunStatus::Done, "{:?}", done.results);
    r.propose("a1", "tell", "ann").unwrap();
}

#[tokio::test]
async fn a_response_under_way_is_not_proposed_again() {
    let (r, _, _) = check_setup(vec![]);
    let r = r.with_approve_wait(Duration::from_millis(1));
    let run = r.propose("a1", "tell", "ann").unwrap();
    let running = r.approve(&run.id, "bo").await.unwrap();
    assert_eq!(running.status, RunStatus::Running);
    let e = r.propose("a1", "tell", "ann").unwrap_err().to_string();
    assert!(e.contains("is running on this alert"), "{e}");
}
