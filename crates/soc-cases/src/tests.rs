use super::*;
use soc_notify::Alert;

fn alert(id: &str, severity: Severity) -> HistoryEntry {
    let now = Utc::now();
    HistoryEntry {
        alert: Alert {
            id: id.into(),
            rule_id: format!("rule-{id}"),
            rule_name: format!("Rule {id}"),
            severity,
            description: None,
            fired_at: now,
            window_from: now,
            window_to: now,
            row_count: 3,
            truncated: false,
            columns: vec![],
            rows: vec![],
            sql: "SELECT 1".into(),
        },
        deliveries: vec![],
    }
}

fn service() -> CaseService {
    let h = AlertHistory::in_memory();
    h.append(&alert("a1", Severity::High)).unwrap();
    h.append(&alert("a2", Severity::Low)).unwrap();
    h.append(&alert("a3", Severity::Critical)).unwrap();
    CaseService::in_memory(h)
}

fn upd(json: serde_json::Value) -> TriageUpdate {
    serde_json::from_value(json).unwrap()
}

#[test]
fn alerts_start_new_and_queue_filters() {
    let s = service();
    let all = s
        .queue(&QueueFilter {
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        all.iter()
            .map(|i| i.entry.alert.id.as_str())
            .collect::<Vec<_>>(),
        ["a3", "a2", "a1"]
    );
    assert!(all.iter().all(|i| i.triage.status == AlertStatus::New));
    let high = s
        .queue(&QueueFilter {
            severity: Some(Severity::High),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(high.len(), 1);
    let sum = s.summary().unwrap();
    assert_eq!((sum.new, sum.acknowledged, sum.closed), (3, 0, 0));
    assert_eq!(sum.new_by_severity["critical"], 1);
}

#[test]
fn triage_assign_close_reopen() {
    let s = service().with_users(|| Some(vec!["ana".into(), "bo".into()]));
    // Assigning acknowledges.
    let i = s
        .triage("a1", upd(serde_json::json!({"assignee": "ana"})), "bo")
        .unwrap();
    assert_eq!(i.triage.status, AlertStatus::Acknowledged);
    assert_eq!(i.triage.updated_by.as_deref(), Some("bo"));
    assert!(matches!(
        s.triage("a1", upd(serde_json::json!({"assignee": "zed"})), "bo"),
        Err(CaseError::Invalid(m)) if m.contains("zed")
    ));
    // Closing needs a disposition.
    assert!(
        s.triage("a1", upd(serde_json::json!({"status": "closed"})), "ana")
            .is_err()
    );
    let i = s
        .triage(
            "a1",
            upd(serde_json::json!({"status": "closed", "disposition": "false_positive", "note": "test account"})),
            "ana",
        )
        .unwrap();
    assert_eq!(i.triage.disposition, Some(Disposition::FalsePositive));
    assert_eq!(i.triage.notes[0].text, "test account");
    // Reopening clears the verdict; null unassigns.
    let i = s
        .triage(
            "a1",
            upd(serde_json::json!({"status": "acknowledged", "assignee": null})),
            "ana",
        )
        .unwrap();
    assert_eq!(i.triage.disposition, None);
    assert_eq!(i.triage.assignee, None);
    assert!(i.triage.notes.len() == 1, "notes are kept");
    // Unknown alerts and empty changes are refused.
    assert!(matches!(
        s.triage("nope", upd(serde_json::json!({"note": "x"})), "ana"),
        Err(CaseError::NotFound(_))
    ));
    assert!(s.triage("a2", upd(serde_json::json!({})), "ana").is_err());
    assert!(serde_json::from_value::<TriageUpdate>(serde_json::json!({"bogus": 1})).is_err());
    let unassigned = s
        .queue(&QueueFilter {
            assignee: Some("none".into()),
            limit: 10,
            ..Default::default()
        })
        .unwrap();
    assert_eq!(unassigned.len(), 3);
}

#[test]
fn cases_group_alerts_and_closing_closes_them() {
    let s = service();
    let c = s
        .create_case(
            NewCase {
                title: "  Root use from new IP ".into(),
                description: String::new(),
                severity: None,
                assignee: Some("ana".into()),
                alert_ids: vec!["a1".into(), "a3".into(), "a1".into()],
            },
            "bo",
        )
        .unwrap();
    assert_eq!(c.title, "Root use from new IP");
    assert_eq!(c.severity, Severity::Critical, "highest of its alerts");
    assert_eq!(c.alerts.len(), 2);
    let kinds: Vec<_> = c.timeline.iter().map(|e| e.event.clone()).collect();
    assert!(matches!(
        kinds[..],
        [
            CaseEvent::Created,
            CaseEvent::Assigned { .. },
            CaseEvent::AlertsAdded { .. }
        ]
    ));
    let a1 = s.alert("a1").unwrap();
    assert_eq!(a1.triage.case_id.as_deref(), Some(c.id.as_str()));
    assert_eq!(a1.triage.status, AlertStatus::Acknowledged);
    assert_eq!(
        s.queue(&QueueFilter {
            case_id: Some(c.id.clone()),
            limit: 10,
            ..Default::default()
        })
        .unwrap()
        .len(),
        2
    );

    // An alert is in one case at a time.
    let other = s
        .create_case(
            NewCase {
                title: "Other".into(),
                description: String::new(),
                severity: None,
                assignee: None,
                alert_ids: vec![],
            },
            "bo",
        )
        .unwrap();
    assert_eq!(other.severity, Severity::Medium);
    assert!(matches!(
        s.change_alerts(&other.id, &["a1".into()], &[], "bo"),
        Err(CaseError::Conflict(_))
    ));
    let c2 = s
        .change_alerts(&c.id, &["a2".into()], &["a3".into()], "bo")
        .unwrap();
    assert_eq!(
        c2.alerts.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(),
        ["a1", "a2"]
    );
    assert_eq!(s.alert("a3").unwrap().triage.case_id, None);

    s.comment(&c.id, "Confirmed with the owner", "ana").unwrap();
    assert!(s.comment(&c.id, "   ", "ana").is_err());

    // Closing needs a disposition and closes the open alerts with it.
    assert!(
        s.update_case(
            &c.id,
            CaseUpdate {
                status: Some(CaseStatus::Closed),
                ..Default::default()
            },
            "ana"
        )
        .is_err()
    );
    s.triage(
        "a2",
        upd(serde_json::json!({"status": "closed", "disposition": "benign"})),
        "ana",
    )
    .unwrap();
    let closed = s
        .update_case(
            &c.id,
            CaseUpdate {
                status: Some(CaseStatus::Closed),
                disposition: Some(Disposition::TruePositive),
                ..Default::default()
            },
            "ana",
        )
        .unwrap();
    assert_eq!(closed.status, CaseStatus::Closed);
    assert_eq!(
        s.alert("a1").unwrap().triage.disposition,
        Some(Disposition::TruePositive)
    );
    assert_eq!(
        s.alert("a2").unwrap().triage.disposition,
        Some(Disposition::Benign),
        "already closed alerts keep theirs"
    );
    assert!(matches!(
        closed.timeline.last().unwrap().event,
        CaseEvent::Status {
            from: CaseStatus::Open,
            to: CaseStatus::Closed
        }
    ));
    assert!(
        s.update_case(&c.id, CaseUpdate::default(), "ana").is_err(),
        "nothing to change"
    );

    assert_eq!(
        s.cases(&CaseFilter {
            status: Some(CaseStatus::Open),
            limit: 10,
            ..Default::default()
        })
        .len(),
        1
    );
    assert_eq!(s.summary().unwrap().open_cases, 1);
}

#[test]
fn state_survives_reopen() {
    let dir = tempfile::tempdir().unwrap();
    let h = AlertHistory::open(dir.path().join("history.jsonl"));
    h.append(&alert("a1", Severity::High)).unwrap();
    let s = CaseService::open(dir.path(), h.clone()).unwrap();
    s.triage("a1", upd(serde_json::json!({"note": "looking"})), "ana")
        .unwrap();
    s.create_case(
        NewCase {
            title: "T".into(),
            description: String::new(),
            severity: None,
            assignee: None,
            alert_ids: vec!["a1".into()],
        },
        "ana",
    )
    .unwrap();
    let s = CaseService::open(dir.path(), h).unwrap();
    let a = s.alert("a1").unwrap();
    assert_eq!(a.triage.notes.len(), 1);
    assert!(a.triage.case_id.is_some());
    assert_eq!(
        s.cases(&CaseFilter {
            limit: 10,
            ..Default::default()
        })
        .len(),
        1
    );
}
