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
            ..Default::default()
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
    // A page of one still reports how many matched, so the UI can say "showing 1 of 2".
    let page = s
        .queue_page(&QueueFilter {
            case_id: Some(c.id.clone()),
            limit: 1,
            ..Default::default()
        })
        .unwrap();
    assert_eq!((page.items.len(), page.total), (1, 2));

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
    // `open` leaves closed cases out before the limit applies; the total counts what is left.
    let (cases, total) = s.cases_page(&CaseFilter {
        open: true,
        limit: 1000,
        ..Default::default()
    });
    assert!(cases.iter().all(|x| x.status != CaseStatus::Closed) && cases.len() == total);
    assert!(
        !cases.iter().any(|x| x.id == c.id),
        "the closed case is left out"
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

mod grouping_tests {
    use super::*;
    use crate::grouping::{ACTOR, GroupOptions, Grouped, Grouper, subject};

    fn on(id: &str, rule: &str, sev: Severity, cols: &[&str], row: &[&str]) -> HistoryEntry {
        let mut e = alert(id, sev);
        e.alert.rule_id = rule.into();
        e.alert.columns = cols.iter().map(|c| c.to_string()).collect();
        e.alert.rows = vec![row.iter().map(|v| serde_json::json!(v)).collect()];
        e
    }

    #[test]
    fn subjects_prefer_host_then_session_user_ip() {
        let e = on(
            "x",
            "r",
            Severity::Low,
            &["actor_user_name", "device_hostname"],
            &["root", "web01"],
        );
        assert_eq!(subject(&e.alert).as_deref(), Some("host:web01"));
        let e = on(
            "x",
            "r",
            Severity::Low,
            &["actor_user_name", "src_endpoint_ip"],
            &["alice", "10.0.0.1"],
        );
        assert_eq!(subject(&e.alert).as_deref(), Some("user:alice"));
        // Correlation alerts name their group-by column.
        let e = on(
            "x",
            "r",
            Severity::Low,
            &["ComputerName", "events"],
            &["web02", "3"],
        );
        assert_eq!(subject(&e.alert).as_deref(), Some("host:web02"));
        let e = on("x", "r", Severity::Low, &["message"], &["hello"]);
        assert_eq!(subject(&e.alert), None);
    }

    /// Test-mode alerts (ADR 0037) open and join no case, stay out of the
    /// default queue and its summary, and count apart in alert volume.
    #[test]
    fn test_mode_alerts_open_no_case_and_stay_out_of_the_queue() {
        let h = AlertHistory::in_memory();
        let s = CaseService::in_memory(h.clone());
        let mut g = Grouper::new(s.clone(), h.clone(), GroupOptions::default());
        for (id, rule, test) in [
            ("t1", "r1", true),
            ("t2", "r2", true),
            ("l1", "r1", false),
            ("l2", "r2", false),
        ] {
            let mut e = on(id, rule, Severity::High, &["device_hostname"], &["web01"]);
            e.alert.test = test;
            h.append(&e).unwrap();
        }
        g.tick().unwrap();
        assert!(s.alert("t1").unwrap().triage.case_id.is_none());
        assert!(s.alert("t2").unwrap().triage.case_id.is_none());
        let case = s.alert("l1").unwrap().triage.case_id.unwrap();
        assert_eq!(s.alert("l2").unwrap().triage.case_id, Some(case));

        let ids = |f: QueueFilter| -> Vec<String> {
            s.queue(&f)
                .unwrap()
                .into_iter()
                .map(|i| i.entry.alert.id)
                .collect()
        };
        let all = QueueFilter {
            limit: 10,
            ..Default::default()
        };
        assert_eq!(ids(all.clone()), ["l2", "l1"]);
        assert_eq!(
            ids(QueueFilter {
                test: Some(true),
                ..all.clone()
            }),
            ["t2", "t1"]
        );
        assert_eq!(
            ids(QueueFilter {
                rule_id: Some("r1".into()),
                ..all
            }),
            ["l1", "t1"]
        );
        assert_eq!(s.summary().unwrap().new, 2);

        let rules: Vec<crate::volume::RuleInfo> = ["r1", "r2"]
            .iter()
            .map(|r| crate::volume::RuleInfo {
                id: r.to_string(),
                name: r.to_string(),
                severity: Severity::High,
                enabled: true,
                created: Utc::now() - chrono::Duration::days(30),
            })
            .collect();
        let q = crate::volume::VolumeQuery::new(7, "UTC").unwrap();
        let v = s.volume(&q, &rules, Utc::now()).unwrap();
        assert_eq!((v.total.alerts, v.total.test), (2, 2));
    }

    /// A case's priority follows its severity and the inventory importance
    /// of what it is about (ADR 0033); the severity stays as it was.
    #[test]
    fn cases_about_important_assets_get_a_higher_priority() {
        use soc_notify::{EntityContext, Importance};
        let h = AlertHistory::in_memory();
        let s = CaseService::in_memory(h.clone());
        let mut g = Grouper::new(s.clone(), h.clone(), GroupOptions::default());
        for (n, (host, imp)) in [
            ("db01", Some(Importance::Critical)),
            ("lab1", Some(Importance::Low)),
            ("web9", None),
        ]
        .into_iter()
        .enumerate()
        {
            for rule in ["r1", "r2"] {
                let mut e = on(
                    &format!("{rule}-{n}"),
                    rule,
                    Severity::Medium,
                    &["device_hostname"],
                    &[host],
                );
                e.alert.entity = Some(format!("host:{host}"));
                e.alert.context = imp.map(|importance| EntityContext {
                    kind: "asset".into(),
                    name: host.into(),
                    importance,
                    owner: None,
                    role: None,
                });
                h.append(&e).unwrap();
            }
        }
        g.tick().unwrap();
        let prio = |id: &str| {
            let c = s
                .case(&s.alert(id).unwrap().triage.case_id.unwrap())
                .unwrap();
            let v = serde_json::to_value(&c).unwrap();
            assert_eq!(v["priority"], c.priority());
            (c.severity, c.importance(), c.priority())
        };
        assert_eq!(
            prio("r1-0"),
            (Severity::Medium, Some(Importance::Critical), 2)
        );
        assert_eq!(prio("r1-1"), (Severity::Medium, Some(Importance::Low), 4));
        assert_eq!(prio("r1-2"), (Severity::Medium, None, 3));
        // Stored and read back, the derived fields are worked out again.
        let c = s
            .case(&s.alert("r1-0").unwrap().triage.case_id.unwrap())
            .unwrap();
        let back: crate::Case = serde_json::from_value(serde_json::to_value(&c).unwrap()).unwrap();
        assert_eq!(back, c);
        use crate::priority as p;
        assert_eq!(p(Severity::Critical, Some(Importance::Low)), 1);
        assert_eq!(p(Severity::High, Some(Importance::Critical)), 1);
        assert_eq!(p(Severity::High, Some(Importance::Low)), 3);
        assert_eq!(p(Severity::Low, Some(Importance::Critical)), 3);
        assert_eq!(p(Severity::Info, None), 4);
    }

    /// Two rules alert per host on 21 hosts (ADR 0031): 21 host cases, and
    /// a summary alert joins none. Evidence an alert gains later shows in
    /// its case: the row count, and one timeline line updated in place.
    #[test]
    fn per_entity_alerts_make_one_case_per_host_and_evidence_shows() {
        let h = AlertHistory::in_memory();
        let s = CaseService::in_memory(h.clone());
        let mut g = Grouper::new(s.clone(), h.clone(), GroupOptions::default());
        for rule in ["r1", "r2"] {
            for n in 0..21 {
                let mut e = on(
                    &format!("{rule}-{n}"),
                    rule,
                    Severity::Medium,
                    &["device_hostname", "actor_user_name"],
                    &[&format!("host{n:02}"), "root"],
                );
                e.alert.entity = Some(format!("host:host{n:02}"));
                h.append(&e).unwrap();
            }
        }
        let mut sum = on(
            "sum",
            "r1",
            Severity::Medium,
            &["device_hostname"],
            &["host00"],
        );
        sum.alert.summary_of = Some(30);
        h.append(&sum).unwrap();
        let out = g.tick().unwrap();
        let opened = out
            .iter()
            .filter(|o| matches!(o, Grouped::Opened { .. }))
            .count();
        assert_eq!(opened, 21);
        assert_eq!(
            out.last(),
            Some(&Grouped::Skipped),
            "the summary joins no case"
        );
        let case_id = s.alert("r2-0").unwrap().triage.case_id.unwrap();
        h.add_evidence("r2-0", vec![], 4, Utc::now()).unwrap();
        g.tick().unwrap();
        let later = Utc::now() + chrono::Duration::minutes(5);
        h.add_evidence("r2-0", vec![], 2, later).unwrap();
        // The same window again (a run repeated after a failed write): once.
        h.add_evidence("r2-0", vec![], 2, later).unwrap();
        g.tick().unwrap();
        assert_eq!(s.alert("r2-0").unwrap().entry.alert.row_count, 3 + 4 + 2);
        let c = s.case(&case_id).unwrap();
        let a = c.alerts.iter().find(|a| a.id == "r2-0").unwrap();
        assert_eq!(a.row_count, 3 + 4 + 2);
        let lines: Vec<&TimelineEntry> = c
            .timeline
            .iter()
            .filter(|e| matches!(e.event, CaseEvent::EvidenceAdded { .. }))
            .collect();
        assert_eq!(lines.len(), 1, "one line, updated in place");
        assert_eq!(
            lines[0].event,
            CaseEvent::EvidenceAdded {
                id: "r2-0".into(),
                rows: 9
            }
        );
    }

    #[test]
    fn an_escalated_alert_joins_the_grouping_case_of_its_subject() {
        let h = AlertHistory::in_memory();
        let s = CaseService::in_memory(h.clone());
        let mut g = Grouper::new(s.clone(), h.clone(), GroupOptions::default());
        let cols = ["device_hostname"];
        h.append(&on("a1", "r1", Severity::Medium, &cols, &["web01"]))
            .unwrap();
        h.append(&on("a2", "r2", Severity::Medium, &cols, &["web01"]))
            .unwrap();
        g.tick().unwrap();
        let grouped = s.alert("a1").unwrap().triage.case_id.unwrap();
        // a3 is escalated before grouping saw it: it joins, no second case.
        h.append(&on("a3", "r3", Severity::Medium, &cols, &["web01"]))
            .unwrap();
        let e = s
            .escalate("a3", Severity::High, "x", "AI triage", &[], |_| {
                alert("p", Severity::High).alert
            })
            .unwrap();
        assert!(!e.opened);
        assert_eq!(e.case_id.as_deref(), Some(grouped.as_str()));
        assert_eq!(s.case(&grouped).unwrap().severity, Severity::High);
        assert_eq!(s.alert("a3").unwrap().triage.status, AlertStatus::New);
    }

    #[test]
    fn later_alerts_join_the_case_an_escalation_opened() {
        let h = AlertHistory::in_memory();
        let s = CaseService::in_memory(h.clone());
        let mut g = Grouper::new(s.clone(), h.clone(), GroupOptions::default());
        let cols = ["device_hostname"];
        h.append(&on("a1", "r1", Severity::Medium, &cols, &["web01"]))
            .unwrap();
        assert_eq!(g.tick().unwrap(), vec![Grouped::Alone]);
        let e = s
            .escalate("a1", Severity::High, "x", "AI triage", &[], |_| {
                alert("p", Severity::High).alert
            })
            .unwrap();
        let id = e.case_id.unwrap();
        h.append(&on("a2", "r2", Severity::Medium, &cols, &["WEB01"]))
            .unwrap();
        h.append(&on("a3", "r3", Severity::Medium, &cols, &["web01"]))
            .unwrap();
        let out = g.tick().unwrap();
        assert!(
            matches!(&out[1], Grouped::Joined { case_id, .. } if *case_id == id),
            "{out:?}"
        );
        let c = s.case(&id).unwrap();
        assert_eq!(c.alerts.len(), 2);
        assert_eq!(c.severity, Severity::High, "not lowered");
    }

    #[test]
    fn related_alerts_become_one_case_that_escalates() {
        let h = AlertHistory::in_memory();
        let s = CaseService::in_memory(h.clone());
        let mut g = Grouper::new(s.clone(), h.clone(), GroupOptions::default());
        let cols = ["time", "device_hostname", "message"];
        // One alert alone: no case.
        h.append(&on(
            "a1",
            "web_user_shell",
            Severity::Medium,
            &cols,
            &["t", "web01", "sh -c id"],
        ))
        .unwrap();
        // Another host: separate.
        h.append(&on(
            "b1",
            "web_user_shell",
            Severity::Medium,
            &cols,
            &["t", "web09", "sh"],
        ))
        .unwrap();
        assert_eq!(g.tick().unwrap(), vec![Grouped::Alone, Grouped::Alone]);
        assert!(
            s.cases(&CaseFilter {
                limit: 10,
                ..Default::default()
            })
            .is_empty()
        );

        // A second alert about web01 opens a case with both.
        h.append(&on(
            "a2",
            "authorized_keys",
            Severity::Medium,
            &cols,
            &["t", "web01", "echo >> authorized_keys"],
        ))
        .unwrap();
        let out = g.tick().unwrap();
        let Grouped::Opened { case_id } = &out[0] else {
            panic!("{out:?}")
        };
        let c = s.case(case_id).unwrap();
        assert_eq!(c.created_by, ACTOR);
        assert_eq!(c.entities, vec!["host:web01".to_string()]);
        assert_eq!(
            c.alerts.iter().map(|a| a.id.as_str()).collect::<Vec<_>>(),
            ["a1", "a2"]
        );
        assert_eq!(c.severity, Severity::Medium);
        // Grouped alerts stay new for the analysts.
        assert_eq!(s.alert("a1").unwrap().triage.status, AlertStatus::New);
        assert_eq!(
            s.alert("a1").unwrap().triage.case_id.as_deref(),
            Some(case_id.as_str())
        );

        // A third rule raises the case one level: three mediums make a high.
        h.append(&on(
            "a3",
            "suid_search",
            Severity::Medium,
            &cols,
            &["t", "web01", "find / -perm -4000"],
        ))
        .unwrap();
        assert_eq!(
            g.tick().unwrap(),
            vec![Grouped::Joined {
                case_id: case_id.clone(),
                raised: true
            }]
        );
        assert_eq!(s.case(case_id).unwrap().severity, Severity::High);
        // The same rule again does not raise it further.
        h.append(&on(
            "a4",
            "suid_search",
            Severity::Medium,
            &cols,
            &["t", "web01", "find"],
        ))
        .unwrap();
        assert_eq!(
            g.tick().unwrap(),
            vec![Grouped::Joined {
                case_id: case_id.clone(),
                raised: false
            }]
        );

        // A closed case is not reopened: the next alerts start a new one.
        s.update_case(
            case_id,
            serde_json::from_value(
                serde_json::json!({"status": "closed", "disposition": "true_positive"}),
            )
            .unwrap(),
            "alice",
        )
        .unwrap();
        h.append(&on(
            "a5",
            "web_user_shell",
            Severity::Medium,
            &cols,
            &["t", "web01", "sh"],
        ))
        .unwrap();
        // a5's only recent peers are in the closed case, so it waits alone.
        assert_eq!(g.tick().unwrap(), vec![Grouped::Alone]);
    }

    #[test]
    fn old_alerts_and_alerts_without_subject_are_left_alone() {
        let h = AlertHistory::in_memory();
        let s = CaseService::in_memory(h.clone());
        let mut old = on("o", "r", Severity::High, &["device_hostname"], &["web01"]);
        old.alert.fired_at = Utc::now() - chrono::TimeDelta::hours(3);
        h.append(&old).unwrap();
        h.append(&alert("n", Severity::High)).unwrap();
        let mut g = Grouper::new(s, h, GroupOptions::default());
        assert_eq!(g.tick().unwrap(), vec![Grouped::Skipped, Grouped::Skipped]);
    }
}

/// The notification an escalation records, naming its case.
fn page(case_id: &str) -> Alert {
    let mut a = alert("page", Severity::High).alert;
    a.description = Some(format!("case {case_id}"));
    a
}

#[test]
fn escalation_opens_or_raises_a_case_once_and_never_lowers_or_reopens() {
    use crate::escalation::Delivery;
    let s = service();
    let chans = vec!["oncall".to_string(), "oncall".into(), "mail".into()];
    // a2 (low) is in no case: a new one at high, the alert stays new.
    let mut a2 = alert("a2", Severity::Low);
    a2.alert.columns = vec!["actor_user_name".into()];
    a2.alert.rows = vec![vec![serde_json::json!("root")]];
    let h = AlertHistory::in_memory();
    h.append(&a2).unwrap();
    h.append(&alert("a1", Severity::Medium)).unwrap();
    h.append(&alert("a3", Severity::Low)).unwrap();
    let s2 = CaseService::in_memory(h);
    let e = s2
        .escalate(
            "a2",
            Severity::High,
            "AI triage: true positive [evt:u-1]",
            "AI triage",
            &chans,
            page,
        )
        .unwrap();
    assert!(e.opened && e.raised && !e.closed && !e.earlier);
    let id = e.case_id.clone().unwrap();
    let case = s2.case(&id).unwrap();
    assert_eq!(case.severity, Severity::High);
    assert_eq!(case.alerts.len(), 1);
    assert!(case.title.contains("Rule a2"));
    assert_eq!(case.entities, vec!["user:root"], "grouping can find it");
    assert!(matches!(
        &case.timeline.last().unwrap().event,
        CaseEvent::Comment { text } if text.contains("evt:u-1")
    ));
    let item = s2.alert("a2").unwrap();
    assert_eq!(item.triage.status, AlertStatus::New);
    // The record holds the message and the channels, once each.
    let r = item.triage.escalation.clone().unwrap();
    assert_eq!(r.case_id, id);
    assert_eq!(r.pending, vec!["oncall", "mail"]);
    assert_eq!(
        r.message.as_ref().unwrap().description.as_deref(),
        Some(format!("case {id}").as_str())
    );

    // A second escalation changes nothing: no second comment, no new page.
    let before = s2.case(&id).unwrap();
    let again = s2
        .escalate("a2", Severity::Critical, "again", "AI triage", &chans, page)
        .unwrap();
    assert!(again.earlier && !again.raised && !again.opened);
    assert_eq!(again.case_id.as_deref(), Some(id.as_str()));
    assert_eq!(s2.case(&id).unwrap(), before);

    // Deliveries: one told, one failed and kept for later.
    let p = s2.pending_escalations();
    assert_eq!(p.len(), 1);
    assert!(!p[0].closed);
    s2.record_deliveries(
        "a2",
        &[
            ("oncall".into(), Delivery::Delivered),
            ("mail".into(), Delivery::Failed),
        ],
    )
    .unwrap();
    let r = s2.alert("a2").unwrap().triage.escalation.unwrap();
    assert_eq!(
        (r.delivered.clone(), r.pending.clone(), r.attempts),
        (vec!["oncall".to_string()], vec!["mail".to_string()], 1)
    );
    assert!(r.last_attempt.is_some());
    s2.record_deliveries(
        "a2",
        &[("mail".into(), Delivery::Dropped("gave up".into()))],
    )
    .unwrap();
    assert!(s2.pending_escalations().is_empty());
    assert_eq!(
        s2.alert("a2").unwrap().triage.escalation.unwrap().dropped,
        vec!["mail: gave up"]
    );

    // An alert already in an open case raises that case, with an edit entry.
    let c = s
        .create_case(
            NewCase {
                title: "Mine".into(),
                description: String::new(),
                severity: Some(Severity::Medium),
                assignee: None,
                alert_ids: vec!["a2".into()],
            },
            "ann",
        )
        .unwrap();
    let up = s
        .escalate("a2", Severity::Critical, "", "AI triage", &[], page)
        .unwrap();
    assert!(up.raised && !up.opened);
    let case = s.case(&c.id).unwrap();
    assert_eq!(case.severity, Severity::Critical);
    assert!(matches!(
        &case.timeline.last().unwrap().event,
        CaseEvent::Edited { fields } if fields == &["severity"]
    ));
    // No channels: no message kept, nothing pending.
    let r = s.alert("a2").unwrap().triage.escalation.unwrap();
    assert!(r.message.is_none() && r.pending.is_empty());

    // A case already at a higher severity is not lowered.
    let c3 = s
        .create_case(
            NewCase {
                title: "High".into(),
                description: String::new(),
                severity: Some(Severity::Critical),
                assignee: None,
                alert_ids: vec!["a3".into()],
            },
            "ann",
        )
        .unwrap();
    let same = s
        .escalate("a3", Severity::High, "x", "AI triage", &[], page)
        .unwrap();
    assert!(!same.raised);
    assert_eq!(s.case(&c3.id).unwrap().severity, Severity::Critical);

    // A closed case stays closed and unchanged, and nothing is recorded.
    let c1 = s
        .create_case(
            NewCase {
                title: "Done".into(),
                description: String::new(),
                severity: None,
                assignee: None,
                alert_ids: vec!["a1".into()],
            },
            "ann",
        )
        .unwrap();
    s.update_case(
        &c1.id,
        CaseUpdate {
            status: Some(CaseStatus::Closed),
            disposition: Some(Disposition::TruePositive),
            ..Default::default()
        },
        "ann",
    )
    .unwrap();
    let before = s.case(&c1.id).unwrap();
    let closed = s
        .escalate("a1", Severity::Critical, "late", "AI triage", &chans, page)
        .unwrap();
    assert!(closed.closed && !closed.raised);
    assert_eq!(s.case(&c1.id).unwrap(), before);
    assert!(s.alert("a1").unwrap().triage.escalation.is_none());

    // A closed alert in no case: no case is opened for it.
    let s3 = service();
    s3.triage(
        "a2",
        upd(serde_json::json!({"status": "closed", "disposition": "benign"})),
        "ann",
    )
    .unwrap();
    let closed = s3
        .escalate("a2", Severity::High, "late", "AI triage", &chans, page)
        .unwrap();
    assert!(closed.closed && closed.case_id.is_none());
    assert!(
        s3.cases(&CaseFilter {
            limit: 10,
            ..Default::default()
        })
        .is_empty()
    );

    // An escalation whose case was closed since: listed as closed.
    let s4 = service();
    let e = s4
        .escalate("a2", Severity::High, "x", "AI triage", &chans, page)
        .unwrap();
    s4.update_case(
        e.case_id.as_deref().unwrap(),
        CaseUpdate {
            status: Some(CaseStatus::Closed),
            disposition: Some(Disposition::Benign),
            ..Default::default()
        },
        "ann",
    )
    .unwrap();
    assert!(s4.pending_escalations()[0].closed);
    assert!(
        s.escalate("nope", Severity::High, "", "AI triage", &[], page)
            .is_err()
    );
}

/// 21 hosts met a rule at once: 21 alerts, each triaged on its own, read
/// in pages while more alerts fire. Every one of the 21 comes once.
#[test]
fn cursor_pages_hold_still_while_alerts_fire() {
    let h = AlertHistory::in_memory();
    for i in 0..21 {
        h.append(&alert(&format!("host{i:02}"), Severity::High))
            .unwrap();
    }
    let s = CaseService::in_memory(h.clone());
    // Triage two of them; the others stay new.
    s.triage(
        "host03",
        upd(serde_json::json!({"status": "acknowledged"})),
        "ana",
    )
    .unwrap();
    s.triage(
        "host17",
        upd(serde_json::json!({"status": "closed", "disposition": "benign"})),
        "ana",
    )
    .unwrap();
    let mut seen = Vec::new();
    let mut after = None;
    let mut pages = 0;
    loop {
        let p = s
            .queue_page(&QueueFilter {
                limit: 5,
                after: after.clone(),
                ..Default::default()
            })
            .unwrap();
        pages += 1;
        seen.extend(p.items.iter().map(|i| i.entry.alert.id.clone()));
        // A new alert between pages goes on top and shifts nothing.
        h.append(&alert(&format!("late{pages}"), Severity::Low))
            .unwrap();
        match p.next {
            Some(n) => after = Some(n),
            None => break,
        }
    }
    let want: Vec<String> = (0..21).rev().map(|i| format!("host{i:02}")).collect();
    assert_eq!(seen, want);
    assert_eq!(pages, 5);
    let t = |id: &str| s.alert(id).unwrap().triage.status;
    assert_eq!(t("host03"), AlertStatus::Acknowledged);
    assert_eq!(t("host17"), AlertStatus::Closed);
    assert_eq!(t("host04"), AlertStatus::New);
    // A cursor that is not in the list is refused, not read as the start.
    assert!(
        s.queue_page(&QueueFilter {
            limit: 5,
            after: Some("gone".into()),
            ..Default::default()
        })
        .is_err()
    );
}

mod workflow_tests {
    use super::*;
    use crate::workflow::{self, CaseTemplate, TaskStatus};

    fn plan() -> CaseTemplate {
        CaseTemplate {
            name: "Cloud key leaked".into(),
            description: String::new(),
            rules: vec!["rule-a1".into()],
            attack: vec![],
            tasks: vec![
                "Disable the key".into(),
                "Search CloudTrail for its use".into(),
                "Rotate secrets".into(),
            ],
        }
    }

    fn rich_alert(id: &str) -> HistoryEntry {
        let mut e = alert(id, Severity::High);
        e.alert.rule_id = "sigma:creds".into();
        e.alert.attack = vec!["T1552.005".into(), "credential-access".into()];
        e.alert.entity = Some("host:web01".into());
        e.alert.columns = vec![
            "src_endpoint_ip".into(),
            "actor_user_name".into(),
            "file_hash_sha256".into(),
            "http_url".into(),
            "message".into(),
        ];
        e.alert.rows = vec![vec![
            serde_json::json!("203.0.113.7"),
            serde_json::json!("alice"),
            serde_json::json!("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"),
            serde_json::json!("https://evil.example.com:8443/x?y"),
            serde_json::json!("from 198.51.100.2"),
        ]];
        e
    }

    #[test]
    fn templates_are_checked() {
        assert!(workflow::check_templates(&[plan()]).is_ok());
        let mut no_match = plan();
        no_match.rules.clear();
        assert!(
            workflow::check_templates(&[no_match])
                .unwrap_err()
                .contains("no rules")
        );
        assert!(
            workflow::check_templates(&[plan(), plan()])
                .unwrap_err()
                .contains("twice")
        );
        let mut empty = plan();
        empty.tasks = vec![" ".into()];
        assert!(workflow::check_templates(&[empty]).is_err());
    }

    #[test]
    fn a_matching_case_gets_the_plan_and_tasks_are_worked() {
        let s = service().with_templates(vec![plan()]);
        let c = s
            .create_case(
                serde_json::from_value(serde_json::json!({"title": "keys", "alert_ids": ["a1"]}))
                    .unwrap(),
                "ana",
            )
            .unwrap();
        assert_eq!(c.template.as_deref(), Some("Cloud key leaked"));
        assert_eq!(c.tasks.len(), 3);
        assert_eq!(c.tasks[0].id, 1);
        assert!(
            c.timeline
                .iter()
                .any(|t| matches!(&t.event, CaseEvent::TemplateApplied { tasks: 3, .. }))
        );
        // A case with other alerts gets nothing.
        let other = s
            .create_case(
                serde_json::from_value(serde_json::json!({"title": "other", "alert_ids": ["a2"]}))
                    .unwrap(),
                "ana",
            )
            .unwrap();
        assert!(other.tasks.is_empty());
        // Working a task.
        let c = s
            .update_task(
                &c.id,
                1,
                serde_json::from_value(serde_json::json!({"status": "done", "owner": "bo"}))
                    .unwrap(),
                "bo",
            )
            .unwrap();
        assert_eq!(c.tasks[0].status, TaskStatus::Done);
        assert_eq!(c.tasks[0].done_by.as_deref(), Some("bo"));
        assert!(c.tasks[0].done_at.is_some());
        assert!(matches!(
            s.update_task(
                &c.id,
                1,
                serde_json::from_value(serde_json::json!({"status": "done"})).unwrap(),
                "bo"
            ),
            Err(CaseError::Invalid(_))
        ));
        assert!(matches!(
            s.update_task(&c.id, 9, Default::default(), "bo"),
            Err(CaseError::NotFound(_))
        ));
        let c = s.add_task(&c.id, "Write the report", "bo").unwrap();
        assert_eq!(c.tasks.last().unwrap().id, 4);
        assert!(c.tasks.last().unwrap().template.is_none());
        // Applying the same plan twice is refused; the plan's own name works.
        assert!(matches!(
            s.apply_template_by_name(&c.id, "cloud key leaked", "bo"),
            Err(CaseError::Conflict(_))
        ));
        let c2 = s
            .apply_template_by_name(&other.id, "Cloud key leaked", "bo")
            .unwrap();
        assert_eq!(c2.tasks.len(), 3);
    }

    #[test]
    fn attack_tactics_and_techniques_match() {
        let mut t = plan();
        t.rules.clear();
        t.attack = vec!["T1552".into()];
        let h = AlertHistory::in_memory();
        h.append(&rich_alert("r1")).unwrap();
        let s = CaseService::in_memory(h).with_templates(vec![t.clone()]);
        let c = s
            .create_case(
                serde_json::from_value(serde_json::json!({"title": "x", "alert_ids": ["r1"]}))
                    .unwrap(),
                "ana",
            )
            .unwrap();
        assert_eq!(c.template.as_deref(), Some("Cloud key leaked"));
        t.attack = vec!["Credential Access".into()];
        assert!(t.matches(&c));
        t.attack = vec!["T155".into()];
        assert!(!t.matches(&c), "a prefix that is not a parent technique");
        t.attack.clear();
        t.rules = vec!["rule R*".into()];
        assert!(t.matches(&c), "rule names ignore case");
    }

    #[test]
    fn observables_come_from_rows_and_entities() {
        let h = AlertHistory::in_memory();
        h.append(&rich_alert("r1")).unwrap();
        let s = CaseService::in_memory(h);
        let c = s
            .create_case(
                serde_json::from_value(serde_json::json!({"title": "x", "alert_ids": ["r1"]}))
                    .unwrap(),
                "ana",
            )
            .unwrap();
        let got: Vec<(String, String)> = c
            .observables
            .iter()
            .map(|o| (o.kind.clone(), o.value.clone()))
            .collect();
        for want in [
            ("ip", "203.0.113.7"),
            ("user", "alice"),
            ("host", "web01"),
            (
                "hash",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            ("domain", "evil.example.com"),
        ] {
            assert!(
                got.contains(&(want.0.into(), want.1.into())),
                "{want:?} in {got:?}"
            );
        }
        assert!(
            !got.iter().any(|(_, v)| v.contains("198.51.100.2")),
            "free text is not parsed"
        );
        assert_eq!(s.observables(&c.id).unwrap(), c.observables);
        let other = s
            .create_case(
                serde_json::from_value(serde_json::json!({"title": "y"})).unwrap(),
                "ana",
            )
            .unwrap();
        assert_eq!(
            s.seen_elsewhere(&other.id)["user:alice"],
            vec![c.id.clone()]
        );
    }

    #[test]
    fn metrics_and_report() {
        let s = service().with_users(|| Some(vec!["ana".into()]));
        let c = s
            .create_case(
                serde_json::from_value(serde_json::json!({"title": "keys", "alert_ids": ["a1"]}))
                    .unwrap(),
                "ana",
            )
            .unwrap();
        let open = s
            .create_case(
                serde_json::from_value(serde_json::json!({"title": "quiet", "alert_ids": ["a2"]}))
                    .unwrap(),
                "ana",
            )
            .unwrap();
        let c = s
            .update_case(
                &c.id,
                serde_json::from_value(serde_json::json!({"tlp": "amber+strict", "pap": "red"}))
                    .unwrap(),
                "ana",
            )
            .unwrap();
        assert_eq!((c.tlp, c.pap), (Tlp::AmberStrict, Pap::Red));
        let c = s
            .update_case(
                &c.id,
                serde_json::from_value(
                    serde_json::json!({"status": "closed", "disposition": "true_positive"}),
                )
                .unwrap(),
                "ana",
            )
            .unwrap();
        let m = s.metrics(30, Utc::now());
        assert_eq!(
            (m.total.opened, m.total.closed, m.total.still_open),
            (2, 1, 1)
        );
        assert_eq!(m.by_severity["high"].closed, 1);
        assert_eq!(m.total.time_to_close.count, 1);
        // The edit acknowledged the first case; the second was never touched.
        assert_eq!(m.total.time_to_acknowledge.count, 1);
        assert!(workflow::acknowledged_at(&s.case(&open.id).unwrap()).is_none());
        let md = workflow::report(&c);
        assert!(md.starts_with("# keys\n"), "{md}");
        assert!(md.contains("**TLP:AMBER+STRICT** · **PAP:RED**"));
        assert!(md.contains("| Closed |"));
        assert!(md.contains("Rule a1"));
        let json = serde_json::to_value(&c).unwrap();
        assert_eq!(json["tlp"], "amber+strict");
        // Cases saved before this release read with the defaults.
        let mut old = json.clone();
        for k in ["tlp", "pap", "tasks", "observables", "template"] {
            old.as_object_mut().unwrap().remove(k);
        }
        let back: Case = serde_json::from_value(old).unwrap();
        assert_eq!((back.tlp, back.pap), (Tlp::Amber, Pap::Amber));
    }
}
