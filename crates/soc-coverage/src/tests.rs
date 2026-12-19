use super::*;

fn tags(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn t(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
}

#[test]
fn bundled_matrix_loads() {
    let m = Matrix::bundled();
    assert_eq!(m.domain, "enterprise-attack");
    assert_eq!(m.major_version(), "20");
    assert!(m.notice.contains("MITRE"));
    assert!(m.tactics.iter().any(|t| t.short_name == "persistence"));
    let ssh = m.technique("T1098.004").unwrap();
    assert_eq!(ssh.name, "SSH Authorized Keys");
    assert_eq!(ssh.parent(), Some("T1098"));
    // Every technique's tactics are matrix columns.
    for tech in &m.techniques {
        for tac in &tech.tactics {
            assert!(
                m.tactics.iter().any(|x| &x.short_name == tac),
                "{} {tac}",
                tech.id
            );
        }
    }
    // Every revoked id points at a technique the matrix has.
    for (old, new) in &m.revoked {
        assert!(m.technique(new).is_some(), "{old} -> {new}");
    }
}

#[test]
fn sigma_tags_become_attack_ids() {
    let m = Matrix::bundled();
    let got = attack_from_tags(
        &tags(&[
            "attack.persistence",
            "attack.t1098.004",
            "attack.T1098.004",
            "attack.privilege_escalation",
            "attack.defense_evasion",
            "attack.g0016",
            "attack.s0002",
            "cve.2021-44228",
            "attack.not_a_tactic",
            "attack.t9999",
        ]),
        m,
    );
    assert_eq!(
        got,
        tags(&[
            "persistence",
            "T1098.004",
            "privilege-escalation",
            "defense-evasion",
            "T9999"
        ])
    );
}

#[test]
fn revoked_technique_ids_move_to_their_replacement() {
    let m = Matrix::bundled();
    // ATT&CK 20 revoked Impair Defenses: Disable or Modify Tools.
    let got = attack_from_tags(&tags(&["attack.t1562.001"]), m);
    assert_eq!(got, tags(&["T1685"]));
    assert_eq!(
        normalize_attack(&tags(&["t1562.001"]), m).unwrap(),
        tags(&["T1685"])
    );
}

#[test]
fn typed_attack_ids_are_cleaned_or_refused() {
    let m = Matrix::bundled();
    assert_eq!(
        normalize_attack(
            &tags(&[" t1059.004 ", "Privilege Escalation", "", "persistence"]),
            m
        )
        .unwrap(),
        tags(&["T1059.004", "privilege-escalation", "persistence"])
    );
    assert!(
        normalize_attack(&tags(&["bogus"]), m)
            .unwrap_err()
            .contains("bogus")
    );
}

#[test]
fn technique_ids_are_recognised() {
    for ok in ["T1059", "T1059.004"] {
        assert!(is_technique_id(ok));
    }
    for bad in ["T105", "t1059", "T1059.4", "T1059.0041", "TA0003", ""] {
        assert!(!is_technique_id(bad), "{bad}");
    }
}

fn rule(id: &str, enabled: bool, attack: &[&str], sources: &[&str]) -> RuleInfo {
    RuleInfo {
        id: id.into(),
        name: format!("rule {id}"),
        enabled,
        attack: tags(attack),
        source_types: tags(sources),
        origin: None,
    }
}

#[test]
fn levels_follow_rules_and_their_log_sources() {
    let m = Matrix::bundled();
    let now = t("2026-12-19T00:00:00Z");
    let rules = vec![
        // Live: auditd sent events yesterday.
        rule("a", true, &["persistence", "T1098.004"], &["linux_auditd"]),
        // Blind: CloudTrail is silent.
        rule("b", true, &["T1078.004"], &["aws_cloudtrail"]),
        // Blind: disabled although its source sends.
        rule("c", false, &["T1059.004"], &["linux_auditd"]),
        // Covered with no known source (counted as covered, said so).
        rule("d", true, &["T1110"], &[]),
        // Tactic only.
        rule("e", true, &["discovery"], &["linux_auditd"]),
        // Unknown technique id.
        rule("f", true, &["T9999"], &["linux_auditd"]),
        // A source last seen 8 days ago is too old.
        rule("g", true, &["T1136.001"], &["syslog"]),
    ];
    let seen = BTreeMap::from([
        ("linux_auditd".to_string(), t("2026-12-18T10:00:00Z")),
        ("syslog".to_string(), t("2026-12-11T00:00:00Z")),
    ]);
    let alerts = vec![
        AlertInfo {
            rule_id: "a".into(),
            attack: tags(&["persistence", "T1098.004"]),
            true_positive: true,
        },
        AlertInfo {
            rule_id: "a".into(),
            attack: tags(&["T1098.004"]),
            true_positive: false,
        },
    ];
    let replays = BTreeMap::from([(
        "T1098.004".to_string(),
        ReplayResult {
            source: "caldera-discovery".into(),
            at: now,
            steps: 2,
            detected: 1,
        },
    )]);
    let r = coverage(&Inputs {
        matrix: m,
        rules: &rules,
        alerts: &alerts,
        source_seen: &seen,
        replays: &replays,
        now,
        days: 30,
    });
    let get = |id: &str| r.techniques.iter().find(|x| x.id == id).unwrap();
    let ssh = get("T1098.004");
    assert_eq!(ssh.level, Level::Covered);
    assert_eq!(ssh.rules[0].status, RuleStatus::Live);
    assert_eq!((ssh.alerts, ssh.true_positives), (2, 1));
    assert_eq!(ssh.replay.as_ref().unwrap().detected, 1);
    // The parent folds in its sub-technique.
    assert_eq!(get("T1098").level, Level::None);
    assert_eq!(get("T1098").rollup, Level::Covered);
    assert_eq!(get("T1078.004").level, Level::Blind);
    assert_eq!(get("T1078.004").rules[0].status, RuleStatus::NoData);
    assert_eq!(get("T1059.004").level, Level::Blind);
    assert_eq!(get("T1059.004").rules[0].status, RuleStatus::Disabled);
    assert_eq!(get("T1110").rules[0].status, RuleStatus::UnknownSource);
    assert_eq!(get("T1110").level, Level::Covered);
    assert_eq!(get("T1136.001").level, Level::Blind);
    assert_eq!(get("T1003").level, Level::None);
    assert_eq!(r.unknown.get("T9999").unwrap(), &tags(&["f"]));
    let disc = r
        .tactics
        .iter()
        .find(|x| x.tactic.short_name == "discovery")
        .unwrap();
    assert_eq!(disc.tactic_only_rules, tags(&["e"]));
    assert_eq!(r.summary.rules_untagged, 1);
    assert_eq!(r.summary.rules_tagged, 6);
    assert_eq!(r.summary.tested_by_replay, 1);
    assert_eq!(
        r.summary.covered + r.summary.blind + r.summary.none,
        m.techniques.len()
    );
    assert_eq!(r.summary.covered, 2);
    assert_eq!(r.summary.blind, 3);
}

#[test]
fn navigator_layer_passes_the_layer_format_checks() {
    let m = Matrix::bundled();
    let now = t("2026-12-19T00:00:00Z");
    let rules = vec![
        rule("a", true, &["T1098.004"], &["linux_auditd"]),
        rule("b", false, &["T1059.004"], &["linux_auditd"]),
    ];
    let seen = BTreeMap::from([("linux_auditd".to_string(), now)]);
    let r = coverage(&Inputs {
        matrix: m,
        rules: &rules,
        alerts: &[],
        source_seen: &seen,
        replays: &BTreeMap::new(),
        now,
        days: 30,
    });
    let layer = navigator_layer(&r, "rust-soc coverage");
    assert_eq!(check_layer(&layer, m), Vec::<String>::new());
    assert_eq!(layer["versions"]["attack"], "20");
    let techs = layer["techniques"].as_array().unwrap();
    assert_eq!(techs.len(), m.techniques.len());
    let score = |id: &str| {
        techs.iter().find(|x| x["techniqueID"] == id).unwrap()["score"]
            .as_u64()
            .unwrap()
    };
    assert_eq!(
        (score("T1098.004"), score("T1059.004"), score("T1003")),
        (2, 1, 0)
    );
    // The checks do catch a broken layer.
    let mut bad = layer.clone();
    bad["techniques"][0]["techniqueID"] = "X1".into();
    bad["techniques"][1]["score"] = 7.into();
    bad["versions"]["layer"] = "3".into();
    assert_eq!(check_layer(&bad, m).len(), 3, "{:?}", check_layer(&bad, m));
}

#[test]
fn replay_results_are_kept_newest_per_technique() {
    let m = Matrix::bundled();
    let dir = std::env::temp_dir().join(format!("soc-coverage-{}", std::process::id()));
    let path = dir.join("coverage_replays.json");
    let _ = std::fs::remove_file(&path);
    assert!(read_replays(&path).is_empty());
    record_replays(
        &path,
        "caldera-discovery",
        t("2026-12-01T00:00:00Z"),
        &[
            ("T1033".into(), 1, 1),
            ("t1087.001".into(), 2, 0),
            ("T1087.001".into(), 1, 1),
            ("T9999".into(), 1, 1),
        ],
        m,
    )
    .unwrap();
    record_replays(
        &path,
        "linux-intrusion",
        t("2026-12-02T00:00:00Z"),
        &[("T1033".into(), 3, 0)],
        m,
    )
    .unwrap();
    let r = read_replays(&path);
    assert_eq!(r.len(), 2, "{r:?}");
    assert_eq!(r["T1087.001"].steps, 3);
    assert_eq!(r["T1087.001"].detected, 1);
    assert_eq!(r["T1033"].source, "linux-intrusion");
    assert_eq!(r["T1033"].detected, 0);
    std::fs::remove_dir_all(dir).unwrap();
}
