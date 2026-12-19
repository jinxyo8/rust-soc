use std::collections::BTreeMap;

use chrono::{Duration, TimeZone, Utc};

use super::*;

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

#[test]
fn tags_give_techniques_and_tactics_and_skip_the_rest() {
    let tags = s(&[
        "attack.persistence",
        "attack.t1098.004",
        "attack.privilege_escalation",
        "attack.T1059",
        "attack.g0007",
        "attack.s0002",
        "cve.2021-44228",
        "car.2013-05-004",
        "attack.t1098.004",
        "attack.t12",
    ]);
    assert_eq!(
        from_tags(&tags),
        s(&["persistence", "T1098.004", "privilege-escalation", "T1059"])
    );
}

#[test]
fn custom_references_are_checked() {
    assert_eq!(check_ref("t1059.004").unwrap(), "T1059.004");
    assert_eq!(check_ref("attack.T1098").unwrap(), "T1098");
    assert_eq!(check_ref("Lateral_Movement").unwrap(), "lateral-movement");
    assert!(check_ref("T10").is_err());
    assert!(check_ref("G0007").is_err());
    assert!(check_ref("drop table").is_err());
    assert!(is_technique("T1059.004") && !is_technique("T1059.04"));
}

#[test]
fn bundled_matrix_loads_and_follows_revocations() {
    let m = Matrix::bundled();
    assert_eq!(m.domain, "enterprise-attack");
    assert!(m.attribution.contains("MITRE"));
    assert!(m.tactics.len() >= 14);
    assert!(m.techniques.len() > 600);
    let t = m.technique("T1098.004").unwrap();
    assert_eq!(t.parent(), Some("T1098"));
    assert!(t.tactics.iter().any(|x| x == "persistence"));
    // Every technique's tactics are columns of the matrix.
    for t in &m.techniques {
        for tac in &t.tactics {
            assert!(m.tactics.iter().any(|x| &x.short == tac), "{} {tac}", t.id);
        }
    }
    // Revoked ids resolve to their replacement; replacements are live.
    for (old, new) in &m.revoked {
        assert!(m.technique(old).is_none(), "{old} is both live and revoked");
        let r = m
            .resolve(old)
            .unwrap_or_else(|| panic!("{old} -> {new} is not live"));
        assert!(m.technique(&r.id).is_some());
    }
    // Old tactics name the ones that took them over.
    for (old, new) in &m.tactic_aliases {
        assert_eq!(m.tactics_for(old).len(), new.len(), "{old}");
    }
    assert!(m.tactics_for("no-such-tactic").is_empty());
}

#[test]
fn every_bundled_sigma_tag_is_known() {
    // The content pack is read as text here so this crate needs no Sigma
    // parser: every `attack.` tag must resolve in the pinned matrix.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../content/sigma");
    let m = Matrix::bundled();
    let mut stack = vec![root];
    let mut checked = 0;
    while let Some(dir) = stack.pop() {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
                continue;
            }
            if p.extension().and_then(|x| x.to_str()) != Some("yml") {
                continue;
            }
            let text = std::fs::read_to_string(&p).unwrap();
            for line in text.lines() {
                let Some(tag) = line.trim().strip_prefix("- ") else {
                    continue;
                };
                let Some(r) = parse_tag(tag) else { continue };
                let ok = if is_technique(&r) {
                    m.resolve(&r).is_some()
                } else {
                    !m.tactics_for(&r).is_empty()
                };
                assert!(ok, "{}: {r} is not in ATT&CK {}", p.display(), m.version);
                checked += 1;
            }
        }
    }
    assert!(checked > 50, "only {checked} tags checked");
}

fn matrix() -> Matrix {
    Matrix::from_json(
        r#"{"domain":"enterprise-attack","version":"20.1","attribution":"MITRE",
        "tactics":[{"id":"TA0002","short":"execution","name":"Execution"},
                   {"id":"TA0003","short":"persistence","name":"Persistence"},
                   {"id":"TA0005","short":"stealth","name":"Stealth"}],
        "tactic_aliases":{"defense-evasion":["stealth"]},
        "techniques":[
          {"id":"T1059","name":"Command and Scripting Interpreter","tactics":["execution"]},
          {"id":"T1059.004","name":"Unix Shell","tactics":["execution"]},
          {"id":"T1098","name":"Account Manipulation","tactics":["persistence"]},
          {"id":"T1098.004","name":"SSH Authorized Keys","tactics":["persistence"]},
          {"id":"T1685","name":"Disable or Modify Tools","tactics":["stealth"]}],
        "revoked":{"T1562.001":"T1685"}}"#,
    )
    .unwrap()
}

fn rule(id: &str, enabled: bool, attack: &[&str], sources: &[&str]) -> RuleFacts {
    RuleFacts {
        id: id.into(),
        name: id.into(),
        enabled,
        attack: s(attack),
        source_types: s(sources),
        alerts: 3,
        true_positives: 1,
        ..Default::default()
    }
}

#[test]
fn levels_follow_rules_and_their_log_sources() {
    let m = matrix();
    let now = Utc.with_ymd_and_hms(2026, 12, 19, 0, 0, 0).unwrap();
    let mut last_seen = BTreeMap::new();
    last_seen.insert("linux:auditd".to_string(), now - Duration::hours(1));
    last_seen.insert("aws:cloudtrail".to_string(), now - Duration::days(9));
    let c = coverage(CoverageInput {
        matrix: &m,
        rules: vec![
            rule(
                "keys",
                true,
                &["persistence", "T1098.004"],
                &["linux:auditd"],
            ),
            rule("shell-off", false, &["T1059.004"], &["linux:auditd"]),
            rule(
                "ct",
                true,
                &["T1059", "defense-evasion"],
                &["aws:cloudtrail"],
            ),
            rule("old-id", true, &["T1562.001"], &["linux:auditd"]),
            rule("notag", true, &["persistence"], &[]),
            rule("bad", true, &["T9999", "made-up"], &[]),
        ],
        last_seen,
        now,
        days: 30,
        from: now - Duration::days(30),
        active_days: 7,
        replays: BTreeMap::new(),
    });
    let t = |id: &str| c.techniques.iter().find(|t| t.id == id).unwrap();
    assert_eq!(t("T1098.004").level, Level::Covered);
    assert_eq!(t("T1098").level, Level::None);
    assert_eq!(t("T1098").rollup, Level::Covered, "a covered sub-technique");
    // Disabled: blind.
    assert_eq!(t("T1059.004").level, Level::Blind);
    assert_eq!(t("T1059.004").rules[0].blind, Some(BlindReason::Disabled));
    // Its log source last sent events nine days ago: blind.
    assert_eq!(t("T1059").level, Level::Blind);
    assert_eq!(t("T1059").rules[0].blind, Some(BlindReason::NoEvents));
    assert_eq!(t("T1059").rollup, Level::Blind);
    // A revoked id counts for its replacement.
    assert_eq!(t("T1685").level, Level::Covered);
    assert_eq!(t("T1685").rules[0].tagged_as.as_deref(), Some("T1562.001"));
    assert_eq!(t("T1098.004").alerts, 3);
    assert_eq!(t("T1098.004").true_positives, 1);

    assert_eq!(
        c.summary,
        Summary {
            techniques: 3,
            covered: 2,
            blind: 1,
            none: 0,
            rules: 6,
            rules_without_technique: 2,
        }
    );
    let tac = |s: &str| c.tactics.iter().find(|t| t.short == s).unwrap();
    assert_eq!(tac("persistence").tactic_only_rules, s(&["keys", "notag"]));
    assert_eq!(tac("stealth").tactic_only_rules, s(&["ct"]), "alias");
    assert_eq!(tac("execution").blind, 1);
    assert_eq!(
        c.without_technique
            .iter()
            .map(|r| r.id.as_str())
            .collect::<Vec<_>>(),
        ["notag", "bad"]
    );
    assert_eq!(c.unknown.len(), 2);
}

#[test]
fn a_rule_with_no_known_source_counts_any_recent_event() {
    let m = matrix();
    let now = Utc::now();
    let input = |seen: Option<chrono::DateTime<Utc>>| CoverageInput {
        matrix: &m,
        rules: vec![rule("custom", true, &["T1098"], &[])],
        last_seen: seen
            .map(|t| BTreeMap::from([("syslog".to_string(), t)]))
            .unwrap_or_default(),
        now,
        days: 30,
        from: now - Duration::days(30),
        active_days: 7,
        replays: BTreeMap::new(),
    };
    let level = |c: Coverage| c.techniques.iter().find(|t| t.id == "T1098").unwrap().level;
    assert_eq!(level(coverage(input(Some(now)))), Level::Covered);
    assert_eq!(level(coverage(input(None))), Level::Blind);
}

#[test]
fn navigator_layer_is_valid_and_scores_by_level() {
    let m = matrix();
    let now = Utc::now();
    let c = coverage(CoverageInput {
        matrix: &m,
        rules: vec![
            rule("keys", true, &["T1098.004"], &[]),
            rule("off", false, &["T1059"], &[]),
        ],
        last_seen: BTreeMap::from([("x".to_string(), now)]),
        now,
        days: 30,
        from: now - Duration::days(30),
        active_days: 7,
        replays: BTreeMap::new(),
    });
    let l = navigator::layer(&c, "rust-soc coverage");
    navigator::check_layer(&l).unwrap();
    let score = |id: &str| {
        l["techniques"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["techniqueID"] == id)
            .unwrap()["score"]
            .as_u64()
            .unwrap()
    };
    assert_eq!(score("T1098.004"), 2);
    assert_eq!(score("T1059"), 1);
    assert_eq!(score("T1685"), 0);
    assert_eq!(l["versions"]["attack"], "20");
    // The parent of a covered sub-technique opens it.
    let parent = l["techniques"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["techniqueID"] == "T1098")
        .unwrap();
    assert_eq!(parent["showSubtechniques"], true);

    // The checker refuses what the format does not allow.
    let mut bad = l.clone();
    bad["versions"]["layer"] = "4.4".into();
    assert!(navigator::check_layer(&bad).is_err());
    let mut bad = l.clone();
    bad["techniques"][0]["score"] = 7.into();
    assert!(navigator::check_layer(&bad).is_err());
    let mut bad = l.clone();
    bad["techniques"][0]["techniqueID"] = "TX".into();
    assert!(navigator::check_layer(&bad).is_err());
    let mut bad = l;
    bad["domain"] = "windows".into();
    assert!(navigator::check_layer(&bad).is_err());

    // The bundled matrix gives a valid layer too.
    let full = coverage(CoverageInput {
        matrix: Matrix::bundled(),
        rules: vec![],
        last_seen: BTreeMap::new(),
        now,
        days: 30,
        from: now - Duration::days(30),
        active_days: 7,
        replays: BTreeMap::new(),
    });
    navigator::check_layer(&navigator::layer(&full, "x")).unwrap();
}

#[test]
fn replays_are_recorded_merged_and_shown() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("coverage_replays.json");
    assert!(replays::read(&path).is_empty());
    let m = matrix();
    let t0 = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();
    replays::record(
        &path,
        "caldera:one",
        t0,
        &[
            ("T1098.004".into(), 2, 1),
            ("T1562.001".into(), 1, 1),
            ("T9999".into(), 1, 0),
        ],
        &m,
    )
    .unwrap();
    replays::record(
        &path,
        "caldera:two",
        t0 + Duration::days(1),
        &[("T1098.004".into(), 1, 0)],
        &m,
    )
    .unwrap();
    let r = replays::read(&path);
    assert_eq!(r.len(), 2, "{r:?}");
    assert_eq!((r["T1098.004"].steps, r["T1098.004"].detected), (1, 0));
    assert_eq!(r["T1098.004"].source, "caldera:two");
    assert_eq!(
        (r["T1685"].steps, r["T1685"].detected),
        (1, 1),
        "revoked id maps forward"
    );

    let now = Utc::now();
    let c = coverage(CoverageInput {
        matrix: &m,
        rules: vec![],
        last_seen: BTreeMap::new(),
        now,
        days: 30,
        from: now - Duration::days(30),
        active_days: 7,
        replays: r,
    });
    let t = c.techniques.iter().find(|t| t.id == "T1685").unwrap();
    assert_eq!(t.replay.as_ref().unwrap().detected, 1);
    let l = navigator::layer(&c, "x");
    navigator::check_layer(&l).unwrap();
    let cell = l["techniques"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["techniqueID"] == "T1685")
        .unwrap();
    assert!(cell["metadata"].to_string().contains("replay"), "{cell}");
}
