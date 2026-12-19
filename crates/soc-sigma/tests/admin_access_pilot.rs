//! Replays the mock admin-access pilot (`content/pilot/admin-access/`)
//! through rust-soc and reports, per scenario, which stages it can see, which
//! alerts it raises and whether it can answer "did this account reach the
//! admin backend?". The report is compared with the committed `REPORT.md`,
//! so a change in what rust-soc detects shows up as a diff. Regenerate it
//! with `PILOT_UPDATE=1 cargo test -p soc-sigma --test admin_access_pilot`.
//!
//! 将模拟的管理后台访问试点数据重播进 rust-soc，逐一情境报告看得到哪些阶段、
//! 发出哪些告警，以及能否回答「这个账号是否真的进入了管理后台？」。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::sync::Arc;

use serde::Deserialize;
use serde_json::Value;
use soc_ingest::parsers::ParserRegistry;
use soc_query::{QueryEngine, QueryLimits};
use soc_sigma::correlation::evaluate;
use soc_sigma::{BUNDLED_RULES, Mappings, SourceMap, load_all, read_dir};
use soc_store::Store;
use soc_store::local::LocalStore;

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../content/pilot/admin-access/"
);
/// All mock data falls on 2026-11-20 (UTC).
const RANGE: &str =
    "time >= TIMESTAMP '2026-11-19 00:00:00' AND time < TIMESTAMP '2026-11-22 00:00:00'";
/// Alerts at this level or above count as escalation.
const ESCALATING: &[&str] = &["medium", "high", "critical"];
const STAGES: &[&str] = &[
    "waf",
    "origin",
    "login",
    "mfa",
    "session",
    "authorization",
    "sensitive_action",
];

#[derive(Deserialize)]
struct Truth {
    scenarios: Vec<Scenario>,
}

#[derive(Deserialize)]
struct Scenario {
    id: String,
    label: String,
    reached_admin: bool,
    should_escalate: bool,
    stages: Vec<Stage>,
}

#[derive(Deserialize)]
struct Stage {
    stage: String,
    status: String,
    events: Vec<String>,
}

/// (source name, parser, file)
const LOGS: &[(&str, &str, &str)] = &[
    ("waf", "aws_waf", "aws_waf.jsonl"),
    ("armor", "gcp_cloud_armor", "cloud_armor.jsonl"),
    ("origin", "json", "origin_nginx.jsonl"),
    ("app", "json", "app_audit.jsonl"),
];

/// The scenario's own id for a stored event: `<source>:<id>`.
fn event_ref(source: &str, raw: &str) -> Option<String> {
    let v: Value = serde_json::from_str(raw).ok()?;
    let id = match source {
        "waf" => v.pointer("/httpRequest/requestId"),
        "armor" => v.get("insertId"),
        "origin" => v.get("request_id"),
        "app" => v.get("event_id"),
        _ => None,
    }?;
    Some(format!("{source}:{}", id.as_str()?))
}

fn pilot_mappings() -> Mappings {
    let mut m = Mappings::bundled();
    m.sources.push(SourceMap {
        product: Some("pilot".into()),
        service: Some("app_audit".into()),
        category: None,
        source_types: vec!["json".into()],
        json: true,
        fields: [
            ("user".to_string(), "actor_user_name".to_string()),
            ("src_ip".to_string(), "src_endpoint_ip".to_string()),
        ]
        .into(),
        delay: None,
        only: Default::default(),
        native: Vec::new(),
    });
    m.sources.push(SourceMap {
        product: Some("pilot".into()),
        service: Some("origin".into()),
        category: None,
        source_types: vec!["json".into()],
        json: true,
        fields: Default::default(),
        delay: None,
        only: Default::default(),
        native: Vec::new(),
    });
    // The office's egress range, for rules that leave office logins out.
    let office: Vec<String> = std::fs::read_to_string(format!("{DIR}lists/office_nets.txt"))
        .unwrap()
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect();
    m.with_lists([("office_nets".to_string(), office)].into())
}

async fn refs(engine: &QueryEngine, sql: &str) -> Vec<String> {
    let out = engine
        .run(sql)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
    out.result
        .rows
        .iter()
        .filter_map(|r| event_ref(r[0].as_str()?, r[1].as_str()?))
        .collect()
}

/// `dir/rule.yml` -> `rule`.
fn base_name(path: &str) -> String {
    path.rsplit('/')
        .next()
        .unwrap_or(path)
        .trim_end_matches(".yml")
        .to_string()
}

async fn build_report() -> String {
    let truth: Truth =
        serde_yaml_ng::from_str(&std::fs::read_to_string(format!("{DIR}scenarios.yml")).unwrap())
            .unwrap();

    // Ingest every log line with the parser rust-soc would use.
    let parsers = ParserRegistry::with_builtins();
    let mut events = Vec::new();
    let mut lines = 0;
    for (source, parser, file) in LOGS {
        let text = std::fs::read_to_string(format!("{DIR}logs/{file}")).unwrap();
        for line in text.lines().filter(|l| !l.is_empty()) {
            lines += 1;
            events.extend(
                parsers
                    .get(parser)
                    .unwrap()
                    .parse(source, line)
                    .unwrap_or_else(|e| panic!("{file}: {e}")),
            );
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(LocalStore::new(dir.path().join("store")));
    store.init().await.unwrap();
    store
        .write(soc_schema::to_record_batch(&events).unwrap())
        .await
        .unwrap();
    let engine = QueryEngine::new(store, QueryLimits::default());

    // Which scenario and stage each event belongs to; every line is labelled.
    let mut owner: BTreeMap<String, (usize, String)> = BTreeMap::new();
    for (i, s) in truth.scenarios.iter().enumerate() {
        for st in &s.stages {
            for e in &st.events {
                assert!(
                    owner.insert(e.clone(), (i, st.stage.clone())).is_none(),
                    "{e} is labelled twice"
                );
            }
        }
    }
    let stored: BTreeSet<String> = refs(
        &engine,
        &format!("SELECT source_name, raw_data FROM events WHERE {RANGE}"),
    )
    .await
    .into_iter()
    .collect();
    assert_eq!(stored.len(), lines, "every line is stored once");
    let unlabelled: Vec<_> = stored.iter().filter(|r| !owner.contains_key(*r)).collect();
    assert!(unlabelled.is_empty(), "unlabelled events: {unlabelled:?}");

    // Rules: the bundled ones plus the pilot's own, single-event and
    // correlation, loaded together so correlations find their base rules.
    let mappings = pilot_mappings();
    let mut files: Vec<(String, String)> = BUNDLED_RULES
        .iter()
        .map(|(n, y)| (n.to_string(), y.to_string()))
        .collect();
    files.extend(read_dir(std::path::Path::new(&format!("{DIR}rules"))).unwrap());
    files.extend(read_dir(std::path::Path::new(&format!("{DIR}rules/correlation"))).unwrap());
    let loaded = load_all(files, &mappings);
    assert!(
        loaded.failed.is_empty(),
        "rules must load: {:?}",
        loaded.failed
    );
    // alerts[scenario] = rule names (level) that matched its events
    let mut alerts: Vec<BTreeSet<String>> = vec![BTreeSet::new(); truth.scenarios.len()];
    let mut escalated = vec![false; truth.scenarios.len()];
    let mut rule_hits = Vec::new();
    for r in &loaded.rules {
        let hits = refs(
            &engine,
            &format!(
                "SELECT source_name, raw_data FROM events WHERE {RANGE} AND {}",
                r.translated.condition
            ),
        )
        .await;
        // Bundled rules that miss are noise here; pilot rules that miss are findings.
        if hits.is_empty() && !r.origin.contains("/pilot/") {
            continue;
        }
        let level = r.rule.level.clone().unwrap_or_else(|| "-".into());
        let name = base_name(&r.origin);
        let mut by_scn = BTreeSet::new();
        for h in &hits {
            let (i, _) = &owner[h];
            by_scn.insert(*i);
            if ESCALATING.contains(&level.as_str()) {
                alerts[*i].insert(format!("{name} ({level})"));
                escalated[*i] = true;
            }
        }
        rule_hits.push((name, level, hits.len().to_string(), by_scn));
    }

    // Correlation rules, evaluated the way the alert scheduler does.
    let by_uid: BTreeMap<String, String> = {
        let out = engine
            .run(&format!(
                "SELECT uid, source_name, raw_data FROM events WHERE {RANGE}"
            ))
            .await
            .unwrap();
        out.result
            .rows
            .iter()
            .filter_map(|r| {
                Some((
                    r[0].as_str()?.to_string(),
                    event_ref(r[1].as_str()?, r[2].as_str()?)?,
                ))
            })
            .collect()
    };
    // reached[scenario]: a session chain completed on its events.
    let mut reached = vec![false; truth.scenarios.len()];
    // linked[scenario]: admin actions linked edge-to-app by request ID.
    let mut linked = vec![0usize; truth.scenarios.len()];
    let mut correlation = Vec::new();
    for c in loaded
        .correlations
        .iter()
        .filter(|c| c.origin.contains("/pilot/"))
    {
        let out = engine
            .run(&c.translated.sql(RANGE))
            .await
            .unwrap_or_else(|e| panic!("{}: {e}", c.origin));
        assert!(
            !out.result.truncated,
            "{}: input cut at the row limit",
            c.origin
        );
        let matches = evaluate(&c.translated.plan, &out.result.rows, None);
        let level = c.rule.level.clone().unwrap_or_else(|| "-".into());
        let name = base_name(&c.origin);
        let mut by_scn = BTreeSet::new();
        let mut groups = Vec::new();
        for m in &matches {
            groups.push(
                m.group
                    .iter()
                    .flatten()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("/"),
            );
            let scns: BTreeSet<usize> = m
                .uids
                .iter()
                .filter_map(|u| by_uid.get(u))
                .map(|r| owner[r].0)
                .collect();
            for i in scns {
                by_scn.insert(i);
                if ESCALATING.contains(&level.as_str()) {
                    alerts[i].insert(format!("{name} ({level}): {}", groups.last().unwrap()));
                    escalated[i] = true;
                }
                if name == "pilot_session_reached_admin" {
                    reached[i] = true;
                }
                if name == "pilot_admin_request_linked" {
                    linked[i] += 1;
                }
            }
        }
        rule_hits.push((
            format!("{name} (correlation)"),
            level,
            format!("{} groups", matches.len()),
            by_scn,
        ));
        correlation.push((name, c.translated.plan.clone(), groups));
    }

    // ---------------------------------------------------------------- report
    let mut out = String::new();
    let w = &mut out;
    writeln!(w, "# Admin-access pilot: replay report").unwrap();
    writeln!(w).unwrap();
    writeln!(
        w,
        "Generated by `crates/soc-sigma/tests/admin_access_pilot.rs` from the mock data in this folder. \
         Do not edit by hand; run `PILOT_UPDATE=1 cargo test -p soc-sigma --test admin_access_pilot`."
    )
    .unwrap();
    writeln!(w, "由测试自动产生，请勿手动修改。").unwrap();
    writeln!(w).unwrap();
    writeln!(
        w,
        "{lines} log lines from {} scenarios were parsed and stored; every line is labelled.",
        truth.scenarios.len()
    )
    .unwrap();
    writeln!(w).unwrap();

    writeln!(w, "## Stage coverage / 各阶段可见度").unwrap();
    writeln!(w).unwrap();
    writeln!(
        w,
        "Stored events found per stage, out of the events the ground truth lists. \
         `missing`, `sampled`, `n/r` (not reached) and `n/a` come from the ground truth: \
         rust-soc does not yet report missing or sampled telemetry itself."
    )
    .unwrap();
    writeln!(w).unwrap();
    write!(w, "| Scenario |").unwrap();
    for s in STAGES {
        write!(w, " {s} |").unwrap();
    }
    writeln!(w).unwrap();
    write!(w, "|---|").unwrap();
    for _ in STAGES {
        write!(w, "---|").unwrap();
    }
    writeln!(w).unwrap();
    for s in &truth.scenarios {
        write!(w, "| {} |", s.id).unwrap();
        for name in STAGES {
            let cell = match s.stages.iter().find(|st| st.stage == *name) {
                None => "-".to_string(),
                Some(st) => {
                    let found = st.events.iter().filter(|e| stored.contains(*e)).count();
                    match st.status.as_str() {
                        "observed" => format!("{found}/{}", st.events.len()),
                        "sampled" => format!("{found}/{} sampled", st.events.len()),
                        "missing" => "missing".into(),
                        "not_reached" => "n/r".into(),
                        "not_applicable" => "n/a".into(),
                        other => other.into(),
                    }
                }
            };
            write!(w, " {cell} |").unwrap();
        }
        writeln!(w).unwrap();
    }
    writeln!(w).unwrap();

    writeln!(w, "## Detection / 檢測結果").unwrap();
    writeln!(w).unwrap();
    writeln!(
        w,
        "*Escalated* means a single-event or correlation Sigma rule at medium or above \
         fired on the scenario's events. *Reach answer* is rust-soc's answer to the pilot \
         question, from the `pilot_session_reached_admin` correlation: `yes` when the admin backend \
         allowed a session in and the same session then performed an admin action; `no` \
         otherwise. *Linked* counts admin actions whose request ID was found in the WAF, \
         origin and app logs."
    )
    .unwrap();
    writeln!(w).unwrap();
    writeln!(
        w,
        "| Scenario | Label | Reached admin | Should escalate | Escalated | Result | Reach answer | Linked | Why it escalated |"
    )
    .unwrap();
    writeln!(w, "|---|---|---|---|---|---|---|---|---|").unwrap();
    let mut tally: BTreeMap<&str, usize> = BTreeMap::new();
    let mut answered_right = 0;
    for (i, s) in truth.scenarios.iter().enumerate() {
        let result = match (s.should_escalate, escalated[i]) {
            (true, true) => "TP",
            (true, false) => "FN",
            (false, true) => "FP",
            (false, false) => "TN",
        };
        *tally.entry(result).or_default() += 1;
        let right = reached[i] == s.reached_admin;
        answered_right += usize::from(right);
        let why: Vec<String> = alerts[i].iter().cloned().collect();
        writeln!(
            w,
            "| {} | {} | {} | {} | {} | {} | {} {} | {} | {} |",
            s.id,
            s.label,
            if s.reached_admin { "yes" } else { "no" },
            if s.should_escalate { "yes" } else { "no" },
            if escalated[i] { "yes" } else { "no" },
            result,
            if reached[i] { "yes" } else { "no" },
            if right { "(right)" } else { "(wrong)" },
            linked[i],
            if why.is_empty() {
                "-".into()
            } else {
                why.join("; ")
            }
        )
        .unwrap();
    }
    writeln!(w).unwrap();
    writeln!(
        w,
        "Escalation: {} TP, {} FN, {} FP, {} TN. The pilot question was answered correctly for {answered_right} of {} scenarios.",
        tally.get("TP").unwrap_or(&0),
        tally.get("FN").unwrap_or(&0),
        tally.get("FP").unwrap_or(&0),
        tally.get("TN").unwrap_or(&0),
        truth.scenarios.len()
    )
    .unwrap();
    writeln!(w).unwrap();

    writeln!(w, "## Rules that fired / 觸發的規則").unwrap();
    writeln!(w).unwrap();
    writeln!(w, "| Rule | Level | Events | Scenarios |").unwrap();
    writeln!(w, "|---|---|---|---|").unwrap();
    for (name, level, n, scn) in &rule_hits {
        let ids: Vec<&str> = scn
            .iter()
            .map(|i| truth.scenarios[*i].id.as_str())
            .collect();
        let ids = if ids.is_empty() {
            "none".to_string()
        } else {
            ids.join(", ")
        };
        writeln!(w, "| {name} | {level} | {n} | {ids} |").unwrap();
    }
    writeln!(w).unwrap();

    writeln!(w, "## Correlation rules / 關聯規則").unwrap();
    writeln!(w).unwrap();
    writeln!(
        w,
        "| Rule | Type | Group by | Timespan | Groups that matched |"
    )
    .unwrap();
    writeln!(w, "|---|---|---|---|---|").unwrap();
    for (name, plan, groups) in &correlation {
        let shown: Vec<&str> = groups.iter().take(8).map(String::as_str).collect();
        let more = groups.len().saturating_sub(shown.len());
        writeln!(
            w,
            "| {name} | {:?} | {} | {} s | {}{} |",
            plan.kind,
            plan.group_by.join(", "),
            plan.timespan_secs,
            if shown.is_empty() {
                "none".to_string()
            } else {
                shown.join(", ")
            },
            if more > 0 {
                format!(" and {more} more")
            } else {
                String::new()
            }
        )
        .unwrap();
    }
    out
}

#[tokio::test]
async fn admin_access_pilot_replay_matches_report() {
    let report = build_report().await;
    let path = format!("{DIR}REPORT.md");
    if std::env::var_os("PILOT_UPDATE").is_some() {
        std::fs::write(&path, &report).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == report,
        "the pilot replay changed; review it and run \
         PILOT_UPDATE=1 cargo test -p soc-sigma --test admin_access_pilot\n\n{report}"
    );
}
