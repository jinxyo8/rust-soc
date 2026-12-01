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
use soc_sigma::{BUNDLED_RULES, Mappings, SourceMap, load, parse_rule, read_dir};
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
/// Entity-counting thresholds for the hand-written SQL checks.
const ACCOUNTS_PER_SOURCE: usize = 10;
const SOURCES_PER_ACCOUNT: usize = 10;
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
    });
    m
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

/// Values of the first column.
async fn keys(engine: &QueryEngine, sql: &str) -> Vec<String> {
    let out = engine
        .run(sql)
        .await
        .unwrap_or_else(|e| panic!("{sql}: {e}"));
    out.result
        .rows
        .iter()
        .filter_map(|r| r[0].as_str().map(str::to_string))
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

fn app_field(path: &str) -> String {
    format!(
        "CASE WHEN source_type = 'json' THEN json_get_string(parse_json(raw_data), '{path}') END"
    )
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

    // Single-event rules: the bundled ones plus the pilot's own.
    let mappings = pilot_mappings();
    let mut files: Vec<(String, String)> = BUNDLED_RULES
        .iter()
        .map(|(n, y)| (n.to_string(), y.to_string()))
        .collect();
    files.extend(read_dir(std::path::Path::new(&format!("{DIR}rules"))).unwrap());
    let (rules, bad) = load(files, &mappings);
    assert!(bad.is_empty(), "single-event rules must load: {bad:?}");
    // alerts[scenario] = rule names (level) that matched its events
    let mut alerts: Vec<BTreeSet<String>> = vec![BTreeSet::new(); truth.scenarios.len()];
    let mut escalated = vec![false; truth.scenarios.len()];
    let mut rule_hits = Vec::new();
    for r in &rules {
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
        rule_hits.push((name, level, hits.len(), by_scn));
    }

    // Entity counting with hand-written SQL, as a scheduled alert rule can
    // run it today (an alert rule fires when its query returns rows).
    let event = app_field("event");
    let outcome = app_field("outcome");
    let per_source_sql = format!(
        "SELECT src_endpoint_ip, count(DISTINCT actor_user_name) AS n FROM events \
         WHERE {RANGE} AND source_name = 'app' AND {event} = 'auth.login' \
         GROUP BY src_endpoint_ip HAVING count(DISTINCT actor_user_name) >= {ACCOUNTS_PER_SOURCE} ORDER BY src_endpoint_ip"
    );
    let per_account_sql = format!(
        "SELECT actor_user_name, count(DISTINCT src_endpoint_ip) AS n FROM events \
         WHERE {RANGE} AND source_name = 'app' AND {event} = 'auth.login' AND {outcome} = 'failure' \
         GROUP BY actor_user_name HAVING count(DISTINCT src_endpoint_ip) >= {SOURCES_PER_ACCOUNT} ORDER BY actor_user_name"
    );
    let mut counting: Vec<BTreeSet<String>> = vec![BTreeSet::new(); truth.scenarios.len()];
    let mut counting_keys = Vec::new();
    for (check, sql, column) in [
        ("accounts per source", &per_source_sql, "src_endpoint_ip"),
        ("sources per account", &per_account_sql, "actor_user_name"),
    ] {
        let flagged = keys(&engine, sql).await;
        for k in &flagged {
            let hits = refs(
                &engine,
                &format!(
                    "SELECT source_name, raw_data FROM events WHERE {RANGE} AND source_name = 'app' \
                     AND {event} = 'auth.login' AND {column} = '{}'",
                    k.replace('\'', "''")
                ),
            )
            .await;
            for h in hits {
                let (i, _) = &owner[&h];
                counting[*i].insert(format!("{check}: {k}"));
                escalated[*i] = true;
            }
        }
        counting_keys.push((check, flagged));
    }

    // Correlation rules: what the pilot actually needs.
    let mut correlation = Vec::new();
    for (name, yaml) in read_dir(std::path::Path::new(&format!("{DIR}rules/correlation"))).unwrap()
    {
        let res = match parse_rule(&yaml) {
            Ok(_) => "loads".to_string(),
            Err(e) => format!("rejected: {e}"),
        };
        correlation.push((base_name(&name), res));
    }
    let correlation_works = correlation.iter().all(|(_, r)| r == "loads");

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

    writeln!(w, "## Detection today / 目前的检测结果").unwrap();
    writeln!(w).unwrap();
    writeln!(
        w,
        "*Escalated* means a single-event Sigma rule at medium or above, or a hand-written \
         entity-counting SQL rule, fired on the scenario's events. *Reach answered* means \
         rust-soc linked the stages of one subject and concluded whether the admin backend \
         was reached."
    )
    .unwrap();
    writeln!(w).unwrap();
    writeln!(
        w,
        "| Scenario | Label | Reached admin | Should escalate | Escalated today | Result | Reach answered | Why it escalated |"
    )
    .unwrap();
    writeln!(w, "|---|---|---|---|---|---|---|---|").unwrap();
    let mut tally: BTreeMap<&str, usize> = BTreeMap::new();
    for (i, s) in truth.scenarios.iter().enumerate() {
        let result = match (s.should_escalate, escalated[i]) {
            (true, true) => "TP",
            (true, false) => "FN",
            (false, true) => "FP",
            (false, false) => "TN",
        };
        *tally.entry(result).or_default() += 1;
        let mut why: Vec<String> = alerts[i].iter().cloned().collect();
        why.extend(counting[i].iter().cloned());
        writeln!(
            w,
            "| {} | {} | {} | {} | {} | {} | {} | {} |",
            s.id,
            s.label,
            if s.reached_admin { "yes" } else { "no" },
            if s.should_escalate { "yes" } else { "no" },
            if escalated[i] { "yes" } else { "no" },
            result,
            if correlation_works { "?" } else { "no" },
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
        "Escalation: {} TP, {} FN, {} FP, {} TN. The pilot question was answered for 0 of {} scenarios.",
        tally.get("TP").unwrap_or(&0),
        tally.get("FN").unwrap_or(&0),
        tally.get("FP").unwrap_or(&0),
        tally.get("TN").unwrap_or(&0),
        truth.scenarios.len()
    )
    .unwrap();
    writeln!(w).unwrap();

    writeln!(w, "## Rules that fired / 触发的规则").unwrap();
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
    for (check, flagged) in &counting_keys {
        writeln!(
            w,
            "| SQL: {check} ≥ {} | high | - | flagged {} |",
            if *check == "accounts per source" {
                ACCOUNTS_PER_SOURCE
            } else {
                SOURCES_PER_ACCOUNT
            },
            if flagged.is_empty() {
                "none".into()
            } else {
                flagged.join(", ")
            }
        )
        .unwrap();
    }
    writeln!(w).unwrap();

    writeln!(w, "## Correlation rules / 关联规则").unwrap();
    writeln!(w).unwrap();
    writeln!(w, "| Rule | Result |").unwrap();
    writeln!(w, "|---|---|").unwrap();
    for (name, res) in &correlation {
        writeln!(w, "| {name} | {res} |").unwrap();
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
