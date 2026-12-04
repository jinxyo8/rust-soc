//! Replays the CyberStrike-like intrusion (`content/harness/cyberstrike/`)
//! through rust-soc's parsers and bundled rules, scores the alerts against
//! the run's Caldera-format event logs, and compares the scorecard with the
//! committed `REPORT.md`. A change in what rust-soc detects shows up as a
//! diff of that file. Regenerate it with
//! `HARNESS_UPDATE=1 cargo test -p soc-harness --test cyberstrike`.
//!
//! 將 CyberStrike 類入侵的記錄重播進 rust-soc 的解析器與內建規則，用 Caldera
//! 格式的事件紀錄評分，並與已提交的 REPORT.md 比對。

use std::sync::Arc;

use serde_json::Value;
use soc_harness::report::{Source, markdown};
use soc_harness::{Detection, Operation, Options, score};
use soc_ingest::parsers::ParserRegistry;
use soc_notify::{Alert, Severity};
use soc_query::{QueryEngine, QueryLimits};
use soc_sigma::correlation::{evaluate, match_columns, match_row};
use soc_sigma::{BUNDLED_RULES, Mappings, load_all};
use soc_store::Store;
use soc_store::local::LocalStore;

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../content/harness/cyberstrike/"
);
const RANGE: &str =
    "time >= TIMESTAMP '2026-12-01 00:00:00' AND time < TIMESTAMP '2026-12-04 00:00:00'";
/// The columns a live Sigma detection returns (`soc-server` detections.rs).
const COLUMNS: &str = "time, source_type, severity_id, device_hostname, actor_user_name, \
                       src_endpoint_ip, api_operation, http_request_url, message, uid";

/// (source name, parser, file), as a deployment would configure them.
const LOGS: &[(&str, &str, &str)] = &[
    ("web01_nginx", "nginx_access", "web01_nginx.log"),
    ("web03_nginx", "nginx_access", "web03_nginx.log"),
    ("auth", "syslog", "auth.log"),
    ("audit", "auditd", "audit.log"),
];

fn severity(level: Option<&str>) -> Severity {
    match soc_sigma::severity(level) {
        "info" => Severity::Info,
        "low" => Severity::Low,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        _ => Severity::Medium,
    }
}

/// An alert as the scheduler would raise it, for a rule that matched.
fn alert(name: &str, level: Option<&str>, columns: Vec<String>, rows: Vec<Vec<Value>>) -> Alert {
    let at = chrono::DateTime::parse_from_rfc3339("2026-12-02T00:00:00Z")
        .unwrap()
        .to_utc();
    Alert {
        id: name.to_string(),
        rule_id: name.to_string(),
        rule_name: name.to_string(),
        severity: severity(level),
        description: None,
        fired_at: at,
        window_from: at,
        window_to: at,
        row_count: rows.len(),
        truncated: false,
        columns,
        rows,
        sql: String::new(),
    }
}

async fn build_report() -> String {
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
                    .unwrap_or_else(|e| panic!("{file}: {e}: {line}")),
            );
        }
    }
    assert_eq!(events.len(), lines, "one event per line");
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(LocalStore::new(dir.path().join("store")));
    store.init().await.unwrap();
    store
        .write(soc_schema::to_record_batch(&events).unwrap())
        .await
        .unwrap();
    let engine = QueryEngine::new(store, QueryLimits::default());

    let files = BUNDLED_RULES
        .iter()
        .map(|(n, y)| (n.to_string(), y.to_string()));
    let loaded = load_all(files, &Mappings::bundled());
    assert!(loaded.failed.is_empty(), "{:?}", loaded.failed);
    let mut detections = Vec::new();
    // Single-event rules, as the scheduler runs those that alert.
    for r in loaded.standalone() {
        let out = engine
            .run(&format!(
                "SELECT {COLUMNS} FROM events WHERE {RANGE} AND ({}) ORDER BY time",
                r.translated.condition
            ))
            .await
            .unwrap_or_else(|e| panic!("{}: {e}", r.origin));
        if out.result.rows.is_empty() {
            continue;
        }
        let columns = out.result.columns.iter().map(|c| c.name.clone()).collect();
        detections.push(Detection::from_alert(&alert(
            &r.rule.title,
            r.rule.level.as_deref(),
            columns,
            out.result.rows,
        )));
    }
    // Correlation rules: one alert per group that met the rule.
    for c in &loaded.correlations {
        let out = engine
            .run(&c.translated.sql(RANGE))
            .await
            .unwrap_or_else(|e| panic!("{}: {e}", c.origin));
        assert!(!out.result.truncated, "{}", c.origin);
        let plan = &c.translated.plan;
        let matches = evaluate(plan, &out.result.rows, None);
        if matches.is_empty() {
            continue;
        }
        detections.push(Detection::from_alert(&alert(
            &c.rule.title,
            c.rule.level.as_deref(),
            match_columns(plan),
            matches.iter().map(|m| match_row(plan, m)).collect(),
        )));
    }
    // Replays fire nothing, so there is no latency.
    for d in &mut detections {
        d.fired_at = None;
    }

    let op = Operation::from_event_logs(
        &std::fs::read_to_string(format!("{DIR}event-logs.json")).unwrap(),
    )
    .unwrap();
    let card = score(&op, detections, &Options::default());

    let mut out = String::new();
    out.push_str("# CyberStrike-like replay: scorecard / CyberStrike 類重播評分\n\n");
    out.push_str(
        "Generated by `crates/soc-harness/tests/cyberstrike.rs`. Do not edit by hand; run \
         `HARNESS_UPDATE=1 cargo test -p soc-harness --test cyberstrike`.\n\
         由測試自動產生，請勿手動修改。\n\n",
    );
    out.push_str(&markdown(
        &card,
        Source::Replay(&format!(
            "{lines} log lines from `logs/` went through rust-soc's parsers and every bundled \
             Sigma rule, single-event and correlation, the way the alert scheduler runs them. \
             / `logs/` 的 {lines} 行記錄經過 rust-soc 的解析器與所有內建 Sigma 規則（單一事件與關聯）。"
        )),
    ));
    out
}

#[tokio::test]
async fn cyberstrike_scorecard_matches_report() {
    let report = build_report().await;
    let path = format!("{DIR}REPORT.md");
    if std::env::var_os("HARNESS_UPDATE").is_some() {
        std::fs::write(&path, &report).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == report,
        "REPORT.md is out of date; run HARNESS_UPDATE=1 cargo test -p soc-harness --test cyberstrike \
         and commit the diff.\n\n{report}"
    );
}
