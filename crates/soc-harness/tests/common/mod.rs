//! Shared code of the replay tests: parse a replay's logs, run every bundled
//! rule the way the scheduler does, score the alerts against the replay's
//! Caldera-format event logs and compare with the committed `REPORT.md`.
//!
//! 重播測試的共用程式碼。

#![allow(dead_code)]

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

/// How often the scheduler runs a rule (`[detections] interval_secs`).
const TICK_SECS: i64 = 300;

/// The columns a live Sigma detection returns (`soc-server` detections.rs).
const COLUMNS: &str = "time, source_type, severity_id, device_hostname, actor_user_name, \
                       src_endpoint_ip, api_operation, http_request_url, message, uid";

pub fn severity(level: Option<&str>) -> Severity {
    match soc_sigma::severity(level) {
        "info" => Severity::Info,
        "low" => Severity::Low,
        "high" => Severity::High,
        "critical" => Severity::Critical,
        _ => Severity::Medium,
    }
}

/// An alert as the scheduler would raise it, for a rule that matched.
pub fn alert(
    name: &str,
    level: Option<&str>,
    columns: Vec<String>,
    rows: Vec<Vec<Value>>,
) -> Alert {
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

/// One replay: its folder (ending in `/`), the logs as (source, parser, file
/// under `logs/`), the SQL time range, the report title and the test name.
pub struct Replay<'a> {
    pub dir: &'a str,
    pub logs: &'a [(&'a str, &'a str, &'a str)],
    pub range: &'a str,
    pub title: &'a str,
    pub test: &'a str,
    /// Rule exceptions, as a deployment would configure them.
    pub exceptions: &'a [soc_sigma::exceptions::Exception],
}

/// Runs the replay and returns its scorecard as Markdown.
pub async fn build_report(r: &Replay<'_>) -> String {
    let Replay {
        dir,
        logs,
        range,
        title,
        test,
        exceptions,
    } = *r;
    let parsers = ParserRegistry::with_builtins();
    let mut events = Vec::new();
    let mut lines = 0;
    for (source, parser, file) in logs {
        let text = std::fs::read_to_string(format!("{dir}logs/{file}")).unwrap();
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
    for e in &mut events {
        e.received_time = e.time;
    }
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(LocalStore::new(tmp.path().join("store")));
    store.init().await.unwrap();
    store
        .write(soc_schema::to_record_batch(&events).unwrap())
        .await
        .unwrap();
    let engine = QueryEngine::new(store, QueryLimits::default());

    let files = BUNDLED_RULES
        .iter()
        .map(|(n, y)| (n.to_string(), y.to_string()));
    let mut loaded = load_all(files, &Mappings::bundled());
    assert!(loaded.failed.is_empty(), "{:?}", loaded.failed);
    let applied = soc_sigma::exceptions::apply(
        &mut loaded,
        exceptions,
        &Mappings::bundled(),
        chrono::NaiveDate::from_ymd_opt(2026, 12, 3).unwrap(),
    );
    assert!(applied.problems.is_empty(), "{:?}", applied.problems);
    let mut detections = Vec::new();
    // Single-event rules, as the scheduler runs those that alert.
    for r in loaded.standalone() {
        let out = engine
            .run(&format!(
                "SELECT {COLUMNS} FROM events WHERE {range} AND ({}) ORDER BY time",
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
    // Correlation rules, as the scheduler runs them: every 5 minutes over the
    // events received since the last run, looking back one timespan, so a
    // run that keeps going raises a new alert each time. Replayed events are
    // taken as received when they happened.
    let first = events.iter().map(|e| e.time).min().unwrap();
    let last = events.iter().map(|e| e.time).max().unwrap();
    let step = chrono::Duration::seconds(TICK_SECS);
    let lit = |t: chrono::DateTime<chrono::Utc>| {
        format!("TIMESTAMP '{}'", t.format("%Y-%m-%d %H:%M:%S%.3f"))
    };
    for c in &loaded.correlations {
        let plan = &c.translated.plan;
        let back = chrono::Duration::seconds((plan.timespan_secs + c.translated.lag_secs) as i64);
        let mut end = first - chrono::Duration::seconds(first.timestamp() % TICK_SECS) + step;
        while end <= last + step {
            let start = end - step;
            let bounds = format!(
                "{range} AND received_time < {} AND time >= {}",
                lit(end),
                lit(start - back)
            );
            let out = engine
                .run(&c.translated.sql(&bounds))
                .await
                .unwrap_or_else(|e| panic!("{}: {e}", c.origin));
            assert!(!out.result.truncated, "{}", c.origin);
            let matches = evaluate(plan, &out.result.rows, Some(start));
            if !matches.is_empty() {
                detections.push(Detection::from_alert(&alert(
                    &c.rule.title,
                    c.rule.level.as_deref(),
                    match_columns(plan),
                    matches.iter().map(|m| match_row(plan, m)).collect(),
                )));
            }
            end += step;
        }
    }
    // Replays fire nothing, so there is no latency.
    for d in &mut detections {
        d.fired_at = None;
    }

    let op = Operation::from_event_logs(
        &std::fs::read_to_string(format!("{dir}event-logs.json")).unwrap(),
    )
    .unwrap();
    let card = score(&op, detections, &Options::default());

    let mut out = String::new();
    out.push_str(&format!("# {title}\n\n"));
    out.push_str(&format!(
        "Generated by `crates/soc-harness/tests/{test}.rs`. Do not edit by hand; run \
         `HARNESS_UPDATE=1 cargo test -p soc-harness --test {test}`.\n\
         由測試自動產生，請勿手動修改。\n\n"
    ));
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

/// Compares the report with the committed one, or rewrites it when
/// `HARNESS_UPDATE` is set.
pub async fn check(r: &Replay<'_>) {
    let report = build_report(r).await;
    let path = format!("{}REPORT.md", r.dir);
    if std::env::var_os("HARNESS_UPDATE").is_some() {
        std::fs::write(&path, &report).unwrap();
        return;
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == report,
        "REPORT.md is out of date; run HARNESS_UPDATE=1 cargo test -p soc-harness --test {} \
         and commit the diff.\n\n{report}",
        r.test
    );
}
