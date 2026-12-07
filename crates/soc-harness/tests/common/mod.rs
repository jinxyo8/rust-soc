//! Shared code of the replay tests: parse a replay's logs, run every bundled
//! rule the way the scheduler does, score the alerts against the replay's
//! campaign manifest and compare with the committed `REPORT.md`.
//!
//! A replay's folder holds `manifest.json` (the campaign: its period and its
//! operations' Caldera-format event logs), `logs/` and `REPORT.md`. The
//! period is the whole stretch whose alerts count, so a replay with no
//! operation in it measures what the rules raise on everyday work.
//!
//! 重播測試的共用程式碼。

#![allow(dead_code)]

use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use serde_json::Value;
use soc_cases::grouping::GroupOptions;
use soc_cases::{CaseFilter, CaseService};
use soc_detect::{AlertHistory, HistoryEntry};
use soc_harness::report::{Source, markdown};
use soc_harness::{
    Campaign, CaseRecord, Context, Detection, Labels, Manifest, Options, ProcessEvent, Scorecard,
    score,
};
use soc_ingest::parsers::ParserRegistry;
use soc_notify::{Alert, Severity};
use soc_query::{QueryEngine, QueryLimits, QueryOutput};
use soc_schema::Event;
use soc_sigma::correlation::{evaluate, match_columns, match_row};
use soc_sigma::{BUNDLED_RULES, Mappings, load_all};
use soc_store::Store;
use soc_store::local::LocalStore;

/// How often the scheduler runs a rule (`[detections] interval_secs`).
const TICK_SECS: i64 = 300;

/// How far behind now a scheduler run's window ends (`settle`).
const SETTLE_SECS: i64 = 60;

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
/// under `logs/`), the report title and the test name.
pub struct Replay<'a> {
    pub dir: &'a str,
    pub logs: &'a [(&'a str, &'a str, &'a str)],
    pub title: &'a str,
    pub test: &'a str,
    /// Rule exceptions, as a deployment would configure them.
    pub exceptions: &'a [soc_sigma::exceptions::Exception],
}

/// What a replay raised, before it is scored.
pub struct Output {
    pub campaign: Campaign,
    /// The alerts, with the time the replay clock says each fired.
    pub alerts: Vec<Alert>,
    pub detections: Vec<Detection>,
    pub events: Vec<Event>,
    pub lines: usize,
}

/// The replay's campaign, read from its manifest.
pub fn campaign(dir: &str) -> Campaign {
    let text = std::fs::read_to_string(format!("{dir}manifest.json")).unwrap();
    Manifest::parse(&text)
        .and_then(|m| {
            m.campaign(|p| {
                std::fs::read_to_string(format!("{dir}{p}")).map_err(|e| format!("{p}: {e}"))
            })
        })
        .unwrap()
}

fn lit(t: DateTime<Utc>) -> String {
    format!("TIMESTAMP '{}'", t.format("%Y-%m-%d %H:%M:%S%.3f"))
}

/// Runs the queries side by side and returns their outputs in order. A
/// replay is hundreds of small queries that do not depend on each other; the
/// order of the outputs, not of the work, decides the order of the alerts.
///
/// At most one query per CPU runs at a time. Each query's timeout (the query
/// guard's 30 s) starts when the query does, so on a slow machine a long
/// replay takes longer but no query times out while it only waits for a CPU;
/// started all at once, the last of 300 queries timed out on a CI runner.
async fn query_all(engine: &QueryEngine, queries: Vec<(String, String)>) -> Vec<QueryOutput> {
    let cpus = std::thread::available_parallelism().map_or(4, |n| n.get());
    let slots = Arc::new(tokio::sync::Semaphore::new(cpus));
    let tasks: Vec<_> = queries
        .into_iter()
        .map(|(origin, sql)| {
            let engine = engine.clone();
            let slots = slots.clone();
            tokio::spawn(async move {
                let _slot = slots.acquire_owned().await.expect("never closed");
                engine
                    .run(&sql)
                    .await
                    .unwrap_or_else(|e| panic!("{origin}: {e}"))
            })
        })
        .collect();
    let mut outs = Vec::with_capacity(tasks.len());
    for t in tasks {
        outs.push(t.await.expect("a query task panicked"));
    }
    outs
}

/// Parses the logs, runs every bundled rule over the campaign's period and
/// returns what they raised.
pub async fn run(r: &Replay<'_>) -> Output {
    let Replay {
        dir,
        logs,
        exceptions,
        ..
    } = *r;
    let campaign = campaign(dir);
    let (from, to) = campaign.period.expect("a replay's manifest has a period");
    let range = format!("time >= {} AND time < {}", lit(from), lit(to));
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
    let settle = Duration::seconds(SETTLE_SECS);
    let mut alerts: Vec<Alert> = Vec::new();
    let mut raise = |mut a: Alert, fired: DateTime<Utc>| {
        // One id per alert, as in a real history.
        a.id = format!("{}#{}", a.rule_name, alerts.len() + 1);
        a.fired_at = fired + settle;
        alerts.push(a);
    };
    // Single-event rules, as the scheduler runs those that alert. The replay
    // has no clock for them: each rule runs once over the whole period, and
    // its alert is taken as fired when its last evidence happened.
    let standalone = loaded.standalone();
    let outs = query_all(
        &engine,
        standalone
            .iter()
            .map(|r| {
                (
                    r.origin.to_string(),
                    format!(
                        "SELECT {COLUMNS} FROM events WHERE {range} AND ({}) ORDER BY time",
                        r.translated.condition
                    ),
                )
            })
            .collect(),
    )
    .await;
    for (r, out) in standalone.iter().zip(outs) {
        if out.result.rows.is_empty() {
            continue;
        }
        let columns = out.result.columns.iter().map(|c| c.name.clone()).collect();
        let a = alert(
            &r.rule.title,
            r.rule.level.as_deref(),
            columns,
            out.result.rows,
        );
        let last = Detection::from_alert(&a)
            .hits
            .iter()
            .map(|h| h.to)
            .max()
            .unwrap_or(from);
        raise(a, last);
    }
    // Correlation rules, as the scheduler runs them: every 5 minutes over the
    // events received since the last run, looking back one timespan, so a
    // run that keeps going raises a new alert each time. Replayed events are
    // taken as received when they happened.
    let first = events.iter().map(|e| e.time).min().unwrap();
    let last = events.iter().map(|e| e.time).max().unwrap();
    let step = Duration::seconds(TICK_SECS);
    let received: Vec<DateTime<Utc>> = events.iter().map(|e| e.received_time).collect();
    // The runs, as (rule, when the run started, when it ended, its SQL).
    let mut runs = Vec::new();
    for (ci, c) in loaded.correlations.iter().enumerate() {
        let back =
            Duration::seconds((c.translated.plan.timespan_secs + c.translated.lag_secs) as i64);
        let mut end = first - Duration::seconds(first.timestamp() % TICK_SECS) + step;
        while end <= last + step {
            let start = end - step;
            // A run that received nothing since the last one cannot raise a
            // new match, so it is left out: the alerts are the same, and a
            // replay with hours of quiet in it takes seconds, not minutes.
            if received.iter().any(|t| *t >= start && *t < end) {
                let bounds = format!(
                    "{range} AND received_time < {} AND time >= {}",
                    lit(end),
                    lit(start - back)
                );
                runs.push((ci, start, end, c.translated.sql(&bounds)));
            }
            end += step;
        }
    }
    let outs = query_all(
        &engine,
        runs.iter()
            .map(|(ci, _, _, sql)| (loaded.correlations[*ci].origin.to_string(), sql.clone()))
            .collect(),
    )
    .await;
    for ((ci, start, end, _), out) in runs.iter().zip(outs) {
        let c = &loaded.correlations[*ci];
        let plan = &c.translated.plan;
        assert!(!out.result.truncated, "{}", c.origin);
        let matches = evaluate(plan, &out.result.rows, Some(*start));
        if !matches.is_empty() {
            raise(
                alert(
                    &c.rule.title,
                    c.rule.level.as_deref(),
                    match_columns(plan),
                    matches.iter().map(|m| match_row(plan, m)).collect(),
                ),
                *end,
            );
        }
    }
    // Replays fire nothing, so there is no latency.
    let detections = alerts
        .iter()
        .map(|a| {
            let mut d = Detection::from_alert(a);
            d.fired_at = None;
            d
        })
        .collect();
    Output {
        campaign,
        alerts,
        detections,
        events,
        lines,
    }
}

/// The process ids of an event, from what the parsers keep: auditd's
/// `ProcessId` and `ParentProcessId` in its raw record, a syslog line's
/// `proc_id` (a process that wrote a line, with no parent).
pub fn process_event(e: &Event) -> Option<ProcessEvent> {
    let num = |v: &Value| v.as_i64().or_else(|| v.as_str()?.trim().parse().ok());
    let audit: Option<Value> = e
        .raw_data
        .as_deref()
        .and_then(|r| serde_json::from_str(r).ok());
    let (pid, ppid) = match audit.as_ref().and_then(|v| v.get("ProcessId")) {
        Some(p) => (
            num(p)?,
            audit
                .as_ref()
                .and_then(|v| v.get("ParentProcessId"))
                .and_then(num),
        ),
        None => (num(e.unmapped.as_ref()?.get("proc_id")?)?, None),
    };
    Some(ProcessEvent {
        uid: e.uid.clone(),
        host: e.device_hostname.clone(),
        time: e.time,
        pid,
        ppid,
    })
}

/// Labels by process lineage for the campaign's operations that ask for it.
pub fn labels(campaign: &Campaign, events: &[Event], opts: &Options) -> Labels {
    let procs: Vec<ProcessEvent> = events.iter().filter_map(process_event).collect();
    Labels::from_lineage(campaign, &procs, opts.skew)
}

/// The cases rust-soc's own grouper opens for the alerts, run on the
/// replay's clock: each alert is grouped when it fires.
pub fn cases(alerts: &[Alert]) -> Vec<CaseRecord> {
    let service = CaseService::in_memory(AlertHistory::in_memory());
    let opts = GroupOptions::default();
    let mut sorted: Vec<&Alert> = alerts.iter().collect();
    sorted.sort_by_key(|a| (a.fired_at, a.id.clone()));
    let entries: Vec<HistoryEntry> = sorted
        .iter()
        .map(|a| HistoryEntry {
            alert: (*a).clone(),
            deliveries: vec![],
        })
        .collect();
    for (i, e) in entries.iter().enumerate() {
        // The history, newest first, as the grouper reads it.
        let recent: Vec<HistoryEntry> = entries[..i].iter().rev().cloned().collect();
        service
            .group_alert(e, &recent, &opts, e.alert.fired_at)
            .unwrap();
    }
    service
        .cases(&CaseFilter {
            limit: 1000,
            ..Default::default()
        })
        .into_iter()
        .map(|c| {
            let subject = c.entities.first().cloned().unwrap_or_default();
            CaseRecord {
                // The grouper picks a host when an alert names one, so a case
                // about an address or a user is about evidence that names none.
                entity: if subject.starts_with("host:") {
                    subject.to_ascii_lowercase()
                } else {
                    soc_harness::exposure::NO_HOST.to_string()
                },
                opened: c.created,
                alerts: c.alerts.len(),
            }
        })
        .collect()
}

/// Scores a replay's output against a campaign (its own, or a changed copy).
pub fn score_output(out: &Output, campaign: &Campaign) -> Scorecard {
    let opts = Options::default();
    let ctx = Context {
        labels: labels(campaign, &out.events, &opts),
        cases: cases(&out.alerts),
    };
    score(campaign, out.detections.clone(), &opts, &ctx)
}

/// Runs the replay and returns its scorecard as Markdown.
pub async fn build_report(r: &Replay<'_>) -> String {
    report(r, &run(r).await)
}

/// The scorecard of what a replay raised, as Markdown.
pub fn report(r: &Replay<'_>, out: &Output) -> String {
    let card = score_output(out, &out.campaign);
    let ctx = labels(&out.campaign, &out.events, &Options::default());
    let lines = out.lines;
    let (known, labelled) = (ctx.known(), ctx.labelled());
    // A replay with no operation has no steps to label events for.
    let (en_labels, zh_labels) = if out.campaign.operations.is_empty() {
        (String::new(), String::new())
    } else {
        (
            format!(
                " Events are labelled by process lineage: {labelled} of {known} process events \
                 belong to a step."
            ),
            format!("事件以程序譜系標註：{known} 個程序事件中有 {labelled} 個屬於某個步驟。"),
        )
    };
    let mut report = String::new();
    report.push_str(&format!("# {}\n\n", r.title));
    report.push_str(&format!(
        "Generated by `crates/soc-harness/tests/{}.rs`. Do not edit by hand; run \
         `HARNESS_UPDATE=1 cargo test -p soc-harness --test {}`.\n\
         由測試自動產生，請勿手動修改。\n\n",
        r.test, r.test
    ));
    report.push_str(&markdown(
        &card,
        Source::Replay(&format!(
            "{lines} log lines from `logs/` went through rust-soc's parsers and every bundled \
             Sigma rule, single-event and correlation, the way the alert scheduler runs them, \
             except that a single-event rule runs once over the whole period, so one alert holds \
             all of its matches and counts as fired at its last evidence. Cases are opened by \
             rust-soc's own grouper.{en_labels} / `logs/` 的 {lines} 行記錄經過 rust-soc \
             的解析器與所有內建 Sigma 規則（單一事件與關聯），方式與告警排程器相同，但單一事件\
             規則對整段期間只執行一次，因此一個告警包含它的所有命中，並視為在最後一筆證據發生\
             時觸發。案件由 rust-soc 自己的歸組器開啟。{zh_labels}"
        )),
    ));
    report
}

/// Compares the report with the committed one, or rewrites it when
/// `HARNESS_UPDATE` is set.
pub async fn check(r: &Replay<'_>) {
    check_report(r, &build_report(r).await);
}

/// Like [`check`], for a replay that has already run.
pub fn check_report(r: &Replay<'_>, report: &str) {
    let path = format!("{}REPORT.md", r.dir);
    if std::env::var_os("HARNESS_UPDATE").is_some() {
        std::fs::write(&path, report).unwrap();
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

/// Two replays of the same logs give the same report.
pub async fn assert_repeatable(r: &Replay<'_>) {
    let (a, b) = (build_report(r).await, build_report(r).await);
    assert!(
        a == b,
        "two replays of the same logs differ:\n{a}\n----\n{b}"
    );
}
