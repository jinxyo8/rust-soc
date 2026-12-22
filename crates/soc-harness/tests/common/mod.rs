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
use soc_agentmon::{AgentTagger, AgentsConfig, Directory};
use soc_cases::grouping::GroupOptions;
use soc_cases::{CaseFilter, CaseService};
use soc_detect::{AlertHistory, AlertService, DetectOptions, HistoryEntry};
use soc_harness::report::{Source, markdown};
use soc_harness::{
    Campaign, CaseRecord, Context, Detection, Labels, Manifest, Options, ProcessEvent, Scorecard,
    score,
};
use soc_ingest::parsers::ParserRegistry;
use soc_notify::{Alert, Channels, Notifier, RetryPolicy, Severity};
use soc_pipeline::Transform;
use soc_query::{QueryEngine, QueryLimits};
use soc_schema::Event;
use soc_server::config::DetectionsConfig;
use soc_server::{agents, detections};
use soc_sigma::correlation::evaluate;
use soc_store::Store;
use soc_store::local::LocalStore;

/// How far behind now a scheduler run's window ends (`settle`).
const SETTLE_SECS: i64 = 60;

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
        ..Default::default()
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
    /// AI agent monitoring (ADR 0047), for a replay about agents; `None`
    /// replays without it.
    pub agents: Option<AgentsReplay>,
    /// Start the scheduler at the campaign's period instead of at the first
    /// event: events before the period are history only, which rules that
    /// compare with the past (first-seen, an agent's usual pace) read.
    pub history_before_period: bool,
}

/// AI agent monitoring in a replay: the `agents` list and `[agents]`, as a
/// deployment would have them.
#[derive(Clone)]
pub struct AgentsReplay {
    /// The list, as a CSV file in the replay's folder.
    pub list_csv: &'static str,
    pub config: AgentsConfig,
}

/// What a replay raised, before it is scored.
pub struct Output {
    pub campaign: Campaign,
    /// The alerts, with the time the replay clock says each fired.
    pub alerts: Vec<Alert>,
    pub detections: Vec<Detection>,
    pub events: Vec<Event>,
    /// The log line each event came from (`<file>:<line>`) and its uid.
    pub records: Vec<(String, String)>,
    pub lines: usize,
    /// Per rule, from raw matches to notifications.
    pub pipeline: Vec<RuleStats>,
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

/// Runs the queries side by side and returns their outputs in order.
///
/// At most one query per CPU runs at a time. Each query's timeout (the query
/// guard's 30 s) starts when the query does, so on a slow machine a long
/// replay takes longer but no query times out while it only waits for a CPU.
async fn query_all(
    engine: &QueryEngine,
    queries: Vec<(String, String, bool)>,
) -> Vec<soc_query::QueryOutput> {
    let cpus = std::thread::available_parallelism().map_or(4, |n| n.get());
    let slots = Arc::new(tokio::sync::Semaphore::new(cpus));
    let tasks: Vec<_> = queries
        .into_iter()
        .map(|(origin, sql, paged)| {
            let engine = engine.clone();
            let slots = slots.clone();
            tokio::spawn(async move {
                let _slot = slots.acquire_owned().await.expect("never closed");
                // A correlation reads every event, as the scheduler does.
                let out = if paged {
                    engine.run_paged(&sql, usize::MAX - 1).await
                } else {
                    engine.run(&sql).await
                };
                out.unwrap_or_else(|e| panic!("{origin}: {e}"))
            })
        })
        .collect();
    let mut outs = Vec::with_capacity(tasks.len());
    for t in tasks {
        outs.push(t.await.expect("a query task panicked"));
    }
    outs
}

/// The notification channel every replayed rule sends to; it records what
/// it was sent.
struct Recorder {
    sent: std::sync::Mutex<Vec<Alert>>,
}

#[async_trait::async_trait]
impl Notifier for Recorder {
    fn name(&self) -> &str {
        CHANNEL
    }
    fn kind(&self) -> &'static str {
        "replay"
    }
    async fn send(&self, a: &Alert) -> Result<(), soc_notify::NotifyError> {
        self.sent.lock().unwrap().push(a.clone());
        Ok(())
    }
}

const CHANNEL: &str = "replay";

/// What one rule did in a replay, at each stage from a match to a message.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RuleStats {
    pub name: String,
    pub correlation: bool,
    /// Matching events (single-event rule) or groups that met the
    /// correlation, over the whole replay at once, with no scheduler.
    pub raw: usize,
    /// The raw query hit the row limit, so `raw` is a lower bound.
    pub raw_truncated: bool,
    /// Alerts the scheduler stored in the alert history.
    pub alerts: usize,
    /// Rows in those alerts: events, or correlation groups.
    pub alert_rows: usize,
    /// Alerts delivered to the notification channel.
    pub notified: usize,
    /// Matches the scheduler held back (throttle, or a burst that already
    /// alerted).
    pub suppressed: u64,
}

/// Parses the logs and replays them through rust-soc's own alert scheduler
/// (`soc_detect::AlertService::run_due`), on a clock that the replay
/// drives: the Sigma rules are loaded the way the server loads them
/// (`soc_server::detections::load`, building blocks left out, exceptions
/// applied), each event counts as received when it happened, and the
/// scheduler runs every rule each `interval_secs` with its usual settle
/// delay, windows, correlation burst suppression and throttle. The alerts
/// are what the alert history holds afterwards.
///
/// With [`Replay::agents`] every event also goes through the agent tagger,
/// in time order, before it is stored, and the agent rules run next to the
/// Sigma rules, as they do in the server.
pub async fn run(r: &Replay<'_>) -> Output {
    let Replay {
        dir,
        logs,
        exceptions,
        history_before_period,
        ..
    } = *r;
    let campaign = campaign(dir);
    assert!(
        campaign.period.is_some(),
        "a replay's manifest has a period"
    );
    let parsers = ParserRegistry::with_builtins();
    let mut events = Vec::new();
    let mut records = Vec::new();
    let mut lines = 0;
    for (source, parser, file) in logs {
        let text = std::fs::read_to_string(format!("{dir}logs/{file}")).unwrap();
        for (n, line) in text.lines().enumerate().filter(|(_, l)| !l.is_empty()) {
            lines += 1;
            let parsed = parsers
                .get(parser)
                .unwrap()
                .parse(source, line)
                .unwrap_or_else(|e| panic!("{file}: {e}: {line}"));
            records.extend(
                parsed
                    .iter()
                    .map(|e| (format!("{file}:{}", n + 1), e.uid.clone())),
            );
            events.extend(parsed);
        }
    }
    assert_eq!(events.len(), lines, "one event per line");
    for e in &mut events {
        e.received_time = e.time;
    }
    if let Some(a) = &r.agents {
        let lists = soc_lists::ListStore::in_memory();
        let csv = std::fs::read_to_string(format!("{dir}{}", a.list_csv)).unwrap();
        let (columns, rows) = soc_lists::parse_csv(&csv).unwrap();
        lists.put("agents", "", columns, rows, None).unwrap();
        let tagger = AgentTagger::new(a.config.clone(), lists, Arc::new(Directory::in_memory()));
        // The tagger follows processes and learns names as time passes, so
        // the logs are merged into one stream first.
        events.sort_by_key(|e| e.time);
        for e in &mut events {
            tagger.apply(e);
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(LocalStore::new(tmp.path().join("store")));
    store.init().await.unwrap();
    store
        .write(soc_schema::to_record_batch(&events).unwrap())
        .await
        .unwrap();

    let first = events.iter().map(|e| e.received_time).min().unwrap();
    let last = events.iter().map(|e| e.received_time).max().unwrap();
    let clock = Arc::new(std::sync::Mutex::new(first));
    let engine = {
        let clock = clock.clone();
        QueryEngine::new(store, QueryLimits::default())
            .with_clock(Arc::new(move || *clock.lock().unwrap()))
    };

    let cfg = DetectionsConfig {
        exceptions: exceptions.to_vec(),
        channels: vec![CHANNEL.into()],
        ..Default::default()
    };
    let (mut rules, failed) = detections::load(&cfg).unwrap();
    assert!(failed.is_empty(), "{failed:?}");
    if let Some(a) = &r.agents {
        rules.extend(agents::rules(&a.config, &cfg.channels));
    }
    // The first event whose alerts the replay is about.
    let start = match campaign.period {
        Some((from, _)) if history_before_period => from,
        _ => first,
    };
    let step = Duration::seconds(cfg.interval_secs as i64);
    let settle = Duration::seconds(SETTLE_SECS);

    // Each rule over the whole replay at once, with no scheduler: what it
    // matches before windows, suppression and sampling.
    *clock.lock().unwrap() = last + step + settle;
    let raw_outs = query_all(
        &engine,
        rules
            .iter()
            .map(|m| {
                (
                    m.origin.clone(),
                    soc_detect::fill_window(&m.sql, start, last + Duration::milliseconds(1)),
                    m.correlation.is_some(),
                )
            })
            .collect(),
    )
    .await;

    // The scheduler. A rule whose query finds no event in the whole replay
    // finds none in any window of it, so it is left out: it could only
    // return no rows on every run. The rest are spread over one scheduler
    // per CPU, all on the same clock; a rule's runs depend only on its own
    // state, so this changes how long the replay takes, not what it raises.
    let live: Vec<_> = rules
        .iter()
        .zip(&raw_outs)
        .filter(|(_, o)| !o.result.rows.is_empty())
        .map(|(m, _)| m.clone())
        .collect();
    let recorder = Arc::new(Recorder {
        sent: Default::default(),
    });
    let cpus = std::thread::available_parallelism().map_or(4, |n| n.get());
    let mut shards = Vec::new();
    for i in 0..cpus.min(live.len()).max(1) {
        let mut channels = Channels::default();
        channels.insert(recorder.clone());
        let opts = DetectOptions {
            settle: settle.to_std().unwrap(),
            retry: RetryPolicy {
                attempts: 1,
                first_backoff: std::time::Duration::ZERO,
            },
            ..Default::default()
        };
        let service = AlertService::in_memory(engine.clone(), channels, opts);
        let (about_agents, sigma): (Vec<_>, Vec<_>) = live
            .iter()
            .skip(i)
            .step_by(cpus)
            .cloned()
            .partition(|m| m.origin.starts_with(agents::ORIGIN_PREFIX));
        for (prefix, mine) in [
            (detections::ORIGIN_PREFIX, sigma),
            (agents::ORIGIN_PREFIX, about_agents),
        ] {
            let sync = service.sync_managed(prefix, mine).await.unwrap();
            assert!(sync.failed.is_empty(), "{:?}", sync.failed);
        }
        shards.push(service);
    }

    // The scheduler's runs: every interval, the first one's window starting
    // at the interval the first event falls in. A run whose window received
    // nothing is left out: it cannot raise anything, the next run's window
    // starts where the last real one ended, so the alerts are the same, and
    // a replay with hours of quiet in it takes seconds, not minutes.
    let received: Vec<DateTime<Utc>> = events.iter().map(|e| e.received_time).collect();
    let mut now = start - Duration::seconds(start.timestamp() % step.num_seconds()) + step + settle;
    while now - settle - step <= last {
        let (a, b) = (now - settle - step, now - settle);
        if received.iter().any(|t| *t >= a && *t < b) {
            *clock.lock().unwrap() = now;
            let runs: Vec<_> = shards
                .iter()
                .map(|s| {
                    let s = s.clone();
                    tokio::spawn(async move { s.run_due(now).await })
                })
                .collect();
            for r in runs {
                for (rule, outcome) in r.await.expect("a scheduler task panicked") {
                    if let soc_detect::Outcome::Error(e) = outcome {
                        panic!("{rule} at {now}: {e}");
                    }
                }
            }
        }
        now += step;
    }

    // The alert history, oldest first, with one stable id per alert (the
    // stored ids are random, and the schedulers' histories are merged).
    let mut stored: Vec<Alert> = Vec::new();
    for s in &shards {
        stored.extend(
            s.history()
                .recent(usize::MAX, None)
                .unwrap()
                .into_iter()
                .map(|e| e.alert),
        );
    }
    stored.sort_by(|a, b| (a.fired_at, &a.rule_name).cmp(&(b.fired_at, &b.rule_name)));
    let mut alerts: Vec<Alert> = Vec::new();
    for mut a in stored {
        a.id = format!("{}#{}", a.rule_name, alerts.len() + 1);
        alerts.push(a);
    }
    let notified = recorder.sent.lock().unwrap().clone();

    let views: Vec<_> = shards.iter().flat_map(|s| s.list()).collect();
    let mut pipeline = Vec::new();
    for (m, out) in rules.iter().zip(&raw_outs) {
        let raw = match &m.correlation {
            Some(plan) => evaluate(plan, &out.result.rows, None).len(),
            None => out.result.rows.len(),
        };
        let mine = |a: &&Alert| a.rule_id == m.id;
        let suppressed = views
            .iter()
            .find(|v| v.rule.id == m.id)
            .map(|v| v.state.suppressed)
            .unwrap_or_default();
        pipeline.push(RuleStats {
            name: m.name.clone(),
            correlation: m.correlation.is_some(),
            raw,
            raw_truncated: out.result.truncated,
            alerts: alerts.iter().filter(mine).count(),
            alert_rows: alerts.iter().filter(mine).map(|a| a.row_count).sum(),
            notified: notified.iter().filter(mine).count(),
            suppressed,
        });
    }
    pipeline.retain(|p| p.raw > 0 || p.alerts > 0);
    pipeline.sort_by(|a, b| a.name.cmp(&b.name));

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
        records,
        lines,
        pipeline,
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

/// The campaign's labels: the ones its replay lists, else by process
/// lineage for the operations that ask for it.
pub fn labels(campaign: &Campaign, out: &Output, opts: &Options) -> Labels {
    if !campaign.listed.is_empty() {
        return Labels::from_listed(campaign, &out.records).unwrap();
    }
    let procs: Vec<ProcessEvent> = out.events.iter().filter_map(process_event).collect();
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
                // A case about an AI agent is counted there too: it is about
                // the agent, on whichever hosts it ran.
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
        labels: labels(campaign, out, &opts),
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
    let ctx = labels(&out.campaign, out, &Options::default());
    let lines = out.lines;
    let (known, labelled) = (ctx.known(), ctx.labelled());
    // A replay with no operation has no steps to label events for.
    let (en_labels, zh_labels) = if out.campaign.operations.is_empty() {
        (String::new(), String::new())
    } else if !out.campaign.listed.is_empty() {
        (
            format!(
                " Events are labelled by the replay's own list of log lines: {labelled} of {known} \
                 events belong to a step."
            ),
            format!(
                "事件以重播自己的記錄行清單標註：{known} 個事件中有 {labelled} 個屬於某個步驟。"
            ),
        )
    } else {
        (
            format!(
                " Events are labelled by process lineage: {labelled} of {known} process events \
                 belong to a step."
            ),
            format!("事件以程序譜系標註：{known} 個程序事件中有 {labelled} 個屬於某個步驟。"),
        )
    };
    let (en_agents, zh_agents) = match &r.agents {
        None => (String::new(), String::new()),
        Some(a) => (
            format!(
                " Before that, every event goes through the AI agent tagger with the declared \
                 agents of `{}`, and the managed AI agent rules run with the Sigma rules (ADR 0047).",
                a.list_csv
            ),
            format!(
                "在此之前，每個事件都先經過 AI 代理標記器（已登記的代理見 `{}`），受管的 AI 代理\
                 規則與 Sigma 規則一起執行（ADR 0047）。",
                a.list_csv
            ),
        ),
    };
    let (en_history, zh_history) = if r.history_before_period {
        (
            " The scheduler starts at the period; events before it are history only.",
            "排程器從評分期間開始執行，之前的事件只作為歷史資料。",
        )
    } else {
        ("", "")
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
            "{lines} log lines from `logs/` went through rust-soc's parsers and its own alert \
             scheduler, on a replay clock: the Sigma rules are loaded as the server loads them \
             (building blocks left out), each event counts as received when it happened, and \
             every rule runs each 5 minutes over the events received since its last run, with \
             the usual settle delay, burst suppression and 20-row alert samples. The alerts are \
             what the alert history holds. Cases are opened by rust-soc's own \
             grouper.{en_agents}{en_history}{en_labels} / `logs/` 的 {lines} 行記錄經過 rust-soc 的解析器與它自己的\
             告警排程器，在重播時鐘上執行：Sigma 規則的載入方式與伺服器相同（不含建構用規則），\
             每個事件視為在發生時收到，每條規則每 5 分鐘處理上次執行後收到的事件，並套用一般的\
             等待延遲、突發抑制與每則告警 20 列的樣本。告警即告警歷史中的內容。案件由 rust-soc \
             自己的歸組器開啟。{zh_agents}{zh_history}{zh_labels}"
        )),
    ));
    report.push_str(&pipeline_table(&out.pipeline));
    report
}

/// Per rule: what it matched over the whole replay, what the scheduler
/// stored and notified, and what it held back.
fn pipeline_table(rows: &[RuleStats]) -> String {
    let mut t = String::from(
        "\n## From match to message / 從比對到通知\n\n\
         *Raw* is what a rule matches over the whole replay at once (events, or groups that met a \
         correlation), before windows, burst suppression and sampling. *Alerts* are what the \
         scheduler stored in the alert history (rows: events or groups in them), *notified* what \
         it sent to the notification channel, *held back* the matches it suppressed. Rules that \
         matched nothing are left out. / *原始*：規則一次看完整段重播的比對結果（事件數，或符合\
         關聯條件的群組數），尚未經過視窗、突發抑制與取樣。*告警*：排程器存入告警歷史的數量\
         （列數為其中的事件或群組），*已通知*：送到通知通道的數量，*壓下*：被抑制的比對。沒有\
         比對到任何事件的規則不列出。\n\n\
         | Rule / 規則 | Raw / 原始 | Alerts / 告警 | Rows / 列數 | Notified / 已通知 | Held back / 壓下 |\n\
         |---|---:|---:|---:|---:|---:|\n",
    );
    for r in rows {
        let kind = if r.correlation { " (correlation)" } else { "" };
        let more = if r.raw_truncated { "+" } else { "" };
        t.push_str(&format!(
            "| {}{kind} | {}{more} | {} | {} | {} | {} |\n",
            r.name, r.raw, r.alerts, r.alert_rows, r.notified, r.suppressed
        ));
    }
    let sum = |f: fn(&RuleStats) -> usize| rows.iter().map(f).sum::<usize>();
    t.push_str(&format!(
        "| **Total / 合計** | {} | {} | {} | {} | {} |\n",
        sum(|r| r.raw),
        sum(|r| r.alerts),
        sum(|r| r.alert_rows),
        sum(|r| r.notified),
        rows.iter().map(|r| r.suppressed).sum::<u64>()
    ));
    t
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
