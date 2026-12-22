use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use soc_notify::{Notifier, NotifyError, Severity};
use soc_query::QueryLimits;
use soc_store::{ColumnInfo, QueryResult, RecordBatch, Store, StoreError};

use super::*;

/// Store that records the SQL it receives and returns `rows` rows.
#[derive(Default)]
struct FakeStore {
    rows: Mutex<usize>,
    fail: Mutex<bool>,
    seen: Mutex<Vec<String>>,
    /// Returned as is when set.
    canned: Mutex<Option<QueryResult>>,
}

#[async_trait]
impl Store for FakeStore {
    fn name(&self) -> &'static str {
        "fake"
    }
    async fn init(&self) -> soc_store::Result<()> {
        Ok(())
    }
    async fn write(&self, _: RecordBatch) -> soc_store::Result<()> {
        Ok(())
    }
    async fn query(&self, sql: &str, _max: usize) -> soc_store::Result<QueryResult> {
        self.seen.lock().unwrap().push(sql.to_string());
        if *self.fail.lock().unwrap() {
            return Err(StoreError::Query("backend down".into()));
        }
        if let Some(r) = self.canned.lock().unwrap().clone() {
            return Ok(r);
        }
        let n = *self.rows.lock().unwrap();
        Ok(QueryResult {
            columns: vec![ColumnInfo {
                name: "src_ip".into(),
                data_type: "Utf8".into(),
            }],
            rows: (0..n)
                .map(|i| vec![serde_json::Value::from(format!("198.51.100.{i}"))])
                .collect(),
            truncated: false,
        })
    }
    async fn health(&self) -> soc_store::Result<()> {
        Ok(())
    }
}

#[derive(Default)]
struct Recorder {
    got: Mutex<Vec<Alert>>,
}

#[async_trait]
impl Notifier for Recorder {
    fn name(&self) -> &str {
        "rec"
    }
    fn kind(&self) -> &'static str {
        "test"
    }
    async fn send(&self, a: &Alert) -> std::result::Result<(), NotifyError> {
        self.got.lock().unwrap().push(a.clone());
        Ok(())
    }
}

struct Setup {
    svc: AlertService,
    store: Arc<FakeStore>,
    rec: Arc<Recorder>,
}

fn setup() -> Setup {
    let store = Arc::new(FakeStore::default());
    let engine = QueryEngine::new(store.clone(), QueryLimits::default());
    let rec = Arc::new(Recorder::default());
    let mut ch = Channels::default();
    ch.insert(rec.clone());
    let opts = DetectOptions {
        settle: Duration::from_secs(60),
        ..Default::default()
    };
    Setup {
        svc: AlertService::in_memory(engine, ch, opts),
        store,
        rec,
    }
}

const WINDOWED: &str = "SELECT src_endpoint_ip FROM events WHERE time > now() - INTERVAL '1 day' \
     AND received_time >= $window_start AND received_time < $window_end";

fn input(sql: &str) -> RuleInput {
    RuleInput {
        name: "Failed logins".into(),
        description: None,
        sql: sql.into(),
        interval_secs: 300,
        threshold: 0,
        severity: Severity::High,
        channels: vec!["rec".into()],
        throttle_secs: 0,
        enabled: true,
        group_by: None,
        attack: Vec::new(),
        tags: Vec::new(),
        source_types: Vec::new(),
        mode: None,
        new_terms: None,
    }
}

fn t(s: &str) -> DateTime<Utc> {
    s.parse().unwrap()
}

/// A channel that never answers.
struct Dead;

#[async_trait]
impl Notifier for Dead {
    fn name(&self) -> &str {
        "dead"
    }
    fn kind(&self) -> &'static str {
        "test"
    }
    async fn send(&self, _: &Alert) -> std::result::Result<(), NotifyError> {
        std::future::pending().await
    }
}

/// The scheduler goes on while a channel does not answer; alerts still go
/// out, once each, and what a stop cuts short stays marked for the next
/// start.
#[tokio::test]
async fn a_channel_that_does_not_answer_holds_up_no_rule() {
    let store = Arc::new(FakeStore::default());
    *store.rows.lock().unwrap() = 1;
    let rec = Arc::new(Recorder::default());
    let mut ch = Channels::default();
    ch.insert(rec.clone());
    ch.insert(Arc::new(Dead));
    let svc = AlertService::in_memory(
        QueryEngine::new(store, QueryLimits::default()),
        ch,
        DetectOptions::default(),
    );
    let mut first = input(WINDOWED);
    first.channels = vec!["dead".into()];
    let first = svc.create(first).await.unwrap();
    let mut second = input(WINDOWED);
    second.name = "Second".into();
    svc.create(second).await.unwrap();

    let stop = CancellationToken::new();
    let task = tokio::spawn(svc.clone().run(stop.clone()));
    for _ in 0..100 {
        if !rec.got.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(rec.got.lock().unwrap().len(), 1, "the second rule alerted");
    stop.cancel();
    task.await.unwrap();
    let h = svc.history().recent(10, None).unwrap();
    assert_eq!(h.len(), 2);
    for e in h {
        assert_eq!(e.deliveries[0].ok, e.alert.rule_id != first.id, "{e:?}");
        assert_eq!(e.deliveries.len(), 1);
    }
    let left = svc.undelivered(chrono::Duration::hours(1));
    assert_eq!(left.len(), 1);
    assert_eq!(left[0][0].alert.rule_id, first.id);
}

#[tokio::test]
async fn validation() {
    let s = setup();
    assert!(s.svc.create(input(WINDOWED)).await.is_ok());
    let bad = |f: fn(&mut RuleInput)| {
        let mut i = input(WINDOWED);
        f(&mut i);
        i
    };
    for i in [
        bad(|i| i.name = " ".into()),
        bad(|i| i.interval_secs = 10),
        bad(|i| i.throttle_secs = 30 * 86_400),
        bad(|i| i.channels = vec!["nope".into()]),
        bad(|i| i.sql = "SELECT 1 FROM events WHERE received_time >= $window_start".into()),
    ] {
        assert!(matches!(
            s.svc.create(i).await,
            Err(DetectError::Invalid(_))
        ));
    }
    // The query guard applies: a time bound is required, writes are refused.
    assert!(matches!(
        s.svc.create(input("SELECT * FROM events")).await,
        Err(DetectError::Query(_))
    ));
    assert!(matches!(
        s.svc.create(input("DELETE FROM events")).await,
        Err(DetectError::Query(_))
    ));
}

#[tokio::test]
async fn windows_cover_every_event_once() {
    let s = setup();
    let r = s.svc.create(input(WINDOWED)).await.unwrap();

    s.svc.run_due(t("2026-11-27T03:00:00Z")).await;
    // Not due again until the interval has passed.
    assert!(s.svc.run_due(t("2026-11-27T03:04:00Z")).await.is_empty());
    s.svc.run_due(t("2026-11-27T03:05:30Z")).await;

    let seen = s.store.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 2);
    // First window: one interval back from now minus the 60 s settle delay.
    assert!(seen[0].contains("received_time >= '2026-11-27T02:54:00.000Z' AND received_time < '2026-11-27T02:59:00.000Z'"), "{}", seen[0]);
    // Second window starts exactly where the first ended.
    assert!(seen[1].contains("received_time >= '2026-11-27T02:59:00.000Z' AND received_time < '2026-11-27T03:04:30.000Z'"), "{}", seen[1]);
    assert_eq!(
        s.svc.get(&r.id).unwrap().state.last_window_end,
        Some(t("2026-11-27T03:04:30Z"))
    );
}

#[tokio::test]
async fn failed_run_retries_the_same_window() {
    let s = setup();
    let r = s.svc.create(input(WINDOWED)).await.unwrap();
    *s.store.fail.lock().unwrap() = true;
    let o = s.svc.run_due(t("2026-11-27T03:00:00Z")).await;
    assert!(matches!(o[0].1, Outcome::Error(_)));
    let st = s.svc.get(&r.id).unwrap().state;
    assert_eq!(st.consecutive_errors, 1);
    // The failed first window's start is pinned.
    assert_eq!(st.last_window_end, Some(t("2026-11-27T02:54:00Z")));

    *s.store.fail.lock().unwrap() = false;
    s.svc.run_due(t("2026-11-27T03:05:00Z")).await;
    let seen = s.store.seen.lock().unwrap().clone();
    // The retry covers the failed window too: nothing is skipped.
    assert!(seen[1].contains("received_time >= '2026-11-27T02:54:00.000Z' AND received_time < '2026-11-27T03:04:00.000Z'"), "{}", seen[1]);
    assert!(s.svc.get(&r.id).unwrap().state.last_error.is_none());
}

/// Review of #43: health lists failing rules, but not one that was turned
/// off, whose error never clears because it no longer runs.
#[tokio::test]
async fn health_counts_only_enabled_failing_rules() {
    let s = setup();
    let r = s.svc.create(input(WINDOWED)).await.unwrap();
    *s.store.fail.lock().unwrap() = true;
    s.svc.run_due(t("2026-11-27T03:00:00Z")).await;
    assert_eq!(s.svc.health()["failing"], serde_json::json!([r.name]));
    s.svc.set_enabled(&r.id, false).unwrap();
    assert!(s.svc.get(&r.id).unwrap().state.last_error.is_some());
    assert_eq!(s.svc.health()["failing"], serde_json::json!([]));
}

#[tokio::test]
async fn fires_above_threshold_and_notifies() {
    let s = setup();
    let mut i = input(WINDOWED);
    i.threshold = 2;
    let r = s.svc.create(i).await.unwrap();

    *s.store.rows.lock().unwrap() = 2;
    let o = s.svc.run_due(t("2026-11-27T03:00:00Z")).await;
    assert_eq!(o[0].1, Outcome::NoMatch { rows: 2 });
    assert!(s.rec.got.lock().unwrap().is_empty());

    *s.store.rows.lock().unwrap() = 3;
    let o = s.svc.run_due(t("2026-11-27T03:05:00Z")).await;
    let Outcome::Fired { deliveries, .. } = &o[0].1 else {
        panic!("{o:?}")
    };
    assert!(deliveries[0].ok);

    let got = s.rec.got.lock().unwrap().clone();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].row_count, 3);
    assert_eq!(got[0].severity, Severity::High);
    assert_eq!(got[0].window_to, t("2026-11-27T03:04:00Z"));
    // The alert carries the rule's SQL with placeholders, so it can be rerun for any window.
    assert!(got[0].sql.contains("$window_start"));

    let h = s.svc.history().recent(10, Some(&r.id)).unwrap();
    assert_eq!(h.len(), 1);
    assert_eq!(s.svc.get(&r.id).unwrap().state.fires, 1);
}

#[tokio::test]
async fn throttle_holds_back_repeats() {
    let s = setup();
    let mut i =
        input("SELECT src_endpoint_ip FROM events WHERE time > now() - INTERVAL '15 minutes'");
    i.throttle_secs = 3600;
    let r = s.svc.create(i).await.unwrap();
    *s.store.rows.lock().unwrap() = 1;

    let base = t("2026-11-27T03:00:00Z");
    for k in 0..4 {
        s.svc.run_due(base + chrono::Duration::minutes(5 * k)).await;
    }
    assert_eq!(s.rec.got.lock().unwrap().len(), 1);
    assert_eq!(s.svc.get(&r.id).unwrap().state.suppressed, 3);
    // After the throttle ends, it fires again.
    s.svc.run_due(base + chrono::Duration::minutes(61)).await;
    assert_eq!(s.rec.got.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn long_outage_skips_ahead_to_catch_up_limit() {
    let s = setup();
    let r = s.svc.create(input(WINDOWED)).await.unwrap();
    s.svc.run_due(t("2026-11-20T00:00:00Z")).await;
    s.svc.run_due(t("2026-11-27T03:00:00Z")).await;
    let seen = s.store.seen.lock().unwrap().clone();
    assert!(
        seen[1].contains("received_time >= '2026-11-26T02:59:00.000Z'"),
        "{}",
        seen[1]
    );
    assert!(s.svc.get(&r.id).unwrap().state.last_error.is_none());
}

#[tokio::test]
async fn disabled_rules_do_not_run_and_test_does_not_notify() {
    let s = setup();
    let r = s.svc.create(input(WINDOWED)).await.unwrap();
    s.svc.set_enabled(&r.id, false).unwrap();
    assert!(s.svc.run_due(t("2026-11-27T03:00:00Z")).await.is_empty());

    *s.store.rows.lock().unwrap() = 4;
    let tr = s.svc.test(&r.id).await.unwrap();
    assert!(tr.would_fire);
    assert_eq!(tr.row_count, 4);
    assert!(!tr.sql.contains("$window"));
    assert!(s.rec.got.lock().unwrap().is_empty());
    assert_eq!(s.svc.get(&r.id).unwrap().state.runs, 0);
}

#[tokio::test]
async fn rules_and_state_survive_restart() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(FakeStore::default());
    let rec = Arc::new(Recorder::default());
    let mut ch = Channels::default();
    ch.insert(rec.clone());
    let open = || {
        AlertService::open(
            QueryEngine::new(store.clone(), QueryLimits::default()),
            ch.clone(),
            dir.path(),
            DetectOptions::default(),
        )
        .unwrap()
    };
    let svc = open();
    let r = svc.create(input(WINDOWED)).await.unwrap();
    *store.rows.lock().unwrap() = 1;
    svc.run_due(t("2026-11-27T03:00:00Z")).await;

    let again = open();
    let v = again.get(&r.id).unwrap();
    assert_eq!(v.rule.name, "Failed logins");
    assert_eq!(v.state.fires, 1);
    assert_eq!(again.history().recent(5, None).unwrap().len(), 1);
    again.delete(&r.id).unwrap();
    assert!(open().list().is_empty());
}

#[tokio::test]
async fn replace_keeps_window_position() {
    let s = setup();
    let r = s.svc.create(input(WINDOWED)).await.unwrap();
    s.svc.run_due(t("2026-11-27T03:00:00Z")).await;
    let mut i = input(WINDOWED);
    i.name = "Renamed".into();
    i.severity = Severity::Critical;
    let r2 = s.svc.replace(&r.id, i).await.unwrap();
    assert_eq!(r2.name, "Renamed");
    assert_eq!(r2.created, r.created);
    assert!(s.svc.get(&r.id).unwrap().state.last_window_end.is_some());
    assert!(matches!(
        s.svc.replace("missing", input(WINDOWED)).await,
        Err(DetectError::NotFound(_))
    ));
}

fn managed(id: &str, sql: &str) -> ManagedRule {
    ManagedRule {
        id: id.into(),
        origin: format!("sigma:{id}.yml"),
        name: format!("Rule {id}"),
        description: None,
        sql: sql.into(),
        severity: Severity::High,
        interval_secs: 300,
        channels: vec!["rec".into()],
        throttle_secs: 0,
        enabled_when_new: true,
        correlation: None,
        group_by: None,
        attack: Vec::new(),
        tags: Vec::new(),
        source_types: Vec::new(),
        mode: RuleMode::Live,
        new_terms: None,
    }
}

#[tokio::test]
async fn managed_rules_sync_keep_enabled_state_and_refuse_edits() {
    let s = setup();
    let api_rule = s.svc.create(input(WINDOWED)).await.unwrap();
    let r = s
        .svc
        .sync_managed(
            "sigma:",
            vec![managed("a", WINDOWED), managed("b", WINDOWED)],
        )
        .await
        .unwrap();
    assert_eq!((r.added, r.updated, r.removed), (2, 0, 0));

    // A user switches one off; the next sync with a changed rule keeps that.
    s.svc.set_enabled("a", false).unwrap();
    let mut a2 = managed("a", WINDOWED);
    a2.name = "Renamed in file".into();
    let r = s
        .svc
        .sync_managed("sigma:", vec![a2.clone(), managed("b", WINDOWED)])
        .await
        .unwrap();
    assert_eq!((r.added, r.updated, r.removed), (0, 1, 0));
    let a = s.svc.get("a").unwrap().rule;
    assert_eq!(a.name, "Renamed in file");
    assert!(!a.enabled);

    // Unchanged sync does nothing; a removed file removes its rule only.
    let r = s.svc.sync_managed("sigma:", vec![a2]).await.unwrap();
    assert_eq!((r.added, r.updated, r.removed), (0, 0, 1));
    assert!(s.svc.get("b").is_err());
    assert!(s.svc.get(&api_rule.id).is_ok(), "API rules are not touched");

    // Bad channel or SQL: skipped with a reason, others still synced.
    let mut bad_channel = managed("c", WINDOWED);
    bad_channel.channels = vec!["nope".into()];
    let r = s
        .svc
        .sync_managed(
            "sigma:",
            vec![
                managed("a", WINDOWED),
                bad_channel,
                managed("d", "SELECT * FROM events"),
            ],
        )
        .await
        .unwrap();
    assert_eq!(r.failed.len(), 2, "{:?}", r.failed);
    assert!(
        r.failed
            .iter()
            .any(|(o, e)| o == "sigma:c.yml" && e.contains("nope"))
    );
    assert!(
        r.failed
            .iter()
            .any(|(o, e)| o == "sigma:d.yml" && e.contains("time range"))
    );

    // Managed rules can be switched on and off, not changed or deleted.
    assert!(
        matches!(s.svc.replace("a", input(WINDOWED)).await, Err(DetectError::Invalid(m)) if m.contains("sigma:a.yml"))
    );
    assert!(matches!(s.svc.delete("a"), Err(DetectError::Invalid(_))));
    assert!(s.svc.set_enabled("a", true).unwrap().enabled);
}

/// A channel that looks at the history while it is being delivered to.
struct Peek {
    history: std::sync::OnceLock<AlertHistory>,
    seen: Mutex<Vec<Vec<HistoryEntry>>>,
}

#[async_trait]
impl Notifier for Peek {
    fn name(&self) -> &str {
        "peek"
    }
    fn kind(&self) -> &'static str {
        "test"
    }
    async fn send(&self, _: &Alert) -> std::result::Result<(), NotifyError> {
        let h = self.history.get().unwrap().recent(10, None).unwrap();
        self.seen.lock().unwrap().push(h);
        Ok(())
    }
}

#[tokio::test]
async fn alert_is_in_history_before_delivery() {
    let store = Arc::new(FakeStore::default());
    let engine = QueryEngine::new(store.clone(), QueryLimits::default());
    let peek = Arc::new(Peek {
        history: Default::default(),
        seen: Default::default(),
    });
    let mut ch = Channels::default();
    ch.insert(peek.clone());
    let svc = AlertService::in_memory(engine, ch, DetectOptions::default());
    peek.history.set(svc.history().clone()).ok().unwrap();
    let mut i = input(WINDOWED);
    i.channels = vec!["peek".into()];
    svc.create(i).await.unwrap();
    *store.rows.lock().unwrap() = 1;
    let o = svc.run_due(t("2026-11-27T03:00:00Z")).await;
    assert!(matches!(o[0].1, Outcome::Fired { .. }), "{o:?}");

    // While delivering, the alert was already there, marked as in progress.
    let during = peek.seen.lock().unwrap().clone();
    assert_eq!(during[0].len(), 1);
    assert_eq!(
        during[0][0].deliveries[0].error.as_deref(),
        Some(DELIVERING)
    );
    // Afterwards it carries the result.
    let after = svc.history().recent(10, None).unwrap();
    assert!(after[0].deliveries[0].ok, "{after:?}");
}

#[test]
fn file_history_merges_delivery_results_and_readers_see_each_alert_once() {
    let dir = tempfile::tempdir().unwrap();
    let h = AlertHistory::open(dir.path().join("alert_history.jsonl"));
    let now = Utc::now();
    let alert = Alert {
        id: "a1".into(),
        rule_id: "r".into(),
        rule_name: "R".into(),
        severity: Severity::Low,
        description: None,
        fired_at: now,
        window_from: now,
        window_to: now,
        row_count: 1,
        truncated: false,
        columns: vec![],
        rows: vec![],
        sql: "SELECT 1".into(),
        ..Default::default()
    };
    let pending = Delivery {
        channel: "c".into(),
        ok: false,
        attempts: 0,
        error: Some(DELIVERING.into()),
    };
    h.append(&HistoryEntry {
        alert,
        deliveries: vec![pending],
    })
    .unwrap();
    let (first, pos) = h.read_since(None).unwrap();
    assert_eq!(first.len(), 1);
    let done = Delivery {
        channel: "c".into(),
        ok: true,
        attempts: 1,
        error: None,
    };
    h.update_deliveries("a1", std::slice::from_ref(&done))
        .unwrap();
    // The update line is not a new alert.
    let (more, _) = h.read_since(Some(pos)).unwrap();
    assert!(more.is_empty());
    let all = h.recent(10, None).unwrap();
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].deliveries, vec![done.clone()]);
    assert_eq!(h.find("a1").unwrap().unwrap().deliveries, vec![done]);
}

#[tokio::test]
async fn windows_wait_for_the_store_to_catch_up() {
    let store = Arc::new(FakeStore::default());
    let engine = QueryEngine::new(store.clone(), QueryLimits::default());
    // None until the pipeline first catches up.
    let stored: Arc<Mutex<Option<DateTime<Utc>>>> = Arc::default();
    let opts = DetectOptions {
        stored_through: Some(StoredThrough::new({
            let s = stored.clone();
            move || *s.lock().unwrap()
        })),
        ..Default::default()
    };
    let mut ch = Channels::default();
    ch.insert(Arc::new(Recorder::default()));
    let svc = AlertService::in_memory(engine, ch, opts);
    let r = svc.create(input(WINDOWED)).await.unwrap();
    let lookback = svc
        .create(input(
            "SELECT 1 FROM events WHERE time > now() - INTERVAL '15 minutes'",
        ))
        .await
        .unwrap();

    // Nothing stored yet: the windowed rule waits, the lookback rule runs.
    let o = svc.run_due(t("2026-11-27T03:00:00Z")).await;
    let outcome =
        |id: &str, o: &[(String, Outcome)]| o.iter().find(|(i, _)| i == id).unwrap().1.clone();
    assert_eq!(outcome(&r.id, &o), Outcome::Waiting);
    assert!(matches!(outcome(&lookback.id, &o), Outcome::NoMatch { .. }));
    assert_eq!(svc.get(&r.id).unwrap().state.last_window_end, None);

    // Caught up at 03:00: the window ends at 03:00 minus the settle delay.
    *stored.lock().unwrap() = Some(t("2026-11-27T03:00:00Z"));
    svc.run_due(t("2026-11-27T03:00:10Z")).await;
    assert_eq!(
        svc.get(&r.id).unwrap().state.last_window_end,
        Some(t("2026-11-27T02:59:00Z"))
    );

    // The store stalls. Later runs wait instead of closing windows over
    // events that are accepted but not stored.
    let o = svc.run_due(t("2026-11-27T03:20:00Z")).await;
    assert_eq!(outcome(&r.id, &o), Outcome::Waiting);
    assert_eq!(
        svc.get(&r.id).unwrap().state.last_window_end,
        Some(t("2026-11-27T02:59:00Z"))
    );

    // It recovers: the next window starts where the last one ended.
    *stored.lock().unwrap() = Some(t("2026-11-27T03:20:30Z"));
    svc.run_due(t("2026-11-27T03:20:40Z")).await;
    let seen = store.seen.lock().unwrap().clone();
    let last = seen
        .iter()
        .rev()
        .find(|q| q.contains("received_time"))
        .unwrap();
    assert!(
        last.contains("received_time >= '2026-11-27T02:59:00.000Z' AND received_time < '2026-11-27T03:19:30.000Z'"),
        "{last}"
    );
}

#[tokio::test]
async fn correlation_rules_fire_once_per_group_that_new_events_complete() {
    use soc_sigma::correlation::{Cmp, Kind, Plan};
    let s = setup();
    let plan = Plan {
        kind: Kind::ValueCount,
        timespan_secs: 60,
        rules: vec!["Program Started".into()],
        group_by: vec!["ComputerName".into()],
        field: Some("CommandLine".into()),
        condition: vec![(Cmp::Gte, 3)],
    };
    let mut m = managed(
        "c1",
        "SELECT time, received_time, uid, 1 AS sigma_rules, device_hostname AS group_0, message AS sigma_value \
         FROM events WHERE time > now() - INTERVAL '8 days' AND received_time < $window_end \
         AND time >= CAST($window_start AS TIMESTAMP) - INTERVAL '3660 seconds' \
         ORDER BY time DESC, uid DESC, received_time DESC",
    );
    m.correlation = Some(plan);
    s.svc.sync_managed("sigma:", vec![m]).await.unwrap();
    s.svc.set_enabled("c1", true).unwrap();
    // web01: three commands in 20 s, received in the first window; db01: two.
    let row = |t: &str, host: &str, cmd: &str| {
        vec![
            serde_json::json!(t),
            serde_json::json!(t),
            serde_json::json!(format!("{host}-{cmd}")),
            serde_json::json!(1),
            serde_json::json!(host),
            serde_json::json!(cmd),
        ]
    };
    *s.store.canned.lock().unwrap() = Some(QueryResult {
        columns: vec![],
        rows: vec![
            row("2026-11-27T02:57:00.000", "web01", "id"),
            row("2026-11-27T02:57:10.000", "web01", "uname -a"),
            row("2026-11-27T02:57:20.000", "web01", "cat /etc/passwd"),
            row("2026-11-27T02:57:20.000", "db01", "ls"),
            row("2026-11-27T02:57:30.000", "db01", "ps"),
        ],
        truncated: false,
    });
    let o = s.svc.run_due(t("2026-11-27T03:00:00Z")).await;
    let Outcome::Fired { .. } = &o[0].1 else {
        panic!("{o:?}")
    };
    let a = s.rec.got.lock().unwrap()[0].clone();
    assert_eq!(a.row_count, 1);
    assert_eq!(
        a.columns,
        [
            "ComputerName",
            "first_time",
            "last_time",
            "events",
            "distinct_CommandLine",
            "event_uids"
        ]
    );
    assert_eq!(a.rows[0][0], "web01");
    assert_eq!(a.rows[0][4], 3);
    // The next window sees the same, already reported events: no new alert.
    let o = s.svc.run_due(t("2026-11-27T03:05:00Z")).await;
    assert_eq!(o[0].1, Outcome::NoMatch { rows: 0 });
}

#[tokio::test]
async fn a_burst_alerts_once_and_again_only_after_a_quiet_gap_or_an_hour() {
    use soc_sigma::correlation::{Cmp, Kind, Plan};
    let s = setup();
    let plan = Plan {
        kind: Kind::ValueCount,
        timespan_secs: 60,
        rules: vec!["Program Started".into()],
        group_by: vec!["ComputerName".into()],
        field: Some("CommandLine".into()),
        condition: vec![(Cmp::Gte, 3)],
    };
    let mut m = managed(
        "c2",
        "SELECT time, received_time, uid, 1 AS sigma_rules, device_hostname AS group_0, message AS sigma_value \
         FROM events WHERE time > now() - INTERVAL '8 days' AND received_time < $window_end \
         AND time >= CAST($window_start AS TIMESTAMP) - INTERVAL '3660 seconds' \
         ORDER BY time DESC, uid DESC, received_time DESC",
    );
    m.interval_secs = 60;
    m.correlation = Some(plan);
    s.svc.sync_managed("sigma:", vec![m]).await.unwrap();
    s.svc.set_enabled("c2", true).unwrap();
    let row = |t: &str, host: &str, cmd: &str| {
        vec![
            serde_json::json!(t),
            serde_json::json!(t),
            serde_json::json!(format!("{host}-{t}-{cmd}")),
            serde_json::json!(1),
            serde_json::json!(host),
            serde_json::json!(cmd),
        ]
    };
    let feed = |rows: Vec<Vec<serde_json::Value>>| {
        *s.store.canned.lock().unwrap() = Some(QueryResult {
            columns: vec![],
            rows,
            truncated: false,
        });
    };
    let fired = |o: &Vec<(String, Outcome)>| matches!(o[0].1, Outcome::Fired { .. });
    // Run 1: a burst on web01.
    let mut rows = vec![
        row("2026-11-27T02:58:00.000", "web01", "a"),
        row("2026-11-27T02:58:10.000", "web01", "b"),
        row("2026-11-27T02:58:20.000", "web01", "c"),
    ];
    feed(rows.clone());
    assert!(fired(&s.svc.run_due(t("2026-11-27T03:00:00Z")).await));
    // Run 2: the burst goes on with new commands: still one alert.
    rows.push(row("2026-11-27T03:00:30.000", "web01", "d"));
    rows.push(row("2026-11-27T03:00:40.000", "web01", "e"));
    feed(rows.clone());
    let o = s.svc.run_due(t("2026-11-27T03:01:00Z")).await;
    assert!(!fired(&o), "{o:?}");
    // A different host is not held back.
    rows.push(row("2026-11-27T03:01:10.000", "db01", "x"));
    rows.push(row("2026-11-27T03:01:20.000", "db01", "y"));
    rows.push(row("2026-11-27T03:01:30.000", "db01", "z"));
    feed(rows.clone());
    let o = s.svc.run_due(t("2026-11-27T03:02:00Z")).await;
    assert!(fired(&o), "{o:?}");
    assert_eq!(s.rec.got.lock().unwrap().last().unwrap().rows[0][0], "db01");
    // After a quiet gap, a new burst on web01 alerts again.
    rows.push(row("2026-11-27T03:20:00.000", "web01", "p"));
    rows.push(row("2026-11-27T03:20:10.000", "web01", "q"));
    rows.push(row("2026-11-27T03:20:20.000", "web01", "r"));
    feed(rows.clone());
    let o = s.svc.run_due(t("2026-11-27T03:21:00Z")).await;
    assert!(fired(&o), "{o:?}");
    assert_eq!(
        s.rec.got.lock().unwrap().last().unwrap().rows[0][0],
        "web01"
    );
    // A burst that goes on for over an hour alerts again.
    for i in 0..70 {
        let mm = 21 + i;
        let (h, mi) = (3 + mm / 60, mm % 60);
        rows.push(row(
            &format!("2026-11-27T{h:02}:{mi:02}:10.000"),
            "web01",
            &format!("s{i}a"),
        ));
        rows.push(row(
            &format!("2026-11-27T{h:02}:{mi:02}:20.000"),
            "web01",
            &format!("s{i}b"),
        ));
        rows.push(row(
            &format!("2026-11-27T{h:02}:{mi:02}:30.000"),
            "web01",
            &format!("s{i}c"),
        ));
    }
    feed(rows.clone());
    let o = s.svc.run_due(t("2026-11-27T04:35:00Z")).await;
    assert!(fired(&o), "{o:?}");
    assert!(!s.svc.get("c2").unwrap().state.bursts.is_empty());
    // Editing the rule's logic forgets the bursts of the old version.
    let mut m = managed(
        "c2",
        "SELECT time, received_time, uid, 1 AS sigma_rules, device_hostname AS group_0, message AS sigma_value FROM events WHERE time > now() - INTERVAL '8 days' AND received_time < $window_end AND time >= CAST($window_start AS TIMESTAMP) - INTERVAL '120 seconds' ORDER BY time DESC, uid DESC, received_time DESC",
    );
    m.interval_secs = 60;
    m.correlation = s.svc.get("c2").unwrap().rule.correlation.clone();
    s.svc.sync_managed("sigma:", vec![m]).await.unwrap();
    assert!(s.svc.get("c2").unwrap().state.bursts.is_empty());
}

/// A value_count rule (3 different commands per host within 60 s) on a
/// store that returns the rows received before each run's window end, as
/// the real query does.
mod bursts {
    use super::*;
    use soc_sigma::correlation::{Cmp, Kind, Plan};

    pub(super) struct Rig {
        pub svc: AlertService,
        pub store: Arc<FakeStore>,
        pub rec: Arc<Recorder>,
        pub rows: Vec<Vec<serde_json::Value>>,
        dir: Option<std::path::PathBuf>,
    }

    fn rule() -> ManagedRule {
        let mut m = managed(
            "burst",
            "SELECT time, received_time, uid, 1 AS sigma_rules, device_hostname AS group_0, message AS sigma_value \
             FROM events WHERE time > now() - INTERVAL '8 days' AND received_time < $window_end \
             AND time >= CAST($window_start AS TIMESTAMP) - INTERVAL '3660 seconds' \
         ORDER BY time DESC, uid DESC, received_time DESC",
        );
        m.interval_secs = 60;
        m.correlation = Some(Plan {
            kind: Kind::ValueCount,
            timespan_secs: 60,
            rules: vec!["Program Started".into()],
            group_by: vec!["ComputerName".into()],
            field: Some("CommandLine".into()),
            condition: vec![(Cmp::Gte, 3)],
        });
        m
    }

    impl Rig {
        pub async fn new(dir: Option<&std::path::Path>) -> Self {
            let store = Arc::new(FakeStore::default());
            let rec = Arc::new(Recorder::default());
            let mut r = Rig {
                svc: setup().svc,
                store,
                rec,
                rows: Vec::new(),
                dir: dir.map(|d| d.to_path_buf()),
            };
            r.restart().await;
            r
        }

        /// A new service on the same files (a server restart), or a fresh
        /// in-memory one.
        pub async fn restart(&mut self) {
            let engine = QueryEngine::new(self.store.clone(), QueryLimits::default());
            let mut ch = Channels::default();
            ch.insert(self.rec.clone());
            let opts = DetectOptions {
                settle: Duration::from_secs(60),
                ..Default::default()
            };
            self.svc = match &self.dir {
                Some(d) => AlertService::open(engine, ch, d, opts).unwrap(),
                None => AlertService::in_memory(engine, ch, opts),
            };
            self.svc.sync_managed("sigma:", vec![rule()]).await.unwrap();
        }

        /// One command on `host` that happened at `time` and arrived at `received`.
        pub fn event(
            &mut self,
            time: DateTime<Utc>,
            received: DateTime<Utc>,
            host: &str,
            cmd: &str,
        ) {
            let f =
                |t: DateTime<Utc>| serde_json::json!(t.format("%Y-%m-%dT%H:%M:%S%.3f").to_string());
            self.rows.push(vec![
                f(time),
                f(received),
                serde_json::json!(format!("{host}/{cmd}")),
                serde_json::json!(1),
                serde_json::json!(host),
                serde_json::json!(cmd),
            ]);
        }

        pub async fn run(&self, now: DateTime<Utc>) -> Vec<(String, Outcome)> {
            let end = now - chrono::Duration::seconds(60);
            let rows = self
                .rows
                .iter()
                .filter(|r| soc_sigma::correlation::parse_time(&r[1]).is_some_and(|t| t < end))
                .cloned()
                .collect();
            *self.store.canned.lock().unwrap() = Some(QueryResult {
                columns: vec![],
                rows,
                truncated: false,
            });
            self.svc.run_due(now).await
        }

        /// The alerts in the history, oldest first.
        pub fn alerts(&self) -> Vec<Alert> {
            let mut v: Vec<Alert> = self
                .svc
                .history()
                .recent(usize::MAX, None)
                .unwrap()
                .into_iter()
                .map(|e| e.alert)
                .collect();
            v.reverse();
            v
        }

        pub fn notified(&self) -> usize {
            self.rec.got.lock().unwrap().len()
        }
    }

    pub(super) fn uids(a: &Alert) -> Vec<String> {
        a.rows[0]
            .last()
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .split(',')
            .map(str::to_string)
            .collect()
    }
}

/// A burst that goes on across runs and a restart raises one alert and one
/// notification, and every later event is added to that alert's evidence;
/// a burst whose events arrive late alerts once they arrive.
#[tokio::test]
async fn a_continuing_burst_keeps_one_alert_and_all_its_evidence_across_a_restart() {
    let dir = tempfile::tempdir().unwrap();
    let mut r = bursts::Rig::new(Some(dir.path())).await;
    let start = t("2026-11-27T02:57:00Z");
    // One new command every 10 s from 02:57:00 to 03:04:50 on web01.
    for i in 0..48 {
        let at = start + chrono::Duration::seconds(10 * i);
        r.event(at, at, "web01", &format!("cmd{i}"));
    }
    let mut now = t("2026-11-27T02:59:30Z");
    for run in 0..8 {
        if run == 4 {
            r.restart().await;
        }
        let o = r.run(now).await;
        assert!(
            !o.iter().any(|(_, o)| matches!(o, Outcome::Error(_))),
            "{o:?}"
        );
        now += chrono::Duration::seconds(60);
    }
    let alerts = r.alerts();
    assert_eq!(alerts.len(), 1, "{alerts:#?}");
    assert_eq!(r.notified(), 1);
    let a = &alerts[0];
    // group, first_time, last_time, events, distinct, uids
    assert_eq!(a.rows[0][0], "web01");
    assert_eq!(a.rows[0][1], "2026-11-27T02:57:00+00:00");
    assert_eq!(a.rows[0][2], "2026-11-27T03:04:50+00:00");
    assert_eq!(a.rows[0][3], 48, "{:?}", a.rows[0]);
    let ids = bursts::uids(a);
    assert_eq!(ids.len(), 48);
    assert!(ids.contains(&"web01/cmd47".to_string()));
    assert!(r.svc.get("burst").unwrap().state.suppressed > 0);

    // Three commands on db01 at 03:30 that only arrive at 03:40.
    for i in 0..3 {
        let at = t("2026-11-27T03:30:00Z") + chrono::Duration::seconds(10 * i);
        r.event(at, t("2026-11-27T03:40:00Z"), "db01", &format!("late{i}"));
    }
    r.run(t("2026-11-27T03:35:00Z")).await;
    assert_eq!(r.alerts().len(), 1, "not arrived yet");
    r.run(t("2026-11-27T03:41:30Z")).await;
    let alerts = r.alerts();
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[1].rows[0][0], "db01");
    assert_eq!(r.notified(), 2);
}

/// Two bursts of one host that one run sees, a quiet minute apart, are two
/// alerts; 21 hosts that meet the rule at once are 21 alerts, each with its
/// own host and evidence.
#[tokio::test]
async fn separate_bursts_and_many_hosts_in_one_run_each_get_an_alert() {
    let mut r = bursts::Rig::new(None).await;
    // Everything arrives in one batch at 03:02, inside the first run's window.
    let base = t("2026-11-27T03:00:00Z");
    let arrived = t("2026-11-27T03:02:00Z");
    for (offset, tag) in [(0, "a"), (90, "b")] {
        for i in 0..3 {
            let at = base + chrono::Duration::seconds(offset + 5 * i);
            r.event(at, arrived, "web01", &format!("{tag}{i}"));
        }
    }
    for h in 0..21 {
        for i in 0..3 {
            let at = base + chrono::Duration::seconds(30 + i);
            r.event(at, arrived, &format!("host{h:02}"), &format!("c{i}"));
        }
    }
    let o = r.run(t("2026-11-27T03:03:30Z")).await;
    let Outcome::Fired { also, .. } = &o[0].1 else {
        panic!("{o:?}");
    };
    assert_eq!(also.len(), 22);
    let alerts = r.alerts();
    assert_eq!(alerts.len(), 23);
    // One digest of the run's 23 alerts (ADR 0031).
    assert_eq!(r.notified(), 1);
    let web: Vec<&Alert> = alerts.iter().filter(|a| a.rows[0][0] == "web01").collect();
    assert_eq!(web.len(), 2);
    let mut firsts: Vec<&str> = web.iter().map(|a| a.rows[0][1].as_str().unwrap()).collect();
    firsts.sort();
    assert_eq!(
        firsts,
        ["2026-11-27T03:00:00+00:00", "2026-11-27T03:01:30+00:00"]
    );
    let hosts: std::collections::BTreeSet<&str> = alerts
        .iter()
        .filter_map(|a| a.rows[0][0].as_str())
        .filter(|h| h.starts_with("host"))
        .collect();
    assert_eq!(hosts.len(), 21);
    assert!(alerts.iter().all(|a| a.row_count == 1 && a.rows.len() == 1));
}

/// Correlations over more events than one query returns (item 4 of the
/// trustworthy pilot): the scheduler reads them all, in pages, or fails the
/// run and keeps its window.
mod correlation_scale {
    use super::*;
    use soc_schema::Event;
    use soc_sigma::correlation::{Cmp, Kind, Plan, evaluate, match_row};
    use soc_store::local::LocalStore;

    /// 300 hosts with 100 commands each in one five-minute window: 30,000
    /// matching events. Even hosts run 100 different commands within a
    /// minute (a match); odd hosts repeat 30 (no match). The newest events
    /// come from the highest hosts, so a cut that keeps the newest 10,000
    /// keeps only a third of the hosts.
    const HOSTS: usize = 300;
    const PER_HOST: usize = 100;

    fn rule() -> ManagedRule {
        let mut m = managed(
            "scale",
            "SELECT time, received_time, uid, 1 AS sigma_rules, device_hostname AS group_0, \
             message AS sigma_value FROM events WHERE source_type = 'test:cmd' \
             AND time > now() - INTERVAL '8 days' AND received_time < $window_end \
             AND time >= CAST($window_start AS TIMESTAMP) - INTERVAL '120 seconds' \
             ORDER BY time DESC, uid DESC, received_time DESC",
        );
        m.correlation = Some(Plan {
            kind: Kind::ValueCount,
            timespan_secs: 60,
            rules: vec!["Program Started".into()],
            group_by: vec!["ComputerName".into()],
            field: Some("CommandLine".into()),
            condition: vec![(Cmp::Gte, 60)],
        });
        m
    }

    struct Fixture {
        engine: QueryEngine,
        store: Arc<LocalStore>,
        /// When the scheduler runs: its first window is the five minutes
        /// before `run - 60 s`.
        run: DateTime<Utc>,
        _dir: tempfile::TempDir,
    }

    async fn fixture() -> Fixture {
        let base = DateTime::from_timestamp(Utc::now().timestamp() / 60 * 60, 0).unwrap()
            - chrono::Duration::minutes(30);
        // The window is [base, base + 300 s); each host gets 40 seconds of it.
        let mut events = Vec::with_capacity(HOSTS * PER_HOST);
        for h in 0..HOSTS {
            let start = base + chrono::Duration::milliseconds((h * 850) as i64);
            for i in 0..PER_HOST {
                let t = start + chrono::Duration::milliseconds((i * 400) as i64);
                let mut e = Event::new(t, "cmd", "test:cmd");
                e.received_time = t + chrono::Duration::milliseconds(5);
                e.device_hostname = Some(format!("host{h:03}"));
                let cmd = if h % 2 == 0 { i } else { i % 30 };
                e.message = Some(format!("cmd{cmd}"));
                events.push(e);
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalStore::new(dir.path().join("store")));
        store.init().await.unwrap();
        store
            .write(soc_schema::to_record_batch(&events).unwrap())
            .await
            .unwrap();
        let run = base + chrono::Duration::seconds(360);
        let engine = QueryEngine::new(store.clone(), QueryLimits::default())
            .with_clock(Arc::new(move || run));
        Fixture {
            engine,
            store,
            run,
            _dir: dir,
        }
    }

    fn service(
        f: &Fixture,
        dir: &std::path::Path,
        max_events: usize,
    ) -> (AlertService, Arc<Recorder>) {
        let rec = Arc::new(Recorder::default());
        let mut ch = Channels::default();
        ch.insert(rec.clone());
        let opts = DetectOptions {
            settle: Duration::from_secs(60),
            max_correlation_events: max_events,
            ..Default::default()
        };
        (
            AlertService::open(f.engine.clone(), ch, dir, opts).unwrap(),
            rec,
        )
    }

    /// The groups an uncapped read of the window finds, as alert rows.
    async fn reference(
        f: &Fixture,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Vec<serde_json::Value> {
        let r = rule();
        let plan = r.correlation.unwrap();
        let uncapped = QueryEngine::new(
            f.store.clone(),
            QueryLimits {
                max_rows: 1_000_000,
                ..Default::default()
            },
        )
        .with_clock({
            let run = f.run;
            Arc::new(move || run)
        });
        let out = uncapped.run(&fill_window(&r.sql, from, to)).await.unwrap();
        assert_eq!(out.result.rows.len(), HOSTS * PER_HOST);
        let mut v: Vec<_> = evaluate(&plan, &out.result.rows, Some(from))
            .iter()
            .map(|m| serde_json::json!(match_row(&plan, m)))
            .collect();
        v.sort_by_key(|x| x.to_string());
        v
    }

    #[tokio::test]
    async fn thirty_thousand_events_give_the_same_groups_as_an_uncapped_read() {
        let f = fixture().await;
        let from = f.run - chrono::Duration::seconds(360);
        let to = f.run - chrono::Duration::seconds(60);
        let want = reference(&f, from, to).await;
        assert_eq!(want.len(), HOSTS / 2, "every even host matches");

        // One capped query (the old way) keeps the newest 10,000 events
        // and misses most groups.
        let plan = rule().correlation.unwrap();
        let capped = f
            .engine
            .run(&fill_window(&rule().sql, from, to))
            .await
            .unwrap();
        assert!(capped.result.truncated);
        assert!(evaluate(&plan, &capped.result.rows, Some(from)).len() < want.len() / 2);

        let dir = tempfile::tempdir().unwrap();
        let (svc, rec) = service(&f, dir.path(), MAX_CORRELATION_EVENTS);
        svc.sync_managed("sigma:", vec![rule()]).await.unwrap();
        let out = svc.run_due(f.run).await;
        assert!(matches!(out[0].1, Outcome::Fired { .. }), "{out:?}");
        let mut got: Vec<_> = svc
            .history()
            .recent(1000, None)
            .unwrap()
            .into_iter()
            .map(|e| {
                assert_eq!((e.alert.window_from, e.alert.window_to), (from, to));
                assert!(!e.alert.truncated);
                serde_json::json!(e.alert.rows[0])
            })
            .collect();
        got.sort_by_key(|x| x.to_string());
        assert_eq!(got, want);
        // One digest for the run's alerts.
        let sent = rec.got.lock().unwrap();
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].digest_of.len(), want.len());
    }

    /// The groups that alerted, as rows, and the ends of the windows read.
    fn alerted(svc: &AlertService) -> Vec<serde_json::Value> {
        let mut v: Vec<_> = (svc.history().recent(1000, None).unwrap().iter())
            .map(|e| serde_json::json!(e.alert.rows[0][0]))
            .collect();
        v.sort_by_key(|x| x.to_string());
        v
    }

    /// A window with more events than a correlation reads is read in parts,
    /// and finds the same groups.
    #[tokio::test]
    async fn a_window_with_too_many_events_is_read_in_parts() {
        let f = fixture().await;
        let from = f.run - chrono::Duration::seconds(360);
        let to = f.run - chrono::Duration::seconds(60);
        let dir = tempfile::tempdir().unwrap();
        let (whole, _) = service(&f, dir.path(), MAX_CORRELATION_EVENTS);
        whole.sync_managed("sigma:", vec![rule()]).await.unwrap();
        whole.run_due(f.run).await;
        let want = alerted(&whole);
        assert_eq!(want.len(), HOSTS / 2);

        let dir = tempfile::tempdir().unwrap();
        let (svc, _rec) = service(&f, dir.path(), 20_000);
        svc.sync_managed("sigma:", vec![rule()]).await.unwrap();
        let out = svc.run_due(f.run).await;
        assert!(out.len() > 1, "{out:?}");
        assert!(
            out.iter().all(|(_, o)| !matches!(o, Outcome::Error(_))),
            "{out:?}"
        );
        assert_eq!(alerted(&svc), want);
        let st = &svc.list()[0].state;
        assert_eq!((st.last_window_end, st.behind), (Some(to), false));
        assert!(st.last_error.is_none());
        let first = (svc.history().recent(1000, None).unwrap().iter())
            .map(|e| e.alert.window_from)
            .min();
        assert_eq!(first, Some(from));
        // Back to whole windows once they fit.
        svc.run_due(f.run + chrono::Duration::seconds(300)).await;
        assert_eq!(svc.list()[0].state.piece_secs, None);
    }

    /// When not even a short part fits, the rule says so and goes on: it
    /// used to repeat a window that only grew, until a day had passed.
    #[tokio::test]
    async fn a_flood_raises_an_alert_and_the_rule_goes_on() {
        let f = fixture().await;
        let to = f.run - chrono::Duration::seconds(60);
        let dir = tempfile::tempdir().unwrap();
        let (svc, rec) = service(&f, dir.path(), 200);
        svc.sync_managed("sigma:", vec![rule()]).await.unwrap();
        for _ in 0..10 {
            svc.run_due(f.run).await;
        }
        let st = &svc.list()[0].state;
        assert_eq!((st.last_window_end, st.behind), (Some(to), false));
        let h = svc.history().recent(1000, None).unwrap();
        let said: Vec<_> = (h.iter())
            .filter(|e| e.alert.columns[0] == "not_evaluated_from")
            .collect();
        assert_eq!(said.len(), 1, "one alert for the whole flood");
        let a = &said[0].alert;
        assert!(a.row_count > 1 && a.truncated && a.entity.is_none());
        assert!(
            (a.description.as_deref().unwrap()).contains("more than 200 matching events"),
            "{a:?}"
        );
        assert!(!rec.got.lock().unwrap().is_empty());
        assert_eq!(svc.health()["failing"], serde_json::json!(["Rule scale"]));
    }

    /// Every row of a noisy single-event rule is looked at, though one query
    /// returns 10,000 of these 30,000.
    #[tokio::test]
    async fn a_noisy_rule_does_not_hide_a_row() {
        let f = fixture().await;
        let window = "FROM events WHERE time > now() - INTERVAL '7 days' \
                      AND received_time >= $window_start AND received_time < $window_end";
        for sql in [
            format!("SELECT device_hostname, message {window}"),
            // Rows that are groups cannot be read in parts of the window.
            format!(
                "SELECT device_hostname, uid, count(*) AS n {window} GROUP BY device_hostname, uid"
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (mut svc, _rec) = service(&f, dir.path(), MAX_CORRELATION_EVENTS);
            svc.opts.max_entity_alerts = 0;
            let mut r = rule();
            r.correlation = None;
            r.sql = sql;
            svc.sync_managed("sigma:", vec![r]).await.unwrap();
            svc.run_due(f.run).await;
            let h = svc.history().recent(1000, None).unwrap();
            let hosts: std::collections::HashSet<_> =
                h.iter().filter_map(|e| e.alert.entity.clone()).collect();
            assert_eq!(hosts.len(), HOSTS);
            assert!(h.iter().all(|e| !e.alert.truncated));
            let st = &svc.list()[0].state;
            assert_eq!(
                (st.last_window_end, st.behind),
                (Some(f.run - chrono::Duration::seconds(60)), false)
            );
        }
    }
}

/// Stops and failed writes around a run (trustworthy pilot item 6).
mod crash {
    use super::*;

    struct Files {
        dir: tempfile::TempDir,
        store: Arc<FakeStore>,
        rec: Arc<Recorder>,
    }

    impl Files {
        fn new() -> Self {
            Self {
                dir: tempfile::tempdir().unwrap(),
                store: Arc::new(FakeStore::default()),
                rec: Arc::new(Recorder::default()),
            }
        }

        /// The service on these files, as after a (re)start.
        fn open(&self) -> AlertService {
            let mut ch = Channels::default();
            ch.insert(self.rec.clone());
            AlertService::open(
                QueryEngine::new(self.store.clone(), QueryLimits::default()),
                ch,
                self.dir.path(),
                DetectOptions::default(),
            )
            .unwrap()
        }

        fn path(&self, name: &str) -> std::path::PathBuf {
            self.dir.path().join(name)
        }
    }

    /// The server stops after a run wrote its alert but before it saved
    /// its state: the next start runs the same window again, finds the
    /// alert it wrote (same id) and neither stores nor sends it again.
    #[tokio::test]
    async fn a_stop_before_the_state_is_saved_does_not_repeat_the_alert() {
        let f = Files::new();
        let svc = f.open();
        let r = svc.create(input(WINDOWED)).await.unwrap();
        *f.store.rows.lock().unwrap() = 1;
        let state_before = std::fs::read(f.path("alert_state.json")).ok();
        let o = svc.run_due(t("2026-11-27T03:00:00Z")).await;
        assert!(matches!(o[0].1, Outcome::Fired { .. }));
        // The state as it was before the run: the save never happened.
        match &state_before {
            Some(b) => std::fs::write(f.path("alert_state.json"), b).unwrap(),
            None => std::fs::remove_file(f.path("alert_state.json")).unwrap(),
        }
        drop(svc);
        let svc = f.open();
        assert_eq!(svc.get(&r.id).unwrap().state.fires, 0);
        let o = svc.run_due(t("2026-11-27T03:00:00Z")).await;
        let Outcome::Fired { deliveries, .. } = &o[0].1 else {
            panic!("{o:?}")
        };
        assert!(deliveries.is_empty(), "not delivered again");
        assert_eq!(svc.history().recent(10, None).unwrap().len(), 1);
        assert_eq!(f.rec.got.lock().unwrap().len(), 1);
        assert_eq!(svc.get(&r.id).unwrap().state.fires, 1);
    }

    /// A run wrote an alert, then failed before sending it (say a later
    /// alert of the same run could not be written): the run is repeated,
    /// finds the alert it wrote, and sends it to the channels still
    /// waiting, without waiting for a restart.
    #[tokio::test]
    async fn a_written_alert_still_waiting_is_sent_when_the_run_is_repeated() {
        let f = Files::new();
        let svc = f.open();
        let r = svc.create(input(WINDOWED)).await.unwrap();
        *f.store.rows.lock().unwrap() = 1;
        let state_before = std::fs::read(f.path("alert_state.json")).ok();
        let at = t("2026-11-27T03:00:00Z");
        svc.run_due(at).await;
        drop(svc);
        // Keep only the alert as first written ("delivering"), and the
        // state from before the run, as a failed run leaves them.
        let history = std::fs::read_to_string(f.path("alert_history.jsonl")).unwrap();
        let first = history.lines().next().unwrap();
        assert!(first.contains(DELIVERING), "{first}");
        std::fs::write(f.path("alert_history.jsonl"), format!("{first}\n")).unwrap();
        match &state_before {
            Some(b) => std::fs::write(f.path("alert_state.json"), b).unwrap(),
            None => std::fs::remove_file(f.path("alert_state.json")).unwrap(),
        }
        f.rec.got.lock().unwrap().clear();
        let svc = f.open();
        let o = svc.run_due(at).await;
        let Outcome::Fired { deliveries, .. } = &o[0].1 else {
            panic!("{o:?}")
        };
        assert_eq!(deliveries.len(), 1, "{deliveries:?}");
        assert!(deliveries[0].ok, "{deliveries:?}");
        assert_eq!(f.rec.got.lock().unwrap().len(), 1, "sent once");
        let h = svc.history().recent(10, None).unwrap();
        assert_eq!(h.len(), 1);
        assert!(h[0].deliveries[0].ok, "{:?}", h[0].deliveries);
        assert_eq!(svc.get(&r.id).unwrap().state.fires, 1);
    }

    /// The alert history cannot be written: the run fails, its window is
    /// kept, and the next run (once the history can be written) raises the
    /// alert for that window. Before, the state was saved first and the
    /// alert was lost with its window.
    #[tokio::test]
    async fn a_failed_history_write_keeps_the_window() {
        let f = Files::new();
        let svc = f.open();
        let r = svc.create(input(WINDOWED)).await.unwrap();
        *f.store.rows.lock().unwrap() = 1;
        // A folder where the file should be: every append fails.
        std::fs::create_dir(f.path("alert_history.jsonl")).unwrap();
        let first = t("2026-11-27T03:00:00Z");
        let o = svc.run_due(first).await;
        let Outcome::Error(e) = &o[0].1 else {
            panic!("{o:?}")
        };
        assert!(e.contains("alert history"), "{e}");
        let st = svc.get(&r.id).unwrap().state;
        let from = st.last_window_end.expect("the window start is kept");
        assert_eq!(st.fires, 0);
        assert!(f.rec.got.lock().unwrap().is_empty());
        std::fs::remove_dir(f.path("alert_history.jsonl")).unwrap();
        let o = svc.run_due(first + chrono::Duration::minutes(5)).await;
        assert!(matches!(o[0].1, Outcome::Fired { .. }), "{o:?}");
        let h = svc.history().recent(10, None).unwrap();
        assert_eq!(h.len(), 1);
        assert_eq!(h[0].alert.window_from, from, "the kept window");
        assert_eq!(f.rec.got.lock().unwrap().len(), 1);
    }

    /// The server stops after an alert is in the history but before it
    /// was sent: the next start sends it, to the channels still waiting.
    #[tokio::test]
    async fn deliveries_a_stop_cut_short_are_sent_on_the_next_start() {
        let f = Files::new();
        let h = AlertHistory::open(f.path("alert_history.jsonl"));
        let now = Utc::now();
        let entry = |id: &str, fired_at: DateTime<Utc>, d: Vec<Delivery>| HistoryEntry {
            alert: Alert {
                id: id.into(),
                // A rule each: one run's alerts would go out as one digest.
                rule_id: format!("r-{id}"),
                rule_name: "R".into(),
                severity: Severity::High,
                description: None,
                fired_at,
                window_from: fired_at,
                window_to: fired_at,
                row_count: 1,
                truncated: false,
                columns: vec![],
                rows: vec![],
                sql: "SELECT 1".into(),
                ..Default::default()
            },
            deliveries: d,
        };
        let waiting = |c: &str| Delivery {
            channel: c.into(),
            ok: false,
            attempts: 0,
            error: Some(DELIVERING.into()),
        };
        let sent = |c: &str| Delivery {
            channel: c.into(),
            ok: true,
            attempts: 1,
            error: None,
        };
        // Cut short; half sent (one channel done); done; too old to send now.
        h.append(&entry("cut", now, vec![waiting("rec")])).unwrap();
        h.append(&entry("half", now, vec![sent("other"), waiting("rec")]))
            .unwrap();
        h.append(&entry("done", now, vec![sent("rec")])).unwrap();
        h.append(&entry(
            "old",
            now - chrono::Duration::days(3),
            vec![waiting("rec")],
        ))
        .unwrap();
        let svc = f.open();
        assert_eq!(svc.resume_deliveries(chrono::Duration::hours(24)).await, 2);
        let got: Vec<String> = f
            .rec
            .got
            .lock()
            .unwrap()
            .iter()
            .map(|a| a.id.clone())
            .collect();
        assert_eq!(got, ["cut", "half"]);
        let find = |id: &str| svc.history().find(id).unwrap().unwrap().deliveries;
        assert!(find("cut")[0].ok);
        let half = find("half");
        assert_eq!(half.len(), 2);
        assert!(half.iter().all(|d| d.ok), "{half:?}");
        assert!(!find("old")[0].ok, "too old to send now");
        // Nothing is left to send on the next start.
        assert_eq!(
            f.open()
                .resume_deliveries(chrono::Duration::hours(24))
                .await,
            0
        );
    }
}

/// One alert per entity for single-event rules (ADR 0031).
mod per_entity {
    use super::*;
    use serde_json::json;

    /// Rows about `hosts` hosts, `per` rows each, with a user and an IP.
    fn rows(hosts: usize, per: usize, tag: &str) -> QueryResult {
        let mut rows = Vec::new();
        for h in 0..hosts {
            for i in 0..per {
                rows.push(vec![
                    json!(format!("host{h:03}")),
                    json!("root"),
                    json!("203.0.113.9"),
                    json!(format!("{tag} {i}")),
                ]);
            }
        }
        let col = |n: &str| ColumnInfo {
            name: n.into(),
            data_type: "Utf8".into(),
        };
        QueryResult {
            columns: vec![
                col("device_hostname"),
                col("actor_user_name"),
                col("src_endpoint_ip"),
                col("message"),
            ],
            rows,
            truncated: false,
        }
    }

    fn rig(opts: DetectOptions) -> Setup {
        let store = Arc::new(FakeStore::default());
        let engine = QueryEngine::new(store.clone(), QueryLimits::default());
        let rec = Arc::new(Recorder::default());
        let mut ch = Channels::default();
        ch.insert(rec.clone());
        Setup {
            svc: AlertService::in_memory(engine, ch, opts),
            store,
            rec,
        }
    }

    fn give(s: &Setup, r: QueryResult) {
        *s.store.canned.lock().unwrap() = Some(r);
    }

    /// 21 hosts match one rule in one run: 21 alerts, each about its host,
    /// and one notification (a digest listing them) per channel.
    #[tokio::test]
    async fn twenty_one_hosts_give_twenty_one_alerts_and_one_digest() {
        let s = rig(DetectOptions::default());
        let r = s.svc.create(input(WINDOWED)).await.unwrap();
        give(&s, rows(21, 2, "a"));
        let o = s.svc.run_due(t("2026-11-27T03:00:00Z")).await;
        let Outcome::Fired {
            also, deliveries, ..
        } = &o[0].1
        else {
            panic!("{o:?}")
        };
        assert_eq!(also.len(), 20);
        assert!(deliveries[0].ok);
        let h = s.svc.history().recent(100, None).unwrap();
        assert_eq!(h.len(), 21);
        let mut entities: Vec<String> = h.iter().filter_map(|e| e.alert.entity.clone()).collect();
        entities.sort();
        assert_eq!(entities[0], "host:host000");
        assert_eq!(entities[20], "host:host020");
        for e in &h {
            assert_eq!(e.alert.row_count, 2);
            assert!(
                e.alert
                    .rows
                    .iter()
                    .all(|r| Some(format!("host:{}", r[0].as_str().unwrap())) == e.alert.entity)
            );
            assert!(
                e.deliveries[0].ok,
                "the digest's delivery is recorded on each alert"
            );
        }
        let sent = s.rec.got.lock().unwrap().clone();
        assert_eq!(sent.len(), 1, "one digest");
        assert_eq!(sent[0].digest_of.len(), 21);
        assert_eq!(sent[0].rows.len(), MAX_SAMPLE_ROWS);
        assert_eq!(sent[0].columns, ["entity", "rows", "alert_id"]);
        let st = s.svc.get(&r.id).unwrap().state;
        assert_eq!((st.fires, st.entities.len()), (21, 21));
    }

    /// Alerts carry what the inventory says about their entity.
    #[tokio::test]
    async fn alerts_carry_inventory_context() {
        let s = rig(DetectOptions {
            digest: false,
            context: Some(EntityLookup::new(|e| {
                (e == "host:host001").then(|| soc_notify::EntityContext {
                    kind: "asset".into(),
                    name: "host001".into(),
                    importance: soc_notify::Importance::Critical,
                    owner: Some("dba".into()),
                    role: None,
                })
            })),
            ..Default::default()
        });
        s.svc.create(input(WINDOWED)).await.unwrap();
        give(&s, rows(2, 1, "a"));
        s.svc.run_due(t("2026-11-27T03:00:00Z")).await;
        let sent = s.rec.got.lock().unwrap().clone();
        assert_eq!(sent.len(), 2);
        let ctx: Vec<_> = sent
            .iter()
            .map(|a| {
                (
                    a.entity.clone().unwrap(),
                    a.context.as_ref().map(|c| c.importance),
                )
            })
            .collect();
        assert!(ctx.contains(&(
            "host:host001".into(),
            Some(soc_notify::Importance::Critical)
        )));
        assert!(ctx.contains(&("host:host000".into(), None)));
        let text = soc_notify::render_text(sent.iter().find(|a| a.context.is_some()).unwrap());
        assert!(
            text.contains("Inventory: host001 (critical asset, owner dba)"),
            "{text}"
        );
    }

    /// Without the digest each alert is its own message.
    #[tokio::test]
    async fn without_the_digest_each_alert_is_sent() {
        let s = rig(DetectOptions {
            digest: false,
            ..Default::default()
        });
        s.svc.create(input(WINDOWED)).await.unwrap();
        give(&s, rows(3, 1, "a"));
        s.svc.run_due(t("2026-11-27T03:00:00Z")).await;
        let sent = s.rec.got.lock().unwrap().clone();
        assert_eq!(sent.len(), 3);
        assert!(
            sent.iter()
                .all(|a| a.digest_of.is_empty() && a.entity.is_some())
        );
    }

    /// An entity that keeps matching adds its rows to its open alert and
    /// notifies no one; after a quiet spell it alerts again; after an hour
    /// it alerts again as a reminder.
    #[tokio::test]
    async fn continuing_activity_adds_evidence_until_quiet() {
        let s = rig(DetectOptions::default());
        let r = s.svc.create(input(WINDOWED)).await.unwrap();
        let base = t("2026-11-27T03:00:00Z");
        give(&s, rows(2, 1, "first"));
        s.svc.run_due(base).await;
        assert_eq!(s.rec.got.lock().unwrap().len(), 1);
        // Five minutes later: the same two hosts, new rows.
        give(&s, rows(2, 3, "second"));
        let o = s.svc.run_due(base + chrono::Duration::minutes(5)).await;
        assert_eq!(o[0].1, Outcome::Suppressed { rows: 6 });
        assert_eq!(s.rec.got.lock().unwrap().len(), 1, "no new notification");
        let h = s.svc.history().recent(10, None).unwrap();
        assert_eq!(h.len(), 2, "no new alert");
        for e in &h {
            assert_eq!(e.alert.row_count, 4);
            assert_eq!(e.alert.rows.len(), 4);
            assert_eq!(e.alert.window_to, base + chrono::Duration::minutes(4));
        }
        // Read by a follower: the evidence updates come with it.
        let (_, notes, _) = s.svc.history().read_since_with_evidence(None).unwrap();
        assert_eq!(notes.len(), 2);
        assert!(notes.iter().all(|n| n.added && n.row_count == 3));
        assert_eq!(s.svc.get(&r.id).unwrap().state.suppressed, 2);
        // 20 minutes without a match (quiet is 15 minutes): a new alert.
        give(&s, rows(0, 0, ""));
        s.svc.run_due(base + chrono::Duration::minutes(10)).await;
        give(&s, rows(1, 1, "third"));
        s.svc.run_due(base + chrono::Duration::minutes(30)).await;
        assert_eq!(s.svc.history().recent(10, None).unwrap().len(), 3);
        assert_eq!(s.rec.got.lock().unwrap().len(), 2);
        // Matching every five minutes for over an hour: a reminder alert.
        give(&s, rows(1, 1, "again"));
        let mut at = base + chrono::Duration::minutes(30);
        while at < base + chrono::Duration::minutes(95) {
            at += chrono::Duration::minutes(5);
            s.svc.run_due(at).await;
        }
        let host0 = s
            .svc
            .history()
            .recent(100, None)
            .unwrap()
            .into_iter()
            .filter(|e| e.alert.entity.as_deref() == Some("host:host000"))
            .count();
        assert_eq!(host0, 3, "first, after quiet, and the hourly reminder");
    }

    /// Past the cap the rest of a run's entities share one summary alert,
    /// and their later activity adds to it. Other rules still run.
    #[tokio::test]
    async fn over_the_cap_the_rest_share_a_summary() {
        let s = rig(DetectOptions {
            max_entity_alerts: 50,
            ..Default::default()
        });
        s.svc.create(input(WINDOWED)).await.unwrap();
        let mut other = input(WINDOWED);
        other.name = "Other".into();
        s.svc.create(other).await.unwrap();
        let base = t("2026-11-27T03:00:00Z");
        give(&s, rows(500, 1, "a"));
        let o = s.svc.run_due(base).await;
        assert_eq!(o.len(), 2, "both rules ran");
        let h = s.svc.history().recent(1000, None).unwrap();
        assert_eq!(h.len(), 2 * 51);
        let summaries: Vec<&HistoryEntry> =
            h.iter().filter(|e| e.alert.summary_of.is_some()).collect();
        assert_eq!(summaries.len(), 2);
        let sum = &summaries[0].alert;
        assert_eq!(sum.summary_of, Some(450));
        assert_eq!(sum.row_count, 450);
        assert_eq!(sum.rows.len(), MAX_SAMPLE_ROWS);
        assert!(sum.entity.is_none());
        assert!(
            sum.description
                .as_deref()
                .unwrap()
                .starts_with("Summary: 450 more")
        );
        assert_eq!(entity::subject(sum), None, "a summary joins no case");
        assert_eq!(
            s.rec.got.lock().unwrap().len(),
            2,
            "one digest per rule run"
        );
        // host499 (in the summary) goes on: it adds to the summary.
        give(&s, rows(500, 1, "b"));
        s.svc.run_due(base + chrono::Duration::minutes(5)).await;
        let h = s.svc.history().recent(1000, None).unwrap();
        assert_eq!(h.len(), 2 * 51, "no new alerts");
        let sum = h.iter().find(|e| e.alert.summary_of.is_some()).unwrap();
        assert_eq!(sum.alert.row_count, 900);
    }

    /// Kinds or columns name the groups; a threshold then counts each
    /// group; an empty list keeps one alert per run; a volume rule (a
    /// threshold, no group_by) raises one alert.
    #[tokio::test]
    async fn rules_can_name_their_groups() {
        let base = t("2026-11-27T03:00:00Z");
        let run = |group_by: Option<Vec<&'static str>>, threshold: usize| async move {
            let s = rig(DetectOptions::default());
            let mut i = input(WINDOWED);
            i.group_by = group_by.map(|g| g.into_iter().map(String::from).collect());
            i.threshold = threshold;
            s.svc.create(i).await.unwrap();
            give(&s, rows(4, 2, "a"));
            s.svc.run_due(base).await;
            s.svc
                .history()
                .recent(100, None)
                .unwrap()
                .into_iter()
                .map(|e| (e.alert.entity, e.alert.row_count))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            run(Some(vec!["user"]), 0).await,
            [(Some("user:root".into()), 8)]
        );
        assert_eq!(run(Some(vec![]), 0).await, [(None, 8)]);
        assert_eq!(run(None, 3).await, [(None, 8)], "volume rule");
        assert_eq!(
            run(Some(vec!["host"]), 2).await.len(),
            0,
            "2 rows per host is not more than 2"
        );
        assert_eq!(run(Some(vec!["host"]), 1).await.len(), 4);
        let pairs = run(Some(vec!["host", "message"]), 0).await;
        assert_eq!(pairs.len(), 8);
        assert!(
            pairs
                .iter()
                .any(|(e, _)| e.as_deref() == Some("host=host000, message=a 1"))
        );
        let s = rig(DetectOptions::default());
        let mut i = input(WINDOWED);
        i.group_by = Some(vec!["not a column".into()]);
        assert!(s.svc.create(i).await.is_err());
    }

    /// Rows that name no entity share one alert, with the id a run had
    /// before per-entity alerts.
    #[tokio::test]
    async fn rows_about_no_entity_keep_one_alert_per_run() {
        let s = rig(DetectOptions::default());
        let r = s.svc.create(input(WINDOWED)).await.unwrap();
        give(
            &s,
            QueryResult {
                columns: vec![ColumnInfo {
                    name: "api_operation".into(),
                    data_type: "Utf8".into(),
                }],
                rows: (0..3).map(|i| vec![json!(format!("op{i}"))]).collect(),
                truncated: false,
            },
        );
        let o = s.svc.run_due(t("2026-11-27T03:00:00Z")).await;
        let Outcome::Fired {
            alert_id: id, also, ..
        } = &o[0].1
        else {
            panic!("{o:?}")
        };
        assert!(also.is_empty());
        let st = s.svc.get(&r.id).unwrap().state;
        let to = st.last_window_end.unwrap();
        let from = to - chrono::Duration::seconds(300);
        assert_eq!(id, &alert_id(&r.id, from, to, ""));
        let a = &s.svc.history().recent(1, None).unwrap()[0].alert;
        assert_eq!((a.entity.as_deref(), a.row_count), (None, 3));
    }
}

/// ADR 0036: a rule's ATT&CK ids are cleaned when saved, kept through a
/// managed sync, and copied onto every alert it raises (and its digest).
#[tokio::test]
async fn attack_ids_go_from_rule_to_alert() {
    let s = setup();
    let mut i = input(WINDOWED);
    i.attack = vec![
        "t1110.001".into(),
        "Credential Access".into(),
        "t1110.001".into(),
    ];
    i.tags = vec![" brute-force ".into(), "".into()];
    i.source_types = vec!["linux_auth".into()];
    let r = s.svc.create(i).await.unwrap();
    assert_eq!(r.attack, vec!["T1110.001", "credential-access"]);
    assert_eq!(r.tags, vec!["brute-force"]);
    assert_eq!(r.source_types, vec!["linux_auth"]);
    let mut bad = input(WINDOWED);
    bad.attack = vec!["lateral".into()];
    assert!(
        matches!(s.svc.create(bad).await, Err(DetectError::Invalid(e)) if e.contains("lateral"))
    );

    let mut m = managed("m", WINDOWED);
    m.attack = vec!["T1098.004".into(), "persistence".into()];
    s.svc.sync_managed("sigma:", vec![m.clone()]).await.unwrap();
    assert_eq!(s.svc.get("m").unwrap().rule.attack, m.attack);
    // A change of tags alone updates the rule.
    m.attack.push("T1078".into());
    let rep = s.svc.sync_managed("sigma:", vec![m.clone()]).await.unwrap();
    assert_eq!(rep.updated, 1);

    *s.store.rows.lock().unwrap() = 2;
    s.svc.run_due(t("2026-11-27T03:00:00Z")).await;
    let fired = s.svc.history().recent(usize::MAX, Some("m")).unwrap();
    assert!(!fired.is_empty());
    assert!(
        fired.iter().all(|e| e.alert.attack == m.attack),
        "{:?}",
        fired[0].alert.attack
    );
    let mine = s.svc.history().recent(usize::MAX, Some(&r.id)).unwrap();
    assert!(
        mine.iter()
            .all(|e| e.alert.attack == vec!["T1110.001", "credential-access"])
    );
    // What the channel got carries them too (one alert or a digest).
    let got = s.rec.got.lock().unwrap().clone();
    assert!(got.iter().any(|a| a.rule_id == "m" && a.attack == m.attack));
}

/// Rule versions, test mode and retrohunts (ADR 0037).
mod lifecycle {
    use super::*;
    use soc_schema::Event;
    use soc_store::local::LocalStore;

    #[tokio::test]
    async fn a_rule_edited_twice_has_three_versions_and_restore_brings_back_the_first() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(FakeStore::default());
        let open = || {
            AlertService::open(
                QueryEngine::new(store.clone(), QueryLimits::default()),
                Channels::default(),
                dir.path(),
                DetectOptions::default(),
            )
            .unwrap()
        };
        let svc = open();
        let mut i = input(WINDOWED);
        i.channels.clear();
        let r = svc.create_as(i.clone(), "alice").await.unwrap();
        assert_eq!(r.version, 1);
        i.threshold = 3;
        assert_eq!(
            svc.replace_as(&r.id, i.clone(), "bob")
                .await
                .unwrap()
                .version,
            2
        );
        // Saving the same definition again is no new version.
        assert_eq!(
            svc.replace_as(&r.id, i.clone(), "bob")
                .await
                .unwrap()
                .version,
            2
        );
        i.name = "Failed logins, many".into();
        assert_eq!(svc.replace_as(&r.id, i, "carol").await.unwrap().version, 3);

        let v = open().versions(&r.id).unwrap();
        assert_eq!(v.len(), 3);
        assert_eq!(
            v.iter().map(|v| v.by.as_str()).collect::<Vec<_>>(),
            ["alice", "bob", "carol"]
        );
        assert_eq!(v[0].change, Change::Created);
        assert_ne!(v[0].hash, v[2].hash);

        let back = svc.restore(&r.id, 1, "dave").await.unwrap();
        assert_eq!(back.version, 4);
        assert_eq!((back.threshold, back.name.as_str()), (0, "Failed logins"));
        let v = svc.versions(&r.id).unwrap();
        assert_eq!(v[3].hash, v[0].hash);
        assert_eq!(
            (v[3].change, v[3].restored_from),
            (Change::Restored, Some(1))
        );
        assert!(matches!(
            svc.restore(&r.id, 9, "dave").await,
            Err(DetectError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn a_test_rule_keeps_its_alerts_and_notifies_no_one_until_it_goes_live() {
        let s = setup();
        let mut i = input(WINDOWED);
        i.mode = Some(RuleMode::Test);
        let r = s.svc.create(i).await.unwrap();
        *s.store.rows.lock().unwrap() = 1;
        let o = s.svc.run_due(t("2026-11-27T03:00:00Z")).await;
        let Outcome::Fired { deliveries, .. } = &o[0].1 else {
            panic!("{o:?}")
        };
        assert!(deliveries.is_empty());
        assert!(s.rec.got.lock().unwrap().is_empty());
        let h = s.svc.history().recent(5, None).unwrap();
        assert!(h[0].alert.test);
        assert!(h[0].deliveries.is_empty());
        assert_eq!(h[0].alert.rule_version, Some(1));

        let live = s.svc.set_mode(&r.id, RuleMode::Live, "alice").unwrap();
        assert_eq!(live.version, 2);
        // A second host: the first one's alert goes on quietly.
        *s.store.rows.lock().unwrap() = 2;
        s.svc.run_due(t("2026-11-27T03:05:00Z")).await;
        let got = s.rec.got.lock().unwrap().clone();
        assert_eq!(got.len(), 1);
        assert!(!got[0].test);
        assert_eq!(got[0].rule_version, Some(2));
        // Editing the rule without naming a mode keeps it live.
        let again = s.svc.replace(&r.id, input(WINDOWED)).await.unwrap();
        assert_eq!(again.mode, RuleMode::Live);
    }

    #[tokio::test]
    async fn a_managed_rules_mode_choice_survives_a_sync() {
        let s = setup();
        let mut m = managed("exp", WINDOWED);
        m.mode = RuleMode::Test;
        s.svc.sync_managed("sigma:", vec![m.clone()]).await.unwrap();
        assert_eq!(s.svc.get("exp").unwrap().rule.mode, RuleMode::Test);
        // Promoted by an analyst; the file still says experimental.
        s.svc.set_mode("exp", RuleMode::Live, "alice").unwrap();
        s.svc.sync_managed("sigma:", vec![m]).await.unwrap();
        let r = s.svc.get("exp").unwrap().rule;
        assert_eq!(
            (r.mode, r.mode_override),
            (RuleMode::Live, Some(RuleMode::Live))
        );
        // Managed rules change through their file, not by restoring.
        assert!(s.svc.restore("exp", 1, "alice").await.is_err());
    }

    /// Test mode notifies no one and opens no case, so a decoy cannot be put
    /// in it, and one that an earlier version let in comes out.
    #[tokio::test]
    async fn a_decoy_stays_live() {
        let s = setup();
        let mut m = managed("d1", WINDOWED);
        m.origin = "decoy:key".into();
        s.svc.sync_managed("decoy:", vec![m.clone()]).await.unwrap();
        for r in [
            s.svc.set_mode("d1", RuleMode::Test, "mallory").map(|_| ()),
            s.svc.set_enabled("d1", false).map(|_| ()),
        ] {
            assert!(r.unwrap_err().to_string().contains("[decoys]"));
        }
        assert_eq!(s.svc.get("d1").unwrap().rule.mode, RuleMode::Live);
        s.svc
            .rules
            .update(|v| {
                v[0].mode = RuleMode::Test;
                v[0].mode_override = Some(RuleMode::Test);
            })
            .unwrap();
        s.svc.sync_managed("decoy:", vec![m]).await.unwrap();
        let r = s.svc.get("d1").unwrap().rule;
        assert_eq!((r.mode, r.mode_override), (RuleMode::Live, None));
    }

    #[tokio::test]
    async fn health_names_rules_more_than_three_intervals_behind() {
        let s = setup();
        let r = s.svc.create(input(WINDOWED)).await.unwrap();
        s.svc.run_due(Utc::now()).await;
        let h = s.svc.health();
        assert!(h["lagging"].as_array().unwrap().is_empty());
        // Pretend the rule has not moved for an hour, in a service started
        // long enough ago.
        let mut svc = s.svc.clone();
        svc.started = Utc::now() - chrono::Duration::hours(2);
        let mut st = s.svc.get(&r.id).unwrap().state;
        st.last_window_end = Some(Utc::now() - chrono::Duration::hours(1));
        s.svc.save_state(&r.id, st);
        assert!(
            s.svc.health()["lagging"].as_array().unwrap().is_empty(),
            "just started"
        );
        let h = svc.health();
        assert_eq!(h["lagging"][0]["id"], r.id);
    }

    /// Three hosts, one event every seven minutes for two hours.
    async fn replay_day() -> (
        QueryEngine,
        Arc<Mutex<DateTime<Utc>>>,
        DateTime<Utc>,
        tempfile::TempDir,
    ) {
        let base = DateTime::from_timestamp(Utc::now().timestamp() / 300 * 300, 0).unwrap()
            - chrono::Duration::hours(3);
        let hosts = ["web1", "web2", "db1"];
        let events: Vec<Event> = (0..18)
            .map(|k| {
                let t = base + chrono::Duration::minutes(7 * k + 1);
                let mut e = Event::new(t, "login failed", "test:auth");
                e.received_time = t;
                e.device_hostname = Some(hosts[k as usize % 3].into());
                e
            })
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalStore::new(dir.path().join("store")));
        store.init().await.unwrap();
        store
            .write(soc_schema::to_record_batch(&events).unwrap())
            .await
            .unwrap();
        let clock = Arc::new(Mutex::new(base));
        let engine = {
            let clock = clock.clone();
            QueryEngine::new(store, QueryLimits::default())
                .with_clock(Arc::new(move || *clock.lock().unwrap()))
        };
        (engine, clock, base, dir)
    }

    const AUTH: &str = "SELECT device_hostname, message FROM events \
         WHERE source_type = 'test:auth' AND time > now() - INTERVAL '8 days' \
         AND received_time >= $window_start AND received_time < $window_end";

    #[tokio::test]
    async fn a_retrohunt_over_a_replay_finds_the_alerts_the_live_replay_raised() {
        let (engine, clock, base, _dir) = replay_day().await;
        let rec = Arc::new(Recorder::default());
        let mut ch = Channels::default();
        ch.insert(rec.clone());
        let opts = DetectOptions {
            settle: Duration::ZERO,
            ..Default::default()
        };
        let live = AlertService::in_memory(engine, ch, opts);
        let r = live.create(input(AUTH)).await.unwrap();
        let end = base + chrono::Duration::hours(2);

        // Live: the scheduler every interval through the replay.
        let mut now = base;
        while now < end {
            now += chrono::Duration::seconds(300);
            *clock.lock().unwrap() = now;
            live.run_due(now).await;
        }
        let mut want: Vec<(String, Option<String>, usize)> = live
            .history()
            .recent(usize::MAX, None)
            .unwrap()
            .into_iter()
            .map(|e| (e.alert.id, e.alert.entity, e.alert.row_count))
            .collect();
        want.sort();
        assert!(want.len() >= 3, "{want:?}");
        let notified = rec.got.lock().unwrap().len();

        // The same rule, hunted over the same range afterwards.
        *clock.lock().unwrap() = end + chrono::Duration::hours(1);
        let rule = live.get(&r.id).unwrap().rule;
        let found = retrohunt::hunt(&live, rule, base, end, &CancellationToken::new(), |_| {})
            .await
            .unwrap();
        let mut got: Vec<_> = found
            .into_iter()
            .map(|a| (a.id, a.entity, a.row_count))
            .collect();
        got.sort();
        assert_eq!(got, want);
        // It notified no one, and the live rule's history and state are
        // untouched.
        assert_eq!(rec.got.lock().unwrap().len(), notified);
        assert_eq!(
            live.history().recent(usize::MAX, None).unwrap().len(),
            want.len()
        );

        // Through the run store: one at a time, then done with its alerts.
        let hunts = Retrohunts::in_memory();
        let run = hunts.start(&live, &r.id, base, end, "alice").unwrap();
        assert!(hunts.start(&live, &r.id, base, end, "bob").is_err());
        let done = loop {
            let g = hunts.get(&run.id).unwrap();
            if g.state != HuntState::Running {
                break g;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        assert_eq!(done.state, HuntState::Done, "{:?}", done.error);
        assert_eq!(done.alert_count, want.len());
        assert_eq!(done.windows_done, done.windows_total);
        assert!(hunts.list()[0].alerts.is_empty(), "lists leave out alerts");
        // Bounded by the query range limit, and never in the future.
        assert!(
            hunts
                .start(&live, &r.id, base - chrono::Duration::days(40), end, "a")
                .is_err()
        );
        assert!(
            hunts
                .start(&live, &r.id, base, end + chrono::Duration::days(1), "a")
                .is_err()
        );
    }
}

/// First-seen (new terms) rules (ADR 0038).
mod first_seen {
    use super::*;
    use soc_schema::Event;
    use soc_store::local::LocalStore;

    const SQL: &str = "SELECT actor_user_name, api_operation FROM events \
         WHERE source_type = 'test:ct' AND time > now() - INTERVAL '31 days' \
         AND received_time >= $window_start AND received_time < $window_end";

    fn event(t: DateTime<Utc>, user: &str) -> Event {
        let mut e = Event::new(t, "call", "test:ct");
        e.received_time = t;
        e.actor_user_name = Some(user.into());
        e.api_operation = Some("CreateUser".into());
        e
    }

    fn nt_input() -> RuleInput {
        let mut i = input(SQL);
        i.new_terms = Some(NewTerms {
            fields: vec!["actor_user_name".into()],
            history_days: 30,
        });
        i
    }

    #[tokio::test]
    async fn thirty_days_of_history_then_one_new_key_gives_exactly_one_alert() {
        let t0 = DateTime::from_timestamp(Utc::now().timestamp() / 300 * 300, 0).unwrap()
            - chrono::Duration::days(2);
        // 30 days of alice and bob, every six hours.
        let mut events: Vec<Event> = (1..120)
            .map(|k| {
                event(
                    t0 - chrono::Duration::hours(6 * k),
                    if k % 2 == 0 { "alice" } else { "bob" },
                )
            })
            .collect();
        // After the rule starts: alice again, then mallory, then mallory a day later.
        events.push(event(t0 + chrono::Duration::seconds(350), "alice"));
        events.push(event(t0 + chrono::Duration::seconds(400), "mallory"));
        events.push(event(
            t0 + chrono::Duration::days(1) + chrono::Duration::seconds(100),
            "mallory",
        ));
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalStore::new(dir.path().join("store")));
        store.init().await.unwrap();
        store
            .write(soc_schema::to_record_batch(&events).unwrap())
            .await
            .unwrap();
        let clock = Arc::new(Mutex::new(t0));
        let engine = {
            let clock = clock.clone();
            QueryEngine::new(store, QueryLimits::default())
                .with_clock(Arc::new(move || *clock.lock().unwrap()))
        };
        let rec = Arc::new(Recorder::default());
        let mut ch = Channels::default();
        ch.insert(rec.clone());
        let data = dir.path().join("data");
        std::fs::create_dir_all(&data).unwrap();
        let open = || {
            AlertService::open(
                engine.clone(),
                ch.clone(),
                &data,
                DetectOptions {
                    settle: Duration::ZERO,
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let svc = open();
        let r = svc.create(nt_input()).await.unwrap();
        let run = |svc: AlertService, at: DateTime<Utc>| {
            let clock = clock.clone();
            async move {
                *clock.lock().unwrap() = at;
                svc.run_due(at).await
            }
        };

        // First run: the warm-up learns alice and bob; nothing new.
        let o = run(svc.clone(), t0).await;
        assert!(matches!(o[0].1, Outcome::NoMatch { .. }), "{o:?}");
        assert_eq!(svc.terms.count(&r.id), 2);
        assert!(svc.get(&r.id).unwrap().state.terms_from.is_some());

        // Alice is known; mallory is new: exactly one alert, about mallory.
        let o = run(svc.clone(), t0 + chrono::Duration::seconds(600)).await;
        assert!(matches!(o[0].1, Outcome::Fired { .. }), "{o:?}");
        let got = rec.got.lock().unwrap().clone();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].row_count, 1);
        assert_eq!(got[0].rows[0][0], serde_json::json!("mallory"));

        // Mallory a day later, after a restart: known, no alert.
        let again = open();
        assert_eq!(again.terms.count(&r.id), 3, "the store survives a restart");
        let o = run(
            again.clone(),
            t0 + chrono::Duration::days(1) + chrono::Duration::seconds(300),
        )
        .await;
        assert!(matches!(o[0].1, Outcome::NoMatch { rows: 0 }), "{o:?}");
        assert_eq!(rec.got.lock().unwrap().len(), 1);

        // Changing the key starts the memory again.
        let mut i = nt_input();
        i.new_terms.as_mut().unwrap().fields = vec!["api_operation".into()];
        again.replace(&r.id, i).await.unwrap();
        assert_eq!(again.terms.count(&r.id), 0);
        assert!(again.get(&r.id).unwrap().state.terms_from.is_none());
    }

    #[tokio::test]
    async fn new_terms_are_checked_when_a_rule_is_saved() {
        let s = setup();
        let mut i = nt_input();
        i.new_terms.as_mut().unwrap().fields = vec![];
        assert!(s.svc.create(i).await.is_err());
        let mut i = nt_input();
        i.new_terms.as_mut().unwrap().history_days = 400;
        assert!(s.svc.create(i).await.is_err());
        let mut i = nt_input();
        i.new_terms.as_mut().unwrap().fields = vec!["a b".into()];
        assert!(s.svc.create(i).await.is_err());
        let mut i =
            input("SELECT actor_user_name FROM events WHERE time > now() - INTERVAL '1 day'");
        i.new_terms = nt_input().new_terms;
        assert!(s.svc.create(i).await.is_err(), "needs a window");
        assert!(s.svc.create(nt_input()).await.is_ok());
    }

    #[test]
    fn raise_severity_goes_up_one_level() {
        assert_eq!(raise_severity(Severity::Medium), Severity::High);
        assert_eq!(raise_severity(Severity::Critical), Severity::Critical);
    }
}
