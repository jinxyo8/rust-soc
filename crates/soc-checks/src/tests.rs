use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};

use crate::config::ChecksConfig;
use crate::connector::{Connector, ErrorKind, Page, ReadError};
use crate::model::*;
use crate::run::{Run, RunStatus, ScopeStatus};
use crate::service::{Builder, Checks, ChecksError, Clock};
use crate::store::Store;

mod providers;
mod scenario;

const CLOUD: &str = "aws/111122223333/us-east-1";
const HIDS: &str = "hids/hids/production";

/// A provider whose answers a test sets, page by page.
struct Mock {
    scope: ScopeInfo,
    pages: Mutex<Vec<Result<Records, ReadError>>>,
    calls: AtomicUsize,
    /// What the next pages say comes next, instead of the page number.
    next: Mutex<Option<String>>,
    total: Mutex<Option<u64>>,
    delay: Mutex<Duration>,
    /// Moves the test's clock on every request.
    clock: Mutex<Option<(TestClock, TimeDelta)>>,
}

impl Mock {
    fn new(scope: ScopeInfo) -> Arc<Self> {
        Arc::new(Self {
            scope,
            pages: Mutex::default(),
            calls: AtomicUsize::new(0),
            next: Mutex::default(),
            total: Mutex::default(),
            delay: Mutex::default(),
            clock: Mutex::default(),
        })
    }

    fn cloud() -> Arc<Self> {
        Self::new(scope_info(CLOUD, "cloud", ScopeKind::Cloud))
    }

    fn hids() -> Arc<Self> {
        let mut s = scope_info(HIDS, "hids", ScopeKind::Hids);
        s.covers = vec!["aws/111122223333".into()];
        Self::new(s)
    }

    fn set(&self, pages: Vec<Result<Records, ReadError>>) {
        *self.pages.lock().unwrap() = pages;
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

fn scope_info(id: &str, connector: &str, kind: ScopeKind) -> ScopeInfo {
    let mut p = id.split('/').skip(1);
    ScopeInfo {
        id: id.into(),
        connector: connector.into(),
        kind,
        account: p.next().unwrap().into(),
        location: p.next().unwrap().into(),
        operations: vec!["mock".into()],
        fields: vec![],
        synthetic: false,
        covers: vec![],
    }
}

#[async_trait]
impl Connector for Mock {
    fn scopes(&self) -> Vec<ScopeInfo> {
        vec![self.scope.clone()]
    }

    async fn page(&self, _: &ScopeInfo, token: Option<&str>) -> Result<Page, ReadError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if let Some((c, by)) = &*self.clock.lock().unwrap() {
            c.advance(*by);
        }
        let delay = *self.delay.lock().unwrap();
        if !delay.is_zero() {
            tokio::time::sleep(delay).await;
        }
        let n: usize = token.map_or(0, |t| t.parse().unwrap_or(0));
        let pages = self.pages.lock().unwrap();
        let records = pages[n].clone()?;
        let forced = self.next.lock().unwrap().clone();
        Ok(Page {
            records,
            next: forced.or_else(|| (n + 1 < pages.len()).then(|| (n + 1).to_string())),
            total: *self.total.lock().unwrap(),
        })
    }
}

#[derive(Clone)]
struct TestClock(Arc<AtomicI64>);

impl TestClock {
    fn new() -> Self {
        let t: DateTime<Utc> = "2026-12-30T08:00:00Z".parse().unwrap();
        Self(Arc::new(AtomicI64::new(t.timestamp_millis())))
    }
    fn now(&self) -> DateTime<Utc> {
        DateTime::from_timestamp_millis(self.0.load(Ordering::SeqCst)).unwrap()
    }
    fn advance(&self, d: TimeDelta) {
        self.0.fetch_add(d.num_milliseconds(), Ordering::SeqCst);
    }
    fn clock(&self) -> Clock {
        let me = self.clone();
        Arc::new(move || me.now())
    }
}

fn cfg() -> ChecksConfig {
    ChecksConfig {
        enabled: true,
        ..Default::default()
    }
}

/// Waits for a run to end and, when no other one is under way, for its
/// alerts.
async fn done(c: &Checks, id: &str) -> Run {
    for _ in 0..20_000 {
        let r = c.run(id).unwrap();
        if !r.active() {
            for _ in 0..200 {
                if c.idle() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            return r;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("the run did not end");
}

async fn run(c: &Checks, scopes: &[&str]) -> Run {
    let ids: Vec<String> = scopes.iter().map(|s| s.to_string()).collect();
    let r = c.start(&ids, "ann").unwrap();
    done(c, &r.id).await
}

fn instance(id: &str) -> Instance {
    Instance {
        provider: Provider::Aws,
        account: "111122223333".into(),
        location: "us-east-1".into(),
        instance_id: id.into(),
        name: Some(format!("host-{id}")),
        state: InstanceState::Running,
        launched_at: Some("2026-12-01T00:00:00Z".parse().unwrap()),
        os: OsEvidence {
            family: OsFamily::Linux,
            field: "platformDetails".into(),
            value: "Linux/UNIX".into(),
        },
        private_addresses: [format!("10.0.0.{}", id.trim_start_matches("i-"))].into(),
        public_addresses: BTreeSet::new(),
        macs: BTreeSet::new(),
        tags: BTreeMap::new(),
    }
}

fn instances(v: Vec<Instance>) -> Result<Records, ReadError> {
    Ok(Records::Instances(v))
}

fn err(k: ErrorKind) -> Result<Records, ReadError> {
    Err(ReadError::new(k, "mock"))
}

fn one_cloud(cfg: ChecksConfig, clock: &TestClock) -> (Checks, Arc<Mock>) {
    let m = Mock::cloud();
    let c = Builder::new(cfg, Store::in_memory())
        .connector("cloud", "mock", m.clone())
        .clock(clock.clock())
        .build()
        .unwrap();
    (c, m)
}

// ---- reading ----

#[tokio::test]
async fn pages_are_read_to_the_end_and_published_together() {
    let (c, m) = one_cloud(cfg(), &TestClock::new());
    m.set(vec![
        instances(vec![instance("i-1"), instance("i-2")]),
        instances(vec![instance("i-3")]),
    ]);
    let r = run(&c, &[CLOUD]).await;
    assert_eq!(r.status, RunStatus::Complete);
    let s = &r.scopes[0];
    assert_eq!((s.pages, s.records, s.requests, s.retries), (2, 3, 2, 0));
    assert_eq!(c.assets().len(), 3);
    assert_eq!(c.connectors()[0].requests_since_start, 2);
}

#[tokio::test]
async fn only_approved_tags_and_the_scopes_own_instances_are_kept() {
    let (c, m) = one_cloud(
        ChecksConfig {
            approved_tags: ["Name".to_string()].into(),
            owner_tag: Some("Owner".into()),
            ..cfg()
        },
        &TestClock::new(),
    );
    let mut i = instance("i-1");
    for t in ["Name", "Owner", "db-password"] {
        i.tags.insert(t.into(), "x".into());
    }
    m.set(vec![instances(vec![i.clone()])]);
    run(&c, &[CLOUD]).await;
    let kept: Vec<String> = c.assets()[0].instance.tags.keys().cloned().collect();
    assert_eq!(kept, ["Name", "Owner"]);
    i.account = "999999999999".into();
    m.set(vec![instances(vec![i])]);
    let r = run(&c, &[CLOUD]).await;
    assert_eq!(
        r.scopes[0].error.as_ref().unwrap().kind,
        ErrorKind::WrongAccount
    );
}

#[tokio::test]
async fn a_cut_off_scope_publishes_nothing() {
    let (c, m) = one_cloud(cfg(), &TestClock::new());
    // Page two is refused: page one is not kept either, and there is no
    // second try.
    m.set(vec![
        instances(vec![instance("i-1")]),
        err(ErrorKind::Denied),
    ]);
    let r = run(&c, &[CLOUD]).await;
    assert_eq!(r.status, RunStatus::Failed);
    assert_eq!(r.scopes[0].status, ScopeStatus::Incomplete);
    assert_eq!(r.scopes[0].error.as_ref().unwrap().kind, ErrorKind::Denied);
    assert_eq!((r.scopes[0].requests, r.scopes[0].retries), (2, 0));
    assert!(c.assets().is_empty());
}

#[tokio::test(start_paused = true)]
async fn passing_failures_are_retried_twice_and_no_more() {
    let (c, m) = one_cloud(cfg(), &TestClock::new());
    for (kind, requests) in [
        (ErrorKind::RateLimited, 3),
        (ErrorKind::Provider, 3),
        (ErrorKind::Unreachable, 3),
        (ErrorKind::Timeout, 3),
        (ErrorKind::Denied, 1),
        (ErrorKind::Credentials, 1),
        (ErrorKind::BadResponse, 1),
    ] {
        m.set(vec![err(kind)]);
        let r = run(&c, &[CLOUD]).await;
        assert_eq!(r.scopes[0].requests, requests, "{kind:?}");
        assert_eq!(r.scopes[0].error.as_ref().unwrap().kind, kind);
    }
}

#[tokio::test]
async fn endless_and_oversized_answers_are_incomplete() {
    let (c, m) = one_cloud(
        ChecksConfig {
            max_pages: 3,
            max_records: 4,
            ..cfg()
        },
        &TestClock::new(),
    );
    let error = |r: &Run| r.scopes[0].error.clone().unwrap();
    // The same token twice.
    m.set(vec![instances(vec![instance("i-1")])]);
    *m.next.lock().unwrap() = Some("again".into());
    let r = run(&c, &[CLOUD]).await;
    assert_eq!(error(&r).kind, ErrorKind::BadResponse);
    assert_eq!(m.calls(), 2);
    *m.next.lock().unwrap() = None;
    // Too many pages.
    m.set((0..5).map(|_| instances(vec![])).collect());
    assert_eq!(error(&run(&c, &[CLOUD]).await).kind, ErrorKind::Limit);
    // Too many records.
    m.set(vec![instances(
        (0..5).map(|n| instance(&format!("i-{n}"))).collect(),
    )]);
    assert_eq!(error(&run(&c, &[CLOUD]).await).kind, ErrorKind::Limit);
    // Fewer records than the provider says it has.
    m.set(vec![instances(vec![instance("i-1")])]);
    *m.total.lock().unwrap() = Some(2);
    let e = error(&run(&c, &[CLOUD]).await);
    assert_eq!(
        (e.kind, e.detail.as_str()),
        (ErrorKind::BadResponse, "read 1 of 2 records")
    );
    // The wrong type of records.
    *m.total.lock().unwrap() = None;
    m.set(vec![Ok(Records::Agents(vec![]))]);
    assert_eq!(error(&run(&c, &[CLOUD]).await).kind, ErrorKind::Internal);
    assert!(c.assets().is_empty());
}

#[tokio::test(start_paused = true)]
async fn slow_answers_time_out_and_the_run_has_a_deadline() {
    let (c, m) = one_cloud(
        ChecksConfig {
            max_retries: 0,
            ..cfg()
        },
        &TestClock::new(),
    );
    m.set(vec![instances(vec![])]);
    *m.delay.lock().unwrap() = Duration::from_secs(60);
    let r = run(&c, &[CLOUD]).await;
    assert_eq!(r.scopes[0].error.as_ref().unwrap().kind, ErrorKind::Timeout);
    // The paused clock moves only when a timer is due, so this is exact
    // however slow the computer is.
    assert_eq!(r.scopes[0].elapsed_ms / 100, 150);

    let (c, m) = one_cloud(
        ChecksConfig {
            run_timeout_secs: 5,
            ..cfg()
        },
        &TestClock::new(),
    );
    m.set(vec![instances(vec![])]);
    *m.delay.lock().unwrap() = Duration::from_secs(10);
    let r = run(&c, &[CLOUD]).await;
    assert_eq!(
        r.scopes[0].error.as_ref().unwrap().kind,
        ErrorKind::Deadline
    );
    assert_eq!(r.scopes[0].elapsed_ms / 100, 50);
}

/// The same two limits on the real clock. Only lower bounds: a busy
/// computer may take longer.
#[tokio::test]
async fn both_limits_hold_in_real_time() {
    let limited = |request_timeout_secs, run_timeout_secs| ChecksConfig {
        max_retries: 0,
        request_timeout_secs,
        run_timeout_secs,
        ..cfg()
    };
    let slow = |cfg| {
        let (c, m) = one_cloud(cfg, &TestClock::new());
        m.set(vec![instances(vec![])]);
        *m.delay.lock().unwrap() = Duration::from_secs(600);
        c
    };
    let (a, b) = (slow(limited(1, 300)), slow(limited(120, 1)));
    let began = std::time::Instant::now();
    let (a, b) = tokio::join!(run(&a, &[CLOUD]), run(&b, &[CLOUD]));
    assert!(began.elapsed() >= Duration::from_secs(1));
    for (r, kind) in [(a, ErrorKind::Timeout), (b, ErrorKind::Deadline)] {
        assert_eq!(r.scopes[0].error.as_ref().unwrap().kind, kind);
        assert!(r.scopes[0].elapsed_ms >= 1000);
    }
}

/// The steady clock stops while a laptop sleeps; the wall clock does not.
#[tokio::test]
async fn a_sleep_during_a_run_ends_it() {
    let clock = TestClock::new();
    let (c, m) = one_cloud(cfg(), &clock);
    m.set(vec![instances(vec![]), instances(vec![])]);
    *m.clock.lock().unwrap() = Some((clock.clone(), TimeDelta::hours(8)));
    let r = run(&c, &[CLOUD]).await;
    assert_eq!(
        r.scopes[0].error.as_ref().unwrap().kind,
        ErrorKind::Deadline
    );
    assert_eq!(m.calls(), 1, "no request after the computer woke up");
}

#[tokio::test]
async fn a_canceled_run_stops_calling_and_keeps_nothing() {
    let (c, m) = one_cloud(cfg(), &TestClock::new());
    m.set(vec![instances(vec![instance("i-1")])]);
    *m.delay.lock().unwrap() = Duration::from_secs(30);
    let r = c.start(&[CLOUD.into()], "ann").unwrap();
    while m.calls() == 0 {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    // The scope is taken until the run ends.
    assert!(matches!(
        c.start(&[CLOUD.into()], "bob"),
        Err(ChecksError::Conflict(_))
    ));
    c.cancel(&r.id).unwrap();
    let r = done(&c, &r.id).await;
    assert_eq!((r.status, &r.report), (RunStatus::Canceled, &None));
    assert!(matches!(c.report(&r.id), Err(ChecksError::NotFound(_))));
    assert_eq!(
        r.scopes[0].error.as_ref().unwrap().kind,
        ErrorKind::Canceled
    );
    assert!(c.assets().is_empty());
    assert_eq!(m.calls(), 1);
    assert!(matches!(c.cancel(&r.id), Err(ChecksError::Conflict(_))));
    assert!(matches!(c.cancel("nope"), Err(ChecksError::NotFound(_))));
    // And free afterwards.
    *m.delay.lock().unwrap() = Duration::ZERO;
    assert_eq!(run(&c, &[CLOUD]).await.status, RunStatus::Complete);
}

#[tokio::test]
async fn selection_is_checked_and_a_preview_contacts_nothing() {
    let (c, m) = one_cloud(cfg(), &TestClock::new());
    let p = c.preview(&[CLOUD.into(), CLOUD.into()]).unwrap();
    assert_eq!(p.scopes.len(), 1);
    assert_eq!(p.budget.max_requests, 201 * 3);
    assert!(matches!(c.preview(&[]), Err(ChecksError::Invalid(_))));
    assert!(matches!(
        c.preview(&["aws/1/x".into()]),
        Err(ChecksError::NotFound(_))
    ));
    c.set_enabled("cloud", false).unwrap();
    assert!(matches!(
        c.start(&[CLOUD.into()], "ann"),
        Err(ChecksError::Conflict(_))
    ));
    assert!(!c.connectors()[0].enabled);
    c.set_enabled("cloud", true).unwrap();
    assert!(matches!(
        c.set_enabled("nope", true),
        Err(ChecksError::NotFound(_))
    ));
    assert_eq!(m.calls(), 0);
}

#[tokio::test]
async fn a_connection_test_is_one_request_and_keeps_nothing() {
    let (c, m) = one_cloud(cfg(), &TestClock::new());
    m.set(vec![instances(vec![instance("i-1")]), instances(vec![])]);
    let t = c.test("cloud", None).await.unwrap();
    assert!(t.ok);
    assert_eq!(m.calls(), 1);
    m.set(vec![err(ErrorKind::Unreachable)]);
    let t = c.test("cloud", Some(CLOUD)).await.unwrap();
    assert_eq!(t.error.unwrap().kind, ErrorKind::Unreachable);
    assert_eq!(m.calls(), 2, "a test is not retried");
    assert!(c.assets().is_empty() && c.runs(10).is_empty());
}

// ---- state ----

#[tokio::test]
async fn a_restart_marks_an_unfinished_run_and_contacts_nobody() {
    let dir = tempfile::tempdir().unwrap();
    let clock = TestClock::new();
    let build = |m: &Arc<Mock>| {
        Builder::open(cfg(), dir.path())
            .unwrap()
            .connector("cloud", "mock", m.clone())
            .clock(clock.clock())
            .build()
            .unwrap()
    };
    let m = Mock::cloud();
    m.set(vec![instances(vec![instance("i-1")])]);
    let c = build(&m);
    run(&c, &[CLOUD]).await;
    *m.delay.lock().unwrap() = Duration::from_secs(60);
    let r = c.start(&[CLOUD.into()], "ann").unwrap();
    // The process stops here: a second service opens the same folder.
    let m2 = Mock::cloud();
    let c2 = build(&m2);
    let r = c2.run(&r.id).unwrap();
    assert_eq!(r.status, RunStatus::Failed);
    assert_eq!(r.error.unwrap().kind, ErrorKind::Interrupted);
    assert_eq!(c2.assets().len(), 1, "the earlier snapshot is still there");
    assert_eq!(m2.calls(), 0);
}

#[tokio::test]
async fn snapshots_are_kept_up_to_a_limit() {
    let dir = tempfile::tempdir().unwrap();
    let m = Mock::cloud();
    let c = Builder::open(
        ChecksConfig {
            keep_snapshots: 2,
            keep_runs: 3,
            ..cfg()
        },
        dir.path(),
    )
    .unwrap()
    .connector("cloud", "mock", m.clone())
    .build()
    .unwrap();
    m.set(vec![instances(vec![instance("i-1")])]);
    let mut last = None;
    for _ in 0..5 {
        last = Some(run(&c, &[CLOUD]).await);
    }
    assert_eq!(c.runs(100).len(), 3);
    let files = std::fs::read_dir(dir.path().join("checks/snapshots"))
        .unwrap()
        .flatten()
        .flat_map(|d| std::fs::read_dir(d.path()).unwrap())
        .count();
    assert_eq!(files, 2);
    let snap = Store::open(&dir.path().join("checks"))
        .unwrap()
        .read_snapshot(CLOUD, &last.unwrap().id)
        .unwrap();
    assert!(snap.complete);
    assert_eq!(snap.records.len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn runs_that_end_together_keep_each_others_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    let (cloud, hids) = (Mock::cloud(), Mock::hids());
    cloud.set(vec![instances(vec![instance("i-1")])]);
    hids.set(vec![agents(vec![])]);
    let c = Builder::open(cfg(), dir.path())
        .unwrap()
        .connector("cloud", "mock", cloud)
        .connector("hids", "mock", hids)
        .build()
        .unwrap();
    for _ in 0..40 {
        tokio::join!(run(&c, &[CLOUD]), run(&c, &[HIDS]));
    }
    // What the state names is on disk.
    let store = Store::open(&dir.path().join("checks")).unwrap();
    let named = store.read(|s| s.snapshots.clone());
    assert_eq!(named.len(), 2);
    for (scope, refs) in named {
        for r in refs {
            store.read_snapshot(&scope, &r.run_id).unwrap();
        }
    }
}

/// A shared folder can show a file before all of it has arrived.
#[tokio::test]
async fn a_fixture_that_was_read_half_is_refused_and_changes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("cloud.json");
    let c = Builder::new(
        serde_json::from_value(serde_json::json!({
            "enabled": true,
            "connectors": [{"id": "f", "kind": "fixture_cloud", "provider": "aws",
                            "account": "111122223333", "location": "us-east-1", "file": file}],
        }))
        .unwrap(),
        Store::in_memory(),
    )
    .build()
    .unwrap();
    let whole = r#"{"pages": [{"records": [{"instance_id": "i-1", "state": "running"}]}]}"#;
    std::fs::write(&file, whole).unwrap();
    assert_eq!(run(&c, &[CLOUD]).await.status, RunStatus::Complete);
    let before = c.assets();
    for cut in [0, 1, whole.len() / 2, whole.len() - 1] {
        std::fs::write(&file, &whole[..cut]).unwrap();
        let r = run(&c, &[CLOUD]).await;
        let e = r.scopes[0].error.as_ref().unwrap();
        assert_eq!(e.kind, ErrorKind::BadResponse, "{cut}");
        assert_eq!(c.assets(), before);
    }
}

#[test]
fn a_newer_state_file_is_not_read() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("state.json"), r#"{"schema": 99}"#).unwrap();
    let e = Store::open(dir.path()).err().unwrap().to_string();
    assert!(e.contains("schema 99"), "{e}");
}

// ---- config ----

#[test]
fn config_is_checked() {
    let parse = |s: &str| {
        toml::from_str::<ChecksConfig>(s)
            .map_err(|e| e.to_string())
            .and_then(|c| c.check())
    };
    let fixture =
        "[[connectors]]\nid = \"h\"\nkind = \"fixture_hids\"\ngroup = \"g\"\nfile = \"x\"\n";
    parse("enabled = true").unwrap();
    parse(&format!("{fixture}covers = [\"aws/1\", \"gcp/p/z\"]")).unwrap();
    for (bad, why) in [
        ("max_retries = 9".to_string(), "max_retries"),
        ("max_evidence_age_secs = 0".into(), "max_evidence_age_secs"),
        ("bogus = 1".into(), "bogus"),
        (format!("{fixture}covers = []"), "covers is empty"),
        (format!("{fixture}covers = [\"aws\"]"), "is not like"),
        (format!("{fixture}covers = [\"aws/1\"]\nbogus = 1"), "bogus"),
        (
            format!("{fixture}covers = [\"aws/1\"]\n{fixture}covers = [\"aws/1\"]"),
            "used twice",
        ),
        (
            "environment = { tag = \"Env\", values = [] }".into(),
            "at least one value",
        ),
    ] {
        let e = parse(&bad).unwrap_err();
        assert!(e.contains(why), "{bad}: {e}");
    }
}

#[test]
fn covers_matches_whole_path_segments() {
    let mut s = scope_info(HIDS, "hids", ScopeKind::Hids);
    s.covers = vec!["aws/1111".into(), "gcp/p/z-a".into()];
    assert!(s.covers("aws/1111/us-east-1"));
    assert!(!s.covers("aws/11112/us-east-1"));
    assert!(s.covers("gcp/p/z-a"));
    assert!(!s.covers("gcp/p/z-b"));
    s.kind = ScopeKind::Cloud;
    assert!(!s.covers("aws/1111/us-east-1"));
}

fn agents(v: Vec<Agent>) -> Result<Records, ReadError> {
    Ok(Records::Agents(v))
}

/// The cloud and HIDS inventories, both readable.
fn both(cfg: ChecksConfig, clock: &TestClock) -> (Checks, Arc<Mock>, Arc<Mock>) {
    let (cloud, hids) = (Mock::cloud(), Mock::hids());
    let c = Builder::new(cfg, Store::in_memory())
        .connector("cloud", "mock", cloud.clone())
        .connector("hids", "mock", hids.clone())
        .clock(clock.clock())
        .build()
        .unwrap();
    (c, cloud, hids)
}

#[tokio::test]
async fn one_scope_failing_makes_a_partial_run() {
    let (c, cloud, hids) = both(cfg(), &TestClock::new());
    cloud.set(vec![instances(vec![instance("i-1")])]);
    hids.set(vec![agents(vec![]), err(ErrorKind::Credentials)]);
    let r = run(&c, &[CLOUD, HIDS]).await;
    assert_eq!(r.status, RunStatus::Partial);
    assert_eq!(c.assets().len(), 1);
}
