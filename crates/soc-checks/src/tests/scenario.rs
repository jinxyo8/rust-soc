//! The checks over the acceptance scenario: two healthy instances, one
//! silent agent, one without an agent, one claimed twice, one stopped.

use std::collections::HashMap;

use super::*;
use crate::evaluate::Bucket;
use crate::finding::*;
use crate::overview::OverviewState;
use crate::service::{CaseRef, CheckAlert, Workflow};

const BOTH: &[&str] = &[CLOUD, HIDS];

/// An alert queue and cases, in memory.
#[derive(Default)]
struct Queue {
    /// Alert ids in the order they were written.
    alerts: Mutex<Vec<String>>,
    cases: Mutex<HashMap<String, CaseRef>>,
    opened: AtomicUsize,
    broken: std::sync::atomic::AtomicBool,
}

impl Workflow for Queue {
    fn raise(&self, a: &CheckAlert) -> std::io::Result<()> {
        if self.broken.load(Ordering::SeqCst) {
            return Err(std::io::Error::other("disk full"));
        }
        let mut v = self.alerts.lock().unwrap();
        if !v.contains(&a.id) {
            v.push(a.id.clone());
        }
        Ok(())
    }
    fn case_of(&self, alert: &str) -> Option<CaseRef> {
        self.cases.lock().unwrap().get(alert).cloned()
    }
    fn open_case(&self, a: &CheckAlert, join: Option<&str>, _: &str) -> Result<String, String> {
        let id = join.map(String::from).unwrap_or_else(|| {
            let n = self.opened.fetch_add(1, Ordering::SeqCst) + 1;
            format!("case-{n}")
        });
        let c = CaseRef {
            id: id.clone(),
            closed: false,
        };
        self.cases.lock().unwrap().insert(a.id.clone(), c);
        Ok(id)
    }
}

impl Queue {
    fn count(&self) -> usize {
        self.alerts.lock().unwrap().len()
    }
}

struct World {
    clock: TestClock,
    cloud: Arc<Mock>,
    hids: Arc<Mock>,
    queue: Arc<Queue>,
    dir: tempfile::TempDir,
    checks: Checks,
}

impl World {
    fn new() -> Self {
        Self::with(cfg())
    }

    fn with(cfg: ChecksConfig) -> Self {
        let clock = TestClock::new();
        let (cloud, hids) = (Mock::cloud(), Mock::hids());
        let queue = Arc::new(Queue::default());
        let dir = tempfile::tempdir().unwrap();
        let checks = build(cfg, &dir, &cloud, &hids, &queue, &clock);
        let w = Self {
            clock,
            cloud,
            hids,
            queue,
            dir,
            checks,
        };
        w.set_cloud(fleet());
        w.set_hids(w.agents());
        w
    }

    /// The process stops and starts again.
    fn restart(&mut self) {
        self.checks = build(
            self.checks.config().clone(),
            &self.dir,
            &self.cloud,
            &self.hids,
            &self.queue,
            &self.clock,
        );
    }

    fn set_cloud(&self, v: Vec<Instance>) {
        self.cloud.set(vec![instances(v)]);
    }
    fn set_hids(&self, v: Vec<Agent>) {
        self.hids.set(vec![agents(v)]);
    }

    fn agents(&self) -> Vec<Agent> {
        vec![
            self.agent("a-1", Some("i-1")),
            self.agent("a-2", Some("i-2")),
            Agent {
                state: AgentState::Offline,
                heartbeat: Some(self.clock.now() - TimeDelta::hours(50)),
                ..self.agent("a-3", Some("i-3"))
            },
            self.agent("a-5", Some("i-5")),
            self.agent("a-5-old", Some("i-5")),
        ]
    }

    fn agent(&self, id: &str, on: Option<&str>) -> Agent {
        Agent {
            agent_id: id.into(),
            hostname: None,
            addresses: BTreeSet::new(),
            cloud: on.map(|i| CloudIdentity {
                provider: Some(Provider::Aws),
                account: Some("111122223333".into()),
                location: Some("us-east-1".into()),
                instance_id: i.into(),
            }),
            state: AgentState::Online,
            heartbeat: Some(self.clock.now() - TimeDelta::minutes(2)),
        }
    }

    async fn run(&self) -> Run {
        run(&self.checks, BOTH).await
    }

    fn finding(&self, check: Check, instance: &str) -> Option<Finding> {
        self.checks
            .findings()
            .into_iter()
            .find(|f| f.check == check && f.asset_id == format!("{CLOUD}/{instance}"))
    }

    fn bucket(&self, instance: &str) -> (Bucket, String) {
        let h = self
            .checks
            .asset(&format!("{CLOUD}/{instance}"))
            .unwrap()
            .hids
            .unwrap();
        (h.bucket, h.reason)
    }
}

fn build(
    cfg: ChecksConfig,
    dir: &tempfile::TempDir,
    cloud: &Arc<Mock>,
    hids: &Arc<Mock>,
    queue: &Arc<Queue>,
    clock: &TestClock,
) -> Checks {
    Builder::open(cfg, dir.path())
        .unwrap()
        .connector("cloud", "mock", cloud.clone())
        .connector("hids", "mock", hids.clone())
        .workflow(queue.clone())
        .clock(clock.clock())
        .build()
        .unwrap()
}

/// Five running, one stopped.
fn fleet() -> Vec<Instance> {
    let mut v: Vec<Instance> = (1..=6).map(|n| instance(&format!("i-{n}"))).collect();
    v[5].state = InstanceState::Stopped;
    v
}

fn open(w: &World) -> Vec<(Check, String)> {
    let mut v: Vec<_> = w
        .checks
        .findings()
        .into_iter()
        .filter(|f| f.state == FindingState::Open)
        .map(|f| (f.check, f.asset_id.rsplit('/').next().unwrap().to_string()))
        .collect();
    v.sort();
    v
}

#[tokio::test]
async fn the_first_run_reports_coverage_and_no_changes() {
    let w = World::new();
    assert_eq!(w.checks.overview().state, OverviewState::NeverRun);
    let r = w.run().await;
    assert_eq!(r.status, RunStatus::Complete);
    assert_eq!((r.changes.opened, r.changes.reopened), (2, 0));
    assert_eq!(
        open(&w),
        [
            (Check::MissingAgent, "i-4".to_string()),
            (Check::AgentOffline, "i-3".to_string())
        ]
    );
    let o = w.checks.overview();
    assert_eq!(o.state, OverviewState::Complete);
    let c = &o.totals.counts;
    assert_eq!(
        (
            c.healthy,
            c.offline,
            c.missing,
            c.unresolved,
            c.unknown,
            c.excluded,
            c.undetermined
        ),
        (2, 1, 1, 1, 0, 1, 0)
    );
    assert_eq!((o.totals.verified, o.totals.eligible), (3, 5));
    // i-5 is claimed twice: "60 %" would call it unprotected.
    assert_eq!(o.totals.percent, None);
    let why = &o.totals.withheld;
    assert_eq!((why.len(), why[0].code), (1, "identity_unresolved"));
    assert_eq!(why[0].scope, CLOUD);
    assert!(why[0].text.starts_with("1 of 5 "), "{}", why[0].text);
    assert!(!o.coverage[0].stale, "the counts themselves are current");
    assert!(o.warnings.is_empty());
    assert_eq!(
        w.bucket("i-5"),
        (Bucket::Unresolved, "several_agents".into())
    );
    assert_eq!(w.bucket("i-6"), (Bucket::Excluded, "not_running".into()));
    assert_eq!(w.queue.count(), 2);
}

/// The pilot's case: the HIDS lists agents, but gives no cloud id for any.
#[tokio::test]
async fn hosts_nobody_can_match_are_not_shown_as_unprotected() {
    let w = World::new();
    w.set_hids(
        (1..=5)
            .map(|n| Agent {
                hostname: Some(format!("host-i-{n}")),
                ..w.agent(&format!("a-{n}"), None)
            })
            .collect(),
    );
    assert_eq!(w.run().await.status, RunStatus::Complete);
    let o = w.checks.overview();
    assert_eq!((o.totals.counts.unresolved, o.totals.eligible), (5, 5));
    assert_eq!((o.totals.verified, o.totals.percent), (0, None));
    assert_eq!(o.totals.withheld[0].code, "identity_unresolved");
    assert!(open(&w).is_empty(), "nothing is called missing either");
    // No agent at all points at them: that proves nothing as well.
    w.set_hids(vec![w.agent("z", Some("i-99"))]);
    w.run().await;
    let o = w.checks.overview();
    assert_eq!((o.totals.counts.unknown, o.totals.percent), (5, None));
    assert_eq!(o.totals.withheld[0].code, "absence_unproven");
}

/// A share is shown once every eligible instance is settled, and 0 % then
/// means that none has an agent.
#[tokio::test]
async fn a_share_needs_every_instance_settled() {
    let w = World::new();
    let mut a = w.agents();
    a.pop();
    w.set_hids(a);
    w.run().await;
    let o = w.checks.overview();
    assert_eq!(o.totals.percent, Some(80.0));
    assert!(o.totals.withheld.is_empty());
    // The only agent sits on the stopped instance: the mapping works, and
    // no running one is in the list.
    w.set_hids(vec![w.agent("a-6", Some("i-6"))]);
    w.run().await;
    let o = w.checks.overview();
    assert_eq!((o.totals.counts.missing, o.totals.percent), (5, Some(0.0)));
}

/// Results saved before `unresolved` was counted apart still load, and show
/// no share either.
#[tokio::test]
async fn counts_saved_without_unresolved_still_load() {
    let mut w = World::new();
    w.run().await;
    let file = w.dir.path().join("checks/state.json");
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    let counts = v["coverage"][CLOUD]["counts"].as_object_mut().unwrap();
    let n = counts.remove("unresolved").unwrap();
    counts.insert("unknown".into(), n);
    std::fs::write(&file, v.to_string()).unwrap();
    w.restart();
    let o = w.checks.overview();
    assert_eq!(
        (o.totals.counts.unresolved, o.totals.counts.unknown),
        (0, 1)
    );
    assert_eq!((o.totals.eligible, o.totals.percent), (5, None));
}

#[tokio::test]
async fn repeats_and_a_restart_change_nothing() {
    let mut w = World::new();
    w.run().await;
    let first = w.finding(Check::MissingAgent, "i-4").unwrap();
    let (case, linked) = w.checks.open_case(&first.id, "ann").unwrap();
    assert!(linked);
    assert_eq!(
        w.checks.open_case(&first.id, "bob").unwrap(),
        (case.clone(), false),
        "the second click opens the same case"
    );
    for _ in 0..2 {
        w.clock.advance(TimeDelta::minutes(10));
        w.set_hids(w.agents());
        assert_eq!(w.run().await.changes, Default::default());
    }
    w.restart();
    let calls = (w.cloud.calls(), w.hids.calls());
    let f = w.finding(Check::MissingAgent, "i-4").unwrap();
    assert_eq!(f.id, first.id);
    assert_eq!(f.occurrences.len(), 1);
    assert_eq!(f.current().seen, 3);
    assert_eq!(
        f.current().first,
        first.latest,
        "the first evidence is kept"
    );
    assert_eq!(w.queue.count(), 2);
    assert_eq!(w.checks.case_of(&f).unwrap().id, case);
    assert_eq!(w.checks.open_case(&f.id, "ann").unwrap(), (case, false));
    w.checks.overview();
    assert_eq!((w.cloud.calls(), w.hids.calls()), calls);
}

#[tokio::test]
async fn an_unread_agent_page_makes_nothing_missing_or_fixed() {
    let w = World::new();
    w.run().await;
    let before = open(&w);
    // Page one no longer lists i-1's and i-3's agents; page two fails.
    w.clock.advance(TimeDelta::minutes(10));
    w.hids.set(vec![
        agents(vec![
            w.agent("a-2", Some("i-2")),
            w.agent("a-4", Some("i-4")),
        ]),
        err(ErrorKind::Unreachable),
    ]);
    let r = w.run().await;
    assert_eq!(r.status, RunStatus::Partial);
    assert_eq!(r.changes, Default::default());
    assert_eq!(open(&w), before);
    assert_eq!(w.queue.count(), 2);
    let f = w.finding(Check::MissingAgent, "i-4").unwrap();
    assert_eq!(f.latest.outcome, Outcome::Unknown);
    assert_eq!(f.latest.reason, "hids_incomplete");
    assert_eq!(f.previous.unwrap().outcome, Outcome::Fail);
    // The old counts stay visible, marked, and without a share.
    let o = w.checks.overview();
    assert_eq!(o.state, OverviewState::Partial);
    assert!(o.coverage[0].stale);
    assert_eq!(o.coverage[0].verified, 3);
    assert_eq!(o.totals.percent, None);
    assert_eq!(o.totals.withheld[0].code, "hids_not_current");
    assert_eq!(o.warnings[0].code, "source_failed");
    assert_eq!(o.open_unconfirmed, 2);
    assert_eq!(w.bucket("i-1").0, Bucket::Healthy);
}

#[tokio::test]
async fn a_denied_cloud_a_cancel_and_age_keep_the_findings() {
    let mut w = World::new();
    w.run().await;
    let before = w.checks.findings();
    // Denied.
    w.cloud.set(vec![err(ErrorKind::Denied)]);
    assert_eq!(w.run().await.status, RunStatus::Partial);
    assert_eq!(w.checks.findings(), before);
    assert_eq!(
        w.checks.overview().totals.withheld[0].code,
        "cloud_not_current"
    );
    assert!(w.checks.stale_scopes().contains(CLOUD));
    // Canceled.
    w.set_cloud(vec![]);
    *w.cloud.delay.lock().unwrap() = Duration::from_secs(30);
    let calls = w.cloud.calls();
    let r = w.checks.start(&[CLOUD.into(), HIDS.into()], "ann").unwrap();
    while w.cloud.calls() == calls {
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    w.checks.cancel(&r.id).unwrap();
    assert_eq!(done(&w.checks, &r.id).await.status, RunStatus::Canceled);
    assert_eq!(w.checks.findings(), before);
    assert_eq!(w.checks.overview().state, OverviewState::Partial);
    // Good again, then asleep past the freshness limit.
    *w.cloud.delay.lock().unwrap() = Duration::ZERO;
    w.set_cloud(fleet());
    w.run().await;
    assert_eq!(w.checks.overview().state, OverviewState::Complete);
    let calls = (w.cloud.calls(), w.hids.calls());
    w.clock.advance(TimeDelta::hours(13));
    w.restart();
    let o = w.checks.overview();
    assert_eq!(o.state, OverviewState::Stale);
    assert_eq!(o.totals.percent, None);
    assert_eq!(o.warnings[0].code, "evidence_expired");
    assert_eq!(open(&w).len(), 2);
    assert_eq!(
        (w.cloud.calls(), w.hids.calls()),
        calls,
        "no call on waking"
    );
}

#[tokio::test]
async fn an_installed_agent_resolves_only_its_finding_and_its_loss_reopens_it() {
    let w = World::new();
    w.run().await;
    let id = w.finding(Check::MissingAgent, "i-4").unwrap().id;
    let (case, _) = w.checks.open_case(&id, "ann").unwrap();
    let mut with = w.agents();
    with.push(w.agent("a-4", Some("i-4")));
    w.set_hids(with);
    let r = w.run().await;
    assert_eq!(r.changes.resolved, 1);
    assert_eq!(open(&w), [(Check::AgentOffline, "i-3".to_string())]);
    let f = w.checks.finding(&id).unwrap();
    let closed = f.current().closed.as_ref().unwrap();
    assert_eq!(closed.how, ClosedHow::Passed);
    assert_eq!(closed.evidence.as_ref().unwrap().reason, "agent_installed");
    // Gone again.
    w.set_hids(w.agents());
    let r = w.run().await;
    assert_eq!((r.changes.reopened, r.changes.opened), (1, 0));
    let f = w.checks.finding(&id).unwrap();
    assert_eq!(f.occurrences.len(), 2);
    assert!(f.occurrences[0].closed.is_some());
    assert_ne!(f.occurrences[0].alert_id, f.occurrences[1].alert_id);
    assert_eq!(w.queue.count(), 3);
    // It joins its earlier case, unless that is closed.
    assert_eq!(w.checks.open_case(&id, "ann").unwrap(), (case, true));
    assert_eq!(w.queue.opened.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_alert_that_could_not_be_written_is_written_later_once() {
    let mut w = World::new();
    w.queue.broken.store(true, Ordering::SeqCst);
    w.run().await;
    assert_eq!((open(&w).len(), w.queue.count()), (2, 0));
    w.queue.broken.store(false, Ordering::SeqCst);
    w.restart();
    assert_eq!(w.queue.count(), 2);
    w.restart();
    assert_eq!(w.queue.count(), 2);
}

#[tokio::test]
async fn new_and_newly_exposed_instances_are_reported_until_accepted() {
    let w = World::new();
    w.run().await;
    let mut v = fleet();
    v[0].public_addresses.insert("203.0.113.9".into());
    let mut new = instance("i-7");
    new.public_addresses.insert("203.0.113.7".into());
    new.launched_at = Some(w.clock.now());
    v.push(new);
    w.set_cloud(v.clone());
    w.run().await;
    // The new instance is within its grace time, so no agent is asked for,
    // and it gained nothing: it came with its address.
    assert_eq!(w.bucket("i-7"), (Bucket::Excluded, "in_grace".into()));
    let changes: Vec<_> = open(&w)
        .into_iter()
        .filter(|(c, _)| matches!(c, Check::NewInstance | Check::PublicAddress))
        .collect();
    assert_eq!(
        changes,
        [
            (Check::NewInstance, "i-7".to_string()),
            (Check::PublicAddress, "i-1".to_string())
        ]
    );
    // Seeing it again does not make it normal.
    assert_eq!(w.run().await.changes, Default::default());
    for (c, i) in changes {
        let id = w.finding(c, &i).unwrap().id;
        assert!(matches!(
            w.checks.accept(&id, "ann", "  "),
            Err(ChecksError::Invalid(_))
        ));
        let f = w.checks.accept(&id, "ann", "planned, CHG-1").unwrap();
        assert_eq!(f.state, FindingState::Resolved);
        assert_eq!(
            f.current().closed.as_ref().unwrap().by.as_deref(),
            Some("ann")
        );
    }
    assert_eq!(w.run().await.changes, Default::default());
    // Another address is another change; a changed one is not.
    v[0].public_addresses = ["203.0.113.10".to_string()].into();
    w.set_cloud(v.clone());
    assert_eq!(w.run().await.changes.reopened, 0);
    v[0].public_addresses.insert("203.0.113.11".into());
    w.set_cloud(v);
    assert_eq!(w.run().await.changes.reopened, 1);
    // A missing agent cannot be accepted away.
    let id = w.finding(Check::MissingAgent, "i-4").unwrap().id;
    assert!(matches!(
        w.checks.accept(&id, "ann", "fine"),
        Err(ChecksError::Conflict(_))
    ));
}

#[tokio::test]
async fn vanished_is_not_fixed_and_terminated_is_retired() {
    let w = World::new();
    w.run().await;
    let mut v = fleet();
    v.remove(3);
    v[2].state = InstanceState::Terminated;
    w.set_cloud(v);
    let r = w.run().await;
    assert_eq!((r.changes.resolved, r.changes.retired), (0, 1));
    let f = w.finding(Check::MissingAgent, "i-4").unwrap();
    assert_eq!(f.state, FindingState::Open);
    assert_eq!(
        (f.latest.outcome, f.latest.reason.as_str()),
        (Outcome::Unknown, "asset_gone")
    );
    let gone = w.finding(Check::AgentOffline, "i-3").unwrap();
    assert_eq!(gone.state, FindingState::Retired);
    assert_eq!(
        gone.current().closed.as_ref().unwrap().how,
        ClosedHow::Terminated
    );
    // An analyst who knows it was deleted can say so.
    let f = w.checks.accept(&f.id, "ann", "deleted last week").unwrap();
    assert_eq!(f.state, FindingState::Retired);
    assert_eq!(
        f.current().closed.as_ref().unwrap().how,
        ClosedHow::ConfirmedGone
    );
}

/// What each instance is when one thing about it or its agent changes.
#[tokio::test]
async fn doubt_is_unknown_and_never_missing_or_covered() {
    use Bucket::*;
    type Change = fn(&World, &mut Vec<Instance>, &mut Vec<Agent>);
    let cases: Vec<(&str, Change, &str, Bucket)> = vec![
        (
            "os_unknown",
            |_, i, _| i[3].os = OsEvidence::unknown(),
            "i-4",
            Undetermined,
        ),
        (
            "not_linux",
            |_, i, _| i[3].os.family = OsFamily::Windows,
            "i-4",
            Excluded,
        ),
        (
            "state_unknown",
            |_, i, _| i[3].state = InstanceState::Unknown,
            "i-4",
            Undetermined,
        ),
        (
            "in_grace",
            |w, i, _| i[3].launched_at = Some(w.clock.now() - TimeDelta::hours(23)),
            "i-4",
            Missing,
        ),
        (
            "hint_only",
            |w, _, a| {
                for n in 0..40 {
                    a.push(w.agent(&format!("x-{n}"), Some(&format!("i-x{n}"))));
                }
                a.push(Agent {
                    hostname: Some("HOST-i-4".into()),
                    ..w.agent("h", None)
                })
            },
            "i-4",
            Unresolved,
        ),
        (
            "hint_only",
            |w, _, a| {
                a.push(Agent {
                    addresses: ["10.0.0.4".to_string()].into(),
                    ..w.agent("h", None)
                })
            },
            "i-4",
            Unresolved,
        ),
        (
            "too_many_unmapped",
            |w, _, a| a.push(w.agent("h", None)),
            "i-4",
            Unknown,
        ),
        (
            "mapping_unproven",
            |w, _, a| *a = vec![w.agent("z", Some("i-99"))],
            "i-4",
            Unknown,
        ),
        ("mapping_unproven", |_, _, a| a.clear(), "i-1", Unknown),
        (
            "identity_disagrees",
            |_, _, a| a[0].cloud.as_mut().unwrap().account = Some("999999999999".into()),
            "i-1",
            Unresolved,
        ),
        (
            "agent_id_reused",
            |w, _, a| a.push(w.agent("a-1", Some("i-4"))),
            "i-1",
            Unresolved,
        ),
        // The same agent listed twice is one agent; the newer entry counts.
        (
            "agent_online",
            |_, _, a| {
                let mut old = a[0].clone();
                old.state = AgentState::Offline;
                old.heartbeat = old.heartbeat.map(|t| t - TimeDelta::hours(9));
                a.push(old)
            },
            "i-1",
            Healthy,
        ),
        (
            "heartbeat_stale",
            |w, _, a| a[0].heartbeat = Some(w.clock.now() - TimeDelta::minutes(61)),
            "i-1",
            Offline,
        ),
        (
            "heartbeat_missing",
            |_, _, a| a[0].heartbeat = None,
            "i-1",
            InstalledUnknown,
        ),
        (
            "heartbeat_in_future",
            |w, _, a| a[0].heartbeat = Some(w.clock.now() + TimeDelta::hours(1)),
            "i-1",
            InstalledUnknown,
        ),
        (
            "agent_state_unknown",
            |_, _, a| a[0].state = AgentState::Unknown,
            "i-1",
            InstalledUnknown,
        ),
    ];
    for (reason, change, on, bucket) in cases {
        let w = World::new();
        let (mut i, mut a) = (fleet(), w.agents());
        change(&w, &mut i, &mut a);
        w.set_cloud(i);
        w.set_hids(a);
        w.run().await;
        let got = w.bucket(on);
        if reason == "in_grace" {
            // First seen now and launched 23 h ago: still in its grace time.
            assert_eq!(got, (Excluded, reason.into()));
            // Two hours on it is not, whatever its launch time became.
            w.clock.advance(TimeDelta::hours(25));
            let mut v = fleet();
            v[3].launched_at = Some(w.clock.now());
            w.set_cloud(v);
            w.set_hids(w.agents());
            w.run().await;
            assert_eq!(w.bucket(on).0, bucket);
            continue;
        }
        assert_eq!(got, (bucket, reason.into()), "{reason}");
        let missing = open(&w).contains(&(Check::MissingAgent, on.to_string()));
        assert!(!missing, "{reason}");
    }
}

#[tokio::test]
async fn only_the_configured_environment_is_checked() {
    let w = World::with(ChecksConfig {
        environment: Some(crate::config::EnvironmentFilter {
            tag: "Environment".into(),
            values: ["production".to_string()].into(),
        }),
        ..cfg()
    });
    let mut v = fleet();
    for (i, env) in v
        .iter_mut()
        .zip(["production", "production", "test", "production"])
    {
        i.tags.insert("Environment".into(), env.into());
    }
    w.set_cloud(v);
    w.run().await;
    assert_eq!(
        w.bucket("i-3"),
        (Bucket::Excluded, "other_environment".into())
    );
    assert_eq!(w.bucket("i-4").0, Bucket::Missing);
    assert_eq!(
        w.bucket("i-5"),
        (Bucket::Undetermined, "environment_unknown".into())
    );
}

#[tokio::test]
async fn a_cloud_only_run_leaves_coverage_alone() {
    let w = World::new();
    w.run().await;
    let before = open(&w);
    let p = w.checks.preview(&[CLOUD.into()]).unwrap();
    assert_eq!(p.notes[0].code, "hids_not_selected");
    assert_eq!(p.checks.len(), 2);
    let r = run(&w.checks, &[CLOUD]).await;
    assert_eq!(r.outcomes.len(), 2);
    assert_eq!(open(&w), before);
    let o = w.checks.overview();
    assert_eq!(o.totals.withheld[0].code, "not_compared");
    // Agents alone are compared with nothing.
    let p = w.checks.preview(&[HIDS.into()]).unwrap();
    assert_eq!(p.notes[0].code, "nothing_to_compare");
    assert!(run(&w.checks, &[HIDS]).await.outcomes.is_empty());
}

#[tokio::test]
async fn closed_findings_are_dropped_in_time_unless_a_case_has_them() {
    let w = World::new();
    w.run().await;
    let kept = w.finding(Check::MissingAgent, "i-4").unwrap().id;
    let dropped = w.finding(Check::AgentOffline, "i-3").unwrap().id;
    w.checks.open_case(&kept, "ann").unwrap();
    let mut a = w.agents();
    a[2] = w.agent("a-3", Some("i-3"));
    a.push(w.agent("a-4", Some("i-4")));
    w.set_hids(a);
    assert_eq!(w.run().await.changes.resolved, 2);
    w.clock.advance(TimeDelta::days(200));
    // Not even evaluated again: both instances are gone.
    let mut v = fleet();
    v.drain(2..4);
    w.set_cloud(v);
    w.set_hids(w.agents());
    w.run().await;
    assert!(w.checks.finding(&kept).is_ok());
    assert!(matches!(
        w.checks.finding(&dropped),
        Err(ChecksError::NotFound(_))
    ));
}
