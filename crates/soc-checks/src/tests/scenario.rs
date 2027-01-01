//! The checks over the acceptance scenario: two healthy instances, one
//! silent agent, one without an agent, one claimed twice, one stopped.

use std::collections::HashMap;

use super::*;
use crate::evaluate::Bucket;
use crate::finding::*;
use crate::matching::{By, EndedWhy};
use crate::overview::OverviewState;
use crate::service::{CaseRef, CheckAlert, Workflow};

mod changes;
mod files;
mod newest;

const BOTH: &[&str] = &[CLOUD, HIDS];

/// An alert queue and cases, in memory.
#[derive(Default)]
struct Queue {
    /// Alert ids in the order they were written.
    alerts: Mutex<Vec<String>>,
    cases: Mutex<HashMap<String, CaseRef>>,
    opened: AtomicUsize,
    broken: std::sync::atomic::AtomicBool,
    /// Alert ids offered to the playbooks, or a server that cannot keep them.
    offered: Mutex<Vec<String>>,
    offers_broken: std::sync::atomic::AtomicBool,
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
    fn offer(&self, a: &CheckAlert) -> std::io::Result<()> {
        if self.offers_broken.load(Ordering::SeqCst) {
            return Err(std::io::Error::other("disk full"));
        }
        assert!(self.alerts.lock().unwrap().contains(&a.id), "alert first");
        self.offered.lock().unwrap().push(a.id.clone());
        Ok(())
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
    /// Check files: (origin, text).
    files: Vec<(String, String)>,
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
        let checks = build(cfg, &dir, &cloud, &hids, &queue, &clock, &[]);
        let w = Self {
            clock,
            cloud,
            hids,
            queue,
            dir,
            files: Vec::new(),
            checks,
        };
        w.set_cloud(fleet());
        w.set_hids(w.agents());
        w
    }

    /// The process stops and starts again.
    fn restart(&mut self) {
        self.restart_set(self.checks.config().clone());
    }

    fn restart_set(&mut self, cfg: ChecksConfig) {
        self.checks = build(
            cfg,
            &self.dir,
            &self.cloud,
            &self.hids,
            &self.queue,
            &self.clock,
            &self.files,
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
            macs: BTreeSet::new(),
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

    fn finding(&self, check: &str, instance: &str) -> Option<Finding> {
        let asset = format!("{CLOUD}/{instance}");
        let mut all = self.checks.findings().into_iter();
        all.find(|f| f.check.as_str() == check && f.asset_id.as_ref() == Some(&asset))
    }

    /// The finding about the cloud scope as a whole.
    fn scope_finding(&self, check: &str) -> Option<Finding> {
        let mut all = self.checks.findings().into_iter();
        all.find(|f| f.check.as_str() == check && f.asset_id.is_none() && f.scope == CLOUD)
    }

    /// Changes the saved state as another version or a crash may have left
    /// it, and starts again.
    fn restart_with(&mut self, change: impl FnOnce(&mut serde_json::Value)) {
        let file = self.dir.path().join("checks/state.json");
        let mut v = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        change(&mut v);
        std::fs::write(&file, v.to_string()).unwrap();
        self.restart();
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
    files: &[(String, String)],
) -> Checks {
    Builder::open(cfg, dir.path())
        .unwrap()
        .connector("cloud", "mock", cloud.clone())
        .connector("hids", "mock", hids.clone())
        .workflow(queue.clone())
        .clock(clock.clock())
        .files(files.iter().cloned())
        .listed_owner(|i| (i.instance_id == "i-2").then(|| "listed-team".into()))
        .build()
        .unwrap()
}

/// Five running, one stopped.
fn fleet() -> Vec<Instance> {
    let mut v: Vec<Instance> = (1..=6).map(|n| instance(&format!("i-{n}"))).collect();
    v[5].state = InstanceState::Stopped;
    v
}

/// The open findings: the check, and the instance or `the scope`.
fn open(w: &World) -> Vec<(String, String)> {
    let mut v: Vec<_> = w
        .checks
        .findings()
        .into_iter()
        .filter(|f| f.state == FindingState::Open)
        .map(|f| {
            let on = f
                .asset_id
                .as_ref()
                .map_or("the scope", |a| a.rsplit('/').next().unwrap());
            (f.check.to_string(), on.to_string())
        })
        .collect();
    v.sort();
    v
}

fn on(check: &str, what: &str) -> (String, String) {
    (check.into(), what.into())
}

#[tokio::test]
async fn the_first_run_reports_coverage_and_no_changes() {
    let w = World::new();
    assert_eq!(w.checks.overview().state, OverviewState::NeverRun);
    let r = w.run().await;
    assert_eq!(r.status, RunStatus::Complete);
    assert_eq!((r.changes.opened, r.changes.reopened), (3, 0));
    assert_eq!(
        open(&w),
        [
            on("HIDS-001", "i-4"),
            on("HIDS-002", "i-3"),
            on("HIDS-004", "the scope"),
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
    assert_eq!(w.queue.count(), 3);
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
    // Nothing is called missing either. The gap is one finding, not five.
    assert_eq!(open(&w), [on("HIDS-003", "the scope")]);
    let f = w.scope_finding("HIDS-003").unwrap();
    assert_eq!(f.latest.reason, "agents_unmatched");
    assert_eq!(
        f.latest.facts,
        [
            fact("affected", "5/5"),
            fact(
                "hint_only",
                "5: host-i-1 (i-1), host-i-2 (i-2), host-i-3 (i-3), host-i-4 (i-4), host-i-5 (i-5)"
            ),
        ]
    );
    assert_eq!((f.subject(), w.queue.count()), (CLOUD, 1));
    // No agent at all points at them: that proves nothing as well.
    w.set_hids(vec![w.agent("z", Some("i-99"))]);
    w.run().await;
    let o = w.checks.overview();
    assert_eq!((o.totals.counts.unknown, o.totals.percent), (5, None));
    assert_eq!(o.totals.withheld[0].code, "absence_unproven");
    let f = w.scope_finding("HIDS-003").unwrap();
    assert_eq!((f.occurrences.len(), f.current().seen), (1, 2));
    assert_eq!(f.latest.facts[1].name, "mapping_unproven");
    // The HIDS reports the ids: fixed.
    w.set_hids(
        (1..=5)
            .map(|n| w.agent(&format!("a-{n}"), Some(&format!("i-{n}"))))
            .collect(),
    );
    assert_eq!(w.run().await.changes.resolved, 1);
    assert_eq!(w.checks.overview().totals.percent, Some(100.0));
    let f = w.scope_finding("HIDS-003").unwrap();
    let closed = f.current().closed.as_ref().unwrap();
    assert_eq!(closed.how, ClosedHow::Passed);
}

/// The HIDS gives no cloud id, and an analyst says whose agent `a-1` is.
struct Named {
    w: World,
    asset: String,
}

impl Named {
    async fn new() -> Self {
        let w = World::new();
        let n = Self {
            asset: format!("{CLOUD}/i-1"),
            w,
        };
        n.w.set_hids(n.agents());
        n.w.run().await;
        n
    }

    fn agents(&self) -> Vec<Agent> {
        let one = |n: usize| Agent {
            hostname: Some(format!("HOST-i-{n}")),
            addresses: [format!("10.0.0.{n}")].into(),
            ..self.w.agent(&format!("a-{n}"), None)
        };
        (1..=5).map(one).collect()
    }

    fn confirm(&self, agent: &str) -> Result<crate::store::Asset, ChecksError> {
        let c = &self.w.checks;
        c.confirm_agent(&self.asset, "hids", agent, "ann", "looked at it")
    }

    async fn run_with(&self, change: impl FnOnce(&mut Vec<Agent>)) -> (Bucket, Option<EndedWhy>) {
        let mut a = self.agents();
        change(&mut a);
        self.w.set_hids(a);
        self.w.run().await;
        let c = self.w.checks.asset(&self.asset).unwrap().confirmation;
        (
            self.w.bucket("i-1").0,
            c.and_then(|c| c.ended).map(|e| e.why),
        )
    }
}

#[tokio::test]
async fn an_analysts_word_counts_as_the_id_an_agent_does_not_give() {
    let mut n = Named::new().await;
    let seen = &n.w.checks.asset(&n.asset).unwrap().hids.unwrap().agents;
    assert_eq!(seen[0].matched_by, [By::Address, By::Hostname]);
    n.confirm("a-1").unwrap();
    assert_eq!(n.w.bucket("i-1").0, Bucket::Unresolved, "from the next run");
    n.w.restart();
    assert_eq!(n.run_with(|_| ()).await, (Bucket::Healthy, None));
    let c = n.w.checks.overview().totals.counts;
    assert_eq!((c.healthy, c.confirmed, c.unresolved), (1, 1, 4));
    // The agent's own state still counts.
    let silent = |a: &mut Vec<Agent>| a[0].state = AgentState::Offline;
    assert_eq!(n.run_with(silent).await, (Bucket::Offline, None));
    let f = n.w.finding("HIDS-002", "i-1").unwrap();
    let said = |name: &str| f.latest.facts.iter().find(|f| f.name == name).unwrap();
    assert_eq!(said("confirmed_by").value, "ann: looked at it");
    assert_eq!(f.latest.outcome, Outcome::Fail);
    // Four agents of five are still nobody's, so the rest is not missing.
    assert!(!open(&n.w).iter().any(|(c, _)| c == "HIDS-001"));
    // Renewed while it counts, and taken back.
    n.confirm("a-1").unwrap();
    n.w.checks.withdraw_agent(&n.asset, "bob").unwrap();
    assert!(n.w.checks.withdraw_agent(&n.asset, "bob").is_err());
    let after = n.run_with(|_| ()).await;
    assert_eq!(after, (Bucket::Unresolved, Some(EndedWhy::Withdrawn)));
    let f = n.w.finding("HIDS-002", "i-1").unwrap();
    assert_eq!(f.state, FindingState::Open, "nothing showed it fixed");
}

#[tokio::test]
async fn an_analysts_word_ends_when_either_side_changes_or_in_time() {
    type Change = fn(&mut Vec<Agent>);
    let cases: [(Change, Bucket, Option<EndedWhy>); 6] = [
        (
            |a| a[0].hostname = Some("other".into()),
            Bucket::Unresolved,
            Some(EndedWhy::Changed),
        ),
        // Its address went to another machine.
        (
            |a| a[0].addresses = ["10.0.0.99".to_string()].into(),
            Bucket::Unresolved,
            Some(EndedWhy::Changed),
        ),
        // Another address besides is no change.
        (
            |a| {
                a[0].addresses.insert("172.17.0.1".into());
            },
            Bucket::Healthy,
            None,
        ),
        // It says itself where it runs: elsewhere.
        (
            |a| {
                a[0].cloud = Some(CloudIdentity {
                    provider: None,
                    account: None,
                    location: None,
                    instance_id: "i-2".into(),
                })
            },
            Bucket::Unknown,
            Some(EndedWhy::AgentGivesId),
        ),
        // Two machines with this agent id: which one was meant?
        (
            |a| {
                let copy = a[0].clone();
                a.push(copy);
            },
            Bucket::Unresolved,
            None,
        ),
        // Not listed: the word stands, for when it is back.
        (
            |a| {
                a.remove(0);
            },
            Bucket::Unknown,
            None,
        ),
    ];
    for (k, (change, bucket, why)) in cases.into_iter().enumerate() {
        let n = Named::new().await;
        n.confirm("a-1").unwrap();
        assert_eq!(n.run_with(change).await, (bucket, why), "case {k}");
        let ended = why.is_some();
        // What ended stays ended, also when the old state is back.
        let back = n.run_with(|_| ()).await.0;
        assert_eq!(back == Bucket::Unresolved, ended, "case {k}: {back:?}");
    }
    let n = Named::new().await;
    n.confirm("a-1").unwrap();
    n.w.clock.advance(TimeDelta::days(90));
    let after = n.run_with(|_| ()).await;
    assert_eq!(after, (Bucket::Unresolved, Some(EndedWhy::Expired)));
}

#[tokio::test]
async fn only_an_agent_seen_beside_the_instance_can_be_confirmed() {
    let n = Named::new().await;
    let c = &n.w.checks;
    let no = |r: Result<crate::store::Asset, ChecksError>, what: &str| {
        assert!(matches!(r, Err(ChecksError::Conflict(_))), "{what}");
    };
    no(n.confirm("a-2"), "nothing ties it to i-1");
    no(n.confirm("a-9"), "not in the inventory");
    let blank = c.confirm_agent(&n.asset, "hids", "a-1", "ann", " ");
    assert!(matches!(blank, Err(ChecksError::Invalid(_))));
    let nowhere = c.confirm_agent("aws/x/y/i-1", "hids", "a-1", "ann", "r");
    assert!(matches!(nowhere, Err(ChecksError::NotFound(_))));
    // One agent, two instances with its name.
    let mut v = fleet();
    v[1].name = v[0].name.clone();
    n.w.set_cloud(v);
    n.run_with(|_| ()).await;
    n.confirm("a-1").unwrap();
    let two = format!("{CLOUD}/i-2");
    no(c.confirm_agent(&two, "hids", "a-1", "ann", "r"), "taken");
    // A word past its time holds nothing back, also before a run ends it.
    n.w.clock.advance(TimeDelta::days(90));
    c.confirm_agent(&two, "hids", "a-1", "ann", "r").unwrap();
    // An agent that gives its cloud id needs no word.
    let w = World::new();
    w.run().await;
    let one = format!("{CLOUD}/i-1");
    no(
        w.checks.confirm_agent(&one, "hids", "a-1", "ann", "r"),
        "has an id",
    );
}

/// State of a version that did not keep how an agent was matched.
#[tokio::test]
async fn an_agent_of_an_older_reading_needs_a_new_run_first() {
    fn forget(v: &mut serde_json::Value) {
        match v {
            serde_json::Value::Object(m) => {
                m.remove("matched_by");
                m.values_mut().for_each(forget);
            }
            serde_json::Value::Array(a) => a.iter_mut().for_each(forget),
            _ => {}
        }
    }
    let mut n = Named::new().await;
    n.w.restart_with(forget);
    let e = n.confirm("a-1").unwrap_err().to_string();
    assert!(e.contains("run the checks again first"), "{e}");
    n.w.run().await;
    n.confirm("a-1").unwrap();
}

/// A finding about a scope follows the same rules as one about an instance:
/// only a comparable run closes it, and nobody can wave it away.
#[tokio::test]
async fn a_scope_finding_needs_a_comparable_run_to_close() {
    let w = World::new();
    let mut a = w.agents();
    a[0].heartbeat = None;
    a[1].state = AgentState::Unknown;
    w.set_hids(a);
    w.run().await;
    let f = w.scope_finding("HIDS-005").unwrap();
    // Of the instances that have an agent; i-4 has none, i-5 two.
    assert_eq!(
        f.latest.facts,
        [
            fact("affected", "2/3"),
            fact("agent_state_unknown", "1: host-i-2 (i-2)"),
            fact("heartbeat_missing", "1: host-i-1 (i-1)"),
        ]
    );
    assert!(matches!(
        w.checks.accept(&f.id, "ann", "known"),
        Err(ChecksError::Conflict(_))
    ));
    // The inventory is cut off.
    w.hids
        .set(vec![agents(w.agents()), err(ErrorKind::Unreachable)]);
    w.run().await;
    let f = w.scope_finding("HIDS-005").unwrap();
    assert_eq!(f.state, FindingState::Open);
    assert_eq!(
        (f.latest.outcome, f.latest.reason.as_str()),
        (Outcome::Unknown, "hids_incomplete")
    );
    // Only the cloud is read: nothing is said about agents.
    run(&w.checks, &[CLOUD]).await;
    assert_eq!(w.scope_finding("HIDS-005").unwrap(), f);
    // No instance is left to ask about: that fixes nothing.
    let mut v = fleet();
    for i in &mut v {
        i.state = InstanceState::Stopped;
    }
    w.set_cloud(v);
    w.set_hids(w.agents());
    w.run().await;
    let f = w.scope_finding("HIDS-005").unwrap();
    assert_eq!(
        (f.state, f.latest.reason.as_str()),
        (FindingState::Open, "none_to_check")
    );
    w.set_cloud(fleet());
    w.run().await;
    let f = w.scope_finding("HIDS-005").unwrap();
    assert_eq!(f.state, FindingState::Resolved);
}

/// The evidence of a large scope names some instances and counts the rest.
#[tokio::test]
async fn a_scope_finding_names_a_bounded_number_of_instances() {
    let w = World::new();
    w.set_cloud((0..30).map(|n| instance(&format!("i-{n:02}"))).collect());
    w.set_hids(vec![]);
    w.run().await;
    let f = w.scope_finding("HIDS-003").unwrap();
    let list = &f.latest.facts[1].value;
    assert!(list.starts_with("30: host-i-00 (i-00), "), "{list}");
    assert!(list.ends_with("host-i-19 (i-19) and 10 more"), "{list}");
}

/// The state file of the version before findings could be about a scope.
#[tokio::test]
async fn an_older_state_file_keeps_its_findings() {
    let mut w = World::new();
    w.run().await;
    let before = w.finding("HIDS-001", "i-4").unwrap();
    w.restart_with(|v| {
        v["schema"] = 1.into();
        let f = v["findings"].as_object_mut().unwrap();
        f.retain(|_, f| f.get("asset_id").is_some());
        assert_eq!(f.len(), 2);
    });
    assert_eq!(w.finding("HIDS-001", "i-4").unwrap(), before);
    let r = w.run().await;
    assert_eq!((r.changes.opened, r.changes.reopened), (1, 0));
    assert_eq!(w.queue.count(), 3, "the two old ones raise no new alert");
    // The file now says what is in it, so the older version refuses it.
    w.restart_with(|v| assert_eq!(v["schema"], 4));
}

/// What no run looks at again ends, and not as fixed.
#[tokio::test]
async fn findings_nobody_checks_any_more_say_so() {
    let mut w = World::new();
    w.run().await;
    let (missing, offline) = (
        w.finding("HIDS-001", "i-4").unwrap().id,
        w.finding("HIDS-002", "i-3").unwrap().id,
    );
    let how = |w: &World, id: &str| {
        let f = w.checks.finding(id).unwrap();
        (f.state, f.current().closed.as_ref().map(|c| c.how))
    };
    // The check is gone.
    w.restart_with(|v| v["findings"][&offline]["check"] = "OLD-007".into());
    assert_eq!(
        how(&w, &offline),
        (FindingState::Retired, Some(ClosedHow::CheckRemoved))
    );
    assert_eq!(how(&w, &missing), (FindingState::Open, None));
    let f = w.checks.finding(&offline).unwrap();
    assert_eq!(f.title(), "A check this version does not have");
    // The agent inventory is no longer set up, the cloud still is.
    let mut v = fleet();
    v.push(instance("i-7"));
    w.set_cloud(v);
    w.run().await;
    let new = w.finding("CLOUD-001", "i-7").unwrap().id;
    let builder = |w: &World| {
        Builder::open(cfg(), w.dir.path())
            .unwrap()
            .clock(w.clock.clock())
    };
    w.checks = builder(&w)
        .connector("cloud", "mock", w.cloud.clone())
        .build()
        .unwrap();
    assert_eq!(
        how(&w, &missing),
        (FindingState::Retired, Some(ClosedHow::ScopeRemoved))
    );
    assert_eq!(how(&w, &new), (FindingState::Open, None));
    // Then the cloud goes as well.
    w.checks = builder(&w).build().unwrap();
    assert_eq!(
        how(&w, &new),
        (FindingState::Retired, Some(ClosedHow::ScopeRemoved))
    );
    // Set up again and found again: a second occurrence with its history.
    w.restart();
    // Those of i-3, i-4 and the scope, and two of i-7, which has no agent.
    assert_eq!(w.run().await.changes.reopened, 5);
    let f = w.checks.finding(&missing).unwrap();
    assert_eq!((f.state, f.occurrences.len()), (FindingState::Open, 2));
}

#[tokio::test]
async fn a_pass_by_a_changed_check_is_not_called_fixed() {
    let mut w = World::new();
    w.run().await;
    let id = w.finding("HIDS-001", "i-4").unwrap().id;
    w.restart_with(|v| v["findings"][&id]["occurrences"][0]["last"]["check_version"] = 0.into());
    let mut a = w.agents();
    a.push(w.agent("a-4", Some("i-4")));
    w.set_hids(a);
    let r = w.run().await;
    assert_eq!((r.changes.resolved, r.changes.retired), (0, 1));
    let f = w.checks.finding(&id).unwrap();
    assert_eq!(f.state, FindingState::Retired);
    assert_eq!(
        f.current().closed.as_ref().unwrap().how,
        ClosedHow::CheckChanged
    );
}

/// Findings are recognized by these across versions.
#[test]
fn finding_ids_never_change() {
    let asset = format!("{CLOUD}/i-4");
    for (check, id) in [
        (&MISSING_AGENT, "1096f8bd263a72cbdcc2ebe481bda34f"),
        (&AGENT_OFFLINE, "15dabe04b3d1f69f4aaf03dde2d79d5e"),
        (&NEW_INSTANCE, "e8fecc32cd213249d86132163ad56917"),
        (&PUBLIC_ADDRESS, "16651fc3267874e645b7f9e34d627753"),
    ] {
        assert_eq!(finding_id(check, CLOUD, Some(&asset)), id, "{}", check.id);
    }
    let ids: BTreeSet<&CheckId> = BUILT_IN.iter().map(|c| &c.id).collect();
    assert_eq!(ids.len(), BUILT_IN.len());
}

#[test]
fn a_check_id_is_short_plain_text() {
    for (id, ok) in [
        ("HIDS-001", true),
        ("AWS-S3-12", true),
        ("HIDS", false),
        ("hids-001", false),
        ("HIDS-", false),
        ("HIDS 001-A", false),
        ("A-<B>", false),
        ("", false),
    ] {
        assert_eq!(CheckId::try_from(id.to_string()).is_ok(), ok, "{id:?}");
    }
    let long = format!("A-{}", "1".repeat(39));
    assert!(CheckId::try_from(long).is_err());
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
    w.restart_with(|v| {
        let counts = v["coverage"][CLOUD]["counts"].as_object_mut().unwrap();
        let n = counts.remove("unresolved").unwrap();
        counts.insert("unknown".into(), n);
    });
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
    let first = w.finding("HIDS-001", "i-4").unwrap();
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
    let f = w.finding("HIDS-001", "i-4").unwrap();
    assert_eq!(f.id, first.id);
    assert_eq!(f.occurrences.len(), 1);
    assert_eq!(f.current().seen, 3);
    assert_eq!(
        f.current().first,
        first.latest,
        "the first evidence is kept"
    );
    assert_eq!(w.queue.count(), 3);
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
    assert_eq!(w.queue.count(), 3);
    let f = w.finding("HIDS-001", "i-4").unwrap();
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
    assert_eq!(o.open_unconfirmed, 3);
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
    assert_eq!(open(&w).len(), 3);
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
    let id = w.finding("HIDS-001", "i-4").unwrap().id;
    let (case, _) = w.checks.open_case(&id, "ann").unwrap();
    let mut with = w.agents();
    with.push(w.agent("a-4", Some("i-4")));
    w.set_hids(with);
    let r = w.run().await;
    assert_eq!(r.changes.resolved, 1);
    assert_eq!(
        open(&w),
        [on("HIDS-002", "i-3"), on("HIDS-004", "the scope")]
    );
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
    assert_eq!(w.queue.count(), 4);
    // It joins its earlier case, unless that is closed.
    assert_eq!(w.checks.open_case(&id, "ann").unwrap(), (case, true));
    assert_eq!(w.queue.opened.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_alert_that_could_not_be_written_is_written_later_once() {
    let mut w = World::new();
    w.queue.broken.store(true, Ordering::SeqCst);
    w.run().await;
    assert_eq!((open(&w).len(), w.queue.count()), (3, 0));
    w.queue.broken.store(false, Ordering::SeqCst);
    w.restart();
    assert_eq!(w.queue.count(), 3);
    w.restart();
    assert_eq!(w.queue.count(), 3);
}

#[tokio::test]
async fn each_alert_is_offered_to_the_playbooks() {
    let mut w = World::new();
    w.queue.offers_broken.store(true, Ordering::SeqCst);
    w.run().await;
    // The alerts are there, and what could not be offered still waits.
    assert_eq!(w.queue.count(), 3);
    w.queue.offers_broken.store(false, Ordering::SeqCst);
    w.restart();
    assert_eq!(
        *w.queue.offered.lock().unwrap(),
        *w.queue.alerts.lock().unwrap()
    );
    w.run().await;
    w.restart();
    assert_eq!(w.queue.offered.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn a_report_keeps_what_its_run_found() {
    let mut w = World::new();
    let mut v = fleet();
    v[3].name = Some("<script>x</script>".into());
    w.set_cloud(v);
    let r1 = w.run().await;
    let first = w.checks.report(&r1.id).unwrap();
    for part in [
        "Every selected source was read in full.",
        "所有選取的來源皆已完整讀取。",
        "HIDS-001",
        "Linux 主機沒有 HIDS 代理",
        "new in this run",
        // One is claimed by two agents, so there is no share.
        "at least 3 of 5",
        "&lt;script&gt;x&lt;/script&gt;",
    ] {
        assert!(first.contains(part), "{part}");
    }
    assert!(!first.contains("<script"), "names are text");
    // The next run writes its own and leaves this one as it is.
    let mut v = w.agents();
    v.push(w.agent("a-4", Some("i-4")));
    w.set_hids(v);
    let r2 = w.run().await;
    let second = w.checks.report(&r2.id).unwrap();
    assert!(second.contains("Closed by this run") && second.contains("A later run passed"));
    assert!(!second.contains("new in this run"));
    assert_eq!(w.checks.report(&r1.id).unwrap(), first);
    // A source that failed is said first, and its findings stay unconfirmed.
    w.hids.set(vec![err(ErrorKind::Denied)]);
    let r3 = w.run().await;
    let third = w.checks.report(&r3.id).unwrap();
    for part in [
        "1 of 2 sources could not be read in full",
        "Access denied",
        "not confirmed by this run",
        "Not compared with an agent inventory in this run",
    ] {
        assert!(third.contains(part), "{part}");
    }
    // One that was changed is not passed off as the run's.
    let file = |id: &str| w.dir.path().join(format!("checks/reports/{id}.html"));
    std::fs::write(file(&r2.id), "all is well").unwrap();
    let e = w.checks.report(&r2.id).unwrap_err();
    assert!(e.to_string().contains("not the one the run wrote"), "{e}");
    assert!(matches!(
        w.checks.report("nope"),
        Err(ChecksError::NotFound(_))
    ));
    // Reports go with their runs.
    let old = file(&r1.id);
    w.restart_set(ChecksConfig {
        keep_runs: 1,
        ..cfg()
    });
    assert!(old.exists());
    w.run().await;
    assert!(!old.exists());
    let left = std::fs::read_dir(w.dir.path().join("checks/reports")).unwrap();
    assert_eq!(left.count(), 1);
}

#[tokio::test]
async fn only_an_open_finding_with_a_current_reading_still_stands() {
    let w = World::new();
    w.run().await;
    let alert = w
        .finding("HIDS-001", "i-4")
        .unwrap()
        .current()
        .alert_id
        .clone();
    let refused = |why: &str| {
        let e = w.checks.still_stands(&alert).unwrap_err().to_string();
        assert!(e.contains(why), "{e}");
    };
    w.checks.still_stands(&alert).unwrap();
    // A failed read since then, an old one, and one that cannot tell.
    w.hids.set(vec![err(ErrorKind::Denied)]);
    w.run().await;
    refused("run the check again");
    w.set_hids(w.agents());
    w.run().await;
    w.checks.still_stands(&alert).unwrap();
    w.clock
        .advance(w.checks.config().max_age() + TimeDelta::seconds(1));
    refused("run the check again");
    w.set_hids(w.agents());
    w.run().await;
    w.checks.still_stands(&alert).unwrap();
    // Fixed, and then broken again under another alert.
    let mut v = w.agents();
    v.push(w.agent("a-4", Some("i-4")));
    w.set_hids(v);
    w.run().await;
    refused("not open any more");
    w.set_hids(w.agents());
    w.run().await;
    refused("not open any more");
    let again = w.finding("HIDS-001", "i-4").unwrap();
    w.checks.still_stands(&again.current().alert_id).unwrap();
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
        .filter(|(c, _)| c.starts_with("CLOUD-"))
        .collect();
    assert_eq!(changes, [on("CLOUD-001", "i-7"), on("CLOUD-002", "i-1")]);
    // Seeing it again does not make it normal.
    assert_eq!(w.run().await.changes, Default::default());
    for (c, i) in changes {
        let id = w.finding(&c, &i).unwrap().id;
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
    let id = w.finding("HIDS-001", "i-4").unwrap().id;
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
    let f = w.finding("HIDS-001", "i-4").unwrap();
    assert_eq!(f.state, FindingState::Open);
    assert_eq!(
        (f.latest.outcome, f.latest.reason.as_str()),
        (Outcome::Unknown, "asset_gone")
    );
    let gone = w.finding("HIDS-002", "i-3").unwrap();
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

/// An agent that gives no cloud id, on i-4's network card.
fn on_card(w: &World, i: &mut [Instance], id: &str, ips: &[&str]) -> Agent {
    let card = BTreeSet::from(["0a:00:00:00:00:04".to_string()]);
    i[3].macs = card.clone();
    Agent {
        macs: card,
        addresses: ips.iter().map(|s| s.to_string()).collect(),
        ..w.agent(id, None)
    }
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
        // Card and address agree, one to one.
        (
            "likely_match",
            |w, i, a| a.push(on_card(w, i, "h", &["10.0.0.4"])),
            "i-4",
            Likely,
        ),
        // The card alone, or a card two agents have, is a hint.
        (
            "hint_only",
            |w, i, a| a.push(on_card(w, i, "h", &[])),
            "i-4",
            Unresolved,
        ),
        (
            "hint_only",
            |w, i, a| {
                for id in ["h", "copy"] {
                    a.push(on_card(w, i, id, &["10.0.0.4"]));
                }
            },
            "i-4",
            Unresolved,
        ),
        // One agent on the cards of two instances.
        (
            "hint_only",
            |w, i, a| {
                let h = on_card(w, i, "h", &["10.0.0.4"]);
                i[1].macs = h.macs.clone();
                a.remove(1);
                a.push(h);
            },
            "i-4",
            Unresolved,
        ),
        // One agent id on two machines.
        (
            "hint_only",
            |w, i, a| {
                a.push(on_card(w, i, "h", &["10.0.0.4"]));
                a.push(w.agent("h", None));
            },
            "i-4",
            Unresolved,
        ),
        // A copied machine: its agent still names the instance it was made
        // from. It is not without an agent.
        (
            "identity_disagrees",
            |w, i, a| {
                let h = on_card(w, i, "h", &["10.0.0.4"]);
                a.push(Agent {
                    cloud: w.agent("h", Some("i-98")).cloud,
                    ..h
                });
            },
            "i-4",
            Unresolved,
        ),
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
    for (reason, change, host, bucket) in cases {
        let w = World::new();
        let (mut i, mut a) = (fleet(), w.agents());
        change(&w, &mut i, &mut a);
        w.set_cloud(i);
        w.set_hids(a);
        w.run().await;
        let got = w.bucket(host);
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
            assert_eq!(w.bucket(host).0, bucket);
            continue;
        }
        assert_eq!(got, (bucket, reason.into()), "{reason}");
        assert!(!open(&w).contains(&on("HIDS-001", host)), "{reason}");
        // Whatever is not settled is in the finding of its scope.
        let said = match bucket {
            Unknown | Likely => Some("HIDS-003"),
            Unresolved if reason == "hint_only" => Some("HIDS-003"),
            Unresolved => Some("HIDS-004"),
            InstalledUnknown => Some("HIDS-005"),
            _ => None,
        };
        if let Some(check) = said {
            let f = w.scope_finding(check).unwrap();
            let named = f.latest.facts.iter().find(|f| f.name == reason).unwrap();
            assert!(named.value.contains(host), "{reason}: {}", named.value);
        }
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
    let ids: Vec<&str> = p.checks.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids, ["CLOUD-001", "CLOUD-002"]);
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
    let kept = w.finding("HIDS-001", "i-4").unwrap().id;
    let dropped = w.finding("HIDS-002", "i-3").unwrap().id;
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
