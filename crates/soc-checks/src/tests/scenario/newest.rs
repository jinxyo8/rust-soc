//! What may be concluded from which readings: an inventory proves things
//! only for the scopes it covers, doubt about a host is not a pass, and only
//! the newest readings, compared with each other, are the present state.

use super::*;

const CLOUD_B: &str = "aws/222233334444/us-east-1";
const HIDS_B: &str = "hids/hids-b/production";
const GCP: &str = "gcp/other-project/us-central1";

/// Two accounts and a project of another provider; `hids` covers the first
/// account and the project, `hids-b` the second account.
struct Wide {
    clock: TestClock,
    clouds: [Arc<Mock>; 3],
    hids: [Arc<Mock>; 2],
    checks: Checks,
}

fn at(scope: &str, id: &str) -> Instance {
    let p: Vec<&str> = scope.split('/').collect();
    Instance {
        provider: if p[0] == "gcp" {
            Provider::Gcp
        } else {
            Provider::Aws
        },
        account: p[1].into(),
        location: p[2].into(),
        ..instance(id)
    }
}

impl Wide {
    fn new() -> Self {
        let clock = TestClock::new();
        let cloud = |scope, name| Mock::new(scope_info(scope, name, ScopeKind::Cloud));
        let hids = |scope, name, covers: &[&str]| {
            let mut s = scope_info(scope, name, ScopeKind::Hids);
            s.covers = covers.iter().map(|c| c.to_string()).collect();
            Mock::new(s)
        };
        let clouds = [
            cloud(CLOUD, "cloud"),
            cloud(CLOUD_B, "cloud-b"),
            cloud(GCP, "gcp"),
        ];
        let hids = [
            hids(HIDS, "hids", &["aws/111122223333", "gcp"]),
            hids(HIDS_B, "hids-b", &["aws/222233334444"]),
        ];
        let mut b = Builder::new(cfg(), Store::in_memory()).clock(clock.clock());
        let names = ["cloud", "cloud-b", "gcp", "hids", "hids-b"];
        for (name, m) in names.iter().zip(clouds.iter().chain(&hids)) {
            b = b.connector(name, "mock", m.clone());
        }
        let w = Self {
            clock,
            clouds,
            hids,
            checks: b.build().unwrap(),
        };
        // The first account is in order. The agents of the second give ids
        // of another kind than its instances have.
        w.clouds[0].set(vec![instances(vec![at(CLOUD, "i-1")])]);
        w.clouds[1].set(vec![instances(vec![at(CLOUD_B, "i-7")])]);
        w.clouds[2].set(vec![instances(vec![at(GCP, "4711")])]);
        w.hids[0].set(vec![agents(vec![w.agent("a-1", Some("i-1"))])]);
        w.hids[1].set(vec![agents(vec![w.agent("b-1", Some("asset-0007"))])]);
        w
    }

    /// Names no account, so nothing contradicts a wrong one.
    fn agent(&self, id: &str, on: Option<&str>) -> Agent {
        Agent {
            agent_id: id.into(),
            hostname: None,
            addresses: BTreeSet::new(),
            macs: BTreeSet::new(),
            cloud: on.map(|i| CloudIdentity {
                provider: None,
                account: None,
                location: None,
                instance_id: i.into(),
            }),
            state: AgentState::Online,
            heartbeat: Some(self.clock.now() - TimeDelta::minutes(2)),
        }
    }

    fn hids_of(&self, scope: &str, id: &str) -> (Bucket, String) {
        let a = self.checks.asset(&format!("{scope}/{id}")).unwrap();
        let h = a.hids.unwrap();
        (h.bucket, h.reason)
    }
}

/// Reading an unrelated account in the same run once made the hosts of this
/// one look unprotected.
#[tokio::test]
async fn ids_that_work_elsewhere_prove_no_absence_here() {
    let unproven = (Bucket::Unknown, "mapping_unproven".to_string());
    let w = Wide::new();
    run(&w.checks, &[CLOUD_B, HIDS_B]).await;
    assert_eq!(w.hids_of(CLOUD_B, "i-7"), unproven);
    run(&w.checks, &[CLOUD, HIDS, CLOUD_B, HIDS_B]).await;
    assert_eq!(w.hids_of(CLOUD, "i-1").0, Bucket::Healthy);
    assert_eq!(w.hids_of(CLOUD_B, "i-7"), unproven);
    let missing = |c: &Checks| {
        let mut v = c.findings().into_iter();
        v.any(|f| f.check.as_str() == "HIDS-001")
    };
    assert!(!missing(&w.checks));
    // The other provider's ids are of another kind, also in one inventory.
    run(&w.checks, &[CLOUD, HIDS, GCP]).await;
    assert_eq!(w.hids_of(GCP, "4711"), unproven);
    assert!(!missing(&w.checks));

    // One agent that maps proves the ids of its inventory.
    w.clouds[1].set(vec![instances(vec![
        at(CLOUD_B, "i-7"),
        at(CLOUD_B, "i-8"),
    ])]);
    w.hids[1].set(vec![agents(vec![w.agent("b-8", Some("i-8"))])]);
    run(&w.checks, &[CLOUD_B, HIDS_B]).await;
    assert_eq!(w.hids_of(CLOUD_B, "i-7").0, Bucket::Missing);
}

/// With two inventories for one scope, each has to show that its ids work:
/// the agent may be in the one that does not.
#[tokio::test]
async fn every_covering_inventory_has_to_map() {
    let clock = TestClock::new();
    let (cloud, one) = (Mock::cloud(), Mock::hids());
    let mut s = scope_info(HIDS_B, "hids-b", ScopeKind::Hids);
    s.covers = vec!["aws".into()];
    let two = Mock::new(s);
    let c = Builder::new(cfg(), Store::in_memory())
        .connector("cloud", "mock", cloud.clone())
        .connector("hids", "mock", one.clone())
        .connector("hids-b", "mock", two.clone())
        .clock(clock.clock())
        .build()
        .unwrap();
    let w = Wide::new();
    cloud.set(vec![instances(vec![instance("i-1"), instance("i-2")])]);
    one.set(vec![agents(vec![w.agent("a-1", Some("i-1"))])]);
    let bucket = || {
        let a = c.asset(&format!("{CLOUD}/i-2")).unwrap();
        a.hids.unwrap().bucket
    };
    for (listed, want) in [
        (vec![w.agent("b-1", Some("asset-1"))], Bucket::Unknown),
        // It lists nobody, so nobody of it was mapped wrong.
        (vec![], Bucket::Missing),
    ] {
        two.set(vec![agents(listed)]);
        run(&c, &[CLOUD, HIDS, HIDS_B]).await;
        assert_eq!(bucket(), want);
    }
}

/// An instance of which it is not known whether it needs an agent is no
/// reason to call the rest complete, and closes nothing.
#[tokio::test]
async fn doubt_whether_a_host_is_eligible_is_not_a_pass() {
    let w = World::new();
    let all_linux: Vec<Instance> = fleet().into_iter().take(2).collect();
    let agent = |v: Vec<Agent>| w.set_hids(v);
    // i-2's agent gives no heartbeat; i-1 is in order.
    let mut quiet = w.agent("a-2", Some("i-2"));
    quiet.heartbeat = None;
    w.set_cloud(all_linux.clone());
    agent(vec![w.agent("a-1", Some("i-1")), quiet.clone()]);
    w.run().await;
    let f = w.scope_finding("HIDS-005").unwrap();
    assert_eq!(f.state, FindingState::Open);
    assert_eq!(w.checks.overview().totals.percent, Some(100.0));

    // The inventory does not name i-2's system any more. Nothing got better.
    let mut unsure = all_linux.clone();
    unsure[1].os.family = OsFamily::Unknown;
    w.set_cloud(unsure);
    w.run().await;
    assert_eq!(w.bucket("i-2"), (Bucket::Undetermined, "os_unknown".into()));
    let f = w.scope_finding("HIDS-005").unwrap();
    assert_eq!(
        (f.state, f.latest.outcome, f.latest.reason.as_str()),
        (FindingState::Open, Outcome::Unknown, "eligibility_unknown")
    );
    assert!(f.latest.facts.contains(&fact("perhaps_affected", "1")));
    let o = w.checks.overview();
    assert_eq!((o.totals.verified, o.totals.eligible), (1, 1));
    assert_eq!(o.totals.percent, None);
    let codes: Vec<&str> = o.totals.withheld.iter().map(|x| x.code).collect();
    assert_eq!(codes, ["eligibility_unknown"]);
    let last = w.checks.runs(1).remove(0).id;
    let page = w.checks.report(&last).unwrap();
    assert!(page.contains("1 of the 1 known to be eligible"), "{page}");
    assert!(!page.contains("100.0%"), "{page}");

    // With a working agent it does not matter what i-2 is.
    agent(vec![
        w.agent("a-1", Some("i-1")),
        w.agent("a-2", Some("i-2")),
    ]);
    w.run().await;
    let f = w.scope_finding("HIDS-005").unwrap();
    assert_eq!(f.state, FindingState::Resolved);
    assert_eq!(w.checks.overview().totals.percent, None);
}

/// A newer reading of one side alone leaves the comparison behind.
#[tokio::test]
async fn a_newer_agent_reading_makes_the_coverage_old() {
    let w = World::new();
    w.set_cloud(fleet().into_iter().take(4).collect());
    w.set_hids(w.agents().into_iter().take(3).collect());
    w.run().await;
    let o = w.checks.overview();
    assert_eq!(o.totals.percent, Some(75.0));
    assert!(!o.coverage[0].stale);
    let f = w.finding("HIDS-001", "i-4").unwrap();
    let alert = f.current().alert_id.clone();
    w.checks.still_stands(&alert).unwrap();
    assert!(!w.checks.is_stale(&f));

    // i-4 has an agent by now, and only the agents are read again.
    let mut v = w.agents();
    v.push(w.agent("a-4", Some("i-4")));
    w.set_hids(v);
    run(&w.checks, &[HIDS]).await;
    let o = w.checks.overview();
    assert_eq!((o.totals.percent, o.coverage[0].stale), (None, true));
    assert_eq!(o.totals.withheld[0].code, "not_compared");
    let f = w.finding("HIDS-001", "i-4").unwrap();
    assert_eq!(f.state, FindingState::Open);
    assert!(w.checks.is_stale(&f));
    let e = w.checks.still_stands(&alert).unwrap_err().to_string();
    assert!(e.contains("run the check again first"), "{e}");
    assert!(e.contains("every agent inventory"), "{e}");
    // Both together close it.
    w.run().await;
    let f = w.finding("HIDS-001", "i-4").unwrap();
    assert_eq!(f.state, FindingState::Resolved);
}

/// A reading of the cloud alone is newer than the one the finding rests on;
/// so is nothing at all once its connector is switched off.
#[tokio::test]
async fn a_finding_must_rest_on_the_newest_reading_of_each_inventory() {
    let w = World::new();
    w.run().await;
    let missing = w.finding("HIDS-001", "i-4").unwrap();
    let alert = missing.current().alert_id.clone();
    w.checks.still_stands(&alert).unwrap();
    run(&w.checks, &[CLOUD]).await;
    w.checks.still_stands(&alert).unwrap_err();
    w.run().await;
    w.checks.still_stands(&alert).unwrap();
    w.checks.set_enabled("hids", false).unwrap();
    w.checks.still_stands(&alert).unwrap_err();
    w.checks.set_enabled("hids", true).unwrap();
    w.checks.still_stands(&alert).unwrap();
}

/// After an update of the check, what the earlier version found is history.
#[tokio::test]
async fn a_finding_of_a_changed_check_has_to_be_found_again() {
    let mut w = World::new();
    w.files = files::bundled();
    let approve = |l: &str| ChecksConfig {
        approved_locations: [l.to_string()].into(),
        ..cfg()
    };
    w.restart_set(approve("eu-west-1"));
    w.checks
        .set_mode("CLOUD-007", crate::file::Mode::Live)
        .unwrap();
    w.run().await;
    let f = w.finding("CLOUD-007", "i-1").unwrap();
    let alert = f.current().alert_id.clone();
    w.checks.still_stands(&alert).unwrap();
    w.restart_set(approve("us-east-1"));
    let e = w.checks.still_stands(&alert).unwrap_err().to_string();
    assert!(e.contains("with its cloud inventory"), "{e}");
    // The same for a built-in one after an upgrade.
    w.restart_set(approve("eu-west-1"));
    w.checks.still_stands(&alert).unwrap();
    let old = w.finding("HIDS-001", "i-4").unwrap();
    let alert = old.current().alert_id.clone();
    w.checks.still_stands(&alert).unwrap();
    w.restart_with(|v| v["findings"][&old.id]["latest"]["check_version"] = 0.into());
    w.checks.still_stands(&alert).unwrap_err();
}
