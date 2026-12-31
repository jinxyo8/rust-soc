//! What changed between two saved readings.

use super::*;
use crate::compare::{ChangeKind, Comparison, Report};
use crate::evaluate::Bucket;

fn world() -> World {
    World::with(ChecksConfig {
        compare_readings: true,
        ..cfg()
    })
}

fn report(w: &World) -> Report {
    w.checks.compare(CLOUD, None, None).unwrap()
}

fn compared(w: &World) -> Comparison {
    report(w).comparison.unwrap()
}

/// Kind, instance, state before and after.
type Line<'a> = (ChangeKind, &'a str, Option<Bucket>, Option<Bucket>);

fn lines(c: &Comparison) -> Vec<Line<'_>> {
    let line = |x: &'_ crate::compare::HostChange| {
        let bucket = |s: &Option<crate::compare::Standing>| s.as_ref().map(|s| s.bucket);
        (x.kind, bucket(&x.before), bucket(&x.after))
    };
    (c.changes.iter())
        .map(|x| {
            let (kind, before, after) = line(x);
            let id = x.host.asset_id.rsplit('/').next().unwrap();
            (kind, id, before, after)
        })
        .collect()
}

/// Everything on disk, to show that a comparison writes nothing.
fn files(dir: &std::path::Path) -> BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut out = BTreeMap::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let p = e.unwrap().path();
        if p.is_dir() {
            out.extend(files(&p));
        } else {
            out.insert(p.clone(), std::fs::read(p).unwrap());
        }
    }
    out
}

/// The example of the v0.12 brief: one agent goes offline, one instance only
/// shares an address with an agent, and then the bridge fails.
#[tokio::test]
async fn what_changed_is_worked_out_from_saved_readings() {
    use Bucket::*;
    use ChangeKind::*;
    let w = world();
    w.run().await;
    assert_eq!(report(&w).comparison, None, "one reading is not two");

    w.clock.advance(TimeDelta::hours(2));
    let mut fleet = fleet();
    fleet.push(instance("i-9"));
    w.set_cloud(fleet);
    let mut agents = w.agents();
    // Healthy before; and a third agent that is back.
    agents[0].state = AgentState::Offline;
    agents[2] = w.agent("a-3", Some("i-3"));
    // Only its address points at i-9.
    let mut hint = w.agent("a-9", None);
    hint.addresses = ["10.0.0.9".to_string()].into();
    agents.push(hint);
    w.set_hids(agents);
    w.run().await;

    let calls = (w.cloud.calls(), w.hids.calls());
    let before = files(w.dir.path());
    let c = compared(&w);
    assert_eq!(
        lines(&c),
        [
            (WentOffline, "i-1", Some(Healthy), Some(Offline)),
            (NewHost, "i-9", None, Some(Unresolved)),
            // An agent without a cloud id may be this one's, so its lack of
            // one is no longer proven.
            (Other, "i-4", Some(Missing), Some(Unknown)),
            (NowHealthy, "i-3", Some(Offline), Some(Healthy)),
        ]
    );
    // The finding of the check run is named, not made again.
    let finding = w.finding("HIDS-002", "i-1").unwrap();
    assert_eq!(c.changes[0].findings.len(), 1);
    assert_eq!(c.changes[0].findings[0].id, finding.id);
    assert_eq!(calls, (w.cloud.calls(), w.hids.calls()), "it asks nobody");
    assert!(before == files(w.dir.path()), "it writes nothing");

    // The bridge fails: the newer cloud reading is not held against an old
    // agent list, and says why.
    w.clock.advance(TimeDelta::hours(1));
    w.hids.set(vec![err(ErrorKind::Unreachable)]);
    let failed = w.run().await;
    let r = report(&w);
    assert_eq!(r.readings[0].run_id, failed.id);
    assert_eq!(r.readings[0].reason, Some("hids_incomplete"));
    assert_eq!(r.readings[0].lacks, [HIDS]);
    assert_eq!(r.comparison.unwrap(), c, "still the last two in full");
    let e = w.checks.compare(CLOUD, None, Some(&failed.id)).unwrap_err();
    assert!(e.to_string().contains("hids_incomplete"), "{e}");
}

/// The brief's second instance, without and with an agent that names another
/// machine.
#[tokio::test]
async fn a_shared_address_is_unknown_unless_the_agent_names_another_machine() {
    let w = world();
    w.run().await;
    w.clock.advance(TimeDelta::hours(1));
    let mut agents = w.agents();
    // The agent of i-2 gives no id any more, only its address.
    agents[1].cloud = None;
    agents[1].addresses = ["10.0.0.2".to_string()].into();
    w.set_hids(agents.clone());
    w.run().await;
    let c = compared(&w);
    let (kind, id, _, after) = lines(&c)[0];
    assert_eq!((kind, id), (ChangeKind::IdentityUnclear, "i-2"));
    assert_eq!(after, Some(Bucket::Unresolved));

    w.clock.advance(TimeDelta::minutes(30));
    agents[1].cloud = Some(CloudIdentity {
        provider: Some(Provider::Aws),
        account: Some("999988887777".into()),
        location: Some("us-east-1".into()),
        instance_id: "i-77".into(),
    });
    w.set_hids(agents);
    w.run().await;
    let runs = w.checks.runs(10);
    let first = &runs.last().unwrap().id;
    let c = w.checks.compare(CLOUD, Some(first), None).unwrap();
    let c = c.comparison.unwrap();
    let (kind, id, before, after) = lines(&c)[0];
    assert_eq!((kind, id), (ChangeKind::LostAgent, "i-2"));
    assert_eq!(
        (before, after),
        (Some(Bucket::Healthy), Some(Bucket::Missing))
    );
}

/// What a reading shows is what its run found: one way to judge, not two.
#[tokio::test]
async fn a_reading_is_judged_as_its_run_judged_it() {
    let w = world();
    w.run().await;
    let first = w.checks.overview().coverage[0].coverage.counts.clone();
    w.clock.advance(TimeDelta::hours(1));
    let mut agents = w.agents();
    agents.remove(0);
    agents[0].heartbeat = None;
    w.set_hids(agents);
    w.run().await;
    let c = compared(&w);
    assert_eq!(c.before.counts, first);
    assert_eq!(
        c.after.counts,
        w.checks.overview().coverage[0].coverage.counts
    );
    for x in &c.changes {
        let hids = w.checks.asset(&x.host.asset_id).unwrap().hids.unwrap();
        let after = x.after.as_ref().unwrap();
        assert_eq!((after.bucket, &after.reason), (hids.bucket, &hids.reason));
    }
    assert_eq!(c.unchanged + c.changes.len(), c.after.counts.total);
}

#[tokio::test]
async fn agents_that_went_silent_together_are_one_group() {
    let w = world();
    let ids: Vec<String> = (10..16).map(|n| format!("i-{n}")).collect();
    w.set_cloud(ids.iter().map(|i| instance(i)).collect());
    let all = |silent: &[(usize, i64)]| -> Vec<Agent> {
        let agent = |(n, id): (usize, &String)| {
            let mut a = w.agent(&format!("a-{id}"), Some(id));
            if let Some((_, minutes)) = silent.iter().find(|(x, _)| *x == n) {
                a.heartbeat = Some(w.clock.now() - TimeDelta::minutes(*minutes));
            }
            a
        };
        ids.iter().enumerate().map(agent).collect()
    };
    // The last one is silent already.
    w.set_hids(all(&[(5, 100)]));
    w.run().await;
    w.clock.advance(TimeDelta::hours(3));
    // Two within ten minutes, one eleven minutes after the first, one alone.
    w.set_hids(all(&[(0, 90), (1, 80), (2, 79), (3, 65), (5, 85)]));
    w.run().await;
    let c = compared(&w);
    assert_eq!(c.by_kind[&ChangeKind::WentOffline], 4);
    let groups: Vec<_> = (c.silent_together.iter())
        .map(|g| (g.count, g.hosts[0].name.clone().unwrap()))
        .collect();
    assert_eq!(groups, [(2, "host-i-10".to_string())]);
}

#[tokio::test]
async fn hosts_with_several_open_findings_are_listed() {
    let w = world();
    w.run().await;
    w.clock.advance(TimeDelta::hours(1));
    let mut v = fleet();
    // The silent one gets a public address as well.
    v[2].public_addresses = ["203.0.113.7".to_string()].into();
    w.set_cloud(v);
    w.run().await;
    let c = compared(&w);
    assert_eq!(c.several_findings_count, 1);
    let checks: Vec<_> = (c.several_findings[0].findings.iter())
        .map(|f| f.check.as_str())
        .collect();
    assert_eq!(checks, ["CLOUD-002", "HIDS-002"]);
}

#[tokio::test]
async fn gone_is_not_terminated() {
    let w = world();
    w.run().await;
    w.clock.advance(TimeDelta::hours(1));
    let mut v = fleet();
    v[1].state = InstanceState::Terminated;
    v.remove(0);
    w.set_cloud(v);
    w.run().await;
    let c = compared(&w);
    let kinds: Vec<_> = lines(&c).iter().map(|l| (l.0, l.1.to_string())).collect();
    assert_eq!(
        kinds,
        [
            (ChangeKind::Gone, "i-1".to_string()),
            (ChangeKind::Terminated, "i-2".to_string())
        ]
    );
}

/// An inventory only one of the runs read has no say.
#[tokio::test]
async fn only_what_both_runs_read_is_compared() {
    let w = world();
    w.run().await;
    w.clock.advance(TimeDelta::hours(1));
    // Agents alone: no reading of the cloud scope.
    run(&w.checks, &[HIDS]).await;
    assert_eq!(report(&w).readings.len(), 1);
    // The cloud alone: a reading that lacks its agents.
    run(&w.checks, &[CLOUD]).await;
    let r = report(&w);
    assert_eq!(r.readings[0].reason, Some("hids_incomplete"));
    assert_eq!(r.comparison, None);
}

#[tokio::test]
async fn a_comparison_needs_the_switch_a_scope_and_an_older_reading_first() {
    let w = World::new();
    let e = w.checks.compare(CLOUD, None, None).unwrap_err();
    assert!(e.to_string().contains("compare_readings"), "off by default");

    let w = world();
    w.run().await;
    w.clock.advance(TimeDelta::hours(1));
    w.run().await;
    let runs = w.checks.runs(2);
    let (new, old) = (&runs[0].id, &runs[1].id);
    assert!(w.checks.compare(CLOUD, Some(old), Some(new)).is_ok());
    for (before, after) in [(new, old), (new, new)] {
        let e = w.checks.compare(CLOUD, Some(before), Some(after));
        assert!(matches!(e, Err(ChecksError::Invalid(_))), "{e:?}");
    }
    for (scope, before) in [(HIDS, None), ("aws/1/x", None), (CLOUD, Some("../x"))] {
        let e = w.checks.compare(scope, before, None);
        assert!(matches!(e, Err(ChecksError::NotFound(_))), "{e:?}");
    }
}

/// Hosts that did not change count too, and an instance that needs no agent
/// does not.
#[tokio::test]
async fn what_the_hosts_without_an_agent_have_in_common_is_named() {
    use crate::pattern::Trait;
    let w = World::with(ChecksConfig {
        compare_readings: true,
        owner_tag: Some("Owner".into()),
        ..cfg()
    });
    let ids: Vec<String> = (10..25).map(|n| format!("i-{n}")).collect();
    let mut fleet: Vec<Instance> = ids.iter().map(|i| instance(i)).collect();
    for (n, i) in fleet.iter_mut().enumerate() {
        let team = if n < 6 { "data" } else { "web" };
        i.tags.insert("Owner".into(), team.into());
    }
    // Of the same team, but stopped.
    fleet[5].state = InstanceState::Stopped;
    w.set_cloud(fleet);
    let agent = |i: &String| w.agent(&format!("a-{i}"), Some(i));
    w.set_hids(ids[6..].iter().map(agent).collect());
    w.run().await;
    w.clock.advance(TimeDelta::minutes(10));
    w.run().await;
    let c = compared(&w);
    assert_eq!(c.changes, []);
    let p = &c.patterns[0];
    assert_eq!(p.traits, [Trait::Owner("data".into())]);
    assert_eq!((p.state, p.hits, p.of), (Bucket::Missing, 5, 5));
    assert_eq!((p.elsewhere_hits, p.elsewhere_of), (0, 9));
    assert_eq!(c.patterns.len(), 1);
}
