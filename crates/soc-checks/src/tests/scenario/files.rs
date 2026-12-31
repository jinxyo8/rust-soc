//! Checks written as files.

use super::*;
use crate::config::EnvironmentFilter;
use crate::file::{BUNDLED, Mode, check_text, load};

fn bundled() -> Vec<(String, String)> {
    let all = BUNDLED.iter();
    all.map(|(n, t)| (format!("bundled/{n}"), t.to_string()))
        .collect()
}

/// Settings for all three bundled ones.
fn with_settings() -> ChecksConfig {
    ChecksConfig {
        owner_tag: Some("Owner".into()),
        environment: Some(EnvironmentFilter {
            tag: "Environment".into(),
            values: ["production".to_string()].into(),
        }),
        approved_locations: ["us-east-1".to_string()].into(),
        ..cfg()
    }
}

/// Everything in order for the three, but i-1 has no owner.
fn tagged() -> Vec<Instance> {
    let mut v = fleet();
    for i in &mut v {
        i.tags.insert("Environment".into(), "production".into());
        if !["i-1", "i-2"].contains(&i.instance_id.as_str()) {
            i.tags.insert("Owner".into(), "web-team".into());
        }
    }
    v
}

fn of(w: &World, prefix: &str) -> Vec<(String, String)> {
    let all = open(w).into_iter();
    all.filter(|(c, _)| c.starts_with(prefix)).collect()
}

fn how(w: &World, id: &str) -> (FindingState, Option<ClosedHow>) {
    let f = w.checks.finding(id).unwrap();
    (f.state, f.current().closed.as_ref().map(|c| c.how))
}

/// A file's findings come without alerts until somebody has looked at them
/// and switches the check to live.
#[tokio::test]
async fn a_check_from_a_file_is_tried_before_it_alerts() {
    let mut w = World::new();
    w.run().await;
    let (alerts, before) = (w.queue.count(), w.checks.overview().open);
    w.files = bundled();
    w.restart_set(with_settings());
    w.set_cloud(tagged());
    let r = w.run().await;
    let ran: Vec<&str> = r.checks.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(
        &ran[ran.len() - 3..],
        ["CLOUD-004", "CLOUD-005", "CLOUD-007"]
    );
    // i-2 has an owner in the assets list only.
    assert_eq!(of(&w, "CLOUD"), [on("CLOUD-004", "i-1")]);
    let f = w.finding("CLOUD-004", "i-1").unwrap();
    assert_eq!(f.title(), "Instance without an owner");
    assert_eq!(f.latest.reason, "owner_missing");
    let o = w.checks.overview();
    assert_eq!((w.queue.count(), &o.open), (alerts, &before));
    assert_eq!(o.open_test.values().sum::<usize>(), 1);
    assert_eq!(r.changes.opened, 0, "a trial is no news");

    let v = w.checks.set_mode("CLOUD-004", Mode::Live).unwrap();
    assert_eq!((v.mode, v.open), (Mode::Live, 1));
    assert_eq!(w.queue.count(), alerts + 1);
    // Back and forth raises nothing twice, and the choice is kept.
    w.checks.set_mode("CLOUD-004", Mode::Test).unwrap();
    w.checks.set_mode("CLOUD-004", Mode::Live).unwrap();
    w.restart();
    assert_eq!(w.queue.count(), alerts + 1);
    assert_eq!(w.checks.overview().open_test.len(), 0);
    // Live, a new one is alerted at once, and a fix resolves it.
    let mut v = tagged();
    v[0].tags.insert("Owner".into(), "web-team".into());
    v[2].tags.remove("Owner");
    w.set_cloud(v);
    let r = w.run().await;
    assert_eq!((r.changes.opened, r.changes.resolved), (1, 1));
    assert_eq!(w.queue.count(), alerts + 2);

    // Off ends what is open, not as fixed.
    let id = w.finding("CLOUD-004", "i-3").unwrap().id;
    w.checks.set_mode("CLOUD-004", Mode::Off).unwrap();
    let removed = (FindingState::Retired, Some(ClosedHow::CheckRemoved));
    assert_eq!(how(&w, &id), removed);
    let r = w.run().await;
    assert!(r.checks.iter().all(|c| c.id.as_str() != "CLOUD-004"));
    assert_eq!(how(&w, &id), removed);
    for id in ["HIDS-001", "CLOUD-099"] {
        assert!(w.checks.set_mode(id, Mode::Off).is_err(), "{id}");
    }
}

/// Without its setting a check would fail everything or nothing.
#[tokio::test]
async fn a_check_waits_for_its_setting() {
    let mut w = World::new();
    w.files = bundled();
    w.files.push((
        "pack/x/checks/cost.yml".into(),
        "{id: X-1, version: 1, title: No cost center, severity: low, \
         require: {tag: {name: CostCenter}}}"
            .into(),
    ));
    w.restart();
    let waits: Vec<_> = w.checks.list().0;
    let waits: Vec<_> = waits.iter().filter_map(|c| c.waits_for).collect();
    assert_eq!(
        waits,
        [
            "owner_tag",
            "environment",
            "approved_locations",
            "approved_tags"
        ]
    );
    let r = w.run().await;
    assert_eq!(r.checks.len(), BUILT_IN.len());
    assert!(w.checks.overview().open_test.is_empty());
}

/// Approving a place or changing the file makes findings pass; nothing was
/// fixed, also when the author left the version as it was.
#[tokio::test]
async fn a_pass_after_a_changed_rule_is_not_called_fixed() {
    let mut w = World::new();
    w.files = bundled();
    let approve = |l: &str| ChecksConfig {
        approved_locations: [l.to_string()].into(),
        ..cfg()
    };
    w.restart_set(approve("eu-west-1"));
    w.run().await;
    // The stopped one too: it is there.
    assert_eq!(of(&w, "CLOUD-007").len(), 6);
    let id = w.finding("CLOUD-007", "i-1").unwrap().id;
    w.restart_set(approve("us-east-1"));
    assert_eq!(how(&w, &id), (FindingState::Open, None));
    w.run().await;
    assert_eq!(
        how(&w, &id),
        (FindingState::Retired, Some(ClosedHow::CheckChanged))
    );
    // A finding keeps its name after its file is gone.
    w.restart_set(approve("eu-west-1"));
    w.run().await;
    w.files.clear();
    w.restart();
    assert_eq!(
        how(&w, &id),
        (FindingState::Retired, Some(ClosedHow::CheckRemoved))
    );
    let f = w.checks.finding(&id).unwrap();
    assert_eq!(f.title(), "Instance outside the approved locations");
    assert_eq!(f.severity(), Severity::Medium);
}

fn one(text: &str, cfg: &ChecksConfig) -> crate::file::FileCheck {
    let (mut v, refused) = load([("t".into(), text.into())], cfg);
    assert!(refused.is_empty(), "{refused:?}");
    v.remove(0)
}

#[test]
fn what_a_check_asks_about_and_says() {
    use Outcome::*;
    let mut c = cfg();
    c.approved_tags = ["CostCenter".to_string()].into();
    c.approved_locations = ["europe-west1".to_string(), "us-east-1".into()].into();
    let head = "id: X-1\nversion: 1\ntitle: T\nseverity: low\n";
    let look = |rest: &str, i: &Instance| {
        let f = one(&format!("{head}{rest}"), &c);
        let (o, reason, _) = f.look_at(i, || None, &c);
        (o, reason)
    };
    let mut i = instance("i-1");
    let named = one(&format!("{head}require: {{tag: {{name: CostCenter}}}}"), &c);
    assert_eq!(named.facts(&i)[1].value, "CostCenter: (none)");
    let tag = "require: {tag: {name: CostCenter, one_of: [a, b]}}";
    assert_eq!(look(tag, &i), (Fail, "tag_missing"));
    for (v, want) in [
        ("a", (Pass, "tag_given")),
        ("c", (Fail, "tag_not_allowed")),
        (" ", (Fail, "tag_missing")),
    ] {
        i.tags.insert("CostCenter".into(), v.into());
        assert_eq!(look(tag, &i), want, "{v:?}");
    }
    // A region stands for its zones, and for nothing that only begins alike.
    for (l, want) in [
        ("us-east-1", Pass),
        ("europe-west1", Pass),
        ("europe-west1-b", Pass),
        ("europe-west12", Fail),
        ("europe-west12-b", Fail),
        ("us-east-1-extra", Fail),
        ("eu-west-1", Fail),
    ] {
        i.location = l.into();
        assert_eq!(look("require: approved_location", &i).0, want, "{l}");
    }
    let when = |w: &str| format!("when: {w}\nrequire: approved_location");
    let ask = |w: &str, i: &Instance| look(&when(w), i);
    assert_eq!(
        ask("{os: [windows]}", &i),
        (NotApplicable, "not_asked_about")
    );
    assert_eq!(
        ask("{provider: [gcp]}", &i),
        (NotApplicable, "not_asked_about")
    );
    assert_eq!(ask("{state: [running], os: [linux]}", &i).0, Fail);
    // Not known is not outside, unless something known is.
    i.state = InstanceState::Unknown;
    assert_eq!(ask("{state: [running]}", &i), (Unknown, "state_unknown"));
    assert_eq!(
        ask("{state: [running], os: [windows]}", &i),
        (NotApplicable, "not_asked_about")
    );
    assert_eq!(ask("{os: [linux]}", &i).0, Fail);
    i.os.family = OsFamily::Unknown;
    assert_eq!(ask("{os: [linux]}", &i), (Unknown, "os_unknown"));
    i.state = InstanceState::Terminated;
    assert_eq!(ask("{}", &i), (NotApplicable, "terminated"));
}

#[test]
fn a_file_that_cannot_be_used_is_refused_alone() {
    let ok = "id: X-1\nversion: 1\ntitle: T\nseverity: low\nrequire: owner\n";
    check_text(ok).unwrap();
    for (from, to) in [
        ("X-1", "HIDS-001"),
        ("X-1", "x 1"),
        ("title: T", "title: ' '"),
        ("severity: low", "severity: critical"),
        ("severity: low", "severity: low\nseverity: high"),
        ("severity: low", "severity: low\ncommand: reboot"),
        ("require: owner", "require: {owner: {}, tag: {name: a}}"),
        ("require: owner", "require: {tag: {name: ''}}"),
        ("require: owner", "require: password"),
        ("require: owner", "require: owner\nwhen: {state: [unknown]}"),
        ("require: owner", "require: owner\nwhen: {region: [a]}"),
        ("require: owner\n", ""),
    ] {
        let bad = ok.replace(from, to);
        assert!(check_text(&bad).is_err(), "{bad}");
    }
    let files = [("a", ok), ("b", "id: ["), ("c", ok)];
    let files = files.map(|(o, t)| (o.to_string(), t.to_string()));
    let (used, refused) = load(files, &cfg());
    assert_eq!((used.len(), used[0].origin.as_str()), (1, "a"));
    assert_eq!(refused.len(), 2);
    assert_eq!(refused[1].error, "X-1 is already in a");
    // The bundled ones are all usable, and all of the folder.
    assert_eq!(load(bundled(), &cfg()).0.len(), BUNDLED.len());
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../content/checks");
    assert_eq!(std::fs::read_dir(dir).unwrap().count(), BUNDLED.len());
}
