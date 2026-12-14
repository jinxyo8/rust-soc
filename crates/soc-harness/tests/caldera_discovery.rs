//! Replays a Caldera Discovery operation (`content/harness/caldera-discovery/`)
//! with the normal activity around it on the lab hosts, through rust-soc's
//! parsers and bundled rules, and compares the scorecard, false positives
//! included, with the committed `REPORT.md`. Regenerate it with
//! `HARNESS_UPDATE=1 cargo test -p soc-harness --test caldera_discovery`.
//!
//! Also a negative control: the same alerts, scored against the same
//! operation moved onto the host and time of an unrelated job, credit it
//! with nothing.
//!
//! 重播一次 Caldera 偵察演練（含實驗主機上的正常活動），評分（含誤報）並與
//! 已提交的 REPORT.md 比對。另有反向對照：把同一個演練挪到不相干工作的主機與時間，
//! 同樣的告警不能算它的偵測。

mod common;

use chrono::Duration;
use common::{Replay, build_report, check_report, report, run, score_output};
use soc_sigma::exceptions::Exception;

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../content/harness/caldera-discovery/"
);

/// (source name, parser, file), as a deployment would configure them.
const LOGS: &[(&str, &str, &str)] = &[("audit", "auditd", "audit.log")];

const REPLAY: Replay = Replay {
    dir: DIR,
    logs: LOGS,
    title: "Caldera Discovery replay: scorecard / Caldera 偵察重播評分",
    test: "caldera_discovery",
    exceptions: &[],
};

/// The scorer keeps no state and the replay has no clock or randomness that
/// reaches the report, so replaying the same logs twice gives the same text,
/// and that text is the committed one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn caldera_discovery_scorecard_matches_report_and_is_repeatable() {
    let (a, b) = (run(&REPLAY).await, run(&REPLAY).await);
    let (a, b) = (report(&REPLAY, &a), report(&REPLAY, &b));
    assert!(
        a == b,
        "two replays of the same logs differ:\n{a}\n----\n{b}"
    );
    check_report(&REPLAY, &a);
}

/// The Jenkins build on `lab02` raises alerts of its own, from 06:25. Say
/// the operation had run there, at that time: host and time coincide with
/// alerts, but nothing the build wrote was started by a step, so none of it
/// is a detection. The same alerts detect 11 of the 16 steps of the real
/// run: the scheduler holds back the background-process burst's later
/// matches as one burst (PR #102), and with them the only evidence of steps
/// 9 to 13. Keeping each group's evidence while holding back repeated
/// notifications is the next fix; it should bring this back to 16.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unrelated_alerts_on_the_same_host_and_time_earn_no_credit() {
    let out = run(&REPLAY).await;
    assert_eq!(score_output(&out, &out.campaign).counts().detected(), 11);

    let mut decoy = out.campaign.clone();
    for step in decoy.operations.iter_mut().flat_map(|o| o.steps.iter_mut()) {
        step.host = Some("lab02".into());
        step.start += Duration::minutes(23);
        step.end += Duration::minutes(23);
    }
    let card = score_output(&out, &decoy);
    let counts = card.counts();
    assert_eq!(counts.detected(), 0, "{counts:?}");
    assert!(
        counts.ambiguous > 0,
        "the build's alerts coincide with steps and are reported as such: {counts:?}"
    );
    assert_eq!(card.exposure.as_ref().map(|e| e.tied), Some(0));
    assert_eq!(
        card.unexplained.len() + card.outside.len(),
        card.detections.len(),
        "every alert is unexplained or benign: none ties to a step"
    );
}

/// The Jenkins build is the replay's one false positive. An exception for
/// the CI account, as a deployment would write it, removes it and keeps
/// every detected step (11 of 16, see above) detected.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ci_exception_removes_the_false_positive_and_keeps_the_detections() {
    let ci = Exception {
        rules: vec!["linux_daemon_shell_commands".into()],
        reason: "Jenkins agents on the build hosts run varied shell commands".into(),
        owner: Some("platform team".into()),
        expires: None,
        when: serde_yaml_ng::from_str("User: jenkins").unwrap(),
    };
    let report = build_report(&Replay {
        title: "with a CI exception",
        exceptions: &[ci],
        ..REPLAY
    })
    .await;
    assert!(report.contains("| Detected / 已偵測 | **11** "), "{report}");
    assert!(
        report
            .contains("| Alerts during a run tied to no step / 演練期間未對應任何步驟的告警 | 0 |"),
        "{report}"
    );
}
