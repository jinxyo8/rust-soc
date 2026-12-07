//! Replays the intrusion steps public reports name most often for Linux
//! servers (`content/harness/linux-intrusion/`), with a day of everyday work
//! on the lab hosts around them, through rust-soc's parsers and bundled
//! rules, and compares the scorecard, false positives included, with the
//! committed `REPORT.md`. Regenerate it with
//! `HARNESS_UPDATE=1 cargo test -p soc-harness --test linux_intrusion`.
//!
//! The replay runs with the Discovery replay's exception for the CI account,
//! as a tuned deployment would: its Jenkins builds are everyday work here.
//!
//! 重播公開報告最常提到的 Linux 伺服器入侵步驟（含實驗主機上一整天的日常工作），
//! 經過 rust-soc 的解析器與內建規則評分（含誤報），並與已提交的 REPORT.md 比對。
//! 重播套用偵察重播的 CI 帳號例外，如同已調校過的部署：Jenkins 建置在此屬於日常工作。

mod common;

use common::{Replay, check_report, report, run, score_output};
use soc_sigma::exceptions::Exception;

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../content/harness/linux-intrusion/"
);

/// (source name, parser, file), as a deployment would configure them.
const LOGS: &[(&str, &str, &str)] = &[("audit", "auditd", "audit.log")];

fn ci_exception() -> Exception {
    Exception {
        rules: vec!["linux_daemon_shell_commands".into()],
        reason: "Jenkins agents on the build hosts run varied shell commands".into(),
        owner: Some("platform team".into()),
        expires: None,
        when: serde_yaml_ng::from_str("User: jenkins").unwrap(),
    }
}

fn replay(exceptions: &[Exception]) -> Replay<'_> {
    Replay {
        dir: DIR,
        logs: LOGS,
        title: "Common Linux intrusion steps replay: scorecard / 常見 Linux 入侵步驟重播評分",
        test: "linux_intrusion",
        exceptions,
    }
}

/// The same logs give the same report twice, and it is the committed one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn linux_intrusion_scorecard_matches_report_and_is_repeatable() {
    let ci = [ci_exception()];
    let replay = replay(&ci);
    let (a, b) = (run(&replay).await, run(&replay).await);
    let (a, b) = (report(&replay, &a), report(&replay, &b));
    assert!(
        a == b,
        "two replays of the same logs differ:\n{a}\n----\n{b}"
    );
    check_report(&replay, &a);
}

/// Every step is detected by an event it started. The everyday work around
/// the operation (log rotation, package upgrades, fail2ban, an administrator
/// checking the agent, the audit rules, the firewall, the logs and the shell
/// history) raises a single alert: the unattended upgrade's burst of
/// maintainer-script commands at 06:29, a false positive that the burst rule
/// lists. No alert falls outside the operation's time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_step_is_detected_and_everyday_work_raises_one_known_alert() {
    let ci = [ci_exception()];
    let out = run(&replay(&ci)).await;
    let card = score_output(&out, &out.campaign);
    let counts = card.counts();
    assert_eq!((counts.ran, counts.labelled), (14, 14), "{counts:?}");
    let unexplained: Vec<&str> = card
        .unexplained
        .iter()
        .map(|&i| card.detections[i].rule.as_str())
        .collect();
    assert_eq!(unexplained, ["Burst of Different Commands on One Host"]);
    assert!(card.outside.is_empty(), "{:?}", card.outside);
    assert!(card.stray_hits.is_empty(), "{:?}", card.stray_hits);
}
