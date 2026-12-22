//! Replays a stretch with no operation in it
//! (`content/harness/benign-interval/`): two hours of the normal activity of
//! the Caldera Discovery lab's two hosts, through rust-soc's parsers and
//! bundled rules. With nothing to detect, every alert is benign by
//! construction, so the report measures what the rules cost on everyday
//! work, and a scorer that only looked inside operations would report
//! nothing here. Regenerate the report with
//! `HARNESS_UPDATE=1 cargo test -p soc-harness --test benign_interval`.
//!
//! 重播沒有任何演練的一段時間：Caldera 偵察重播那兩台實驗主機的兩小時正常活動，
//! 經過 rust-soc 的解析器與內建規則。沒有東西要偵測，所有告警依定義都是正常活動，
//! 所以報告量的是規則在日常工作上的代價；只看演練內部的評分器在這裡什麼也看不到。

mod common;

use common::{Replay, check_report, report, run, score_output};
use soc_harness::score::Counts;

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../content/harness/benign-interval/"
);

/// (source name, parser, file), as a deployment would configure them.
const LOGS: &[(&str, &str, &str)] = &[("audit", "auditd", "audit.log")];

const REPLAY: Replay = Replay {
    dir: DIR,
    logs: LOGS,
    title: "Benign-only interval replay: exposure / 只有正常活動的區間重播：曝險",
    test: "benign_interval",
    exceptions: &[],
    agents: None,
    history_before_period: false,
};

/// A period with no operation counts everything it raised as benign, nothing
/// in it is credited to a step, and the report says so. (One test, one
/// replay: the report is compared with the same run the checks read.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_period_with_no_operation_counts_all_its_output_as_benign() {
    let out = run(&REPLAY).await;
    assert!(out.campaign.operations.is_empty(), "no operation ran");
    let card = score_output(&out, &out.campaign);
    let exposure = card.exposure.as_ref().expect("a period gives an exposure");

    assert!(
        !card.detections.is_empty(),
        "everyday work raises alerts, and they are counted"
    );
    assert_eq!(exposure.alerts, card.detections.len());
    assert_eq!(exposure.tied, 0, "nothing ties to a step: there is none");
    assert_eq!(
        card.outside.len(),
        card.detections.len(),
        "every alert is outside every run, so benign by construction"
    );
    assert!(
        card.unexplained.is_empty(),
        "there is no run to be unexplained in"
    );
    assert_eq!(card.counts(), Counts::default());
    assert_eq!(card.operations_detected(), 0);
    assert!(
        exposure.rows.iter().map(|r| r.alerts).sum::<usize>() >= exposure.alerts,
        "an alert about two hosts is in both rows"
    );
    check_report(&REPLAY, &report(&REPLAY, &out));
}
