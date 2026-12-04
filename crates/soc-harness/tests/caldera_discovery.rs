//! Replays a Caldera Discovery operation (`content/harness/caldera-discovery/`)
//! with the normal activity around it on the lab hosts, through rust-soc's
//! parsers and bundled rules, and compares the scorecard, false positives
//! included, with the committed `REPORT.md`. Regenerate it with
//! `HARNESS_UPDATE=1 cargo test -p soc-harness --test caldera_discovery`.
//!
//! 重播一次 Caldera 偵察演練（含實驗主機上的正常活動），評分（含誤報）並與
//! 已提交的 REPORT.md 比對。

mod common;

use common::{Replay, check};

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../content/harness/caldera-discovery/"
);

/// (source name, parser, file), as a deployment would configure them.
const LOGS: &[(&str, &str, &str)] = &[("audit", "auditd", "audit.log")];

#[tokio::test]
async fn caldera_discovery_scorecard_matches_report() {
    check(&Replay {
        dir: DIR,
        logs: LOGS,
        range: "time >= TIMESTAMP '2026-12-03 00:00:00' AND time < TIMESTAMP '2026-12-04 00:00:00'",
        title: "Caldera Discovery replay: scorecard / Caldera 偵察重播評分",
        test: "caldera_discovery",
    })
    .await;
}
