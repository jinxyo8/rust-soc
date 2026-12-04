//! Replays the CyberStrike-like intrusion (`content/harness/cyberstrike/`)
//! through rust-soc's parsers and bundled rules, scores the alerts against
//! the run's Caldera-format event logs, and compares the scorecard with the
//! committed `REPORT.md`. A change in what rust-soc detects shows up as a
//! diff of that file. Regenerate it with
//! `HARNESS_UPDATE=1 cargo test -p soc-harness --test cyberstrike`.
//!
//! 將 CyberStrike 類入侵的記錄重播進 rust-soc 的解析器與內建規則，用 Caldera
//! 格式的事件紀錄評分，並與已提交的 REPORT.md 比對。

mod common;

use common::{Replay, check};

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../content/harness/cyberstrike/"
);

/// (source name, parser, file), as a deployment would configure them.
const LOGS: &[(&str, &str, &str)] = &[
    ("web01_nginx", "nginx_access", "web01_nginx.log"),
    ("web03_nginx", "nginx_access", "web03_nginx.log"),
    ("auth", "syslog", "auth.log"),
    ("audit", "auditd", "audit.log"),
];

#[tokio::test]
async fn cyberstrike_scorecard_matches_report() {
    check(&Replay {
        dir: DIR,
        logs: LOGS,
        range: "time >= TIMESTAMP '2026-12-01 00:00:00' AND time < TIMESTAMP '2026-12-04 00:00:00'",
        title: "CyberStrike-like replay: scorecard / CyberStrike 類重播評分",
        test: "cyberstrike",
        exceptions: &[],
    })
    .await;
}
