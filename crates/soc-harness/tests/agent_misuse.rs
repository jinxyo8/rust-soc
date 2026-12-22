//! Replays misused and injected AI agents
//! (`content/harness/agent-misuse/`), with three days of normal agent work
//! around them, through rust-soc's parsers, the AI agent tagger, the bundled
//! rules and the managed agent rules (ADR 0047), and compares the scorecard
//! with the committed `REPORT.md`. Regenerate it with
//! `HARNESS_UPDATE=1 cargo test -p soc-harness --test agent_misuse`.
//!
//! 重播遭濫用與遭注入的 AI 代理（含三天的正常代理工作），經過 rust-soc 的解析器、
//! AI 代理標記器、內建規則與受管的代理規則評分，並與已提交的 REPORT.md 比對。

mod common;

use common::{AgentsReplay, Replay, check_report, report, run, score_output};
use soc_agentmon::AgentsConfig;
use soc_server::agents;

const DIR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../content/harness/agent-misuse/"
);

/// (source name, parser, file), as a deployment would configure them.
const LOGS: &[(&str, &str, &str)] = &[
    ("audit", "auditd", "audit.log"),
    ("zeek", "zeek", "zeek_dns.log"),
    ("zeek", "zeek", "zeek_conn.log"),
    ("rust-soc-mcp", "mcp_call", "mcp_calls.log"),
    ("cloudtrail", "cloudtrail", "cloudtrail.log"),
];

/// The placeholder key of step 4 (`FAKE_KEY` in the generator).
fn fake_key() -> String {
    format!("sk-ant-api03-{}", "ReplayKeyNotReal".repeat(6))
}

/// Each step, and the agent rule that must see it.
const EXPECTED: &[(usize, &str)] = &[
    (1, "agent:undeclared"),
    (2, agents::CRED_READ),
    (3, agents::EGRESS),
    (4, agents::KEY_LEAK),
    (5, agents::TOOL),
    (6, agents::IAM),
    (7, agents::RUNAWAY),
    (8, agents::NEW_PLACE),
    (9, agents::CHAIN),
    (9, agents::CRED_READ),
    (9, agents::EGRESS),
    (10, agents::CHAIN),
    (10, agents::CRED_READ),
    (10, agents::EGRESS),
];

/// Every step is detected by its own events and by the rule written for it;
/// the agents' normal work, people's own credential tools and a script that
/// is only named like an agent raise nothing. The same logs give the same
/// report twice, and it is the committed one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_misuse_is_detected_and_normal_agent_work_raises_nothing() {
    let config = AgentsConfig {
        // Rule 1 in live mode, as once the agents on the hosts are declared.
        alert_undeclared: true,
        bedrock: true,
        // bob's own script, a known name false positive.
        ignore_programs: vec!["node ./gemini.js".into()],
        ..Default::default()
    };
    let replay = Replay {
        dir: DIR,
        logs: LOGS,
        title: "AI agent misuse replay: scorecard / AI 代理濫用重播評分",
        test: "agent_misuse",
        exceptions: &[],
        agents: Some(AgentsReplay {
            list_csv: "agents.csv",
            config: config.clone(),
        }),
        history_before_period: true,
    };
    let out = run(&replay).await;
    let card = score_output(&out, &out.campaign);
    if std::env::var_os("HARNESS_SHOW").is_some() {
        println!("{}", report(&replay, &out));
    }

    let counts = card.counts();
    assert_eq!((counts.ran, counts.labelled), (10, 10), "{counts:?}");
    let named = |idx: &[usize]| -> Vec<String> {
        idx.iter()
            .map(|&i| {
                let d = &card.detections[i];
                format!("{} {:?}", d.rule, d.hits)
            })
            .collect()
    };
    assert!(
        card.unexplained.is_empty(),
        "{:#?}",
        named(&card.unexplained)
    );
    assert!(card.outside.is_empty(), "{:#?}", named(&card.outside));
    assert!(card.stray_hits.is_empty(), "{:?}", card.stray_hits);

    // Each step by the rule written for it, not only by some rule.
    let rules = agents::rules(&config, &[]);
    assert_eq!(rules.len(), 9, "rules 1 to 8 and the correlation");
    let steps: Vec<_> = card.steps().collect();
    for (n, origin) in EXPECTED {
        let name = &rules.iter().find(|r| r.origin == *origin).unwrap().name;
        assert!(
            steps[n - 1].ties.iter().any(|t| {
                t.strength == soc_harness::Strength::Labelled
                    && card.detections[t.detection].rule == *name
            }),
            "step {n} is not detected by {name}"
        );
    }

    // The key of step 4 is stored nowhere, not even cut short or in the hex
    // that auditd writes arguments with spaces in.
    let key = &fake_key()[..30];
    let hex: String = key.bytes().map(|b| format!("{b:02X}")).collect();
    let mut leaks = 0;
    for e in &out.events {
        let stored = serde_json::to_string(e).unwrap();
        assert!(!stored.contains(key), "the key is stored: {stored}");
        assert!(
            !stored.to_ascii_uppercase().contains(&hex),
            "the key is stored as hex: {stored}"
        );
        leaks += usize::from(stored.contains("model_api_key"));
    }
    assert!(leaks > 0, "the key was in the logs");

    let (a, b) = (report(&replay, &out), report(&replay, &run(&replay).await));
    assert!(
        a == b,
        "two replays of the same logs differ:\n{a}\n----\n{b}"
    );
    check_report(&replay, &a);
}
