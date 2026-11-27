//! AI accuracy check: 20 analyst questions (10 in English, the same 10 in
//! Chinese) against sample CloudTrail, AWS WAF, Cloud Armor and GCP audit
//! logs. Run after any change to prompts, examples or the field catalogue:
//!
//! ```sh
//! SOC_AI_BASE_URL=https://api.deepseek.com/v1 SOC_AI_MODEL=deepseek-chat \
//! SOC_AI_API_KEY=... cargo test -p soc-ai --test accuracy -- --ignored --nocapture
//! ```

use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use soc_ai::{AskMode, AskOptions, NoAudit, OpenAiCompatible, OpenAiConfig};
use soc_ingest::parsers::ParserRegistry;
use soc_query::QueryEngine;
use soc_schema::to_record_batch;
use soc_store::Store;
use soc_store::local::LocalStore;

const INGEST_TESTDATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../soc-ingest/testdata");

async fn load_fixture(store: &LocalStore) {
    let parsers = ParserRegistry::with_builtins();
    let mut events = Vec::new();
    let read = |f: &str| std::fs::read_to_string(format!("{INGEST_TESTDATA}/{f}")).unwrap();
    events.extend(
        parsers
            .get("cloudtrail")
            .unwrap()
            .parse("cloudtrail", &read("cloudtrail.json"))
            .unwrap(),
    );
    for (file, parser) in [
        ("aws_waf.jsonl", "aws_waf"),
        ("gcp_cloud_armor.jsonl", "gcp_cloud_armor"),
        ("gcp_audit.jsonl", "gcp_audit"),
    ] {
        for line in read(file).lines() {
            events.extend(parsers.get(parser).unwrap().parse(parser, line).unwrap());
        }
    }
    // Shift the sample so its newest event was an hour ago.
    let newest = events.iter().map(|e| e.time).max().unwrap();
    let shift = Utc::now() - chrono::Duration::hours(1) - newest;
    for e in &mut events {
        e.time += shift;
    }
    store
        .write(to_record_batch(&events).unwrap())
        .await
        .unwrap();
}

#[tokio::test]
#[ignore = "needs an AI provider: set SOC_AI_BASE_URL, SOC_AI_MODEL, SOC_AI_API_KEY"]
async fn analyst_questions() {
    let base_url = std::env::var("SOC_AI_BASE_URL").expect("SOC_AI_BASE_URL");
    let model = std::env::var("SOC_AI_MODEL").expect("SOC_AI_MODEL");
    let provider = OpenAiCompatible::new(OpenAiConfig {
        base_url,
        model,
        api_key: std::env::var("SOC_AI_API_KEY").ok(),
        timeout: Duration::from_secs(60),
        external: true,
    })
    .unwrap();

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(LocalStore::new(dir.path()));
    store.init().await.unwrap();
    load_fixture(&store).await;
    let engine = QueryEngine::new(store, Default::default());
    let ask = AskMode::new(Arc::new(provider), Arc::new(NoAudit), AskOptions::default());

    let questions = include_str!("../testdata/questions.jsonl");
    let mut passed = 0;
    let mut total = 0;
    for line in questions.lines().filter(|l| !l.trim().is_empty()) {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let q = v["q"].as_str().unwrap();
        let expect = &v["expect"];
        total += 1;
        let ok = match ask.ask(q, &engine, None).await {
            Ok(r) => match engine.run(&r.sql).await {
                Ok(out) => {
                    let hit = out.result.rows.iter().flatten().any(|c| c == expect);
                    println!(
                        "{} {q}\n    {}",
                        if hit { "PASS" } else { "FAIL" },
                        r.sql.replace('\n', " ")
                    );
                    hit
                }
                Err(e) => {
                    println!("FAIL {q}\n    run error: {e}\n    {}", r.sql);
                    false
                }
            },
            Err(e) => {
                println!("FAIL {q}\n    ask error: {e}");
                false
            }
        };
        passed += ok as usize;
    }
    println!("\n{passed}/{total} questions answered correctly");
    assert_eq!(passed, total, "AI accuracy below target");
}
