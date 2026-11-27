//! Full-text search through the guarded engine, on both backends.
//!
//! The same events and `matches_term` cases run on the local backend, and on
//! GreptimeDB when `SOC_GREPTIME_URL` is set, e.g.
//! `docker run -p 4000:4000 greptime/greptimedb standalone start --http-addr 0.0.0.0:4000`,
//! so the two backends are held to the same answers.

use std::sync::Arc;

use chrono::{Duration, Utc};
use soc_query::{QueryEngine, QueryError};
use soc_schema::{Event, to_record_batch};
use soc_store::Store;
use soc_store::greptime::{GreptimeConfig, GreptimeStore};
use soc_store::local::LocalStore;

fn events() -> Vec<Event> {
    let messages = [
        Some("sshd: Failed password for root from 203.0.113.5"),
        Some("sshd: failed password for admin"),
        Some("login failed_attempts=3"),
        Some("unfailed job"),
        Some("FAILED: disk check"),
        Some("登录失败 failed 用户"),
        None,
    ];
    let now = Utc::now();
    messages
        .iter()
        .enumerate()
        .map(|(i, m)| {
            let mut e = Event::new(now - Duration::minutes(i as i64 + 1), "auth", "syslog");
            e.message = m.map(str::to_string);
            e
        })
        .collect()
}

/// `WHERE` conditions and how many of [`events`] they match.
const CASES: &[(&str, i64)] = &[
    ("matches_term(message, 'failed')", 3),
    ("matches_term(message, 'Failed')", 1),
    ("matches_term(message, 'fail')", 0),
    ("matches_term(lower(message), 'failed')", 5),
    ("matches_term(message, 'failed password')", 1),
    ("matches_term(message, '失败')", 1),
    ("matches_term(message, '203.0.113.5')", 1),
    ("NOT matches_term(message, 'failed')", 3),
];

async fn assert_cases(engine: &QueryEngine) {
    for (cond, want) in CASES {
        let sql = format!(
            "SELECT count(*) AS n FROM events WHERE time > now() - INTERVAL '1 day' AND {cond}"
        );
        let out = engine
            .run(&sql)
            .await
            .unwrap_or_else(|e| panic!("{cond}: {e}"));
        assert_eq!(out.result.rows[0][0], serde_json::json!(want), "{cond}");
    }
}

#[tokio::test]
async fn local_full_text() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(LocalStore::new(dir.path()));
    store.init().await.unwrap();
    store
        .write(to_record_batch(&events()).unwrap())
        .await
        .unwrap();
    let engine = QueryEngine::new(store, Default::default());
    assert_cases(&engine).await;
    assert!(matches!(
        engine
            .check("SELECT * FROM events WHERE time > now() - INTERVAL '1 day' AND matches(message, 'password')")
            .await,
        Err(QueryError::Unsupported { .. })
    ));
}

#[tokio::test]
async fn greptime_full_text() {
    let Ok(url) = std::env::var("SOC_GREPTIME_URL") else {
        eprintln!("SOC_GREPTIME_URL not set; skipping");
        return;
    };
    let db = format!("soc_fulltext_{}", std::process::id());
    let admin = GreptimeStore::new(GreptimeConfig {
        url: url.clone(),
        ..Default::default()
    })
    .unwrap();
    admin
        .query(&format!("CREATE DATABASE IF NOT EXISTS {db}"), 1)
        .await
        .unwrap();
    let store = Arc::new(
        GreptimeStore::new(GreptimeConfig {
            url,
            database: db.clone(),
            ..Default::default()
        })
        .unwrap(),
    );
    store.init().await.unwrap();
    store
        .write(to_record_batch(&events()).unwrap())
        .await
        .unwrap();
    let engine = QueryEngine::new(store, Default::default());
    assert_cases(&engine).await;
    // `matches` is GreptimeDB-only; its terms are substring tests.
    let out = engine
        .run("SELECT count(*) FROM events WHERE time > now() - INTERVAL '1 day' AND matches(message, 'password')")
        .await
        .unwrap();
    assert_eq!(out.result.rows[0][0], serde_json::json!(2));
    admin
        .query(&format!("DROP DATABASE {db}"), 1)
        .await
        .unwrap();
}
