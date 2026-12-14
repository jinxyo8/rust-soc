//! A GreptimeDB write that fails between its INSERT chunks (trustworthy
//! pilot item 5): the pipeline retries the batch without storing the rows
//! of the chunks that went in.
//!
//! The server here is a stand-in for GreptimeDB's HTTP SQL API: it keeps
//! the ids of the rows each INSERT carries, fails the second INSERT once,
//! and answers `SELECT uid ... uid IN (...)` with the ids it holds.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{Form, Json, Router, extract::State, routing::post};
use chrono::Utc;
use soc_pipeline::{Pipeline, PipelineOptions};
use soc_schema::{Event, encode_event};
use soc_store::greptime::{GreptimeConfig, GreptimeStore};
use soc_wal::{Wal, WalOptions};
use tokio_util::sync::CancellationToken;

#[derive(Default)]
struct Db {
    /// Every row id each successful INSERT carried, in order.
    rows: Vec<String>,
    inserts: usize,
}

/// The quoted ids in `sql`.
fn ids(sql: &str) -> Vec<String> {
    sql.split('\'')
        .filter(|s| s.len() == 36 && uuid::Uuid::parse_str(s).is_ok())
        .map(str::to_string)
        .collect()
}

async fn sql(
    State(db): State<Arc<Mutex<Db>>>,
    Form(f): Form<std::collections::HashMap<String, String>>,
) -> Json<serde_json::Value> {
    let sql = &f["sql"];
    let mut db = db.lock().unwrap();
    if sql.starts_with("INSERT") {
        db.inserts += 1;
        if db.inserts == 2 {
            return Json(serde_json::json!({ "error": "region unavailable" }));
        }
        // Each row starts with its id (the first column).
        db.rows.extend(ids(sql));
        return Json(serde_json::json!({ "output": [{ "affectedrows": 1 }] }));
    }
    assert!(sql.starts_with("SELECT uid FROM events"), "{sql}");
    let held: HashSet<&String> = db.rows.iter().collect();
    let rows: Vec<_> = ids(sql)
        .into_iter()
        .filter(|u| held.contains(u))
        .map(|u| serde_json::json!([u]))
        .collect();
    Json(serde_json::json!({ "output": [{ "records": {
        "schema": { "column_schemas": [{ "name": "uid", "data_type": "String" }] },
        "rows": rows,
    } }] }))
}

#[tokio::test]
async fn a_failed_insert_chunk_is_retried_without_storing_earlier_chunks_twice() {
    let db = Arc::new(Mutex::new(Db::default()));
    let app = Router::new()
        .route("/v1/sql", post(sql))
        .with_state(db.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let store = Arc::new(
        GreptimeStore::new(GreptimeConfig {
            url: format!("http://{addr}"),
            database: "public".into(),
            username: None,
            password: None,
            timeout: Duration::from_secs(5),
            ttl_days: None,
        })
        .unwrap(),
    );
    let dir = tempfile::tempdir().unwrap();
    let wal = Wal::open(
        dir.path(),
        WalOptions {
            sync: false,
            ..Default::default()
        },
    )
    .unwrap();
    // One batch of 1,000: two INSERTs of 500.
    let events: Vec<Vec<u8>> = (0..1000)
        .map(|i| {
            let mut e = Event::new(Utc::now(), "t", "syslog");
            e.message = Some(format!("line {i}"));
            encode_event(&e)
        })
        .collect();
    wal.append(&events).unwrap();
    let p = Pipeline::new(
        wal.clone(),
        store,
        PipelineOptions {
            batch_size: 1000,
            flush_interval: Duration::from_millis(20),
            max_backoff: Duration::from_millis(20),
        },
    );
    let metrics = p.metrics();
    let stop = CancellationToken::new();
    let h = tokio::spawn(p.run(stop.clone()));
    for _ in 0..500 {
        if wal.committed() == 1000 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    stop.cancel();
    h.await.unwrap();
    assert_eq!(wal.committed(), 1000);
    let db = db.lock().unwrap();
    let distinct: HashSet<&String> = db.rows.iter().collect();
    assert_eq!(db.rows.len(), 1000, "every row once");
    assert_eq!(distinct.len(), 1000);
    // First INSERT stored, second failed, the retry stored the rest in one.
    assert_eq!(db.inserts, 3);
    assert_eq!(
        metrics
            .duplicates_dropped
            .load(std::sync::atomic::Ordering::Relaxed),
        500
    );
}
