use std::sync::Arc;

use chrono::{TimeZone, Utc};
use serde_json::json;
use soc_query::{QueryLimits, SqlFrontend};
use soc_schema::{Event, ocsf, to_record_batch};
use soc_store::Store;
use soc_store::local::LocalStore;

use super::*;

fn ev(day: u32, hour: u32, uid: &str, source: &str, user: &str) -> Event {
    let t = Utc.with_ymd_and_hms(2026, 11, day, hour, 0, 0).unwrap();
    let mut e = Event::new(t, "src", source).with_class(
        ocsf::class::API_ACTIVITY,
        ocsf::activity::api_operation("Op"),
    );
    e.uid = uid.into();
    e.actor_user_name = Some(user.into());
    e.src_endpoint_port = Some(443);
    e.message = Some(format!("it's {user}"));
    e
}

struct Lab {
    _dir: tempfile::TempDir,
    store: LocalStore,
    root: std::path::PathBuf,
    archive: Arc<Archive>,
}

async fn lab() -> Lab {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("store");
    let store = LocalStore::new(&root);
    store.init().await.unwrap();
    let url = format!("file://{}", dir.path().join("archive").display());
    let archive = Archive::open(&ArchiveConfig {
        url,
        keep_days: 365,
        max_range_days: 366,
        options: Default::default(),
    })
    .await
    .unwrap();
    Lab {
        _dir: dir,
        store,
        root,
        archive: Arc::new(archive),
    }
}

impl Lab {
    fn search(&self) -> ArchiveSearch {
        ArchiveSearch {
            archive: Arc::clone(&self.archive),
            hot_dir: Some(self.root.join("events")),
            hot_days: 30,
            limits: QueryLimits {
                max_range: std::time::Duration::from_secs(366 * 86_400),
                ..Default::default()
            },
        }
    }
}

const DAY24: &str =
    "time >= TIMESTAMP '2026-11-24T00:00:00Z' AND time < TIMESTAMP '2026-11-25T00:00:00Z'";

fn now() -> DateTime<Utc> {
    Utc.with_ymd_and_hms(2026, 12, 1, 12, 0, 0).unwrap()
}

fn day(d: u32) -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 11, d).unwrap()
}

#[tokio::test]
async fn archived_day_is_found_after_the_store_drops_it() {
    let lab = lab().await;
    let events = vec![
        ev(24, 1, "a", "aws:cloudtrail", "alice"),
        ev(24, 2, "b", "aws:cloudtrail", "bob"),
        ev(24, 2, "c", "syslog", "carol"),
        ev(25, 3, "d", "syslog", "dave"),
    ];
    lab.store
        .write(to_record_batch(&events).unwrap())
        .await
        .unwrap();
    let all = format!("SELECT * FROM events WHERE {DAY24} ORDER BY uid");
    let before = lab.store.query(&all, 100).await.unwrap();

    let report = lab
        .archive
        .run(&lab.store, &[day(24)], now())
        .await
        .unwrap();
    assert_eq!(report.archived, vec![day(24)]);
    assert_eq!(report.rows, 3);
    let m = lab.archive.manifest(day(24)).unwrap();
    assert_eq!(m.files.len(), 2, "one file per source type");
    assert!(
        m.files
            .iter()
            .any(|f| f.path.contains("source_type=aws_cloudtrail"))
    );
    // Nothing new: the next pass writes nothing.
    let again = lab
        .archive
        .run(&lab.store, &[day(24)], now())
        .await
        .unwrap();
    assert!(again.archived.is_empty());

    // Retention drops the day from the store.
    lab.store
        .apply_retention_except(
            6,
            Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap(),
            |_| false,
        )
        .unwrap();
    assert_eq!(lab.store.query(&all, 100).await.unwrap().rows.len(), 0);

    let (out, cov) = lab.search().run(&SqlFrontend, &all).await.unwrap();
    assert_eq!(out.result.rows, before.rows, "same rows, same values");
    assert_eq!(out.result.columns, before.columns);
    assert_eq!(cov.archived_days, 1);
    assert_eq!(cov.hot_from, Some(day(25)));

    // A range over both places counts each row once.
    let (out, _) = lab
        .search()
        .run(
            &SqlFrontend,
            "SELECT count(*) FROM events WHERE time >= TIMESTAMP '2026-11-20T00:00:00Z'",
        )
        .await
        .unwrap();
    assert_eq!(out.result.rows, vec![vec![json!(4)]]);
}

#[tokio::test]
async fn hot_days_are_not_read_twice() {
    let lab = lab().await;
    let events = vec![ev(24, 1, "a", "syslog", "a"), ev(25, 1, "b", "syslog", "b")];
    lab.store
        .write(to_record_batch(&events).unwrap())
        .await
        .unwrap();
    lab.archive
        .run(&lab.store, &[day(24), day(25)], now())
        .await
        .unwrap();
    assert_eq!(lab.archive.days(), vec![day(24), day(25)]);
    // Both days are archived and still hot.
    let (out, cov) = lab
        .search()
        .run(
            &SqlFrontend,
            "SELECT count(*) FROM events WHERE time >= TIMESTAMP '2026-11-20T00:00:00Z'",
        )
        .await
        .unwrap();
    assert_eq!(out.result.rows, vec![vec![json!(2)]]);
    assert_eq!(cov.archived_days, 0);
}

#[tokio::test]
async fn late_events_rewrite_the_day() {
    let lab = lab().await;
    lab.store
        .write(to_record_batch(&[ev(24, 1, "a", "syslog", "a")]).unwrap())
        .await
        .unwrap();
    lab.archive
        .run(&lab.store, &[day(24)], now())
        .await
        .unwrap();
    let first = lab.archive.manifest(day(24)).unwrap();
    lab.store
        .write(to_record_batch(&[ev(24, 5, "b", "syslog", "b")]).unwrap())
        .await
        .unwrap();
    let r = lab
        .archive
        .run(&lab.store, &[day(24)], now())
        .await
        .unwrap();
    assert_eq!(r.archived, vec![day(24)]);
    let second = lab.archive.manifest(day(24)).unwrap();
    assert_eq!(second.rows, 2);
    // The old copy's file is gone.
    for f in &first.files {
        assert!(!second.files.contains(f));
        let p = lab.archive.object(&f.path);
        assert!(lab.archive.store.head(&p).await.is_err(), "{p} left behind");
    }
    // Reopening reads the manifests back.
    let reopened = Archive::open(&ArchiveConfig {
        url: format!("file://{}", lab._dir.path().join("archive").display()),
        keep_days: 365,
        max_range_days: 366,
        options: Default::default(),
    })
    .await
    .unwrap();
    assert_eq!(reopened.manifest(day(24)), Some(second));
}

#[tokio::test]
async fn verify_catches_a_changed_file() {
    let lab = lab().await;
    lab.store
        .write(to_record_batch(&[ev(24, 1, "a", "syslog", "a")]).unwrap())
        .await
        .unwrap();
    lab.archive
        .run(&lab.store, &[day(24)], now())
        .await
        .unwrap();
    assert!(lab.archive.verify(&[]).await.unwrap().is_empty());
    let m = lab.archive.manifest(day(24)).unwrap();
    let path = lab.archive.object(&m.files[0].path);
    let mut bytes = lab
        .archive
        .store
        .get(&path)
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap()
        .to_vec();
    let mid = bytes.len() / 2;
    bytes[mid] ^= 0xff;
    lab.archive
        .store
        .put(&path, PutPayload::from(bytes))
        .await
        .unwrap();
    let problems = lab.archive.verify(&[day(24)]).await.unwrap();
    assert_eq!(problems.len(), 1);
    assert_eq!(problems[0].problem, "checksum differs from the manifest");
    lab.archive.store.delete(&path).await.unwrap();
    assert_eq!(lab.archive.verify(&[]).await.unwrap()[0].problem, "missing");
}

#[tokio::test]
async fn old_days_are_pruned() {
    let lab = lab().await;
    lab.store
        .write(to_record_batch(&[ev(24, 1, "a", "syslog", "a")]).unwrap())
        .await
        .unwrap();
    lab.archive
        .run(&lab.store, &[day(24)], now())
        .await
        .unwrap();
    let later = now() + Duration::days(400);
    let r = lab.archive.run(&lab.store, &[], later).await.unwrap();
    assert_eq!(r.pruned, vec![day(24)]);
    assert!(lab.archive.days().is_empty());
    assert_eq!(lab.archive.status().days, 0);
}

#[test]
fn due_days_trail_retention_by_one() {
    assert_eq!(
        due_before(30, now()),
        now().date_naive() - Duration::days(29)
    );
    assert_eq!(due_before(1, now()), now().date_naive() - Duration::days(1));
    assert_eq!(path_safe("aws:cloudtrail"), "aws_cloudtrail");
    assert_eq!(path_safe("../x"), "_.._x");
}
