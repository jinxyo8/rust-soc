//! An alert rule for hosts whose events arrive days after their own time.
//!
//! Rules read events by the time the events give, at most seven days back.
//! A host whose clock is far behind, or that someone set back on purpose,
//! is out of their sight. The syslog and HTTP sources store a notice beside
//! such events ([`soc_ingest::EventSink::watching_late`]); this rule turns it
//! into an alert.

use anyhow::Context;
use soc_detect::ManagedRule;

/// The rule's origin.
pub const ORIGIN: &str = "time:late-events";

pub fn rule(channels: &[String]) -> ManagedRule {
    ManagedRule {
        id: uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, ORIGIN.as_bytes()).to_string(),
        origin: ORIGIN.into(),
        name: "Events with old times / 事件時間過舊".into(),
        description: Some(
            "A host's events came in more than six days after the time they give. \
             Detection rules read events at most 7 days old, so they do not see such a \
             host. Check its clock, and who changed it. Reading old logs in on purpose \
             does this too: late_notices = false on that source turns the notice off. / \
             某主機的事件在其自身時間六天多之後才送達。偵測規則只讀取 7 天內的事件，\
             因此看不到這台主機。請檢查其時鐘，以及是誰更改的。刻意匯入舊日誌也會如此：\
             在該來源設定 late_notices = false 可關閉通知。"
                .into(),
        ),
        sql: format!(
            "SELECT device_hostname, source_name, message, time FROM events \
             WHERE source_type = '{}' AND time > now() - INTERVAL '7 days' \
             AND received_time >= $window_start AND received_time < $window_end",
            soc_ingest::LATE_EVENTS_TYPE
        ),
        severity: soc_notify::Severity::Low,
        interval_secs: 300,
        channels: channels.to_vec(),
        // One alert a day per host.
        throttle_secs: 86_400,
        enabled_when_new: true,
        correlation: None,
        group_by: Some(vec!["device_hostname".into()]),
        attack: Vec::new(),
        tags: vec!["clock".into()],
        source_types: vec![soc_ingest::LATE_EVENTS_TYPE.into()],
        mode: soc_detect::RuleMode::Live,
        new_terms: None,
    }
}

/// Brings the rule in step with `[detections]`: it comes and goes with the
/// other bundled rules.
pub async fn sync(
    cfg: &crate::config::DetectionsConfig,
    alerts: &soc_detect::AlertService,
) -> anyhow::Result<()> {
    let rules = if cfg.enabled {
        vec![rule(&cfg.channels)]
    } else {
        Vec::new()
    };
    let report = alerts
        .sync_managed(ORIGIN, rules)
        .await
        .context("adding the rule for late events")?;
    if let Some((origin, e)) = report.failed.first() {
        anyhow::bail!("rule {origin}: {e}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use soc_schema::Event;
    use soc_store::{Store, local::LocalStore};

    #[tokio::test]
    async fn a_late_host_raises_one_alert() {
        let dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn Store> = Arc::new(LocalStore::new(dir.path().join("store")));
        store.init().await.unwrap();
        let wal =
            soc_wal::Wal::open(dir.path().join("wal"), soc_wal::WalOptions::default()).unwrap();
        let sink = soc_ingest::EventSink::new(wal.clone()).watching_late("sys");
        let mut old = Event::new(
            chrono::Utc::now() - chrono::Duration::days(40),
            "sys",
            "syslog",
        );
        old.device_hostname = Some("web1".into());
        sink.send(vec![old]).await.unwrap();
        let stored: Vec<Event> = (wal.reader_from(1).next_batch(10).unwrap().iter())
            .map(|(_, p)| soc_schema::decode_event(p).unwrap())
            .collect();
        store
            .write(soc_schema::to_record_batch(&stored).unwrap())
            .await
            .unwrap();
        let engine = soc_query::QueryEngine::new(store, soc_query::QueryLimits::default());
        let mut r = rule(&[]);
        let now = chrono::Utc::now();
        r.sql = r
            .sql
            .replace(
                "$window_start",
                &format!(
                    "TIMESTAMP '{}'",
                    (now - chrono::Duration::hours(1)).to_rfc3339()
                ),
            )
            .replace(
                "$window_end",
                &format!(
                    "TIMESTAMP '{}'",
                    (now + chrono::Duration::hours(1)).to_rfc3339()
                ),
            );
        let got = engine.run(&r.sql).await.unwrap().result;
        assert_eq!(got.rows.len(), 1);
        assert_eq!(got.rows[0][0], "web1");
    }
}
