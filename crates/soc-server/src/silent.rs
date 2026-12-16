//! Assets that went quiet (ADR 0033).
//!
//! An asset in the inventory with `silent_after` must keep sending events:
//! a database server whose logs stop is either down or no longer watched,
//! and both are worth knowing before an attack needs those logs. Every few
//! minutes the server reads the last event time of each host and lists the
//! watched assets that have been quiet longer than they may be; health
//! names them and turns `degraded`.

use std::collections::HashMap;
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::Serialize;
use soc_notify::Importance;
use soc_query::QueryEngine;

/// A watched asset that sent nothing for longer than it may.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Silent {
    pub host: String,
    pub importance: Importance,
    /// How long it may be quiet, in seconds.
    pub silent_after_secs: u64,
    /// Its last event in the time looked at; `None` if there was none.
    pub last_event: Option<DateTime<Utc>>,
}

impl Silent {
    pub fn problem(&self) -> String {
        let quiet = match self.last_event {
            Some(t) => format!(
                "has sent no events since {}",
                t.format("%Y-%m-%d %H:%M UTC")
            ),
            None => "has sent no events in the time looked at".into(),
        };
        format!(
            "{} asset {} {quiet} (it may be quiet for {})",
            self.importance.label(),
            self.host,
            human(self.silent_after_secs)
        )
    }
}

fn human(secs: u64) -> String {
    if secs.is_multiple_of(86_400) {
        format!("{} d", secs / 86_400)
    } else if secs.is_multiple_of(3600) {
        format!("{} h", secs / 3600)
    } else {
        format!("{} min", secs / 60)
    }
}

fn short(h: &str) -> &str {
    h.split('.').next().unwrap_or(h)
}

/// A SQL condition that keeps the hosts a watched asset can match: its full
/// and short names, and any name under its short name (`db01.%`). `_` in a
/// LIKE pattern may let a few extra hosts through; the exact match below
/// drops them.
fn names_filter(watched: &[(String, Importance, Duration)]) -> String {
    let quote = |s: &str| format!("'{}'", s.to_lowercase().replace('\'', "''"));
    let mut names: Vec<String> = Vec::new();
    let mut likes: Vec<String> = Vec::new();
    for (host, _, _) in watched {
        for n in [host.as_str(), short(host)] {
            let n = quote(n);
            if !names.contains(&n) {
                names.push(n);
            }
        }
        let like = quote(&format!("{}.%", short(host).replace('%', "")));
        if !likes.contains(&like) {
            likes.push(like);
        }
    }
    let mut parts = vec![format!("lower(device_hostname) IN ({})", names.join(", "))];
    parts.extend(
        likes
            .iter()
            .map(|l| format!("lower(device_hostname) LIKE {l}")),
    );
    parts.join(" OR ")
}

/// The watched assets that are quiet now. `max_lookback` caps how far back
/// the query reads (the query range limit). Hosts match by full name or by
/// short name, either way, as the inventory does.
pub async fn check(
    engine: &QueryEngine,
    watched: &[(String, Importance, Duration)],
    max_lookback: Duration,
    now: DateTime<Utc>,
) -> Result<Vec<Silent>, String> {
    if watched.is_empty() {
        return Ok(Vec::new());
    }
    let longest = watched.iter().map(|w| w.2).max().unwrap_or_default();
    let lookback = (longest * 2)
        .min(max_lookback)
        .max(Duration::from_secs(3600));
    // Only the watched names are read, so a store with more hosts than the
    // engine's row cap cannot push a watched one out of the answer.
    let sql = format!(
        "SELECT lower(device_hostname) AS host, max(\"time\") AS last FROM events \
         WHERE \"time\" > now() - INTERVAL '{} seconds' AND ({}) \
         GROUP BY lower(device_hostname)",
        lookback.as_secs(),
        names_filter(watched)
    );
    let out = engine.run(&sql).await.map_err(|e| e.to_string())?;
    if out.result.truncated {
        return Err("too many matching host names to check for silent assets".into());
    }
    let mut last: HashMap<String, DateTime<Utc>> = HashMap::new();
    for row in &out.result.rows {
        let (Some(h), Some(t)) = (row[0].as_str(), row[1].as_str()) else {
            continue;
        };
        let Ok(t) = t.parse::<DateTime<Utc>>() else {
            continue;
        };
        for key in [h.to_string(), short(h).to_string()] {
            let e = last.entry(key).or_insert(t);
            *e = (*e).max(t);
        }
    }
    Ok(watched
        .iter()
        .filter_map(|(host, importance, after)| {
            let seen = last
                .get(host.as_str())
                .or_else(|| last.get(short(host)))
                .copied();
            let quiet = match seen {
                Some(t) => now - t > chrono::Duration::from_std(*after).unwrap_or_default(),
                None => true,
            };
            quiet.then(|| Silent {
                host: host.clone(),
                importance: *importance,
                silent_after_secs: after.as_secs(),
                last_event: seen,
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use soc_store::Store;
    use std::sync::Arc;

    #[tokio::test]
    async fn quiet_watched_hosts_are_named() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(soc_store::local::LocalStore::new(dir.path().join("store")));
        store.init().await.unwrap();
        let now = Utc::now();
        let events: Vec<soc_schema::Event> = [
            ("DB01.corp.example", 30),
            ("web01", 90),
            ("app01", 10),
            ("other", 5),
        ]
        .iter()
        .map(|(h, mins)| {
            let mut e =
                soc_schema::Event::new(now - chrono::Duration::minutes(*mins), "t", "syslog");
            e.device_hostname = Some(h.to_string());
            e
        })
        .collect();
        store
            .write(soc_schema::to_record_batch(&events).unwrap())
            .await
            .unwrap();
        let engine = QueryEngine::new(store, Default::default());
        let hour = Duration::from_secs(3600);
        let watched = vec![
            ("db01".to_string(), Importance::Critical, hour),
            ("web01.corp.example".to_string(), Importance::High, hour),
            ("gone".to_string(), Importance::Medium, hour),
            ("it's".to_string(), Importance::Low, hour),
            (
                "app01".to_string(),
                Importance::Low,
                Duration::from_secs(300),
            ),
        ];
        let quiet = check(&engine, &watched, Duration::from_secs(31 * 86_400), now)
            .await
            .unwrap();
        let names: Vec<&str> = quiet.iter().map(|s| s.host.as_str()).collect();
        assert_eq!(names, ["web01.corp.example", "gone", "it's", "app01"]);
        assert!(quiet[1].last_event.is_none());
        assert!(
            quiet[0]
                .problem()
                .starts_with("high asset web01.corp.example has sent no events since")
        );
        assert!(quiet[0].problem().ends_with("(it may be quiet for 1 h)"));
        assert!(check(&engine, &[], hour, now).await.unwrap().is_empty());
    }
}
