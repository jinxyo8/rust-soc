//! Threat-intel feeds in the server (ADR 0034): reading the feeds, and two
//! managed alert rules that match their indicators.
//!
//! Feeds can hold a million indicators, far too many for SQL. So a rule's
//! SQL has placeholders that each run fills ([`IntelExpander`]): the run
//! reads the distinct addresses, URLs, domains and hashes of its window,
//! checks them against the feeds in memory, and puts only the values that
//! matched into the query, with a label naming the indicator and its feed.
//! The rule then raises alerts like any other: one per host (or user, or
//! address), with evidence, throttling, cases and notifications.
//!
//! - "Threat intel match" looks at each new window of events.
//! - "Threat intel look-back" looks for newly added indicators in the
//!   `lookback_days` before they arrived, one feed refresh at a time, so a
//!   new indicator also finds the host that met it yesterday.

use std::time::{Duration, SystemTime};

use anyhow::Context;
use chrono::{DateTime, Utc};
use soc_detect::{Expanded, ManagedRule, SqlExpander, fill_window};
use soc_intel::matcher::{FieldKind, label};
use soc_intel::{FeedConfig, IntelConfig, IntelStore, Matcher};
use soc_query::QueryEngine;

use crate::detections::COLUMNS;

/// Every intel rule's origin starts with this.
pub const ORIGIN_PREFIX: &str = "intel:";
const LIVE_ORIGIN: &str = "intel:match";
const LOOKBACK_ORIGIN: &str = "intel:lookback";

/// Placeholders the expander fills.
pub const MATCH: &str = "$intel_match";
pub const LABEL: &str = "$intel_label";
pub const LOOKBACK: &str = "$intel_lookback";

/// The most matched values put into one query.
pub const MAX_MATCHED_VALUES: usize = 5_000;
/// The largest feed read.
pub const MAX_FEED_BYTES: usize = 256 * 1024 * 1024;

fn lit(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// The two rules, or none without an enabled feed.
pub fn rules(
    cfg: &IntelConfig,
    default_channels: &[String],
    max_range_days: u64,
) -> Vec<ManagedRule> {
    if cfg.enabled_feeds().next().is_none() {
        return Vec::new();
    }
    let channels = if cfg.channels.is_empty() {
        default_channels.to_vec()
    } else {
        cfg.channels.clone()
    };
    let select = format!("SELECT {COLUMNS}, dst_endpoint_ip, {LABEL} AS intel FROM events");
    let rule = |origin: &str, name: &str, description: &str, sql: String| ManagedRule {
        id: uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, origin.as_bytes()).to_string(),
        origin: origin.to_string(),
        name: name.to_string(),
        description: Some(description.to_string()),
        sql,
        severity: cfg.severity,
        interval_secs: cfg.interval_secs,
        channels: channels.clone(),
        throttle_secs: 0,
        enabled_when_new: true,
        correlation: None,
        group_by: None,
        attack: Vec::new(),
        tags: vec!["intel".into()],
        source_types: Vec::new(),
        mode: soc_detect::RuleMode::Live,
        new_terms: None,
    };
    let mut out = vec![rule(
        LIVE_ORIGIN,
        "Threat intel match / 威脅情資比對",
        "An event names an address, domain, URL or file hash that a threat-intel feed lists. \
         The intel column says which indicator and feed. 事件中出現威脅情資來源列出的位址、網域、URL \
         或檔案雜湊；intel 欄位說明是哪個指標與來源。",
        format!(
            "{select} WHERE time > now() - INTERVAL '{days} days' \
             AND received_time >= $window_start AND received_time < $window_end AND ({MATCH})",
            days = max_range_days.clamp(1, 7),
        ),
    )];
    if cfg.lookback_days > 0 {
        out.push(rule(
            LOOKBACK_ORIGIN,
            "Threat intel look-back / 威脅情資回溯比對",
            "A newly added threat-intel indicator appears in events from before it was added \
             (looked for once per feed refresh). 新加入的威脅情資指標出現在它加入之前的事件中 \
             （每次來源更新時回溯一次）。",
            format!("{select} WHERE {LOOKBACK}"),
        ));
    }
    out
}

/// A column or raw-event JSON field read for matching.
#[derive(Debug, Clone)]
struct Field {
    expr: String,
    kind: FieldKind,
    /// Only rows whose raw text holds this are read (JSON fields).
    hint: Option<String>,
}

fn fields(cfg: &IntelConfig) -> Vec<Field> {
    let mut out = vec![
        Field {
            expr: "src_endpoint_ip".into(),
            kind: FieldKind::Ip,
            hint: None,
        },
        Field {
            expr: "dst_endpoint_ip".into(),
            kind: FieldKind::Ip,
            hint: None,
        },
        Field {
            expr: "http_request_url".into(),
            kind: FieldKind::Url,
            hint: None,
        },
    ];
    let json = |path: &String, kind| Field {
        expr: format!("json_get_string(parse_json(raw_data), {})", lit(path)),
        kind,
        hint: path.rsplit('.').next().map(|k| format!("%\"{k}\"%")),
    };
    out.extend(cfg.domain_fields.iter().map(|p| json(p, FieldKind::Domain)));
    out.extend(cfg.hash_fields.iter().map(|p| json(p, FieldKind::Hash)));
    out
}

/// Fills the intel placeholders of the two rules.
pub struct IntelExpander {
    store: IntelStore,
    fields: Vec<Field>,
    max_distinct: usize,
    lookback_days: u64,
}

impl IntelExpander {
    pub fn new(store: IntelStore, cfg: &IntelConfig, max_range_days: u64) -> Self {
        Self {
            store,
            fields: fields(cfg),
            max_distinct: cfg.max_distinct,
            // A look-back query stays inside the query range limit.
            lookback_days: cfg
                .lookback_days
                .min(max_range_days.saturating_sub(1).max(1)),
        }
    }

    /// The values of each field in `range` that `m` lists, with their labels.
    async fn find(
        &self,
        engine: &QueryEngine,
        m: &Matcher,
        range: &str,
        scope: &str,
    ) -> Result<Vec<(usize, String, String)>, String> {
        let mut found = Vec::new();
        for (i, f) in self.fields.iter().enumerate() {
            let hint = f
                .hint
                .as_ref()
                .map(|h| format!(" AND raw_data LIKE {}", lit(h)))
                .unwrap_or_default();
            let sql = format!(
                "SELECT DISTINCT {e} AS v FROM events WHERE {range}{hint} AND {e} IS NOT NULL ORDER BY v",
                e = f.expr
            );
            let out = engine
                .run_paged(&sql, self.max_distinct)
                .await
                .map_err(|e| format!("reading {} for threat-intel matching: {e}", f.expr))?;
            let key = format!("distinct-{scope}-{i}");
            self.store.note(
                &key,
                out.result.truncated.then(|| {
                    format!(
                        "threat-intel matching read only the first {} different values of {} in one run; \
                         the rest were not matched (raise [intel] max_distinct)",
                        self.max_distinct, f.expr
                    )
                }),
            );
            for row in &out.result.rows {
                let Some(v) = row.first().and_then(|v| v.as_str()) else {
                    continue;
                };
                let hits = m.check(f.kind, v);
                if !hits.is_empty() {
                    found.push((i, v.to_string(), label(&hits)));
                }
            }
        }
        let over = found.len() > MAX_MATCHED_VALUES;
        self.store.note(
            &format!("matched-{scope}"),
            over.then(|| {
                format!(
                    "{} values matched threat intel in one run; only the first {MAX_MATCHED_VALUES} were alerted on",
                    found.len()
                )
            }),
        );
        found.truncate(MAX_MATCHED_VALUES);
        Ok(found)
    }

    /// The condition and the label expression for what `find` found.
    fn build(&self, found: &[(usize, String, String)]) -> (String, String) {
        if found.is_empty() {
            return ("FALSE".into(), "''".into());
        }
        let mut by_field: Vec<Vec<&str>> = vec![Vec::new(); self.fields.len()];
        let mut whens = Vec::new();
        for (i, v, l) in found {
            by_field[*i].push(v);
            whens.push(format!(
                "WHEN {} = {} THEN {}",
                self.fields[*i].expr,
                lit(v),
                lit(l)
            ));
        }
        let cond = by_field
            .iter()
            .enumerate()
            .filter(|(_, vs)| !vs.is_empty())
            .map(|(i, vs)| {
                format!(
                    "{} IN ({})",
                    self.fields[i].expr,
                    vs.iter().map(|v| lit(v)).collect::<Vec<_>>().join(", ")
                )
            })
            .collect::<Vec<_>>()
            .join(" OR ");
        (cond, format!("CASE {} ELSE '' END", whens.join(" ")))
    }

    async fn live(
        &self,
        engine: &QueryEngine,
        sql: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<Expanded, String> {
        let m = self.store.matcher(engine.now());
        let (cond, lab) = if m.is_empty() {
            ("FALSE".into(), "''".into())
        } else {
            let range = format!(
                "time > now() - INTERVAL '7 days' AND {}",
                fill_window(
                    "received_time >= $window_start AND received_time < $window_end",
                    from,
                    to
                )
            );
            self.build(&self.find(engine, &m, &range, "live").await?)
        };
        Ok(Expanded {
            sql: sql.replace(MATCH, &cond).replace(LABEL, &lab),
            token: None,
        })
    }

    async fn lookback(&self, engine: &QueryEngine, sql: &str) -> Result<Expanded, String> {
        let now = engine.now();
        let Some(batch) = self.store.next_batch() else {
            return Ok(Expanded {
                sql: self.placeholders(sql),
                token: None,
            });
        };
        let until = batch.added_at.min(now);
        let since = until - chrono::Duration::days(self.lookback_days as i64);
        let m = Matcher::build([(batch.feed.as_str(), batch.indicators.as_slice())], now);
        let ts = |t: DateTime<Utc>| lit(&t.format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string());
        // A day at a time keeps each distinct read small.
        let mut found = Vec::new();
        let mut day = since;
        while day < until {
            let next = (day + chrono::Duration::days(1)).min(until);
            let range = format!("time >= {} AND time < {}", ts(day), ts(next));
            for f in self.find(engine, &m, &range, "lookback").await? {
                if !found.iter().any(|(i, v, _)| *i == f.0 && *v == f.1) {
                    found.push(f);
                }
            }
            day = next;
        }
        found.truncate(MAX_MATCHED_VALUES);
        let (cond, lab) = self.build(&found);
        tracing::info!(
            feed = %batch.feed,
            indicators = batch.indicators.len(),
            matched_values = found.len(),
            "threat-intel look-back"
        );
        Ok(Expanded {
            sql: sql
                .replace(
                    LOOKBACK,
                    &format!(
                        "time >= {} AND time < {} AND ({cond})",
                        ts(since),
                        ts(until)
                    ),
                )
                .replace(LABEL, &lab),
            token: Some(batch.id),
        })
    }
}

#[async_trait::async_trait]
impl SqlExpander for IntelExpander {
    fn handles(&self, sql: &str) -> bool {
        sql.contains("$intel_")
    }

    fn placeholders(&self, sql: &str) -> String {
        sql.replace(MATCH, "FALSE")
            .replace(LABEL, "''")
            .replace(LOOKBACK, "time > now() - INTERVAL '1 minute' AND FALSE")
    }

    async fn expand(
        &self,
        engine: &QueryEngine,
        _rule_id: &str,
        sql: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<Expanded, String> {
        if sql.contains(LOOKBACK) {
            self.lookback(engine, sql).await
        } else {
            self.live(engine, sql, from, to).await
        }
    }

    fn committed(&self, token: u64) {
        self.store.finish_batch(token);
    }
}

/// Brings the intel rules in step with `[intel]`.
pub async fn sync(
    cfg: &crate::config::Config,
    alerts: &soc_detect::AlertService,
) -> anyhow::Result<()> {
    let rules = rules(
        &cfg.intel,
        &cfg.detections.channels,
        cfg.query.max_range_days,
    );
    for r in &rules {
        if let Err(e) = alerts.check_managed(r).await {
            anyhow::bail!("checking [intel]: {}: {e}", r.origin);
        }
    }
    let report = alerts
        .sync_managed(ORIGIN_PREFIX, rules)
        .await
        .context("adding threat-intel rules")?;
    if let Some((origin, e)) = report.failed.first() {
        anyhow::bail!("threat-intel rule {origin}: {e}");
    }
    Ok(())
}

fn file_mtime(f: &FeedConfig) -> Option<SystemTime> {
    f.path
        .as_ref()
        .and_then(|p| std::fs::metadata(p).ok()?.modified().ok())
}

/// Downloads or reads one feed.
async fn read(
    client: &reqwest::Client,
    f: &FeedConfig,
    key: impl Fn(&str) -> Option<String>,
) -> Result<String, String> {
    if let Some(p) = &f.path {
        let meta = tokio::fs::metadata(p)
            .await
            .map_err(|e| format!("reading {}: {e}", p.display()))?;
        if meta.len() as usize > MAX_FEED_BYTES {
            return Err(format!(
                "{} is larger than {} MiB",
                p.display(),
                MAX_FEED_BYTES >> 20
            ));
        }
        let bytes = tokio::fs::read(p)
            .await
            .map_err(|e| format!("reading {}: {e}", p.display()))?;
        return Ok(String::from_utf8_lossy(&bytes).into_owned());
    }
    let url = f.url.as_deref().unwrap_or_default();
    let mut req = match &f.body {
        Some(b) => client
            .post(url)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(b.clone()),
        None => client.get(url),
    };
    if let Some(name) = &f.key_env {
        let k = key(name).filter(|k| !k.is_empty()).ok_or_else(|| {
            format!("the key {name} is not set (add it in Settings, Secrets, or the environment)")
        })?;
        req = req.header(f.key_header.as_str(), k);
    }
    let mut resp = req
        .send()
        .await
        .map_err(|e| format!("downloading {}: {}", f.source(), e.without_url()))?;
    if !resp.status().is_success() {
        return Err(format!(
            "{} answered HTTP {}",
            f.source(),
            resp.status().as_u16()
        ));
    }
    let mut body = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("downloading {}: {}", f.source(), e.without_url()))?
    {
        if body.len() + chunk.len() > MAX_FEED_BYTES {
            return Err(format!(
                "{} is larger than {} MiB",
                f.source(),
                MAX_FEED_BYTES >> 20
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

/// The HTTP client for feeds. A feed with a key follows no redirect: a
/// custom key header (such as `Auth-Key`) would go along to another host,
/// or over plain http. Others follow up to five, never from https to http.
fn client(with_key: bool) -> reqwest::Result<reqwest::Client> {
    let policy = if with_key {
        reqwest::redirect::Policy::none()
    } else {
        reqwest::redirect::Policy::custom(|attempt| {
            let downgrade = attempt.url().scheme() != "https"
                && attempt.previous().iter().any(|u| u.scheme() == "https");
            if downgrade {
                attempt.error("refused a redirect from https to http")
            } else if attempt.previous().len() > 5 {
                attempt.error("more than 5 redirects")
            } else {
                attempt.follow()
            }
        })
    };
    reqwest::Client::builder()
        .timeout(Duration::from_secs(120))
        .user_agent(concat!("rust-soc/", env!("CARGO_PKG_VERSION")))
        .redirect(policy)
        .build()
}

/// Reads the feeds that are due, every 30 seconds or when asked, until
/// `stop`.
pub async fn refresh_task(
    store: IntelStore,
    key: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
    stop: tokio_util::sync::CancellationToken,
) {
    let (client, keyed) = match (client(false), client(true)) {
        (Ok(c), Ok(k)) => (c, k),
        (Err(e), _) | (_, Err(e)) => {
            tracing::error!(error = %e, "threat-intel feeds not read: no HTTP client");
            return;
        }
    };
    loop {
        let now = Utc::now();
        for f in store.due(now, file_mtime) {
            let mtime = file_mtime(&f);
            let c = if f.key_env.is_some() { &keyed } else { &client };
            let text = read(c, &f, &key).await;
            let (store, name) = (store.clone(), f.name.clone());
            let done = tokio::task::spawn_blocking(move || {
                let parsed = text.and_then(|t| soc_intel::parse::parse(&f, &t));
                if let Ok(p) = &parsed {
                    tracing::info!(feed = %f.name, indicators = p.indicators.len(), skipped = p.skipped, "threat-intel feed read");
                }
                store.update(&f.name, parsed, now, mtime)
            })
            .await;
            match done {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    tracing::error!(feed = %name, error = %e, "saving a threat-intel feed")
                }
                Err(e) => tracing::error!(feed = %name, error = %e, "reading a threat-intel feed"),
            }
        }
        tokio::select! {
            _ = stop.cancelled() => break,
            _ = tokio::time::sleep(Duration::from_secs(30)) => {}
            _ = store.asked() => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soc_intel::{Format, parse::parse};
    use soc_store::Store;
    use std::sync::Arc;

    fn feed() -> FeedConfig {
        FeedConfig {
            name: "test-feed".into(),
            url: None,
            path: Some("/nonexistent".into()),
            format: Format::Plain,
            kind: None,
            column: None,
            key_env: None,
            key_header: "Authorization".into(),
            body: None,
            refresh_secs: 3600,
            expire_after_days: 7,
            description: Some("botnet C2".into()),
            max_indicators: 100,
            enabled: true,
            to_ids_only: true,
        }
    }

    fn event(
        host: &str,
        ago: chrono::Duration,
        f: impl FnOnce(&mut soc_schema::Event),
    ) -> soc_schema::Event {
        let t = Utc::now() - ago;
        let mut e = soc_schema::Event::new(t, "t", "json");
        e.received_time = t;
        e.device_hostname = Some(host.into());
        f(&mut e);
        e
    }

    /// New events that name an indicator alert once per host, with the
    /// indicator and feed in the intel column; an indicator added later
    /// finds older events once, through the look-back.
    #[tokio::test]
    async fn events_naming_indicators_alert_and_new_indicators_look_back() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(soc_store::local::LocalStore::new(dir.path().join("store")));
        store.init().await.unwrap();
        let min = chrono::Duration::minutes;
        let sha = "ab".repeat(32);
        let events = vec![
            event("web01", min(2), |e| {
                e.dst_endpoint_ip = Some("198.51.100.7".into())
            }),
            event("db01", min(2), |e| {
                e.http_request_url = Some("http://cdn.evil.example/a.exe".into())
            }),
            event("app01", min(2), |e| {
                e.raw_data = Some(format!(r#"{{"file":{{"hash":{{"sha256":"{sha}"}}}}}}"#))
            }),
            event("clean", min(2), |e| {
                e.dst_endpoint_ip = Some("8.8.8.8".into())
            }),
            event("old01", chrono::Duration::days(2), |e| {
                e.dst_endpoint_ip = Some("192.0.2.50".into())
            }),
        ];
        store
            .write(soc_schema::to_record_batch(&events).unwrap())
            .await
            .unwrap();
        let engine = QueryEngine::new(store, Default::default());
        let cfg = IntelConfig {
            feeds: vec![feed()],
            ..Default::default()
        };
        let intel = IntelStore::in_memory(&cfg);
        let now = Utc::now();
        intel
            .update(
                "test-feed",
                parse(&feed(), &format!("198.51.100.7\nevil.example\n{sha}\n")),
                now - min(10),
                None,
            )
            .unwrap();
        intel
            .update(
                "test-feed",
                parse(
                    &feed(),
                    &format!("198.51.100.7\nevil.example\n{sha}\n192.0.2.50\n"),
                ),
                now - min(5),
                None,
            )
            .unwrap();
        let alerts = soc_detect::AlertService::in_memory(
            engine,
            Default::default(),
            soc_detect::DetectOptions {
                settle: Duration::ZERO,
                expander: Some(soc_detect::Expander(Arc::new(IntelExpander::new(
                    intel.clone(),
                    &cfg,
                    31,
                )))),
                ..Default::default()
            },
        );
        let rules = rules(&cfg, &[], 31);
        assert_eq!(rules.len(), 2);
        for r in &rules {
            alerts.check_managed(r).await.unwrap();
        }
        alerts.sync_managed(ORIGIN_PREFIX, rules).await.unwrap();

        let out = alerts.run_due(now).await;
        assert!(
            out.iter()
                .all(|(_, o)| !matches!(o, soc_detect::Outcome::Error(_))),
            "{out:?}"
        );
        let fired = alerts.history().recent(100, None).unwrap();
        let mut seen: Vec<(String, String)> = fired
            .iter()
            .map(|h| {
                let a = &h.alert;
                let i = a.columns.iter().position(|c| c == "intel").unwrap();
                (
                    a.entity.clone().unwrap(),
                    a.rows[0][i].as_str().unwrap().to_string(),
                )
            })
            .collect();
        seen.sort();
        assert_eq!(
            seen,
            [
                (
                    "host:app01".to_string(),
                    format!("{sha} (hash, test-feed: botnet C2)")
                ),
                (
                    "host:db01".into(),
                    "evil.example (domain, test-feed: botnet C2)".into()
                ),
                (
                    "host:web01".into(),
                    "198.51.100.7 (ip, test-feed: botnet C2)".into()
                ),
            ]
        );
        // The first batch (the feed's first read) found nothing older and
        // is done; the second waits for the next run.
        assert_eq!(intel.next_batch().unwrap().indicators.len(), 1);

        let later = now + chrono::Duration::seconds(301);
        alerts.run_due(later).await;
        let fired = alerts.history().recent(100, None).unwrap();
        assert_eq!(fired.len(), 4);
        let old = fired
            .iter()
            .find(|h| h.alert.entity.as_deref() == Some("host:old01"))
            .expect("the look-back found the older event");
        assert!(old.alert.rule_name.starts_with("Threat intel look-back"));
        assert!(intel.next_batch().is_none());

        // Nothing is found twice.
        alerts.run_due(later + chrono::Duration::seconds(301)).await;
        assert_eq!(alerts.history().recent(100, None).unwrap().len(), 4);
    }

    /// The commented example in soc.example.toml parses and passes the checks.
    #[test]
    fn the_example_config_is_valid() {
        let text = include_str!("../../../config/soc.example.toml");
        let start = text.find("# [intel]").unwrap();
        let block: String = text[start..]
            .lines()
            .take_while(|l| !l.trim().is_empty())
            .map(|l| l.strip_prefix("# ").unwrap_or(l))
            .collect::<Vec<_>>()
            .join("\n");
        #[derive(serde::Deserialize)]
        struct Wrap {
            intel: IntelConfig,
        }
        let w: Wrap = toml::from_str(&block).unwrap();
        w.intel.check().unwrap();
        assert_eq!(w.intel.feeds.len(), 4);
        assert_eq!(rules(&w.intel, &[], 31).len(), 2);
    }

    /// A feed with a key does not follow a redirect, so its key never
    /// reaches another server.
    #[tokio::test]
    async fn a_feed_with_a_key_follows_no_redirect() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let other = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let other_addr = other.local_addr().unwrap();
        let reached = Arc::new(std::sync::atomic::AtomicBool::new(false));
        {
            let reached = reached.clone();
            tokio::spawn(async move {
                if let Ok((mut s, _)) = other.accept().await {
                    reached.store(true, std::sync::atomic::Ordering::SeqCst);
                    let _ = s
                        .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 8\r\n\r\n1.2.3.4\n")
                        .await;
                }
            });
        }
        let first = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first_addr = first.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = first.accept().await else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let _ = s.read(&mut buf).await;
                let reply = format!(
                    "HTTP/1.1 302 Found\r\nlocation: http://{other_addr}/list\r\ncontent-length: 0\r\n\r\n"
                );
                let _ = s.write_all(reply.as_bytes()).await;
            }
        });
        let mut f = feed();
        f.path = None;
        f.url = Some(format!("http://{first_addr}/list"));
        f.key_env = Some("K".into());
        f.key_header = "Auth-Key".into();
        let err = read(&client(true).unwrap(), &f, |_| Some("secret".into()))
            .await
            .unwrap_err();
        assert!(err.contains("HTTP 302"), "{err}");
        assert!(!reached.load(std::sync::atomic::Ordering::SeqCst));
        // Without a key the redirect is followed.
        f.key_env = None;
        let text = read(&client(false).unwrap(), &f, |_| None).await.unwrap();
        assert_eq!(text, "1.2.3.4\n");
    }

    #[test]
    fn no_feeds_means_no_rules() {
        assert!(rules(&IntelConfig::default(), &[], 31).is_empty());
        let mut cfg = IntelConfig {
            feeds: vec![feed()],
            lookback_days: 0,
            ..Default::default()
        };
        assert_eq!(rules(&cfg, &[], 31).len(), 1);
        cfg.feeds[0].enabled = false;
        assert!(rules(&cfg, &[], 31).is_empty());
    }
}
