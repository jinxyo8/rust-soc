//! HTTP push source. The REST API receives `POST /api/v1/ingest/{source}`
//! and hands the body to the matching [`HttpReceiver`]; the response is sent
//! only after the events are in the WAL, so clients can retry safely.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::parsers::Parser;
use crate::registry::{BuildEnv, SourceConfig};
use crate::{IngestError, Result, Source, SourceContext};

#[derive(Debug, Deserialize)]
struct Options {
    #[serde(default = "default_parser")]
    parser: String,
    /// Name of the secret holding the bearer token clients must send.
    #[serde(default)]
    token_secret: Option<String>,
}

fn default_parser() -> String {
    "json".into()
}

/// Running HTTP sources by name.
#[derive(Clone, Default)]
pub struct HttpReceivers {
    inner: Arc<RwLock<HashMap<String, Arc<HttpReceiver>>>>,
}

impl HttpReceivers {
    pub fn get(&self, name: &str) -> Option<Arc<HttpReceiver>> {
        self.inner
            .read()
            .expect("receivers lock")
            .get(name)
            .cloned()
    }

    fn insert(&self, r: Arc<HttpReceiver>) {
        self.inner
            .write()
            .expect("receivers lock")
            .insert(r.name.clone(), r);
    }

    fn remove(&self, name: &str) {
        self.inner.write().expect("receivers lock").remove(name);
    }
}

/// Result of one HTTP push.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct IngestSummary {
    pub accepted: usize,
    pub rejected: usize,
}

/// Accepts pushed bodies for one running HTTP source.
pub struct HttpReceiver {
    name: String,
    parser: Arc<dyn Parser>,
    token: Option<String>,
    ctx: SourceContext,
}

impl HttpReceiver {
    /// Checks the `Authorization: Bearer` token when one is configured.
    pub fn authorize(&self, bearer: Option<&str>) -> bool {
        match &self.token {
            None => true,
            Some(t) => bearer.is_some_and(|b| constant_time_eq(b.as_bytes(), t.as_bytes())),
        }
    }

    /// Parses a body of newline-delimited records, or one JSON array of
    /// records, and stores the events. Unparseable records go to dead letter.
    pub async fn ingest(&self, body: &str) -> Result<IngestSummary> {
        self.ctx
            .metrics
            .bytes
            .fetch_add(body.len() as u64, Ordering::Relaxed);
        let trimmed = body.trim_start();
        let records: Vec<String> = if trimmed.starts_with('[') {
            match serde_json::from_str::<Vec<serde_json::Value>>(trimmed) {
                Ok(items) => items.into_iter().map(|v| v.to_string()).collect(),
                Err(e) => {
                    self.ctx
                        .parse_failed("http", &format!("invalid JSON array: {e}"), body);
                    return Ok(IngestSummary {
                        accepted: 0,
                        rejected: 1,
                    });
                }
            }
        } else {
            body.lines()
                .filter(|l| !l.trim().is_empty())
                .map(str::to_string)
                .collect()
        };
        let mut summary = IngestSummary::default();
        let mut events = Vec::new();
        for r in &records {
            match self.parser.parse(&self.name, r) {
                Ok(ev) => {
                    summary.accepted += ev.len();
                    events.extend(ev);
                }
                Err(e) => {
                    summary.rejected += 1;
                    self.ctx.parse_failed("http", &e.0, r);
                }
            }
        }
        self.ctx.out.send(events).await?;
        Ok(summary)
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// HTTP push source.
pub struct HttpSource {
    name: String,
    parser: Arc<dyn Parser>,
    token_secret: Option<String>,
    receivers: HttpReceivers,
}

pub(crate) fn build(cfg: &SourceConfig, env: &BuildEnv) -> Result<Arc<dyn Source>> {
    let o: Options = cfg.options()?;
    let parser = env.parsers.get(&o.parser).ok_or_else(|| {
        IngestError::Config(format!("source {}: unknown parser {}", cfg.name, o.parser))
    })?;
    Ok(Arc::new(HttpSource {
        name: cfg.name.clone(),
        parser,
        token_secret: o.token_secret,
        receivers: env.http.clone(),
    }))
}

#[async_trait]
impl Source for HttpSource {
    fn name(&self) -> &str {
        &self.name
    }

    async fn run(&self, ctx: SourceContext) -> Result<()> {
        let token = match &self.token_secret {
            Some(s) => Some(ctx.secrets.get(s).ok_or_else(|| {
                IngestError::Config(format!("source {}: secret {s} is not set", self.name))
            })?),
            None => None,
        };
        self.receivers.insert(Arc::new(HttpReceiver {
            name: self.name.clone(),
            parser: self.parser.clone(),
            token,
            ctx: ctx.clone(),
        }));
        ctx.shutdown.cancelled().await;
        self.receivers.remove(&self.name);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::SourceRegistry;
    use soc_wal::{Wal, WalOptions};

    #[tokio::test]
    async fn accepts_ndjson_and_arrays() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(
            dir.path(),
            WalOptions {
                sync: false,
                ..Default::default()
            },
        )
        .unwrap();
        let reg = SourceRegistry::with_builtins();
        let cfg: SourceConfig =
            serde_json::from_value(serde_json::json!({"name": "app", "type": "http"})).unwrap();
        let src = reg.build(&cfg).unwrap();
        let ctx = SourceContext::for_test("app", wal.clone());
        let c2 = ctx.clone();
        let h = tokio::spawn(async move { src.run(c2).await });
        let receivers = reg.http_receivers();
        let r = loop {
            if let Some(r) = receivers.get("app") {
                break r;
            }
            tokio::task::yield_now().await;
        };
        assert!(r.authorize(None));
        let s = r
            .ingest("{\"msg\":\"a\"}\nnot json\n\n{\"msg\":\"b\"}\n")
            .await
            .unwrap();
        assert_eq!(
            s,
            IngestSummary {
                accepted: 2,
                rejected: 1
            }
        );
        let s = r.ingest("[{\"msg\":\"c\"},{\"msg\":\"d\"}]").await.unwrap();
        assert_eq!(s.accepted, 2);
        assert_eq!(wal.last_seq(), 4);
        ctx.shutdown.cancel();
        h.await.unwrap().unwrap();
        assert!(receivers.get("app").is_none());
    }

    #[test]
    fn compares_tokens() {
        assert!(constant_time_eq(b"abc", b"abc"));
        assert!(!constant_time_eq(b"abc", b"abd"));
        assert!(!constant_time_eq(b"abc", b"ab"));
    }
}
