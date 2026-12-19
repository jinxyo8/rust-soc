//! PagerDuty channel: triggers an incident through the Events API v2
//! (ADR 0044).
//!
//! The routing (integration) key is a secret from `routing_key_env`. The
//! alert id is the dedup key, so a retried delivery does not open a second
//! incident. Severity maps critical to `critical`, high to `error`, medium
//! to `warning` and the rest to `info`.

use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::json;

use crate::chat::{self, ChatText};
use crate::{Alert, Notifier, NotifyError, Secrets, Severity, classify, secret};

/// PagerDuty's summary limit.
const MAX_SUMMARY: usize = 1024;

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PagerDutyConfig {
    pub name: String,
    /// Secret holding the integration's routing key.
    pub routing_key_env: String,
    #[serde(default = "default_url")]
    pub url: String,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

fn default_url() -> String {
    "https://events.pagerduty.com/v2/enqueue".into()
}
fn default_timeout() -> u64 {
    10
}

pub struct PagerDuty {
    name: String,
    url: String,
    key: String,
    http: reqwest::Client,
}

impl PagerDuty {
    pub fn new(c: PagerDutyConfig, secrets: &dyn Secrets) -> Result<Self, NotifyError> {
        if !(c.url.starts_with("https://") || c.url.starts_with("http://")) {
            return Err(NotifyError::Config(format!(
                "pagerduty {}: url must start with https://",
                c.name
            )));
        }
        let key = secret(
            secrets,
            &c.routing_key_env,
            &format!("pagerduty {} routing key", c.name),
        )?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(c.timeout_secs.max(1)))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("rust-soc/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| NotifyError::Config(e.to_string()))?;
        Ok(Self {
            name: c.name,
            url: c.url,
            key,
            http,
        })
    }
}

fn severity(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "critical",
        Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "info",
    }
}

/// The event body, without the routing key.
pub fn event(a: &Alert) -> serde_json::Value {
    let ChatText { head, table, tail } = chat::render(a);
    let summary = chat::truncate(
        &chat::clean(&format!("[{}] {}", a.severity.label(), a.rule_name)).replace('\n', " "),
        MAX_SUMMARY,
    );
    json!({
        "event_action": "trigger",
        "dedup_key": a.id,
        "payload": {
            "summary": summary,
            "source": a.entity.clone().unwrap_or_else(|| "rust-soc".into()),
            "severity": severity(a.severity),
            "timestamp": a.fired_at.to_rfc3339(),
            "component": a.rule_id,
            "custom_details": {
                "details": head,
                "rows": table,
                "more": tail,
                "attack": a.attack,
            }
        }
    })
}

#[async_trait]
impl Notifier for PagerDuty {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "pagerduty"
    }

    async fn send(&self, alert: &Alert) -> Result<(), NotifyError> {
        let mut body = event(alert);
        body["routing_key"] = json!(self.key);
        let resp = self
            .http
            .post(&self.url)
            .json(&body)
            .send()
            .await
            .map_err(|e| {
                let kind = if e.is_timeout() {
                    "timed out"
                } else if e.is_connect() {
                    "could not connect"
                } else {
                    "request failed"
                };
                NotifyError::Transient(format!("pagerduty {}: {kind}", self.name))
            })?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let detail = resp.text().await.unwrap_or_default();
        let detail: String = detail
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || " _-:.,".contains(*c))
            .take(120)
            .collect();
        Err(classify(
            status,
            format!(
                "pagerduty {}: PagerDuty answered {status} {detail}",
                self.name
            ),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample_alert;
    use axum::http::StatusCode;
    use axum::routing::post;
    use std::sync::{Arc, Mutex};

    type Seen = Arc<Mutex<Vec<serde_json::Value>>>;

    async fn receiver(status: StatusCode) -> (String, Seen) {
        let seen: Seen = Arc::default();
        let s2 = seen.clone();
        let app = axum::Router::new().route(
            "/v2/enqueue",
            post(move |axum::Json(v): axum::Json<serde_json::Value>| {
                let s = s2.clone();
                async move {
                    s.lock().unwrap().push(v);
                    (
                        status,
                        r#"{"status":"invalid event","message":"Event object is invalid"}"#,
                    )
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/v2/enqueue", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (url, seen)
    }

    fn mk(url: &str) -> PagerDuty {
        // SAFETY: test-only variable name.
        unsafe { std::env::set_var("SOC_TEST_PD_KEY", "R0UTINGKEY") };
        PagerDuty::new(
            PagerDutyConfig {
                name: "pd".into(),
                routing_key_env: "SOC_TEST_PD_KEY".into(),
                url: url.into(),
                timeout_secs: 5,
            },
            &soc_secrets::EnvSecrets,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn triggers_with_the_alert_as_dedup_key() {
        let (url, seen) = receiver(StatusCode::ACCEPTED).await;
        let a = sample_alert();
        mk(&url).send(&a).await.unwrap();
        let v = seen.lock().unwrap().remove(0);
        assert_eq!(v["routing_key"], "R0UTINGKEY");
        assert_eq!(v["event_action"], "trigger");
        assert_eq!(v["dedup_key"], a.id.as_str());
        assert_eq!(v["payload"]["severity"], "error");
        assert!(
            v["payload"]["summary"]
                .as_str()
                .unwrap()
                .starts_with("[HIGH] ")
        );
    }

    #[tokio::test]
    async fn errors_keep_the_key_out() {
        for (status, transient) in [
            (StatusCode::TOO_MANY_REQUESTS, true),
            (StatusCode::BAD_REQUEST, false),
        ] {
            let (url, _) = receiver(status).await;
            let e = mk(&url).send(&sample_alert()).await.unwrap_err();
            assert_eq!(matches!(e, NotifyError::Transient(_)), transient);
            assert!(!e.to_string().contains("R0UTINGKEY"));
        }
    }
}
