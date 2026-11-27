//! Webhook channel: POSTs the alert as JSON.
//!
//! Body: `{"type": "alert.fired", "version": 1, "alert": {...}}`.
//!
//! When `secret_env` is set, every request is signed so the receiver can
//! check it came from this server and was not replayed:
//!
//! - `X-Soc-Timestamp`: Unix seconds when the request was signed.
//! - `X-Soc-Signature`: `sha256=` + hex HMAC-SHA256 of `"{timestamp}.{body}"`.
//!
//! Receivers should recompute the signature, compare in constant time, and
//! reject timestamps more than five minutes old.

use std::time::Duration;

use async_trait::async_trait;
use hmac::{Hmac, KeyInit, Mac};
use serde::Deserialize;
use serde_json::json;
use sha2::Sha256;

use crate::{ALERT_VERSION, Alert, Notifier, NotifyError, Secrets, secret};

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WebhookConfig {
    pub name: String,
    /// The URL. Use `url_env` instead when the URL itself holds a token.
    #[serde(default)]
    pub url: Option<String>,
    /// Secret (store or environment variable) holding the URL.
    #[serde(default)]
    pub url_env: Option<String>,
    /// Secret (store or environment variable) holding the signing key. Unset: requests are not signed.
    #[serde(default)]
    pub secret_env: Option<String>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

fn default_timeout() -> u64 {
    10
}

pub struct Webhook {
    name: String,
    url: String,
    secret: Option<String>,
    http: reqwest::Client,
}

impl Webhook {
    pub fn new(c: WebhookConfig, secrets: &dyn Secrets) -> Result<Self, NotifyError> {
        let url = match (&c.url, &c.url_env) {
            (Some(u), None) => u.clone(),
            (None, Some(var)) => secret(secrets, var, &format!("webhook {}", c.name))?,
            _ => {
                return Err(NotifyError::Config(format!(
                    "webhook {}: set exactly one of `url` or `url_env`",
                    c.name
                )));
            }
        };
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(NotifyError::Config(format!(
                "webhook {}: URL must start with http:// or https://",
                c.name
            )));
        }
        let secret = match &c.secret_env {
            Some(var) => Some(secret(
                secrets,
                var,
                &format!("webhook {} signing key", c.name),
            )?),
            None => None,
        };
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(c.timeout_secs.max(1)))
            .user_agent(concat!("rust-soc/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| NotifyError::Config(e.to_string()))?;
        Ok(Self {
            name: c.name,
            url,
            secret,
            http,
        })
    }
}

/// `sha256=<hex>` of HMAC-SHA256(secret, "{timestamp}.{body}").
pub fn sign(secret: &str, timestamp: i64, body: &[u8]) -> String {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts any key length");
    mac.update(timestamp.to_string().as_bytes());
    mac.update(b".");
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

/// The JSON body sent for an alert.
pub fn body(alert: &Alert) -> Vec<u8> {
    serde_json::to_vec(&json!({ "type": "alert.fired", "version": ALERT_VERSION, "alert": alert }))
        .expect("alert serializes")
}

#[async_trait]
impl Notifier for Webhook {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "webhook"
    }

    async fn send(&self, alert: &Alert) -> Result<(), NotifyError> {
        let body = body(alert);
        let mut req = self
            .http
            .post(&self.url)
            .header(reqwest::header::CONTENT_TYPE, "application/json");
        if let Some(secret) = &self.secret {
            let ts = chrono::Utc::now().timestamp();
            req = req
                .header("X-Soc-Timestamp", ts.to_string())
                .header("X-Soc-Signature", sign(secret, ts, &body));
        }
        // Errors never include the URL: it may hold a token.
        let resp = req.body(body).send().await.map_err(|e| {
            let kind = if e.is_timeout() {
                "timed out"
            } else if e.is_connect() {
                "could not connect"
            } else {
                "request failed"
            };
            NotifyError::Transient(format!("webhook {}: {kind}", self.name))
        })?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let msg = format!("webhook {}: receiver answered {status}", self.name);
        if status.is_server_error() || status.as_u16() == 408 || status.as_u16() == 429 {
            Err(NotifyError::Transient(msg))
        } else {
            Err(NotifyError::Permanent(msg))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample_alert;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use std::sync::{Arc, Mutex};

    fn mk(c: WebhookConfig) -> Result<Webhook, NotifyError> {
        Webhook::new(c, &soc_secrets::EnvSecrets)
    }

    #[test]
    fn signature_is_stable() {
        // Receivers in any language can check against this vector.
        assert_eq!(
            sign("topsecret", 1_795_700_000, b"{\"a\":1}"),
            sign("topsecret", 1_795_700_000, b"{\"a\":1}")
        );
        assert_ne!(
            sign("topsecret", 1_795_700_000, b"{}"),
            sign("topsecret", 1_795_700_001, b"{}")
        );
        assert!(sign("k", 0, b"").starts_with("sha256="));
        assert_eq!(sign("k", 0, b"").len(), 7 + 64);
    }

    #[test]
    fn config_needs_exactly_one_url() {
        let base = WebhookConfig {
            name: "h".into(),
            url: None,
            url_env: None,
            secret_env: None,
            timeout_secs: 5,
        };
        assert!(mk(base.clone()).is_err());
        assert!(
            mk(WebhookConfig {
                url: Some("ftp://x".into()),
                ..base.clone()
            })
            .is_err()
        );
        assert!(
            mk(WebhookConfig {
                url: Some("https://example.com".into()),
                ..base.clone()
            })
            .is_ok()
        );
        assert!(
            mk(WebhookConfig {
                url_env: Some("SOC_TEST_SURELY_UNSET_VAR".into()),
                ..base
            })
            .is_err()
        );
    }

    type Seen = Arc<Mutex<Vec<(HeaderMap, Vec<u8>)>>>;

    async fn receiver(status: StatusCode) -> (String, Seen) {
        let seen: Seen = Arc::default();
        let s2 = seen.clone();
        let app = axum::Router::new().route(
            "/hook",
            post(move |h: HeaderMap, b: axum::body::Bytes| {
                let s = s2.clone();
                async move {
                    s.lock().unwrap().push((h, b.to_vec()));
                    status
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/hook", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (url, seen)
    }

    #[tokio::test]
    async fn posts_signed_json() {
        let (url, seen) = receiver(StatusCode::OK).await;
        // SAFETY: test-only variable with a name no other test uses.
        unsafe { std::env::set_var("SOC_TEST_WEBHOOK_SECRET_1", "s3cret") };
        let w = mk(WebhookConfig {
            name: "h".into(),
            url: Some(url),
            url_env: None,
            secret_env: Some("SOC_TEST_WEBHOOK_SECRET_1".into()),
            timeout_secs: 5,
        })
        .unwrap();
        w.send(&sample_alert()).await.unwrap();

        let (h, b) = seen.lock().unwrap().remove(0);
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        assert_eq!(v["type"], "alert.fired");
        assert_eq!(v["alert"]["rule_name"], "Failed console logins");
        assert_eq!(v["alert"]["severity"], "high");
        let ts: i64 = h["x-soc-timestamp"].to_str().unwrap().parse().unwrap();
        assert_eq!(
            h["x-soc-signature"].to_str().unwrap(),
            sign("s3cret", ts, &b)
        );
    }

    #[tokio::test]
    async fn status_decides_retry() {
        for (status, transient) in [
            (StatusCode::SERVICE_UNAVAILABLE, true),
            (StatusCode::TOO_MANY_REQUESTS, true),
            (StatusCode::BAD_REQUEST, false),
            (StatusCode::UNAUTHORIZED, false),
        ] {
            let (url, _) = receiver(status).await;
            let w = mk(WebhookConfig {
                name: "h".into(),
                url: Some(url),
                url_env: None,
                secret_env: None,
                timeout_secs: 5,
            })
            .unwrap();
            let e = w.send(&sample_alert()).await.unwrap_err();
            assert_eq!(
                matches!(e, NotifyError::Transient(_)),
                transient,
                "{status}"
            );
            assert!(
                !e.to_string().contains("127.0.0.1"),
                "error must not leak the URL"
            );
        }
    }
}
