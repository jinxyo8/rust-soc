//! Slack channel: posts a short message to an incoming webhook.
//!
//! The same JSON (`{"text": ...}`) is accepted by Mattermost, Rocket.Chat
//! and other Slack-compatible webhooks, so this channel works for them too.
//!
//! The webhook URL is a secret (whoever has it can post), so it comes from
//! `url_env` (secret store or environment variable) and never appears in an
//! error message or a log line. Slack's markup is switched off for alert
//! text: `&`, `<` and `>` are escaped, so a log line cannot make `<!channel>`
//! or a link, and the table sits in a code block that the text cannot close.

use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::json;

use crate::chat::{self, ChatText};
use crate::{Alert, Notifier, NotifyError, Secrets, classify, secret};

/// Slack shows long messages poorly; stay well under its 40,000 limit.
const MAX_CHARS: usize = 3500;

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SlackConfig {
    pub name: String,
    /// Secret (store or environment variable) holding the webhook URL.
    pub url_env: String,
    /// Channel to post in, for webhooks that allow an override.
    #[serde(default)]
    pub channel: Option<String>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

fn default_timeout() -> u64 {
    10
}

pub struct Slack {
    name: String,
    url: String,
    channel: Option<String>,
    http: reqwest::Client,
}

impl Slack {
    pub fn new(c: SlackConfig, secrets: &dyn Secrets) -> Result<Self, NotifyError> {
        let url = secret(
            secrets,
            &c.url_env,
            &format!("slack {} webhook URL", c.name),
        )?;
        if !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err(NotifyError::Config(format!(
                "slack {}: the webhook URL must start with https:// (or http:// for a relay on a trusted network)",
                c.name
            )));
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(c.timeout_secs.max(1)))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("rust-soc/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| NotifyError::Config(e.to_string()))?;
        Ok(Self {
            name: c.name,
            url,
            channel: c.channel,
            http,
        })
    }
}

/// Escapes what Slack treats as markup in text: `&`, `<`, `>`.
pub fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Cuts `s` to at most `max` characters, never inside an `&amp;`-style entity.
fn cut(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    if let Some(i) = out.rfind('&')
        && !out[i..].contains(';')
    {
        out.truncate(i);
    }
    out.push('…');
    out
}

/// The message text for an alert.
///
/// The title is bold, the table sits in a code block, and the block is
/// closed whatever the length: the table is cut to fit, never the fence.
pub fn text(a: &Alert) -> String {
    let ChatText { head, table, tail } = chat::render(a);
    let (title, rest) = head.split_once('\n').unwrap_or((&head, ""));
    let mut top = format!("*{}*", escape(title));
    if !rest.is_empty() {
        top.push('\n');
        top.push_str(&escape(rest));
    }
    let tail = escape(&tail);
    // Room left for the table, with its fences and line breaks.
    let room = MAX_CHARS.saturating_sub(top.chars().count() + tail.chars().count() + 10);
    let mut s = top;
    if let Some(t) = table.filter(|_| room >= 80) {
        // A fence inside the data would end the code block early.
        let t = escape(&t).replace("```", "'''");
        s.push_str("\n```\n");
        s.push_str(&cut(&t, room));
        s.push_str("\n```");
    }
    s.push('\n');
    s.push_str(&tail);
    cut(&s, MAX_CHARS)
}

#[async_trait]
impl Notifier for Slack {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "slack"
    }

    async fn send(&self, alert: &Alert) -> Result<(), NotifyError> {
        let mut body = json!({ "text": text(alert), "mrkdwn": true });
        if let Some(c) = &self.channel {
            body["channel"] = json!(c);
        }
        // Errors never include the URL: it is a secret.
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
                NotifyError::Transient(format!("slack {}: {kind}", self.name))
            })?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        // Slack answers with a short code such as `no_service` or `channel_not_found`.
        let detail = resp.text().await.unwrap_or_default();
        let detail: String = detail
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ' ' | '-'))
            .take(60)
            .collect();
        Err(classify(
            status,
            format!("slack {}: Slack answered {status} {detail}", self.name),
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

    #[test]
    fn markup_in_data_is_escaped() {
        let mut a = sample_alert();
        a.rows[0][0] = "<!channel> <https://evil.example|click> ``` @here & more".into();
        a.rule_name = "<!everyone> rule".into();
        let t = text(&a);
        assert!(!t.contains("<!channel>"), "{t}");
        assert!(!t.contains("<!everyone>"), "{t}");
        assert!(!t.contains("<https"), "{t}");
        assert!(t.contains("&lt;!channel&gt;"), "{t}");
        // One opening and one closing fence, none from the data.
        assert_eq!(t.matches("```").count(), 2, "{t}");
        assert!(t.contains("[HIGH]"), "{t}");
    }

    #[test]
    fn long_alerts_are_cut() {
        let mut a = sample_alert();
        a.description = Some("x".repeat(10_000));
        assert!(text(&a).chars().count() <= MAX_CHARS);
    }

    #[test]
    fn title_is_bold_and_the_fence_is_always_closed() {
        let t = text(&sample_alert());
        let first = t.lines().next().unwrap();
        assert_eq!(first, "*[HIGH] Failed console logins*", "{t}");
        assert!(!t.contains("*\n\n*"), "{t}");
        // A table of escaped text far over the limit: cut inside the block.
        let mut a = sample_alert();
        a.rows = (0..5)
            .map(|_| vec!["<&>".repeat(20).into(), 1.into()])
            .collect();
        a.row_count = 5;
        a.columns = vec!["a&".repeat(30), "b".into()];
        let t = text(&a);
        assert_eq!(t.matches("```").count(), 2, "{t}");
        assert!(t.chars().count() <= MAX_CHARS);
    }

    #[test]
    fn cuts_never_split_an_entity() {
        // The cut lands inside `&amp;`.
        let s = "ab&amp;cd";
        assert_eq!(cut(s, 5), "ab…");
        assert_eq!(cut(s, 8), "ab&amp;…");
        assert_eq!(cut("short", 50), "short");
    }

    #[test]
    fn shows_only_the_first_rows() {
        let mut a = sample_alert();
        a.rows = (0..9)
            .map(|i| vec![format!("10.0.0.{i}").into(), 1.into()])
            .collect();
        a.row_count = 9;
        let t = text(&a);
        assert!(t.contains("10.0.0.4"), "{t}");
        assert!(!t.contains("10.0.0.5"), "{t}");
        assert!(t.contains("4 more rows"), "{t}");
    }

    type Seen = Arc<Mutex<Vec<serde_json::Value>>>;

    async fn receiver(status: StatusCode) -> (String, Seen) {
        let seen: Seen = Arc::default();
        let s2 = seen.clone();
        let app = axum::Router::new().route(
            "/services/T000/B000/XXXX",
            post(move |axum::Json(v): axum::Json<serde_json::Value>| {
                let s = s2.clone();
                async move {
                    s.lock().unwrap().push(v);
                    (status, "invalid_token")
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/services/T000/B000/XXXX", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (url, seen)
    }

    fn mk(var: &str, url: &str, channel: Option<&str>) -> Result<Slack, NotifyError> {
        // SAFETY: test-only variable names, one per test.
        unsafe { std::env::set_var(var, url) };
        Slack::new(
            SlackConfig {
                name: "s".into(),
                url_env: var.into(),
                channel: channel.map(Into::into),
                timeout_secs: 5,
            },
            &soc_secrets::EnvSecrets,
        )
    }

    #[test]
    fn config_checks_the_url() {
        assert!(mk("SOC_TEST_SLACK_URL_BAD", "ftp://x", None).is_err());
        let missing = Slack::new(
            SlackConfig {
                name: "s".into(),
                url_env: "SOC_TEST_SLACK_SURELY_UNSET".into(),
                channel: None,
                timeout_secs: 5,
            },
            &soc_secrets::EnvSecrets,
        );
        assert!(missing.is_err());
    }

    #[tokio::test]
    async fn posts_json_text() {
        let (url, seen) = receiver(StatusCode::OK).await;
        let s = mk("SOC_TEST_SLACK_URL_OK", &url, Some("#soc")).unwrap();
        s.send(&sample_alert()).await.unwrap();
        let v = seen.lock().unwrap().remove(0);
        assert_eq!(v["channel"], "#soc");
        assert!(
            v["text"]
                .as_str()
                .unwrap()
                .contains("Failed console logins")
        );
    }

    #[tokio::test]
    async fn status_decides_retry_and_url_stays_secret() {
        for (status, transient) in [
            (StatusCode::SERVICE_UNAVAILABLE, true),
            (StatusCode::TOO_MANY_REQUESTS, true),
            (StatusCode::NOT_FOUND, false),
            (StatusCode::FORBIDDEN, false),
        ] {
            let (url, _) = receiver(status).await;
            let s = mk("SOC_TEST_SLACK_URL_ST", &url, None).unwrap();
            let e = s.send(&sample_alert()).await.unwrap_err();
            assert_eq!(
                matches!(e, NotifyError::Transient(_)),
                transient,
                "{status}"
            );
            let m = e.to_string();
            assert!(!m.contains("127.0.0.1") && !m.contains("XXXX"), "{m}");
        }
    }
}
