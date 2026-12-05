//! Telegram channel: sends a short plain-text message through the Bot API.
//!
//! Create a bot with @BotFather, add it to the chat or channel, and keep its
//! token in the secret store or an environment variable (`token_env`). The
//! token is part of the request URL, so errors never include the URL.
//!
//! The message is sent without a `parse_mode`: Telegram does not read
//! Markdown or HTML in it, so text from a log cannot add links or
//! formatting. Link previews are switched off.

use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::chat::{self, ChatText};
use crate::{Alert, Notifier, NotifyError, Secrets, classify, secret};

/// Telegram's limit is 4096 characters per message.
const MAX_CHARS: usize = 4000;

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TelegramConfig {
    pub name: String,
    /// Secret (store or environment variable) holding the bot token.
    pub token_env: String,
    /// Chat to send to: a number such as `-1001234567890`, or `@channelname`.
    pub chat_id: String,
    /// Topic (thread) inside a group that has topics.
    #[serde(default)]
    pub thread_id: Option<i64>,
    /// Deliver without a notification sound.
    #[serde(default)]
    pub silent: bool,
    /// Bot API address. Change it only for a self-hosted Bot API server.
    #[serde(default = "default_api_base")]
    pub api_base: String,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

fn default_api_base() -> String {
    "https://api.telegram.org".into()
}

fn default_timeout() -> u64 {
    10
}

pub struct Telegram {
    name: String,
    url: String,
    chat_id: String,
    thread_id: Option<i64>,
    silent: bool,
    http: reqwest::Client,
}

fn valid_token(t: &str) -> bool {
    // `<bot id>:<secret>`; the check also keeps `/` and `?` out of the URL.
    match t.split_once(':') {
        Some((id, rest)) => {
            !id.is_empty()
                && id.bytes().all(|b| b.is_ascii_digit())
                && !rest.is_empty()
                && rest
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
        }
        None => false,
    }
}

fn valid_chat_id(c: &str) -> bool {
    let numeric = c.strip_prefix('-').unwrap_or(c);
    (!numeric.is_empty() && numeric.bytes().all(|b| b.is_ascii_digit()))
        || (c.len() > 2
            && c.starts_with('@')
            && c[1..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_'))
}

impl Telegram {
    pub fn new(c: TelegramConfig, secrets: &dyn Secrets) -> Result<Self, NotifyError> {
        let bad = |m: &str| NotifyError::Config(format!("telegram {}: {m}", c.name));
        let token = secret(
            secrets,
            &c.token_env,
            &format!("telegram {} bot token", c.name),
        )?;
        if !valid_token(&token) {
            // The token itself is never echoed.
            return Err(bad(
                "the bot token does not look like `<number>:<letters and digits>`",
            ));
        }
        if !valid_chat_id(&c.chat_id) {
            return Err(bad(
                "chat_id must be a number (-100... for groups) or @name",
            ));
        }
        let base = c.api_base.trim_end_matches('/');
        if !(base.starts_with("https://")
            || base.starts_with("http://127.0.0.1")
            || base.starts_with("http://localhost"))
        {
            return Err(bad(
                "api_base must be https:// (http:// only to this machine)",
            ));
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(c.timeout_secs.max(1)))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("rust-soc/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| NotifyError::Config(e.to_string()))?;
        Ok(Self {
            url: format!("{base}/bot{token}/sendMessage"),
            name: c.name,
            chat_id: c.chat_id,
            thread_id: c.thread_id,
            silent: c.silent,
            http,
        })
    }
}

/// The message text for an alert (plain text).
pub fn text(a: &Alert) -> String {
    let ChatText { head, table, tail } = chat::render(a);
    let mut s = head;
    if let Some(t) = table {
        s.push_str("\n\n");
        s.push_str(&t);
    } else {
        s.push('\n');
    }
    s.push_str(&tail);
    // A log line could name a real user (`@alice`) and make the bot mention
    // them. A zero-width space after `@` keeps the text and ends the mention.
    chat::truncate(&s.replace('@', "@\u{200B}"), MAX_CHARS)
}

#[async_trait]
impl Notifier for Telegram {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "telegram"
    }

    async fn send(&self, alert: &Alert) -> Result<(), NotifyError> {
        let mut body = json!({
            "chat_id": self.chat_id,
            "text": text(alert),
            "link_preview_options": { "is_disabled": true },
            "disable_notification": self.silent,
        });
        if let Some(t) = self.thread_id {
            body["message_thread_id"] = json!(t);
        }
        // Errors never include the URL: it holds the bot token.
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
                NotifyError::Transient(format!("telegram {}: {kind}", self.name))
            })?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        // `{"ok":false,"error_code":400,"description":"Bad Request: chat not found"}`
        let v: Value = resp.json().await.unwrap_or(Value::Null);
        let description = v["description"].as_str().unwrap_or("");
        let description = chat::truncate(&chat::clean(description), 120);
        Err(classify(
            status,
            format!(
                "telegram {}: Telegram answered {status} {description}",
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

    const TOKEN: &str = "123456:ABC-def_GHI";

    #[test]
    fn token_and_chat_checks() {
        assert!(valid_token(TOKEN));
        for t in [
            "", "abc", "12:", ":abc", "12:a/b", "12:a?b", "x:abc", "12:a b",
        ] {
            assert!(!valid_token(t), "{t}");
        }
        for c in ["123", "-1001234567890", "@soc_alerts"] {
            assert!(valid_chat_id(c), "{c}");
        }
        for c in ["", "-", "@", "soc", "12a", "@a b", "@a/b"] {
            assert!(!valid_chat_id(c), "{c}");
        }
    }

    #[test]
    fn text_is_plain_and_bounded() {
        let mut a = sample_alert();
        a.description = Some("<b>bold</b> *x* [l](http://e)".repeat(500));
        let t = text(&a);
        assert!(t.chars().count() <= MAX_CHARS);
        assert!(t.starts_with("[HIGH] Failed console logins"));
        // Nothing is escaped or rewritten: no parse_mode means no markup.
        assert!(t.contains("<b>bold</b>"));
    }

    #[test]
    fn mentions_in_log_text_are_broken() {
        let mut a = sample_alert();
        a.rows[0][0] = "@alice @bob".into();
        let t = text(&a);
        assert!(!t.contains("@alice") && !t.contains("@bob"), "{t}");
        assert!(t.contains("@\u{200B}alice"), "{t}");
    }

    type Seen = Arc<Mutex<Vec<(String, Value)>>>;

    async fn receiver(status: StatusCode) -> (String, Seen) {
        let seen: Seen = Arc::default();
        let s2 = seen.clone();
        let app = axum::Router::new().route(
            "/bot{tok}/sendMessage",
            post(
                move |axum::extract::Path(tok): axum::extract::Path<String>,
                      axum::Json(v): axum::Json<Value>| {
                    let s = s2.clone();
                    async move {
                        s.lock().unwrap().push((tok, v));
                        (
                            status,
                            axum::Json(json!({"ok": status.is_success(),
                                "description": "Bad Request: chat not found"})),
                        )
                    }
                },
            ),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (base, seen)
    }

    fn mk(var: &str, base: &str, chat_id: &str) -> Result<Telegram, NotifyError> {
        // SAFETY: test-only variable names, one per test.
        unsafe { std::env::set_var(var, TOKEN) };
        Telegram::new(
            TelegramConfig {
                name: "t".into(),
                token_env: var.into(),
                chat_id: chat_id.into(),
                thread_id: Some(7),
                silent: true,
                api_base: base.into(),
                timeout_secs: 5,
            },
            &soc_secrets::EnvSecrets,
        )
    }

    #[test]
    fn config_rejects_bad_settings() {
        assert!(mk("SOC_TEST_TG_A", "https://api.telegram.org", "oops").is_err());
        assert!(mk("SOC_TEST_TG_A", "http://evil.example", "-100").is_err());
        assert!(mk("SOC_TEST_TG_A", "https://api.telegram.org/", "-100").is_ok());
    }

    #[tokio::test]
    async fn sends_message_to_the_chat() {
        let (base, seen) = receiver(StatusCode::OK).await;
        let t = mk("SOC_TEST_TG_OK", &base, "-100123").unwrap();
        t.send(&sample_alert()).await.unwrap();
        let (tok, v) = seen.lock().unwrap().remove(0);
        assert_eq!(tok, TOKEN);
        assert_eq!(v["chat_id"], "-100123");
        assert_eq!(v["message_thread_id"], 7);
        assert_eq!(v["disable_notification"], true);
        assert!(v.get("parse_mode").is_none());
        assert!(v["text"].as_str().unwrap().contains("198.51.100.20"));
    }

    #[tokio::test]
    async fn status_decides_retry_and_token_stays_secret() {
        for (status, transient) in [
            (StatusCode::BAD_GATEWAY, true),
            (StatusCode::TOO_MANY_REQUESTS, true),
            (StatusCode::BAD_REQUEST, false),
            (StatusCode::UNAUTHORIZED, false),
        ] {
            let (base, _) = receiver(status).await;
            let t = mk("SOC_TEST_TG_ST", &base, "-100123").unwrap();
            let e = t.send(&sample_alert()).await.unwrap_err();
            assert_eq!(
                matches!(e, NotifyError::Transient(_)),
                transient,
                "{status}"
            );
            let m = e.to_string();
            assert!(!m.contains("ABC-def") && !m.contains("127.0.0.1"), "{m}");
        }
        // The description from Telegram helps with a wrong chat id.
        let (base, _) = receiver(StatusCode::BAD_REQUEST).await;
        let e = mk("SOC_TEST_TG_ST", &base, "-100123")
            .unwrap()
            .send(&sample_alert())
            .await
            .unwrap_err();
        assert!(e.to_string().contains("chat not found"), "{e}");
    }
}
