//! OpenAI-compatible chat completions: DeepSeek, proxy APIs, vLLM, Ollama.

use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::{AiError, LlmProvider, Message, Prompt, Result};

#[derive(Debug, Clone)]
pub struct OpenAiConfig {
    /// For example `https://api.deepseek.com/v1` or `http://localhost:11434/v1`.
    pub base_url: String,
    pub model: String,
    pub api_key: Option<String>,
    pub timeout: Duration,
    /// Set false for a model on your own network; masking is then skipped.
    pub external: bool,
}

pub struct OpenAiCompatible {
    cfg: OpenAiConfig,
    http: reqwest::Client,
}

impl OpenAiCompatible {
    pub fn new(cfg: OpenAiConfig) -> Result<Self> {
        // Proxies and gateways behind a CDN often refuse requests with no
        // User-Agent, which reqwest does not send by default.
        let http = reqwest::Client::builder()
            .user_agent(concat!("rust-soc/", env!("CARGO_PKG_VERSION")))
            .timeout(cfg.timeout)
            .build()
            .map_err(|e| AiError::Provider(e.to_string()))?;
        Ok(Self { cfg, http })
    }
}

#[derive(Serialize)]
struct ChatRequest<'a> {
    model: &'a str,
    messages: &'a [Message],
    temperature: f32,
    stream: bool,
}

#[derive(Deserialize)]
struct ChatResponse {
    choices: Vec<Choice>,
}

#[derive(Deserialize)]
struct Choice {
    message: ChoiceMessage,
}

#[derive(Deserialize)]
struct ChoiceMessage {
    /// A string, or (from some proxies) a list of parts such as
    /// `{"type": "text", "text": "..."}`.
    content: Option<serde_json::Value>,
}

/// The reply's text: a string as is, or the text parts of a list joined.
fn content_text(v: &serde_json::Value) -> Option<String> {
    match v {
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Array(parts) => {
            // Only text parts: a reasoning or tool part may also carry a
            // `text` field, and it is not the answer.
            let text: String = parts
                .iter()
                .filter_map(|p| {
                    p.as_str().or_else(|| {
                        let kind = p.get("type").and_then(|t| t.as_str());
                        matches!(kind, None | Some("text" | "output_text"))
                            .then(|| p.get("text")?.as_str())?
                    })
                })
                .collect();
            Some(text)
        }
        _ => None,
    }
    .filter(|t| !t.trim().is_empty())
}

#[async_trait]
impl LlmProvider for OpenAiCompatible {
    fn name(&self) -> String {
        format!("openai-compatible:{}", self.cfg.model)
    }

    fn is_external(&self) -> bool {
        self.cfg.external
    }

    async fn complete(&self, req: Prompt) -> Result<String> {
        let url = format!(
            "{}/chat/completions",
            self.cfg.base_url.trim_end_matches('/')
        );
        // Credentials in log text never go to an outside provider; masking
        // (which can be turned off) only covers IPs, emails and accounts.
        let messages: Vec<Message> = if self.cfg.external {
            req.messages
                .iter()
                .map(|m| Message {
                    role: m.role,
                    content: soc_secrets::redact(&m.content).into_owned(),
                })
                .collect()
        } else {
            req.messages
        };
        let body = ChatRequest {
            model: &self.cfg.model,
            messages: &messages,
            temperature: req.temperature,
            stream: false,
        };
        let mut r = self.http.post(url).json(&body);
        if let Some(k) = &self.cfg.api_key {
            r = r.bearer_auth(k);
        }
        let resp = r
            .send()
            .await
            .map_err(|e| AiError::Provider(e.to_string()))?;
        let status = resp.status();
        if !status.is_success() {
            let text = read_capped(resp, 64 * 1024).await.unwrap_or_default();
            return Err(AiError::Provider(format!(
                "status {status}: {}",
                text.chars().take(300).collect::<String>()
            )));
        }
        let text = read_capped(resp, MAX_RESPONSE_BYTES).await?;
        let start = || text.chars().take(300).collect::<String>();
        let parsed: ChatResponse = serde_json::from_str(&text).map_err(|e| {
            AiError::Provider(format!(
                "not an OpenAI-compatible chat response ({e}): {}",
                start()
            ))
        })?;
        parsed
            .choices
            .into_iter()
            .next()
            .and_then(|c| c.message.content.as_ref().and_then(content_text))
            .ok_or_else(|| AiError::Provider(format!("no text in the response: {}", start())))
    }
}

/// Bytes of a provider response read at most. A reply the investigator
/// would refuse (64 KiB) fits several times over with its JSON wrapping;
/// a provider that keeps sending is cut off instead of filling memory.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

/// The body as text, refused once it passes `max` bytes.
async fn read_capped(mut resp: reqwest::Response, max: usize) -> Result<String> {
    if resp.content_length().is_some_and(|n| n > max as u64) {
        return Err(AiError::Provider(format!(
            "the response is larger than {} KiB",
            max / 1024
        )));
    }
    let mut body: Vec<u8> = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| AiError::Provider(format!("bad response: {e}")))?
    {
        if body.len() + chunk.len() > max {
            return Err(AiError::Provider(format!(
                "the response is larger than {} KiB",
                max / 1024
            )));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8_lossy(&body).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Serves one response: a 200 with `body_len` bytes and no length.
    async fn server(body_len: usize) -> String {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = vec![0u8; 64 * 1024];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\nconnection: close\r\n\r\n")
                .await;
            let chunk = vec![b' '; 64 * 1024];
            let mut sent = 0;
            while sent < body_len {
                if s.write_all(&chunk).await.is_err() {
                    return;
                }
                sent += chunk.len();
            }
        });
        format!("http://{addr}/v1")
    }

    #[tokio::test]
    async fn an_endless_response_is_cut_off() {
        let p = OpenAiCompatible::new(OpenAiConfig {
            base_url: server(8 * 1024 * 1024).await,
            model: "m".into(),
            api_key: None,
            timeout: Duration::from_secs(10),
            external: false,
        })
        .unwrap();
        let err = p
            .complete(Prompt {
                messages: vec![],
                temperature: 0.0,
            })
            .await
            .unwrap_err();
        assert!(err.to_string().contains("larger than 1024 KiB"), "{err}");
    }

    /// Answers one chat request and hands back the request it read.
    async fn recording_server() -> (String, tokio::sync::oneshot::Receiver<String>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut got = Vec::new();
            let mut buf = vec![0u8; 64 * 1024];
            // Read the head, then the body up to its content-length.
            loop {
                let n = s.read(&mut buf).await.unwrap();
                got.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&got).to_string();
                if let Some(i) = text.find("\r\n\r\n") {
                    let len: usize = text[..i]
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse().ok())?
                        })
                        .unwrap_or(0);
                    if got.len() >= i + 4 + len {
                        let _ = tx.send(text[i + 4..].to_string());
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            let body = r#"{"choices":[{"message":{"content":"ok"}}]}"#;
            let _ = s
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await;
        });
        (format!("http://{addr}/v1"), rx)
    }

    async fn sent(external: bool, text: &str) -> String {
        let (base_url, rx) = recording_server().await;
        let p = OpenAiCompatible::new(OpenAiConfig {
            base_url,
            model: "m".into(),
            api_key: None,
            timeout: Duration::from_secs(10),
            external,
        })
        .unwrap();
        let reply = p
            .complete(Prompt {
                messages: vec![Message {
                    role: crate::Role::User,
                    content: text.into(),
                }],
                temperature: 0.0,
            })
            .await
            .unwrap();
        assert_eq!(reply, "ok");
        rx.await.unwrap()
    }

    #[tokio::test]
    async fn canary_secrets_never_reach_an_outside_provider() {
        let log = "Accepted for bob: mysql --password=Canary-Pw-1x; \
                   Authorization: Bearer CanaryBearer2xxxxxxxxxx; key AKIACANARY0000000003";
        let out = sent(true, log).await;
        assert!(!out.contains("Canary"), "{out}");
        assert!(!out.contains("CANARY"), "{out}");
        assert!(out.contains("[REDACTED]"), "{out}");
        assert!(out.contains("Accepted for bob"), "{out}");
        // A model on your own network gets the text as it is.
        let out = sent(false, log).await;
        assert!(out.contains("Canary-Pw-1x"), "{out}");
    }
}
