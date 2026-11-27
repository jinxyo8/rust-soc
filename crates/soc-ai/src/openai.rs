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
        let http = reqwest::Client::builder()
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
    content: Option<String>,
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
        let body = ChatRequest {
            model: &self.cfg.model,
            messages: &req.messages,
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
            let text = resp.text().await.unwrap_or_default();
            return Err(AiError::Provider(format!(
                "status {status}: {}",
                text.chars().take(300).collect::<String>()
            )));
        }
        let parsed: ChatResponse = resp
            .json()
            .await
            .map_err(|e| AiError::Provider(format!("bad response: {e}")))?;
        parsed
            .choices
            .into_iter()
            .next()
            .and_then(|c| c.message.content)
            .ok_or_else(|| AiError::Provider("empty response".into()))
    }
}
