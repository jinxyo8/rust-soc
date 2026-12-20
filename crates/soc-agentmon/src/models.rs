//! Model API domains (ADR 0047): connections to them are model calls.
//!
//! The list holds the public APIs of the common model providers. Amazon
//! Bedrock and Google Vertex AI endpoints are added only with `[agents]
//! bedrock` and `vertex_ai`, which also turn on the cloud audit parts that
//! use them; `[agents] model_domains` adds more (`domain` or
//! `domain=provider`). A domain covers its subdomains.

/// Built-in model API domains and their provider.
pub const MODEL_DOMAINS: &[(&str, &str)] = &[
    ("api.anthropic.com", "anthropic"),
    ("api.openai.com", "openai"),
    ("api.deepseek.com", "deepseek"),
    ("generativelanguage.googleapis.com", "google"),
    ("api.mistral.ai", "mistral"),
    ("api.x.ai", "xai"),
    ("api.groq.com", "groq"),
    ("openrouter.ai", "openrouter"),
    ("api.together.xyz", "together"),
    ("api.cohere.com", "cohere"),
    ("api.cohere.ai", "cohere"),
    ("api.perplexity.ai", "perplexity"),
    ("api.fireworks.ai", "fireworks"),
    ("dashscope.aliyuncs.com", "alibaba"),
    ("dashscope-intl.aliyuncs.com", "alibaba"),
    ("api.moonshot.cn", "moonshot"),
    ("api.moonshot.ai", "moonshot"),
    ("open.bigmodel.cn", "zhipu"),
    ("api.minimax.chat", "minimax"),
    ("ark.cn-beijing.volces.com", "volcengine"),
    ("api-inference.huggingface.co", "huggingface"),
];

/// The model API list in use.
#[derive(Debug, Clone, Default)]
pub struct ModelDomains {
    entries: Vec<(String, String)>,
    bedrock: bool,
    vertex: bool,
}

impl ModelDomains {
    pub fn new(extra: &[String], bedrock: bool, vertex: bool) -> Self {
        let mut entries: Vec<(String, String)> = MODEL_DOMAINS
            .iter()
            .map(|(d, p)| (d.to_string(), p.to_string()))
            .collect();
        for x in extra {
            let (d, p) = x.split_once('=').unwrap_or((x, "other"));
            let d = d.trim().trim_start_matches("*.").to_lowercase();
            if !d.is_empty() {
                entries.push((d, p.trim().to_lowercase()));
            }
        }
        Self {
            entries,
            bedrock,
            vertex,
        }
    }

    /// The provider whose API `domain` is.
    pub fn provider(&self, domain: &str) -> Option<String> {
        let d = domain.trim().trim_end_matches('.').to_lowercase();
        if d.is_empty() {
            return None;
        }
        let covered = |e: &str| d == e || d.ends_with(&format!(".{e}"));
        if let Some((_, p)) = self.entries.iter().find(|(e, _)| covered(e)) {
            return Some(p.clone());
        }
        // bedrock-runtime.us-east-1.amazonaws.com, bedrock-agent-runtime...
        if self.bedrock && d.starts_with("bedrock") && d.ends_with(".amazonaws.com") {
            return Some("aws-bedrock".into());
        }
        // us-central1-aiplatform.googleapis.com, aiplatform.googleapis.com
        if self.vertex
            && (d == "aiplatform.googleapis.com" || d.ends_with("-aiplatform.googleapis.com"))
        {
            return Some("vertex-ai".into());
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn providers_by_domain() {
        let m = ModelDomains::new(&["llm.corp.example=internal".into()], false, false);
        assert_eq!(
            m.provider("api.anthropic.com").as_deref(),
            Some("anthropic")
        );
        assert_eq!(m.provider("API.OpenAI.com.").as_deref(), Some("openai"));
        assert_eq!(
            m.provider("eu.llm.corp.example").as_deref(),
            Some("internal")
        );
        assert_eq!(m.provider("anthropic.com"), None);
        assert_eq!(m.provider("evilapi.anthropic.com.attacker.net"), None);
        assert_eq!(
            m.provider("bedrock-runtime.us-east-1.amazonaws.com"),
            None,
            "flag off"
        );
        let m = ModelDomains::new(&[], true, true);
        assert_eq!(
            m.provider("bedrock-runtime.us-east-1.amazonaws.com")
                .as_deref(),
            Some("aws-bedrock")
        );
        assert_eq!(
            m.provider("us-central1-aiplatform.googleapis.com")
                .as_deref(),
            Some("vertex-ai")
        );
        assert_eq!(m.provider("s3.amazonaws.com"), None);
    }
}
