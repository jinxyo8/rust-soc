//! AI ask mode: a question in English or Chinese becomes SQL that the
//! analyst sees, can edit, and then runs.
//!
//! Flow:
//! 1. Mask identifiers in the question (IPs, emails, account ids) when
//!    masking is on, so they never reach an outside provider.
//! 2. Send the question with the field catalogue and example
//!    question-to-SQL pairs to an [`LlmProvider`].
//! 3. Extract the SQL, put the masked values back, and check it with
//!    `soc-query` (parse and plan only). On a failed check, ask once more
//!    with the error.
//! 4. Return the SQL. Nothing runs here; saved searches store this SQL,
//!    never the question.
//!
//! Every request is recorded through [`AiAudit`].

pub mod examples;
pub mod mask;
pub mod openai;

use std::sync::Arc;

use async_trait::async_trait;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use soc_query::{CheckedQuery, QueryEngine, QueryError, QueryFrontend};

pub use openai::{OpenAiCompatible, OpenAiConfig};

/// AI errors.
#[derive(Debug, thiserror::Error)]
pub enum AiError {
    #[error("AI provider error: {0}")]
    Provider(String),
    #[error("AI did not return SQL")]
    NoSql,
    #[error("AI SQL failed checks: {0}")]
    Invalid(QueryError),
}

pub type Result<T> = std::result::Result<T, AiError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    System,
    User,
    Assistant,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub role: Role,
    pub content: String,
}

/// A chat request.
#[derive(Debug, Clone, Default)]
pub struct Prompt {
    pub messages: Vec<Message>,
    pub temperature: f32,
}

/// A language model. DeepSeek, proxy APIs, vLLM and Ollama all go through
/// [`OpenAiCompatible`]; others implement this trait.
#[async_trait]
pub trait LlmProvider: Send + Sync {
    /// Short name for the audit log.
    fn name(&self) -> String;
    /// True when requests leave the network (masking applies).
    fn is_external(&self) -> bool {
        true
    }
    async fn complete(&self, req: Prompt) -> Result<String>;
}

/// One audit record per AI request.
#[derive(Debug, Clone, Serialize)]
pub struct AiAuditEntry {
    pub time: String,
    pub user: Option<String>,
    pub provider: String,
    /// The question as sent (masked when masking is on).
    pub question_sent: String,
    pub masked: bool,
    pub sql: Option<String>,
    pub error: Option<String>,
}

pub trait AiAudit: Send + Sync {
    fn record(&self, entry: AiAuditEntry);
}

/// Audit sink that drops records (tests).
pub struct NoAudit;
impl AiAudit for NoAudit {
    fn record(&self, _: AiAuditEntry) {}
}

/// Ask mode settings.
#[derive(Debug, Clone)]
pub struct AskOptions {
    /// Mask IPs, emails and account ids before sending to an external model.
    pub mask_fields: bool,
    /// Retries with the check error when the first SQL fails.
    pub repair_attempts: usize,
}

impl Default for AskOptions {
    fn default() -> Self {
        Self {
            mask_fields: true,
            repair_attempts: 1,
        }
    }
}

/// What the analyst gets back.
#[derive(Debug, Clone, Serialize)]
pub struct AskResult {
    pub question: String,
    pub sql: String,
    pub query: CheckedQuery,
}

/// Question-to-SQL frontend.
pub struct AskMode {
    provider: Arc<dyn LlmProvider>,
    audit: Arc<dyn AiAudit>,
    opts: AskOptions,
}

impl AskMode {
    pub fn new(provider: Arc<dyn LlmProvider>, audit: Arc<dyn AiAudit>, opts: AskOptions) -> Self {
        Self {
            provider,
            audit,
            opts,
        }
    }

    /// Builds the chat messages for a question.
    pub fn build_prompt(&self, question: &str, engine: &QueryEngine) -> Prompt {
        let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ");
        let max_days = engine.limits().max_range.as_secs() / 86_400;
        let catalog = engine.catalog();
        let full_text = catalog.has_function("matches_term");
        let search_rule = if full_text {
            "- To find a word or phrase in `message` or `raw_data`, use \
             matches_term(lower(message), 'word') with the word in lowercase: it matches whole words \
             and uses the full-text index. Use ILIKE '%text%' only for part of a word. \
             Compare other strings exactly."
        } else {
            "- Compare strings exactly unless the question asks for a partial match (then use ILIKE)."
        };
        let mut functions = String::new();
        if !catalog.functions().is_empty() {
            functions.push_str("\n\nFunctions besides DataFusion's:\n");
            for f in catalog.functions() {
                functions.push_str(&format!("- {}\n", f.usage));
            }
        }
        let system = format!(
            "You write SQL for a security log search engine (Apache DataFusion dialect).\n\
             Rules:\n\
             - Return exactly one SELECT statement in a ```sql block, and nothing else.\n\
             - Use only the table and columns below. Never modify data.\n\
             - Always filter on the `time` column with a lower bound, e.g. \
               time > now() - INTERVAL '1 day'. If the question gives no period, use the last 24 hours. \
               The range may not exceed {max_days} days.\n\
             {search_rule}\n\
             - Tokens like IP_1, EMAIL_1, ACCOUNT_1 are masked values: copy them verbatim as string literals.\n\
             - Questions may be in English or Chinese; column names stay in English.\n\
             - The current time is {now} (UTC).\n\n\
             Schema:\n{}{functions}",
            catalog.ddl()
        );
        let mut messages = vec![Message {
            role: Role::System,
            content: system,
        }];
        for ex in examples::EXAMPLES {
            messages.push(Message {
                role: Role::User,
                content: ex.question.to_string(),
            });
            messages.push(Message {
                role: Role::Assistant,
                content: format!("```sql\n{}\n```", ex.sql(full_text)),
            });
        }
        messages.push(Message {
            role: Role::User,
            content: question.to_string(),
        });
        Prompt {
            messages,
            temperature: 0.0,
        }
    }

    /// Turns a question into checked SQL. `user` is recorded in the audit log.
    pub async fn ask(
        &self,
        question: &str,
        engine: &QueryEngine,
        user: Option<&str>,
    ) -> Result<AskResult> {
        let masking = self.opts.mask_fields && self.provider.is_external();
        let (sent, masks) = if masking {
            mask::mask(question)
        } else {
            (question.to_string(), mask::Masks::default())
        };
        let mut prompt = self.build_prompt(&sent, engine);
        let mut last_err = AiError::NoSql;
        let mut sql_out = None;
        for attempt in 0..=self.opts.repair_attempts {
            let reply = match self.provider.complete(prompt.clone()).await {
                Ok(r) => r,
                Err(e) => {
                    last_err = e;
                    break;
                }
            };
            let Some(sql) = extract_sql(&reply) else {
                last_err = AiError::NoSql;
                continue;
            };
            let sql = masks.unmask(&sql);
            match engine.check(&sql).await {
                Ok(checked) => {
                    sql_out = Some((sql, checked));
                    break;
                }
                Err(e) => {
                    tracing::debug!(attempt, error = %e, "AI SQL failed checks");
                    prompt.messages.push(Message {
                        role: Role::Assistant,
                        content: reply,
                    });
                    prompt.messages.push(Message {
                        role: Role::User,
                        content: format!(
                            "That SQL failed the check: {e}. Return a corrected query."
                        ),
                    });
                    last_err = AiError::Invalid(e);
                }
            }
        }
        self.audit.record(AiAuditEntry {
            time: Utc::now().to_rfc3339(),
            user: user.map(str::to_string),
            provider: self.provider.name(),
            question_sent: sent,
            masked: masking,
            sql: sql_out.as_ref().map(|(s, _)| s.clone()),
            error: sql_out.is_none().then(|| last_err.to_string()),
        });
        match sql_out {
            Some((sql, query)) => Ok(AskResult {
                question: question.to_string(),
                sql,
                query,
            }),
            None => Err(last_err),
        }
    }
}

#[async_trait]
impl QueryFrontend for AskMode {
    fn name(&self) -> &'static str {
        "ask"
    }
    async fn to_sql(&self, input: &str, engine: &QueryEngine) -> soc_query::Result<CheckedQuery> {
        self.ask(input, engine, None)
            .await
            .map(|r| r.query)
            .map_err(|e| QueryError::Frontend(e.to_string()))
    }
}

/// Pulls SQL out of a model reply: a ```sql block, any ``` block, or the
/// reply itself when it starts with SELECT or WITH.
pub fn extract_sql(reply: &str) -> Option<String> {
    let fenced = |tag: &str| {
        let start = reply.find(tag)? + tag.len();
        let rest = &reply[start..];
        let end = rest.find("```")?;
        Some(rest[..end].trim().to_string())
    };
    let sql = fenced("```sql")
        .or_else(|| fenced("```SQL"))
        .or_else(|| fenced("```"))
        .or_else(|| {
            let t = reply.trim();
            let up = t.to_ascii_uppercase();
            (up.starts_with("SELECT") || up.starts_with("WITH")).then(|| t.to_string())
        })?;
    let sql = sql.trim().trim_end_matches(';').trim().to_string();
    (!sql.is_empty()).then_some(sql)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// Replies with canned answers in order and records prompts.
    struct Scripted {
        replies: Mutex<Vec<String>>,
        seen: Mutex<Vec<Prompt>>,
    }

    #[async_trait]
    impl LlmProvider for Scripted {
        fn name(&self) -> String {
            "scripted".into()
        }
        async fn complete(&self, req: Prompt) -> Result<String> {
            self.seen.lock().unwrap().push(req);
            let mut r = self.replies.lock().unwrap();
            if r.is_empty() {
                return Err(AiError::Provider("no more replies".into()));
            }
            Ok(r.remove(0))
        }
    }

    #[derive(Default)]
    struct Recorder(Mutex<Vec<AiAuditEntry>>);
    impl AiAudit for Recorder {
        fn record(&self, e: AiAuditEntry) {
            self.0.lock().unwrap().push(e);
        }
    }

    async fn engine() -> (QueryEngine, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(soc_store::local::LocalStore::new(dir.path()));
        use soc_store::Store;
        store.init().await.unwrap();
        (QueryEngine::new(store, Default::default()), dir)
    }

    fn scripted(replies: &[&str]) -> Arc<Scripted> {
        Arc::new(Scripted {
            replies: Mutex::new(replies.iter().map(|s| s.to_string()).collect()),
            seen: Mutex::new(vec![]),
        })
    }

    #[test]
    fn extracts_sql() {
        assert_eq!(
            extract_sql("Here:\n```sql\nSELECT 1;\n```\nDone").as_deref(),
            Some("SELECT 1")
        );
        assert_eq!(extract_sql("select 2").as_deref(), Some("select 2"));
        assert_eq!(extract_sql("I don't know"), None);
    }

    #[tokio::test]
    async fn masks_question_and_restores_sql() {
        let (engine, _d) = engine().await;
        let llm = scripted(&[
            "```sql\nSELECT * FROM events WHERE src_endpoint_ip = 'IP_1' AND time > now() - INTERVAL '1 day'\n```",
        ]);
        let audit = Arc::new(Recorder::default());
        let ask = AskMode::new(llm.clone(), audit.clone(), AskOptions::default());
        let r = ask
            .ask("what did 203.0.113.5 do today?", &engine, Some("analyst"))
            .await
            .unwrap();
        assert!(r.sql.contains("'203.0.113.5'"));
        let sent = &llm.seen.lock().unwrap()[0];
        let last = &sent.messages.last().unwrap().content;
        assert!(last.contains("IP_1") && !last.contains("203.0.113.5"));
        let a = &audit.0.lock().unwrap()[0];
        assert!(a.masked && !a.question_sent.contains("203.0.113.5"));
        assert_eq!(a.user.as_deref(), Some("analyst"));
    }

    #[tokio::test]
    async fn repairs_once_after_failed_check() {
        let (engine, _d) = engine().await;
        let llm = scripted(&[
            "```sql\nSELECT count(*) FROM events\n```",
            "```sql\nSELECT count(*) FROM events WHERE time > now() - INTERVAL '1 day'\n```",
        ]);
        let ask = AskMode::new(llm.clone(), Arc::new(NoAudit), AskOptions::default());
        let r = ask
            .ask("how many events today", &engine, None)
            .await
            .unwrap();
        assert!(r.sql.contains("INTERVAL"));
        let second = &llm.seen.lock().unwrap()[1];
        assert!(
            second
                .messages
                .last()
                .unwrap()
                .content
                .contains("time range")
        );
    }

    #[tokio::test]
    async fn rejects_writes_from_the_model() {
        let (engine, _d) = engine().await;
        let llm = scripted(&[
            "```sql\nDROP TABLE events\n```",
            "```sql\nDELETE FROM events\n```",
        ]);
        let audit = Arc::new(Recorder::default());
        let ask = AskMode::new(llm, audit.clone(), AskOptions::default());
        let err = ask
            .ask("delete everything", &engine, None)
            .await
            .unwrap_err();
        assert!(matches!(err, AiError::Invalid(QueryError::NotReadOnly)));
        assert!(audit.0.lock().unwrap()[0].error.is_some());
    }

    #[tokio::test]
    async fn prompt_carries_catalogue_and_examples() {
        let (engine, _d) = engine().await;
        let ask = AskMode::new(scripted(&[]), Arc::new(NoAudit), AskOptions::default());
        let p = ask.build_prompt("本周谁创建了访问密钥？", &engine);
        assert!(p.messages[0].content.contains("api_operation"));
        assert!(p.messages.len() > 3);
        assert_eq!(p.messages.last().unwrap().content, "本周谁创建了访问密钥？");
    }

    #[tokio::test]
    async fn prompt_prefers_full_text_search_when_available() {
        let (engine, _d) = engine().await;
        let ask = AskMode::new(scripted(&[]), Arc::new(NoAudit), AskOptions::default());
        let p = ask.build_prompt("logs mentioning segfault", &engine);
        let all: String = p.messages.iter().map(|m| m.content.as_str()).collect();
        assert!(
            p.messages[0]
                .content
                .contains("matches_term(lower(message), 'word')")
        );
        assert!(all.contains("matches_term(lower(message), 'segfault')"));
        assert!(!all.contains("ILIKE '%segfault%'"));
        // Every example still passes the checks on this backend.
        for ex in examples::EXAMPLES {
            for full_text in [false, true] {
                engine
                    .check(ex.sql(full_text))
                    .await
                    .unwrap_or_else(|e| panic!("{}: {e}", ex.question));
            }
        }
    }

    #[tokio::test]
    async fn repairs_unsupported_function() {
        let (engine, _d) = engine().await;
        let llm = scripted(&[
            "```sql\nSELECT * FROM events WHERE matches(message, 'error') AND time > now() - INTERVAL '1 day'\n```",
            "```sql\nSELECT * FROM events WHERE matches_term(lower(message), 'error') AND time > now() - INTERVAL '1 day'\n```",
        ]);
        let ask = AskMode::new(llm.clone(), Arc::new(NoAudit), AskOptions::default());
        let r = ask.ask("errors today", &engine, None).await.unwrap();
        assert!(r.sql.contains("matches_term"));
        let second = &llm.seen.lock().unwrap()[1];
        let last = &second.messages.last().unwrap().content;
        assert!(
            last.contains("`matches` is not available on the local"),
            "{last}"
        );
    }
}
