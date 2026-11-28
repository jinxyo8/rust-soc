//! AI investigation agent.
//!
//! Given a brief (an alert or a case, as text), the agent works like an
//! analyst at the search page: it asks one question of the logs at a time,
//! reads a small sample of the answer, and decides what to look at next.
//! When it has enough, or runs out of steps, it writes a summary with a
//! suggested verdict and next steps.
//!
//! What keeps it safe:
//! - Every query is a pipe or SQL that goes through the same checks as the
//!   search page (`QueryEngine`): read-only, a bounded time range, row limits.
//! - The model sees at most [`Options::sample_rows`] rows per query, and with
//!   masking on, IPs, emails and account ids are replaced by placeholders that
//!   stay the same for the whole conversation. Placeholders in the model's
//!   queries are put back before they run.
//! - The agent only reads and reports. It never changes an alert or a case;
//!   the analyst decides.
//!
//! The protocol is plain JSON in the model's reply, so it works with any
//! OpenAI-compatible provider, with or without tool calling.

use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use soc_ai::mask::Masker;
use soc_ai::{AiAudit, AiAuditEntry, LlmProvider, Message, Prompt, Role};
use soc_pipes::PipeFrontend;
use soc_query::{QueryEngine, QueryOutput};

#[cfg(test)]
mod tests;

#[derive(Debug, Clone)]
pub struct Options {
    /// Queries the agent may run.
    pub max_steps: usize,
    /// Rows of each result shown to the model.
    pub sample_rows: usize,
    /// Characters of each cell shown to the model.
    pub max_cell: usize,
    /// Mask identifiers when the provider is external.
    pub mask_fields: bool,
    /// Characters of one result shown to the model, all rows together. The
    /// whole conversation is sent on every turn, so this bounds its size.
    pub max_observation: usize,
    /// Investigations running at once, across all users.
    pub max_concurrent: usize,
    /// Investigations one user may start per hour.
    pub per_user_per_hour: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            max_steps: 6,
            sample_rows: 20,
            max_cell: 200,
            mask_fields: true,
            max_observation: 12_000,
            max_concurrent: 2,
            per_user_per_hour: 20,
        }
    }
}

/// Columns left out of samples when a result has others: they are long and
/// mostly repeat the mapped columns.
const BULKY: &[&str] = &["raw_data", "unmapped"];

/// Why an investigation could not start now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Busy {
    /// `max_concurrent` investigations are running.
    Full,
    /// The user started `per_user_per_hour` in the last hour.
    UserLimit { limit: usize },
}

impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Busy::Full => write!(
                f,
                "other AI investigations are running; try again in a minute"
            ),
            Busy::UserLimit { limit } => write!(
                f,
                "you started {limit} AI investigations in the last hour; try again later"
            ),
        }
    }
}

#[derive(Default)]
struct Usage {
    running: usize,
    started: std::collections::HashMap<String, Vec<DateTime<Utc>>>,
}

/// A slot for one investigation; dropping it frees the slot.
pub struct Admission<'a> {
    usage: &'a std::sync::Mutex<Usage>,
}

impl Drop for Admission<'_> {
    fn drop(&mut self) {
        let mut u = self.usage.lock().expect("usage lock");
        u.running = u.running.saturating_sub(1);
    }
}

/// The model's suggested verdict. Only a suggestion: analysts close alerts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    TruePositive,
    Benign,
    FalsePositive,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

/// One query the agent ran.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Step {
    /// Why the model ran it, as it said (identifiers restored).
    pub reason: String,
    /// `pipe` or `sql`.
    pub language: String,
    /// The query as the model wrote it (identifiers restored).
    pub query: String,
    /// The SQL that ran, when it passed the checks.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sql: Option<String>,
    pub rows: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Investigation {
    pub subject: String,
    pub steps: Vec<Step>,
    pub summary: String,
    pub verdict: Verdict,
    pub confidence: Confidence,
    #[serde(default)]
    pub findings: Vec<String>,
    #[serde(default)]
    pub next_steps: Vec<String>,
    /// False when the agent ran out of steps or the model never finished.
    pub finished: bool,
    pub provider: String,
    pub masked: bool,
    pub started: DateTime<Utc>,
    pub ended: DateTime<Utc>,
}

impl Investigation {
    /// A plain-text report for an alert note or a case comment.
    pub fn report(&self, by: &str) -> String {
        let verdict = match self.verdict {
            Verdict::TruePositive => "true positive / 真实威胁",
            Verdict::Benign => "benign / 正常行为",
            Verdict::FalsePositive => "false positive / 误报",
            Verdict::Unknown => "unknown / 无法判断",
        };
        let confidence = match self.confidence {
            Confidence::Low => "low / 低",
            Confidence::Medium => "medium / 中",
            Confidence::High => "high / 高",
        };
        let mut s = format!(
            "AI investigation / AI 调查 (requested by {by}, {}; suggestion only / 仅供参考)\n\
             Suggested verdict / 建议结论: {verdict} · confidence / 置信度: {confidence}\n\n{}\n",
            self.provider, self.summary
        );
        if !self.findings.is_empty() {
            s.push_str("\nFindings / 发现:\n");
            for f in &self.findings {
                s.push_str(&format!("- {f}\n"));
            }
        }
        if !self.next_steps.is_empty() {
            s.push_str("\nNext steps / 下一步:\n");
            for f in &self.next_steps {
                s.push_str(&format!("- {f}\n"));
            }
        }
        s.push_str("\nQueries / 查询:\n");
        for (i, st) in self.steps.iter().enumerate() {
            let outcome = match &st.error {
                Some(e) => format!("failed: {e}"),
                None => format!("{} rows", st.rows),
            };
            s.push_str(&format!(
                "{}. [{}] {} ({outcome})\n",
                i + 1,
                st.language,
                st.query
            ));
        }
        if !self.finished {
            s.push_str("\nThe agent stopped before finishing / 代理未完成调查。\n");
        }
        // Notes and comments hold up to 10 000 characters.
        if s.chars().count() > 9_900 {
            s = s.chars().take(9_850).collect::<String>() + "\n… (truncated / 已截断)";
        }
        s
    }
}

/// What the model may reply with.
#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Action {
    Query {
        #[serde(default)]
        reason: String,
        pipe: Option<String>,
        sql: Option<String>,
    },
    Finish {
        summary: String,
        verdict: Verdict,
        confidence: Confidence,
        #[serde(default)]
        findings: Vec<String>,
        #[serde(default)]
        next_steps: Vec<String>,
    },
}

/// Runs investigations with one provider.
pub struct Investigator {
    provider: Arc<dyn LlmProvider>,
    audit: Arc<dyn AiAudit>,
    opts: Options,
    usage: std::sync::Mutex<Usage>,
}

impl Investigator {
    pub fn new(provider: Arc<dyn LlmProvider>, audit: Arc<dyn AiAudit>, opts: Options) -> Self {
        Self {
            provider,
            audit,
            opts,
            usage: Default::default(),
        }
    }

    /// Takes a slot for `user`, or says why not. Hold the slot while the
    /// investigation runs. Each model request costs money on paid APIs, so
    /// runs are limited per user and in total.
    pub fn admit(&self, user: &str) -> Result<Admission<'_>, Busy> {
        let mut u = self.usage.lock().expect("usage lock");
        if u.running >= self.opts.max_concurrent.max(1) {
            return Err(Busy::Full);
        }
        let now = Utc::now();
        let limit = self.opts.per_user_per_hour.max(1);
        let started = u.started.entry(user.to_string()).or_default();
        started.retain(|t| now - *t < chrono::Duration::hours(1));
        if started.len() >= limit {
            return Err(Busy::UserLimit { limit });
        }
        started.push(now);
        u.running += 1;
        Ok(Admission { usage: &self.usage })
    }

    fn system_prompt(&self, engine: &QueryEngine) -> String {
        let now = Utc::now().format("%Y-%m-%dT%H:%M:%SZ");
        let max_days = engine.limits().max_range.as_secs() / 86_400;
        let commands: Vec<String> = soc_pipes::COMMANDS
            .iter()
            .map(|(u, d)| format!("  {u}: {d}"))
            .collect();
        format!(
            "You are a SOC analyst investigating a security alert by querying the log store.\n\
             Work step by step: run one query, read the result, decide the next query. Use at most {steps} queries.\n\
             Reply with exactly one JSON object in a ```json block, and nothing else. Either:\n\
             {{\"action\": \"query\", \"reason\": \"what you want to learn\", \"pipe\": \"<piped search>\"}}\n\
             (or \"sql\" instead of \"pipe\" for one SQL SELECT), or, when you know enough:\n\
             {{\"action\": \"finish\", \"summary\": \"what happened, in 3-8 sentences\", \
             \"verdict\": \"true_positive|benign|false_positive|unknown\", \"confidence\": \"low|medium|high\", \
             \"findings\": [\"short facts with evidence\"], \"next_steps\": [\"what the analyst should do\"]}}\n\n\
             Good investigations check: who did it and from where, what else that user or IP did around that time, \
             whether this is new or usual for them, and what happened right after.\n\
             Base the verdict only on what the queries showed; say unknown when the logs do not tell.\n\
             Tokens like IP_1, EMAIL_1, ACCOUNT_1 are masked values: use them verbatim in queries.\n\
             Time ranges may not exceed {max_days} days. The current time is {now} (UTC).\n\n\
             Piped search (preferred): search terms first, then commands after |.\n\
             Search terms: field=value (case-insensitive, * wildcards), field!=value, field>N, bare words, \"phrases\", \
             AND, OR, NOT, earliest=-24h, latest=-1h. Example: \
             user=alice earliest=-7d | stats count by api_operation, src_endpoint_ip | sort -count | head 20\n\
             Commands:\n{}\n\n\
             Fields of the events table:\n{}",
            commands.join("\n"),
            engine.catalog().ddl(),
            steps = self.opts.max_steps,
        )
    }

    /// Investigates `brief`. `subject` names it in the result (for example
    /// the rule name); `user` goes to the audit log.
    pub async fn investigate(
        &self,
        subject: &str,
        brief: &str,
        engine: &QueryEngine,
        user: Option<&str>,
    ) -> Investigation {
        let started = Utc::now();
        let masking = self.opts.mask_fields && self.provider.is_external();
        let mut masker = Masker::default();
        let hide = |t: &str, m: &mut Masker| if masking { m.mask(t) } else { t.to_string() };
        let sent_brief = hide(brief, &mut masker);
        let mut prompt = Prompt {
            messages: vec![
                Message {
                    role: Role::System,
                    content: self.system_prompt(engine),
                },
                Message {
                    role: Role::User,
                    content: format!("Investigate this.\n\n{sent_brief}"),
                },
            ],
            temperature: 0.0,
        };
        let mut steps: Vec<Step> = Vec::new();
        let mut result = None;
        let mut error = None;
        let mut bad_replies = 0;
        // Steps, then one more turn to finish.
        while result.is_none() {
            let reply = match self.provider.complete(prompt.clone()).await {
                Ok(r) => r,
                Err(e) => {
                    error = Some(e.to_string());
                    break;
                }
            };
            prompt.messages.push(Message {
                role: Role::Assistant,
                content: reply.clone(),
            });
            let out_of_steps = steps.len() >= self.opts.max_steps;
            let next = match parse_action(&reply) {
                Some(Action::Finish {
                    summary,
                    verdict,
                    confidence,
                    findings,
                    next_steps,
                }) => {
                    let unmask = |t: &str| masker.unmask(t);
                    result = Some((
                        unmask(&summary),
                        verdict,
                        confidence,
                        findings.iter().map(|f| unmask(f)).collect::<Vec<_>>(),
                        next_steps.iter().map(|f| unmask(f)).collect::<Vec<_>>(),
                    ));
                    continue;
                }
                Some(Action::Query { .. }) if out_of_steps => {
                    "You have used all your queries. Finish now with the finish action.".to_string()
                }
                Some(Action::Query { reason, pipe, sql }) => {
                    let (language, query) = match (pipe, sql) {
                        (Some(p), _) if !p.trim().is_empty() => ("pipe", p),
                        (_, Some(s)) if !s.trim().is_empty() => ("sql", s),
                        _ => ("pipe", String::new()),
                    };
                    let query = masker.unmask(&query);
                    let ran = run(engine, language, &query).await;
                    let step = Step {
                        reason: masker.unmask(&reason),
                        language: language.into(),
                        query: query.clone(),
                        sql: ran.as_ref().ok().map(|o| o.query.sql.clone()),
                        rows: ran.as_ref().map(|o| o.result.rows.len()).unwrap_or(0),
                        error: ran.as_ref().err().cloned(),
                    };
                    let observation = match &ran {
                        Ok(out) => self.observe(steps.len() + 1, out),
                        Err(e) => format!(
                            "Query {} failed: {e}\nFix it or try another query.",
                            steps.len() + 1
                        ),
                    };
                    steps.push(step);
                    let left = self.opts.max_steps.saturating_sub(steps.len());
                    format!(
                        "{}\n\n({left} queries left.)",
                        hide(&observation, &mut masker)
                    )
                }
                None => {
                    bad_replies += 1;
                    if bad_replies > 2 {
                        error = Some("the model did not reply with the JSON protocol".into());
                        break;
                    }
                    "Reply with one JSON object in a ```json block, as described: a query action or a finish action.".to_string()
                }
            };
            prompt.messages.push(Message {
                role: Role::User,
                content: next,
            });
            // Stop runaway conversations: steps, a finish turn, and retries.
            if prompt.messages.len() > 2 + 2 * (self.opts.max_steps + 4) {
                error = Some("the model did not finish".into());
                break;
            }
        }
        let finished = result.is_some();
        let (summary, verdict, confidence, findings, next_steps) = result.unwrap_or_else(|| {
            (
                format!(
                    "The investigation did not finish: {}.",
                    error.as_deref().unwrap_or("no answer")
                ),
                Verdict::Unknown,
                Confidence::Low,
                Vec::new(),
                Vec::new(),
            )
        });
        self.audit.record(AiAuditEntry {
            time: Utc::now().to_rfc3339(),
            user: user.map(str::to_string),
            provider: self.provider.name(),
            question_sent: format!("investigate: {sent_brief}"),
            masked: masking,
            sql: (!steps.is_empty()).then(|| {
                steps
                    .iter()
                    .filter_map(|s| s.sql.clone())
                    .collect::<Vec<_>>()
                    .join(";\n")
            }),
            error: error.clone(),
        });
        Investigation {
            subject: subject.to_string(),
            steps,
            summary,
            verdict,
            confidence,
            findings,
            next_steps,
            finished,
            provider: self.provider.name(),
            masked: masking,
            started,
            ended: Utc::now(),
        }
    }

    /// A result as the model sees it: columns, then rows as compact JSON,
    /// cells cut to `max_cell` characters, until `sample_rows` rows or
    /// `max_observation` characters. `raw_data` and `unmapped` are left out
    /// when the result has other columns.
    fn observe(&self, n: usize, out: &QueryOutput) -> String {
        let cols: Vec<&str> = out.result.columns.iter().map(|c| c.name.as_str()).collect();
        let keep: Vec<usize> = if cols.iter().all(|c| BULKY.contains(c)) {
            (0..cols.len()).collect()
        } else {
            (0..cols.len())
                .filter(|i| !BULKY.contains(&cols[*i]))
                .collect()
        };
        let total = out.result.rows.len();
        let mut s = format!(
            "Query {n} returned {total} rows{}. Columns: {}\n",
            if out.result.truncated {
                " (more exist)"
            } else {
                ""
            },
            keep.iter().map(|i| cols[*i]).collect::<Vec<_>>().join(", ")
        );
        if keep.len() < cols.len() {
            s.push_str("(raw_data and unmapped are left out; select them alone, or use json_get_string, to read them.)\n");
        }
        let mut shown = 0;
        for row in out.result.rows.iter().take(self.opts.sample_rows) {
            let cells: Vec<serde_json::Value> = keep
                .iter()
                .map(|i| match row.get(*i).unwrap_or(&serde_json::Value::Null) {
                    serde_json::Value::String(t) if t.chars().count() > self.opts.max_cell => {
                        serde_json::Value::String(
                            t.chars().take(self.opts.max_cell).collect::<String>() + "…",
                        )
                    }
                    other => other.clone(),
                })
                .collect();
            let line = serde_json::Value::Array(cells).to_string();
            if shown > 0 && s.len() + line.len() + 1 > self.opts.max_observation {
                break;
            }
            s.push_str(&line);
            s.push('\n');
            shown += 1;
        }
        if total > shown {
            s.push_str(&format!(
                "({} more rows not shown; aggregate or select fewer columns to see more.)\n",
                total - shown
            ));
        }
        s
    }
}

async fn run(engine: &QueryEngine, language: &str, query: &str) -> Result<QueryOutput, String> {
    if query.trim().is_empty() {
        return Err("the query is empty".into());
    }
    let r = if language == "sql" {
        engine.run(query).await
    } else {
        engine
            .run_frontend(
                &PipeFrontend {
                    options: Default::default(),
                },
                query,
            )
            .await
    };
    r.map_err(|e| e.to_string())
}

/// The JSON object in a reply: a ```json block, any ``` block, or the first
/// `{` to the last `}`.
fn parse_action(reply: &str) -> Option<Action> {
    let fenced = |tag: &str| {
        let start = reply.find(tag)? + tag.len();
        let end = reply[start..].find("```")? + start;
        Some(reply[start..end].trim().to_string())
    };
    let candidates = [
        fenced("```json"),
        fenced("```"),
        reply
            .find('{')
            .zip(reply.rfind('}'))
            .filter(|(a, b)| a < b)
            .map(|(a, b)| reply[a..=b].to_string()),
    ];
    candidates
        .into_iter()
        .flatten()
        .find_map(|c| serde_json::from_str(&c).ok())
}

/// The brief for an alert: what fired, when, on what, with sample rows.
pub fn alert_brief(a: &soc_notify::Alert, notes: &[String]) -> String {
    let mut s = format!(
        "Alert: {} (severity {:?})\nFired at {}; it looked at events received from {} to {}.\n",
        a.rule_name,
        a.severity,
        a.fired_at.to_rfc3339(),
        a.window_from.to_rfc3339(),
        a.window_to.to_rfc3339()
    );
    if let Some(d) = &a.description {
        s.push_str(&format!("Rule description: {d}\n"));
    }
    s.push_str(&format!("Rule SQL: {}\n", a.sql));
    s.push_str(&format!(
        "It matched {} rows{}. Columns: {}\n",
        a.row_count,
        if a.truncated { " or more" } else { "" },
        a.columns.join(", ")
    ));
    for row in a.rows.iter().take(10) {
        s.push_str(&serde_json::Value::Array(row.clone()).to_string());
        s.push('\n');
    }
    for n in notes {
        s.push_str(&format!("Analyst note: {n}\n"));
    }
    s
}

/// The brief for a case: its title and description, comments, and each
/// alert's brief.
pub fn case_brief(
    title: &str,
    description: &str,
    alerts: &[soc_notify::Alert],
    comments: &[String],
) -> String {
    let mut s = format!("Case: {title}\n");
    if !description.is_empty() {
        s.push_str(&format!("Description: {description}\n"));
    }
    for c in comments {
        s.push_str(&format!("Analyst comment: {c}\n"));
    }
    for (i, a) in alerts.iter().enumerate() {
        s.push_str(&format!(
            "\n--- Alert {} of {} ---\n{}",
            i + 1,
            alerts.len(),
            alert_brief(a, &[])
        ));
    }
    s
}
