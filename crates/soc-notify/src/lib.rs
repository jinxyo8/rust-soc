//! Alert delivery: the [`Notifier`] trait and its channels:
//! [`webhook::Webhook`], [`email::Email`], [`slack::Slack`] and
//! [`telegram::Telegram`].
//!
//! The [`Alert`] payload is a contract with outside systems (webhook
//! receivers, ticketing): add fields freely, rename or remove only with a
//! new `version`.
//!
//! Channels are configured once in the server config and referred to by
//! name from alert rules. Secrets (SMTP passwords, webhook signing keys,
//! webhook URLs and bot tokens) are looked up by name in the secret store
//! (which falls back to environment variables), never from the config file.

pub mod chat;
pub mod email;
pub mod jira;
pub mod pagerduty;
pub mod slack;
pub mod telegram;
pub mod webhook;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
pub use soc_secrets::Secrets;

/// Version of the [`Alert`] payload.
pub const ALERT_VERSION: u32 = 1;

/// How serious an alert is. Matches OCSF severity names.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
    Default,
    utoipa::ToSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    #[default]
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }
}

/// How much an asset or identity matters, from the inventory (ADR 0033).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Importance {
    Low,
    #[default]
    Medium,
    High,
    Critical,
}

impl Importance {
    pub fn parse(s: &str) -> Option<Importance> {
        match s.trim().to_ascii_lowercase().as_str() {
            "low" => Some(Importance::Low),
            "medium" | "" => Some(Importance::Medium),
            "high" => Some(Importance::High),
            "critical" => Some(Importance::Critical),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Importance::Low => "low",
            Importance::Medium => "medium",
            Importance::High => "high",
            Importance::Critical => "critical",
        }
    }
}

/// What the inventory says about an alert's entity (ADR 0033).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityContext {
    /// `asset` or `identity`.
    pub kind: String,
    /// The inventory record that matched: a host name, an address or range,
    /// or a user name.
    pub name: String,
    pub importance: Importance,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
}

impl EntityContext {
    /// `web01 (critical asset, owner ops, role database)`.
    pub fn text(&self) -> String {
        let mut parts = vec![format!("{} {}", self.importance.label(), self.kind)];
        if let Some(o) = &self.owner {
            parts.push(format!("owner {o}"));
        }
        if let Some(r) = &self.role {
            parts.push(format!("role {r}"));
        }
        format!("{} ({})", self.name, parts.join(", "))
    }
}

/// One fired alert, as delivered to every channel.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Alert {
    pub id: String,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub fired_at: DateTime<Utc>,
    /// Time range the rule's SQL covered.
    pub window_from: DateTime<Utc>,
    pub window_to: DateTime<Utc>,
    /// Rows the query returned (before sampling).
    pub row_count: usize,
    /// True when the query hit the row limit, so `row_count` is a floor.
    pub truncated: bool,
    pub columns: Vec<String>,
    /// The first rows of the result, at most [`MAX_SAMPLE_ROWS`].
    pub rows: Vec<Vec<Value>>,
    /// The rule's SQL, so a receiver can rerun it.
    pub sql: String,
    /// What the alert is about, as `kind:value` (`host:web01`,
    /// `user:alice`, `ip:203.0.113.7`), or `column=value` pairs for a rule
    /// that names its own group-by columns. A single-event rule raises one
    /// alert per entity in a run (ADR 0031). Unset for alerts about no
    /// entity, summaries and digests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entity: Option<String>,
    /// Set on a summary alert: a run matched more entities than the per-run
    /// cap, and this one alert stands for the rest. How many entities it
    /// covers; its rows hold the first row of each.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary_of: Option<usize>,
    /// Set on a digest: one notification for several alerts of one run, so
    /// a channel gets one message per run instead of one per entity. The
    /// ids of the alerts it stands for; each row is one of them. Digests
    /// are only sent, never kept in the alert history.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub digest_of: Vec<String>,
    /// What the inventory says about `entity`: its importance, owner and
    /// role (ADR 0033). Unset when the entity is not in the inventory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context: Option<EntityContext>,
    /// The MITRE ATT&CK techniques (`T1098.004`) and tactics
    /// (`persistence`) of the rule that raised it, as they were when it
    /// fired (ADR 0036).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack: Vec<String>,
    /// Raised by a rule in test mode (ADR 0037): kept and counted, but
    /// sent to no channel, grouped into no case and not triaged.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub test: bool,
    /// The version of the rule that raised it (ADR 0037).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_version: Option<u64>,
}

impl Alert {
    /// "7 rows", "1 row", "3 alerts" (a digest), with `+` when cut.
    pub fn count_text(&self) -> String {
        let (n, one, many) = if self.digest_of.is_empty() {
            (self.row_count, "row", "rows")
        } else {
            (self.digest_of.len(), "alert", "alerts")
        };
        format!(
            "{n}{} {}",
            if self.truncated { "+" } else { "" },
            if n == 1 { one } else { many }
        )
    }
}

/// Rows copied into an alert; the rest stay one query away.
pub const MAX_SAMPLE_ROWS: usize = 20;

impl Alert {
    /// The alert with credentials removed from its text: rows, title,
    /// description and SQL (see [`soc_secrets::redact`]). Every channel
    /// gets this copy, so a password in a log line does not reach a chat,
    /// a webhook receiver or a mailbox. Ids and times are kept.
    pub fn redacted(&self) -> Alert {
        let text = |s: &str| soc_secrets::redact(s).into_owned();
        Alert {
            rule_name: text(&self.rule_name),
            description: self.description.as_deref().map(text),
            columns: self.columns.iter().map(|c| text(c)).collect(),
            rows: self
                .rows
                .iter()
                .map(|row| {
                    row.iter()
                        .zip(self.columns.iter().map(Some).chain(std::iter::repeat(None)))
                        .map(|(v, col)| match col {
                            Some(c)
                                if soc_secrets::redact::is_credential_name(c) && !v.is_null() =>
                            {
                                Value::String(soc_secrets::redact::REDACTED.into())
                            }
                            _ => soc_secrets::redact_json(v),
                        })
                        .collect()
                })
                .collect(),
            sql: text(&self.sql),
            entity: self.entity.as_deref().map(text),
            ..self.clone()
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum NotifyError {
    #[error("channel config: {0}")]
    Config(String),
    /// Not delivered, and worth retrying: no connection, 429.
    #[error("delivery failed (will retry): {0}")]
    Transient(String),
    /// It may have arrived: the connection broke or timed out after the
    /// request was under way, or the receiver answered 5xx or 408. A retry
    /// may deliver it twice.
    #[error("delivery not confirmed (it may have arrived): {0}")]
    Uncertain(String),
    /// Not worth retrying: rejected request, bad address, auth failure.
    #[error("delivery failed: {0}")]
    Permanent(String),
}

/// A place alerts go.
#[async_trait]
pub trait Notifier: Send + Sync {
    /// Name from config; rules refer to channels by this name.
    fn name(&self) -> &str;
    /// Channel type, e.g. `webhook`, `email`.
    fn kind(&self) -> &'static str;
    /// Whether the receiver takes the same alert twice as one, so that
    /// trying again after an unclear answer does no harm.
    fn drops_repeats(&self) -> bool {
        false
    }
    async fn send(&self, alert: &Alert) -> Result<(), NotifyError>;
}

/// Channel settings in the server config (`[[notify]]` tables).
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ChannelConfig {
    Webhook(webhook::WebhookConfig),
    Email(email::EmailConfig),
    Slack(slack::SlackConfig),
    Telegram(telegram::TelegramConfig),
    Jira(jira::JiraConfig),
    PagerDuty(pagerduty::PagerDutyConfig),
}

impl ChannelConfig {
    pub fn name(&self) -> &str {
        match self {
            ChannelConfig::Webhook(c) => &c.name,
            ChannelConfig::Email(c) => &c.name,
            ChannelConfig::Slack(c) => &c.name,
            ChannelConfig::Telegram(c) => &c.name,
            ChannelConfig::Jira(c) => &c.name,
            ChannelConfig::PagerDuty(c) => &c.name,
        }
    }
}

/// All configured channels, by name.
#[derive(Clone, Default)]
pub struct Channels {
    by_name: BTreeMap<String, Arc<dyn Notifier>>,
}

impl Channels {
    /// Builds every channel; fails on a duplicate name or a missing secret,
    /// so a misconfigured channel is found at startup, not during an incident.
    pub fn build(configs: &[ChannelConfig], secrets: &dyn Secrets) -> Result<Self, NotifyError> {
        let mut by_name: BTreeMap<String, Arc<dyn Notifier>> = BTreeMap::new();
        for c in configs {
            let n: Arc<dyn Notifier> = match c {
                ChannelConfig::Webhook(w) => Arc::new(webhook::Webhook::new(w.clone(), secrets)?),
                ChannelConfig::Email(e) => Arc::new(email::Email::new(e.clone(), secrets)?),
                ChannelConfig::Slack(c) => Arc::new(slack::Slack::new(c.clone(), secrets)?),
                ChannelConfig::Telegram(c) => {
                    Arc::new(telegram::Telegram::new(c.clone(), secrets)?)
                }
                ChannelConfig::Jira(c) => Arc::new(jira::Jira::new(c.clone(), secrets)?),
                ChannelConfig::PagerDuty(c) => {
                    Arc::new(pagerduty::PagerDuty::new(c.clone(), secrets)?)
                }
            };
            if by_name.insert(c.name().to_string(), n).is_some() {
                return Err(NotifyError::Config(format!(
                    "two channels are named `{}`",
                    c.name()
                )));
            }
        }
        Ok(Self { by_name })
    }

    /// For tests and add-ons that bring their own notifiers.
    pub fn insert(&mut self, n: Arc<dyn Notifier>) {
        self.by_name.insert(n.name().to_string(), n);
    }

    pub fn get(&self, name: &str) -> Option<&Arc<dyn Notifier>> {
        self.by_name.get(name)
    }

    pub fn contains(&self, name: &str) -> bool {
        self.by_name.contains_key(name)
    }

    /// `(name, kind)` of every channel, for the API. No settings or secrets.
    pub fn list(&self) -> Vec<(String, &'static str)> {
        self.by_name
            .iter()
            .map(|(n, c)| (n.clone(), c.kind()))
            .collect()
    }
}

/// Outcome of delivering one alert to one channel.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Delivery {
    pub channel: String,
    pub ok: bool,
    pub attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Delivery retry policy.
#[derive(Debug, Clone)]
pub struct RetryPolicy {
    pub attempts: u32,
    pub first_backoff: Duration,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            attempts: 3,
            first_backoff: Duration::from_secs(2),
        }
    }
}

/// Sends with retries on errors that may pass (backoff doubles each time).
/// The channel gets the [redacted](Alert::redacted) alert. For news: an alert
/// that arrives twice is better than one that does not arrive.
pub async fn deliver(n: &dyn Notifier, alert: &Alert, policy: &RetryPolicy) -> Delivery {
    send(n, alert, policy, true).await.0
}

/// As [`deliver`], but for a step that must not happen twice unnoticed: a try
/// that may have arrived is the last one, unless the receiver drops repeats.
/// The second value says whether a delivery that is not `ok` may have arrived.
pub async fn deliver_once(
    n: &dyn Notifier,
    alert: &Alert,
    policy: &RetryPolicy,
) -> (Delivery, bool) {
    send(n, alert, policy, n.drops_repeats()).await
}

async fn send(
    n: &dyn Notifier,
    alert: &Alert,
    policy: &RetryPolicy,
    repeat: bool,
) -> (Delivery, bool) {
    let alert = &alert.redacted();
    let mut perhaps = false;
    let mut backoff = policy.first_backoff;
    let attempts = policy.attempts.max(1);
    let mut last = None;
    for attempt in 1..=attempts {
        match n.send(alert).await {
            Ok(()) => {
                let sent = Delivery {
                    channel: n.name().to_string(),
                    ok: true,
                    attempts: attempt,
                    error: None,
                };
                return (sent, false);
            }
            Err(e) => {
                let again = match e {
                    NotifyError::Transient(_) => true,
                    NotifyError::Uncertain(_) => {
                        perhaps = true;
                        repeat
                    }
                    NotifyError::Config(_) | NotifyError::Permanent(_) => false,
                };
                tracing::warn!(channel = n.name(), attempt, error = %e, "alert delivery failed");
                last = Some(e.to_string());
                if !again || attempt == attempts {
                    let failed = Delivery {
                        channel: n.name().to_string(),
                        ok: false,
                        attempts: attempt,
                        error: last,
                    };
                    return (failed, perhaps);
                }
                tokio::time::sleep(backoff).await;
                backoff *= 2;
            }
        }
    }
    let failed = Delivery {
        channel: n.name().to_string(),
        ok: false,
        attempts,
        error: last,
    };
    (failed, perhaps)
}

/// Looks up a secret named in config (secret store, then environment).
pub(crate) fn secret(secrets: &dyn Secrets, name: &str, what: &str) -> Result<String, NotifyError> {
    secrets.get(name).filter(|v| !v.is_empty()).ok_or_else(|| {
        NotifyError::Config(format!(
            "{what}: secret {name} is not set (secret store or environment)"
        ))
    })
}

/// Sorts an HTTP refusal: 5xx and 408 may come after the request was acted
/// on, 429 comes before.
pub(crate) fn classify(status: reqwest::StatusCode, msg: String) -> NotifyError {
    if status.is_server_error() || status.as_u16() == 408 {
        NotifyError::Uncertain(msg)
    } else if status.as_u16() == 429 {
        NotifyError::Transient(msg)
    } else {
        NotifyError::Permanent(msg)
    }
}

/// A request without an answer. Without a connection nothing was sent; after
/// that nobody knows. The error's own text may hold the URL, which may be a
/// secret, so it is left out.
pub(crate) fn unanswered(channel: &str, e: &reqwest::Error) -> NotifyError {
    if e.is_connect() {
        NotifyError::Transient(format!("{channel}: could not connect"))
    } else if e.is_timeout() {
        NotifyError::Uncertain(format!("{channel}: timed out"))
    } else {
        NotifyError::Uncertain(format!("{channel}: request failed"))
    }
}

/// Plain-text rendering shared by channels that need text (email, chat).
pub fn render_text(a: &Alert) -> String {
    let mut s = String::new();
    s.push_str(&format!("Rule: {}\n", a.rule_name));
    s.push_str(&format!("Severity: {}\n", a.severity.label()));
    s.push_str(&format!(
        "Fired at: {}\n",
        a.fired_at.format("%Y-%m-%d %H:%M:%S UTC")
    ));
    if let Some(e) = &a.entity {
        s.push_str(&format!("About: {e}\n"));
    }
    if let Some(c) = &a.context {
        s.push_str(&format!("Inventory: {}\n", c.text()));
    }
    if !a.attack.is_empty() {
        s.push_str(&format!("ATT&CK: {}\n", a.attack.join(", ")));
    }
    s.push_str(&format!(
        "Results: {}, events from {} to {}\n",
        a.count_text(),
        a.window_from.format("%Y-%m-%d %H:%M UTC"),
        a.window_to.format("%Y-%m-%d %H:%M UTC"),
    ));
    if let Some(d) = &a.description {
        s.push_str(&format!("\n{d}\n"));
    }
    if !a.rows.is_empty() {
        s.push('\n');
        s.push_str(&render_table(&a.columns, &a.rows));
        if a.row_count > a.rows.len() {
            s.push_str(&format!(
                "... {} more rows; rerun the SQL below to see all.\n",
                a.row_count - a.rows.len()
            ));
        }
    }
    s.push_str(&format!("\nSQL:\n{}\n\nAlert ID: {}\n", a.sql, a.id));
    s
}

fn cell(v: &Value) -> String {
    let t = match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    // Keep tables readable: one line per row, long values cut.
    let t = t.replace(['\n', '\r', '\t'], " ");
    if t.chars().count() > 60 {
        format!("{}…", t.chars().take(59).collect::<String>())
    } else {
        t
    }
}

pub(crate) fn render_table(columns: &[String], rows: &[Vec<Value>]) -> String {
    let cells: Vec<Vec<String>> = rows.iter().map(|r| r.iter().map(cell).collect()).collect();
    let mut widths: Vec<usize> = columns.iter().map(|c| c.chars().count()).collect();
    for r in &cells {
        for (i, c) in r.iter().enumerate() {
            if i < widths.len() {
                widths[i] = widths[i].max(c.chars().count());
            }
        }
    }
    let line = |vals: &[String]| -> String {
        let parts: Vec<String> = vals
            .iter()
            .enumerate()
            .map(|(i, v)| format!("{v:<w$}", w = widths.get(i).copied().unwrap_or(0)))
            .collect();
        parts.join("  ").trim_end().to_string() + "\n"
    };
    let mut out = line(columns);
    out.push_str(&line(
        &widths.iter().map(|w| "-".repeat(*w)).collect::<Vec<_>>(),
    ));
    for r in &cells {
        out.push_str(&line(r));
    }
    out
}

#[cfg(test)]
pub(crate) fn sample_alert() -> Alert {
    Alert {
        id: "a1".into(),
        rule_id: "r1".into(),
        rule_name: "Failed console logins".into(),
        severity: Severity::High,
        description: Some("More than 5 failed AWS console logins from one IP.".into()),
        fired_at: "2026-11-27T03:00:00Z".parse().unwrap(),
        window_from: "2026-11-27T02:55:00Z".parse().unwrap(),
        window_to: "2026-11-27T03:00:00Z".parse().unwrap(),
        row_count: 2,
        truncated: false,
        columns: vec!["src_ip".into(), "failures".into()],
        rows: vec![
            vec![Value::from("198.51.100.20"), Value::from(7)],
            vec![Value::from("203.0.113.7"), Value::from(6)],
        ],
        sql: "SELECT src_endpoint_ip AS src_ip, count(*) AS failures FROM events WHERE time > now() - INTERVAL '5 minutes' GROUP BY 1".into(),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Mutex;

    #[test]
    fn text_has_table_and_sql() {
        let t = render_text(&sample_alert());
        assert!(t.contains("Severity: HIGH"));
        assert!(t.contains("src_ip         failures"), "{t}");
        assert!(t.contains("198.51.100.20  7"), "{t}");
        assert!(t.contains("SQL:\nSELECT"));
    }

    #[test]
    fn long_cells_are_cut() {
        assert_eq!(cell(&Value::from("x".repeat(100))).chars().count(), 60);
        assert_eq!(cell(&Value::from("a\nb")), "a b");
    }

    #[test]
    fn channel_config_parses_from_toml() {
        #[derive(Deserialize)]
        struct Wrap {
            notify: Vec<ChannelConfig>,
        }
        let w: Wrap = toml_like(
            r#"{"notify":[{"type":"webhook","name":"hook","url":"https://example.com/h"},
                {"type":"email","name":"mail","smtp_host":"smtp.example.com","from":"soc@example.com","to":["a@example.com"]}]}"#,
        );
        assert_eq!(w.notify[0].name(), "hook");
        assert!(matches!(&w.notify[1], ChannelConfig::Email(e) if e.smtp_port == 587));
        let w: Wrap = toml_like(
            r#"{"notify":[{"type":"slack","name":"chat","url_env":"SOC_SLACK_URL"},
                {"type":"telegram","name":"tg","token_env":"SOC_TG_TOKEN","chat_id":"-100123"}]}"#,
        );
        assert!(matches!(&w.notify[0], ChannelConfig::Slack(s) if s.timeout_secs == 10));
        assert!(
            matches!(&w.notify[1], ChannelConfig::Telegram(t) if t.api_base == "https://api.telegram.org" && !t.silent)
        );
    }

    fn toml_like<T: for<'de> Deserialize<'de>>(json: &str) -> T {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn duplicate_channel_names_rejected() {
        let c = ChannelConfig::Webhook(webhook::WebhookConfig {
            name: "x".into(),
            url: Some("https://example.com".into()),
            url_env: None,
            secret_env: None,
            timeout_secs: 10,
        });
        assert!(Channels::build(&[c.clone(), c], &soc_secrets::EnvSecrets).is_err());
    }

    struct Flaky {
        fails: Mutex<u32>,
        transient: bool,
    }

    /// Answers with these errors in turn, then takes the alert.
    struct Script {
        errors: Mutex<Vec<NotifyError>>,
        drops_repeats: bool,
    }

    #[async_trait]
    impl Notifier for Script {
        fn name(&self) -> &str {
            "script"
        }
        fn kind(&self) -> &'static str {
            "test"
        }
        fn drops_repeats(&self) -> bool {
            self.drops_repeats
        }
        async fn send(&self, _: &Alert) -> Result<(), NotifyError> {
            let mut e = self.errors.lock().unwrap();
            if e.is_empty() {
                return Ok(());
            }
            Err(e.remove(0))
        }
    }

    /// A step of a response is not repeated when it may have happened, and
    /// says so; an ordinary alert is sent again.
    #[tokio::test]
    async fn what_may_have_arrived_is_not_sent_again_by_a_response() {
        let p = RetryPolicy {
            attempts: 3,
            first_backoff: Duration::from_millis(1),
        };
        let a = sample_alert();
        let away = || NotifyError::Transient("no connection".into());
        let unclear = || NotifyError::Uncertain("timed out".into());
        let refused = || NotifyError::Permanent("401".into());
        // (errors, receiver drops repeats) -> (ok, attempts, may have arrived)
        for (errors, drops_repeats, want) in [
            (vec![away(), away()], false, (true, 3, false)),
            (vec![away(), away(), away()], false, (false, 3, false)),
            (vec![refused()], false, (false, 1, false)),
            (vec![unclear()], false, (false, 1, true)),
            (vec![away(), unclear()], false, (false, 2, true)),
            (vec![unclear()], true, (true, 2, false)),
            // The refusal says nothing about the try before it.
            (vec![unclear(), refused()], true, (false, 2, true)),
        ] {
            let what = format!("{errors:?} {drops_repeats}");
            let n = Script {
                errors: Mutex::new(errors),
                drops_repeats,
            };
            let (d, perhaps) = deliver_once(&n, &a, &p).await;
            assert_eq!((d.ok, d.attempts, perhaps), want, "{what}");
        }
        let n = Script {
            errors: Mutex::new(vec![unclear(), unclear()]),
            drops_repeats: false,
        };
        let d = deliver(&n, &a, &p).await;
        assert_eq!((d.ok, d.attempts), (true, 3));
    }

    #[test]
    fn a_refusal_tells_whether_it_came_before_anything_was_done() {
        let of = |code| classify(reqwest::StatusCode::from_u16(code).unwrap(), "x".into());
        for code in [408, 500, 502, 503, 504] {
            assert!(matches!(of(code), NotifyError::Uncertain(_)), "{code}");
        }
        assert!(matches!(of(429), NotifyError::Transient(_)));
        for code in [302, 400, 401, 404] {
            assert!(matches!(of(code), NotifyError::Permanent(_)), "{code}");
        }
    }

    /// A listener that takes the request and hangs up, one that never
    /// answers, and nobody at all.
    #[tokio::test]
    async fn a_lost_answer_is_told_from_no_connection() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let at = l.local_addr().unwrap();
        let http = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_millis(300))
            .build()
            .unwrap();
        let post = || {
            http.post(format!("http://{at}/secret-token"))
                .body("x")
                .send()
        };
        let hang_up = async {
            use tokio::io::AsyncReadExt;
            let (mut s, _) = l.accept().await.unwrap();
            let _ = s.read(&mut [0; 1024]).await;
        };
        let (e, ()) = tokio::join!(post(), hang_up);
        let e = unanswered("webhook w", &e.unwrap_err());
        assert!(matches!(e, NotifyError::Uncertain(_)), "{e}");
        let (e, kept) = tokio::join!(post(), l.accept());
        let e = unanswered("webhook w", &e.unwrap_err());
        assert!(matches!(e, NotifyError::Uncertain(_)), "{e}");
        assert!(e.to_string().ends_with("webhook w: timed out"), "{e}");
        drop((kept, l));
        let e = unanswered("webhook w", &post().await.unwrap_err());
        assert!(matches!(e, NotifyError::Transient(_)), "{e}");
        assert!(!e.to_string().contains("secret-token"), "{e}");
    }

    #[async_trait]
    impl Notifier for Flaky {
        fn name(&self) -> &str {
            "flaky"
        }
        fn kind(&self) -> &'static str {
            "test"
        }
        async fn send(&self, _: &Alert) -> Result<(), NotifyError> {
            let mut f = self.fails.lock().unwrap();
            if *f > 0 {
                *f -= 1;
                return Err(if self.transient {
                    NotifyError::Transient("down".into())
                } else {
                    NotifyError::Permanent("bad".into())
                });
            }
            Ok(())
        }
    }

    #[tokio::test]
    async fn retries_transient_not_permanent() {
        let p = RetryPolicy {
            attempts: 3,
            first_backoff: Duration::from_millis(1),
        };
        let d = deliver(
            &Flaky {
                fails: Mutex::new(2),
                transient: true,
            },
            &sample_alert(),
            &p,
        )
        .await;
        assert!(d.ok);
        assert_eq!(d.attempts, 3);
        let d = deliver(
            &Flaky {
                fails: Mutex::new(1),
                transient: false,
            },
            &sample_alert(),
            &p,
        )
        .await;
        assert!(!d.ok);
        assert_eq!(d.attempts, 1);
        let d = deliver(
            &Flaky {
                fails: Mutex::new(5),
                transient: true,
            },
            &sample_alert(),
            &p,
        )
        .await;
        assert!(!d.ok);
        assert_eq!(d.attempts, 3);
    }

    /// Records what a channel was given.
    struct Recorder(Mutex<Vec<Alert>>);

    #[async_trait]
    impl Notifier for Recorder {
        fn name(&self) -> &str {
            "rec"
        }
        fn kind(&self) -> &'static str {
            "rec"
        }
        async fn send(&self, alert: &Alert) -> Result<(), NotifyError> {
            self.0.lock().unwrap().push(alert.clone());
            Ok(())
        }
    }

    #[tokio::test]
    async fn canary_secrets_never_reach_a_channel() {
        let mut a = sample_alert();
        a.columns = vec!["message".into(), "password".into(), "raw".into()];
        a.rows = vec![
            vec![
                json!("mysql -u root --password=Canary-Pw-1x"),
                json!("Canary-Pw-2x"),
                json!({"headers": {"Authorization": "Bearer CanaryBearer3xxxxxxxxxx"}}),
            ],
            vec![
                json!("GET https://admin:Canary-Url-4x@db/x key AKIACANARY0000000005"),
                json!(null),
                json!("export SOC_API_TOKEN=Canary-Tok-6x"),
            ],
        ];
        a.description = Some("seen token=Canary-Tok-7x".into());
        let rec = Recorder(Mutex::new(Vec::new()));
        let d = deliver(&rec, &a, &RetryPolicy::default()).await;
        assert!(d.ok);
        let sent = rec.0.lock().unwrap().pop().unwrap();
        let chat = chat::render(&sent);
        for out in [
            serde_json::to_string(&sent).unwrap(),
            render_text(&sent),
            format!(
                "{}{}{}",
                chat.head,
                chat.table.unwrap_or_default(),
                chat.tail
            ),
        ] {
            assert!(!out.contains("Canary"), "{out}");
            assert!(!out.contains("CANARY"), "{out}");
            assert!(out.contains("[REDACTED]"), "{out}");
        }
        assert_eq!(sent.id, a.id);
        assert_eq!(sent.rows[1][1], json!(null));
    }

    /// ADR 0036: messages name the alert's ATT&CK techniques and tactics.
    #[test]
    fn messages_name_attack_ids() {
        let mut a = sample_alert();
        assert!(!render_text(&a).contains("ATT&CK"));
        a.attack = vec!["T1098.004".into(), "persistence".into()];
        assert!(render_text(&a).contains("ATT&CK: T1098.004, persistence\n"));
        assert!(
            chat::render(&a)
                .head
                .contains("ATT&CK: T1098.004, persistence")
        );
        let v = serde_json::to_value(&a).unwrap();
        assert_eq!(v["attack"], json!(["T1098.004", "persistence"]));
    }
}
