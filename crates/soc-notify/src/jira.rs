//! Jira channel: opens an issue for each alert (ADR 0044).
//!
//! Uses the v2 REST API (`POST /rest/api/2/issue`), whose description is
//! wiki markup. Alert text comes from logs, so the whole description sits
//! in one `{noformat}` block that the data cannot close, and the summary is
//! one cleaned line. The token is a secret: it comes from `token_env` and
//! never appears in an error. With `user_env` the request uses basic auth
//! (Jira Cloud: account email and API token); without it, a bearer token
//! (Jira Data Center personal access token).

use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::json;

use crate::chat::{self, ChatText};
use crate::{Alert, Notifier, NotifyError, Secrets, classify, secret};

/// Jira's summary limit.
const MAX_SUMMARY: usize = 250;
/// Kept well under Jira's 32,767-character field limit.
const MAX_DESCRIPTION: usize = 8000;

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct JiraConfig {
    pub name: String,
    /// Site address, such as `https://example.atlassian.net`.
    pub url: String,
    /// Project key, such as `SEC`.
    pub project: String,
    #[serde(default = "default_issue_type")]
    pub issue_type: String,
    /// Secret holding the account (email) for basic auth; leave out for a
    /// bearer token.
    #[serde(default)]
    pub user_env: Option<String>,
    /// Secret holding the API token.
    pub token_env: String,
    #[serde(default = "default_labels")]
    pub labels: Vec<String>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

fn default_issue_type() -> String {
    "Task".into()
}
fn default_labels() -> Vec<String> {
    vec!["rust-soc".into()]
}
fn default_timeout() -> u64 {
    10
}

pub struct Jira {
    name: String,
    endpoint: String,
    project: String,
    issue_type: String,
    user: Option<String>,
    token: String,
    labels: Vec<String>,
    http: reqwest::Client,
}

impl Jira {
    pub fn new(c: JiraConfig, secrets: &dyn Secrets) -> Result<Self, NotifyError> {
        let base = c.url.trim_end_matches('/');
        if !(base.starts_with("https://") || base.starts_with("http://")) {
            return Err(NotifyError::Config(format!(
                "jira {}: url must start with https://",
                c.name
            )));
        }
        if c.project.trim().is_empty() {
            return Err(NotifyError::Config(format!(
                "jira {}: project is empty",
                c.name
            )));
        }
        if let Some(bad) = c
            .labels
            .iter()
            .find(|l| l.is_empty() || l.chars().any(char::is_whitespace))
        {
            return Err(NotifyError::Config(format!(
                "jira {}: label `{bad}` is empty or has spaces",
                c.name
            )));
        }
        let token = secret(secrets, &c.token_env, &format!("jira {} token", c.name))?;
        let user = c
            .user_env
            .as_deref()
            .map(|u| secret(secrets, u, &format!("jira {} user", c.name)))
            .transpose()?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(c.timeout_secs.max(1)))
            .redirect(reqwest::redirect::Policy::none())
            .user_agent(concat!("rust-soc/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| NotifyError::Config(e.to_string()))?;
        Ok(Self {
            endpoint: format!("{base}/rest/api/2/issue"),
            name: c.name,
            project: c.project,
            issue_type: c.issue_type,
            user,
            token,
            labels: c.labels,
            http,
        })
    }
}

/// One line, at most [`MAX_SUMMARY`] characters.
pub fn summary(a: &Alert) -> String {
    let s = chat::clean(&format!("[{}] {}", a.severity.label(), a.rule_name)).replace('\n', " ");
    chat::truncate(&s, MAX_SUMMARY)
}

/// The issue description: everything in one `{noformat}` block.
pub fn description(a: &Alert) -> String {
    let ChatText { head, table, tail } = chat::render(a);
    let mut body = head;
    if let Some(t) = table {
        body.push_str("\n\n");
        body.push_str(&t);
    }
    body.push_str("\n\n");
    body.push_str(&tail);
    // The data must not end the block early.
    let body = body.replace("{noformat}", "{ noformat }");
    let body = chat::truncate(&body, MAX_DESCRIPTION);
    format!("{{noformat}}\n{body}\n{{noformat}}")
}

#[async_trait]
impl Notifier for Jira {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "jira"
    }

    async fn send(&self, alert: &Alert) -> Result<(), NotifyError> {
        let body = json!({
            "fields": {
                "project": { "key": self.project },
                "issuetype": { "name": self.issue_type },
                "summary": summary(alert),
                "description": description(alert),
                "labels": self.labels,
            }
        });
        let req = self.http.post(&self.endpoint).json(&body);
        let req = match &self.user {
            Some(u) => req.basic_auth(u, Some(&self.token)),
            None => req.bearer_auth(&self.token),
        };
        let resp = req.send().await.map_err(|e| {
            let kind = if e.is_timeout() {
                "timed out"
            } else if e.is_connect() {
                "could not connect"
            } else {
                "request failed"
            };
            NotifyError::Transient(format!("jira {}: {kind}", self.name))
        })?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        // Jira explains in `errorMessages` / `errors`; keep it short and plain.
        let detail = resp.text().await.unwrap_or_default();
        let detail: String = detail
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || " _-:.,'".contains(*c))
            .take(120)
            .collect();
        Err(classify(
            status,
            format!("jira {}: Jira answered {status} {detail}", self.name),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample_alert;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::post;
    use std::sync::{Arc, Mutex};

    type Seen = Arc<Mutex<Vec<(HeaderMap, serde_json::Value)>>>;

    async fn receiver(status: StatusCode) -> (String, Seen) {
        let seen: Seen = Arc::default();
        let s2 = seen.clone();
        let app = axum::Router::new().route(
            "/rest/api/2/issue",
            post(
                move |h: HeaderMap, axum::Json(v): axum::Json<serde_json::Value>| {
                    let s = s2.clone();
                    async move {
                        s.lock().unwrap().push((h, v));
                        (status, r#"{"errorMessages":["Field 'x' is required"]}"#)
                    }
                },
            ),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        (url, seen)
    }

    fn mk(url: &str, user: bool) -> Jira {
        // SAFETY: test-only variable names.
        unsafe {
            std::env::set_var("SOC_TEST_JIRA_TOKEN", "tok-secret");
            std::env::set_var("SOC_TEST_JIRA_USER", "bot@example.com");
        }
        Jira::new(
            JiraConfig {
                name: "j".into(),
                url: url.into(),
                project: "SEC".into(),
                issue_type: default_issue_type(),
                user_env: user.then(|| "SOC_TEST_JIRA_USER".into()),
                token_env: "SOC_TEST_JIRA_TOKEN".into(),
                labels: default_labels(),
                timeout_secs: 5,
            },
            &soc_secrets::EnvSecrets,
        )
        .unwrap()
    }

    #[test]
    fn data_cannot_close_the_block() {
        let mut a = sample_alert();
        a.rows[0][0] = "{noformat}[click|https://evil.example]{noformat}".into();
        a.rule_name = "rule\nwith {code} newline".into();
        let d = description(&a);
        assert!(d.starts_with("{noformat}\n") && d.ends_with("\n{noformat}"));
        assert_eq!(d.matches("{noformat}").count(), 2, "{d}");
        let s = summary(&a);
        assert!(!s.contains('\n') && s.starts_with("[HIGH] "), "{s}");
    }

    #[tokio::test]
    async fn opens_an_issue_with_basic_or_bearer_auth() {
        let (url, seen) = receiver(StatusCode::CREATED).await;
        mk(&url, true).send(&sample_alert()).await.unwrap();
        mk(&url, false).send(&sample_alert()).await.unwrap();
        let got = seen.lock().unwrap().clone();
        assert_eq!(got[0].1["fields"]["project"]["key"], "SEC");
        assert_eq!(got[0].1["fields"]["issuetype"]["name"], "Task");
        assert_eq!(got[0].1["fields"]["labels"][0], "rust-soc");
        assert!(
            got[0].0["authorization"]
                .to_str()
                .unwrap()
                .starts_with("Basic ")
        );
        assert_eq!(got[1].0["authorization"], "Bearer tok-secret");
    }

    #[tokio::test]
    async fn errors_keep_the_token_out() {
        for (status, transient) in [
            (StatusCode::SERVICE_UNAVAILABLE, true),
            (StatusCode::BAD_REQUEST, false),
            (StatusCode::UNAUTHORIZED, false),
        ] {
            let (url, _) = receiver(status).await;
            let e = mk(&url, false).send(&sample_alert()).await.unwrap_err();
            assert_eq!(
                matches!(e, NotifyError::Transient(_)),
                transient,
                "{status}"
            );
            assert!(!e.to_string().contains("tok-secret"));
        }
    }
}
