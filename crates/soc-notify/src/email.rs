//! Email channel over SMTP: a plain-text message with the rule, severity,
//! the first result rows as a table, and the SQL to rerun.

use async_trait::async_trait;
use lettre::message::header::ContentType;
use lettre::message::{Mailbox, Message};
use lettre::transport::smtp::authentication::Credentials;
use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};
use serde::Deserialize;

use crate::{Alert, Notifier, NotifyError, Secrets, render_text, secret};

#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum SmtpTls {
    /// Plain connection upgraded with STARTTLS (port 587). Required, not optional.
    #[default]
    Starttls,
    /// TLS from the first byte (port 465).
    Tls,
    /// No encryption. Only for a relay on the same host or a test server.
    None,
}

#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct EmailConfig {
    pub name: String,
    pub smtp_host: String,
    #[serde(default = "default_port")]
    pub smtp_port: u16,
    #[serde(default)]
    pub tls: SmtpTls,
    #[serde(default)]
    pub username: Option<String>,
    /// Secret (store or environment variable) holding the SMTP password.
    #[serde(default)]
    pub password_env: Option<String>,
    /// Sender, e.g. `rust-soc <alerts@example.com>`.
    pub from: String,
    pub to: Vec<String>,
    /// Prefix for the subject line.
    #[serde(default = "default_prefix")]
    pub subject_prefix: String,
}

fn default_port() -> u16 {
    587
}

fn default_prefix() -> String {
    "[rust-soc]".into()
}

pub struct Email {
    name: String,
    from: Mailbox,
    to: Vec<Mailbox>,
    subject_prefix: String,
    transport: AsyncSmtpTransport<Tokio1Executor>,
}

impl Email {
    pub fn new(c: EmailConfig, secrets: &dyn Secrets) -> Result<Self, NotifyError> {
        let bad = |what: &str, e: &dyn std::fmt::Display| {
            NotifyError::Config(format!("email {}: {what}: {e}", c.name))
        };
        let from: Mailbox = c.from.parse().map_err(|e| bad("from", &e))?;
        if c.to.is_empty() {
            return Err(NotifyError::Config(format!(
                "email {}: `to` is empty",
                c.name
            )));
        }
        let to =
            c.to.iter()
                .map(|t| t.parse::<Mailbox>().map_err(|e| bad("to", &e)))
                .collect::<Result<Vec<_>, _>>()?;
        let mut b = match c.tls {
            SmtpTls::Starttls => AsyncSmtpTransport::<Tokio1Executor>::starttls_relay(&c.smtp_host)
                .map_err(|e| bad("smtp_host", &e))?,
            SmtpTls::Tls => AsyncSmtpTransport::<Tokio1Executor>::relay(&c.smtp_host)
                .map_err(|e| bad("smtp_host", &e))?,
            SmtpTls::None => AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(&c.smtp_host),
        }
        .port(c.smtp_port);
        match (&c.username, &c.password_env) {
            (Some(user), Some(var)) => {
                let pw = secret(secrets, var, &format!("email {} password", c.name))?;
                b = b.credentials(Credentials::new(user.clone(), pw));
            }
            (None, None) => {}
            _ => {
                return Err(NotifyError::Config(format!(
                    "email {}: set both `username` and `password_env`, or neither",
                    c.name
                )));
            }
        }
        Ok(Self {
            name: c.name,
            from,
            to,
            subject_prefix: c.subject_prefix,
            transport: b.build(),
        })
    }

    /// The message for an alert (separate from sending, for tests).
    pub fn message(&self, alert: &Alert) -> Result<Message, NotifyError> {
        let mut m = Message::builder()
            .from(self.from.clone())
            .subject(subject(&self.subject_prefix, alert));
        for t in &self.to {
            m = m.to(t.clone());
        }
        m.header(ContentType::TEXT_PLAIN)
            .body(render_text(alert))
            .map_err(|e| {
                NotifyError::Permanent(format!("email {}: building message: {e}", self.name))
            })
    }
}

/// `[rust-soc][HIGH] Failed console logins: 7 results`, with the entity
/// when there is one (`… on host:web01: 7 results`) and `3 alerts` for a
/// digest.
pub fn subject(prefix: &str, a: &Alert) -> String {
    let on = a
        .entity
        .as_deref()
        // From logs: no line breaks or other control characters in a header.
        .map(|e| {
            let e: String = e.chars().filter(|c| !c.is_control()).take(120).collect();
            format!(" on {e}")
        })
        .unwrap_or_default();
    if !a.digest_of.is_empty() {
        return format!(
            "{prefix}[{}] {}: {}",
            a.severity.label(),
            a.rule_name,
            a.count_text()
        );
    }
    format!(
        "{prefix}[{}] {}{on}: {}{} result{}",
        a.severity.label(),
        a.rule_name,
        a.row_count,
        if a.truncated { "+" } else { "" },
        if a.row_count == 1 { "" } else { "s" }
    )
}

#[async_trait]
impl Notifier for Email {
    fn name(&self) -> &str {
        &self.name
    }

    fn kind(&self) -> &'static str {
        "email"
    }

    async fn send(&self, alert: &Alert) -> Result<(), NotifyError> {
        let msg = self.message(alert)?;
        match self.transport.send(msg).await {
            Ok(_) => Ok(()),
            // 5xx SMTP replies (bad recipient, auth refused) will not fix themselves.
            Err(e) if e.is_permanent() => {
                Err(NotifyError::Permanent(format!("email {}: {e}", self.name)))
            }
            // The server put it off, or there was no server or no safe
            // connection to it. lettre tells the last two apart only in its
            // text.
            Err(e)
                if e.is_transient()
                    || e.is_tls()
                    || e.to_string().starts_with("Connection error") =>
            {
                Err(NotifyError::Transient(format!("email {}: {e}", self.name)))
            }
            Err(e) => Err(NotifyError::Uncertain(format!("email {}: {e}", self.name))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sample_alert;

    fn mk(c: EmailConfig) -> Result<Email, NotifyError> {
        Email::new(c, &soc_secrets::EnvSecrets)
    }

    fn cfg() -> EmailConfig {
        EmailConfig {
            name: "mail".into(),
            smtp_host: "smtp.example.com".into(),
            smtp_port: 587,
            tls: SmtpTls::Starttls,
            username: None,
            password_env: None,
            from: "rust-soc <alerts@example.com>".into(),
            to: vec![
                "secops@example.com".into(),
                "Oncall <oncall@example.com>".into(),
            ],
            subject_prefix: "[rust-soc]".into(),
        }
    }

    #[test]
    fn subject_line() {
        let mut a = sample_alert();
        assert_eq!(
            subject("[rust-soc]", &a),
            "[rust-soc][HIGH] Failed console logins: 2 results"
        );
        a.row_count = 1;
        a.truncated = true;
        assert_eq!(
            subject("[x]", &a),
            "[x][HIGH] Failed console logins: 1+ result"
        );
    }

    #[test]
    fn builds_message_to_every_recipient() {
        let raw = String::from_utf8(
            mk(cfg())
                .unwrap()
                .message(&sample_alert())
                .unwrap()
                .formatted(),
        )
        .unwrap();
        assert!(
            raw.contains("To: secops@example.com, Oncall <oncall@example.com>"),
            "{raw}"
        );
        assert!(raw.contains("Subject: [rust-soc][HIGH] Failed console logins: 2 results"));
        assert!(raw.contains("198.51.100.20"));
    }

    #[test]
    fn config_errors_found_at_startup() {
        assert!(
            mk(EmailConfig {
                to: vec![],
                ..cfg()
            })
            .is_err()
        );
        assert!(
            mk(EmailConfig {
                from: "not an address".into(),
                ..cfg()
            })
            .is_err()
        );
        assert!(
            mk(EmailConfig {
                username: Some("u".into()),
                ..cfg()
            })
            .is_err()
        );
        assert!(
            mk(EmailConfig {
                username: Some("u".into()),
                password_env: Some("SOC_TEST_SURELY_UNSET_PW".into()),
                ..cfg()
            })
            .is_err()
        );
    }

    /// lettre names a connection that never came about only in its text.
    #[tokio::test]
    async fn no_server_is_told_from_a_lost_answer() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let e = mk(EmailConfig {
            smtp_host: "127.0.0.1".into(),
            smtp_port: l.local_addr().unwrap().port(),
            tls: SmtpTls::None,
            ..cfg()
        })
        .unwrap();
        // Takes the whole mail and hangs up before it says so.
        let server = async {
            let (s, _) = l.accept().await.unwrap();
            let (r, mut w) = s.into_split();
            let mut lines = BufReader::new(r).lines();
            w.write_all(b"220 mock\r\n").await.unwrap();
            while let Some(line) = lines.next_line().await.unwrap() {
                let answer: &[u8] = match line.as_str() {
                    "DATA" => b"354 go on\r\n",
                    "." => return,
                    x if x.starts_with("EHLO")
                        || x.starts_with("MAIL")
                        || x.starts_with("RCPT") =>
                    {
                        b"250 ok\r\n"
                    }
                    _ => continue,
                };
                w.write_all(answer).await.unwrap();
            }
        };
        let a = sample_alert();
        let (sent, ()) = tokio::join!(e.send(&a), server);
        let why = sent.unwrap_err();
        assert!(matches!(why, NotifyError::Uncertain(_)), "{why}");
        drop(l);
        let why = e.send(&a).await.unwrap_err();
        assert!(matches!(why, NotifyError::Transient(_)), "{why}");
    }
}
