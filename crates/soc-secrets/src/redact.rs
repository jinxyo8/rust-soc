//! Removes credentials from text before it leaves the server.
//!
//! Alert rows come from logs, and logs carry secrets: a `password=` on a
//! command line, a bearer token in a request, an access key in a cloud
//! event. Text that goes to an outside service (a chat channel, a webhook,
//! email, an outside AI provider) passes through [`redact`] first. Unlike
//! the AI masking of IPs and emails, nothing is put back: the value is gone
//! and only its shape stays, such as `password=[REDACTED]`.
//!
//! The patterns favour removing too much: a value that only looks like a key
//! is removed too.

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

/// What a removed value is replaced with.
pub const REDACTED: &str = "[REDACTED]";

struct Pattern {
    re: Regex,
    /// Capture groups kept around the value; the value is replaced.
    keep: &'static [usize],
}

fn p(re: &str, keep: &'static [usize]) -> Pattern {
    Pattern {
        re: Regex::new(re).expect("redaction pattern"),
        keep,
    }
}

/// Names of fields whose values are credentials (`db_password`,
/// `SOC_API_TOKEN`, `x-api-key`, `"client_secret"`).
const KEY: &str = r"(?:pass(?:word|wd|phrase)?|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credentials?|session[_-]?id|cookie)";

static PATTERNS: LazyLock<Vec<Pattern>> = LazyLock::new(|| {
    vec![
        // PEM private keys, also when cut off before their end line.
        p(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----(?s:.*?)(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)",
            &[],
        ),
        // user:password@ in URLs.
        p(
            r"(?i)(\b[a-z][a-z0-9+.-]*://[^/\s:@]+:)([^@\s/]+)(@)",
            &[1, 3],
        ),
        // Authorization headers, whatever the scheme.
        p(
            r#"(?i)(authorization["']?\s*[:=]\s*["']?(?:(?:bearer|basic|token|digest|negotiate)\s+)?)([^\s"',;]+)"#,
            &[1],
        ),
        p(r"(?i)(\bbearer\s+)([A-Za-z0-9._~+/=-]{12,})", &[1]),
        // key=value, key: value, "key": "value" for credential field names.
        p(
            &format!(r#"(?i)(\b[A-Za-z0-9_.-]*{KEY}["']?\s*[:=]\s*["']?)([^\s"'&,;}}\]]{{3,}})"#),
            &[1],
        ),
        // -p / --password command-line values.
        p(
            r#"(?i)(\s--?(?:password|passwd|pass)[ =])("[^"]*"|'[^']*'|\S+)"#,
            &[1],
        ),
        // JSON Web Tokens.
        p(
            r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}",
            &[],
        ),
        // Cloud and service keys with a known prefix.
        p(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b", &[]),
        p(r"\bAIza[0-9A-Za-z_-]{35}\b", &[]),
        p(
            r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})",
            &[],
        ),
        p(r"\bxox[abprs]-[A-Za-z0-9-]{10,}", &[]),
        p(r"\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{16,}", &[]),
        p(r"\bsk-[A-Za-z0-9_-]{20,}", &[]),
        p(r"\bglpat-[A-Za-z0-9_-]{20,}", &[]),
    ]
});

/// `text` with every credential the patterns find replaced by
/// [`REDACTED`]. Borrows when nothing was found.
pub fn redact(text: &str) -> Cow<'_, str> {
    let mut out: Cow<'_, str> = Cow::Borrowed(text);
    for pat in PATTERNS.iter() {
        if !pat.re.is_match(&out) {
            continue;
        }
        let next = pat
            .re
            .replace_all(&out, |c: &regex::Captures<'_>| {
                let mut s = String::new();
                if pat.keep.is_empty() {
                    return REDACTED.to_string();
                }
                // Kept groups stand before and after the value, in order;
                // the one group not kept is the value.
                let last = c.len() - 1;
                for i in 1..=last {
                    if pat.keep.contains(&i) {
                        s.push_str(c.get(i).map_or("", |m| m.as_str()));
                    } else {
                        s.push_str(REDACTED);
                    }
                }
                s
            })
            .into_owned();
        out = Cow::Owned(next);
    }
    out
}

/// [`redact`] for every string in a JSON value, keys included.
pub fn redact_json(v: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value;
    match v {
        Value::String(s) => Value::String(redact(s).into_owned()),
        Value::Array(a) => Value::Array(a.iter().map(redact_json).collect()),
        Value::Object(o) => {
            // A credential field holds its value as a JSON value of its
            // own, so `{"password": "x"}` is caught by the name too.
            let mut out = serde_json::Map::new();
            for (k, v) in o {
                let value = if is_credential_name(k) && !v.is_null() {
                    Value::String(REDACTED.into())
                } else {
                    redact_json(v)
                };
                out.insert(redact(k).into_owned(), value);
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

static NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(&format!(r"(?i)^[A-Za-z0-9_.-]*{KEY}$")).expect("name pattern"));

/// True for a field name such as `password`, `db_password` or `x-api-key`.
pub fn is_credential_name(name: &str) -> bool {
    NAME.is_match(name)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Canary values: each must be gone after redaction.
    pub(crate) const CANARIES: &[(&str, &str)] = &[
        (
            "password on a command line",
            "mysql -u root --password=Canary-Pw-91x",
        ),
        (
            "password flag with a space",
            "sshpass --password 'Canary Pw 92x' ssh host",
        ),
        (
            "key=value",
            "login ok user=bob password=Canary-Pw-93x src=10.0.0.1",
        ),
        (
            "env assignment",
            "export SOC_API_TOKEN=CanaryTok94xxxxxxxxxxxxxxxxxxx",
        ),
        (
            "json field",
            r#"{"user":"bob","client_secret":"Canary-Sec-95x"}"#,
        ),
        ("header", "Authorization: Bearer CanaryBearer96xxxxxxxxxxxx"),
        (
            "basic auth header",
            "authorization: Basic Q2FuYXJ5OnB3OTd4eA==",
        ),
        ("bearer alone", "curl -H 'X: bearer CanaryBearer98xxxxxxxx'"),
        (
            "url credentials",
            "GET https://admin:Canary-Url-99x@db.internal/x",
        ),
        ("aws key id", "AccessKeyId AKIACANARY0000000100 used"),
        (
            "aws secret",
            "aws_secret_access_key = CanaryAwsSecret101xxxxxxxxxxxxxxxx",
        ),
        ("github token", "ghp_Canary102xxxxxxxxxxxxxxxxxxxxxxxxx"),
        ("slack token", "xoxb-Canary103-xxxxxxxxxx"),
        ("openai key", "key sk-Canary104xxxxxxxxxxxxxxxxxxxx"),
        (
            "jwt",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYW5hcnkxMDUifQ.Canary105SignatureXX",
        ),
        (
            "private key",
            "-----BEGIN RSA PRIVATE KEY-----\nMIICanary106\n-----END RSA PRIVATE KEY-----",
        ),
        (
            "cut private key",
            "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlCanary107",
        ),
        ("api key header", "x-api-key: Canary-Key-108x"),
        ("cookie", "Cookie: session_id=Canary-Sess-109x"),
    ];

    /// The part of each canary that must not survive.
    fn secret_part(s: &str) -> Vec<&str> {
        s.split(|c: char| !c.is_alphanumeric())
            .filter(|w| w.contains("Canary") || w.contains("CANARY"))
            .collect()
    }

    #[test]
    fn every_canary_is_removed() {
        for (what, text) in CANARIES {
            let out = redact(text);
            for part in secret_part(text) {
                assert!(!out.contains(part), "{what}: {out}");
            }
            assert!(out.contains(REDACTED), "{what}: {out}");
        }
    }

    #[test]
    fn the_shape_stays() {
        assert_eq!(
            redact("login ok user=bob password=hunter22 src=10.0.0.1"),
            "login ok user=bob password=[REDACTED] src=10.0.0.1"
        );
        assert_eq!(
            redact("https://admin:pw123@db/x"),
            "https://admin:[REDACTED]@db/x"
        );
        assert_eq!(
            redact("Authorization: Bearer abcdefghijklmnop"),
            "Authorization: Bearer [REDACTED]"
        );
    }

    #[test]
    fn plain_log_text_is_left_alone() {
        for text in [
            "Failed password for invalid user admin from 10.0.0.5 port 22 ssh2",
            "sudo: bob : command not allowed ; COMMAND=/bin/cat /etc/shadow",
            "token_count=500 basic setup finished",
            "SELECT uid FROM events WHERE message LIKE '%password=%'",
            "GET /login?next=/home HTTP/1.1 200",
        ] {
            assert_eq!(redact(text), text);
            assert!(matches!(redact(text), Cow::Borrowed(_)));
        }
    }

    #[test]
    fn json_fields_named_like_credentials_lose_their_values() {
        let v = serde_json::json!({
            "user": "bob",
            "password": "x",
            "nested": [{"api_key": 12345, "note": "token=Canary-Tok-110x"}],
        });
        let out = redact_json(&v).to_string();
        assert!(!out.contains("\"x\""), "{out}");
        assert!(!out.contains("12345"), "{out}");
        assert!(!out.contains("Canary"), "{out}");
        assert!(out.contains("bob"), "{out}");
    }
}
