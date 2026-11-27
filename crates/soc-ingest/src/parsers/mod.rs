//! Parsers turn one input record into OCSF events.
//!
//! Parsers are chosen by name in source config (`parser = "aws_waf"`). The
//! design calls for VRL programs as the long-term parser format (content,
//! versioned with sample files); these built-in Rust parsers cover the Phase 1
//! log types and implement the same [`Parser`] trait a VRL runner will.

mod aws;
mod gcp;
mod json;
mod m365;
pub mod syslog;
pub mod vrl;

use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde_json::Value;
use soc_schema::Event;

pub use aws::{AwsWafParser, CloudTrailParser};
pub use gcp::{GcpAuditParser, GcpCloudArmorParser};
pub use json::JsonParser;
pub use m365::M365AuditParser;
pub use syslog::SyslogParser;
pub use vrl::{VrlCompileError, VrlParser};

/// Why a record could not be parsed.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("{0}")]
pub struct ParseError(pub String);

impl ParseError {
    pub fn new(msg: impl Into<String>) -> Self {
        Self(msg.into())
    }
}

/// Turns one record into events. One record may hold several events (a
/// CloudTrail file object with a `Records` array).
pub trait Parser: Send + Sync {
    /// The log type stored in `source_type`, e.g. `aws:waf`.
    fn source_type(&self) -> &'static str;

    fn parse(&self, source_name: &str, record: &str) -> Result<Vec<Event>, ParseError>;
}

/// VRL parsers shipped with the platform: (name, source_type, program).
pub const BUNDLED_VRL: &[(&str, &str, &str)] = &[(
    "nginx_access",
    "nginx:access",
    include_str!("../../../../content/parsers/nginx_access.vrl"),
)];

/// Parsers by name.
#[derive(Clone)]
pub struct ParserRegistry {
    parsers: HashMap<String, Arc<dyn Parser>>,
}

impl ParserRegistry {
    /// All built-in parsers.
    pub fn with_builtins() -> Self {
        let mut r = Self {
            parsers: HashMap::new(),
        };
        r.register("json", JsonParser);
        r.register("syslog", SyslogParser);
        r.register("cloudtrail", CloudTrailParser);
        r.register("aws_waf", AwsWafParser);
        r.register("gcp_audit", GcpAuditParser);
        r.register("gcp_cloud_armor", GcpCloudArmorParser);
        r.register("m365", M365AuditParser);
        // Bundled VRL content.
        for (name, st, src) in BUNDLED_VRL {
            match VrlParser::compile(name, src, Some(st)) {
                Ok(p) => r.register(name, p),
                Err(e) => tracing::error!(error = %e, "bundled parser does not compile"),
            }
        }
        r
    }

    pub fn register(&mut self, name: &str, parser: impl Parser + 'static) {
        self.parsers.insert(name.to_string(), Arc::new(parser));
    }

    pub fn get(&self, name: &str) -> Option<Arc<dyn Parser>> {
        self.parsers.get(name).cloned()
    }

    pub fn names(&self) -> Vec<String> {
        let mut v: Vec<_> = self.parsers.keys().cloned().collect();
        v.sort();
        v
    }
}

// ---- helpers shared by parsers ----

pub(crate) fn parse_json(record: &str) -> Result<Value, ParseError> {
    serde_json::from_str(record).map_err(|e| ParseError::new(format!("invalid JSON: {e}")))
}

/// Follows a dotted path in a JSON value.
pub(crate) fn path<'a>(v: &'a Value, p: &str) -> Option<&'a Value> {
    p.split('.').try_fold(v, |cur, k| cur.get(k))
}

pub(crate) fn str_at(v: &Value, p: &str) -> Option<String> {
    match path(v, p)? {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

pub(crate) fn int_at(v: &Value, p: &str) -> Option<i64> {
    match path(v, p)? {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.parse().ok(),
        _ => None,
    }
}

/// Parses RFC 3339 text or epoch numbers (seconds or milliseconds).
pub(crate) fn time_from(v: &Value) -> Option<DateTime<Utc>> {
    match v {
        Value::String(s) => DateTime::parse_from_rfc3339(s)
            .ok()
            .map(|d| d.with_timezone(&Utc))
            .or_else(|| s.parse::<i64>().ok().and_then(epoch)),
        Value::Number(n) => n.as_i64().and_then(epoch),
        _ => None,
    }
}

fn epoch(n: i64) -> Option<DateTime<Utc>> {
    // Values above year 2286 in seconds are taken as milliseconds.
    if n > 10_000_000_000 {
        DateTime::from_timestamp_millis(n)
    } else {
        DateTime::from_timestamp(n, 0)
    }
}

/// Copies the fields that have no column into `unmapped`.
pub(crate) fn unmapped(v: &Value, keys: &[&str]) -> Option<Value> {
    v.as_object()?;
    let mut out = serde_json::Map::new();
    for k in keys {
        if let Some(x) = path(v, k)
            && !x.is_null()
        {
            out.insert(k.replace('.', "_"), x.clone());
        }
    }
    (!out.is_empty()).then_some(Value::Object(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_has_builtins() {
        let r = ParserRegistry::with_builtins();
        for n in [
            "json",
            "syslog",
            "cloudtrail",
            "aws_waf",
            "gcp_audit",
            "gcp_cloud_armor",
            "m365",
            "nginx_access",
        ] {
            assert!(r.get(n).is_some(), "{n}");
        }
    }

    #[test]
    fn times_parse_in_several_forms() {
        let a = time_from(&Value::String("2026-11-26T01:02:03Z".into())).unwrap();
        let b = time_from(&serde_json::json!(1795654923)).unwrap();
        let c = time_from(&serde_json::json!(1795654923000i64)).unwrap();
        assert_eq!(a.to_rfc3339(), "2026-11-26T01:02:03+00:00");
        assert_eq!(b, c);
        assert_eq!(b.timestamp(), 1795654923);
    }
}
