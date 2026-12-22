//! Parsers turn one input record into OCSF events.
//!
//! Parsers are chosen by name in source config (`parser = "aws_waf"`). The
//! design calls for VRL programs as the long-term parser format (content,
//! versioned with sample files); these built-in Rust parsers cover the Phase 1
//! log types and implement the same [`Parser`] trait a VRL runner will.

pub mod auditd;
mod aws;
mod database;
mod gcp;
mod json;
mod m365;
mod mcp_call;
mod network;
mod siem;
pub mod syslog;
pub mod vrl;
pub mod zone;

use std::collections::HashMap;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use serde_json::Value;
use soc_schema::Event;

pub use auditd::AuditdParser;
pub use aws::{AwsWafParser, CloudTrailParser};
pub use database::{MysqlAuditParser, PgAuditParser};
pub use gcp::{GcpAuditParser, GcpCloudArmorParser};
pub use json::JsonParser;
pub use m365::M365AuditParser;
pub use mcp_call::McpCallParser;
pub use network::{
    AwsVpcFlowParser, NetfilterParser, SuricataEveParser, ZeekParser, suricata_severity,
};
pub use siem::{EcsParser, WazuhAlertsParser};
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

    /// Like [`parse`](Self::parse), but a bad part of a record that holds
    /// several does not take the good ones with it. An error means that
    /// nothing in the record could be read.
    fn parse_each(&self, source_name: &str, record: &str) -> Result<Parsed, ParseError> {
        self.parse(source_name, record).map(|events| Parsed {
            events,
            failed: Vec::new(),
        })
    }
}

/// What [`Parser::parse_each`] made of one record.
#[derive(Debug, Default)]
pub struct Parsed {
    pub events: Vec<Event>,
    /// The parts that could not be read: why, and their text.
    pub failed: Vec<(ParseError, String)>,
}

/// Changes or drops events after a parser made them (add-on scripts).
pub trait Transform: Send + Sync {
    fn name(&self) -> &str;

    /// `None` drops the event.
    fn transform(&self, event: Event) -> Result<Option<Event>, ParseError>;
}

/// A parser followed by transforms, registered under its own name. Sources
/// use it like any parser, so they need no change for add-ons.
pub struct TransformedParser {
    base: Arc<dyn Parser>,
    transforms: Vec<Arc<dyn Transform>>,
}

impl TransformedParser {
    pub fn new(base: Arc<dyn Parser>, transforms: Vec<Arc<dyn Transform>>) -> Self {
        Self { base, transforms }
    }
}

impl Parser for TransformedParser {
    fn source_type(&self) -> &'static str {
        self.base.source_type()
    }

    fn parse(&self, source_name: &str, record: &str) -> Result<Vec<Event>, ParseError> {
        let mut out = Vec::new();
        for e in self.base.parse(source_name, record)? {
            out.extend(self.transformed(e)?);
        }
        Ok(out)
    }

    fn parse_each(&self, source_name: &str, record: &str) -> Result<Parsed, ParseError> {
        let base = self.base.parse_each(source_name, record)?;
        let mut out = Parsed {
            events: Vec::with_capacity(base.events.len()),
            failed: base.failed,
        };
        for e in base.events {
            let text = e.raw_data.clone();
            match self.transformed(e) {
                Ok(e) => out.events.extend(e),
                Err(err) => out
                    .failed
                    .push((err, text.unwrap_or_else(|| record.to_string()))),
            }
        }
        Ok(out)
    }
}

impl TransformedParser {
    /// An event after every transform; `None` when one dropped it.
    fn transformed(&self, mut e: Event) -> Result<Option<Event>, ParseError> {
        for t in &self.transforms {
            match t
                .transform(e)
                .map_err(|err| ParseError::new(format!("transform {}: {}", t.name(), err.0)))?
            {
                Some(next) => e = next,
                None => return Ok(None),
            }
        }
        Ok(Some(e))
    }
}

/// Fields the platform sets; a parser or transform cannot change them.
pub const RESERVED_FIELDS: &[&str] = &[
    "uid",
    "received_time",
    "source_name",
    "source_type",
    "category_uid",
    "type_uid",
];

/// Builds an event from an object of fields named like the events table's
/// columns, as a script produces it. Unknown and reserved fields go to
/// `unmapped`; `time` must be RFC 3339 (default: now); `raw_data` defaults
/// to the record.
pub fn fields_to_event(
    source_name: &str,
    source_type: &str,
    record: &str,
    out: serde_json::Map<String, Value>,
) -> Result<Event, ParseError> {
    let time = match out.get("time") {
        Some(v) => parse_time_field(v)?,
        None => Utc::now(),
    };
    let base = Event::new(time, source_name, source_type);
    let mut obj = match serde_json::to_value(&base).expect("event serializes") {
        Value::Object(o) => o,
        _ => unreachable!("an event serializes to an object"),
    };
    let mut extra = serde_json::Map::new();
    for (k, v) in out {
        if k == "time" || v.is_null() {
            continue;
        }
        if RESERVED_FIELDS.contains(&k.as_str()) {
            extra.insert(k, v);
        } else if soc_schema::FIELDS.iter().any(|f| f.name == k) && k != "unmapped" {
            obj.insert(k, v);
        } else {
            extra.insert(k, v);
        }
    }
    if obj.get("raw_data").is_none_or(Value::is_null) {
        obj.insert("raw_data".into(), Value::String(record.to_string()));
    }
    if !extra.is_empty() {
        obj.insert("unmapped".into(), Value::Object(extra));
    }
    finish_event(obj)
}

/// Applies a transform's output to the event it was given. The output is
/// the whole event as fields: reserved fields keep their values, a field
/// left out or set to nil is cleared, unknown fields go to `unmapped`
/// (merged with an `unmapped` object the output sets).
pub fn apply_fields(
    original: &Event,
    out: serde_json::Map<String, Value>,
) -> Result<Event, ParseError> {
    let orig = match serde_json::to_value(original).expect("event serializes") {
        Value::Object(o) => o,
        _ => unreachable!("an event serializes to an object"),
    };
    let mut obj = serde_json::Map::new();
    for k in RESERVED_FIELDS {
        if let Some(v) = orig.get(*k) {
            obj.insert((*k).to_string(), v.clone());
        }
    }
    let mut unmapped = serde_json::Map::new();
    for (k, v) in out {
        if v.is_null() || RESERVED_FIELDS.contains(&k.as_str()) {
            continue;
        }
        if k == "unmapped" {
            match v {
                Value::Object(m) => unmapped.extend(m),
                other => {
                    return Err(ParseError::new(format!(
                        "unmapped must be a table, got {other}"
                    )));
                }
            }
        } else if k == "time" {
            let t = parse_time_field(&v)?;
            obj.insert(k, serde_json::to_value(t).expect("time serializes"));
        } else if soc_schema::FIELDS.iter().any(|f| f.name == k) {
            obj.insert(k, v);
        } else {
            unmapped.insert(k, v);
        }
    }
    if !obj.contains_key("time") {
        obj.insert("time".into(), orig["time"].clone());
    }
    if !unmapped.is_empty() {
        obj.insert("unmapped".into(), Value::Object(unmapped));
    }
    finish_event(obj)
}

fn parse_time_field(v: &Value) -> Result<DateTime<Utc>, ParseError> {
    match v {
        Value::String(s) => DateTime::parse_from_rfc3339(s)
            .map(|d| d.with_timezone(&Utc))
            .map_err(|_| ParseError::new(format!("time {s:?} is not an RFC 3339 timestamp"))),
        other => Err(ParseError::new(format!(
            "time must be a timestamp, got {other}"
        ))),
    }
}

/// Deserializes and derives the class fields (`category_uid`, `type_uid`).
fn finish_event(obj: serde_json::Map<String, Value>) -> Result<Event, ParseError> {
    let e: Event = serde_json::from_value(Value::Object(obj))
        .map_err(|e| ParseError::new(format!("a field has the wrong type: {e}")))?;
    let (class, activity) = (e.class_uid, e.activity_id);
    Ok(e.with_class(class, activity))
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
        r.register("auditd", AuditdParser);
        r.register("aws_vpcflow", AwsVpcFlowParser);
        r.register("zeek", ZeekParser);
        r.register("suricata_eve", SuricataEveParser);
        r.register("netfilter", NetfilterParser);
        r.register("pgaudit", PgAuditParser);
        r.register("mysql_audit", MysqlAuditParser);
        r.register("cloudtrail", CloudTrailParser);
        r.register("aws_waf", AwsWafParser);
        r.register("gcp_audit", GcpAuditParser);
        r.register("gcp_cloud_armor", GcpCloudArmorParser);
        r.register("m365", M365AuditParser);
        r.register("wazuh_alerts", WazuhAlertsParser);
        r.register("ecs", EcsParser);
        r.register("mcp_call", McpCallParser);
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

    pub fn register_arc(&mut self, name: &str, parser: Arc<dyn Parser>) {
        self.parsers.insert(name.to_string(), parser);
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
            "auditd",
            "aws_vpcflow",
            "zeek",
            "suricata_eve",
            "netfilter",
            "pgaudit",
            "mysql_audit",
            "cloudtrail",
            "aws_waf",
            "gcp_audit",
            "gcp_cloud_armor",
            "m365",
            "mcp_call",
            "nginx_access",
        ] {
            assert!(r.get(n).is_some(), "{n}");
        }
    }

    /// Found in the step 7 audit: the pgaudit parser sliced a string inside
    /// a multibyte character and panicked, and no ingest path catches a
    /// panic. Every line of each line-based sample, with a multibyte
    /// character put before or in place of each of its characters, must
    /// parse or be refused, never panic.
    #[test]
    fn no_parser_panics_on_multibyte_text_anywhere_in_a_line() {
        let samples: [(&str, &str); 8] = [
            (
                "auditd",
                include_str!("../../../../content/sigma/samples/linux_audit.log"),
            ),
            (
                "syslog",
                include_str!("../../../../content/sigma/samples/linux_auth.log"),
            ),
            (
                "netfilter",
                include_str!("../../../../content/sigma/samples/netfilter.log"),
            ),
            (
                "pgaudit",
                include_str!("../../../../content/sigma/samples/pgaudit.log"),
            ),
            (
                "mysql_audit",
                include_str!("../../../../content/sigma/samples/mysql_audit.jsonl"),
            ),
            (
                "zeek",
                include_str!("../../../../content/sigma/samples/zeek.jsonl"),
            ),
            (
                "suricata_eve",
                include_str!("../../../../content/sigma/samples/suricata_eve.jsonl"),
            ),
            (
                "aws_vpcflow",
                include_str!("../../../../content/sigma/samples/aws_vpcflow.log"),
            ),
        ];
        let r = ParserRegistry::with_builtins();
        let mut tried = 0usize;
        for (name, text) in samples {
            let p = r.get(name).expect(name);
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                let cuts: Vec<usize> = line
                    .char_indices()
                    .map(|(i, _)| i)
                    .chain([line.len()])
                    .collect();
                for w in cuts.windows(2) {
                    let (at, next) = (w[0], w[1]);
                    for m in ["é", "名前", "é: ", "\u{1F600}"] {
                        for input in [
                            format!("{}{m}{}", &line[..at], &line[at..]),
                            format!("{}{m}{}", &line[..at], &line[next..]),
                        ] {
                            tried += 1;
                            let res =
                                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                                    let _ = p.parse("s", &input);
                                }));
                            assert!(res.is_ok(), "{name} panicked on {input:?}");
                        }
                    }
                }
            }
        }
        assert!(tried > 100_000, "{tried}");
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
