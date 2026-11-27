//! Parsers written in VRL (Vector Remap Language): content, not code.
//!
//! The program receives each record as `.`: the JSON object itself when the
//! record is JSON, otherwise `{"message": "<the line>"}`. It sets fields
//! named like the events table's columns (`.time`, `.class_uid`,
//! `.activity_id`, `.src_endpoint_ip`, `.http_response_code`, …); any other
//! field goes to `unmapped`. `abort` drops the record. Setting `.` to an
//! array emits one event per element.
//!
//! Only VRL's core functions are compiled in: no network, environment,
//! system or crypto functions, so a parser cannot reach out of the process
//! or read secrets.

use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use soc_schema::{Event, FIELDS};
use vrl::compiler::state::RuntimeState;
use vrl::compiler::{Context, ExpressionError, Program, TargetValue, TimeZone};
use vrl::value::{Secrets, Value as VrlValue};

use super::{ParseError, Parser};

pub struct VrlParser {
    name: String,
    source_type: &'static str,
    program: Program,
}

/// A compile error, formatted like the VRL CLI shows it (source, caret, hint).
#[derive(Debug, thiserror::Error)]
#[error("parser {name}: VRL program does not compile:\n{report}")]
pub struct VrlCompileError {
    pub name: String,
    pub report: String,
}

impl VrlParser {
    /// Compiles `source`. `source_type` defaults to `vrl:<name>`.
    pub fn compile(
        name: &str,
        source: &str,
        source_type: Option<&str>,
    ) -> Result<Self, VrlCompileError> {
        let fns = vrl::stdlib::all();
        let compiled = vrl::compiler::compile(source, &fns).map_err(|diags| VrlCompileError {
            name: name.to_string(),
            report: vrl::diagnostic::Formatter::new(source, diags).to_string(),
        })?;
        if !compiled.warnings.is_empty() {
            tracing::warn!(parser = name, warnings = %vrl::diagnostic::Formatter::new(source, compiled.warnings), "VRL warnings");
        }
        // The trait returns &'static str; parsers live for the whole process.
        let st: &'static str = Box::leak(
            source_type
                .map(str::to_string)
                .unwrap_or_else(|| format!("vrl:{name}"))
                .into_boxed_str(),
        );
        Ok(Self {
            name: name.to_string(),
            source_type: st,
            program: compiled.program,
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Runs the program on one record. `None`: the program aborted (drop it).
    fn run(&self, record: &str) -> Result<Option<Value>, ParseError> {
        let input = match serde_json::from_str::<Value>(record) {
            Ok(v @ Value::Object(_)) => v,
            _ => serde_json::json!({ "message": record }),
        };
        let mut target = TargetValue {
            value: VrlValue::from(input),
            metadata: VrlValue::Object(Default::default()),
            secrets: Secrets::default(),
        };
        let mut state = RuntimeState::default();
        let tz = TimeZone::default();
        let mut ctx = Context::new(&mut target, &mut state, &tz);
        match self.program.resolve(&mut ctx) {
            // `return` ends the program early with `.` as it stands.
            Ok(_) | Err(ExpressionError::Return { .. }) => {}
            Err(ExpressionError::Abort { .. }) => return Ok(None),
            Err(e) => return Err(ParseError::new(format!("VRL: {e}"))),
        }
        serde_json::to_value(&target.value)
            .map(Some)
            .map_err(|e| ParseError::new(format!("VRL output: {e}")))
    }

    /// Builds an event from one output object.
    fn to_event(
        &self,
        source_name: &str,
        record: &str,
        out: Map<String, Value>,
    ) -> Result<Event, ParseError> {
        let time = match out.get("time") {
            Some(Value::String(s)) => DateTime::parse_from_rfc3339(s)
                .map(|d| d.with_timezone(&Utc))
                .map_err(|_| ParseError::new(format!("time {s:?} is not an RFC 3339 timestamp")))?,
            Some(other) => {
                return Err(ParseError::new(format!(
                    "time must be a timestamp, got {other}"
                )));
            }
            None => Utc::now(),
        };
        let base = Event::new(time, source_name, self.source_type);
        let mut obj = match serde_json::to_value(&base).expect("event serializes") {
            Value::Object(o) => o,
            _ => unreachable!("an event serializes to an object"),
        };
        let mut extra = Map::new();
        // Kept by the platform, not set by parsers.
        const RESERVED: &[&str] = &[
            "uid",
            "received_time",
            "source_name",
            "source_type",
            "category_uid",
            "type_uid",
        ];
        for (k, v) in out {
            if k == "time" || v.is_null() {
                continue;
            }
            if RESERVED.contains(&k.as_str()) {
                extra.insert(k, v);
            } else if FIELDS.iter().any(|f| f.name == k) && k != "unmapped" {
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
        let e: Event = serde_json::from_value(Value::Object(obj))
            .map_err(|e| ParseError::new(format!("a field has the wrong type: {e}")))?;
        let (class, activity) = (e.class_uid, e.activity_id);
        Ok(e.with_class(class, activity))
    }
}

impl Parser for VrlParser {
    fn source_type(&self) -> &'static str {
        self.source_type
    }

    fn parse(&self, source_name: &str, record: &str) -> Result<Vec<Event>, ParseError> {
        let outputs = match self.run(record)? {
            None => return Ok(vec![]),
            Some(Value::Array(items)) => items,
            Some(v) => vec![v],
        };
        outputs
            .into_iter()
            .map(|o| match o {
                Value::Object(m) => self.to_event(source_name, record, m),
                other => Err(ParseError::new(format!(
                    "VRL must produce an object, got {other}"
                ))),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use soc_schema::ocsf;

    const NGINX: &str = include_str!("../../../../content/parsers/nginx_access.vrl");

    #[test]
    fn nginx_combined_log_to_http_activity() {
        let p = VrlParser::compile("nginx_access", NGINX, Some("nginx:access")).unwrap();
        let line = r#"203.0.113.7 - - [27/Nov/2026:10:15:32 +0000] "GET /admin/login.php?next=%2F HTTP/1.1" 403 512 "-" "sqlmap/1.8""#;
        let e = &p.parse("web", line).unwrap()[0];
        assert_eq!(e.class_uid, ocsf::class::HTTP_ACTIVITY);
        assert_eq!(e.activity_id, ocsf::activity::HTTP_GET);
        assert_eq!(
            e.type_uid,
            ocsf::class::HTTP_ACTIVITY * 100 + ocsf::activity::HTTP_GET as u32
        );
        assert_eq!(e.src_endpoint_ip.as_deref(), Some("203.0.113.7"));
        assert_eq!(e.http_request_method.as_deref(), Some("GET"));
        assert_eq!(
            e.http_request_url.as_deref(),
            Some("/admin/login.php?next=%2F")
        );
        assert_eq!(e.http_response_code, Some(403));
        assert_eq!(e.http_request_user_agent.as_deref(), Some("sqlmap/1.8"));
        assert_eq!(e.status.as_deref(), Some("Failure"));
        assert_eq!(e.severity_id, ocsf::severity::LOW);
        assert_eq!(e.time.to_rfc3339(), "2026-11-27T10:15:32+00:00");
        assert_eq!(e.source_type, "nginx:access");
        assert_eq!(e.raw_data.as_deref(), Some(line));
        assert_eq!(e.unmapped.as_ref().unwrap()["size"], 512);
    }

    #[test]
    fn server_errors_and_unparsable_lines() {
        let p = VrlParser::compile("nginx_access", NGINX, None).unwrap();
        let line = r#"198.51.100.9 - - [27/Nov/2026:10:16:00 +0000] "POST /api/upload HTTP/1.1" 502 0 "-" "curl/8.5""#;
        let e = &p.parse("web", line).unwrap()[0];
        assert_eq!(e.severity_id, ocsf::severity::MEDIUM);
        assert_eq!(e.activity_id, ocsf::activity::HTTP_POST);
        assert_eq!(e.source_type, "vrl:nginx_access");
        assert!(p.parse("web", "not an access log line").is_err());
    }

    #[test]
    fn json_input_abort_arrays_and_unmapped() {
        let src = r#"
            if .level == "debug" { abort }
            .time = .ts
            .class_uid = 3002
            .activity_id = 1
            .actor_user_name = .user
            .team = "blue"
            del(.ts); del(.user); del(.level)
            . = [., merge(., {"actor_user_name": "second"})]
        "#;
        let p = VrlParser::compile("t", src, None).unwrap();
        assert!(
            p.parse("s", r#"{"level":"debug","ts":"2026-11-27T00:00:00Z"}"#)
                .unwrap()
                .is_empty()
        );
        let out = p
            .parse(
                "s",
                r#"{"level":"info","ts":"2026-11-27T00:00:00Z","user":"alice"}"#,
            )
            .unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].actor_user_name.as_deref(), Some("alice"));
        assert_eq!(out[1].actor_user_name.as_deref(), Some("second"));
        assert_eq!(out[0].type_uid, 300_201);
        assert_eq!(out[0].unmapped.as_ref().unwrap()["team"], "blue");
        assert_ne!(out[0].uid, out[1].uid);
    }

    #[test]
    fn reserved_fields_cannot_be_overridden_and_types_are_checked() {
        let p = VrlParser::compile(
            "t",
            r#".source_name = "spoofed"; .uid = "x"; .message = "hi""#,
            None,
        )
        .unwrap();
        let e = &p.parse("real", "line").unwrap()[0];
        assert_eq!(e.source_name, "real");
        assert_ne!(e.uid, "x");
        assert_eq!(e.unmapped.as_ref().unwrap()["source_name"], "spoofed");
        let bad = VrlParser::compile("t", r#".http_response_code = "ok""#, None).unwrap();
        assert!(bad.parse("s", "line").unwrap_err().0.contains("wrong type"));
    }

    #[test]
    fn compile_errors_show_the_source() {
        let e = VrlParser::compile("broken", ".x = parse_json(", None)
            .err()
            .unwrap();
        assert!(e.to_string().contains("broken"));
        assert!(e.report.contains("parse_json"), "{}", e.report);
        // No network or environment access is compiled in.
        assert!(VrlParser::compile("t", r#".x = get_env_var!("HOME")"#, None).is_err());
        assert!(
            VrlParser::compile("t", r#".x = http_request!("http://example.com")"#, None).is_err()
        );
    }
}
