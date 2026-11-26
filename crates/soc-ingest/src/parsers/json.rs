//! Generic JSON parser for apps that already log JSON.

use chrono::Utc;
use serde_json::Value;
use soc_schema::Event;

use super::{ParseError, Parser, parse_json, str_at, time_from};

/// Maps common keys (`time`, `timestamp`, `@timestamp`, `message`, `msg`,
/// `host`, `user`, `src_ip`) and keeps the rest in `unmapped`.
#[derive(Default)]
pub struct JsonParser;

const TIME_KEYS: &[&str] = &["time", "timestamp", "@timestamp", "ts"];
const MESSAGE_KEYS: &[&str] = &["message", "msg", "log"];
const HOST_KEYS: &[&str] = &["host", "hostname", "host.name"];
const USER_KEYS: &[&str] = &["user", "user_name", "user.name", "username"];
const SRC_IP_KEYS: &[&str] = &["src_ip", "client_ip", "remote_addr", "source.ip"];

fn first(v: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| str_at(v, k))
}

impl Parser for JsonParser {
    fn source_type(&self) -> &'static str {
        "json"
    }

    fn parse(&self, source_name: &str, record: &str) -> Result<Vec<Event>, ParseError> {
        let v = parse_json(record)?;
        if !v.is_object() {
            return Err(ParseError::new("expected a JSON object"));
        }
        let time = TIME_KEYS
            .iter()
            .find_map(|k| v.get(*k).and_then(time_from))
            .unwrap_or_else(Utc::now);
        let mut e = Event::new(time, source_name, self.source_type());
        e.message = first(&v, MESSAGE_KEYS);
        e.device_hostname = first(&v, HOST_KEYS);
        e.actor_user_name = first(&v, USER_KEYS);
        e.src_endpoint_ip = first(&v, SRC_IP_KEYS);
        let mut rest = v.as_object().cloned().unwrap_or_default();
        for k in TIME_KEYS
            .iter()
            .chain(MESSAGE_KEYS)
            .chain(HOST_KEYS)
            .chain(USER_KEYS)
            .chain(SRC_IP_KEYS)
        {
            rest.remove(*k);
        }
        e.unmapped = (!rest.is_empty()).then_some(Value::Object(rest));
        e.raw_data = Some(record.to_string());
        Ok(vec![e])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_common_keys() {
        let ev = JsonParser
            .parse(
                "app",
                r#"{"@timestamp":"2026-11-26T08:00:00Z","msg":"login ok","host":"web1","user":"bob","extra":1}"#,
            )
            .unwrap();
        let e = &ev[0];
        assert_eq!(e.message.as_deref(), Some("login ok"));
        assert_eq!(e.device_hostname.as_deref(), Some("web1"));
        assert_eq!(e.actor_user_name.as_deref(), Some("bob"));
        assert_eq!(e.unmapped, Some(serde_json::json!({"extra": 1})));
        assert_eq!(e.time.to_rfc3339(), "2026-11-26T08:00:00+00:00");
    }

    #[test]
    fn rejects_non_objects() {
        assert!(JsonParser.parse("app", "[1,2]").is_err());
        assert!(JsonParser.parse("app", "nope").is_err());
    }
}
