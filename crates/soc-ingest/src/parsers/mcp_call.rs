//! MCP tool call logs (parser `mcp_call`, source type `mcp:call`; ADR 0047).
//!
//! One JSON object per call, as rust-soc's own MCP server writes them and
//! as an MCP proxy or gateway can be made to:
//!
//! ```json
//! {"time": "2026-12-20T03:00:00Z", "server": "rust-soc", "tool": "search",
//!  "caller": "alice", "key_id": "k-7f3a", "client": "claude-code/2.1",
//!  "outcome": "ok", "read_only": true, "args_digest": "sha256:9c1e…",
//!  "args_bytes": 120, "result_bytes": 5300, "id": "42"}
//! ```
//!
//! Only `tool` is required; `time` defaults to when the line was read. The
//! log holds no prompt, response or argument text: a digest and sizes. An
//! event is API Activity: `api_operation` is the tool, `api_service_name`
//! the server, `actor_user_name` the caller, `actor_user_uid` the key or
//! token id, `http_request_user_agent` the client, `status` Success or
//! Failure (`outcome` `error` and `refused` are failures). `read_only`,
//! `args_digest`, `args_bytes`, `result_bytes` and `outcome` stay in the
//! raw record, which is kept as JSON. A line with an `id` gets a stable
//! event id, so one sent twice is stored once.

use chrono::Utc;
use serde_json::Value;
use soc_schema::{Event, ocsf};

use super::{ParseError, Parser, parse_json, str_at, time_from};

pub struct McpCallParser;

/// The first of these keys that holds text.
fn first(v: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| str_at(v, k))
}

impl Parser for McpCallParser {
    fn source_type(&self) -> &'static str {
        "mcp:call"
    }

    fn parse(&self, source_name: &str, record: &str) -> Result<Vec<Event>, ParseError> {
        let v = parse_json(record.trim())?;
        if !v.is_object() {
            return Err(ParseError::new("an MCP call record is a JSON object"));
        }
        let tool = first(&v, &["tool", "tool_name", "params.name"])
            .ok_or_else(|| ParseError::new("MCP call record without a tool"))?;
        let time = ["time", "timestamp", "ts"]
            .iter()
            .find_map(|k| v.get(*k).and_then(time_from))
            .unwrap_or_else(Utc::now);
        let read_only = v.get("read_only").and_then(Value::as_bool);
        let mut e = Event::new(time, source_name, self.source_type()).with_class(
            ocsf::class::API_ACTIVITY,
            match read_only {
                Some(true) => ocsf::activity::READ,
                Some(false) => ocsf::activity::UPDATE,
                None => ocsf::activity::OTHER,
            },
        );
        let server = first(&v, &["server", "server_name"]);
        if let Some(id) = first(&v, &["id", "request_id"]) {
            e.uid = soc_schema::stable_uid(&[
                "mcp:call",
                server.as_deref().unwrap_or(""),
                &id,
                &time.to_rfc3339(),
            ]);
        }
        let outcome = first(&v, &["outcome", "status"]).map(|o| o.to_ascii_lowercase());
        e.status = match outcome.as_deref() {
            Some("ok" | "success" | "true") => Some("Success".into()),
            Some("error" | "refused" | "denied" | "failure" | "false") => Some("Failure".into()),
            _ => None,
        };
        e.product_name = Some("MCP".into());
        e.api_operation = Some(tool.clone());
        e.api_service_name = server.clone();
        e.actor_user_name = first(&v, &["caller", "user"]);
        e.actor_user_uid = first(&v, &["key_id", "token_id"]);
        e.http_request_user_agent = first(&v, &["client", "user_agent"]);
        e.src_endpoint_ip = first(&v, &["ip", "client_ip"]);
        e.message = Some(format!(
            "MCP {} called {tool}{}{}",
            e.actor_user_name.as_deref().unwrap_or("?"),
            server.map(|s| format!(" on {s}")).unwrap_or_default(),
            outcome.map(|o| format!(" ({o})")).unwrap_or_default(),
        ));
        e.raw_data = Some(v.to_string());
        Ok(vec![e])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calls_become_api_activity() {
        let line = r#"{"time":"2026-12-20T03:00:00Z","server":"rust-soc","tool":"search","caller":"alice","key_id":"k-7f3a","client":"claude-code/2.1","outcome":"ok","read_only":true,"args_digest":"sha256:9c1e","args_bytes":120,"result_bytes":5300,"id":"42"}"#;
        let e = McpCallParser.parse("mcp", line).unwrap().remove(0);
        assert_eq!(e.source_type, "mcp:call");
        assert_eq!(e.class_uid, ocsf::class::API_ACTIVITY);
        assert_eq!(e.activity_id, ocsf::activity::READ);
        assert_eq!(e.api_operation.as_deref(), Some("search"));
        assert_eq!(e.api_service_name.as_deref(), Some("rust-soc"));
        assert_eq!(e.actor_user_name.as_deref(), Some("alice"));
        assert_eq!(e.actor_user_uid.as_deref(), Some("k-7f3a"));
        assert_eq!(e.status.as_deref(), Some("Success"));
        assert_eq!(e.time.to_rfc3339(), "2026-12-20T03:00:00+00:00");
        assert!(soc_schema::is_stable_uid(&e.uid));
        let again = McpCallParser.parse("mcp", line).unwrap().remove(0);
        assert_eq!(e.uid, again.uid);
        let raw: Value = serde_json::from_str(e.raw_data.as_deref().unwrap()).unwrap();
        assert_eq!(raw["result_bytes"], 5300);

        let e = McpCallParser
            .parse(
                "mcp",
                r#"{"tool_name":"add_case_comment","user":"bob","outcome":"refused","read_only":false}"#,
            )
            .unwrap()
            .remove(0);
        assert_eq!(e.status.as_deref(), Some("Failure"));
        assert_eq!(e.activity_id, ocsf::activity::UPDATE);
        assert!(!soc_schema::is_stable_uid(&e.uid));
        assert!(McpCallParser.parse("mcp", r#"{"caller":"x"}"#).is_err());
        assert!(McpCallParser.parse("mcp", "[1]").is_err());
    }
}
