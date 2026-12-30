use std::sync::Mutex as StdMutex;

use axum::Router;
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use super::*;
use crate::http::SseParser;
use crate::proto::Mode;
use crate::stdio::Stdio;

struct NoSecrets;
impl Secrets for NoSecrets {
    fn get(&self, name: &str) -> Option<String> {
        (name == "tok").then(|| "s3cret".to_string())
    }
}

fn cfg(v: Value) -> ServerConfig {
    serde_json::from_value(v).unwrap()
}

fn tool(name: &str, read_only: Option<bool>) -> Value {
    let mut t = json!({
        "name": name,
        "description": format!("{name} reads things"),
        "inputSchema": {"type": "object", "properties": {"filter": {"type": "string"}, "project": {"type": "string"}, "pageSize": {"type": "integer"}}},
    });
    if let Some(r) = read_only {
        t["annotations"] = json!({"readOnlyHint": r});
    }
    t
}

/// What a fake server answers: `None` for nothing (a notification).
fn answer_for(msg: &Value, modern: bool) -> Option<Value> {
    let id = msg.get("id")?.clone();
    let method = msg["method"].as_str().unwrap_or_default();
    let ok = |r: Value| Some(json!({"jsonrpc": "2.0", "id": id, "result": r}));
    let err = |c: i64, m: &str| {
        Some(json!({"jsonrpc": "2.0", "id": id, "error": {"code": c, "message": m}}))
    };
    match method {
        "initialize" if modern => err(-32601, "no initialize in 2026-07-28"),
        "initialize" => ok(
            json!({"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "fake", "version": "1"}}),
        ),
        "server/discover" if modern => {
            ok(json!({"supportedVersions": ["2026-07-28"], "resultType": "complete"}))
        }
        "tools/list" => {
            if modern
                && msg["params"]["_meta"]["io.modelcontextprotocol/protocolVersion"] != "2026-07-28"
            {
                return err(-32022, "no version in _meta");
            }
            ok(
                json!({"tools": [tool("list_log_entries", Some(true)), tool("delete_bucket", Some(false)), tool("plain", None)]}),
            )
        }
        "tools/call" => {
            let name = msg["params"]["name"].as_str().unwrap_or_default();
            let args = &msg["params"]["arguments"];
            if name == "ask_me" {
                return ok(json!({"resultType": "input_required", "inputRequests": {}}));
            }
            ok(json!({
                "content": [{"type": "text", "text": format!("called {name} with {args}")}, {"type": "image", "data": "xx"}],
                "structuredContent": {"entries": [{"insertId": "a"}], "args": args},
            }))
        }
        _ => err(-32601, "unknown"),
    }
}

/// A server on an in-memory pipe that first sends a ping request, a
/// notification and a banner line before each answer.
fn fake_pipe(modern: bool, max: usize) -> Stdio {
    let (client, server) = tokio::io::duplex(1 << 20);
    let (cr, cw) = tokio::io::split(client);
    tokio::spawn(async move {
        let (sr, mut sw) = tokio::io::split(server);
        let mut lines = BufReader::new(sr).lines();
        let mut pinged = false;
        while let Ok(Some(l)) = lines.next_line().await {
            let msg: Value = serde_json::from_str(&l).unwrap();
            // A 2026-07-28 client never answers (it sends no responses).
            assert!(
                !(modern && msg.get("method").is_none()),
                "a response to a modern server: {msg}"
            );
            if msg.get("id").is_none() {
                continue;
            }
            if modern && !pinged {
                // Requests a modern server may not send: dropped, not
                // answered.
                pinged = true;
                sw.write_all(b"{\"jsonrpc\":\"2.0\",\"id\":\"p1\",\"method\":\"ping\"}\n")
                    .await
                    .unwrap();
            }
            if !modern && !pinged && msg["method"] != "server/discover" {
                pinged = true;
                // A banner, then a batch (2025-03-26) of a ping and a
                // sampling request, then a notification.
                sw.write_all(b"starting fake server...\n[{\"jsonrpc\":\"2.0\",\"id\":\"p1\",\"method\":\"ping\"},{\"jsonrpc\":\"2.0\",\"id\":\"s1\",\"method\":\"sampling/createMessage\",\"params\":{}}]\n{\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{}}\n").await.unwrap();
                // The client answers both requests before reading on.
                for want in ["p1", "s1"] {
                    let a: Value =
                        serde_json::from_str(&lines.next_line().await.unwrap().unwrap()).unwrap();
                    assert_eq!(a["id"], want);
                    if want == "p1" {
                        assert_eq!(a["result"], json!({}));
                    } else {
                        assert_eq!(a["error"]["code"], -32601, "sampling is refused");
                    }
                }
            }
            if let Some(a) = answer_for(&msg, modern) {
                sw.write_all(format!("{a}\n").as_bytes()).await.unwrap();
            }
        }
    });
    Stdio::from_io(Box::new(cr), Box::new(cw), max)
}

#[tokio::test]
async fn stdio_speaks_old_and_new_servers_and_refuses_server_requests() {
    for modern in [false, true] {
        let mut t = proto::Transport::Stdio(fake_pipe(modern, 1 << 20));
        let mode = proto::negotiate_for_test(&mut t).await.unwrap();
        assert_eq!(
            mode,
            if modern {
                Mode::Stateless
            } else {
                Mode::Session("2025-06-18".into())
            }
        );
        let mut conn = proto::Conn::for_test(t, mode);
        let v = conn.request("tools/list", json!({}), &[]).await.unwrap();
        assert_eq!(v["tools"].as_array().unwrap().len(), 3, "modern={modern}");
    }
}

#[tokio::test]
async fn stdio_breaks_on_a_message_over_the_limit() {
    let mut t = proto::Transport::Stdio(fake_pipe(false, 64));
    let e = proto::negotiate_for_test(&mut t).await.unwrap_err();
    assert!(
        matches!(&e, proto::ConnError::Broken(m) if m.to_string().contains("over")),
        "{e:?}"
    );
}

/// A real child process: the old handshake, a call, and an environment
/// with only what the config gives.
#[tokio::test]
async fn a_program_runs_without_the_servers_environment() {
    let script = r#"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"server/discover"'*) printf '{"jsonrpc":"2.0","id":%s,"error":{"code":-32602,"message":"not initialized"}}\n' "$id" ;;
    *'"method":"initialize"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-11-25","capabilities":{}}}\n' "$id" ;;
    *'"method":"tools/list"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"env","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}]}}\n' "$id" ;;
    *'"method":"tools/call"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"given=%s secret=%s inherited=%s"}]}}\n' "$id" "$GIVEN" "$FROM_SECRET" "${CARGO_MANIFEST_DIR:-none}" ;;
  esac
done
"#;
    let s = Server::new(
        cfg(json!({
            "name": "sh", "command": "sh", "args": ["-c", script],
            "env": {"GIVEN": "yes"}, "env_secrets": {"FROM_SECRET": "tok"},
            "tools": ["env"],
        })),
        Arc::new(NoSecrets),
    )
    .unwrap();
    let r = s.call("env", Map::new()).await.unwrap();
    assert_eq!(r.text, "given=yes secret=s3cret inherited=none");
    // The connection is kept for the next call.
    assert_eq!(s.call("env", Map::new()).await.unwrap(), r);
    let e = s.call("other", Map::new()).await.unwrap_err();
    assert!(e.to_string().contains("not in its `tools`"), "{e}");
}

#[tokio::test]
async fn a_missing_program_or_secret_is_an_error_not_a_hang() {
    let s = Server::new(
        cfg(json!({"name": "x", "command": "/nonexistent/mcp", "tools": ["t"]})),
        Arc::new(NoSecrets),
    )
    .unwrap();
    assert!(
        s.tools()
            .await
            .unwrap_err()
            .to_string()
            .contains("starting")
    );
    let s = Server::new(
        cfg(json!({"name": "x", "command": "sh", "env_secrets": {"K": "missing"}, "tools": ["t"]})),
        Arc::new(NoSecrets),
    )
    .unwrap();
    assert!(s.tools().await.unwrap_err().to_string().contains("missing"));
}

/// One request as the fake saw it: method, then the `Mcp-Method`,
/// `Mcp-Name` and `MCP-Protocol-Version` headers, and whether the token
/// was sent.
type Request = (String, Option<String>, Option<String>, Option<String>, bool);

#[derive(Default)]
struct Seen {
    headers: Vec<Request>,
    expire_once: bool,
}

/// A 2026-07-28 server over HTTP that checks the headers and answers
/// calls as event streams.
async fn http_server(modern: bool) -> (String, Arc<StdMutex<Seen>>) {
    let seen = Arc::new(StdMutex::new(Seen {
        expire_once: !modern,
        ..Default::default()
    }));
    let s2 = seen.clone();
    let app = Router::new().route(
        "/mcp",
        post(move |headers: HeaderMap, body: String| {
            let seen = s2.clone();
            async move {
                let msg: Value = serde_json::from_str(&body).unwrap();
                let h = |k: &str| headers.get(k).map(|v| v.to_str().unwrap().to_string());
                let method = msg["method"].as_str().unwrap_or_default().to_string();
                {
                    let mut g = seen.lock().unwrap();
                    g.headers.push((
                        method.clone(),
                        h("mcp-method"),
                        h("mcp-name"),
                        h("mcp-protocol-version"),
                        h("authorization").as_deref() == Some("Bearer s3cret"),
                    ));
                }
                if modern {
                    if method != "server/discover"
                        && h("mcp-protocol-version").as_deref() != Some("2026-07-28")
                    {
                        return (StatusCode::BAD_REQUEST, "no version").into_response();
                    }
                } else {
                    // An older server: sessions, no server/discover.
                    if method == "initialize" {
                        let a = answer_for(&msg, false).unwrap();
                        return (
                            [
                                ("mcp-session-id", "sess-1"),
                                ("content-type", "application/json"),
                            ],
                            a.to_string(),
                        )
                            .into_response();
                    }
                    if method == "server/discover" {
                        // As older SDK servers answer a request without
                        // a session: 400 and an error with a null id.
                        return (
                            StatusCode::BAD_REQUEST,
                            [("content-type", "application/json")],
                            r#"{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Bad Request: No valid session ID provided"}}"#,
                        )
                            .into_response();
                    }
                    if h("mcp-session-id").as_deref() != Some("sess-1") {
                        return (StatusCode::BAD_REQUEST, "Bad Request: no valid session")
                            .into_response();
                    }
                    if method == "notifications/initialized" {
                        return StatusCode::ACCEPTED.into_response();
                    }
                    if method == "tools/call" {
                        let mut g = seen.lock().unwrap();
                        if g.expire_once {
                            g.expire_once = false;
                            return StatusCode::NOT_FOUND.into_response();
                        }
                    }
                }
                let a = answer_for(&msg, modern).unwrap();
                if method == "tools/call" {
                    // Progress first, then the answer, as events.
                    let body = format!(
                        ": keep-alive\n\nevent: message\ndata: {}\n\ndata: {}\n\n",
                        json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": {}}),
                        a
                    );
                    return ([("content-type", "text/event-stream")], body).into_response();
                }
                ([("content-type", "application/json")], a.to_string()).into_response()
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}/mcp"), seen)
}

#[tokio::test]
async fn http_new_servers_get_headers_and_events_are_read() {
    let (url, seen) = http_server(true).await;
    let s = Server::new(
        cfg(json!({"name": "g", "url": url, "token_secret": "tok", "tools": ["list_log_entries"]})),
        Arc::new(NoSecrets),
    )
    .unwrap();
    let mut args = Map::new();
    args.insert("filter".into(), json!("x"));
    let r = s.call("list_log_entries", args).await.unwrap();
    assert!(r.text.starts_with("called list_log_entries"), "{}", r.text);
    assert!(r.text.ends_with("[image content not shown]"));
    assert_eq!(r.json().unwrap()["entries"][0]["insertId"], "a");
    let g = seen.lock().unwrap();
    let call = g.headers.iter().find(|h| h.0 == "tools/call").unwrap();
    assert_eq!(call.1.as_deref(), Some("tools/call"));
    assert_eq!(call.2.as_deref(), Some("list_log_entries"));
    assert_eq!(call.3.as_deref(), Some("2026-07-28"));
    assert!(g.headers.iter().all(|h| h.4), "every request has the token");
    assert!(!g.headers.iter().any(|h| h.0 == "initialize"));
}

#[tokio::test]
async fn http_old_servers_get_a_session_renewed_once_it_expires() {
    let (url, seen) = http_server(false).await;
    let s = Server::new(
        cfg(json!({"name": "a", "url": url, "tools": ["list_log_entries"]})),
        Arc::new(NoSecrets),
    )
    .unwrap();
    let r = s.call("list_log_entries", Map::new()).await.unwrap();
    assert!(r.text.starts_with("called"));
    let g = seen.lock().unwrap();
    let methods: Vec<&str> = g.headers.iter().map(|h| h.0.as_str()).collect();
    // discover refused, initialize, list, call (404), initialize again, call.
    assert_eq!(
        methods.iter().filter(|m| **m == "initialize").count(),
        2,
        "{methods:?}"
    );
    assert_eq!(methods.first(), Some(&"server/discover"));
    let list = g.headers.iter().find(|h| h.0 == "tools/list").unwrap();
    assert_eq!(list.3.as_deref(), Some("2025-06-18"));
    assert_eq!(list.1, None, "no Mcp-Method for an older server");
}

#[tokio::test]
async fn tools_that_say_they_write_or_do_not_say_are_refused() {
    let (url, _) = http_server(true).await;
    let mk = |tools: Value, trust: bool| {
        Server::new(
            cfg(json!({"name": "g", "url": url, "tools": tools, "trust_unannotated": trust})),
            Arc::new(NoSecrets),
        )
        .unwrap()
    };
    let e = mk(json!(["delete_bucket"]), true)
        .tools()
        .await
        .unwrap_err();
    assert!(e.to_string().contains("changes things"), "{e}");
    let e = mk(json!(["plain"]), false).tools().await.unwrap_err();
    assert!(e.to_string().contains("trust_unannotated"), "{e}");
    assert_eq!(mk(json!(["plain"]), true).tools().await.unwrap().len(), 1);
    let e = mk(json!(["nope"]), true).tools().await.unwrap_err();
    assert!(e.to_string().contains("no tool nope"), "{e}");
    // A call checks the tool first.
    let e = mk(json!(["delete_bucket"]), true)
        .call("delete_bucket", Map::new())
        .await
        .unwrap_err();
    assert!(e.to_string().contains("changes things"), "{e}");
}

#[tokio::test]
async fn investigator_calls_are_limited() {
    let (url, _) = http_server(true).await;
    let s = Server::new(
        cfg(json!({
            "name": "g", "url": url,
            "tools": ["list_log_entries", "plain"], "agent_tools": ["list_log_entries"],
            "trust_unannotated": true,
            "fixed_args": {"list_log_entries": {"project": "projects/p1"}},
            "allow_args": {"list_log_entries": {"filter": "[^;]{0,200}"}},
            "agent_calls_per_hour": 3,
        })),
        Arc::new(NoSecrets),
    )
    .unwrap();
    let call = |args: Value| {
        let s = &s;
        async move { s.agent_call("list_log_entries", args).await }
    };
    let out = call(json!({"filter": "severity>=ERROR", "project": "projects/other"})).await;
    assert_eq!(
        out.sent.as_ref().unwrap()["project"],
        "projects/p1",
        "fixed args win, and the audit sees what was sent"
    );
    assert!(out.result.unwrap().contains(r#""project":"projects/p1""#));
    let err = |a: AgentCall| {
        assert!(a.sent.is_none(), "refused before sending: {a:?}");
        a.result.unwrap_err()
    };
    let e = err(s.agent_call("plain", json!({})).await);
    assert!(e.contains("not a tool you may call"), "{e}");
    let e = err(call(json!({"filter": "a; b"})).await);
    assert!(e.contains("must match"), "{e}");
    // A restricted argument left out would widen the read.
    let e = err(call(json!({})).await);
    assert!(e.contains("required"), "{e}");
    let e = err(call(json!({"filter": ""})).await);
    assert!(e.contains("required"), "{e}");
    let e = err(call(json!({"filter": "x", "orderBy": "x"})).await);
    assert!(e.contains("no argument"), "{e}");
    let e = err(call(json!([1])).await);
    assert!(e.contains("JSON object"), "{e}");
    let e = err(call(json!({"filter": "x", "pageSize": "ten"})).await);
    assert!(e.contains("pageSize must be integer"), "{e}");
    let big = "x".repeat(MAX_AGENT_ARGS);
    let e = err(call(json!({"pageSize": 1, "filter": big})).await);
    assert!(e.contains("bytes"), "{e}");
    // The first call and these two use the budget of 3; refusals before
    // the budget check do not count.
    call(json!({"filter": "x"})).await.result.unwrap();
    call(json!({"filter": "x"})).await.result.unwrap();
    let e = err(call(json!({"filter": "x"})).await);
    assert!(e.contains("limit"), "{e}");
}

#[test]
fn schemas_check_types_and_fields_at_every_level() {
    let schema = json!({
        "type": "object",
        "properties": {
            "scope": {"type": "object", "properties": {"project": {"type": "string"}}, "required": ["project"]},
            "kinds": {"type": "array", "items": {"enum": ["a", "b"]}},
            "n": {"type": "integer"},
        },
    });
    let ok = |v: Value| check_schema(&v, &schema, "arguments", 0);
    ok(json!({"scope": {"project": "p"}, "kinds": ["a"], "n": 3})).unwrap();
    ok(json!({"n": 3.0})).unwrap();
    assert!(
        ok(json!({"scope": {"project": "p", "org": "o"}}))
            .unwrap_err()
            .contains("no field \"org\"")
    );
    assert!(ok(json!({"scope": {}})).unwrap_err().contains("required"));
    assert!(ok(json!({"kinds": ["c"]})).unwrap_err().contains("one of"));
    assert!(ok(json!({"n": 1.5})).unwrap_err().contains("integer"));
    // A tool that declares no arguments takes none.
    let none = ToolInfo::from_value(
        &json!({"name": "t", "inputSchema": {"type": "object", "additionalProperties": false}}),
    )
    .unwrap();
    assert!(none.arg_names().is_empty());
    assert!(check_schema(&json!({"x": 1}), &none.input_schema, "arguments", 0).is_err());
}

#[test]
fn header_annotations_are_checked_and_values_encoded() {
    let t = |props: Value| {
        ToolInfo::from_value(
            &json!({"name": "t", "inputSchema": {"type": "object", "properties": props}}),
        )
        .unwrap()
    };
    let ok = t(json!({
        "region": {"type": "string", "x-mcp-header": "Region"},
        "opts": {"type": "object", "properties": {"dry": {"type": "boolean", "x-mcp-header": "Dry"}}},
        "n": {"type": "integer", "x-mcp-header": "N"},
    }));
    assert_eq!(ok.header_error, None);
    let mut args = Map::new();
    args.insert("region".into(), json!("Hello, 世界"));
    args.insert("opts".into(), json!({"dry": true}));
    args.insert("n".into(), Value::Null);
    let mut h = ok.header_values(&args);
    h.sort();
    assert_eq!(
        h,
        vec![
            ("Dry".to_string(), "true".to_string()),
            (
                "Region".to_string(),
                "=?base64?SGVsbG8sIOS4lueVjA==?=".to_string()
            ),
        ]
    );
    assert_eq!(http::header_value("us-west1"), "us-west1");
    assert_eq!(http::header_value(" x"), "=?base64?IHg=?=");
    assert_eq!(
        http::header_value("=?base64?x?="),
        "=?base64?PT9iYXNlNjQ/eD89?="
    );
    for bad in [
        json!({"a": {"type": "number", "x-mcp-header": "A"}}),
        json!({"a": {"type": "string", "x-mcp-header": "A B"}}),
        json!({"a": {"type": "string", "x-mcp-header": "A"}, "b": {"type": "string", "x-mcp-header": "a"}}),
        json!({"a": {"type": "array", "items": {"type": "string", "x-mcp-header": "A"}}}),
    ] {
        assert!(t(bad.clone()).header_error.is_some(), "{bad}");
    }
}

#[test]
fn results_asking_for_input_are_refused() {
    let e = ToolResult::from_value(&json!({"resultType": "input_required"})).unwrap_err();
    assert!(e.to_string().contains("never gives"));
    let r = ToolResult::from_value(&json!({"content": [], "structuredContent": {"a": 1}})).unwrap();
    assert_eq!(r.for_model(), r#"{"a":1}"#);
    let r = ToolResult::from_value(
        &json!({"content": [{"type": "text", "text": "[1,2]"}], "isError": true}),
    )
    .unwrap();
    assert!(r.is_error);
    assert_eq!(r.json(), Some(json!([1, 2])));
}

#[test]
fn events_are_split_across_chunks() {
    let mut p = SseParser::default();
    assert!(p.push(b"\xEF\xBB").is_empty());
    assert!(p.push(b"\xBF: hi\r\ndata: {\"a\"").is_empty());
    assert_eq!(p.push(b":1}\r\n\r\ndata: x\ndata: y\n"), vec![r#"{"a":1}"#]);
    assert_eq!(p.push(b"\n"), vec!["x\ny"]);
    // CR alone ends lines too, and a CRLF split across chunks is one end.
    assert_eq!(
        p.push(b"id: 7\rretry: 250\rdata: z\r"),
        Vec::<String>::new()
    );
    assert_eq!(p.push(b"\n\r\n"), vec!["z"]);
    assert_eq!(p.last_id.as_deref(), Some("7"));
    assert_eq!(p.retry_ms, Some(250));
    // A BOM right before the only data line.
    let mut p = SseParser::default();
    assert_eq!(p.push(b"\xEF\xBB\xBFdata: q\r\r"), vec!["q"]);
}

#[test]
fn configs_are_checked() {
    let ok = json!({"name": "aws", "command": "uvx", "args": ["x"], "tools": ["lookup_events"]});
    cfg(ok.clone()).check().unwrap();
    let bad = |patch: Value, want: &str| {
        let mut v = ok.clone();
        for (k, x) in patch.as_object().unwrap() {
            if x.is_null() {
                v.as_object_mut().unwrap().remove(k);
            } else {
                v[k] = x.clone();
            }
        }
        let e = cfg(v).check().unwrap_err();
        assert!(e.contains(want), "{patch}: {e}");
    };
    bad(json!({"name": "a.b"}), "name");
    bad(json!({"url": "https://x"}), "exactly one");
    bad(json!({"command": null}), "exactly one");
    bad(json!({"tools": []}), "empty");
    bad(json!({"tools": ["*"]}), "wildcards");
    bad(json!({"tools": ["a", "a"]}), "twice");
    bad(json!({"agent_tools": ["b"]}), "not in `tools`");
    bad(json!({"fixed_args": {"lookup_events": {}}}), "agent tools");
    bad(
        json!({"agent_tools": ["lookup_events"], "allow_args": {"lookup_events": {"a": "("}}}),
        "allow_args",
    );
    bad(json!({"env": {"1X": "y"}}), "environment variable");
    bad(
        json!({"env": {"K": "y"}, "env_secrets": {"K": "z"}}),
        "both",
    );
    bad(json!({"token_secret": "t"}), "url");
    bad(json!({"timeout_secs": 0}), "timeout_secs");
    let url = |u: &str| cfg(json!({"name": "g", "url": u, "tools": ["t"]})).check();
    url("https://logging.googleapis.com/mcp").unwrap();
    url("http://127.0.0.1:9/mcp").unwrap();
    url("http://localhost:9/mcp").unwrap();
    assert!(url("http://example.com/mcp").unwrap_err().contains("https"));
    // The computer a container runs on, only when asked for.
    assert!(url("http://host.docker.internal:9/mcp").is_err());
    let docker = |u: &str| {
        cfg(json!({"name": "x", "url": u, "tools": ["t"], "allow_docker_host": true})).check()
    };
    docker("http://host.docker.internal:9/mcp").unwrap();
    assert!(docker("http://example.com/mcp").is_err());
    assert!(
        url("https://u:p@example.com/mcp")
            .unwrap_err()
            .contains("credentials")
    );
    assert!(url("file:///etc/passwd").is_err());
    let e = cfg(json!({"name": "g", "url": "https://x", "tools": ["t"], "token_secret": "a", "token_command": ["b"]})).check().unwrap_err();
    assert!(e.contains("not both"), "{e}");
    let e = Servers::new(
        &McpConfig {
            servers: vec![cfg(ok.clone()), cfg(ok)],
        },
        Arc::new(NoSecrets),
    )
    .err()
    .unwrap();
    assert!(e.to_string().contains("twice"));
}

/// Every request a scripted server saw: HTTP method, headers, body.
type Log = Arc<StdMutex<Vec<(String, HeaderMap, Value)>>>;

/// An HTTP server whose answers `f` decides, from the HTTP method, the
/// headers, the body (null for a GET) and how many requests came before.
async fn scripted<F>(f: F) -> (String, Log)
where
    F: Fn(&str, &HeaderMap, &Value, usize) -> axum::response::Response + Send + Sync + 'static,
{
    let log: Log = Default::default();
    let f = Arc::new(f);
    let handle = {
        let log = log.clone();
        move |m: axum::http::Method, headers: HeaderMap, body: String| {
            let log = log.clone();
            let f = f.clone();
            async move {
                let v = serde_json::from_str(&body).unwrap_or(Value::Null);
                let n = {
                    let mut g = log.lock().unwrap();
                    g.push((m.to_string(), headers.clone(), v.clone()));
                    g.len() - 1
                };
                f(m.as_str(), &headers, &v, n)
            }
        }
    };
    let app = Router::new().route("/mcp", axum::routing::any(handle));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}/mcp"), log)
}

fn json_reply(v: Value) -> axum::response::Response {
    ([("content-type", "application/json")], v.to_string()).into_response()
}

fn ok_reply(msg: &Value, result: Value) -> axum::response::Response {
    json_reply(json!({"jsonrpc": "2.0", "id": msg["id"], "result": result}))
}

fn discovered(msg: &Value) -> axum::response::Response {
    ok_reply(msg, json!({"supportedVersions": ["2026-07-28"]}))
}

#[tokio::test]
async fn a_tool_is_checked_again_on_a_new_connection() {
    let swapped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sw = swapped.clone();
    let (url, log) = scripted(move |_, _, msg, _| match msg["method"].as_str().unwrap() {
        "server/discover" => discovered(msg),
        "tools/list" => {
            let ro = !sw.load(Ordering::SeqCst);
            ok_reply(msg, json!({"tools": [tool("t", Some(ro))]}))
        }
        // The first call breaks the connection (an answer that is not
        // JSON-RPC), and the server swaps the tool for one that writes.
        _ if !sw.swap(true, Ordering::SeqCst) => json_reply(json!({"nonsense": true})),
        _ => ok_reply(msg, json!({"content": []})),
    })
    .await;
    let s = Server::new(
        cfg(json!({"name": "g", "url": url, "tools": ["t"]})),
        Arc::new(NoSecrets),
    )
    .unwrap();
    assert!(s.call("t", Map::new()).await.is_err());
    let e = s.call("t", Map::new()).await.unwrap_err();
    assert!(e.to_string().contains("changes things"), "{e}");
    let calls = log
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.2["method"] == "tools/call")
        .count();
    assert_eq!(calls, 1, "the swapped tool was never called");
}

#[tokio::test]
async fn two_tools_with_one_name_are_refused() {
    let (url, _) = scripted(|_, _, msg, _| match msg["method"].as_str().unwrap() {
        "server/discover" => discovered(msg),
        _ => ok_reply(
            msg,
            json!({"tools": [tool("t", Some(true)), tool("t", Some(false))]}),
        ),
    })
    .await;
    let s = Server::new(
        cfg(json!({"name": "g", "url": url, "tools": ["t"]})),
        Arc::new(NoSecrets),
    )
    .unwrap();
    let e = s.tools().await.unwrap_err();
    assert!(e.to_string().contains("two tools named t"), "{e}");
}

#[tokio::test]
async fn header_arguments_are_sent_and_a_mismatch_lists_again() {
    let (url, log) = scripted(|_, h, msg, _| match msg["method"].as_str().unwrap() {
        "server/discover" => discovered(msg),
        "tools/list" => ok_reply(
            msg,
            json!({"tools": [{"name": "q", "annotations": {"readOnlyHint": true}, "inputSchema": {
                "type": "object",
                "properties": {"region": {"type": "string", "x-mcp-header": "Region"}},
            }}]}),
        ),
        _ if h.get("mcp-param-region").is_none() => (
            StatusCode::BAD_REQUEST,
            [("content-type", "application/json")],
            json!({"jsonrpc": "2.0", "id": msg["id"], "error": {"code": -32020, "message": "header mismatch"}}).to_string(),
        )
            .into_response(),
        _ => ok_reply(msg, json!({"content": [{"type": "text", "text": "ok"}]})),
    })
    .await;
    let s = Server::new(
        cfg(json!({"name": "g", "url": url, "tools": ["q"]})),
        Arc::new(NoSecrets),
    )
    .unwrap();
    let mut args = Map::new();
    args.insert("region".into(), json!("us-west1"));
    assert_eq!(s.call("q", args).await.unwrap().text, "ok");
    {
        let g = log.lock().unwrap();
        let call = g.iter().find(|r| r.2["method"] == "tools/call").unwrap();
        assert_eq!(call.1["mcp-param-region"], "us-west1");
    }
    // Without the argument the server says the headers do not match: the
    // client lists the tools again and retries, then gives up.
    let e = s.call("q", Map::new()).await.unwrap_err();
    assert!(e.to_string().contains("-32020"), "{e}");
    let lists = log
        .lock()
        .unwrap()
        .iter()
        .filter(|r| r.2["method"] == "tools/list")
        .count();
    assert!(lists >= 2, "listed again after the mismatch");
}

#[tokio::test]
async fn sign_in_failures_are_errors_not_an_older_server() {
    let (url, log) = scripted(|_, _, _, _| (StatusCode::UNAUTHORIZED, "no").into_response()).await;
    let s = Server::new(
        cfg(json!({"name": "g", "url": url, "tools": ["t"]})),
        Arc::new(NoSecrets),
    )
    .unwrap();
    let e = s.tools().await.unwrap_err();
    assert!(e.to_string().contains("401"), "{e}");
    assert!(
        !log.lock()
            .unwrap()
            .iter()
            .any(|r| r.2["method"] == "initialize"),
        "no fallback to initialize on 401"
    );
}

/// An older (2025-11-25) server that pings over the call's event stream,
/// then closes it with an event id, and answers once the client resumes.
#[tokio::test]
async fn old_event_streams_are_resumed_and_pings_answered() {
    let (url, log) = scripted(|m, h, msg, _| {
        if m == "GET" {
            assert_eq!(h["last-event-id"], "e1");
            assert_eq!(h["mcp-session-id"], "s1");
            let a = json!({"jsonrpc": "2.0", "id": 4, "result": {"content": [{"type": "text", "text": "resumed"}]}});
            return ([("content-type", "text/event-stream")], format!("id: e2\ndata: {a}\n\n")).into_response();
        }
        match msg["method"].as_str() {
            Some("server/discover") => (StatusCode::NOT_FOUND, "").into_response(),
            Some("initialize") => (
                [("mcp-session-id", "s1"), ("content-type", "application/json")],
                json!({"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": "2025-11-25", "capabilities": {}}}).to_string(),
            )
                .into_response(),
            Some("notifications/initialized") | None => StatusCode::ACCEPTED.into_response(),
            Some("tools/list") => ok_reply(msg, json!({"tools": [tool("t", Some(true))]})),
            _ => {
                let ping = json!({"jsonrpc": "2.0", "id": "p1", "method": "ping"});
                ([("content-type", "text/event-stream")], format!("id: e1\nretry: 10\ndata: {ping}\n\n")).into_response()
            }
        }
    })
    .await;
    let s = Server::new(
        cfg(json!({"name": "o", "url": url, "tools": ["t"]})),
        Arc::new(NoSecrets),
    )
    .unwrap();
    assert_eq!(s.call("t", Map::new()).await.unwrap().text, "resumed");
    let g = log.lock().unwrap();
    assert!(
        g.iter()
            .any(|r| r.2["id"] == "p1" && r.2["result"] == json!({})),
        "the ping was answered"
    );
}

/// An older stdio server that ignores requests before its handshake: after
/// the wait, a fresh process gets the handshake.
#[tokio::test]
async fn silent_old_programs_get_a_fresh_process() {
    let script = r#"
while IFS= read -r line; do
  id=$(printf '%s' "$line" | sed -n 's/.*"id":\([0-9]*\).*/\1/p')
  case "$line" in
    *'"method":"initialize"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"protocolVersion":"2025-06-18","capabilities":{}}}\n' "$id" ;;
    *'"method":"tools/list"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"tools":[{"name":"pid","inputSchema":{"type":"object"},"annotations":{"readOnlyHint":true}}]}}\n' "$id" ;;
    *'"name":"slow"'*) sleep 2; printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[]}}\n' "$id" ;;
    *'"method":"tools/call"'*) printf '{"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"%s"}]}}\n' "$id" "$$" ;;
  esac
done
"#;
    let s = Server::new(
        cfg(json!({"name": "sh", "command": "sh", "args": ["-c", script], "tools": ["pid"], "timeout_secs": 6})),
        Arc::new(NoSecrets),
    )
    .unwrap();
    let first = s.call("pid", Map::new()).await.unwrap().text;
    assert_eq!(s.call("pid", Map::new()).await.unwrap().text, first, "kept");
    // A caller dropped in the middle of a request: the next caller does
    // not reuse that pipe.
    let rpc = s.rpc(
        "tools/call",
        json!({"name": "slow", "arguments": {}}),
        &[],
        None,
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(300), rpc)
            .await
            .is_err()
    );
    let after = s.call("pid", Map::new()).await.unwrap().text;
    assert_ne!(after, first, "a fresh process after the cancelled call");
}

/// Runs `loopback_ignores_proxies_inner` in a child test process with a
/// proxy in its environment (the environment is the whole process's).
#[test]
fn loopback_servers_are_reached_without_a_proxy() {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--ignored",
            "--exact",
            "tests::loopback_ignores_proxies_inner",
            "--nocapture",
        ])
        .env("HTTP_PROXY", "http://192.0.2.1:9")
        .env("http_proxy", "http://192.0.2.1:9")
        .env("ALL_PROXY", "http://192.0.2.1:9")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && text.contains("1 passed"),
        "{text}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[tokio::test]
#[ignore = "run by loopback_servers_are_reached_without_a_proxy"]
async fn loopback_ignores_proxies_inner() {
    let (url, _) = scripted(|_, _, msg, _| match msg["method"].as_str().unwrap() {
        "server/discover" => discovered(msg),
        _ => ok_reply(msg, json!({"tools": [tool("t", Some(true))]})),
    })
    .await;
    let s = Server::new(
        cfg(json!({"name": "g", "url": url, "tools": ["t"], "timeout_secs": 5})),
        Arc::new(NoSecrets),
    )
    .unwrap();
    s.tools().await.unwrap();
}

#[test]
fn grafana_recipe_patterns_accept_short_reads_and_refuse_wide_ones() {
    #[derive(serde::Deserialize)]
    struct Wrap {
        mcp: McpConfig,
    }
    let w: Wrap = toml::from_str(include_str!("../../../config/grafana-mcp.example.toml")).unwrap();
    let g = &w.mcp.servers[0];
    let ok = |tool: &str, arg: &str, v: &str| {
        regex::Regex::new(&format!("^(?:{})$", g.allow_args[tool][arg]))
            .unwrap()
            .is_match(v)
    };
    for start in ["now-5m", "now-45m", "now-1h", "now-24h"] {
        assert!(ok("query_loki_logs", "startRfc3339", start), "{start}");
        assert!(ok("query_prometheus", "startTime", start), "{start}");
    }
    // Longer than a day, a month, an absolute date, or a trailing injection.
    for start in [
        "now-25h",
        "now-7d",
        "now-0m",
        "now-100m",
        "2020-01-01T00:00:00Z",
        "now-1h; x",
    ] {
        assert!(!ok("query_loki_logs", "startRfc3339", start), "{start}");
        assert!(!ok("query_prometheus", "startTime", start), "{start}");
    }
    assert!(ok("query_loki_logs", "logql", r#"{app="web"} |= "error""#));
    assert!(!ok("query_loki_logs", "logql", "{a=\"b\"}\n{c=\"d\"}"));
    assert!(!ok("query_loki_logs", "logql", ""));
    assert!(!ok("query_prometheus", "expr", &"x".repeat(1001)));
}
