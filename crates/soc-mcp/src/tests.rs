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
            if msg.get("id").is_none() {
                continue;
            }
            if !pinged {
                pinged = true;
                sw.write_all(b"starting fake server...\n{\"jsonrpc\":\"2.0\",\"id\":\"p1\",\"method\":\"ping\"}\n{\"jsonrpc\":\"2.0\",\"id\":\"s1\",\"method\":\"sampling/createMessage\",\"params\":{}}\n{\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{}}\n").await.unwrap();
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
        let mode = proto::negotiate_for_test(&mut t, false).await.unwrap();
        assert_eq!(
            mode,
            if modern {
                Mode::Stateless
            } else {
                Mode::Session("2025-06-18".into())
            }
        );
        let mut conn = proto::Conn::for_test(t, mode);
        let v = conn.request("tools/list", json!({})).await.unwrap();
        assert_eq!(v["tools"].as_array().unwrap().len(), 3, "modern={modern}");
    }
}

#[tokio::test]
async fn stdio_breaks_on_a_message_over_the_limit() {
    let mut t = proto::Transport::Stdio(fake_pipe(false, 64));
    let e = proto::negotiate_for_test(&mut t, false).await.unwrap_err();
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
                        // Like some older servers: 200 with an error that
                        // does not carry our id.
                        return (
                            [("content-type", "application/json")],
                            r#"{"jsonrpc":"2.0","id":"server-error","error":{"code":-32600,"message":"Bad Request: no valid session"}}"#,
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
    let out = s
        .agent_call(
            "list_log_entries",
            json!({"filter": "severity>=ERROR", "project": "projects/other"}),
        )
        .await
        .unwrap();
    assert!(
        out.contains(r#""project":"projects/p1""#),
        "fixed args win: {out}"
    );
    let e = s.agent_call("plain", json!({})).await.unwrap_err();
    assert!(e.contains("not a tool you may call"), "{e}");
    let e = s
        .agent_call("list_log_entries", json!({"filter": "a; b"}))
        .await
        .unwrap_err();
    assert!(e.contains("not allowed"), "{e}");
    let e = s
        .agent_call("list_log_entries", json!({"orderBy": "x"}))
        .await
        .unwrap_err();
    assert!(e.contains("no argument"), "{e}");
    let e = s
        .agent_call("list_log_entries", json!([1]))
        .await
        .unwrap_err();
    assert!(e.contains("JSON object"), "{e}");
    let big = "x".repeat(MAX_AGENT_ARGS);
    let e = s
        .agent_call("list_log_entries", json!({"pageSize": 1, "filter": big}))
        .await
        .unwrap_err();
    assert!(e.contains("bytes"), "{e}");
    // The first call and these two use the budget of 3; refusals before
    // the budget check do not count.
    s.agent_call("list_log_entries", json!({})).await.unwrap();
    s.agent_call("list_log_entries", json!({})).await.unwrap();
    let e = s
        .agent_call("list_log_entries", json!({}))
        .await
        .unwrap_err();
    assert!(e.contains("limit"), "{e}");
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
    assert!(p.push(b": hi\r\ndata: {\"a\"").is_empty());
    assert_eq!(p.push(b":1}\r\n\r\ndata: x\ndata: y\n"), vec![r#"{"a":1}"#]);
    assert_eq!(p.push(b"\n"), vec!["x\ny"]);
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
