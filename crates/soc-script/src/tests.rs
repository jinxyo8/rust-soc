use std::sync::Arc;

use soc_ingest::parsers::{JsonParser, Parser, TransformedParser};
use soc_schema::ocsf;

use super::*;

fn script(src: &str) -> Arc<Script> {
    Script::load_with_states("t", src, Limits::default(), 2).unwrap()
}

fn load_err(src: &str, limits: Limits) -> String {
    Script::load_with_states("t", src, limits, 1)
        .err()
        .expect("load fails")
        .to_string()
}

const APP: &str = r#"
-- JSON app logs: one event per record, debug lines dropped.
function parse(record, data)
  if data == nil then
    -- key=value text
    local user = string.match(record, "user=(%S+)")
    if user == nil then return nil end
    return { class_uid = 3002, activity_id = 1, actor_user_name = user, message = record }
  end
  if data.level == "debug" then return nil end
  local out = {
    time = data.ts,
    class_uid = 3002,
    activity_id = 1,
    actor_user_name = data.user,
    http_response_code = data.code,
    team = "blue",
  }
  if data.twice then return { out, { class_uid = 3002, activity_id = 2, actor_user_name = "second" } } end
  return out
end
"#;

#[test]
fn parse_maps_columns_unmapped_and_lists() {
    let p = LuaParser::new(script(APP), None).unwrap();
    let e = &p
        .parse(
            "app",
            r#"{"level":"info","ts":"2026-11-27T10:00:00Z","user":"alice","code":403}"#,
        )
        .unwrap()[0];
    assert_eq!(e.source_type, "lua:t");
    assert_eq!(e.source_name, "app");
    assert_eq!(e.actor_user_name.as_deref(), Some("alice"));
    assert_eq!(
        e.http_response_code,
        Some(403),
        "a Lua number fits an integer column"
    );
    assert_eq!(e.class_uid, ocsf::class::AUTHENTICATION);
    assert_eq!(e.type_uid, 300_201);
    assert_eq!(e.time.to_rfc3339(), "2026-11-27T10:00:00+00:00");
    assert_eq!(e.unmapped.as_ref().unwrap()["team"], "blue");
    assert!(e.raw_data.as_deref().unwrap().contains("alice"));
    // nil drops; a list gives several events; plain text works too.
    assert!(p.parse("app", r#"{"level":"debug"}"#).unwrap().is_empty());
    assert_eq!(
        p.parse("app", r#"{"user":"a","twice":true}"#)
            .unwrap()
            .len(),
        2
    );
    let e = &p.parse("app", "login ok user=bob from=10.0.0.1").unwrap()[0];
    assert_eq!(e.actor_user_name.as_deref(), Some("bob"));
    assert!(p.parse("app", "no user here").unwrap().is_empty());
}

#[test]
fn parse_errors_are_parse_errors() {
    let p = LuaParser::new(
        script(r#"function parse(r) if r == "boom" then error("bad record") end return { http_response_code = "ok" } end"#),
        None,
    )
    .unwrap();
    let e = p.parse("s", "boom").unwrap_err().0;
    assert!(e.contains("bad record"), "{e}");
    assert!(e.contains("t:1"), "the line is given: {e}");
    assert!(p.parse("s", "x").unwrap_err().0.contains("wrong type"));
    let p = LuaParser::new(script("function parse(r) return 42 end"), None).unwrap();
    assert!(p.parse("s", "x").unwrap_err().0.contains("must return"));
}

const TAG: &str = r#"
local admins = { root = true, admin = true }
function transform(e)
  if e.actor_user_name == "healthcheck" then return nil end
  if admins[e.actor_user_name or ""] then
    e.severity_id = 4
    e.unmapped = e.unmapped or {}
    e.unmapped.admin = true
  end
  e.uid = "spoofed"
  e.source_name = "spoofed"
  e.message = nil
  return e
end
"#;

#[test]
fn transforms_change_drop_and_keep_platform_fields() {
    let chain = TransformedParser::new(
        Arc::new(JsonParser),
        vec![Arc::new(LuaTransform::new(script(TAG)).unwrap())],
    );
    let out = chain
        .parse(
            "app",
            r#"{"time":"2026-11-27T10:00:00Z","user":"root","message":"hello","x":1}"#,
        )
        .unwrap();
    assert_eq!(out.len(), 1);
    let e = &out[0];
    let plain = &JsonParser
        .parse(
            "app",
            r#"{"time":"2026-11-27T10:00:00Z","user":"root","message":"hello","x":1}"#,
        )
        .unwrap()[0];
    assert_eq!(e.actor_user_name.as_deref(), Some("root"), "{e:?}");
    assert_eq!(e.severity_id, 4);
    assert_eq!(e.unmapped.as_ref().unwrap()["admin"], true);
    assert_eq!(e.source_name, "app", "platform fields are kept");
    assert_ne!(e.uid, "spoofed");
    assert_eq!(e.message, None, "setting a field to nil clears it");
    assert_eq!(e.time, plain.time);
    assert_eq!(e.source_type, plain.source_type);
    assert_eq!(e.raw_data, plain.raw_data);
    // Dropped by the transform.
    assert!(
        chain
            .parse("app", r#"{"user":"healthcheck"}"#)
            .unwrap()
            .is_empty()
    );
    // A script error names the transform.
    let bad = TransformedParser::new(
        Arc::new(JsonParser),
        vec![Arc::new(
            LuaTransform::new(script("function transform(e) return e.nope.x end")).unwrap(),
        )],
    );
    assert!(
        bad.parse("app", "{}")
            .unwrap_err()
            .0
            .starts_with("transform t:")
    );
}

#[test]
fn the_sandbox_has_no_way_out() {
    let p = LuaParser::new(
        script(
            r#"
            function parse(r)
              return {
                io = io == nil, require = require == nil, load = load == nil,
                loadstring = loadstring == nil, getfenv = getfenv == nil,
                execute = os.execute == nil, getenv = os.getenv == nil,
                remove = os.remove == nil, dofile = dofile == nil,
                json = soc.json_encode(soc.json_decode('{"a":[1,2]}')),
              }
            end
            "#,
        ),
        None,
    )
    .unwrap();
    let e = &p.parse("s", "x").unwrap()[0];
    let u = e.unmapped.as_ref().unwrap();
    for k in [
        "io",
        "require",
        "load",
        "loadstring",
        "getfenv",
        "execute",
        "getenv",
        "remove",
        "dofile",
    ] {
        assert_eq!(u[k], true, "{k} is not reachable");
    }
    assert_eq!(u["json"], r#"{"a":[1,2]}"#);
    // Shared libraries cannot be changed for other scripts or calls.
    let s = script(r#"function transform(e) string.upper = nil return e end"#);
    let t = LuaTransform::new(s).unwrap();
    let e = JsonParser.parse("s", "{}").unwrap().remove(0);
    assert!(t.transform(e).unwrap_err().0.contains("readonly"));
}

#[test]
fn time_and_memory_limits_stop_a_script() {
    let fast = Limits {
        time: Duration::from_millis(50),
        ..Limits::default()
    };
    let s = Script::load_with_states("spin", "function parse(r) while true do end end", fast, 1)
        .unwrap();
    let p = LuaParser::new(s, None).unwrap();
    let started = Instant::now();
    assert!(p.parse("s", "x").unwrap_err().0.contains("time limit"));
    assert!(started.elapsed() < Duration::from_secs(2));
    // The state is still usable afterwards.
    assert!(p.parse("s", "x").unwrap_err().0.contains("time limit"));
    // Top-level code is limited too.
    assert!(load_err("while true do end", fast).contains("time limit"));

    let small = Limits {
        memory_bytes: 4 << 20,
        ..Limits::default()
    };
    let s = Script::load_with_states(
        "hog",
        "function parse(r) local t = {} for i = 1, 1e8 do t[i] = string.rep('x', 64) .. i end end",
        small,
        1,
    )
    .unwrap();
    let p = LuaParser::new(s, None).unwrap();
    assert!(p.parse("s", "x").unwrap_err().0.contains("memory"));
}

#[test]
fn load_errors_are_clear() {
    let e = load_err("function parse(r) return {", Limits::default());
    assert!(e.starts_with("script t:") && e.contains("t:1"), "{e}");
    assert!(load_err("x = 1", Limits::default()).contains("neither"));
    assert!(load_err("parse = 3", Limits::default()).contains("must be a function"));
    let only_transform = script("function transform(e) return e end");
    assert!(
        LuaParser::new(only_transform.clone(), None)
            .err()
            .unwrap()
            .to_string()
            .contains("no `parse`")
    );
    assert!(LuaTransform::new(only_transform).is_ok());
}

#[test]
fn calls_from_many_threads() {
    let p = Arc::new(LuaParser::new(script(APP), Some("app:log")).unwrap());
    let handles: Vec<_> = (0..8)
        .map(|i| {
            let p = p.clone();
            std::thread::spawn(move || {
                for j in 0..200 {
                    let e = &p.parse("s", &format!(r#"{{"user":"u{i}-{j}"}}"#)).unwrap()[0];
                    assert_eq!(e.actor_user_name.as_deref(), Some(&*format!("u{i}-{j}")));
                    assert_eq!(e.source_type, "app:log");
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
}

#[test]
fn bundled_example_scripts_work() {
    let kv = LuaParser::new(
        Script::load(
            "kv_auth",
            include_str!("../../../content/scripts/kv_auth.lua"),
            Limits::default(),
        )
        .unwrap(),
        None,
    )
    .unwrap();
    let e = &kv
        .parse(
            "s",
            "2026-11-28T10:00:00Z action=login result=fail user=root src=203.0.113.7",
        )
        .unwrap()[0];
    assert_eq!(e.status.as_deref(), Some("Failure"));
    assert_eq!(e.src_endpoint_ip.as_deref(), Some("203.0.113.7"));
    assert_eq!(e.time.to_rfc3339(), "2026-11-28T10:00:00+00:00");
    assert!(kv.parse("s", "action=logout user=root").unwrap().is_empty());
    // Linear on long input: 64 KB of letters with no "=" is dropped, and a
    // long line still parses. The old single-pattern script took over 30 s
    // on this (debug build) and the current one about 15 ms, so a 5 s limit
    // catches a regression without depending on how busy the machine is.
    let roomy = LuaParser::new(
        Script::load(
            "kv_auth",
            include_str!("../../../content/scripts/kv_auth.lua"),
            Limits {
                time: Duration::from_secs(5),
                ..Limits::default()
            },
        )
        .unwrap(),
        None,
    )
    .unwrap();
    assert!(roomy.parse("s", &"a".repeat(64 * 1024)).unwrap().is_empty());
    let long = format!("{} action=login result=ok user=ann", "x".repeat(64 * 1024));
    assert_eq!(
        roomy.parse("s", &long).unwrap()[0]
            .actor_user_name
            .as_deref(),
        Some("ann")
    );

    let tag = LuaTransform::new(
        Script::load(
            "tag_admins",
            include_str!("../../../content/scripts/tag_admins.lua"),
            Limits::default(),
        )
        .unwrap(),
    )
    .unwrap();
    let e = tag.transform(e.clone()).unwrap().unwrap();
    assert_eq!(e.severity_id, 4);
    assert_eq!(e.unmapped.as_ref().unwrap()["admin_account"], true);
}
