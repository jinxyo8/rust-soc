use std::sync::Arc;

use chrono::{Duration, Utc};
use serde_json::Value;
use soc_query::QueryEngine;
use soc_schema::Event;
use soc_store::Store;

use super::*;

fn sql(p: &str) -> String {
    compile(p, &Options::default()).unwrap_or_else(|e| panic!("{p}: {e}"))
}

fn fails(p: &str) -> String {
    compile(p, &Options::default()).expect_err(p).0
}

#[test]
fn search_terms_compile_to_predicates() {
    let s = sql("sourcetype=aws:cloudtrail user=Root* NOT src=10.0.0.1 status>=400 earliest=-7d");
    assert!(
        s.contains("\"time\" >= now() - INTERVAL '604800 seconds'"),
        "{s}"
    );
    assert!(
        s.contains("lower(\"source_type\") = 'aws:cloudtrail'"),
        "{s}"
    );
    assert!(
        s.contains("lower(\"actor_user_name\") LIKE 'root%' ESCAPE '\\'"),
        "{s}"
    );
    assert!(
        s.contains("NOT COALESCE(lower(\"src_endpoint_ip\") = '10.0.0.1', FALSE)"),
        "{s}"
    );
    assert!(s.contains("\"http_response_code\" >= 400"), "{s}");
    let s = sql("(user=a OR user=b) \"failed password\" latest=-1h");
    assert!(
        s.contains("(lower(\"actor_user_name\") = 'a' OR lower(\"actor_user_name\") = 'b')"),
        "{s}"
    );
    assert!(
        s.contains("lower(\"message\") LIKE '%failed password%'"),
        "{s}"
    );
    assert!(
        s.contains("\"time\" < now() - INTERVAL '3600 seconds'"),
        "{s}"
    );
    let ft = compile(
        "error",
        &Options {
            full_text: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert!(
        ft.contains("matches_term(lower(\"message\"), 'error')"),
        "{ft}"
    );
    // Quotes in values cannot break out of the literal.
    let s = sql("user=\"o'brien\"");
    assert!(s.contains("= 'o''brien'"), "{s}");
    assert!(sql("user=*").contains("\"actor_user_name\" IS NOT NULL"));
    assert!(!sql("*").contains("LIKE"), "* alone is no filter");
}

#[test]
fn errors_are_clear() {
    assert!(fails("bogus=1").contains("unknown field `bogus`"));
    assert!(fails("dest_port=abc").contains("is a number"));
    assert!(fails("earliest=yesterday").contains("not a time"));
    assert!(fails("* | frobnicate").contains("unknown command `frobnicate`"));
    assert!(fails("* | stats sum").contains("needs a field"));
    assert!(fails("* | stats count by nope").contains("unknown field `nope`"));
    assert!(fails("* | where nope > 1").contains("unknown field `nope`"));
    assert!(fails("* | where 1 = (SELECT 1)").contains("subqueries"));
    assert!(fails("* | where a = 1; DROP TABLE events").contains("unexpected"));
    assert!(fails("* | eval 1x = 2").contains("not a valid name"));
    assert!(fails("* | stats count | timechart count").contains("needs the `time` field"));
    assert!(fails("user=\"open").contains("quote"));
    assert!(fails("(user=a").contains("parentheses"));
    assert!(fails("* | | head").contains("empty command"));
}

#[test]
fn pipes_nest_selects_and_keep_order() {
    let s = sql("* | where http_response_code >= 400 | fields time, src | head 5");
    assert!(
        s.starts_with("SELECT \"time\", \"src_endpoint_ip\" FROM (SELECT"),
        "{s}"
    );
    assert!(s.ends_with("ORDER BY \"time\" DESC LIMIT 5"), "{s}");
    let s = sql(
        "* | stats count dc(user) as users by src | sort -count | rename src_endpoint_ip as ip",
    );
    assert!(
        s.contains("count(DISTINCT \"actor_user_name\") AS \"users\""),
        "{s}"
    );
    assert!(s.ends_with("ORDER BY \"count\" DESC"), "{s}");
    assert!(s.contains("\"src_endpoint_ip\" AS \"ip\""), "{s}");
    let s = sql("earliest=-1h | timechart count by sourcetype");
    assert!(
        s.contains("date_bin(INTERVAL '1 minutes', \"time\")"),
        "{s}"
    );
    let s = sql("* | timechart span=15m count");
    assert!(s.contains("INTERVAL '15 minutes'"), "{s}");
    // `||` is concatenation, not a pipe.
    let s = sql("* | eval who = actor_user_name || '@' || src_endpoint_ip | table who");
    assert!(
        s.contains("\"actor_user_name\" || '@' || \"src_endpoint_ip\" AS \"who\""),
        "{s}"
    );
}

fn events() -> Vec<Event> {
    let now = Utc::now();
    let mut out = Vec::new();
    let rows = [
        (
            "aws:cloudtrail",
            "root",
            "203.0.113.9",
            None,
            "ConsoleLogin by root",
        ),
        (
            "aws:cloudtrail",
            "alice",
            "203.0.113.9",
            None,
            "CreateAccessKey by alice",
        ),
        (
            "aws:cloudtrail",
            "alice",
            "198.51.100.4",
            None,
            "ListBuckets by alice",
        ),
        (
            "nginx:access",
            "",
            "198.51.100.7",
            Some(404),
            "GET /.env 404",
        ),
        (
            "nginx:access",
            "",
            "198.51.100.7",
            Some(404),
            "GET /.git/config 404",
        ),
        ("nginx:access", "", "192.0.2.1", Some(200), "GET / 200"),
        (
            "syslog",
            "bob",
            "192.0.2.50",
            None,
            "Failed password for bob from 192.0.2.50",
        ),
    ];
    for (i, (st, user, ip, code, msg)) in rows.into_iter().enumerate() {
        let mut e = Event::new(now - Duration::minutes(i as i64 * 5), "t", st);
        e.actor_user_name = (!user.is_empty()).then(|| user.to_string());
        e.src_endpoint_ip = Some(ip.to_string());
        e.http_response_code = code;
        e.message = Some(msg.to_string());
        out.push(e);
    }
    // One old event, outside the default 24 hours.
    let mut old = Event::new(now - Duration::days(3), "t", "syslog");
    old.actor_user_name = Some("root".into());
    old.message = Some("old".into());
    out.push(old);
    out
}

fn test_lists() -> Arc<BTreeMap<String, Arc<soc_lists::List>>> {
    let sites = soc_lists::List {
        name: "sites".into(),
        description: String::new(),
        columns: vec!["ip".into(), "site".into(), "owner".into()],
        rows: vec![
            vec!["203.0.113.9".into(), "hq".into(), "ops".into()],
            vec!["198.51.100.4".into(), "branch".into(), "".into()],
            vec!["203.0.113.9".into(), "ignored".into(), "repeat".into()],
            vec!["it's".into(), "quote".into(), "x".into()],
        ],
        origin: soc_lists::Origin::Api,
        updated: Utc::now(),
        updated_by: None,
    };
    Arc::new([("sites".to_string(), Arc::new(sites))].into())
}

/// Each pipe with its expected rows (as JSON).
fn cases() -> Vec<(&'static str, Value)> {
    use serde_json::json;
    vec![
        ("src=198.51.100.0/24 | stats count", json!([[3]])),
        ("src!=198.51.100.0/24 | stats count", json!([[4]])),
        (
            "* | where cidrmatch('203.0.113.0/24', src_ip) | stats count",
            json!([[2]]),
        ),
        (
            "* | eval inside = cidrmatch('192.0.2.0/25', src) | where inside | table src | sort src",
            json!([["192.0.2.1"], ["192.0.2.50"]]),
        ),
        (
            "sourcetype=aws:cloudtrail | lookup sites ip as src output site | stats count by site | sort site",
            json!([["branch", 1], ["hq", 2]]),
        ),
        (
            "* | lookup sites ip as src_ip | where owner = 'ops' | stats count",
            json!([[2]]),
        ),
        (
            "user=alice | lookup sites ip as src output site as user | table user | sort user",
            json!([["branch"], ["hq"]]),
        ),
        (
            "user=root | fields user | rename actor_user_name as who",
            json!([["root"]]),
        ),
        ("user=root earliest=-7d | stats count", json!([[2]])),
        (
            "sourcetype=nginx* status>=400 | stats count by src",
            json!([["198.51.100.7", 2]]),
        ),
        ("\"failed password\" | table user", json!([["bob"]])),
        (
            "* | top limit=2 sourcetype",
            json!([["aws:cloudtrail", 3, 42.86], ["nginx:access", 3, 42.86]]),
        ),
        ("* | rare limit=1 sourcetype", json!([["syslog", 1, 14.29]])),
        (
            "sourcetype=aws:cloudtrail | stats dc(src) as ips, count by user | sort -count",
            json!([["alice", 2, 2], ["root", 1, 1]]),
        ),
        (
            "* | where http_response_code = 404 OR actor_user_name = 'bob' | stats count",
            json!([[3]]),
        ),
        (
            "* | eval long = length(message) > 15 | where long | stats count",
            json!([[5]]),
        ),
        (
            "sourcetype=nginx:access | dedup src | sort src | table src",
            json!([["192.0.2.1"], ["198.51.100.7"]]),
        ),
        (
            "* | sort 2 -time | table message",
            json!([["ConsoleLogin by root"], ["CreateAccessKey by alice"]]),
        ),
        (
            "* | head 1 | table message",
            json!([["ConsoleLogin by root"]]),
        ),
        (
            "user=alice NOT ListBuckets | table message",
            json!([["CreateAccessKey by alice"]]),
        ),
        (
            "* | timechart span=1d count | stats sum(count) as total",
            json!([[7]]),
        ),
    ]
}

async fn assert_cases(engine: &QueryEngine) {
    let full_text = engine.catalog().has_function("matches_term");
    let front = PipeFrontend {
        options: Options {
            lists: test_lists(),
            ..Default::default()
        },
    };
    let mut wrong = Vec::new();
    for (pipe, want) in cases() {
        match engine.run_frontend(&front, pipe).await {
            Ok(out) => {
                let got = serde_json::to_value(&out.result.rows).unwrap();
                if got != want {
                    wrong.push(format!(
                        "{pipe}\n  got  {got}\n  want {want}\n  sql  {}",
                        out.query.sql
                    ));
                }
            }
            Err(e) => wrong.push(format!(
                "{pipe}: {e}\n  sql {:?}",
                compile(
                    pipe,
                    &Options {
                        full_text,
                        lists: test_lists(),
                        ..Default::default()
                    }
                )
            )),
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
async fn pipes_run_on_the_local_store() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(soc_store::local::LocalStore::new(dir.path().join("store")));
    store.init().await.unwrap();
    store
        .write(soc_schema::to_record_batch(&events()).unwrap())
        .await
        .unwrap();
    assert_cases(&QueryEngine::new(store, Default::default())).await;
}

/// The same against a real GreptimeDB when `SOC_GREPTIME_URL` is set.
#[tokio::test]
async fn pipes_run_on_greptime() {
    use soc_store::greptime::{GreptimeConfig, GreptimeStore};
    let Ok(url) = std::env::var("SOC_GREPTIME_URL") else {
        eprintln!("SOC_GREPTIME_URL not set; skipping");
        return;
    };
    let db = format!("soc_pipes_{}", std::process::id());
    let admin = GreptimeStore::new(GreptimeConfig {
        url: url.clone(),
        ..Default::default()
    })
    .unwrap();
    admin
        .query(&format!("CREATE DATABASE IF NOT EXISTS {db}"), 1)
        .await
        .unwrap();
    let store = Arc::new(
        GreptimeStore::new(GreptimeConfig {
            url,
            database: db.clone(),
            ..Default::default()
        })
        .unwrap(),
    );
    store.init().await.unwrap();
    store
        .write(soc_schema::to_record_batch(&events()).unwrap())
        .await
        .unwrap();
    assert_cases(&QueryEngine::new(store, Default::default())).await;
    admin
        .query(&format!("DROP DATABASE {db}"), 1)
        .await
        .unwrap();
}

#[test]
fn review_follow_ups() {
    // Huge relative times are refused, not overflowed.
    assert!(fails("earliest=-99999999999999999w").contains("not a time"));
    assert!(fails("earliest=-1d latest=-99999999999999999w").contains("not a time"));
    // Qualified names get the same clear message as plain ones.
    assert!(fails("* | where s1.x = 1").contains("unknown field `s1.x`"));
    // Numbers must look like numbers.
    for v in ["inf", "NaN", "1e5x", "-", "."] {
        assert!(
            fails(&format!("dest_port={v}")).contains("is a number"),
            "{v}"
        );
    }
    assert!(sql("status=-1").contains("\"http_response_code\" = -1"));
    assert!(sql("status>=4.5").contains(">= 4.5"));
}

fn kql(q: &str) -> Option<String> {
    filter_condition(q, &[], &Options::default()).unwrap_or_else(|e| panic!("{q}: {e}"))
}

#[test]
fn kql_compiles_like_search_terms() {
    assert_eq!(kql(""), None);
    assert_eq!(
        kql("user:root").unwrap(),
        "lower(\"actor_user_name\") = 'root'"
    );
    // Keywords in any case; `:` and `=` both compare.
    let s = kql("sourcetype:nginx* and not status:200").unwrap();
    assert!(
        s.contains("LIKE 'nginx%'") && !s.contains("NOT COALESCE(lower(\"http_response_code\")"),
        "{s}"
    );
    assert!(
        s.contains("NOT COALESCE(\"http_response_code\" = 200, FALSE)"),
        "{s}"
    );
    let s = kql("user:(alice or bob) OR src:*").unwrap();
    assert!(
        s.contains("(lower(\"actor_user_name\") = 'alice' OR lower(\"actor_user_name\") = 'bob')"),
        "{s}"
    );
    assert!(s.contains("\"src_endpoint_ip\" IS NOT NULL"), "{s}");
    let s = kql("user:(a and not b or c)").unwrap();
    assert_eq!(
        s,
        "((lower(\"actor_user_name\") = 'a' AND NOT COALESCE(lower(\"actor_user_name\") = 'b', FALSE)) OR lower(\"actor_user_name\") = 'c')"
    );
    assert!(
        kql("status >= 400")
            .unwrap()
            .contains("\"http_response_code\" >= 400")
    );
    assert!(
        kql("\"failed password\"")
            .unwrap()
            .contains("LIKE '%failed password%'")
    );
    // Values with a colon are quoted.
    assert!(kql("src:\"fe80::1\"").unwrap().contains("= 'fe80::1'"));
}

#[test]
fn kql_and_filters_errors_and_pills() {
    let e = |q: &str| filter_condition(q, &[], &Options::default()).unwrap_err().0;
    assert!(e("bogus:1").contains("unknown field"));
    assert!(e("user:(a or").contains("needs values"));
    assert!(e("user:(a b)").contains("put or / and"));
    assert!(e("earliest=-7d").contains("time picker"));
    assert!(e("(user:a").contains("parentheses") || e("(user:a").contains("missing"));
    let pills = vec![
        Filter {
            field: "user".into(),
            value: "o'brien".into(),
            negate: false,
            disabled: false,
        },
        Filter {
            field: "status".into(),
            value: "404".into(),
            negate: true,
            disabled: false,
        },
        Filter {
            field: "src".into(),
            value: "x".into(),
            negate: false,
            disabled: true,
        },
    ];
    let s = filter_condition(
        "error",
        &pills,
        &Options {
            full_text: true,
            ..Default::default()
        },
    )
    .unwrap()
    .unwrap();
    assert!(
        s.contains("matches_term(lower(\"message\"), 'error')"),
        "{s}"
    );
    assert!(s.contains("lower(\"actor_user_name\") = 'o''brien'"), "{s}");
    assert!(
        s.contains("NOT COALESCE(\"http_response_code\" = 404, FALSE)"),
        "{s}"
    );
    assert!(
        !s.contains("src_endpoint_ip"),
        "disabled pills are not applied: {s}"
    );
    // A pill value is always literal: `*` is not a wildcard there.
    let lit = filter_condition(
        "",
        &[Filter {
            field: "user".into(),
            value: "*".into(),
            negate: false,
            disabled: false,
        }],
        &Options::default(),
    )
    .unwrap()
    .unwrap();
    assert_eq!(lit, "lower(\"actor_user_name\") = '*'");
}

#[test]
fn kql_explains_colons_and_refuses_time_pills() {
    let e = filter_condition("src:fe80::1", &[], &Options::default())
        .unwrap_err()
        .0;
    assert!(e.contains("quote values that contain `:`"), "{e}");
    let e = filter_condition("url:http://x", &[], &Options::default())
        .unwrap_err()
        .0;
    assert!(e.contains("quote values"), "{e}");
    assert!(filter_condition("url:\"http://x\"", &[], &Options::default()).is_ok());
    let pill = Filter {
        field: "time".into(),
        value: "-1h".into(),
        negate: false,
        disabled: false,
    };
    let e = filter_condition("", &[pill], &Options::default())
        .unwrap_err()
        .0;
    assert!(e.contains("set the time range"), "{e}");
}

/// Found in a first-run walkthrough: `status=Failure` (the column shown in
/// results) was refused because `status` meant the HTTP code.
#[test]
fn status_is_the_http_code_only_with_a_number() {
    assert!(sql("status=Failure").contains("lower(\"status\") = 'failure'"));
    assert!(sql("status=404").contains("\"http_response_code\" = 404"));
    assert!(sql("status>=400").contains("\"http_response_code\" >= 400"));
    assert!(sql("status=Fail*").contains("lower(\"status\") LIKE"));
    assert!(sql("* | stats count by status").starts_with("SELECT \"status\", count(*)"));
    assert!(sql("* | stats count by status").ends_with("GROUP BY \"status\" ORDER BY \"status\""));
    // The same rule in `where` (review of #43).
    assert!(sql("* | where status>=400").contains("WHERE \"http_response_code\" >= 400"));
    assert!(sql("* | where 500 <= status").contains("500 <= \"http_response_code\""));
    assert!(sql("* | where status IN (404, 500)").contains("\"http_response_code\" IN (404, 500)"));
    assert!(
        sql("* | where status BETWEEN 400 AND 499")
            .contains("\"http_response_code\" BETWEEN 400 AND 499")
    );
    assert!(sql("* | where status = 'Failure'").contains("WHERE \"status\" = 'Failure'"));
    // Review of #46: after stats the HTTP code is gone; say what to do.
    let e = fails("* | stats count by status | where status >= 400");
    assert!(
        e.contains("no longer has") && e.contains("by http_response_code"),
        "{e}"
    );
    assert!(
        sql("* | stats count by http_response_code | where status >= 400")
            .contains(") AS s2 WHERE \"http_response_code\" >= 400")
    );
    assert!(
        sql("* | stats count by status | where status = 'Failure'")
            .contains("WHERE \"status\" = 'Failure'")
    );
    let k = kql("status:Failure and status >= 500").unwrap();
    assert!(
        k.contains("lower(\"status\") = 'failure'") && k.contains("\"http_response_code\" >= 500"),
        "{k}"
    );
}

#[test]
fn deep_and_long_searches_are_refused_or_balanced_never_overflow() {
    // The parser recurses on parentheses and NOT: thousands of them used to
    // overflow the stack and abort the server. Now they are refused.
    let deep = format!("{}error{}", "(".repeat(5_000), ")".repeat(5_000));
    assert!(
        fails(&deep).contains("more than 32 deep"),
        "{}",
        fails(&deep)
    );
    let nots = format!("{}error", "NOT ".repeat(5_000));
    assert!(fails(&nots).contains("more than 32 deep"));
    let deep_kql = format!("{}user:b{}", "(".repeat(40), ")".repeat(40));
    assert!(filter_condition(&deep_kql, &[], &Options::default()).is_err());
    sql(&format!("{}error{}", "(".repeat(32), ")".repeat(32)));
    // A long list is nested in balanced halves, so the SQL is shallow.
    let depth = |s: &str| {
        let (mut d, mut max) = (0i32, 0i32);
        for c in s.chars() {
            match c {
                '(' => {
                    d += 1;
                    max = max.max(d);
                }
                ')' => d -= 1,
                _ => {}
            }
        }
        max
    };
    let many: Vec<String> = (0..1_000).map(|i| format!("user=u{i}")).collect();
    let s = sql(&many.join(" OR "));
    assert_eq!(s.matches(" OR ").count(), 999);
    assert!(depth(&s) < 20, "{}", depth(&s));
    let s = sql(&many.join(" "));
    assert_eq!(
        s.matches(" AND ").count(),
        999 + 1,
        "the terms and the time range"
    );
    assert!(depth(&s) < 20);
    let values: Vec<String> = (0..1_000).map(|i| format!("u{i}")).collect();
    let k = kql(&format!("user:({})", values.join(" or "))).unwrap();
    assert_eq!(k.matches(" OR ").count(), 999);
    assert!(depth(&k) < 20);
}

#[test]
fn ranges_and_lookups_compile_and_explain_mistakes() {
    let s = sql("src_ip=10.0.0.0/8 dest=\"10.0.0.0/8\"");
    assert!(s.contains("\"src_endpoint_ip\" LIKE '10.%'"), "{s}");
    // Quoted: text, not a range.
    assert!(
        s.contains("lower(\"dst_endpoint_ip\") = '10.0.0.0/8'"),
        "{s}"
    );
    // Not an address field: text.
    assert!(sql("uri=/a/b").contains("lower(\"http_request_url\") = '/a/b'"));
    let k = kql("src_endpoint_ip:192.168.0.0/16").unwrap();
    assert!(k.contains("LIKE '192.168.%'"), "{k}");
    let f = filter_condition(
        "",
        &[Filter {
            field: "src_endpoint_ip".into(),
            value: "2001:db8::/32".into(),
            negate: true,
            disabled: false,
        }],
        &Options::default(),
    )
    .unwrap()
    .unwrap();
    assert!(f.starts_with("NOT COALESCE((CASE WHEN regexp_like"), "{f}");

    let opts = Options {
        lists: test_lists(),
        ..Default::default()
    };
    let l = compile(
        "* | lookup sites ip as src output site, owner as team",
        &opts,
    )
    .unwrap();
    assert!(
        l.contains("CASE lower(CAST(\"src_endpoint_ip\" AS VARCHAR)) WHEN '203.0.113.9' THEN 'hq' WHEN '198.51.100.4' THEN 'branch' WHEN 'it''s' THEN 'quote' END AS \"site\""),
        "{l}"
    );
    assert!(!l.contains("ignored"), "first row per key wins: {l}");
    assert!(
        l.contains("WHEN '203.0.113.9' THEN 'ops' WHEN 'it''s' THEN 'x' END AS \"team\""),
        "{l}"
    );

    for (p, needle) in [
        ("src=10.0.0.0/40", "at most 32"),
        ("src>10.0.0.0/8", "using = or !="),
        (
            "* | where cidrmatch(src, '10.0.0.0/8')",
            "cidrmatch('10.0.0.0/8', field)",
        ),
        ("* | where cidrmatch('nope/8', src)", "not an IP range"),
        ("* | lookup nope ip", "no list named `nope`; lists: sites"),
        ("* | lookup sites", "lookup needs"),
        ("* | lookup sites nope as src", "has no column `nope`"),
        ("* | lookup sites ip as nofield", "unknown field `nofield`"),
        (
            "* | lookup sites ip as src output site as bad-name",
            "not a valid name",
        ),
    ] {
        let e = compile(p, &opts).expect_err(p).0;
        assert!(e.contains(needle), "{p}: {e}");
    }
    assert!(fails("* | lookup sites ip").contains("add lists in Settings"));
}
