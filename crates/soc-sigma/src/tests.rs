use super::*;

fn rule(yaml: &str) -> SigmaRule {
    parse_rule(yaml).unwrap()
}

fn sql(yaml: &str) -> String {
    translate(&rule(yaml), &Mappings::bundled())
        .unwrap()
        .condition
}

fn err(yaml: &str) -> SigmaError {
    match parse_rule(yaml) {
        Ok(r) => translate(&r, &Mappings::bundled()).unwrap_err(),
        Err(e) => e,
    }
}

const CT: &str = "logsource: {product: aws, service: cloudtrail}\n";

/// Sample logs with dates moved to yesterday (and 2026-11-25 to the day
/// before), so the tests do not age.
fn shift(text: &str) -> String {
    let y = chrono::Utc::now() - chrono::Duration::days(1);
    let before = y - chrono::Duration::days(1);
    text.replace("2026-11-26", &y.format("%Y-%m-%d").to_string())
        .replace("2026-11-25", &before.format("%Y-%m-%d").to_string())
        .replace("26/Nov/2026", &y.format("%d/%b/%Y").to_string())
}

#[test]
fn mapped_and_json_fields() {
    let s = sql(&format!(
        "title: t\n{CT}detection:\n  sel:\n    eventName: ConsoleLogin\n    userIdentity.type: Root\n  condition: sel\n"
    ));
    assert!(
        s.starts_with("source_type IN ('aws:cloudtrail') AND "),
        "{s}"
    );
    assert!(s.contains("lower(api_operation) = 'consolelogin'"), "{s}");
    assert!(
        s.contains("lower((CASE WHEN source_type IN ('aws:cloudtrail') THEN json_get_string(parse_json(raw_data), 'userIdentity.type') END)) = 'root'"),
        "{s}"
    );
}

#[test]
fn long_value_lists_are_shallow_and_deep_conditions_are_refused() {
    // Community rules list hundreds of values. One chain of 500 ORs is too
    // deep for the query engine (its planner recurses); balanced halves are
    // not.
    let values: Vec<String> = (0..500).map(|i| format!("      - Evil{i}")).collect();
    let s = sql(&format!(
        "title: t\n{CT}detection:\n  sel:\n    eventName:\n{}\n  condition: sel\n",
        values.join("\n")
    ));
    assert_eq!(s.matches(" OR ").count(), 499);
    let (mut depth, mut max) = (0, 0);
    for c in s.chars() {
        match c {
            '(' => {
                depth += 1;
                max = max.max(depth);
            }
            ')' => depth -= 1,
            _ => {}
        }
    }
    assert!(max < 20, "{max}");
    let deep = format!(
        "title: t\n{CT}detection:\n  sel: {{eventName: x}}\n  condition: {}sel{}\n",
        "( ".repeat(100),
        " )".repeat(100)
    );
    assert!(err(&deep).to_string().contains("more than 64 deep"));
    let nots = format!(
        "title: t\n{CT}detection:\n  sel: {{eventName: x}}\n  condition: {}sel\n",
        "not ".repeat(100)
    );
    assert!(err(&nots).to_string().contains("more than 64 deep"));
}

#[test]
fn modifiers_lists_and_wildcards() {
    let s = sql(&format!(
        "title: t\n{CT}detection:\n  sel:\n    eventName: [AttachUserPolicy, 'Attach*Policy']\n    requestParameters.policyArn|endswith: '/AdministratorAccess'\n    userAgent|contains|all: [boto, '50%']\n    errorCode: null\n  condition: sel\n"
    ));
    assert!(s.contains("(lower(api_operation) = 'attachuserpolicy' OR lower(api_operation) LIKE 'attach%policy' ESCAPE '\\')"), "{s}");
    assert!(s.contains("LIKE '%/administratoraccess' ESCAPE"), "{s}");
    // `%` in a value is literal; `all` joins with AND.
    assert!(s.contains("(lower(http_request_user_agent) LIKE '%boto%' ESCAPE '\\' AND lower(http_request_user_agent) LIKE '%50\\%%' ESCAPE '\\')"), "{s}");
    assert!(s.contains("errorCode') END) IS NULL"), "{s}");
}

#[test]
fn regex_exists_keywords_and_escapes() {
    let s = sql(&format!(
        "title: t\n{CT}detection:\n  a:\n    eventName|re|i: '^(Stop|Delete)Logging$'\n    errorCode|exists: false\n  kw:\n    - \"AllUsers\"\n    - 'it''s'\n  lit:\n    eventName: 'a\\*b'\n  condition: a and kw and lit\n"
    ));
    assert!(
        s.contains("regexp_like(api_operation, '(?i)^(Stop|Delete)Logging$')"),
        "{s}"
    );
    assert!(s.contains("errorCode') END) IS NULL"), "{s}");
    assert!(s.contains("lower(raw_data) LIKE '%allusers%'"), "{s}");
    assert!(s.contains("LIKE '%it''s%'"), "quotes are doubled: {s}");
    assert!(
        s.contains("lower(api_operation) = 'a*b'"),
        "escaped * is literal: {s}"
    );
}

#[test]
fn conditions() {
    let base = format!(
        "title: t\n{CT}detection:\n  sel_a: {{eventName: A}}\n  sel_b: {{eventName: B}}\n  filter: {{eventSource: x}}\n"
    );
    let s = sql(&format!("{base}  condition: 1 of sel_* and not filter\n"));
    assert!(s.contains("((lower(api_operation) = 'a') OR (lower(api_operation) = 'b')) AND NOT COALESCE((lower(api_service_name) = 'x'), FALSE)"), "{s}");
    let s = sql(&format!("{base}  condition: all of sel_*\n"));
    assert!(
        s.contains("((lower(api_operation) = 'a') AND (lower(api_operation) = 'b'))"),
        "{s}"
    );
    let s = sql(&format!("{base}  condition: (sel_a or sel_b) and filter\n"));
    assert!(s.contains("(((lower(api_operation) = 'a') OR (lower(api_operation) = 'b')) AND (lower(api_service_name) = 'x'))"), "{s}");
    let s = sql(&format!("{base}  condition: 1 of them\n"));
    assert_eq!(s.matches(" OR ").count(), 2, "{s}");
}

#[test]
fn unsupported_features_are_refused_clearly() {
    let cases = [
        (format!("title: t\n{CT}detection:\n  sel: {{eventName|base64: A}}\n  condition: sel\n"), "base64"),
        (format!("title: t\n{CT}detection:\n  sel: {{eventName: A}}\n  condition: sel | count() > 5\n"), "aggregation"),
        (format!("title: t\n{CT}detection:\n  sel: {{eventName: A}}\n  condition: sel and missing\n"), "missing"),
        ("title: t\nlogsource: {product: windows}\ndetection:\n  sel: {EventID: 1}\n  condition: sel\n".into(), "no mapping"),
        ("title: t\nlogsource: {category: webserver}\ndetection:\n  sel: {cs-cookie: x}\n  condition: sel\n".into(), "not mapped"),
        ("title: t\ncorrelation: {type: event_count}\n".into(), "correlation"),
        (format!("title: t\n{CT}detection:\n  sel: {{eventName: A}}\n"), "condition"),
    ];
    for (yaml, needle) in cases {
        let e = err(&yaml).to_string();
        assert!(e.contains(needle), "{needle}: {e}");
    }
}

#[test]
fn webserver_rules_use_columns() {
    let s = sql(
        "title: t\nlogsource: {category: webserver}\ndetection:\n  sel:\n    c-useragent|contains: sqlmap\n    sc-status: 403\n  condition: sel\n",
    );
    assert!(
        s.contains("lower(http_request_user_agent) LIKE '%sqlmap%'"),
        "{s}"
    );
    assert!(
        s.contains("lower(CAST(http_response_code AS VARCHAR)) = '403'"),
        "{s}"
    );
    assert!(
        !s.contains("parse_json"),
        "text logs are never parsed as JSON: {s}"
    );
}

#[test]
fn zeek_services_are_told_apart_by_path() {
    let rule = "title: t\nlogsource: {product: zeek, service: dns}\ndetection:\n  sel:\n    id.orig_h: 10.0.0.5\n  condition: sel\n";
    let t = translate(&parse_rule(rule).unwrap(), &Mappings::bundled()).unwrap();
    assert!(
        t.condition
            .contains("json_get_string(parse_json(raw_data), '_path') = 'dns'"),
        "{}",
        t.condition
    );
}

#[test]
fn severities() {
    assert_eq!(severity(Some("critical")), "critical");
    assert_eq!(severity(Some("informational")), "info");
    assert_eq!(severity(None), "medium");
}

// ---- end to end: translated rules over real parsed events ----

mod end_to_end {
    use super::*;
    use soc_ingest::parsers::ParserRegistry;
    use soc_query::{QueryEngine, QueryLimits};
    use soc_store::Store;
    use soc_store::local::LocalStore;
    use std::sync::Arc;

    async fn engine_with_samples(dir: &std::path::Path) -> QueryEngine {
        let parsers = ParserRegistry::with_builtins();
        let mut events = Vec::new();
        let ct = shift(include_str!("../../soc-ingest/testdata/cloudtrail.json"));
        events.extend(parsers.get("cloudtrail").unwrap().parse("ct", &ct).unwrap());
        for line in shift(include_str!("../../soc-ingest/testdata/m365_audit.jsonl")).lines() {
            events.extend(parsers.get("m365").unwrap().parse("m365", line).unwrap());
        }
        for line in shift(include_str!("../../soc-ingest/testdata/gcp_audit.jsonl")).lines() {
            events.extend(
                parsers
                    .get("gcp_audit")
                    .unwrap()
                    .parse("gcp", line)
                    .unwrap(),
            );
        }
        let nginx = [
            r#"203.0.113.7 - - [26/Nov/2026:10:15:32 +0000] "GET /.env HTTP/1.1" 404 0 "-" "sqlmap/1.8""#,
            r#"203.0.113.8 - - [26/Nov/2026:10:16:00 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0""#,
        ];
        for line in nginx {
            events.extend(
                parsers
                    .get("nginx_access")
                    .unwrap()
                    .parse("web", &shift(line))
                    .unwrap(),
            );
        }
        // Linux audit: one grouped exec event by the web server user, and
        // one by root; times are recent so the 30-day bound keeps them.
        let now = chrono::Utc::now().timestamp() - 3600;
        let audit = [
            format!(
                "type=SYSCALL msg=audit({now}.100:7): syscall=59 success=yes ppid=812 pid=900 uid=33 comm=\"sh\" exe=\"/usr/bin/dash\" key=\"rust-soc-exec\"\x1dUID=\"www-data\"\x1etype=EXECVE msg=audit({now}.100:7): argc=3 a0=\"sh\" a1=\"-c\" a2={}",
                hex("echo key >> /var/www/.ssh/authorized_keys")
            ),
            format!(
                "type=SYSCALL msg=audit({now}.200:8): syscall=59 success=yes ppid=1 pid=901 uid=0 comm=\"ls\" exe=\"/usr/bin/ls\" key=\"rust-soc-exec\"\x1dUID=\"root\"\x1etype=EXECVE msg=audit({now}.200:8): argc=1 a0=\"ls\""
            ),
        ];
        // ECS: a program start (Auditbeat) and an nginx access log
        // (Filebeat/Elastic Agent), recent for the same reason.
        let ts = chrono::DateTime::from_timestamp(now, 0)
            .unwrap()
            .to_rfc3339();
        for line in [
            format!(
                r#"{{"@timestamp":"{ts}","event":{{"category":["process"],"type":["start"],"module":"auditd"}},"host":{{"name":"ecs01"}},"user":{{"name":"deploy"}},"process":{{"pid":1,"executable":"/usr/bin/ecsprobe","args":["ecsprobe"]}}}}"#
            ),
            format!(
                r#"{{"@timestamp":"{ts}","source":{{"ip":"198.51.100.9"}},"url":{{"original":"/ecs-only-page"}},"http":{{"request":{{"method":"GET"}},"response":{{"status_code":200}}}},"host":{{"name":"ecs01"}},"event":{{"dataset":"nginx.access"}}}}"#
            ),
        ] {
            events.extend(parsers.get("ecs").unwrap().parse("elk", &line).unwrap());
        }
        for line in audit {
            events.extend(
                parsers
                    .get("auditd")
                    .unwrap()
                    .parse("audit", &line)
                    .unwrap(),
            );
        }
        let store = Arc::new(LocalStore::new(dir.join("store")));
        store.init().await.unwrap();
        store
            .write(soc_schema::to_record_batch(&events).unwrap())
            .await
            .unwrap();
        QueryEngine::new(store, QueryLimits::default())
    }

    fn hex(s: &str) -> String {
        s.bytes().map(|b| format!("{b:02X}")).collect()
    }

    async fn hits(engine: &QueryEngine, yaml: &str) -> Vec<Vec<serde_json::Value>> {
        let t = translate(&parse_rule(yaml).unwrap(), &Mappings::bundled()).unwrap();
        let sql = format!(
            "SELECT source_type, api_operation, actor_user_name, http_request_url FROM events \
             WHERE time > now() - INTERVAL '30 days' AND {} ORDER BY time",
            t.condition
        );
        engine
            .run(&sql)
            .await
            .unwrap_or_else(|e| panic!("{e}\n{sql}"))
            .result
            .rows
    }

    /// Which commands the bundled `linux_exec_authorized_keys` rule takes
    /// as a write into the file.
    #[tokio::test]
    async fn authorized_keys_rule_needs_a_write_into_the_file() {
        let cases = [
            ("echo ssh-ed25519 AAAA >> /root/.ssh/authorized_keys", true),
            ("echo key 1>> ~/.ssh/authorized_keys", true),
            (
                "cat key.pub | tee -a /home/deploy/.ssh/authorized_keys",
                true,
            ),
            ("cp /tmp/k /root/.ssh/authorized_keys", true),
            ("/usr/bin/mv /tmp/k /root/.ssh/authorized_keys2", true),
            ("dd if=/tmp/k of=/root/.ssh/authorized_keys", true),
            ("chattr +i /root/.ssh/authorized_keys", true),
            ("sed -i s/old/new/ /root/.ssh/authorized_keys", true),
            ("cat /root/.ssh/authorized_keys 2>/dev/null", false),
            ("cp /root/.ssh/authorized_keys /backup/", false),
            ("scp /root/.ssh/authorized_keys host:/tmp/", false),
            ("grep key /root/.ssh/authorized_keys > /tmp/found", false),
        ];
        let parsers = ParserRegistry::with_builtins();
        let now = chrono::Utc::now().timestamp() - 60;
        let mut events = Vec::new();
        for (i, (cmd, _)) in cases.iter().enumerate() {
            let line = format!(
                "type=SYSCALL msg=audit({now}.{i:03}:{i}): syscall=59 success=yes ppid=1 pid={i} uid=0 comm=\"sh\" exe=\"/usr/bin/dash\" key=\"rust-soc-exec\"\x1etype=EXECVE msg=audit({now}.{i:03}:{i}): argc=3 a0=\"sh\" a1=\"-c\" a2={}",
                hex(cmd)
            );
            events.extend(
                parsers
                    .get("auditd")
                    .unwrap()
                    .parse("audit", &line)
                    .unwrap(),
            );
        }
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalStore::new(dir.path().join("store")));
        store.init().await.unwrap();
        store
            .write(soc_schema::to_record_batch(&events).unwrap())
            .await
            .unwrap();
        let e = QueryEngine::new(store, QueryLimits::default());
        let rule = BUNDLED_RULES
            .iter()
            .find(|(n, _)| n.ends_with("linux_exec_authorized_keys.yml"))
            .unwrap()
            .1;
        let t = translate(&parse_rule(rule).unwrap(), &Mappings::bundled()).unwrap();
        let sql = format!(
            "SELECT message FROM events WHERE time > now() - INTERVAL '1 days' AND {}",
            t.condition
        );
        let found: Vec<String> = e
            .run(&sql)
            .await
            .unwrap()
            .result
            .rows
            .iter()
            .map(|r| r[0].as_str().unwrap_or_default().to_string())
            .collect();
        for (cmd, want) in cases {
            let got = found.iter().any(|m| m.contains(cmd));
            assert_eq!(got, want, "{cmd}: {found:?}");
        }
    }

    #[tokio::test]
    async fn rules_match_the_right_events_across_log_types() {
        let dir = tempfile::tempdir().unwrap();
        let e = engine_with_samples(dir.path()).await;

        // JSON path into CloudTrail records, alongside text nginx rows.
        let r = hits(&e, &format!("title: t\n{CT}detection:\n  sel:\n    eventName: createaccesskey\n    requestParameters.userName: alice\n  condition: sel\n")).await;
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!(r[0][1], "CreateAccessKey");

        let r = hits(
            &e,
            &format!(
                "title: t\n{CT}detection:\n  sel:\n    errorCode|exists: true\n  condition: sel\n"
            ),
        )
        .await;
        assert_eq!(r.len(), 1);
        assert_eq!(r[0][1], "DeleteBucket");

        // M365: inbox rule that forwards outside, by keyword in the record.
        let r = hits(&e, "title: t\nlogsource: {product: m365, service: audit}\ndetection:\n  sel:\n    Operation: [New-InboxRule, Set-InboxRule]\n  kw: [ForwardTo, RedirectTo]\n  condition: sel and kw\n").await;
        assert_eq!(r.len(), 1);
        assert_eq!(r[0][2], "bob@example.com");

        // GCP: nested method name, endswith.
        let r = hits(&e, "title: t\nlogsource: {product: gcp, service: gcp.audit}\ndetection:\n  sel:\n    protoPayload.methodName|endswith: CreateServiceAccountKey\n  condition: sel\n").await;
        assert_eq!(r.len(), 1);

        // Web: columns only.
        let r = hits(&e, "title: t\nlogsource: {category: webserver}\ndetection:\n  sel:\n    c-uri|endswith: ['/.env', '/.git/config']\n  ua:\n    c-useragent|contains: [sqlmap, nikto]\n  condition: sel or ua\n").await;
        assert_eq!(r.len(), 1);
        assert_eq!(r[0][3], "/.env");

        // Linux audit: Sigma process_creation fields, and raw audit fields.
        let r = hits(&e, "title: t\nlogsource: {product: linux, category: process_creation}\ndetection:\n  sel:\n    User: www-data\n    Image|endswith: [/sh, /dash, /bash]\n    CommandLine|contains: authorized_keys\n  condition: sel\n").await;
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!(r[0][0], "linux:auditd");
        assert_eq!(r[0][2], "www-data");
        let r = hits(&e, "title: t\nlogsource: {product: linux, service: auditd}\ndetection:\n  sel:\n    key: rust-soc-exec\n    uid: '0'\n  condition: sel\n").await;
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!(r[0][2], "root");
        // ECS process starts (Auditbeat, Elastic Agent) match a rule that names
        // only Sigma fields, with no auditd-only `type: EXECVE`.
        let r = hits(&e, "title: t\nlogsource: {product: linux, category: process_creation}\ndetection:\n  sel:\n    Image|endswith: /ecsprobe\n  condition: sel\n").await;
        assert!(r.iter().any(|row| row[0] == "ecs:process"), "{r:?}");
        // ECS nginx access logs run the webserver rules.
        let r = hits(&e, "title: t\nlogsource: {category: webserver}\ndetection:\n  sel:\n    c-uri|endswith: /ecs-only-page\n  condition: sel\n").await;
        assert!(r.iter().any(|row| row[0] == "ecs:web"), "{r:?}");
        // Keywords still see the original records.
        let r = hits(&e, "title: t\nlogsource: {product: linux, service: auditd}\ndetection:\n  kw: ['type=EXECVE']\n  condition: kw\n").await;
        assert_eq!(r.len(), 2, "{r:?}");

        // `not` with a missing JSON field counts as "not matched", not unknown.
        let r = hits(&e, &format!("title: t\n{CT}detection:\n  sel: {{eventSource: signin.amazonaws.com}}\n  f: {{errorCode: AccessDenied}}\n  condition: sel and not f\n")).await;
        assert_eq!(r.len(), 1);
    }
}

// ---- bundled content pack ----

mod content_pack {
    use super::*;
    use soc_ingest::parsers::ParserRegistry;
    use soc_query::{QueryEngine, QueryLimits};
    use soc_store::Store;
    use soc_store::local::LocalStore;
    use std::sync::Arc;

    #[test]
    fn every_file_in_content_is_bundled_and_translates() {
        let mut files: Vec<String> = [
            "cloud",
            "linux",
            "correlation",
            "network",
            "windows",
            "database",
            "siem",
        ]
        .iter()
        .flat_map(|d| {
            std::fs::read_dir(format!(
                "{}/../../content/sigma/{d}",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
        })
        .collect();
        files.sort();
        let mut bundled: Vec<String> = BUNDLED_RULES.iter().map(|(n, _)| n.to_string()).collect();
        bundled.sort();
        assert_eq!(files, bundled, "add new rule files to BUNDLED_RULES");
        let all = load_all(
            BUNDLED_RULES
                .iter()
                .map(|(n, y)| (n.to_string(), y.to_string())),
            &Mappings::bundled(),
        );
        assert!(all.failed.is_empty(), "{:?}", all.failed);
        let mut ids: Vec<_> = all
            .rules
            .iter()
            .map(|r| r.rule.id.clone().unwrap())
            .chain(all.correlations.iter().map(|c| c.rule.id.clone().unwrap()))
            .collect();
        let n = ids.len();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), n, "rule ids are unique");
        assert_eq!(n, BUNDLED_RULES.len());
    }

    /// Audit records carry epoch seconds (`audit(1795687200.100:1)`): moves
    /// 2026-11-26 to yesterday, like [`shift`].
    fn shift_audit(text: &str) -> String {
        let y = (chrono::Utc::now() - chrono::Duration::days(1)).date_naive();
        let from = chrono::NaiveDate::from_ymd_opt(2026, 11, 26).unwrap();
        let delta = (y - from).num_days() * 86_400;
        let mut out = String::new();
        let mut rest = text;
        while let Some(i) = rest.find("audit(") {
            let (head, tail) = rest.split_at(i + 6);
            out.push_str(head);
            let end = tail.find('.').unwrap_or(0);
            match tail[..end].parse::<i64>() {
                Ok(secs) => out.push_str(&(secs + delta).to_string()),
                Err(_) => out.push_str(&tail[..end]),
            }
            rest = &tail[end..];
        }
        out.push_str(rest);
        out
    }

    /// VPC flow logs carry epoch seconds in fields 11 and 12: moves
    /// 2026-11-26 to yesterday, like [`shift`].
    fn shift_vpcflow(text: &str) -> String {
        let y = (chrono::Utc::now() - chrono::Duration::days(1)).date_naive();
        let from = chrono::NaiveDate::from_ymd_opt(2026, 11, 26).unwrap();
        let delta = (y - from).num_days() * 86_400;
        text.lines()
            .map(|l| {
                let mut f: Vec<String> = l.split(' ').map(str::to_string).collect();
                if f.len() == 14 && f[0] == "2" {
                    for i in [10, 11] {
                        if let Ok(n) = f[i].parse::<i64>() {
                            f[i] = (n + delta).to_string();
                        }
                    }
                }
                f.join(" ")
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn sample_events() -> Vec<soc_schema::Event> {
        let parsers = ParserRegistry::with_builtins();
        let samples = concat!(env!("CARGO_MANIFEST_DIR"), "/../../content/sigma/samples/");
        let read = |f: &str| shift(&std::fs::read_to_string(format!("{samples}{f}")).unwrap());
        let mut events = parsers
            .get("cloudtrail")
            .unwrap()
            .parse("ct", &read("cloudtrail.json"))
            .unwrap();
        for (parser, file) in [
            ("gcp_audit", "gcp_audit.jsonl"),
            ("m365", "m365_audit.jsonl"),
            ("nginx_access", "nginx.log"),
            ("syslog", "linux_auth.log"),
            ("auditd", "linux_audit.log"),
            ("aws_vpcflow", "aws_vpcflow.log"),
            ("zeek", "zeek.jsonl"),
            ("suricata_eve", "suricata_eve.jsonl"),
            ("netfilter", "netfilter.log"),
            ("pgaudit", "pgaudit.log"),
            ("mysql_audit", "mysql_audit.jsonl"),
            ("wazuh_alerts", "wazuh_alerts.jsonl"),
            ("ecs", "ecs.jsonl"),
            ("ecs", "windows_ecs.jsonl"),
        ] {
            let text = if parser == "auditd" {
                shift_audit(&read(file))
            } else if parser == "aws_vpcflow" {
                shift_vpcflow(&read(file))
            } else {
                read(file)
            };
            for line in text.lines().filter(|l| !l.is_empty()) {
                events.extend(
                    parsers
                        .get(parser)
                        .unwrap()
                        .parse("s", line)
                        .unwrap_or_else(|e| panic!("{file}: {e}")),
                );
            }
        }
        events
    }

    /// Runs every bundled rule over the samples and compares hit counts with
    /// `samples/expected.yml`.
    async fn assert_expected_hits(engine: &QueryEngine) {
        let samples = concat!(env!("CARGO_MANIFEST_DIR"), "/../../content/sigma/samples/");
        let expected: BTreeMap<String, usize> = serde_yaml_ng::from_str(
            &std::fs::read_to_string(format!("{samples}expected.yml")).unwrap(),
        )
        .unwrap();
        let all = load_all(
            BUNDLED_RULES
                .iter()
                .map(|(n, y)| (n.to_string(), y.to_string())),
            &Mappings::bundled(),
        );
        let rules = &all.rules;
        let mut wrong = Vec::new();
        for c in &all.correlations {
            // The scheduler's own query, with a window over the samples.
            let lit = |t: chrono::DateTime<chrono::Utc>| {
                format!("'{}'", t.format("%Y-%m-%dT%H:%M:%S%.3fZ"))
            };
            let now = chrono::Utc::now();
            let sql = c
                .translated
                .detection_sql()
                .replace("$window_start", &lit(now - chrono::Duration::days(2)))
                .replace("$window_end", &lit(now + chrono::Duration::minutes(1)));
            let out = engine
                .run(&sql)
                .await
                .unwrap_or_else(|e| panic!("{}: {e}\n{sql}", c.origin));
            let got = correlation::evaluate(&c.translated.plan, &out.result.rows, None).len();
            let want = expected.get(&c.origin).copied().unwrap_or(0);
            if got != want {
                wrong.push(format!(
                    "{}: matched {got} groups, expected {want}",
                    c.origin
                ));
            }
        }
        for r in rules {
            let sql = format!(
                "SELECT uid FROM events WHERE time > now() - INTERVAL '7 days' AND {}",
                r.translated.condition
            );
            let got = engine
                .run(&sql)
                .await
                .unwrap_or_else(|e| panic!("{}: {e}", r.origin))
                .result
                .rows
                .len();
            let want = expected.get(&r.origin).copied().unwrap_or(0);
            if got != want {
                wrong.push(format!("{}: matched {got}, expected {want}", r.origin));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
        assert_eq!(
            expected.len(),
            rules.len() + all.correlations.len(),
            "every rule has an expected count"
        );
    }

    #[test]
    fn correlations_look_back_as_far_as_their_logs_can_be_late() {
        let all = load_all(
            BUNDLED_RULES
                .iter()
                .map(|(n, y)| (n.to_string(), y.to_string())),
            &Mappings::bundled(),
        );
        let burst = all
            .correlations
            .iter()
            .find(|c| c.origin == "linux_command_burst.yml")
            .unwrap();
        // auditd through the agent: minutes, not the one-hour default.
        assert_eq!(burst.translated.lag_secs, 300);
        let sql = burst.translated.detection_sql();
        assert!(sql.contains("INTERVAL '360 seconds'"), "{sql}");
        assert!(
            sql.ends_with("ORDER BY time DESC, uid DESC, received_time DESC"),
            "{sql}"
        );
        // A mapping without a delay keeps one hour; a bad one is refused.
        let m = Mappings::from_yaml("sources:\n  - product: x\n    source_types: [x]\n").unwrap();
        assert_eq!(m.sources[0].delay_secs().unwrap(), 3600);
        assert!(
            Mappings::from_yaml("sources:\n  - product: x\n    source_types: [x]\n    delay: 5x\n")
                .is_err()
        );
    }

    /// The row limit cuts the oldest events, not the new ones that complete
    /// a group; and audit records without a host are counted as left out.
    #[tokio::test]
    async fn a_cut_correlation_input_keeps_the_newest_events() {
        let parsers = ParserRegistry::with_builtins();
        let audit = parsers.get("auditd").unwrap();
        let now = chrono::Utc::now().timestamp();
        let exec = |host: Option<&str>, t: i64, n: usize, cmd: &str| {
            let node = host.map(|h| format!("node={h} ")).unwrap_or_default();
            format!(
                "{node}type=SYSCALL msg=audit({t}.{n:03}:{n}): syscall=59 success=yes ppid=1 pid={n} uid=0 comm=\"x\" exe=\"/usr/bin/x\" key=\"rust-soc-exec\"\x1e\
                 {node}type=EXECVE msg=audit({t}.{n:03}:{n}): argc=2 a0=\"x\" a1=\"{cmd}\""
            )
        };
        let mut lines = Vec::new();
        // Context: ten commands on another host eight minutes ago.
        for i in 0..10 {
            lines.push(exec(
                Some("build01"),
                now - 480,
                i,
                &format!("make step{i}"),
            ));
        }
        // The burst: twenty different commands on web01 in the last minute.
        for i in 0..20 {
            lines.push(exec(
                Some("web01"),
                now - 60 + i as i64,
                100 + i,
                &format!("probe{i}"),
            ));
        }
        // A raw audit.log line without node=, as auditd writes by default.
        lines.push(exec(None, now - 30, 999, "whoami"));
        let mut events = Vec::new();
        for l in &lines {
            events.extend(audit.parse("audit", l).unwrap());
        }
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalStore::new(dir.path().join("store")));
        store.init().await.unwrap();
        store
            .write(soc_schema::to_record_batch(&events).unwrap())
            .await
            .unwrap();
        let engine = QueryEngine::new(
            store,
            QueryLimits {
                max_rows: 21,
                ..Default::default()
            },
        );
        let all = load_all(
            BUNDLED_RULES
                .iter()
                .map(|(n, y)| (n.to_string(), y.to_string())),
            &Mappings::bundled(),
        );
        let c = all
            .correlations
            .iter()
            .find(|c| c.origin == "linux_command_burst.yml")
            .unwrap();
        let lit =
            |t: chrono::DateTime<chrono::Utc>| format!("'{}'", t.format("%Y-%m-%dT%H:%M:%S%.3fZ"));
        let start = chrono::Utc::now() - chrono::Duration::minutes(5);
        let sql = c
            .translated
            .detection_sql()
            .replace("$window_start", &lit(start))
            .replace(
                "$window_end",
                &lit(chrono::Utc::now() + chrono::Duration::minutes(1)),
            );
        let out = engine
            .run(&sql)
            .await
            .unwrap_or_else(|e| panic!("{e}\n{sql}"));
        assert!(out.result.truncated, "31 events, 21 rows: the input is cut");
        // Oldest first, the cut would keep build01's ten and lose the burst.
        let found = correlation::evaluate(&c.translated.plan, &out.result.rows, Some(start));
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].group, vec![Some("web01".to_string())]);
        assert_eq!(found[0].distinct, Some(20));
        // The record without a host cannot join a group: it is counted, by
        // the run whose window received it and not again by later runs.
        assert_eq!(
            correlation::ungrouped(&c.translated.plan, &out.result.rows, Some(start)),
            1
        );
        assert_eq!(
            correlation::ungrouped(
                &c.translated.plan,
                &out.result.rows,
                Some(chrono::Utc::now() + chrono::Duration::minutes(1))
            ),
            0
        );
    }

    #[tokio::test]
    async fn rules_hit_exactly_the_attacks_in_the_samples() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalStore::new(dir.path().join("store")));
        store.init().await.unwrap();
        store
            .write(soc_schema::to_record_batch(&sample_events()).unwrap())
            .await
            .unwrap();
        assert_expected_hits(&QueryEngine::new(store, QueryLimits::default())).await;
    }

    /// Hits of one rule (single) or groups of one correlation over the samples.
    async fn hits(engine: &QueryEngine, all: &crate::Loaded, origin: &str) -> usize {
        if let Some(c) = all.correlations.iter().find(|c| c.origin == origin) {
            let lit = |t: chrono::DateTime<chrono::Utc>| {
                format!("'{}'", t.format("%Y-%m-%dT%H:%M:%S%.3fZ"))
            };
            let now = chrono::Utc::now();
            let sql = c
                .translated
                .detection_sql()
                .replace("$window_start", &lit(now - chrono::Duration::days(2)))
                .replace("$window_end", &lit(now + chrono::Duration::minutes(1)));
            let out = engine.run(&sql).await.unwrap();
            return correlation::evaluate(&c.translated.plan, &out.result.rows, None).len();
        }
        let r = all.rules.iter().find(|r| r.origin == origin).unwrap();
        let sql = format!(
            "SELECT uid FROM events WHERE time > now() - INTERVAL '7 days' AND {}",
            r.translated.condition
        );
        engine.run(&sql).await.unwrap().result.rows.len()
    }

    /// A WAF rule reads WAF's own action (`BLOCK`), not the event's
    /// normalized Allowed/Denied, so it matches the blocked request only,
    /// and neither the allowed one nor a CAPTCHA (also Denied).
    #[tokio::test]
    async fn waf_rules_read_the_native_action() {
        let parsers = ParserRegistry::with_builtins();
        let now = chrono::Utc::now().timestamp_millis() - 60_000;
        let mut events = Vec::new();
        for (i, action) in ["ALLOW", "BLOCK", "CAPTCHA", "COUNT"].iter().enumerate() {
            let line = serde_json::json!({
                "timestamp": now + i as i64,
                "action": action,
                "httpRequest": {
                    "clientIp": "198.51.100.7",
                    "uri": "/login",
                    "httpMethod": "POST",
                    "requestId": format!("req-{action}"),
                },
            });
            events.extend(
                parsers
                    .get("aws_waf")
                    .unwrap()
                    .parse("waf", &line.to_string())
                    .unwrap(),
            );
        }
        let normalized: Vec<_> = events.iter().map(|e| e.action.clone().unwrap()).collect();
        assert_eq!(normalized, ["Allowed", "Denied", "Denied", "Allowed"]);
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalStore::new(dir.path().join("store")));
        store.init().await.unwrap();
        store
            .write(soc_schema::to_record_batch(&events).unwrap())
            .await
            .unwrap();
        let engine = QueryEngine::new(store, QueryLimits::default());
        let rule = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../content/pilot/admin-access/rules/pilot_waf_block_login.yml"
        ))
        .unwrap();
        let all = load_all(
            [("pilot_waf_block_login.yml".to_string(), rule)],
            &Mappings::bundled(),
        );
        assert!(all.failed.is_empty(), "{:?}", all.failed);
        let sql = format!(
            "SELECT json_get_string(parse_json(raw_data), 'httpRequest.requestId') FROM events WHERE time > now() - INTERVAL '1 day' AND {} ORDER BY time",
            all.rules[0].translated.condition
        );
        let rows = engine.run(&sql).await.unwrap().result.rows;
        let ids: Vec<&str> = rows.iter().map(|r| r[0].as_str().unwrap()).collect();
        assert_eq!(ids, ["req-BLOCK"], "{sql}");
    }

    /// An exception leaves out only the events its selection matches. An
    /// event that lacks a field the selection reads (missing, or null in
    /// the log) is kept, for a single rule and inside a correlation, for a
    /// field read from the log (`User`) and for a mapped column
    /// (`ComputerName`): a plain `NOT (...)` would be NULL for it and drop
    /// it with the excluded events.
    #[tokio::test]
    async fn exceptions_keep_events_that_lack_the_excepted_field() {
        use crate::exceptions::{Exception, apply};
        let now = chrono::Utc::now();
        // (uid, host, raw User): Some(Some) a name, Some(None) an explicit
        // null, None no User key at all.
        type Case<'a> = (&'a str, Option<&'a str>, Option<Option<&'a str>>);
        let cases: [Case; 6] = [
            ("jenkins", Some("ci-01"), Some(Some("jenkins"))),
            ("root", Some("app01"), Some(Some("root"))),
            ("missing", Some("app01"), None),
            ("null", Some("app01"), Some(None)),
            ("nohost", None, Some(Some("root"))),
            ("ci-host", Some("ci-01"), Some(Some("root"))),
        ];
        let events: Vec<soc_schema::Event> = cases
            .iter()
            .enumerate()
            .map(|(i, (uid, host, user))| {
                let mut e = soc_schema::Event::new(
                    now - chrono::Duration::minutes(10) + chrono::Duration::seconds(i as i64),
                    "audit",
                    "linux:auditd",
                );
                e.uid = (*uid).into();
                e.device_hostname = host.map(str::to_string);
                let mut raw = serde_json::json!({
                    "Image": "/usr/bin/curl",
                    "CommandLine": format!("curl http://example.test/{uid}"),
                });
                if let Some(u) = user {
                    raw["User"] = u.map_or(serde_json::Value::Null, |u| u.into());
                }
                e.raw_data = Some(raw.to_string());
                e
            })
            .collect();
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalStore::new(dir.path().join("store")));
        store.init().await.unwrap();
        store
            .write(soc_schema::to_record_batch(&events).unwrap())
            .await
            .unwrap();
        let engine = QueryEngine::new(store, QueryLimits::default());

        let base = r#"
title: curl started
id: 6f1d2c3e-0000-4000-8000-000000000001
name: t_curl
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    Image|endswith: /curl
  condition: selection
level: low
"#;
        let corr = r#"
title: curl commands per host
id: 6f1d2c3e-0000-4000-8000-000000000002
name: t_curl_per_host
correlation:
  type: event_count
  rules:
    - t_curl
  group-by:
    - CommandLine
  timespan: 1h
  condition:
    gte: 1
level: medium
"#;
        let files = || {
            [
                ("t_curl.yml".to_string(), base.to_string()),
                ("t_curl_per_host.yml".to_string(), corr.to_string()),
            ]
        };
        let ex = |rules: &[&str], when: &str| Exception {
            rules: rules.iter().map(|s| s.to_string()).collect(),
            reason: "test".into(),
            owner: None,
            expires: None,
            when: serde_yaml_ng::from_str(when).unwrap(),
        };
        let today = now.date_naive();
        let kept = |all: crate::Loaded| {
            let engine = &engine;
            async move {
                let r = &all.rules[0];
                let sql = format!(
                    "SELECT uid FROM events WHERE time > now() - INTERVAL '1 day' AND {} ORDER BY uid",
                    r.translated.condition
                );
                let single: Vec<String> = engine
                    .run(&sql)
                    .await
                    .unwrap()
                    .result
                    .rows
                    .iter()
                    .map(|row| row[0].as_str().unwrap().to_string())
                    .collect();
                let c = &all.correlations[0];
                let lit = |t: chrono::DateTime<chrono::Utc>| {
                    format!("'{}'", t.format("%Y-%m-%dT%H:%M:%S%.3fZ"))
                };
                let sql = c
                    .translated
                    .detection_sql()
                    .replace("$window_start", &lit(now - chrono::Duration::hours(1)))
                    .replace("$window_end", &lit(now + chrono::Duration::minutes(1)));
                let out = engine.run(&sql).await.unwrap();
                let mut groups: Vec<String> =
                    correlation::evaluate(&c.translated.plan, &out.result.rows, None)
                        .iter()
                        .map(|m| {
                            m.group[0]
                                .as_deref()
                                .unwrap()
                                .rsplit('/')
                                .next()
                                .unwrap()
                                .to_string()
                        })
                        .collect();
                groups.sort();
                (single, groups)
            }
        };
        let all_six = ["ci-host", "jenkins", "missing", "nohost", "null", "root"];

        // Without exceptions every event matches.
        let plain = load_all(files(), &Mappings::bundled());
        assert!(plain.failed.is_empty(), "{:?}", plain.failed);
        let (single, groups) = kept(plain).await;
        assert_eq!(single, all_six);
        assert_eq!(groups, all_six);

        // A field read from the log: only jenkins goes; the event without a
        // User and the one whose User is null stay.
        let want = ["ci-host", "missing", "nohost", "null", "root"];
        let mut on_rule = load_all(files(), &Mappings::bundled());
        let a = apply(
            &mut on_rule,
            &[ex(&["t_curl"], "User: jenkins")],
            &Mappings::bundled(),
            today,
        );
        assert!(a.problems.is_empty(), "{:?}", a.problems);
        assert!(
            on_rule.rules[0]
                .translated
                .condition
                .contains("AND NOT COALESCE(("),
            "{}",
            on_rule.rules[0].translated.condition
        );
        let (single, groups) = kept(on_rule).await;
        assert_eq!(single, want);
        assert_eq!(groups, want);

        // The same exception on the correlation only: the base rule keeps
        // every event, the correlation counts all but jenkins.
        let mut on_corr = load_all(files(), &Mappings::bundled());
        let a = apply(
            &mut on_corr,
            &[ex(&["t_curl_per_host"], "User: jenkins")],
            &Mappings::bundled(),
            today,
        );
        assert!(a.problems.is_empty(), "{:?}", a.problems);
        let (single, groups) = kept(on_corr).await;
        assert_eq!(single, all_six);
        assert_eq!(groups, want);

        // A mapped column: the host-less event stays.
        let mut by_host = load_all(files(), &Mappings::bundled());
        apply(
            &mut by_host,
            &[ex(&["t_curl"], "ComputerName: ci-01")],
            &Mappings::bundled(),
            today,
        );
        let want = ["missing", "nohost", "null", "root"];
        let (single, groups) = kept(by_host).await;
        assert_eq!(single, want);
        assert_eq!(groups, want);

        // Two fields in one selection (AND): only jenkins on ci-01 goes;
        // events where either field is missing stay.
        let mut both = load_all(files(), &Mappings::bundled());
        apply(
            &mut both,
            &[ex(&["t_curl"], "{User: jenkins, ComputerName: ci-01}")],
            &Mappings::bundled(),
            today,
        );
        let (single, _) = kept(both).await;
        assert_eq!(single, ["ci-host", "missing", "nohost", "null", "root"]);
    }

    #[tokio::test]
    async fn exceptions_leave_out_events_per_rule_and_per_correlation() {
        use crate::exceptions::{Exception, apply};
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalStore::new(dir.path().join("store")));
        store.init().await.unwrap();
        store
            .write(soc_schema::to_record_batch(&sample_events()).unwrap())
            .await
            .unwrap();
        let engine = QueryEngine::new(store, QueryLimits::default());
        let ex = |rules: &[&str], reason: &str, expires: Option<&str>, when: &str| Exception {
            rules: rules.iter().map(|s| s.to_string()).collect(),
            reason: reason.into(),
            owner: None,
            expires: expires.map(|d| d.parse().unwrap()),
            when: serde_yaml_ng::from_str(when).unwrap(),
        };
        let exceptions = vec![
            // 0: a correlation, by file name: its group on app01 goes away,
            // the base rule keeps every hit.
            ex(
                &["linux_daemon_shell_commands"],
                "app01 runs the CI agent",
                None,
                "ComputerName: app01",
            ),
            // 1: a single rule, by id, with a modifier.
            ex(
                &["89cc78d7-0dfd-5be9-87f5-f7daf45a854f"],
                "the weekly inventory scan",
                Some("2099-01-01"),
                "CommandLine|contains: '10.0.0.0/24'",
            ),
            // 2: a base rule, by name: correlations built on it follow.
            ex(
                &["linux_discovery_command"],
                "root is an automation account here",
                None,
                "User: root",
            ),
            // 3: expired: skipped and reported.
            ex(
                &["linux_credential_file_search"],
                "old backup job",
                Some("2020-01-01"),
                "User: root",
            ),
            // 4: names nothing.
            ex(&["no_such_rule"], "typo", None, "User: root"),
            // 5: no reason.
            ex(&["linux_pkexec_refused"], " ", None, "User: root"),
        ];
        let base = load_all(
            BUNDLED_RULES
                .iter()
                .map(|(n, y)| (n.to_string(), y.to_string())),
            &Mappings::bundled(),
        );
        let mut all = load_all(
            BUNDLED_RULES
                .iter()
                .map(|(n, y)| (n.to_string(), y.to_string())),
            &Mappings::bundled(),
        );
        let today = chrono::NaiveDate::from_ymd_opt(2026, 12, 4).unwrap();
        let applied = apply(&mut all, &exceptions, &Mappings::bundled(), today);

        let count = |a: usize, b: usize| (a, b);
        assert_eq!(
            count(
                hits(&engine, &base, "linux_daemon_shell_commands.yml").await,
                hits(&engine, &all, "linux_daemon_shell_commands.yml").await
            ),
            (1, 0)
        );
        assert_eq!(hits(&engine, &all, "linux_shell_from_daemon.yml").await, 25);
        assert_eq!(hits(&engine, &all, "linux_network_scanner.yml").await, 0);
        assert_eq!(hits(&engine, &base, "linux_discovery_burst.yml").await, 1);
        assert_eq!(hits(&engine, &all, "linux_discovery_burst.yml").await, 0);
        assert!(
            hits(&engine, &all, "linux_discovery_command.yml").await
                < hits(&engine, &base, "linux_discovery_command.yml").await
        );
        // Expired and broken exceptions change nothing.
        assert_eq!(
            hits(&engine, &all, "linux_credential_file_search.yml").await,
            hits(&engine, &base, "linux_credential_file_search.yml").await
        );
        assert_eq!(hits(&engine, &all, "linux_pkexec_refused.yml").await, 1);

        let problems: Vec<usize> = applied.problems.iter().map(|p| p.0).collect();
        assert_eq!(problems, [3, 4, 5], "{:?}", applied.problems);
        assert!(applied.problems[0].1.contains("expired"));
        assert!(applied.problems[1].1.contains("names no loaded rule"));
        assert!(applied.problems[2].1.contains("reason"));
        let changed: Vec<(usize, &str)> = applied
            .changed
            .iter()
            .map(|(i, o)| (*i, o.as_str()))
            .collect();
        assert!(changed.contains(&(0, "linux_daemon_shell_commands.yml")));
        assert!(changed.contains(&(1, "linux_network_scanner.yml")));
        assert!(changed.contains(&(2, "linux_discovery_command.yml")));
        // Other rules are untouched.
        for (b, a) in base.rules.iter().zip(&all.rules) {
            if !changed.iter().any(|(_, o)| *o == b.origin) {
                assert_eq!(b.translated, a.translated, "{}", b.origin);
            }
        }
        let reasons = crate::exceptions::reasons(&exceptions, &applied);
        assert_eq!(
            reasons["linux_network_scanner.yml"],
            ["the weekly inventory scan (until 2099-01-01)"]
        );
    }

    /// The VPC flow scan rule needs correlation support, which this engine
    /// does not have yet: its files must stay valid, and the base rule must
    /// match the rejected flows of the sample.
    #[test]
    fn the_vpcflow_scan_is_a_correlation_and_its_base_stays_quiet() {
        let all = load_all(
            BUNDLED_RULES
                .iter()
                .map(|(n, y)| (n.to_string(), y.to_string())),
            &Mappings::bundled(),
        );
        let scan = all
            .correlations
            .iter()
            .find(|c| c.origin == "net_vpcflow_rejected_scan.yml")
            .expect("bundled");
        assert_eq!(scan.rule.correlation.rules, vec!["net_vpcflow_rejected"]);
        // VPC flow logs come from a bucket: up to an hour late.
        assert_eq!(scan.translated.lag_secs, 3600);
        assert!(
            !all.standalone()
                .iter()
                .any(|r| r.origin == "net_vpcflow_rejected.yml"),
            "every rejected flow is not an alert"
        );
    }

    /// The same against a real GreptimeDB when `SOC_GREPTIME_URL` is set.
    #[tokio::test]
    async fn greptime_rules_hit_exactly_the_attacks_in_the_samples() {
        use soc_store::greptime::{GreptimeConfig, GreptimeStore};
        let Ok(url) = std::env::var("SOC_GREPTIME_URL") else {
            eprintln!("SOC_GREPTIME_URL not set; skipping");
            return;
        };
        let db = format!("soc_sigma_{}", std::process::id());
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
            .write(soc_schema::to_record_batch(&sample_events()).unwrap())
            .await
            .unwrap();
        assert_expected_hits(&QueryEngine::new(store, QueryLimits::default())).await;
        admin
            .query(&format!("DROP DATABASE {db}"), 1)
            .await
            .unwrap();
    }
}

fn with_lists(yaml: &str, lists: &[(&str, &[&str])]) -> std::result::Result<String, SigmaError> {
    let m = Mappings::bundled().with_lists(
        lists
            .iter()
            .map(|(n, v)| (n.to_string(), v.iter().map(|s| s.to_string()).collect()))
            .collect(),
    );
    translate(&rule(yaml), &m).map(|t| t.condition)
}

#[test]
fn cidr_and_expand_translate() {
    let c = sql(&format!(
        "title: t\n{CT}detection:\n  sel: {{sourceIPAddress|cidr: [10.0.0.0/8, '2001:db8::/32']}}\n  condition: sel\n"
    ));
    assert!(c.contains("src_endpoint_ip LIKE '10.%'"), "{c}");
    assert!(
        c.contains("ipv6_in_range(src_endpoint_ip, '2001:db8::/32')"),
        "{c}"
    );

    let y = format!(
        "title: t\n{CT}detection:\n  sel: {{sourceIPAddress|expand|cidr: '%office%'}}\n  condition: not sel\n"
    );
    let c = with_lists(&y, &[("office", &["192.168.0.0/16", "203.0.113.7"])]).unwrap();
    assert!(c.contains("src_endpoint_ip LIKE '192.168.%'"), "{c}");
    assert!(c.contains("src_endpoint_ip = '203.0.113.7'"), "{c}");
    // An empty list matches nothing.
    assert!(
        with_lists(&y, &[("office", &[])])
            .unwrap()
            .contains("FALSE")
    );
    // Placeholders inside a value, with wildcards from the list.
    let y = format!(
        "title: t\n{CT}detection:\n  sel: {{userIdentity.arn|expand: 'arn:aws:iam::%acct%:user/*'}}\n  condition: sel\n"
    );
    let c = with_lists(&y, &[("acct", &["111", "2*"])]).unwrap();
    assert!(c.contains("LIKE 'arn:aws:iam::111:user/%'"), "{c}");
    assert!(c.contains("LIKE 'arn:aws:iam::2%:user/%'"), "{c}");

    for (y, lists, needle) in [
        (
            format!(
                "title: t\n{CT}detection:\n  sel: {{sourceIPAddress|expand: '%nope%'}}\n  condition: sel\n"
            ),
            vec![],
            "names no list",
        ),
        (
            format!(
                "title: t\n{CT}detection:\n  sel: {{sourceIPAddress|expand: plain}}\n  condition: sel\n"
            ),
            vec![],
            "needs a %placeholder%",
        ),
        (
            format!(
                "title: t\n{CT}detection:\n  sel: {{sourceIPAddress|cidr: 10.0.0.0/40}}\n  condition: sel\n"
            ),
            vec![],
            "at most 32",
        ),
        (
            format!(
                "title: t\n{CT}detection:\n  sel: {{sourceIPAddress|cidr|contains: 10.0.0.0/8}}\n  condition: sel\n"
            ),
            vec![],
            "cannot be combined",
        ),
        (
            format!(
                "title: t\n{CT}detection:\n  sel: {{sourceIPAddress|expand: '%a%%a%'}}\n  condition: sel\n"
            ),
            vec![("a", (0..40).map(|i| i.to_string()).collect::<Vec<_>>())],
            "more than 1000",
        ),
    ] {
        let m = Mappings::bundled()
            .with_lists(lists.into_iter().map(|(n, v)| (n.to_string(), v)).collect());
        let e = translate(&rule(&y), &m).unwrap_err().to_string();
        assert!(e.contains(needle), "{needle}: {e}");
    }
}

/// `cidr` gives the same rows on the local store and GreptimeDB, and text
/// that is not an address (empty, garbage, the other family) never fails
/// the query.
mod cidr_parity {
    use super::*;
    use soc_query::{QueryEngine, QueryLimits};
    use soc_store::Store;
    use soc_store::local::LocalStore;
    use std::sync::Arc;

    const IPS: &[&str] = &[
        "10.1.2.3",
        "10.255.0.1",
        "11.0.0.1",
        "192.168.5.9",
        "192.168.8.1",
        "172.16.0.4",
        "203.0.113.7",
        "203.0.113.8",
        "2001:db8::1",
        "2001:DB8:ffff::2",
        "2001:db9::1",
        "::ffff:10.1.2.3",
        "",
        "not an ip",
        "010.1.2.3",
        "10.1.2.3 ",
        "fe80::1%eth0",
    ];

    fn events() -> Vec<soc_schema::Event> {
        let now = chrono::Utc::now();
        let mut out: Vec<soc_schema::Event> = IPS
            .iter()
            .enumerate()
            .map(|(i, ip)| {
                let mut e = soc_schema::Event::new(
                    now - chrono::Duration::minutes(5) + chrono::Duration::seconds(i as i64),
                    "cloudtrail",
                    "aws:cloudtrail",
                );
                e.uid = format!("e{i:02}");
                e.src_endpoint_ip = Some(ip.to_string());
                e.raw_data = Some("{}".into());
                e
            })
            .collect();
        let mut none = soc_schema::Event::new(
            now - chrono::Duration::minutes(6),
            "cloudtrail",
            "aws:cloudtrail",
        );
        none.uid = "none".into();
        none.raw_data = Some("{}".into());
        out.push(none);
        out
    }

    async fn matching(engine: &QueryEngine, ranges: &str, negate: bool) -> Vec<String> {
        let y = format!(
            "title: t\n{CT}detection:\n  sel: {{sourceIPAddress|expand|cidr: '%nets%'}}\n  condition: {}sel\n",
            if negate { "not " } else { "" }
        );
        let m = Mappings::bundled().with_lists(
            [(
                "nets".to_string(),
                ranges.split(',').map(str::to_string).collect(),
            )]
            .into(),
        );
        let t = translate(&rule(&y), &m).unwrap();
        let sql = format!(
            "SELECT uid FROM events WHERE time > now() - INTERVAL '1 day' AND {} ORDER BY uid",
            t.condition
        );
        let rows = engine
            .run(&sql)
            .await
            .unwrap_or_else(|e| panic!("{e}\n{sql}"))
            .result
            .rows;
        rows.into_iter()
            .map(|r| r[0].as_str().unwrap().to_string())
            .collect()
    }

    /// What [`soc_schema::cidr::Cidr::contains`] says, as uids, less the
    /// IPv6 forms with an embedded IPv4 address, which the SQL leaves out.
    fn expected(ranges: &str) -> Vec<String> {
        let nets: Vec<_> = ranges
            .split(',')
            .map(|r| soc_schema::cidr::Cidr::parse(r).unwrap())
            .collect();
        IPS.iter()
            .enumerate()
            .filter(|(_, ip)| {
                nets.iter().any(|n| {
                    n.contains(ip)
                        && !(matches!(n, soc_schema::cidr::Cidr::V6(..)) && ip.contains('.'))
                })
            })
            .map(|(i, _)| format!("e{i:02}"))
            .collect()
    }

    async fn assert_parity(engine: &QueryEngine) {
        for ranges in [
            "10.0.0.0/8",
            "10.0.0.0/9",
            "192.168.4.0/22",
            "203.0.113.6/31",
            "203.0.113.7",
            "0.0.0.0/0",
            "2001:db8::/32",
            "::/0",
            "172.16.0.0/12,2001:db8::/32",
        ] {
            let want = expected(ranges);
            assert_eq!(matching(engine, ranges, false).await, want, "{ranges}");
            // NOT keeps every other event, the one without an address too
            // (Sigma's `not` counts NULL as no match).
            let mut all: Vec<String> = (0..IPS.len()).map(|i| format!("e{i:02}")).collect();
            all.push("none".into());
            all.retain(|u| !want.contains(u));
            assert_eq!(matching(engine, ranges, true).await, all, "not {ranges}");
        }
        assert_eq!(expected("10.0.0.0/8"), ["e00", "e01"]);
        assert_eq!(expected("2001:db8::/32"), ["e08", "e09"]);
    }

    #[tokio::test]
    async fn local_store() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalStore::new(dir.path().join("store")));
        store.init().await.unwrap();
        store
            .write(soc_schema::to_record_batch(&events()).unwrap())
            .await
            .unwrap();
        assert_parity(&QueryEngine::new(store, QueryLimits::default())).await;
    }

    #[tokio::test]
    async fn greptime() {
        use soc_store::greptime::{GreptimeConfig, GreptimeStore};
        let Ok(url) = std::env::var("SOC_GREPTIME_URL") else {
            eprintln!("SOC_GREPTIME_URL not set; skipping");
            return;
        };
        let db = format!("soc_cidr_{}", std::process::id());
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
        assert_parity(&QueryEngine::new(store, QueryLimits::default())).await;
        admin
            .query(&format!("DROP DATABASE {db}"), 1)
            .await
            .unwrap();
    }
}
