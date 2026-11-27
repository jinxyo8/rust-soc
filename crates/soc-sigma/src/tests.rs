use super::*;

fn rule(yaml: &str) -> SigmaRule {
    parse_rule(yaml).unwrap()
}

fn sql(yaml: &str) -> String {
    translate(&rule(yaml), &Mappings::bundled()).unwrap().condition
}

fn err(yaml: &str) -> SigmaError {
    match parse_rule(yaml) {
        Ok(r) => translate(&r, &Mappings::bundled()).unwrap_err(),
        Err(e) => e,
    }
}

const CT: &str = "logsource: {product: aws, service: cloudtrail}\n";

#[test]
fn mapped_and_json_fields() {
    let s = sql(&format!("title: t\n{CT}detection:\n  sel:\n    eventName: ConsoleLogin\n    userIdentity.type: Root\n  condition: sel\n"));
    assert!(s.starts_with("source_type IN ('aws:cloudtrail') AND "), "{s}");
    assert!(s.contains("lower(api_operation) = 'consolelogin'"), "{s}");
    assert!(
        s.contains("lower((CASE WHEN source_type IN ('aws:cloudtrail') THEN json_get_string(parse_json(raw_data), 'userIdentity.type') END)) = 'root'"),
        "{s}"
    );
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
    assert!(s.contains("regexp_like(api_operation, '(?i)^(Stop|Delete)Logging$')"), "{s}");
    assert!(s.contains("errorCode') END) IS NULL"), "{s}");
    assert!(s.contains("lower(raw_data) LIKE '%allusers%'"), "{s}");
    assert!(s.contains("LIKE '%it''s%'"), "quotes are doubled: {s}");
    assert!(s.contains("lower(api_operation) = 'a*b'"), "escaped * is literal: {s}");
}

#[test]
fn conditions() {
    let base = format!("title: t\n{CT}detection:\n  sel_a: {{eventName: A}}\n  sel_b: {{eventName: B}}\n  filter: {{eventSource: x}}\n");
    let s = sql(&format!("{base}  condition: 1 of sel_* and not filter\n"));
    assert!(s.contains("((lower(api_operation) = 'a') OR (lower(api_operation) = 'b')) AND NOT COALESCE((lower(api_service_name) = 'x'), FALSE)"), "{s}");
    let s = sql(&format!("{base}  condition: all of sel_*\n"));
    assert!(s.contains("((lower(api_operation) = 'a') AND (lower(api_operation) = 'b'))"), "{s}");
    let s = sql(&format!("{base}  condition: (sel_a or sel_b) and filter\n"));
    assert!(s.contains("(((lower(api_operation) = 'a') OR (lower(api_operation) = 'b')) AND (lower(api_service_name) = 'x'))"), "{s}");
    let s = sql(&format!("{base}  condition: 1 of them\n"));
    assert_eq!(s.matches(" OR ").count(), 2, "{s}");
}

#[test]
fn unsupported_features_are_refused_clearly() {
    let cases = [
        (format!("title: t\n{CT}detection:\n  sel: {{sourceIPAddress|cidr: 10.0.0.0/8}}\n  condition: sel\n"), "cidr"),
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
    let s = sql("title: t\nlogsource: {category: webserver}\ndetection:\n  sel:\n    c-useragent|contains: sqlmap\n    sc-status: 403\n  condition: sel\n");
    assert!(s.contains("lower(http_request_user_agent) LIKE '%sqlmap%'"), "{s}");
    assert!(s.contains("lower(CAST(http_response_code AS VARCHAR)) = '403'"), "{s}");
    assert!(!s.contains("parse_json"), "text logs are never parsed as JSON: {s}");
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
        let ct = include_str!("../../soc-ingest/testdata/cloudtrail.json");
        events.extend(parsers.get("cloudtrail").unwrap().parse("ct", ct).unwrap());
        for line in include_str!("../../soc-ingest/testdata/m365_audit.jsonl").lines() {
            events.extend(parsers.get("m365").unwrap().parse("m365", line).unwrap());
        }
        for line in include_str!("../../soc-ingest/testdata/gcp_audit.jsonl").lines() {
            events.extend(parsers.get("gcp_audit").unwrap().parse("gcp", line).unwrap());
        }
        let nginx = [
            r#"203.0.113.7 - - [26/Nov/2026:10:15:32 +0000] "GET /.env HTTP/1.1" 404 0 "-" "sqlmap/1.8""#,
            r#"203.0.113.8 - - [26/Nov/2026:10:16:00 +0000] "GET /index.html HTTP/1.1" 200 512 "-" "Mozilla/5.0""#,
        ];
        for line in nginx {
            events.extend(parsers.get("nginx_access").unwrap().parse("web", line).unwrap());
        }
        let store = Arc::new(LocalStore::new(dir.join("store")));
        store.init().await.unwrap();
        store.write(soc_schema::to_record_batch(&events).unwrap()).await.unwrap();
        QueryEngine::new(store, QueryLimits::default())
    }

    async fn hits(engine: &QueryEngine, yaml: &str) -> Vec<Vec<serde_json::Value>> {
        let t = translate(&parse_rule(yaml).unwrap(), &Mappings::bundled()).unwrap();
        let sql = format!(
            "SELECT source_type, api_operation, actor_user_name, http_request_url FROM events \
             WHERE time > now() - INTERVAL '30 days' AND {} ORDER BY time",
            t.condition
        );
        engine.run(&sql).await.unwrap_or_else(|e| panic!("{e}\n{sql}")).result.rows
    }

    #[tokio::test]
    async fn rules_match_the_right_events_across_log_types() {
        let dir = tempfile::tempdir().unwrap();
        let e = engine_with_samples(dir.path()).await;

        // JSON path into CloudTrail records, alongside text nginx rows.
        let r = hits(&e, &format!("title: t\n{CT}detection:\n  sel:\n    eventName: createaccesskey\n    requestParameters.userName: alice\n  condition: sel\n")).await;
        assert_eq!(r.len(), 1, "{r:?}");
        assert_eq!(r[0][1], "CreateAccessKey");

        let r = hits(&e, &format!("title: t\n{CT}detection:\n  sel:\n    errorCode|exists: true\n  condition: sel\n")).await;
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

        // `not` with a missing JSON field counts as "not matched", not unknown.
        let r = hits(&e, &format!("title: t\n{CT}detection:\n  sel: {{eventSource: signin.amazonaws.com}}\n  f: {{errorCode: AccessDenied}}\n  condition: sel and not f\n")).await;
        assert_eq!(r.len(), 1);
    }
}
