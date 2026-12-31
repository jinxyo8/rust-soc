//! The AWS, Google Cloud and HIDS connectors against made-up providers on
//! this computer: the whole way from a config through a run to what is kept
//! on disk. No test here contacts a real provider.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::AtomicBool;

use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::response::IntoResponse;
use serde_json::{Value, json};
use soc_secrets::Secrets;

use super::*;
use crate::connector::{Cause, Given};
use crate::service::StageState;

/// In every credential here, and in the text of every refusal.
const CANARY: &str = "CANARY-9f3b";
const ACCOUNT: &str = "111122223333";
const GCP: &str = "gcp/demo-project/asia-east1-b";
const AGENTS: &str = "hids/agents/production";

struct Keys;
impl Secrets for Keys {
    fn get(&self, name: &str) -> Option<String> {
        (name != "SOC_NOT_SET").then(|| format!("{name}-{CANARY}"))
    }
}

#[derive(Debug, Clone)]
struct Asked {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: String,
}

impl Asked {
    fn header(&self, k: &str) -> &str {
        self.headers.get(k).map_or("", |v| v.to_str().unwrap())
    }

    /// A parameter of the form body or the query.
    fn arg(&self, k: &str) -> Option<String> {
        let q = if self.body.is_empty() {
            self.uri.query().unwrap_or_default()
        } else {
            &self.body
        };
        reqwest::Url::parse(&format!("http://x/?{q}"))
            .unwrap()
            .query_pairs()
            .find(|(n, _)| n == k)
            .map(|(_, v)| v.into_owned())
    }
}

/// Status 0 never answers.
struct Reply(u16, Vec<(&'static str, String)>, String);

fn ok(body: impl ToString) -> Reply {
    Reply(200, vec![], body.to_string())
}

type Log = Arc<Mutex<Vec<Asked>>>;

async fn provider(f: impl Fn(&Asked) -> Reply + Send + Sync + 'static) -> (String, Log) {
    let log = Log::default();
    let (seen, f) = (log.clone(), Arc::new(f));
    let app = axum::Router::new().fallback(
        move |method: Method, uri: Uri, headers: HeaderMap, body: String| {
            let (seen, f) = (seen.clone(), f.clone());
            async move {
                let asked = Asked {
                    method,
                    uri,
                    headers,
                    body,
                };
                seen.lock().unwrap().push(asked.clone());
                let Reply(status, headers, body) = f(&asked);
                if status == 0 {
                    std::future::pending::<()>().await;
                }
                let mut r = body.into_response();
                *r.status_mut() = StatusCode::from_u16(status).unwrap();
                for (k, v) in headers {
                    r.headers_mut().insert(k, v.parse().unwrap());
                }
                r
            }
        },
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
    (format!("http://{addr}"), log)
}

/// Answers page requests from a list, in order.
fn queue(v: Vec<Reply>) -> impl Fn() -> Reply + Send + Sync {
    let q = Mutex::new(VecDeque::from(v));
    move || {
        let next = q.lock().unwrap().pop_front();
        next.expect("no more requests than answers")
    }
}

fn checks(connector: Value, mcp: Value, dir: &std::path::Path) -> Checks {
    checks_within(15, connector, mcp, dir)
}

fn checks_within(secs: u64, connector: Value, mcp: Value, dir: &std::path::Path) -> Checks {
    let cfg: ChecksConfig = serde_json::from_value(json!({
        "enabled": true, "approved_tags": ["env"], "connectors": [connector],
        "request_timeout_secs": secs,
    }))
    .unwrap();
    let secrets: Arc<dyn Secrets> = Arc::new(Keys);
    let mcp =
        soc_mcp::Servers::new(&serde_json::from_value(mcp).unwrap(), secrets.clone()).unwrap();
    Builder::open(cfg, dir)
        .unwrap()
        .secrets(secrets)
        .mcp(mcp)
        .build()
        .unwrap()
}

/// Everything a run left: its record and the files on disk.
fn left(run: &Run, dir: &std::path::Path) -> String {
    fn read(d: &std::path::Path, out: &mut String) {
        for e in std::fs::read_dir(d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                read(&p, out);
            } else {
                out.push_str(&String::from_utf8_lossy(&std::fs::read(p).unwrap()));
            }
        }
    }
    let mut out = serde_json::to_string(run).unwrap();
    read(dir, &mut out);
    assert!(out.contains(&run.id), "the run is on disk");
    out
}

/// Runs one scope and checks that nothing secret was kept.
async fn read(c: &Checks, scope: &str, dir: &std::path::Path) -> Run {
    let r = run(c, &[scope]).await;
    let kept = left(&r, dir);
    assert!(!kept.contains(CANARY), "{kept}");
    r
}

/// The scope failed for this reason after this many requests, and nothing
/// of it was kept.
fn failed(c: &Checks, r: &Run, kind: ErrorKind, requests: u32) {
    let s = &r.scopes[0];
    assert_eq!(s.status, ScopeStatus::Incomplete);
    let e = s.error.as_ref().unwrap();
    assert_eq!((e.kind, s.requests), (kind, requests), "{}", e.detail);
    assert_eq!(r.status, RunStatus::Failed);
    assert!(c.assets().is_empty());
}

// --- AWS ---

fn aws(endpoint: &str) -> Value {
    json!({"id": "aws", "kind": "aws_ec2", "account": ACCOUNT, "regions": ["us-east-1"],
           "access_key_secret": "SOC_AWS_ACCESS_KEY", "secret_key_secret": "SOC_AWS_SECRET_KEY",
           "session_token_secret": "SOC_AWS_SESSION_TOKEN", "endpoint": endpoint})
}

fn caller(account: &str) -> Reply {
    ok(format!(
        "<GetCallerIdentityResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\">\
         <GetCallerIdentityResult><Arn>arn:aws:sts::{account}:assumed-role/soc/x</Arn>\
         <Account>{account}</Account></GetCallerIdentityResult></GetCallerIdentityResponse>"
    ))
}

fn ec2(owner: &str, instances: &str, next: &str) -> Reply {
    ok(format!(
        "<?xml version=\"1.0\"?><DescribeInstancesResponse xmlns=\"http://ec2.amazonaws.com/doc/2016-11-15/\">\
         <requestId>r</requestId><reservationSet><item><ownerId>{owner}</ownerId>\
         <instancesSet>{instances}</instancesSet></item></reservationSet>{next}</DescribeInstancesResponse>"
    ))
}

const EC2_LINUX: &str = "<item><instanceId>i-0a</instanceId>\
    <instanceState><code>16</code><name>running</name></instanceState>\
    <launchTime>2026-12-01T08:00:00.000Z</launchTime><platformDetails>Linux/UNIX</platformDetails>\
    <privateIpAddress>10.0.0.5</privateIpAddress><ipAddress>198.51.100.7</ipAddress>\
    <keyName>CANARY-9f3b</keyName>\
    <networkInterfaceSet><item><macAddress>0a:1b:2c:3d:4e:5f</macAddress><privateIpAddressesSet>\
      <item><privateIpAddress>10.0.0.5</privateIpAddress><association><publicIp>198.51.100.7</publicIp></association></item>\
      <item><privateIpAddress>10.0.0.6</privateIpAddress><association><publicIp>198.51.100.8</publicIp></association></item>\
      </privateIpAddressesSet><ipv6AddressesSet><item><ipv6Address>2001:db8::1</ipv6Address></item></ipv6AddressesSet></item></networkInterfaceSet>\
    <tagSet><item><key>Name</key><value>web &amp; api</value></item>\
      <item><key>env</key><value>prod</value></item>\
      <item><key>note</key><value>CANARY-9f3b</value></item></tagSet></item>";
const EC2_GONE: &str = "<item><instanceId>i-0b</instanceId>\
    <instanceState><code>48</code><name>terminated</name></instanceState>\
    <platform>windows</platform></item>";

async fn aws_mock(pages: Vec<Reply>) -> (String, Log) {
    let next = queue(pages);
    provider(move |a| match a.arg("Action").as_deref() {
        Some("GetCallerIdentity") => caller(ACCOUNT),
        Some("DescribeInstances") => next(),
        other => panic!("an operation that is not allowed: {other:?}"),
    })
    .await
}

fn aws_error(status: u16, code: &str) -> Reply {
    Reply(
        status,
        vec![("retry-after", "0".into())],
        format!(
            "<Response><Errors><Error><Code>{code}</Code><Message>{CANARY} is not authorized\
             </Message></Error></Errors><RequestID>r</RequestID></Response>"
        ),
    )
}

#[tokio::test]
async fn aws_reads_every_page_and_keeps_only_the_fields_it_names() {
    let (url, log) = aws_mock(vec![
        ec2(ACCOUNT, EC2_LINUX, "<nextToken>a+/=&amp;b</nextToken>"),
        ec2(ACCOUNT, EC2_GONE, "<nextToken/>"),
    ])
    .await;
    let dir = tempfile::tempdir().unwrap();
    let c = checks(aws(&url), json!({}), dir.path());
    assert!(log.lock().unwrap().is_empty(), "starting contacts nobody");
    let r = read(&c, CLOUD, dir.path()).await;
    let s = &r.scopes[0];
    assert_eq!(
        (s.status, s.requests, s.pages),
        (ScopeStatus::Complete, 3, 2)
    );

    let assets = c.assets();
    let a = &assets.iter().find(|a| a.instance.instance_id == "i-0a");
    let i = &a.unwrap().instance;
    assert_eq!(i.asset_id(), "aws/111122223333/us-east-1/i-0a");
    assert_eq!(i.name.as_deref(), Some("web & api"));
    assert_eq!(
        (i.state, i.os.family),
        (InstanceState::Running, OsFamily::Linux)
    );
    assert_eq!(i.private_addresses.len(), 2);
    assert_eq!(i.macs, ["0a:1b:2c:3d:4e:5f".to_string()].into());
    assert_eq!(i.public_addresses.len(), 3);
    assert_eq!(i.tags.keys().collect::<Vec<_>>(), ["env"]);

    let log = log.lock().unwrap();
    for a in log.iter() {
        assert_eq!(a.method, Method::POST);
        assert!(a.uri.query().is_none(), "nothing secret in the address");
        assert!(a.header("authorization").starts_with(&format!(
            "AWS4-HMAC-SHA256 Credential=SOC_AWS_ACCESS_KEY-{CANARY}/"
        )));
        assert!(!a.header("authorization").contains("SECRET_KEY"));
        assert!(
            a.header("x-amz-security-token")
                .starts_with("SOC_AWS_SESSION")
        );
    }
    assert_eq!(log[0].header("host"), "sts.us-east-1.amazonaws.com");
    assert_eq!(log[1].header("host"), "ec2.us-east-1.amazonaws.com");
    assert_eq!(log[1].arg("NextToken"), None);
    assert_eq!(log[2].arg("NextToken").as_deref(), Some("a+/=&b"));
}

#[tokio::test]
async fn aws_keys_of_another_account_read_nothing() {
    let (url, log) = provider(|_| caller("999988887777")).await;
    let dir = tempfile::tempdir().unwrap();
    let c = checks(aws(&url), json!({}), dir.path());
    let r = read(&c, CLOUD, dir.path()).await;
    failed(&c, &r, ErrorKind::WrongAccount, 1);
    assert_eq!(log.lock().unwrap().len(), 1, "no inventory was asked for");

    // Instances shared by another account are not this scope's either.
    let (url, _) = aws_mock(vec![ec2("999988887777", EC2_LINUX, "")]).await;
    let dir = tempfile::tempdir().unwrap();
    let c = checks(aws(&url), json!({}), dir.path());
    let r = read(&c, CLOUD, dir.path()).await;
    failed(&c, &r, ErrorKind::WrongAccount, 2);
}

/// Starts one scope with these credentials for one connector.
fn start_with(c: &Checks, scope: &str, connector: &str, given: Given) -> Result<Run, String> {
    let given = BTreeMap::from([(connector.to_string(), given)]);
    c.start_with(&[scope.to_string()], "ann", &given)
        .map_err(|e| e.to_string())
}

#[tokio::test]
async fn keys_for_one_run_are_used_once_and_kept_nowhere() {
    let (url, log) = aws_mock(vec![
        ec2(ACCOUNT, EC2_LINUX, ""),
        ec2(ACCOUNT, EC2_LINUX, ""),
        ec2(ACCOUNT, EC2_LINUX, ""),
    ])
    .await;
    let dir = tempfile::tempdir().unwrap();
    // Nothing is stored for this connector's session token.
    let mut cfg = aws(&url);
    cfg["session_token_secret"] = json!("SOC_NOT_SET");
    let c = checks(cfg, json!({}), dir.path());
    let v = &c.connectors()[0];
    assert!(!v.has_credentials);
    let names: Vec<_> = v.credential_fields.iter().map(|f| f.name).collect();
    assert_eq!(
        names,
        ["access_key_id", "secret_access_key", "session_token"]
    );

    let id = format!("ASIAONCE-{CANARY}");
    let secret = format!("once/secret-{CANARY}");
    let token = format!("once+token-{CANARY}==");
    let full = Given::from([
        ("access_key_id", id.as_str()),
        ("secret_access_key", &secret),
        ("session_token", &format!(" {token}\n")),
    ]);
    assert!(!format!("{full:?}").contains(CANARY));
    let r = start_with(&c, CLOUD, "aws", full).unwrap();
    assert_eq!(r.credentials_for, ["aws"]);
    let r = done(&c, &r.id).await;
    assert_eq!(r.status, RunStatus::Complete);
    assert_eq!(r.credentials_for, ["aws"]);
    let html = c.report(&r.id).unwrap();
    for kept in [left(&r, dir.path()), html] {
        assert!(!kept.contains(CANARY), "{kept}");
    }
    for a in log.lock().unwrap().drain(..) {
        assert!(a.header("authorization").contains(&id), "{a:?}");
        assert!(!a.header("authorization").contains(&secret));
        assert_eq!(a.header("x-amz-security-token"), token);
    }

    // Without a session token none is sent, also when the config names one.
    let short = Given::from([
        ("access_key_id", id.as_str()),
        ("secret_access_key", &secret),
    ]);
    let r = start_with(&c, CLOUD, "aws", short).unwrap();
    assert_eq!(done(&c, &r.id).await.status, RunStatus::Complete);
    for a in log.lock().unwrap().drain(..) {
        assert!(!a.headers.contains_key("x-amz-security-token"));
    }

    // The next run has the stored ones again, and here there are none.
    let r = read(&c, CLOUD, dir.path()).await;
    assert_eq!(
        r.scopes[0].error.as_ref().unwrap().kind,
        ErrorKind::Credentials
    );
    assert!(r.credentials_for.is_empty());
    assert!(log.lock().unwrap().is_empty());
}

#[tokio::test]
async fn keys_for_one_run_do_not_move_the_connector_to_another_account() {
    let (url, _) = provider(|_| caller("999988887777")).await;
    let dir = tempfile::tempdir().unwrap();
    let c = checks(aws(&url), json!({}), dir.path());
    let given = Given::from([("access_key_id", "AKIAOTHER"), ("secret_access_key", "s")]);
    let r = start_with(&c, CLOUD, "aws", given).unwrap();
    failed(&c, &done(&c, &r.id).await, ErrorKind::WrongAccount, 1);
}

#[tokio::test]
async fn keys_that_cannot_be_used_start_no_run() {
    let dir = tempfile::tempdir().unwrap();
    let c = checks(aws("http://127.0.0.1:1"), json!({}), dir.path());
    let long = "k".repeat(20_000);
    let bad: [(&str, Given, &str); 7] = [
        ("aws", Given::default(), "access_key_id is missing"),
        (
            "aws",
            [("access_key_id", CANARY)].into(),
            "secret_access_key is missing",
        ),
        (
            "aws",
            [("access_key_id", CANARY), ("secret_access_key", " ")].into(),
            "is missing",
        ),
        (
            "aws",
            [(CANARY, "x")].into(),
            "the credentials of this connector are access_key_id",
        ),
        (
            "aws",
            [("access_key_id", "a b CANARY-9f3b")].into(),
            "not a credential",
        ),
        (
            "aws",
            [("access_key_id", long.as_str())].into(),
            "not a credential",
        ),
        (CANARY, Given::default(), "does not read"),
    ];
    for (connector, given, want) in bad {
        let e = start_with(&c, CLOUD, connector, given).unwrap_err();
        assert!(e.contains(want) && !e.contains(CANARY), "{e}");
    }
    assert!(c.runs(9).is_empty());
}

#[tokio::test]
async fn aws_refusals_have_a_kind_and_only_passing_ones_are_retried() {
    for (code, status, kind, requests) in [
        ("RequestExpired", 400, ErrorKind::Credentials, 2),
        ("AuthFailure", 401, ErrorKind::Credentials, 2),
        ("UnauthorizedOperation", 403, ErrorKind::Denied, 2),
        ("InvalidParameterValue", 400, ErrorKind::BadResponse, 2),
        // One identity request, then three tries.
        ("RequestLimitExceeded", 503, ErrorKind::RateLimited, 4),
        ("InternalError", 500, ErrorKind::Provider, 4),
    ] {
        let (url, _) = aws_mock((0..3).map(|_| aws_error(status, code)).collect()).await;
        let dir = tempfile::tempdir().unwrap();
        let c = checks(aws(&url), json!({}), dir.path());
        let r = read(&c, CLOUD, dir.path()).await;
        failed(&c, &r, kind, requests);
    }
    // An expired session is already refused by the identity request.
    let (url, _) = provider(|_| {
        Reply(
            403,
            vec![],
            format!("<ErrorResponse><Error><Type>Sender</Type><Code>ExpiredToken</Code><Message>{CANARY}</Message></Error></ErrorResponse>"),
        )
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let c = checks(aws(&url), json!({}), dir.path());
    let r = read(&c, CLOUD, dir.path()).await;
    failed(&c, &r, ErrorKind::Credentials, 1);
}

#[tokio::test]
async fn a_failure_on_a_later_page_keeps_the_earlier_reading() {
    let (url, _) = aws_mock(vec![
        ec2(ACCOUNT, EC2_LINUX, ""),
        ec2(ACCOUNT, EC2_GONE, "<nextToken>2</nextToken>"),
        aws_error(403, "UnauthorizedOperation"),
        // Cut off by a proxy: not the whole answer.
        Reply(
            200,
            vec![],
            "<DescribeInstancesResponse><reservationSet>".into(),
        ),
    ])
    .await;
    let dir = tempfile::tempdir().unwrap();
    let c = checks(aws(&url), json!({}), dir.path());
    let r = read(&c, CLOUD, dir.path()).await;
    assert_eq!(r.scopes[0].status, ScopeStatus::Complete);
    for kind in [ErrorKind::Denied, ErrorKind::BadResponse] {
        let r = read(&c, CLOUD, dir.path()).await;
        assert_eq!(r.scopes[0].error.as_ref().unwrap().kind, kind);
        let ids: Vec<_> = c
            .assets()
            .iter()
            .map(|a| a.instance.instance_id.clone())
            .collect();
        assert_eq!(ids, ["i-0a"]);
    }
}

#[tokio::test]
async fn a_missing_secret_stops_before_any_request() {
    let (url, log) = provider(|_| panic!("no request without keys")).await;
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = aws(&url);
    cfg["secret_key_secret"] = "SOC_NOT_SET".into();
    let c = checks(cfg, json!({}), dir.path());
    let t = c.test("aws", None).await.unwrap();
    let e = t.error.unwrap();
    assert_eq!(e.kind, ErrorKind::Credentials);
    assert!(
        e.detail.contains("SOC_NOT_SET"),
        "the name helps, {}",
        e.detail
    );
    assert!(log.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_lost_connection_is_retried_and_then_incomplete() {
    // A port nobody listens on: what a VPN that dropped looks like.
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", l.local_addr().unwrap());
    drop(l);
    let dir = tempfile::tempdir().unwrap();
    let c = checks(aws(&url), json!({}), dir.path());
    let r = read(&c, CLOUD, dir.path()).await;
    failed(&c, &r, ErrorKind::Unreachable, 3);
    assert_eq!(r.scopes[0].retries, 2);
}

#[tokio::test]
async fn redirects_are_not_followed() {
    let (other, elsewhere) = provider(|_| ok("")).await;
    let (url, log) =
        provider(move |_| Reply(302, vec![("location", other.clone())], String::new())).await;
    let dir = tempfile::tempdir().unwrap();
    let c = checks(aws(&url), json!({}), dir.path());
    let r = read(&c, CLOUD, dir.path()).await;
    failed(&c, &r, ErrorKind::BadResponse, 1);
    let dir = tempfile::tempdir().unwrap();
    let c = checks(gcp(&url), json!({}), dir.path());
    let r = read(&c, GCP, dir.path()).await;
    failed(&c, &r, ErrorKind::BadResponse, 1);
    assert_eq!(log.lock().unwrap().len(), 2);
    assert!(elsewhere.lock().unwrap().is_empty());
}

#[tokio::test]
async fn an_oversized_answer_is_not_read_to_its_end() {
    let (url, _) = provider(|_| ok("x".repeat(33 * 1024 * 1024))).await;
    let dir = tempfile::tempdir().unwrap();
    let c = checks(gcp(&url), json!({}), dir.path());
    let r = read(&c, GCP, dir.path()).await;
    failed(&c, &r, ErrorKind::Limit, 1);
}

// --- Google Cloud ---

fn gcp(endpoint: &str) -> Value {
    json!({"id": "gcp", "kind": "gcp_compute", "project": "demo-project",
           "zones": ["asia-east1-b"], "token_secret": "SOC_GCP_TOKEN", "endpoint": endpoint})
}

fn vm(id: &str, status: &str, disk: Value) -> Value {
    json!({"id": id, "name": format!("vm-{id}"), "status": status,
           "creationTimestamp": "2026-12-01T00:00:00.000-08:00",
           "labels": {"env": "prod", "note": CANARY},
           "networkInterfaces": [{"networkIP": "10.1.0.4", "accessConfigs": [{"natIP": "203.0.113.9"}, {}]}],
           "disks": [disk]})
}

#[tokio::test]
async fn gcp_reads_every_page_of_the_zone() {
    let debian = json!({"boot": true, "licenses":
        ["https://www.googleapis.com/compute/v1/projects/debian-cloud/global/licenses/debian-12"]});
    let next = queue(vec![
        ok(json!({"items": [vm("11", "RUNNING", debian.clone())], "nextPageToken": "p/2="})),
        // A page may be empty and still not be the last.
        ok(json!({"nextPageToken": "p3", "warning": {"code": "NO_RESULTS_ON_PAGE"}})),
        ok(json!({"items": [
            vm("12", "TERMINATED", json!({"boot": true, "guestOsFeatures": [{"type": "WINDOWS"}]})),
            vm("13", "RUNNING", json!({"boot": true})),
        ]})),
    ]);
    let (url, log) = provider(move |_| next()).await;
    let dir = tempfile::tempdir().unwrap();
    let c = checks(gcp(&url), json!({}), dir.path());
    let r = read(&c, GCP, dir.path()).await;
    let s = &r.scopes[0];
    assert_eq!(
        (s.status, s.requests, s.records),
        (ScopeStatus::Complete, 3, 3)
    );

    let mut a = c.assets();
    a.sort_by(|a, b| a.instance.instance_id.cmp(&b.instance.instance_id));
    let got: Vec<_> = a
        .iter()
        .map(|a| (a.instance.state, a.instance.os.family))
        .collect();
    assert_eq!(
        got,
        [
            (InstanceState::Running, OsFamily::Linux),
            // Google's TERMINATED can be started again.
            (InstanceState::Stopped, OsFamily::Windows),
            (InstanceState::Running, OsFamily::Unknown),
        ]
    );
    let i = &a[0].instance;
    assert_eq!(i.asset_id(), "gcp/demo-project/asia-east1-b/11");
    assert_eq!(i.os.value, "debian-cloud/debian-12");
    assert!(i.public_addresses.contains("203.0.113.9"));
    assert_eq!(i.tags.keys().collect::<Vec<_>>(), ["env"]);

    let log = log.lock().unwrap();
    for a in log.iter() {
        assert_eq!(a.method, Method::GET);
        assert_eq!(
            a.uri.path(),
            "/compute/v1/projects/demo-project/zones/asia-east1-b/instances"
        );
        assert_eq!(
            a.header("authorization"),
            format!("Bearer SOC_GCP_TOKEN-{CANARY}")
        );
        assert!(!a.arg("fields").unwrap().contains("metadata"));
        assert!(!a.uri.to_string().contains(CANARY));
    }
    assert_eq!(log[1].arg("pageToken").as_deref(), Some("p/2="));
}

#[tokio::test]
async fn a_token_for_one_run_stands_in_for_the_stored_one() {
    let (url, log) = provider(|_| ok(json!({"items": []}))).await;
    let dir = tempfile::tempdir().unwrap();
    let c = checks(gcp(&url), json!({}), dir.path());
    assert!(c.connectors()[0].has_credentials);
    let once = format!("ya29.once-{CANARY}");
    let r = start_with(&c, GCP, "gcp", [("access_token", once.as_str())].into()).unwrap();
    let r = done(&c, &r.id).await;
    assert_eq!(r.status, RunStatus::Complete);
    assert!(!left(&r, dir.path()).contains(CANARY));
    read(&c, GCP, dir.path()).await;
    let log = log.lock().unwrap();
    let sent: Vec<_> = log.iter().map(|a| a.header("authorization")).collect();
    let stored = format!("Bearer SOC_GCP_TOKEN-{CANARY}");
    assert_eq!(sent, [format!("Bearer {once}"), stored]);
}

#[tokio::test]
async fn gcp_refusals_and_partial_answers_are_incomplete() {
    let refuse = |status| {
        Reply(
            status,
            vec![("retry-after", "0".into())],
            json!({"error": {"code": status, "message": CANARY}}).to_string(),
        )
    };
    for (reply, kind, requests) in [
        (refuse(401), ErrorKind::Credentials, 1),
        (refuse(403), ErrorKind::Denied, 1),
        (refuse(404), ErrorKind::BadResponse, 1),
        (refuse(429), ErrorKind::RateLimited, 3),
        (refuse(503), ErrorKind::Provider, 3),
        (
            ok(json!({"items": [], "warning": {"code": "UNREACHABLE", "message": CANARY}})),
            ErrorKind::Provider,
            3,
        ),
        (ok("<html>sign in</html>"), ErrorKind::BadResponse, 1),
    ] {
        let Reply(status, headers, body) = reply;
        let (url, _) = provider(move |_| Reply(status, headers.clone(), body.clone())).await;
        let dir = tempfile::tempdir().unwrap();
        let c = checks(gcp(&url), json!({}), dir.path());
        let r = read(&c, GCP, dir.path()).await;
        failed(&c, &r, kind, requests);
    }
}

#[tokio::test]
async fn pages_that_go_in_a_circle_end() {
    let (url, _) = provider(|_| ok(json!({"items": [], "nextPageToken": "again"}))).await;
    let dir = tempfile::tempdir().unwrap();
    let c = checks(gcp(&url), json!({}), dir.path());
    let r = read(&c, GCP, dir.path()).await;
    failed(&c, &r, ErrorKind::BadResponse, 2);
}

// --- HIDS over MCP ---

fn hids(extra: Value) -> Value {
    let mut v = json!({
        "id": "agents", "kind": "hids_mcp", "server": "hids", "tool": "list_agents",
        "arguments": {"group": "production"}, "group": "production", "covers": ["aws/111122223333"],
        "records": "/data/agents", "next_token": "/data/next", "next_token_arg": "cursor",
        "total": "/data/total", "truncated": "/data/truncated",
        "fields": {"agent_id": "/id", "state": "/status", "heartbeat": "/last_seen",
                   "hostname": "/host", "addresses": "/ips", "macs": "/macs", "instance_id": "/cloud/instance",
                   "provider": "/cloud/vendor", "account": "/cloud/account", "location": "/cloud/region"},
        "online": ["online"], "offline": ["offline", "lost"], "heartbeat_format": "unix_s",
    });
    v.as_object_mut()
        .unwrap()
        .extend(extra.as_object().unwrap().clone());
    v
}

fn servers(url: &str) -> Value {
    json!({"servers": [{"name": "hids", "url": format!("{url}/mcp"),
                        "token_secret": "SOC_HIDS_TOKEN", "tools": ["list_agents"]}]})
}

/// An MCP server with one tool; `call` answers its calls.
async fn mcp(
    read_only: bool,
    call: impl Fn(&Value) -> Reply + Send + Sync + 'static,
) -> (String, Log) {
    mcp_behind(|| None, read_only, call).await
}

/// The same; what `gate` gives is the answer to any request.
async fn mcp_behind(
    gate: impl Fn() -> Option<Reply> + Send + Sync + 'static,
    read_only: bool,
    call: impl Fn(&Value) -> Reply + Send + Sync + 'static,
) -> (String, Log) {
    provider(move |a| {
        if let Some(r) = gate() {
            return r;
        }
        let m: Value = serde_json::from_str(&a.body).unwrap();
        let result = match m["method"].as_str().unwrap() {
            "server/discover" => json!({"resultType": "complete", "supportedVersions": ["2026-07-28"],
                "capabilities": {"tools": {}}, "serverInfo": {"name": "t", "version": "1"}}),
            "tools/list" => json!({"resultType": "complete", "tools": [{
                "name": "list_agents", "inputSchema": {"type": "object"},
                "annotations": {"readOnlyHint": read_only}}]}),
            "tools/call" => {
                assert_eq!(m["params"]["name"], "list_agents");
                let Reply(status, headers, body) = call(&m["params"]["arguments"]);
                if status != 200 {
                    return Reply(status, headers, body);
                }
                let v: Value = serde_json::from_str(&body).unwrap();
                if v.get("isError").is_some() {
                    v
                } else {
                    json!({"resultType": "complete", "content": [{"type": "text", "text": v.to_string()}]})
                }
            }
            other => panic!("unexpected {other}"),
        };
        Reply(
            200,
            vec![("content-type", "application/json".into())],
            json!({"jsonrpc": "2.0", "id": m["id"], "result": result}).to_string(),
        )
    })
    .await
}

fn page(agents: Value, next: Option<&str>, total: u64) -> Reply {
    ok(json!({"data": {"agents": agents, "next": next, "total": total, "truncated": false}}))
}

#[tokio::test]
async fn hids_agents_are_read_through_the_mapped_tool() {
    let (url, log) = mcp(true, |args| {
        assert_eq!(args["group"], "production", "the fixed argument is always sent");
        match args.get("cursor").and_then(Value::as_str) {
            None => page(
                json!([{"id": 7, "status": "Online", "last_seen": 1_790_000_000, "host": "web-1",
                        "ips": ["10.0.0.5"], "secret_field": CANARY,
                        "cloud": {"vendor": "AWS", "account": ACCOUNT, "region": "us-east-1", "instance": "i-0a"}}]),
                Some("c2"),
                2,
            ),
            Some("c2") => page(
                json!([{"id": "8", "status": "asleep", "last_seen": "soon", "ips": "10.0.0.6, 10.0.0.7",
                        "macs": "0A-00-00-00-00-06;00:00:00:00:00:00"}]),
                None,
                2,
            ),
            other => panic!("{other:?}"),
        }
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let c = checks(hids(json!({})), servers(&url), dir.path());
    assert!(log.lock().unwrap().is_empty(), "starting contacts nobody");
    let r = read(&c, AGENTS, dir.path()).await;
    let s = &r.scopes[0];
    assert_eq!(
        (s.status, s.pages, s.records),
        (ScopeStatus::Complete, 2, 2),
        "{:?}",
        s.error
    );
    assert!(
        log.lock()
            .unwrap()
            .iter()
            .all(|a| a.header("authorization") == format!("Bearer SOC_HIDS_TOKEN-{CANARY}"))
    );

    let kept = left(&r, dir.path());
    for want in [
        r#""agent_id":"7""#,
        r#""state":"online""#,
        r#""provider":"aws""#,
        r#""instance_id":"i-0a""#,
        r#""heartbeat":"2026-09-21T14:13:20Z""#,
        // An unknown word and a time that cannot be read are not guessed.
        r#""state":"unknown""#,
        r#""heartbeat":null"#,
        r#""10.0.0.7""#,
        r#""macs":["0a:00:00:00:00:06"]"#,
    ] {
        assert!(kept.replace(": ", ":").contains(want), "{want} in {kept}");
    }
}

#[tokio::test]
async fn hids_answers_that_do_not_prove_the_whole_list_are_incomplete() {
    type Call = fn(&Value) -> Reply;
    let cases: Vec<(Call, ErrorKind, u32)> = vec![
        // Fewer agents than the server says there are.
        (
            |_| page(json!([{"id": "7"}]), None, 2),
            ErrorKind::BadResponse,
            1,
        ),
        (
            |_| page(json!([{"host": "no id"}]), None, 1),
            ErrorKind::BadResponse,
            1,
        ),
        (
            |_| ok(json!({"data": {"agents": [], "total": 0, "truncated": true}})),
            ErrorKind::Limit,
            1,
        ),
        (
            |_| ok(json!({"data": {"agents": []}})),
            ErrorKind::BadResponse,
            1,
        ),
        (|_| ok(json!({"error": CANARY})), ErrorKind::BadResponse, 1),
        (
            |_| page(json!([]), Some("same"), 0),
            ErrorKind::BadResponse,
            2,
        ),
        (
            |_| {
                ok(
                    json!({"resultType": "complete", "isError": true, "content": [{"type": "text", "text": CANARY}]}),
                )
            },
            ErrorKind::Provider,
            3,
        ),
        (|_| Reply(403, vec![], CANARY.into()), ErrorKind::Denied, 1),
        (
            |_| Reply(401, vec![], CANARY.into()),
            ErrorKind::Credentials,
            1,
        ),
    ];
    let runs = cases.into_iter().map(|(call, kind, requests)| async move {
        let (url, _) = mcp(true, call).await;
        let dir = tempfile::tempdir().unwrap();
        let c = checks(hids(json!({})), servers(&url), dir.path());
        let r = read(&c, AGENTS, dir.path()).await;
        failed(&c, &r, kind, requests);
    });
    futures::future::join_all(runs).await;
}

#[tokio::test]
async fn a_hids_tool_that_may_write_is_never_called() {
    let (url, _) = mcp(false, |_| panic!("called")).await;
    let dir = tempfile::tempdir().unwrap();
    let c = checks(hids(json!({})), servers(&url), dir.path());
    let r = read(&c, AGENTS, dir.path()).await;
    failed(&c, &r, ErrorKind::Config, 1);
}

/// One connection test: how far it got (`+` works, `!` failed, `.` not
/// tested), the kind and the cause. Checks that nothing private is in it.
async fn tested(c: &Checks, url: &str) -> (String, Option<(ErrorKind, Option<Cause>)>) {
    let t = c.test("agents", None).await.unwrap();
    let text = serde_json::to_string(&t).unwrap();
    let port = url.rsplit(':').next().unwrap();
    for private in [CANARY, "SOC_HIDS_TOKEN", "SOC_NOT_SET", "127.0.0.1", port] {
        assert!(!text.contains(private), "{private} in {text}");
    }
    let marks = t.stages.iter().map(|s| match s.state {
        StageState::Ok => '+',
        StageState::Failed => '!',
        StageState::NotTested => '.',
    });
    assert_eq!(t.ok, t.error.is_none());
    (marks.collect(), t.error.map(|e| (e.kind, e.cause)))
}

fn agents(_: &Value) -> Reply {
    page(json!([{"id": "7", "status": "online"}]), None, 1)
}

/// A server whose every answer has this status.
async fn answers(status: u16) -> String {
    provider(move |_| Reply(status, vec![], CANARY.into()))
        .await
        .0
}

#[tokio::test]
async fn a_hids_connection_test_names_what_is_wrong_and_how_far_it_got() {
    use Cause::*;
    let with = |url: &str, change: Value| {
        let mut s = servers(url);
        let entry = s["servers"][0].as_object_mut().unwrap();
        entry.extend(change.as_object().unwrap().clone());
        s
    };
    let good = || mcp(true, agents);
    let failing = |status: u16| mcp(true, move |_| Reply(status, vec![], CANARY.into()));
    let is_error = |_: &Value| {
        ok(json!({"resultType": "complete", "isError": true,
                  "content": [{"type": "text", "text": CANARY}]}))
    };
    // Nothing listens there any more.
    let closed = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}", l.local_addr().unwrap())
    };
    let none = json!({});
    let two_tools = json!({"tools": ["list_agents", "gone"]});
    let odd_argument =
        json!({"agent_tools": ["list_agents"], "fixed_args": {"list_agents": {"no_such": 1}}});
    let no_program = json!({"url": null, "token_secret": null, "command": "/no/such/program"});
    let failed_command = json!({"token_secret": null, "token_command": ["false"]});
    let command = json!({"token_secret": null, "token_command": ["echo", CANARY]});
    let not_set = json!({"token_secret": "SOC_NOT_SET"});
    use ErrorKind::*;
    let cases = [
        (good().await.0, &none, "++++", None),
        (good().await.0, &command, "++++", None),
        (
            good().await.0,
            &not_set,
            "!...",
            Some((Credentials, Some(TokenNotSet))),
        ),
        (
            good().await.0,
            &failed_command,
            "!...",
            Some((Credentials, Some(TokenCommand))),
        ),
        (closed, &none, "+!..", Some((Unreachable, Some(BridgeDown)))),
        (
            "http://not-used".into(),
            &no_program,
            "+!..",
            Some((Unreachable, Some(BridgeNotStarted))),
        ),
        // The bridge answered; the config does not fit the tool it listed.
        (good().await.0, &odd_argument, "++!.", Some((Config, None))),
        (
            answers(401).await,
            &none,
            "+!..",
            Some((Credentials, Some(TokenRejected))),
        ),
        (
            answers(403).await,
            &none,
            "+!..",
            Some((Denied, Some(TokenDenied))),
        ),
        (
            answers(500).await,
            &none,
            "+!..",
            Some((Provider, Some(BridgeFailed))),
        ),
        (
            answers(200).await,
            &none,
            "+!..",
            Some((Unreachable, Some(BridgeFailed))),
        ),
        (
            good().await.0,
            &two_tools,
            "++!.",
            Some((Config, Some(ToolMissing))),
        ),
        (
            mcp(false, |_| panic!("called")).await.0,
            &none,
            "++!.",
            Some((Config, Some(ToolRefused))),
        ),
        (
            failing(401).await.0,
            &none,
            "+++!",
            Some((Credentials, Some(TokenRejected))),
        ),
        (
            mcp(true, is_error).await.0,
            &none,
            "+++!",
            Some((Provider, Some(UpstreamFailed))),
        ),
        // The answer is there but is not what the config describes.
        (
            mcp(true, |_| ok(json!({"other": CANARY}))).await.0,
            &none,
            "+++!",
            Some((BadResponse, None)),
        ),
    ];
    for (url, change, stages, error) in cases {
        let dir = tempfile::tempdir().unwrap();
        let c = checks(hids(json!({})), with(&url, change.clone()), dir.path());
        assert_eq!(tested(&c, &url).await, (stages.into(), error), "{change}");
        assert_eq!(c.connectors()[0].has_credentials, change != &not_set);
    }
}

#[tokio::test]
async fn a_hids_connection_test_without_a_token_contacts_nobody() {
    let (url, log) = mcp(true, agents).await;
    let mut s = servers(&url);
    s["servers"][0]["token_secret"] = "SOC_NOT_SET".into();
    let dir = tempfile::tempdir().unwrap();
    let c = checks(hids(json!({})), s, dir.path());
    assert_eq!(tested(&c, &url).await.0, "!...");
    assert!(log.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_hids_connection_test_runs_the_token_program_once() {
    let (url, _) = mcp(true, agents).await;
    let dir = tempfile::tempdir().unwrap();
    let ran = dir.path().join("ran");
    let script = format!("echo x >> '{}'; echo {CANARY}", ran.display());
    let mut s = servers(&url);
    s["servers"][0]["token_secret"] = Value::Null;
    s["servers"][0]["token_command"] = json!(["sh", "-c", script]);
    let c = checks(hids(json!({})), s, dir.path());
    assert_eq!(tested(&c, &url).await, ("++++".into(), None));
    assert_eq!(std::fs::read_to_string(&ran).unwrap(), "x\n");
}

#[tokio::test]
async fn a_hids_connection_test_that_runs_out_of_time_says_where() {
    let silent = || Reply(0, vec![], String::new());
    let slow = json!({"token_secret": null, "token_command": ["sleep", "30"]});
    let cases = [
        (mcp(true, agents).await.0, slow, "!...", Cause::TokenCommand),
        (
            provider(move |_| silent()).await.0,
            json!({}),
            "+!..",
            Cause::BridgeTimeout,
        ),
        (
            mcp(true, move |_| silent()).await.0,
            json!({}),
            "+++!",
            Cause::AnswerTimeout,
        ),
    ];
    let tests = cases
        .into_iter()
        .map(|(url, change, stages, cause)| async move {
            let mut s = servers(&url);
            let entry = s["servers"][0].as_object_mut().unwrap();
            entry.extend(change.as_object().unwrap().clone());
            let dir = tempfile::tempdir().unwrap();
            let c = checks_within(1, hids(json!({})), s, dir.path());
            let error = Some((ErrorKind::Timeout, Some(cause)));
            assert_eq!(tested(&c, &url).await, (stages.into(), error));
        });
    futures::future::join_all(tests).await;
}

/// What a run keeps names the cause too, and a version that does not know
/// causes still reads it.
#[tokio::test]
async fn a_run_keeps_the_cause() {
    let (url, _) = mcp(false, |_| panic!("called")).await;
    let dir = tempfile::tempdir().unwrap();
    let c = checks(hids(json!({})), servers(&url), dir.path());
    let r = read(&c, AGENTS, dir.path()).await;
    let e = r.scopes[0].error.clone().unwrap();
    assert_eq!(
        (e.kind, e.cause),
        (ErrorKind::Config, Some(Cause::ToolRefused))
    );
    let v = serde_json::to_value(&e).unwrap();
    assert_eq!(
        (&v["kind"], &v["cause"]),
        (&json!("config"), &json!("tool_refused"))
    );
    // One saved by 0.11 has none.
    let old: ReadError = serde_json::from_value(json!({"kind": "config", "detail": "x"})).unwrap();
    assert_eq!(old.cause, None);
}

#[tokio::test]
async fn a_hids_connection_test_does_not_trust_an_earlier_one() {
    let down = Arc::new(AtomicBool::new(false));
    let off = down.clone();
    let gate = move || (off.load(Ordering::SeqCst)).then(|| Reply(502, vec![], CANARY.into()));
    let (url, log) = mcp_behind(gate, true, agents).await;
    let dir = tempfile::tempdir().unwrap();
    let c = checks(hids(json!({})), servers(&url), dir.path());
    assert_eq!(tested(&c, &url).await, ("++++".into(), None));
    let before = log.lock().unwrap().len();
    down.store(true, Ordering::SeqCst);
    let broken = Some((ErrorKind::Provider, Some(Cause::BridgeFailed)));
    assert_eq!(tested(&c, &url).await, ("+!..".into(), broken));
    assert!(log.lock().unwrap().len() > before, "it asked again");
}

// --- Config ---

#[test]
fn connector_settings_are_checked() {
    let with = |c: Value| {
        let cfg: Result<ChecksConfig, _> =
            serde_json::from_value(json!({"enabled": true, "connectors": [c]}));
        cfg.map_err(|e| e.to_string()).and_then(|c| c.check())
    };
    let set = |mut v: Value, k: &str, x: Value| {
        v[k] = x;
        v
    };
    let (a, g) = (aws("http://127.0.0.1:9"), gcp("http://127.0.0.1:9"));
    for good in [a.clone(), g.clone(), hids(json!({}))] {
        with(good).unwrap();
    }
    for bad in [
        set(a.clone(), "account", "1234".into()),
        set(a.clone(), "regions", json!([])),
        set(a.clone(), "regions", json!(["*"])),
        set(a.clone(), "regions", json!(["us-east-1.evil.example/"])),
        set(a.clone(), "endpoint", "https://evil.example".into()),
        set(
            a.clone(),
            "endpoint",
            "http://127.0.0.1:9@evil.example/".into(),
        ),
        // Outside Docker Desktop this name can be another computer's.
        set(
            a.clone(),
            "endpoint",
            "http://host.docker.internal:9".into(),
        ),
        set(a.clone(), "action", "RunInstances".into()),
        set(g.clone(), "project", "a/b".into()),
        set(g.clone(), "zones", json!(["../x-1"])),
        hids(json!({"covers": []})),
        hids(json!({"next_token_arg": null})),
        hids(json!({"next_token_arg": "group"})),
        hids(json!({"records": "data.agents"})),
        hids(json!({"online": []})),
        hids(json!({"offline": ["online"]})),
    ] {
        assert!(with(bad.clone()).is_err(), "{bad}");
    }
    // A key pasted where its name belongs is not printed back.
    let e = with(set(a, "secret_key_secret", "abc/DEF+123".into())).unwrap_err();
    assert!(
        e.contains("name of a secret") && !e.contains("abc/DEF"),
        "{e}"
    );
}

#[test]
fn a_hids_connector_needs_its_server_and_tool() {
    let build = |servers: Value| {
        let cfg = serde_json::from_value(json!({"enabled": true, "connectors": [hids(json!({}))]}));
        Builder::new(cfg.unwrap(), Store::in_memory())
            .mcp(
                soc_mcp::Servers::new(&serde_json::from_value(servers).unwrap(), Arc::new(Keys))
                    .unwrap(),
            )
            .build()
            .err()
            .map(|e| e.to_string())
            .unwrap_or_default()
    };
    assert!(build(json!({})).contains("no [[mcp.servers]] entry is named hids"));
    let other =
        json!({"servers": [{"name": "hids", "url": "https://h.example/mcp", "tools": ["x"]}]});
    assert!(build(other).contains("list_agents is not in `tools`"));
}
