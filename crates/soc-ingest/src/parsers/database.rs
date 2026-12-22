//! Database audit log parsers: PostgreSQL `pgaudit` and the MySQL/Percona
//! `audit_log` plugin (JSON format).
//!
//! Both make OCSF Datastore Activity events with the statement in `message`,
//! the command (`SELECT`, `COPY`, ...) in `api_operation`, the database user
//! in `actor_user_name` and the client address in `src_endpoint_ip`. The
//! rest is in `raw_data` as a JSON object with the same names for both
//! engines (`user`, `database`, `client`, `command`, `statement`, `class`),
//! so one Sigma `category: database` rule covers both.

use chrono::{DateTime, FixedOffset, NaiveDateTime, TimeZone, Utc};
use serde_json::{Map, Value};
use soc_schema::{Event, ocsf};

use super::{ParseError, Parser, syslog};

// ---- PostgreSQL pgaudit ----

/// PostgreSQL log lines written by the `pgaudit` extension:
///
/// ```text
/// 2026-12-03 01:02:03.123 UTC [4242] user=app,db=shop,client=10.0.0.5 LOG:  AUDIT: SESSION,1,1,READ,SELECT,TABLE,public.users,"SELECT * FROM users WHERE name = 'a,b'",<not logged>
/// ```
///
/// The text after `AUDIT: ` is CSV (quoted statements, doubled quotes). The
/// user, database and client come from a `log_line_prefix` such as
/// `'%m [%p] user=%u,db=%d,client=%h '`; with a plain `'%m [%p] '` they stay
/// empty. Lines forwarded through syslog work too.
pub struct PgAuditParser;

/// Splits CSV text into fields; quotes group commas and `""` is a quote.
/// Works on characters, so no UTF-8 sequence is split.
fn csv_fields(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quoted = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match (quoted, c) {
            (true, '"') => {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    quoted = false;
                }
            }
            (true, c) => cur.push(c),
            (false, '"') => quoted = true,
            (false, ',') => out.push(std::mem::take(&mut cur)),
            (false, c) => cur.push(c),
        }
    }
    out.push(cur);
    out
}

/// What a `log_line_prefix` gives: time, process id, user, database, client.
#[derive(Debug, Default)]
struct PgPrefix {
    time: Option<DateTime<Utc>>,
    pid: Option<String>,
    user: Option<String>,
    database: Option<String>,
    client: Option<String>,
}

/// `UTC`, `+02`, `-0530` → offset in seconds; `None` for other names.
fn tz_offset(tz: &str) -> Option<i32> {
    if matches!(tz, "UTC" | "GMT") {
        return Some(0);
    }
    let sign = match tz.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let digits = &tz[1..];
    if !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (h, m) = match digits.len() {
        1 | 2 => (digits.parse::<i32>().ok()?, 0),
        4 => (
            digits[..2].parse::<i32>().ok()?,
            digits[2..].parse::<i32>().ok()?,
        ),
        _ => return None,
    };
    Some(sign * (h * 3600 + m * 60))
}

fn pg_prefix(prefix: &str) -> PgPrefix {
    let mut p = PgPrefix::default();
    let toks: Vec<&str> = prefix.split_whitespace().collect();
    if let [d, t, rest @ ..] = toks.as_slice()
        && let Ok(n) = NaiveDateTime::parse_from_str(&format!("{d} {t}"), "%Y-%m-%d %H:%M:%S%.f")
    {
        // A zone name other than UTC/GMT (`PST`, `CET`) is ambiguous, so
        // the time is not trusted; the syslog or arrival time is used.
        let off = match rest.first() {
            Some(tz)
                if tz.starts_with(|c: char| c.is_ascii_alphabetic() || c == '+' || c == '-') =>
            {
                tz_offset(tz).and_then(FixedOffset::east_opt)
            }
            _ => FixedOffset::east_opt(0),
        };
        p.time = off
            .and_then(|o| o.from_local_datetime(&n).single())
            .map(|d| d.with_timezone(&Utc));
    }
    for tok in &toks {
        if let Some(inner) = tok.strip_prefix('[').and_then(|r| r.strip_suffix(']'))
            && p.pid.is_none()
            && !inner.is_empty()
        {
            p.pid = Some(inner.to_string());
        }
        for part in tok.split(',') {
            let Some((k, v)) = part.split_once('=') else {
                continue;
            };
            let v = (!v.is_empty() && v != "[unknown]").then(|| v.to_string());
            match k {
                "user" => p.user = v,
                "db" => p.database = v,
                "client" | "host" => p.client = v,
                _ => {}
            }
        }
    }
    p
}

/// The first severity of a Postgres log line (`LOG`, `STATEMENT`,
/// `ERROR`, ...) and where its message starts.
fn pg_message(body: &str) -> Option<(&str, usize)> {
    const LEVELS: &[&str] = &[
        "LOG",
        "STATEMENT",
        "ERROR",
        "WARNING",
        "NOTICE",
        "INFO",
        "DETAIL",
        "HINT",
        "CONTEXT",
        "FATAL",
        "PANIC",
        "DEBUG1",
        "DEBUG2",
        "DEBUG3",
        "DEBUG4",
        "DEBUG5",
        "QUERY",
        "LOCATION",
    ];
    let mut from = 0;
    while let Some(i) = body[from..].find(':').map(|i| i + from) {
        // The byte after the last character that is not a letter or digit;
        // that character may be several bytes long (`é: x`, `名前: x`).
        let word_start = body[..i]
            .char_indices()
            .rfind(|(_, c)| !c.is_ascii_alphanumeric())
            .map_or(0, |(j, c)| j + c.len_utf8());
        let word = &body[word_start..i];
        if LEVELS.contains(&word) && body[i + 1..].starts_with(' ') {
            let m = i + 1 + (body[i + 1..].len() - body[i + 1..].trim_start().len());
            return Some((word, m));
        }
        from = i + 1;
    }
    None
}

/// The client address of `%h`: no port, and only an IP counts for the
/// endpoint column (`[local]` and host names do not).
fn client_ip(client: &str) -> Option<String> {
    let c = client.split('(').next().unwrap_or(client).trim();
    if c.parse::<std::net::IpAddr>().is_ok() {
        return Some(c.to_string());
    }
    // 10.0.0.5:51234 (from %r)
    let (host, port) = c.rsplit_once(':')?;
    (port.bytes().all(|b| b.is_ascii_digit()) && host.parse::<std::net::Ipv4Addr>().is_ok())
        .then(|| host.to_string())
}

impl Parser for PgAuditParser {
    fn source_type(&self) -> &'static str {
        "postgresql:pgaudit"
    }

    fn parse(&self, source_name: &str, line: &str) -> Result<Vec<Event>, ParseError> {
        let un = syslog::unwrap_line(line);
        let body = un.body.as_str();
        // The marker opens the message of a LOG line (`LOG:  AUDIT: ...`);
        // a statement or error that merely quotes one is not an audit record.
        let at = pg_message(body)
            .filter(|(level, m)| *level == "LOG" && body[*m..].starts_with("AUDIT: "))
            .map(|(_, m)| m)
            .ok_or_else(|| ParseError::new("not a pgaudit line: no \"LOG:  AUDIT: \""))?;
        let prefix = pg_prefix(&body[..at]);
        let f = csv_fields(body[at + "AUDIT: ".len()..].trim_end_matches(['\r', '\n']));
        let number = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
        if f.len() < 8
            || !matches!(f[0].as_str(), "SESSION" | "OBJECT")
            || !number(&f[1])
            || !number(&f[2])
        {
            return Err(ParseError::new(
                "pgaudit record must be SESSION|OBJECT,statement id,substatement id,class,command,object type,object name,statement[,parameter]",
            ));
        }
        let command = f[4].clone();
        let statement = f[7].clone();
        let time = prefix.time.or(un.time).unwrap_or_else(Utc::now);
        let mut e = Event::new(time, source_name, self.source_type()).with_class(
            ocsf::class::DATASTORE_ACTIVITY,
            ocsf::activity::DATASTORE_QUERY,
        );
        e.product_name = Some("PostgreSQL".into());
        e.product_vendor_name = Some("PostgreSQL".into());
        e.device_hostname = un.hostname;
        e.actor_user_name = prefix.user.clone();
        e.src_endpoint_ip = prefix.client.as_deref().and_then(client_ip);
        e.api_operation = (!command.is_empty()).then(|| command.clone());
        e.message = (!statement.is_empty()).then(|| statement.clone());

        let mut raw = Map::new();
        let mut put = |k: &str, v: Option<&str>| {
            if let Some(v) = v {
                raw.insert(k.into(), v.into());
            }
        };
        put("audit_type", Some(&f[0]));
        put("statement_id", Some(&f[1]));
        put("substatement_id", Some(&f[2]));
        put("class", Some(&f[3]));
        put("command", Some(&command));
        put("object_type", Some(&f[5]));
        put("object_name", Some(&f[6]));
        put("statement", Some(&statement));
        put("parameter", f.get(8).map(String::as_str));
        put("database", prefix.database.as_deref());
        put("user", prefix.user.as_deref());
        put("client", prefix.client.as_deref());
        put("pid", prefix.pid.as_deref());
        e.raw_data = Some(Value::Object(raw).to_string());
        Ok(vec![e])
    }
}

// ---- MySQL / Percona audit_log (JSON) ----

/// The audit log plugin of Percona Server and MySQL Enterprise in JSON
/// format, one object per line:
///
/// ```text
/// {"audit_record":{"name":"Query","record":"9_2026-12-03T01:00:00","timestamp":"2026-12-03T01:02:03 UTC","command_class":"select","connection_id":"9","status":0,"sqltext":"SELECT * FROM users","user":"app[app] @ web01 [10.0.0.5]","host":"web01","os_user":"","ip":"10.0.0.5","db":"shop"}}
/// ```
///
/// `Connect` and `Quit` records are logons and logoffs (OCSF Authentication);
/// everything else is Datastore Activity. `status` 0 is `Success`.
pub struct MysqlAuditParser;

fn json_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn mysql_time(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    let utc = s.strip_suffix(" UTC");
    let bare = utc.unwrap_or(s);
    NaiveDateTime::parse_from_str(bare, "%Y-%m-%dT%H:%M:%S")
        .or_else(|_| NaiveDateTime::parse_from_str(bare, "%Y-%m-%d %H:%M:%S"))
        .map(|n| match utc {
            Some(_) => n.and_utc(),
            None => super::zone::to_utc(n),
        })
        .ok()
        .or_else(|| {
            DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|d| d.with_timezone(&Utc))
        })
}

/// `app[app] @ web01 [10.0.0.5]` → `app`.
fn mysql_user(u: &str) -> Option<String> {
    let first = u.split(" @ ").next().unwrap_or(u);
    let name = first.split('[').next().unwrap_or(first).trim();
    (!name.is_empty()).then(|| name.to_string())
}

impl Parser for MysqlAuditParser {
    fn source_type(&self) -> &'static str {
        "mysql:audit"
    }

    fn parse(&self, source_name: &str, line: &str) -> Result<Vec<Event>, ParseError> {
        let line = line.trim();
        if line.is_empty() {
            return Ok(vec![]);
        }
        let v: Value = serde_json::from_str(line)
            .map_err(|e| ParseError::new(format!("invalid JSON: {e}")))?;
        let rec = v
            .get("audit_record")
            .and_then(Value::as_object)
            .ok_or_else(|| ParseError::new("not a MySQL audit record: no audit_record object"))?;
        let get = |k: &str| rec.get(k).and_then(json_text);
        let name = get("name").ok_or_else(|| ParseError::new("audit_record without name"))?;
        let time = get("timestamp")
            .as_deref()
            .and_then(mysql_time)
            .ok_or_else(|| ParseError::new("audit_record without a usable timestamp"))?;
        let user_raw = get("user");
        let user = user_raw.as_deref().and_then(mysql_user);
        let ip = get("ip").filter(|i| i.parse::<std::net::IpAddr>().is_ok());
        let command = get("command_class").map(|c| c.to_ascii_uppercase());
        let statement = get("sqltext");

        let mut e = Event::new(time, source_name, self.source_type());
        e = match name.as_str() {
            "Connect" => e.with_class(ocsf::class::AUTHENTICATION, ocsf::activity::LOGON),
            "Quit" => e.with_class(ocsf::class::AUTHENTICATION, ocsf::activity::LOGOFF),
            _ => e.with_class(
                ocsf::class::DATASTORE_ACTIVITY,
                ocsf::activity::DATASTORE_QUERY,
            ),
        };
        e.product_name = Some("MySQL".into());
        e.product_vendor_name = Some("Oracle".into());
        e.actor_user_name = user.clone();
        e.src_endpoint_ip = ip.clone();
        e.status = rec
            .get("status")
            .and_then(json_text)
            .map(|s| if s == "0" { "Success" } else { "Failure" }.to_string());
        e.api_operation = match name.as_str() {
            "Query" => command.clone().or_else(|| Some(name.clone())),
            _ => Some(name.clone()),
        };
        e.message = statement
            .clone()
            .or_else(|| Some(format!("{name} {}", user.as_deref().unwrap_or(""))))
            .map(|m| m.trim().to_string());

        let mut raw = rec.clone();
        if let Some(u) = user_raw {
            raw.insert("user_raw".into(), u.into());
        }
        let mut put = |k: &str, v: Option<String>| {
            if let Some(v) = v {
                raw.insert(k.into(), v.into());
            }
        };
        put("user", user);
        put("client", ip.or_else(|| get("host")));
        put("database", get("db"));
        put("statement", statement);
        put("command", command);
        put("class", Some(name));
        e.raw_data = Some(Value::Object(raw).to_string());
        Ok(vec![e])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pg(line: &str) -> Event {
        let mut v = PgAuditParser.parse("db", line).unwrap();
        assert_eq!(v.len(), 1);
        v.remove(0)
    }

    fn raw(e: &Event) -> Value {
        serde_json::from_str(e.raw_data.as_deref().unwrap()).unwrap()
    }

    #[test]
    fn pgaudit_with_user_db_client_prefix() {
        let e = pg(
            r#"2026-12-03 01:02:03.123 UTC [4242] user=app,db=shop,client=10.0.0.5 LOG:  AUDIT: SESSION,1,1,READ,SELECT,TABLE,public.users,"SELECT * FROM users WHERE name = 'a,b' AND note = ""x""",<not logged>"#,
        );
        assert_eq!(e.source_type, "postgresql:pgaudit");
        assert_eq!(e.class_uid, ocsf::class::DATASTORE_ACTIVITY);
        assert_eq!(e.time.timestamp_millis(), 1_796_259_723_123);
        assert_eq!(e.actor_user_name.as_deref(), Some("app"));
        assert_eq!(e.src_endpoint_ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(e.api_operation.as_deref(), Some("SELECT"));
        assert_eq!(
            e.message.as_deref(),
            Some(r#"SELECT * FROM users WHERE name = 'a,b' AND note = "x""#)
        );
        let r = raw(&e);
        assert_eq!(r["class"], "READ");
        assert_eq!(r["command"], "SELECT");
        assert_eq!(r["object_type"], "TABLE");
        assert_eq!(r["object_name"], "public.users");
        assert_eq!(r["database"], "shop");
        assert_eq!(r["user"], "app");
        assert_eq!(r["client"], "10.0.0.5");
        assert_eq!(r["parameter"], "<not logged>");
    }

    #[test]
    fn pgaudit_plain_prefix_offset_and_object_audit() {
        let e = pg(
            "2026-12-03 03:02:03.5 +02 [77] LOG:  AUDIT: OBJECT,3,1,WRITE,INSERT,TABLE,public.orders,\"INSERT INTO orders VALUES (1)\",<none>",
        );
        assert_eq!(e.time.timestamp_millis(), 1_796_259_723_500);
        assert_eq!(e.actor_user_name, None);
        assert_eq!(e.api_operation.as_deref(), Some("INSERT"));
        assert_eq!(raw(&e)["audit_type"], "OBJECT");
        assert!(raw(&e).get("database").is_none());
    }

    #[test]
    fn pgaudit_client_forms_and_syslog_wrapping() {
        let e = pg(
            "<134>Dec  3 01:02:03 db01 postgres[4242]: [5-1] user=bob,db=postgres,client=[local] LOG:  AUDIT: SESSION,2,1,DDL,CREATE ROLE,,,CREATE ROLE evil SUPERUSER,<not logged>",
        );
        assert_eq!(e.device_hostname.as_deref(), Some("db01"));
        assert_eq!(e.src_endpoint_ip, None);
        assert_eq!(raw(&e)["client"], "[local]");
        assert_eq!(e.api_operation.as_deref(), Some("CREATE ROLE"));
        assert_eq!(e.actor_user_name.as_deref(), Some("bob"));

        let e = pg(
            "2026-12-03 01:02:03 UTC [1] user=u,db=d,client=2001:db8::5 LOG:  AUDIT: SESSION,1,1,MISC,SET,,,SET x = 1,<none>",
        );
        assert_eq!(e.src_endpoint_ip.as_deref(), Some("2001:db8::5"));
        assert_eq!(client_ip("10.0.0.5:51234").as_deref(), Some("10.0.0.5"));
        assert_eq!(client_ip("10.0.0.5(51234)").as_deref(), Some("10.0.0.5"));
        assert_eq!(client_ip("db-client.corp"), None);
    }

    #[test]
    fn pgaudit_bad_lines_are_errors_not_panics() {
        let p = PgAuditParser;
        assert!(
            p.parse(
                "db",
                "2026-12-03 01:02:03 UTC [1] LOG:  checkpoint starting"
            )
            .is_err()
        );
        assert!(p.parse("db", "LOG:  AUDIT: SESSION,1,1").is_err());
        assert!(
            p.parse("db", "LOG:  AUDIT: NOPE,1,1,READ,SELECT,TABLE,t,\"x\"")
                .is_err()
        );
        assert!(p.parse("db", "").is_err());
        // Unterminated quote and non-ASCII text.
        assert!(
            p.parse(
                "db",
                "é [é] user=é,db=é LOG:  AUDIT: SESSION,1,1,READ,SELECT,,,\"SELECT 'é"
            )
            .is_ok()
        );
        assert!(p.parse("db", "<13>é AUDIT: é").is_err());
        // A logged statement that quotes an audit line is not one.
        assert!(
            p.parse(
                "db",
                "2026-12-03 01:02:03 UTC [1] user=app,db=shop STATEMENT:  SELECT 'LOG:  AUDIT: SESSION,1,1,ROLE,GRANT,,,x'"
            )
            .is_err()
        );
        assert!(
            p.parse(
                "db",
                "2026-12-03 01:02:03 UTC [1] user=app,db=shop ERROR:  bad input AUDIT: SESSION,1,1,ROLE,GRANT,,,x"
            )
            .is_err()
        );
        assert!(
            p.parse("db", "LOG:  AUDIT: SESSION,x,1,READ,SELECT,TABLE,t,\"x\"")
                .is_err()
        );
    }

    /// Found in the step 7 audit: a colon after a multibyte character made
    /// the level search slice inside that character and panic.
    #[test]
    fn pgaudit_lines_with_multibyte_text_before_a_colon_do_not_panic() {
        let p = PgAuditParser;
        for line in [
            "\tWHERE name = 'café: x'",
            "  é: continuation",
            "<86>1 2026-11-26T10:30:01Z db pgaudit - - - 名前: x",
        ] {
            assert!(p.parse("db", line).is_err(), "{line:?}");
        }
        // A real record whose statement holds such text still parses.
        let line = "2026-12-03 01:02:03 UTC [7] LOG:  AUDIT: SESSION,1,1,READ,SELECT,,,\"SELECT 'café: 名前: x'\"";
        assert_eq!(p.parse("db", line).unwrap().len(), 1);
    }

    #[test]
    fn pgaudit_zone_names_are_not_taken_as_utc() {
        let p = PgAuditParser;
        let line =
            "2026-12-03 01:02:03 PST [7] LOG:  AUDIT: SESSION,1,1,READ,SELECT,,,\"SELECT 1\"";
        let before = Utc::now();
        let e = p.parse("db", line).unwrap().remove(0);
        assert!(e.time >= before, "PST is not read as UTC: {}", e.time);
        let line =
            "2026-12-03 01:02:03 +08 [7] LOG:  AUDIT: SESSION,1,1,READ,SELECT,,,\"SELECT 1\"";
        let e = p.parse("db", line).unwrap().remove(0);
        assert_eq!(e.time.to_rfc3339(), "2026-12-02T17:02:03+00:00");
    }

    #[test]
    fn csv_handles_quotes() {
        assert_eq!(
            csv_fields(r#"a,"b,c","d ""q""",,e"#),
            ["a", "b,c", "d \"q\"", "", "e"]
        );
    }

    fn my(line: &str) -> Event {
        let mut v = MysqlAuditParser.parse("db", line).unwrap();
        assert_eq!(v.len(), 1);
        v.remove(0)
    }

    #[test]
    fn mysql_query_record() {
        let e = my(
            r#"{"audit_record":{"name":"Query","record":"9_2026-12-03T01:00:00","timestamp":"2026-12-03T01:02:03 UTC","command_class":"select","connection_id":"9","status":0,"sqltext":"SELECT LOAD_FILE('/etc/passwd')","user":"app[app] @ web01 [10.0.0.5]","host":"web01","os_user":"","ip":"10.0.0.5","db":"shop"}}"#,
        );
        assert_eq!(e.source_type, "mysql:audit");
        assert_eq!(e.class_uid, ocsf::class::DATASTORE_ACTIVITY);
        assert_eq!(e.time.timestamp(), 1_796_259_723);
        assert_eq!(e.actor_user_name.as_deref(), Some("app"));
        assert_eq!(e.src_endpoint_ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(e.status.as_deref(), Some("Success"));
        assert_eq!(e.api_operation.as_deref(), Some("SELECT"));
        assert_eq!(
            e.message.as_deref(),
            Some("SELECT LOAD_FILE('/etc/passwd')")
        );
        let r = raw(&e);
        assert_eq!(r["statement"], "SELECT LOAD_FILE('/etc/passwd')");
        assert_eq!(r["database"], "shop");
        assert_eq!(r["user"], "app");
        assert_eq!(r["client"], "10.0.0.5");
        assert_eq!(r["command"], "SELECT");
        assert_eq!(r["class"], "Query");
    }

    #[test]
    fn mysql_connect_failure_and_quit() {
        let c = my(
            r#"{"audit_record":{"name":"Connect","record":"10_2026-12-03T01:00:00","timestamp":"2026-12-03T01:02:04 UTC","connection_id":"10","status":1045,"user":"root","priv_user":"","os_login":"","proxy_user":"","host":"","ip":"203.0.113.9","db":""}}"#,
        );
        assert_eq!(c.class_uid, ocsf::class::AUTHENTICATION);
        assert_eq!(c.activity_id, ocsf::activity::LOGON);
        assert_eq!(c.status.as_deref(), Some("Failure"));
        assert_eq!(c.actor_user_name.as_deref(), Some("root"));
        let q = my(
            r#"{"audit_record":{"name":"Quit","record":"11_2026-12-03T01:00:00","timestamp":"2026-12-03T01:02:05 UTC","connection_id":"10","status":0,"user":"root","priv_user":"root","os_login":"","proxy_user":"","host":"localhost","ip":"","db":""}}"#,
        );
        assert_eq!(q.activity_id, ocsf::activity::LOGOFF);
        assert_eq!(q.src_endpoint_ip, None);
    }

    #[test]
    fn mysql_bad_input_is_an_error() {
        let p = MysqlAuditParser;
        assert!(p.parse("db", "nope").is_err());
        assert!(p.parse("db", r#"{"a":1}"#).is_err());
        assert!(
            p.parse("db", r#"{"audit_record":{"name":"Query"}}"#)
                .is_err()
        );
        assert!(
            p.parse("db", r#"{"audit_record":{"name":"Query","timestamp":"é"}}"#)
                .is_err()
        );
        assert!(p.parse("db", "").unwrap().is_empty());
    }
}
