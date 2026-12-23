//! Syslog parser for RFC 5424 and RFC 3164 (BSD) messages.

use chrono::{DateTime, Datelike, Duration, NaiveDateTime, Utc};
use soc_schema::{Event, ocsf};

use super::{ParseError, Parser};

pub struct SyslogParser;

/// OCSF severity for a syslog severity (0 emerg .. 7 debug).
fn severity(sev: u8) -> i32 {
    match sev {
        0 => ocsf::severity::FATAL,
        1 | 2 => ocsf::severity::CRITICAL,
        3 => ocsf::severity::HIGH,
        4 => ocsf::severity::MEDIUM,
        5 => ocsf::severity::LOW,
        _ => ocsf::severity::INFORMATIONAL,
    }
}

/// A parsed syslog line.
#[derive(Debug, Default, PartialEq)]
pub struct SyslogMessage {
    pub facility: u8,
    pub severity: u8,
    pub time: Option<DateTime<Utc>>,
    pub hostname: Option<String>,
    pub app_name: Option<String>,
    pub proc_id: Option<String>,
    pub message: String,
}

fn nil(s: &str) -> Option<String> {
    (s != "-" && !s.is_empty()).then(|| s.to_string())
}

/// Parses one syslog line.
pub fn parse_line(line: &str, now: DateTime<Utc>) -> Result<SyslogMessage, ParseError> {
    let line = line.trim_end_matches(['\r', '\n']);
    let rest = line
        .strip_prefix('<')
        .ok_or_else(|| ParseError::new("missing <PRI>"))?;
    let end = rest
        .find('>')
        .filter(|i| *i <= 3)
        .ok_or_else(|| ParseError::new("bad <PRI>"))?;
    let pri: u8 = rest[..end]
        .parse()
        .map_err(|_| ParseError::new("bad <PRI>"))?;
    if pri > 191 {
        return Err(ParseError::new("PRI out of range"));
    }
    let rest = &rest[end + 1..];
    let mut msg = SyslogMessage {
        facility: pri / 8,
        severity: pri % 8,
        ..Default::default()
    };

    if let Some(r) = rest.strip_prefix("1 ") {
        // RFC 5424: VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP SD [SP MSG]
        let mut parts = r.splitn(6, ' ');
        let ts = parts.next().unwrap_or("-");
        msg.time = DateTime::parse_from_rfc3339(ts)
            .ok()
            .map(|d| d.with_timezone(&Utc));
        msg.hostname = parts.next().and_then(nil);
        msg.app_name = parts.next().and_then(nil);
        msg.proc_id = parts.next().and_then(nil);
        let _msgid = parts.next();
        let tail = parts.next().unwrap_or("");
        msg.message = skip_structured_data(tail)
            .trim_start_matches('\u{feff}')
            .to_string();
    } else {
        // RFC 3164: "Mmm dd hh:mm:ss HOST TAG[pid]: MSG"
        if let Some(t) = rest.get(..15).and_then(|ts| bsd_time(ts, now)) {
            msg.time = Some(t);
            let r = rest.get(16..).unwrap_or("").trim_start();
            let (host, r) = r.split_once(' ').unwrap_or((r, ""));
            msg.hostname = nil(host);
            let (tag, body) = match r.split_once(": ") {
                Some((tag, body)) if !tag.contains(' ') => (Some(tag), body),
                _ => (None, r),
            };
            if let Some(tag) = tag {
                match tag.split_once('[') {
                    Some((app, pid)) => {
                        msg.app_name = nil(app);
                        msg.proc_id = nil(pid.trim_end_matches(']'));
                    }
                    None => msg.app_name = nil(tag),
                }
            }
            msg.message = body.to_string();
            return Ok(msg);
        }
        msg.message = rest.to_string();
    }
    Ok(msg)
}

/// A BSD stamp (`Mmm dd hh:mm:ss`) says neither its year nor its zone. The
/// zone is the source's `timezone`, or UTC; the year is the latest one that
/// does not put the line in the future. Read around New Year, that is last
/// year's for a December line in January, and next year's for a sender whose
/// clock is ahead of UTC.
fn bsd_time(stamp: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let in_year = |y: i32| {
        NaiveDateTime::parse_from_str(&format!("{y} {stamp}"), "%Y %b %e %H:%M:%S")
            .ok()
            .map(super::zone::to_utc)
    };
    let y = now.year();
    [y + 1, y, y - 1]
        .into_iter()
        .filter_map(in_year)
        .find(|t| *t <= now + Duration::days(1))
}

fn skip_structured_data(s: &str) -> &str {
    if let Some(r) = s.strip_prefix("- ") {
        return r;
    }
    if s == "-" {
        return "";
    }
    if !s.starts_with('[') {
        return s;
    }
    // Skip [..][..] elements, honouring \] escapes.
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() && bytes[i] == b'[' {
        i += 1;
        while i < bytes.len() {
            match bytes[i] {
                b'\\' => i += 2,
                b']' => {
                    i += 1;
                    break;
                }
                _ => i += 1,
            }
        }
    }
    s.get(i..).unwrap_or("").trim_start()
}

/// A log line with its syslog header taken off.
#[derive(Debug, Default, PartialEq)]
pub struct Unwrapped {
    /// The message: the line itself when it has no syslog header.
    pub body: String,
    pub hostname: Option<String>,
    pub time: Option<DateTime<Utc>>,
}

/// Takes the syslog header off a line, if it has one: RFC 5424 or 3164 with
/// `<PRI>`, a BSD stamp without `<PRI>` (`/var/log/kern.log`), or the stamp
/// rsyslog writes to files (`2026-12-03T01:02:03.123456+00:00 host tag: msg`).
/// A line without any of them is returned as it is. Used by parsers whose
/// logs often travel through syslog (netfilter, PostgreSQL).
pub fn unwrap_line(line: &str) -> Unwrapped {
    let line = line.trim_end_matches(['\r', '\n']);
    let plain = || Unwrapped {
        body: line.to_string(),
        ..Default::default()
    };
    if line.starts_with('<') {
        return match parse_line(line, Utc::now()) {
            Ok(m) => Unwrapped {
                body: m.message,
                hostname: m.hostname,
                time: m.time,
            },
            Err(_) => plain(),
        };
    }
    if line.get(..15).is_some_and(|s| s.as_bytes()[3] == b' ')
        && let Ok(m) = parse_line(&format!("<13>{line}"), Utc::now())
        && m.time.is_some()
    {
        return Unwrapped {
            body: m.message,
            hostname: m.hostname,
            time: m.time,
        };
    }
    let mut parts = line.splitn(3, ' ');
    if let (Some(ts), Some(host), Some(rest)) = (parts.next(), parts.next(), parts.next())
        && let Ok(t) = DateTime::parse_from_rfc3339(ts)
    {
        let body = match rest.split_once(": ") {
            Some((tag, body)) if !tag.contains(' ') => body,
            _ => rest,
        };
        return Unwrapped {
            body: body.to_string(),
            hostname: nil(host),
            time: Some(t.with_timezone(&Utc)),
        };
    }
    plain()
}

impl Parser for SyslogParser {
    fn source_type(&self) -> &'static str {
        "syslog"
    }

    fn parse(&self, source_name: &str, record: &str) -> Result<Vec<Event>, ParseError> {
        let now = Utc::now();
        let m = parse_line(record, now)?;
        let mut e = Event::new(m.time.unwrap_or(now), source_name, self.source_type());
        e.severity_id = severity(m.severity);
        e.device_hostname = m.hostname;
        e.product_name = m.app_name.clone();
        e.message = Some(m.message);
        let mut extra = serde_json::Map::new();
        extra.insert("facility".into(), m.facility.into());
        extra.insert("syslog_severity".into(), m.severity.into());
        if let Some(p) = m.proc_id {
            extra.insert("proc_id".into(), p.into());
        }
        // Linux auth logs: classify sshd logins as OCSF Authentication.
        if m.app_name.as_deref().is_some_and(is_sshd)
            && let Some((status, user, ip)) = e.message.as_deref().and_then(sshd_login)
        {
            e = e.with_class(ocsf::class::AUTHENTICATION, ocsf::activity::LOGON);
            e.status = Some(status.into());
            e.actor_user_name = user;
            e.src_endpoint_ip = ip;
        }
        // sudo: "alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/ls"
        // names the user who ran it.
        if m.app_name.as_deref() == Some("sudo")
            && let Some(user) = e.message.as_deref().and_then(sudo_user)
        {
            e.actor_user_name = Some(user);
        }
        e.unmapped = Some(serde_json::Value::Object(extra));
        e.raw_data = Some(record.to_string());
        Ok(vec![e])
    }
}

/// Programs that log OpenSSH logins: `sshd` up to version 9.7. Later versions
/// split it up, and the login lines come from the process that handles the
/// connection: `sshd-session` since 9.8, with `sshd-auth` beside it since
/// 10.0.
fn is_sshd(app: &str) -> bool {
    matches!(app, "sshd" | "sshd-session" | "sshd-auth")
}

/// The user of a sudo log line that ran (or tried to run) a command.
fn sudo_user(msg: &str) -> Option<String> {
    let (user, rest) = msg.trim_start().split_once(" : ")?;
    let ok = !user.is_empty()
        && !user.contains(char::is_whitespace)
        && (rest.contains("COMMAND=") || rest.contains("TTY="));
    ok.then(|| user.to_string())
}

/// "Accepted password for bob from 10.0.0.1 port 22 ssh2" and
/// "Failed password for invalid user bob from 10.0.0.1 port 22 ssh2":
/// status, user and source address.
///
/// The user name is whatever the client sent, so it can hold a copy of the
/// text around it (`x from 8.8.8.8 port 1 ssh2`). A line that ends in
/// `from <address> port <number> ssh2` ends in sshd's own words, so the last
/// such place counts. With a key, sshd adds its details behind that, and in a
/// certificate they hold an id the client chose. If the address then stands
/// in more than one place, nothing tells which one sshd wrote: the login is
/// kept without user and address, rather than with someone else's.
fn sshd_login(msg: &str) -> Option<(&'static str, Option<String>, Option<String>)> {
    let msg = msg.trim_end();
    // Added at the very end to lines of the process before the login.
    let msg = msg.strip_suffix(" [preauth]").unwrap_or(msg);
    let (status, rest) = if let Some(r) = msg.strip_prefix("Accepted ") {
        ("Success", r)
    } else {
        ("Failure", msg.strip_prefix("Failed ")?)
    };
    let (_, after_for) = rest.split_once(" for ")?;
    let after_for = after_for.strip_prefix("invalid user ").unwrap_or(after_for);
    // Without the space behind it, so that `x from from 10.0.0.1` has both.
    let mut sources = after_for.match_indices(" from").filter_map(|(at, from)| {
        let (addr, end) = ssh_source(after_for[at + from.len()..].strip_prefix(' ')?)?;
        Some((&after_for[..at], addr, end))
    });
    let mut last = sources.next()?;
    let mut places = 1;
    for s in sources {
        last = s;
        places += 1;
    }
    let (user, addr, at_end) = last;
    if places > 1 && !at_end {
        return Some((status, None, None));
    }
    // sshd writes UNKNOWN when the connection has no address.
    let ip = is_address(addr).then(|| addr.to_string());
    Some((status, Some(user.to_string()), ip))
}

/// Reads `<address> port <number> ssh2` at the start of `s`, followed by the
/// end of the line or by the details of a key (`: ED25519 SHA256:...`).
/// Returns the address and whether the line ends there.
fn ssh_source(s: &str) -> Option<(&str, bool)> {
    let (addr, rest) = s.split_once(" port ")?;
    let (port, rest) = rest.split_once(" ssh2")?;
    port.parse::<u16>().ok()?;
    let known = is_address(addr) || addr == "UNKNOWN";
    (known && (rest.is_empty() || rest.starts_with(": "))).then_some((addr, rest.is_empty()))
}

/// An IP address, as sshd logs it: IPv6 link-local ones carry a zone
/// (`fe80::1%eth0`).
fn is_address(s: &str) -> bool {
    match s.split_once('%') {
        Some((ip, zone)) => {
            ip.parse::<std::net::Ipv6Addr>().is_ok()
                && !zone.is_empty()
                && !zone.contains(char::is_whitespace)
        }
        None => s.parse::<std::net::IpAddr>().is_ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn sudo_lines_name_their_user() {
        let e = SyslogParser
            .parse(
                "syslog",
                "<85>Dec 19 10:01:02 web1 sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/id",
            )
            .unwrap()
            .remove(0);
        assert_eq!(e.actor_user_name.as_deref(), Some("alice"));
        assert_eq!(sudo_user("pam_unix(sudo:session): session opened"), None);
    }

    #[test]
    fn parses_rfc5424() {
        let now = Utc::now();
        let m = parse_line(
            r#"<34>1 2026-11-26T10:00:00.003Z web1 su 77 ID47 [exampleSDID@32473 iut="3" eventSource="App\]x"] 'su root' failed"#,
            now,
        )
        .unwrap();
        assert_eq!(m.facility, 4);
        assert_eq!(m.severity, 2);
        assert_eq!(m.hostname.as_deref(), Some("web1"));
        assert_eq!(m.app_name.as_deref(), Some("su"));
        assert_eq!(m.message, "'su root' failed");
        assert_eq!(m.time.unwrap().timestamp_millis() % 1000, 3);
    }

    #[test]
    fn a_bsd_stamp_is_read_in_the_sources_zone() {
        use crate::parsers::zone::{Zone, within};
        let time = |zone: &str, stamp: &str, now: &str| {
            let now = DateTime::parse_from_rfc3339(now).unwrap().to_utc();
            let line = format!("<34>{stamp} fw1 kernel: up");
            let m = within(Zone::parse(zone), || parse_line(&line, now)).unwrap();
            m.time.unwrap().to_rfc3339()
        };
        let noon = "2026-12-22T12:00:00Z";
        let none = time("", "Dec 22 20:00:00", noon);
        assert_eq!(none, "2026-12-22T20:00:00+00:00", "UTC when not set");
        let tpe = "Asia/Taipei";
        assert_eq!(
            time(tpe, "Dec 22 20:00:00", noon),
            "2026-12-22T12:00:00+00:00"
        );
        // New Year in Taipei comes while UTC is still in the old year, and
        // the last lines of the old year in Los Angeles after it.
        let eve = "2026-12-31T16:30:00Z";
        assert_eq!(
            time(tpe, "Jan  1 00:30:00", eve),
            "2026-12-31T16:30:00+00:00"
        );
        assert_eq!(
            time(
                "America/Los_Angeles",
                "Dec 31 16:30:00",
                "2027-01-01T00:30:00Z"
            ),
            "2027-01-01T00:30:00+00:00"
        );
    }

    #[test]
    fn parses_rfc3164() {
        let now = Utc.with_ymd_and_hms(2026, 11, 26, 12, 0, 0).unwrap();
        let m = parse_line("<38>Nov 26 10:01:02 web1 sshd[123]: Accepted password for bob from 10.0.0.9 port 51000 ssh2", now).unwrap();
        assert_eq!(m.hostname.as_deref(), Some("web1"));
        assert_eq!(m.app_name.as_deref(), Some("sshd"));
        assert_eq!(m.proc_id.as_deref(), Some("123"));
        assert_eq!(
            m.time.unwrap(),
            Utc.with_ymd_and_hms(2026, 11, 26, 10, 1, 2).unwrap()
        );
    }

    #[test]
    fn december_line_in_january_is_last_year() {
        let now = Utc.with_ymd_and_hms(2027, 1, 1, 0, 5, 0).unwrap();
        let m = parse_line("<13>Dec 31 23:59:00 h app: hi", now).unwrap();
        assert_eq!(m.time.unwrap().year(), 2026);
    }

    /// Regression: the address was read after the first ` from `, which can
    /// be part of the user name, so a client without an account chose the
    /// address on its failed logins.
    #[test]
    fn a_user_name_cannot_forge_the_source_address() {
        let login = |msg: &str| {
            let (status, user, ip) = sshd_login(msg).expect(msg);
            (status, user.unwrap_or_default(), ip.unwrap_or_default())
        };
        let real = "from 203.0.113.5 port 4242 ssh2";
        for name in [
            "x from 8.8.8.8",
            "x from 8.8.8.8 port 1",
            "x from 8.8.8.8 port 1 ssh2",
            "x from 8.8.8.8 port 1 ssh2: ED25519 SHA256:aaaa",
            "root from 8.8.8.8 port 1 ssh2 [preauth]",
            "x from",
            "x from from",
            "x from 8.8.8.8 port 1 ssh2: from",
            "",
        ] {
            for end in ["", " [preauth]"] {
                assert_eq!(
                    login(&format!(
                        "Failed password for invalid user {name} {real}{end}"
                    )),
                    ("Failure", name.to_string(), "203.0.113.5".to_string()),
                );
            }
        }
        // Key details follow the address. One place: it is sshd's.
        let key = "ED25519 SHA256:aaaa";
        assert_eq!(
            login(&format!("Accepted publickey for bob {real}: {key}")),
            ("Success", "bob".into(), "203.0.113.5".into())
        );
        // A name or a certificate id that copies it: no address is better
        // than the client's choice.
        for msg in [
            format!(
                "Failed publickey for invalid user x from 8.8.8.8 port 1 ssh2: k {real}: {key}"
            ),
            format!(
                "Failed publickey for root {real}: {key} ID x from 8.8.8.8 port 1 ssh2: (serial 0) CA {key}"
            ),
        ] {
            assert_eq!(login(&msg), ("Failure", String::new(), String::new()));
        }
    }

    #[test]
    fn ssh_source_addresses_are_addresses() {
        let ip = |addr: &str| {
            sshd_login(&format!("Failed password for bob from {addr} port 22 ssh2"))
                .map(|(_, user, ip)| (user.unwrap(), ip))
        };
        for a in ["10.0.0.1", "2001:db8::7", "::ffff:10.0.0.1", "fe80::1%eth0"] {
            assert_eq!(ip(a), Some(("bob".into(), Some(a.into()))), "{a}");
        }
        assert_eq!(ip("UNKNOWN"), Some(("bob".into(), None)));
        assert_eq!(ip("attacker.example"), None);
        assert_eq!(sshd_login("Failed to open key file for bob"), None);
        assert_eq!(
            sshd_login("Failed password for bob from 10.0.0.1 port 99999 ssh2"),
            None
        );
    }

    #[test]
    fn sshd_login_becomes_authentication() {
        let ev = SyslogParser
            .parse("syslog", "<38>Nov 26 10:01:02 web1 sshd[123]: Failed password for invalid user admin from 203.0.113.5 port 4242 ssh2")
            .unwrap();
        let e = &ev[0];
        assert_eq!(e.class_uid, ocsf::class::AUTHENTICATION);
        assert_eq!(e.status.as_deref(), Some("Failure"));
        assert_eq!(e.actor_user_name.as_deref(), Some("admin"));
        assert_eq!(e.src_endpoint_ip.as_deref(), Some("203.0.113.5"));
    }

    /// Regression: OpenSSH 9.8 and later log logins as `sshd-session`, and
    /// those events had no user, address or status.
    #[test]
    fn logins_of_newer_openssh_become_authentication() {
        for app in ["sshd", "sshd-session", "sshd-auth"] {
            for line in [
                format!(
                    "<38>Nov 26 10:01:02 web1 {app}[123]: Accepted publickey for bob from 2001:db8::7 port 4242 ssh2: ED25519 SHA256:aaaa"
                ),
                format!(
                    "<38>1 2026-11-26T10:01:02Z web1 {app} 123 - - Accepted publickey for bob from 2001:db8::7 port 4242 ssh2: ED25519 SHA256:aaaa"
                ),
            ] {
                let e = SyslogParser.parse("syslog", &line).unwrap().remove(0);
                assert_eq!(e.class_uid, ocsf::class::AUTHENTICATION, "{line}");
                assert_eq!(e.status.as_deref(), Some("Success"));
                assert_eq!(e.actor_user_name.as_deref(), Some("bob"));
                assert_eq!(e.src_endpoint_ip.as_deref(), Some("2001:db8::7"));
                assert_eq!(e.product_name.as_deref(), Some(app));
            }
        }
        // Another program that prints the same words is not a login.
        let e = SyslogParser
            .parse("syslog", "<38>Nov 26 10:01:02 web1 sshd-lookalike[1]: Accepted password for bob from 10.0.0.9 port 1 ssh2")
            .unwrap()
            .remove(0);
        assert_eq!(e.class_uid, ocsf::class::BASE_EVENT);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse_line("hello", Utc::now()).is_err());
        assert!(parse_line("<999>x", Utc::now()).is_err());
    }
}
