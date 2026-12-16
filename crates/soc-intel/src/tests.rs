use super::*;
use crate::matcher::{FieldKind, label};
use crate::parse::{csv, misp, parse, plain, stix};
use chrono::TimeZone;

fn feed(name: &str, format: Format) -> FeedConfig {
    FeedConfig {
        name: name.into(),
        url: None,
        path: Some("/tmp/x".into()),
        format,
        kind: None,
        column: None,
        key_env: None,
        key_header: "Authorization".into(),
        body: None,
        refresh_secs: 3600,
        expire_after_days: 7,
        description: None,
        max_indicators: 1000,
        enabled: true,
        to_ids_only: true,
    }
}

#[test]
fn values_are_normalized_and_guessed() {
    let n = |k, v| normalize(k, v);
    assert_eq!(n(None, " 1.2.3.4 "), Some((Kind::Ip, "1.2.3.4".into())));
    assert_eq!(n(None, "1.2.3.4:443"), Some((Kind::Ip, "1.2.3.4".into())));
    assert_eq!(n(None, "10.1.2.3/8"), Some((Kind::Ip, "10.0.0.0/8".into())));
    assert_eq!(n(None, "10.1.2.3/32"), Some((Kind::Ip, "10.1.2.3".into())));
    assert_eq!(
        n(None, "2001:DB8::1"),
        Some((Kind::Ip, "2001:db8::1".into()))
    );
    assert_eq!(
        n(None, "Evil[.]COM."),
        Some((Kind::Domain, "evil.com".into()))
    );
    assert_eq!(
        n(None, "*.bad.example"),
        Some((Kind::Domain, "bad.example".into()))
    );
    assert_eq!(
        n(None, "hxxp://Evil.COM:80/x.exe#frag"),
        Some((Kind::Url, "http://evil.com/x.exe".into()))
    );
    assert_eq!(
        n(None, "https://evil.com:8443?a=1"),
        Some((Kind::Url, "https://evil.com:8443/?a=1".into()))
    );
    let md5 = "D41D8CD98F00B204E9800998ECF8427E";
    assert_eq!(n(None, md5), Some((Kind::Hash, md5.to_lowercase())));
    assert_eq!(n(None, "localhost"), None);
    assert_eq!(n(Some(Kind::Ip), "evil.com"), None);
    assert_eq!(n(None, "not a value"), None);
}

#[test]
fn plain_and_csv_feeds_are_read() {
    let p = plain("# comment\n1.2.3.4\n\nevil.com  # a note\n;x\n???\n", None);
    assert_eq!(p.indicators.len(), 2);
    assert_eq!(p.skipped, 1);

    // The header is a comment, as several public feeds write it.
    let text =
        "# feed v1\n# first_seen,dst_ip,port\n\"2026-01-01\",\"5.6.7.8\",443\n2026-01-02,bad,80\n";
    let c = csv(text, Some("dst_ip"), None).unwrap();
    assert_eq!(c.indicators[0].value, "5.6.7.8");
    // "bad" has no dot: not a domain.
    assert_eq!(c.skipped, 1);
    let c = csv("ip,score\n9.9.9.9,10\n", Some("IP"), Some(Kind::Ip)).unwrap();
    assert_eq!(c.indicators.len(), 1);
    assert_eq!(c.skipped, 0);
    let c = csv("a,8.8.4.4\n", Some("2"), None).unwrap();
    assert_eq!(c.indicators[0].value, "8.8.4.4");
    assert!(csv("a,b\n", Some("nope"), None).is_err());
    assert!(csv("a,b\n", Some("0"), None).is_err());
}

#[test]
fn stix_patterns_give_indicators() {
    let bundle = r#"{"type":"bundle","objects":[
      {"type":"indicator","name":"C2 server","pattern_type":"stix",
       "pattern":"[ipv4-addr:value = '198.51.100.7'] OR [domain-name:value = 'c2.example']",
       "valid_until":"2030-01-01T00:00:00Z"},
      {"type":"indicator","pattern":"[file:hashes.'SHA-256' = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA']",
       "indicator_types":["malicious-activity"]},
      {"type":"indicator","pattern":"[url:value = 'http://x.example/a']","revoked":true},
      {"type":"indicator","pattern":"alert tcp any any","pattern_type":"snort"},
      {"type":"malware","name":"x"}
    ]}"#;
    let p = stix(bundle).unwrap();
    let values: Vec<&str> = p.indicators.iter().map(|i| i.value.as_str()).collect();
    assert_eq!(values, ["198.51.100.7", "c2.example", &"a".repeat(64)]);
    assert_eq!(p.indicators[0].note.as_deref(), Some("C2 server"));
    assert!(p.indicators[0].expires.is_some());
    assert_eq!(p.indicators[2].note.as_deref(), Some("malicious-activity"));
    assert_eq!(p.skipped, 2);
    assert!(stix("{}").is_err());
}

#[test]
fn misp_attributes_give_indicators() {
    let text = r#"{"response":{"Attribute":[
      {"type":"ip-dst|port","value":"203.0.113.9|8080","to_ids":true,"Event":{"info":"Phishing kit"}},
      {"type":"domain|ip","value":"bad.example|203.0.113.10","to_ids":"1"},
      {"type":"filename|md5","value":"x.exe|d41d8cd98f00b204e9800998ecf8427e","to_ids":true},
      {"type":"url","value":"https://bad.example/login","to_ids":false},
      {"type":"comment","value":"hello","to_ids":true}
    ]}}"#;
    let p = misp(text, true).unwrap();
    let values: Vec<&str> = p.indicators.iter().map(|i| i.value.as_str()).collect();
    assert_eq!(
        values,
        [
            "203.0.113.9",
            "bad.example",
            "203.0.113.10",
            "d41d8cd98f00b204e9800998ecf8427e"
        ]
    );
    assert_eq!(p.indicators[0].note.as_deref(), Some("Phishing kit"));
    assert_eq!(p.skipped, 1);
    assert_eq!(misp(text, false).unwrap().indicators.len(), 5);
}

#[test]
fn feeds_drop_repeats_and_respect_their_limit() {
    let mut f = feed("x", Format::Plain);
    f.description = Some("test feed".into());
    let p = parse(&f, "1.2.3.4\n1.2.3.4\n").unwrap();
    assert_eq!(p.indicators.len(), 1);
    assert_eq!(p.indicators[0].note.as_deref(), Some("test feed"));
    f.max_indicators = 1;
    assert!(parse(&f, "1.2.3.4\n5.6.7.8\n").is_err());
}

#[test]
fn feed_configs_are_checked() {
    let mut f = feed("good-1", Format::Plain);
    assert!(f.check().is_ok());
    f.name = "bad name".into();
    assert!(f.check().is_err());
    let mut f = feed("u", Format::Plain);
    f.path = None;
    f.url = Some("http://intel.example/list.txt?key=secret".into());
    assert!(f.check().is_ok());
    assert_eq!(f.source(), "http://intel.example/list.txt");
    f.key_env = Some("K".into());
    assert!(f.check().unwrap_err().contains("https"));
    f.url = Some("https://intel.example/list.txt".into());
    assert!(f.check().is_ok());
    f.refresh_secs = 60;
    assert!(f.check().is_err());
    let mut f = feed("c", Format::Plain);
    f.column = Some("ip".into());
    assert!(f.check().is_err());
    let cfg = IntelConfig {
        feeds: vec![feed("a", Format::Plain), feed("A", Format::Plain)],
        ..Default::default()
    };
    assert!(cfg.check().unwrap_err().contains("two feeds"));
}

fn ind(kind: Kind, value: &str) -> Indicator {
    Indicator {
        kind,
        value: value.into(),
        note: None,
        expires: None,
    }
}

#[test]
fn the_matcher_finds_addresses_ranges_domains_urls_and_hashes() {
    let now = Utc::now();
    let a = vec![
        ind(Kind::Ip, "198.51.100.7"),
        ind(Kind::Ip, "203.0.113.0/24"),
        ind(Kind::Domain, "evil.example"),
        ind(Kind::Url, "http://files.example/x.exe"),
        ind(Kind::Hash, "d41d8cd98f00b204e9800998ecf8427e"),
        Indicator {
            expires: Some(now - chrono::Duration::hours(1)),
            ..ind(Kind::Ip, "192.0.2.1")
        },
    ];
    let b = vec![Indicator {
        note: Some("botnet".into()),
        ..ind(Kind::Ip, "198.51.100.7")
    }];
    let m = Matcher::build([("a", a.as_slice()), ("b", b.as_slice())], now);
    assert_eq!(m.len(), 7 - 1);
    let hits = m.check(FieldKind::Ip, "198.51.100.7");
    assert_eq!(hits.len(), 2);
    assert_eq!(
        label(&hits),
        "198.51.100.7 (ip, a); 198.51.100.7 (ip, b: botnet)"
    );
    assert_eq!(
        m.check(FieldKind::Ip, "203.0.113.200")[0].indicator,
        "203.0.113.0/24"
    );
    assert!(m.check(FieldKind::Ip, "192.0.2.1").is_empty(), "expired");
    assert!(m.check(FieldKind::Ip, "junk").is_empty());
    assert_eq!(m.check(FieldKind::Domain, "A.B.Evil.Example.").len(), 1);
    assert!(m.check(FieldKind::Domain, "notevil.example").is_empty());
    assert!(m.check(FieldKind::Domain, "example").is_empty());
    // A URL matches as itself and by its host.
    assert_eq!(
        m.check(FieldKind::Url, "HTTP://files.example:80/x.exe")
            .len(),
        1
    );
    assert_eq!(
        m.check(FieldKind::Url, "https://cdn.evil.example/a")[0].kind,
        Kind::Domain
    );
    assert_eq!(
        m.check(FieldKind::Url, "http://203.0.113.5/a")[0].kind,
        Kind::Ip
    );
    assert!(m.check(FieldKind::Url, "/x.exe").is_empty());
    assert_eq!(
        m.check(FieldKind::Hash, "D41D8CD98F00B204E9800998ECF8427E")
            .len(),
        1
    );
    assert_eq!(m.check_any("evil[.]example").len(), 1);
    assert_eq!(m.check_any("203.0.113.0/24").len(), 1);
}

#[test]
fn the_store_keeps_copies_queues_new_indicators_and_expires_old_feeds() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = IntelConfig {
        feeds: vec![feed("f", Format::Plain), feed("off", Format::Plain)],
        ..Default::default()
    };
    let t0 = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();
    let s = IntelStore::open(Some(dir.path().into()), &cfg).unwrap();
    assert_eq!(s.due(t0, |_| None).len(), 2);
    s.update("f", Ok(plain("1.2.3.4\n5.6.7.8\n", None)), t0, None)
        .unwrap();
    s.update("off", Err("connection refused".into()), t0, None)
        .unwrap();
    assert_eq!(s.matcher(t0).len(), 2);
    let b = s.next_batch().unwrap();
    assert_eq!(b.indicators.len(), 2);
    s.finish_batch(b.id);
    assert!(s.next_batch().is_none());
    assert_eq!(s.due(t0, |_| None).len(), 0);
    assert!(s.request_refresh("f"));
    assert!(!s.request_refresh("nope"));
    assert_eq!(s.due(t0, |_| None).len(), 1);

    // Only the indicator the copy did not have is new.
    let t1 = t0 + chrono::Duration::hours(1);
    s.update("f", Ok(plain("1.2.3.4\n9.9.9.9\n", None)), t1, None)
        .unwrap();
    let b = s.next_batch().unwrap();
    assert_eq!(b.indicators, vec![ind(Kind::Ip, "9.9.9.9")]);
    assert_eq!(b.added_at, t1);
    assert!(s.check("5.6.7.8", t1).is_empty());
    assert_eq!(s.check("9.9.9.9", t1)[0].feed, "f");
    let st = s.status(t1);
    assert_eq!(st.indicators, 2);
    assert_eq!(st.pending_indicators, 1);
    assert_eq!(
        st.problems,
        ["threat-intel feed off has never been read: connection refused"]
    );

    // A restart keeps the copy and the queue.
    let s = IntelStore::open(Some(dir.path().into()), &cfg).unwrap();
    assert_eq!(s.matcher(t1).len(), 2);
    assert_eq!(s.next_batch().unwrap().indicators.len(), 1);

    // Failing keeps the copy until it is a week old.
    let t2 = t1 + chrono::Duration::hours(3);
    s.update("f", Err("HTTP 503".into()), t2, None).unwrap();
    assert_eq!(s.matcher(t2).len(), 2);
    assert!(
        s.status(t2).problems[0]
            .contains("feed f has not refreshed since 2026-12-01 01:00 UTC: HTTP 503")
    );
    let t3 = t1 + chrono::Duration::days(8);
    assert!(s.matcher(t3).is_empty());
    assert!(s.status(t3).problems[0].contains("no longer matched"));
}

#[test]
fn no_lookback_queues_nothing() {
    let cfg = IntelConfig {
        feeds: vec![feed("f", Format::Plain)],
        lookback_days: 0,
        ..Default::default()
    };
    let s = IntelStore::in_memory(&cfg);
    s.update("f", Ok(plain("1.2.3.4\n", None)), Utc::now(), None)
        .unwrap();
    assert!(s.next_batch().is_none());
}
