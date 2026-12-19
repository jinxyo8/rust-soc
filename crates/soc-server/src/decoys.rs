//! Decoys (honeytokens): values nobody has a reason to use, such as a fake
//! access key left in a config file, a fake admin account, an unused
//! address or a database table no program reads. Each one in `[decoys]`
//! becomes a managed alert rule that fires when any event, from any source,
//! names it. The rule is plain SQL, so the first alert never waits on a
//! model.

use std::collections::HashSet;
use std::net::IpAddr;

use anyhow::{Context, bail};
use serde::Deserialize;
use soc_detect::ManagedRule;
use soc_notify::Severity;

use crate::detections::COLUMNS;

/// Every decoy rule's origin starts with this.
pub const ORIGIN_PREFIX: &str = "decoy:";

/// Shorter text values would match ordinary log lines.
pub const MIN_TEXT_LEN: usize = 8;
pub const MAX_VALUE_LEN: usize = 256;
pub const MAX_DECOYS: usize = 500;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecoysConfig {
    /// Channels told when a decoy is touched; empty uses `[detections]`'s.
    #[serde(default)]
    pub channels: Vec<String>,
    #[serde(default = "default_severity")]
    pub severity: Severity,
    #[serde(default = "default_interval")]
    pub interval_secs: u64,
    /// After firing, a rule holds back further alerts this long (0: never).
    /// Alerts held back are not written to the history, so keep it 0
    /// unless a decoy is noisy.
    #[serde(default = "default_throttle")]
    pub throttle_secs: u64,
    /// The decoys (`[[decoys.items]]`).
    #[serde(default)]
    pub items: Vec<Decoy>,
}

impl Default for DecoysConfig {
    fn default() -> Self {
        Self {
            channels: Vec::new(),
            severity: default_severity(),
            interval_secs: default_interval(),
            throttle_secs: default_throttle(),
            items: Vec::new(),
        }
    }
}

fn default_severity() -> Severity {
    Severity::Critical
}

fn default_interval() -> u64 {
    60
}

fn default_throttle() -> u64 {
    // Every touch is written to the alert history: a second host touching
    // a decoy a minute after the first must not be folded away.
    0
}

/// One decoy.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decoy {
    /// Unique; names the rule and keeps its id stable.
    pub name: String,
    pub kind: DecoyKind,
    pub value: String,
    /// Where it is planted, for the analyst who gets the alert.
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DecoyKind {
    /// A credential, token, file path, table name or URL: found anywhere in
    /// an event's original record, message or URL.
    Text,
    /// An address nothing should talk to: an event's source or destination.
    Ip,
    /// An account nobody uses: an event's user.
    User,
    /// A host or DNS name nobody uses: an event's host, or anywhere in its
    /// original record (a DNS query) or URL.
    Host,
}

/// SQL string literal.
fn lit(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// `%value%` for `LIKE … ESCAPE '\'`.
fn contains(s: &str) -> String {
    let mut out = String::from("%");
    for c in s.chars() {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    lit(&out)
}

/// The SQL condition matching events that name `d`.
pub fn condition(d: &Decoy) -> anyhow::Result<String> {
    let v = d.value.trim();
    if v.is_empty() || v.chars().count() > MAX_VALUE_LEN || v.chars().any(char::is_control) {
        bail!(
            "decoy {}: value must be 1 to {MAX_VALUE_LEN} printable characters",
            d.name
        );
    }
    // `$window_start` in a value would be filled in by the scheduler.
    if v.contains('$') {
        bail!("decoy {}: a value may not contain $", d.name);
    }
    let low = v.to_lowercase();
    // In JSON records a value is stored escaped (`C:\\x` as `C:\\\\x`).
    let json = serde_json::to_string(&low).expect("a string serializes");
    let json = &json[1..json.len() - 1];
    let anywhere = |cols: &[&str]| {
        let mut forms = vec![low.as_str()];
        if json != low {
            forms.push(json);
        }
        cols.iter()
            .flat_map(|c| {
                forms
                    .iter()
                    .map(move |f| format!("lower({c}) LIKE {} ESCAPE '\\'", contains(f)))
            })
            .collect::<Vec<_>>()
            .join(" OR ")
    };
    Ok(match d.kind {
        DecoyKind::Text => {
            if v.chars().count() < MIN_TEXT_LEN {
                bail!(
                    "decoy {}: a text value needs at least {MIN_TEXT_LEN} characters, or it matches ordinary logs",
                    d.name
                );
            }
            anywhere(&["raw_data", "message", "http_request_url"])
        }
        DecoyKind::Ip => {
            let ip: IpAddr = v
                .parse()
                .with_context(|| format!("decoy {}: {v} is not an IP address", d.name))?;
            // Logs spell an IPv6 address in several ways.
            let mut forms = vec![ip.to_string()];
            if let IpAddr::V6(v6) = ip {
                let seg = v6.segments();
                forms.push(
                    seg.iter()
                        .map(|s| format!("{s:04x}"))
                        .collect::<Vec<_>>()
                        .join(":"),
                );
                forms.push(
                    seg.iter()
                        .map(|s| format!("{s:x}"))
                        .collect::<Vec<_>>()
                        .join(":"),
                );
            }
            forms.dedup();
            let list = forms.iter().map(|f| lit(f)).collect::<Vec<_>>().join(", ");
            format!("lower(src_endpoint_ip) IN ({list}) OR lower(dst_endpoint_ip) IN ({list})")
        }
        // The event's user, or the account an audit record names
        // (`acct`, the target of a login attempt).
        DecoyKind::User => {
            let acct = serde_json::to_string(&low).expect("a string serializes");
            format!(
                "lower(actor_user_name) = {} OR lower(raw_data) LIKE {} ESCAPE '\\'",
                lit(&low),
                contains(&format!("\"acct\":{acct}"))
            )
        }
        DecoyKind::Host => {
            if !low
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                || !low.contains(|c: char| c.is_ascii_alphabetic())
            {
                bail!("decoy {}: {v} is not a host or DNS name", d.name);
            }
            // Whole labels only: `vault-old.corp.example` is not part of
            // `vault-old.corp.example.test` or `old-vault-old.corp.example`.
            let re = format!(
                "(^|[^a-z0-9_.-]){}\\.?($|[^a-z0-9_.-]|\\.[^a-z0-9_-])",
                low.replace('.', "\\.")
            );
            format!(
                "lower(device_hostname) = {} OR lower(device_hostname) = {} \
                 OR regexp_like(lower(raw_data), {re}) OR regexp_like(lower(http_request_url), {re})",
                lit(&low),
                lit(&format!("{low}.")),
                re = lit(&re),
            )
        }
    })
}

/// The alert rules for `cfg`. `default_channels` are `[detections]`'s.
/// A bad decoy is an error: a decoy that silently never fires is worse
/// than a server that does not start.
/// `max_range_days` is the query time limit: each run looks that far back
/// by event time, so the rule passes the query checks whatever the limit.
pub fn rules(
    cfg: &DecoysConfig,
    default_channels: &[String],
    max_range_days: u64,
) -> anyhow::Result<Vec<ManagedRule>> {
    if cfg.items.len() > MAX_DECOYS {
        bail!("at most {MAX_DECOYS} decoys");
    }
    let mut names = HashSet::new();
    let mut values = HashSet::new();
    let mut out = Vec::new();
    for d in &cfg.items {
        let name = d.name.trim();
        if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
            bail!("a decoy needs a name of 1 to 100 printable characters");
        }
        if !names.insert(name.to_lowercase()) {
            bail!("two decoys are named {name}");
        }
        let key = match d.kind {
            DecoyKind::Ip => d
                .value
                .trim()
                .parse::<IpAddr>()
                .map(|ip| ip.to_string())
                .unwrap_or_else(|_| d.value.trim().to_lowercase()),
            _ => d.value.trim().to_lowercase(),
        };
        if !values.insert((d.kind, key)) {
            bail!("decoy {name} repeats another decoy's value");
        }
        let cond = condition(d)?;
        let origin = format!("{ORIGIN_PREFIX}{name}");
        let kind = match d.kind {
            DecoyKind::Text => "text",
            DecoyKind::Ip => "address / 位址",
            DecoyKind::User => "account / 帳號",
            DecoyKind::Host => "host / 主機",
        };
        let mut description = format!(
            "Decoy ({kind}). Nobody has a reason to use it, so any event that names it is an intruder, \
             a leaked copy, or a test. 誘餌：沒有人有理由使用它，任何提及它的事件都代表入侵者、外洩副本或測試。"
        );
        if let Some(n) = d.note.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
            description.push_str("\n\nPlanted / 放置位置: ");
            description.push_str(&n.chars().take(500).collect::<String>());
        }
        out.push(ManagedRule {
            id: uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, origin.as_bytes()).to_string(),
            origin,
            name: format!("Decoy touched / 誘餌被觸碰: {name}"),
            description: Some(description),
            sql: format!(
                "SELECT {COLUMNS} FROM events WHERE time > now() - INTERVAL '{days} days' \
                 AND received_time >= $window_start AND received_time < $window_end AND ({cond})",
                days = max_range_days.max(1),
            ),
            severity: cfg.severity,
            interval_secs: cfg.interval_secs,
            channels: if cfg.channels.is_empty() {
                default_channels.to_vec()
            } else {
                cfg.channels.clone()
            },
            throttle_secs: cfg.throttle_secs,
            enabled_when_new: true,
            correlation: None,
            group_by: None,
            attack: Vec::new(),
            tags: vec!["decoy".into()],
            source_types: Vec::new(),
            mode: soc_detect::RuleMode::Live,
            new_terms: None,
        });
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(name: &str, kind: DecoyKind, value: &str) -> Decoy {
        Decoy {
            name: name.into(),
            kind,
            value: value.into(),
            note: None,
        }
    }

    #[test]
    fn each_kind_matches_its_columns() {
        let c = condition(&d("k", DecoyKind::Text, "AKIA2E0A8F3B244C9986")).unwrap();
        assert!(
            c.contains("lower(raw_data) LIKE '%akia2e0a8f3b244c9986%'"),
            "{c}"
        );
        assert!(c.contains("lower(message)") && c.contains("lower(http_request_url)"));
        let c = condition(&d("i", DecoyKind::Ip, " 10.0.9.9 ")).unwrap();
        assert_eq!(
            c,
            "lower(src_endpoint_ip) IN ('10.0.9.9') OR lower(dst_endpoint_ip) IN ('10.0.9.9')"
        );
        // Every spelling of an IPv6 address.
        let c = condition(&d("i6", DecoyKind::Ip, "2001:DB8::9")).unwrap();
        assert!(
            c.contains("'2001:db8::9'")
                && c.contains("'2001:0db8:0000:0000:0000:0000:0000:0009'")
                && c.contains("'2001:db8:0:0:0:0:0:9'"),
            "{c}"
        );
        let c = condition(&d("u", DecoyKind::User, "Svc_Backup")).unwrap();
        assert!(
            c.starts_with("lower(actor_user_name) = 'svc_backup' OR "),
            "{c}"
        );
        assert!(c.contains(r#"'%"acct":"svc\_backup"%'"#), "{c}");
        let c = condition(&d("h", DecoyKind::Host, "Vault-Old.corp.example")).unwrap();
        assert!(
            c.starts_with("lower(device_hostname) = 'vault-old.corp.example' OR "),
            "{c}"
        );
    }

    #[test]
    fn host_decoys_match_whole_names_only() {
        let c = condition(&d("h", DecoyKind::Host, "vault-old.corp.example")).unwrap();
        // The pattern inside regexp_like(lower(raw_data), '...').
        let start = c.find("regexp_like(lower(raw_data), '").unwrap() + 30;
        let end = start + c[start..].find("')").unwrap();
        let re = regex::Regex::new(&c[start..end].replace("''", "'")).unwrap();
        for (text, want) in [
            (r#"{"query":"vault-old.corp.example"}"#, true),
            (r#"{"query":"vault-old.corp.example."}"#, true),
            ("get https://vault-old.corp.example/x", true),
            (r#"{"query":"vault-old.corp.example.test"}"#, false),
            (r#"{"query":"old-vault-old.corp.example"}"#, false),
            (r#"{"query":"vault-old.corp.examples"}"#, false),
        ] {
            assert_eq!(re.is_match(text), want, "{text}");
        }
    }

    #[test]
    fn json_escaped_and_dollar_values() {
        let c = condition(&d("p", DecoyKind::Text, r"C:\Backup\keys.txt")).unwrap();
        // As written, and as a JSON record stores it.
        assert!(c.contains(r"'%c:\\backup\\keys.txt%'"), "{c}");
        assert!(c.contains(r"'%c:\\\\backup\\\\keys.txt%'"), "{c}");
        let e = condition(&d("w", DecoyKind::User, "$window_start"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("may not contain $"), "{e}");
        // Two spellings of one address are one decoy.
        let cfg = DecoysConfig {
            items: vec![
                d("a", DecoyKind::Ip, "2001:db8::9"),
                d("b", DecoyKind::Ip, "2001:0db8:0:0::9"),
            ],
            ..Default::default()
        };
        assert!(
            rules(&cfg, &[], 30)
                .unwrap_err()
                .to_string()
                .contains("repeats")
        );
    }

    #[test]
    fn values_are_escaped_for_sql_and_like() {
        let c = condition(&d("t", DecoyKind::Text, "it's_100%\\x")).unwrap();
        assert!(c.contains(r"'%it''s\_100\%\\x%'"), "{c}");
    }

    #[test]
    fn bad_decoys_stop_the_server() {
        let cfg = |items| DecoysConfig {
            items,
            ..Default::default()
        };
        for (items, want) in [
            (vec![d("t", DecoyKind::Text, "short")], "at least 8"),
            (vec![d("i", DecoyKind::Ip, "10.0.9")], "not an IP"),
            (vec![d("h", DecoyKind::Host, "a b")], "not a host"),
            (vec![d("h", DecoyKind::Host, "10.0.0.1")], "not a host"),
            (vec![d("t", DecoyKind::Text, "line\nbreak!")], "printable"),
            (
                vec![
                    d("a", DecoyKind::User, "ghost"),
                    d("A", DecoyKind::User, "ghost2"),
                ],
                "two decoys",
            ),
            (
                vec![
                    d("a", DecoyKind::User, "ghost"),
                    d("b", DecoyKind::User, "Ghost"),
                ],
                "repeats",
            ),
        ] {
            let e = rules(&cfg(items), &[], 30).unwrap_err().to_string();
            assert!(e.contains(want), "{e}");
        }
    }

    #[test]
    fn rules_are_stable_and_use_the_detection_channels_by_default() {
        let cfg = DecoysConfig {
            items: vec![Decoy {
                note: Some("in /srv/app/.env on web01".into()),
                ..d("aws key", DecoyKind::Text, "AKIA2E0A8F3B244C9986")
            }],
            ..Default::default()
        };
        let a = rules(&cfg, &["oncall".into()], 30).unwrap();
        let b = rules(&cfg, &["oncall".into()], 30).unwrap();
        assert_eq!(a[0].id, b[0].id);
        assert_eq!(a[0].origin, "decoy:aws key");
        assert_eq!(a[0].channels, vec!["oncall"]);
        assert_eq!(a[0].severity, Severity::Critical);
        assert!(a[0].sql.contains("$window_start"));
        assert!(
            a[0].description
                .as_deref()
                .unwrap()
                .contains("/srv/app/.env")
        );
    }
}
