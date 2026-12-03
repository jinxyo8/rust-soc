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

use crate::detections::detection_sql;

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
    /// After firing, a rule holds back further notices this long.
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
    300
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
    let low = v.to_lowercase();
    let anywhere = |cols: &[&str]| {
        cols.iter()
            .map(|c| format!("lower({c}) LIKE {} ESCAPE '\\'", contains(&low)))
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
            let ip = lit(&ip.to_string());
            format!("src_endpoint_ip = {ip} OR dst_endpoint_ip = {ip}")
        }
        DecoyKind::User => format!("lower(actor_user_name) = {}", lit(&low)),
        DecoyKind::Host => {
            if !low
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
                || !low.contains(|c: char| c.is_ascii_alphabetic())
            {
                bail!("decoy {}: {v} is not a host or DNS name", d.name);
            }
            format!(
                "lower(device_hostname) = {} OR {}",
                lit(&low),
                anywhere(&["raw_data", "http_request_url"])
            )
        }
    })
}

/// The alert rules for `cfg`. `default_channels` are `[detections]`'s.
/// A bad decoy is an error: a decoy that silently never fires is worse
/// than a server that does not start.
pub fn rules(cfg: &DecoysConfig, default_channels: &[String]) -> anyhow::Result<Vec<ManagedRule>> {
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
        if !values.insert((d.kind, d.value.trim().to_lowercase())) {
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
            sql: detection_sql(&cond),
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
            "src_endpoint_ip = '10.0.9.9' OR dst_endpoint_ip = '10.0.9.9'"
        );
        let c = condition(&d("u", DecoyKind::User, "Svc_Backup")).unwrap();
        assert_eq!(c, "lower(actor_user_name) = 'svc_backup'");
        let c = condition(&d("h", DecoyKind::Host, "Vault-Old.corp.example")).unwrap();
        assert!(
            c.starts_with("lower(device_hostname) = 'vault-old.corp.example' OR "),
            "{c}"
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
            let e = rules(&cfg(items), &[]).unwrap_err().to_string();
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
        let a = rules(&cfg, &["oncall".into()]).unwrap();
        let b = rules(&cfg, &["oncall".into()]).unwrap();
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
