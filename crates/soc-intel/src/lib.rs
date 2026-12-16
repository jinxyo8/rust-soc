//! Threat-intel feeds (ADR 0034): indicators of compromise that someone
//! else collects (bad addresses, domains, URLs and file hashes), read from
//! a URL or a file, kept up to date, and matched against events.
//!
//! - [`parse`] reads the feed formats: plain lists, CSV, STIX 2.1 and MISP.
//! - [`Matcher`] answers whether a value seen in an event is a known
//!   indicator, and which feeds say so.
//! - [`IntelStore`] keeps each feed's last good copy on disk, drops feeds
//!   that stopped refreshing, and queues new indicators for a look-back
//!   over older events.
//!
//! Fetching and the detection rules live in the server; this crate has no
//! network code, so its parsing and matching are tested without one.

pub mod matcher;
pub mod parse;
pub mod store;

use std::net::IpAddr;
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use soc_notify::Severity;
use soc_schema::cidr::Cidr;

pub use matcher::{Hit, Matcher};
pub use store::{Batch, FeedStatus, IntelStore, Status};

/// What an indicator names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// An address or a range (`10.0.0.0/8`).
    Ip,
    Domain,
    Url,
    /// MD5, SHA-1, SHA-256 or SHA-512, as lower-case hex.
    Hash,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Ip => "ip",
            Kind::Domain => "domain",
            Kind::Url => "url",
            Kind::Hash => "hash",
        }
    }
}

/// One indicator, normalized so equal indicators compare equal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Indicator {
    pub kind: Kind,
    pub value: String,
    /// What the feed says about it (a threat name, tags), shown in alerts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// After this it is no longer used (STIX `valid_until`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<DateTime<Utc>>,
}

impl Indicator {
    pub fn key(&self) -> (Kind, &str) {
        (self.kind, &self.value)
    }
}

/// Longest note kept per indicator.
pub const MAX_NOTE: usize = 200;

pub(crate) fn note(text: &str) -> Option<String> {
    let t: String = text
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(MAX_NOTE)
        .collect();
    (!t.is_empty()).then_some(t)
}

/// Undoes common defanging (`hxxp://`, `evil[.]com`) and trims quotes.
fn refang(raw: &str) -> String {
    let t = raw.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    let mut t = t
        .replace("[.]", ".")
        .replace("(.)", ".")
        .replace("[:]", ":")
        .replace("[://]", "://");
    for (from, to) in [("hxxps://", "https://"), ("hxxp://", "http://")] {
        if t.len() >= from.len() && t[..from.len()].eq_ignore_ascii_case(from) {
            t = format!("{to}{}", &t[from.len()..]);
        }
    }
    t
}

/// A normalized indicator value of `kind`, or of the kind it looks like
/// when `kind` is `None`; `None` for text that is none of them.
pub fn normalize(kind: Option<Kind>, raw: &str) -> Option<(Kind, String)> {
    let t = refang(raw);
    if t.is_empty() {
        return None;
    }
    let kind = kind.unwrap_or_else(|| guess(&t));
    let value = match kind {
        Kind::Ip => ip(&t)?,
        Kind::Domain => domain(&t)?,
        Kind::Url => url_parts(&t)?.0,
        Kind::Hash => hash(&t)?,
    };
    Some((kind, value))
}

fn guess(t: &str) -> Kind {
    if t.contains("://") {
        Kind::Url
    } else if ip(t).is_some() {
        Kind::Ip
    } else if hash(t).is_some() {
        Kind::Hash
    } else {
        Kind::Domain
    }
}

/// An address (`1.2.3.4`, also `1.2.3.4:443`) or a range, as text: a range
/// of one address is written as the address.
fn ip(t: &str) -> Option<String> {
    let t = match t.split_once(':') {
        // IPv4 with a port; IPv6 has more than one colon.
        Some((a, p)) if !p.contains(':') && p.parse::<u16>().is_ok() => a,
        _ => t,
    };
    let t = t.trim_start_matches('[').trim_end_matches(']');
    if !t.contains('/') {
        return t.parse::<IpAddr>().ok().map(|a| a.to_string());
    }
    let c = Cidr::parse(t).ok()?;
    Some(match c {
        Cidr::V4(a, 32) => a.to_string(),
        Cidr::V6(a, 128) => a.to_string(),
        c => c.to_string(),
    })
}

/// A domain name, lower case, without a trailing dot or a leading `*.`.
pub fn domain(t: &str) -> Option<String> {
    let d = t
        .trim()
        .trim_end_matches('.')
        .trim_start_matches("*.")
        .to_ascii_lowercase();
    let ok = d.len() <= 253
        && d.contains('.')
        && !d.starts_with('.')
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
        && d.parse::<IpAddr>().is_err();
    ok.then_some(d)
}

fn hash(t: &str) -> Option<String> {
    let ok = matches!(t.len(), 32 | 40 | 64 | 128) && t.chars().all(|c| c.is_ascii_hexdigit());
    ok.then(|| t.to_ascii_lowercase())
}

/// A URL normalized for comparison (scheme and host in lower case, no
/// default port, no fragment, `/` for an empty path), and its host. `None`
/// for text without a scheme and a host.
pub fn url_parts(t: &str) -> Option<(String, String)> {
    let t = t.trim();
    let (scheme, rest) = t.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme.is_empty()
        || !scheme
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '+')
    {
        return None;
    }
    let rest = rest.split('#').next().unwrap_or("");
    let cut = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(cut);
    // Leave out any user:password@.
    let hostport = authority.rsplit('@').next().unwrap_or(authority);
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p))
            if !p.is_empty() && p.chars().all(|c| c.is_ascii_digit()) && !h.ends_with(':') =>
        {
            (h, Some(p))
        }
        _ => (hostport, None),
    };
    let host = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let port = match (scheme.as_str(), port) {
        ("http", Some("80")) | ("https", Some("443")) | (_, None) => String::new(),
        (_, Some(p)) => format!(":{p}"),
    };
    let shown_host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.clone()
    };
    let path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_string()
    };
    Some((format!("{scheme}://{shown_host}{port}{path}"), host))
}

/// How a feed is written.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    /// One indicator per line; `#` starts a comment.
    #[default]
    Plain,
    /// Comma-separated; `column` picks the indicator.
    Csv,
    /// A STIX 2.1 bundle (or a TAXII 2.1 envelope) of `indicator` objects.
    Stix,
    /// A MISP `attributes/restSearch` JSON answer.
    Misp,
}

/// One feed, `[[intel.feeds]]` in the config.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FeedConfig {
    /// Names the feed in alerts, health and the API.
    pub name: String,
    /// Where to download it (http or https).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    /// Or a file on this machine, read again when it changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    #[serde(default)]
    pub format: Format,
    /// What the values are; guessed per value when not set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<Kind>,
    /// CSV: the column with the indicator, by header name or number
    /// (from 1). The first column when not set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub column: Option<String>,
    /// The secret (stored, or an environment variable) sent in
    /// `key_header`; sent over https only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_env: Option<String>,
    #[serde(default = "default_key_header")]
    pub key_header: String,
    /// Sent as a JSON POST body (MISP restSearch); a GET when not set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
    #[serde(default = "default_refresh")]
    pub refresh_secs: u64,
    /// A feed that has not refreshed for this long is no longer matched:
    /// old indicators cause false alerts.
    #[serde(default = "default_expire")]
    pub expire_after_days: u64,
    /// Shown with each match when the feed gives no note of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default = "default_max_indicators")]
    pub max_indicators: usize,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// MISP: only attributes marked `to_ids`.
    #[serde(default = "default_true")]
    pub to_ids_only: bool,
}

fn default_key_header() -> String {
    "Authorization".into()
}
fn default_refresh() -> u64 {
    3600
}
fn default_expire() -> u64 {
    7
}
fn default_max_indicators() -> usize {
    1_000_000
}
fn default_true() -> bool {
    true
}

/// The shortest refresh of a downloaded feed; feeds ask clients not to
/// fetch more often.
pub const MIN_REFRESH_SECS: u64 = 300;
/// The shortest refresh of a file feed (how often it is checked).
pub const MIN_FILE_REFRESH_SECS: u64 = 30;

impl FeedConfig {
    /// Why the feed cannot be used, if it cannot.
    pub fn check(&self) -> Result<(), String> {
        check_name(&self.name)?;
        let name = &self.name;
        match (&self.url, &self.path) {
            (Some(_), Some(_)) | (None, None) => {
                return Err(format!("feed {name}: give either url or path"));
            }
            (Some(u), None) => {
                let lower = u.to_ascii_lowercase();
                let https = lower.starts_with("https://");
                if !https && !lower.starts_with("http://") {
                    return Err(format!(
                        "feed {name}: the url must start with https:// or http://"
                    ));
                }
                if self.key_env.is_some() && !https {
                    return Err(format!("feed {name}: a key is only sent over https"));
                }
                if self.refresh_secs < MIN_REFRESH_SECS {
                    return Err(format!(
                        "feed {name}: refresh_secs is at least {MIN_REFRESH_SECS} for a download"
                    ));
                }
            }
            (None, Some(_)) => {
                if self.refresh_secs < MIN_FILE_REFRESH_SECS {
                    return Err(format!(
                        "feed {name}: refresh_secs is at least {MIN_FILE_REFRESH_SECS}"
                    ));
                }
            }
        }
        if self.key_header.trim().is_empty()
            || !self
                .key_header
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        {
            return Err(format!("feed {name}: key_header is not a header name"));
        }
        if self.column.is_some() && self.format != Format::Csv {
            return Err(format!("feed {name}: column is for format = \"csv\""));
        }
        if self.body.is_some() && self.url.is_none() {
            return Err(format!("feed {name}: body is for a url"));
        }
        if self.expire_after_days == 0 {
            return Err(format!("feed {name}: expire_after_days is at least 1"));
        }
        if self.max_indicators == 0 {
            return Err(format!("feed {name}: max_indicators is at least 1"));
        }
        Ok(())
    }

    /// Where it comes from, without any query string (which may hold a key).
    pub fn source(&self) -> String {
        match (&self.url, &self.path) {
            (Some(u), _) => u.split(['?', '#']).next().unwrap_or(u).to_string(),
            (None, Some(p)) => p.display().to_string(),
            _ => String::new(),
        }
    }
}

/// Feed names: letters, digits, `-` and `_`, 1 to 64.
pub fn check_name(name: &str) -> Result<(), String> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
    if ok {
        Ok(())
    } else {
        Err(format!(
            "feed name {name:?}: use 1 to 64 letters, digits, - and _"
        ))
    }
}

/// `[intel]` in the config.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntelConfig {
    #[serde(default)]
    pub feeds: Vec<FeedConfig>,
    /// The severity of intel alerts.
    #[serde(default = "default_severity")]
    pub severity: Severity,
    /// How often new events are matched.
    #[serde(default = "default_interval")]
    pub interval_secs: u64,
    /// Channels told; empty uses `[detections]`'s.
    #[serde(default)]
    pub channels: Vec<String>,
    /// New indicators are also looked for in this many days before they
    /// arrived; 0 turns the look-back off.
    #[serde(default = "default_lookback")]
    pub lookback_days: u64,
    /// JSON fields of the raw event that hold file hashes.
    #[serde(default = "default_hash_fields")]
    pub hash_fields: Vec<String>,
    /// JSON fields of the raw event that hold domain names (DNS queries).
    #[serde(default = "default_domain_fields")]
    pub domain_fields: Vec<String>,
    /// The most different values of one field read for one match; past it
    /// the rest are not matched and health says so.
    #[serde(default = "default_max_distinct")]
    pub max_distinct: usize,
}

impl Default for IntelConfig {
    fn default() -> Self {
        Self {
            feeds: Vec::new(),
            severity: default_severity(),
            interval_secs: default_interval(),
            channels: Vec::new(),
            lookback_days: default_lookback(),
            hash_fields: default_hash_fields(),
            domain_fields: default_domain_fields(),
            max_distinct: default_max_distinct(),
        }
    }
}

fn default_severity() -> Severity {
    Severity::High
}
fn default_interval() -> u64 {
    300
}
fn default_lookback() -> u64 {
    7
}
fn default_max_distinct() -> usize {
    200_000
}
pub fn default_hash_fields() -> Vec<String> {
    [
        "file.hash.sha256",
        "file.hash.sha1",
        "file.hash.md5",
        "process.hash.sha256",
        "process.hash.md5",
        "hash.sha256",
        "hash.md5",
        "syscheck.sha256_after",
        "syscheck.md5_after",
    ]
    .map(String::from)
    .to_vec()
}
pub fn default_domain_fields() -> Vec<String> {
    ["dns.question.name", "url.domain", "destination.domain"]
        .map(String::from)
        .to_vec()
}

impl IntelConfig {
    pub fn check(&self) -> Result<(), String> {
        let mut seen = std::collections::HashSet::new();
        for f in &self.feeds {
            f.check()?;
            if !seen.insert(f.name.to_ascii_lowercase()) {
                return Err(format!("two feeds are named {}", f.name));
            }
        }
        for field in self.hash_fields.iter().chain(&self.domain_fields) {
            let ok = !field.is_empty()
                && field.len() <= 128
                && field
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-' | '@'));
            if !ok {
                return Err(format!("[intel] field {field:?} is not a JSON field path"));
            }
        }
        if self.max_distinct == 0 {
            return Err("[intel] max_distinct is at least 1".into());
        }
        Ok(())
    }

    pub fn enabled_feeds(&self) -> impl Iterator<Item = &FeedConfig> {
        self.feeds.iter().filter(|f| f.enabled)
    }
}

#[cfg(test)]
mod tests;
