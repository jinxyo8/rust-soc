//! Read-only enrichment for playbooks (ADR 0044).
//!
//! An `enrich` step looks up the alert's IPs, domains and hashes (and users
//! and hosts, in the internal lists) with AbuseIPDB, VirusTotal, RDAP and
//! the inventory. It only reads, so it runs as soon as a run is proposed,
//! before anyone approves it: the analyst deciding sees what is known, and
//! `if` conditions on later steps can use it. Answers are cached
//! (`cache_hours`) and each provider has a per-minute budget; a lookup over
//! budget is reported as such, never queued. API keys come from the secret
//! store and never appear in a result or an error.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use soc_cases::Observable;

/// Providers an `enrich` step or condition may name.
pub const PROVIDERS: &[&str] = &["abuseipdb", "virustotal", "rdap", "lists"];

/// `[enrich]` in the server config.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrichConfig {
    pub abuseipdb: Option<KeyedProvider>,
    pub virustotal: Option<KeyedProvider>,
    pub rdap: Option<RdapProvider>,
    /// How long an answer is reused.
    #[serde(default = "default_cache_hours")]
    pub cache_hours: u64,
    /// Domain suffixes that are the organisation's own (`corp.example.com`):
    /// names under them are never sent to an outside provider. Reserved
    /// and private suffixes (`.internal`, `.local`, `.corp`, `.lan`,
    /// `.home.arpa`, ...) and one-label names are always kept inside.
    #[serde(default)]
    pub internal_domains: Vec<String>,
}

fn default_cache_hours() -> u64 {
    24
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyedProvider {
    /// Secret (store or environment variable) holding the API key.
    pub key_secret: String,
    /// Lookups per minute at most (free tiers: VirusTotal 4, AbuseIPDB
    /// about 700 a day).
    pub per_minute: Option<u32>,
    /// Another API address, for a proxy or a test.
    pub url: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RdapProvider {
    #[serde(default = "default_rdap")]
    pub url: String,
    pub per_minute: Option<u32>,
}

fn default_rdap() -> String {
    "https://rdap.org".into()
}

/// What one provider said about one value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub provider: String,
    pub kind: String,
    pub value: String,
    /// Whether the provider had something on it (reports, detections,
    /// a registration, a list entry).
    pub found: bool,
    /// AbuseIPDB confidence (0-100) or VirusTotal malicious verdicts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score: Option<f64>,
    pub summary: String,
    /// Short tags for the case's observables, such as `abuseipdb:85`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// Looks up a value in the internal lists and inventory: tags such as
/// `asset:critical` or `list:office_nets`.
pub type ListLookup = Arc<dyn Fn(&str, &str) -> Vec<String> + Send + Sync>;

/// Reads secrets by name.
pub type KeyLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

struct Budget {
    per_minute: u32,
    calls: VecDeque<Instant>,
}

impl Budget {
    fn take(&mut self) -> bool {
        let now = Instant::now();
        while self
            .calls
            .front()
            .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60))
        {
            self.calls.pop_front();
        }
        if self.calls.len() as u32 >= self.per_minute {
            return false;
        }
        self.calls.push_back(now);
        true
    }
}

/// Runs lookups with caching and budgets.
pub struct Enricher {
    cfg: EnrichConfig,
    keys: KeyLookup,
    lists: ListLookup,
    http: reqwest::Client,
    cache: Mutex<HashMap<(String, String), (Instant, Finding)>>,
    budgets: Mutex<BTreeMap<String, Budget>>,
}

impl Enricher {
    pub fn new(cfg: EnrichConfig, keys: KeyLookup, lists: ListLookup) -> Result<Self, String> {
        for (name, p) in [
            ("abuseipdb", &cfg.abuseipdb),
            ("virustotal", &cfg.virustotal),
        ] {
            if let Some(p) = p {
                if p.key_secret.trim().is_empty() {
                    return Err(format!("[enrich.{name}] key_secret is empty"));
                }
                if let Some(u) = &p.url
                    && !u.starts_with("https://")
                    && !u.starts_with("http://127.0.0.1")
                {
                    return Err(format!("[enrich.{name}] url must start with https://"));
                }
            }
        }
        if let Some(r) = &cfg.rdap
            && !r.url.starts_with("https://")
            && !r.url.starts_with("http://127.0.0.1")
        {
            return Err("[enrich.rdap] url must start with https://".into());
        }
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            // rdap.org sends each lookup to the registry that holds it.
            .redirect(reqwest::redirect::Policy::custom(|a| {
                if a.previous().len() >= 3 || a.url().scheme() != "https" {
                    a.stop()
                } else {
                    a.follow()
                }
            }))
            .user_agent(concat!("rust-soc/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| e.to_string())?;
        let mut budgets = BTreeMap::new();
        for (name, per) in [
            (
                "abuseipdb",
                cfg.abuseipdb.as_ref().map(|p| p.per_minute.unwrap_or(30)),
            ),
            (
                "virustotal",
                cfg.virustotal.as_ref().map(|p| p.per_minute.unwrap_or(4)),
            ),
            (
                "rdap",
                cfg.rdap.as_ref().map(|p| p.per_minute.unwrap_or(30)),
            ),
        ] {
            if let Some(per) = per {
                budgets.insert(
                    name.to_string(),
                    Budget {
                        per_minute: per.max(1),
                        calls: VecDeque::new(),
                    },
                );
            }
        }
        Ok(Self {
            cfg,
            keys,
            lists,
            http,
            cache: Mutex::default(),
            budgets: Mutex::new(budgets),
        })
    }

    /// The providers this server can ask: those configured, plus the lists.
    pub fn available(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.cfg.abuseipdb.is_some() {
            v.push("abuseipdb");
        }
        if self.cfg.virustotal.is_some() {
            v.push("virustotal");
        }
        if self.cfg.rdap.is_some() {
            v.push("rdap");
        }
        v.push("lists");
        v
    }

    /// Looks up each observable with each provider asked for (all available
    /// ones when `providers` is empty) that handles its kind.
    pub async fn enrich(&self, observables: &[Observable], providers: &[String]) -> Vec<Finding> {
        let mut out = Vec::new();
        let asked: Vec<&'static str> = self
            .available()
            .into_iter()
            .filter(|p| providers.is_empty() || providers.iter().any(|x| x == p))
            .collect();
        for o in observables.iter().take(50) {
            for p in &asked {
                if !handles(p, &o.kind, &o.value, &self.cfg.internal_domains) {
                    continue;
                }
                out.push(self.lookup(p, &o.kind, &o.value).await);
            }
        }
        out
    }

    async fn lookup(&self, provider: &str, kind: &str, value: &str) -> Finding {
        if provider == "lists" {
            let tags = (self.lists)(kind, value);
            return Finding {
                provider: provider.into(),
                kind: kind.into(),
                value: value.into(),
                found: !tags.is_empty(),
                score: None,
                summary: if tags.is_empty() {
                    "in no list".into()
                } else {
                    tags.join(", ")
                },
                tags,
            };
        }
        let key = (provider.to_string(), format!("{kind}:{value}"));
        let ttl = Duration::from_secs(self.cfg.cache_hours * 3600);
        if let Some((at, f)) = self.cache.lock().unwrap().get(&key)
            && at.elapsed() < ttl
        {
            return f.clone();
        }
        let blank = |summary: String| Finding {
            provider: provider.into(),
            kind: kind.into(),
            value: value.into(),
            found: false,
            score: None,
            summary,
            tags: vec![],
        };
        let allowed = self
            .budgets
            .lock()
            .unwrap()
            .get_mut(provider)
            .is_some_and(Budget::take);
        if !allowed {
            return blank(format!(
                "not looked up: over the {provider} per-minute budget"
            ));
        }
        let got = match provider {
            "abuseipdb" => self.abuseipdb(value).await,
            "virustotal" => self.virustotal(kind, value).await,
            "rdap" => self.rdap(kind, value).await,
            _ => Err("unknown provider".into()),
        };
        match got {
            Ok(mut f) => {
                f.provider = provider.into();
                f.kind = kind.into();
                f.value = value.into();
                self.cache
                    .lock()
                    .unwrap()
                    .insert(key, (Instant::now(), f.clone()));
                f
            }
            // Errors are not cached: the next run tries again.
            Err(e) => blank(format!("lookup failed: {e}")),
        }
    }

    fn key(&self, p: &KeyedProvider, name: &str) -> Result<String, String> {
        (self.keys)(&p.key_secret).ok_or_else(|| format!("the {name} key secret is not set"))
    }

    async fn get_json(
        &self,
        req: reqwest::RequestBuilder,
    ) -> Result<Option<serde_json::Value>, String> {
        let resp = req.send().await.map_err(|e| {
            if e.is_timeout() {
                "timed out".to_string()
            } else {
                "request failed".to_string()
            }
        })?;
        let status = resp.status();
        if status == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !status.is_success() {
            return Err(format!("answered {status}"));
        }
        resp.json()
            .await
            .map(Some)
            .map_err(|_| "answer was not JSON".into())
    }

    async fn abuseipdb(&self, ip: &str) -> Result<Finding, String> {
        let p = self.cfg.abuseipdb.as_ref().ok_or("not configured")?;
        let base = p.url.as_deref().unwrap_or("https://api.abuseipdb.com");
        let req = self
            .http
            .get(format!("{}/api/v2/check", base.trim_end_matches('/')))
            .query(&[("ipAddress", ip), ("maxAgeInDays", "90")])
            .header("Key", self.key(p, "AbuseIPDB")?)
            .header("Accept", "application/json");
        let v = self.get_json(req).await?.ok_or("not found")?;
        let d = &v["data"];
        let score = d["abuseConfidenceScore"].as_f64().unwrap_or(0.0);
        let reports = d["totalReports"].as_u64().unwrap_or(0);
        let mut summary = format!("confidence {score}%, {reports} reports in 90 days");
        for (k, label) in [
            ("countryCode", "country"),
            ("isp", "ISP"),
            ("usageType", "use"),
        ] {
            if let Some(x) = d[k].as_str().filter(|x| !x.is_empty()) {
                summary.push_str(&format!(", {label} {}", clean(x)));
            }
        }
        Ok(Finding {
            provider: String::new(),
            kind: String::new(),
            value: String::new(),
            found: reports > 0,
            score: Some(score),
            summary,
            tags: vec![format!("abuseipdb:{score}")],
        })
    }

    async fn virustotal(&self, kind: &str, value: &str) -> Result<Finding, String> {
        let p = self.cfg.virustotal.as_ref().ok_or("not configured")?;
        let base = p.url.as_deref().unwrap_or("https://www.virustotal.com");
        let path = match kind {
            "ip" => "ip_addresses",
            "domain" => "domains",
            "hash" => "files",
            _ => return Err("not a kind VirusTotal knows".into()),
        };
        let req = self
            .http
            .get(format!(
                "{}/api/v3/{path}/{value}",
                base.trim_end_matches('/')
            ))
            .header("x-apikey", self.key(p, "VirusTotal")?);
        let Some(v) = self.get_json(req).await? else {
            return Ok(Finding {
                provider: String::new(),
                kind: String::new(),
                value: String::new(),
                found: false,
                score: Some(0.0),
                summary: "VirusTotal has never seen it".into(),
                tags: vec![],
            });
        };
        let stats = &v["data"]["attributes"]["last_analysis_stats"];
        let malicious = stats["malicious"].as_f64().unwrap_or(0.0);
        let suspicious = stats["suspicious"].as_f64().unwrap_or(0.0);
        let total: f64 = stats
            .as_object()
            .map(|m| m.values().filter_map(|x| x.as_f64()).sum())
            .unwrap_or(0.0);
        Ok(Finding {
            provider: String::new(),
            kind: String::new(),
            value: String::new(),
            found: malicious + suspicious > 0.0,
            score: Some(malicious),
            summary: format!(
                "{malicious} of {total} engines say malicious, {suspicious} suspicious"
            ),
            tags: vec![format!("vt:{malicious}/{total}")],
        })
    }

    async fn rdap(&self, kind: &str, value: &str) -> Result<Finding, String> {
        let p = self.cfg.rdap.as_ref().ok_or("not configured")?;
        let path = match kind {
            "ip" => "ip",
            "domain" => "domain",
            _ => return Err("not a kind RDAP knows".into()),
        };
        let req = self
            .http
            .get(format!("{}/{path}/{value}", p.url.trim_end_matches('/')))
            .header("Accept", "application/rdap+json");
        let Some(v) = self.get_json(req).await? else {
            return Ok(Finding {
                provider: String::new(),
                kind: String::new(),
                value: String::new(),
                found: false,
                score: None,
                summary: "no registration found".into(),
                tags: vec![],
            });
        };
        let mut parts = Vec::new();
        for k in ["name", "handle", "country"] {
            if let Some(x) = v[k].as_str().filter(|x| !x.is_empty()) {
                parts.push(clean(x));
            }
        }
        let registered = v["events"].as_array().and_then(|evs| {
            evs.iter()
                .find(|e| e["eventAction"] == "registration")
                .and_then(|e| e["eventDate"].as_str())
                .map(|d| d.chars().take(10).collect::<String>())
        });
        let mut tags = Vec::new();
        if let Some(d) = &registered {
            parts.push(format!("registered {d}"));
            tags.push(format!("registered:{d}"));
        }
        if let Some(c) = v["country"].as_str().filter(|c| c.len() == 2) {
            tags.push(format!("country:{c}"));
        }
        Ok(Finding {
            provider: String::new(),
            kind: String::new(),
            value: String::new(),
            found: true,
            score: None,
            summary: parts.join(", "),
            tags,
        })
    }
}

/// Plain short text from a provider's answer.
fn clean(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).take(80).collect()
}

/// Suffixes that never name a public domain (RFC 6761, RFC 8375, ICANN
/// name-collision names and common private ones).
const PRIVATE_SUFFIXES: &[&str] = &[
    "arpa",
    "corp",
    "example",
    "home",
    "internal",
    "intranet",
    "invalid",
    "lan",
    "local",
    "localdomain",
    "localhost",
    "mail",
    "onion",
    "private",
    "test",
];

/// A domain an outside provider may be asked about: a plain host name
/// (letters, digits, `-` labels of 1 to 63 characters, at least two labels,
/// a letter TLD, 253 characters at most), so it cannot change the request
/// path or query, and not under a private or `internal` suffix.
fn public_domain(value: &str, internal: &[String]) -> bool {
    let d = value
        .strip_suffix('.')
        .unwrap_or(value)
        .to_ascii_lowercase();
    if d.is_empty() || d.len() > 253 {
        return false;
    }
    let labels: Vec<&str> = d.split('.').collect();
    if labels.len() < 2
        || !labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return false;
    }
    let tld = labels[labels.len() - 1];
    if tld.len() < 2
        || !(tld.bytes().all(|b| b.is_ascii_alphabetic()) || tld.starts_with("xn--"))
        || PRIVATE_SUFFIXES.contains(&tld)
    {
        return false;
    }
    !internal.iter().any(|s| {
        let s = s.trim().trim_start_matches('.').trim_end_matches('.');
        !s.is_empty()
            && (d.eq_ignore_ascii_case(s)
                || d.len() > s.len()
                    && d.as_bytes()[d.len() - s.len() - 1] == b'.'
                    && d[d.len() - s.len()..].eq_ignore_ascii_case(s))
    })
}

/// A file hash a provider may be asked about: MD5, SHA-1 or SHA-256 hex.
fn file_hash(value: &str) -> bool {
    matches!(value.len(), 32 | 40 | 64) && value.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Whether a provider looks up this kind of value. Private and reserved
/// addresses, private and internal domain names, and values that are not
/// plain addresses, host names or hashes are never sent outside.
fn handles(provider: &str, kind: &str, value: &str, internal: &[String]) -> bool {
    let public_ip = || {
        value.parse::<IpAddr>().is_ok_and(|ip| match ip {
            IpAddr::V4(v4) => {
                !(v4.is_private()
                    || v4.is_loopback()
                    || v4.is_link_local()
                    || v4.is_broadcast()
                    || v4.is_documentation()
                    || v4.is_unspecified()
                    || v4.octets()[0] == 100 && (64..128).contains(&v4.octets()[1]))
            }
            IpAddr::V6(v6) => {
                !(v6.is_loopback()
                    || v6.is_unspecified()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00
                    || (v6.segments()[0] & 0xffc0) == 0xfe80)
            }
        })
    };
    let domain = || kind == "domain" && public_domain(value, internal);
    match provider {
        "abuseipdb" => kind == "ip" && public_ip(),
        "virustotal" => {
            (kind == "ip" && public_ip()) || domain() || (kind == "hash" && file_hash(value))
        }
        "rdap" => (kind == "ip" && public_ip()) || domain(),
        "lists" => true,
        _ => false,
    }
}

/// A case comment listing the findings worth reading.
pub fn comment(playbook: &str, findings: &[Finding]) -> Option<String> {
    let mut lines: Vec<String> = findings
        .iter()
        .filter(|f| f.found || f.score.is_some_and(|s| s > 0.0))
        .map(|f| {
            format!(
                "- {} `{}` ({}): {}",
                f.kind,
                f.value.replace('`', "'"),
                f.provider,
                f.summary
            )
        })
        .collect();
    if lines.is_empty() {
        return None;
    }
    lines.insert(0, format!("[playbook {playbook}] Enrichment:"));
    Some(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::extract::Path;
    use axum::http::{HeaderMap, StatusCode};
    use axum::routing::get;

    fn obs(kind: &str, value: &str) -> Observable {
        Observable {
            kind: kind.into(),
            value: value.into(),
            alerts: vec!["a1".into()],
            tags: vec![],
        }
    }

    async fn fake() -> String {
        let app = axum::Router::new()
            .route(
                "/api/v2/check",
                get(|h: HeaderMap| async move {
                    if h.get("Key").and_then(|k| k.to_str().ok()) != Some("abuse-key") {
                        return (StatusCode::UNAUTHORIZED, "{}".to_string());
                    }
                    (StatusCode::OK, r#"{"data":{"abuseConfidenceScore":92,"totalReports":40,"countryCode":"NL","isp":"Bad Hosting"}}"#.to_string())
                }),
            )
            .route(
                "/api/v3/{kind}/{value}",
                get(|Path((_, value)): Path<(String, String)>| async move {
                    if value == "unknown-site.com" {
                        return (StatusCode::NOT_FOUND, "{}".to_string());
                    }
                    (StatusCode::OK, r#"{"data":{"attributes":{"last_analysis_stats":{"malicious":5,"suspicious":1,"harmless":60}}}}"#.to_string())
                }),
            );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, app).await.unwrap() });
        url
    }

    fn enricher(url: &str, vt_per_minute: u32) -> Enricher {
        Enricher::new(
            EnrichConfig {
                abuseipdb: Some(KeyedProvider {
                    key_secret: "abuse".into(),
                    per_minute: None,
                    url: Some(url.into()),
                }),
                virustotal: Some(KeyedProvider {
                    key_secret: "vt".into(),
                    per_minute: Some(vt_per_minute),
                    url: Some(url.into()),
                }),
                rdap: None,
                cache_hours: 24,
                internal_domains: vec!["corp.acme.com".into()],
            },
            Arc::new(|name| {
                (name == "abuse")
                    .then(|| "abuse-key".to_string())
                    .or(Some("vt-key".into()))
            }),
            Arc::new(|kind, value| {
                if kind == "host" && value == "web01" {
                    vec!["asset:critical".into()]
                } else {
                    vec![]
                }
            }),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn looks_up_public_values_caches_and_budgets() {
        let url = fake().await;
        let e = enricher(&url, 2);
        let found = e
            .enrich(
                &[
                    obs("ip", "8.8.8.8"),
                    obs("ip", "10.0.0.5"),
                    obs("domain", "unknown-site.com"),
                    obs("host", "web01"),
                ],
                &[],
            )
            .await;
        let by = |p: &str, v: &str| {
            found
                .iter()
                .find(|f| f.provider == p && f.value == v)
                .cloned()
        };
        let abuse = by("abuseipdb", "8.8.8.8").unwrap();
        assert_eq!(abuse.score, Some(92.0));
        assert!(abuse.summary.contains("Bad Hosting"), "{abuse:?}");
        assert_eq!(by("virustotal", "8.8.8.8").unwrap().score, Some(5.0));
        assert!(!by("virustotal", "unknown-site.com").unwrap().found);
        assert!(
            by("abuseipdb", "10.0.0.5").is_none(),
            "private addresses stay inside"
        );
        assert_eq!(by("lists", "web01").unwrap().tags, vec!["asset:critical"]);
        // Cached: no budget used.
        let again = e
            .enrich(&[obs("ip", "8.8.8.8")], &["virustotal".into()])
            .await;
        assert_eq!(again[0].score, Some(5.0));
        // Over budget (2 per minute, both used): reported, not queued.
        let over = e
            .enrich(&[obs("hash", &"a".repeat(64))], &["virustotal".into()])
            .await;
        assert!(over[0].summary.contains("budget"), "{over:?}");
        let c = comment("p", &found).unwrap();
        assert!(c.contains("8.8.8.8") && c.contains("asset:critical"), "{c}");
    }

    #[tokio::test]
    async fn a_bad_key_is_an_error_without_the_key() {
        let url = fake().await;
        let e = Enricher::new(
            EnrichConfig {
                abuseipdb: Some(KeyedProvider {
                    key_secret: "abuse".into(),
                    per_minute: None,
                    url: Some(url),
                }),
                ..Default::default()
            },
            Arc::new(|_| Some("wrong-key".into())),
            Arc::new(|_, _| vec![]),
        )
        .unwrap();
        let f = e
            .enrich(&[obs("ip", "1.1.1.1")], &["abuseipdb".into()])
            .await;
        assert!(
            f[0].summary.contains("401") && !f[0].summary.contains("wrong-key"),
            "{f:?}"
        );
    }

    #[test]
    fn only_plain_public_names_and_hashes_leave() {
        let internal = vec!["corp.acme.com".to_string(), ".lab.io".to_string()];
        let vt = |kind: &str, v: &str| handles("virustotal", kind, v, &internal);
        for ok in [
            "evil.com",
            "Bad-Site.co.uk.",
            "xn--80ak6aa92e.com",
            "a.b.c.dev",
        ] {
            assert!(vt("domain", ok), "{ok}");
            assert!(handles("rdap", "domain", ok, &internal), "{ok}");
        }
        for bad in [
            "x/../../api/v3/users/me",
            "evil.com?x=1",
            "evil.com#a",
            "evil.com/a",
            "evil%2fcom.com",
            "ev il.com",
            "db01",
            "db01.corp",
            "db01.internal",
            "printer.local",
            "router.home.arpa",
            "host.lan",
            "app.corp.acme.com",
            "corp.acme.com",
            "ci.lab.io",
            "-bad.com",
            "1.2.3",
            "a..com",
            "",
        ] {
            assert!(!vt("domain", bad), "{bad}");
            assert!(!handles("rdap", "domain", bad, &internal), "{bad}");
        }
        assert!(vt("domain", "notcorp.acme.com.evil.com"));
        assert!(vt("domain", "xcorp.acme.com"));
        assert!(vt("hash", &"ab".repeat(32)));
        assert!(vt("hash", &"0".repeat(32)));
        assert!(!vt("hash", "../files/x"));
        assert!(!vt("hash", &"g".repeat(64)));
    }
}
