//! Is this value a known indicator? Built once per feed change, asked for
//! every distinct value a run reads.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use soc_schema::cidr::Cidr;

use crate::{Indicator, Kind, url_parts};

/// One feed's indicator that matched.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub feed: String,
    pub kind: Kind,
    /// The indicator as the feed has it (a range, a parent domain).
    pub indicator: String,
    pub note: Option<String>,
}

/// What a value is read as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldKind {
    /// An address column.
    Ip,
    /// A URL: matched as a URL, by its host as a domain or an address.
    Url,
    /// A domain name.
    Domain,
    /// A file hash.
    Hash,
}

type Hits = Vec<Arc<Hit>>;

/// Every active indicator, indexed by kind.
#[derive(Debug, Default)]
pub struct Matcher {
    ips: HashMap<IpAddr, Hits>,
    /// Most specific first.
    ranges: Vec<(Cidr, Arc<Hit>)>,
    domains: HashMap<String, Hits>,
    urls: HashMap<String, Hits>,
    hashes: HashMap<String, Hits>,
    count: usize,
}

impl Matcher {
    /// From each feed's indicators, leaving out those expired at `now`.
    pub fn build<'a>(
        feeds: impl IntoIterator<Item = (&'a str, &'a [Indicator])>,
        now: DateTime<Utc>,
    ) -> Self {
        let mut m = Matcher::default();
        for (feed, list) in feeds {
            for i in list {
                if i.expires.is_some_and(|t| t <= now) {
                    continue;
                }
                m.add(feed, i);
            }
        }
        m.ranges.sort_by_key(|(c, _)| {
            std::cmp::Reverse(match c {
                Cidr::V4(_, l) | Cidr::V6(_, l) => *l,
            })
        });
        m
    }

    fn add(&mut self, feed: &str, i: &Indicator) {
        let hit = Arc::new(Hit {
            feed: feed.to_string(),
            kind: i.kind,
            indicator: i.value.clone(),
            note: i.note.clone(),
        });
        self.count += 1;
        match i.kind {
            Kind::Ip => {
                if let Ok(a) = i.value.parse::<IpAddr>() {
                    self.ips.entry(a).or_default().push(hit);
                } else if let Ok(c) = Cidr::parse(&i.value) {
                    self.ranges.push((c, hit));
                } else {
                    self.count -= 1;
                }
            }
            Kind::Domain => self.domains.entry(i.value.clone()).or_default().push(hit),
            Kind::Url => self.urls.entry(i.value.clone()).or_default().push(hit),
            Kind::Hash => self.hashes.entry(i.value.clone()).or_default().push(hit),
        }
    }

    /// How many indicators it holds.
    pub fn len(&self) -> usize {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The indicators `value` matches, read as `field`.
    pub fn check(&self, field: FieldKind, value: &str) -> Vec<Arc<Hit>> {
        let value = value.trim();
        if value.is_empty() || self.is_empty() {
            return Vec::new();
        }
        match field {
            FieldKind::Ip => self.ip(value),
            FieldKind::Domain => self.domain(value),
            FieldKind::Hash => self
                .hashes
                .get(&value.to_ascii_lowercase())
                .cloned()
                .unwrap_or_default(),
            FieldKind::Url => {
                let Some((url, host)) = url_parts(value) else {
                    return Vec::new();
                };
                let mut out = self.urls.get(&url).cloned().unwrap_or_default();
                if host.parse::<IpAddr>().is_ok() {
                    out.extend(self.ip(&host));
                } else {
                    out.extend(self.domain(&host));
                }
                out
            }
        }
    }

    /// Any kind, for a value an analyst types.
    pub fn check_any(&self, value: &str) -> Vec<Arc<Hit>> {
        let Some((kind, v)) = crate::normalize(None, value) else {
            return Vec::new();
        };
        let field = match kind {
            Kind::Ip => FieldKind::Ip,
            Kind::Domain => FieldKind::Domain,
            Kind::Url => FieldKind::Url,
            Kind::Hash => FieldKind::Hash,
        };
        if kind == Kind::Ip && v.contains('/') {
            // A range typed in: the indicators inside it are not looked up.
            return self
                .ranges
                .iter()
                .filter(|(c, _)| c.to_string() == v)
                .map(|(_, h)| h.clone())
                .collect();
        }
        self.check(field, &v)
    }

    fn ip(&self, value: &str) -> Vec<Arc<Hit>> {
        let Ok(a) = value.parse::<IpAddr>() else {
            return Vec::new();
        };
        let mut out = self.ips.get(&a).cloned().unwrap_or_default();
        let text = a.to_string();
        out.extend(
            self.ranges
                .iter()
                .filter(|(c, _)| c.contains(&text))
                .map(|(_, h)| h.clone()),
        );
        out
    }

    /// A domain or any parent of it (`a.evil.com` matches `evil.com`), down
    /// to two labels.
    fn domain(&self, value: &str) -> Vec<Arc<Hit>> {
        let Some(d) = crate::domain(value) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut rest = d.as_str();
        loop {
            if let Some(h) = self.domains.get(rest) {
                out.extend(h.iter().cloned());
            }
            match rest.split_once('.') {
                Some((_, parent)) if parent.contains('.') => rest = parent,
                _ => break,
            }
        }
        out
    }
}

/// The hits as one line for an alert: `evil.com (domain, urlhaus: malware
/// download); …`, each indicator and feed once.
pub fn label(hits: &[Arc<Hit>]) -> String {
    let mut seen = std::collections::HashSet::new();
    let mut parts = Vec::new();
    for h in hits {
        if !seen.insert((h.feed.as_str(), h.indicator.as_str())) {
            continue;
        }
        let mut p = format!("{} ({}, {}", h.indicator, h.kind.label(), h.feed);
        if let Some(n) = &h.note {
            p.push_str(": ");
            p.push_str(n);
        }
        p.push(')');
        parts.push(p);
    }
    let all = parts.join("; ");
    if all.chars().count() > 400 {
        let mut s: String = all.chars().take(399).collect();
        s.push('…');
        s
    } else {
        all
    }
}
