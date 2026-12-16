//! Reading feeds: plain lists, CSV, STIX 2.1 and MISP.
//!
//! Each parser keeps what it understands and counts the rest as skipped:
//! one odd line must not cost the whole feed.

use std::collections::HashSet;
use std::sync::OnceLock;

use chrono::{DateTime, Utc};
use regex::Regex;
use serde_json::Value;

use crate::{FeedConfig, Format, Indicator, Kind, normalize, note};

/// What one read of a feed gave.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Parsed {
    pub indicators: Vec<Indicator>,
    /// Entries that were not indicators (or repeats are not counted).
    pub skipped: usize,
}

/// Reads `text` as `feed` says. Repeated indicators are kept once; an
/// error means nothing in it could be read.
pub fn parse(feed: &FeedConfig, text: &str) -> Result<Parsed, String> {
    let out = match feed.format {
        Format::Plain => plain(text, feed.kind),
        Format::Csv => csv(text, feed.column.as_deref(), feed.kind)?,
        Format::Stix => stix(text)?,
        Format::Misp => misp(text, feed.to_ids_only)?,
    };
    let mut seen = HashSet::new();
    let mut indicators = Vec::with_capacity(out.indicators.len());
    for mut i in out.indicators {
        if seen.insert((i.kind, i.value.clone())) {
            if i.note.is_none() {
                i.note = feed.description.as_deref().and_then(note);
            }
            indicators.push(i);
        }
    }
    if indicators.len() > feed.max_indicators {
        return Err(format!(
            "{} indicators, more than max_indicators ({})",
            indicators.len(),
            feed.max_indicators
        ));
    }
    Ok(Parsed {
        indicators,
        skipped: out.skipped,
    })
}

fn push(out: &mut Parsed, kind: Option<Kind>, raw: &str, note_text: Option<&str>) {
    match normalize(kind, raw) {
        Some((kind, value)) => out.indicators.push(Indicator {
            kind,
            value,
            note: note_text.and_then(note),
            expires: None,
        }),
        None => out.skipped += 1,
    }
}

/// One indicator per line; `#` and `;` start comments, and only the first
/// word of a line is read.
pub fn plain(text: &str, kind: Option<Kind>) -> Parsed {
    let mut out = Parsed::default();
    for line in text.lines() {
        let line = line.split(['#', ';']).next().unwrap_or("").trim();
        let Some(word) = line.split_whitespace().next() else {
            continue;
        };
        push(&mut out, kind, word, None);
    }
    out
}

/// Comma-separated values. `column` is a header name or a number from 1;
/// the header may be the last comment line before the data (`# id,ip`), as
/// several public feeds write it.
pub fn csv(text: &str, column: Option<&str>, kind: Option<Kind>) -> Result<Parsed, String> {
    let mut comment_header: Option<String> = None;
    let mut data = String::new();
    for line in text.lines() {
        let t = line.trim_start();
        if let Some(c) = t.strip_prefix('#') {
            if data.is_empty() && c.contains(',') {
                comment_header = Some(c.trim().to_string());
            }
            continue;
        }
        if t.is_empty() {
            continue;
        }
        data.push_str(line);
        data.push('\n');
    }
    let names = |line: &str| -> Vec<String> {
        csv::ReaderBuilder::new()
            .has_headers(false)
            .from_reader(line.as_bytes())
            .records()
            .next()
            .and_then(|r| r.ok())
            .map(|r| r.iter().map(|c| c.trim().to_ascii_lowercase()).collect())
            .unwrap_or_default()
    };
    let first_line = data.lines().next().unwrap_or("").to_string();
    let (index, skip_first) = match column.map(str::trim) {
        None | Some("") => (0, false),
        Some(c) if c.chars().all(|d| d.is_ascii_digit()) => {
            let n: usize = c
                .parse()
                .map_err(|_| format!("column {c} is not a number"))?;
            if n == 0 {
                return Err("columns are numbered from 1".into());
            }
            (n - 1, false)
        }
        Some(c) => {
            let want = c.to_ascii_lowercase();
            if let Some(i) = names(&first_line).iter().position(|n| *n == want) {
                (i, true)
            } else if let Some(i) = comment_header
                .as_deref()
                .and_then(|h| names(h).iter().position(|n| *n == want))
            {
                (i, false)
            } else {
                return Err(format!("no column named {c}"));
            }
        }
    };
    let mut out = Parsed::default();
    let mut reader = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(data.as_bytes());
    for (n, rec) in reader.records().enumerate() {
        if n == 0 && skip_first {
            continue;
        }
        match rec {
            Ok(r) => match r.get(index) {
                Some(v) if !v.trim().is_empty() => push(&mut out, kind, v, None),
                _ => out.skipped += 1,
            },
            Err(_) => out.skipped += 1,
        }
    }
    Ok(out)
}

fn stix_comparison() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(ipv4-addr|ipv6-addr|domain-name|url|file):([A-Za-z0-9_.'\-]+)\s*(?:=|ISSUBSET)\s*'((?:[^'\\]|\\.)*)'",
        )
        .expect("valid regex")
    })
}

/// The `indicator` objects of a STIX 2.1 bundle or a TAXII 2.1 envelope
/// (both have `objects`), or of a plain array. Each `=` comparison on an
/// address, domain, URL or file hash in a pattern is one indicator;
/// revoked indicators and other pattern languages are skipped.
pub fn stix(text: &str) -> Result<Parsed, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
    let objects = match &v {
        Value::Array(a) => a,
        Value::Object(o) => match o.get("objects") {
            Some(Value::Array(a)) => a,
            _ => return Err("no \"objects\" in the STIX document".into()),
        },
        _ => return Err("not a STIX bundle".into()),
    };
    let mut out = Parsed::default();
    for o in objects {
        if o.get("type").and_then(Value::as_str) != Some("indicator") {
            continue;
        }
        let language = o
            .get("pattern_type")
            .and_then(Value::as_str)
            .unwrap_or("stix");
        let Some(pattern) = o.get("pattern").and_then(Value::as_str) else {
            out.skipped += 1;
            continue;
        };
        if language != "stix" || o.get("revoked").and_then(Value::as_bool) == Some(true) {
            out.skipped += 1;
            continue;
        }
        let expires = o
            .get("valid_until")
            .and_then(Value::as_str)
            .and_then(|t| t.parse::<DateTime<Utc>>().ok());
        let text_note = o
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_string)
            .or_else(|| {
                o.get("indicator_types")
                    .or_else(|| o.get("labels"))
                    .and_then(Value::as_array)
                    .map(|a| {
                        a.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
            })
            .or_else(|| {
                o.get("description")
                    .and_then(Value::as_str)
                    .map(str::to_string)
            });
        let before = out.indicators.len();
        for c in stix_comparison().captures_iter(pattern) {
            let (object, path, value) =
                (&c[1], &c[2], c[3].replace("\\'", "'").replace("\\\\", "\\"));
            let kind = match object {
                "ipv4-addr" | "ipv6-addr" if path == "value" => Kind::Ip,
                "domain-name" if path == "value" => Kind::Domain,
                "url" if path == "value" => Kind::Url,
                "file" if path.starts_with("hashes.") => Kind::Hash,
                _ => continue,
            };
            push(&mut out, Some(kind), &value, text_note.as_deref());
            if let Some(last) = out.indicators.last_mut() {
                last.expires = expires;
            }
        }
        if out.indicators.len() == before {
            out.skipped += 1;
        }
    }
    Ok(out)
}

/// The attributes of a MISP `attributes/restSearch` answer
/// (`{"response": {"Attribute": [...]}}`), or a bare list of them.
/// Composite types (`ip-dst|port`, `filename|sha256`, `domain|ip`) give the
/// part that is an indicator.
pub fn misp(text: &str, to_ids_only: bool) -> Result<Parsed, String> {
    let v: Value = serde_json::from_str(text).map_err(|e| format!("not JSON: {e}"))?;
    let attributes = v
        .pointer("/response/Attribute")
        .or_else(|| v.get("Attribute"))
        .or(Some(&v))
        .and_then(Value::as_array)
        .ok_or("no \"response\": {\"Attribute\": [...]} in the MISP answer")?;
    let mut out = Parsed::default();
    for a in attributes {
        let (Some(t), Some(value)) = (
            a.get("type").and_then(Value::as_str),
            a.get("value").and_then(Value::as_str),
        ) else {
            out.skipped += 1;
            continue;
        };
        let to_ids = match a.get("to_ids") {
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => s == "1" || s.eq_ignore_ascii_case("true"),
            Some(Value::Number(n)) => n.as_u64() == Some(1),
            _ => true,
        };
        if to_ids_only && !to_ids {
            continue;
        }
        let text_note = a
            .pointer("/Event/info")
            .and_then(Value::as_str)
            .or_else(|| a.get("comment").and_then(Value::as_str))
            .filter(|s| !s.trim().is_empty());
        let parts: Vec<&str> = value.split('|').collect();
        let pick: Vec<(Kind, &str)> = match (t, parts.as_slice()) {
            ("ip-src" | "ip-dst", [v]) => vec![(Kind::Ip, v)],
            ("ip-src|port" | "ip-dst|port", [v, _]) => vec![(Kind::Ip, v)],
            ("domain" | "hostname", [v]) => vec![(Kind::Domain, v)],
            ("domain|ip", [d, i]) => vec![(Kind::Domain, d), (Kind::Ip, i)],
            ("hostname|port", [v, _]) => vec![(Kind::Domain, v)],
            ("url", [v]) => vec![(Kind::Url, v)],
            ("md5" | "sha1" | "sha256" | "sha512", [v]) => vec![(Kind::Hash, v)],
            (t, [_, h]) if t.starts_with("filename|") => vec![(Kind::Hash, h)],
            _ => Vec::new(),
        };
        if pick.is_empty() {
            out.skipped += 1;
        }
        for (kind, v) in pick {
            push(&mut out, Some(kind), v, text_note);
        }
    }
    Ok(out)
}
