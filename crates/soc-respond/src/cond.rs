//! Conditions on playbook steps (`if = "enrich.abuseipdb.score >= 80"`),
//! ADR 0044.
//!
//! A condition is one or more comparisons joined by `and`. The left side is
//! `enrich.<provider>.score` (the highest score that provider gave any
//! value of the alert), `enrich.<provider>.found` (how many values it had
//! something on), `severity` or `row_count`; the right side is a number, or
//! a severity name for `severity`. A value that is not there (no
//! enrichment, provider not asked) makes the comparison false, so the step
//! is skipped rather than run on a guess.

use serde::{Deserialize, Serialize};
use soc_notify::{Alert, Severity};

use crate::enrich::Finding;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Op {
    Ge,
    Gt,
    Le,
    Lt,
    Eq,
    Ne,
}

#[derive(Debug, Clone, PartialEq)]
enum Lhs {
    Score(String),
    Found(String),
    Severity,
    RowCount,
}

#[derive(Debug, Clone, PartialEq)]
struct Cmp {
    lhs: Lhs,
    op: Op,
    rhs: f64,
}

/// A parsed condition; it keeps its text for plans and results.
#[derive(Debug, Clone, PartialEq)]
pub struct Condition {
    text: String,
    all: Vec<Cmp>,
}

impl Serialize for Condition {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.text)
    }
}

impl<'de> Deserialize<'de> for Condition {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Condition::parse(&s).map_err(serde::de::Error::custom)
    }
}

fn severity_rank(s: Severity) -> f64 {
    match s {
        Severity::Info => 0.0,
        Severity::Low => 1.0,
        Severity::Medium => 2.0,
        Severity::High => 3.0,
        Severity::Critical => 4.0,
    }
}

impl Condition {
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if text.is_empty() {
            return Err("the condition is empty".into());
        }
        let mut all = Vec::new();
        for part in text.split(" and ") {
            all.push(parse_cmp(part.trim()).map_err(|e| format!("condition `{text}`: {e}"))?);
        }
        Ok(Self {
            text: text.to_string(),
            all,
        })
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    /// Providers the condition reads.
    pub fn providers(&self) -> Vec<String> {
        self.all
            .iter()
            .filter_map(|c| match &c.lhs {
                Lhs::Score(p) | Lhs::Found(p) => Some(p.clone()),
                _ => None,
            })
            .collect()
    }

    pub fn holds(&self, alert: &Alert, findings: &[Finding]) -> bool {
        self.all.iter().all(|c| {
            let v = match &c.lhs {
                Lhs::Severity => Some(severity_rank(alert.severity)),
                Lhs::RowCount => Some(alert.row_count as f64),
                Lhs::Score(p) => findings
                    .iter()
                    .filter(|f| f.provider == *p)
                    .filter_map(|f| f.score)
                    .reduce(f64::max),
                Lhs::Found(p) => {
                    let asked = findings.iter().any(|f| f.provider == *p);
                    asked.then(|| {
                        findings
                            .iter()
                            .filter(|f| f.provider == *p && f.found)
                            .count() as f64
                    })
                }
            };
            let Some(v) = v else { return false };
            match c.op {
                Op::Ge => v >= c.rhs,
                Op::Gt => v > c.rhs,
                Op::Le => v <= c.rhs,
                Op::Lt => v < c.rhs,
                Op::Eq => v == c.rhs,
                Op::Ne => v != c.rhs,
            }
        })
    }
}

fn parse_cmp(s: &str) -> Result<Cmp, String> {
    let ops = [
        (">=", Op::Ge),
        ("<=", Op::Le),
        ("==", Op::Eq),
        ("!=", Op::Ne),
        (">", Op::Gt),
        ("<", Op::Lt),
    ];
    let (pos, sym, op) = ops
        .iter()
        .filter_map(|(sym, op)| s.find(sym).map(|p| (p, *sym, *op)))
        .min_by_key(|(p, sym, _)| (*p, std::cmp::Reverse(sym.len())))
        .ok_or("no comparison (>=, >, <=, <, ==, !=)")?;
    let left = s[..pos].trim();
    let right = s[pos + sym.len()..].trim();
    let lhs = match left.split('.').collect::<Vec<_>>().as_slice() {
        ["severity"] => Lhs::Severity,
        ["row_count"] => Lhs::RowCount,
        ["enrich", p, "score"] if crate::enrich::PROVIDERS.contains(p) => Lhs::Score(p.to_string()),
        ["enrich", p, "found"] if crate::enrich::PROVIDERS.contains(p) => Lhs::Found(p.to_string()),
        _ => {
            return Err(format!(
                "`{left}` is not one of severity, row_count, enrich.<provider>.score or enrich.<provider>.found (providers: {})",
                crate::enrich::PROVIDERS.join(", ")
            ));
        }
    };
    let rhs = if lhs == Lhs::Severity {
        let s: Severity = serde_json::from_value(serde_json::Value::String(
            right.trim_matches('"').to_lowercase(),
        ))
        .map_err(|_| format!("`{right}` is not a severity"))?;
        severity_rank(s)
    } else {
        right
            .parse::<f64>()
            .map_err(|_| format!("`{right}` is not a number"))?
    };
    Ok(Cmp { lhs, op, rhs })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(provider: &str, score: Option<f64>, found: bool) -> Finding {
        Finding {
            provider: provider.into(),
            kind: "ip".into(),
            value: "203.0.113.7".into(),
            found,
            score,
            summary: String::new(),
            tags: vec![],
        }
    }

    #[test]
    fn parses_and_evaluates() {
        let a = Alert {
            severity: Severity::High,
            row_count: 12,
            ..Default::default()
        };
        let f = vec![
            finding("abuseipdb", Some(85.0), true),
            finding("abuseipdb", Some(10.0), true),
            finding("virustotal", Some(0.0), false),
        ];
        for (cond, want) in [
            ("enrich.abuseipdb.score >= 80", true),
            ("enrich.abuseipdb.score > 90", false),
            ("enrich.virustotal.found == 0", true),
            ("enrich.rdap.found >= 0", false),
            ("severity >= high and row_count > 10", true),
            ("severity == critical", false),
            ("enrich.abuseipdb.score>=80 and severity<=high", true),
        ] {
            assert_eq!(
                Condition::parse(cond).unwrap().holds(&a, &f),
                want,
                "{cond}"
            );
        }
        for bad in [
            "",
            "enrich.nope.score > 1",
            "severity >= scary",
            "row_count",
            "x == 1",
        ] {
            assert!(Condition::parse(bad).is_err(), "{bad}");
        }
        assert_eq!(
            Condition::parse("enrich.virustotal.score >= 3")
                .unwrap()
                .providers(),
            vec!["virustotal"]
        );
    }
}
