//! `soc-server alerts volume`: alerts per rule per day, read from the data
//! directory without writing to it, so it can run while the server runs.

use std::fmt::Write as _;

use anyhow::Context;
use soc_cases::CaseService;
use soc_cases::volume::{Counts, DEFAULT_DAYS, RuleInfo, Volume, VolumeQuery};
use soc_detect::{AlertHistory, AlertRule};

use crate::{Config, printable};

#[derive(Debug)]
pub struct Args {
    /// 1 to 90.
    pub days: u32,
    /// An IANA time zone name, or `UTC`.
    pub tz: String,
    /// Print the [`Volume`] as JSON, as the API returns it.
    pub json: bool,
}

impl Default for Args {
    fn default() -> Self {
        Self {
            days: DEFAULT_DAYS,
            tz: "UTC".into(),
            json: false,
        }
    }
}

/// The report as text, or as JSON with `args.json`.
pub fn report(cfg: &Config, args: &Args) -> anyhow::Result<String> {
    let q = VolumeQuery::new(args.days, &args.tz)?;
    // Without the server's --config the default ./data is read, which is
    // usually not where the server keeps its data: say so, not "no alerts".
    anyhow::ensure!(
        cfg.data_dir.join("alert_rules.json").exists()
            || cfg.data_dir.join("alert_history.jsonl").exists(),
        "no alert rules or alert history in {}; pass the server's --config",
        cfg.data_dir.display()
    );
    let history = AlertHistory::open(cfg.data_dir.join("alert_history.jsonl"));
    let cases = CaseService::open(&cfg.data_dir, history).context("reading cases.json")?;
    let v = cases.volume(&q, &read_rules(cfg)?, chrono::Utc::now())?;
    if args.json {
        return Ok(format!("{}\n", serde_json::to_string_pretty(&v)?));
    }
    Ok(text(&v))
}

/// The stored rules; none when the server has not saved any yet.
fn read_rules(cfg: &Config) -> anyhow::Result<Vec<RuleInfo>> {
    let path = cfg.data_dir.join("alert_rules.json");
    let rules: Vec<AlertRule> = match std::fs::read(&path) {
        Ok(b) => {
            serde_json::from_slice(&b).with_context(|| format!("parsing {}", path.display()))?
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    Ok(rules
        .into_iter()
        .map(|r| RuleInfo {
            id: r.id,
            name: r.name,
            severity: r.severity,
            enabled: r.enabled,
            created: r.created,
        })
        .collect())
}

const BARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

/// One character per day, scaled to the busiest: `·` for none, and any
/// busy day gets at least the lowest bar.
fn spark(per_day: &[usize]) -> String {
    let max = per_day.iter().copied().max().unwrap_or(0);
    per_day
        .iter()
        .map(|&n| match n {
            0 => '·',
            _ => BARS[(n * 8).div_ceil(max) - 1],
        })
        .collect()
}

/// Whole percent of closed alerts that were benign or false positives.
fn noise(c: &Counts) -> String {
    let closed = c.true_positive + c.benign + c.false_positive;
    if closed == 0 {
        return "—".into();
    }
    format!(
        "{}%",
        ((c.benign + c.false_positive) * 100 + closed / 2) / closed
    )
}

fn line(out: &mut String, c: &Counts, severity: &str, name: &str) {
    let per_day = c.alerts as f64 / c.active_days.max(1) as f64;
    let busiest = c.per_day.iter().copied().max().unwrap_or(0);
    let _ = writeln!(
        out,
        "{:>6}  {:>7.1}  {:>7}  {:>4}  {:>2}  {:>6}  {:>2}  {:>5}  {:<days$}  {:<8}  {}",
        c.alerts,
        per_day,
        busiest,
        c.open,
        c.true_positive,
        c.benign,
        c.false_positive,
        noise(c),
        spark(&c.per_day),
        severity,
        name,
        days = c.per_day.len().max(4),
    );
}

/// The plain-text table.
pub fn text(v: &Volume) -> String {
    let mut out = String::new();
    let (Some(first), Some(last)) = (v.days.first(), v.days.last()) else {
        return out;
    };
    let _ = writeln!(
        out,
        "Alerts per rule, {} days from {first} to {last} ({})",
        v.days.len(),
        printable(&v.tz)
    );
    if let Some(k) = v.kept_since.filter(|k| *k > v.from) {
        let _ = writeln!(
            out,
            "History kept since {}; earlier days may be missing alerts.",
            k.format("%Y-%m-%d %H:%M UTC")
        );
    }
    let _ = writeln!(
        out,
        "\n{:>6}  {:>7}  {:>7}  {:>4}  {:>2}  {:>6}  {:>2}  {:>5}  {:<days$}  {:<8}  RULE",
        "ALERTS",
        "PER DAY",
        "BUSIEST",
        "OPEN",
        "TP",
        "BENIGN",
        "FP",
        "NOISE",
        "DAYS",
        "SEVERITY",
        days = v.days.len().max(4),
    );
    for r in v.rules.iter().filter(|r| r.counts.alerts > 0) {
        let severity = format!("{:?}", r.severity).to_lowercase();
        line(&mut out, &r.counts, &severity, &printable(&r.rule_name));
    }
    line(&mut out, &v.total, "", "All rules");
    let silent = v
        .rules
        .iter()
        .filter(|r| r.counts.alerts == 0 && r.enabled == Some(true))
        .count();
    if silent > 0 {
        let _ = writeln!(
            out,
            "\n{silent} enabled {} raised no alerts.",
            if silent == 1 { "rule" } else { "rules" }
        );
    }
    out.push_str(
        "Per day: alerts / days the rule existed in the window. Noise: closed alerts that were benign or false positives.\n",
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{DateTime, NaiveDate, Utc};
    use soc_cases::volume::RuleVolume;
    use soc_notify::Severity;

    fn at(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    fn counts(per_day: &[usize], open: usize, tp: usize, b: usize, fp: usize) -> Counts {
        Counts {
            alerts: per_day.iter().sum(),
            per_day: per_day.to_vec(),
            open,
            true_positive: tp,
            benign: b,
            false_positive: fp,
            active_days: per_day.len(),
            test: 0,
        }
    }

    fn volume() -> Volume {
        let a = counts(&[0, 1, 0, 3, 1, 0], 2, 0, 1, 1);
        let b = counts(&[0, 0, 1, 0, 0, 0], 1, 0, 0, 0);
        let mut total = counts(&[0, 1, 1, 3, 1, 0], 3, 0, 1, 1);
        total.active_days = 6;
        let row = |id: &str, name: &str, sev, enabled, counts| RuleVolume {
            rule_id: id.into(),
            rule_name: name.into(),
            severity: sev,
            enabled,
            counts,
            last_fired: None,
        };
        let day = |d| NaiveDate::from_ymd_opt(2026, 12, d).unwrap();
        Volume {
            tz: "Asia/Taipei".into(),
            days: (2..=7).map(day).collect(),
            from: at("2026-12-01T16:00:00Z"),
            to: at("2026-12-07T10:00:00Z"),
            kept_since: Some(at("2026-12-04T08:30:00Z")),
            total,
            rules: vec![
                row("a", "Burst\u{1b}[31m", Severity::High, Some(true), a),
                row("b", "Cron Table Changed", Severity::Medium, None, b),
                row(
                    "c",
                    "Quiet",
                    Severity::Low,
                    Some(true),
                    counts(&[0; 6], 0, 0, 0, 0),
                ),
                row(
                    "d",
                    "Off",
                    Severity::Low,
                    Some(false),
                    counts(&[0; 6], 0, 0, 0, 0),
                ),
            ],
        }
    }

    #[test]
    fn sparklines_scale_to_the_busiest_day() {
        assert_eq!(spark(&[0, 0, 0]), "···");
        assert_eq!(spark(&[1, 0, 8]), "▁·█");
        assert_eq!(spark(&[1, 2, 3, 4, 5, 6, 7, 8]), "▁▂▃▄▅▆▇█");
        assert_eq!(spark(&[1, 100]), "▁█", "a busy day is never blank");
        assert_eq!(spark(&[4, 2]), "█▄");
        assert_eq!(spark(&[]), "");
    }

    #[test]
    fn noise_is_the_share_of_closed_alerts_that_were_not_threats() {
        assert_eq!(noise(&counts(&[5], 5, 0, 0, 0)), "—");
        assert_eq!(noise(&counts(&[12], 0, 1, 5, 6)), "92%");
        assert_eq!(noise(&counts(&[2], 0, 2, 0, 0)), "0%");
    }

    #[test]
    fn renders_the_table() {
        let t = text(&volume());
        let lines: Vec<&str> = t.lines().collect();
        assert_eq!(
            lines[0],
            "Alerts per rule, 6 days from 2026-12-02 to 2026-12-07 (Asia/Taipei)"
        );
        assert_eq!(
            lines[1],
            "History kept since 2026-12-04 08:30 UTC; earlier days may be missing alerts."
        );
        assert_eq!(
            lines[3],
            "ALERTS  PER DAY  BUSIEST  OPEN  TP  BENIGN  FP  NOISE  DAYS    SEVERITY  RULE"
        );
        assert_eq!(
            lines[4],
            "     5      0.8        3     2   0       1   1   100%  ·▃·█▃·  high      Burst\\u{1b}[31m"
        );
        assert_eq!(
            lines[5],
            "     1      0.2        1     1   0       0   0      —  ··█···  medium    Cron Table Changed"
        );
        assert_eq!(
            lines[6],
            "     6      1.0        3     3   0       1   1   100%  ·▃▃█▃·            All rules"
        );
        assert_eq!(lines[7], "");
        assert_eq!(lines[8], "1 enabled rule raised no alerts.");
        assert!(lines[9].starts_with("Per day: alerts / days"));
        assert_eq!(lines.len(), 10, "{t}");
    }

    #[test]
    fn leaves_out_the_notes_when_there_is_nothing_to_say() {
        let mut v = volume();
        v.kept_since = None;
        v.rules.retain(|r| r.counts.alerts > 0);
        let t = text(&v);
        assert!(!t.contains("History kept since"));
        assert!(!t.contains("raised no alerts"));
    }
}
