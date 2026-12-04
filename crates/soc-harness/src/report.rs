//! A scorecard as Markdown, in English with Traditional Chinese headings.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::score::{Scorecard, Strength};

/// What the report says about where its alerts came from.
pub enum Source<'a> {
    /// Alerts read from a running rust-soc's history.
    Live,
    /// A replay: no alert fired, so there is no latency. The text says how
    /// the alerts were made.
    Replay(&'a str),
}

/// Table cells: one line, no pipes, at most `max` characters.
fn cell(s: &str, max: usize) -> String {
    let one: String = s
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .replace('|', "\\|")
        .replace('`', "'");
    let one = one.split_whitespace().collect::<Vec<_>>().join(" ");
    if one.chars().count() > max {
        format!("{}…", one.chars().take(max - 1).collect::<String>())
    } else {
        one
    }
}

fn opt(s: &Option<String>) -> String {
    s.as_deref()
        .map_or_else(|| "?".to_string(), |s| cell(s, 40))
}

fn duration(secs: i64) -> String {
    let sign = if secs < 0 { "-" } else { "" };
    let s = secs.unsigned_abs();
    match s {
        0..60 => format!("{sign}{s} s"),
        60..3600 => format!("{sign}{} min {} s", s / 60, s % 60),
        _ => format!("{sign}{} h {} min", s / 3600, (s % 3600) / 60),
    }
}

pub fn markdown(card: &Scorecard, source: Source) -> String {
    let mut out = String::new();
    let w = &mut out;
    let ran: Vec<_> = card.steps.iter().filter(|s| s.step.ran()).collect();
    let detected = ran.iter().filter(|s| s.detected()).count();
    let by_command = ran
        .iter()
        .filter(|s| s.best() == Some(Strength::Command))
        .count();
    let possible = ran
        .iter()
        .filter(|s| s.best() == Some(Strength::TimeOnly))
        .count();
    let missed = ran.len() - detected - possible;

    let _ = writeln!(w, "## Summary / 摘要");
    let _ = writeln!(w);
    let name = card.operation.as_deref().unwrap_or("(unnamed)");
    let _ = write!(w, "Operation `{}`", cell(name, 80));
    if let Some(a) = &card.adversary {
        let _ = write!(w, ", adversary `{}`", cell(a, 80));
    }
    let _ = writeln!(
        w,
        ". Alerts at `{}` or above count; a step and an alert are tied within {} of each other.",
        format!("{:?}", card.options.min_severity).to_lowercase(),
        duration(card.options.skew.num_seconds()),
    );
    if let Source::Replay(how) = source {
        let _ = writeln!(w);
        let _ = writeln!(w, "{how}");
    }
    let _ = writeln!(w);
    let _ = writeln!(w, "| Measure / 指標 | Value / 數值 |");
    let _ = writeln!(w, "|---|---|");
    let not_run = card.steps.len() - ran.len();
    let _ = writeln!(
        w,
        "| Steps that ran / 已執行步驟 | {}{} |",
        ran.len(),
        if not_run > 0 {
            format!(" ({not_run} more did not run / 另有 {not_run} 步未執行)")
        } else {
            String::new()
        }
    );
    let _ = writeln!(
        w,
        "| Detected / 已偵測 | **{detected}** ({by_command} by command / 依指令, {} by host and time / 依主機與時間) |",
        detected - by_command
    );
    let _ = writeln!(
        w,
        "| Possible (alert names no host) / 可能（告警無主機） | {possible} |"
    );
    let _ = writeln!(w, "| Missed / 漏掉 | {missed} |");

    // Techniques: detected when any of their steps that ran was.
    let mut techniques: BTreeMap<String, (String, String, usize, usize)> = BTreeMap::new();
    for s in &ran {
        let id = s.step.technique_id.clone().unwrap_or_else(|| "?".into());
        let e = techniques.entry(id).or_insert_with(|| {
            (
                s.step.technique_name.clone().unwrap_or_default(),
                s.step.tactic.clone().unwrap_or_default(),
                0,
                0,
            )
        });
        e.2 += 1;
        e.3 += usize::from(s.detected());
    }
    let covered = techniques.values().filter(|t| t.3 > 0).count();
    let _ = writeln!(
        w,
        "| ATT&CK techniques detected / 偵測到的 ATT&CK 技術 | {covered} of {} |",
        techniques.len()
    );
    let _ = writeln!(
        w,
        "| Alerts tied to no step / 未對應任何步驟的告警 | {} |",
        card.unexplained.len()
    );
    let _ = writeln!(
        w,
        "| Evidence rows tied to no step, in alerts that tie to one / 已對應告警中未對應步驟的證據列 | {} |",
        card.stray_hits.len()
    );
    match source {
        Source::Live => {
            let mut lat: Vec<i64> = ran.iter().filter_map(|s| s.latency_secs()).collect();
            lat.sort_unstable();
            let text = if lat.is_empty() {
                "n/a".to_string()
            } else {
                format!(
                    "{} / {}",
                    duration(lat[lat.len() / 2]),
                    duration(*lat.last().unwrap_or(&0))
                )
            };
            let _ = writeln!(
                w,
                "| Time to first alert, median / max / 首個告警延遲（中位數／最大） | {text} |"
            );
        }
        Source::Replay(_) => {
            let _ = writeln!(
                w,
                "| Time to first alert / 首個告警延遲 | n/a in a replay / 重播無此數據 |"
            );
        }
    }
    if card.skipped_entries > 0 {
        let _ = writeln!(
            w,
            "| Event log entries without a time (left out) / 無時間而略過的紀錄 | {} |",
            card.skipped_entries
        );
    }
    let _ = writeln!(w);

    let _ = writeln!(w, "## Steps / 各步驟");
    let _ = writeln!(w);
    let _ = writeln!(
        w,
        "| # | Start (UTC) | Host | Tactic | Technique | Ability or command | Status | Result | Alerts |"
    );
    let _ = writeln!(w, "|---|---|---|---|---|---|---|---|---|");
    for s in &card.steps {
        let st = &s.step;
        let what = st
            .ability_name
            .clone()
            .unwrap_or_else(|| format!("`{}`", cell(&st.command, 60)));
        let result = if !st.ran() {
            "not run".to_string()
        } else {
            match s.best() {
                Some(Strength::Command) => "**detected** (command)".into(),
                Some(Strength::HostAndTime) => "**detected** (host and time)".into(),
                Some(Strength::TimeOnly) => "possible (time only)".into(),
                None => "missed".into(),
            }
        };
        // The alerts that decide the result; the JSON output has them all.
        let best: Vec<_> = s
            .ties
            .iter()
            .filter(|t| Some(t.strength) == s.best())
            .collect();
        let mut alerts: Vec<String> = best
            .iter()
            .take(3)
            .map(|t| {
                let d = &card.detections[t.detection];
                let lat = match (&source, t.latency_secs) {
                    (Source::Live, Some(l)) if t.strength >= Strength::HostAndTime => {
                        format!(", after {}", duration(l))
                    }
                    _ => String::new(),
                };
                format!(
                    "{} ({}, {}{lat})",
                    cell(&d.rule, 60),
                    format!("{:?}", d.severity).to_lowercase(),
                    t.strength.label()
                )
            })
            .collect();
        let more = s.ties.len() - alerts.len();
        if more > 0 {
            alerts.push(format!("{more} more / 另有 {more} 個"));
        }
        let _ = writeln!(
            w,
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            st.n,
            st.start.format("%Y-%m-%d %H:%M:%S"),
            opt(&st.host),
            opt(&st.tactic),
            opt(&st.technique_id),
            cell(&what, 70),
            st.status_label(),
            result,
            if alerts.is_empty() {
                "-".to_string()
            } else {
                alerts.join("; ")
            }
        );
    }
    let _ = writeln!(w);

    let _ = writeln!(w, "## Techniques / 技術覆蓋");
    let _ = writeln!(w);
    let _ = writeln!(
        w,
        "| Technique | Name | Tactic | Steps run | Steps detected |"
    );
    let _ = writeln!(w, "|---|---|---|---|---|");
    for (id, (name, tactic, n, d)) in &techniques {
        let _ = writeln!(
            w,
            "| {} | {} | {} | {n} | {} |",
            cell(id, 20),
            cell(name, 60),
            cell(tactic, 30),
            if *d > 0 {
                format!("**{d}**")
            } else {
                "0".into()
            }
        );
    }
    let _ = writeln!(w);

    let _ = writeln!(w, "## Alerts tied to no step / 未對應任何步驟的告警");
    let _ = writeln!(w);
    if card.unexplained.is_empty() {
        let _ = writeln!(w, "None. / 無。");
    } else {
        let _ = writeln!(
            w,
            "Other activity during the run, or false positives. / 演練期間的其他活動，或誤報。"
        );
        let _ = writeln!(w);
        let _ = writeln!(w, "| Rule | Severity | First event (UTC) | Host | Sample |");
        let _ = writeln!(w, "|---|---|---|---|---|");
        for i in &card.unexplained {
            let d = &card.detections[*i];
            let first = d.hits.iter().min_by_key(|h| h.from);
            let _ = writeln!(
                w,
                "| {} | {} | {} | {} | {} |",
                cell(&d.rule, 60),
                format!("{:?}", d.severity).to_lowercase(),
                first.map_or("?".into(), |h| h
                    .from
                    .format("%Y-%m-%d %H:%M:%S")
                    .to_string()),
                first.map_or("?".into(), |h| opt(&h.host)),
                first
                    .and_then(|h| h.text.as_deref())
                    .map_or("-".into(), |t| format!("`{}`", cell(t, 60))),
            );
        }
    }
    if !card.stray_hits.is_empty() {
        let _ = writeln!(w);
        let _ = writeln!(
            w,
            "Evidence rows tied to no step, in alerts that tie to one / 已對應告警中未對應步驟的證據列:"
        );
        let _ = writeln!(w);
        let _ = writeln!(
            w,
            "| Rule | Severity | Event or span start (UTC) | Host | Sample |"
        );
        let _ = writeln!(w, "|---|---|---|---|---|");
        for (i, j) in &card.stray_hits {
            let d = &card.detections[*i];
            let h = &d.hits[*j];
            let _ = writeln!(
                w,
                "| {} | {} | {} | {} | {} |",
                cell(&d.rule, 60),
                format!("{:?}", d.severity).to_lowercase(),
                h.from.format("%Y-%m-%d %H:%M:%S"),
                opt(&h.host),
                h.text
                    .as_deref()
                    .map_or("-".into(), |t| format!("`{}`", cell(t, 60))),
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cells_stay_in_their_column() {
        assert_eq!(cell("a | b\nc `d`", 40), "a \\| b c 'd'");
        assert_eq!(cell("abcdef", 4), "abc…");
        assert_eq!(duration(59), "59 s");
        assert_eq!(duration(-61), "-1 min 1 s");
        assert_eq!(duration(3_700), "1 h 1 min");
    }
}
