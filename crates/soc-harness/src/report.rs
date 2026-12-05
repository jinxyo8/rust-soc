//! A scorecard as Markdown, in English with Traditional Chinese headings.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use crate::score::{Outcome, Scorecard, StepResult, Strength};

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

fn day(t: chrono::DateTime<chrono::Utc>) -> String {
    t.format("%Y-%m-%d %H:%M:%S").to_string()
}

fn severity(s: soc_notify::Severity) -> String {
    format!("{s:?}").to_lowercase()
}

/// "1 alert", "4 alerts".
fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/// How a step ended, for the Result column.
fn result_text(s: &StepResult) -> String {
    match s.outcome() {
        None => "not run".into(),
        Some(Outcome::Detected(Strength::Labelled)) => "**detected** (labelled event)".into(),
        Some(Outcome::Detected(_)) => "**detected** (command)".into(),
        Some(Outcome::Ambiguous) => "ambiguous (host and time)".into(),
        Some(Outcome::Possible) => "possible (time only)".into(),
        Some(Outcome::Missed) => "missed".into(),
    }
}

pub fn markdown(card: &Scorecard, source: Source) -> String {
    let mut out = String::new();
    let w = &mut out;
    let counts = card.counts();
    let ops = &card.operations;

    let _ = writeln!(w, "## Summary / 摘要");
    let _ = writeln!(w);
    let mut intro = String::new();
    if let Some(id) = &card.campaign {
        let _ = write!(intro, "Campaign `{}`", cell(id, 80));
        if let Some((from, to)) = card.period {
            let _ = write!(intro, ", period {} to {} (UTC)", day(from), day(to));
        }
        intro.push_str(". ");
    }
    match ops.as_slice() {
        [] => intro.push_str("No operation ran in this period. "),
        many => {
            for (i, o) in many.iter().enumerate() {
                let name = o.name.as_deref().unwrap_or(&o.id);
                let _ = write!(
                    intro,
                    "{}`{}`",
                    if i == 0 { "Operation " } else { ", " },
                    cell(name, 80)
                );
                if let Some(a) = &o.adversary {
                    let _ = write!(intro, ", adversary `{}`", cell(a, 80));
                }
            }
            intro.push_str(". ");
        }
    }
    if ops.is_empty() {
        let _ = writeln!(
            w,
            "{intro}Alerts at `{}` or above count, and with no operation every one is benign activity. / 計入 `{}` 以上的告警；沒有演練，因此每一個告警都是正常活動。",
            severity(card.options.min_severity),
            severity(card.options.min_severity),
        );
    } else {
        let _ = writeln!(
            w,
            "{intro}Alerts at `{}` or above count. A step is **detected** when an alert's evidence is an event the step started or runs the step's own command; an alert on the step's host at the step's time with nothing tying it to the step is **ambiguous**. Times are compared within {}. / 計入 `{}` 以上的告警。告警的證據是該步驟啟動的事件、或執行該步驟自己的指令時，該步驟才算**已偵測**；告警只是在同一主機、同一時間，卻沒有任何證據連到該步驟，則是**不明確**。時間以 {} 的誤差比對。",
            severity(card.options.min_severity),
            duration(card.options.skew.num_seconds()),
            severity(card.options.min_severity),
            duration(card.options.skew.num_seconds()),
        );
    }
    if let Source::Replay(how) = source {
        let _ = writeln!(w);
        let _ = writeln!(w, "{how}");
    }
    let _ = writeln!(w);
    let _ = writeln!(w, "| Measure / 指標 | Value / 數值 |");
    let _ = writeln!(w, "|---|---|");
    if !ops.is_empty() {
        let _ = writeln!(
            w,
            "| Operations with a detected step / 有已偵測步驟的演練 | {} of {} |",
            card.operations_detected(),
            ops.len()
        );
        let _ = writeln!(
            w,
            "| Steps that ran / 已執行步驟 | {}{} |",
            counts.ran,
            if counts.not_run > 0 {
                format!(
                    " ({} more did not run / 另有 {} 步未執行)",
                    counts.not_run, counts.not_run
                )
            } else {
                String::new()
            }
        );
        let _ = writeln!(
            w,
            "| Detected / 已偵測 | **{}** ({} by labelled event / 依標註事件, {} by command / 依指令) |",
            counts.detected(),
            counts.labelled,
            counts.command
        );
        let _ = writeln!(
            w,
            "| Ambiguous (alert on the step's host and time, nothing ties it to the step) / 不明確（同主機同時間的告警，無證據連到該步驟） | {} |",
            counts.ambiguous
        );
        let _ = writeln!(
            w,
            "| Possible (alert names no host) / 可能（告警無主機） | {} |",
            counts.possible
        );
        let _ = writeln!(w, "| Missed / 漏掉 | {} |", counts.missed);
    }

    // Techniques: detected when any of their steps that ran was.
    let mut techniques: BTreeMap<String, (String, String, usize, usize)> = BTreeMap::new();
    for s in card.steps().filter(|s| s.step.ran()) {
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
    if !ops.is_empty() {
        let covered = techniques.values().filter(|t| t.3 > 0).count();
        let _ = writeln!(
            w,
            "| ATT&CK techniques detected / 偵測到的 ATT&CK 技術 | {covered} of {} |",
            techniques.len()
        );
        let _ = writeln!(
            w,
            "| Alerts during a run tied to no step / 演練期間未對應任何步驟的告警 | {} |",
            card.unexplained.len()
        );
    }
    if card.period.is_some() {
        let _ = writeln!(
            w,
            "| Alerts outside every run, benign by construction / 不在任何演練期間的告警（依定義屬正常） | {} |",
            card.outside.len()
        );
    }
    if !ops.is_empty() {
        let _ = writeln!(
            w,
            "| Evidence rows tied to no step, in alerts that tie to one / 已對應告警中未對應步驟的證據列 | {} |",
            card.stray_hits.len()
        );
    }
    if let Some(e) = &card.exposure {
        let _ = writeln!(
            w,
            "| Alerts in the period / 期間內的告警 | {} ({} tied to a step / {} 個對應步驟), in {} / {} 個實體 |",
            e.alerts,
            e.tied,
            e.tied,
            count(e.entities(), "entity", "entities"),
            e.entities()
        );
        let _ = writeln!(w, "| Cases opened / 開啟的案件 | {} |", e.cases);
        if let Some(r) = e.worst() {
            let _ = writeln!(
                w,
                "| Busiest entity and day / 告警最多的實體與日期 | `{}` on {}: {} / {} 個告警 |",
                cell(&r.entity, 60),
                r.day,
                count(r.alerts, "alert", "alerts"),
                r.alerts
            );
        }
    }
    if card.below_severity > 0 {
        let _ = writeln!(
            w,
            "| Alerts below `{}`, left out / 低於 `{}` 而略過的告警 | {} |",
            severity(card.options.min_severity),
            severity(card.options.min_severity),
            card.below_severity
        );
    }
    if !ops.is_empty() {
        match source {
            Source::Live => {
                let mut lat: Vec<i64> = card
                    .steps()
                    .filter(|s| s.step.ran())
                    .filter_map(|s| s.latency_secs())
                    .collect();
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
    }
    let skipped: usize = ops.iter().map(|o| o.skipped_entries).sum();
    if skipped > 0 {
        let _ = writeln!(
            w,
            "| Event log entries without a time (left out) / 無時間而略過的紀錄 | {skipped} |"
        );
    }
    let _ = writeln!(w);

    if let Some(e) = &card.exposure {
        let _ = writeln!(w, "## Exposure / 曝險");
        let _ = writeln!(w);
        let _ = writeln!(
            w,
            "Every alert at `{}` or above between {} and {} (UTC) is counted, per entity and day, whether or not an operation ran; alerts that tie to a step are the detections and the rest are benign activity. / 計入 {} 至 {}（UTC）之間所有 `{}` 以上的告警，依實體與日期統計，不論當時有沒有演練；對應到步驟的告警是偵測，其餘屬正常活動。",
            severity(card.options.min_severity),
            day(e.from),
            day(e.to),
            day(e.from),
            day(e.to),
            severity(card.options.min_severity),
        );
        let _ = writeln!(w);
        let _ = writeln!(
            w,
            "| Entity / 實體 | Day (UTC) / 日期 | Alerts / 告警 | Rules / 規則 | Tied to a step / 對應步驟 | Not tied / 未對應 | Cases / 案件 |"
        );
        let _ = writeln!(w, "|---|---|---|---|---|---|---|");
        for r in &e.rows {
            let _ = writeln!(
                w,
                "| {} | {} | {} | {} | {} | {} | {} |",
                cell(&r.entity, 60),
                r.day,
                r.alerts,
                r.rules,
                r.tied,
                r.alerts - r.tied,
                r.cases
            );
        }
        let _ = writeln!(
            w,
            "| **Total / 合計** | | **{}** | | **{}** | **{}** | **{}** |",
            e.alerts,
            e.tied,
            e.alerts - e.tied,
            e.cases
        );
        let _ = writeln!(w);
        let _ = writeln!(
            w,
            "The total counts each alert once; an alert about two hosts is in both rows. A case is counted for its subject on the day it opened. / 合計中每個告警只算一次；涉及兩台主機的告警會出現在兩列。案件算在其對象、開啟當天。"
        );
        let _ = writeln!(w);
    }

    for o in ops {
        if ops.len() == 1 {
            let _ = writeln!(w, "## Steps / 各步驟");
        } else {
            let _ = writeln!(
                w,
                "## Steps of `{}` / `{}` 的各步驟",
                cell(&o.id, 64),
                cell(&o.id, 64)
            );
        }
        let _ = writeln!(w);
        let _ = writeln!(
            w,
            "| # | Start (UTC) | Host | Tactic | Technique | Ability or command | Status | Result | Alerts |"
        );
        let _ = writeln!(w, "|---|---|---|---|---|---|---|---|---|");
        for s in &o.steps {
            let st = &s.step;
            let what = st
                .ability_name
                .clone()
                .unwrap_or_else(|| format!("`{}`", cell(&st.command, 60)));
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
                        (Source::Live, Some(l)) if t.strength.attributes() => {
                            format!(", after {}", duration(l))
                        }
                        _ => String::new(),
                    };
                    format!(
                        "{} ({}, {}{lat})",
                        cell(&d.rule, 60),
                        severity(d.severity),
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
                result_text(s),
                if alerts.is_empty() {
                    "-".to_string()
                } else {
                    alerts.join("; ")
                }
            );
        }
        let _ = writeln!(w);
    }

    if !ops.is_empty() {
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
                "Other activity during a run, false positives, or alerts that only coincide with a step's host and time. / 演練期間的其他活動、誤報，或只是與步驟的主機與時間相符的告警。"
            );
            let _ = writeln!(w);
            let _ = writeln!(
                w,
                "| Rule | Severity | First event (UTC) | Host | Sample | Coincides with / 時間相符的步驟 |"
            );
            let _ = writeln!(w, "|---|---|---|---|---|---|");
            for i in &card.unexplained {
                let d = &card.detections[*i];
                let first = d.hits.iter().min_by_key(|h| h.from);
                let near = card.coincides_with(*i);
                let _ = writeln!(
                    w,
                    "| {} | {} | {} | {} | {} | {} |",
                    cell(&d.rule, 60),
                    severity(d.severity),
                    first.map_or("?".into(), |h| day(h.from)),
                    first.map_or("?".into(), |h| opt(&h.host)),
                    first
                        .and_then(|h| h.text.as_deref())
                        .map_or("-".into(), |t| format!("`{}`", cell(t, 60))),
                    if near.is_empty() {
                        "-".to_string()
                    } else {
                        near.iter()
                            .take(4)
                            .map(|s| cell(s, 70))
                            .collect::<Vec<_>>()
                            .join(", ")
                            + &if near.len() > 4 {
                                format!(", {} more / 另有 {} 個", near.len() - 4, near.len() - 4)
                            } else {
                                String::new()
                            }
                    },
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
                    severity(d.severity),
                    day(h.from),
                    opt(&h.host),
                    h.text
                        .as_deref()
                        .map_or("-".into(), |t| format!("`{}`", cell(t, 60))),
                );
            }
        }
        let _ = writeln!(w);
    }

    if card.period.is_some() {
        let _ = writeln!(w, "## Alerts outside every run / 不在任何演練期間的告警");
        let _ = writeln!(w);
        if card.outside.is_empty() {
            let _ = writeln!(w, "None. / 無。");
        } else {
            let _ = writeln!(
                w,
                "No operation ran at these times, so every one is benign by construction: the false-positive load of the rules. / 這些時間沒有任何演練，因此每一個依定義都是正常活動：也就是規則的誤報負擔。"
            );
            let _ = writeln!(w);
            let _ = writeln!(w, "| Rule | Severity | Host | Alerts | First event (UTC) |");
            let _ = writeln!(w, "|---|---|---|---|---|");
            // One line per rule and host; the order is by first event.
            let mut groups: BTreeMap<
                (String, String, String),
                (usize, chrono::DateTime<chrono::Utc>),
            > = BTreeMap::new();
            for i in &card.outside {
                let d = &card.detections[*i];
                let first = d.hits.iter().min_by_key(|h| h.from);
                let host = first.map_or("?".into(), |h| opt(&h.host));
                let at = first.map_or(card.period.map_or_else(chrono::Utc::now, |p| p.0), |h| {
                    h.from
                });
                let g = groups
                    .entry((d.rule.clone(), severity(d.severity), host))
                    .or_insert((0, at));
                g.0 += 1;
                g.1 = g.1.min(at);
            }
            let mut rows: Vec<_> = groups.into_iter().collect();
            rows.sort_by(|a, b| (a.1.1, &a.0).cmp(&(b.1.1, &b.0)));
            for ((rule, sev, host), (n, first)) in rows {
                let _ = writeln!(
                    w,
                    "| {} | {} | {} | {} | {} |",
                    cell(&rule, 60),
                    sev,
                    host,
                    n,
                    day(first)
                );
            }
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
