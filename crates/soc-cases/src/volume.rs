//! Alerts per rule per day, with how analysts closed them.
//!
//! Counts what the alert history still keeps, so days before
//! [`Volume::kept_since`] may be missing alerts. Days are local dates in the
//! asked time zone.

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Duration, NaiveDate, TimeZone, Utc};
use chrono_tz::Tz;
use serde::Serialize;
use soc_notify::Severity;

use crate::{AlertStatus, CaseError, CaseService, Disposition, Result};

/// Days counted when the caller does not say.
pub const DEFAULT_DAYS: u32 = 14;
/// The most days that can be asked for.
pub const MAX_DAYS: u32 = 90;

/// A rule as the rule store has it now.
#[derive(Debug, Clone)]
pub struct RuleInfo {
    pub id: String,
    pub name: String,
    pub severity: Severity,
    pub enabled: bool,
    pub created: DateTime<Utc>,
}

/// How many days to count, ending today in a time zone.
#[derive(Debug, Clone, Copy)]
pub struct VolumeQuery {
    /// 1 to 90.
    pub days: u32,
    pub tz: Tz,
}

impl Default for VolumeQuery {
    fn default() -> Self {
        Self {
            days: DEFAULT_DAYS,
            tz: chrono_tz::UTC,
        }
    }
}

impl VolumeQuery {
    /// A checked query; `tz` is `UTC` or an IANA name such as `Asia/Taipei`.
    pub fn new(days: u32, tz: &str) -> Result<Self> {
        let q = Self {
            days,
            tz: parse_tz(tz)?,
        };
        q.check()?;
        Ok(q)
    }

    fn check(&self) -> Result<()> {
        if (1..=MAX_DAYS).contains(&self.days) {
            Ok(())
        } else {
            Err(CaseError::Invalid("days is 1 to 90".into()))
        }
    }
}

/// A time zone by its IANA name, or `UTC`.
pub fn parse_tz(name: &str) -> Result<Tz> {
    name.parse().map_err(|_| {
        CaseError::Invalid(format!(
            "unknown time zone `{name}`: use an IANA name such as Asia/Taipei, or UTC"
        ))
    })
}

/// Alert counts for one rule, or for all of them.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Counts {
    pub alerts: usize,
    /// One per entry of [`Volume::days`].
    pub per_day: Vec<usize>,
    /// Triage status new or acknowledged.
    pub open: usize,
    /// Closed with that disposition.
    pub true_positive: usize,
    pub benign: usize,
    pub false_positive: usize,
    /// Days of the window on which the rule existed and the history is kept;
    /// the average per day is alerts / active_days.
    pub active_days: usize,
    /// Alerts raised in test mode (ADR 0037), counted here only: they are
    /// in none of the counts above, so test rules do not swell the noise
    /// figures.
    pub test: usize,
}

/// One rule's alerts in the window.
#[derive(Debug, Clone, Serialize)]
pub struct RuleVolume {
    pub rule_id: String,
    pub rule_name: String,
    pub severity: Severity,
    /// Whether the rule is on now; `None` when it no longer exists.
    pub enabled: Option<bool>,
    #[serde(flatten)]
    pub counts: Counts,
    /// Its latest alert still in the history (any time, not only the window).
    pub last_fired: Option<DateTime<Utc>>,
}

/// Alerts per rule per day.
#[derive(Debug, Clone, Serialize)]
pub struct Volume {
    /// The zone's IANA name.
    pub tz: String,
    /// Oldest first; the last is today in `tz`.
    pub days: Vec<NaiveDate>,
    /// Start of the first day in `tz`.
    pub from: DateTime<Utc>,
    /// Now.
    pub to: DateTime<Utc>,
    /// From the history; days before it may be missing alerts.
    pub kept_since: Option<DateTime<Utc>>,
    /// Every rule together.
    pub total: Counts,
    /// Most alerts first.
    pub rules: Vec<RuleVolume>,
}

/// What is known of one rule while counting.
struct Acc {
    counts: Counts,
    latest: Option<(DateTime<Utc>, String, Severity)>,
}

impl CaseService {
    /// Alerts per rule per day, with how they were closed.
    pub fn volume(
        &self,
        q: &VolumeQuery,
        rules: &[RuleInfo],
        now: DateTime<Utc>,
    ) -> Result<Volume> {
        q.check()?;
        let tz = q.tz;
        let n = q.days as usize;
        let today = now.with_timezone(&tz).date_naive();
        let first = today - Duration::days(i64::from(q.days) - 1);
        let days: Vec<NaiveDate> = (0..i64::from(q.days))
            .map(|i| first + Duration::days(i))
            .collect();
        let kept = self.history.kept()?;
        let db = self.db.get();
        let triage = &db.triage;

        let mut acc: BTreeMap<String, Acc> = BTreeMap::new();
        for a in &kept.alerts {
            let e = acc.entry(a.rule_id.clone()).or_insert_with(|| Acc {
                counts: Counts {
                    per_day: vec![0; n],
                    ..Default::default()
                },
                latest: None,
            });
            if e.latest.as_ref().is_none_or(|l| a.fired_at >= l.0) {
                e.latest = Some((a.fired_at, a.rule_name.clone(), a.severity));
            }
            let day = a.fired_at.with_timezone(&tz).date_naive();
            let Some(i) = usize::try_from((day - first).num_days())
                .ok()
                .filter(|i| *i < n)
            else {
                continue;
            };
            let c = &mut e.counts;
            if a.test {
                c.test += 1;
                continue;
            }
            c.alerts += 1;
            c.per_day[i] += 1;
            let t = triage.get(&a.id);
            match t.map(|t| (t.status, t.disposition)) {
                None | Some((AlertStatus::New | AlertStatus::Acknowledged, _)) => c.open += 1,
                Some((AlertStatus::Closed, Some(Disposition::TruePositive))) => {
                    c.true_positive += 1
                }
                Some((AlertStatus::Closed, Some(Disposition::Benign))) => c.benign += 1,
                Some((AlertStatus::Closed, Some(Disposition::FalsePositive))) => {
                    c.false_positive += 1
                }
                Some((AlertStatus::Closed, None)) => {}
            }
        }

        let kept_day = kept.kept_since.map(|t| t.with_timezone(&tz).date_naive());
        let active = |created: Option<DateTime<Utc>>, per_day: &[usize]| {
            let mut start = [
                Some(first),
                created.map(|t| t.with_timezone(&tz).date_naive()),
                kept_day,
            ]
            .into_iter()
            .flatten()
            .max()
            .unwrap_or(first);
            // A rule that fired on a day existed then, whatever its stored
            // creation time says (a restored or rewritten rule store).
            if let Some(i) = per_day.iter().position(|n| *n > 0) {
                start = start.min(days[i]);
            }
            days.iter().filter(|d| **d >= start).count()
        };

        let info: HashMap<&str, &RuleInfo> = rules.iter().map(|r| (r.id.as_str(), r)).collect();
        for r in rules.iter().filter(|r| r.enabled) {
            acc.entry(r.id.clone()).or_insert_with(|| Acc {
                counts: Counts {
                    per_day: vec![0; n],
                    ..Default::default()
                },
                latest: None,
            });
        }
        let mut rows = Vec::new();
        for (id, mut a) in acc {
            let rule = info.get(id.as_str());
            if a.counts.alerts == 0 && !rule.is_some_and(|r| r.enabled) {
                continue;
            }
            a.counts.active_days = active(rule.map(|r| r.created), &a.counts.per_day);
            let (rule_name, severity) = match (rule, &a.latest) {
                (Some(r), _) => (r.name.clone(), r.severity),
                (None, Some((_, name, sev))) => (name.clone(), *sev),
                (None, None) => continue,
            };
            rows.push(RuleVolume {
                rule_id: id,
                rule_name,
                severity,
                enabled: rule.map(|r| r.enabled),
                counts: a.counts,
                last_fired: a.latest.map(|l| l.0),
            });
        }
        rows.sort_by(|a, b| {
            b.counts
                .alerts
                .cmp(&a.counts.alerts)
                .then(b.counts.open.cmp(&a.counts.open))
                .then_with(|| a.rule_name.cmp(&b.rule_name))
                .then_with(|| a.rule_id.cmp(&b.rule_id))
        });

        let mut total = Counts {
            per_day: vec![0; n],
            ..Default::default()
        };
        for r in &rows {
            let c = &r.counts;
            total.alerts += c.alerts;
            total.open += c.open;
            total.true_positive += c.true_positive;
            total.benign += c.benign;
            total.false_positive += c.false_positive;
            total.test += c.test;
            for (t, d) in total.per_day.iter_mut().zip(&c.per_day) {
                *t += d;
            }
        }
        total.active_days = active(rules.iter().map(|r| r.created).min(), &total.per_day);
        Ok(Volume {
            tz: tz.name().to_string(),
            from: start_of_day(tz, first),
            to: now,
            kept_since: kept.kept_since,
            days,
            total,
            rules: rows,
        })
    }
}

/// The first moment of a local date, in UTC. When midnight does not exist
/// (a daylight-saving gap) it is the first time after it that does.
fn start_of_day(tz: Tz, day: NaiveDate) -> DateTime<Utc> {
    (0..24)
        .find_map(|h| {
            let t = day.and_hms_opt(h, 0, 0)?;
            tz.from_local_datetime(&t).earliest()
        })
        .map_or_else(
            || day.and_time(chrono::NaiveTime::MIN).and_utc(),
            |t| t.with_timezone(&Utc),
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TriageUpdate;
    use soc_detect::{AlertHistory, HistoryEntry};
    use soc_notify::Alert;

    fn at(s: &str) -> DateTime<Utc> {
        s.parse().unwrap()
    }

    fn entry(id: &str, rule: &str, fired: &str) -> HistoryEntry {
        let t = at(fired);
        HistoryEntry {
            alert: Alert {
                id: id.into(),
                rule_id: rule.into(),
                rule_name: format!("Name of {rule}"),
                severity: Severity::High,
                description: None,
                fired_at: t,
                window_from: t,
                window_to: t,
                row_count: 1,
                truncated: false,
                columns: vec![],
                rows: vec![],
                sql: "SELECT 1".into(),
                ..Default::default()
            },
            deliveries: vec![],
        }
    }

    fn rule(id: &str, enabled: bool, created: &str) -> RuleInfo {
        RuleInfo {
            id: id.into(),
            name: format!("Rule {id}"),
            severity: Severity::Medium,
            enabled,
            created: at(created),
        }
    }

    fn service(alerts: &[(&str, &str, &str)]) -> CaseService {
        let h = AlertHistory::in_memory();
        for (id, rule, fired) in alerts {
            h.append(&entry(id, rule, fired)).unwrap();
        }
        CaseService::in_memory(h)
    }

    fn close(s: &CaseService, id: &str, d: &str) {
        let u: TriageUpdate =
            serde_json::from_value(serde_json::json!({"status": "closed", "disposition": d}))
                .unwrap();
        s.triage(id, u, "ana").unwrap();
    }

    const NOW: &str = "2026-12-07T10:00:00Z";

    fn run(s: &CaseService, days: u32, tz: &str, rules: &[RuleInfo]) -> Volume {
        s.volume(&VolumeQuery::new(days, tz).unwrap(), rules, at(NOW))
            .unwrap()
    }

    fn row<'a>(v: &'a Volume, id: &str) -> &'a RuleVolume {
        v.rules.iter().find(|r| r.rule_id == id).unwrap()
    }

    #[test]
    fn the_day_depends_on_the_zone() {
        let s = service(&[("a1", "r1", "2026-12-06T17:30:00Z")]);
        let taipei = run(&s, 3, "Asia/Taipei", &[]);
        assert_eq!(taipei.tz, "Asia/Taipei");
        assert_eq!(taipei.days.last().unwrap().to_string(), "2026-12-07");
        assert_eq!(taipei.total.per_day, [0, 0, 1], "17:30Z is 01:30 next day");
        assert_eq!(taipei.from, at("2026-12-04T16:00:00Z"));
        let utc = run(&s, 3, "UTC", &[]);
        assert_eq!(utc.days.last().unwrap().to_string(), "2026-12-07");
        assert_eq!(utc.total.per_day, [0, 1, 0]);
        assert_eq!(utc.from, at("2026-12-05T00:00:00Z"));
        assert_eq!(utc.to, at(NOW));
    }

    #[test]
    fn counts_how_alerts_were_closed() {
        let s = service(&[
            ("a1", "r1", "2026-12-07T01:00:00Z"),
            ("a2", "r1", "2026-12-07T02:00:00Z"),
            ("a3", "r1", "2026-12-06T02:00:00Z"),
            ("a4", "r1", "2026-12-06T03:00:00Z"),
            ("a5", "r1", "2026-12-05T03:00:00Z"),
            ("a6", "r2", "2026-12-05T03:00:00Z"),
        ]);
        close(&s, "a2", "true_positive");
        close(&s, "a3", "benign");
        close(&s, "a4", "false_positive");
        close(&s, "a5", "benign");
        let ack: TriageUpdate = serde_json::from_value(serde_json::json!({"note": "x"})).unwrap();
        s.triage("a1", ack, "ana").unwrap();
        let v = run(&s, 7, "UTC", &[rule("r1", true, "2026-01-01T00:00:00Z")]);
        let r = row(&v, "r1");
        let c = &r.counts;
        assert_eq!(
            (
                c.alerts,
                c.open,
                c.true_positive,
                c.benign,
                c.false_positive
            ),
            (5, 1, 1, 2, 1)
        );
        assert_eq!(row(&v, "r2").counts.open, 1, "no record is open");
        assert_eq!(v.total.alerts, 6);
        assert_eq!(v.total.open, 2);
        assert_eq!(r.last_fired, Some(at("2026-12-07T02:00:00Z")));
    }

    #[test]
    fn silent_enabled_rules_show_and_deleted_ones_keep_their_alerts() {
        let s = service(&[
            ("a1", "gone", "2026-11-01T00:00:00Z"),
            ("a2", "gone", "2026-12-06T00:00:00Z"),
            ("a3", "off", "2026-11-01T00:00:00Z"),
        ]);
        let rules = [
            rule("quiet", true, "2026-01-01T00:00:00Z"),
            rule("off", false, "2026-01-01T00:00:00Z"),
            rule("off2", false, "2026-01-01T00:00:00Z"),
        ];
        let v = run(&s, 7, "UTC", &rules);
        let ids: Vec<&str> = v.rules.iter().map(|r| r.rule_id.as_str()).collect();
        assert_eq!(ids, ["gone", "quiet"]);
        let q = row(&v, "quiet");
        assert_eq!((q.counts.alerts, q.enabled), (0, Some(true)));
        assert_eq!(q.counts.per_day, [0; 7]);
        assert_eq!(q.last_fired, None);
        let g = row(&v, "gone");
        assert_eq!(g.enabled, None);
        assert_eq!(g.rule_name, "Name of gone");
        assert_eq!(g.severity, Severity::High);
        // Its older alert is outside the window.
        assert_eq!(g.counts.alerts, 1);
        // A disabled rule shows once it has alerts in the window.
        assert_eq!(row(&run(&s, 90, "UTC", &rules), "off").enabled, Some(false));
    }

    #[test]
    fn active_days_follow_creation_and_what_the_history_keeps() {
        let s = service(&[("a1", "r1", "2026-12-07T01:00:00Z")]);
        let rules = [
            rule("r1", true, "2026-12-04T12:00:00Z"),
            rule("old", true, "2026-01-01T00:00:00Z"),
            rule("future", true, "2026-12-08T00:00:00Z"),
        ];
        let v = run(&s, 7, "UTC", &rules);
        assert_eq!(row(&v, "r1").counts.active_days, 4, "Dec 4 to 7");
        assert_eq!(row(&v, "old").counts.active_days, 7);
        assert_eq!(row(&v, "future").counts.active_days, 0);
        assert_eq!(v.total.active_days, 7, "the earliest rule");
        // Alerts older than the rule's stored creation time: it existed then.
        let early = service(&[("e1", "r1", "2026-12-03T01:00:00Z")]);
        let v = run(&early, 7, "UTC", &rules[..1]);
        assert_eq!(row(&v, "r1").counts.active_days, 5, "Dec 3 to 7");
        assert_eq!(v.total.active_days, 5);
        // A rotated history: the old file's first alert is Dec 5.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("alert_history.jsonl");
        let line = |e: HistoryEntry| format!("{}\n", serde_json::to_string(&e).unwrap());
        std::fs::write(
            path.with_extension("jsonl.1"),
            line(entry("k1", "r1", "2026-12-05T08:00:00Z")),
        )
        .unwrap();
        std::fs::write(&path, line(entry("k2", "r1", "2026-12-07T01:00:00Z"))).unwrap();
        let s = CaseService::in_memory(AlertHistory::open(&path));
        let v = run(&s, 7, "UTC", &rules);
        assert_eq!(v.kept_since, Some(at("2026-12-05T08:00:00Z")));
        assert_eq!(row(&v, "r1").counts.active_days, 3, "Dec 5 to 7");
        assert_eq!(row(&v, "old").counts.active_days, 3);
        assert_eq!(v.total.active_days, 3);
        assert_eq!(v.total.alerts, 2);
    }

    #[test]
    fn rows_are_sorted_and_per_day_adds_up() {
        let s = service(&[
            ("a1", "b", "2026-12-07T01:00:00Z"),
            ("a2", "b", "2026-12-07T02:00:00Z"),
            ("a3", "a", "2026-12-06T02:00:00Z"),
            ("a4", "a", "2026-12-06T03:00:00Z"),
            ("a5", "c", "2026-12-06T03:00:00Z"),
            ("a6", "d", "2026-12-06T03:00:00Z"),
        ]);
        close(&s, "a3", "benign");
        close(&s, "a5", "benign");
        let rules = [
            rule("a", true, "2026-01-01T00:00:00Z"),
            rule("b", true, "2026-01-01T00:00:00Z"),
            rule("c", true, "2026-01-01T00:00:00Z"),
            rule("d", true, "2026-01-01T00:00:00Z"),
        ];
        let v = run(&s, 5, "UTC", &rules);
        // Equal alerts: most open first; then by name.
        let ids: Vec<&str> = v.rules.iter().map(|r| r.rule_id.as_str()).collect();
        assert_eq!(ids, ["b", "a", "d", "c"]);
        for r in &v.rules {
            assert_eq!(r.counts.per_day.len(), v.days.len());
            assert_eq!(r.counts.per_day.iter().sum::<usize>(), r.counts.alerts);
        }
        assert_eq!(v.total.per_day, [0, 0, 0, 4, 2]);
        assert_eq!(v.total.per_day.iter().sum::<usize>(), v.total.alerts);
    }

    #[test]
    fn outside_the_window_and_future_alerts() {
        let s = service(&[
            ("a1", "r", "2026-12-07T23:00:00Z"),
            ("a2", "r", "2026-12-08T00:30:00Z"),
            ("a3", "r", "2026-11-30T23:59:00Z"),
        ]);
        let v = run(&s, 7, "UTC", &[]);
        assert_eq!(
            v.total.alerts, 1,
            "after now counts today; tomorrow and older do not"
        );
        assert_eq!(v.rules[0].last_fired, Some(at("2026-12-08T00:30:00Z")));
    }

    #[test]
    fn the_first_day_starts_after_a_daylight_saving_gap() {
        // Havana's clocks skip 00:00 to 01:00 on 2026-03-08.
        let day = NaiveDate::from_ymd_opt(2026, 3, 8).unwrap();
        let tz = parse_tz("America/Havana").unwrap();
        assert_eq!(start_of_day(tz, day), at("2026-03-08T05:00:00Z"));
    }

    #[test]
    fn bad_queries_are_refused() {
        for days in [0, 91] {
            assert!(matches!(
                VolumeQuery::new(days, "UTC"),
                Err(CaseError::Invalid(m)) if m == "days is 1 to 90"
            ));
        }
        assert!(matches!(
            VolumeQuery::new(7, "Mars/Base"),
            Err(CaseError::Invalid(m)) if m.contains("unknown time zone `Mars/Base`")
        ));
        let s = service(&[]);
        let q = VolumeQuery {
            days: 0,
            tz: chrono_tz::UTC,
        };
        assert!(s.volume(&q, &[], at(NOW)).is_err());
        assert!(VolumeQuery::new(90, "UTC").is_ok());
        assert!(VolumeQuery::new(1, "UTC").is_ok());
    }
}
