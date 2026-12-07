//! What a whole period raised, with or without an operation in it.
//!
//! A score of "steps detected" says nothing about the cost of detecting
//! them. The same rules also fire on everyday work, and that is what an
//! analyst reads. So every alert in the period counts, per entity and day,
//! including the alerts that fall outside every operation and in periods
//! where no operation ran: those are benign by construction.
//!
//! An entity is the host an alert's evidence names (`host:lab01`), or
//! `(no host)` for evidence that names none (web access logs). A case is
//! counted for its subject on the day it opened (a case about an address or
//! a user is about evidence that names no host). The caller supplies the
//! cases, from the real grouper.
//!
//! 一段期間內一共發出了什麼，不論當時有沒有演練。每個告警都計入（依實體與日期），
//! 包括演練之外、以及完全沒有演練的期間：這些依定義都是正常活動。

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, NaiveDate, Utc};
use serde::Serialize;

use crate::score::Detection;

/// The entity of evidence that names no host.
pub const NO_HOST: &str = "(no host)";

/// A case the grouper opened, as the counter needs it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct CaseRecord {
    /// The case's subject as the counters name entities: `host:name`, or
    /// [`NO_HOST`] for a case about evidence that names no host.
    pub entity: String,
    pub opened: DateTime<Utc>,
    /// Alerts in the case when the period ended.
    pub alerts: usize,
}

/// One entity on one UTC day.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct EntityDay {
    pub entity: String,
    pub day: NaiveDate,
    /// Alerts whose evidence names the entity that day.
    pub alerts: usize,
    /// Different rules among them.
    pub rules: usize,
    /// Alerts among them that tie to a step of an operation.
    pub tied: usize,
    /// Cases opened for the entity that day.
    pub cases: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Exposure {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub rows: Vec<EntityDay>,
    /// Alerts in the period (an alert about two hosts counts once here).
    pub alerts: usize,
    /// Alerts among them that tie to a step.
    pub tied: usize,
    pub cases: usize,
}

/// The entities an alert is about, and when its evidence for each begins.
fn entities(d: &Detection) -> BTreeMap<String, DateTime<Utc>> {
    let mut out: BTreeMap<String, DateTime<Utc>> = BTreeMap::new();
    for h in &d.hits {
        let entity = h.host.as_deref().map_or_else(
            || NO_HOST.to_string(),
            |h| format!("host:{}", h.to_ascii_lowercase()),
        );
        let at = out.entry(entity).or_insert(h.from);
        *at = (*at).min(h.from);
    }
    out
}

#[derive(Default)]
struct Acc {
    alerts: usize,
    rules: BTreeSet<String>,
    tied: usize,
    cases: usize,
}

impl Exposure {
    /// Counts `detections` (every alert of the period at the severity that
    /// counts) and `cases`. `tied[i]` says whether detection `i` ties to a
    /// step.
    pub fn compute(
        period: (DateTime<Utc>, DateTime<Utc>),
        detections: &[Detection],
        tied: &[bool],
        cases: &[CaseRecord],
    ) -> Exposure {
        let mut acc: BTreeMap<(NaiveDate, String), Acc> = BTreeMap::new();
        for (i, d) in detections.iter().enumerate() {
            for (entity, first) in entities(d) {
                let a = acc.entry((first.date_naive(), entity)).or_default();
                a.alerts += 1;
                a.rules.insert(d.rule.clone());
                a.tied += usize::from(tied.get(i).copied().unwrap_or(false));
            }
        }
        for c in cases {
            acc.entry((c.opened.date_naive(), c.entity.clone()))
                .or_default()
                .cases += 1;
        }
        Exposure {
            from: period.0,
            to: period.1,
            rows: acc
                .into_iter()
                .map(|((day, entity), a)| EntityDay {
                    entity,
                    day,
                    alerts: a.alerts,
                    rules: a.rules.len(),
                    tied: a.tied,
                    cases: a.cases,
                })
                .collect(),
            alerts: detections.len(),
            tied: tied.iter().filter(|t| **t).count(),
            cases: cases.len(),
        }
    }

    /// The entity and day with the most alerts (the first, when tied).
    pub fn worst(&self) -> Option<&EntityDay> {
        self.rows
            .iter()
            .fold(None, |best: Option<&EntityDay>, r| match best {
                Some(b) if b.alerts >= r.alerts => Some(b),
                _ => Some(r),
            })
    }

    /// Entities with an alert or a case in the period.
    pub fn entities(&self) -> usize {
        self.rows
            .iter()
            .map(|r| r.entity.as_str())
            .collect::<BTreeSet<_>>()
            .len()
    }
}

#[cfg(test)]
mod tests {
    use chrono::Datelike as _;

    use super::*;
    use crate::score::Hit;
    use soc_notify::Severity;

    fn at(day: u32, s: &str) -> DateTime<Utc> {
        crate::caldera::parse_time(&format!("2026-12-{day:02}T{s}Z")).unwrap()
    }

    fn det(rule: &str, hits: &[(&str, Option<&str>)]) -> Detection {
        Detection {
            id: rule.into(),
            rule: rule.into(),
            severity: Severity::High,
            fired_at: None,
            hits: hits
                .iter()
                .map(|(t, host)| Hit {
                    from: at(3, t),
                    to: at(3, t),
                    host: host.map(str::to_string),
                    text: None,
                    uids: vec![],
                })
                .collect(),
        }
    }

    #[test]
    fn counts_alerts_and_cases_per_entity_and_day_with_no_operation() {
        let dets = [
            det(
                "a",
                &[("03:00:00", Some("Lab01")), ("03:05:00", Some("lab01"))],
            ),
            det("b", &[("03:10:00", Some("lab01"))]),
            det("a", &[("04:00:00", Some("lab02"))]),
            // About two hosts: once in the total, once per host.
            det(
                "c",
                &[("05:00:00", Some("lab01")), ("05:00:00", Some("lab02"))],
            ),
            det("web", &[("06:00:00", None)]),
        ];
        let tied = [true, false, false, false, false];
        let cases = [
            CaseRecord {
                entity: "host:lab01".into(),
                opened: at(3, "03:10:00"),
                alerts: 2,
            },
            CaseRecord {
                entity: "ip:198.51.100.7".into(),
                opened: at(4, "00:10:00"),
                alerts: 3,
            },
        ];
        let e = Exposure::compute((at(3, "00:00:00"), at(5, "00:00:00")), &dets, &tied, &cases);
        assert_eq!((e.alerts, e.tied, e.cases), (5, 1, 2));
        let row = |entity: &str, day: u32| {
            e.rows
                .iter()
                .find(|r| r.entity == entity && r.day.day0() + 1 == day)
                .unwrap_or_else(|| panic!("{entity} {day}"))
        };
        let lab01 = row("host:lab01", 3);
        assert_eq!(
            (lab01.alerts, lab01.rules, lab01.tied, lab01.cases),
            (3, 3, 1, 1)
        );
        assert_eq!(row("host:lab02", 3).alerts, 2);
        assert_eq!(row(NO_HOST, 3).alerts, 1);
        let ip = row("ip:198.51.100.7", 4);
        assert_eq!(
            (ip.alerts, ip.cases),
            (0, 1),
            "a case with no alert row of its own"
        );
        assert_eq!(e.entities(), 4);
        assert_eq!(
            e.worst().map(|r| (r.entity.as_str(), r.alerts)),
            Some(("host:lab01", 3))
        );
    }

    #[test]
    fn an_empty_period_is_all_zeros() {
        let e = Exposure::compute((at(3, "00:00:00"), at(4, "00:00:00")), &[], &[], &[]);
        assert_eq!((e.alerts, e.tied, e.cases, e.entities()), (0, 0, 0, 0));
        assert!(e.worst().is_none());
    }
}
