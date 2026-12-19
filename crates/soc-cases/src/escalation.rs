//! Escalation of an alert after automatic triage: the alert goes into a
//! case (its own, or a new one) at a raised severity, with a comment that
//! says why. Escalation only raises: it never lowers a severity, closes a
//! case or changes the alert's status, and a closed alert or case is left
//! as it is.
//!
//! An escalation is recorded on the alert's triage record, in the same save
//! as the case, with the notification to send and the channels still to
//! tell. So it happens once per alert (a second call changes nothing), and
//! a notification that failed, or that a restart cut off, is still there to
//! send: [`CaseService::pending_escalations`] lists them and
//! [`CaseService::record_deliveries`] records each round of attempts.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use soc_notify::{Alert, Severity};

use crate::{
    AlertStatus, Case, CaseEvent, CaseService, CaseStatus, MAX_TITLE, Result, TimelineEntry,
    attach_as, clean_text, grouping,
};

/// Channels told about one escalation at most.
pub const MAX_CHANNELS: usize = 10;

/// How recently an automatic case must have changed for an escalated alert
/// about the same subject to join it.
const JOIN_WINDOW: chrono::TimeDelta = chrono::TimeDelta::hours(1);

/// What [`CaseService::escalate`] did.
#[derive(Debug, Clone, PartialEq)]
pub struct Escalated {
    /// The alert's case; `None` only when the alert is closed and in no case.
    pub case_id: Option<String>,
    /// A new case was opened for the alert.
    pub opened: bool,
    /// The case's severity went up.
    pub raised: bool,
    /// The alert or its case is closed, so nothing changed.
    pub closed: bool,
    /// The alert was escalated before, so nothing changed.
    pub earlier: bool,
}

/// An alert's escalation, kept on its triage record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EscalationRecord {
    pub at: DateTime<Utc>,
    pub by: String,
    pub case_id: String,
    pub severity: Severity,
    /// The notification to send. Built by the caller from facts it checked;
    /// kept so a later attempt sends the same message.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<Alert>,
    /// Channels still to tell.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending: Vec<String>,
    /// Channels told.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub delivered: Vec<String>,
    /// Channels given up on, as `name: why`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub dropped: Vec<String>,
    /// Failed attempts to tell a channel.
    #[serde(default)]
    pub attempts: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_attempt: Option<DateTime<Utc>>,
}

/// An escalation with channels still to tell.
#[derive(Debug, Clone, PartialEq)]
pub struct PendingEscalation {
    pub alert_id: String,
    pub record: EscalationRecord,
    /// An analyst closed the alert or its case since: they decided, so a
    /// page would only repeat it.
    pub closed: bool,
}

/// How one attempt to tell a channel went.
#[derive(Debug, Clone, PartialEq)]
pub enum Delivery {
    Delivered,
    /// Try again later.
    Failed,
    /// Give up on this channel, and why.
    Dropped(String),
}

impl CaseService {
    /// Puts alert `id` in a case at `severity` or above, with `comment` by
    /// `by`, and records the escalation with the notification `message`
    /// builds (given the case id) for the `notify` channels. An alert
    /// already in an open case raises that case; an alert in no case gets a
    /// new one about its subject; the alert stays `new` in the queue. An
    /// alert escalated before, or a closed alert or case, is left as it is.
    pub fn escalate(
        &self,
        id: &str,
        severity: Severity,
        comment: &str,
        by: &str,
        notify: &[String],
        message: impl FnOnce(&str) -> Alert,
    ) -> Result<Escalated> {
        let comment = clean_text(Some(comment), "comment")?.unwrap_or_default();
        let alerts = self.lookup_alerts(&[id.to_string()])?;
        let now = Utc::now();
        let mut pending: Vec<String> = Vec::new();
        for n in notify {
            if !pending.contains(n) && pending.len() < MAX_CHANNELS {
                pending.push(n.clone());
            }
        }
        self.with_both(|triage, cases| {
            let t = triage.get(id).cloned().unwrap_or_default();
            if let Some(r) = &t.escalation {
                return Ok(Escalated {
                    case_id: Some(r.case_id.clone()),
                    opened: false,
                    raised: false,
                    closed: false,
                    earlier: true,
                });
            }
            let existing = t
                .case_id
                .clone()
                .and_then(|c| cases.iter().position(|x| x.id == c));
            let left = |case_id: Option<String>| Escalated {
                case_id,
                opened: false,
                raised: false,
                closed: true,
                earlier: false,
            };
            if t.status == AlertStatus::Closed {
                return Ok(left(t.case_id.clone()));
            }
            if let Some(i) = existing
                && cases[i].status == CaseStatus::Closed
            {
                return Ok(left(Some(cases[i].id.clone())));
            }
            // No case yet: an open automatic case about the same subject
            // (grouping's, or an earlier escalation's), recently active,
            // takes the alert, so one incident does not become two cases.
            let subject = grouping::subject(&alerts[0].alert);
            let joined = existing.or_else(|| {
                let key = subject.as_ref()?;
                let escalated: std::collections::BTreeSet<&str> = triage
                    .values()
                    .filter_map(|t| t.escalation.as_ref().map(|r| r.case_id.as_str()))
                    .collect();
                let i = cases.iter().position(|c| {
                    (c.created_by == grouping::ACTOR || escalated.contains(c.id.as_str()))
                        && c.status != CaseStatus::Closed
                        && c.entities.contains(key)
                        && now - c.updated <= JOIN_WINDOW
                })?;
                attach_as(&mut cases[i], alerts.clone(), triage, now, by, false).ok()?;
                Some(i)
            });
            let (case, opened) = match joined {
                Some(i) => (&mut cases[i], false),
                None => {
                    let a = &alerts[0].alert;
                    let mut case = Case {
                        id: uuid::Uuid::now_v7().to_string(),
                        title: format!("Escalated / 已升級: {}", a.rule_name)
                            .chars()
                            .take(MAX_TITLE)
                            .collect(),
                        description: String::new(),
                        severity: Severity::Info,
                        status: CaseStatus::Open,
                        disposition: None,
                        assignee: None,
                        alerts: Vec::new(),
                        // So automatic grouping adds later alerts about the
                        // same subject here, not to a second case.
                        entities: subject.clone().into_iter().collect(),
                        created: now,
                        created_by: by.to_string(),
                        updated: now,
                        timeline: vec![TimelineEntry {
                            at: now,
                            by: by.to_string(),
                            event: CaseEvent::Created,
                        }],
                        tlp: Default::default(),
                        pap: Default::default(),
                        template: None,
                        tasks: Vec::new(),
                        observables: Vec::new(),
                    };
                    attach_as(&mut case, alerts.clone(), triage, now, by, false)?;
                    cases.push(case);
                    (cases.last_mut().expect("just pushed"), true)
                }
            };
            let raised = severity > case.severity;
            if raised {
                case.severity = severity;
                if !opened {
                    case.timeline.push(TimelineEntry {
                        at: now,
                        by: by.to_string(),
                        event: CaseEvent::Edited {
                            fields: vec!["severity".into()],
                        },
                    });
                }
            }
            if !comment.is_empty() {
                case.timeline.push(TimelineEntry {
                    at: now,
                    by: by.to_string(),
                    event: CaseEvent::Comment { text: comment },
                });
            }
            case.updated = now;
            let case_id = case.id.clone();
            let record = EscalationRecord {
                at: now,
                by: by.to_string(),
                case_id: case_id.clone(),
                severity: case.severity,
                message: (!pending.is_empty()).then(|| message(&case_id)),
                pending,
                delivered: Vec::new(),
                dropped: Vec::new(),
                attempts: 0,
                last_attempt: None,
            };
            let t = triage.entry(id.to_string()).or_default();
            t.escalation = Some(record);
            t.updated = Some(now);
            t.updated_by = Some(by.to_string());
            Ok(Escalated {
                case_id: Some(case_id),
                opened,
                raised,
                closed: false,
                earlier: false,
            })
        })
    }

    /// Whether alert `id` or the case it was escalated into is closed now.
    pub fn escalation_closed(&self, id: &str) -> bool {
        let db = self.db.get();
        let Some(t) = db.triage.get(id) else {
            return false;
        };
        t.status == AlertStatus::Closed
            || t.escalation.as_ref().is_some_and(|r| {
                db.cases
                    .iter()
                    .any(|c| c.id == r.case_id && c.status == CaseStatus::Closed)
            })
    }

    /// Escalations since `t` that had channels to tell.
    pub fn escalations_paged_since(&self, t: DateTime<Utc>) -> usize {
        self.db
            .get()
            .triage
            .values()
            .filter_map(|x| x.escalation.as_ref())
            .filter(|r| r.at >= t && r.message.is_some())
            .count()
    }

    /// Escalations with channels still to tell, oldest first.
    pub fn pending_escalations(&self) -> Vec<PendingEscalation> {
        let db = self.db.get();
        let mut out: Vec<PendingEscalation> = db
            .triage
            .iter()
            .filter_map(|(id, t)| {
                let r = t.escalation.as_ref().filter(|r| !r.pending.is_empty())?;
                let case_closed = db
                    .cases
                    .iter()
                    .any(|c| c.id == r.case_id && c.status == CaseStatus::Closed);
                Some(PendingEscalation {
                    alert_id: id.clone(),
                    record: r.clone(),
                    closed: t.status == AlertStatus::Closed || case_closed,
                })
            })
            .collect();
        out.sort_by_key(|p| p.record.at);
        out
    }

    /// Records one round of attempts to tell the channels of alert `id`'s
    /// escalation: delivered and dropped channels leave the pending list; a
    /// failure counts one attempt for the round.
    pub fn record_deliveries(&self, id: &str, results: &[(String, Delivery)]) -> Result<()> {
        let now = Utc::now();
        self.with_both(|triage, _| {
            let Some(r) = triage.get_mut(id).and_then(|t| t.escalation.as_mut()) else {
                return Err(crate::CaseError::NotFound(format!(
                    "escalation of alert {id}"
                )));
            };
            let mut failed = false;
            for (channel, d) in results {
                let Some(i) = r.pending.iter().position(|c| c == channel) else {
                    continue;
                };
                match d {
                    Delivery::Delivered => {
                        r.pending.remove(i);
                        r.delivered.push(channel.clone());
                    }
                    Delivery::Dropped(why) => {
                        r.pending.remove(i);
                        r.dropped.push(format!("{channel}: {why}"));
                    }
                    Delivery::Failed => failed = true,
                }
            }
            if failed {
                r.attempts += 1;
            }
            r.last_attempt = Some(now);
            Ok(())
        })
    }
}
