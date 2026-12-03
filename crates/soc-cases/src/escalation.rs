//! Escalation of an alert after automatic triage: the alert goes into a
//! case (its own, or a new one) at a raised severity, with a comment that
//! says why. Escalation only raises: it never lowers a severity, closes a
//! case or changes the alert's status, and a closed case is left closed.

use chrono::Utc;
use soc_notify::Severity;

use crate::{
    Case, CaseEvent, CaseService, CaseStatus, MAX_TITLE, Result, TimelineEntry, attach_as,
    clean_text,
};

/// What [`CaseService::escalate`] did.
#[derive(Debug, Clone, PartialEq)]
pub struct Escalated {
    pub case_id: String,
    /// A new case was opened for the alert.
    pub opened: bool,
    /// The case's severity went up.
    pub raised: bool,
    /// The alert's case is closed, so nothing changed.
    pub closed: bool,
}

impl CaseService {
    /// Puts alert `id` in a case at `severity` or above, with `comment` by
    /// `by`. An alert already in an open case raises that case; an alert in
    /// no case gets a new one; the alert stays `new` in the queue.
    pub fn escalate(
        &self,
        id: &str,
        severity: Severity,
        comment: &str,
        by: &str,
    ) -> Result<Escalated> {
        let comment = clean_text(Some(comment), "comment")?.unwrap_or_default();
        let alerts = self.lookup_alerts(&[id.to_string()])?;
        let now = Utc::now();
        self.with_both(|triage, cases| {
            let existing = triage.get(id).and_then(|t| t.case_id.clone());
            let (case, opened) = match existing.and_then(|c| cases.iter().position(|x| x.id == c)) {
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
                        entities: Vec::new(),
                        created: now,
                        created_by: by.to_string(),
                        updated: now,
                        timeline: vec![TimelineEntry {
                            at: now,
                            by: by.to_string(),
                            event: CaseEvent::Created,
                        }],
                    };
                    attach_as(&mut case, alerts.clone(), triage, now, by, false)?;
                    cases.push(case);
                    (cases.last_mut().expect("just pushed"), true)
                }
            };
            if case.status == CaseStatus::Closed {
                return Ok(Escalated {
                    case_id: case.id.clone(),
                    opened,
                    raised: false,
                    closed: true,
                });
            }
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
            Ok(Escalated {
                case_id: case.id.clone(),
                opened,
                raised,
                closed: false,
            })
        })
    }
}
