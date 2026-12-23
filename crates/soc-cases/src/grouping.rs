//! Automatic grouping of related alerts into cases.
//!
//! An attack rarely trips one rule. A web shell on one host sets off "web
//! server account started a shell", then "command changes authorized_keys",
//! then "search for SUID programs": three medium or high alerts that an
//! analyst should read as one story. The grouper watches the alert history
//! and puts alerts about the same subject into one case:
//!
//! - **Subject.** The entity the alert is about: since ADR 0031 a
//!   single-event rule raises one alert per entity, and the alert names it.
//!   Otherwise the first of these found in the alert's rows: the AI agent
//!   (`agent_id`, ADR 0047), the host
//!   (`device_hostname`, `ComputerName`, `hostname`, `host`), the session
//!   (`session_id`), the user (`actor_user_name`, `user`, `User`), the
//!   source address (`src_endpoint_ip`, `src_ip`, `c-ip`). Host comes first
//!   because users such as `root` or `www-data` exist everywhere. A summary
//!   alert (a run over the cap) is about no one entity and is left alone.
//! - **Activity that goes on.** When an alert gains evidence (its entity or
//!   burst kept matching), the cases holding it show the new row count, and
//!   an open automatic case counts as updated, so later alerts about the
//!   subject still join it.
//! - **When.** A case opens when a second alert about the same subject
//!   fires within the window (default one hour); the first alert joins it.
//!   Later alerts about that subject join while the case is open and was
//!   updated within the window. A single alert stays a single alert.
//! - **Severity.** The case takes the highest severity of its alerts, one
//!   level higher once its alerts come from `escalate_after_rules` different
//!   rules (default 3): three medium signals make one high case.
//! - **Hands off.** Grouped alerts stay `new` in the queue, and analysts can
//!   move alerts in and out of automatic cases like any other. Closed cases
//!   are never reopened; a new case starts instead.

use std::time::Duration;

use chrono::{DateTime, Utc};
use soc_detect::{AlertHistory, EvidenceNote, HistoryEntry, HistoryPos};
use soc_notify::{Alert, Severity};
use tokio_util::sync::CancellationToken;

use crate::{Case, CaseEvent, CaseService, CaseStatus, Result, TimelineEntry, attach_as};

/// Who automatic cases are by. Not a valid username (it has a space).
pub const ACTOR: &str = "auto grouping";

#[derive(Debug, Clone)]
pub struct GroupOptions {
    /// Alerts about one subject this close together are grouped.
    pub window: chrono::TimeDelta,
    /// A case with alerts from this many different rules is raised one level.
    pub escalate_after_rules: usize,
}

impl Default for GroupOptions {
    fn default() -> Self {
        Self {
            window: chrono::TimeDelta::hours(1),
            escalate_after_rules: 3,
        }
    }
}

/// The subject of an alert as `kind:value`: the entity it is about (ADR
/// 0031), or its first row that names one. A summary of many entities is
/// about none. See [`soc_detect::entity`].
pub fn subject(a: &Alert) -> Option<String> {
    soc_detect::entity::subject(a)
}

fn raise(s: Severity) -> Severity {
    match s {
        Severity::Info => Severity::Low,
        Severity::Low => Severity::Medium,
        Severity::Medium => Severity::High,
        Severity::High | Severity::Critical => Severity::Critical,
    }
}

/// The severity a grouped case should have.
fn case_severity(case: &Case, opts: &GroupOptions) -> Severity {
    let top = case
        .alerts
        .iter()
        .map(|a| a.severity)
        .max()
        .unwrap_or_default();
    let mut rules: Vec<&str> = case.alerts.iter().map(|a| a.rule_id.as_str()).collect();
    rules.sort();
    rules.dedup();
    if opts.escalate_after_rules > 0 && rules.len() >= opts.escalate_after_rules {
        raise(top)
    } else {
        top
    }
}

/// What [`CaseService::group_alert`] did.
#[derive(Debug, Clone, PartialEq)]
pub enum Grouped {
    /// No subject, already in a case, or too old.
    Skipped,
    /// The only recent alert about its subject; waits for a second.
    Alone,
    Opened {
        case_id: String,
    },
    Joined {
        case_id: String,
        raised: bool,
    },
}

impl CaseService {
    /// Puts one alert into the open automatic case for its subject, opening
    /// one if another recent alert shares the subject. `recent` is the alert
    /// history, newest first (read once per batch by the caller).
    pub fn group_alert(
        &self,
        e: &HistoryEntry,
        recent: &[HistoryEntry],
        opts: &GroupOptions,
        now: DateTime<Utc>,
    ) -> Result<Grouped> {
        let a = &e.alert;
        if now - a.fired_at > opts.window {
            return Ok(Grouped::Skipped);
        }
        let Some(key) = subject(a) else {
            return Ok(Grouped::Skipped);
        };
        self.with_both(|triage, cases| {
            if triage.get(&a.id).is_some_and(|t| t.case_id.is_some()) {
                return Ok(Grouped::Skipped);
            }
            // An open automatic case about this subject, recently active:
            // one grouping opened, or one an escalation opened.
            let escalated: std::collections::BTreeSet<String> = triage
                .values()
                .filter_map(|t| t.escalation.as_ref().map(|r| r.case_id.clone()))
                .collect();
            if let Some(case) = cases.iter_mut().find(|c| {
                (c.created_by == ACTOR || escalated.contains(&c.id))
                    && c.status != CaseStatus::Closed
                    && c.entities.contains(&key)
                    && a.fired_at - c.updated <= opts.window
            }) {
                attach_as(case, vec![e.clone()], triage, now, ACTOR, false)?;
                let before = case.severity;
                let after = case_severity(case, opts).max(before);
                let raised = after > before;
                if raised {
                    case.severity = after;
                    case.timeline.push(TimelineEntry {
                        at: now,
                        by: ACTOR.into(),
                        event: CaseEvent::Edited {
                            fields: vec!["severity".into()],
                        },
                    });
                }
                case.updated = now;
                return Ok(Grouped::Joined {
                    case_id: case.id.clone(),
                    raised,
                });
            }
            // Other recent alerts about the subject, not in a case yet.
            let mut members: Vec<HistoryEntry> = recent
                .iter()
                .filter(|o| {
                    o.alert.id != a.id
                        && (a.fired_at - o.alert.fired_at).abs() <= opts.window
                        && !triage.get(&o.alert.id).is_some_and(|t| t.case_id.is_some())
                        && subject(&o.alert).as_deref() == Some(key.as_str())
                })
                .cloned()
                .collect();
            if members.is_empty() {
                return Ok(Grouped::Alone);
            }
            members.sort_by_key(|o| o.alert.fired_at);
            members.push(e.clone());
            let (kind, value) = key.split_once(':').unwrap_or(("subject", &key));
            let mut case = Case {
                id: uuid::Uuid::now_v7().to_string(),
                title: format!("{} {value}: related alerts", title_kind(kind))
                    .chars()
                    .take(crate::MAX_TITLE)
                    .collect(),
                description: format!(
                    "Opened automatically: alerts about {kind} {value} within {} minutes of each other are grouped here.\n\
                     自動建立：{kind} {value} 在 {} 分鐘內的相關告警會歸入此案件。",
                    opts.window.num_minutes(),
                    opts.window.num_minutes()
                ),
                severity: Severity::Info,
                status: CaseStatus::Open,
                disposition: None,
                assignee: None,
                alerts: Vec::new(),
                entities: vec![key.clone()],
                created: now,
                created_by: ACTOR.into(),
                updated: now,
                timeline: vec![TimelineEntry {
                    at: now,
                    by: ACTOR.into(),
                    event: CaseEvent::Created,
                }],
                tlp: Default::default(),
                pap: Default::default(),
                template: None,
                tasks: Vec::new(),
                observables: Vec::new(),
            };
            attach_as(&mut case, members, triage, now, ACTOR, false)?;
            case.severity = case_severity(&case, opts);
            let id = case.id.clone();
            cases.push(case);
            Ok(Grouped::Opened { case_id: id })
        })
    }
}

impl CaseService {
    /// Records evidence that alerts gained after they fired (ADR 0031): the
    /// cases holding them show the new row count; an open automatic case
    /// counts as updated, so later alerts about its subject still join it,
    /// and its timeline gets one line per alert, updated in place while the
    /// alert keeps growing.
    pub fn note_evidence(&self, notes: &[EvidenceNote], now: DateTime<Utc>) -> Result<()> {
        self.with_both(|triage, cases| {
            let escalated: std::collections::BTreeSet<String> = triage
                .values()
                .filter_map(|t| t.escalation.as_ref().map(|r| r.case_id.clone()))
                .collect();
            for n in notes {
                for case in cases.iter_mut() {
                    let Some(a) = case.alerts.iter_mut().find(|a| a.id == n.alert_id) else {
                        continue;
                    };
                    a.row_count = if n.added {
                        a.row_count + n.row_count
                    } else {
                        n.row_count
                    };
                    let rows = a.row_count;
                    if case.status == CaseStatus::Closed
                        || !(case.created_by == ACTOR || escalated.contains(&case.id))
                    {
                        continue;
                    }
                    case.updated = now;
                    let same = |e: &TimelineEntry| {
                        matches!(&e.event, CaseEvent::EvidenceAdded { id, .. } if *id == n.alert_id)
                    };
                    match case.timeline.last_mut() {
                        Some(last) if same(last) => {
                            last.at = now;
                            last.event = CaseEvent::EvidenceAdded {
                                id: n.alert_id.clone(),
                                rows,
                            };
                        }
                        _ => case.timeline.push(TimelineEntry {
                            at: now,
                            by: ACTOR.into(),
                            event: CaseEvent::EvidenceAdded {
                                id: n.alert_id.clone(),
                                rows,
                            },
                        }),
                    }
                }
            }
            Ok(())
        })
    }
}

fn title_kind(kind: &str) -> &'static str {
    match kind {
        "agent" => "Agent",
        "host" => "Host",
        "session" => "Session",
        "user" => "User",
        "ip" => "Source",
        _ => "Subject",
    }
}

/// Watches the alert history and groups new alerts.
pub struct Grouper {
    cases: CaseService,
    history: AlertHistory,
    opts: GroupOptions,
    pos: Option<HistoryPos>,
    /// Added evidence already counted, by alert and window end: a run
    /// repeated after a failed write writes its lines again, and the
    /// history counts such a line once, so cases do too.
    counted: std::collections::VecDeque<(String, DateTime<Utc>)>,
}

/// Added-evidence lines remembered for [`Grouper::counted`].
const COUNTED: usize = 10_000;

impl Grouper {
    pub fn new(cases: CaseService, history: AlertHistory, opts: GroupOptions) -> Self {
        Self {
            cases,
            history,
            opts,
            pos: None,
            counted: Default::default(),
        }
    }

    /// Groups the alerts fired since the last call. Alerts older than the
    /// window (from before a restart) are left alone.
    pub fn tick(&mut self) -> Result<Vec<Grouped>> {
        let (entries, notes, next) = self.history.read_since_with_evidence(self.pos)?;
        self.pos = Some(next);
        let now = Utc::now();
        let notes: Vec<EvidenceNote> = notes
            .into_iter()
            .filter(|n| {
                if !n.added {
                    return true;
                }
                let key = (n.alert_id.clone(), n.window_to);
                if self.counted.contains(&key) {
                    return false;
                }
                if self.counted.len() >= COUNTED {
                    self.counted.pop_front();
                }
                self.counted.push_back(key);
                true
            })
            .collect();
        if !notes.is_empty() {
            self.cases.note_evidence(&notes, now)?;
        }
        // A rule in test mode opens and joins no case (ADR 0037).
        let entries: Vec<HistoryEntry> = entries.into_iter().filter(|e| !e.alert.test).collect();
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        let recent: Vec<HistoryEntry> = self
            .history
            .all()?
            .iter()
            .rev()
            .take_while(|e| now - e.alert.fired_at <= self.opts.window * 2)
            .filter(|e| !e.alert.test)
            .cloned()
            .collect();
        let mut out = Vec::new();
        for e in &entries {
            let g = self.cases.group_alert(e, &recent, &self.opts, now)?;
            match &g {
                Grouped::Opened { case_id } => {
                    tracing::info!(case = %case_id, alert = %e.alert.id, "opened a case for related alerts");
                }
                Grouped::Joined { case_id, raised } => {
                    tracing::info!(case = %case_id, alert = %e.alert.id, raised, "alert joined a case");
                }
                _ => {}
            }
            out.push(g);
        }
        Ok(out)
    }

    /// Checks every `every` until `shutdown`.
    pub async fn run(mut self, every: Duration, shutdown: CancellationToken) {
        loop {
            // Reading the history blocks; keep it off the runtime.
            let mut me = self;
            let (back, res) = match tokio::task::spawn_blocking(move || {
                let r = me.tick();
                (me, r)
            })
            .await
            {
                Ok(v) => v,
                Err(e) => {
                    tracing::error!(error = %e, "alert grouping stopped");
                    return;
                }
            };
            self = back;
            if let Err(e) = res {
                tracing::warn!(error = %e, "alert grouping");
            }
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(every) => {}
            }
        }
    }
}
