//! Alert triage and cases.
//!
//! Every fired alert (from `soc-detect`'s history) has a triage record: its
//! status (`new`, `acknowledged`, `closed`), who it is assigned to, how it was
//! closed (true positive, benign, false positive) and analysts' notes. A case
//! groups related alerts for an investigation, with its own status, assignee
//! and a timeline of everything that happened to it.
//!
//! Records are kept in one JSON file under the data directory (`cases.json`),
//! written atomically, so triage and cases always change together. Who did
//! what is recorded on every change.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use soc_detect::{AlertHistory, HistoryEntry};
use soc_notify::{Importance, Severity};

pub mod escalation;
pub mod grouping;
#[cfg(test)]
mod tests;
pub mod volume;
pub mod workflow;

pub use workflow::{
    CaseMetrics, CaseTask, CaseTemplate, Observable, Pap, TaskStatus, TaskUpdate, Tlp,
};

#[derive(Debug, thiserror::Error)]
pub enum CaseError {
    #[error("{0}")]
    Invalid(String),
    #[error("{0} not found")]
    NotFound(String),
    #[error("{0}")]
    Conflict(String),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}

pub type Result<T> = std::result::Result<T, CaseError>;

/// Where a fired alert is in triage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertStatus {
    #[default]
    New,
    /// Someone is looking at it.
    Acknowledged,
    Closed,
}

/// How an alert or case was closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    /// Real malicious or unwanted activity.
    TruePositive,
    /// Real activity that is expected or allowed.
    Benign,
    /// The rule matched something it should not have.
    FalsePositive,
}

/// An analyst's note.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Note {
    pub at: DateTime<Utc>,
    pub by: String,
    pub text: String,
}

/// Triage record of one fired alert.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct Triage {
    pub status: AlertStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignee: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<Disposition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<Note>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    /// Set once automatic triage escalated the alert.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub escalation: Option<escalation::EscalationRecord>,
}

/// A fired alert with its triage record.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct QueueItem {
    #[serde(flatten)]
    pub entry: HistoryEntry,
    pub triage: Triage,
}

/// Changes to an alert's triage. Fields left out stay as they are.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TriageUpdate {
    pub status: Option<AlertStatus>,
    /// `null` unassigns.
    #[serde(default, deserialize_with = "double_option")]
    pub assignee: Option<Option<String>>,
    /// Needed when closing.
    pub disposition: Option<Disposition>,
    pub note: Option<String>,
}

/// Filter for the alert queue. Empty fields match everything.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct QueueFilter {
    pub status: Option<AlertStatus>,
    pub severity: Option<Severity>,
    /// A username, or `none` for unassigned alerts.
    pub assignee: Option<String>,
    pub rule_id: Option<String>,
    pub case_id: Option<String>,
    /// Alerts raised in test mode (ADR 0037): `true` only those, `false`
    /// none of them. Unset: none, unless `rule_id` is set, which lists
    /// all of that rule's alerts.
    #[serde(default)]
    pub test: Option<bool>,
    #[serde(default = "default_limit")]
    pub limit: usize,
    /// The next page: the alerts after this one (the last of the page
    /// before, as `x-next-cursor` gave it). Alerts that fire in between go
    /// at the top and do not move the pages that follow.
    #[serde(default)]
    pub after: Option<String>,
}

fn default_limit() -> usize {
    100
}

/// One page of the alert queue.
#[derive(Debug, Clone)]
pub struct QueuePage {
    pub items: Vec<QueueItem>,
    /// Alerts that match the filter, on every page.
    pub total: usize,
    /// Pass as `after` for the next page; `None` on the last.
    pub next: Option<String>,
}

/// Where a case is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaseStatus {
    #[default]
    Open,
    InProgress,
    Closed,
}

/// What a case keeps of each alert, so it reads well after the alert history
/// has rotated.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaseAlert {
    pub id: String,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: Severity,
    pub fired_at: DateTime<Utc>,
    pub row_count: usize,
    /// The inventory's importance of the alert's entity (ADR 0033).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub importance: Option<Importance>,
    /// The alert's ATT&CK techniques and tactics (ADR 0036).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack: Vec<String>,
}

/// One thing that happened to a case.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TimelineEntry {
    pub at: DateTime<Utc>,
    pub by: String,
    #[serde(flatten)]
    pub event: CaseEvent,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum CaseEvent {
    Created,
    Comment {
        text: String,
    },
    Status {
        from: CaseStatus,
        to: CaseStatus,
    },
    Assigned {
        to: Option<String>,
    },
    Edited {
        fields: Vec<String>,
    },
    AlertsAdded {
        ids: Vec<String>,
    },
    AlertsRemoved {
        ids: Vec<String>,
    },
    /// An alert in the case gained evidence: its entity or burst kept
    /// matching (ADR 0031). `rows` is its row count now.
    EvidenceAdded {
        id: String,
        rows: usize,
    },
    /// A response plan's tasks were added (ADR 0043).
    TemplateApplied {
        name: String,
        tasks: usize,
    },
    /// A task was added or changed; its state after the change.
    Task {
        task: u32,
        title: String,
        status: TaskStatus,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        owner: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
pub struct Case {
    pub id: String,
    pub title: String,
    #[serde(default)]
    pub description: String,
    pub severity: Severity,
    pub status: CaseStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<Disposition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub assignee: Option<String>,
    pub alerts: Vec<CaseAlert>,
    /// What the case is about, as `kind:value` (`host:web01`,
    /// `user:alice`); set by automatic grouping.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entities: Vec<String>,
    pub created: DateTime<Utc>,
    pub created_by: String,
    pub updated: DateTime<Utc>,
    pub timeline: Vec<TimelineEntry>,
    /// Who the case's details may be shared with (ADR 0043).
    #[serde(default)]
    pub tlp: Tlp,
    /// What may be done with its indicators.
    #[serde(default)]
    pub pap: Pap,
    /// The response plan applied to it.
    #[serde(default)]
    pub template: Option<String>,
    #[serde(default)]
    pub tasks: Vec<CaseTask>,
    /// IPs, users, hosts, hashes and domains from its alerts.
    #[serde(default)]
    pub observables: Vec<Observable>,
}

impl Case {
    /// Its alerts' ATT&CK techniques and tactics, in the order first seen
    /// (ADR 0036).
    pub fn attack(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for a in self.alerts.iter().flat_map(|a| &a.attack) {
            if !out.contains(a) {
                out.push(a.clone());
            }
        }
        out
    }

    /// The highest inventory importance among its alerts' entities.
    pub fn importance(&self) -> Option<Importance> {
        self.alerts.iter().filter_map(|a| a.importance).max()
    }

    /// 1 (act first) to 4, from the case's severity and the importance of
    /// what it is about (ADR 0033). The severity itself is not changed.
    pub fn priority(&self) -> u8 {
        priority(self.severity, self.importance())
    }
}

/// The priority matrix of ADR 0033: rows severity, columns importance
/// (unknown counts as medium).
///
/// | severity \ importance | low | medium | high | critical |
/// |---|---|---|---|---|
/// | critical | 1 | 1 | 1 | 1 |
/// | high | 3 | 2 | 2 | 1 |
/// | medium | 4 | 3 | 3 | 2 |
/// | low, info | 4 | 4 | 4 | 3 |
pub fn priority(severity: Severity, importance: Option<Importance>) -> u8 {
    use Importance as I;
    use Severity as S;
    let i = importance.unwrap_or(I::Medium);
    match (severity, i) {
        (S::Critical, _) | (S::High, I::Critical) => 1,
        (S::High, I::Low) => 3,
        (S::High, _) | (S::Medium, I::Critical) => 2,
        (S::Medium, I::Low) => 4,
        (S::Medium, _) | (S::Low | S::Info, I::Critical) => 3,
        _ => 4,
    }
}

/// A case as stored and served: its fields plus `importance` and
/// `priority`, which are worked out from them.
impl Serialize for Case {
    fn serialize<Ser: serde::Serializer>(
        &self,
        ser: Ser,
    ) -> std::result::Result<Ser::Ok, Ser::Error> {
        #[derive(Serialize)]
        struct Out<'a> {
            id: &'a str,
            title: &'a str,
            description: &'a str,
            severity: Severity,
            priority: u8,
            #[serde(skip_serializing_if = "Option::is_none")]
            importance: Option<Importance>,
            status: &'a CaseStatus,
            #[serde(skip_serializing_if = "Option::is_none")]
            disposition: &'a Option<Disposition>,
            #[serde(skip_serializing_if = "Option::is_none")]
            assignee: &'a Option<String>,
            alerts: &'a [CaseAlert],
            #[serde(skip_serializing_if = "<[String]>::is_empty")]
            entities: &'a [String],
            #[serde(skip_serializing_if = "Vec::is_empty")]
            attack: Vec<String>,
            created: DateTime<Utc>,
            created_by: &'a str,
            updated: DateTime<Utc>,
            timeline: &'a [TimelineEntry],
            tlp: Tlp,
            pap: Pap,
            #[serde(skip_serializing_if = "Option::is_none")]
            template: &'a Option<String>,
            #[serde(skip_serializing_if = "<[CaseTask]>::is_empty")]
            tasks: &'a [CaseTask],
            #[serde(skip_serializing_if = "<[Observable]>::is_empty")]
            observables: &'a [Observable],
        }
        Out {
            id: &self.id,
            title: &self.title,
            description: &self.description,
            severity: self.severity,
            priority: self.priority(),
            importance: self.importance(),
            status: &self.status,
            disposition: &self.disposition,
            assignee: &self.assignee,
            alerts: &self.alerts,
            entities: &self.entities,
            attack: self.attack(),
            created: self.created,
            created_by: &self.created_by,
            updated: self.updated,
            timeline: &self.timeline,
            tlp: self.tlp,
            pap: self.pap,
            template: &self.template,
            tasks: &self.tasks,
            observables: &self.observables,
        }
        .serialize(ser)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewCase {
    pub title: String,
    #[serde(default)]
    pub description: String,
    /// Default: the highest severity of its alerts, else medium.
    pub severity: Option<Severity>,
    pub assignee: Option<String>,
    #[serde(default)]
    pub alert_ids: Vec<String>,
}

/// Changes to a case. Fields left out stay as they are.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseUpdate {
    pub title: Option<String>,
    pub description: Option<String>,
    pub severity: Option<Severity>,
    pub status: Option<CaseStatus>,
    /// Needed when closing; it is also given to the case's open alerts.
    pub disposition: Option<Disposition>,
    #[serde(default, deserialize_with = "double_option")]
    pub assignee: Option<Option<String>>,
    pub tlp: Option<Tlp>,
    pub pap: Option<Pap>,
}

/// Filter for the case list.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct CaseFilter {
    pub status: Option<CaseStatus>,
    /// Leave out closed cases (applied before `limit`, so the page is not cut short by closed ones).
    /// 排除已結案案件（在 `limit` 之前套用，已結案者不會佔掉名額）。
    #[serde(default)]
    pub open: bool,
    pub assignee: Option<String>,
    #[serde(default = "default_limit")]
    pub limit: usize,
}

/// Counts for the queue's badges and the health page.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Summary {
    pub new: usize,
    pub acknowledged: usize,
    pub closed: usize,
    pub new_by_severity: BTreeMap<String, usize>,
    pub open_cases: usize,
}

const MAX_TEXT: usize = 10_000;
pub const MAX_TITLE: usize = 200;

/// Everything this crate stores.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Db {
    /// By alert id; alerts without a record are new.
    #[serde(default)]
    triage: BTreeMap<String, Triage>,
    #[serde(default)]
    cases: Vec<Case>,
}

/// Triage records and cases.
#[derive(Clone)]
pub struct CaseService {
    history: AlertHistory,
    db: JsonFile<Db>,
    /// Usernames that may be assigned; `None` accepts any name.
    users: Arc<dyn Fn() -> Option<Vec<String>> + Send + Sync>,
    /// Response plans (ADR 0043).
    templates: Arc<Vec<CaseTemplate>>,
}

impl CaseService {
    /// Opens `cases.json` in `dir`.
    pub fn open(dir: impl AsRef<Path>, history: AlertHistory) -> Result<Self> {
        Ok(Self {
            history,
            db: JsonFile::open(dir.as_ref().join("cases.json"))?,
            users: Arc::new(|| None),
            templates: Arc::default(),
        })
    }

    pub fn in_memory(history: AlertHistory) -> Self {
        Self {
            history,
            db: JsonFile::in_memory(),
            users: Arc::new(|| None),
            templates: Arc::default(),
        }
    }

    /// Response plans applied to matching cases (ADR 0043); check them
    /// with [`workflow::check_templates`] first.
    pub fn with_templates(mut self, templates: Vec<CaseTemplate>) -> Self {
        self.templates = Arc::new(templates);
        self
    }

    /// Limits assignees to these usernames (read at each change).
    pub fn with_users(
        mut self,
        users: impl Fn() -> Option<Vec<String>> + Send + Sync + 'static,
    ) -> Self {
        self.users = Arc::new(users);
        self
    }

    fn check_assignee(&self, name: &str) -> Result<()> {
        if name.trim().is_empty() {
            return Err(CaseError::Invalid(
                "assignee is empty; use null to unassign".into(),
            ));
        }
        match (self.users)() {
            Some(users) if !users.iter().any(|u| u == name) => {
                Err(CaseError::Invalid(format!("no user named `{name}`")))
            }
            _ => Ok(()),
        }
    }

    // ---- Alerts ----

    /// Fired alerts with their triage, newest first.
    pub fn queue(&self, f: &QueueFilter) -> Result<Vec<QueueItem>> {
        Ok(self.queue_page(f)?.items)
    }

    /// Like [`Self::queue`], plus how many alerts match the filter before `limit` cuts the list,
    /// so a page can say "showing 200 of 315".
    /// 同 [`Self::queue`]，另回傳套用 `limit` 前符合條件的總數，讓頁面能顯示「顯示 200／315」。
    pub fn queue_page(&self, f: &QueueFilter) -> Result<QueuePage> {
        let db = self.db.get();
        let history = self.history.all()?;
        let limit = f.limit.clamp(1, 1000);
        let new = Triage::default();
        // Only the page's alerts are copied, not every one that matches.
        let all: Vec<(&HistoryEntry, &Triage)> = history
            .iter()
            .rev()
            .filter(|e| f.rule_id.as_ref().is_none_or(|r| e.alert.rule_id == *r))
            .map(|e| (e, db.triage.get(&e.alert.id).unwrap_or(&new)))
            .filter(|(_, t)| f.status.is_none_or(|s| t.status == s))
            .filter(|(e, _)| f.severity.is_none_or(|s| e.alert.severity == s))
            .filter(|(e, _)| match f.test {
                Some(t) => e.alert.test == t,
                None => f.rule_id.is_some() || !e.alert.test,
            })
            .filter(|(_, t)| match f.assignee.as_deref() {
                None => true,
                Some("none") => t.assignee.is_none(),
                Some(a) => t.assignee.as_deref() == Some(a),
            })
            .filter(|(_, t)| {
                f.case_id
                    .as_deref()
                    .is_none_or(|c| t.case_id.as_deref() == Some(c))
            })
            .collect();
        let total = all.len();
        let start = match f.after.as_deref() {
            None => 0,
            Some(a) => {
                all.iter()
                    .position(|(e, _)| e.alert.id == a)
                    .ok_or_else(|| {
                        CaseError::Invalid(format!(
                            "cursor {a}: no such alert in this list (closed or changed since, or no longer kept); start again without `after`"
                        ))
                    })?
                    + 1
            }
        };
        let items: Vec<QueueItem> = (all.into_iter().skip(start).take(limit))
            .map(|(entry, triage)| QueueItem {
                entry: entry.clone(),
                triage: triage.clone(),
            })
            .collect();
        let next = (start + items.len() < total)
            .then(|| items.last().map(|i| i.entry.alert.id.clone()))
            .flatten();
        Ok(QueuePage { items, total, next })
    }

    /// Ids of the alerts closed as true positives: on their own, or as part
    /// of a case closed so (ADR 0036, for coverage).
    pub fn true_positive_alerts(&self) -> std::collections::HashSet<String> {
        let db = self.db.get();
        let mut out: std::collections::HashSet<String> = db
            .triage
            .iter()
            .filter(|(_, t)| t.disposition == Some(Disposition::TruePositive))
            .map(|(id, _)| id.clone())
            .collect();
        for c in db
            .cases
            .iter()
            .filter(|c| c.disposition == Some(Disposition::TruePositive))
        {
            out.extend(c.alerts.iter().map(|a| a.id.clone()));
        }
        out
    }

    /// One fired alert with its triage.
    pub fn alert(&self, id: &str) -> Result<QueueItem> {
        let entry = self
            .history
            .find(id)?
            .ok_or_else(|| CaseError::NotFound(format!("alert {id}")))?;
        let triage = self.db.get().triage.get(id).cloned().unwrap_or_default();
        Ok(QueueItem { entry, triage })
    }

    /// The case an alert is in. Also known for an alert the history no
    /// longer keeps.
    pub fn case_of(&self, alert_id: &str) -> Option<Case> {
        let db = self.db.get();
        let id = db.triage.get(alert_id)?.case_id.as_ref()?;
        db.cases.iter().find(|c| &c.id == id).cloned()
    }

    /// Changes an alert's status, assignee or disposition, or adds a note.
    pub fn triage(&self, id: &str, u: TriageUpdate, by: &str) -> Result<QueueItem> {
        let entry = self
            .history
            .find(id)?
            .ok_or_else(|| CaseError::NotFound(format!("alert {id}")))?;
        if let Some(Some(a)) = &u.assignee {
            self.check_assignee(a)?;
        }
        let note = clean_text(u.note.as_deref(), "note")?;
        if u.status.is_none() && u.assignee.is_none() && u.disposition.is_none() && note.is_none() {
            return Err(CaseError::Invalid("nothing to change".into()));
        }
        let now = Utc::now();
        let t = self.with_both(|all, _| {
            let t = all.entry(id.to_string()).or_default();
            let mut next = t.clone();
            if let Some(s) = u.status {
                next.status = s;
            }
            if let Some(a) = u.assignee {
                // Taking an alert means looking at it.
                if a.is_some() && next.status == AlertStatus::New && u.status.is_none() {
                    next.status = AlertStatus::Acknowledged;
                }
                next.assignee = a;
            }
            if let Some(d) = u.disposition {
                next.disposition = Some(d);
            }
            match next.status {
                AlertStatus::Closed if next.disposition.is_none() => {
                    return Err(CaseError::Invalid(
                        "closing an alert needs a disposition: true_positive, benign or false_positive".into(),
                    ));
                }
                AlertStatus::Closed => {}
                // Reopened: the old verdict no longer holds.
                _ if u.status.is_some() => next.disposition = None,
                _ if u.disposition.is_some() => {
                    return Err(CaseError::Invalid("a disposition is set when closing".into()));
                }
                _ => {}
            }
            if let Some(text) = note {
                next.notes.push(Note { at: now, by: by.to_string(), text });
            }
            next.updated = Some(now);
            next.updated_by = Some(by.to_string());
            *t = next.clone();
            Ok(next)
        })?;
        Ok(QueueItem { entry, triage: t })
    }

    /// Counts by status, new alerts by severity, and open cases.
    pub fn summary(&self) -> Result<Summary> {
        let db = self.db.get();
        let triage = &db.triage;
        let mut s = Summary::default();
        // Test-mode alerts wait for no one (ADR 0037).
        for e in self.history.all()?.iter().rev().filter(|e| !e.alert.test) {
            match triage
                .get(&e.alert.id)
                .map(|t| t.status)
                .unwrap_or_default()
            {
                AlertStatus::New => {
                    s.new += 1;
                    *s.new_by_severity
                        .entry(format!("{:?}", e.alert.severity).to_lowercase())
                        .or_default() += 1;
                }
                AlertStatus::Acknowledged => s.acknowledged += 1,
                AlertStatus::Closed => s.closed += 1,
            }
        }
        s.open_cases = self
            .db
            .get()
            .cases
            .iter()
            .filter(|c| c.status != CaseStatus::Closed)
            .count();
        Ok(s)
    }

    // ---- Cases ----

    /// Cases, most recently updated first.
    pub fn cases(&self, f: &CaseFilter) -> Vec<Case> {
        self.cases_page(f).0
    }

    /// Like [`Self::cases`], plus the number of matching cases before `limit` cuts the list.
    /// 同 [`Self::cases`]，另回傳套用 `limit` 前符合條件的案件總數。
    pub fn cases_page(&self, f: &CaseFilter) -> (Vec<Case>, usize) {
        let db = self.db.get();
        let mut v: Vec<&Case> = db
            .cases
            .iter()
            .filter(|c| f.status.is_none_or(|s| c.status == s))
            .filter(|c| !f.open || c.status != CaseStatus::Closed)
            .filter(|c| match f.assignee.as_deref() {
                None => true,
                Some("none") => c.assignee.is_none(),
                Some(a) => c.assignee.as_deref() == Some(a),
            })
            .collect();
        v.sort_by_key(|c| std::cmp::Reverse(c.updated));
        let total = v.len();
        v.truncate(f.limit.clamp(1, 1000));
        (v.into_iter().cloned().collect(), total)
    }

    pub fn case(&self, id: &str) -> Result<Case> {
        let db = self.db.get();
        (db.cases.iter())
            .find(|c| c.id == id)
            .cloned()
            .ok_or_else(|| CaseError::NotFound(format!("case {id}")))
    }

    /// Opens a case, optionally with alerts in it.
    pub fn create_case(&self, n: NewCase, by: &str) -> Result<Case> {
        let title = clean_title(&n.title)?;
        let description = clean_text(Some(&n.description), "description")?.unwrap_or_default();
        if let Some(a) = &n.assignee {
            self.check_assignee(a)?;
        }
        let alerts = self.lookup_alerts(&n.alert_ids)?;
        let now = Utc::now();
        let severity = n
            .severity
            .or_else(|| alerts.iter().map(|e| e.alert.severity).max())
            .unwrap_or_default();
        let mut case = Case {
            id: uuid::Uuid::now_v7().to_string(),
            title,
            description,
            severity,
            status: CaseStatus::Open,
            disposition: None,
            assignee: n.assignee.clone(),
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
            tlp: Tlp::default(),
            pap: Pap::default(),
            template: None,
            tasks: Vec::new(),
            observables: Vec::new(),
        };
        if n.assignee.is_some() {
            case.timeline.push(TimelineEntry {
                at: now,
                by: by.to_string(),
                event: CaseEvent::Assigned { to: n.assignee },
            });
        }
        let id = self.with_both(|triage, cases| {
            attach(&mut case, alerts, triage, now, by)?;
            cases.push(case.clone());
            Ok(case.id.clone())
        })?;
        self.case(&id)
    }

    /// Edits a case. Closing needs a disposition, which its open alerts get too.
    pub fn update_case(&self, id: &str, u: CaseUpdate, by: &str) -> Result<Case> {
        if let Some(Some(a)) = &u.assignee {
            self.check_assignee(a)?;
        }
        let title = u.title.as_deref().map(clean_title).transpose()?;
        let description = match &u.description {
            Some(d) => Some(clean_text(Some(d), "description")?.unwrap_or_default()),
            None => None,
        };
        let now = Utc::now();
        self.with_both(|triage, cases| {
            let case = cases
                .iter_mut()
                .find(|c| c.id == id)
                .ok_or_else(|| CaseError::NotFound(format!("case {id}")))?;
            let mut next = case.clone();
            let mut edited = Vec::new();
            if let Some(t) = title.filter(|t| *t != next.title) {
                next.title = t;
                edited.push("title".to_string());
            }
            if let Some(d) = description.filter(|d| *d != next.description) {
                next.description = d;
                edited.push("description".to_string());
            }
            if let Some(s) = u.severity.filter(|s| *s != next.severity) {
                next.severity = s;
                edited.push("severity".to_string());
            }
            if let Some(t) = u.tlp.filter(|t| *t != next.tlp) {
                next.tlp = t;
                edited.push("tlp".to_string());
            }
            if let Some(p) = u.pap.filter(|p| *p != next.pap) {
                next.pap = p;
                edited.push("pap".to_string());
            }
            let push = |c: &mut Case, event| c.timeline.push(TimelineEntry { at: now, by: by.to_string(), event });
            if !edited.is_empty() {
                push(&mut next, CaseEvent::Edited { fields: edited });
            }
            if let Some(a) = u.assignee.filter(|a| *a != next.assignee) {
                next.assignee = a.clone();
                push(&mut next, CaseEvent::Assigned { to: a });
            }
            let status = u.status.unwrap_or(next.status);
            if u.disposition.is_some() && status != CaseStatus::Closed {
                return Err(CaseError::Invalid("a disposition is set when closing".into()));
            }
            if status != next.status {
                if status == CaseStatus::Closed {
                    let d = u.disposition.ok_or_else(|| {
                        CaseError::Invalid(
                            "closing a case needs a disposition: true_positive, benign or false_positive".into(),
                        )
                    })?;
                    next.disposition = Some(d);
                    for a in &next.alerts {
                        let t = triage.entry(a.id.clone()).or_default();
                        if t.status != AlertStatus::Closed {
                            t.status = AlertStatus::Closed;
                            t.disposition = Some(d);
                            t.updated = Some(now);
                            t.updated_by = Some(by.to_string());
                        }
                    }
                } else {
                    next.disposition = None;
                }
                let from = next.status;
                push(&mut next, CaseEvent::Status { from, to: status });
                next.status = status;
            } else if let Some(d) = u.disposition.filter(|d| Some(*d) != next.disposition) {
                // Already closed: correct the verdict.
                next.disposition = Some(d);
                push(&mut next, CaseEvent::Edited { fields: vec!["disposition".into()] });
            }
            if next.timeline.len() == case.timeline.len() {
                return Err(CaseError::Invalid("nothing to change".into()));
            }
            next.updated = now;
            *case = next.clone();
            Ok(next)
        })
    }

    pub fn comment(&self, id: &str, text: &str, by: &str) -> Result<Case> {
        let text = clean_text(Some(text), "comment")?
            .ok_or_else(|| CaseError::Invalid("comment is empty".into()))?;
        let now = Utc::now();
        self.with_both(|_, cases| {
            let case = cases
                .iter_mut()
                .find(|c| c.id == id)
                .ok_or_else(|| CaseError::NotFound(format!("case {id}")))?;
            case.timeline.push(TimelineEntry {
                at: now,
                by: by.to_string(),
                event: CaseEvent::Comment { text },
            });
            case.updated = now;
            Ok(case.clone())
        })
    }

    /// Adds and removes alerts. An alert can be in one case at a time.
    pub fn change_alerts(
        &self,
        id: &str,
        add: &[String],
        remove: &[String],
        by: &str,
    ) -> Result<Case> {
        if add.is_empty() && remove.is_empty() {
            return Err(CaseError::Invalid("give alert ids to add or remove".into()));
        }
        let adding = self.lookup_alerts(add)?;
        let now = Utc::now();
        self.with_both(|triage, cases| {
            let case = cases
                .iter_mut()
                .find(|c| c.id == id)
                .ok_or_else(|| CaseError::NotFound(format!("case {id}")))?;
            let mut next = case.clone();
            let mut removed = Vec::new();
            for r in remove {
                if let Some(pos) = next.alerts.iter().position(|a| &a.id == r) {
                    next.alerts.remove(pos);
                    if let Some(t) = triage.get_mut(r) {
                        t.case_id = None;
                        t.updated = Some(now);
                        t.updated_by = Some(by.to_string());
                    }
                    removed.push(r.clone());
                } else {
                    return Err(CaseError::Invalid(format!("alert {r} is not in this case")));
                }
            }
            if !removed.is_empty() {
                next.timeline.push(TimelineEntry {
                    at: now,
                    by: by.to_string(),
                    event: CaseEvent::AlertsRemoved { ids: removed },
                });
            }
            attach(&mut next, adding, triage, now, by)?;
            next.updated = now;
            *case = next.clone();
            Ok(())
        })?;
        self.case(id)
    }

    fn lookup_alerts(&self, ids: &[String]) -> Result<Vec<HistoryEntry>> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let all = self.history.all()?;
        let mut out = Vec::new();
        for id in ids {
            if out.iter().any(|e: &HistoryEntry| &e.alert.id == id) {
                continue;
            }
            let e = all
                .iter()
                .find(|e| &e.alert.id == id)
                .ok_or_else(|| CaseError::NotFound(format!("alert {id}")))?;
            out.push(e.clone());
        }
        Ok(out)
    }

    /// Changes triage and cases in one save; on an error nothing changes.
    fn with_both<R>(
        &self,
        f: impl FnOnce(&mut BTreeMap<String, Triage>, &mut Vec<Case>) -> Result<R>,
    ) -> Result<R> {
        let templates = Arc::clone(&self.templates);
        self.db.update(|db| {
            let r = f(&mut db.triage, &mut db.cases)?;
            workflow::apply_templates(&mut db.cases, &templates, Utc::now());
            Ok(r)
        })?
    }
}

/// Puts alerts into a case and marks them in triage.
fn attach(
    case: &mut Case,
    alerts: Vec<HistoryEntry>,
    triage: &mut BTreeMap<String, Triage>,
    now: DateTime<Utc>,
    by: &str,
) -> Result<()> {
    attach_as(case, alerts, triage, now, by, true)
}

/// [`attach`]; with `acknowledge` false, new alerts stay new (automatic
/// grouping must not take alerts off the analysts' queue).
fn attach_as(
    case: &mut Case,
    alerts: Vec<HistoryEntry>,
    triage: &mut BTreeMap<String, Triage>,
    now: DateTime<Utc>,
    by: &str,
    acknowledge: bool,
) -> Result<()> {
    let mut added = Vec::new();
    let mut entries = Vec::new();
    for e in alerts {
        let a = &e.alert;
        if case.alerts.iter().any(|x| x.id == a.id) {
            continue;
        }
        let t = triage.entry(a.id.clone()).or_default();
        if let Some(other) = t.case_id.as_ref().filter(|c| **c != case.id) {
            return Err(CaseError::Conflict(format!(
                "alert {} is already in case {other}; remove it there first",
                a.id
            )));
        }
        t.case_id = Some(case.id.clone());
        if acknowledge && t.status == AlertStatus::New {
            t.status = AlertStatus::Acknowledged;
        }
        t.updated = Some(now);
        t.updated_by = Some(by.to_string());
        case.alerts.push(CaseAlert {
            id: a.id.clone(),
            rule_id: a.rule_id.clone(),
            rule_name: a.rule_name.clone(),
            severity: a.severity,
            fired_at: a.fired_at,
            row_count: a.row_count,
            importance: a.context.as_ref().map(|c| c.importance),
            attack: a.attack.clone(),
        });
        added.push(a.id.clone());
        entries.push(e);
    }
    workflow::merge_observables(&mut case.observables, workflow::extract(&entries));
    if !added.is_empty() {
        case.timeline.push(TimelineEntry {
            at: now,
            by: by.to_string(),
            event: CaseEvent::AlertsAdded { ids: added },
        });
    }
    Ok(())
}

fn clean_title(t: &str) -> Result<String> {
    let t = t.trim();
    if t.is_empty() {
        return Err(CaseError::Invalid("title is empty".into()));
    }
    if t.chars().count() > MAX_TITLE {
        return Err(CaseError::Invalid(format!(
            "title is longer than {MAX_TITLE} characters"
        )));
    }
    Ok(t.to_string())
}

fn clean_text(t: Option<&str>, what: &str) -> Result<Option<String>> {
    let Some(t) = t.map(str::trim).filter(|t| !t.is_empty()) else {
        return Ok(None);
    };
    if t.chars().count() > MAX_TEXT {
        return Err(CaseError::Invalid(format!(
            "{what} is longer than {MAX_TEXT} characters"
        )));
    }
    Ok(Some(t.to_string()))
}

/// Tells a field set to `null` (`Some(None)`) from one left out (`None`).
fn double_option<'de, D, T>(d: D) -> std::result::Result<Option<Option<T>>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(d).map(Some)
}

/// A JSON file holding a value, written atomically (temp file, then rename).
#[derive(Clone)]
struct JsonFile<T> {
    path: Option<PathBuf>,
    value: Arc<Mutex<Arc<T>>>,
}

impl<T: Serialize + DeserializeOwned + Default + Clone> JsonFile<T> {
    fn open(path: PathBuf) -> std::io::Result<Self> {
        let value = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).map_err(std::io::Error::other)?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => T::default(),
            Err(e) => return Err(e),
        };
        Ok(Self {
            path: Some(path),
            value: Arc::new(Mutex::new(Arc::new(value))),
        })
    }

    fn in_memory() -> Self {
        Self {
            path: None,
            value: Arc::default(),
        }
    }

    /// The value as it stands, shared and not copied.
    fn get(&self) -> Arc<T> {
        self.value.lock().expect("json file lock").clone()
    }

    /// Changes the value and saves it; the change is kept only if `f`
    /// succeeds and the write does.
    fn update<R, E: From<std::io::Error>>(
        &self,
        f: impl FnOnce(&mut T) -> std::result::Result<R, E>,
    ) -> std::io::Result<std::result::Result<R, E>> {
        let mut g = self.value.lock().expect("json file lock");
        let mut next = T::clone(&g);
        let r = match f(&mut next) {
            Ok(r) => r,
            Err(e) => return Ok(Err(e)),
        };
        if let Some(path) = &self.path {
            soc_files::replace(
                path,
                &serde_json::to_vec_pretty(&next).map_err(std::io::Error::other)?,
            )?;
        }
        *g = Arc::new(next);
        Ok(Ok(r))
    }
}
