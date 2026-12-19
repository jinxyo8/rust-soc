//! Case workflow (ADR 0043): response plans, tasks, observables, TLP and
//! PAP, response-time metrics and a Markdown report.
//!
//! A response plan (`[[case_templates]]` in the config) names the rules or
//! ATT&CK tactics and techniques it is for and a list of tasks. The first
//! plan that matches a case's alerts is applied once, when the case gets
//! its first matching alert; an analyst can apply another by hand or add
//! tasks of their own. Each task has an owner, a status and when it was
//! done, and every change shows on the case timeline.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soc_detect::HistoryEntry;
use soc_notify::Severity;

use crate::{
    Case, CaseError, CaseEvent, CaseService, CaseStatus, Result, TimelineEntry, clean_text,
    double_option, grouping,
};

/// A response plan from `[[case_templates]]`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CaseTemplate {
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// Rules it is for, by id or by name (names ignore case); a trailing
    /// `*` matches a prefix (`AWS *`).
    #[serde(default)]
    pub rules: Vec<String>,
    /// ATT&CK tactics (`credential-access`) or techniques (`T1098`, which
    /// also matches its sub-techniques) it is for.
    #[serde(default)]
    pub attack: Vec<String>,
    /// The tasks a case gets, in order.
    pub tasks: Vec<String>,
}

const MAX_TASKS: usize = 50;
const MAX_TASK_TITLE: usize = 200;
/// Observables kept per case.
const MAX_OBSERVABLES: usize = 500;

/// Checks the templates from the config.
pub fn check_templates(templates: &[CaseTemplate]) -> std::result::Result<(), String> {
    let mut names = BTreeSet::new();
    for t in templates {
        let name = t.name.trim();
        if name.is_empty() {
            return Err("a case template has no name".into());
        }
        if !names.insert(name.to_lowercase()) {
            return Err(format!("case template {name} is listed twice"));
        }
        if t.rules.is_empty() && t.attack.is_empty() {
            return Err(format!(
                "case template {name} names no rules or ATT&CK tactics, so no case would get it"
            ));
        }
        if t.tasks.is_empty() || t.tasks.len() > MAX_TASKS {
            return Err(format!("case template {name} needs 1 to {MAX_TASKS} tasks"));
        }
        if let Some(bad) = t
            .tasks
            .iter()
            .find(|x| x.trim().is_empty() || x.chars().count() > MAX_TASK_TITLE)
        {
            return Err(format!(
                "case template {name}: task `{bad}` is empty or longer than {MAX_TASK_TITLE} characters"
            ));
        }
    }
    Ok(())
}

impl CaseTemplate {
    /// Whether the template is for this case's alerts.
    pub fn matches(&self, case: &Case) -> bool {
        let rule_hit = case.alerts.iter().any(|a| {
            let name = a.rule_name.to_lowercase();
            self.rules.iter().any(|r| match r.strip_suffix('*') {
                Some(prefix) => {
                    a.rule_id.starts_with(prefix) || name.starts_with(&prefix.to_lowercase())
                }
                None => a.rule_id == *r || name == r.to_lowercase(),
            })
        });
        if rule_hit {
            return true;
        }
        let have: Vec<String> = case.attack().iter().map(|a| norm(a)).collect();
        self.attack.iter().map(|w| norm(w)).any(|want| {
            have.iter().any(|h| {
                *h == want
                    || (want.starts_with('t')
                        && h.starts_with(&want)
                        && h[want.len()..].starts_with('.'))
            })
        })
    }
}

fn norm(s: &str) -> String {
    s.trim().to_lowercase().replace(['_', ' '], "-")
}

/// Where a task is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TaskStatus {
    #[default]
    Todo,
    InProgress,
    Done,
    Skipped,
}

/// One step of a response plan on a case.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CaseTask {
    /// 1, 2, 3... in the order added.
    pub id: u32,
    pub title: String,
    pub status: TaskStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// The template it came from; none for a task added by hand.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub template: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub done_at: Option<DateTime<Utc>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub done_by: Option<String>,
}

/// A change to a task. Fields left out stay as they are.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskUpdate {
    pub status: Option<TaskStatus>,
    #[serde(default, deserialize_with = "double_option")]
    pub owner: Option<Option<String>>,
}

/// Traffic Light Protocol: who the case's details may be shared with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Tlp {
    #[serde(rename = "clear")]
    Clear,
    #[serde(rename = "green")]
    Green,
    #[default]
    #[serde(rename = "amber")]
    Amber,
    #[serde(rename = "amber+strict")]
    AmberStrict,
    #[serde(rename = "red")]
    Red,
}

/// Permissible Actions Protocol: what may be done with its indicators.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Pap {
    Clear,
    Green,
    #[default]
    Amber,
    Red,
}

impl Tlp {
    pub fn label(self) -> &'static str {
        match self {
            Tlp::Clear => "TLP:CLEAR",
            Tlp::Green => "TLP:GREEN",
            Tlp::Amber => "TLP:AMBER",
            Tlp::AmberStrict => "TLP:AMBER+STRICT",
            Tlp::Red => "TLP:RED",
        }
    }
}

impl Pap {
    pub fn label(self) -> &'static str {
        match self {
            Pap::Clear => "PAP:CLEAR",
            Pap::Green => "PAP:GREEN",
            Pap::Amber => "PAP:AMBER",
            Pap::Red => "PAP:RED",
        }
    }
}

/// Something worth looking up from a case's alert rows.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Observable {
    /// `ip`, `user`, `host`, `hash` or `domain`.
    pub kind: String,
    pub value: String,
    /// The alerts it came from.
    pub alerts: Vec<String>,
    /// What enrichment found (`abuseipdb:85`, `asset:critical`; ADR 0044).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
}

/// Adds `more` to `into`, joining the alert lists of equal observables.
pub(crate) fn merge_observables(into: &mut Vec<Observable>, more: Vec<Observable>) {
    for o in more {
        if let Some(x) = into
            .iter_mut()
            .find(|x| x.kind == o.kind && x.value == o.value)
        {
            for a in o.alerts {
                if !x.alerts.contains(&a) {
                    x.alerts.push(a);
                }
            }
        } else if into.len() < MAX_OBSERVABLES {
            into.push(o);
        }
    }
}

/// Pulls IPs, users, hosts, hashes and domains out of alerts' entities and
/// sample rows, by column name (and, for addresses, by value).
pub fn extract(entries: &[HistoryEntry]) -> Vec<Observable> {
    let mut found: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut add = |kind: &str, value: &str, alert: &str| {
        let value = value.trim();
        if value.is_empty() || value.len() > 512 || value == "-" {
            return;
        }
        let value = match kind {
            "hash" | "domain" => value.to_lowercase(),
            _ => value.to_string(),
        };
        found
            .entry((kind.to_string(), value))
            .or_default()
            .insert(alert.to_string());
    };
    for e in entries {
        let a = &e.alert;
        if let Some((kind, value)) = a.entity.as_deref().and_then(|x| x.split_once(':')) {
            match kind {
                "host" | "user" | "ip" => add(kind, value, &a.id),
                _ => {}
            }
        }
        let kinds: Vec<Option<&'static str>> = a.columns.iter().map(|c| column_kind(c)).collect();
        for row in &a.rows {
            for (i, v) in row.iter().enumerate() {
                let Some(text) = cell_text(v) else { continue };
                match kinds.get(i).copied().flatten() {
                    Some("hash") if is_hash(&text) => add("hash", &text, &a.id),
                    Some("hash") => {}
                    Some("url") => {
                        if let Some(host) = url_host(&text) {
                            if host.parse::<std::net::IpAddr>().is_ok() {
                                add("ip", &host, &a.id);
                            } else {
                                add("domain", &host, &a.id);
                            }
                        }
                    }
                    Some("ip") => {
                        if let Ok(ip) = text.parse::<std::net::IpAddr>() {
                            add("ip", &ip.to_string(), &a.id);
                        }
                    }
                    Some(kind) => add(kind, &text, &a.id),
                    None => {
                        if let Ok(ip) = text.parse::<std::net::IpAddr>() {
                            add("ip", &ip.to_string(), &a.id);
                        }
                    }
                }
            }
        }
    }
    found
        .into_iter()
        .take(MAX_OBSERVABLES)
        .map(|((kind, value), alerts)| Observable {
            kind,
            value,
            alerts: alerts.into_iter().collect(),
            tags: Vec::new(),
        })
        .collect()
}

fn cell_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        _ => None,
    }
}

/// What a result column holds, from its name.
fn column_kind(name: &str) -> Option<&'static str> {
    let n = name.to_lowercase();
    let last = n.rsplit(['.', '_']).next().unwrap_or(&n);
    if n.contains("hash") || ["md5", "sha1", "sha256", "imphash"].contains(&last) {
        return Some("hash");
    }
    if n == "url" || n.ends_with("_url") || n.ends_with(".url") || n == "uri" {
        return Some("url");
    }
    if n.contains("domain") || n.contains("query_name") || n == "fqdn" || n.ends_with("sni") {
        return Some("domain");
    }
    if n.ends_with("_ip")
        || n.ends_with(".ip")
        || n == "ip"
        || n.contains("ipaddress")
        || n.ends_with("_addr")
    {
        return Some("ip");
    }
    if n.contains("hostname")
        || n == "host"
        || n == "computername"
        || n == "computer"
        || n.ends_with("_host")
    {
        return Some("host");
    }
    if n.contains("user_name")
        || n.contains("username")
        || n == "user"
        || n.ends_with("_user")
        || n.ends_with(".user")
        || n == "account"
    {
        return Some("user");
    }
    None
}

fn is_hash(s: &str) -> bool {
    matches!(s.len(), 32 | 40 | 64) && s.chars().all(|c| c.is_ascii_hexdigit())
}

fn url_host(s: &str) -> Option<String> {
    let rest = s.split_once("://").map(|(_, r)| r)?;
    let host = rest.split(['/', '?', '#']).next()?;
    let host = host.rsplit('@').next()?;
    let host = if let Some(v6) = host.strip_prefix('[') {
        v6.split(']').next()?
    } else {
        host.split(':').next()?
    };
    (!host.is_empty()).then(|| host.to_lowercase())
}

/// Response times for one severity.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct Times {
    pub count: usize,
    pub mean_secs: Option<i64>,
    pub median_secs: Option<i64>,
}

impl Times {
    fn of(mut secs: Vec<i64>) -> Self {
        secs.sort_unstable();
        let count = secs.len();
        Self {
            count,
            mean_secs: (count > 0).then(|| secs.iter().sum::<i64>() / count as i64),
            median_secs: (count > 0).then(|| secs[count / 2]),
        }
    }
}

/// Cases opened in a window, by severity.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct SeverityMetrics {
    pub opened: usize,
    pub closed: usize,
    pub still_open: usize,
    /// Opened until a person first acted (status, assignment, comment,
    /// task). Automatic grouping does not count.
    pub time_to_acknowledge: Times,
    /// Opened until closed (the last close, when a case was reopened).
    pub time_to_close: Times,
}

/// `GET /cases/metrics`.
#[derive(Debug, Clone, Default, PartialEq, Serialize)]
pub struct CaseMetrics {
    pub days: u32,
    pub from: DateTime<Utc>,
    pub total: SeverityMetrics,
    pub by_severity: BTreeMap<String, SeverityMetrics>,
    pub tasks_open: usize,
    pub tasks_done: usize,
}

/// When a person first acted on a case.
pub fn acknowledged_at(case: &Case) -> Option<DateTime<Utc>> {
    case.timeline
        .iter()
        .filter(|t| t.by != grouping::ACTOR && t.by != PLAN_ACTOR)
        .find(|t| {
            matches!(
                t.event,
                CaseEvent::Status { .. }
                    | CaseEvent::Assigned { to: Some(_) }
                    | CaseEvent::Comment { .. }
                    | CaseEvent::Task { .. }
            )
        })
        .map(|t| t.at)
}

/// When a case was last closed, if it is closed.
pub fn closed_at(case: &Case) -> Option<DateTime<Utc>> {
    if case.status != CaseStatus::Closed {
        return None;
    }
    case.timeline
        .iter()
        .rev()
        .find(|t| {
            matches!(
                t.event,
                CaseEvent::Status {
                    to: CaseStatus::Closed,
                    ..
                }
            )
        })
        .map(|t| t.at)
}

/// Opened, closed, still open, ack seconds, close seconds.
type Tally = (usize, usize, usize, Vec<i64>, Vec<i64>);

pub fn metrics(cases: &[Case], days: u32, now: DateTime<Utc>) -> CaseMetrics {
    let from = now - Duration::days(days as i64);
    let mut groups: BTreeMap<Option<Severity>, Tally> = BTreeMap::new();
    let mut out = CaseMetrics {
        days,
        from,
        ..Default::default()
    };
    for c in cases.iter().filter(|c| c.created >= from) {
        for key in [None, Some(c.severity)] {
            let g = groups.entry(key).or_default();
            g.0 += 1;
            match closed_at(c) {
                Some(t) => {
                    g.1 += 1;
                    g.4.push((t - c.created).num_seconds().max(0));
                }
                None => g.2 += 1,
            }
            if let Some(t) = acknowledged_at(c) {
                g.3.push((t - c.created).num_seconds().max(0));
            }
        }
        for t in &c.tasks {
            if matches!(t.status, TaskStatus::Done | TaskStatus::Skipped) {
                out.tasks_done += 1;
            } else {
                out.tasks_open += 1;
            }
        }
    }
    for (key, (opened, closed, still_open, ack, close)) in groups {
        let m = SeverityMetrics {
            opened,
            closed,
            still_open,
            time_to_acknowledge: Times::of(ack),
            time_to_close: Times::of(close),
        };
        match key {
            None => out.total = m,
            Some(s) => {
                out.by_severity.insert(format!("{s:?}").to_lowercase(), m);
            }
        }
    }
    out
}

/// The case as a Markdown report, for an analyst to hand on.
pub fn report(case: &Case) -> String {
    use std::fmt::Write;
    let mut md = String::new();
    let esc = |s: &str| s.replace('|', "\\|").replace('\n', " ");
    let _ = writeln!(md, "# {}", case.title.replace('\n', " "));
    let _ = writeln!(md);
    let _ = writeln!(md, "**{}** · **{}**", case.tlp.label(), case.pap.label());
    let _ = writeln!(md);
    let _ = writeln!(md, "| Field | Value |");
    let _ = writeln!(md, "|---|---|");
    let _ = writeln!(md, "| Case | `{}` |", case.id);
    let _ = writeln!(
        md,
        "| Severity | {:?} (priority P{}) |",
        case.severity,
        case.priority()
    );
    let _ = writeln!(md, "| Status | {:?} |", case.status);
    if let Some(d) = case.disposition {
        let _ = writeln!(md, "| Disposition | {d:?} |");
    }
    let _ = writeln!(
        md,
        "| Assignee | {} |",
        case.assignee.as_deref().map_or("-".to_string(), esc)
    );
    let _ = writeln!(
        md,
        "| Opened | {} by {} |",
        case.created.to_rfc3339(),
        esc(&case.created_by)
    );
    if let Some(t) = acknowledged_at(case) {
        let _ = writeln!(md, "| Acknowledged | {} |", t.to_rfc3339());
    }
    if let Some(t) = closed_at(case) {
        let _ = writeln!(md, "| Closed | {} |", t.to_rfc3339());
    }
    if let Some(t) = &case.template {
        let _ = writeln!(md, "| Response plan | {} |", esc(t));
    }
    let attack = case.attack();
    if !attack.is_empty() {
        let _ = writeln!(md, "| ATT&CK | {} |", esc(&attack.join(", ")));
    }
    if !case.entities.is_empty() {
        let _ = writeln!(md, "| Entities | {} |", esc(&case.entities.join(", ")));
    }
    if !case.description.is_empty() {
        let _ = writeln!(md, "\n## Description\n\n{}", case.description);
    }
    if !case.tasks.is_empty() {
        let _ = writeln!(md, "\n## Tasks\n");
        for t in &case.tasks {
            let mark = match t.status {
                TaskStatus::Done => "x",
                TaskStatus::Skipped => "-",
                _ => " ",
            };
            let mut line = format!("- [{mark}] {}", t.title.replace('\n', " "));
            if let Some(o) = &t.owner {
                let _ = write!(line, " (owner {o})");
            }
            if let (Some(at), Some(by)) = (t.done_at, &t.done_by) {
                let _ = write!(line, ", {:?} by {by} at {}", t.status, at.to_rfc3339());
            }
            let _ = writeln!(md, "{line}");
        }
    }
    let _ = writeln!(md, "\n## Alerts\n");
    let _ = writeln!(md, "| Fired | Rule | Severity | Rows |");
    let _ = writeln!(md, "|---|---|---|---|");
    for a in &case.alerts {
        let _ = writeln!(
            md,
            "| {} | {} | {:?} | {} |",
            a.fired_at.to_rfc3339(),
            esc(&a.rule_name),
            a.severity,
            a.row_count
        );
    }
    if !case.observables.is_empty() {
        let _ = writeln!(md, "\n## Observables\n");
        let _ = writeln!(md, "| Kind | Value | Alerts |");
        let _ = writeln!(md, "|---|---|---|");
        for o in &case.observables {
            let _ = writeln!(
                md,
                "| {} | `{}` | {} |",
                o.kind,
                o.value.replace('`', "'"),
                o.alerts.len()
            );
        }
    }
    let _ = writeln!(md, "\n## Timeline\n");
    for t in &case.timeline {
        let what = match &t.event {
            CaseEvent::Comment { text } => format!("comment: {}", text.replace('\n', " ")),
            other => serde_json::to_value(other)
                .ok()
                .and_then(|v| v.get("event").and_then(|e| e.as_str()).map(str::to_string))
                .unwrap_or_default()
                .replace('_', " "),
        };
        let _ = writeln!(md, "- {} {}: {}", t.at.to_rfc3339(), t.by, what);
    }
    md
}

/// Who applies a matching response plan on the timeline.
pub const PLAN_ACTOR: &str = "response plan";

impl Case {
    /// Adds the template's tasks and names it on the timeline.
    pub(crate) fn apply_template(&mut self, t: &CaseTemplate, now: DateTime<Utc>, by: &str) {
        let first = self.tasks.iter().map(|t| t.id).max().unwrap_or(0) + 1;
        for (next, title) in (first..).zip(&t.tasks) {
            self.tasks.push(CaseTask {
                id: next,
                title: title.trim().to_string(),
                status: TaskStatus::Todo,
                owner: None,
                template: Some(t.name.clone()),
                done_at: None,
                done_by: None,
            });
        }
        self.template = Some(t.name.clone());
        self.timeline.push(TimelineEntry {
            at: now,
            by: by.to_string(),
            event: CaseEvent::TemplateApplied {
                name: t.name.clone(),
                tasks: t.tasks.len(),
            },
        });
    }
}

/// Gives each case that has alerts and no response plan yet the first
/// template that matches it. Called on every save.
pub(crate) fn apply_templates(cases: &mut [Case], templates: &[CaseTemplate], now: DateTime<Utc>) {
    if templates.is_empty() {
        return;
    }
    for c in cases
        .iter_mut()
        .filter(|c| c.template.is_none() && !c.alerts.is_empty() && c.status != CaseStatus::Closed)
    {
        if let Some(t) = templates.iter().find(|t| t.matches(c)) {
            c.apply_template(t, now, PLAN_ACTOR);
            c.updated = now;
        }
    }
}

impl CaseService {
    /// The response plans from the config.
    pub fn templates(&self) -> Vec<CaseTemplate> {
        self.templates.as_ref().clone()
    }

    /// Applies a template to a case by hand (its tasks are added).
    pub fn apply_template_by_name(&self, id: &str, name: &str, by: &str) -> Result<Case> {
        let t = self
            .templates
            .iter()
            .find(|t| t.name.eq_ignore_ascii_case(name.trim()))
            .cloned()
            .ok_or_else(|| CaseError::NotFound(format!("case template {name}")))?;
        let now = Utc::now();
        self.with_case(id, |c| {
            if c.tasks
                .iter()
                .any(|x| x.template.as_deref() == Some(t.name.as_str()))
            {
                return Err(CaseError::Conflict(format!(
                    "the case already has the tasks of {}",
                    t.name
                )));
            }
            c.apply_template(&t, now, by);
            Ok(())
        })
    }

    /// Adds a task of the analyst's own.
    pub fn add_task(&self, id: &str, title: &str, by: &str) -> Result<Case> {
        let title = clean_text(Some(title), "task")?
            .ok_or_else(|| CaseError::Invalid("task is empty".into()))?;
        if title.chars().count() > MAX_TASK_TITLE {
            return Err(CaseError::Invalid(format!(
                "task is longer than {MAX_TASK_TITLE} characters"
            )));
        }
        let now = Utc::now();
        self.with_case(id, |c| {
            if c.tasks.len() >= MAX_TASKS * 2 {
                return Err(CaseError::Invalid("the case has too many tasks".into()));
            }
            let task = CaseTask {
                id: c.tasks.iter().map(|t| t.id).max().unwrap_or(0) + 1,
                title: title.clone(),
                status: TaskStatus::Todo,
                owner: None,
                template: None,
                done_at: None,
                done_by: None,
            };
            c.timeline.push(TimelineEntry {
                at: now,
                by: by.to_string(),
                event: CaseEvent::Task {
                    task: task.id,
                    title: task.title.clone(),
                    status: task.status,
                    owner: None,
                },
            });
            c.tasks.push(task);
            Ok(())
        })
    }

    /// Changes a task's status or owner.
    pub fn update_task(&self, id: &str, task: u32, u: TaskUpdate, by: &str) -> Result<Case> {
        if let Some(Some(o)) = &u.owner {
            self.check_assignee(o)?;
        }
        let now = Utc::now();
        self.with_case(id, |c| {
            let t = c
                .tasks
                .iter_mut()
                .find(|t| t.id == task)
                .ok_or_else(|| CaseError::NotFound(format!("task {task}")))?;
            let mut changed = false;
            if let Some(s) = u.status.filter(|s| *s != t.status) {
                t.status = s;
                if matches!(s, TaskStatus::Done | TaskStatus::Skipped) {
                    t.done_at = Some(now);
                    t.done_by = Some(by.to_string());
                } else {
                    t.done_at = None;
                    t.done_by = None;
                }
                changed = true;
            }
            if let Some(o) = u.owner.filter(|o| *o != t.owner) {
                t.owner = o;
                changed = true;
            }
            if !changed {
                return Err(CaseError::Invalid("nothing to change".into()));
            }
            let event = CaseEvent::Task {
                task: t.id,
                title: t.title.clone(),
                status: t.status,
                owner: t.owner.clone(),
            };
            c.timeline.push(TimelineEntry {
                at: now,
                by: by.to_string(),
                event,
            });
            Ok(())
        })
    }

    /// The case's observables, worked out from its alerts the first time
    /// (cases from before this release have none stored).
    pub fn observables(&self, id: &str) -> Result<Vec<Observable>> {
        let case = self.case(id)?;
        if !case.observables.is_empty() || case.alerts.is_empty() {
            return Ok(case.observables);
        }
        let ids: Vec<String> = case.alerts.iter().map(|a| a.id.clone()).collect();
        let entries: Vec<HistoryEntry> = self
            .history
            .recent(usize::MAX, None)?
            .into_iter()
            .filter(|e| ids.contains(&e.alert.id))
            .collect();
        let found = extract(&entries);
        if found.is_empty() {
            return Ok(found);
        }
        self.with_both(|_, cases| {
            if let Some(c) = cases.iter_mut().find(|c| c.id == id) {
                c.observables = found.clone();
            }
            Ok(())
        })?;
        Ok(found)
    }

    /// Adds tags to the case's observables (from enrichment), and records
    /// the comment when one is given. Unknown observables are added.
    pub fn tag_observables(
        &self,
        id: &str,
        tags: &[(String, String, Vec<String>)],
        comment: Option<&str>,
        by: &str,
    ) -> Result<Case> {
        let comment = match comment {
            Some(c) => clean_text(Some(c), "comment")?,
            None => None,
        };
        let now = Utc::now();
        self.with_case(id, |c| {
            for (kind, value, add) in tags {
                let o = match c
                    .observables
                    .iter_mut()
                    .position(|o| o.kind == *kind && o.value == *value)
                {
                    Some(i) => &mut c.observables[i],
                    None if c.observables.len() < MAX_OBSERVABLES => {
                        c.observables.push(Observable {
                            kind: kind.clone(),
                            value: value.clone(),
                            alerts: Vec::new(),
                            tags: Vec::new(),
                        });
                        c.observables.last_mut().expect("just pushed")
                    }
                    None => continue,
                };
                for t in add {
                    if !o.tags.contains(t) && o.tags.len() < 20 {
                        o.tags.push(t.clone());
                    }
                }
            }
            if let Some(text) = &comment {
                c.timeline.push(TimelineEntry {
                    at: now,
                    by: by.to_string(),
                    event: CaseEvent::Comment { text: text.clone() },
                });
            }
            Ok(())
        })
    }

    /// Other cases holding the same observable, by `kind:value`.
    pub fn seen_elsewhere(&self, id: &str) -> BTreeMap<String, Vec<String>> {
        let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for c in self.db.get().cases.iter().filter(|c| c.id != id) {
            for o in &c.observables {
                out.entry(format!("{}:{}", o.kind, o.value))
                    .or_default()
                    .push(c.id.clone());
            }
        }
        out
    }

    pub fn metrics(&self, days: u32, now: DateTime<Utc>) -> CaseMetrics {
        metrics(&self.db.get().cases, days.clamp(1, 365), now)
    }

    /// Changes one case in one save and returns it as saved.
    fn with_case(&self, id: &str, f: impl FnOnce(&mut Case) -> Result<()>) -> Result<Case> {
        let now = Utc::now();
        self.with_both(|_, cases| {
            let c = cases
                .iter_mut()
                .find(|c| c.id == id)
                .ok_or_else(|| CaseError::NotFound(format!("case {id}")))?;
            f(c)?;
            c.updated = now;
            Ok(())
        })?;
        self.case(id)
    }
}
