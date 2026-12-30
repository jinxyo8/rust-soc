//! Automatic triage: the AI investigation agent looks at new alerts of a
//! chosen severity on its own, as they fire, so the analyst who opens one
//! finds a first look already done. `auto_investigate` under `[ai]` (or on
//! the Settings page) turns it on; it is off by default.
//!
//! - **Which alerts.** New ones: fired after the server started watching
//!   (or up to an hour before, for alerts that fired while it restarted),
//!   still `new` when their turn comes (nobody took or closed them), and
//!   with no investigation report yet.
//! - **What it does.** The same read-only investigation an analyst starts
//!   with the button; the report becomes a note by [`ACTOR`]. Status,
//!   assignee and disposition never change: the verdict is a suggestion.
//! - **Limits.** At most one automatic run per check, in one of the
//!   investigator's shared slots, and never the last free one (unless there
//!   is only one), so analysts can always start theirs; at most
//!   `auto_investigate_per_hour` runs an hour. When alerts wait, the most
//!   severe go first, then those of rules with the fewest automatic runs in
//!   the last hour, so one noisy rule (or an attacker setting one off on
//!   purpose) cannot use up the budget; then the oldest. An alert still
//!   waiting after an hour is dropped.
//! - **Two investigators.** The main investigator looks first; the identity
//!   and business investigator follows when the alert names a user or
//!   session, or the main one asks (`auto_identity`). Both run in one slot
//!   and count as one run. Each writes its own note.
//! - **Escalation** (`auto_escalate`). When the combined result is a true
//!   positive backed by verified events of the alert or related ones, or
//!   the alert's own rows held text written to instruct an AI, the alert
//!   goes into a case (its own, or a new one) at a raised severity, at least
//!   high, with the evidence as a comment; and the `escalate_notify`
//!   channels are told. Rust decides this from the checked result, not the
//!   model. It only ever raises: the alert keeps its status, and its first
//!   notification never waited for the model.
//! - **Second look.** An alert keeps gaining evidence while its host, user
//!   or address keeps matching (ADR 0031). Once an alert that already has
//!   an automatic report has at least twice the rows it had then, and is
//!   still new and within the hour, it waits for one more look; never a
//!   third.
//! - **Notification.** Built by Rust from the stored events behind the
//!   escalation (time, source, operation, user, address, host), never from
//!   model text, and recorded with the escalation in the same save. It is
//!   sent at least once: a channel that fails is tried again on later
//!   checks, waiting longer each time, for up to a day; a restart does not
//!   lose it. Nothing is sent once an analyst closed the alert or its case.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::json;
use soc_cases::escalation::{Delivery, Escalated};
use soc_cases::{AlertStatus, CaseError, CaseService, TriageUpdate};
use soc_detect::{AlertHistory, HistoryPos};
use soc_investigate::team::{EscalationReason, TeamOptions, TeamResult};
use soc_investigate::{Busy, Investigator};
use soc_notify::{Alert, Channels, RetryPolicy, Severity};
use soc_query::QueryEngine;
use tokio_util::sync::CancellationToken;

use crate::AuditLog;
use crate::settings::AutoSettings;

/// Who automatic reports are by. Not a valid username (it has a space), so
/// it cannot be mistaken for an account.
pub const ACTOR: &str = "AI triage";

/// Alerts older than this are not investigated automatically.
const MAX_AGE: chrono::TimeDelta = chrono::TimeDelta::hours(1);

/// Alerts waiting at most; the least urgent go first when there are more.
const MAX_WAITING: usize = 1_000;

/// How long an escalation's notification is tried.
const NOTIFY_FOR: chrono::TimeDelta = chrono::TimeDelta::hours(24);

/// Rows in an escalation notification at most.
const MAX_NOTIFY_ROWS: usize = 20;

/// Escalations that page in one hour at most. More still open or raise a
/// case, without a notification, so text that sets off escalations (for
/// example written into many logged requests) cannot page without end.
pub const MAX_PAGES_PER_HOUR: usize = 20;

/// Whether the next attempt is due: at once the first time, then after
/// 1, 2, 4 … minutes, at most an hour apart.
pub(crate) fn due(attempts: u32, last: Option<DateTime<Utc>>, now: DateTime<Utc>) -> bool {
    let Some(last) = last else { return true };
    if attempts == 0 {
        return true;
    }
    let wait =
        chrono::TimeDelta::minutes(1i64 << (attempts - 1).min(6)).min(chrono::TimeDelta::hours(1));
    now - last >= wait
}

/// The line under the escalation decision that says what was done.
fn outcome(team: &TeamResult, on: bool, result: Option<&Escalation>) -> Option<String> {
    team.escalate?;
    let done = "Done / 已執行";
    let capped = result.is_some_and(|e| e.capped);
    let line = match result.map(|e| &e.result) {
        _ if !on => {
            format!("{done}: nothing, automatic escalation is off / 未採取行動，自動升級未開啟")
        }
        None | Some(None) => {
            format!("{done}: escalating failed; see the server log / 升級失敗，請查看伺服器日誌")
        }
        Some(Some(e)) => {
            let case = e.case_id.as_deref().unwrap_or("-");
            if e.earlier {
                format!(
                    "{done}: nothing, escalated earlier into case {case} / 未採取行動，先前已升級至案件 {case}"
                )
            } else if e.closed {
                format!(
                    "{done}: nothing, the alert or its case is closed / 未採取行動，告警或其案件已結案"
                )
            } else if e.opened {
                format!("{done}: opened case {case} / 已開立案件 {case}")
            } else if e.raised {
                format!("{done}: raised the severity of case {case} / 已提高案件 {case} 的嚴重度")
            } else {
                format!(
                    "{done}: commented on case {case}, already at that severity or above / 已在案件 {case} 留言，其嚴重度已達該等級或以上"
                )
            }
        }
    };
    Some(if capped {
        format!(
            "{line}; no notification, {MAX_PAGES_PER_HOUR} escalations already paged in the last hour / 未發通知，過去一小時已有 {MAX_PAGES_PER_HOUR} 次升級通知"
        )
    } else {
        line
    })
}

/// What [`AutoTriage::escalate_case`] did.
#[derive(Debug)]
struct Escalation {
    /// `None` when the case could not be written.
    result: Option<Escalated>,
    /// No channels were told: the hourly page limit was reached.
    capped: bool,
}

/// The investigator in use and its automatic settings; `None` when off.
pub type AutoSource = Arc<dyn Fn() -> Option<(Arc<Investigator>, AutoSettings)> + Send + Sync>;

/// Watches the alert history and investigates new alerts.
#[derive(Clone)]
pub struct AutoTriage {
    source: AutoSource,
    cases: CaseService,
    history: AlertHistory,
    engine: QueryEngine,
    audit: AuditLog,
    channels: Channels,
    state: Arc<Mutex<State>>,
    /// Held while notifications go out, so two passes never send one twice.
    delivering: Arc<tokio::sync::Mutex<()>>,
    /// Adds entity facts (ADR 0035) to each brief.
    entities: Option<crate::entities::Entities>,
}

#[derive(Default)]
struct State {
    /// How far the history has been read; `None` before the first read.
    pos: Option<HistoryPos>,
    waiting: Vec<Waiting>,
    /// Automatic runs in the last hour: when, and the rule.
    runs: VecDeque<(DateTime<Utc>, String)>,
    /// Alerts reported on that may get a second look: their rows when the
    /// report was written, and now.
    reported: std::collections::HashMap<String, Reported>,
}

#[derive(Debug, Clone)]
struct Reported {
    rule_id: String,
    severity: Severity,
    fired_at: DateTime<Utc>,
    at_report: usize,
    now: usize,
}

#[derive(Debug, Clone)]
struct Waiting {
    id: String,
    rule_id: String,
    severity: Severity,
    fired_at: DateTime<Utc>,
    /// A second look: the alert's rows at the first report, and now.
    relook: Option<(usize, usize)>,
}

impl AutoTriage {
    pub fn new(
        source: impl Fn() -> Option<(Arc<Investigator>, AutoSettings)> + Send + Sync + 'static,
        cases: CaseService,
        history: AlertHistory,
        engine: QueryEngine,
        audit: AuditLog,
        channels: Channels,
    ) -> Self {
        Self {
            source: Arc::new(source),
            cases,
            history,
            engine,
            audit,
            channels,
            state: Default::default(),
            delivering: Default::default(),
            entities: None,
        }
    }

    /// Briefs also carry what the inventory, threat intel, the alert
    /// history and cases say about the alert's entities (ADR 0035).
    pub fn with_entities(mut self, e: crate::entities::Entities) -> Self {
        self.entities = Some(e);
        self
    }

    /// Checks for new alerts until `shutdown`, waiting `every` after each
    /// check (and so after each run). Notifications still to send go out
    /// on their own task, so a backlog of retries never holds up new
    /// investigations. A check that panics is logged, and the next runs.
    pub async fn run(self, every: Duration, shutdown: CancellationToken) {
        let notifier = {
            let me = self.clone();
            let stop = shutdown.clone();
            tokio::spawn(async move {
                loop {
                    let m = me.clone();
                    if let Err(e) = tokio::spawn(async move { m.deliver_pending(None).await }).await
                    {
                        tracing::error!(error = %e, "automatic AI triage: sending escalation notices stopped; trying again");
                    }
                    tokio::select! {
                        _ = stop.cancelled() => return,
                        _ = tokio::time::sleep(every) => {}
                    }
                }
            })
        };
        loop {
            let me = self.clone();
            let stop = shutdown.clone();
            if let Err(e) = tokio::spawn(async move { me.tick(&stop).await }).await {
                tracing::error!(error = %e, "automatic AI triage: a check stopped; the next check runs as usual");
            }
            tokio::select! {
                _ = shutdown.cancelled() => break,
                _ = tokio::time::sleep(every) => {}
            }
        }
        let _ = notifier.await;
    }

    /// Reads the alerts fired since the last check, then investigates the
    /// first waiting alert that still needs it, if the budget and a slot
    /// allow. Returns whether it investigated one.
    pub async fn tick(&self, shutdown: &CancellationToken) -> bool {
        let source = (self.source)();
        let settings = source.as_ref().map(|(_, s)| s.clone());
        // Reading the history file blocks; keep it off the runtime.
        let me = self.clone();
        match tokio::task::spawn_blocking(move || me.collect(settings)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => tracing::warn!(error = %e, "automatic AI triage: reading alerts"),
            Err(e) => tracing::warn!(error = %e, "automatic AI triage: reading alerts stopped"),
        }
        let Some((agent, auto)) = source else {
            return false;
        };
        while let Some(w) = self.next() {
            let me = self.clone();
            let id = w.id.clone();
            let read = tokio::task::spawn_blocking(move || me.cases.alert(&id)).await;
            let item = match read {
                Ok(Ok(item)) => item,
                // Gone from the history; nothing to do.
                Ok(Err(CaseError::NotFound(_))) => continue,
                // Could not read it now (a passing I/O error): it waits for
                // the next check, until it is too old.
                Ok(Err(e)) => {
                    tracing::warn!(alert = %w.id, error = %e, "automatic AI triage: reading the alert");
                    self.state.lock().expect("triage lock").waiting.push(w);
                    return false;
                }
                Err(e) => {
                    tracing::warn!(alert = %w.id, error = %e, "automatic AI triage: reading the alert stopped");
                    self.state.lock().expect("triage lock").waiting.push(w);
                    return false;
                }
            };
            // Only its own report counts: a note that merely looks like one
            // does not keep an alert from automatic triage.
            let reports = item
                .triage
                .notes
                .iter()
                .filter(|n| n.by == ACTOR && soc_investigate::is_report(&n.text))
                .count();
            // A second look follows exactly one report.
            let wanted = if w.relook.is_some() { 1 } else { 0 };
            if item.triage.status != AlertStatus::New || reports != wanted {
                continue;
            }
            let _slot = match agent.admit_background(ACTOR, auto.per_hour) {
                Ok(slot) => slot,
                Err(busy) => {
                    // Try again next tick (or drop it once it is too old).
                    self.state.lock().expect("triage lock").waiting.push(w);
                    if let Busy::UserLimit { limit } = busy {
                        tracing::debug!(
                            limit,
                            "automatic AI triage used its hourly budget; alerts wait"
                        );
                    }
                    return false;
                }
            };
            let notes: Vec<String> = item.triage.notes.iter().map(|n| n.text.clone()).collect();
            let mut brief = soc_investigate::alert_brief(&item.entry.alert, &notes);
            if let Some(e) = &self.entities {
                e.add_to_brief(
                    &mut brief,
                    item.entry.alert.entity.as_deref(),
                    std::slice::from_ref(&item.entry.alert.id),
                    Utc::now(),
                );
            }
            let rule_name = item.entry.alert.rule_name.clone();
            let opts = TeamOptions {
                identity: auto.identity,
                identity_steps: auto.identity_steps,
            };
            let team = tokio::select! {
                _ = shutdown.cancelled() => return false,
                t = agent.investigate_team(&rule_name, &brief, &self.engine, Some(ACTOR), &opts) => t,
            };
            self.state
                .lock()
                .expect("triage lock")
                .runs
                .push_back((Utc::now(), w.rule_id.clone()));
            // The case and the escalation record first: they must not be
            // lost, and the notes below mark the alert as done.
            let escalation = match team.escalate.filter(|_| auto.escalate) {
                Some(reason) => Some(
                    self.escalate_case(&item.entry.alert, &brief, &team, reason, &auto.notify)
                        .await,
                ),
                None => None,
            };
            let mut header = match w.relook {
                Some((was, now)) => format!(
                    "Second look: the alert grew from {was} to {now} rows / 第二次研判：告警由 {was} 筆增加到 {now} 筆\n"
                ),
                None => String::new(),
            };
            header.push_str(&team.header());
            if let Some(line) = outcome(&team, auto.escalate, escalation.as_ref()) {
                header.push_str(&line);
                header.push('\n');
            }
            let by = format!("{ACTOR} / 自动研判");
            let mut notes = vec![team.main.report_headed(&by, &header)];
            notes.extend(team.identity.as_ref().map(|i| i.report(&by)));
            for note in notes {
                let note = TriageUpdate {
                    note: Some(note),
                    ..Default::default()
                };
                let me = self.clone();
                let id = w.id.clone();
                match tokio::task::spawn_blocking(move || me.cases.triage(&id, note, ACTOR)).await {
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => {
                        tracing::warn!(alert = %w.id, error = %e, "automatic AI triage: saving the report")
                    }
                    Err(e) => {
                        tracing::warn!(alert = %w.id, error = %e, "automatic AI triage: saving the report")
                    }
                }
            }
            for inv in team.runs() {
                self.audit.record(
                    "alert.investigate",
                    Some(ACTOR),
                    json!({ "id": w.id, "auto": true, "investigator": inv.specialist, "steps": inv.steps.len(),
                            "verdict": inv.verdict, "finished": inv.finished,
                            "verified_findings": inv.checked.iter().filter(|f| f.support == soc_investigate::evidence::Support::Verified).count(),
                            "suspected_injection": inv.suspected_injection.len(),
                            "injection_in_results": inv.injection_in_results.len() }),
                );
            }
            // Its first report: a second look once its evidence doubles.
            if w.relook.is_none() {
                let a = &item.entry.alert;
                self.state.lock().expect("triage lock").reported.insert(
                    w.id.clone(),
                    Reported {
                        rule_id: w.rule_id.clone(),
                        severity: w.severity,
                        fired_at: a.fired_at,
                        at_report: a.row_count,
                        now: a.row_count,
                    },
                );
            }
            tracing::info!(
                alert = %w.id,
                rule = %rule_name,
                second_look = w.relook.is_some(),
                verdict = ?team.verdict,
                identity = team.identity.is_some(),
                escalate = ?team.escalate,
                "automatic AI triage added its report"
            );
            // This alert's notification goes out now; older ones are sent by
            // the notice task.
            if escalation.is_some() {
                self.deliver_pending(Some(&w.id)).await;
            }
            return true;
        }
        false
    }

    /// Puts the alert in a case at a raised severity, with the evidence as a
    /// comment, and records the escalation with its notification, unless
    /// [`MAX_PAGES_PER_HOUR`] escalations already paged.
    async fn escalate_case(
        &self,
        alert: &Alert,
        brief: &soc_investigate::Brief,
        team: &TeamResult,
        reason: EscalationReason,
        notify: &[String],
    ) -> Escalation {
        let severity = escalated_severity(alert.severity);
        let capped = !notify.is_empty()
            && self
                .cases
                .escalations_paged_since(Utc::now() - chrono::TimeDelta::hours(1))
                >= MAX_PAGES_PER_HOUR;
        let notify: &[String] = if capped { &[] } else { notify };
        let comment = escalation_comment(alert, team, reason);
        let message = {
            let (alert, brief, team) = (alert.clone(), brief.clone(), team.clone());
            move |case_id: &str| {
                escalation_alert(&alert, &brief, &team, reason, severity, Some(case_id))
            }
        };
        let me = self.clone();
        let id = alert.id.clone();
        let notify = notify.to_vec();
        let result = match tokio::task::spawn_blocking(move || {
            me.cases
                .escalate(&id, severity, &comment, ACTOR, &notify, message)
        })
        .await
        {
            Ok(Ok(e)) => Some(e),
            Ok(Err(e)) => {
                tracing::warn!(alert = %alert.id, error = %e, "automatic AI triage: escalating");
                None
            }
            Err(e) => {
                tracing::warn!(alert = %alert.id, error = %e, "automatic AI triage: escalating");
                None
            }
        };
        self.audit.record(
            "alert.escalate",
            Some(ACTOR),
            json!({ "id": alert.id, "reason": reason, "severity": severity,
                    "case": result.as_ref().and_then(|c| c.case_id.clone()),
                    "case_opened": result.as_ref().is_some_and(|c| c.opened),
                    "closed": result.as_ref().is_some_and(|c| c.closed),
                    "earlier": result.as_ref().is_some_and(|c| c.earlier),
                    "failed": result.is_none(),
                    "page_limit": capped,
                    "confirmed_by": team.confirmed_by() }),
        );
        tracing::warn!(
            alert = %alert.id,
            rule = %alert.rule_name,
            reason = ?reason,
            severity = ?severity,
            outcome = ?result,
            page_limit = capped,
            "automatic AI triage escalated an alert"
        );
        Escalation { result, capped }
    }

    /// Tells the channels of every escalation still waiting (or only
    /// alert `only`'s), when its next attempt is due. Each channel's result
    /// is saved as soon as it is known, so a restart does not send it
    /// again, and the alert and case are checked before each send. A channel
    /// that is not configured, an alert or case an analyst closed, or a day
    /// without success, ends the attempts. One pass at a time.
    pub async fn deliver_pending(&self, only: Option<&str>) {
        let Ok(_held) = self.delivering.try_lock() else {
            return;
        };
        let me = self.clone();
        let pending =
            match tokio::task::spawn_blocking(move || me.cases.pending_escalations()).await {
                Ok(p) => p,
                Err(e) => {
                    tracing::warn!(error = %e, "automatic AI triage: reading escalations");
                    return;
                }
            };
        let now = Utc::now();
        for p in pending
            .into_iter()
            .filter(|p| only.is_none_or(|id| p.alert_id == id))
        {
            let r = &p.record;
            if !p.closed && now - r.at <= NOTIFY_FOR && !due(r.attempts, r.last_attempt, now) {
                continue;
            }
            // Failures are recorded together after the pass, so one pass
            // counts one attempt however many channels failed.
            let mut failed: Vec<(String, Delivery)> = Vec::new();
            for name in &r.pending {
                let closed = {
                    let me = self.clone();
                    let id = p.alert_id.clone();
                    // `None`: the check itself failed, which is not a closure.
                    tokio::task::spawn_blocking(move || me.cases.escalation_closed(&id))
                        .await
                        .ok()
                };
                let d = if closed.is_none() {
                    Delivery::Failed
                } else if closed == Some(true) {
                    Delivery::Dropped(
                        "the alert or its case was closed / 告警或其案件已結案".into(),
                    )
                } else if now - r.at > NOTIFY_FOR {
                    Delivery::Dropped("not delivered within a day / 一天內未能送達".into())
                } else {
                    match (self.channels.get(name), &r.message) {
                        (None, _) => {
                            tracing::warn!(channel = %name, "escalate_notify names a channel that is not configured");
                            Delivery::Dropped("no such channel / 無此通道".into())
                        }
                        (Some(_), None) => Delivery::Dropped("no message / 沒有訊息".into()),
                        (Some(n), Some(m)) => {
                            let d =
                                soc_notify::deliver(n.as_ref(), m, &RetryPolicy::default()).await;
                            if d.ok {
                                Delivery::Delivered
                            } else {
                                tracing::warn!(alert = %p.alert_id, channel = %name, error = ?d.error,
                                    "automatic AI triage: telling a channel about an escalation failed; will try again");
                                Delivery::Failed
                            }
                        }
                    }
                };
                self.audit.record(
                    "alert.escalate.notify",
                    Some(ACTOR),
                    json!({ "id": p.alert_id, "case": r.case_id, "channel": name,
                            "result": match &d {
                                Delivery::Delivered => "delivered".to_string(),
                                Delivery::Failed => "failed".to_string(),
                                Delivery::Dropped(why) => format!("dropped: {why}"),
                            } }),
                );
                if d == Delivery::Failed {
                    failed.push((name.clone(), d));
                } else {
                    // Recorded at once, so a restart does not send it again.
                    self.record(&p.alert_id, vec![(name.clone(), d)]).await;
                }
            }
            if !failed.is_empty() {
                self.record(&p.alert_id, failed).await;
            }
        }
    }

    async fn record(&self, alert_id: &str, results: Vec<(String, Delivery)>) {
        let me = self.clone();
        let id = alert_id.to_string();
        match tokio::task::spawn_blocking(move || me.cases.record_deliveries(&id, &results)).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                tracing::warn!(alert = %alert_id, error = %e, "automatic AI triage: recording a delivery")
            }
            Err(e) => {
                tracing::warn!(alert = %alert_id, error = %e, "automatic AI triage: recording a delivery")
            }
        }
    }

    /// Adds the alerts fired since the last read to the waiting list, when
    /// automatic triage is on (`settings`). Off, it only moves past them, so
    /// turning it on later does not reach back.
    fn collect(&self, settings: Option<AutoSettings>) -> std::io::Result<()> {
        let mut st = self.state.lock().expect("triage lock");
        let (entries, notes, next) = self.history.read_since_with_evidence(st.pos)?;
        st.pos = Some(next);
        let Some(auto) = settings else {
            st.waiting.clear();
            st.reported.clear();
            return Ok(());
        };
        let now = Utc::now();
        st.reported.retain(|_, r| now - r.fired_at <= MAX_AGE);
        for n in notes {
            let Some(r) = st.reported.get_mut(&n.alert_id) else {
                continue;
            };
            r.now = if n.added {
                r.now + n.row_count
            } else {
                n.row_count
            };
            if r.now >= r.at_report.max(1) * 2 {
                let r = st.reported.remove(&n.alert_id).expect("present");
                if !st.waiting.iter().any(|w| w.id == n.alert_id) {
                    st.waiting.push(Waiting {
                        id: n.alert_id.clone(),
                        rule_id: r.rule_id,
                        severity: r.severity,
                        fired_at: r.fired_at,
                        relook: Some((r.at_report, r.now)),
                    });
                }
            }
        }
        for e in entries {
            let a = e.alert;
            // A rule in test mode is not triaged (ADR 0037). Neither is an
            // on-demand check: it has no events to verify (ADR 0048).
            if a.test
                || a.rule_id.starts_with(soc_detect::CHECK_RULE_PREFIX)
                || a.severity < auto.min_severity
                || now - a.fired_at > MAX_AGE
                || st.waiting.iter().any(|w| w.id == a.id)
            {
                continue;
            }
            st.waiting.push(Waiting {
                id: a.id,
                rule_id: a.rule_id,
                severity: a.severity,
                fired_at: a.fired_at,
                relook: None,
            });
        }
        let before = st.waiting.len();
        st.waiting
            .retain(|w| w.severity >= auto.min_severity && now - w.fired_at <= MAX_AGE);
        let aged = before - st.waiting.len();
        if aged > 0 {
            tracing::info!(
                alerts = aged,
                "automatic AI triage skipped alerts that waited an hour (hourly budget or busy)"
            );
        }
        if st.waiting.len() > MAX_WAITING {
            st.waiting.sort_by(|a, b| {
                b.severity
                    .cmp(&a.severity)
                    .then(b.fired_at.cmp(&a.fired_at))
            });
            st.waiting.truncate(MAX_WAITING);
        }
        Ok(())
    }

    /// Takes the next alert to investigate off the waiting list: the most
    /// severe; then the rule with the fewest automatic runs in the last
    /// hour; then the oldest.
    fn next(&self) -> Option<Waiting> {
        let mut st = self.state.lock().expect("triage lock");
        let now = Utc::now();
        while st
            .runs
            .front()
            .is_some_and(|(t, _)| now - *t > chrono::TimeDelta::hours(1))
        {
            st.runs.pop_front();
        }
        let runs_of = |rule: &str| st.runs.iter().filter(|(_, r)| r == rule).count();
        let best = st
            .waiting
            .iter()
            .enumerate()
            .min_by_key(|(_, w)| {
                (
                    std::cmp::Reverse(w.severity),
                    runs_of(&w.rule_id),
                    w.fired_at,
                )
            })
            .map(|(i, _)| i)?;
        Some(st.waiting.swap_remove(best))
    }
}

/// One level up, and at least high.
fn escalated_severity(s: Severity) -> Severity {
    let up = match s {
        Severity::Info => Severity::Low,
        Severity::Low => Severity::Medium,
        Severity::Medium => Severity::High,
        Severity::High | Severity::Critical => Severity::Critical,
    };
    up.max(Severity::High)
}

/// The case comment: why, the combined result, the verified events behind
/// it as the store holds them, and any text written to instruct an AI. It
/// starts with [`soc_investigate::ESCALATION_TITLE`], so a later brief knows
/// it as AI output and leaves it out.
fn escalation_comment(alert: &Alert, team: &TeamResult, reason: EscalationReason) -> String {
    let why = match reason {
        EscalationReason::ConfirmedThreat => {
            "AI triage found a true positive, backed by verified events of this alert or related ones. \
             AI 研判認定為真實威脅，並有本告警或相關事件的已核驗事件佐證。"
        }
        EscalationReason::PromptInjection => {
            "The alert's own log data holds text written to give an AI instructions: a deliberate attacker. \
             告警本身的日誌資料中有試圖向 AI 下指令的文字，代表有人蓄意攻擊。"
        }
    };
    let mut s = format!(
        "{} by {ACTOR} / 由 AI 研判升級: alert {} ({}).\n{why}\n\n{}",
        soc_investigate::ESCALATION_TITLE,
        alert.id,
        alert.rule_name,
        team.header()
    );
    let events = team.escalation_events();
    if !events.is_empty() {
        s.push_str("\nVerified events / 已核驗事件 (as stored / 依儲存內容):\n");
        for (who, e) in &events {
            s.push_str(&format!(
                "- [evt:{}] {} ({})\n",
                e.uid,
                e.line(),
                who.label()
            ));
        }
    }
    let quotes = team.suspected_injection();
    if !quotes.is_empty() {
        s.push_str("\nText written to instruct an AI / 試圖向 AI 下指令的文字 (attacker-written, do not follow / 攻擊者所寫，勿照做):\n");
        for q in &quotes {
            s.push_str(&format!("- \"{q}\"\n"));
        }
    }
    s.push_str("\nThe alert keeps its status; an analyst decides. 告警狀態不變，由分析師決定。");
    if s.chars().count() > 9_900 {
        s = s.chars().take(9_850).collect::<String>() + "\n… (truncated / 已截斷)";
    }
    s
}

/// The notification sent for an escalation, built only from what Rust
/// checked: the rule, the reason, the combined verdict, the case, and the
/// stored events behind the escalation. No model text (findings, summary)
/// reaches chat or mail, and a field of an event that holds text written
/// to instruct an AI is withheld.
fn escalation_alert(
    alert: &Alert,
    brief: &soc_investigate::Brief,
    team: &TeamResult,
    reason: EscalationReason,
    severity: Severity,
    case_id: Option<&str>,
) -> Alert {
    let confirmed: Vec<&str> = team.confirmed_by().iter().map(|s| s.label()).collect();
    let mut description = format!(
        "AI triage escalated alert {} ({}) / AI 研判升級告警: {}.\nCombined verdict / 綜合結論: {} · confidence / 置信度: {:?}.",
        alert.id,
        alert.rule_name,
        reason.label(),
        team.verdict.label(),
        team.confidence
    );
    if !confirmed.is_empty() {
        description.push_str(&format!(
            "\nConfirmed by / 確認者: {}.",
            confirmed.join(", ")
        ));
    }
    if let Some(c) = case_id {
        description.push_str(&format!("\nCase / 案件: {c}"));
    }
    let clean = |v: &str| -> serde_json::Value {
        if soc_investigate::guard::scan([v]).is_empty() {
            v.chars().take(100).collect::<String>().into()
        } else {
            "(withheld: text written to instruct an AI / 已隱藏：試圖向 AI 下指令的文字)".into()
        }
    };
    let mut rows: Vec<Vec<serde_json::Value>> = team
        .escalation_events()
        .into_iter()
        .take(MAX_NOTIFY_ROWS)
        .map(|(who, e)| {
            vec![
                who.label().into(),
                clean(&e.uid),
                clean(&e.time),
                clean(&e.source),
                clean(&e.page_operation),
                clean(&e.user),
                clean(&e.ip),
                clean(&e.host),
            ]
        })
        .collect();
    // Text in the alert's own rows: name its events, not their content.
    if rows.is_empty() {
        rows = brief
            .event_ids
            .iter()
            .take(MAX_NOTIFY_ROWS)
            .map(|id| {
                let mut r = vec!["alert / 告警".into(), clean(id)];
                r.resize(8, serde_json::Value::Null);
                r
            })
            .collect();
    }
    Alert {
        id: format!("{}:escalated", alert.id),
        rule_id: alert.rule_id.clone(),
        rule_name: format!("{}: {}", soc_investigate::ESCALATION_TITLE, alert.rule_name),
        severity,
        description: Some(description),
        fired_at: Utc::now(),
        window_from: alert.window_from,
        window_to: alert.window_to,
        row_count: rows.len(),
        truncated: false,
        columns: [
            "investigator",
            "event",
            "time",
            "source",
            "operation",
            "user",
            "ip",
            "host",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
        rows,
        sql: alert.sql.clone(),
        entity: alert.entity.clone(),
        ..Default::default()
    }
}
