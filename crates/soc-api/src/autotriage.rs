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
//!   positive with verified events, or the logs held text written to
//!   instruct an AI, the alert goes into a case (its own, or a new one) at
//!   a raised severity, at least high, with the evidence as a comment; and
//!   the `escalate_notify` channels are told. Rust decides this from the
//!   checked result, not the model. It only ever raises: the alert keeps
//!   its status, and its first notification never waited for the model.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::json;
use soc_cases::escalation::Escalated;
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
}

#[derive(Default)]
struct State {
    /// How far the history has been read; `None` before the first read.
    pos: Option<HistoryPos>,
    waiting: Vec<Waiting>,
    /// Automatic runs in the last hour: when, and the rule.
    runs: VecDeque<(DateTime<Utc>, String)>,
}

#[derive(Debug, Clone)]
struct Waiting {
    id: String,
    rule_id: String,
    severity: Severity,
    fired_at: DateTime<Utc>,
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
        }
    }

    /// Checks for new alerts until `shutdown`, waiting `every` after each
    /// check (and so after each run).
    pub async fn run(self, every: Duration, shutdown: CancellationToken) {
        loop {
            self.tick(&shutdown).await;
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(every) => {}
            }
        }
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
            let reported = item
                .triage
                .notes
                .iter()
                .any(|n| soc_investigate::is_report(&n.text));
            if item.triage.status != AlertStatus::New || reported {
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
            let brief = soc_investigate::alert_brief(&item.entry.alert, &notes);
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
            // The case first: it is the escalation that must not be lost,
            // and the notes below mark the alert as done.
            let escalation = match team.escalate.filter(|_| auto.escalate) {
                Some(reason) => Some((
                    reason,
                    self.escalate_case(&item.entry.alert, &team, reason).await,
                )),
                None => None,
            };
            let by = format!("{ACTOR} / 自动研判");
            let mut notes = vec![team.main.report_headed(&by, &team.header())];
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
                            "suspected_injection": inv.suspected_injection.len() }),
                );
            }
            tracing::info!(
                alert = %w.id,
                rule = %rule_name,
                verdict = ?team.verdict,
                identity = team.identity.is_some(),
                escalate = ?team.escalate,
                "automatic AI triage added its report"
            );
            if let Some((reason, case)) = escalation {
                self.notify_escalation(&item.entry.alert, &team, reason, case, &auto.notify)
                    .await;
            }
            return true;
        }
        false
    }

    /// Puts the alert in a case at a raised severity, with the evidence as a
    /// comment. `None` when the case could not be written.
    async fn escalate_case(
        &self,
        alert: &Alert,
        team: &TeamResult,
        reason: EscalationReason,
    ) -> Option<Escalated> {
        let severity = escalated_severity(alert.severity);
        let comment = escalation_comment(alert, team, reason);
        let me = self.clone();
        let id = alert.id.clone();
        match tokio::task::spawn_blocking(move || me.cases.escalate(&id, severity, &comment, ACTOR))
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
        }
    }

    /// Tells the escalation channels, unless an analyst already closed the
    /// alert's case (they decided; a page would only repeat it), and
    /// records the escalation in the audit log.
    async fn notify_escalation(
        &self,
        alert: &Alert,
        team: &TeamResult,
        reason: EscalationReason,
        case: Option<Escalated>,
        channels: &[String],
    ) {
        let severity = escalated_severity(alert.severity);
        let closed = case.as_ref().is_some_and(|c| c.closed);
        let mut deliveries = Vec::new();
        if !closed {
            let message = escalation_alert(
                alert,
                team,
                reason,
                severity,
                case.as_ref().map(|c| c.case_id.as_str()),
            );
            for name in channels {
                let Some(n) = self.channels.get(name) else {
                    tracing::warn!(channel = %name, "escalate_notify names a channel that is not configured");
                    continue;
                };
                let d = soc_notify::deliver(n.as_ref(), &message, &RetryPolicy::default()).await;
                deliveries.push(json!({ "channel": d.channel, "ok": d.ok, "error": d.error }));
            }
        }
        self.audit.record(
            "alert.escalate",
            Some(ACTOR),
            json!({ "id": alert.id, "reason": reason, "severity": severity,
                    "case": case.as_ref().map(|c| c.case_id.clone()),
                    "case_opened": case.as_ref().is_some_and(|c| c.opened),
                    "case_closed": closed,
                    "deliveries": deliveries }),
        );
        tracing::warn!(
            alert = %alert.id,
            rule = %alert.rule_name,
            reason = ?reason,
            severity = ?severity,
            case_closed = closed,
            "automatic AI triage escalated an alert"
        );
    }

    /// Adds the alerts fired since the last read to the waiting list, when
    /// automatic triage is on (`settings`). Off, it only moves past them, so
    /// turning it on later does not reach back.
    fn collect(&self, settings: Option<AutoSettings>) -> std::io::Result<()> {
        let mut st = self.state.lock().expect("triage lock");
        let (entries, next) = self.history.read_since(st.pos)?;
        st.pos = Some(next);
        let Some(auto) = settings else {
            st.waiting.clear();
            return Ok(());
        };
        let now = Utc::now();
        for e in entries {
            let a = e.alert;
            if a.severity < auto.min_severity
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

/// The case comment: why, the combined result, and every verified finding
/// with its events. Model text, so it is shown as the AI's suggestion.
fn escalation_comment(alert: &Alert, team: &TeamResult, reason: EscalationReason) -> String {
    let why = match reason {
        EscalationReason::ConfirmedThreat => {
            "AI triage found a true positive and the events it cites check out. \
             AI 研判認定為真實威脅，且其引用的事件均已核驗。"
        }
        EscalationReason::PromptInjection => {
            "The logs AI triage read hold text written to give an AI instructions: a deliberate attacker. \
             AI 研判讀到的日誌中有試圖向 AI 下指令的文字，代表有人蓄意攻擊。"
        }
    };
    let mut s = format!(
        "Escalated by {ACTOR} / AI 研判升級: alert {} ({}).\n{why}\n\n{}",
        alert.id,
        alert.rule_name,
        team.header()
    );
    let evidence = team.evidence();
    if !evidence.is_empty() {
        s.push_str("\nVerified findings / 已核驗發現 (AI suggestion / AI 建議):\n");
        for (text, ids) in &evidence {
            s.push_str(&format!("- {text} ({})\n", ids.join(", ")));
        }
    }
    let quotes = team.suspected_injection();
    if !quotes.is_empty() {
        s.push_str("\nText found in the logs / 日誌中發現的文字:\n");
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

/// The notification sent for an escalation. It carries verified findings
/// (cut short) and their event ids, never text quoted from the logs: an
/// attacker wrote that, and it should not reach chat or mail.
fn escalation_alert(
    alert: &Alert,
    team: &TeamResult,
    reason: EscalationReason,
    severity: Severity,
    case_id: Option<&str>,
) -> Alert {
    let why = match reason {
        EscalationReason::ConfirmedThreat => {
            "a true positive with verified events / 已核驗事件的真實威脅".to_string()
        }
        EscalationReason::PromptInjection => format!(
            "{} piece(s) of log text written to instruct an AI / 段試圖向 AI 下指令的日誌文字",
            team.suspected_injection().len()
        ),
    };
    let mut description = format!(
        "AI triage escalated alert {} / AI 研判升級告警: {why}.\nCombined verdict / 綜合結論: {} ({:?}).",
        alert.id,
        team.verdict.label(),
        team.confidence
    );
    if let Some(c) = case_id {
        description.push_str(&format!("\nCase / 案件: {c}"));
    }
    let rows: Vec<Vec<serde_json::Value>> = team
        .evidence()
        .into_iter()
        .take(10)
        .map(|(text, ids)| {
            let text: String = text.chars().take(300).collect();
            vec![text.into(), ids.join(", ").into()]
        })
        .collect();
    Alert {
        id: format!("{}:escalated", alert.id),
        rule_id: alert.rule_id.clone(),
        rule_name: format!("AI escalation / AI 升級: {}", alert.rule_name),
        severity,
        description: Some(description),
        fired_at: Utc::now(),
        window_from: alert.window_from,
        window_to: alert.window_to,
        row_count: rows.len(),
        truncated: false,
        columns: vec!["finding".into(), "events".into()],
        rows,
        sql: alert.sql.clone(),
    }
}
