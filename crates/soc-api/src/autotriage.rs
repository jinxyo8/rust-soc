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

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde_json::json;
use soc_cases::{AlertStatus, CaseError, CaseService, TriageUpdate};
use soc_detect::{AlertHistory, HistoryPos};
use soc_investigate::{Busy, Investigator};
use soc_notify::Severity;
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
    ) -> Self {
        Self {
            source: Arc::new(source),
            cases,
            history,
            engine,
            audit,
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
        let settings = source.as_ref().map(|(_, s)| *s);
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
            let inv = tokio::select! {
                _ = shutdown.cancelled() => return false,
                inv = agent.investigate(&rule_name, &brief, &self.engine, Some(ACTOR)) => inv,
            };
            self.state
                .lock()
                .expect("triage lock")
                .runs
                .push_back((Utc::now(), w.rule_id.clone()));
            let note = TriageUpdate {
                note: Some(inv.report(&format!("{ACTOR} / 自动研判"))),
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
            self.audit.record(
                "alert.investigate",
                Some(ACTOR),
                json!({ "id": w.id, "auto": true, "steps": inv.steps.len(), "verdict": inv.verdict,
                        "finished": inv.finished, "suspected_injection": inv.suspected_injection.len() }),
            );
            tracing::info!(
                alert = %w.id,
                rule = %rule_name,
                verdict = ?inv.verdict,
                suspected_injection = inv.suspected_injection.len(),
                "automatic AI triage added its report"
            );
            return true;
        }
        false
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
