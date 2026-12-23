//! Retrohunts: one rule run over a past time range (ADR 0037).
//!
//! A retrohunt drives the same scheduler code a live rule runs through
//! ([`AlertService::evaluate`]) on a clock of its own, one interval at a
//! time from `from` to `to`, so it raises the alerts the rule would have
//! raised had it been live then: the same windows, groups, thresholds,
//! bursts and throttles. Its alerts go to the retrohunt's run only: no
//! channel, no case, no triage, and the live rule's state is not touched.
//!
//! 回溯搜尋：以重播時鐘把一條規則在過去的時間範圍內逐窗口執行，結果只存於
//! 該次回溯，不通知、不建案、不分流。

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use soc_notify::{Alert, Channels};
use tokio_util::sync::CancellationToken;

use crate::{AlertService, DetectError, Outcome, Result, RuleState};

/// Runs kept, newest first; older ones are dropped.
pub const MAX_RUNS: usize = 20;
/// Alerts a run keeps; the count goes on past it.
pub const MAX_RUN_ALERTS: usize = 500;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HuntState {
    Running,
    Done,
    Cancelled,
    Failed,
}

/// One retrohunt and what it found.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HuntRun {
    pub id: String,
    pub rule_id: String,
    pub rule_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_version: Option<u64>,
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub by: String,
    pub started_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at: Option<DateTime<Utc>>,
    pub state: HuntState,
    /// Windows run so far, of `windows_total`.
    pub windows_done: usize,
    pub windows_total: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub alert_count: usize,
    /// The first [`MAX_RUN_ALERTS`] alerts, oldest first.
    #[serde(default)]
    pub alerts: Vec<Alert>,
}

impl HuntRun {
    /// The run without its alerts, for lists.
    pub fn brief(&self) -> Self {
        Self {
            alerts: Vec::new(),
            ..self.clone()
        }
    }
}

struct Inner {
    runs: Vec<HuntRun>,
    running: Option<(String, CancellationToken)>,
}

/// Retrohunt runs: one at a time, the last [`MAX_RUNS`] kept in a file.
#[derive(Clone)]
pub struct Retrohunts {
    inner: Arc<Mutex<Inner>>,
    path: Option<PathBuf>,
}

impl Retrohunts {
    /// Runs kept in `path`. A run the last stop cut short is marked failed.
    pub fn open(path: PathBuf) -> Self {
        let mut runs: Vec<HuntRun> = std::fs::read(&path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        for r in runs.iter_mut().filter(|r| r.state == HuntState::Running) {
            r.state = HuntState::Failed;
            r.error = Some("the server stopped during the run".into());
        }
        Self {
            inner: Arc::new(Mutex::new(Inner {
                runs,
                running: None,
            })),
            path: Some(path),
        }
    }

    pub fn in_memory() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                runs: Vec::new(),
                running: None,
            })),
            path: None,
        }
    }

    /// Runs, newest first, without their alerts.
    pub fn list(&self) -> Vec<HuntRun> {
        let g = self.inner.lock().unwrap();
        g.runs.iter().map(HuntRun::brief).collect()
    }

    pub fn get(&self, id: &str) -> Option<HuntRun> {
        let g = self.inner.lock().unwrap();
        g.runs.iter().find(|r| r.id == id).cloned()
    }

    /// Stops the run `id` if it is running. Whether it was.
    pub fn cancel(&self, id: &str) -> bool {
        let g = self.inner.lock().unwrap();
        match &g.running {
            Some((r, t)) if r == id => {
                t.cancel();
                true
            }
            _ => false,
        }
    }

    fn update(&self, id: &str, f: impl FnOnce(&mut HuntRun)) {
        let mut g = self.inner.lock().unwrap();
        if let Some(r) = g.runs.iter_mut().find(|r| r.id == id) {
            f(r);
        }
    }

    fn save(&self) {
        let Some(path) = &self.path else { return };
        let runs = self.inner.lock().unwrap().runs.clone();
        let tmp = path.with_extension("json.tmp");
        let w = serde_json::to_vec(&runs)
            .map_err(std::io::Error::other)
            .and_then(|b| std::fs::write(&tmp, b))
            .and_then(|_| std::fs::rename(&tmp, path));
        if let Err(e) = w {
            tracing::error!(error = %e, "saving retrohunt runs");
        }
    }

    /// Starts a retrohunt of rule `rule_id` from `from` to `to` in the
    /// background. Refused while another runs, or for a rule whose query
    /// needs data only a live run has (threat-intel placeholders).
    pub fn start(
        &self,
        alerts: &AlertService,
        rule_id: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
        by: &str,
    ) -> Result<HuntRun> {
        let view = alerts.get(rule_id)?;
        let rule = view.rule;
        if to <= from {
            return Err(DetectError::Invalid("`to` must be after `from`".into()));
        }
        if to > alerts.engine.now() {
            return Err(DetectError::Invalid("`to` may not be in the future".into()));
        }
        let max = alerts.engine.limits().max_range;
        if (to - from).to_std().unwrap_or_default() > max {
            return Err(DetectError::Invalid(format!(
                "a retrohunt covers at most {} days ([query] max_range_days)",
                max.as_secs() / 86_400
            )));
        }
        if let Some(x) = &alerts.opts.expander
            && x.0.handles(&rule.sql)
        {
            return Err(DetectError::Invalid(
                "this rule's query is filled from live threat-intel matches; it cannot be retrohunted"
                    .into(),
            ));
        }
        let step = chrono::Duration::seconds(rule.interval_secs.max(1) as i64);
        let total = ((to - from).num_seconds() as f64 / step.num_seconds() as f64).ceil() as usize;
        let token = CancellationToken::new();
        let run = HuntRun {
            id: uuid::Uuid::new_v4().to_string(),
            rule_id: rule.id.clone(),
            rule_name: rule.name.clone(),
            rule_version: (rule.version > 0).then_some(rule.version),
            from,
            to,
            by: by.to_string(),
            started_at: Utc::now(),
            finished_at: None,
            state: HuntState::Running,
            windows_done: 0,
            windows_total: total.max(1),
            error: None,
            alert_count: 0,
            alerts: Vec::new(),
        };
        {
            let mut g = self.inner.lock().unwrap();
            if g.running.is_some() {
                return Err(DetectError::Invalid(
                    "a retrohunt is already running; wait for it or cancel it".into(),
                ));
            }
            g.running = Some((run.id.clone(), token.clone()));
            g.runs.insert(0, run.clone());
            g.runs.truncate(MAX_RUNS);
        }
        self.save();
        let me = self.clone();
        let alerts = alerts.clone();
        let id = run.id.clone();
        tokio::spawn(async move {
            let progress = {
                let me = me.clone();
                let id = id.clone();
                move |done: usize| me.update(&id, |r| r.windows_done = done)
            };
            let out = hunt(&alerts, rule, from, to, &token, progress).await;
            me.update(&id, |r| {
                r.finished_at = Some(Utc::now());
                match out {
                    Ok(found) => {
                        r.state = if token.is_cancelled() {
                            HuntState::Cancelled
                        } else {
                            HuntState::Done
                        };
                        r.alert_count = found.len();
                        r.alerts = found.into_iter().take(MAX_RUN_ALERTS).collect();
                    }
                    Err(e) => {
                        r.state = HuntState::Failed;
                        r.error = Some(e.to_string());
                    }
                }
            });
            me.inner.lock().unwrap().running = None;
            me.save();
        });
        Ok(run)
    }
}

/// Runs `rule` over `from`..`to` on a clock of its own, one interval at a
/// time, as the scheduler would have, and returns the alerts it raised,
/// oldest first. Stops early (with what it found) when `cancel` fires.
/// `progress` gets the number of windows run so far.
pub async fn hunt(
    live: &AlertService,
    mut rule: crate::AlertRule,
    from: DateTime<Utc>,
    to: DateTime<Utc>,
    cancel: &CancellationToken,
    progress: impl Fn(usize),
) -> Result<Vec<Alert>> {
    let clock = Arc::new(Mutex::new(from));
    let engine = {
        let clock = clock.clone();
        live.engine
            .clone()
            .with_clock(Arc::new(move || *clock.lock().unwrap()))
    };
    // Every window is closed: nothing to wait for, nothing to skip.
    let opts = crate::DetectOptions {
        settle: std::time::Duration::ZERO,
        stored_through: None,
        max_catch_up: std::time::Duration::from_secs(u32::MAX as u64),
        expander: None,
        ..live.opts.clone()
    };
    let svc = AlertService::in_memory(engine, Channels::default(), opts);
    rule.enabled = true;
    rule.channels.clear();
    let state = RuleState {
        last_window_end: Some(from),
        ..Default::default()
    };
    svc.rules
        .update(|v| v.push(rule.clone()))
        .map_err(DetectError::Io)?;
    svc.save_state(&rule.id, state);

    let step = chrono::Duration::seconds(rule.interval_secs.max(1) as i64);
    let mut now = from;
    let mut done = 0;
    while now < to && !cancel.is_cancelled() {
        now = (now + step).min(to);
        *clock.lock().unwrap() = now;
        // A window with too many events is read in parts.
        loop {
            let state = svc.states.get().get(&rule.id).cloned().unwrap_or_default();
            if let Outcome::Error(e) = svc.evaluate(&rule, state, now).await {
                return Err(DetectError::Incomplete(format!(
                    "the window ending {now} failed: {e}"
                )));
            }
            let behind = svc.states.get().get(&rule.id).is_some_and(|s| s.behind);
            if !behind || cancel.is_cancelled() {
                break;
            }
        }
        done += 1;
        progress(done);
    }
    let mut found: Vec<Alert> = svc
        .history
        .recent(usize::MAX, None)
        .map_err(DetectError::Io)?
        .into_iter()
        .map(|e| e.alert)
        .collect();
    found.sort_by(|a, b| (a.fired_at, &a.id).cmp(&(b.fired_at, &b.id)));
    Ok(found)
}
