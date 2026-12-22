//! Ground truth for scoring: which events belong to which step of an
//! operation.
//!
//! Host and time do not say that an alert is about a step: another job on
//! the same host at the same time looks the same. What does is knowing the
//! event. Caldera records the process it started for each command (`pid`);
//! the processes that one starts, and the log lines that one writes, are
//! the step's *labelled events*. [`Labels::from_lineage`] finds them in the
//! process events the hosts sent, by process id and parent process id, on
//! the step's host and within its time.
//!
//! Cloud, MCP and network records have no process to follow. A replay that
//! holds them lists its labels instead: which line of which log belongs to
//! which step ([`Labels::from_listed`]), written by the generator that made
//! the logs.
//!
//! The labels are the scorer's, never the detectors': nothing here is read
//! when rules run, so a rule cannot be tuned to the labels by accident.
//!
//! 評分用的標準答案：哪些事件屬於演練的哪個步驟。主機與時間無法證明告警與步驟
//! 有關，知道事件本身才行：Caldera 記錄了它為每個指令啟動的程序（`pid`），該程序
//! 啟動的子程序與寫出的記錄行就是該步驟的「標註事件」。

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};

use crate::caldera::same_host;
use crate::manifest::{Campaign, LabelMethod};

/// A process event, as much of it as lineage needs. Any log that names a
/// process can be one: an audit `execve` (process id and parent), a syslog
/// line written by a process (its id, no parent).
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessEvent {
    pub uid: String,
    pub host: Option<String>,
    pub time: DateTime<Utc>,
    pub pid: i64,
    pub ppid: Option<i64>,
}

/// A step of a campaign: the position of its operation, and the step's `n`.
pub type StepKey = (usize, usize);

/// What the labels say about one event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    /// The labeller never saw the event: no evidence either way.
    Unknown,
    /// Seen, and no step started it: other activity.
    Nobody,
    Step(StepKey),
}

#[derive(Debug, Clone, Default)]
pub struct Labels {
    /// Every event the labeller looked at.
    known: BTreeSet<String>,
    owner: BTreeMap<String, StepKey>,
}

impl Labels {
    /// No labels: ties fall back to the step's command, host and time.
    pub fn none() -> Self {
        Self::default()
    }

    /// Labels written down: the events that were looked at, and the ones
    /// among them that belong to a step.
    pub fn from_pairs<'a>(
        known: impl IntoIterator<Item = &'a str>,
        owned: impl IntoIterator<Item = (&'a str, StepKey)>,
    ) -> Self {
        let mut l = Labels::default();
        l.known.extend(known.into_iter().map(str::to_string));
        for (uid, key) in owned {
            l.known.insert(uid.to_string());
            l.owner.insert(uid.to_string(), key);
        }
        l
    }

    pub fn is_empty(&self) -> bool {
        self.known.is_empty()
    }

    /// Events looked at.
    pub fn known(&self) -> usize {
        self.known.len()
    }

    /// Events that belong to a step.
    pub fn labelled(&self) -> usize {
        self.owner.len()
    }

    pub fn owner(&self, uid: &str) -> Owner {
        match self.owner.get(uid) {
            Some(k) => Owner::Step(*k),
            None if self.known.contains(uid) => Owner::Nobody,
            None => Owner::Unknown,
        }
    }

    /// Labels a replay wrote down, for the operations a campaign marks
    /// `listed`. `records` are the replayed events: the log line each came
    /// from (`<file>:<line>`) and its uid, which is random for most sources
    /// and so cannot be listed itself. A line listed but not replayed is an
    /// error, since the logs and the list have come apart.
    ///
    /// A line two operations claim goes to the one listed first.
    pub fn from_listed(campaign: &Campaign, records: &[(String, String)]) -> Result<Self, String> {
        let mut labels = Labels::default();
        if campaign.listed.is_empty() {
            return Ok(labels);
        }
        let uids: BTreeMap<&str, &str> = records
            .iter()
            .map(|(line, uid)| (line.as_str(), uid.as_str()))
            .collect();
        labels
            .known
            .extend(records.iter().map(|(_, uid)| uid.clone()));
        for (oi, lines) in &campaign.listed {
            for (line, n) in lines {
                let uid = uids
                    .get(line.as_str())
                    .ok_or_else(|| format!("{line} is labelled but is not in the logs"))?;
                labels.owner.entry(uid.to_string()).or_insert((*oi, *n));
            }
        }
        Ok(labels)
    }

    /// Labels by process lineage for the operations a campaign marks
    /// `process-lineage`. For each step that ran, with a process id and a
    /// host: the process it started, every process started from it, and any
    /// event written by one of them, on that host within the step's time
    /// (widened by `skew`). An event two steps would claim goes to the step
    /// listed first.
    ///
    /// A campaign with no such operation has no labels at all, so ties fall
    /// back to the step's command. Keep one method per campaign: the events
    /// are known to every operation, so an `off` operation next to a labelled
    /// one loses its command ties to events no step started (less credit,
    /// never more).
    pub fn from_lineage(campaign: &Campaign, events: &[ProcessEvent], skew: Duration) -> Self {
        let mut labels = Labels::default();
        if !campaign.labels.contains(&LabelMethod::ProcessLineage) {
            return labels;
        }
        labels.known.extend(events.iter().map(|e| e.uid.clone()));
        let mut sorted: Vec<&ProcessEvent> = events.iter().collect();
        sorted.sort_by(|a, b| (a.time, &a.uid).cmp(&(b.time, &b.uid)));
        for (oi, op) in campaign.operations.iter().enumerate() {
            if campaign.labels.get(oi) != Some(&LabelMethod::ProcessLineage) {
                continue;
            }
            for s in &op.steps {
                let (Some(pid), Some(host)) = (s.pid, s.host.as_deref()) else {
                    continue;
                };
                if !s.ran() {
                    continue;
                }
                let (lo, hi) = (s.start - skew, s.end + skew);
                let from = sorted.partition_point(|e| e.time < lo);
                let to = sorted.partition_point(|e| e.time <= hi);
                let window: Vec<&&ProcessEvent> = sorted[from..to]
                    .iter()
                    .filter(|e| e.host.as_deref().is_some_and(|h| same_host(h, host)))
                    .collect();
                // The process and everything started from it, to a fixed point
                // (children come after their parents, but log order may not).
                let mut pids: BTreeSet<i64> = BTreeSet::from([pid]);
                loop {
                    let before = pids.len();
                    for e in &window {
                        if e.ppid.is_some_and(|p| pids.contains(&p)) {
                            pids.insert(e.pid);
                        }
                    }
                    if pids.len() == before {
                        break;
                    }
                }
                for e in window {
                    if pids.contains(&e.pid) {
                        labels.owner.entry(e.uid.clone()).or_insert((oi, s.n));
                    }
                }
            }
        }
        labels
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::caldera::{Operation, Step, parse_time};

    fn at(s: &str) -> DateTime<Utc> {
        parse_time(&format!("2026-12-02T{s}Z")).unwrap()
    }

    fn step(n: usize, host: &str, pid: Option<i64>, start: &str, end: &str, status: i64) -> Step {
        Step {
            n,
            ability_id: None,
            ability_name: None,
            tactic: None,
            technique_id: None,
            technique_name: None,
            host: Some(host.into()),
            user: None,
            command: format!("cmd{n}"),
            pid,
            start: at(start),
            end: at(end),
            status: Some(status),
        }
    }

    fn ev(uid: &str, host: &str, time: &str, pid: i64, ppid: Option<i64>) -> ProcessEvent {
        ProcessEvent {
            uid: uid.into(),
            host: Some(host.into()),
            time: at(time),
            pid,
            ppid,
        }
    }

    fn campaign(steps: Vec<Step>, method: LabelMethod) -> Campaign {
        Campaign {
            operations: vec![Operation {
                id: "op".into(),
                steps,
                ..Default::default()
            }],
            labels: vec![method],
            ..Default::default()
        }
    }

    #[test]
    fn a_steps_process_its_descendants_and_its_own_log_lines_are_labelled() {
        let c = campaign(
            vec![step(1, "web01", Some(100), "03:00:00", "03:00:05", 0)],
            LabelMethod::ProcessLineage,
        );
        let events = vec![
            ev("shell", "web01", "03:00:00", 100, Some(1)),
            ev("child", "web01", "03:00:01", 101, Some(100)),
            // Listed before its parent started: still found.
            ev("grandchild", "web01", "03:00:02", 102, Some(101)),
            // A log line the child wrote: a process id, no parent.
            ev("line", "web01", "03:00:03", 101, None),
            // Not the step's: another host, another process, too early.
            ev("elsewhere", "web02", "03:00:01", 101, Some(100)),
            ev("other", "web01", "03:00:01", 200, Some(1)),
            ev("early", "web01", "02:59:00", 101, Some(100)),
        ];
        let l = Labels::from_lineage(&c, &events, Duration::seconds(10));
        let step1 = Owner::Step((0, 1));
        for uid in ["shell", "child", "grandchild", "line"] {
            assert_eq!(l.owner(uid), step1, "{uid}");
        }
        for uid in ["elsewhere", "other", "early"] {
            assert_eq!(l.owner(uid), Owner::Nobody, "{uid}");
        }
        assert_eq!(l.owner("never seen"), Owner::Unknown);
        assert_eq!((l.known(), l.labelled()), (7, 4));
    }

    #[test]
    fn listed_lines_label_their_events() {
        let mut c = campaign(
            vec![
                step(1, "web01", None, "03:00:00", "03:00:05", 0),
                step(2, "web01", None, "03:01:00", "03:01:05", 0),
            ],
            LabelMethod::Listed,
        );
        let line = |s: &str, uid: &str| (s.to_string(), uid.to_string());
        let records = [
            line("mcp.log:1", "u1"),
            line("mcp.log:2", "u2"),
            line("trail.log:1", "u3"),
        ];
        c.listed.insert(
            0,
            [("mcp.log:2".to_string(), 1), ("trail.log:1".to_string(), 2)].into(),
        );
        let l = Labels::from_listed(&c, &records).unwrap();
        assert_eq!(l.owner("u1"), Owner::Nobody);
        assert_eq!(l.owner("u2"), Owner::Step((0, 1)));
        assert_eq!(l.owner("u3"), Owner::Step((0, 2)));
        assert_eq!(l.owner("u4"), Owner::Unknown);
        assert_eq!((l.known(), l.labelled()), (3, 2));
        // A line that is not in the logs: the list is out of date.
        c.listed.get_mut(&0).unwrap().insert("mcp.log:9".into(), 1);
        let e = Labels::from_listed(&c, &records).unwrap_err();
        assert!(e.contains("mcp.log:9"), "{e}");
        // No listed operation: no labels.
        c.listed.clear();
        assert!(Labels::from_listed(&c, &records).unwrap().is_empty());
    }

    #[test]
    fn steps_that_did_not_run_or_lack_a_process_or_host_label_nothing() {
        let mut no_host = step(3, "web01", Some(100), "03:00:00", "03:00:05", 0);
        no_host.host = None;
        let c = campaign(
            vec![
                step(1, "web01", Some(100), "03:00:00", "03:00:05", -2),
                step(2, "web01", None, "03:00:00", "03:00:05", 0),
                no_host,
            ],
            LabelMethod::ProcessLineage,
        );
        let l = Labels::from_lineage(
            &c,
            &[ev("e", "web01", "03:00:01", 100, Some(1))],
            Duration::seconds(10),
        );
        assert_eq!(l.owner("e"), Owner::Nobody);
        assert_eq!(l.labelled(), 0);
    }

    #[test]
    fn an_operation_without_the_method_is_left_alone_and_the_first_step_wins() {
        let off = campaign(
            vec![step(1, "web01", Some(100), "03:00:00", "03:00:05", 0)],
            LabelMethod::Off,
        );
        let e = [ev("e", "web01", "03:00:01", 100, Some(1))];
        // No labels at all: nothing is known, so a command tie is not demoted.
        let none = Labels::from_lineage(&off, &e, Duration::seconds(10));
        assert_eq!(none.owner("e"), Owner::Unknown);
        assert!(none.is_empty());
        // Two steps run the same pid in overlapping windows.
        let both = campaign(
            vec![
                step(1, "web01", Some(100), "03:00:00", "03:00:05", 0),
                step(2, "web01", Some(100), "03:00:04", "03:00:09", 0),
            ],
            LabelMethod::ProcessLineage,
        );
        let e = [ev("e", "web01", "03:00:04", 100, Some(1))];
        assert_eq!(
            Labels::from_lineage(&both, &e, Duration::seconds(0)).owner("e"),
            Owner::Step((0, 1))
        );
    }
}
