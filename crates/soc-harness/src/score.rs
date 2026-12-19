//! Ties rust-soc's alerts to the steps of an emulation run.
//!
//! An alert's sample rows are its evidence. A row is evidence for a step
//! when its event time falls within the step's time (widened by a clock
//! skew allowance), it is not about another host, and then one of these
//! holds, strongest first:
//!
//! * **labelled event**: the event is one the step started (see
//!   [`crate::labels`]: its process, a process started from it, or what
//!   either wrote). A correlation alert's evidence is the events it counted
//!   (`event_uids`), so it ties to every step whose events it counted;
//! * **command**: the row's command line holds the step's command, or a
//!   whole command of it (a child of the step's shell). When the labels
//!   know the event and say that another step, or no step, started it, the
//!   command text is a coincidence and the row falls to the next case;
//! * **host and time**: the row names the step's host and nothing more.
//!   Another job on that host at that time looks exactly the same, so this
//!   is *ambiguous*, not a detection;
//! * **time only**: the row names no host at all (web server logs). Shown
//!   as a possible detection, not counted.
//!
//! A step is detected when a labelled event or its command ties an alert to
//! it. A row about another host never ties to the step.
//!
//! Every alert in the scored period is classified, not only those near an
//! operation: alerts that tie to a step, alerts during a run that tie to
//! none, and alerts outside every run, which are benign by construction.

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use serde_json::Value;
use soc_notify::{Alert, Severity};

use crate::caldera::{Operation, Step, same_host};
use crate::exposure::{CaseRecord, Exposure};
use crate::labels::{Labels, Owner, StepKey};
use crate::manifest::Campaign;

/// How strongly an alert is tied to a step, weakest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Strength {
    TimeOnly,
    HostAndTime,
    Command,
    Labelled,
}

impl Strength {
    pub fn label(self) -> &'static str {
        match self {
            Strength::TimeOnly => "time only",
            Strength::HostAndTime => "host and time",
            Strength::Command => "command",
            Strength::Labelled => "labelled event",
        }
    }

    /// Evidence that the alert is about the step, not about its time and
    /// place.
    pub fn attributes(self) -> bool {
        self >= Strength::Command
    }
}

/// One piece of an alert's evidence: an event, or a correlation's span.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Hit {
    pub from: DateTime<Utc>,
    pub to: DateTime<Utc>,
    pub host: Option<String>,
    /// The event's message; for process events, the command line.
    pub text: Option<String>,
    /// Ids of the events this evidence stands for: the row's event, or the
    /// events a correlation counted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub uids: Vec<String>,
}

/// An alert as the scorer sees it.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Detection {
    pub id: String,
    pub rule: String,
    pub severity: Severity,
    /// When the alert fired; `None` in a replay, where nothing fires.
    pub fired_at: Option<DateTime<Utc>>,
    pub hits: Vec<Hit>,
}

/// Column names that hold a host: the events table's, and the group-by
/// fields correlation rules use for hosts.
const HOST_COLUMNS: &[&str] = &[
    "device_hostname",
    "computername",
    "computer",
    "hostname",
    "host",
    "dvc_hostname",
];

impl Detection {
    /// From an alert in rust-soc's history. Rows without a time use the
    /// alert's window; an alert without rows becomes one such hit.
    pub fn from_alert(a: &Alert) -> Self {
        let col = |names: &[&str]| {
            a.columns
                .iter()
                .position(|c| names.contains(&c.to_ascii_lowercase().as_str()))
        };
        let time = col(&["time"]);
        let first = col(&["first_time"]);
        let last = col(&["last_time"]);
        let host = col(HOST_COLUMNS);
        let text = col(&["message"]);
        let uid = col(&["uid"]);
        let uid_list = col(&["event_uids"]);
        let cell = |row: &[Value], i: Option<usize>| -> Option<String> {
            let s = row.get(i?)?.as_str()?.trim();
            (!s.is_empty()).then(|| s.to_string())
        };
        let at = |row: &[Value], i: Option<usize>| -> Option<DateTime<Utc>> {
            row.get(i?)
                .and_then(Value::as_str)
                .and_then(crate::caldera::parse_time)
        };
        let mut hits: Vec<Hit> = a
            .rows
            .iter()
            .map(|row| {
                let (from, to) = match (at(row, time), at(row, first), at(row, last)) {
                    (Some(t), _, _) => (t, t),
                    (None, Some(f), Some(l)) => (f.min(l), f.max(l)),
                    (None, Some(t), None) | (None, None, Some(t)) => (t, t),
                    (None, None, None) => (a.window_from, a.window_to),
                };
                let mut uids: Vec<String> = cell(row, uid).into_iter().collect();
                if let Some(list) = cell(row, uid_list) {
                    uids.extend(
                        list.split(',')
                            .map(str::trim)
                            .filter(|u| !u.is_empty())
                            .map(str::to_string),
                    );
                }
                Hit {
                    from,
                    to,
                    host: cell(row, host),
                    text: cell(row, text),
                    uids,
                }
            })
            .collect();
        if hits.is_empty() {
            hits.push(Hit {
                from: a.window_from,
                to: a.window_to,
                host: None,
                text: None,
                uids: Vec::new(),
            });
        }
        Detection {
            id: a.id.clone(),
            rule: a.rule_name.clone(),
            severity: a.severity,
            fired_at: Some(a.fired_at),
            hits,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Options {
    /// Allowed difference between Caldera's clock and the hosts' clocks.
    /// A step's own time already runs from when its agent took the command
    /// to when it finished, so this only needs to cover clock drift.
    #[serde(serialize_with = "secs")]
    pub skew: Duration,
    /// How long after the last step an alert still counts as part of the
    /// run (detections run on a schedule and wait for late events).
    #[serde(serialize_with = "secs")]
    pub tail: Duration,
    /// Alerts below this severity are left out (`info` rules such as
    /// "program started" match every command and prove nothing).
    pub min_severity: Severity,
}

fn secs<S: serde::Serializer>(d: &Duration, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_i64(d.num_seconds())
}

impl Default for Options {
    fn default() -> Self {
        Self {
            skew: Duration::seconds(10),
            tail: Duration::minutes(30),
            min_severity: Severity::Low,
        }
    }
}

/// What the scorer is given besides the alerts: the ground truth, and the
/// cases rust-soc opened for them.
#[derive(Debug, Clone, Default)]
pub struct Context {
    pub labels: Labels,
    /// Cases opened in the period, for the exposure counters.
    pub cases: Vec<CaseRecord>,
}

/// An alert tied to a step.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Tie {
    /// Index into [`Scorecard::detections`].
    pub detection: usize,
    pub strength: Strength,
    /// Seconds from the step's end to the alert, when it fired.
    pub latency_secs: Option<i64>,
    /// How much time the narrowest tied evidence covers: 0 for an event, a
    /// correlation's span otherwise. Narrow evidence is listed first.
    pub evidence_secs: i64,
}

/// What became of a step that ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A labelled event or the step's own command ties an alert to it.
    Detected(Strength),
    /// An alert on the step's host at that time, nothing ties it to the step.
    Ambiguous,
    /// An alert that names no host fired at that time.
    Possible,
    Missed,
}

#[derive(Debug, Clone, Serialize)]
pub struct StepResult {
    /// `<operation id>#<step number>`.
    pub id: String,
    pub step: Step,
    pub ties: Vec<Tie>,
}

impl StepResult {
    pub fn best(&self) -> Option<Strength> {
        self.ties.iter().map(|t| t.strength).max()
    }

    /// A labelled event or the step's command ties an alert to it.
    pub fn detected(&self) -> bool {
        self.best().is_some_and(Strength::attributes)
    }

    /// `None` for a step that did not run.
    pub fn outcome(&self) -> Option<Outcome> {
        if !self.step.ran() {
            return None;
        }
        Some(match self.best() {
            Some(s) if s.attributes() => Outcome::Detected(s),
            Some(Strength::HostAndTime) => Outcome::Ambiguous,
            Some(_) => Outcome::Possible,
            None => Outcome::Missed,
        })
    }

    /// The first alert that detected the step, in seconds after it ended.
    pub fn latency_secs(&self) -> Option<i64> {
        self.ties
            .iter()
            .filter(|t| t.strength.attributes())
            .filter_map(|t| t.latency_secs)
            .min()
    }
}

/// One operation's steps.
#[derive(Debug, Clone, Serialize)]
pub struct OperationResult {
    pub id: String,
    pub name: Option<String>,
    pub adversary: Option<String>,
    /// Event log entries without a usable time.
    pub skipped_entries: usize,
    pub steps: Vec<StepResult>,
}

/// How many of the steps that ran ended each way.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub ran: usize,
    pub not_run: usize,
    pub labelled: usize,
    pub command: usize,
    pub ambiguous: usize,
    pub possible: usize,
    pub missed: usize,
}

impl Counts {
    pub fn detected(&self) -> usize {
        self.labelled + self.command
    }
}

impl OperationResult {
    pub fn counts(&self) -> Counts {
        let mut c = Counts::default();
        for s in &self.steps {
            match s.outcome() {
                None => c.not_run += 1,
                Some(o) => {
                    c.ran += 1;
                    match o {
                        Outcome::Detected(Strength::Labelled) => c.labelled += 1,
                        Outcome::Detected(_) => c.command += 1,
                        Outcome::Ambiguous => c.ambiguous += 1,
                        Outcome::Possible => c.possible += 1,
                        Outcome::Missed => c.missed += 1,
                    }
                }
            }
        }
        c
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Scorecard {
    pub campaign: Option<String>,
    /// The period whose alerts are all counted; `None` counts the runs and
    /// their tails only.
    pub period: Option<(DateTime<Utc>, DateTime<Utc>)>,
    pub options: Options,
    pub operations: Vec<OperationResult>,
    /// The alerts considered: at or above the severity, with evidence in
    /// the period (or, with no period, in a run's time).
    pub detections: Vec<Detection>,
    /// Alerts left out for their severity.
    pub below_severity: usize,
    /// Indexes of considered alerts raised during a run that tie to no step
    /// (other activity during the run, false positives, or an alert that
    /// only coincides with a step's host and time).
    pub unexplained: Vec<usize>,
    /// Indexes of considered alerts with no evidence in any run's time:
    /// no operation ran there, so they are benign by construction.
    #[serde(default)]
    pub outside: Vec<usize>,
    /// Evidence (alert index, hit index) of alerts that do tie to a step,
    /// where that piece ties to none: one alert can hold a true detection
    /// and a false positive, such as a correlation alert with a group for
    /// the attacker's host and one for a build server.
    #[serde(default)]
    pub stray_hits: Vec<(usize, usize)>,
    /// Alerts and cases per entity and day over the whole period.
    pub exposure: Option<Exposure>,
}

impl Scorecard {
    /// Steps of every operation, in order.
    pub fn steps(&self) -> impl Iterator<Item = &StepResult> {
        self.operations.iter().flat_map(|o| o.steps.iter())
    }

    /// Per ATT&CK technique: the steps that ran and how many of them were
    /// detected, by technique id. Steps that name no technique are left
    /// out. What the coverage view records as "tested by replay" (ADR 0036).
    pub fn techniques(&self) -> Vec<(String, usize, usize)> {
        let mut by: std::collections::BTreeMap<String, (usize, usize)> = Default::default();
        for s in self.steps().filter(|s| s.step.ran()) {
            let Some(id) = s
                .step
                .technique_id
                .as_deref()
                .map(str::trim)
                .filter(|t| !t.is_empty())
            else {
                continue;
            };
            let e = by.entry(id.to_string()).or_default();
            e.0 += 1;
            e.1 += usize::from(s.detected());
        }
        by.into_iter().map(|(id, (n, d))| (id, n, d)).collect()
    }

    pub fn counts(&self) -> Counts {
        self.operations.iter().fold(Counts::default(), |mut a, o| {
            let c = o.counts();
            a.ran += c.ran;
            a.not_run += c.not_run;
            a.labelled += c.labelled;
            a.command += c.command;
            a.ambiguous += c.ambiguous;
            a.possible += c.possible;
            a.missed += c.missed;
            a
        })
    }

    /// Operations with at least one detected step.
    pub fn operations_detected(&self) -> usize {
        self.operations
            .iter()
            .filter(|o| o.steps.iter().any(StepResult::detected))
            .count()
    }

    /// Steps whose ties include the alert, by coincidence only.
    pub fn coincides_with(&self, detection: usize) -> Vec<&str> {
        self.steps()
            .filter(|s| {
                s.ties
                    .iter()
                    .any(|t| t.detection == detection && !t.strength.attributes())
            })
            .map(|s| s.id.as_str())
            .collect()
    }
}

/// Ties each step of the campaign's operations to the alerts in
/// `detections`, and sorts every alert of the period into tied, unexplained
/// or outside.
pub fn score(
    campaign: &Campaign,
    detections: Vec<Detection>,
    opts: &Options,
    ctx: &Context,
) -> Scorecard {
    let (below, kept): (Vec<_>, Vec<_>) = detections
        .into_iter()
        .partition(|d| d.severity < opts.min_severity);
    // The time of each run, widened by the clock allowance and the tail.
    let windows: Vec<(DateTime<Utc>, DateTime<Utc>)> = campaign
        .operations
        .iter()
        .filter_map(Operation::span)
        .map(|(a, b)| (a - opts.skew, b + opts.skew + opts.tail))
        .collect();
    let overlaps = |d: &Detection, lo: DateTime<Utc>, hi: DateTime<Utc>| {
        d.hits.iter().any(|h| h.to >= lo && h.from <= hi)
    };
    let mut detections: Vec<Detection> = kept
        .into_iter()
        .filter(|d| match campaign.period {
            Some((from, to)) => overlaps(d, from, to),
            None => windows.iter().any(|&(lo, hi)| overlaps(d, lo, hi)),
        })
        .collect();
    detections.sort_by(|a, b| {
        let first = |d: &Detection| d.hits.iter().map(|h| h.from).min();
        (first(a), &a.rule, &a.id).cmp(&(first(b), &b.rule, &b.id))
    });

    let mut attributed = vec![false; detections.len()];
    let mut hit_attributed: Vec<Vec<bool>> = detections
        .iter()
        .map(|d| vec![false; d.hits.len()])
        .collect();
    let operations = campaign
        .operations
        .iter()
        .enumerate()
        .map(|(oi, op)| {
            let steps = op
                .steps
                .iter()
                .map(|s| {
                    let key = (oi, s.n);
                    let mut ties = Vec::new();
                    if s.ran() {
                        for (i, d) in detections.iter().enumerate() {
                            let tied: Vec<(Strength, i64)> = d
                                .hits
                                .iter()
                                .enumerate()
                                .filter_map(|(j, h)| {
                                    let t = tie(s, key, h, opts, &ctx.labels)?;
                                    if t.attributes() {
                                        hit_attributed[i][j] = true;
                                    }
                                    Some((t, (h.to - h.from).num_seconds()))
                                })
                                .collect();
                            let Some(strength) = tied.iter().map(|t| t.0).max() else {
                                continue;
                            };
                            attributed[i] |= strength.attributes();
                            ties.push(Tie {
                                detection: i,
                                strength,
                                latency_secs: d.fired_at.map(|f| (f - s.end).num_seconds()),
                                evidence_secs: tied
                                    .iter()
                                    .filter(|t| t.0 == strength)
                                    .map(|t| t.1)
                                    .min()
                                    .unwrap_or(0),
                            });
                        }
                    }
                    ties.sort_by(|a, b| {
                        (b.strength, a.evidence_secs, a.detection).cmp(&(
                            a.strength,
                            b.evidence_secs,
                            b.detection,
                        ))
                    });
                    StepResult {
                        id: format!("{}#{}", op.id, s.n),
                        step: s.clone(),
                        ties,
                    }
                })
                .collect();
            OperationResult {
                id: op.id.clone(),
                name: op.name.clone(),
                adversary: op.adversary.clone(),
                skipped_entries: op.skipped,
                steps,
            }
        })
        .collect();

    let in_a_run = |d: &Detection| windows.iter().any(|&(lo, hi)| overlaps(d, lo, hi));
    let exposure = campaign
        .period
        .map(|p| Exposure::compute(p, &detections, &attributed, &ctx.cases));
    Scorecard {
        campaign: campaign.id.clone(),
        period: campaign.period,
        options: opts.clone(),
        operations,
        unexplained: (0..detections.len())
            .filter(|i| !attributed[*i] && in_a_run(&detections[*i]))
            .collect(),
        outside: (0..detections.len())
            .filter(|i| !in_a_run(&detections[*i]))
            .collect(),
        stray_hits: (0..detections.len())
            .filter(|i| attributed[*i])
            .flat_map(|i| {
                let h = &hit_attributed[i];
                (0..h.len()).filter(move |j| !h[*j]).map(move |j| (i, j))
            })
            .collect(),
        detections,
        below_severity: below.len(),
        exposure,
    }
}

fn tie(step: &Step, key: StepKey, hit: &Hit, opts: &Options, labels: &Labels) -> Option<Strength> {
    if hit.to < step.start - opts.skew || hit.from > step.end + opts.skew {
        return None;
    }
    let same_host = match (&hit.host, &step.host) {
        (Some(h), Some(s)) => Some(same_host(h, s)),
        _ => None,
    };
    if same_host == Some(false) {
        return None;
    }
    // What is known of the events behind the evidence.
    let (mut mine, mut elsewhere) = (false, false);
    for uid in &hit.uids {
        match labels.owner(uid) {
            Owner::Step(k) if k == key => mine = true,
            Owner::Step(_) | Owner::Nobody => elsewhere = true,
            Owner::Unknown => {}
        }
    }
    if mine {
        return Some(Strength::Labelled);
    }
    // Another step's event, or other activity, that happens to run the
    // step's command is evidence about that, not about this step.
    if !elsewhere
        && hit
            .text
            .as_deref()
            .is_some_and(|t| command_matches(&step.command, t))
    {
        return Some(Strength::Command);
    }
    match (&hit.host, same_host) {
        (_, Some(true)) => Some(Strength::HostAndTime),
        // The step's host is unknown, but the hit names one.
        (Some(_), _) => None,
        (None, _) => Some(Strength::TimeOnly),
    }
}

/// Words of a command line, without quotes, and without a leading
/// `sh -c` (the agent's shell, or the shell a web server started).
fn words(s: &str) -> Vec<String> {
    let mut w: Vec<String> = s
        .split_whitespace()
        .map(|t| t.trim_matches(|c| c == '"' || c == '\'').to_string())
        .filter(|t| !t.is_empty())
        .collect();
    while w.len() > 2 {
        let shell = w[0].rsplit('/').next().unwrap_or(&w[0]);
        if matches!(shell, "sh" | "bash" | "dash" | "zsh" | "ksh" | "busybox")
            && matches!(w[1].as_str(), "-c" | "-lc" | "-ic")
        {
            w.drain(..2);
        } else {
            break;
        }
    }
    w
}

fn contains(hay: &[String], needle: &[String]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|win| win == needle)
}

/// The event's command line runs the step's command, or is one whole
/// command of it (at least two words, so `id` alone ties nothing).
fn command_matches(command: &str, text: &str) -> bool {
    let (c, t) = (words(command), words(text));
    contains(&t, &c) || (t.len() >= 2 && contains(&c, &t))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::caldera::parse_time;
    use crate::manifest::LabelMethod;

    fn at(s: &str) -> DateTime<Utc> {
        parse_time(&format!("2026-12-02T{s}Z")).unwrap()
    }

    fn step(n: usize, host: &str, command: &str, start: &str, end: &str) -> Step {
        Step {
            n,
            ability_id: None,
            ability_name: None,
            tactic: None,
            technique_id: Some(format!("T{n}")),
            technique_name: None,
            host: (!host.is_empty()).then(|| host.to_string()),
            user: None,
            command: command.into(),
            pid: None,
            start: at(start),
            end: at(end),
            status: Some(0),
        }
    }

    fn det(rule: &str, sev: Severity, fired: Option<&str>, hits: Vec<Hit>) -> Detection {
        Detection {
            id: rule.into(),
            rule: rule.into(),
            severity: sev,
            fired_at: fired.map(at),
            hits,
        }
    }

    fn hit(time: &str, host: Option<&str>, text: Option<&str>) -> Hit {
        Hit {
            from: at(time),
            to: at(time),
            host: host.map(str::to_string),
            text: text.map(str::to_string),
            uids: vec![],
        }
    }

    fn with_uids(mut h: Hit, uids: &[&str]) -> Hit {
        h.uids = uids.iter().map(|u| u.to_string()).collect();
        h
    }

    fn op(steps: Vec<Step>) -> Operation {
        Operation {
            id: "t".into(),
            name: Some("t".into()),
            steps,
            ..Default::default()
        }
    }

    fn run(op: Operation, dets: Vec<Detection>, ctx: &Context) -> Scorecard {
        score(&Campaign::single(op), dets, &Options::default(), ctx)
    }

    #[test]
    fn command_matching_works_on_whole_words() {
        assert!(command_matches("cat /etc/passwd", "sh -c cat /etc/passwd"));
        assert!(command_matches("id", "/bin/sh -c id"));
        assert!(!command_matches("id", "cat /tmp/id_rsa"));
        // A child of the step's pipeline.
        assert!(command_matches(
            "echo AAAA | base64 -d >> /root/.ssh/authorized_keys",
            "base64 -d"
        ));
        assert!(
            !command_matches("ls -la /tmp", "ls"),
            "one word is too little"
        );
        assert!(command_matches("echo \"a b\"", "echo a b"));
    }

    #[test]
    fn ties_by_command_never_across_hosts_and_host_and_time_is_only_ambiguous() {
        let operation = op(vec![
            step(1, "web01", "cat /etc/passwd", "03:00:00", "03:00:01"),
            step(2, "web01", "probe", "03:05:00", "03:05:30"),
            step(3, "web02", "sudo -l", "03:10:00", "03:10:01"),
            step(
                4,
                "attacker",
                "curl http://web01/x.php",
                "03:20:00",
                "03:20:02",
            ),
        ]);
        let dets = vec![
            det(
                "cmd",
                Severity::High,
                Some("03:05:01"),
                vec![hit(
                    "03:00:00",
                    Some("web01"),
                    Some("sh -c cat /etc/passwd"),
                )],
            ),
            // A correlation over a span on web01: its host and time, no more.
            det(
                "burst",
                Severity::High,
                None,
                vec![Hit {
                    from: at("03:05:00"),
                    to: at("03:05:40"),
                    host: Some("web01".into()),
                    text: None,
                    uids: vec![],
                }],
            ),
            // Same time as step 3 but another host.
            det(
                "other-host",
                Severity::Medium,
                None,
                vec![hit("03:10:00", Some("web09"), None)],
            ),
            // A web log line without a host.
            det(
                "web",
                Severity::High,
                None,
                vec![hit("03:20:01", None, Some("GET /x.php"))],
            ),
            // Below the severity: left out.
            det(
                "started",
                Severity::Info,
                None,
                vec![hit("03:00:00", Some("web01"), Some("cat /etc/passwd"))],
            ),
            // Far after the run and its tail: not considered.
            det(
                "later",
                Severity::High,
                None,
                vec![hit("05:00:00", Some("web01"), None)],
            ),
        ];
        let card = run(operation, dets, &Context::default());
        assert_eq!(card.below_severity, 1);
        let rules: Vec<&str> = card.detections.iter().map(|d| d.rule.as_str()).collect();
        assert_eq!(rules, ["cmd", "burst", "other-host", "web"]);
        let s = &card.operations[0].steps;
        assert_eq!(s[0].best(), Some(Strength::Command));
        assert_eq!(s[0].latency_secs(), Some(300));
        assert_eq!(s[0].id, "t#1");
        // The burst sits on web01 at that time: a coincidence, not a detection.
        assert_eq!(s[1].best(), Some(Strength::HostAndTime));
        assert_eq!(s[1].outcome(), Some(Outcome::Ambiguous));
        assert_eq!(s[1].latency_secs(), None);
        assert!(!s[1].detected());
        assert_eq!(s[2].best(), None);
        assert_eq!(s[3].best(), Some(Strength::TimeOnly));
        assert_eq!(s[3].outcome(), Some(Outcome::Possible));
        assert!(!s[3].detected());
        assert_eq!(
            card.unexplained,
            [1, 2, 3],
            "only the command tie explains an alert"
        );
        assert_eq!(card.coincides_with(1), ["t#2"]);
        let c = card.counts();
        assert_eq!(
            (c.detected(), c.ambiguous, c.possible, c.missed),
            (1, 1, 1, 1)
        );
        assert_eq!(card.operations_detected(), 1);
    }

    #[test]
    fn steps_that_did_not_run_tie_to_nothing() {
        let mut s = step(1, "web01", "whoami", "03:00:00", "03:00:01");
        s.status = Some(-2);
        let card = run(
            op(vec![s]),
            vec![det(
                "x",
                Severity::High,
                None,
                vec![hit("03:00:00", Some("web01"), Some("whoami"))],
            )],
            &Context::default(),
        );
        assert!(card.operations[0].steps[0].ties.is_empty());
        assert_eq!(card.operations[0].steps[0].outcome(), None);
        assert_eq!(card.unexplained, [0]);
        assert_eq!(card.counts().not_run, 1);
    }

    /// Labels for two steps on web01, 10 s apart (so a time window cannot
    /// tell them apart), and a third event nobody started.
    fn two_steps_and_a_stranger() -> (Operation, Context) {
        let operation = op(vec![
            step(1, "web01", "ps aux | grep root", "03:00:00", "03:00:02"),
            step(2, "web01", "ps aux | grep alice", "03:00:08", "03:00:10"),
        ]);
        let labels = Labels::from_pairs(["stranger"], [("e1", (0, 1)), ("e2", (0, 2))]);
        (
            operation,
            Context {
                labels,
                cases: vec![],
            },
        )
    }

    #[test]
    fn a_labelled_event_ties_to_its_own_step_only() {
        let (operation, ctx) = two_steps_and_a_stranger();
        // Both alerts name web01 and fall within both steps' time and skew.
        let dets = vec![
            det(
                "first",
                Severity::High,
                None,
                vec![with_uids(hit("03:00:05", Some("web01"), None), &["e1"])],
            ),
            det(
                "second",
                Severity::High,
                None,
                vec![with_uids(hit("03:00:05", Some("web01"), None), &["e2"])],
            ),
        ];
        let card = run(operation, dets, &ctx);
        let s = &card.operations[0].steps;
        assert_eq!(s[0].best(), Some(Strength::Labelled));
        assert_eq!(s[1].best(), Some(Strength::Labelled));
        // Each step has the alert about its own event as its detection and
        // the other's as a coincidence only.
        assert_eq!(s[0].ties.len(), 2);
        assert_eq!(card.detections[s[0].ties[0].detection].rule, "first");
        assert_eq!(s[0].ties[1].strength, Strength::HostAndTime);
        assert_eq!(card.detections[s[1].ties[0].detection].rule, "second");
        assert!(card.unexplained.is_empty());
        assert_eq!(card.counts().labelled, 2);
    }

    #[test]
    fn unrelated_evidence_on_the_same_host_at_the_same_time_earns_no_credit() {
        let (operation, ctx) = two_steps_and_a_stranger();
        let dets = vec![
            // An admin ran `ps aux` on the same host: the command text matches
            // step 1, but the labels say nobody in the run started that event.
            det(
                "admin",
                Severity::High,
                None,
                vec![with_uids(
                    hit("03:00:01", Some("web01"), Some("ps aux")),
                    &["stranger"],
                )],
            ),
            // The same text from step 2's own event does not tie to step 1.
            det(
                "second",
                Severity::High,
                None,
                vec![with_uids(
                    hit("03:00:01", Some("web01"), Some("ps aux | grep root")),
                    &["e2"],
                )],
            ),
            // A group of strangers' events spanning both steps.
            det(
                "burst",
                Severity::High,
                None,
                vec![Hit {
                    from: at("03:00:00"),
                    to: at("03:00:10"),
                    host: Some("web01".into()),
                    text: None,
                    uids: vec!["stranger".into()],
                }],
            ),
        ];
        let card = run(operation, dets, &ctx);
        let s = &card.operations[0].steps;
        assert_eq!(s[0].best(), Some(Strength::HostAndTime), "{s:#?}");
        assert_eq!(s[0].outcome(), Some(Outcome::Ambiguous));
        assert_eq!(
            s[1].best(),
            Some(Strength::Labelled),
            "only the labelled alert"
        );
        assert!(!s[0].detected());
        let admin = card
            .detections
            .iter()
            .position(|d| d.rule == "admin")
            .unwrap();
        assert!(card.unexplained.contains(&admin));
        // The alert about step 2's event is attributed once, to step 2.
        let second = card
            .detections
            .iter()
            .position(|d| d.rule == "second")
            .unwrap();
        assert!(!card.unexplained.contains(&second));
        assert!(s[0].ties.iter().all(|t| !t.strength.attributes()));
    }

    #[test]
    fn without_labels_the_command_still_ties() {
        let operation = op(vec![step(
            1,
            "web01",
            "ps aux | grep root",
            "03:00:00",
            "03:00:02",
        )]);
        let dets = vec![det(
            "x",
            Severity::High,
            None,
            vec![with_uids(
                hit("03:00:01", Some("web01"), Some("ps aux | grep root")),
                &["unseen"],
            )],
        )];
        let card = run(operation, dets, &Context::default());
        assert_eq!(card.operations[0].steps[0].best(), Some(Strength::Command));
    }

    #[test]
    fn a_period_counts_every_alert_and_with_no_operation_all_of_them_are_benign() {
        // No operation: nothing is a run, so everything is outside.
        let campaign = Campaign {
            id: Some("quiet".into()),
            period: Some((at("00:00:00"), at("12:00:00"))),
            ..Default::default()
        };
        let dets = vec![
            det(
                "a",
                Severity::Medium,
                None,
                vec![hit("03:00:00", Some("lab02"), None)],
            ),
            det(
                "b",
                Severity::High,
                None,
                vec![hit("04:00:00", Some("lab02"), None)],
            ),
            det(
                "c",
                Severity::Low,
                None,
                vec![hit("13:00:00", Some("lab02"), None)],
            ),
        ];
        let card = score(
            &campaign,
            dets.clone(),
            &Options::default(),
            &Context::default(),
        );
        assert!(card.operations.is_empty());
        assert_eq!(card.detections.len(), 2, "the third is after the period");
        assert_eq!(card.outside, [0, 1]);
        assert!(card.unexplained.is_empty() && card.counts() == Counts::default());
        let e = card.exposure.as_ref().unwrap();
        assert_eq!((e.alerts, e.tied), (2, 0));
        assert_eq!(e.rows.len(), 1);
        assert_eq!(
            (e.rows[0].entity.as_str(), e.rows[0].alerts),
            ("host:lab02", 2)
        );

        // With a run, alerts away from it are outside and those in it are not.
        let campaign = Campaign {
            operations: vec![op(vec![step(1, "web01", "id", "03:00:00", "03:00:01")])],
            labels: vec![LabelMethod::Off],
            period: Some((at("00:00:00"), at("12:00:00"))),
            ..Default::default()
        };
        let card = score(&campaign, dets, &Options::default(), &Context::default());
        assert_eq!(card.outside, [1], "04:00 is past the 30 minute tail");
        assert_eq!(
            card.unexplained,
            [0],
            "03:00 is in the run, on another host"
        );
        // Without a period only the run's own time is considered.
        let single = run(
            op(vec![step(1, "web01", "id", "03:00:00", "03:00:01")]),
            vec![
                det(
                    "in",
                    Severity::High,
                    None,
                    vec![hit("03:00:00", Some("web01"), None)],
                ),
                det(
                    "away",
                    Severity::High,
                    None,
                    vec![hit("09:00:00", Some("web01"), None)],
                ),
            ],
            &Context::default(),
        );
        assert_eq!(single.detections.len(), 1);
        assert!(single.exposure.is_none() && single.outside.is_empty());
    }

    #[test]
    fn two_operations_of_a_campaign_share_the_alerts() {
        let campaign = Campaign {
            id: Some("c".into()),
            operations: vec![
                Operation {
                    id: "day1".into(),
                    steps: vec![step(1, "web01", "id", "03:00:00", "03:00:01")],
                    ..Default::default()
                },
                Operation {
                    id: "day2".into(),
                    steps: vec![step(1, "web01", "whoami", "09:00:00", "09:00:01")],
                    ..Default::default()
                },
            ],
            labels: vec![LabelMethod::Off; 2],
            period: Some((at("00:00:00"), at("12:00:00"))),
            ..Default::default()
        };
        let dets = vec![
            det(
                "a",
                Severity::High,
                None,
                vec![hit("03:00:00", Some("web01"), Some("id"))],
            ),
            det(
                "b",
                Severity::High,
                None,
                vec![hit("09:00:00", Some("web01"), Some("whoami"))],
            ),
            det(
                "c",
                Severity::High,
                None,
                vec![hit("06:00:00", Some("web01"), None)],
            ),
        ];
        let card = score(&campaign, dets, &Options::default(), &Context::default());
        let ids: Vec<&str> = card.steps().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["day1#1", "day2#1"]);
        assert_eq!(card.operations_detected(), 2);
        assert!(
            card.unexplained.is_empty(),
            "each alert ties in its own operation"
        );
        assert_eq!(
            card.outside,
            [1],
            "06:00 is between the runs: day1's tail ended 03:30"
        );
    }

    #[test]
    fn evidence_in_an_attributed_alert_that_ties_to_nothing_is_stray() {
        let dets = vec![det(
            "mixed",
            Severity::High,
            None,
            vec![
                hit("03:00:00", Some("web01"), Some("id")),
                hit("03:00:00", Some("build01"), Some("make")),
            ],
        )];
        let card = run(
            op(vec![step(1, "web01", "id", "03:00:00", "03:00:01")]),
            dets,
            &Context::default(),
        );
        assert_eq!(card.stray_hits, [(0, 1)]);
    }

    #[test]
    fn reads_single_event_and_correlation_alerts() {
        let base = Alert {
            id: "a1".into(),
            rule_id: "r".into(),
            rule_name: "Burst".into(),
            severity: Severity::High,
            description: None,
            fired_at: at("03:10:00"),
            window_from: at("03:00:00"),
            window_to: at("03:05:00"),
            row_count: 1,
            truncated: false,
            columns: vec![],
            rows: vec![],
            sql: String::new(),
            ..Default::default()
        };
        let corr = Alert {
            columns: [
                "ComputerName",
                "first_time",
                "last_time",
                "events",
                "event_uids",
            ]
            .map(String::from)
            .to_vec(),
            rows: vec![vec![
                "web01".into(),
                "2026-12-02T03:03:00+00:00".into(),
                "2026-12-02T03:03:23+00:00".into(),
                24.into(),
                "u1, u2,,u3".into(),
            ]],
            ..base.clone()
        };
        let d = Detection::from_alert(&corr);
        assert_eq!(d.hits[0].host.as_deref(), Some("web01"));
        assert_eq!(
            (d.hits[0].from, d.hits[0].to),
            (at("03:03:00"), at("03:03:23"))
        );
        assert_eq!(d.hits[0].uids, ["u1", "u2", "u3"]);
        let single = Alert {
            columns: ["time", "device_hostname", "message", "uid"]
                .map(String::from)
                .to_vec(),
            rows: vec![vec![
                "2026-12-02T03:00:30+00:00".into(),
                Value::Null,
                "sudo -l".into(),
                "u3".into(),
            ]],
            ..base.clone()
        };
        let d = Detection::from_alert(&single);
        assert_eq!(d.hits[0].host, None);
        assert_eq!(d.hits[0].text.as_deref(), Some("sudo -l"));
        assert_eq!(d.hits[0].uids, ["u3"]);
        assert_eq!(d.fired_at, Some(at("03:10:00")));
        // No rows: the window stands in.
        let d = Detection::from_alert(&base);
        assert_eq!(
            (d.hits[0].from, d.hits[0].to),
            (at("03:00:00"), at("03:05:00"))
        );
        assert!(d.hits[0].uids.is_empty());
    }
}
