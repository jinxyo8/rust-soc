//! Ties rust-soc's alerts to the steps of an emulation run.
//!
//! An alert's sample rows are its evidence. A row ties the alert to a step
//! when its event time falls within the step's time (widened by a clock
//! skew allowance) and it is about the same host, and then:
//!
//! * **command**: the row's command line holds the step's command, or a
//!   whole command of it (a child of the step's shell);
//! * **host and time**: the row names the step's host (correlation alerts,
//!   for example, name a host and a time span, not a command);
//! * **time only**: the row names no host at all (web server logs). These
//!   are shown as possible detections, not counted as detected.
//!
//! A row about another host never ties to the step.

use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use serde_json::Value;
use soc_notify::{Alert, Severity};

use crate::caldera::{Operation, Step};

/// How strongly an alert is tied to a step, weakest first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Strength {
    TimeOnly,
    HostAndTime,
    Command,
}

impl Strength {
    pub fn label(self) -> &'static str {
        match self {
            Strength::TimeOnly => "time only",
            Strength::HostAndTime => "host and time",
            Strength::Command => "command",
        }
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
                Hit {
                    from,
                    to,
                    host: cell(row, host),
                    text: cell(row, text),
                }
            })
            .collect();
        if hits.is_empty() {
            hits.push(Hit {
                from: a.window_from,
                to: a.window_to,
                host: None,
                text: None,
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

#[derive(Debug, Clone, Serialize)]
pub struct StepResult {
    pub step: Step,
    pub ties: Vec<Tie>,
}

impl StepResult {
    pub fn best(&self) -> Option<Strength> {
        self.ties.iter().map(|t| t.strength).max()
    }

    /// Tied by command, or by host and time.
    pub fn detected(&self) -> bool {
        self.best() >= Some(Strength::HostAndTime)
    }

    /// The first alert that detected the step, in seconds after it ended.
    pub fn latency_secs(&self) -> Option<i64> {
        self.ties
            .iter()
            .filter(|t| t.strength >= Strength::HostAndTime)
            .filter_map(|t| t.latency_secs)
            .min()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Scorecard {
    pub operation: Option<String>,
    pub adversary: Option<String>,
    /// Event log entries without a usable time.
    pub skipped_entries: usize,
    pub options: Options,
    pub steps: Vec<StepResult>,
    /// The alerts considered: at or above the severity, with evidence in
    /// the run's time.
    pub detections: Vec<Detection>,
    /// Alerts left out for their severity.
    pub below_severity: usize,
    /// Indexes of considered alerts that tie to no step (other activity
    /// during the run, or false positives).
    pub unexplained: Vec<usize>,
    /// Evidence (alert index, hit index) of alerts that do tie to a step,
    /// where that piece ties to none: one alert can hold a true detection
    /// and a false positive, such as a correlation alert with a group for
    /// the attacker's host and one for a build server.
    #[serde(default)]
    pub stray_hits: Vec<(usize, usize)>,
}

/// Ties each step of `op` to the alerts in `detections`.
pub fn score(op: &Operation, detections: Vec<Detection>, opts: &Options) -> Scorecard {
    let (below, kept): (Vec<_>, Vec<_>) = detections
        .into_iter()
        .partition(|d| d.severity < opts.min_severity);
    let span = op
        .span()
        .map(|(a, b)| (a - opts.skew, b + opts.skew + opts.tail));
    let mut detections: Vec<Detection> = kept
        .into_iter()
        .filter(|d| span.is_some_and(|(lo, hi)| d.hits.iter().any(|h| h.to >= lo && h.from <= hi)))
        .collect();
    detections.sort_by(|a, b| {
        let first = |d: &Detection| d.hits.iter().map(|h| h.from).min();
        (first(a), &a.rule, &a.id).cmp(&(first(b), &b.rule, &b.id))
    });

    let mut used = vec![false; detections.len()];
    let mut hit_used: Vec<Vec<bool>> = detections
        .iter()
        .map(|d| vec![false; d.hits.len()])
        .collect();
    let steps = op
        .steps
        .iter()
        .map(|s| {
            let mut ties = Vec::new();
            if s.ran() {
                for (i, d) in detections.iter().enumerate() {
                    let tied: Vec<(Strength, i64)> = d
                        .hits
                        .iter()
                        .enumerate()
                        .filter_map(|(j, h)| {
                            let t = tie(s, h, opts)?;
                            hit_used[i][j] = true;
                            Some((t, (h.to - h.from).num_seconds()))
                        })
                        .collect();
                    let Some(strength) = tied.iter().map(|t| t.0).max() else {
                        continue;
                    };
                    used[i] = true;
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
                step: s.clone(),
                ties,
            }
        })
        .collect();
    Scorecard {
        operation: op.name.clone(),
        adversary: op.adversary.clone(),
        skipped_entries: op.skipped,
        options: opts.clone(),
        steps,
        unexplained: (0..detections.len()).filter(|i| !used[*i]).collect(),
        stray_hits: (0..detections.len())
            .filter(|i| used[*i])
            .flat_map(|i| {
                let h = &hit_used[i];
                (0..h.len()).filter(move |j| !h[*j]).map(move |j| (i, j))
            })
            .collect(),
        detections,
        below_severity: below.len(),
    }
}

fn tie(step: &Step, hit: &Hit, opts: &Options) -> Option<Strength> {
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
    if hit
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

/// `web01` and `web01.lab.example` are one host.
fn same_host(a: &str, b: &str) -> bool {
    let short = |s: &str| s.split('.').next().unwrap_or(s).to_ascii_lowercase();
    a.eq_ignore_ascii_case(b) || short(a) == short(b)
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
        }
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
        assert!(same_host("web01", "WEB01.lab.example"));
        assert!(!same_host("web01", "web02"));
    }

    #[test]
    fn ties_by_command_host_or_time_and_never_across_hosts() {
        let op = Operation {
            name: Some("t".into()),
            adversary: None,
            steps: vec![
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
            ],
            skipped: 0,
        };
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
            // A correlation over a span on web01.
            det(
                "burst",
                Severity::High,
                None,
                vec![Hit {
                    from: at("03:05:00"),
                    to: at("03:05:40"),
                    host: Some("web01".into()),
                    text: None,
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
        let card = score(&op, dets, &Options::default());
        assert_eq!(card.below_severity, 1);
        let rules: Vec<&str> = card.detections.iter().map(|d| d.rule.as_str()).collect();
        assert_eq!(rules, ["cmd", "burst", "other-host", "web"]);
        let s = &card.steps;
        assert_eq!(s[0].best(), Some(Strength::Command));
        assert_eq!(s[0].latency_secs(), Some(300));
        assert_eq!(s[1].best(), Some(Strength::HostAndTime));
        assert_eq!(s[1].latency_secs(), None, "a replay fires nothing");
        assert!(s[1].detected());
        assert_eq!(s[2].best(), None);
        assert_eq!(s[3].best(), Some(Strength::TimeOnly));
        assert!(!s[3].detected());
        assert_eq!(card.unexplained, [2]);
    }

    #[test]
    fn steps_that_did_not_run_tie_to_nothing() {
        let mut s = step(1, "web01", "whoami", "03:00:00", "03:00:01");
        s.status = Some(-2);
        let op = Operation {
            steps: vec![s],
            ..Default::default()
        };
        let card = score(
            &op,
            vec![det(
                "x",
                Severity::High,
                None,
                vec![hit("03:00:00", Some("web01"), Some("whoami"))],
            )],
            &Options::default(),
        );
        assert!(card.steps[0].ties.is_empty());
        assert_eq!(card.unexplained, [0]);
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
                "u1,u2".into(),
            ]],
            ..base.clone()
        };
        let d = Detection::from_alert(&corr);
        assert_eq!(d.hits[0].host.as_deref(), Some("web01"));
        assert_eq!(
            (d.hits[0].from, d.hits[0].to),
            (at("03:03:00"), at("03:03:23"))
        );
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
        assert_eq!(d.fired_at, Some(at("03:10:00")));
        // No rows: the window stands in.
        let d = Detection::from_alert(&base);
        assert_eq!(
            (d.hits[0].from, d.hits[0].to),
            (at("03:00:00"), at("03:05:00"))
        );
    }
}
