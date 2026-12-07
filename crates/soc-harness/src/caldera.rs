//! What an adversary emulation run did, from MITRE Caldera's operation
//! event logs: the JSON list Caldera offers to download for an operation,
//! one entry per command an agent ran (a "link").
//!
//! ```json
//! [{"command": "whoami", "status": 0, "pid": 7016, "executor": "sh",
//!   "delegated_timestamp": "2026-12-02T03:00:30Z",
//!   "collected_timestamp": "2026-12-02T03:00:31Z",
//!   "finished_timestamp": "2026-12-02T03:00:31Z",
//!   "agent_metadata": {"paw": "abcdef", "host": "web01", "username": "www-data"},
//!   "ability_metadata": {"ability_id": "...", "ability_name": "...", "ability_description": "..."},
//!   "operation_metadata": {"operation_name": "...", "operation_adversary": "..."},
//!   "attack_metadata": {"tactic": "discovery", "technique_id": "T1033", "technique_name": "..."}}]
//! ```
//!
//! Every field is optional here: an entry without a time is skipped and
//! counted, anything else missing is shown as unknown. The file is data
//! from another tool, so nothing in it is run or trusted.

use base64::Engine as _;
use chrono::{DateTime, NaiveDateTime, Utc};
use serde::Serialize;
use serde_json::Value;

/// One command an agent ran, or was given and did not run.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Step {
    /// Position in the event log, from 1.
    pub n: usize,
    pub ability_id: Option<String>,
    pub ability_name: Option<String>,
    pub tactic: Option<String>,
    pub technique_id: Option<String>,
    pub technique_name: Option<String>,
    /// The agent's host name, as the host reports it.
    pub host: Option<String>,
    pub user: Option<String>,
    /// The command as run (decoded when Caldera gives it in base64).
    pub command: String,
    /// The process the agent started for the command.
    pub pid: Option<i64>,
    /// When the agent fetched the command (Caldera's collection time), or
    /// when it was queued for the agent when no usable fetch time is given.
    pub start: DateTime<Utc>,
    /// When it finished, or was collected when no finish time is given.
    pub end: DateTime<Utc>,
    /// Caldera's link status: 0 success, 1 error, 124 timeout; negative
    /// values are links that did not run (discarded, queued, untrusted).
    pub status: Option<i64>,
}

impl Step {
    /// The command ran on the host (whatever its exit status), so it may
    /// have left telemetry. Entries without a status count as run.
    pub fn ran(&self) -> bool {
        self.status.is_none_or(|s| s >= 0)
    }

    pub fn status_label(&self) -> String {
        match self.status {
            None => "unknown".into(),
            Some(0) => "success".into(),
            Some(1) => "error".into(),
            Some(124) => "timeout".into(),
            Some(-2) => "discarded".into(),
            Some(-3) => "not run yet".into(),
            Some(-4) => "untrusted agent".into(),
            Some(s) => format!("status {s}"),
        }
    }
}

/// An operation's steps, oldest first.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Operation {
    /// What a campaign manifest calls the operation (its step ids are
    /// `<id>#<n>`); the operation's name when it is read on its own.
    pub id: String,
    pub name: Option<String>,
    pub adversary: Option<String>,
    pub steps: Vec<Step>,
    /// Entries left out because they had no usable time.
    pub skipped: usize,
}

impl Operation {
    /// From the operation's event logs (a JSON list).
    pub fn from_event_logs(text: &str) -> Result<Self, String> {
        let v: Value =
            serde_json::from_str(text).map_err(|e| format!("event logs are not JSON: {e}"))?;
        let list = v
            .as_array()
            .ok_or("event logs must be a JSON list, one entry per command")?;
        let mut op = Operation::default();
        for (i, e) in list.iter().enumerate() {
            let meta = e.get("operation_metadata");
            if op.name.is_none() {
                op.name = text_at(meta, "operation_name");
            }
            if op.adversary.is_none() {
                op.adversary = text_at(meta, "operation_adversary");
            }
            match step(i + 1, e) {
                Some(s) => op.steps.push(s),
                None => op.skipped += 1,
            }
        }
        op.steps.sort_by_key(|s| (s.start, s.n));
        op.id = op.name.clone().unwrap_or_else(|| "operation".into());
        Ok(op)
    }

    /// From the first step's start to the last step's end.
    pub fn span(&self) -> Option<(DateTime<Utc>, DateTime<Utc>)> {
        let first = self.steps.iter().map(|s| s.start).min()?;
        let last = self.steps.iter().map(|s| s.end).max()?;
        Some((first, last))
    }
}

/// `web01` and `web01.lab.example` are one host.
pub(crate) fn same_host(a: &str, b: &str) -> bool {
    let short = |s: &str| s.split('.').next().unwrap_or(s).to_ascii_lowercase();
    a.eq_ignore_ascii_case(b) || short(a) == short(b)
}

fn step(n: usize, e: &Value) -> Option<Step> {
    let time = |k: &str| e.get(k).and_then(Value::as_str).and_then(parse_time);
    let delegated = time("delegated_timestamp");
    let collected = time("collected_timestamp");
    let finished = time("finished_timestamp");
    // Caldera sets `collected_timestamp` when the agent fetches the command
    // on its next beacon, which can be a minute after the planner queued it
    // (`delegated_timestamp`). The command runs between collection and
    // finish, so that is the step's window when both are there. A collection
    // time after the finish is not a fetch time (Caldera never writes one),
    // so the window then starts at delegation as before.
    let fetched = match (collected, finished) {
        (Some(c), Some(f)) if c <= f => Some(c),
        _ => None,
    };
    let start = fetched.or(delegated).or(collected).or(finished)?;
    let end = finished.or(collected).unwrap_or(start).max(start);
    let agent = e.get("agent_metadata");
    let ability = e.get("ability_metadata");
    let attack = e.get("attack_metadata");
    let command = text_at(Some(e), "plaintext_command")
        .or_else(|| text_at(Some(e), "command").map(|c| decode_command(&c)))
        .unwrap_or_default();
    Some(Step {
        n,
        ability_id: text_at(ability, "ability_id"),
        ability_name: text_at(ability, "ability_name"),
        tactic: text_at(attack, "tactic").or_else(|| text_at(ability, "tactic")),
        technique_id: text_at(attack, "technique_id").or_else(|| text_at(ability, "technique_id")),
        technique_name: text_at(attack, "technique_name")
            .or_else(|| text_at(ability, "technique_name")),
        host: text_at(agent, "host"),
        user: text_at(agent, "username"),
        command,
        pid: e.get("pid").and_then(as_int),
        start,
        end,
        status: e.get("status").and_then(as_int),
    })
}

/// A non-empty string field, cut to a sane length.
fn text_at(v: Option<&Value>, key: &str) -> Option<String> {
    let s = v?.get(key)?.as_str()?.trim();
    (!s.is_empty()).then(|| s.chars().take(4_000).collect())
}

fn as_int(v: &Value) -> Option<i64> {
    v.as_i64().or_else(|| v.as_str()?.trim().parse().ok())
}

/// Caldera writes `2026-12-02T03:00:30Z`; older versions and other tools
/// write RFC 3339 with an offset or a space instead of the `T`. Times
/// without a zone are UTC.
pub fn parse_time(s: &str) -> Option<DateTime<Utc>> {
    let s = s.trim();
    if let Ok(t) = DateTime::parse_from_rfc3339(s) {
        return Some(t.with_timezone(&Utc));
    }
    ["%Y-%m-%dT%H:%M:%S%.f", "%Y-%m-%d %H:%M:%S%.f"]
        .iter()
        .find_map(|f| NaiveDateTime::parse_from_str(s.trim_end_matches('Z'), f).ok())
        .map(|t| t.and_utc())
}

/// Caldera keeps commands in base64 in some exports. A command that is one
/// base64 word and decodes to printable text is shown decoded; anything
/// else is the command itself (`whoami` and `hostname` are not base64 that
/// decodes to text).
fn decode_command(c: &str) -> String {
    let looks_encoded = c.len() >= 8
        && c.len().is_multiple_of(4)
        && c.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b));
    if looks_encoded
        && let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(c)
        && let Ok(text) = String::from_utf8(bytes)
        && !text.trim().is_empty()
        && text
            .chars()
            .all(|ch| !ch.is_control() || ch == '\n' || ch == '\t')
    {
        return text;
    }
    c.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_an_event_log_entry_and_tolerates_gaps() {
        let text = r#"[
          {"command": "d2hvYW1pICYmIGlk", "status": 0, "pid": 7016,
           "delegated_timestamp": "2026-12-02T03:00:30Z",
           "collected_timestamp": "2026-12-02T03:00:32Z",
           "finished_timestamp": "2026-12-02T03:00:31Z",
           "agent_metadata": {"paw": "p1", "host": "web01", "username": "www-data"},
           "ability_metadata": {"ability_id": "a1", "ability_name": "Who am I"},
           "operation_metadata": {"operation_name": "lab run", "operation_adversary": "Discovery"},
           "attack_metadata": {"tactic": "discovery", "technique_id": "T1033", "technique_name": "System Owner/User Discovery"}},
          {"command": "hostname", "status": -2, "delegated_timestamp": "2026-12-02 03:00:20"},
          {"command": "uname -a"}
        ]"#;
        let op = Operation::from_event_logs(text).unwrap();
        assert_eq!(op.name.as_deref(), Some("lab run"));
        assert_eq!(
            op.id, "lab run",
            "an operation read alone is called by its name"
        );
        assert_eq!(op.adversary.as_deref(), Some("Discovery"));
        assert_eq!(op.skipped, 1, "no time at all");
        assert_eq!(op.steps.len(), 2);
        // Sorted by start: the discarded one came first.
        let (d, s) = (&op.steps[0], &op.steps[1]);
        assert_eq!(d.command, "hostname");
        assert!(!d.ran());
        assert_eq!(d.status_label(), "discarded");
        assert_eq!(d.host, None);
        assert_eq!(s.n, 1);
        assert_eq!(s.command, "whoami && id");
        assert_eq!(s.host.as_deref(), Some("web01"));
        assert_eq!(s.technique_id.as_deref(), Some("T1033"));
        assert_eq!(s.pid, Some(7016));
        assert_eq!(s.end - s.start, chrono::Duration::seconds(1));
        assert!(s.ran());
        assert_eq!(
            op.span().unwrap().0,
            parse_time("2026-12-02T03:00:20Z").unwrap()
        );
    }

    /// An entry as Caldera 5.3.0 exports it (`POST /api/v2/operations/{id}/event-logs`),
    /// from a lab run on 2026-12-04: the agent beaconed 38 s after the
    /// planner queued the command and ran it at once.
    #[test]
    fn reads_a_real_caldera_5_3_export_and_starts_at_collection() {
        let text = r#"[{"command": "cut -d: -f1 /etc/passwd | grep -v '_' | grep -v '#'",
          "plaintext_command": "cut -d: -f1 /etc/passwd | grep -v '_' | grep -v '#'",
          "delegated_timestamp": "2026-12-04T05:44:48Z",
          "collected_timestamp": "2026-12-04T05:45:26Z",
          "finished_timestamp": "2026-12-04T05:45:26Z",
          "status": 0, "platform": "linux", "executor": "sh", "pid": 2392,
          "agent_metadata": {"paw": "kltxjz", "group": "red", "architecture": "arm64",
            "username": "root", "location": "/root/splunkd", "pid": 2381, "ppid": 1,
            "privilege": "Elevated", "host": "lab01", "contact": "HTTP",
            "created": "2026-12-04T05:44:01Z"},
          "ability_metadata": {"ability_id": "c1cd6388-3ced-48c7-a511-0434c6ba8f48",
            "ability_name": "Find local users", "ability_description": "Get a list of all local users"},
          "operation_metadata": {"operation_name": "lab-discovery-1",
            "operation_start": "2026-12-04T05:44:28Z", "operation_adversary": "Discovery"},
          "attack_metadata": {"tactic": "discovery", "technique_name": "Account Discovery: Local Account",
            "technique_id": "T1087.001"},
          "agent_reported_time": "2026-12-04T05:45:26Z"}]"#;
        let op = Operation::from_event_logs(text).unwrap();
        assert_eq!(op.name.as_deref(), Some("lab-discovery-1"));
        assert_eq!(op.adversary.as_deref(), Some("Discovery"));
        let s = &op.steps[0];
        assert_eq!(
            s.command,
            "cut -d: -f1 /etc/passwd | grep -v '_' | grep -v '#'"
        );
        assert_eq!(s.host.as_deref(), Some("lab01"));
        assert_eq!(s.user.as_deref(), Some("root"));
        assert_eq!(s.technique_id.as_deref(), Some("T1087.001"));
        assert_eq!(s.start, parse_time("2026-12-04T05:45:26Z").unwrap());
        assert_eq!(s.end, s.start);
        assert!(s.ran());
    }

    #[test]
    fn a_collection_time_after_the_finish_is_not_the_start() {
        let text = r#"[{"command": "id",
          "delegated_timestamp": "2026-12-02T03:00:01Z",
          "collected_timestamp": "2026-12-02T03:00:22Z",
          "finished_timestamp": "2026-12-02T03:00:21Z"}]"#;
        let s = &Operation::from_event_logs(text).unwrap().steps[0];
        assert_eq!(s.start, parse_time("2026-12-02T03:00:01Z").unwrap());
        assert_eq!(s.end, parse_time("2026-12-02T03:00:21Z").unwrap());
    }

    #[test]
    fn commands_are_decoded_only_when_they_are_clearly_base64_text() {
        assert_eq!(decode_command("hostname"), "hostname");
        assert_eq!(decode_command("whoami"), "whoami");
        assert_eq!(decode_command("ls -la /tmp"), "ls -la /tmp");
        assert_eq!(decode_command("aWQ="), "aWQ=", "too short to tell");
        assert_eq!(decode_command("dW5hbWUgLWE="), "uname -a");
        // Decodes, but to bytes that are not text.
        assert_eq!(decode_command("AAECAwQFBgc="), "AAECAwQFBgc=");
    }

    #[test]
    fn rejects_what_is_not_an_event_log() {
        assert!(Operation::from_event_logs("{}").is_err());
        assert!(Operation::from_event_logs("not json").is_err());
        let empty = Operation::from_event_logs("[]").unwrap();
        assert!(empty.steps.is_empty());
        assert_eq!(empty.id, "operation");
    }

    #[test]
    fn hosts_match_by_short_name() {
        assert!(same_host("web01", "WEB01.lab.example"));
        assert!(!same_host("web01", "web02"));
    }
}
