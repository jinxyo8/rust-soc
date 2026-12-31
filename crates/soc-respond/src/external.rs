//! External programs as playbook steps (`[[actions]]`), in any language.
//!
//! An admin lists each program once in config; a playbook step runs it by
//! name (`{ action = "run", name = "block_ip", params = { ... } }`), only in
//! a run an analyst approved. The program:
//!
//! - gets one JSON object on stdin: `run_id`, `playbook`, `approved_by`,
//!   `params` (the step's params, with `{rule_name}` and the other
//!   placeholders filled) and `alert` (the fired alert, with its rows);
//! - starts with an empty environment except `PATH`, `SOC_RUN_ID`,
//!   `SOC_PLAYBOOK`, the action's `env` and the secrets it names (those
//!   that are set), so the server's own secrets do not leak to it;
//! - succeeds when it exits with 0. Its output is the step's detail: a JSON
//!   object's `detail` (and `"ok": false` fails the step), else the text.
//!   On failure, the end of stderr is shown;
//! - may or may not have taken effect when it is stopped by the time limit or
//!   a signal, so the step is then neither done nor failed but unknown;
//! - ends the step when it exits; its process group is then killed, and
//!   killed too when it runs longer than `timeout_secs` (best effort: a
//!   process that leaves the group, e.g. with `setsid`, keeps running).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use soc_notify::Alert;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// The longest a program may run.
pub const MAX_TIMEOUT_SECS: u64 = 600;
/// Output kept from stdout and from stderr.
const MAX_OUTPUT: usize = 64 * 1024;
/// Characters of output kept in the step's detail.
const MAX_DETAIL: usize = 2000;

/// A program a playbook step may run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalAction {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// The program and its arguments. No shell is involved.
    pub command: Vec<String>,
    /// Working directory; default: the server's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir: Option<PathBuf>,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// Environment variables for the program.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub env: BTreeMap<String, String>,
    /// Names of secrets (from the secret store or the server's environment)
    /// passed as environment variables of the same name. One that is not
    /// set is left out (and logged).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secrets: Vec<String>,
}

fn default_timeout() -> u64 {
    30
}

/// How a program ended, with the step's detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    Done(String),
    Failed(String),
    /// It started and was cut off, so it may have taken effect.
    Unknown(String),
}

/// Finds a secret by name.
pub type SecretLookup = Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

impl ExternalAction {
    /// Checks one action: a name, a command, a sane timeout.
    pub fn check(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("an action has no name".into());
        }
        if self.command.first().is_none_or(|c| c.trim().is_empty()) {
            return Err(format!("action `{}`: `command` is empty", self.name));
        }
        if self.timeout_secs == 0 || self.timeout_secs > MAX_TIMEOUT_SECS {
            return Err(format!(
                "action `{}`: timeout_secs must be 1 to {MAX_TIMEOUT_SECS}",
                self.name
            ));
        }
        if let Some(k) = self
            .env
            .keys()
            .chain(&self.secrets)
            .find(|k| k.is_empty() || k.contains('=') || k.contains('\0'))
        {
            return Err(format!(
                "action `{}`: `{k}` is not an environment variable name",
                self.name
            ));
        }
        Ok(())
    }

    /// The command as shown in a plan.
    pub fn shown(&self) -> String {
        self.command.join(" ")
    }

    /// Runs the program for one step.
    pub async fn run(&self, input: &RunInput<'_>, secrets: &SecretLookup) -> Ended {
        let mut cmd = tokio::process::Command::new(&self.command[0]);
        cmd.args(&self.command[1..])
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        if let Ok(path) = std::env::var("PATH") {
            cmd.env("PATH", path);
        }
        cmd.env("SOC_RUN_ID", input.run_id)
            .env("SOC_PLAYBOOK", input.playbook)
            .envs(&self.env);
        // A secret that is not set is left out: the program decides whether
        // it needs it (a dry run may not).
        for name in &self.secrets {
            match secrets(name) {
                Some(v) => {
                    cmd.env(name, v);
                }
                None => tracing::warn!(action = %self.name, secret = %name, "secret is not set"),
            }
        }
        if let Some(d) = &self.dir {
            cmd.current_dir(d);
        }
        // Its own process group, so a timeout stops what it started too.
        #[cfg(unix)]
        cmd.process_group(0);
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return Ended::Failed(format!("cannot start `{}`: {e}", self.command[0])),
        };
        let pid = child.id();

        let body = serde_json::to_vec(&input.to_json()).expect("input serializes");
        let mut stdin = child.stdin.take().expect("piped stdin");
        let mut stdout = child.stdout.take().expect("piped stdout");
        let mut stderr = child.stderr.take().expect("piped stderr");
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let work = async {
            // Input is written and output read while the program runs. Its
            // exit, not the end of its input or output, ends the step: a
            // process it left behind may hold the pipes open.
            let mut io = Box::pin(async {
                let write = async {
                    // A program that does not read its input is fine.
                    let _ = stdin.write_all(&body).await;
                    drop(stdin);
                };
                tokio::join!(
                    write,
                    read_capped(&mut stdout, &mut out),
                    read_capped(&mut stderr, &mut err)
                )
            });
            let mut io_done = false;
            let status = loop {
                tokio::select! {
                    s = child.wait() => break s,
                    _ = &mut io, if !io_done => io_done = true,
                }
            };
            // Whatever it started and left behind goes with it, which also
            // closes the pipes those processes held. What is still being
            // written or read after the grace period is dropped.
            kill_group(pid);
            if !io_done {
                let _ = tokio::time::timeout(OUTPUT_GRACE, &mut io).await;
            }
            status
        };
        let status = match tokio::time::timeout(Duration::from_secs(self.timeout_secs), work).await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => return Ended::Unknown(format!("waiting for the program: {e}")),
            Err(_) => {
                kill_group(pid);
                return Ended::Unknown(format!(
                    "stopped after {} s (timeout_secs); it may have taken effect",
                    self.timeout_secs
                ));
            }
        };
        let out = String::from_utf8_lossy(&out);
        let err = String::from_utf8_lossy(&err);
        outcome(status.success(), status.code(), &out, &err)
    }
}

/// How long output is still read after the program exits.
const OUTPUT_GRACE: Duration = Duration::from_secs(1);

/// Reads up to [`MAX_OUTPUT`] bytes into `buf`, then drains the rest so the
/// writer does not block, until the end of the stream.
async fn read_capped(r: &mut (impl tokio::io::AsyncRead + Unpin), buf: &mut Vec<u8>) {
    let mut chunk = [0u8; 8192];
    loop {
        match r.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                let room = MAX_OUTPUT.saturating_sub(buf.len());
                buf.extend_from_slice(&chunk[..n.min(room)]);
            }
        }
    }
}

#[cfg(unix)]
fn kill_group(pid: Option<u32>) {
    if let Some(pid) = pid.and_then(|p| i32::try_from(p).ok()) {
        // SAFETY: sends a signal to the group led by our child; no memory is
        // touched. An error (no such group) is fine.
        unsafe {
            libc::kill(-pid, libc::SIGKILL);
        }
    }
}

#[cfg(not(unix))]
fn kill_group(_pid: Option<u32>) {}

/// What one step sends to its program.
pub struct RunInput<'a> {
    pub run_id: &'a str,
    pub playbook: &'a str,
    pub approved_by: &'a str,
    pub params: BTreeMap<String, String>,
    pub alert: &'a Alert,
}

impl RunInput<'_> {
    fn to_json(&self) -> Value {
        json!({
            "run_id": self.run_id,
            "playbook": self.playbook,
            "approved_by": self.approved_by,
            "params": self.params,
            "alert": self.alert,
        })
    }
}

/// The step's result from the exit status and output.
fn outcome(success: bool, code: Option<i32>, out: &str, err: &str) -> Ended {
    let out = out.trim();
    let reported = serde_json::from_str::<Value>(out)
        .ok()
        .filter(Value::is_object);
    let said_ok = reported
        .as_ref()
        .and_then(|v| v.get("ok"))
        .and_then(Value::as_bool);
    let said = reported
        .as_ref()
        .and_then(|v| v.get("detail"))
        .and_then(Value::as_str)
        .map(str::to_string);
    if success && said_ok != Some(false) {
        let detail = said.unwrap_or_else(|| out.to_string());
        let detail = if detail.is_empty() {
            "done".to_string()
        } else {
            detail
        };
        return Ended::Done(cap(&detail, false));
    }
    let (ended, how): (fn(String) -> Ended, String) = match code {
        _ if success => (Ended::Failed, "reported a failure".into()),
        Some(c) => (Ended::Failed, format!("exited with {c}")),
        None => (
            Ended::Unknown,
            "was stopped by a signal and may have taken effect".into(),
        ),
    };
    let why = said
        .or_else(|| (!err.trim().is_empty()).then(|| cap(err.trim(), true)))
        .or_else(|| (!out.is_empty()).then(|| cap(out, true)));
    match why {
        Some(w) => ended(format!("{how}: {}", cap(&w, true))),
        None => ended(how),
    }
}

/// At most [`MAX_DETAIL`] characters, from the start or (for errors) the end.
fn cap(s: &str, tail: bool) -> String {
    let n = s.chars().count();
    if n <= MAX_DETAIL {
        return s.to_string();
    }
    if tail {
        format!("…{}", s.chars().skip(n - MAX_DETAIL).collect::<String>())
    } else {
        format!("{}…", s.chars().take(MAX_DETAIL).collect::<String>())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outcomes() {
        assert_eq!(outcome(true, Some(0), "", ""), Ended::Done("done".into()));
        assert_eq!(
            outcome(true, Some(0), r#"{"detail":"blocked 1.2.3.4"}"#, ""),
            Ended::Done("blocked 1.2.3.4".into())
        );
        assert_eq!(
            outcome(
                true,
                Some(0),
                r#"{"ok":false,"detail":"already blocked"}"#,
                ""
            ),
            Ended::Failed("reported a failure: already blocked".into())
        );
        assert_eq!(
            outcome(false, Some(2), "partial", "Traceback...\nKeyError: 'ip'"),
            Ended::Failed("exited with 2: Traceback...\nKeyError: 'ip'".into())
        );
        assert_eq!(
            outcome(false, None, "", ""),
            Ended::Unknown("was stopped by a signal and may have taken effect".into())
        );
        let long = "x".repeat(5000);
        let Ended::Done(d) = outcome(true, Some(0), &long, "") else {
            panic!("it ended well")
        };
        assert_eq!(d.chars().count(), MAX_DETAIL + 1);
    }

    #[test]
    fn checks() {
        let a = |cmd: &[&str], t: u64| ExternalAction {
            name: "a".into(),
            description: None,
            command: cmd.iter().map(|s| s.to_string()).collect(),
            dir: None,
            timeout_secs: t,
            env: BTreeMap::new(),
            secrets: vec![],
        };
        assert!(a(&["python3", "x.py"], 30).check().is_ok());
        assert!(a(&[], 30).check().unwrap_err().contains("empty"));
        assert!(a(&["x"], 0).check().is_err());
        assert!(a(&["x"], MAX_TIMEOUT_SECS + 1).check().is_err());
        let mut bad = a(&["x"], 30);
        bad.secrets = vec!["A=B".into()];
        assert!(bad.check().unwrap_err().contains("not an environment"));
    }
}
