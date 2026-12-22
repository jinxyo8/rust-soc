//! Append-only audit log (JSON lines): queries, AI requests, changes to
//! saved searches. Local accounts will add the acting user to each entry.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use soc_ai::{AiAudit, AiAuditEntry};

#[derive(Clone)]
pub struct AuditLog {
    path: Option<PathBuf>,
    lock: Arc<Mutex<()>>,
    max_bytes: u64,
}

/// The audit log moves to `audit.jsonl.1` at this size, that one to `.2` and
/// so on. Together about 1 GB: years of use, and still an end to it.
const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
const KEEP_FILES: u32 = 15;

impl AuditLog {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: Some(path.as_ref().to_path_buf()),
            lock: Arc::default(),
            max_bytes: MAX_FILE_BYTES,
        }
    }

    /// An audit log that writes nothing (tests).
    pub fn disabled() -> Self {
        Self {
            path: None,
            lock: Arc::default(),
            max_bytes: MAX_FILE_BYTES,
        }
    }

    pub fn record(&self, action: &str, user: Option<&str>, detail: Value) {
        self.write(json!({
            "time": chrono::Utc::now().to_rfc3339(),
            "action": action,
            "user": user,
            "detail": detail,
        }));
    }

    fn write(&self, entry: Value) {
        let Some(path) = &self.path else {
            return;
        };
        let _g = self.lock.lock().expect("audit lock");
        let res = (|| {
            soc_files::rotate(path, self.max_bytes, KEEP_FILES)?;
            let mut f = soc_files::append(path)?;
            let mut line = entry.to_string().into_bytes();
            line.push(b'\n');
            f.write_all(&line)
        })();
        if let Err(e) = res {
            tracing::error!(error = %e, "could not write audit log");
        }
    }
}

impl AiAudit for AuditLog {
    fn record(&self, e: AiAuditEntry) {
        self.write(json!({
            "time": e.time,
            "action": "ai.ask",
            "user": e.user,
            "detail": {
                "provider": e.provider,
                "question_sent": e.question_sent,
                "masked": e.masked,
                "sql": e.sql,
                "error": e.error,
            },
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_audit_log_moves_aside() {
        let dir = tempfile::tempdir().unwrap();
        let log = AuditLog {
            max_bytes: 200,
            ..AuditLog::new(dir.path().join("audit.jsonl"))
        };
        for n in 0..80 {
            log.record("test", Some("ann"), json!({ "n": n }));
        }
        let files = std::fs::read_dir(dir.path()).unwrap().count();
        assert_eq!(files, KEEP_FILES as usize + 1);
        let last = std::fs::read_to_string(dir.path().join("audit.jsonl")).unwrap();
        assert!(last.contains("\"n\":79"), "{last}");
    }
}
