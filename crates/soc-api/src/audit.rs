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
}

impl AuditLog {
    pub fn new(path: impl AsRef<Path>) -> Self {
        Self {
            path: Some(path.as_ref().to_path_buf()),
            lock: Arc::default(),
        }
    }

    /// An audit log that writes nothing (tests).
    pub fn disabled() -> Self {
        Self {
            path: None,
            lock: Arc::default(),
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
            if let Some(dir) = path.parent() {
                std::fs::create_dir_all(dir)?;
            }
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)?;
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
