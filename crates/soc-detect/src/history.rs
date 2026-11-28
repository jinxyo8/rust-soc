//! Fired alerts and their delivery results, one JSON object per line.

use std::io::{BufRead, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use soc_notify::{Alert, Delivery};

/// One fired alert.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub alert: Alert,
    pub deliveries: Vec<Delivery>,
}

/// Rotate the history file when it grows past this size (one old file kept).
const ROTATE_BYTES: u64 = 20 * 1024 * 1024;

#[derive(Clone)]
pub struct AlertHistory {
    path: Option<PathBuf>,
    memory: Arc<Mutex<Vec<HistoryEntry>>>,
}

impl AlertHistory {
    pub fn open(path: impl Into<PathBuf>) -> Self {
        Self {
            path: Some(path.into()),
            memory: Arc::default(),
        }
    }

    pub fn in_memory() -> Self {
        Self {
            path: None,
            memory: Arc::default(),
        }
    }

    pub fn append(&self, e: &HistoryEntry) -> std::io::Result<()> {
        let Some(path) = &self.path else {
            self.memory.lock().expect("history lock").push(e.clone());
            return Ok(());
        };
        let _g = self.memory.lock().expect("history lock");
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        if std::fs::metadata(path)
            .map(|m| m.len() > ROTATE_BYTES)
            .unwrap_or(false)
        {
            std::fs::rename(path, path.with_extension("jsonl.1"))?;
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        let mut line = serde_json::to_vec(e).map_err(std::io::Error::other)?;
        line.push(b'\n');
        f.write_all(&line)
    }

    /// The alert with this id, if it is still in the history file.
    pub fn find(&self, alert_id: &str) -> std::io::Result<Option<HistoryEntry>> {
        Ok(self
            .recent(usize::MAX, None)?
            .into_iter()
            .find(|e| e.alert.id == alert_id))
    }

    /// Newest first, optionally for one rule.
    pub fn recent(
        &self,
        limit: usize,
        rule_id: Option<&str>,
    ) -> std::io::Result<Vec<HistoryEntry>> {
        let all: Vec<HistoryEntry> = match &self.path {
            None => self.memory.lock().expect("history lock").clone(),
            Some(path) => match std::fs::File::open(path) {
                Ok(f) => std::io::BufReader::new(f)
                    .lines()
                    .map_while(Result::ok)
                    .filter_map(|l| serde_json::from_str(&l).ok())
                    .collect(),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
                Err(e) => return Err(e),
            },
        };
        Ok(all
            .into_iter()
            .rev()
            .filter(|e| rule_id.is_none_or(|r| e.alert.rule_id == r))
            .take(limit)
            .collect())
    }
}
