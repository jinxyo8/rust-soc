//! Fired alerts and their delivery results, one JSON object per line.

use std::io::{BufRead, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use soc_notify::{Alert, Delivery};

/// One fired alert.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub alert: Alert,
    pub deliveries: Vec<Delivery>,
}

/// A later line that replaces the deliveries of an alert written earlier.
/// The alert is written before it is delivered, so readers (triage, the
/// responder) start at once; the results follow in one of these lines.
/// Readers of new alerts skip it, since it does not parse as an entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct DeliveryUpdate {
    deliveries_for: String,
    deliveries: Vec<Delivery>,
}

/// Rotate the history file when it grows past this size (one old file kept).
const ROTATE_BYTES: u64 = 20 * 1024 * 1024;

/// How far a reader has read the history, for [`AlertHistory::read_since`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryPos {
    /// Rotations of the file seen so far.
    generation: u64,
    /// Bytes read in the current file (entries, for in-memory history).
    offset: u64,
}

#[derive(Clone)]
pub struct AlertHistory {
    path: Option<PathBuf>,
    memory: Arc<Mutex<Vec<HistoryEntry>>>,
    /// Rotations done by this process, so readers know to finish the old file.
    rotations: Arc<AtomicU64>,
    rotate_bytes: u64,
}

impl AlertHistory {
    /// Opens the history at `path`. Share this value (it is cheap to clone)
    /// between every writer and reader, and do not open the same path twice:
    /// [`AlertHistory::read_since`] notices rotations through a counter held
    /// by this value, so a second, separate opener would miss them.
    pub fn open(path: impl Into<PathBuf>) -> Self {
        Self {
            path: Some(path.into()),
            memory: Arc::default(),
            rotations: Arc::default(),
            rotate_bytes: ROTATE_BYTES,
        }
    }

    pub fn in_memory() -> Self {
        Self {
            path: None,
            memory: Arc::default(),
            rotations: Arc::default(),
            rotate_bytes: ROTATE_BYTES,
        }
    }

    pub fn append(&self, e: &HistoryEntry) -> std::io::Result<()> {
        if self.path.is_none() {
            self.memory.lock().expect("history lock").push(e.clone());
            return Ok(());
        }
        self.append_line(serde_json::to_vec(e).map_err(std::io::Error::other)?)
    }

    /// Records the delivery results of an alert already appended.
    pub fn update_deliveries(
        &self,
        alert_id: &str,
        deliveries: &[Delivery],
    ) -> std::io::Result<()> {
        if self.path.is_none() {
            let mut mem = self.memory.lock().expect("history lock");
            if let Some(e) = mem.iter_mut().rev().find(|e| e.alert.id == alert_id) {
                e.deliveries = deliveries.to_vec();
            }
            return Ok(());
        }
        let u = DeliveryUpdate {
            deliveries_for: alert_id.to_string(),
            deliveries: deliveries.to_vec(),
        };
        self.append_line(serde_json::to_vec(&u).map_err(std::io::Error::other)?)
    }

    fn append_line(&self, mut line: Vec<u8>) -> std::io::Result<()> {
        let path = self.path.as_ref().expect("file history");
        let _g = self.memory.lock().expect("history lock");
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        if std::fs::metadata(path)
            .map(|m| m.len() > self.rotate_bytes)
            .unwrap_or(false)
        {
            std::fs::rename(path, path.with_extension("jsonl.1"))?;
            self.rotations.fetch_add(1, Ordering::SeqCst);
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        line.push(b'\n');
        f.write_all(&line)
    }

    /// Alerts appended since `pos` (all of them for `None`), oldest first,
    /// and the position to pass next time. Reads only what is new, so a
    /// reader polling the history does not re-read the whole file. Across a
    /// rotation it finishes the old file first.
    pub fn read_since(
        &self,
        pos: Option<HistoryPos>,
    ) -> std::io::Result<(Vec<HistoryEntry>, HistoryPos)> {
        // Appends hold this lock, so the files are not mid-write or rotating.
        let mem = self.memory.lock().expect("history lock");
        let generation = self.rotations.load(Ordering::SeqCst);
        let Some(path) = &self.path else {
            let from = pos.map_or(0, |p| p.offset as usize).min(mem.len());
            return Ok((
                mem[from..].to_vec(),
                HistoryPos {
                    generation,
                    offset: mem.len() as u64,
                },
            ));
        };
        let mut out = Vec::new();
        let mut from = match pos {
            None => 0,
            Some(p) if p.generation == generation => p.offset,
            Some(p) => {
                // Rotated since: the rest of the old file, then all of the new.
                // After more than one rotation the lines in between are gone.
                let old_from = if p.generation + 1 == generation {
                    p.offset
                } else {
                    0
                };
                read_lines(&path.with_extension("jsonl.1"), old_from, &mut out)?;
                0
            }
        };
        // Shorter than where we were: replaced from outside; read it all.
        if std::fs::metadata(path).map(|m| m.len()).unwrap_or(0) < from {
            from = 0;
        }
        let offset = read_lines(path, from, &mut out)?;
        Ok((out, HistoryPos { generation, offset }))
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
                Ok(f) => {
                    let mut all: Vec<HistoryEntry> = Vec::new();
                    let mut updates: std::collections::HashMap<String, Vec<Delivery>> =
                        Default::default();
                    for l in std::io::BufReader::new(f).lines().map_while(Result::ok) {
                        if let Ok(e) = serde_json::from_str::<HistoryEntry>(&l) {
                            all.push(e);
                        } else if let Ok(u) = serde_json::from_str::<DeliveryUpdate>(&l) {
                            updates.insert(u.deliveries_for, u.deliveries);
                        }
                    }
                    for e in &mut all {
                        if let Some(d) = updates.remove(&e.alert.id) {
                            e.deliveries = d;
                        }
                    }
                    all
                }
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

/// Parses complete lines from `from`; returns the offset after the last one.
fn read_lines(path: &Path, from: u64, out: &mut Vec<HistoryEntry>) -> std::io::Result<u64> {
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(from),
        Err(e) => return Err(e),
    };
    f.seek(SeekFrom::Start(from))?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf)?;
    let Some(last) = buf.iter().rposition(|c| *c == b'\n') else {
        return Ok(from);
    };
    for line in buf[..last].split(|c| *c == b'\n') {
        if let Ok(e) = serde_json::from_slice(line) {
            out.push(e);
        }
    }
    Ok(from + last as u64 + 1)
}

#[cfg(test)]
mod read_tests {
    use super::*;
    use chrono::Utc;

    fn entry(id: &str) -> HistoryEntry {
        let now = Utc::now();
        HistoryEntry {
            alert: Alert {
                id: id.into(),
                rule_id: "r".into(),
                rule_name: "R".into(),
                severity: soc_notify::Severity::Low,
                description: None,
                fired_at: now,
                window_from: now,
                window_to: now,
                row_count: 1,
                truncated: false,
                columns: vec![],
                rows: vec![],
                sql: "SELECT 1".into(),
            },
            deliveries: vec![],
        }
    }

    fn ids(v: &[HistoryEntry]) -> Vec<&str> {
        v.iter().map(|e| e.alert.id.as_str()).collect()
    }

    #[test]
    fn reads_only_what_is_new_across_rotations() {
        let dir = tempfile::tempdir().unwrap();
        let mut h = AlertHistory::open(dir.path().join("alert_history.jsonl"));
        h.rotate_bytes = 600; // a few entries per file
        let (all, pos) = h.read_since(None).unwrap();
        assert!(all.is_empty());
        h.append(&entry("a1")).unwrap();
        h.append(&entry("a2")).unwrap();
        let (new, pos) = h.read_since(Some(pos)).unwrap();
        assert_eq!(ids(&new), ["a1", "a2"]);
        let (none, pos) = h.read_since(Some(pos)).unwrap();
        assert!(none.is_empty(), "nothing read twice");
        // A partial line (a write in progress) waits for its newline.
        let path = dir.path().join("alert_history.jsonl");
        std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap()
            .write_all(b"{\"alert\":")
            .unwrap();
        let (none, pos2) = h.read_since(Some(pos)).unwrap();
        assert!(none.is_empty());
        assert_eq!(pos2, pos);
        // Undo the partial line, then rotate: the old file is finished first.
        let len = std::fs::metadata(&path).unwrap().len();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(len - 9)
            .unwrap();
        // A reader polling between appends (as the responder does, every
        // few seconds) gets every entry once, in order, across rotations.
        let (mut got, mut pos) = (Vec::new(), pos);
        for i in 3..12 {
            h.append(&entry(&format!("a{i}"))).unwrap();
            if i % 2 == 0 {
                let (new, next) = h.read_since(Some(pos)).unwrap();
                got.extend(new);
                pos = next;
            }
        }
        let (new, _) = h.read_since(Some(pos)).unwrap();
        got.extend(new);
        assert!(
            h.rotations.load(Ordering::SeqCst) >= 2,
            "rotated more than once"
        );
        assert_eq!(
            ids(&got),
            ["a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10", "a11"],
            "in order, none lost or repeated"
        );
    }

    #[test]
    fn in_memory_history_reads_incrementally_too() {
        let h = AlertHistory::in_memory();
        h.append(&entry("m1")).unwrap();
        let (a, pos) = h.read_since(None).unwrap();
        h.append(&entry("m2")).unwrap();
        let (b, _) = h.read_since(Some(pos)).unwrap();
        assert_eq!((ids(&a), ids(&b)), (vec!["m1"], vec!["m2"]));
    }
}
