//! Fired alerts and their delivery results, one JSON object per line.

use std::io::{BufRead, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use soc_notify::{Alert, Delivery};

/// One fired alert.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct HistoryEntry {
    pub alert: Alert,
    pub deliveries: Vec<Delivery>,
}

/// What counting alerts needs from one, without its rows.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AlertHead {
    pub id: String,
    pub rule_id: String,
    pub rule_name: String,
    pub severity: soc_notify::Severity,
    pub fired_at: DateTime<Utc>,
    /// The alert's ATT&CK ids (ADR 0036).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attack: Vec<String>,
    /// Raised in test mode (ADR 0037).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub test: bool,
}

/// Every alert the history still keeps.
pub struct KeptAlerts {
    /// Oldest first.
    pub alerts: Vec<AlertHead>,
    /// Set when the history has rotated: alerts older than this may have
    /// been dropped. `None` means nothing was ever dropped.
    pub kept_since: Option<DateTime<Utc>>,
}

/// A history line read for its alert head only.
#[derive(Deserialize)]
struct HeadLine {
    alert: AlertHead,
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

/// A later line that changes the evidence of an alert written earlier:
/// activity that goes on after its alert adds to that alert instead of
/// raising another (and notifying again). A correlation burst replaces the
/// alert's row with the whole burst so far; a single-event rule adds the
/// entity's new rows (`add`, ADR 0031). [`AlertHistory::recent`] and
/// [`AlertHistory::find`] show the alert with its latest evidence, and
/// [`AlertHistory::read_since_with_evidence`] hands the updates to readers
/// that follow the history (cases, AI triage).
#[derive(Debug, Clone, Serialize, Deserialize)]
struct EvidenceUpdate {
    evidence_for: String,
    rows: Vec<Vec<serde_json::Value>>,
    /// The alert's new row count; with `add`, the rows added.
    row_count: usize,
    window_to: DateTime<Utc>,
    /// Add `rows` to the sample and `row_count` to the count, instead of
    /// replacing them. A line repeated for the same `window_to` (a run
    /// repeated after a stop) counts once.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    add: bool,
}

impl EvidenceUpdate {
    fn note(&self) -> EvidenceNote {
        EvidenceNote {
            alert_id: self.evidence_for.clone(),
            added: self.add,
            row_count: self.row_count,
            window_to: self.window_to,
        }
    }
}

/// An evidence update, as [`AlertHistory::read_since_with_evidence`] reports it.
#[derive(Debug, Clone, PartialEq)]
pub struct EvidenceNote {
    pub alert_id: String,
    /// True: `row_count` rows were added. False: the alert now has
    /// `row_count` rows (a correlation burst's whole evidence).
    pub added: bool,
    pub row_count: usize,
    /// The end of the window the new evidence came from.
    pub window_to: DateTime<Utc>,
}

/// Adds `new` rows to an alert's sample, leaving out rows it already has.
/// Past [`soc_notify::MAX_SAMPLE_ROWS`] it keeps the first half (how it
/// started) and the newest rows (how it goes on).
pub fn merge_rows(rows: &mut Vec<Vec<serde_json::Value>>, new: Vec<Vec<serde_json::Value>>) {
    for r in new {
        if !rows.contains(&r) {
            rows.push(r);
        }
    }
    let max = soc_notify::MAX_SAMPLE_ROWS;
    if rows.len() > max {
        let head = max / 2;
        let tail = rows.len() - (max - head);
        rows.drain(head..tail);
    }
}

/// Applies evidence updates to an alert, in the order they were written.
fn apply_evidence(a: &mut Alert, updates: &[EvidenceUpdate]) {
    let mut added: Vec<DateTime<Utc>> = Vec::new();
    for u in updates {
        if u.add {
            if added.contains(&u.window_to) {
                continue;
            }
            added.push(u.window_to);
            merge_rows(&mut a.rows, u.rows.clone());
            a.row_count += u.row_count;
        } else {
            a.rows = u.rows.clone();
            a.row_count = u.row_count;
        }
        a.window_to = a.window_to.max(u.window_to);
    }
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
    /// Evidence updates read (in-memory history only).
    notes: u64,
}

#[derive(Clone)]
pub struct AlertHistory {
    path: Option<PathBuf>,
    memory: Arc<Mutex<Vec<HistoryEntry>>>,
    /// Evidence updates of an in-memory history, for readers that follow it.
    memory_notes: Arc<Mutex<Vec<EvidenceNote>>>,
    /// Rotations done by this process, so readers know to finish the old file.
    rotations: Arc<AtomicU64>,
    rotate_bytes: u64,
    /// Ids of the alerts kept, read from the files on first use.
    ids: Arc<Mutex<Option<std::collections::HashSet<String>>>>,
    /// The files as last read, with what they looked like then: a page of
    /// the alert queue does not read them again when nothing was added.
    read: Arc<Mutex<Option<(FilesSeen, Entries)>>>,
}

/// Every alert kept, oldest first.
type Entries = Arc<Vec<HistoryEntry>>;

/// Rotations, and the size and time of the current and the rotated file.
type FilesSeen = (u64, [Option<(u64, std::time::SystemTime)>; 2]);

impl AlertHistory {
    /// Opens the history at `path`. Share this value (it is cheap to clone)
    /// between every writer and reader, and do not open the same path twice:
    /// [`AlertHistory::read_since`] notices rotations through a counter held
    /// by this value, so a second, separate opener would miss them.
    pub fn open(path: impl Into<PathBuf>) -> Self {
        Self {
            path: Some(path.into()),
            memory: Arc::default(),
            memory_notes: Arc::default(),
            rotations: Arc::default(),
            rotate_bytes: ROTATE_BYTES,
            ids: Arc::default(),
            read: Arc::default(),
        }
    }

    pub fn in_memory() -> Self {
        Self {
            path: None,
            memory: Arc::default(),
            memory_notes: Arc::default(),
            rotations: Arc::default(),
            rotate_bytes: ROTATE_BYTES,
            ids: Arc::default(),
            read: Arc::default(),
        }
    }

    pub fn append(&self, e: &HistoryEntry) -> std::io::Result<()> {
        if self.path.is_none() {
            self.memory.lock().expect("history lock").push(e.clone());
            return Ok(());
        }
        self.contains(&e.alert.id)?;
        self.append_line(serde_json::to_vec(e).map_err(std::io::Error::other)?)?;
        if let Some(ids) = self.ids.lock().expect("ids lock").as_mut() {
            ids.insert(e.alert.id.clone());
        }
        Ok(())
    }

    /// Appends an alert unless one with its id is kept, and returns once it
    /// is on the disk: the caller then forgets that it still had to be
    /// written. Callers with the same id must not run at the same time.
    pub fn append_once(&self, e: &HistoryEntry) -> std::io::Result<bool> {
        if self.contains(&e.alert.id)? {
            return Ok(false);
        }
        self.append(e)?;
        if let Some(path) = &self.path {
            std::fs::File::open(path)?.sync_all()?;
        }
        Ok(true)
    }

    /// True when an alert with this id is kept. The scheduler gives an
    /// alert an id made from its rule, window and group, so a run repeated
    /// after a crash (its state was not saved) finds the alert it already
    /// wrote instead of writing it twice.
    pub fn contains(&self, alert_id: &str) -> std::io::Result<bool> {
        if self.path.is_none() {
            let mem = self.memory.lock().expect("history lock");
            return Ok(mem.iter().any(|e| e.alert.id == alert_id));
        }
        let mut ids = self.ids.lock().expect("ids lock");
        if ids.is_none() {
            *ids = Some(self.kept()?.alerts.into_iter().map(|a| a.id).collect());
        }
        Ok(ids.as_ref().expect("loaded").contains(alert_id))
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

    /// Replaces the evidence (rows, row count, window end) of an alert
    /// already appended, without changing anything else about it.
    pub fn update_evidence(
        &self,
        alert_id: &str,
        rows: Vec<Vec<serde_json::Value>>,
        row_count: usize,
        window_to: DateTime<Utc>,
    ) -> std::io::Result<()> {
        if self.path.is_none() {
            let u = EvidenceUpdate {
                evidence_for: alert_id.to_string(),
                rows,
                row_count,
                window_to,
                add: false,
            };
            self.update_memory(u);
            return Ok(());
        }
        let u = EvidenceUpdate {
            evidence_for: alert_id.to_string(),
            rows,
            row_count,
            window_to,
            add: false,
        };
        self.append_line(serde_json::to_vec(&u).map_err(std::io::Error::other)?)
    }

    /// Adds evidence to an alert already appended: `rows` join its sample
    /// (see [`merge_rows`]), `added` is added to its row count and its
    /// window end moves to `window_to`. A single-event rule calls it when an
    /// entity it alerted on matches again (ADR 0031).
    pub fn add_evidence(
        &self,
        alert_id: &str,
        rows: Vec<Vec<serde_json::Value>>,
        added: usize,
        window_to: DateTime<Utc>,
    ) -> std::io::Result<()> {
        let u = EvidenceUpdate {
            evidence_for: alert_id.to_string(),
            rows,
            row_count: added,
            window_to,
            add: true,
        };
        if self.path.is_none() {
            self.update_memory(u);
            return Ok(());
        }
        self.append_line(serde_json::to_vec(&u).map_err(std::io::Error::other)?)
    }

    fn update_memory(&self, u: EvidenceUpdate) {
        let mut mem = self.memory.lock().expect("history lock");
        let mut notes = self.memory_notes.lock().expect("notes lock");
        // A line repeated for one window counts once, as in the files.
        let repeat = u.add
            && notes
                .iter()
                .any(|n| n.added && n.alert_id == u.evidence_for && n.window_to == u.window_to);
        if !repeat && let Some(e) = mem.iter_mut().rev().find(|e| e.alert.id == u.evidence_for) {
            apply_evidence(&mut e.alert, std::slice::from_ref(&u));
        }
        notes.push(u.note());
    }

    fn append_line(&self, mut line: Vec<u8>) -> std::io::Result<()> {
        let path = self.path.as_ref().expect("file history");
        let _g = self.memory.lock().expect("history lock");
        if std::fs::metadata(path)
            .map(|m| m.len() > self.rotate_bytes)
            .unwrap_or(false)
        {
            std::fs::rename(path, path.with_extension("jsonl.1"))?;
            self.rotations.fetch_add(1, Ordering::SeqCst);
        }
        let mut f = soc_files::append(path)?;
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
        let (entries, _, pos) = self.read_since_with_evidence(pos)?;
        Ok((entries, pos))
    }

    /// Like [`AlertHistory::read_since`], with the evidence updates written
    /// since `pos` too, oldest first: an alert whose activity went on (a
    /// correlation burst, or an entity a single-event rule alerted on)
    /// changes without a new alert, and readers such as cases and AI triage
    /// should know.
    pub fn read_since_with_evidence(
        &self,
        pos: Option<HistoryPos>,
    ) -> std::io::Result<(Vec<HistoryEntry>, Vec<EvidenceNote>, HistoryPos)> {
        // Appends hold this lock, so the files are not mid-write or rotating.
        let mem = self.memory.lock().expect("history lock");
        let generation = self.rotations.load(Ordering::SeqCst);
        let Some(path) = &self.path else {
            let from = pos.map_or(0, |p| p.offset as usize).min(mem.len());
            let notes = self.memory_notes.lock().expect("notes lock");
            let nfrom = pos.map_or(0, |p| p.notes as usize).min(notes.len());
            return Ok((
                mem[from..].to_vec(),
                notes[nfrom..].to_vec(),
                HistoryPos {
                    generation,
                    offset: mem.len() as u64,
                    notes: notes.len() as u64,
                },
            ));
        };
        let mut out = NewLines::default();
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
        Ok((
            out.entries,
            out.notes,
            HistoryPos {
                generation,
                offset,
                notes: 0,
            },
        ))
    }

    /// Every kept alert without its rows, oldest first, for counting. Reads
    /// the rotated file and the current one; lines that are not alerts
    /// (delivery updates, a partial last line) are skipped.
    pub fn kept(&self) -> std::io::Result<KeptAlerts> {
        let Some(path) = &self.path else {
            let alerts = self
                .memory
                .lock()
                .expect("history lock")
                .iter()
                .map(|e| head_of(&e.alert))
                .collect();
            return Ok(KeptAlerts {
                alerts,
                kept_since: None,
            });
        };
        // The current file first. Read the other way round, a rotation in
        // between (by this process or by a running server, for the CLI) would
        // hide the file that was current; this way it only shows twice.
        let mut newer = Vec::new();
        read_heads(path, &mut newer)?;
        let mut older = Vec::new();
        let rotated = read_heads(&path.with_extension("jsonl.1"), &mut older)?;
        // An id is in one file only, unless that rotation happened: then the
        // rotated file holds everything read from the current one.
        if newer
            .first()
            .is_some_and(|n| older.iter().any(|o| o.id == n.id))
        {
            newer.clear();
        }
        let kept_since = rotated
            .then(|| older.first().or(newer.first()).map(|a| a.fired_at))
            .flatten();
        let mut alerts = older;
        alerts.extend(newer);
        Ok(KeptAlerts { alerts, kept_since })
    }

    /// The alert with this id, if it is still in the history file.
    pub fn find(&self, alert_id: &str) -> std::io::Result<Option<HistoryEntry>> {
        let all = self.all()?;
        Ok(all.iter().rev().find(|e| e.alert.id == alert_id).cloned())
    }

    /// Newest first, optionally for one rule. Reads the rotated file and the
    /// current one, so every alert [`AlertHistory::kept`] counts can be
    /// found, with its latest deliveries and evidence (an update can be in
    /// the current file while its alert is in the rotated one).
    pub fn recent(
        &self,
        limit: usize,
        rule_id: Option<&str>,
    ) -> std::io::Result<Vec<HistoryEntry>> {
        Ok(self
            .all()?
            .iter()
            .rev()
            .filter(|e| rule_id.is_none_or(|r| e.alert.rule_id == r))
            .take(limit)
            .cloned()
            .collect())
    }

    /// Every alert kept, oldest first. Shared: a caller that shows a few
    /// picks them out without copying the rest.
    pub fn all(&self) -> std::io::Result<Entries> {
        let Some(path) = &self.path else {
            return Ok(Arc::new(self.memory.lock().expect("history lock").clone()));
        };
        let mut read = self.read.lock().expect("history cache lock");
        // Looked at before reading: what is added meanwhile is read next time.
        let look = |p: &Path| {
            let m = std::fs::metadata(p).ok()?;
            Some((m.len(), m.modified().ok()?))
        };
        let seen = (
            self.rotations.load(Ordering::SeqCst),
            [look(path), look(&path.with_extension("jsonl.1"))],
        );
        if let Some((s, all)) = read.as_ref()
            && *s == seen
        {
            return Ok(all.clone());
        }
        let all = Arc::new(self.read_files(path)?);
        *read = Some((seen, all.clone()));
        Ok(all)
    }

    fn read_files(&self, path: &Path) -> std::io::Result<Vec<HistoryEntry>> {
        // The current file first, as in `kept`: a rotation between
        // the two reads then shows lines twice, never hides them.
        let mut newer = Lines::default();
        newer.read(path)?;
        let mut all = Lines::default();
        all.read(&path.with_extension("jsonl.1"))?;
        if newer
            .entries
            .first()
            .is_some_and(|n| all.entries.iter().any(|o| o.alert.id == n.alert.id))
        {
            newer = Lines::default();
        }
        all.entries.extend(newer.entries);
        all.deliveries.extend(newer.deliveries);
        for (id, mut u) in newer.evidence {
            all.evidence.entry(id).or_default().append(&mut u);
        }
        for e in &mut all.entries {
            if let Some(d) = all.deliveries.remove(&e.alert.id) {
                e.deliveries = d;
            }
            if let Some(u) = all.evidence.remove(&e.alert.id) {
                apply_evidence(&mut e.alert, &u);
            }
        }
        Ok(all.entries)
    }
}

/// The lines of history files: alerts, the latest deliveries of each and
/// every evidence update, in order.
#[derive(Default)]
struct Lines {
    entries: Vec<HistoryEntry>,
    deliveries: std::collections::HashMap<String, Vec<Delivery>>,
    evidence: std::collections::HashMap<String, Vec<EvidenceUpdate>>,
}

impl Lines {
    fn read(&mut self, path: &Path) -> std::io::Result<()> {
        let f = match std::fs::File::open(path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e),
        };
        for l in std::io::BufReader::new(f).lines().map_while(Result::ok) {
            if let Ok(e) = serde_json::from_str::<HistoryEntry>(&l) {
                self.entries.push(e);
            } else if let Ok(u) = serde_json::from_str::<DeliveryUpdate>(&l) {
                self.deliveries.insert(u.deliveries_for, u.deliveries);
            } else if let Ok(u) = serde_json::from_str::<EvidenceUpdate>(&l) {
                self.evidence
                    .entry(u.evidence_for.clone())
                    .or_default()
                    .push(u);
            }
        }
        Ok(())
    }
}

fn head_of(a: &Alert) -> AlertHead {
    AlertHead {
        id: a.id.clone(),
        rule_id: a.rule_id.clone(),
        rule_name: a.rule_name.clone(),
        severity: a.severity,
        fired_at: a.fired_at,
        attack: a.attack.clone(),
        test: a.test,
    }
}

/// Reads the alert heads of a whole file; false when there is no file.
fn read_heads(path: &Path, out: &mut Vec<AlertHead>) -> std::io::Result<bool> {
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    };
    for line in std::io::BufReader::new(f).split(b'\n') {
        // A read error ends the file, as in `recent`.
        let Ok(line) = line else { break };
        if let Ok(l) = serde_json::from_slice::<HeadLine>(&line) {
            out.push(l.alert);
        }
    }
    Ok(true)
}

/// What a reader following the history gets: new alerts and evidence updates.
#[derive(Default)]
struct NewLines {
    entries: Vec<HistoryEntry>,
    notes: Vec<EvidenceNote>,
}

/// Parses complete lines from `from`; returns the offset after the last one.
fn read_lines(path: &Path, from: u64, out: &mut NewLines) -> std::io::Result<u64> {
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
            out.entries.push(e);
        } else if let Ok(u) = serde_json::from_slice::<EvidenceUpdate>(line) {
            out.notes.push(u.note());
        }
    }
    Ok(from + last as u64 + 1)
}

#[cfg(test)]
mod read_tests {
    use super::*;
    use chrono::Utc;

    /// The files are read again only after something was added to them.
    #[test]
    fn an_unchanged_history_is_read_once() {
        let dir = tempfile::tempdir().unwrap();
        let h = AlertHistory::open(dir.path().join("h.jsonl"));
        h.append(&entry("a")).unwrap();
        let first = h.all().unwrap();
        assert!(Arc::ptr_eq(&first, &h.all().unwrap()));
        assert_eq!(h.find("a").unwrap().unwrap().deliveries.len(), 0);
        let d = Delivery {
            channel: "c".into(),
            ok: true,
            attempts: 1,
            error: None,
        };
        h.update_deliveries("a", &[d]).unwrap();
        assert_eq!(h.find("a").unwrap().unwrap().deliveries.len(), 1);
        h.append(&entry("b")).unwrap();
        let ids =
            |v: Vec<HistoryEntry>| -> Vec<String> { v.into_iter().map(|e| e.alert.id).collect() };
        assert_eq!(ids(h.recent(10, None).unwrap()), ["b", "a"]);
        assert!(!Arc::ptr_eq(&first, &h.all().unwrap()));
    }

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
                ..Default::default()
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
    fn kept_reads_both_files_oldest_first() {
        let dir = tempfile::tempdir().unwrap();
        let mut h = AlertHistory::open(dir.path().join("alert_history.jsonl"));
        h.rotate_bytes = 1200;
        let at = |id: &str, hour: i64| {
            let mut e = entry(id);
            e.alert.fired_at = chrono::DateTime::UNIX_EPOCH + chrono::Duration::hours(hour);
            e
        };
        h.append(&at("a1", 1)).unwrap();
        h.update_deliveries("a1", &[]).unwrap();
        let k = h.kept().unwrap();
        assert_eq!(k.alerts.len(), 1, "delivery lines are skipped");
        assert_eq!(k.kept_since, None, "nothing dropped yet");
        let mut n = 2;
        while h.rotations.load(Ordering::SeqCst) == 0 {
            h.append(&at(&format!("a{n}"), n)).unwrap();
            n += 1;
        }
        h.append(&at(&format!("a{n}"), n)).unwrap();
        let k = h.kept().unwrap();
        let got: Vec<&str> = k.alerts.iter().map(|a| a.id.as_str()).collect();
        let want: Vec<String> = (1..=n).map(|i| format!("a{i}")).collect();
        assert_eq!(got, want, "both files, oldest first");
        assert_eq!(k.kept_since, Some(k.alerts[0].fired_at));
        // A partial last line is skipped.
        std::fs::OpenOptions::new()
            .append(true)
            .open(dir.path().join("alert_history.jsonl"))
            .unwrap()
            .write_all(b"{\"alert\":")
            .unwrap();
        assert_eq!(h.kept().unwrap().alerts.len(), want.len());
        let m = AlertHistory::in_memory();
        m.append(&entry("m1")).unwrap();
        let k = m.kept().unwrap();
        assert_eq!((k.alerts.len(), k.kept_since), (1, None));
    }

    #[test]
    fn kept_counts_a_file_once_when_it_rotates_while_read() {
        // What a reader sees when the file rotates between its two reads:
        // the current file it read first is now the rotated one, with more.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("alert_history.jsonl");
        let lines = |ids: &[&str]| -> String {
            ids.iter()
                .map(|id| serde_json::to_string(&entry(id)).unwrap() + "\n")
                .collect()
        };
        std::fs::write(&path, lines(&["b1", "b2"])).unwrap();
        std::fs::write(path.with_extension("jsonl.1"), lines(&["b1", "b2", "b3"])).unwrap();
        let k = AlertHistory::open(&path).kept().unwrap();
        let got: Vec<&str> = k.alerts.iter().map(|a| a.id.as_str()).collect();
        assert_eq!(got, ["b1", "b2", "b3"]);
    }

    /// Every alert that `kept` counts (the volume chart) can be found and
    /// listed, also from the rotated file, with updates written after the
    /// rotation; ids written before a restart are known after it.
    #[test]
    fn every_kept_alert_can_be_found_across_a_rotation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("alert_history.jsonl");
        let mut h = AlertHistory::open(&path);
        h.rotate_bytes = 1200;
        let mut n = 0;
        while h.rotations.load(Ordering::SeqCst) == 0 {
            n += 1;
            h.append(&entry(&format!("a{n}"))).unwrap();
        }
        // a1 is in the rotated file; its updates go to the current one.
        h.update_deliveries(
            "a1",
            &[Delivery {
                channel: "slack".into(),
                ok: true,
                attempts: 1,
                error: None,
            }],
        )
        .unwrap();
        h.update_evidence("a1", vec![vec![serde_json::json!("more")]], 7, Utc::now())
            .unwrap();
        let kept: Vec<String> = h.kept().unwrap().alerts.into_iter().map(|a| a.id).collect();
        let listed: Vec<String> = h
            .recent(usize::MAX, None)
            .unwrap()
            .into_iter()
            .rev()
            .map(|e| e.alert.id)
            .collect();
        assert_eq!(listed, kept);
        let a1 = h.find("a1").unwrap().expect("in the rotated file");
        assert!(a1.deliveries[0].ok);
        assert_eq!(a1.alert.row_count, 7);
        let again = AlertHistory::open(&path);
        assert!(again.contains("a1").unwrap());
        assert!(again.contains(&format!("a{n}")).unwrap());
        assert!(!again.contains("never").unwrap());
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

    /// Added evidence: rows join the sample (no repeats, first half and the
    /// newest kept), counts add up, a line repeated for one window counts
    /// once, a later alert line in the rotated file still gets its updates,
    /// and followers read the updates as notes.
    #[test]
    fn added_evidence_merges_across_files_and_reads_as_notes() {
        let dir = tempfile::tempdir().unwrap();
        let mut h = AlertHistory::open(dir.path().join("h.jsonl"));
        h.rotate_bytes = 1500;
        let mut e = entry("a");
        e.alert.rows = vec![vec![serde_json::json!(0)]];
        h.append(&e).unwrap();
        let (_, _, pos) = h.read_since_with_evidence(None).unwrap();
        let w = |m: i64| e.alert.window_to + chrono::Duration::minutes(m);
        let rows =
            |r: std::ops::Range<i32>| r.map(|i| vec![serde_json::json!(i)]).collect::<Vec<_>>();
        h.add_evidence("a", rows(0..15), 15, w(5)).unwrap();
        h.add_evidence("a", rows(15..30), 15, w(10)).unwrap();
        // The same window again (a run repeated after a stop): ignored.
        h.add_evidence("a", rows(15..30), 15, w(10)).unwrap();
        // Filler alerts, until the file rotates once: "a" is in the rotated file.
        let mut fillers = 0;
        while !dir.path().join("h.jsonl.1").exists() {
            h.append(&entry(&format!("f{fillers}"))).unwrap();
            fillers += 1;
        }
        h.add_evidence("a", rows(30..31), 1, w(15)).unwrap();
        assert!(dir.path().join("h.jsonl.1").exists());
        let a = h.find("a").unwrap().unwrap().alert;
        assert_eq!(a.row_count, 1 + 15 + 15 + 1);
        assert_eq!(a.window_to, w(15));
        assert_eq!(a.rows.len(), soc_notify::MAX_SAMPLE_ROWS);
        assert_eq!(
            a.rows[0],
            vec![serde_json::json!(0)],
            "the first rows are kept"
        );
        assert_eq!(
            a.rows.last().unwrap(),
            &vec![serde_json::json!(30)],
            "and the newest"
        );
        let (entries, notes, _) = h.read_since_with_evidence(Some(pos)).unwrap();
        assert_eq!(entries.len(), fillers);
        assert_eq!(notes.len(), 4);
        assert!(notes.iter().all(|n| n.alert_id == "a" && n.added));
    }

    #[test]
    fn merge_rows_skips_repeats_and_keeps_head_and_tail() {
        let mut r: Vec<Vec<serde_json::Value>> = vec![vec![1.into()]];
        merge_rows(&mut r, vec![vec![1.into()], vec![2.into()]]);
        assert_eq!(r.len(), 2);
        merge_rows(&mut r, (3..40).map(|i| vec![i.into()]).collect());
        assert_eq!(r.len(), soc_notify::MAX_SAMPLE_ROWS);
        assert_eq!(r[9], vec![serde_json::Value::from(10)]);
        assert_eq!(r[10], vec![serde_json::Value::from(30)]);
    }
}
