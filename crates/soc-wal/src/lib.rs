//! Write-ahead log with crash recovery.
//!
//! Sources hand events to the WAL; [`Wal::append`] returns only after the
//! records are written and synced to disk. Only then may a source ack its
//! input (the "ingest to WAL" contract). The pipeline reads records with a
//! [`WalReader`], writes them to storage and calls [`Wal::commit`]; segments
//! whose records are all committed are deleted.
//!
//! On disk the log is a directory of segment files named after the sequence
//! number of their first record (`00000000000000000001.wal`). Each record is
//!
//! ```text
//! [len: u32 LE][crc32: u32 LE][seq: u64 LE][payload: len bytes]
//! ```
//!
//! where the CRC covers `seq` and `payload`. On open, the last segment is
//! scanned and a torn or corrupt tail (from a crash during a write) is
//! truncated, so the log always ends on a whole record. The committed
//! sequence number lives in a `COMMITTED` file that is replaced atomically.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::sync::Notify;

const HEADER: usize = 16;
const COMMITTED_FILE: &str = "COMMITTED";
/// Largest payload accepted, to stop a corrupt length from allocating gigabytes.
pub const MAX_RECORD_BYTES: usize = 64 * 1024 * 1024;

/// WAL errors.
#[derive(Debug, thiserror::Error)]
pub enum WalError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("record of {0} bytes exceeds the limit")]
    TooLarge(usize),
    #[error("corrupt record in {path} at offset {offset}")]
    Corrupt { path: PathBuf, offset: u64 },
}

pub type Result<T> = std::result::Result<T, WalError>;

/// WAL options.
#[derive(Debug, Clone)]
pub struct WalOptions {
    /// Start a new segment once the active one passes this size.
    pub segment_bytes: u64,
    /// Call `fsync` after every append. Turn off only in tests.
    pub sync: bool,
}

impl Default for WalOptions {
    fn default() -> Self {
        Self {
            segment_bytes: 64 * 1024 * 1024,
            sync: true,
        }
    }
}

#[derive(Debug, Clone)]
struct Segment {
    first_seq: u64,
    path: PathBuf,
}

struct Inner {
    dir: PathBuf,
    opts: WalOptions,
    segments: Vec<Segment>,
    active: File,
    active_len: u64,
    next_seq: u64,
    committed: u64,
}

/// A write-ahead log. Cheap to clone; all clones share one log.
#[derive(Clone)]
pub struct Wal {
    inner: Arc<Mutex<Inner>>,
    /// Highest sequence number that is durable and readable.
    durable: Arc<AtomicU64>,
    notify: Arc<Notify>,
}

/// Statistics for the health page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WalStats {
    pub next_seq: u64,
    pub committed: u64,
    pub segments: usize,
}

fn segment_name(first_seq: u64) -> String {
    format!("{first_seq:020}.wal")
}

fn list_segments(dir: &Path) -> io::Result<Vec<Segment>> {
    let mut segs = Vec::new();
    for entry in fs::read_dir(dir)? {
        let path = entry?.path();
        if path.extension().and_then(|e| e.to_str()) != Some("wal") {
            continue;
        }
        if let Some(first_seq) = path
            .file_stem()
            .and_then(|s| s.to_str())
            .and_then(|s| s.parse::<u64>().ok())
        {
            segs.push(Segment { first_seq, path });
        }
    }
    segs.sort_by_key(|s| s.first_seq);
    Ok(segs)
}

/// Reads one record. `Ok(None)` means a clean end, or a torn/corrupt tail.
fn read_record<R: Read>(r: &mut R) -> io::Result<Option<(u64, Vec<u8>, usize)>> {
    let mut header = [0u8; HEADER];
    match read_full(r, &mut header)? {
        0 => return Ok(None),
        n if n < HEADER => return Ok(None),
        _ => {}
    }
    let len = u32::from_le_bytes(header[0..4].try_into().unwrap()) as usize;
    let crc = u32::from_le_bytes(header[4..8].try_into().unwrap());
    let seq = u64::from_le_bytes(header[8..16].try_into().unwrap());
    if len > MAX_RECORD_BYTES {
        return Ok(None);
    }
    let mut payload = vec![0u8; len];
    if read_full(r, &mut payload)? < len {
        return Ok(None);
    }
    let mut h = crc32fast::Hasher::new();
    h.update(&header[8..16]);
    h.update(&payload);
    if h.finalize() != crc {
        return Ok(None);
    }
    Ok(Some((seq, payload, HEADER + len)))
}

fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

fn encode(seq: u64, payload: &[u8], out: &mut Vec<u8>) {
    let seq_bytes = seq.to_le_bytes();
    let mut h = crc32fast::Hasher::new();
    h.update(&seq_bytes);
    h.update(payload);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&h.finalize().to_le_bytes());
    out.extend_from_slice(&seq_bytes);
    out.extend_from_slice(payload);
}

/// Scans a segment and returns (valid length, last seq) after recovery.
fn recover_segment(seg: &Segment) -> io::Result<(u64, Option<u64>)> {
    let mut r = BufReader::new(File::open(&seg.path)?);
    let mut valid = 0u64;
    let mut last = None;
    let mut expected = seg.first_seq;
    while let Some((seq, _, size)) = read_record(&mut r)? {
        if seq != expected {
            break;
        }
        valid += size as u64;
        last = Some(seq);
        expected += 1;
    }
    Ok((valid, last))
}

fn write_committed(dir: &Path, seq: u64) -> io::Result<()> {
    let tmp = dir.join(format!("{COMMITTED_FILE}.tmp"));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(seq.to_string().as_bytes())?;
        f.sync_all()?;
    }
    fs::rename(&tmp, dir.join(COMMITTED_FILE))?;
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(())
}

fn read_committed(dir: &Path) -> io::Result<u64> {
    match fs::read_to_string(dir.join(COMMITTED_FILE)) {
        Ok(s) => Ok(s.trim().parse().unwrap_or(0)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e),
    }
}

impl Wal {
    /// Opens or creates a WAL in `dir`, recovering from any crash.
    pub fn open(dir: impl AsRef<Path>, opts: WalOptions) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir)?;
        let mut committed = read_committed(&dir)?;
        let mut segments = list_segments(&dir)?;

        let mut next_seq = committed + 1;
        let (active, active_len) = if let Some(last) = segments.last().cloned() {
            let (valid, last_seq) = recover_segment(&last)?;
            let file_len = fs::metadata(&last.path)?.len();
            if valid < file_len {
                tracing::warn!(
                    segment = %last.path.display(),
                    dropped_bytes = file_len - valid,
                    "truncating torn WAL tail"
                );
            }
            let f = OpenOptions::new().read(true).write(true).open(&last.path)?;
            f.set_len(valid)?;
            f.sync_all()?;
            next_seq = match last_seq {
                Some(s) => s + 1,
                None => last.first_seq,
            };
            let mut f = f;
            f.seek(SeekFrom::End(0))?;
            (f, valid)
        } else {
            let seg = Segment {
                first_seq: next_seq,
                path: dir.join(segment_name(next_seq)),
            };
            let f = OpenOptions::new()
                .create(true)
                .read(true)
                .append(true)
                .open(&seg.path)?;
            segments.push(seg);
            (f, 0)
        };
        // A committed mark can never be ahead of the data.
        if committed >= next_seq {
            committed = next_seq - 1;
        }
        let durable = next_seq - 1;
        Ok(Self {
            inner: Arc::new(Mutex::new(Inner {
                dir,
                opts,
                segments,
                active,
                active_len,
                next_seq,
                committed,
            })),
            durable: Arc::new(AtomicU64::new(durable)),
            notify: Arc::new(Notify::new()),
        })
    }

    /// Appends records and syncs them. Returns the sequence number of the
    /// first and last record. Once this returns, the records survive a crash.
    pub fn append(&self, payloads: &[Vec<u8>]) -> Result<(u64, u64)> {
        if payloads.is_empty() {
            let d = self.durable.load(Ordering::Acquire);
            return Ok((d + 1, d));
        }
        for p in payloads {
            if p.len() > MAX_RECORD_BYTES {
                return Err(WalError::TooLarge(p.len()));
            }
        }
        let mut g = self.inner.lock().expect("wal lock poisoned");
        if g.active_len >= g.opts.segment_bytes {
            g.rotate()?;
        }
        let first = g.next_seq;
        let mut buf = Vec::with_capacity(payloads.iter().map(|p| p.len() + HEADER).sum());
        for (i, p) in payloads.iter().enumerate() {
            encode(first + i as u64, p, &mut buf);
        }
        g.active.write_all(&buf)?;
        if g.opts.sync {
            g.active.sync_data()?;
        }
        g.active_len += buf.len() as u64;
        g.next_seq += payloads.len() as u64;
        let last = g.next_seq - 1;
        // Published under the lock: a writer that took the lock later has a
        // later position, and must not be overwritten by this one.
        self.durable.store(last, Ordering::Release);
        drop(g);
        self.notify.notify_waiters();
        Ok((first, last))
    }

    /// Async wrapper around [`Wal::append`] that runs it off the runtime.
    pub async fn append_async(&self, payloads: Vec<Vec<u8>>) -> Result<(u64, u64)> {
        let wal = self.clone();
        tokio::task::spawn_blocking(move || wal.append(&payloads))
            .await
            .map_err(|e| WalError::Io(io::Error::other(e)))?
    }

    /// Marks every record up to `seq` as stored downstream and removes
    /// segments that only hold committed records.
    pub fn commit(&self, seq: u64) -> Result<()> {
        let mut g = self.inner.lock().expect("wal lock poisoned");
        let seq = seq.min(g.next_seq - 1);
        if seq <= g.committed {
            return Ok(());
        }
        write_committed(&g.dir, seq)?;
        g.committed = seq;
        // Segment i is fully committed when the next segment starts at or
        // below committed + 1. The active (last) segment is never removed.
        while g.segments.len() > 1 && g.segments[1].first_seq <= seq + 1 {
            let old = g.segments.remove(0);
            if let Err(e) = fs::remove_file(&old.path) {
                tracing::warn!(segment = %old.path.display(), error = %e, "could not remove WAL segment");
            }
        }
        Ok(())
    }

    /// Highest committed sequence number (0 when none).
    pub fn committed(&self) -> u64 {
        self.inner.lock().expect("wal lock poisoned").committed
    }

    /// Highest durable sequence number (0 when the log is empty).
    pub fn last_seq(&self) -> u64 {
        self.durable.load(Ordering::Acquire)
    }

    pub fn stats(&self) -> WalStats {
        let g = self.inner.lock().expect("wal lock poisoned");
        WalStats {
            next_seq: g.next_seq,
            committed: g.committed,
            segments: g.segments.len(),
        }
    }

    /// A reader that starts after the committed position, which is where a
    /// restarted pipeline must resume.
    pub fn reader(&self) -> WalReader {
        let from = self.committed() + 1;
        self.reader_from(from)
    }

    /// A reader that starts at `seq`.
    pub fn reader_from(&self, seq: u64) -> WalReader {
        WalReader {
            wal: self.clone(),
            next: seq,
            pos: None,
        }
    }

    /// Waits until a record after `seq` is durable.
    pub async fn wait_for(&self, seq: u64) {
        loop {
            let notified = self.notify.notified();
            if self.last_seq() > seq {
                return;
            }
            notified.await;
        }
    }

    fn segments(&self) -> Vec<Segment> {
        self.inner
            .lock()
            .expect("wal lock poisoned")
            .segments
            .clone()
    }
}

impl Inner {
    fn rotate(&mut self) -> io::Result<()> {
        let seg = Segment {
            first_seq: self.next_seq,
            path: self.dir.join(segment_name(self.next_seq)),
        };
        let f = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&seg.path)?;
        if let Ok(d) = File::open(&self.dir) {
            let _ = d.sync_all();
        }
        self.active = f;
        self.active_len = 0;
        self.segments.push(seg);
        Ok(())
    }
}

struct ReadPos {
    seg_first: u64,
    reader: BufReader<File>,
}

/// Reads records in order. Never reads past the last durable record.
pub struct WalReader {
    wal: Wal,
    next: u64,
    pos: Option<ReadPos>,
}

impl WalReader {
    /// Sequence number of the next record this reader returns.
    pub fn position(&self) -> u64 {
        self.next
    }

    /// Returns up to `max` records as `(seq, payload)`. Empty when caught up.
    pub fn next_batch(&mut self, max: usize) -> Result<Vec<(u64, Vec<u8>)>> {
        let mut out = Vec::new();
        let durable = self.wal.last_seq();
        let mut reopened = false;
        while out.len() < max && self.next <= durable {
            if self.pos.is_none() {
                self.open_at(self.next)?;
            }
            let pos = self.pos.as_mut().expect("position set");
            match read_record(&mut pos.reader)? {
                Some((seq, payload, _)) if seq == self.next => {
                    out.push((seq, payload));
                    self.next += 1;
                    reopened = false;
                }
                Some((seq, _, _)) if seq < self.next => {}
                Some(_) | None => {
                    // End of this segment: move to the segment holding `next`.
                    let segs = self.wal.segments();
                    let has_later = segs.iter().any(|s| s.first_seq > pos.seg_first);
                    if !has_later {
                        // Data is durable but this handle has not seen it.
                        self.pos = None;
                        if out.is_empty() && !reopened {
                            reopened = true;
                            continue;
                        }
                        if out.is_empty() {
                            let path = segs.last().map(|s| s.path.clone()).unwrap_or_default();
                            return Err(WalError::Corrupt {
                                path,
                                offset: self.next,
                            });
                        }
                        break;
                    }
                    self.pos = None;
                }
            }
        }
        Ok(out)
    }

    fn open_at(&mut self, seq: u64) -> Result<()> {
        let segs = self.wal.segments();
        let seg = segs
            .iter()
            .rev()
            .find(|s| s.first_seq <= seq)
            .or_else(|| segs.first())
            .cloned();
        let Some(seg) = seg else {
            return Ok(());
        };
        let f = File::open(&seg.path)?;
        let mut reader = BufReader::new(f);
        // Skip records before `seq`.
        let mut cur = seg.first_seq;
        while cur < seq {
            let start = reader.stream_position()?;
            match read_record(&mut reader)? {
                Some((s, _, _)) => cur = s + 1,
                None => {
                    reader.seek(SeekFrom::Start(start))?;
                    break;
                }
            }
        }
        self.pos = Some(ReadPos {
            seg_first: seg.first_seq,
            reader,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opts(segment_bytes: u64) -> WalOptions {
        WalOptions {
            segment_bytes,
            sync: false,
        }
    }

    fn rec(i: u64) -> Vec<u8> {
        format!("event-{i}").into_bytes()
    }

    /// Many writers at once: the durable position only moves forward, and a
    /// reader never sees a gap below it. Before the position was published
    /// under the writer lock, a writer could publish an older position over
    /// a newer one.
    #[test]
    fn concurrent_appends_publish_in_order() {
        use std::sync::atomic::AtomicBool;
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(dir.path(), opts(1 << 16)).unwrap();
        let done = Arc::new(AtomicBool::new(false));
        let watcher = {
            let (wal, done) = (wal.clone(), done.clone());
            std::thread::spawn(move || {
                let mut seen = 0;
                let mut backwards = 0;
                while !done.load(Ordering::Acquire) {
                    let now = wal.last_seq();
                    if now < seen {
                        backwards += 1;
                    }
                    seen = seen.max(now);
                }
                backwards
            })
        };
        let reader = {
            let (wal, done) = (wal.clone(), done.clone());
            std::thread::spawn(move || {
                let mut r = wal.reader();
                let mut next = 1;
                loop {
                    let finished = done.load(Ordering::Acquire);
                    for (seq, _) in r.next_batch(1000).unwrap() {
                        assert_eq!(seq, next, "records are read in order, with no gap");
                        next += 1;
                    }
                    if finished && next > wal.last_seq() {
                        return next - 1;
                    }
                }
            })
        };
        let writers: Vec<_> = (0..8)
            .map(|w| {
                let wal = wal.clone();
                std::thread::spawn(move || {
                    for i in 0..2000 {
                        wal.append(&[rec(w * 10_000 + i)]).unwrap();
                    }
                })
            })
            .collect();
        for w in writers {
            w.join().unwrap();
        }
        done.store(true, Ordering::Release);
        assert_eq!(watcher.join().unwrap(), 0, "the durable position went back");
        assert_eq!(reader.join().unwrap(), 16_000);
        assert_eq!(wal.last_seq(), 16_000);
    }

    #[test]
    fn append_and_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(dir.path(), opts(1 << 20)).unwrap();
        let (a, b) = wal.append(&[rec(1), rec(2), rec(3)]).unwrap();
        assert_eq!((a, b), (1, 3));
        let mut r = wal.reader();
        let got = r.next_batch(10).unwrap();
        assert_eq!(got.len(), 3);
        assert_eq!(got[2], (3, rec(3)));
        assert!(r.next_batch(10).unwrap().is_empty());
        wal.append(&[rec(4)]).unwrap();
        assert_eq!(r.next_batch(10).unwrap(), vec![(4, rec(4))]);
    }

    #[test]
    fn reopen_resumes_after_commit() {
        let dir = tempfile::tempdir().unwrap();
        {
            let wal = Wal::open(dir.path(), opts(1 << 20)).unwrap();
            wal.append(&[rec(1), rec(2), rec(3)]).unwrap();
            wal.commit(2).unwrap();
        }
        let wal = Wal::open(dir.path(), opts(1 << 20)).unwrap();
        assert_eq!(wal.committed(), 2);
        let got = wal.reader().next_batch(10).unwrap();
        assert_eq!(got, vec![(3, rec(3))]);
        let (a, _) = wal.append(&[rec(4)]).unwrap();
        assert_eq!(a, 4);
    }

    #[test]
    fn torn_tail_is_truncated() {
        let dir = tempfile::tempdir().unwrap();
        {
            let wal = Wal::open(dir.path(), opts(1 << 20)).unwrap();
            wal.append(&[rec(1), rec(2)]).unwrap();
        }
        // Simulate a crash in the middle of writing record 3.
        let seg = list_segments(dir.path()).unwrap().pop().unwrap();
        let mut partial = Vec::new();
        encode(3, &rec(3), &mut partial);
        let mut f = OpenOptions::new().append(true).open(&seg.path).unwrap();
        f.write_all(&partial[..partial.len() - 3]).unwrap();
        drop(f);

        let wal = Wal::open(dir.path(), opts(1 << 20)).unwrap();
        assert_eq!(wal.last_seq(), 2);
        let (a, _) = wal.append(&[rec(3)]).unwrap();
        assert_eq!(a, 3);
        let got = wal.reader().next_batch(10).unwrap();
        assert_eq!(got.iter().map(|(s, _)| *s).collect::<Vec<_>>(), [1, 2, 3]);
    }

    #[test]
    fn corrupt_crc_is_truncated() {
        let dir = tempfile::tempdir().unwrap();
        {
            let wal = Wal::open(dir.path(), opts(1 << 20)).unwrap();
            wal.append(&[rec(1), rec(2)]).unwrap();
        }
        let seg = list_segments(dir.path()).unwrap().pop().unwrap();
        let mut bytes = fs::read(&seg.path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&seg.path, bytes).unwrap();
        let wal = Wal::open(dir.path(), opts(1 << 20)).unwrap();
        assert_eq!(wal.last_seq(), 1);
    }

    #[test]
    fn rotates_and_removes_committed_segments() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(dir.path(), opts(64)).unwrap();
        for i in 1..=10 {
            wal.append(&[rec(i)]).unwrap();
        }
        let before = wal.stats().segments;
        assert!(before > 1);
        let got = wal.reader().next_batch(100).unwrap();
        assert_eq!(got.len(), 10);
        wal.commit(8).unwrap();
        assert!(wal.stats().segments < before);
        // Uncommitted records are still readable after reopening.
        drop(wal);
        let wal = Wal::open(dir.path(), opts(64)).unwrap();
        let got = wal.reader().next_batch(100).unwrap();
        assert_eq!(got.iter().map(|(s, _)| *s).collect::<Vec<_>>(), [9, 10]);
    }

    #[test]
    fn reader_crosses_segments_while_appending() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(dir.path(), opts(100)).unwrap();
        let mut r = wal.reader();
        let mut seen = Vec::new();
        for i in 1..=50 {
            wal.append(&[rec(i)]).unwrap();
            if i % 7 == 0 {
                seen.extend(r.next_batch(3).unwrap());
            }
        }
        loop {
            let b = r.next_batch(5).unwrap();
            if b.is_empty() {
                break;
            }
            seen.extend(b);
        }
        assert_eq!(seen.len(), 50);
        for (i, (s, p)) in seen.iter().enumerate() {
            assert_eq!(*s, i as u64 + 1);
            assert_eq!(p, &rec(*s));
        }
    }

    #[test]
    fn commit_never_passes_data() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(dir.path(), opts(1 << 20)).unwrap();
        wal.append(&[rec(1)]).unwrap();
        wal.commit(99).unwrap();
        assert_eq!(wal.committed(), 1);
    }

    #[tokio::test]
    async fn wait_for_wakes_on_append() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(dir.path(), opts(1 << 20)).unwrap();
        let w2 = wal.clone();
        let h = tokio::spawn(async move { w2.wait_for(0).await });
        tokio::task::yield_now().await;
        wal.append_async(vec![rec(1)]).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), h)
            .await
            .unwrap()
            .unwrap();
    }
}
