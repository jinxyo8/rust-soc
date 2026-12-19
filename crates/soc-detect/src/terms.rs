//! The first-seen store of new-terms rules (ADR 0038).
//!
//! For each first-seen rule, the keys it has seen (a hash of the key's
//! values) with when each was first and last seen. Kept in memory and in an
//! append-only journal, `first_seen.jsonl` in the data folder, which is
//! read at start and rewritten without stale lines when it has grown to
//! twice what it holds. A key not seen for the rule's history window is
//! dropped, and a rule keeps at most [`MAX_KEYS_PER_RULE`] keys (the least
//! recently seen go first), so the store stays bounded.
//!
//! 首次出現規則的記憶：每條規則見過的鍵（值的雜湊）與首次、最後出現時間，存於
//! 記憶體與只追加的 `first_seen.jsonl`；超過歷史天數未見的鍵會被丟棄，且每條規則
//! 最多保留固定數量的鍵。

use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::rules::NewTerms;

/// The most keys one rule keeps.
pub const MAX_KEYS_PER_RULE: usize = 200_000;
/// A key seen again is written again only when its last sighting is older
/// than this, so a busy key does not grow the journal on every run.
const TOUCH_EVERY: i64 = 3600;

#[derive(Debug, Clone, Copy)]
struct Seen {
    first: i64,
    last: i64,
}

#[derive(Default)]
struct RuleKeys {
    history_days: u32,
    keys: HashMap<u64, Seen>,
}

#[derive(Default)]
struct Inner {
    rules: HashMap<String, RuleKeys>,
    /// Lines in the journal, to know when to rewrite it.
    lines: usize,
}

/// One line of the journal: a key seen, or `forget` for a removed rule.
#[derive(Serialize, Deserialize)]
struct Line {
    r: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    k: Option<u64>,
    #[serde(default)]
    f: i64,
    #[serde(default)]
    l: i64,
    #[serde(default)]
    h: u32,
}

/// Keys first-seen rules have seen. Cheap to clone.
#[derive(Clone, Default)]
pub struct TermStore {
    inner: Arc<Mutex<Inner>>,
    path: Option<PathBuf>,
}

/// A key's hash: stable across restarts and versions (SHA-256), and tied
/// to the fields that make it, so changing a rule's fields starts afresh.
pub fn key_hash(nt: &NewTerms, values: &[&serde_json::Value]) -> u64 {
    let mut h = Sha256::new();
    for f in &nt.fields {
        h.update(f.as_bytes());
        h.update([0x1f]);
    }
    h.update([0x1e]);
    for v in values {
        h.update(v.to_string().as_bytes());
        h.update([0x1f]);
    }
    let d = h.finalize();
    u64::from_be_bytes(d[..8].try_into().expect("8 bytes"))
}

impl TermStore {
    pub fn in_memory() -> Self {
        Self::default()
    }

    /// The store kept in `path`; a missing file is an empty store.
    pub fn open(path: PathBuf) -> std::io::Result<Self> {
        let mut inner = Inner::default();
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                for line in text.lines().filter(|l| !l.trim().is_empty()) {
                    // A line cut by a crash is skipped.
                    let Ok(l) = serde_json::from_str::<Line>(line) else {
                        continue;
                    };
                    inner.lines += 1;
                    match l.k {
                        None => {
                            inner.rules.remove(&l.r);
                        }
                        Some(k) => {
                            let r = inner.rules.entry(l.r).or_default();
                            r.history_days = l.h;
                            let e = r.keys.entry(k).or_insert(Seen {
                                first: l.f,
                                last: l.l,
                            });
                            e.first = e.first.min(l.f);
                            e.last = e.last.max(l.l);
                        }
                    }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let s = Self {
            inner: Arc::new(Mutex::new(inner)),
            path: Some(path),
        };
        s.compact(Utc::now())?;
        Ok(s)
    }

    /// When `key` was last seen by rule `rule`, if it was within the
    /// rule's history window before `now`.
    pub fn last_seen(
        &self,
        rule: &str,
        nt: &NewTerms,
        key: u64,
        now: DateTime<Utc>,
    ) -> Option<DateTime<Utc>> {
        let g = self.inner.lock().expect("term store lock");
        let s = g.rules.get(rule)?.keys.get(&key)?;
        let last = DateTime::from_timestamp(s.last, 0)?;
        (last > now - Duration::days(i64::from(nt.history_days))).then_some(last)
    }

    /// Whether the rule has any key.
    pub fn knows(&self, rule: &str) -> bool {
        let g = self.inner.lock().expect("term store lock");
        g.rules.get(rule).is_some_and(|r| !r.keys.is_empty())
    }

    /// How many keys a rule keeps.
    pub fn count(&self, rule: &str) -> usize {
        let g = self.inner.lock().expect("term store lock");
        g.rules.get(rule).map_or(0, |r| r.keys.len())
    }

    /// Records keys seen at the given times.
    pub fn record(
        &self,
        rule: &str,
        nt: &NewTerms,
        seen: &[(u64, DateTime<Utc>)],
    ) -> std::io::Result<()> {
        if seen.is_empty() {
            return Ok(());
        }
        let mut out = Vec::new();
        {
            let mut g = self.inner.lock().expect("term store lock");
            let r = g.rules.entry(rule.to_string()).or_default();
            r.history_days = nt.history_days;
            for (k, at) in seen {
                let t = at.timestamp();
                let write = match r.keys.get_mut(k) {
                    Some(e) => {
                        let stale = t - e.last >= TOUCH_EVERY;
                        e.first = e.first.min(t);
                        e.last = e.last.max(t);
                        stale
                    }
                    None => {
                        r.keys.insert(*k, Seen { first: t, last: t });
                        true
                    }
                };
                if write {
                    let e = r.keys[k];
                    out.push(Line {
                        r: rule.to_string(),
                        k: Some(*k),
                        f: e.first,
                        l: e.last,
                        h: nt.history_days,
                    });
                }
            }
            if r.keys.len() > MAX_KEYS_PER_RULE {
                let mut v: Vec<(u64, i64)> = r.keys.iter().map(|(k, s)| (*k, s.last)).collect();
                v.sort_by_key(|(_, l)| std::cmp::Reverse(*l));
                for (k, _) in v.into_iter().skip(MAX_KEYS_PER_RULE) {
                    r.keys.remove(&k);
                }
            }
        }
        self.append(&out)?;
        if self.too_long() {
            self.compact(Utc::now())?;
        }
        Ok(())
    }

    /// Forgets a rule's keys (the rule was deleted, or its key changed).
    pub fn forget(&self, rule: &str) -> std::io::Result<()> {
        let had = self
            .inner
            .lock()
            .expect("term store lock")
            .rules
            .remove(rule)
            .is_some();
        if had {
            self.append(&[Line {
                r: rule.to_string(),
                k: None,
                f: 0,
                l: 0,
                h: 0,
            }])?;
        }
        Ok(())
    }

    fn append(&self, lines: &[Line]) -> std::io::Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        if lines.is_empty() {
            return Ok(());
        }
        let mut buf = Vec::new();
        for l in lines {
            serde_json::to_writer(&mut buf, l).map_err(std::io::Error::other)?;
            buf.push(b'\n');
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        f.write_all(&buf)?;
        self.inner.lock().expect("term store lock").lines += lines.len();
        Ok(())
    }

    fn too_long(&self) -> bool {
        let g = self.inner.lock().expect("term store lock");
        let held: usize = g.rules.values().map(|r| r.keys.len()).sum();
        g.lines > 2 * held + 10_000
    }

    /// Drops keys past their rule's history window and rewrites the journal
    /// with one line per key.
    fn compact(&self, now: DateTime<Utc>) -> std::io::Result<()> {
        let mut g = self.inner.lock().expect("term store lock");
        for r in g.rules.values_mut() {
            let floor = (now - Duration::days(i64::from(r.history_days.max(1)))).timestamp();
            r.keys.retain(|_, s| s.last > floor);
        }
        g.rules.retain(|_, r| !r.keys.is_empty());
        let Some(path) = &self.path else {
            return Ok(());
        };
        let mut buf = Vec::new();
        let mut n = 0;
        for (rule, r) in &g.rules {
            for (k, s) in &r.keys {
                let l = Line {
                    r: rule.clone(),
                    k: Some(*k),
                    f: s.first,
                    l: s.last,
                    h: r.history_days,
                };
                serde_json::to_writer(&mut buf, &l).map_err(std::io::Error::other)?;
                buf.push(b'\n');
                n += 1;
            }
        }
        let tmp = path.with_extension("jsonl.tmp");
        std::fs::write(&tmp, &buf)?;
        std::fs::rename(&tmp, path)?;
        g.lines = n;
        Ok(())
    }
}
