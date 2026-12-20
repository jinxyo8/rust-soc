//! The agents rust-soc has seen (ADR 0047): declared or not, where, as
//! whom, and when first and last. The tagger fills it as events pass
//! through the pipeline; the server saves it to `agents_seen.json` in the
//! data folder once a minute when it changed, and the API serves it next to
//! the declared agents.

use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use soc_lists::agents::AgentKind;

/// Agents kept; when full, the one seen least recently goes.
pub const MAX_AGENTS: usize = 10_000;
/// Hosts, users and programs kept per agent.
pub const MAX_VALUES: usize = 50;

/// One agent as seen in events.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SeenAgent {
    pub agent_id: String,
    pub kind: AgentKind,
    /// True when it matched a row of the `agents` list when last seen.
    pub declared: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub product: Option<String>,
    #[serde(default)]
    pub programs: BTreeSet<String>,
    #[serde(default)]
    pub hosts: BTreeSet<String>,
    #[serde(default)]
    pub users: BTreeSet<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    /// Program starts that were this agent.
    #[serde(default)]
    pub starts: u64,
}

/// What one sighting adds.
#[derive(Debug, Clone, Default)]
pub struct Sighting<'a> {
    pub program: Option<&'a str>,
    pub product: Option<&'a str>,
    pub host: Option<&'a str>,
    pub user: Option<&'a str>,
    pub start: bool,
}

#[derive(Default)]
struct Inner {
    agents: HashMap<String, SeenAgent>,
    dirty: bool,
}

/// The seen agents, shared by the tagger, the server and the API.
pub struct Directory {
    path: Option<PathBuf>,
    inner: Mutex<Inner>,
}

fn add(set: &mut BTreeSet<String>, v: Option<&str>) {
    if let Some(v) = v.map(str::trim).filter(|v| !v.is_empty())
        && set.len() < MAX_VALUES
    {
        set.insert(v.to_string());
    }
}

impl Directory {
    /// Reads `path` when it exists; a file that does not read is set aside
    /// with a warning, so a damaged file costs the sightings, not a start.
    pub fn open(path: Option<&Path>) -> Directory {
        let mut inner = Inner::default();
        if let Some(p) = path
            && let Ok(text) = std::fs::read_to_string(p)
        {
            match serde_json::from_str::<Vec<SeenAgent>>(&text) {
                Ok(list) => {
                    inner.agents = list.into_iter().map(|a| (a.agent_id.clone(), a)).collect();
                }
                Err(e) => {
                    tracing::warn!(file = %p.display(), error = %e, "seen agents file unreadable; starting empty")
                }
            }
        }
        Directory {
            path: path.map(Path::to_path_buf),
            inner: Mutex::new(inner),
        }
    }

    pub fn in_memory() -> Directory {
        Directory::open(None)
    }

    /// Notes that `agent_id` did something at `time`.
    pub fn saw(
        &self,
        agent_id: &str,
        kind: AgentKind,
        declared: bool,
        time: DateTime<Utc>,
        s: Sighting<'_>,
    ) {
        let mut g = self.inner.lock().expect("agents lock");
        if !g.agents.contains_key(agent_id) && g.agents.len() >= MAX_AGENTS {
            let oldest = g
                .agents
                .values()
                .min_by_key(|a| a.last_seen)
                .map(|a| a.agent_id.clone());
            if let Some(o) = oldest {
                g.agents.remove(&o);
            }
        }
        let a = g
            .agents
            .entry(agent_id.to_string())
            .or_insert_with(|| SeenAgent {
                agent_id: agent_id.to_string(),
                kind,
                declared,
                product: None,
                programs: BTreeSet::new(),
                hosts: BTreeSet::new(),
                users: BTreeSet::new(),
                first_seen: time,
                last_seen: time,
                starts: 0,
            });
        a.kind = kind;
        if time >= a.last_seen {
            a.declared = declared;
            a.last_seen = time;
        }
        a.first_seen = a.first_seen.min(time);
        if a.product.is_none() {
            a.product = s.product.map(str::to_string);
        }
        add(&mut a.programs, s.program);
        add(&mut a.hosts, s.host.map(str::to_lowercase).as_deref());
        add(&mut a.users, s.user);
        if s.start {
            a.starts += 1;
        }
        g.dirty = true;
    }

    /// Every seen agent, most recently seen first.
    pub fn list(&self) -> Vec<SeenAgent> {
        let g = self.inner.lock().expect("agents lock");
        let mut v: Vec<SeenAgent> = g.agents.values().cloned().collect();
        v.sort_by(|a, b| {
            b.last_seen
                .cmp(&a.last_seen)
                .then(a.agent_id.cmp(&b.agent_id))
        });
        v
    }

    pub fn get(&self, agent_id: &str) -> Option<SeenAgent> {
        self.inner
            .lock()
            .expect("agents lock")
            .agents
            .get(agent_id)
            .cloned()
    }

    /// Writes the file when something changed (a temporary file, then a
    /// rename, so a crash leaves the old one).
    pub fn save(&self) -> std::io::Result<bool> {
        let Some(path) = &self.path else {
            return Ok(false);
        };
        let list = {
            let mut g = self.inner.lock().expect("agents lock");
            if !g.dirty {
                return Ok(false);
            }
            g.dirty = false;
            let mut v: Vec<SeenAgent> = g.agents.values().cloned().collect();
            v.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
            v
        };
        let tmp = path.with_extension("json.tmp");
        let r = std::fs::write(
            &tmp,
            serde_json::to_vec_pretty(&list).expect("agents serialize"),
        )
        .and_then(|()| std::fs::rename(&tmp, path));
        if r.is_err() {
            self.inner.lock().expect("agents lock").dirty = true;
        }
        r.map(|()| true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sightings_merge_and_persist() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("agents_seen.json");
        let d = Directory::open(Some(&path));
        let t0 = Utc::now() - chrono::Duration::hours(2);
        let t1 = Utc::now();
        let s = |host| Sighting {
            program: Some("claude"),
            product: Some("Claude Code"),
            host: Some(host),
            user: Some("alice"),
            start: true,
        };
        d.saw(
            "claude:alice@web01",
            AgentKind::CodingCli,
            false,
            t1,
            s("WEB01"),
        );
        // An older event (late logs) moves first_seen back, not last_seen.
        d.saw(
            "claude:alice@web01",
            AgentKind::CodingCli,
            true,
            t0,
            s("web02"),
        );
        let a = d.get("claude:alice@web01").unwrap();
        assert_eq!((a.first_seen, a.last_seen, a.starts), (t0, t1, 2));
        assert!(!a.declared, "the newest sighting decides");
        assert_eq!(a.hosts.iter().collect::<Vec<_>>(), ["web01", "web02"]);
        assert!(d.save().unwrap());
        assert!(!d.save().unwrap(), "nothing changed");
        let again = Directory::open(Some(&path));
        assert_eq!(again.list(), d.list());
        // A damaged file starts empty.
        std::fs::write(&path, "{").unwrap();
        assert!(Directory::open(Some(&path)).list().is_empty());
    }
}
