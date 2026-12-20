//! What the tagger remembers between events (ADR 0047): which processes
//! belong to which agent, and which name an address was last looked up
//! by. Both are bounded and forget the least recently used entries first.

use std::collections::HashMap;
use std::sync::Arc;

use soc_lists::agents::AgentKind;

/// Processes remembered, over all hosts.
pub const MAX_PROCESSES: usize = 200_000;
/// Addresses remembered with their name.
pub const MAX_NAMES: usize = 100_000;
/// How long an address keeps its name, in seconds.
pub const NAME_TTL_SECS: i64 = 6 * 3600;

/// The agent a process belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRef {
    pub agent_id: String,
    pub kind: AgentKind,
    pub declared: bool,
    pub program: Option<String>,
}

#[derive(Debug, Clone)]
pub struct Proc {
    pub agent: Arc<AgentRef>,
    /// True for the agent's own process, false for one it started.
    pub own: bool,
    pub image: Option<String>,
    last: i64,
}

/// Processes of agents and their descendants, by host and process id.
#[derive(Debug, Default)]
pub struct ProcessTable {
    procs: HashMap<(String, String), Proc>,
    /// Entries per host, so events from hosts with no agent are not read.
    hosts: HashMap<String, usize>,
}

fn key(host: &str, pid: &str) -> (String, String) {
    (host.trim().to_lowercase(), pid.trim().to_string())
}

impl ProcessTable {
    pub fn get(&mut self, host: &str, pid: &str, now: i64) -> Option<Proc> {
        let p = self.procs.get_mut(&key(host, pid))?;
        p.last = p.last.max(now);
        Some(p.clone())
    }

    pub fn has_host(&self, host: &str) -> bool {
        self.hosts.contains_key(&host.trim().to_lowercase())
    }

    pub fn insert(
        &mut self,
        host: &str,
        pid: &str,
        agent: Arc<AgentRef>,
        own: bool,
        image: Option<String>,
        now: i64,
    ) {
        let k = key(host, pid);
        if !self.procs.contains_key(&k) {
            *self.hosts.entry(k.0.clone()).or_default() += 1;
        }
        self.procs.insert(
            k,
            Proc {
                agent,
                own,
                image,
                last: now,
            },
        );
        if self.procs.len() > MAX_PROCESSES {
            self.shrink();
        }
    }

    /// A program start that is not an agent's: the process id now belongs
    /// to something else.
    pub fn forget(&mut self, host: &str, pid: &str) {
        let k = key(host, pid);
        if self.procs.remove(&k).is_some()
            && let Some(n) = self.hosts.get_mut(&k.0)
        {
            *n -= 1;
            if *n == 0 {
                self.hosts.remove(&k.0);
            }
        }
    }

    pub fn len(&self) -> usize {
        self.procs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.procs.is_empty()
    }

    /// Drops the tenth used least recently.
    fn shrink(&mut self) {
        let mut lasts: Vec<i64> = self.procs.values().map(|p| p.last).collect();
        let cut = lasts.len() / 10;
        let (_, nth, _) = lasts.select_nth_unstable(cut);
        let nth = *nth;
        let old: Vec<(String, String)> = self
            .procs
            .iter()
            .filter(|(_, p)| p.last <= nth)
            .map(|(k, _)| k.clone())
            .collect();
        for (h, p) in old {
            self.forget(&h, &p);
        }
    }
}

/// Address to name, from DNS answers, TLS server names and HTTP hosts.
#[derive(Debug, Default)]
pub struct Names {
    names: HashMap<String, (String, i64)>,
}

impl Names {
    pub fn learn(&mut self, ip: &str, name: &str, now: i64) {
        let (ip, name) = (ip.trim(), name.trim().trim_end_matches('.').to_lowercase());
        if ip.parse::<std::net::IpAddr>().is_err()
            || name.is_empty()
            || name.parse::<std::net::IpAddr>().is_ok()
        {
            return;
        }
        self.names.insert(ip.to_string(), (name, now));
        if self.names.len() > MAX_NAMES {
            let cutoff = now - NAME_TTL_SECS / 2;
            self.names.retain(|_, (_, t)| *t >= cutoff);
            if self.names.len() > MAX_NAMES {
                self.names.clear();
            }
        }
    }

    pub fn name(&self, ip: &str, now: i64) -> Option<String> {
        let (n, t) = self.names.get(ip.trim())?;
        (now - *t <= NAME_TTL_SECS).then(|| n.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent() -> Arc<AgentRef> {
        Arc::new(AgentRef {
            agent_id: "a".into(),
            kind: AgentKind::CodingCli,
            declared: true,
            program: None,
        })
    }

    #[test]
    fn table_is_bounded_and_forgets() {
        let mut t = ProcessTable::default();
        t.insert("H1", "10", agent(), true, None, 0);
        assert!(t.has_host("h1"));
        assert!(t.get("h1", "10", 5).is_some());
        t.forget("h1", "10");
        assert!(!t.has_host("h1"));
        assert!(t.is_empty());
        for i in 0..(MAX_PROCESSES + 1) {
            t.insert("h", &i.to_string(), agent(), false, None, i as i64);
        }
        assert!(t.len() <= MAX_PROCESSES);
        assert!(t.get("h", "0", 0).is_none(), "the oldest went first");
        assert!(t.get("h", &MAX_PROCESSES.to_string(), 0).is_some());
    }

    #[test]
    fn names_expire() {
        let mut n = Names::default();
        n.learn("203.0.113.5", "API.Anthropic.com.", 100);
        n.learn("not-an-ip", "x.example", 100);
        n.learn("203.0.113.6", "203.0.113.7", 100);
        assert_eq!(
            n.name("203.0.113.5", 200).as_deref(),
            Some("api.anthropic.com")
        );
        assert_eq!(n.name("203.0.113.5", 100 + NAME_TTL_SECS + 1), None);
        assert_eq!(n.name("203.0.113.6", 100), None);
    }
}
