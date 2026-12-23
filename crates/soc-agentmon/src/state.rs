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

/// Who said that an address has a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameSource {
    /// A DNS answer.
    Dns,
    /// The program that connected: a TLS server name or an HTTP host is
    /// whatever it cares to write there.
    Client,
}

impl NameSource {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Client => "client",
        }
    }
}

/// Names of one address, with when each was last seen.
#[derive(Debug, Default)]
struct Known {
    /// From DNS answers, the newest last; an address can serve many names.
    dns: Vec<(String, i64)>,
    client: Option<(String, i64)>,
}

/// DNS names kept per address.
const MAX_DNS_NAMES: usize = 8;

/// Address to name, from DNS answers, TLS server names and HTTP hosts.
#[derive(Debug, Default)]
pub struct Names {
    names: HashMap<String, Known>,
}

impl Names {
    pub fn learn(&mut self, ip: &str, name: &str, source: NameSource, now: i64) {
        let (ip, name) = (ip.trim(), name.trim().trim_end_matches('.').to_lowercase());
        if ip.parse::<std::net::IpAddr>().is_err()
            || name.is_empty()
            || name.parse::<std::net::IpAddr>().is_ok()
        {
            return;
        }
        let known = self.names.entry(ip.to_string()).or_default();
        match source {
            NameSource::Dns => {
                known.dns.retain(|(n, _)| *n != name);
                known.dns.push((name, now));
                if known.dns.len() > MAX_DNS_NAMES {
                    known.dns.remove(0);
                }
            }
            NameSource::Client => known.client = Some((name, now)),
        }
        if self.names.len() > MAX_NAMES {
            let cutoff = now - NAME_TTL_SECS / 2;
            self.names
                .retain(|_, k| (k.dns.iter().chain(&k.client)).any(|(_, t)| *t >= cutoff));
            if self.names.len() > MAX_NAMES {
                self.names.clear();
            }
        }
    }

    /// The address's name and who said so. A client's word counts when DNS
    /// gave that name too, which then tells which of the address's names was
    /// meant, or when DNS gave none.
    pub fn name(&self, ip: &str, now: i64) -> Option<(String, NameSource)> {
        let known = self.names.get(ip.trim())?;
        let fresh = |e: &&(String, i64)| now - e.1 <= NAME_TTL_SECS;
        let client = known.client.as_ref().filter(fresh);
        let dns: Vec<_> = known.dns.iter().filter(fresh).collect();
        if let Some(c) = client
            && dns.iter().any(|d| d.0 == c.0)
        {
            return Some((c.0.clone(), NameSource::Dns));
        }
        dns.last()
            .map(|d| (d.0.clone(), NameSource::Dns))
            .or_else(|| client.map(|c| (c.0.clone(), NameSource::Client)))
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
        n.learn("203.0.113.5", "API.Anthropic.com.", NameSource::Dns, 100);
        n.learn("not-an-ip", "x.example", NameSource::Dns, 100);
        n.learn("203.0.113.6", "203.0.113.7", NameSource::Dns, 100);
        assert_eq!(
            n.name("203.0.113.5", 200),
            Some(("api.anthropic.com".into(), NameSource::Dns))
        );
        assert_eq!(n.name("203.0.113.5", 100 + NAME_TTL_SECS + 1), None);
        assert_eq!(n.name("203.0.113.6", 100), None);
    }
    /// A program can write any server name it likes: DNS answers come first,
    /// and a name only the program gave is marked as its own word.
    #[test]
    fn a_client_does_not_rename_an_address() {
        use NameSource::{Client, Dns};
        let ip = "203.0.113.9";
        let mut n = Names::default();
        n.learn(ip, "api.github.com", Client, 100);
        assert_eq!(n.name(ip, 100), Some(("api.github.com".into(), Client)));
        n.learn(ip, "drop.example.net", Dns, 110);
        n.learn(ip, "api.github.com", Client, 120);
        assert_eq!(n.name(ip, 120), Some(("drop.example.net".into(), Dns)));
        // One address, many names: the client says which, if DNS agrees.
        n.learn(ip, "a.example.net", Dns, 130);
        n.learn(ip, "drop.example.net", Client, 140);
        assert_eq!(n.name(ip, 140), Some(("drop.example.net".into(), Dns)));
        for i in 0..20 {
            n.learn(ip, &format!("n{i}.example.net"), Dns, 150);
        }
        assert_eq!(n.names[ip].dns.len(), MAX_DNS_NAMES);
    }
}
