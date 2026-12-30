//! Which HIDS agent runs on which instance.
//!
//! Only the cloud instance id an agent reports maps it. A hostname or an
//! address is a hint: they are reused, so a hint makes an instance unknown,
//! never covered and never missing. The same goes for claims that
//! contradict each other.

use std::collections::{BTreeMap, BTreeSet};

use crate::model::*;

/// An agent and the inventory it is in.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Seen<'a> {
    pub connector: &'a str,
    pub agent: &'a Agent,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Match<'a> {
    /// One agent, and nothing contradicts it.
    Agent(Agent, &'a str),
    /// The claims contradict each other; the code says how.
    Conflict(&'static str, Vec<Seen<'a>>),
    /// Only a hostname or an address points at an agent.
    Hint(Vec<Seen<'a>>),
    None,
}

/// The agents of one run.
pub struct Agents<'a> {
    /// By claimed instance id.
    claims: BTreeMap<&'a str, Vec<Seen<'a>>>,
    /// Instances one agent id claims, by connector and agent id.
    claimed_by: BTreeMap<(&'a str, &'a str), BTreeSet<&'a str>>,
    by_name: BTreeMap<String, Vec<Seen<'a>>>,
    by_address: BTreeMap<&'a str, Vec<Seen<'a>>>,
}

/// Whether two names of a place agree. Inventories may name a zone where
/// the scope is its region (`us-east-1a`), or the other way round.
fn same_place(a: &str, b: &str) -> bool {
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    long.strip_prefix(short).is_some_and(|rest| {
        rest.is_empty()
            || rest.trim_start_matches('-').len() == 1
                && rest.ends_with(|c: char| c.is_alphabetic())
    })
}

impl<'a> Agents<'a> {
    pub fn new(inventories: impl IntoIterator<Item = (&'a str, &'a [Agent])>) -> Self {
        let mut me = Self {
            claims: BTreeMap::new(),
            claimed_by: BTreeMap::new(),
            by_name: BTreeMap::new(),
            by_address: BTreeMap::new(),
        };
        for (connector, agents) in inventories {
            for agent in agents {
                let seen = Seen { connector, agent };
                if let Some(c) = &agent.cloud {
                    me.claims.entry(&c.instance_id).or_default().push(seen);
                    me.claimed_by
                        .entry((connector, &agent.agent_id))
                        .or_default()
                        .insert(&c.instance_id);
                    continue;
                }
                if let Some(h) = &agent.hostname {
                    me.by_name.entry(h.to_lowercase()).or_default().push(seen);
                }
                for a in &agent.addresses {
                    me.by_address.entry(a).or_default().push(seen);
                }
            }
        }
        me
    }

    /// The agent of `i`. `ambiguous` says that another instance of this run
    /// has the same id, so a claim must also name the account.
    pub fn of(&self, i: &Instance, ambiguous: bool) -> Match<'a> {
        let Some(claims) = self.claims.get(i.instance_id.as_str()) else {
            return self.hints(i);
        };
        for s in claims {
            let c = s.agent.cloud.as_ref().expect("a claim names an instance");
            let disagrees = c.provider.is_some_and(|p| p != i.provider)
                || c.account.as_ref().is_some_and(|a| a != &i.account)
                || c.location
                    .as_ref()
                    .is_some_and(|l| !same_place(l, &i.location));
            if disagrees {
                return Match::Conflict("identity_disagrees", claims.clone());
            }
            if ambiguous && c.account.is_none() {
                return Match::Conflict("identity_ambiguous", claims.clone());
            }
            if self.claimed_by[&(s.connector, s.agent.agent_id.as_str())].len() > 1 {
                return Match::Conflict("agent_id_reused", claims.clone());
            }
        }
        let first = claims[0];
        if claims
            .iter()
            .any(|s| (s.connector, &s.agent.agent_id) != (first.connector, &first.agent.agent_id))
        {
            return Match::Conflict("several_agents", claims.clone());
        }
        // One agent listed more than once: its latest heartbeat counts. Two
        // entries as recent that say different things say nothing.
        let latest = claims.iter().map(|s| s.agent.heartbeat).max().flatten();
        let mut states = claims
            .iter()
            .filter(|s| s.agent.heartbeat == latest)
            .map(|s| s.agent);
        let mut agent = states.next().expect("one has the latest").clone();
        if states.any(|a| a.state != agent.state) {
            agent.state = AgentState::Unknown;
        }
        Match::Agent(agent, first.connector)
    }

    fn hints(&self, i: &Instance) -> Match<'a> {
        let mut out: Vec<Seen<'a>> = Vec::new();
        let named = i
            .name
            .as_ref()
            .and_then(|n| self.by_name.get(&n.to_lowercase()));
        let addressed = i
            .private_addresses
            .iter()
            .chain(&i.public_addresses)
            .filter_map(|a| self.by_address.get(a.as_str()));
        for s in named.into_iter().chain(addressed).flatten() {
            if !out.contains(s) {
                out.push(*s);
            }
        }
        if out.is_empty() {
            Match::None
        } else {
            Match::Hint(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn places_agree_across_zone_and_region_only() {
        assert!(same_place("us-east-1", "us-east-1"));
        assert!(same_place("us-east-1a", "us-east-1"));
        assert!(same_place("us-central1", "us-central1-b"));
        assert!(!same_place("us-east-1", "us-east-10"));
        assert!(!same_place("us-east-1", "us-east-2"));
        assert!(!same_place("us", "us-east-1"));
    }
}
