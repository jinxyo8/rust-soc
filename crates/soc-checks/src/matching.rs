//! Which HIDS agent runs on which instance.
//!
//! The cloud instance id an agent reports maps it, or an analyst's word
//! where it reports none ([`Confirmation`]). A hostname or an address is a
//! hint: they are reused, so a hint makes an instance unknown, never covered
//! and never missing. A network card and a private address that both agree,
//! one to one, make a *likely* match: worth telling apart, and still not
//! proof. The same goes for claims that contradict each other.

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::model::*;

/// What ties an agent to an instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum By {
    /// The agent reports the instance's cloud id.
    CloudId,
    /// An analyst said so.
    Confirmed,
    Mac,
    Address,
    Hostname,
}

/// An analyst's word that an agent which reports no cloud id runs on an
/// instance. It stands in for the id until it expires or either side
/// changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Confirmation {
    pub connector: String,
    pub agent_id: String,
    pub at: DateTime<Utc>,
    pub by: String,
    pub reason: String,
    pub expires_at: DateTime<Utc>,
    /// The agent's hostname and the instance's name at that time.
    pub hostname: Option<String>,
    pub name: Option<String>,
    /// Addresses and cards both sides had.
    pub shared: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<Ended>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ended {
    pub at: DateTime<Utc>,
    pub why: EndedWhy,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndedWhy {
    Expired,
    /// The agent or the instance no longer looks as it did.
    Changed,
    /// The agent reports a cloud id now, which decides.
    AgentGivesId,
    Withdrawn,
}

impl Confirmation {
    pub fn active(&self) -> bool {
        self.ended.is_none()
    }

    /// Whether both sides still look as they did.
    fn holds(&self, i: &Instance, a: &Agent) -> bool {
        self.hostname == a.hostname && self.name == i.name && self.shared.is_subset(&shared(i, a))
    }
}

/// Private addresses and network cards both have; public addresses, which a
/// restart may change, only when there is nothing else.
pub fn shared(i: &Instance, a: &Agent) -> BTreeSet<String> {
    let private = i.private_addresses.intersection(&a.addresses);
    let lasting = private.chain(i.macs.intersection(&a.macs));
    let out: BTreeSet<String> = lasting.cloned().collect();
    if out.is_empty() {
        return &i.public_addresses & &a.addresses;
    }
    out
}

/// What ties `a` to `i` besides a cloud id.
fn evidence(i: &Instance, a: &Agent) -> Vec<By> {
    let mut out = Vec::new();
    if !i.macs.is_disjoint(&a.macs) {
        out.push(By::Mac);
    }
    if !i.private_addresses.is_disjoint(&a.addresses)
        || !i.public_addresses.is_disjoint(&a.addresses)
    {
        out.push(By::Address);
    }
    let low = |s: &Option<String>| s.as_ref().map(|s| s.to_lowercase());
    if i.name.is_some() && low(&i.name) == low(&a.hostname) {
        out.push(By::Hostname);
    }
    out
}

/// The identities analysts gave to agents, by connector and agent id.
pub type Confirmed = BTreeMap<String, BTreeMap<String, CloudIdentity>>;

/// Ends the confirmations that no longer hold and gives those that do.
pub fn confirmed<'a>(
    pairs: impl Iterator<Item = (&'a Instance, bool, &'a mut Confirmation)>,
    snapshots: &BTreeMap<String, Snapshot>,
    now: DateTime<Utc>,
) -> Confirmed {
    let mut out = Confirmed::new();
    let pairs: Vec<_> = pairs.filter(|(_, _, c)| c.active()).collect();
    if pairs.is_empty() {
        return out;
    }
    let mut listed: BTreeMap<(&str, &str), Vec<&Agent>> = BTreeMap::new();
    for (connector, a) in agents(snapshots) {
        listed.entry((connector, &a.agent_id)).or_default().push(a);
    }
    for (i, present, c) in pairs {
        let entries = listed
            .get(&(c.connector.as_str(), c.agent_id.as_str()))
            .map_or(&[][..], Vec::as_slice);
        let why = if now >= c.expires_at {
            EndedWhy::Expired
        } else if entries.iter().any(|a| a.cloud.is_some()) {
            EndedWhy::AgentGivesId
        } else {
            match entries {
                [a] if !c.holds(i, a) => EndedWhy::Changed,
                [_] if present => {
                    out.entry(c.connector.clone()).or_default().insert(
                        c.agent_id.clone(),
                        CloudIdentity {
                            provider: Some(i.provider),
                            account: Some(i.account.clone()),
                            location: Some(i.location.clone()),
                            instance_id: i.instance_id.clone(),
                        },
                    );
                    continue;
                }
                // Not in this run, or listed twice: nothing to hold it
                // against.
                _ => continue,
            }
        };
        c.ended = Some(Ended {
            at: now,
            why,
            by: None,
        });
    }
    out
}

fn agents(snapshots: &BTreeMap<String, Snapshot>) -> impl Iterator<Item = (&str, &Agent)> {
    snapshots.values().flat_map(|s| {
        let v = match &s.records {
            Records::Agents(v) => v.as_slice(),
            Records::Instances(_) => &[],
        };
        v.iter().map(|a| (s.connector.as_str(), a))
    })
}

/// An agent and the inventory it is in.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Seen<'a> {
    pub connector: &'a str,
    pub agent: &'a Agent,
    /// The instance it reports, or was confirmed to run on.
    cloud: Option<&'a CloudIdentity>,
}

impl Seen<'_> {
    fn id(&self) -> (&str, &str) {
        (self.connector, &self.agent.agent_id)
    }

    /// What ties it to `i`.
    pub fn by(&self, i: &Instance) -> Vec<By> {
        match (&self.agent.cloud, self.cloud) {
            (Some(_), _) => vec![By::CloudId],
            (None, Some(_)) => {
                let mut v = vec![By::Confirmed];
                v.extend(evidence(i, self.agent));
                v
            }
            (None, None) => evidence(i, self.agent),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Match<'a> {
    /// One agent, and nothing contradicts it. The state is the latest of
    /// its entries.
    Agent(Seen<'a>, AgentState),
    /// The claims contradict each other; the code says how.
    Conflict(&'static str, Vec<Seen<'a>>),
    /// One agent has the instance's network card and private address, and
    /// neither has them in common with another.
    Likely(Seen<'a>),
    /// Only a hostname or an address points at an agent.
    Hint(Vec<Seen<'a>>),
    None,
}

/// The agents and instances of one run.
pub struct Agents<'a> {
    /// By claimed instance id.
    claims: BTreeMap<&'a str, Vec<Seen<'a>>>,
    /// Instances one agent id claims, by connector and agent id.
    claimed_by: BTreeMap<(&'a str, &'a str), BTreeSet<&'a str>>,
    /// Agents that claim no instance.
    by_name: BTreeMap<String, Vec<Seen<'a>>>,
    by_address: BTreeMap<&'a str, Vec<Seen<'a>>>,
    by_mac: BTreeMap<&'a str, Vec<Seen<'a>>>,
    /// Agents that claim an instance, by their network cards.
    claims_by_mac: BTreeMap<&'a str, Vec<Seen<'a>>>,
    /// How often an agent id is listed.
    listed: BTreeMap<(&'a str, &'a str), usize>,
    /// The scope of each instance that has an id, and the scopes and ids of
    /// those that have a network card.
    ids: BTreeMap<&'a str, Vec<&'a str>>,
    confirmed: &'a Confirmed,
    cards: BTreeMap<&'a str, BTreeSet<(&'a str, &'a str)>>,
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
    pub fn new(snapshots: &'a BTreeMap<String, Snapshot>, confirmed: &'a Confirmed) -> Self {
        let mut me = Self {
            claims: BTreeMap::new(),
            claimed_by: BTreeMap::new(),
            by_name: BTreeMap::new(),
            by_address: BTreeMap::new(),
            by_mac: BTreeMap::new(),
            claims_by_mac: BTreeMap::new(),
            listed: BTreeMap::new(),
            ids: BTreeMap::new(),
            confirmed,
            cards: BTreeMap::new(),
        };
        for s in snapshots.values() {
            if let Records::Instances(v) = &s.records {
                for i in v {
                    me.ids.entry(&i.instance_id).or_default().push(&s.scope);
                    for m in &i.macs {
                        let has = me.cards.entry(m).or_default();
                        has.insert((&s.scope, &i.instance_id));
                    }
                }
            }
        }
        for (connector, agent) in agents(snapshots) {
            let cloud = me.cloud(connector, agent);
            let seen = Seen {
                connector,
                agent,
                cloud,
            };
            *me.listed.entry((connector, &agent.agent_id)).or_default() += 1;
            if let Some(c) = seen.cloud {
                me.claims.entry(&c.instance_id).or_default().push(seen);
                me.claimed_by
                    .entry((connector, &agent.agent_id))
                    .or_default()
                    .insert(&c.instance_id);
                for m in &agent.macs {
                    me.claims_by_mac.entry(m).or_default().push(seen);
                }
                continue;
            }
            if let Some(h) = &agent.hostname {
                me.by_name.entry(h.to_lowercase()).or_default().push(seen);
            }
            for a in &agent.addresses {
                me.by_address.entry(a).or_default().push(seen);
            }
            for m in &agent.macs {
                me.by_mac.entry(m).or_default().push(seen);
            }
        }
        me
    }

    /// The instance `a` reports or was confirmed to run on.
    pub fn cloud(&self, connector: &str, a: &'a Agent) -> Option<&'a CloudIdentity> {
        let said = || self.confirmed.get(connector)?.get(&a.agent_id);
        a.cloud.as_ref().or_else(said)
    }

    /// The other cloud scopes with an instance that has the id or a network
    /// card of one in `cloud`. What matches there depends on them too.
    pub fn sharing(&self, cloud: &Snapshot) -> BTreeSet<&'a str> {
        let Records::Instances(v) = &cloud.records else {
            return BTreeSet::new();
        };
        let ids = v.iter().filter_map(|i| self.ids.get(&*i.instance_id));
        let macs = v.iter().flat_map(|i| &i.macs);
        let cards = macs.filter_map(|m| self.cards.get(&**m));
        ids.flatten()
            .chain(cards.flatten().map(|(scope, _)| scope))
            .copied()
            .filter(|scope| *scope != cloud.scope)
            .collect()
    }

    /// The agent of `i`.
    pub fn of(&self, i: &Instance) -> Match<'a> {
        let Some(claims) = self.claims.get(i.instance_id.as_str()) else {
            return self.unclaimed(i);
        };
        // Another instance of this run has the same id, so a claim must also
        // name the account.
        let ambiguous = self
            .ids
            .get(i.instance_id.as_str())
            .is_some_and(|v| v.len() > 1);
        for s in claims {
            let c = s.cloud.expect("a claim names an instance");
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
            if self.claimed_by[&s.id()].len() > 1 {
                return Match::Conflict("agent_id_reused", claims.clone());
            }
        }
        if claims.iter().any(|s| s.id() != claims[0].id()) {
            return Match::Conflict("several_agents", claims.clone());
        }
        // One agent listed more than once: its latest heartbeat counts. Two
        // entries as recent that say different things say nothing.
        let latest = claims.iter().map(|s| s.agent.heartbeat).max().flatten();
        let mut newest = claims.iter().filter(|s| s.agent.heartbeat == latest);
        let one = *newest.next().expect("one has the latest");
        let state = if newest.any(|s| s.agent.state != one.agent.state) {
            AgentState::Unknown
        } else {
            one.agent.state
        };
        Match::Agent(one, state)
    }

    fn unclaimed(&self, i: &Instance) -> Match<'a> {
        // An agent on this instance's card that names another instance: a
        // copied machine that kept the old id. This one is not without.
        let elsewhere = pick(i.macs.iter().filter_map(|m| self.claims_by_mac.get(&**m)));
        if !elsewhere.is_empty() {
            return Match::Conflict("identity_disagrees", elsewhere);
        }
        let on_card = pick(i.macs.iter().filter_map(|m| self.by_mac.get(&**m)));
        if let [s] = on_card[..]
            && self.listed[&s.id()] == 1
            && !i.private_addresses.is_disjoint(&s.agent.addresses)
            && s.agent
                .macs
                .iter()
                .filter_map(|m| self.cards.get(&**m))
                .all(|on| on.iter().all(|(_, id)| *id == i.instance_id))
        {
            return Match::Likely(s);
        }
        let name = i.name.as_ref().map(|n| n.to_lowercase());
        let named = name.and_then(|n| self.by_name.get(&n));
        let addressed = i
            .private_addresses
            .iter()
            .chain(&i.public_addresses)
            .filter_map(|a| self.by_address.get(&**a));
        let hints = pick([&on_card].into_iter().chain(named).chain(addressed));
        if hints.is_empty() {
            Match::None
        } else {
            Match::Hint(hints)
        }
    }
}

/// Each agent once.
fn pick<'a: 'b, 'b>(lists: impl Iterator<Item = &'b Vec<Seen<'a>>>) -> Vec<Seen<'a>> {
    let mut out: Vec<Seen<'a>> = Vec::new();
    for s in lists.flatten() {
        if !out.contains(s) {
            out.push(*s);
        }
    }
    out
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
