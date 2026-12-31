//! What the hosts in one bad state have in common (ADR 0050).
//!
//! Tries every owner, network, age and public address, alone and in pairs,
//! and keeps a group when nearly all of it is in one state that is rare
//! elsewhere. It says what coincides and never why.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use serde::Serialize;

use crate::evaluate::Bucket;
use crate::model::Instance;

/// Fewer hosts than this are a coincidence.
const LEAST: usize = 5;
/// Of the group, in percent.
const SHARE: usize = 90;
/// The state must be this many times as rare elsewhere.
const TIMES: usize = 4;

/// The states a pattern can be about, in the order they are listed.
/// `Unknown` is not one: it says that nothing was proven.
const STATES: [Bucket; 5] = [
    Bucket::Missing,
    Bucket::Offline,
    Bucket::Unresolved,
    Bucket::Likely,
    Bucket::InstalledUnknown,
];

/// A condition; a group fulfils all of its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "what", content = "value", rename_all = "snake_case")]
pub enum Trait {
    Owner(String),
    /// The /24 of a private address.
    Network(String),
    PublicAddress(bool),
    /// At this time or later.
    LaunchedSince(DateTime<Utc>),
    /// At this time or earlier.
    LaunchedUntil(DateTime<Utc>),
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Pattern {
    pub state: Bucket,
    pub traits: Vec<Trait>,
    /// In the state, of all that fulfil the conditions.
    pub hits: usize,
    pub of: usize,
    /// The same for the other hosts that need an agent.
    pub elsewhere_hits: usize,
    pub elsewhere_of: usize,
}

/// One host that needs an agent.
pub(crate) struct Subject {
    pub state: Bucket,
    owner: Option<String>,
    network: Option<String>,
    public: bool,
    launched_at: Option<DateTime<Utc>>,
}

impl Subject {
    pub fn new(state: Bucket, i: &Instance, owner: Option<String>) -> Self {
        let v4 = |a: &String| a.parse::<std::net::Ipv4Addr>().ok();
        let network = i.private_addresses.iter().find_map(v4).map(|a| {
            let [a, b, c, _] = a.octets();
            format!("{a}.{b}.{c}.0/24")
        });
        Self {
            state,
            owner,
            network,
            public: !i.public_addresses.is_empty(),
            launched_at: i.launched_at,
        }
    }

    /// Its value for each trait that is not a time.
    fn plain(&self) -> Vec<Trait> {
        (self.owner.iter().cloned().map(Trait::Owner))
            .chain(self.network.iter().cloned().map(Trait::Network))
            .chain([Trait::PublicAddress(self.public)])
            .collect()
    }
}

/// How many are in each of [`STATES`].
type Tally = [usize; STATES.len()];

fn add(t: &mut Tally, s: &Subject) {
    if let Some(n) = STATES.iter().position(|x| *x == s.state) {
        t[n] += 1;
    }
}

struct Search {
    all: Tally,
    total: usize,
    best: [Option<Pattern>; STATES.len()],
}

impl Search {
    /// Keeps the group for each state in which it beats the best so far: more
    /// hosts, then fewer conditions, then fewer hosts that are fine.
    fn offer(&mut self, hits: &Tally, of: usize, traits: impl Fn() -> Vec<Trait>) {
        let rest = self.total - of;
        for (n, &hit) in hits.iter().enumerate() {
            let other = self.all[n] - hit;
            // `hit / of >= TIMES * other / rest`, without fractions.
            let rare = hit * rest >= TIMES * other * of;
            if hit < LEAST || rest == 0 || hit * 100 < SHARE * of || !rare {
                continue;
            }
            let traits = traits();
            let rank = |hits: usize, traits: usize, of: usize| {
                (hits, usize::MAX - traits, usize::MAX - of)
            };
            let beaten = self.best[n]
                .as_ref()
                .is_some_and(|b| rank(b.hits, b.traits.len(), b.of) >= rank(hit, traits.len(), of));
            if !beaten {
                self.best[n] = Some(Pattern {
                    state: STATES[n],
                    traits,
                    hits: hit,
                    of,
                    elsewhere_hits: other,
                    elsewhere_of: rest,
                });
            }
        }
    }

    /// The hosts launched since, and until, each time one was; `within` the
    /// other condition, if any.
    fn ages(&mut self, group: &[&Subject], within: Option<&Trait>) {
        let mut aged: Vec<(DateTime<Utc>, &Subject)> = (group.iter())
            .filter_map(|s| Some((s.launched_at?, *s)))
            .collect();
        aged.sort_by_key(|(t, _)| *t);
        type Limit = fn(DateTime<Utc>) -> Trait;
        for limit in [Trait::LaunchedUntil as Limit, Trait::LaunchedSince as Limit] {
            let mut hits = Tally::default();
            for (n, (t, s)) in aged.iter().enumerate() {
                add(&mut hits, s);
                // Hosts launched at the same moment are in it together, and
                // all of them is no limit.
                if aged.get(n + 1).is_some_and(|(next, _)| next != t) {
                    self.offer(&hits, n + 1, || {
                        within.iter().copied().cloned().chain([limit(*t)]).collect()
                    });
                }
            }
            aged.reverse();
        }
    }
}

/// The largest pattern of each state, if it has one.
pub(crate) fn patterns(hosts: &[Subject]) -> Vec<Pattern> {
    let mut all = Tally::default();
    hosts.iter().for_each(|h| add(&mut all, h));
    let mut s = Search {
        all,
        total: hosts.len(),
        best: Default::default(),
    };
    let everyone: Vec<&Subject> = hosts.iter().collect();
    s.ages(&everyone, None);
    let mut one: BTreeMap<String, (Trait, Vec<&Subject>)> = BTreeMap::new();
    let mut two: BTreeMap<String, ([Trait; 2], Tally, usize)> = BTreeMap::new();
    for h in hosts {
        let plain = h.plain();
        for (n, a) in plain.iter().enumerate() {
            let entry = one.entry(format!("{a:?}"));
            entry.or_insert_with(|| (a.clone(), Vec::new())).1.push(h);
            for b in &plain[n + 1..] {
                let entry = two.entry(format!("{a:?} {b:?}"));
                let (_, hits, of) =
                    entry.or_insert_with(|| ([a.clone(), b.clone()], Tally::default(), 0));
                add(hits, h);
                *of += 1;
            }
        }
    }
    for (a, group) in one.values() {
        let mut hits = Tally::default();
        group.iter().for_each(|h| add(&mut hits, h));
        s.offer(&hits, group.len(), || vec![a.clone()]);
        s.ages(group, Some(a));
    }
    for (pair, hits, of) in two.values() {
        s.offer(hits, *of, || pair.to_vec());
    }
    s.best.into_iter().flatten().collect()
}

#[cfg(test)]
mod tests {
    use chrono::TimeDelta;

    use super::*;

    /// Repeatable numbers below `n`.
    struct Dice(u64);
    impl Dice {
        fn roll(&mut self, n: u64) -> u64 {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (self.0 >> 33) % n
        }
    }

    fn at(days_ago: u64) -> DateTime<Utc> {
        let now: DateTime<Utc> = "2026-12-31T00:00:00Z".parse().unwrap();
        now - TimeDelta::days(days_ago as i64)
    }

    fn fleet(d: &mut Dice, n: usize) -> Vec<Subject> {
        let mut host = || Subject {
            state: Bucket::Healthy,
            owner: Some(format!("team-{}", d.roll(5))),
            network: Some(format!("10.0.{}.0/24", d.roll(6))),
            public: d.roll(3) == 0,
            launched_at: Some(at(5 + d.roll(695))),
        };
        (0..n).map(|_| host()).collect()
    }

    /// Unrelated hosts in a bad state.
    fn noise(d: &mut Dice, hosts: &mut [Subject], n: usize) {
        for _ in 0..n {
            let k = d.roll(hosts.len() as u64) as usize;
            if hosts[k].state == Bucket::Healthy {
                let s = [Bucket::Offline, Bucket::Missing];
                hosts[k].state = s[d.roll(2) as usize];
            }
        }
    }

    fn fulfils(h: &Subject, t: &Trait) -> bool {
        match t {
            Trait::Owner(o) => h.owner.as_ref() == Some(o),
            Trait::Network(n) => h.network.as_ref() == Some(n),
            Trait::PublicAddress(p) => h.public == *p,
            Trait::LaunchedSince(t) => h.launched_at.is_some_and(|l| l >= *t),
            Trait::LaunchedUntil(t) => h.launched_at.is_some_and(|l| l <= *t),
        }
    }

    /// Fleets with one hidden pattern of a random kind and limit.
    #[test]
    fn a_hidden_pattern_is_found_and_its_counts_are_true() {
        let mut d = Dice(7);
        let (mut tried, mut close) = (0, 0);
        for round in 0..300 {
            let mut hosts = fleet(&mut d, 50);
            let state = STATES[(round % 3) as usize];
            let (owner, network) = (d.roll(5), d.roll(6));
            let owner = Trait::Owner(format!("team-{owner}"));
            let network = Trait::Network(format!("10.0.{network}.0/24"));
            let young = Trait::LaunchedSince(at(40 + d.roll(160)));
            let hidden = match round % 5 {
                0 => vec![owner],
                1 => vec![network],
                2 => vec![young],
                3 => vec![Trait::LaunchedUntil(at(450 + d.roll(170)))],
                _ => vec![owner, Trait::PublicAddress(true)],
            };
            let is = |h: &Subject, v: &[Trait]| v.iter().all(|t| fulfils(h, t));
            let mut size = 0;
            for h in hosts.iter_mut().filter(|h| is(h, &hidden)) {
                h.state = state;
                size += 1;
            }
            if size < LEAST {
                continue;
            }
            noise(&mut d, &mut hosts, 3);
            tried += 1;
            let found = patterns(&hosts);
            for p in &found {
                let inside = |h: &&Subject| is(h, &p.traits);
                let hit = |h: &&Subject| h.state == p.state;
                let of = hosts.iter().filter(inside).count();
                let hits = hosts.iter().filter(inside).filter(hit).count();
                let all = hosts.iter().filter(hit).count();
                assert_eq!((p.hits, p.of), (hits, of), "{p:?}");
                let elsewhere = (all - hits, hosts.len() - of);
                assert_eq!((p.elsewhere_hits, p.elsewhere_of), elsewhere, "{p:?}");
            }
            // At least 80 % the same hosts.
            close += usize::from(found.iter().any(|p| {
                let (mut both, mut either) = (0, 0);
                for h in &hosts {
                    let (a, b) = (is(h, &hidden), is(h, &p.traits));
                    both += usize::from(a && b);
                    either += usize::from(a || b);
                }
                p.state == state && both * 10 >= either * 8
            }));
        }
        assert!(tried > 200, "{tried}");
        assert_eq!(close, tried);
    }

    #[test]
    fn unrelated_hosts_are_no_pattern() {
        let mut d = Dice(11);
        let mut wrong = 0;
        for round in 0..600 {
            let mut hosts = fleet(&mut d, 40 + round % 25);
            noise(&mut d, &mut hosts, 4 + round % 12);
            wrong += patterns(&hosts).len();
        }
        assert!(wrong <= 6, "{wrong} of 600");
    }

    #[test]
    fn nothing_proven_and_everybody_are_no_pattern() {
        let mut d = Dice(3);
        for state in [Bucket::Unknown, Bucket::Missing, Bucket::Healthy] {
            let mut hosts = fleet(&mut d, 40);
            hosts.iter_mut().for_each(|h| h.state = state);
            assert_eq!(patterns(&hosts), []);
        }
        assert_eq!(patterns(&[]), []);
    }

    /// The largest inventory a scope may have.
    #[test]
    fn fifty_thousand_hosts_are_no_problem() {
        let mut d = Dice(5);
        let mut hosts = fleet(&mut d, 50_000);
        noise(&mut d, &mut hosts, 5_000);
        let began = std::time::Instant::now();
        patterns(&hosts);
        assert!(began.elapsed().as_secs() < 20, "{:?}", began.elapsed());
    }
}
