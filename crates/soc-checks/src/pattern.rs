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
/// How often a search may name a group by luck, when nothing is behind it.
const CHANCE: f64 = 0.01;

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

/// Ln of `n!` for each `n` up to `most`.
fn ln_factorials(most: usize) -> Vec<f64> {
    let mut out = vec![0.0; most + 1];
    for n in 1..=most {
        out[n] = out[n - 1] + (n as f64).ln();
    }
    out
}

/// How likely `of` hosts picked blindly from `total`, of which `all` are in a
/// state, hold at least `hits` of these (the hypergeometric tail).
fn by_chance(ln: &[f64], hits: usize, of: usize, all: usize, total: usize) -> f64 {
    let choose = |n: usize, k: usize| ln[n] - ln[k] - ln[n - k];
    let every = choose(total, of);
    (hits.max((of + all).saturating_sub(total))..=of.min(all))
        .map(|k| (choose(all, k) + choose(total - all, of - k) - every).exp())
        .sum()
}

/// Takes a group: its hosts in each state, their number, and what makes them
/// one.
type Each<'a> = &'a mut dyn FnMut(&Tally, usize, &dyn Fn() -> Vec<Trait>);

/// Calls `each` with every group that is looked at.
fn groups(hosts: &[Subject], each: Each) {
    let everyone: Vec<&Subject> = hosts.iter().collect();
    ages(&everyone, None, each);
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
        each(&hits, group.len(), &|| vec![a.clone()]);
        ages(group, Some(a), each);
    }
    for (pair, hits, of) in two.values() {
        each(hits, *of, &|| pair.to_vec());
    }
}

/// The hosts launched since, and until, each time one was; `within` the other
/// condition, if any.
fn ages(group: &[&Subject], within: Option<&Trait>, each: Each) {
    let mut aged: Vec<(DateTime<Utc>, &Subject)> = (group.iter())
        .filter_map(|s| Some((s.launched_at?, *s)))
        .collect();
    aged.sort_by_key(|(t, _)| *t);
    type Limit = fn(DateTime<Utc>) -> Trait;
    for limit in [Trait::LaunchedUntil as Limit, Trait::LaunchedSince as Limit] {
        let mut hits = Tally::default();
        for (n, (t, s)) in aged.iter().enumerate() {
            add(&mut hits, s);
            // Hosts launched at the same moment are in it together, and all
            // of them is no limit.
            if aged.get(n + 1).is_some_and(|(next, _)| next != t) {
                each(&hits, n + 1, &|| {
                    within.iter().copied().cloned().chain([limit(*t)]).collect()
                });
            }
        }
        aged.reverse();
    }
}

/// The largest pattern of each state, if it has one: more hosts, then fewer
/// conditions, then fewer hosts that are fine.
pub(crate) fn patterns(hosts: &[Subject]) -> Vec<Pattern> {
    let mut all = Tally::default();
    hosts.iter().for_each(|h| add(&mut all, h));
    let total = hosts.len();
    let states = all.iter().filter(|n| **n >= LEAST).count();
    if states == 0 {
        return Vec::new();
    }
    // Among thousands of groups one looks striking by luck alone, so what is
    // asked of each grows with their number (Bonferroni).
    let mut tried = 0;
    groups(hosts, &mut |_, of, _| tried += usize::from(of >= LEAST));
    let limit = CHANCE / (tried * states).max(1) as f64;
    let ln = ln_factorials(total);
    let mut best: [Option<Pattern>; STATES.len()] = Default::default();
    groups(hosts, &mut |hits, of, traits| {
        let rest = total - of;
        for (n, &hit) in hits.iter().enumerate() {
            let other = all[n] - hit;
            // `hit / of >= TIMES * other / rest`, without fractions.
            let rare = hit * rest >= TIMES * other * of;
            if hit < LEAST || rest == 0 || hit * 100 < SHARE * of || !rare {
                continue;
            }
            let traits = traits();
            let rank = |hits: usize, traits: usize, of: usize| {
                (hits, usize::MAX - traits, usize::MAX - of)
            };
            let beaten = best[n]
                .as_ref()
                .is_some_and(|b| rank(b.hits, b.traits.len(), b.of) >= rank(hit, traits.len(), of));
            if beaten || by_chance(&ln, hit, of, all[n], total) > limit {
                continue;
            }
            best[n] = Some(Pattern {
                state: STATES[n],
                traits,
                hits: hit,
                of,
                elsewhere_hits: other,
                elsewhere_of: rest,
            });
        }
    });
    best.into_iter().flatten().collect()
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

    /// Where much is wrong at once, some small group is all bad by luck: 13 of
    /// these 600 fleets had a "pattern" before chance was reckoned with.
    #[test]
    fn a_fleet_where_much_is_wrong_has_no_pattern_by_luck() {
        for (n, owners, networks) in [(50, 5, 6), (300, 30, 60), (1000, 80, 200)] {
            let mut d = Dice(n as u64);
            for _ in 0..200 {
                let mut hosts = fleet(&mut d, n);
                for h in &mut hosts {
                    h.owner = Some(format!("team-{}", d.roll(owners)));
                    h.network = Some(format!("net-{}", d.roll(networks)));
                }
                noise(&mut d, &mut hosts, n * 2 / 5);
                assert_eq!(patterns(&hosts), []);
            }
        }
    }

    /// How small a group still counts depends on how much else is wrong.
    #[test]
    fn five_hosts_count_in_a_quiet_fleet_only() {
        let named = |others: usize| {
            let mut d = Dice(9);
            let mut hosts = fleet(&mut d, 50);
            for h in &mut hosts {
                h.network = Some(format!("10.0.{}.0/24", 1 + d.roll(5)));
            }
            for h in &mut hosts[..5] {
                h.network = Some("10.0.0.0/24".into());
                h.state = Bucket::Offline;
            }
            hosts[5..5 + others]
                .iter_mut()
                .for_each(|h| h.state = Bucket::Offline);
            patterns(&hosts).len()
        };
        assert_eq!((named(0), named(2), named(9)), (1, 1, 0));
    }

    #[test]
    fn chance_is_that_of_drawing_blindly() {
        let ln = ln_factorials(60);
        // Five of five aces: 1 in C(52, 5) / C(5, 5).
        let p = by_chance(&ln, 5, 5, 5, 52);
        assert!((p * 2_598_960.0 - 1.0).abs() < 1e-6, "{p}");
        // At least none is certain, also when some must be drawn.
        assert!((by_chance(&ln, 0, 8, 50, 52) - 1.0).abs() < 1e-9);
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
