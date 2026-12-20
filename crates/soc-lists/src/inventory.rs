//! The asset and identity inventory: two lists with reserved names and
//! known columns (ADR 0033).
//!
//! - `assets`: `host` and/or `ip` (an address or a range), `importance`
//!   (`critical`, `high`, `medium`, `low`; empty is medium), and optional
//!   `owner`, `role` and `silent_after` (`30m`, `24h`, `7d`: how long the
//!   host may send no events before health says so).
//! - `identities`: `user`, `importance`, and optional `owner` and `role`
//!   (`admin`, `service`, ...).
//!
//! They are ordinary lists in every other way: a file in `[[lists]]` or a
//! list made in Settings, audited, usable in `lookup` and `expand`.
//! [`Inventory::context`] answers what the inventory says about an alert's
//! entity: a host by its name (or its short name, before the first dot),
//! an address by the most specific range that holds it, a user by name.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use soc_notify::{EntityContext, Importance};
use soc_schema::cidr::Cidr;

use crate::agents::{self, AGENTS, AgentDecl};
use crate::{List, ListError, Result};

pub const ASSETS: &str = "assets";
pub const IDENTITIES: &str = "identities";

/// Longest `silent_after` accepted.
const MAX_SILENT: Duration = Duration::from_secs(30 * 86_400);

/// `30m`, `24h`, `7d` (whole minutes at least).
pub fn parse_duration(s: &str) -> Option<Duration> {
    let s = s.trim();
    let (n, unit) = s.split_at(s.len().checked_sub(1)?);
    let n: u64 = n.parse().ok()?;
    let secs = match unit {
        "m" => n.checked_mul(60)?,
        "h" => n.checked_mul(3600)?,
        "d" => n.checked_mul(86_400)?,
        _ => return None,
    };
    (secs > 0).then(|| Duration::from_secs(secs))
}

fn col(list_columns: &[String], name: &str) -> Option<usize> {
    list_columns
        .iter()
        .position(|c| c.eq_ignore_ascii_case(name))
}

fn cell(row: &[String], i: Option<usize>) -> Option<&str> {
    i.and_then(|i| row.get(i))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
}

fn bad<T>(msg: String) -> Result<T> {
    Err(ListError::Invalid(msg))
}

/// One asset, as read from the `assets` list.
#[derive(Debug, Clone, PartialEq)]
pub struct Asset {
    pub host: Option<String>,
    pub ip: Option<Cidr>,
    pub importance: Importance,
    pub owner: Option<String>,
    pub role: Option<String>,
    pub silent_after: Option<Duration>,
}

/// One identity, as read from the `identities` list.
#[derive(Debug, Clone, PartialEq)]
pub struct Identity {
    pub user: String,
    pub importance: Importance,
    pub owner: Option<String>,
    pub role: Option<String>,
}

fn importance(row: &[String], i: Option<usize>, n: usize) -> Result<Importance> {
    let text = cell(row, i).unwrap_or("");
    Importance::parse(text).map_or_else(
        || {
            bad(format!(
                "row {n}: importance {text:?} is not critical, high, medium or low"
            ))
        },
        Ok,
    )
}

/// Reads the `assets` list; fails on the first bad row.
pub fn assets(columns: &[String], rows: &[Vec<String>]) -> Result<Vec<Asset>> {
    let (h, ip) = (col(columns, "host"), col(columns, "ip"));
    if h.is_none() && ip.is_none() {
        return bad("the assets list needs a host or an ip column".into());
    }
    let (imp, owner, role, silent) = (
        col(columns, "importance"),
        col(columns, "owner"),
        col(columns, "role"),
        col(columns, "silent_after"),
    );
    rows.iter()
        .enumerate()
        .map(|(i, r)| {
            let n = i + 1;
            let host = cell(r, h).map(str::to_lowercase);
            let ip = match cell(r, ip) {
                Some(t) => {
                    Some(Cidr::parse(t).map_err(|e| ListError::Invalid(format!("row {n}: {e}")))?)
                }
                None => None,
            };
            if host.is_none() && ip.is_none() {
                return bad(format!("row {n} has neither a host nor an ip"));
            }
            let silent_after = match cell(r, silent) {
                Some(t) => match parse_duration(t) {
                    Some(d) if d <= MAX_SILENT => Some(d),
                    _ => {
                        return bad(format!(
                            "row {n}: silent_after {t:?} is not like 30m, 24h or 7d (at most 30d)"
                        ));
                    }
                },
                None => None,
            };
            if silent_after.is_some() && host.is_none() {
                return bad(format!(
                    "row {n}: silent_after needs a host, which is how its events are found"
                ));
            }
            Ok(Asset {
                host,
                ip,
                importance: importance(r, imp, n)?,
                owner: cell(r, owner).map(str::to_string),
                role: cell(r, role).map(str::to_string),
                silent_after,
            })
        })
        .collect()
}

/// Reads the `identities` list; fails on the first bad row.
pub fn identities(columns: &[String], rows: &[Vec<String>]) -> Result<Vec<Identity>> {
    let Some(u) = col(columns, "user") else {
        return bad("the identities list needs a user column".into());
    };
    let (imp, owner, role) = (
        col(columns, "importance"),
        col(columns, "owner"),
        col(columns, "role"),
    );
    rows.iter()
        .enumerate()
        .map(|(i, r)| {
            let n = i + 1;
            let Some(user) = cell(r, Some(u)) else {
                return bad(format!("row {n} has no user"));
            };
            Ok(Identity {
                user: user.to_lowercase(),
                importance: importance(r, imp, n)?,
                owner: cell(r, owner).map(str::to_string),
                role: cell(r, role).map(str::to_string),
            })
        })
        .collect()
}

/// Checks a list that has a reserved name; other lists pass.
pub fn check(name: &str, columns: &[String], rows: &[Vec<String>]) -> Result<()> {
    match name {
        ASSETS => assets(columns, rows).map(|_| ()),
        IDENTITIES => identities(columns, rows).map(|_| ()),
        AGENTS => agents::agents(columns, rows).map(|_| ()),
        _ => Ok(()),
    }
}

/// The inventory, indexed for lookups.
#[derive(Debug, Default)]
pub struct Inventory {
    assets: Vec<Asset>,
    identities: Vec<Identity>,
    hosts: HashMap<String, usize>,
    short_hosts: HashMap<String, usize>,
    /// Ranges, most specific first.
    nets: Vec<(Cidr, usize)>,
    users: HashMap<String, usize>,
    /// Declared agents (ADR 0047), in list order.
    agents: Vec<AgentDecl>,
    agent_ids: HashMap<String, usize>,
}

fn short(host: &str) -> &str {
    host.split('.').next().unwrap_or(host)
}

fn prefix(c: &Cidr) -> u8 {
    match c {
        Cidr::V4(_, l) | Cidr::V6(_, l) => *l,
    }
}

impl Inventory {
    /// From the current lists. Lists are checked when saved, so a list
    /// that does not read here is skipped.
    pub fn from_lists(lists: &BTreeMap<String, Arc<List>>) -> Inventory {
        let mut inv = Inventory::default();
        if let Some(l) = lists.get(ASSETS)
            && let Ok(a) = assets(&l.columns, &l.rows)
        {
            inv.assets = a;
        }
        if let Some(l) = lists.get(IDENTITIES)
            && let Ok(i) = identities(&l.columns, &l.rows)
        {
            inv.identities = i;
        }
        if let Some(l) = lists.get(AGENTS)
            && let Ok(a) = agents::agents(&l.columns, &l.rows)
        {
            inv.agents = a;
        }
        for (i, a) in inv.agents.iter().enumerate() {
            inv.agent_ids.entry(a.agent.clone()).or_insert(i);
        }
        for (i, a) in inv.assets.iter().enumerate() {
            if let Some(h) = &a.host {
                inv.hosts.entry(h.clone()).or_insert(i);
                inv.short_hosts.entry(short(h).to_string()).or_insert(i);
            }
            if let Some(c) = a.ip {
                inv.nets.push((c, i));
            }
        }
        // Most specific first; the first row wins among equals.
        inv.nets
            .sort_by_key(|(c, i)| (std::cmp::Reverse(prefix(c)), *i));
        for (i, u) in inv.identities.iter().enumerate() {
            inv.users.entry(u.user.clone()).or_insert(i);
        }
        inv
    }

    pub fn is_empty(&self) -> bool {
        self.assets.is_empty() && self.identities.is_empty() && self.agents.is_empty()
    }

    /// The declared agents, in list order.
    pub fn agents(&self) -> &[AgentDecl] {
        &self.agents
    }

    /// The declared agent with this id.
    pub fn agent(&self, id: &str) -> Option<&AgentDecl> {
        self.agent_ids
            .get(&id.trim().to_lowercase())
            .map(|i| &self.agents[*i])
    }

    fn asset_context(&self, i: usize, name: String) -> EntityContext {
        let a = &self.assets[i];
        EntityContext {
            kind: "asset".into(),
            name,
            importance: a.importance,
            owner: a.owner.clone(),
            role: a.role.clone(),
        }
    }

    /// The asset with this host name: the full name, else the short one.
    pub fn host(&self, name: &str) -> Option<&Asset> {
        self.host_index(name).map(|i| &self.assets[i])
    }

    fn host_index(&self, name: &str) -> Option<usize> {
        let name = name.trim().to_lowercase();
        self.hosts
            .get(&name)
            .or_else(|| self.short_hosts.get(short(&name)))
            .copied()
    }

    /// What the inventory says about an entity (`host:web01`,
    /// `ip:10.1.2.3`, `user:alice`); `None` for other kinds and unknown
    /// entities.
    pub fn context(&self, entity: &str) -> Option<EntityContext> {
        let (kind, value) = entity.split_once(':')?;
        let value = value.trim();
        match kind {
            "host" => {
                let i = self.host_index(value)?;
                let name = self.assets[i].host.clone().unwrap_or_default();
                Some(self.asset_context(i, name))
            }
            "ip" => {
                let (c, i) = self.nets.iter().find(|(c, _)| c.contains(value))?;
                Some(self.asset_context(*i, c.to_string()))
            }
            "user" => {
                let i = *self.users.get(&value.to_lowercase())?;
                let u = &self.identities[i];
                Some(EntityContext {
                    kind: "identity".into(),
                    name: u.user.clone(),
                    importance: u.importance,
                    owner: u.owner.clone(),
                    role: u.role.clone(),
                })
            }
            "agent" => {
                let a = self.agent(value)?;
                Some(EntityContext {
                    kind: "agent".into(),
                    name: a.agent.clone(),
                    importance: a.importance,
                    owner: a.owner.clone(),
                    role: a.kind.map(|k| k.label().to_string()),
                })
            }
            _ => None,
        }
    }

    /// Assets that must keep sending events: (host, importance, how long
    /// they may be quiet).
    pub fn watched(&self) -> Vec<(String, Importance, Duration)> {
        self.assets
            .iter()
            .filter_map(|a| Some((a.host.clone()?, a.importance, a.silent_after?)))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Origin;

    fn list(name: &str, csv: &str) -> (String, Arc<List>) {
        let (columns, rows) = crate::parse_csv(csv).unwrap();
        (
            name.to_string(),
            Arc::new(List {
                name: name.into(),
                description: String::new(),
                columns,
                rows,
                origin: Origin::Api,
                updated: chrono::Utc::now(),
                updated_by: None,
            }),
        )
    }

    #[test]
    fn entities_find_their_records() {
        let lists: BTreeMap<_, _> = [
            list(
                ASSETS,
                "host,ip,importance,owner,role,silent_after\n\
                 db01.corp.example,10.0.5.10,critical,dba,database,1h\n\
                 web01,,high,web,,\n\
                 ,10.0.0.0/8,low,netops,office,\n\
                 ,10.0.5.0/24,medium,dba,db subnet,\n",
            ),
            list(
                IDENTITIES,
                "user,importance,owner,role\nRoot,critical,ops,admin\nci-bot,,platform,service\n",
            ),
        ]
        .into();
        let inv = Inventory::from_lists(&lists);
        let c = inv.context("host:DB01").unwrap();
        assert_eq!(
            (c.name.as_str(), c.importance),
            ("db01.corp.example", Importance::Critical)
        );
        assert_eq!(
            c.text(),
            "db01.corp.example (critical asset, owner dba, role database)"
        );
        assert_eq!(
            inv.context("host:web01.corp.example").unwrap().importance,
            Importance::High
        );
        assert!(inv.context("host:web02").is_none());
        // The most specific range wins; a /32 from a row's own ip first.
        assert_eq!(
            inv.context("ip:10.0.5.10").unwrap().importance,
            Importance::Critical
        );
        assert_eq!(inv.context("ip:10.0.5.11").unwrap().name, "10.0.5.0/24");
        assert_eq!(
            inv.context("ip:10.9.9.9").unwrap().importance,
            Importance::Low
        );
        assert!(inv.context("ip:192.168.1.1").is_none());
        assert!(inv.context("ip:not-an-ip").is_none());
        let u = inv.context("user:root").unwrap();
        assert_eq!(
            (u.kind.as_str(), u.importance),
            ("identity", Importance::Critical)
        );
        assert_eq!(
            inv.context("user:ci-bot").unwrap().importance,
            Importance::Medium
        );
        assert!(inv.context("session:abc").is_none());
        assert_eq!(
            inv.watched(),
            [(
                "db01.corp.example".to_string(),
                Importance::Critical,
                Duration::from_secs(3600)
            )]
        );
    }

    #[test]
    fn agents_have_context() {
        let lists: BTreeMap<_, _> = [list(
            AGENTS,
            "agent,kind,owner,importance,programs\nci-reviewer,coding_cli,platform,high,claude\n",
        )]
        .into();
        let inv = Inventory::from_lists(&lists);
        assert!(!inv.is_empty());
        let c = inv.context("agent:CI-Reviewer").unwrap();
        assert_eq!(
            c.text(),
            "ci-reviewer (high agent, owner platform, role coding_cli)"
        );
        assert!(inv.context("agent:claude:bob@web01").is_none());
        assert_eq!(inv.agents().len(), 1);
        // A bad agents list is refused like the others.
        let (c, r) = crate::parse_csv("agent,kind\nx,robot\n").unwrap();
        assert!(check(AGENTS, &c, &r).is_err());
    }

    #[test]
    fn bad_inventory_rows_are_refused() {
        for (name, csv, needle) in [
            (ASSETS, "owner\nx\n", "host or an ip"),
            (ASSETS, "host,importance\nweb01,urgent\n", "not critical"),
            (ASSETS, "host,ip,owner\n,,x\n", "neither"),
            (ASSETS, "host,ip\nweb01,10.0.0.0/33\n", "at most 32"),
            (ASSETS, "host,silent_after\nweb01,soon\n", "like 30m"),
            (ASSETS, "host,silent_after\nweb01,90d\n", "at most 30d"),
            (ASSETS, "ip,silent_after\n10.0.0.1,1h\n", "needs a host"),
            (IDENTITIES, "name\nx\n", "user column"),
            (IDENTITIES, "user,importance\n,high\n", "no user"),
        ] {
            let (c, r) = crate::parse_csv(csv).unwrap();
            let e = check(name, &c, &r).unwrap_err().to_string();
            assert!(e.contains(needle), "{csv}: {e}");
        }
        let (c, r) = crate::parse_csv("anything\nx\n").unwrap();
        check("other", &c, &r).unwrap();
        assert_eq!(parse_duration("90m"), Some(Duration::from_secs(5400)));
        assert_eq!(parse_duration("0h"), None);
        assert_eq!(parse_duration(""), None);
    }
}
