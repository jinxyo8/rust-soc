//! Connectors that read made-up inventories from a JSON file: for the
//! offline first run, development and acceptance. The file is read again on
//! every request, so a test can change what "the provider" says between
//! runs without restarting the server.
//!
//! ```json
//! {"pages": [
//!   {"records": [{"instance_id": "i-1", "state": "running", "launched_at": "-240h", ...}]},
//!   {"error": "unreachable"}
//! ]}
//! ```
//!
//! Times are RFC 3339 or relative to now (`-240h`, `-30m`, `-5s`, `-2d`), so
//! a fixture does not go stale. `delay_ms` holds an answer back.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Deserialize;

use crate::connector::{Connector, ErrorKind, Page, ReadError};
use crate::model::*;

#[derive(Debug, Deserialize)]
struct File {
    /// Free text for people.
    #[serde(default, rename = "note")]
    _note: Option<String>,
    pages: Vec<FilePage>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FilePage {
    #[serde(default)]
    records: Vec<serde_json::Value>,
    /// Fail this page instead: an [`ErrorKind`] name.
    #[serde(default)]
    error: Option<ErrorKind>,
    #[serde(default)]
    delay_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileInstance {
    instance_id: String,
    #[serde(default)]
    name: Option<String>,
    state: InstanceState,
    #[serde(default)]
    launched_at: Option<String>,
    #[serde(default = "OsEvidence::unknown")]
    os: OsEvidence,
    #[serde(default)]
    private_addresses: BTreeSet<String>,
    #[serde(default)]
    public_addresses: BTreeSet<String>,
    #[serde(default)]
    macs: BTreeSet<String>,
    #[serde(default)]
    tags: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileAgent {
    agent_id: String,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    addresses: BTreeSet<String>,
    #[serde(default)]
    macs: BTreeSet<String>,
    #[serde(default)]
    cloud: Option<CloudIdentity>,
    state: AgentState,
    #[serde(default)]
    heartbeat: Option<String>,
}

fn time(s: &str, now: DateTime<Utc>) -> Option<DateTime<Utc>> {
    let Some(ago) = s.strip_prefix('-') else {
        return DateTime::parse_from_rfc3339(s)
            .ok()
            .map(|t| t.with_timezone(&Utc));
    };
    let (n, unit) = ago.split_at_checked(ago.len().checked_sub(1)?)?;
    let n: i64 = n.parse().ok()?;
    let d = match unit {
        "s" => chrono::TimeDelta::try_seconds(n),
        "m" => chrono::TimeDelta::try_minutes(n),
        "h" => chrono::TimeDelta::try_hours(n),
        "d" => chrono::TimeDelta::try_days(n),
        _ => None,
    }?;
    now.checked_sub_signed(d)
}

pub struct Fixture {
    scope: ScopeInfo,
    provider: Option<Provider>,
    file: PathBuf,
}

impl Fixture {
    pub fn cloud(
        id: &str,
        provider: Provider,
        account: &str,
        location: &str,
        file: PathBuf,
    ) -> Self {
        Self {
            scope: ScopeInfo {
                id: cloud_scope(provider, account, location),
                connector: id.into(),
                kind: ScopeKind::Cloud,
                account: account.into(),
                location: location.into(),
                operations: vec!["read a local fixture file".into()],
                fields: INSTANCE_FIELDS.to_vec(),
                synthetic: true,
                covers: Vec::new(),
            },
            provider: Some(provider),
            file,
        }
    }

    pub fn hids(id: &str, group: &str, covers: Vec<String>, file: PathBuf) -> Self {
        Self {
            scope: ScopeInfo {
                id: format!("hids/{id}/{group}"),
                connector: id.into(),
                kind: ScopeKind::Hids,
                account: id.into(),
                location: group.into(),
                operations: vec!["read a local fixture file".into()],
                fields: AGENT_FIELDS.to_vec(),
                synthetic: true,
                covers,
            },
            provider: None,
            file,
        }
    }

    fn records(&self, raw: Vec<serde_json::Value>) -> Result<Records, serde_json::Error> {
        let now = Utc::now();
        let at = |t: Option<String>| {
            t.map(|t| {
                time(&t, now).ok_or_else(|| {
                    serde::de::Error::custom("a time that is neither RFC 3339 nor like -24h")
                })
            })
            .transpose()
        };
        Ok(match self.provider {
            Some(provider) => Records::Instances(
                raw.into_iter()
                    .map(|v| {
                        let i: FileInstance = serde_json::from_value(v)?;
                        Ok(Instance {
                            provider,
                            account: self.scope.account.clone(),
                            location: self.scope.location.clone(),
                            instance_id: i.instance_id,
                            name: i.name,
                            state: i.state,
                            launched_at: at(i.launched_at)?,
                            os: i.os,
                            private_addresses: i.private_addresses,
                            public_addresses: i.public_addresses,
                            macs: i.macs.iter().filter_map(|m| mac(m)).collect(),
                            tags: i.tags,
                        })
                    })
                    .collect::<Result<_, serde_json::Error>>()?,
            ),
            None => Records::Agents(
                raw.into_iter()
                    .map(|v| {
                        let a: FileAgent = serde_json::from_value(v)?;
                        Ok(Agent {
                            agent_id: a.agent_id,
                            hostname: a.hostname,
                            addresses: a.addresses,
                            macs: a.macs.iter().filter_map(|m| mac(m)).collect(),
                            cloud: a.cloud,
                            state: a.state,
                            heartbeat: at(a.heartbeat)?,
                        })
                    })
                    .collect::<Result<_, serde_json::Error>>()?,
            ),
        })
    }
}

#[async_trait]
impl Connector for Fixture {
    fn scopes(&self) -> Vec<ScopeInfo> {
        vec![self.scope.clone()]
    }

    async fn page(&self, _: &ScopeInfo, token: Option<&str>) -> Result<Page, ReadError> {
        let bad = |what: String| ReadError::new(ErrorKind::BadResponse, what);
        let text = tokio::fs::read(&self.file).await.map_err(|e| {
            ReadError::new(
                ErrorKind::Config,
                format!("the fixture file cannot be read ({})", e.kind()),
            )
        })?;
        let mut file: File = serde_json::from_slice(&text)
            .map_err(|e| bad(format!("the fixture file does not parse: {e}")))?;
        let n: usize = token
            .map_or(Ok(0), str::parse)
            .map_err(|_| bad("the fixture was asked for a page it never named".into()))?;
        let last = n + 1 >= file.pages.len();
        if n >= file.pages.len() {
            return Err(bad("the fixture has no such page".into()));
        }
        let page = file.pages.swap_remove(n);
        if page.delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(page.delay_ms)).await;
        }
        if let Some(kind) = page.error {
            return Err(ReadError::new(
                kind,
                "the fixture fails this page on purpose",
            ));
        }
        Ok(Page {
            records: self
                .records(page.records)
                .map_err(|e| bad(format!("a fixture record does not parse: {e}")))?,
            next: (!last).then(|| (n + 1).to_string()),
            total: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_are_absolute_or_relative() {
        let now: DateTime<Utc> = "2026-12-30T12:00:00Z".parse().unwrap();
        for (s, want) in [
            ("-24h", Some("2026-12-29T12:00:00Z")),
            ("-30m", Some("2026-12-30T11:30:00Z")),
            ("-5s", Some("2026-12-30T11:59:55Z")),
            ("-2d", Some("2026-12-28T12:00:00Z")),
            ("2026-01-02T03:04:05+08:00", Some("2026-01-01T19:04:05Z")),
            ("-h", None),
            ("-", None),
            ("yesterday", None),
            ("-9999999999999999d", None),
        ] {
            assert_eq!(time(s, now), want.map(|w| w.parse().unwrap()), "{s}");
        }
    }
}
