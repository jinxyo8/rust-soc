//! `[checks]` in the config file.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Duration;

use serde::Deserialize;

use crate::model::Provider;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ChecksConfig {
    /// Off by default: a server that only stores logs shows no checks.
    pub enabled: bool,
    pub connectors: Vec<ConnectorConfig>,

    /// A new instance has this long to get its agent.
    pub enrollment_grace_hours: u64,
    /// An agent silent for longer than this is not healthy.
    pub heartbeat_stale_minutes: u64,
    /// Evidence older than this is shown as stale.
    pub max_evidence_age_secs: u64,
    /// Inventories read further apart than this are not compared.
    pub max_source_skew_secs: u64,
    /// When more agents than this (percent) carry no cloud identity, a
    /// missing agent cannot be concluded.
    pub max_unmapped_percent: u8,
    /// Only instances whose tag has one of these values are checked.
    pub environment: Option<EnvironmentFilter>,
    /// Tags kept from the cloud inventory; all others are dropped.
    pub approved_tags: BTreeSet<String>,
    /// The tag that names an instance's owner, when the `assets` list does
    /// not.
    pub owner_tag: Option<String>,

    pub request_timeout_secs: u64,
    pub run_timeout_secs: u64,
    /// Extra tries of a request that failed for a passing reason.
    pub max_retries: u32,
    pub max_pages: usize,
    pub max_records: usize,

    /// Complete snapshots kept per scope.
    pub keep_snapshots: usize,
    pub keep_runs: usize,
    /// Days a resolved finding with no case is kept.
    pub keep_resolved_days: u32,
}

impl Default for ChecksConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            connectors: Vec::new(),
            enrollment_grace_hours: 24,
            heartbeat_stale_minutes: 60,
            max_evidence_age_secs: 12 * 3600,
            max_source_skew_secs: 600,
            max_unmapped_percent: 5,
            environment: None,
            approved_tags: BTreeSet::new(),
            owner_tag: None,
            request_timeout_secs: 15,
            run_timeout_secs: 300,
            max_retries: 2,
            max_pages: 200,
            max_records: 50_000,
            keep_snapshots: 10,
            keep_runs: 200,
            keep_resolved_days: 180,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentFilter {
    pub tag: String,
    pub values: BTreeSet<String>,
}

/// One `[[checks.connectors]]` entry.
#[derive(Debug, Clone, Deserialize)]
pub struct ConnectorConfig {
    pub id: String,
    #[serde(flatten)]
    pub kind: ConnectorKind,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ConnectorKind {
    /// Made-up instances from a file.
    FixtureCloud {
        provider: Provider,
        account: String,
        location: String,
        file: PathBuf,
    },
    /// Made-up agents from a file.
    FixtureHids {
        group: String,
        covers: Vec<String>,
        file: PathBuf,
    },
}

impl ConnectorKind {
    pub fn name(&self) -> &'static str {
        match self {
            ConnectorKind::FixtureCloud { .. } => "fixture_cloud",
            ConnectorKind::FixtureHids { .. } => "fixture_hids",
        }
    }
}

/// Part of a scope id: no slashes, spaces or control characters.
pub(crate) fn valid_part(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 100
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
}

/// `aws/111122223333` or `aws/111122223333/us-east-1`.
fn valid_cover(s: &str) -> bool {
    let parts: Vec<&str> = s.split('/').collect();
    (2..=3).contains(&parts.len())
        && matches!(parts[0], "aws" | "gcp")
        && parts[1..].iter().all(|p| valid_part(p))
}

impl ChecksConfig {
    pub fn grace(&self) -> chrono::TimeDelta {
        chrono::TimeDelta::hours(self.enrollment_grace_hours as i64)
    }

    pub fn heartbeat_stale(&self) -> chrono::TimeDelta {
        chrono::TimeDelta::minutes(self.heartbeat_stale_minutes as i64)
    }

    pub fn max_age(&self) -> chrono::TimeDelta {
        chrono::TimeDelta::seconds(self.max_evidence_age_secs as i64)
    }

    pub fn max_skew(&self) -> chrono::TimeDelta {
        chrono::TimeDelta::seconds(self.max_source_skew_secs as i64)
    }

    pub fn keep_resolved(&self) -> chrono::TimeDelta {
        chrono::TimeDelta::days(self.keep_resolved_days.into())
    }

    pub fn request_timeout(&self) -> Duration {
        Duration::from_secs(self.request_timeout_secs)
    }

    pub fn run_timeout(&self) -> Duration {
        Duration::from_secs(self.run_timeout_secs)
    }

    /// The tags kept: the approved ones and the two that have a meaning.
    pub fn kept_tags(&self) -> BTreeSet<String> {
        self.approved_tags
            .iter()
            .chain(self.owner_tag.iter())
            .chain(self.environment.iter().map(|e| &e.tag))
            .cloned()
            .collect()
    }

    /// Checks the section; the server does not start with a bad one.
    pub fn check(&self) -> Result<(), String> {
        let within = |name: &str, v: u64, lo: u64, hi: u64| {
            if (lo..=hi).contains(&v) {
                Ok(())
            } else {
                Err(format!("{name} must be {lo} to {hi}"))
            }
        };
        within(
            "enrollment_grace_hours",
            self.enrollment_grace_hours,
            0,
            24 * 90,
        )?;
        within(
            "heartbeat_stale_minutes",
            self.heartbeat_stale_minutes,
            1,
            60 * 24 * 30,
        )?;
        within(
            "max_evidence_age_secs",
            self.max_evidence_age_secs,
            1,
            86_400 * 30,
        )?;
        within("max_source_skew_secs", self.max_source_skew_secs, 1, 86_400)?;
        within(
            "max_unmapped_percent",
            self.max_unmapped_percent.into(),
            0,
            100,
        )?;
        within("request_timeout_secs", self.request_timeout_secs, 1, 120)?;
        within("run_timeout_secs", self.run_timeout_secs, 1, 3600)?;
        within("max_retries", self.max_retries.into(), 0, 5)?;
        within("max_pages", self.max_pages as u64, 1, 10_000)?;
        within("max_records", self.max_records as u64, 1, 1_000_000)?;
        within("keep_snapshots", self.keep_snapshots as u64, 1, 1000)?;
        within("keep_runs", self.keep_runs as u64, 1, 10_000)?;
        within(
            "keep_resolved_days",
            self.keep_resolved_days.into(),
            1,
            3650,
        )?;
        if let Some(e) = &self.environment
            && (e.tag.trim().is_empty() || e.values.is_empty())
        {
            return Err("environment needs a tag and at least one value".into());
        }
        let mut ids = BTreeSet::new();
        for c in &self.connectors {
            let bad = |m: &str| Err(format!("connector {:?}: {m}", c.id));
            if !valid_part(&c.id) || c.id.len() > 32 {
                return bad("the id must be 1-32 letters, digits, - _ . or :");
            }
            if !ids.insert(&c.id) {
                return bad("the id is used twice");
            }
            match &c.kind {
                ConnectorKind::FixtureCloud {
                    account, location, ..
                } => {
                    if !valid_part(account) || !valid_part(location) {
                        return bad("account and location must be plain names");
                    }
                }
                ConnectorKind::FixtureHids { group, covers, .. } => {
                    if !valid_part(group) {
                        return bad("group must be a plain name");
                    }
                    check_covers(covers).or_else(|m| bad(&m))?;
                }
            }
        }
        Ok(())
    }
}

fn check_covers(covers: &[String]) -> Result<(), String> {
    if covers.is_empty() {
        return Err(
            "covers is empty: name the accounts or projects whose instances this inventory holds, \
             e.g. [\"aws/111122223333\"]"
                .into(),
        );
    }
    match covers.iter().find(|c| !valid_cover(c)) {
        Some(c) => Err(format!(
            "covers: {c:?} is not like aws/<account>, aws/<account>/<region> or gcp/<project>"
        )),
        None => Ok(()),
    }
}
