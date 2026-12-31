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
    /// How long an analyst's word that an agent runs on an instance counts.
    pub confirmation_days: u32,
    /// Only instances whose tag has one of these values are checked.
    pub environment: Option<EnvironmentFilter>,
    /// Tags kept from the cloud inventory; all others are dropped.
    pub approved_tags: BTreeSet<String>,
    /// The tag that names an instance's owner, when the `assets` list does
    /// not.
    pub owner_tag: Option<String>,
    /// Regions and zones instances may be in, for the check that asks. A
    /// region stands for its zones.
    pub approved_locations: BTreeSet<String>,

    /// Offers the comparison of two saved readings (ADR 0050).
    pub compare_readings: bool,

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
            confirmation_days: 90,
            environment: None,
            approved_tags: BTreeSet::new(),
            owner_tag: None,
            approved_locations: BTreeSet::new(),
            compare_readings: false,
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
    /// EC2 instances of one account.
    AwsEc2(AwsConfig),
    /// Compute Engine instances of one project.
    GcpCompute(GcpConfig),
    /// HIDS agents through a read-only MCP tool.
    HidsMcp(Box<HidsMcpConfig>),
}

/// Secret names, never values: the values are in the secret store or the
/// environment.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwsConfig {
    /// The 12-digit account id. Every run checks that the keys belong to it.
    pub account: String,
    /// Each region is a scope of its own; no others are read.
    pub regions: Vec<String>,
    pub access_key_secret: String,
    pub secret_key_secret: String,
    /// For temporary keys of an assumed role.
    #[serde(default)]
    pub session_token_secret: Option<String>,
    /// A made-up AWS on this computer, for tests.
    #[serde(default)]
    pub endpoint: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GcpConfig {
    /// The project id.
    pub project: String,
    /// Each zone is a scope of its own; no others are read.
    pub zones: Vec<String>,
    /// Secret holding a short-lived access token of a read-only service
    /// account.
    pub token_secret: String,
    /// A made-up Google Cloud on this computer, for tests.
    #[serde(default)]
    pub endpoint: Option<String>,
}

/// Which tool to call and where in its answer the fields are. Paths are
/// JSON pointers, as in `mcp` sources; the field paths start at a record.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HidsMcpConfig {
    /// Name of a `[[mcp.servers]]` entry.
    pub server: String,
    /// A read-only tool in that entry's `tools`.
    pub tool: String,
    /// Sent with every call, unchanged.
    #[serde(default)]
    pub arguments: serde_json::Map<String, serde_json::Value>,
    /// Names the scope: the agent group or environment `arguments` select.
    pub group: String,
    /// The cloud accounts, projects or regions whose instances this
    /// inventory holds.
    pub covers: Vec<String>,
    /// The list of agents; empty when the answer is the list.
    pub records: String,
    /// The next page's token, and the argument that takes it.
    #[serde(default)]
    pub next_token: Option<String>,
    #[serde(default)]
    pub next_token_arg: Option<String>,
    /// How many agents there are in all: a shorter reading is incomplete.
    #[serde(default)]
    pub total: Option<String>,
    /// Anything but `false` here means the answer is cut off.
    #[serde(default)]
    pub truncated: Option<String>,
    pub fields: HidsFields,
    /// Values of `state` (any letter case); any other one is unknown.
    #[serde(default)]
    pub online: BTreeSet<String>,
    #[serde(default)]
    pub offline: BTreeSet<String>,
    #[serde(default)]
    pub heartbeat_format: HeartbeatFormat,
    /// The server is a made-up one.
    #[serde(default)]
    pub synthetic: bool,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HidsFields {
    pub agent_id: String,
    pub state: Option<String>,
    pub heartbeat: Option<String>,
    pub hostname: Option<String>,
    /// A list, or a text with commas or spaces between.
    pub addresses: Option<String>,
    /// Network card addresses (MAC), in the same form.
    pub macs: Option<String>,
    /// The cloud's own instance id: the only field that proves a match.
    pub instance_id: Option<String>,
    /// `aws` or `gcp`, account or project, region or zone.
    pub provider: Option<String>,
    pub account: Option<String>,
    pub location: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HeartbeatFormat {
    #[default]
    Rfc3339,
    /// Seconds since 1970.
    UnixS,
    /// Milliseconds since 1970.
    UnixMs,
}

impl AwsConfig {
    fn check(&self) -> Result<(), String> {
        if self.account.len() != 12 || !self.account.bytes().all(|b| b.is_ascii_digit()) {
            return Err("account must be the 12-digit AWS account id".into());
        }
        check_places("regions", &self.regions)?;
        for s in [&self.access_key_secret, &self.secret_key_secret]
            .into_iter()
            .chain(&self.session_token_secret)
        {
            check_secret(s)?;
        }
        self.endpoint
            .as_deref()
            .map_or(Ok(()), crate::http::check_endpoint)
    }
}

impl GcpConfig {
    fn check(&self) -> Result<(), String> {
        if !valid_part(&self.project) || self.project.starts_with('.') {
            return Err("project must be a project id".into());
        }
        check_places("zones", &self.zones)?;
        check_secret(&self.token_secret)?;
        self.endpoint
            .as_deref()
            .map_or(Ok(()), crate::http::check_endpoint)
    }
}

impl HidsMcpConfig {
    fn check(&self) -> Result<(), String> {
        if !valid_part(&self.group) {
            return Err("group must be a plain name".into());
        }
        check_covers(&self.covers)?;
        let f = &self.fields;
        let pointers = [
            &self.next_token,
            &self.total,
            &self.truncated,
            &f.state,
            &f.heartbeat,
            &f.hostname,
            &f.addresses,
            &f.macs,
            &f.instance_id,
            &f.provider,
            &f.account,
            &f.location,
        ];
        if let Some(p) = pointers
            .into_iter()
            .flatten()
            .chain([&f.agent_id])
            .find(|p| !p.starts_with('/'))
        {
            return Err(format!(
                "{p:?} is not a JSON pointer like /cloud/instance_id"
            ));
        }
        if !self.records.is_empty() && !self.records.starts_with('/') {
            return Err("records must be empty or a JSON pointer like /agents".into());
        }
        if self.next_token.is_some() != self.next_token_arg.is_some() {
            return Err("next_token and next_token_arg go together".into());
        }
        if let Some(a) = &self.next_token_arg
            && self.arguments.contains_key(a)
        {
            return Err(format!("{a} is both next_token_arg and in arguments"));
        }
        if f.state.is_some() && self.online.is_empty() {
            return Err("name the values of the state field that mean online in `online`".into());
        }
        if self.online.iter().any(|v| self.offline.contains(v)) {
            return Err("a value is in both online and offline".into());
        }
        Ok(())
    }
}

/// Whether it has only the letters, digits and hyphens a real region or zone
/// has: some become part of an address.
fn is_place(s: &str) -> bool {
    s.len() <= 40
        && s.contains('-')
        && s.starts_with(|c: char| c.is_ascii_lowercase())
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn check_places(name: &str, v: &[String]) -> Result<(), String> {
    if v.is_empty() {
        return Err(format!("{name} is empty: name each one to read"));
    }
    match v.iter().find(|s| !is_place(s)) {
        Some(s) => Err(format!("{name}: {s:?} is not one (there are no wildcards)")),
        None => Ok(()),
    }
}

/// A name, so that a pasted key is refused without being printed.
fn check_secret(s: &str) -> Result<(), String> {
    let ok = s.len() <= 64
        && s.starts_with(|c: char| c.is_ascii_uppercase())
        && s.bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && s.contains('_');
    if ok {
        Ok(())
    } else {
        Err("the *_secret settings take the name of a secret, like SOC_AWS_ACCESS_KEY, not its value".into())
    }
}

impl ConnectorKind {
    pub fn name(&self) -> &'static str {
        match self {
            ConnectorKind::FixtureCloud { .. } => "fixture_cloud",
            ConnectorKind::FixtureHids { .. } => "fixture_hids",
            ConnectorKind::AwsEc2(_) => "aws_ec2",
            ConnectorKind::GcpCompute(_) => "gcp_compute",
            ConnectorKind::HidsMcp(_) => "hids_mcp",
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
        within("confirmation_days", self.confirmation_days.into(), 1, 365)?;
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
        if let Some(l) = self.approved_locations.iter().find(|l| !is_place(l)) {
            return Err(format!(
                "approved_locations: {l:?} is not a region or zone (there are no wildcards)"
            ));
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
                ConnectorKind::AwsEc2(a) => a.check().or_else(|m| bad(&m))?,
                ConnectorKind::GcpCompute(g) => g.check().or_else(|m| bad(&m))?,
                ConnectorKind::HidsMcp(h) => h.check().or_else(|m| bad(&m))?,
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
