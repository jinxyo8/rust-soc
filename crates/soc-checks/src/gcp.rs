//! Compute Engine instances, read with `instances.list` of one zone at a
//! time. That is the only operation it can send; the account needs
//! `compute.instances.list` and nothing else.

use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use soc_secrets::Secrets;

use crate::config::GcpConfig;
use crate::connector::{Connector, CredentialField, ErrorKind, Given, Page, Passed, ReadError};
use crate::http;
use crate::model::*;

const PAGE: u32 = 500;

/// The answer holds these fields and no others, so metadata (startup
/// scripts, SSH keys) is not even sent.
const FIELDS: &str = "items(id,name,status,creationTimestamp,labels,\
networkInterfaces(networkIP,accessConfigs(natIP),ipv6AccessConfigs(externalIpv6)),\
disks(boot,licenses,guestOsFeatures(type))),nextPageToken,warning(code)";

const CREDENTIALS: &[CredentialField] = &[CredentialField {
    name: "access_token",
    required: true,
}];

#[derive(Clone)]
pub struct Gcp {
    id: String,
    cfg: GcpConfig,
    secrets: Arc<dyn Secrets>,
    /// A token for one run, in place of the stored one.
    given: Option<String>,
    http: reqwest::Client,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct List {
    #[serde(default)]
    items: Vec<Item>,
    next_page_token: Option<String>,
    warning: Option<Warning>,
}

#[derive(Deserialize)]
struct Warning {
    code: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Item {
    id: String,
    name: Option<String>,
    status: Option<String>,
    creation_timestamp: Option<String>,
    #[serde(default)]
    labels: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    network_interfaces: Vec<Nic>,
    #[serde(default)]
    disks: Vec<Disk>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Nic {
    #[serde(rename = "networkIP")]
    network_ip: Option<String>,
    #[serde(default)]
    access_configs: Vec<Access>,
    #[serde(default)]
    ipv6_access_configs: Vec<Access>,
}

#[derive(Deserialize)]
struct Access {
    #[serde(rename = "natIP")]
    nat_ip: Option<String>,
    #[serde(rename = "externalIpv6")]
    external_ipv6: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Disk {
    #[serde(default)]
    boot: bool,
    #[serde(default)]
    licenses: Vec<String>,
    #[serde(default)]
    guest_os_features: Vec<Feature>,
}

#[derive(Deserialize)]
struct Feature {
    #[serde(rename = "type")]
    kind: Option<String>,
}

impl Gcp {
    pub fn new(id: &str, cfg: GcpConfig, secrets: Arc<dyn Secrets>) -> Result<Self, String> {
        Ok(Self {
            id: id.into(),
            http: http::client(cfg.endpoint.is_some())?,
            cfg,
            secrets,
            given: None,
        })
    }

    /// Read again for every request, so a renewed one counts at once.
    fn token(&self) -> Result<String, ReadError> {
        let name = &self.cfg.token_secret;
        let stored = || self.secrets.get(name).map(|v| v.trim().to_string());
        (self.given.clone())
            .or_else(stored)
            .filter(|v| !v.is_empty())
            .ok_or_else(|| {
                ReadError::new(ErrorKind::Credentials, format!("secret {name} is not set"))
            })
    }

    async fn list(
        &self,
        scope: &ScopeInfo,
        token: Option<&str>,
        max: u32,
    ) -> Result<Page, ReadError> {
        let bearer = self.token()?;
        let base = self
            .cfg
            .endpoint
            .as_deref()
            .unwrap_or("https://compute.googleapis.com")
            .trim_end_matches('/');
        let mut req = self
            .http
            .get(format!(
                "{base}/compute/v1/projects/{}/zones/{}/instances",
                scope.account, scope.location
            ))
            .bearer_auth(bearer)
            .query(&[("maxResults", max.to_string().as_str()), ("fields", FIELDS)]);
        if let Some(t) = token {
            req = req.query(&[("pageToken", t)]);
        }
        let a = http::send(req).await?;
        if !a.status.is_success() {
            return Err(http::refused(a.status.as_u16(), a.retry_after));
        }
        let l: List = serde_json::from_slice(&a.body).map_err(|_| {
            ReadError::new(
                ErrorKind::BadResponse,
                "the answer does not have the expected shape",
            )
        })?;
        // A warning means that part of the zone could not be read.
        if let Some(w) = l.warning
            && w.code.as_deref() != Some("NO_RESULTS_ON_PAGE")
        {
            return Err(ReadError::new(
                ErrorKind::Provider,
                "Google Cloud says its answer is not complete",
            ));
        }
        Ok(Page {
            records: Records::Instances(l.items.into_iter().map(|i| instance(i, scope)).collect()),
            next: l.next_page_token.filter(|t| !t.is_empty()),
            total: None,
        })
    }
}

#[async_trait]
impl Connector for Gcp {
    fn scopes(&self) -> Vec<ScopeInfo> {
        self.cfg
            .zones
            .iter()
            .map(|z| ScopeInfo {
                id: cloud_scope(Provider::Gcp, &self.cfg.project, z),
                connector: self.id.clone(),
                kind: ScopeKind::Cloud,
                account: self.cfg.project.clone(),
                location: z.clone(),
                operations: vec!["compute.instances.list".into()],
                fields: INSTANCE_FIELDS.to_vec(),
                synthetic: self.cfg.endpoint.is_some(),
                covers: Vec::new(),
            })
            .collect()
    }

    fn credential_fields(&self) -> &'static [CredentialField] {
        CREDENTIALS
    }

    fn has_credentials(&self) -> bool {
        self.token().is_ok()
    }

    fn with_credentials(&self, given: &Given) -> Result<Arc<dyn Connector>, String> {
        Ok(Arc::new(Self {
            given: given.values(CREDENTIALS)?.remove(0),
            ..self.clone()
        }))
    }

    async fn page(&self, scope: &ScopeInfo, token: Option<&str>) -> Result<Page, ReadError> {
        self.list(scope, token, PAGE).await
    }

    async fn test(&self, scope: &ScopeInfo, _: &Passed) -> Result<(), ReadError> {
        self.list(scope, None, 1).await.map(|_| ())
    }
}

fn instance(i: Item, scope: &ScopeInfo) -> Instance {
    let os = os(&i.disks);
    let nics = &i.network_interfaces;
    let external = nics
        .iter()
        .flat_map(|n| n.access_configs.iter().chain(&n.ipv6_access_configs))
        .flat_map(|a| a.nat_ip.iter().chain(&a.external_ipv6));
    Instance {
        provider: Provider::Gcp,
        account: scope.account.clone(),
        location: scope.location.clone(),
        private_addresses: nics.iter().filter_map(|n| n.network_ip.clone()).collect(),
        public_addresses: external.filter(|a| !a.is_empty()).cloned().collect(),
        // Not in the answer.
        macs: Default::default(),
        instance_id: i.id,
        name: i.name,
        state: match i.status.as_deref() {
            Some("RUNNING") => InstanceState::Running,
            Some("PROVISIONING" | "STAGING") => InstanceState::Starting,
            // Here TERMINATED means stopped: it can be started again. A
            // deleted instance is just not listed.
            Some("STOPPING" | "SUSPENDING" | "SUSPENDED" | "TERMINATED") => InstanceState::Stopped,
            _ => InstanceState::Unknown,
        },
        launched_at: i
            .creation_timestamp
            .and_then(|t| DateTime::parse_from_rfc3339(&t).ok())
            .map(|t| t.with_timezone(&Utc)),
        os,
        tags: i.labels,
    }
}

/// Projects that publish Linux images, by the license their disks carry.
const LINUX: &[&str] = &[
    "almalinux-cloud",
    "centos-cloud",
    "cos-cloud",
    "debian-cloud",
    "fedora-cloud",
    "fedora-coreos-cloud",
    "opensuse-cloud",
    "oracle-linux-cloud",
    "rhel-cloud",
    "rhel-sap-cloud",
    "rocky-linux-cloud",
    "suse-cloud",
    "suse-sap-cloud",
    "ubuntu-os-cloud",
    "ubuntu-os-pro-cloud",
];
const WINDOWS: &[&str] = &["windows-cloud", "windows-sql-cloud"];

/// The boot disk's licenses and features say it. A disk made from an own
/// image may carry neither, and then it is unknown.
fn os(disks: &[Disk]) -> OsEvidence {
    let boot: Vec<&Disk> = disks.iter().filter(|d| d.boot).collect();
    let evidence = |family, field: &str, value: &str| OsEvidence {
        family,
        field: field.into(),
        value: value.into(),
    };
    if boot
        .iter()
        .flat_map(|d| &d.guest_os_features)
        .any(|f| f.kind.as_deref() == Some("WINDOWS"))
    {
        return evidence(OsFamily::Windows, "disks.guestOsFeatures", "WINDOWS");
    }
    let licenses: Vec<(&str, &str)> = boot
        .iter()
        .flat_map(|d| &d.licenses)
        .filter_map(|l| {
            let (_, rest) = l.split_once("projects/")?;
            let (project, name) = rest.split_once("/global/licenses/")?;
            Some((project, name))
        })
        .collect();
    for (family, projects) in [(OsFamily::Windows, WINDOWS), (OsFamily::Linux, LINUX)] {
        if let Some((p, n)) = licenses.iter().find(|(p, _)| projects.contains(p)) {
            return evidence(family, "disks.licenses", &format!("{p}/{n}"));
        }
    }
    OsEvidence::unknown()
}
