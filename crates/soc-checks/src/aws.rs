//! EC2 instances, read with `DescribeInstances` (and STS
//! `GetCallerIdentity`, to be sure whose instances they are). Those two are
//! the only operations it can send; the account needs
//! `ec2:DescribeInstances` and nothing else.

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use hmac::{Hmac, KeyInit, Mac};
use quick_xml::events::Event;
use sha2::{Digest, Sha256};
use soc_secrets::Secrets;

use crate::config::AwsConfig;
use crate::connector::{Connector, CredentialField, ErrorKind, Given, Page, Passed, ReadError};
use crate::http;
use crate::model::*;

const PAGE: u32 = 1000;

const CREDENTIALS: &[CredentialField] = &[
    CredentialField {
        name: "access_key_id",
        required: true,
    },
    CredentialField {
        name: "secret_access_key",
        required: true,
    },
    CredentialField {
        name: "session_token",
        required: false,
    },
];

#[derive(Clone)]
pub struct Aws {
    id: String,
    cfg: AwsConfig,
    secrets: Arc<dyn Secrets>,
    /// For one run, in place of the stored ones.
    given: Option<Credentials>,
    http: reqwest::Client,
}

#[derive(Clone)]
struct Credentials {
    access_key: String,
    secret_key: String,
    session_token: Option<String>,
}

impl Aws {
    pub fn new(id: &str, cfg: AwsConfig, secrets: Arc<dyn Secrets>) -> Result<Self, String> {
        Ok(Self {
            id: id.into(),
            http: http::client(cfg.endpoint.is_some())?,
            cfg,
            secrets,
            given: None,
        })
    }

    /// Read again for every request, so a renewed one counts at once.
    fn credentials(&self) -> Result<Credentials, ReadError> {
        if let Some(c) = &self.given {
            return Ok(c.clone());
        }
        let get = |name: &str| {
            self.secrets
                .get(name)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| {
                    ReadError::new(ErrorKind::Credentials, format!("secret {name} is not set"))
                })
        };
        Ok(Credentials {
            access_key: get(&self.cfg.access_key_secret)?,
            secret_key: get(&self.cfg.secret_key_secret)?,
            session_token: self
                .cfg
                .session_token_secret
                .as_deref()
                .map(get)
                .transpose()?,
        })
    }

    async fn call(
        &self,
        service: &str,
        region: &str,
        form: &[(&str, &str)],
    ) -> Result<Xml, ReadError> {
        let keys = self.credentials()?;
        let host = host(service, region);
        let url = self
            .cfg
            .endpoint
            .clone()
            .unwrap_or_else(|| format!("https://{host}/"));
        let body = reqwest::Url::parse_with_params("http://x/", form)
            .expect("a fixed address")
            .query()
            .unwrap_or_default()
            .to_string();
        let now = Utc::now().format("%Y%m%dT%H%M%SZ").to_string();
        let mut headers = vec![
            ("content-type", "application/x-www-form-urlencoded".into()),
            ("host", host),
            ("x-amz-date", now.clone()),
        ];
        if let Some(t) = &keys.session_token {
            headers.push(("x-amz-security-token", t.clone()));
        }
        let auth = sign(&keys, "POST", "", &headers, &body, service, region, &now);
        let mut req = self.http.post(url).header("authorization", auth);
        for (k, v) in &headers {
            req = req.header(*k, v);
        }
        let a = http::send(req.body(body)).await?;
        if !a.status.is_success() {
            return Err(refusal(&a));
        }
        parse(&a.body).ok_or_else(bad_answer)
    }

    async fn describe(
        &self,
        scope: &ScopeInfo,
        token: Option<&str>,
        max: u32,
    ) -> Result<Page, ReadError> {
        let max = max.to_string();
        let mut form = vec![
            ("Action", "DescribeInstances"),
            ("Version", "2016-11-15"),
            ("MaxResults", &max),
        ];
        if let Some(t) = token {
            form.push(("NextToken", t));
        }
        let x = self.call("ec2", &scope.location, &form).await?;
        let set = x.child("reservationSet").ok_or_else(bad_answer)?;
        let mut out = Vec::new();
        for r in set.items() {
            let owner = r.text("ownerId").ok_or_else(bad_answer)?;
            if owner != scope.account {
                return Err(wrong_account());
            }
            for i in r.child("instancesSet").ok_or_else(bad_answer)?.items() {
                out.push(instance(i, scope).ok_or_else(bad_answer)?);
            }
        }
        Ok(Page {
            records: Records::Instances(out),
            next: x.text("nextToken").map(String::from),
            total: None,
        })
    }
}

fn bad_answer() -> ReadError {
    ReadError::new(
        ErrorKind::BadResponse,
        "the answer does not have the expected shape",
    )
}

fn wrong_account() -> ReadError {
    ReadError::new(
        ErrorKind::WrongAccount,
        "the credentials belong to another AWS account than this scope's",
    )
}

fn host(service: &str, region: &str) -> String {
    let suffix = if region.starts_with("cn-") {
        "amazonaws.com.cn"
    } else {
        "amazonaws.com"
    };
    format!("{service}.{region}.{suffix}")
}

#[async_trait]
impl Connector for Aws {
    fn scopes(&self) -> Vec<ScopeInfo> {
        self.cfg
            .regions
            .iter()
            .map(|r| ScopeInfo {
                id: cloud_scope(Provider::Aws, &self.cfg.account, r),
                connector: self.id.clone(),
                kind: ScopeKind::Cloud,
                account: self.cfg.account.clone(),
                location: r.clone(),
                operations: vec![
                    "sts:GetCallerIdentity".into(),
                    "ec2:DescribeInstances".into(),
                ],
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
        self.credentials().is_ok()
    }

    fn with_credentials(&self, given: &Given) -> Result<Arc<dyn Connector>, String> {
        let mut v = given.values(CREDENTIALS)?.into_iter();
        let mut next = || v.next().flatten();
        let given = Credentials {
            access_key: next().unwrap_or_default(),
            secret_key: next().unwrap_or_default(),
            session_token: next(),
        };
        Ok(Arc::new(Self {
            given: Some(given),
            ..self.clone()
        }))
    }

    fn identifies(&self) -> bool {
        true
    }

    async fn identify(&self, scope: &ScopeInfo) -> Result<(), ReadError> {
        let form = [("Action", "GetCallerIdentity"), ("Version", "2011-06-15")];
        let x = self.call("sts", &scope.location, &form).await?;
        let account = x
            .child("GetCallerIdentityResult")
            .and_then(|r| r.text("Account"))
            .ok_or_else(bad_answer)?;
        if account == scope.account {
            Ok(())
        } else {
            Err(wrong_account())
        }
    }

    async fn page(&self, scope: &ScopeInfo, token: Option<&str>) -> Result<Page, ReadError> {
        self.describe(scope, token, PAGE).await
    }

    /// The smallest page there is: it shows the network, the credentials
    /// and the permission at once.
    async fn test(&self, scope: &ScopeInfo, _: &Passed) -> Result<(), ReadError> {
        self.describe(scope, None, 5).await.map(|_| ())
    }
}

/// What AWS's error code means. The code is a fixed word; its message is
/// not read, since it can quote the request.
fn refusal(a: &http::Answer) -> ReadError {
    let code = parse(&a.body).and_then(|x| {
        // EC2 answers <Response><Errors><Error>, STS <ErrorResponse><Error>.
        let e = x.child("Errors").and_then(|e| e.child("Error"));
        e.or_else(|| x.child("Error"))?
            .text("Code")
            .map(String::from)
    });
    let (kind, why) = match code.as_deref() {
        Some(
            "ExpiredToken"
            | "ExpiredTokenException"
            | "RequestExpired"
            | "AuthFailure"
            | "InvalidClientTokenId"
            | "UnrecognizedClientException"
            | "SignatureDoesNotMatch"
            | "MissingAuthenticationToken"
            | "IncompleteSignature",
        ) => (
            ErrorKind::Credentials,
            "AWS does not accept the credentials: they are wrong or expired",
        ),
        Some(
            "UnauthorizedOperation" | "AccessDenied" | "AccessDeniedException" | "OptInRequired",
        ) => (ErrorKind::Denied, "the account may not read this"),
        Some(
            "RequestLimitExceeded"
            | "Throttling"
            | "ThrottlingException"
            | "TooManyRequestsException",
        ) => (ErrorKind::RateLimited, "AWS asked for fewer requests"),
        _ => return http::refused(a.status.as_u16(), a.retry_after),
    };
    let mut e = ReadError::new(kind, why);
    e.retry_after = a.retry_after;
    e
}

fn instance(i: &Xml, scope: &ScopeInfo) -> Option<Instance> {
    let mut private = BTreeSet::new();
    let mut public = BTreeSet::new();
    let mut macs = BTreeSet::new();
    let put = |set: &mut BTreeSet<String>, v: Option<&str>| {
        if let Some(v) = v {
            set.insert(v.to_string());
        }
    };
    put(&mut private, i.text("privateIpAddress"));
    put(&mut public, i.text("ipAddress"));
    for n in i
        .child("networkInterfaceSet")
        .map(Xml::items)
        .into_iter()
        .flatten()
    {
        macs.extend(n.text("macAddress").and_then(mac));
        for a in n
            .child("privateIpAddressesSet")
            .map(Xml::items)
            .into_iter()
            .flatten()
        {
            put(&mut private, a.text("privateIpAddress"));
            put(
                &mut public,
                a.child("association").and_then(|x| x.text("publicIp")),
            );
        }
        // EC2's IPv6 addresses are globally unique ones.
        for a in n
            .child("ipv6AddressesSet")
            .map(Xml::items)
            .into_iter()
            .flatten()
        {
            put(&mut public, a.text("ipv6Address"));
        }
    }
    let tags: std::collections::BTreeMap<String, String> = i
        .child("tagSet")
        .map(Xml::items)
        .into_iter()
        .flatten()
        .filter_map(|t| {
            Some((
                t.text("key")?.to_string(),
                t.text("value").unwrap_or_default().to_string(),
            ))
        })
        .collect();
    Some(Instance {
        provider: Provider::Aws,
        account: scope.account.clone(),
        location: scope.location.clone(),
        instance_id: i.text("instanceId")?.to_string(),
        name: tags.get("Name").filter(|n| !n.is_empty()).cloned(),
        state: match i.child("instanceState")?.text("name")? {
            "running" => InstanceState::Running,
            "pending" => InstanceState::Starting,
            "stopping" | "stopped" | "shutting-down" => InstanceState::Stopped,
            "terminated" => InstanceState::Terminated,
            _ => InstanceState::Unknown,
        },
        launched_at: i
            .text("launchTime")
            .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
            .map(|t| t.with_timezone(&Utc)),
        os: os(i.text("platformDetails"), i.text("platform")),
        private_addresses: private,
        public_addresses: public,
        macs,
        tags,
    })
}

/// `platformDetails` names Linux itself. `platform` only ever says
/// "windows", so its absence proves nothing.
fn os(details: Option<&str>, platform: Option<&str>) -> OsEvidence {
    let evidence = |family, field: &str, value: &str| OsEvidence {
        family,
        field: field.into(),
        value: value.into(),
    };
    match (details, platform) {
        (Some(d), _) if d.starts_with("Windows") => {
            evidence(OsFamily::Windows, "platformDetails", d)
        }
        (_, Some(p)) if p.eq_ignore_ascii_case("windows") => {
            evidence(OsFamily::Windows, "platform", p)
        }
        (Some(d), _) if d.contains("Linux") || d.starts_with("Ubuntu") => {
            evidence(OsFamily::Linux, "platformDetails", d)
        }
        (Some(d), _) => evidence(OsFamily::Unknown, "platformDetails", d),
        _ => OsEvidence::unknown(),
    }
}

/// An XML element: names without their prefix, attributes dropped.
#[derive(Debug, Default)]
struct Xml {
    name: String,
    text: String,
    children: Vec<Xml>,
}

impl Xml {
    fn child(&self, name: &str) -> Option<&Xml> {
        self.children.iter().find(|c| c.name == name)
    }

    /// The text of a child; `None` when it is missing or empty.
    fn text(&self, name: &str) -> Option<&str> {
        self.child(name)
            .map(|c| c.text.trim())
            .filter(|t| !t.is_empty())
    }

    fn items(&self) -> impl Iterator<Item = &Xml> {
        self.children.iter().filter(|c| c.name == "item")
    }
}

/// The root element. A document type is refused: AWS sends none.
fn parse(body: &[u8]) -> Option<Xml> {
    let mut r = quick_xml::Reader::from_reader(body);
    let mut stack = vec![Xml::default()];
    let named = |n: quick_xml::name::QName<'_>| Xml {
        name: String::from_utf8_lossy(n.local_name().as_ref()).into_owned(),
        ..Default::default()
    };
    let mut buf = Vec::new();
    loop {
        match r.read_event_into(&mut buf).ok()? {
            Event::Start(e) => {
                if stack.len() > 32 {
                    return None;
                }
                stack.push(named(e.name()));
            }
            Event::Empty(e) => stack.last_mut()?.children.push(named(e.name())),
            Event::End(_) => {
                let done = stack.pop()?;
                stack.last_mut()?.children.push(done);
            }
            Event::Text(t) => stack.last_mut()?.text.push_str(&t.decode().ok()?),
            Event::CData(t) => stack
                .last_mut()?
                .text
                .push_str(std::str::from_utf8(&t).ok()?),
            Event::GeneralRef(g) => {
                let c = match g.resolve_char_ref().ok()? {
                    Some(c) => c.to_string(),
                    None => {
                        quick_xml::escape::resolve_predefined_entity(&g.decode().ok()?)?.to_string()
                    }
                };
                stack.last_mut()?.text.push_str(&c);
            }
            Event::DocType(_) => return None,
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    // Cut off in the middle, elements are still open.
    if stack.len() != 1 {
        return None;
    }
    stack.pop()?.children.into_iter().next()
}

fn hmac(key: &[u8], data: &str) -> Vec<u8> {
    let mut m = <Hmac<Sha256>>::new_from_slice(key).expect("any length works");
    m.update(data.as_bytes());
    m.finalize().into_bytes().to_vec()
}

/// The `authorization` header of AWS Signature Version 4. `headers` are
/// lower-case and in order.
#[allow(clippy::too_many_arguments)]
fn sign(
    keys: &Credentials,
    method: &str,
    query: &str,
    headers: &[(&str, String)],
    body: &str,
    service: &str,
    region: &str,
    now: &str,
) -> String {
    let sha = |s: &str| hex::encode(Sha256::digest(s.as_bytes()));
    let day = &now[..8];
    let names = headers.iter().map(|h| h.0).collect::<Vec<_>>().join(";");
    let lines: String = headers
        .iter()
        .map(|(k, v)| format!("{k}:{}\n", v.trim()))
        .collect();
    let request = format!("{method}\n/\n{query}\n{lines}\n{names}\n{}", sha(body));
    let scope = format!("{day}/{region}/{service}/aws4_request");
    let to_sign = format!("AWS4-HMAC-SHA256\n{now}\n{scope}\n{}", sha(&request));
    let key = [region, service, "aws4_request"].iter().fold(
        hmac(format!("AWS4{}", keys.secret_key).as_bytes(), day),
        |k, part| hmac(&k, part),
    );
    format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={}",
        keys.access_key,
        hex::encode(hmac(&key, &to_sign))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The worked example of AWS's Signature Version 4 documentation.
    #[test]
    fn signs_like_the_documented_example() {
        let keys = Credentials {
            access_key: "AKIDEXAMPLE".into(),
            secret_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
            session_token: None,
        };
        let headers = [
            (
                "content-type",
                "application/x-www-form-urlencoded; charset=utf-8".to_string(),
            ),
            ("host", "iam.amazonaws.com".into()),
            ("x-amz-date", "20150830T123600Z".into()),
        ];
        let got = sign(
            &keys,
            "GET",
            "Action=ListUsers&Version=2010-05-08",
            &headers,
            "",
            "iam",
            "us-east-1",
            "20150830T123600Z",
        );
        assert!(
            got.ends_with("5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"),
            "{got}"
        );
    }

    #[test]
    fn the_operating_system_needs_proof() {
        let f = |d, p| os(d, p).family;
        assert_eq!(f(Some("Linux/UNIX"), None), OsFamily::Linux);
        assert_eq!(f(Some("Red Hat Enterprise Linux"), None), OsFamily::Linux);
        assert_eq!(f(Some("Ubuntu Pro"), None), OsFamily::Linux);
        assert_eq!(f(Some("Windows with SQL Server"), None), OsFamily::Windows);
        assert_eq!(f(None, Some("windows")), OsFamily::Windows);
        assert_eq!(f(Some("Something new"), None), OsFamily::Unknown);
        assert_eq!(f(None, None), OsFamily::Unknown);
    }

    #[test]
    fn cut_off_or_odd_xml_is_refused() {
        assert!(parse(b"<a><b>1</b>").is_none());
        assert!(parse(b"<!DOCTYPE a [<!ENTITY x \"y\">]><a>&x;</a>").is_none());
        assert!(parse("<a>".repeat(50).as_bytes()).is_none());
        let x = parse(b"<n:a xmlns:n='u'><b> R&amp;D </b><c/></n:a>").unwrap();
        assert_eq!((x.name.as_str(), x.text("b")), ("a", Some("R&D")));
        assert_eq!(x.text("c"), None);
    }
}
