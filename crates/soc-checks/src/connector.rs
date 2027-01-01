//! What a source of inventory must do. A connector makes one request at a
//! time and says what came back; the runner owns paging, retries, limits,
//! deadlines and counting, so every connector gets the same ones.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};

use crate::model::{Records, ScopeInfo};

/// Why a scope could not be read. The kind and a sentence of our own; never
/// text from the provider, which can hold tokens or record contents.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
#[error("{detail}")]
pub struct ReadError {
    pub kind: ErrorKind,
    pub detail: String,
    /// More exactly than the kind, where the source tells.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cause: Option<Cause>,
    /// How long the provider asked to wait.
    #[serde(skip)]
    pub retry_after: Option<Duration>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    /// The account may not read this.
    Denied,
    /// The credentials are missing, wrong or no longer valid.
    Credentials,
    RateLimited,
    Timeout,
    /// No connection: DNS, VPN, TLS or a refused port.
    Unreachable,
    /// The provider failed (5xx).
    Provider,
    /// An answer that does not have the expected shape.
    BadResponse,
    /// The credentials belong to another account than the scope's.
    WrongAccount,
    /// The scope is larger than a limit, or its pages do not end.
    Limit,
    Deadline,
    Canceled,
    Interrupted,
    Config,
    Internal,
}

/// What went wrong between this server and a HIDS behind an MCP server, the
/// bridge. Each names what somebody has to look at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cause {
    /// No token is stored; the bridge was not contacted.
    TokenNotSet,
    /// The program that prints the token failed; the bridge was not
    /// contacted.
    TokenCommand,
    /// Nothing answers at the bridge's address.
    BridgeDown,
    /// The bridge is a program on this machine, and it does not start.
    BridgeNotStarted,
    BridgeTimeout,
    /// The bridge answered with an error, or with something else than the
    /// MCP that rust-soc speaks.
    BridgeFailed,
    TokenRejected,
    TokenDenied,
    ToolMissing,
    /// It does not say that it only reads, or is not described correctly.
    ToolRefused,
    /// The tool was called, and neither it nor the HIDS answered in time.
    AnswerTimeout,
    CallRefused,
    /// The tool answered that it failed: the HIDS behind it.
    UpstreamFailed,
}

/// A step of a connection test, in order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Token,
    Bridge,
    Tool,
    Answer,
}

impl Stage {
    /// What it means that a test ran out of time in this stage.
    pub fn timed_out(self) -> Cause {
        match self {
            Stage::Token => Cause::TokenCommand,
            Stage::Bridge | Stage::Tool => Cause::BridgeTimeout,
            Stage::Answer => Cause::AnswerTimeout,
        }
    }
}

/// The stages of one connection test that passed.
#[derive(Debug, Default)]
pub struct Passed(AtomicUsize);

impl Passed {
    pub fn one_more(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    pub fn count(&self) -> usize {
        self.0.load(Ordering::Relaxed)
    }
}

impl ReadError {
    pub fn new(kind: ErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
            cause: None,
            retry_after: None,
        }
    }

    pub fn because(mut self, cause: Cause) -> Self {
        self.cause = Some(cause);
        self
    }

    /// Worth another try. Denied access and bad credentials are not: a
    /// repeat can lock an account and never helps.
    pub fn transient(&self) -> bool {
        matches!(
            self.kind,
            ErrorKind::RateLimited
                | ErrorKind::Timeout
                | ErrorKind::Unreachable
                | ErrorKind::Provider
        )
    }
}

/// One page of a scope.
#[derive(Debug, Clone)]
pub struct Page {
    pub records: Records,
    /// Token of the next page; `None` on the last.
    pub next: Option<String>,
    /// How many records the whole scope holds, when the provider says.
    pub total: Option<u64>,
}

/// Longest credential taken; temporary ones run to a few thousand bytes.
const MAX_CREDENTIAL: usize = 16 * 1024;

/// A field of the credentials a connector takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CredentialField {
    pub name: &'static str,
    pub required: bool,
}

/// Credentials somebody gives for one run, by field. They are in memory
/// until the run ends and are written nowhere.
#[derive(Clone, Default, Deserialize)]
#[serde(transparent)]
pub struct Given(BTreeMap<String, String>);

/// Tells that there are some, and never what they are.
impl fmt::Debug for Given {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Given({} fields)", self.0.len())
    }
}

impl<const N: usize> From<[(&str, &str); N]> for Given {
    fn from(v: [(&str, &str); N]) -> Self {
        Self(v.map(|(k, v)| (k.into(), v.into())).into())
    }
}

impl Given {
    /// The value of each field, in order. The message names fields of ours
    /// and quotes nothing that was given.
    pub fn values(&self, fields: &[CredentialField]) -> Result<Vec<Option<String>>, String> {
        let names = || fields.iter().map(|f| f.name).collect::<Vec<_>>().join(", ");
        if self.0.keys().any(|k| !fields.iter().any(|f| f.name == k)) {
            return Err(format!("the credentials of this connector are {}", names()));
        }
        let value = |f: &CredentialField| {
            let v = self.0.get(f.name).map_or("", |v| v.trim());
            if v.is_empty() {
                return match f.required {
                    true => Err(format!("{} is missing", f.name)),
                    false => Ok(None),
                };
            }
            if v.len() > MAX_CREDENTIAL || !v.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(format!(
                    "{} is not a credential: it is too long, or holds a space or other sign",
                    f.name
                ));
            }
            Ok(Some(v.to_string()))
        };
        fields.iter().map(value).collect()
    }
}

#[async_trait]
pub trait Connector: Send + Sync {
    /// The scopes this connector serves. Reads nothing from the provider.
    fn scopes(&self) -> Vec<ScopeInfo>;

    /// What [`Connector::with_credentials`] takes; empty when it takes none.
    fn credential_fields(&self) -> &'static [CredentialField] {
        &[]
    }

    /// Whether the credentials it would use by itself are there. Says
    /// nothing about whether they still work.
    fn has_credentials(&self) -> bool {
        true
    }

    /// The same connector with credentials given for one run in place of
    /// the stored ones.
    fn with_credentials(&self, _: &Given) -> Result<Arc<dyn Connector>, String> {
        Err("this connector takes no credentials for one run".into())
    }

    /// True when [`Connector::identify`] makes a request.
    fn identifies(&self) -> bool {
        false
    }

    /// Checks that the credentials belong to the scope's account, with one
    /// request, before any page is read.
    async fn identify(&self, _scope: &ScopeInfo) -> Result<(), ReadError> {
        Ok(())
    }

    /// Reads one page with one request.
    async fn page(&self, scope: &ScopeInfo, token: Option<&str>) -> Result<Page, ReadError>;

    /// The stages [`Connector::test`] tells apart; empty when it does not.
    fn stages(&self) -> &'static [Stage] {
        &[]
    }

    /// The connection test: one bounded read. The default reads the first
    /// page and drops it. A connector with stages counts each in `passed`
    /// once this test, and no earlier one, showed that it works.
    async fn test(&self, scope: &ScopeInfo, _passed: &Passed) -> Result<(), ReadError> {
        if self.identifies() {
            self.identify(scope).await
        } else {
            self.page(scope, None).await.map(|_| ())
        }
    }
}
