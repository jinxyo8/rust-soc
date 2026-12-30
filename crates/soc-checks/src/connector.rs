//! What a source of inventory must do. A connector makes one request at a
//! time and says what came back; the runner owns paging, retries, limits,
//! deadlines and counting, so every connector gets the same ones.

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

impl ReadError {
    pub fn new(kind: ErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
            retry_after: None,
        }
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

#[async_trait]
pub trait Connector: Send + Sync {
    /// The scopes this connector serves. Reads nothing from the provider.
    fn scopes(&self) -> Vec<ScopeInfo>;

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

    /// The connection test: one bounded read. The default reads the first
    /// page and drops it.
    async fn test(&self, scope: &ScopeInfo) -> Result<(), ReadError> {
        if self.identifies() {
            self.identify(scope).await
        } else {
            self.page(scope, None).await.map(|_| ())
        }
    }
}
