//! What the direct connectors share: one HTTP request with no redirect, a
//! size limit, and errors in our own words. A provider's text never gets
//! into an error: it can hold account details or parts of a request.

use std::time::Duration;

use reqwest::{Client, RequestBuilder, StatusCode};

use crate::connector::{ErrorKind, ReadError};

/// Largest answer read. A page of 1,000 instances is a few MB.
const MAX_BODY: usize = 32 * 1024 * 1024;

/// `local`: for a made-up provider on this computer, reached without the
/// environment's proxy.
pub fn client(local: bool) -> Result<Client, String> {
    let b = Client::builder()
        // A redirect would carry the credentials to another address.
        .redirect(reqwest::redirect::Policy::none())
        // The runner has its own limit; this one stops a request it lost.
        .timeout(Duration::from_secs(120))
        .user_agent(concat!("rust-soc/", env!("CARGO_PKG_VERSION")));
    let b = if local { b.no_proxy() } else { b };
    b.build().map_err(|e| e.to_string())
}

/// An address to use instead of the provider's, for a made-up provider:
/// this computer only, so real credentials cannot be sent elsewhere.
pub fn check_endpoint(u: &str) -> Result<(), String> {
    let bad = || "endpoint is for a mock on this computer: http://127.0.0.1:<port>".to_string();
    let url = reqwest::Url::parse(u).map_err(|_| bad())?;
    let host = url.host_str().unwrap_or_default();
    let local = ["127.0.0.1", "localhost", "[::1]", "host.docker.internal"].contains(&host);
    if !local || !url.username().is_empty() || url.path() != "/" || url.query().is_some() {
        return Err(bad());
    }
    Ok(())
}

pub struct Answer {
    pub status: StatusCode,
    pub body: Vec<u8>,
    pub retry_after: Option<Duration>,
}

fn sent(e: reqwest::Error) -> ReadError {
    if e.is_timeout() {
        ReadError::new(ErrorKind::Timeout, "the provider did not answer in time")
    } else {
        ReadError::new(
            ErrorKind::Unreachable,
            "no connection to the provider: check the network, VPN, proxy and TLS trust",
        )
    }
}

pub async fn send(req: RequestBuilder) -> Result<Answer, ReadError> {
    let mut r = req.send().await.map_err(sent)?;
    let status = r.status();
    let retry_after = r
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok()?.trim().parse().ok())
        .map(Duration::from_secs);
    let mut body = Vec::new();
    while let Some(chunk) = r.chunk().await.map_err(sent)? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err(ReadError::new(
                ErrorKind::Limit,
                "the provider's answer is larger than 32 MB",
            ));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Answer {
        status,
        body,
        retry_after,
    })
}

/// An answer that is not a success, by its status alone.
pub fn refused(status: u16, retry_after: Option<Duration>) -> ReadError {
    let (kind, why) = match status {
        401 => (
            ErrorKind::Credentials,
            "the credentials are missing, wrong or expired",
        ),
        403 => (ErrorKind::Denied, "the account may not read this"),
        429 => (ErrorKind::RateLimited, "too many requests"),
        300..=399 => (
            ErrorKind::BadResponse,
            "a redirect, which is never followed",
        ),
        500..=599 => (ErrorKind::Provider, "the provider failed"),
        _ => (ErrorKind::BadResponse, "the provider refused the request"),
    };
    let mut e = ReadError::new(kind, format!("{why} (HTTP {status})"));
    e.retry_after = retry_after;
    e
}
