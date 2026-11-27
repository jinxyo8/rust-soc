//! Microsoft 365 audit logs through the Office 365 Management Activity API.
//!
//! Covers Entra ID sign-ins and directory changes (`Audit.AzureActiveDirectory`),
//! Exchange (`Audit.Exchange`), SharePoint and OneDrive (`Audit.SharePoint`),
//! Teams and the rest (`Audit.General`), and DLP (`DLP.All`).
//!
//! Setup in Entra ID: register an app, give it the Office 365 Management APIs
//! application permission `ActivityFeed.Read` (and `ActivityFeed.ReadDlp` for
//! DLP), grant admin consent, create a client secret, and put the secret in the
//! environment variable named by `client_secret_env`. Unified audit logging
//! must be on in the tenant.
//!
//! How it reads:
//!
//! 1. Gets a token with the client-credentials flow and keeps it until shortly
//!    before it expires (or the API answers 401).
//! 2. Starts the feed subscriptions once (an already-started feed is fine).
//! 3. For each content type, lists content blobs created since its cursor, in
//!    windows of at most 24 hours (the API's limit), following `NextPageUri`.
//! 4. Downloads each blob not seen before, parses its records with the `m365`
//!    parser and sends them to the WAL. Only then is the blob marked seen.
//! 5. After a window is done, moves the cursor to its end.
//!
//! Blobs can show up in listings a little after their creation time, so each
//! listing starts `overlap_minutes` before the cursor; blob ids already seen in
//! that overlap are skipped. Event ids come from record ids, so even a blob
//! read twice after a crash produces the same events.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::Value;
use tokio::sync::Mutex;

use crate::parsers::Parser;
use crate::registry::{BuildEnv, SourceConfig};
use crate::{IngestError, Result, Source, SourceContext};

/// Content types the API offers.
pub const CONTENT_TYPES: &[&str] = &[
    "Audit.AzureActiveDirectory",
    "Audit.Exchange",
    "Audit.SharePoint",
    "Audit.General",
    "DLP.All",
];

/// The API serves content from the last 7 days; stay just inside that.
const MAX_LOOKBACK_HOURS: u64 = 167;
/// Longest window one listing request may cover.
const MAX_WINDOW: chrono::Duration = chrono::Duration::hours(24);

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Options {
    tenant_id: String,
    client_id: String,
    /// Environment variable (or secrets-store name) holding the client secret.
    #[serde(default = "default_secret_env")]
    client_secret_env: String,
    #[serde(default = "default_content_types")]
    content_types: Vec<String>,
    #[serde(default = "default_interval")]
    poll_interval_secs: u64,
    /// How far back the first run reads (at most 167 hours).
    #[serde(default = "default_lookback")]
    lookback_hours: u64,
    #[serde(default = "default_overlap")]
    overlap_minutes: u64,
    /// `https://manage.office.com`; for GCC High `https://manage.office365.us`.
    #[serde(default = "default_api")]
    api_url: String,
    /// `https://login.microsoftonline.com`; for GCC High `https://login.microsoftonline.us`.
    #[serde(default = "default_login")]
    login_url: String,
    /// Sent as `PublisherIdentifier`, which gives this reader its own request quota.
    /// Defaults to the tenant id.
    #[serde(default)]
    publisher_id: Option<String>,
    #[serde(default = "yes")]
    start_subscriptions: bool,
}

fn default_secret_env() -> String {
    "SOC_M365_CLIENT_SECRET".into()
}
fn default_content_types() -> Vec<String> {
    [
        "Audit.AzureActiveDirectory",
        "Audit.Exchange",
        "Audit.SharePoint",
        "Audit.General",
    ]
    .map(String::from)
    .to_vec()
}
fn default_interval() -> u64 {
    300
}
fn default_lookback() -> u64 {
    24
}
fn default_overlap() -> u64 {
    30
}
fn default_api() -> String {
    "https://manage.office.com".into()
}
fn default_login() -> String {
    "https://login.microsoftonline.com".into()
}
fn yes() -> bool {
    true
}

/// One entry of a content listing.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ContentBlob {
    content_uri: String,
    content_id: String,
    #[serde(default)]
    content_created: Option<String>,
}

struct Token {
    value: String,
    refresh_at: Instant,
}

pub struct M365Source {
    name: String,
    opts: Options,
    parser: Arc<dyn Parser>,
    http: reqwest::Client,
    token: Mutex<Option<Token>>,
    subscribed: Mutex<bool>,
}

pub(crate) fn build(cfg: &SourceConfig, env: &BuildEnv) -> Result<Arc<dyn Source>> {
    Ok(Arc::new(M365Source::from_config(cfg, env)?))
}

fn api_err(what: &str, e: impl std::fmt::Display) -> IngestError {
    IngestError::Other(format!("M365 {what}: {e}"))
}

impl M365Source {
    pub fn from_config(cfg: &SourceConfig, env: &BuildEnv) -> Result<Self> {
        let opts: Options = cfg.options()?;
        let bad = |m: String| IngestError::Config(format!("source {}: {m}", cfg.name));
        if opts.tenant_id.trim().is_empty() || opts.client_id.trim().is_empty() {
            return Err(bad("tenant_id and client_id are required".into()));
        }
        if opts.content_types.is_empty() {
            return Err(bad("content_types is empty".into()));
        }
        for ct in &opts.content_types {
            if !CONTENT_TYPES.contains(&ct.as_str()) {
                return Err(bad(format!(
                    "unknown content type {ct:?} (known: {CONTENT_TYPES:?})"
                )));
            }
        }
        if opts.lookback_hours > MAX_LOOKBACK_HOURS {
            return Err(bad(format!(
                "lookback_hours may be at most {MAX_LOOKBACK_HOURS} (the API keeps 7 days)"
            )));
        }
        let parser = env
            .parsers
            .get("m365")
            .ok_or_else(|| bad("the m365 parser is not registered".into()))?;
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(60))
            .user_agent(concat!("rust-soc/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| bad(e.to_string()))?;
        Ok(Self {
            name: cfg.name.clone(),
            opts,
            parser,
            http,
            token: Mutex::new(None),
            subscribed: Mutex::new(false),
        })
    }

    fn publisher(&self) -> &str {
        self.opts
            .publisher_id
            .as_deref()
            .unwrap_or(&self.opts.tenant_id)
    }

    fn feed_url(&self, path: &str) -> String {
        format!(
            "{}/api/v1.0/{}/activity/feed/{path}",
            self.opts.api_url.trim_end_matches('/'),
            self.opts.tenant_id
        )
    }

    /// A valid access token; `fresh` forces a new one (after a 401).
    async fn token(&self, ctx: &SourceContext, fresh: bool) -> Result<String> {
        let mut g = self.token.lock().await;
        if !fresh
            && let Some(t) = g.as_ref()
            && Instant::now() < t.refresh_at
        {
            return Ok(t.value.clone());
        }
        let secret = ctx
            .secrets
            .get(&self.opts.client_secret_env)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                IngestError::Config(format!(
                    "source {}: client secret not found in {}",
                    self.name, self.opts.client_secret_env
                ))
            })?;
        let url = format!(
            "{}/{}/oauth2/v2.0/token",
            self.opts.login_url.trim_end_matches('/'),
            self.opts.tenant_id
        );
        let scope = format!("{}/.default", self.opts.api_url.trim_end_matches('/'));
        let resp = self
            .http
            .post(url)
            .form(&[
                ("grant_type", "client_credentials"),
                ("client_id", self.opts.client_id.as_str()),
                ("client_secret", secret.as_str()),
                ("scope", scope.as_str()),
            ])
            .send()
            .await
            .map_err(|e| api_err("token request", e))?;
        let status = resp.status();
        let body: Value = resp.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            // Entra's error text names the problem (bad secret, missing consent) and no secret.
            let why = body["error_description"]
                .as_str()
                .or(body["error"].as_str())
                .unwrap_or("no details");
            return Err(api_err(
                "sign-in",
                format!("{status}: {}", why.lines().next().unwrap_or(why)),
            ));
        }
        let value = body["access_token"]
            .as_str()
            .ok_or_else(|| api_err("sign-in", "no access_token"))?
            .to_string();
        let ttl = body["expires_in"].as_u64().unwrap_or(3600);
        *g = Some(Token {
            value: value.clone(),
            refresh_at: Instant::now() + Duration::from_secs(ttl.saturating_sub(300).max(60)),
        });
        Ok(value)
    }

    /// Sends a request with the token, retrying once with a new token on 401.
    async fn call(
        &self,
        ctx: &SourceContext,
        method: reqwest::Method,
        url: &str,
    ) -> Result<reqwest::Response> {
        for attempt in 0..2 {
            let token = self.token(ctx, attempt == 1).await?;
            let resp = self
                .http
                .request(method.clone(), url)
                .bearer_auth(token)
                .header(reqwest::header::CONTENT_LENGTH, "0")
                .send()
                .await
                .map_err(|e| api_err("request", e))?;
            if resp.status() == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
                continue;
            }
            return Ok(resp);
        }
        unreachable!("loop returns on the second attempt")
    }

    /// Adds `PublisherIdentifier` unless the URL (e.g. a `NextPageUri`) has it.
    fn with_publisher(&self, url: &str) -> String {
        if url.contains("PublisherIdentifier=") {
            url.to_string()
        } else {
            let sep = if url.contains('?') { '&' } else { '?' };
            format!("{url}{sep}PublisherIdentifier={}", self.publisher())
        }
    }

    async fn start_subscriptions(&self, ctx: &SourceContext) -> Result<()> {
        for ct in &self.opts.content_types {
            let url = self
                .with_publisher(&self.feed_url(&format!("subscriptions/start?contentType={ct}")));
            let resp = self.call(ctx, reqwest::Method::POST, &url).await?;
            let status = resp.status();
            let text = resp.text().await.unwrap_or_default();
            // AF20024: the subscription is already enabled.
            if !status.is_success() && !text.contains("AF20024") {
                return Err(api_err(
                    &format!("starting {ct} subscription"),
                    format!("{status}: {text}"),
                ));
            }
        }
        Ok(())
    }

    /// Lists blobs created in `[from, to)`, across all pages.
    async fn list(
        &self,
        ctx: &SourceContext,
        ct: &str,
        from: DateTime<Utc>,
        to: DateTime<Utc>,
    ) -> Result<Vec<ContentBlob>> {
        let fmt = |t: DateTime<Utc>| t.format("%Y-%m-%dT%H:%M:%S").to_string();
        let mut url = Some(self.with_publisher(&self.feed_url(&format!(
            "subscriptions/content?contentType={ct}&startTime={}&endTime={}",
            fmt(from),
            fmt(to)
        ))));
        let mut out = Vec::new();
        while let Some(u) = url.take() {
            let resp = self.call(ctx, reqwest::Method::GET, &u).await?;
            let status = resp.status();
            let next = resp
                .headers()
                .get("NextPageUri")
                .and_then(|v| v.to_str().ok())
                .filter(|s| !s.is_empty())
                .map(|s| self.with_publisher(s));
            let text = resp.text().await.map_err(|e| api_err("listing", e))?;
            if !status.is_success() {
                return Err(api_err(
                    &format!("listing {ct}"),
                    format!("{status}: {text}"),
                ));
            }
            let page: Vec<ContentBlob> =
                serde_json::from_str(&text).map_err(|e| api_err("listing", e))?;
            out.extend(page);
            url = next;
        }
        Ok(out)
    }

    /// Downloads one blob, parses its records and sends them to the WAL.
    async fn ingest_blob(&self, ctx: &SourceContext, blob: &ContentBlob) -> Result<usize> {
        let resp = self
            .call(
                ctx,
                reqwest::Method::GET,
                &self.with_publisher(&blob.content_uri),
            )
            .await?;
        let status = resp.status();
        let bytes = resp.bytes().await.map_err(|e| api_err("download", e))?;
        if !status.is_success() {
            return Err(api_err(&format!("downloading {}", blob.content_id), status));
        }
        ctx.metrics
            .bytes
            .fetch_add(bytes.len() as u64, Ordering::Relaxed);
        let records: Vec<Value> = match serde_json::from_slice(&bytes) {
            Ok(r) => r,
            Err(e) => {
                ctx.parse_failed(
                    &blob.content_id,
                    &format!("blob is not a JSON array: {e}"),
                    &String::from_utf8_lossy(&bytes),
                );
                return Ok(0);
            }
        };
        let mut events = Vec::with_capacity(records.len());
        for (i, r) in records.iter().enumerate() {
            let text = r.to_string();
            match self.parser.parse(&self.name, &text) {
                Ok(ev) => events.extend(ev),
                Err(e) => ctx.parse_failed(&format!("{}#{i}", blob.content_id), &e.0, &text),
            }
        }
        let n = events.len();
        ctx.out.send(events).await?;
        Ok(n)
    }

    fn load_seen(&self, ctx: &SourceContext, ct: &str) -> BTreeMap<String, String> {
        ctx.checkpoints
            .get(&self.name, &format!("seen/{ct}"))
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save_seen(
        &self,
        ctx: &SourceContext,
        ct: &str,
        seen: &BTreeMap<String, String>,
    ) -> Result<()> {
        ctx.checkpoints.set(
            &self.name,
            &format!("seen/{ct}"),
            &serde_json::to_string(seen).expect("map serializes"),
        )
    }

    /// Reads one content type up to `now`. Returns events sent.
    pub async fn poll_content_type(
        &self,
        ctx: &SourceContext,
        ct: &str,
        now: DateTime<Utc>,
    ) -> Result<usize> {
        let cursor_key = format!("cursor/{ct}");
        let overlap = chrono::Duration::minutes(self.opts.overlap_minutes as i64);
        let earliest = now - chrono::Duration::hours(MAX_LOOKBACK_HOURS as i64);
        let cursor = ctx
            .checkpoints
            .get(&self.name, &cursor_key)
            .and_then(|s| DateTime::parse_from_rfc3339(&s).ok())
            .map(|d| d.with_timezone(&Utc))
            .unwrap_or_else(|| now - chrono::Duration::hours(self.opts.lookback_hours as i64));
        if cursor < earliest {
            tracing::warn!(source = %self.name, content_type = ct, %cursor, "M365 cursor is older than the API keeps (7 days); some content was missed");
        }
        let mut start = (cursor - overlap).max(earliest);
        let mut seen = self.load_seen(ctx, ct);
        let mut sent = 0;
        while start < now && !ctx.shutdown.is_cancelled() {
            let end = (start + MAX_WINDOW).min(now);
            for blob in self.list(ctx, ct, start, end).await? {
                if seen.contains_key(&blob.content_id) {
                    continue;
                }
                sent += self.ingest_blob(ctx, &blob).await?;
                // Seen only after the WAL has the events.
                seen.insert(
                    blob.content_id.clone(),
                    blob.content_created.clone().unwrap_or_default(),
                );
                self.save_seen(ctx, ct, &seen)?;
            }
            // Forget ids older than any future listing can return.
            let keep_after = end - overlap - chrono::Duration::hours(1);
            seen.retain(|_, created| {
                DateTime::parse_from_rfc3339(created)
                    .map(|c| c.with_timezone(&Utc) >= keep_after)
                    .unwrap_or(true)
            });
            self.save_seen(ctx, ct, &seen)?;
            ctx.checkpoints
                .set(&self.name, &cursor_key, &end.to_rfc3339())?;
            start = end;
        }
        Ok(sent)
    }

    /// One poll over every content type. Errors in one type do not stop the others.
    pub async fn poll_once(&self, ctx: &SourceContext, now: DateTime<Utc>) -> Result<usize> {
        if self.opts.start_subscriptions {
            let mut done = self.subscribed.lock().await;
            if !*done {
                self.start_subscriptions(ctx).await?;
                *done = true;
            }
        }
        let mut total = 0;
        for ct in &self.opts.content_types {
            match self.poll_content_type(ctx, ct, now).await {
                Ok(n) => total += n,
                Err(e @ IngestError::Config(_)) => return Err(e),
                Err(e) => {
                    ctx.metrics.errors.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(source = %self.name, content_type = %ct, error = %e, "M365 poll failed; will retry");
                }
            }
        }
        Ok(total)
    }
}

#[async_trait]
impl Source for M365Source {
    fn name(&self) -> &str {
        &self.name
    }

    async fn run(&self, ctx: SourceContext) -> Result<()> {
        let every = Duration::from_secs(self.opts.poll_interval_secs.max(60));
        tracing::info!(source = %self.name, tenant = %self.opts.tenant_id, content_types = ?self.opts.content_types, "M365 audit source polling");
        loop {
            match self.poll_once(&ctx, Utc::now()).await {
                Ok(_) => {}
                // A missing secret will not fix itself; say so and stop.
                Err(e @ IngestError::Config(_)) => return Err(e),
                Err(e) => {
                    ctx.metrics.errors.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(source = %self.name, error = %e, "M365 poll failed; will retry");
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(every) => {}
                _ = ctx.shutdown.cancelled() => return Ok(()),
            }
        }
    }
}

#[cfg(test)]
mod tests;
