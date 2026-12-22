//! OpenID Connect sign-in (ADR 0039): the authorization code flow with PKCE
//! and a nonce, against any provider with discovery (Google Workspace,
//! Microsoft Entra ID, Okta, Keycloak, Authentik).
//!
//! 1. [`Oidc::begin`] gives the provider's sign-in URL and remembers the
//!    PKCE verifier and nonce under a random `state` for ten minutes.
//! 2. The provider sends the browser back with `code` and `state`;
//!    [`Oidc::finish`] exchanges the code, checks the ID token (signature,
//!    issuer, audience, expiry, nonce) and maps the role claim to a role.
//! 3. The server then calls [`crate::AuthService::sso_sign_in`].
//!
//! The provider is read once (discovery and signing keys) and again after
//! an hour, so a provider that is down does not stop the server from
//! starting. The HTTP client follows no redirects.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration as StdDuration, Instant};

use base64::Engine;
use chrono::{DateTime, Duration, Utc};
use openidconnect::core::{CoreAuthenticationFlow, CoreClient, CoreProviderMetadata};
use openidconnect::{
    AuthorizationCode, ClientId, ClientSecret, CsrfToken, IssuerUrl, Nonce, PkceCodeChallenge,
    PkceCodeVerifier, RedirectUrl, Scope, TokenResponse,
};
use serde::Deserialize;
use serde_json::Value;

use crate::{Role, SsoIdentity, ct_eq, new_token, sha256_hex};

/// `[auth.oidc]` in the server config.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// The provider's issuer URL, e.g. `https://accounts.google.com` or
    /// `https://login.microsoftonline.com/<tenant>/v2.0`.
    pub issuer: String,
    pub client_id: String,
    /// The stored secret or environment variable that holds the client
    /// secret; leave out for a public client (PKCE only).
    #[serde(default)]
    pub client_secret_env: Option<String>,
    /// Where the provider sends the browser back: this server's
    /// `/api/v1/auth/oidc/callback`, as registered with the provider.
    pub redirect_url: String,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    /// The ID token claim whose values (a string or a list) pick the role.
    #[serde(default = "default_role_claim")]
    pub role_claim: String,
    /// Claim values that make a user an admin.
    #[serde(default)]
    pub admin_groups: Vec<String>,
    /// Claim values that make a user an analyst.
    #[serde(default)]
    pub analyst_groups: Vec<String>,
    /// The role of everyone else: `viewer`, or `none` to refuse them. Left
    /// out, it is `viewer`, except at a provider that anyone can have an
    /// account with ([`shared_issuer`]) and no `allowed_domains`: `none`.
    #[serde(default)]
    pub default_role: Option<DefaultRole>,
    /// Only users of these organizations may sign in: the ID token's `hd`
    /// claim (Google Workspace), or without one the domain of an email
    /// address that the provider confirmed. Empty: any user of the provider.
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    /// Refuse sign-ins whose ID token does not say the provider did a
    /// multi-factor step (`amr` contains `mfa`).
    #[serde(default)]
    pub require_mfa_claim: bool,
    /// The sign-in button's text.
    #[serde(default = "default_label")]
    pub label: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DefaultRole {
    Viewer,
    None,
}

/// Whether people of many organizations, or anyone at all, sign in with
/// this issuer, so an account there says nothing about who someone works
/// for. Providers that give each organization an issuer of its own (Okta,
/// Keycloak, an Entra ID tenant) are not listed.
pub fn shared_issuer(issuer: &str) -> bool {
    let i = issuer.trim().to_ascii_lowercase();
    let rest = i.split_once("://").map_or(i.as_str(), |(_, r)| r);
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    match host.split(':').next().unwrap_or(host) {
        "accounts.google.com"
        | "appleid.apple.com"
        | "gitlab.com"
        | "slack.com"
        | "login.salesforce.com"
        | "www.linkedin.com"
        | "www.facebook.com"
        | "login.yahoo.com"
        | "api.login.yahoo.com"
        | "id.twitch.tv" => true,
        // The tenant for personal accounts, and the addresses for any tenant.
        "login.microsoftonline.com" | "sts.windows.net" => matches!(
            path.split('/').next().unwrap_or(""),
            "common" | "organizations" | "consumers" | "9188040d-6c67-4c5b-b112-36a304b66dad"
        ),
        "login.live.com" => true,
        _ => false,
    }
}

fn default_scopes() -> Vec<String> {
    vec!["openid".into(), "email".into(), "profile".into()]
}

fn default_role_claim() -> String {
    "groups".into()
}

fn default_label() -> String {
    "Sign in with single sign-on".into()
}

impl OidcConfig {
    /// Problems with the settings, for startup.
    pub fn check(&self) -> Result<(), String> {
        IssuerUrl::new(self.issuer.clone()).map_err(|e| format!("issuer: {e}"))?;
        RedirectUrl::new(self.redirect_url.clone()).map_err(|e| format!("redirect_url: {e}"))?;
        if self.client_id.trim().is_empty() {
            return Err("client_id is empty".into());
        }
        if self.role_claim.trim().is_empty() {
            return Err("role_claim is empty".into());
        }
        if let Some(d) = self
            .allowed_domains
            .iter()
            .find(|d| d.trim().is_empty() || d.contains(['@', '/', '*', ' ']))
        {
            return Err(format!(
                "allowed_domains: `{d}` must be a domain like example.com"
            ));
        }
        Ok(())
    }

    /// The role of a user in no group, `default_role` left out included.
    pub fn everyone_else(&self) -> DefaultRole {
        self.default_role.unwrap_or(
            if shared_issuer(&self.issuer) && self.allowed_domains.is_empty() {
                DefaultRole::None
            } else {
                DefaultRole::Viewer
            },
        )
    }

    /// The settings let anyone with an account at a shared provider in:
    /// they would read every log.
    pub fn open_to_anyone(&self) -> bool {
        shared_issuer(&self.issuer)
            && self.allowed_domains.is_empty()
            && self.everyone_else() == DefaultRole::Viewer
    }

    /// Whether a user is of an allowed organization: `hd` is the ID token's
    /// claim, `email` an address that the provider confirmed.
    fn domain_allowed(&self, hd: Option<&str>, email: Option<&str>) -> bool {
        if self.allowed_domains.is_empty() {
            return true;
        }
        let domain = match hd {
            Some(d) => Some(d),
            None => email.and_then(|e| e.rsplit_once('@')).map(|(_, d)| d),
        };
        domain.is_some_and(|d| {
            self.allowed_domains
                .iter()
                .any(|a| a.trim().eq_ignore_ascii_case(d.trim()))
        })
    }

    /// The issuer is plain `http://`, which only a test provider should be.
    pub fn insecure_issuer(&self) -> bool {
        self.issuer
            .trim()
            .to_ascii_lowercase()
            .starts_with("http://")
    }

    /// The role for the role claim's values: admin, then analyst, then the
    /// default (`None` refuses).
    pub fn role_for(&self, values: &[String]) -> Option<Role> {
        let has = |groups: &[String]| values.iter().any(|v| groups.iter().any(|g| g == v));
        if has(&self.admin_groups) {
            Some(Role::Admin)
        } else if has(&self.analyst_groups) {
            Some(Role::Analyst)
        } else {
            match self.everyone_else() {
                DefaultRole::Viewer => Some(Role::Viewer),
                DefaultRole::None => None,
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum OidcError {
    /// The provider could not be reached or answered something unusable.
    #[error("identity provider: {0}")]
    Provider(String),
    /// The sign-in came back unknown, expired or used.
    #[error("the sign-in expired or was already used; start again")]
    State,
    /// The ID token or its claims were refused.
    #[error("sign-in refused: {0}")]
    Refused(String),
}

/// A sign-in that went to the provider and has not come back yet.
struct Pending {
    verifier: String,
    nonce: String,
    /// SHA-256 of the secret the browser that started it keeps in a cookie.
    browser: String,
    created: DateTime<Utc>,
}

/// A new sign-in: send the browser to `url`, and give it `browser` to keep
/// (a short-lived cookie) for [`Oidc::finish`].
#[derive(Debug, Clone)]
pub struct Begun {
    pub url: String,
    pub browser: String,
}

const PENDING_TTL_MINUTES: i64 = 10;
const MAX_PENDING: usize = 1000;
const METADATA_TTL: StdDuration = StdDuration::from_secs(3600);
const MAX_RESPONSE: usize = 1 << 20;

/// What a checked ID token says.
#[derive(Debug, Clone)]
pub struct SignedIn {
    pub identity: SsoIdentity,
    /// The role the role claim maps to; `None` refuses the user.
    pub role: Option<Role>,
    /// The role claim's values, for the audit log.
    pub groups: Vec<String>,
}

/// One configured provider.
pub struct Oidc {
    cfg: OidcConfig,
    secret: Option<String>,
    http: reqwest::Client,
    metadata: Mutex<Option<(CoreProviderMetadata, Instant)>>,
    pending: Mutex<HashMap<String, Pending>>,
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct HttpError(String);

impl Oidc {
    /// `secret`: the client secret, read by the caller from `client_secret_env`.
    pub fn new(cfg: OidcConfig, secret: Option<String>) -> Result<Self, String> {
        cfg.check()?;
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(StdDuration::from_secs(15))
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self {
            cfg,
            secret,
            http,
            metadata: Mutex::new(None),
            pending: Mutex::default(),
        })
    }

    pub fn config(&self) -> &OidcConfig {
        &self.cfg
    }

    async fn send(
        http: reqwest::Client,
        req: openidconnect::HttpRequest,
    ) -> Result<openidconnect::HttpResponse, HttpError> {
        let (parts, body) = req.into_parts();
        let resp = http
            .request(parts.method, parts.uri.to_string())
            .headers(parts.headers)
            .body(body)
            .send()
            .await
            .map_err(|e| HttpError(e.to_string()))?;
        let status = resp.status();
        let headers = resp.headers().clone();
        let mut resp = resp;
        let mut bytes = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|e| HttpError(e.to_string()))? {
            if bytes.len() + chunk.len() > MAX_RESPONSE {
                return Err(HttpError("answer larger than 1 MiB".into()));
            }
            bytes.extend_from_slice(&chunk);
        }
        let mut out = http::Response::new(bytes);
        *out.status_mut() = status;
        *out.headers_mut() = headers;
        Ok(out)
    }

    async fn provider(&self, fresh: bool) -> Result<CoreProviderMetadata, OidcError> {
        if !fresh
            && let Some((m, at)) = self.metadata.lock().expect("oidc lock").as_ref()
            && at.elapsed() < METADATA_TTL
        {
            return Ok(m.clone());
        }
        let http = self.http.clone();
        let client = move |r| Self::send(http.clone(), r);
        let issuer = IssuerUrl::new(self.cfg.issuer.clone())
            .map_err(|e| OidcError::Provider(e.to_string()))?;
        let m = CoreProviderMetadata::discover_async(issuer, &client)
            .await
            .map_err(|e| OidcError::Provider(format!("discovery: {e}")))?;
        *self.metadata.lock().expect("oidc lock") = Some((m.clone(), Instant::now()));
        Ok(m)
    }

    fn redirect(&self) -> RedirectUrl {
        RedirectUrl::new(self.cfg.redirect_url.clone()).expect("checked in new")
    }

    /// The provider's sign-in URL for a new sign-in, and the secret that
    /// ties it to the browser (login CSRF, RFC 6749 section 10.12).
    pub async fn begin(&self, now: DateTime<Utc>) -> Result<Begun, OidcError> {
        let m = self.provider(false).await?;
        let client = CoreClient::from_provider_metadata(
            m,
            ClientId::new(self.cfg.client_id.clone()),
            self.secret.clone().map(ClientSecret::new),
        )
        .set_redirect_uri(self.redirect());
        let (challenge, verifier) = PkceCodeChallenge::new_random_sha256();
        let mut req = client.authorize_url(
            CoreAuthenticationFlow::AuthorizationCode,
            CsrfToken::new_random,
            Nonce::new_random,
        );
        for s in self.cfg.scopes.iter().filter(|s| *s != "openid") {
            req = req.add_scope(Scope::new(s.clone()));
        }
        let (url, state, nonce) = req.set_pkce_challenge(challenge).url();
        let browser = new_token();
        let mut p = self.pending.lock().expect("oidc lock");
        p.retain(|_, x| now - x.created < Duration::minutes(PENDING_TTL_MINUTES));
        // Full (a script calling the open login route): the oldest waiting
        // sign-in makes room, so sign-in is never refused outright.
        while p.len() >= MAX_PENDING {
            let Some(oldest) = p
                .iter()
                .min_by_key(|(_, x)| x.created)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            p.remove(&oldest);
        }
        p.insert(
            sha256_hex(state.secret()),
            Pending {
                verifier: verifier.secret().clone(),
                nonce: nonce.secret().clone(),
                browser: sha256_hex(&browser),
                created: now,
            },
        );
        Ok(Begun {
            url: url.to_string(),
            browser,
        })
    }

    /// Finishes a sign-in the provider sent back, in the browser that
    /// started it (`browser`: the secret from [`Oidc::begin`], from its
    /// cookie). Each `state` works once, whoever presents it.
    pub async fn finish(
        &self,
        code: &str,
        state: &str,
        browser: Option<&str>,
        now: DateTime<Utc>,
    ) -> Result<SignedIn, OidcError> {
        let pending = self
            .pending
            .lock()
            .expect("oidc lock")
            .remove(&sha256_hex(state))
            .filter(|p| now - p.created < Duration::minutes(PENDING_TTL_MINUTES))
            .ok_or(OidcError::State)?;
        let same_browser =
            browser.is_some_and(|b| ct_eq(sha256_hex(b).as_bytes(), pending.browser.as_bytes()));
        if !same_browser {
            return Err(OidcError::State);
        }
        let m = self.provider(false).await?;
        let client = CoreClient::from_provider_metadata(
            m,
            ClientId::new(self.cfg.client_id.clone()),
            self.secret.clone().map(ClientSecret::new),
        )
        .set_redirect_uri(self.redirect());
        let http = self.http.clone();
        let send = move |r| Self::send(http.clone(), r);
        let token = client
            .exchange_code(AuthorizationCode::new(code.to_string()))
            .map_err(|e| OidcError::Provider(e.to_string()))?
            .set_pkce_verifier(PkceCodeVerifier::new(pending.verifier))
            .request_async(&send)
            .await
            .map_err(|e| OidcError::Provider(format!("token exchange: {e}")))?;
        let id_token = token
            .id_token()
            .ok_or_else(|| OidcError::Refused("the provider sent no ID token".into()))?;
        let nonce = Nonce::new(pending.nonce);
        let claims = match id_token.claims(&client.id_token_verifier(), &nonce) {
            Ok(c) => c.clone(),
            Err(e) => {
                // The provider may have rotated its keys: read them again
                // for next time, and refuse this one.
                let _ = self.provider(true).await;
                return Err(OidcError::Refused(format!("ID token: {e}")));
            }
        };
        // The token's signature is checked; read the role claim from the
        // same token's payload, whatever shape the provider gives it.
        let raw = serde_json::to_value(id_token)
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_default();
        let payload = raw
            .split('.')
            .nth(1)
            .and_then(|p| {
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(p)
                    .ok()
            })
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .unwrap_or(Value::Null);
        let mut groups = claim_values(&payload[self.cfg.role_claim.as_str()]);
        // An address the provider has not confirmed gives no role.
        if self.cfg.role_claim == "email" && claims.email_verified() != Some(true) {
            groups.clear();
        }
        if self.cfg.require_mfa_claim {
            let mfa = claims
                .auth_method_refs()
                .is_some_and(|a| a.iter().any(|m| m.as_str() == "mfa"));
            if !mfa {
                return Err(OidcError::Refused(
                    "the provider did not report a multi-factor sign-in (amr has no mfa)".into(),
                ));
            }
        }
        let confirmed = claims
            .email()
            .filter(|_| claims.email_verified() == Some(true))
            .map(|e| e.as_str());
        if !self.cfg.domain_allowed(payload["hd"].as_str(), confirmed) {
            return Err(OidcError::Refused(
                "the user is of no domain in allowed_domains".into(),
            ));
        }
        let email = claims
            .email()
            .filter(|_| claims.email_verified() != Some(false))
            .map(|e| e.as_str().to_string());
        let username = email
            .or_else(|| claims.preferred_username().map(|u| u.as_str().to_string()))
            .unwrap_or_else(|| claims.subject().as_str().to_string());
        let display_name = claims
            .name()
            .and_then(|n| n.get(None))
            .map(|n| n.as_str().to_string());
        Ok(SignedIn {
            identity: SsoIdentity {
                issuer: claims.issuer().as_str().to_string(),
                subject: claims.subject().as_str().to_string(),
                username,
                display_name,
            },
            role: self.cfg.role_for(&groups),
            groups,
        })
    }
}

/// A claim as strings: one string, or each string in a list.
fn claim_values(v: &Value) -> Vec<String> {
    match v {
        Value::String(s) => vec![s.clone()],
        Value::Array(a) => a
            .iter()
            .filter_map(|x| x.as_str().map(String::from))
            .collect(),
        _ => Vec::new(),
    }
}
