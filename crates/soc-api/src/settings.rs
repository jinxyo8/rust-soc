//! Settings an admin changes in the web UI, under `/api/v1/settings`.
//! Today this is the AI provider; the rest of the config stays in the file.
//!
//! | Method | Path | Purpose |
//! |---|---|---|
//! | GET | `/settings/ai` | Settings in use, where they come from, and whether the key is set |
//! | PUT | `/settings/ai` | Save settings, and optionally the API key; applied at once |
//! | DELETE | `/settings/ai` | Go back to `[ai]` in the config file |
//! | POST | `/settings/ai/test` | Send a short request to the provider |
//!
//! Saved settings go to `settings.json` in the data directory and take the
//! place of `[ai]` in the config file until they are reset. The key goes to
//! the encrypted secret store under the config's `api_key_env` name, which
//! cannot be changed here. The key goes to the config file's address
//! whatever its source. An address set here gets only the key entered with it
//! on this page, while that stored key is unchanged: not a key from the
//! environment, and not one replaced or removed since through `/secrets` or
//! the CLI. So an admin, who can never read a secret, cannot send one to a
//! server of their choice.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use utoipa_axum::{router::OpenApiRouter, routes};

use axum::extract::State;
use axum::http::StatusCode;
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use soc_ai::{AiAudit, AskMode, AskOptions, LlmProvider, OpenAiCompatible, OpenAiConfig};
use soc_auth::Principal;
use soc_investigate::Investigator;
use soc_notify::Severity;
use soc_secrets::{SecretStore, Secrets};

use crate::{ApiError, AppState};

/// The AI provider: `[ai]` in the config file, or the same fields saved on the web.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiSettings {
    /// OpenAI-compatible endpoint, for example `https://api.deepseek.com/v1`.
    pub base_url: String,
    pub model: String,
    /// Name of the secret (or environment variable) that holds the key.
    #[serde(default = "default_key_env")]
    pub api_key_env: String,
    #[serde(default = "yes")]
    pub mask_fields: bool,
    /// Set false for a model on your own network (Ollama, vLLM).
    #[serde(default = "yes")]
    pub external: bool,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
    /// Allow the AI investigation agent on alerts and cases.
    #[serde(default = "yes")]
    pub investigate: bool,
    /// Queries one investigation may run.
    #[serde(default = "default_steps")]
    pub investigate_steps: usize,
    /// Investigations running at once, across all users.
    #[serde(default = "default_concurrent")]
    pub investigate_concurrent: usize,
    /// Investigations one user may start per hour.
    #[serde(default = "default_per_user_hour")]
    pub investigate_per_user_hour: usize,
    /// Investigate new alerts automatically, from this severity up (`high`
    /// means high and critical). Off by default: each run is paid for on a
    /// paid API and sends log data to the provider.
    #[serde(default)]
    pub auto_investigate: AutoInvestigate,
    /// Automatic investigations per hour, all rules together.
    #[serde(default = "default_auto_per_hour")]
    pub auto_investigate_per_hour: usize,
    /// In automatic triage, also run the identity and business investigator
    /// when the alert names a user or session, or the main one asks.
    #[serde(default = "yes")]
    pub auto_identity: bool,
    /// Queries the identity investigator may run.
    #[serde(default = "default_identity_steps")]
    pub identity_steps: usize,
    /// Escalate what automatic triage confirms with verified events (or
    /// finds prompt injection in): the alert goes into a case at a raised
    /// severity. Never lowers, closes or dismisses anything.
    #[serde(default = "yes")]
    pub auto_escalate: bool,
    /// Notification channels (names from `[[notify]]`) told of escalations.
    #[serde(default)]
    pub escalate_notify: Vec<String>,
}

/// Which new alerts the investigation agent looks at on its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AutoInvestigate {
    #[default]
    Off,
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl AutoInvestigate {
    /// The lowest severity investigated, or `None` when off.
    pub fn min_severity(self) -> Option<Severity> {
        match self {
            AutoInvestigate::Off => None,
            AutoInvestigate::Critical => Some(Severity::Critical),
            AutoInvestigate::High => Some(Severity::High),
            AutoInvestigate::Medium => Some(Severity::Medium),
            AutoInvestigate::Low => Some(Severity::Low),
            AutoInvestigate::Info => Some(Severity::Info),
        }
    }
}

/// Automatic investigation in effect: see [`crate::autotriage`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoSettings {
    /// Alerts of this severity and above.
    pub min_severity: Severity,
    /// Runs per hour, all rules together.
    pub per_hour: usize,
    /// Run the identity investigator when it is needed.
    pub identity: bool,
    pub identity_steps: usize,
    /// Escalate confirmed results.
    pub escalate: bool,
    /// Channels told of escalations.
    pub notify: Vec<String>,
}

impl AutoSettings {
    /// Settings for tests and embedders: no identity run, no escalation.
    pub fn basic(min_severity: Severity, per_hour: usize) -> Self {
        Self {
            min_severity,
            per_hour,
            identity: false,
            identity_steps: default_identity_steps(),
            escalate: false,
            notify: Vec::new(),
        }
    }
}

fn yes() -> bool {
    true
}
fn default_auto_per_hour() -> usize {
    10
}
fn default_identity_steps() -> usize {
    4
}
fn default_key_env() -> String {
    "SOC_AI_API_KEY".into()
}
fn default_timeout() -> u64 {
    60
}
fn default_steps() -> usize {
    6
}
fn default_concurrent() -> usize {
    2
}
fn default_per_user_hour() -> usize {
    20
}

/// `scheme://host[:port]` of an http(s) URL, lowercased; `None` if it is not one.
pub fn origin(url: &str) -> Option<String> {
    let lower = url.trim().to_ascii_lowercase();
    let rest = lower
        .strip_prefix("https://")
        .map(|r| ("https", r))
        .or_else(|| lower.strip_prefix("http://").map(|r| ("http", r)))?;
    let authority = rest.1.split(['/', '?', '#']).next().unwrap_or("");
    let ok = !authority.is_empty()
        && !authority.contains('@')
        && authority
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-.:[]_".contains(c));
    ok.then(|| format!("{}://{}", rest.0, authority))
}

/// A secret's `updated` time as stored in `settings.json`.
fn stamp(t: chrono::DateTime<chrono::Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Nanos, true)
}

/// Whether an address already ends in `/chat/completions`, which the client
/// appends itself, so requests would go to that path twice.
pub fn has_endpoint_path(base_url: &str) -> bool {
    base_url
        .trim()
        .trim_end_matches('/')
        .to_ascii_lowercase()
        .ends_with("/chat/completions")
}

/// Errors here are messages for the log or the admin.
pub type SettingsResult<T> = std::result::Result<T, String>;

/// What the web saved, in `settings.json`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct Stored {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ai: Option<AiOverride>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AiOverride {
    /// False turns AI off even if the config file sets `[ai]`.
    enabled: bool,
    settings: AiSettings,
    /// Origin the key was entered for on the web.
    key_origin: Option<String>,
    /// When that key was stored (the secret's `updated` time). Any later
    /// change to the secret gives it a new time, so the key no longer matches.
    #[serde(default)]
    key_stamp: Option<String>,
    updated_by: String,
    updated_at: String,
}

#[derive(Clone, Default)]
struct Built {
    provider: Option<Arc<dyn LlmProvider>>,
    ask: Option<Arc<AskMode>>,
    investigator: Option<Arc<Investigator>>,
    /// Set when the investigator is, and automatic investigation is on.
    auto: Option<AutoSettings>,
}

struct Live {
    stored: Option<AiOverride>,
    built: Built,
}

/// The AI provider in use. Handlers take a snapshot of it per request, so a
/// change applies to the next request and never cuts off one in flight.
#[derive(Clone)]
pub struct AiRuntime {
    inner: Arc<Inner>,
}

struct Inner {
    file: Option<AiSettings>,
    path: Option<PathBuf>,
    /// `None` for [`AiRuntime::fixed`], which cannot be changed.
    secrets: Option<SecretStore>,
    audit: Arc<dyn AiAudit>,
    /// Read-only cloud tools for the investigators (`[[mcp.servers]]`).
    tools: RwLock<Option<Arc<dyn soc_investigate::Tools>>>,
    live: RwLock<Live>,
    write: Mutex<()>,
}

impl AiRuntime {
    /// Reads `path` (if it exists) and builds the provider from it, or from
    /// `file` (the config file's `[ai]`) when nothing was saved on the web.
    pub fn open(
        file: Option<AiSettings>,
        path: Option<PathBuf>,
        secrets: SecretStore,
        audit: Arc<dyn AiAudit>,
    ) -> SettingsResult<Self> {
        if let Some(f) = &file
            && has_endpoint_path(&f.base_url)
        {
            // Only the origin: an address may carry credentials (user:token@host).
            tracing::warn!(
                origin = origin(&f.base_url)
                    .as_deref()
                    .unwrap_or("(not an http(s) address)"),
                "[ai] base_url ends in /chat/completions; rust-soc adds that path, so requests will fail. Leave it out (e.g. https://api.example.com/v1)"
            );
        }
        let stored: Stored = match &path {
            Some(p) => match std::fs::read(p) {
                Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("{}: {e}", p.display()))?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Stored::default(),
                Err(e) => return Err(format!("{}: {e}", p.display())),
            },
            None => Stored::default(),
        };
        let inner = Inner {
            file,
            path,
            secrets: Some(secrets),
            audit,
            tools: RwLock::new(None),
            live: RwLock::new(Live {
                stored: stored.ai,
                built: Built::default(),
            }),
            write: Mutex::new(()),
        };
        let rt = Self {
            inner: Arc::new(inner),
        };
        rt.reload()?;
        Ok(rt)
    }

    /// A provider that settings cannot change (tests, embedding).
    pub fn fixed(ask: Option<Arc<AskMode>>, investigator: Option<Arc<Investigator>>) -> Self {
        Self {
            inner: Arc::new(Inner {
                file: None,
                path: None,
                secrets: None,
                audit: Arc::new(soc_ai::NoAudit),
                tools: RwLock::new(None),
                live: RwLock::new(Live {
                    stored: None,
                    built: Built {
                        provider: None,
                        ask,
                        investigator,
                        auto: None,
                    },
                }),
                write: Mutex::new(()),
            }),
        }
    }

    /// Gives the investigators read-only cloud tools, now and after every
    /// settings change.
    /// A [`fixed`](Self::fixed) runtime holds a built investigator that
    /// cannot take tools: give it tools with `Investigator::with_tools`
    /// before fixing it.
    pub fn set_tools(&self, tools: Arc<dyn soc_investigate::Tools>) -> SettingsResult<()> {
        if self.inner.secrets.is_none() {
            return Err(
                "a fixed AI runtime cannot take tools; build its investigator with_tools".into(),
            );
        }
        *self.inner.tools.write().unwrap_or_else(|e| e.into_inner()) = Some(tools);
        self.reload()
    }

    pub fn ask(&self) -> Option<Arc<AskMode>> {
        self.live().built.ask.clone()
    }

    pub fn investigator(&self) -> Option<Arc<Investigator>> {
        self.live().built.investigator.clone()
    }

    /// The investigator and how it runs on its own, when automatic
    /// investigation is on.
    pub fn auto_triage(&self) -> Option<(Arc<Investigator>, AutoSettings)> {
        let live = self.live();
        Some((live.built.investigator.clone()?, live.built.auto.clone()?))
    }

    /// The escalation channels of the settings in use, and where those
    /// settings come from (`file` or `web`); `None` when AI is off.
    pub fn escalate_notify(&self) -> Option<(&'static str, Vec<String>)> {
        let live = self.live();
        let (source, settings) = self.effective(live.stored.as_ref());
        settings.map(|s| (source, s.escalate_notify))
    }

    fn provider(&self) -> Option<Arc<dyn LlmProvider>> {
        self.live().built.provider.clone()
    }

    fn live(&self) -> std::sync::RwLockReadGuard<'_, Live> {
        self.inner.live.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Name of the secret that holds the key. Only the config file sets it.
    pub fn key_env(&self) -> String {
        self.inner
            .file
            .as_ref()
            .map(|f| f.api_key_env.clone())
            .unwrap_or_else(default_key_env)
    }

    /// Settings in use and where they come from.
    fn effective(&self, stored: Option<&AiOverride>) -> (&'static str, Option<AiSettings>) {
        match stored {
            Some(o) if o.enabled => ("web", Some(o.settings.clone())),
            Some(_) => ("web", None),
            None if self.inner.file.is_some() => ("file", self.inner.file.clone()),
            None => ("none", None),
        }
    }

    /// Whether the key may go to the address in use: the config file's
    /// address always; an address set on the web only with the key entered
    /// there, still stored unchanged.
    fn key_allowed(&self, stored: Option<&AiOverride>) -> bool {
        let Some(o) = stored else { return true };
        let Some(to) = origin(&o.settings.base_url) else {
            return false;
        };
        let file_origin = self.inner.file.as_ref().and_then(|f| origin(&f.base_url));
        if file_origin.as_deref() == Some(to.as_str()) {
            return true;
        }
        o.key_origin.as_deref() == Some(to.as_str())
            && o.key_stamp.is_some()
            && o.key_stamp == self.key_stamp()
    }

    /// The stored key's `updated` time; `None` when no key is stored (an
    /// environment variable has no time, so it never matches).
    fn key_stamp(&self) -> Option<String> {
        let name = self.key_env();
        self.inner
            .secrets
            .as_ref()?
            .list()
            .into_iter()
            .find(|i| i.name == name)
            .map(|i| stamp(i.updated))
    }

    fn key(&self) -> Option<String> {
        let s = self.inner.secrets.as_ref()?;
        s.get(&self.key_env()).filter(|k| !k.is_empty())
    }

    /// Builds the provider again from what is saved and the current key, for
    /// example after the key changed in the secret store.
    pub fn reload(&self) -> SettingsResult<()> {
        if self.inner.secrets.is_none() {
            return Ok(());
        }
        let _w = self.inner.write.lock().unwrap_or_else(|e| e.into_inner());
        let stored = self.live().stored.clone();
        let built = self.build(stored.as_ref())?;
        self.inner
            .live
            .write()
            .unwrap_or_else(|e| e.into_inner())
            .built = built;
        Ok(())
    }

    fn build(&self, stored: Option<&AiOverride>) -> SettingsResult<Built> {
        let (_, Some(ai)) = self.effective(stored) else {
            return Ok(Built::default());
        };
        let key = self.key().filter(|_| self.key_allowed(stored));
        if key.is_none() && ai.external {
            tracing::warn!(env = %ai.api_key_env, "AI key not set or not given for this address; the provider may refuse requests");
        }
        let provider = OpenAiCompatible::new(OpenAiConfig {
            base_url: ai.base_url.clone(),
            model: ai.model.clone(),
            api_key: key,
            timeout: Duration::from_secs(ai.timeout_secs),
            external: ai.external,
        })
        .map_err(|e| e.to_string())?;
        let provider: Arc<dyn LlmProvider> = Arc::new(provider);
        let audit = self.inner.audit.clone();
        let investigator = ai.investigate.then(|| {
            Arc::new(
                Investigator::new(
                    provider.clone(),
                    audit.clone(),
                    soc_investigate::Options {
                        max_steps: ai.investigate_steps.clamp(1, 20),
                        mask_fields: ai.mask_fields,
                        max_concurrent: ai.investigate_concurrent.max(1),
                        per_user_per_hour: ai.investigate_per_user_hour.max(1),
                        ..Default::default()
                    },
                )
                .with_tools(
                    self.inner
                        .tools
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .clone(),
                ),
            )
        });
        let ask = Arc::new(AskMode::new(
            provider.clone(),
            audit,
            AskOptions {
                mask_fields: ai.mask_fields,
                ..Default::default()
            },
        ));
        let auto = ai
            .auto_investigate
            .min_severity()
            .filter(|_| investigator.is_some())
            .map(|min_severity| AutoSettings {
                min_severity,
                per_hour: ai.auto_investigate_per_hour.max(1),
                identity: ai.auto_identity,
                identity_steps: ai.identity_steps.clamp(1, 20),
                escalate: ai.auto_escalate,
                notify: ai.escalate_notify.iter().fold(Vec::new(), |mut v, c| {
                    if !v.contains(c) {
                        v.push(c.clone());
                    }
                    v
                }),
            });
        Ok(Built {
            provider: Some(provider),
            ask: Some(ask),
            investigator,
            auto,
        })
    }

    fn status(&self) -> Value {
        let live = self.live();
        let stored = live.stored.as_ref();
        let (source, settings) = self.effective(stored);
        let has_key = self.key().is_some();
        let key = match (has_key, self.key_allowed(stored)) {
            (false, _) => "missing",
            (true, true) => "set",
            (true, false) => "withheld",
        };
        json!({
            "editable": self.inner.secrets.is_some(),
            "source": source,
            "enabled": settings.is_some(),
            "settings": settings.or_else(|| stored.map(|o| o.settings.clone())),
            "file": self.inner.file,
            "api_key_env": self.key_env(),
            "key": key,
            "updated_by": stored.map(|o| o.updated_by.clone()),
            "updated_at": stored.map(|o| o.updated_at.clone()),
        })
    }

    fn save(&self, stored: Option<AiOverride>) -> SettingsResult<()> {
        let built = self.build(stored.as_ref())?;
        if let Some(p) = &self.inner.path {
            let mut body =
                serde_json::to_value(Stored { ai: stored.clone() }).expect("settings serialize");
            leave_out_defaults(&mut body);
            let body = serde_json::to_vec_pretty(&body).expect("settings serialize");
            soc_secrets::write_private(p, &body).map_err(|e| format!("{}: {e}", p.display()))?;
        }
        let mut live = self.inner.live.write().unwrap_or_else(|e| e.into_inner());
        live.stored = stored;
        live.built = built;
        Ok(())
    }
}

/// Leaves settings added after 0.2 out of `settings.json` while they hold
/// their defaults. 0.2.x refuses fields it does not know, so an install that
/// never turned automatic triage on can still go back to it.
fn leave_out_defaults(body: &mut Value) {
    let Some(s) = body
        .pointer_mut("/ai/settings")
        .and_then(Value::as_object_mut)
    else {
        return;
    };
    let defaults = [
        ("auto_investigate", json!(AutoInvestigate::Off)),
        ("auto_investigate_per_hour", json!(default_auto_per_hour())),
        ("auto_identity", json!(true)),
        ("identity_steps", json!(default_identity_steps())),
        ("auto_escalate", json!(true)),
        ("escalate_notify", json!([])),
    ];
    for (key, default) in defaults {
        if s.get(key) == Some(&default) {
            s.remove(key);
        }
    }
}

pub(crate) fn routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new()
        .routes(routes!(get_ai, put_ai, reset_ai))
        .routes(routes!(test_ai))
}

#[utoipa::path(
    get,
    path = "/settings/ai",
    tag = "settings",
    operation_id = "settings_get_ai",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn get_ai(State(s): State<AppState>) -> Json<Value> {
    Json(s.ai.status())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AiUpdate {
    enabled: bool,
    settings: AiSettings,
    /// New key; leave out or empty to keep the stored one.
    #[serde(default)]
    api_key: Option<String>,
}

fn bad(msg: impl Into<String>) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, msg.into())
}

fn check(a: &AiSettings, key_env: &str) -> Result<(), ApiError> {
    if a.api_key_env != key_env {
        return Err(bad(format!(
            "api_key_env can only be changed in the config file; it is `{key_env}`"
        )));
    }
    if a.base_url.len() > 500 || a.base_url.trim() != a.base_url || origin(&a.base_url).is_none() {
        return Err(bad(
            "base_url must be an http:// or https:// address, such as https://api.deepseek.com/v1",
        ));
    }
    if has_endpoint_path(&a.base_url) {
        return Err(bad(
            "base_url is the API's base address: leave out /chat/completions, which rust-soc adds (e.g. https://api.example.com/v1)",
        ));
    }
    let model = a.model.trim();
    if model.is_empty() || model.len() > 200 || model.chars().any(char::is_control) {
        return Err(bad("model must be 1 to 200 characters"));
    }
    let ranges = [
        ("timeout_secs", a.timeout_secs as usize, 1, 600),
        ("investigate_steps", a.investigate_steps, 1, 20),
        ("investigate_concurrent", a.investigate_concurrent, 1, 16),
        (
            "investigate_per_user_hour",
            a.investigate_per_user_hour,
            1,
            1000,
        ),
        (
            "auto_investigate_per_hour",
            a.auto_investigate_per_hour,
            1,
            1000,
        ),
        ("identity_steps", a.identity_steps, 1, 20),
    ];
    for (name, v, lo, hi) in ranges {
        if !(lo..=hi).contains(&v) {
            return Err(bad(format!("{name} must be {lo} to {hi}")));
        }
    }
    if a.escalate_notify.len() > 10
        || a.escalate_notify.iter().any(|n| {
            n.trim().is_empty()
                || n.len() > 100
                || n.contains(',')
                || n.chars().any(char::is_control)
        })
    {
        return Err(bad(
            "escalate_notify takes up to 10 channel names of 1 to 100 characters, without commas",
        ));
    }
    Ok(())
}

#[utoipa::path(
    put,
    path = "/settings/ai",
    tag = "settings",
    operation_id = "settings_put_ai",
    request_body = serde_json::Value,
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn put_ai(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
    Json(mut b): Json<AiUpdate>,
) -> Result<Json<Value>, ApiError> {
    let rt = &s.ai;
    let Some(secrets) = rt.inner.secrets.clone() else {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "settings cannot be changed on this server".into(),
        ));
    };
    let key_env = rt.key_env();
    check(&b.settings, &key_env)?;
    if let Some(c) = b
        .settings
        .escalate_notify
        .iter()
        .find(|c| !s.alerts.channels().contains(c))
    {
        return Err(bad(format!(
            "escalate_notify: no notification channel named `{c}`"
        )));
    }
    b.settings.model = b.settings.model.trim().to_string();
    let key = b
        .api_key
        .as_deref()
        .map(str::trim)
        .filter(|k| !k.is_empty());
    if let Some(k) = key
        && (k.len() > 4096 || k.chars().any(char::is_control))
    {
        return Err(bad("api_key must be one line of at most 4096 characters"));
    }
    let to = origin(&b.settings.base_url);
    // One save at a time, from reading the previous settings to storing the
    // new ones, so two saves cannot interleave.
    let _w = rt.inner.write.lock().unwrap_or_else(|e| e.into_inner());
    let previous = rt.live().stored.clone();
    let (key_origin, key_stamp) = match key {
        // The time of this write, not a later read: a key replaced through
        // `/secrets` right after it has another time and is not bound here.
        Some(k) => (to.clone(), Some(stamp(secrets.set(&key_env, k)?))),
        None => previous
            .as_ref()
            .map(|o| (o.key_origin.clone(), o.key_stamp.clone()))
            .unwrap_or_default(),
    };
    let stored = AiOverride {
        enabled: b.enabled,
        settings: b.settings.clone(),
        key_origin,
        key_stamp,
        updated_by: p.username.clone(),
        updated_at: chrono::Utc::now().to_rfc3339(),
    };
    rt.save(Some(stored))
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    drop(_w);
    s.audit.record(
        "settings.ai.update",
        Some(&p.username),
        json!({
            "enabled": b.enabled,
            "base_url": b.settings.base_url,
            "model": b.settings.model,
            "mask_fields": b.settings.mask_fields,
            "external": b.settings.external,
            "investigate": b.settings.investigate,
            "auto_investigate": b.settings.auto_investigate,
            "auto_escalate": b.settings.auto_escalate,
            "escalate_notify": b.settings.escalate_notify,
            "key_changed": key.is_some(),
        }),
    );
    Ok(Json(rt.status()))
}

#[utoipa::path(
    delete,
    path = "/settings/ai",
    tag = "settings",
    operation_id = "settings_reset_ai",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn reset_ai(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
) -> Result<Json<Value>, ApiError> {
    let rt = &s.ai;
    if rt.inner.secrets.is_none() {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "settings cannot be changed on this server".into(),
        ));
    }
    {
        let _w = rt.inner.write.lock().unwrap_or_else(|e| e.into_inner());
        rt.save(None)
            .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    }
    s.audit
        .record("settings.ai.reset", Some(&p.username), json!({}));
    Ok(Json(rt.status()))
}

/// Sends one short message with no event data and reports the reply.
#[utoipa::path(
    post,
    path = "/settings/ai/test",
    tag = "settings",
    operation_id = "settings_test_ai",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn test_ai(
    State(s): State<AppState>,
    Extension(p): Extension<Principal>,
) -> Result<Json<Value>, ApiError> {
    let Some(provider) = s.ai.provider() else {
        return Err(ApiError(
            StatusCode::CONFLICT,
            "AI is off; save settings first".into(),
        ));
    };
    let prompt = soc_ai::Prompt {
        messages: vec![soc_ai::Message {
            role: soc_ai::Role::User,
            content: "Reply with the single word OK.".into(),
        }],
        temperature: 0.0,
    };
    let started = Instant::now();
    let out = provider.complete(prompt).await;
    let ms = started.elapsed().as_millis() as u64;
    s.audit.record(
        "settings.ai.test",
        Some(&p.username),
        json!({ "provider": provider.name(), "ok": out.is_ok() }),
    );
    Ok(Json(match out {
        Ok(reply) => json!({
            "ok": true,
            "ms": ms,
            "reply": reply.chars().take(200).collect::<String>(),
        }),
        Err(e) => json!({ "ok": false, "ms": ms, "error": e.to_string() }),
    }))
}
