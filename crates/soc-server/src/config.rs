//! Server configuration (TOML). See `config/soc.example.toml`.

use std::path::PathBuf;

use serde::Deserialize;
use soc_ingest::SourceConfig;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default)]
    pub api: ApiConfig,
    #[serde(default)]
    pub wal: WalConfig,
    #[serde(default)]
    pub pipeline: PipelineConfig,
    #[serde(default)]
    pub store: StoreConfig,
    #[serde(default)]
    pub query: QueryConfig,
    /// Leave out to run without AI; the SQL editor still works.
    pub ai: Option<AiConfig>,
    #[serde(default)]
    pub sources: Vec<SourceConfig>,
    #[serde(default)]
    pub alerts: AlertsConfig,
    /// Alert channels (`[[notify]]`); rules refer to them by name.
    #[serde(default)]
    pub notify: Vec<soc_notify::ChannelConfig>,
}

/// The alert scheduler. Rules themselves are managed through the API.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertsConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// How often the scheduler looks for due rules.
    #[serde(default = "default_tick")]
    pub tick_secs: u64,
    /// `$window_end` lags now by this much, so stored data has settled.
    #[serde(default = "default_settle")]
    pub settle_secs: u64,
    /// A rule that fell further behind than this resumes from now minus this.
    #[serde(default = "default_catch_up")]
    pub max_catch_up_hours: u64,
}

impl Default for AlertsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            tick_secs: default_tick(),
            settle_secs: default_settle(),
            max_catch_up_hours: default_catch_up(),
        }
    }
}

fn default_tick() -> u64 {
    10
}
fn default_settle() -> u64 {
    60
}
fn default_catch_up() -> u64 {
    24
}

fn default_data_dir() -> PathBuf {
    "./data".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiConfig {
    #[serde(default = "default_listen")]
    pub listen: String,
    /// Environment variable holding the API bearer token. When unset or
    /// empty, the API is open (bind to localhost only).
    #[serde(default = "default_token_env")]
    pub token_env: String,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            token_env: default_token_env(),
        }
    }
}

fn default_listen() -> String {
    "127.0.0.1:8080".into()
}
fn default_token_env() -> String {
    "SOC_API_TOKEN".into()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalConfig {
    #[serde(default = "default_segment")]
    pub segment_bytes: u64,
    /// Only for tests and benchmarks: skips fsync and may lose data.
    #[serde(default = "yes")]
    pub sync: bool,
}

impl Default for WalConfig {
    fn default() -> Self {
        Self {
            segment_bytes: default_segment(),
            sync: true,
        }
    }
}

fn default_segment() -> u64 {
    64 * 1024 * 1024
}
fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PipelineConfig {
    #[serde(default = "default_batch")]
    pub batch_size: usize,
    #[serde(default = "default_flush")]
    pub flush_interval_ms: u64,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            batch_size: default_batch(),
            flush_interval_ms: default_flush(),
        }
    }
}

fn default_batch() -> usize {
    1000
}
fn default_flush() -> u64 {
    1000
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    #[default]
    Local,
    Greptimedb,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct StoreConfig {
    #[serde(default)]
    pub backend: Backend,
    /// GreptimeDB HTTP URL.
    pub url: Option<String>,
    pub database: Option<String>,
    pub username: Option<String>,
    /// Environment variable holding the GreptimeDB password.
    pub password_env: Option<String>,
    /// Local backend: days of data to keep (default 30).
    pub retention_days: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryConfig {
    #[serde(default = "default_rows")]
    pub max_rows: usize,
    #[serde(default = "default_range")]
    pub max_range_days: u64,
    #[serde(default = "default_timeout")]
    pub timeout_secs: u64,
}

impl Default for QueryConfig {
    fn default() -> Self {
        Self {
            max_rows: default_rows(),
            max_range_days: default_range(),
            timeout_secs: default_timeout(),
        }
    }
}

fn default_rows() -> usize {
    10_000
}
fn default_range() -> u64 {
    31
}
fn default_timeout() -> u64 {
    30
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiConfig {
    pub base_url: String,
    pub model: String,
    #[serde(default = "default_ai_key_env")]
    pub api_key_env: String,
    #[serde(default = "yes")]
    pub mask_fields: bool,
    /// Set false for a model on your own network (Ollama, vLLM).
    #[serde(default = "yes")]
    pub external: bool,
    #[serde(default = "default_ai_timeout")]
    pub timeout_secs: u64,
}

fn default_ai_key_env() -> String {
    "SOC_AI_API_KEY".into()
}
fn default_ai_timeout() -> u64 {
    60
}

impl Config {
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        Ok(toml::from_str(text)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_parses() {
        let text = include_str!("../../../config/soc.example.toml");
        let c = Config::from_toml(text).unwrap();
        assert_eq!(c.store.backend, Backend::Local);
        assert!(c.ai.is_some());
        assert!(c.sources.iter().any(|s| s.kind == "syslog"));
        assert!(c.alerts.enabled);
        assert!(!c.notify.is_empty());
    }

    #[test]
    fn rejects_unknown_keys() {
        assert!(Config::from_toml("bogus = 1").is_err());
    }
}
