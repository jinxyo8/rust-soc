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
    /// Automatic grouping of related alerts into cases.
    #[serde(default)]
    pub cases: CasesConfig,
    /// Sigma detections, run as alert rules.
    #[serde(default)]
    pub detections: DetectionsConfig,
    /// Decoys (honeytokens): any event naming one alerts.
    #[serde(default)]
    pub decoys: crate::decoys::DecoysConfig,
    /// Threat-intel feeds (`[intel]`, `[[intel.feeds]]`); events naming
    /// their indicators alert (ADR 0034).
    #[serde(default)]
    pub intel: soc_intel::IntelConfig,
    /// AI agent monitoring (`[agents]`, ADR 0047): agents are found in
    /// program starts and their activity is tagged and checked by rules.
    #[serde(default)]
    pub agents: soc_agentmon::AgentsConfig,
    /// AI threat hunts (`[[hunting.hunts]]`); leads go to the alert queue.
    #[serde(default)]
    pub hunting: soc_api::hunting::HuntingConfig,
    /// MCP servers of cloud providers (`[[mcp.servers]]`): `mcp` sources
    /// poll their tools, and AI investigators may call their `agent_tools`.
    #[serde(default)]
    pub mcp: soc_mcp::McpConfig,
    /// The read-only MCP server at `/mcp` for agents (ADR 0040).
    #[serde(default)]
    pub mcp_server: soc_api::mcp_server::Options,
    /// Alert channels (`[[notify]]`); rules refer to them by name.
    #[serde(default)]
    pub notify: Vec<soc_notify::ChannelConfig>,
    #[serde(default)]
    pub auth: AuthConfig,
    #[serde(default)]
    pub secrets: SecretsConfig,
    /// Parsers (`[[parsers]]`): VRL, Lua, or another parser plus
    /// transforms. Sources use them by name.
    #[serde(default)]
    pub parsers: Vec<ParserConfig>,
    /// Add-on scripts in sandboxed Luau (`[[scripts]]`), used by parsers.
    #[serde(default)]
    pub scripts: Vec<ScriptConfig>,
    /// Response playbooks (`[[playbooks]]`); every run waits for an analyst.
    #[serde(default)]
    pub playbooks: Vec<soc_respond::Playbook>,
    /// External programs playbook `run` steps may start (`[[actions]]`).
    #[serde(default)]
    pub actions: Vec<soc_respond::ExternalAction>,
    /// Named lists and lookup tables (`[[lists]]`) from files or inline
    /// values; read-only on the web. Lists made in Settings live in the
    /// data folder.
    #[serde(default)]
    pub lists: Vec<soc_lists::ListConfig>,
    /// Old events as Parquet in object storage, searchable in place
    /// (`[archive]`, ADR 0042). Leave out to keep no archive.
    pub archive: Option<soc_archive::ArchiveConfig>,
    /// Response plans (`[[case_templates]]`, ADR 0043): tasks a case gets
    /// when its alerts come from the named rules or ATT&CK tactics.
    #[serde(default)]
    pub case_templates: Vec<soc_cases::CaseTemplate>,
    /// Enrichment for response plans (`[enrich]`, ADR 0044): AbuseIPDB,
    /// VirusTotal and RDAP lookups before a run is approved. Leave out to
    /// use only the internal lists.
    #[serde(default)]
    pub enrich: soc_respond::EnrichConfig,
    /// On-demand checks over read-only inventories (`[checks]`, ADR 0048).
    #[serde(default)]
    pub checks: soc_checks::ChecksConfig,
    /// Signed content packs (`[content]`, ADR 0046).
    #[serde(default)]
    pub content: ContentConfig,
}

/// `[content]`: who may sign the content packs this server installs.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentConfig {
    /// ed25519 public keys (base64) whose signatures `content update`
    /// accepts. Without one, no pack can be installed.
    #[serde(default)]
    pub trusted_keys: Vec<String>,
    /// Load the rules and mappings of installed packs (default true).
    #[serde(default = "yes")]
    pub load_packs: bool,
}

/// A parser, registered under `name`. Give exactly one of:
/// - `file` (relative to the working directory) or `source`: a VRL program;
/// - `script`: a `[[scripts]]` entry that defines `parse`;
/// - `base`: another parser (built in, or listed earlier).
///
/// `transforms` (scripts that define `transform`) then run on each event,
/// in order.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParserConfig {
    pub name: String,
    #[serde(default)]
    pub file: Option<PathBuf>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub script: Option<String>,
    #[serde(default)]
    pub base: Option<String>,
    #[serde(default)]
    pub transforms: Vec<String>,
    /// Stored in `source_type`; default `vrl:<name>` or `lua:<script>`. Not
    /// used with `base`, which keeps the base parser's.
    #[serde(default)]
    pub source_type: Option<String>,
}

/// A Lua (Luau) script, run in a sandbox with no file, network or
/// environment access. Give `file` (relative to the working directory) or
/// `source`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptConfig {
    pub name: String,
    #[serde(default)]
    pub file: Option<PathBuf>,
    #[serde(default)]
    pub source: Option<String>,
    /// Time for one call, in milliseconds (1 to 1000).
    #[serde(default = "default_script_time_ms")]
    pub time_ms: u64,
    /// Memory for each of the script's Lua states, in MB (1 to 256).
    #[serde(default = "default_script_memory_mb")]
    pub memory_mb: usize,
}

fn default_script_time_ms() -> u64 {
    100
}

fn default_script_memory_mb() -> usize {
    32
}

/// The master key that encrypts the secret store and TOTP secrets.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretsConfig {
    /// Environment variable holding the key (64 hex characters or base64). Wins when set.
    #[serde(default = "default_key_env")]
    pub key_env: String,
    /// Key file used otherwise. Default: `master.key` in the data directory.
    #[serde(default)]
    pub key_file: Option<PathBuf>,
    /// Create the key file on first start when neither exists.
    #[serde(default = "yes")]
    pub create_key_file: bool,
}

impl Default for SecretsConfig {
    fn default() -> Self {
        Self {
            key_env: default_key_env(),
            key_file: None,
            create_key_file: true,
        }
    }
}

fn default_key_env() -> String {
    "SOC_MASTER_KEY".into()
}

/// Local accounts. Users are managed with `soc-server create-admin` and the API.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthConfig {
    /// Users must set up multi-factor sign-in before using anything else.
    #[serde(default = "yes")]
    pub require_mfa: bool,
    #[serde(default = "default_idle")]
    pub session_idle_hours: u64,
    #[serde(default = "default_session_max")]
    pub session_max_hours: u64,
    #[serde(default = "default_attempts")]
    pub max_failed_attempts: u32,
    #[serde(default = "default_lockout")]
    pub lockout_minutes: u64,
    #[serde(default = "default_pw_len")]
    pub min_password_len: usize,
    /// Mark the session cookie Secure; turn on when served over HTTPS.
    #[serde(default)]
    pub cookie_secure: bool,
    /// Password sign-in for local accounts. Turn off once everyone signs in
    /// with single sign-on (keep one local admin's way back first).
    #[serde(default = "yes")]
    pub allow_local_login: bool,
    /// Single sign-on with an OpenID Connect provider (ADR 0039).
    #[serde(default)]
    pub oidc: Option<soc_auth::oidc::OidcConfig>,
}

impl Default for AuthConfig {
    fn default() -> Self {
        Self {
            require_mfa: true,
            session_idle_hours: default_idle(),
            session_max_hours: default_session_max(),
            max_failed_attempts: default_attempts(),
            lockout_minutes: default_lockout(),
            min_password_len: default_pw_len(),
            cookie_secure: false,
            allow_local_login: true,
            oidc: None,
        }
    }
}

impl AuthConfig {
    pub fn options(&self) -> soc_auth::AuthOptions {
        soc_auth::AuthOptions {
            require_mfa: self.require_mfa,
            session_idle: chrono::Duration::hours(self.session_idle_hours.max(1) as i64),
            session_max: chrono::Duration::hours(self.session_max_hours.max(1) as i64),
            max_failed_attempts: self.max_failed_attempts.max(1),
            lockout: chrono::Duration::minutes(self.lockout_minutes as i64),
            min_password_len: self.min_password_len.max(8),
            allow_local_login: self.allow_local_login,
            ..Default::default()
        }
    }
}

fn default_idle() -> u64 {
    8
}
fn default_session_max() -> u64 {
    24
}
fn default_attempts() -> u32 {
    5
}
fn default_lockout() -> u64 {
    15
}
fn default_pw_len() -> usize {
    12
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
    /// The most events one correlation run reads, in pages of
    /// `[query] max_rows`. Past it the run reads its window in shorter
    /// parts, and raises an alert when a part still has more.
    #[serde(default = "default_correlation_events")]
    pub max_correlation_events: usize,
    /// The most rows one run of another rule reads, in pages; past it the
    /// run's alerts are marked truncated.
    #[serde(default = "default_rule_rows")]
    pub max_rule_rows: usize,
    /// The most alerts one run of a single-event rule raises (one per host,
    /// session, user or source address); past it the rest share one summary
    /// alert. 0 means no limit. See ADR 0031.
    #[serde(default = "default_entity_alerts")]
    pub max_entity_alerts: usize,
    /// One digest per channel when a run raises several alerts, instead of
    /// one message per alert.
    #[serde(default = "yes")]
    pub digest: bool,
}

impl Default for AlertsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            tick_secs: default_tick(),
            settle_secs: default_settle(),
            max_catch_up_hours: default_catch_up(),
            max_correlation_events: default_correlation_events(),
            max_rule_rows: default_rule_rows(),
            max_entity_alerts: default_entity_alerts(),
            digest: true,
        }
    }
}

/// Automatic cases (`[cases]`): alerts about the same host, session, user
/// or source within `group_window_mins` go into one case.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CasesConfig {
    #[serde(default = "yes")]
    pub auto_group: bool,
    #[serde(default = "default_group_window")]
    pub group_window_mins: u64,
    /// A case with alerts from this many different rules is raised one
    /// severity level (0 = never).
    #[serde(default = "default_escalate_rules")]
    pub escalate_after_rules: usize,
}

impl Default for CasesConfig {
    fn default() -> Self {
        Self {
            auto_group: true,
            group_window_mins: default_group_window(),
            escalate_after_rules: default_escalate_rules(),
        }
    }
}

fn default_group_window() -> u64 {
    60
}

fn default_escalate_rules() -> usize {
    3
}

/// Sigma rules run as alert rules (`[detections]`). Rules from these files
/// are kept in step at every start: new ones are added, changed ones updated
/// and removed ones deleted. They cannot be edited through the API, only
/// turned on or off.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetectionsConfig {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Load the rules that ship with rust-soc (`content/sigma/cloud`).
    #[serde(default = "yes")]
    pub bundled: bool,
    /// More folders of Sigma rules (`.yml`/`.yaml` files directly inside).
    #[serde(default)]
    pub dirs: Vec<PathBuf>,
    /// A logsource mapping file to use instead of the bundled one.
    pub mappings: Option<PathBuf>,
    /// Channels every detection notifies.
    #[serde(default)]
    pub channels: Vec<String>,
    #[serde(default = "default_detection_interval")]
    pub interval_secs: u64,
    #[serde(default)]
    pub throttle_secs: u64,
    /// Whether rules seen for the first time start enabled.
    #[serde(default = "yes")]
    pub enable_new: bool,
    /// Events left out of named rules (`[[detections.exceptions]]`), each
    /// with a reason and an optional `expires` date; see
    /// `soc_sigma::exceptions`.
    #[serde(default)]
    pub exceptions: Vec<soc_sigma::exceptions::Exception>,
    /// When set, every exception needs an `expires` date at most this many
    /// days ahead; others are not applied and are reported.
    #[serde(default)]
    pub exception_max_days: Option<u32>,
    /// When true, every exception needs an `owner`.
    #[serde(default)]
    pub exception_require_owner: bool,
    /// The mode of Sigma rules whose `status` is `experimental`:
    /// `"live"` (the default; every bundled rule is experimental) or
    /// `"test"`, which keeps their alerts but notifies no one, opens no
    /// case and triages nothing (ADR 0037). `test`- and `unsupported`-
    /// status rules always run in test mode. An analyst can switch any
    /// rule's mode in the Rules page.
    #[serde(default)]
    pub experimental: soc_detect::RuleMode,
    /// Installed content packs (`<data_dir>/content/packs`), set from the
    /// data folder when the config is read; `None` loads none.
    #[serde(skip)]
    pub packs_dir: Option<PathBuf>,
}

impl Default for DetectionsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bundled: true,
            dirs: Vec::new(),
            mappings: None,
            channels: Vec::new(),
            interval_secs: default_detection_interval(),
            throttle_secs: 0,
            enable_new: true,
            exceptions: Vec::new(),
            exception_max_days: None,
            exception_require_owner: false,
            experimental: soc_detect::RuleMode::Live,
            packs_dir: None,
        }
    }
}

fn default_detection_interval() -> u64 {
    300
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
fn default_rule_rows() -> usize {
    soc_detect::MAX_RULE_ROWS
}
fn default_correlation_events() -> usize {
    soc_detect::MAX_CORRELATION_EVENTS
}

fn default_entity_alerts() -> usize {
    soc_detect::MAX_ENTITY_ALERTS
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
    /// `production` (the default): when `listen` is beyond loopback, unsafe
    /// authentication settings stop startup, and the API token is not taken
    /// on the ingest route (forwarders use their source's token). `lab`:
    /// those settings are only logged as warnings.
    #[serde(default)]
    pub profile: Profile,
}

/// How strict a reachable server is; see [`ApiConfig::profile`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Profile {
    #[default]
    Production,
    Lab,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            listen: default_listen(),
            token_env: default_token_env(),
            profile: Profile::default(),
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
    /// Events waiting in the WAL above which health is `degraded`. A
    /// backlog that grows for five minutes running is reported too.
    #[serde(default = "default_backlog_limit")]
    pub backlog_limit: u64,
}

impl Default for WalConfig {
    fn default() -> Self {
        Self {
            segment_bytes: default_segment(),
            sync: true,
            backlog_limit: default_backlog_limit(),
        }
    }
}

fn default_backlog_limit() -> u64 {
    100_000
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
    /// Days of events to keep. Local backend: default 30, enforced hourly.
    /// GreptimeDB: set as the events table's `ttl` at start when given;
    /// without it the table keeps everything.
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

/// `[ai]`: the same fields an admin can change on the web.
pub use soc_api::settings::AiSettings as AiConfig;

impl Config {
    pub fn from_toml(text: &str) -> anyhow::Result<Self> {
        let mut c: Config = toml::from_str(text)?;
        if c.content.load_packs {
            c.detections.packs_dir = Some(soc_content::packs_dir(&c.data_dir));
        }
        Ok(c)
    }

    /// The on-demand checks that playbooks name: (playbook, check).
    pub fn playbook_checks(&self) -> impl Iterator<Item = (&str, &str)> {
        self.playbooks.iter().flat_map(|p| {
            let ids = p.when.iter().flat_map(|w| &w.rule_ids);
            ids.filter_map(|id| {
                let check = id.strip_prefix(soc_detect::CHECK_RULE_PREFIX)?;
                Some((p.name.as_str(), check))
            })
        })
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
        assert!(c.auth.require_mfa);
        assert!(!c.notify.is_empty());
    }

    #[test]
    fn playbooks_name_checks_by_rule_id() {
        let c = Config::from_toml(
            r#"
[[playbooks]]
name = "exposed"
when = { rule_ids = ["check:CLOUD-002", "a-rule"] }
steps = [{ action = "open_case" }]

[[playbooks]]
name = "by-hand"
steps = [{ action = "open_case" }]
"#,
        )
        .unwrap();
        assert_eq!(
            c.playbook_checks().collect::<Vec<_>>(),
            [("exposed", "CLOUD-002")]
        );
    }

    #[test]
    fn chat_channels_parse_from_toml() {
        let c = Config::from_toml(
            r#"
[[notify]]
name = "soc-slack"
type = "slack"
url_env = "SOC_SLACK_WEBHOOK_URL"

[[notify]]
name = "soc-telegram"
type = "telegram"
token_env = "SOC_TELEGRAM_BOT_TOKEN"
chat_id = "-1001234567890"
thread_id = 5
silent = true
"#,
        )
        .unwrap();
        assert_eq!(c.notify.len(), 2);
        assert_eq!(c.notify[0].name(), "soc-slack");
        assert_eq!(c.notify[1].name(), "soc-telegram");
        // A misspelled key is an error, not a silently ignored setting.
        assert!(
            Config::from_toml(
                "[[notify]]\nname = \"x\"\ntype = \"telegram\"\ntoken = \"t\"\nchat_id = \"1\"\n"
            )
            .is_err()
        );
    }

    #[test]
    fn grafana_mcp_recipe_is_a_valid_config() {
        let text = include_str!("../../../config/grafana-mcp.example.toml");
        let c = Config::from_toml(text).unwrap();
        assert_eq!(c.mcp.servers.len(), 1);
        let g = &c.mcp.servers[0];
        g.check().unwrap();
        // Every tool the model may call is a read tool and is pinned to one datasource.
        assert!(
            g.agent_tools
                .iter()
                .all(|t| !t.contains("update") && !t.contains("create"))
        );
        assert!(g.fixed_args["query_loki_logs"].contains_key("datasourceUid"));
        assert!(g.fixed_args["query_prometheus"].contains_key("datasourceUid"));
        assert!(g.args.iter().any(|a| a == "--disable-write"));
        // The token reaches the program through a file only its own user can read.
        assert!(g.env_secrets.is_empty() && g.env.is_empty());
        assert!(!text.contains("GRAFANA_SERVICE_ACCOUNT_TOKEN="));
    }

    #[test]
    fn detection_exceptions_parse_from_toml() {
        let c = Config::from_toml(
            r#"
[detections]
exception_max_days = 90
exception_require_owner = true

[[detections.exceptions]]
rules = ["linux_daemon_shell_commands"]
reason = "Jenkins agents run varied shell commands"
owner = "platform team"
expires = "2027-03-31"
when = { User = "jenkins", ComputerName = ["ci-01", "ci-02"] }

[[detections.exceptions]]
rules = ["linux_credential_file_search"]
reason = "nightly key inventory"
[detections.exceptions.when]
"CommandLine|contains" = "/opt/inventory/"
"#,
        )
        .unwrap();
        let e = &c.detections.exceptions;
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].expires.unwrap().to_string(), "2027-03-31");
        assert_eq!(e[0].owner.as_deref(), Some("platform team"));
        assert_eq!(e[1].owner, None);
        assert_eq!(c.detections.exception_max_days, Some(90));
        assert!(c.detections.exception_require_owner);
        assert_eq!(e[0].when.len(), 2);
        assert_eq!(
            e[1].when
                .get("CommandLine|contains")
                .and_then(|v| v.as_str()),
            Some("/opt/inventory/")
        );
    }

    #[test]
    fn rejects_unknown_keys() {
        assert!(Config::from_toml("bogus = 1").is_err());
    }
}
