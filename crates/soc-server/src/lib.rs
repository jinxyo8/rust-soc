//! Wires the modules into one server. Each module is switched on by its
//! config section; add-ons register extra sources, parsers or stores here.

pub mod agents;
pub mod backlog;
pub mod cloud;
pub mod config;
pub mod content_cli;
pub mod decoys;
pub mod detections;
pub mod exposure;
pub mod harness;
pub mod intel;
mod late;
pub mod rules_cli;
pub mod silent;

/// File in the data folder where replays record what they detected per
/// ATT&CK technique (ADR 0036).
pub const COVERAGE_REPLAYS: &str = "coverage_replays.json";
pub mod volume;

use std::collections::{BTreeMap, HashMap};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::Context;
use serde_json::json;
use soc_api::{AppState, AuditLog, SavedSearches};
use soc_ingest::{
    Checkpoints, DeadLetter, EventSink, SourceContext, SourceMetrics, SourceRegistry,
};
use soc_pipeline::{Pipeline, PipelineOptions};
use soc_query::{QueryEngine, QueryLimits};
use soc_secrets::{SecretStore, Secrets};
use soc_store::Store;
use soc_store::greptime::{GreptimeConfig, GreptimeStore};
use soc_store::local::LocalStore;
use soc_wal::{Wal, WalOptions};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

pub use config::Config;

/// Server text with control characters escaped, so it cannot move the
/// cursor, recolour or retitle the operator's terminal.
pub fn printable(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                c.escape_default().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// A running server.
pub struct Server {
    pub addr: SocketAddr,
    pub shutdown: CancellationToken,
    tasks: JoinSet<()>,
}

impl Server {
    /// Stops sources first, then lets the pipeline drain the WAL.
    pub async fn stop(mut self) {
        self.shutdown.cancel();
        while self.tasks.join_next().await.is_some() {}
    }

    /// Waits until every task ends (after `shutdown` is cancelled).
    pub async fn wait(mut self) {
        while self.tasks.join_next().await.is_some() {}
    }
}

fn build_store(cfg: &Config, secrets: &dyn Secrets) -> anyhow::Result<Arc<dyn Store>> {
    Ok(match cfg.store.backend {
        config::Backend::Local => Arc::new(LocalStore::new(cfg.data_dir.join("store"))),
        config::Backend::Greptimedb => {
            let mut g = GreptimeConfig::default();
            if let Some(u) = &cfg.store.url {
                g.url = u.clone();
            }
            if let Some(d) = &cfg.store.database {
                g.database = d.clone();
            }
            g.username = cfg.store.username.clone();
            // Only when set: a default here would start deleting old events
            // on upgrade for anyone who keeps more than that.
            g.ttl_days = cfg.store.retention_days;
            g.password = cfg
                .store
                .password_env
                .as_ref()
                .and_then(|name| secrets.get(name));
            Arc::new(GreptimeStore::new(g)?)
        }
    })
}

/// Upper limits for a script's `time_ms` and `memory_mb`.
pub const MAX_SCRIPT_TIME_MS: u64 = 1000;
pub const MAX_SCRIPT_MEMORY_MB: usize = 256;

/// Source types and parsers: the built-ins plus the parsers and scripts in
/// config.
pub fn build_registry(cfg: &Config) -> anyhow::Result<SourceRegistry> {
    use soc_ingest::parsers::{Parser, Transform, TransformedParser, VrlParser};
    use soc_script::{Limits, LuaParser, LuaTransform, Script};

    let read =
        |what: &str, name: &str, file: &Option<std::path::PathBuf>, src: &Option<String>| match (
            file, src,
        ) {
            (Some(f), None) => std::fs::read_to_string(f)
                .with_context(|| format!("{what} {name}: reading {}", f.display())),
            (None, Some(s)) => Ok(s.clone()),
            _ => anyhow::bail!("{what} {name}: set exactly one of `file` or `source`"),
        };
    let mut scripts: HashMap<&str, Arc<Script>> = HashMap::new();
    for s in &cfg.scripts {
        // A call runs on the source's task and holds a worker thread, so
        // the limits are capped.
        if !(1..=MAX_SCRIPT_TIME_MS).contains(&s.time_ms) {
            anyhow::bail!(
                "script {}: time_ms must be 1 to {MAX_SCRIPT_TIME_MS}",
                s.name
            );
        }
        if !(1..=MAX_SCRIPT_MEMORY_MB).contains(&s.memory_mb) {
            anyhow::bail!(
                "script {}: memory_mb must be 1 to {MAX_SCRIPT_MEMORY_MB}",
                s.name
            );
        }
        let source = read("script", &s.name, &s.file, &s.source)?;
        let limits = Limits {
            memory_bytes: s.memory_mb << 20,
            time: Duration::from_millis(s.time_ms),
        };
        if scripts
            .insert(&s.name, Script::load(&s.name, &source, limits)?)
            .is_some()
        {
            anyhow::bail!("script {}: the name is used twice", s.name);
        }
    }
    let script = |p: &str, name: &str| {
        scripts
            .get(name)
            .cloned()
            .with_context(|| format!("parser {p}: no [[scripts]] entry named `{name}`"))
    };

    let mut registry = SourceRegistry::with_builtins();
    for p in &cfg.parsers {
        let base: Arc<dyn Parser> = match (&p.file, &p.source, &p.script, &p.base) {
            (Some(_), None, None, None) | (None, Some(_), None, None) => {
                let source = read("parser", &p.name, &p.file, &p.source)?;
                Arc::new(VrlParser::compile(
                    &p.name,
                    &source,
                    p.source_type.as_deref(),
                )?)
            }
            (None, None, Some(s), None) => Arc::new(LuaParser::new(
                script(&p.name, s)?,
                p.source_type.as_deref(),
            )?),
            (None, None, None, Some(b)) => {
                if p.source_type.is_some() {
                    anyhow::bail!(
                        "parser {}: `source_type` comes from the base parser",
                        p.name
                    );
                }
                registry.parsers().get(b).with_context(|| {
                    format!(
                        "parser {}: no parser named `{b}` (built in or listed earlier)",
                        p.name
                    )
                })?
            }
            _ => anyhow::bail!(
                "parser {}: set exactly one of `file`, `source` (VRL), `script` (Lua) or `base`",
                p.name
            ),
        };
        let parser: Arc<dyn Parser> = if p.transforms.is_empty() {
            base
        } else {
            let transforms = p
                .transforms
                .iter()
                .map(|t| -> anyhow::Result<Arc<dyn Transform>> {
                    Ok(Arc::new(LuaTransform::new(script(&p.name, t)?)?))
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            Arc::new(TransformedParser::new(base, transforms))
        };
        registry.parsers_mut().register_arc(&p.name, parser);
    }
    Ok(registry)
}

/// Loads the master key and opens the encrypted secret store (`secrets.json`).
pub fn open_secrets(cfg: &Config) -> anyhow::Result<SecretStore> {
    let source = soc_secrets::KeySource {
        env: cfg.secrets.key_env.clone(),
        file: cfg
            .secrets
            .key_file
            .clone()
            .unwrap_or_else(|| cfg.data_dir.join("master.key")),
        create: cfg.secrets.create_key_file,
    };
    let cipher = Arc::new(source.load().context("loading the master key")?);
    SecretStore::open(cfg.data_dir.join("secrets.json"), cipher).context("opening the secret store")
}

/// Opens the user store (`users.json`), with TOTP secrets encrypted by the master key.
pub fn open_accounts(cfg: &Config, secrets: &SecretStore) -> anyhow::Result<soc_auth::AuthService> {
    soc_auth::AuthService::open(cfg.data_dir.join("users.json"), cfg.auth.options())
        .and_then(|a| a.with_cipher(secrets.cipher()))
        .context("opening user accounts")
}

/// Starts every module and returns once the API is listening.
pub async fn start(cfg: Config) -> anyhow::Result<Server> {
    // Logs, events and accounts are for the server's user and group only.
    if let Err(e) = soc_files::private_folder(&cfg.data_dir) {
        if !cfg.data_dir.is_dir() {
            return Err(e).with_context(|| format!("creating {}", cfg.data_dir.display()));
        }
        tracing::warn!(dir = %cfg.data_dir.display(), error = %e, "other users of this machine may be able to read the data folder");
    }
    let shutdown = CancellationToken::new();
    let mut tasks = JoinSet::new();

    // Secrets first: everything below may need one.
    let secrets = Arc::new(open_secrets(&cfg)?);
    // Then who may call the API: a reachable server with unsafe settings
    // stops here in the production profile, before anything listens.
    let auth = open_accounts(&cfg, &secrets)?;
    let api_token = secrets.get(&cfg.api.token_env).filter(|t| !t.is_empty());
    let exposed = !exposure::is_loopback(&cfg.api.listen);
    let unsafe_settings = exposure::problems(
        &cfg,
        api_token.as_deref(),
        auth.has_users(),
        secrets.as_ref(),
    );
    if !unsafe_settings.is_empty() {
        match cfg.api.profile {
            config::Profile::Production => anyhow::bail!(
                "refusing to start: the API listens on {}, which other machines can reach, and:\n  - {}\n\
                 Fix these, listen on 127.0.0.1, or set [api] profile = \"lab\" to start anyway",
                cfg.api.listen,
                unsafe_settings.join("\n  - ")
            ),
            config::Profile::Lab => {
                for p in &unsafe_settings {
                    tracing::warn!(listen = %cfg.api.listen, "unsafe on a reachable server (lab profile): {p}");
                }
            }
        }
    }
    for w in exposure::warnings(&cfg) {
        tracing::warn!(listen = %cfg.api.listen, "other machines can reach the API: {w}");
    }
    // Parsers next, so a VRL program that does not compile stops startup early.
    let mut registry = build_registry(&cfg)?;
    // MCP servers: started on first use, by a source or an investigator.
    let mcp = soc_mcp::Servers::new(&cfg.mcp, secrets.clone()).context("[mcp]")?;
    for s in mcp.all().filter(|s| s.config().runs_as_soc_user()) {
        tracing::warn!(
            server = %s.name(),
            "MCP server program runs as the rust-soc user and can read its files, the master key included; \
             start it as its own user (for example through sudo -u or systemd-run), see ADR 0025"
        );
    }
    registry.set_mcp(mcp.clone());

    // Storage.
    let store = build_store(&cfg, secrets.as_ref())?;
    store
        .init()
        .await
        .with_context(|| format!("initializing {} store", store.name()))?;

    // WAL and pipeline.
    let wal = Wal::open(
        cfg.data_dir.join("wal"),
        WalOptions {
            segment_bytes: cfg.wal.segment_bytes,
            sync: cfg.wal.sync,
        },
    )
    .context("opening WAL")?;
    // Lists (and the inventory in them) before the pipeline: the agent
    // tagger reads the declared agents.
    let lists =
        soc_lists::ListStore::open(Some(&cfg.data_dir.join("lists.json")), cfg.lists.clone())
            .context("opening lists")?;
    let seen_agents = Arc::new(soc_agentmon::Directory::open(Some(
        &cfg.data_dir.join("agents_seen.json"),
    )));
    let pipeline = Pipeline::new(
        wal.clone(),
        store.clone(),
        PipelineOptions {
            batch_size: cfg.pipeline.batch_size.max(1),
            flush_interval: Duration::from_millis(cfg.pipeline.flush_interval_ms),
            ..Default::default()
        },
    )
    // AI agents and what they do (ADR 0047).
    .with_transform(soc_agentmon::AgentTagger::new(
        cfg.agents.clone(),
        lists.clone(),
        seen_agents.clone(),
    ));
    tasks.spawn(agents::save_task(seen_agents.clone(), shutdown.clone()));
    let pipeline_metrics = pipeline.metrics();
    // The pipeline stops after sources, so it drains what they wrote.
    let pipeline_stop = CancellationToken::new();
    {
        let stop = pipeline_stop.clone();
        tasks.spawn(pipeline.run(stop));
    }

    // Archive (ADR 0042) and retention for the local backend.
    let hot_days = cfg.store.retention_days.unwrap_or(30);
    let archive = match &cfg.archive {
        Some(acfg) => {
            if acfg.keep_days <= hot_days {
                anyhow::bail!(
                    "[archive] keep_days ({}) must be more than the store's retention_days ({hot_days})",
                    acfg.keep_days
                );
            }
            Some(Arc::new(
                soc_archive::Archive::open(acfg)
                    .await
                    .context("opening [archive]")?,
            ))
        }
        None => None,
    };
    let local_store = (cfg.store.backend == config::Backend::Local)
        .then(|| LocalStore::new(cfg.data_dir.join("store")));
    if local_store.is_some() || archive.is_some() {
        let local = local_store.clone();
        let archive = archive.clone();
        let store = store.clone();
        let stop = shutdown.clone();
        tasks.spawn(async move {
            loop {
                let now = chrono::Utc::now();
                if let Some(a) = &archive {
                    let due = soc_archive::due_before(hot_days, now);
                    // The local backend lists its days; GreptimeDB drops
                    // rows by its ttl, so look at the last week of due days.
                    let candidates: Vec<chrono::NaiveDate> = match &local {
                        Some(l) => l
                            .days()
                            .unwrap_or_default()
                            .into_iter()
                            .filter(|d| *d <= due)
                            .collect(),
                        None => (0..7)
                            .rev()
                            .map(|i| due - chrono::Duration::days(i))
                            .collect(),
                    };
                    match a.run(store.as_ref(), &candidates, now).await {
                        Ok(r) if !r.archived.is_empty() || !r.pruned.is_empty() => {
                            tracing::info!(
                                archived = r.archived.len(),
                                rows = r.rows,
                                pruned = r.pruned.len(),
                                "archive pass"
                            )
                        }
                        Err(e) => tracing::warn!(error = %e, "archive pass failed"),
                        _ => {}
                    }
                }
                if let Some(l) = &local {
                    let removed = match &archive {
                        // A day leaves only once it is archived.
                        Some(a) => {
                            l.apply_retention_except(hot_days, now, |d| a.manifest(d).is_none())
                        }
                        None => l.apply_retention(hot_days, now),
                    };
                    match removed {
                        Ok(n) if n > 0 => tracing::info!(days_removed = n, "retention applied"),
                        Err(e) => tracing::warn!(error = %e, "retention failed"),
                        _ => {}
                    }
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(3600)) => {}
                    _ = stop.cancelled() => return,
                }
            }
        });
    }

    // Sources.
    let checkpoints = Checkpoints::open(cfg.data_dir.join("checkpoints.json"))?;
    let dead_letter = DeadLetter::new(cfg.data_dir.join("dead_letter"));
    let sink = EventSink::new(wal.clone());
    let mut source_metrics: Vec<(String, Arc<SourceMetrics>)> = Vec::new();
    // Sources that ended before shutdown, with why; health reports them.
    let stopped_sources: Arc<std::sync::Mutex<BTreeMap<String, String>>> = Arc::default();
    let mut source_tasks = JoinSet::new();
    // A source keeps its position and seen records under its name: two
    // with one name would move each other's position.
    let mut names = std::collections::HashSet::new();
    if let Some(sc) = cfg.sources.iter().find(|s| !names.insert(s.name.as_str())) {
        anyhow::bail!(
            "source {} is configured twice; each source needs its own name",
            sc.name
        );
    }
    for sc in cfg.sources.iter().filter(|s| s.enabled) {
        let source = registry
            .build(sc)
            .with_context(|| format!("source {}", sc.name))?;
        let metrics = Arc::new(SourceMetrics::default());
        source_metrics.push((sc.name.clone(), metrics.clone()));
        let ctx = SourceContext {
            source_name: sc.name.clone(),
            out: sink.with_metrics(metrics.clone()),
            checkpoints: checkpoints.clone(),
            secrets: secrets.clone(),
            metrics,
            dead_letter: dead_letter.clone(),
            shutdown: shutdown.clone(),
        };
        let name = sc.name.clone();
        let stopped = stopped_sources.clone();
        let stopping = shutdown.clone();
        source_tasks.spawn(async move {
            let why = match source.run(ctx).await {
                Err(e) => {
                    tracing::error!(source = %name, error = %e, "source stopped with an error");
                    format!("stopped with an error: {e}")
                }
                Ok(()) => "stopped".to_string(),
            };
            if !stopping.is_cancelled()
                && let Ok(mut m) = stopped.lock()
            {
                m.insert(name, why);
            }
        });
    }
    // The MCP server's tool calls (ADR 0047), stored like a source's
    // events so searches and the agent rules see them.
    let mcp_calls: Option<soc_api::mcp_server::CallLog> =
        if cfg.mcp_server.enabled && cfg.mcp_server.record_calls {
            let (tx, rx) = tokio::sync::mpsc::channel::<serde_json::Value>(10_000);
            let metrics = Arc::new(SourceMetrics::default());
            source_metrics.push((agents::MCP_CALLS_SOURCE.to_string(), metrics.clone()));
            source_tasks.spawn(agents::record_mcp_calls(
                rx,
                sink.with_metrics(metrics),
                shutdown.clone(),
            ));
            Some(Arc::new(move |record| {
                if tx.try_send(record).is_err() {
                    tracing::warn!("MCP call records are not kept up with; one was dropped");
                }
            }))
        } else {
            None
        };
    {
        let stop = shutdown.clone();
        let pipeline_stop = pipeline_stop.clone();
        tasks.spawn(async move {
            stop.cancelled().await;
            while source_tasks.join_next().await.is_some() {}
            pipeline_stop.cancel();
        });
    }

    // Query and AI.
    let engine = QueryEngine::new(
        store.clone(),
        QueryLimits {
            max_rows: cfg.query.max_rows,
            max_range: Duration::from_secs(cfg.query.max_range_days * 86_400),
            timeout: Duration::from_secs(cfg.query.timeout_secs),
        },
    );
    let audit = AuditLog::new(cfg.data_dir.join("audit.jsonl"));
    // Settings saved on the web take the place of [ai] until reset.
    let ai = soc_api::settings::AiRuntime::open(
        cfg.ai.clone(),
        Some(cfg.data_dir.join("settings.json")),
        secrets.as_ref().clone(),
        Arc::new(audit.clone()),
    )
    .map_err(|e| anyhow::anyhow!("AI settings: {e}"))?;

    // Cloud tools for the investigators.
    let tools = cloud::McpTools::new(mcp.clone());
    if tools.any() {
        ai.set_tools(tools.clone())
            .map_err(|e| anyhow::anyhow!("AI settings: {e}"))?;
        tasks.spawn(tools.clone().run(shutdown.clone()));
    }

    // Alerts.
    let channels = soc_notify::Channels::build(&cfg.notify, secrets.as_ref())
        .context("notification channels")?;
    // A channel that does not exist is found now, not during an incident:
    // in the config file, a reason not to start; in settings saved on the
    // web (checked when saved, but a channel may have left [[notify]]
    // since), a warning, so the server still starts.
    if let Some(("file", names)) = ai.escalate_notify() {
        let mut distinct = names.clone();
        distinct.sort();
        distinct.dedup();
        if distinct.len() > soc_cases::escalation::MAX_CHANNELS {
            anyhow::bail!(
                "[ai] escalate_notify: at most {} channels",
                soc_cases::escalation::MAX_CHANNELS
            );
        }
    }
    if let Some((source, names)) = ai.escalate_notify()
        && let Some(c) = names.iter().find(|c| !channels.contains(c))
    {
        if source == "file" {
            anyhow::bail!(
                "[ai] escalate_notify: no notification channel named `{c}` in [[notify]]"
            );
        }
        tracing::warn!(
            channel = %c,
            "AI settings saved on the web name an escalation channel that is not in [[notify]]; \
             escalations will not reach it until the settings are fixed"
        );
    }
    cfg.intel
        .check()
        .map_err(|e| anyhow::anyhow!("checking [intel]: {e}"))?;
    let intel_store = soc_intel::IntelStore::open(Some(cfg.data_dir.join("intel")), &cfg.intel)
        .context("opening threat-intel feeds")?;
    let alerts = soc_detect::AlertService::open(
        engine.clone(),
        channels,
        &cfg.data_dir,
        soc_detect::DetectOptions {
            tick: Duration::from_secs(cfg.alerts.tick_secs.max(1)),
            settle: Duration::from_secs(cfg.alerts.settle_secs),
            max_catch_up: Duration::from_secs(cfg.alerts.max_catch_up_hours.max(1) * 3600),
            max_correlation_events: cfg.alerts.max_correlation_events.max(1),
            max_rule_rows: cfg.alerts.max_rule_rows,
            max_entity_alerts: cfg.alerts.max_entity_alerts,
            digest: cfg.alerts.digest,
            // Alerts name what the inventory says about their entity.
            context: Some({
                let lists = lists.clone();
                soc_detect::EntityLookup::new(move |e| lists.inventory().context(e))
            }),
            // Threat-intel rules get each run's matches filled in.
            expander: Some(soc_detect::Expander(Arc::new(intel::IntelExpander::new(
                intel_store.clone(),
                &cfg.intel,
                cfg.query.max_range_days,
            )))),
            // Windows stop at what the pipeline has stored, so a slow store
            // delays detections instead of skipping events.
            stored_through: Some({
                let pm = pipeline_metrics.clone();
                soc_detect::StoredThrough::new(move || pm.caught_up())
            }),
            ..Default::default()
        },
    )
    .context("opening alert rules")?;
    let detections = Arc::new(std::sync::Mutex::new(
        sync_detections(&cfg, &alerts, &lists).await,
    ));
    // A changed list (Settings, the API, or a config file read again)
    // changes the rules that expand it: translate them again.
    {
        let cfg = cfg.clone();
        let alerts = alerts.clone();
        let status = detections.clone();
        let stop = shutdown.clone();
        let lists = lists.clone();
        let mut changed = lists.subscribe();
        changed.borrow_and_update();
        tasks.spawn(async move {
            loop {
                tokio::select! {
                    _ = stop.cancelled() => return,
                    r = changed.changed() => {
                        if r.is_err() {
                            return;
                        }
                    }
                    _ = tokio::time::sleep(Duration::from_secs(60)) => {
                        // A changed file bumps the version: the next turn syncs.
                        lists.refresh_files();
                        continue;
                    }
                }
                // Let a burst of changes settle into one sync.
                tokio::time::sleep(Duration::from_secs(2)).await;
                changed.borrow_and_update();
                if !cfg.detections.enabled {
                    continue;
                }
                tracing::info!("lists changed; loading Sigma detections again");
                let s = sync_detections(&cfg, &alerts, &lists).await;
                if let Ok(mut st) = status.lock() {
                    *st = s;
                }
            }
        });
    }
    // Exceptions expire by date, so a server that runs for weeks checks
    // once an hour whether today's set differs from the one it loaded with,
    // and loads the rules again when it does.
    if cfg.detections.enabled && !cfg.detections.exceptions.is_empty() {
        let cfg = cfg.clone();
        let alerts = alerts.clone();
        let status = detections.clone();
        let stop = shutdown.clone();
        let lists = lists.clone();
        tasks.spawn(async move {
            let policy = detections::exception_policy(&cfg.detections);
            let live = |day| soc_sigma::exceptions::live(&cfg.detections.exceptions, day, &policy);
            let mut loaded_with = live(chrono::Utc::now().date_naive());
            loop {
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_secs(3600)) => {}
                    _ = stop.cancelled() => return,
                }
                let now = live(chrono::Utc::now().date_naive());
                if now != loaded_with {
                    tracing::info!(
                        "rule exceptions changed with the date; loading Sigma detections again"
                    );
                    let s = sync_detections(&cfg, &alerts, &lists).await;
                    if let Ok(mut st) = status.lock() {
                        *st = s;
                    }
                    loaded_with = now;
                }
            }
        });
    }
    // Watched assets that went quiet (ADR 0033), checked every five minutes.
    let silent: Arc<std::sync::Mutex<Result<Vec<silent::Silent>, String>>> =
        Arc::new(std::sync::Mutex::new(Ok(Vec::new())));
    {
        let lists = lists.clone();
        let engine = engine.clone();
        let out = silent.clone();
        let stop = shutdown.clone();
        let max = Duration::from_secs(cfg.query.max_range_days.max(1) * 86_400);
        tasks.spawn(async move {
            loop {
                let watched = lists.inventory().watched();
                let r = silent::check(&engine, &watched, max, chrono::Utc::now()).await;
                if let Err(e) = &r {
                    tracing::warn!(error = %e, "checking for silent assets");
                }
                if let Ok(mut o) = out.lock() {
                    *o = r;
                }
                tokio::select! {
                    _ = stop.cancelled() => return,
                    _ = tokio::time::sleep(Duration::from_secs(300)) => {}
                }
            }
        });
    }
    let decoys = sync_decoys(&cfg, &alerts).await?;
    intel::sync(&cfg, &alerts).await?;
    agents::sync(&cfg.agents, &cfg.detections.channels, &alerts).await?;
    late::sync(&cfg.detections, &alerts).await?;
    if cfg.intel.enabled_feeds().next().is_some() {
        let secrets = secrets.clone();
        tasks.spawn(intel::refresh_task(
            intel_store.clone(),
            move |name| soc_secrets::Secrets::get(secrets.as_ref(), name),
            shutdown.clone(),
        ));
    }
    if cfg.alerts.enabled {
        tasks.spawn(alerts.clone().run(shutdown.clone()));
    } else {
        tracing::info!("alert scheduler disabled in config; rules can still be managed");
    }

    // Health.
    let backlog = Arc::new(std::sync::Mutex::new(backlog::BacklogWatch::default()));
    {
        let wal = wal.clone();
        let backlog = backlog.clone();
        let stop = shutdown.clone();
        tasks.spawn(async move {
            let mut every = tokio::time::interval(backlog::SAMPLE_EVERY);
            loop {
                tokio::select! {
                    _ = stop.cancelled() => break,
                    _ = every.tick() => {
                        let w = wal.stats();
                        if let Ok(mut b) = backlog.lock() {
                            b.push(w.next_seq.saturating_sub(w.committed + 1));
                        }
                    }
                }
            }
        });
    }
    let backlog_limit = cfg.wal.backlog_limit;
    let health = {
        let alerts = alerts.clone();
        let wal = wal.clone();
        let store_name = store.name();
        let pm = pipeline_metrics.clone();
        let dl = dead_letter.clone();
        let lists = lists.clone();
        let intel_store = intel_store.clone();
        let archive = archive.clone();
        Arc::new(move || {
            let w = wal.stats();
            let sources: serde_json::Map<String, serde_json::Value> = source_metrics
                .iter()
                .map(|(n, m)| {
                    let last_event = m.last_event_time_ms.load(Ordering::Relaxed);
                    let last_recv = m.last_received_ms.load(Ordering::Relaxed);
                    (
                        n.clone(),
                        json!({
                            "events": m.events.load(Ordering::Relaxed),
                            "bytes": m.bytes.load(Ordering::Relaxed),
                            "parse_errors": m.parse_errors.load(Ordering::Relaxed),
                            "errors": m.errors.load(Ordering::Relaxed),
                            "lag_ms": if last_event > 0 { last_recv - last_event } else { 0 },
                        }),
                    )
                })
                .collect();
            // Anything that loses or stops work makes the status `degraded`,
            // with the reasons, so a monitor watching `status` notices.
            let alerts_health = alerts.health();
            let store_failing = pm.store_failing.load(Ordering::Relaxed);
            let mut problems: Vec<String> = Vec::new();
            if store_failing {
                problems.push("the store refuses writes; events wait in the WAL".into());
            }
            let failing_rules = alerts_health["failing"].as_array().map_or(0, |a| a.len());
            if failing_rules > 0 {
                problems.push(format!("{failing_rules} alert rule(s) failing"));
            }
            let lagging = alerts_health["lagging"].as_array().map_or(0, |a| a.len());
            if lagging > 0 {
                problems.push(format!(
                    "{lagging} alert rule(s) more than 3 intervals behind"
                ));
            }
            let stopped = stopped_sources
                .lock()
                .map(|m| m.clone())
                .unwrap_or_default();
            for (name, why) in &stopped {
                problems.push(format!(
                    "source {name} {why}; restart the server once it is fixed"
                ));
            }
            for (name, _) in source_metrics
                .iter()
                .filter(|(_, m)| m.stalled.load(Ordering::Relaxed))
            {
                problems.push(format!(
                    "source {name} cannot write to the WAL and holds its events (is the disk full?)"
                ));
            }
            let detections_now = detections.lock().map(|d| d.clone()).unwrap_or_default();
            if let Some(e) = detections_now["error"].as_str() {
                problems.push(format!("Sigma detections not loaded: {e}"));
            }
            let skipped = detections_now["failed"].as_array().map_or(0, |a| a.len());
            if skipped > 0 {
                problems.push(format!(
                    "{skipped} Sigma rule(s) could not be loaded and do not run (see detections.failed)"
                ));
            }
            let silent_now = silent
                .lock()
                .map(|s| s.clone())
                .unwrap_or_else(|_| Ok(Vec::new()));
            match &silent_now {
                Ok(quiet) => problems.extend(quiet.iter().map(|s| s.problem())),
                Err(e) => problems.push(format!("could not check for silent assets: {e}")),
            }
            let intel_now = intel_store.status(chrono::Utc::now());
            problems.extend(intel_now.problems.iter().cloned());
            let archive_now = archive.as_ref().map(|a| a.status());
            if let Some(e) = archive_now.as_ref().and_then(|a| a.last_error.as_ref()) {
                problems.push(format!("the archive pass failed: {e}"));
            }
            let list_problems = lists.problems();
            for (name, why) in &list_problems {
                problems.push(format!("list {name} could not be read: {why}"));
            }
            let backlog_now = w.next_seq.saturating_sub(w.committed + 1);
            if backlog_now > backlog_limit {
                problems.push(format!(
                    "{backlog_now} events wait in the WAL (limit {backlog_limit}); the store is not keeping up"
                ));
            } else if let Some(grew) = backlog.lock().ok().and_then(|b| b.growing()) {
                problems.push(format!(
                    "the WAL backlog grew by {grew} events over five minutes; the store is not keeping up"
                ));
            }
            json!({
                "status": if problems.is_empty() { "ok" } else { "degraded" },
                "problems": problems,
                "store": store_name,
                "wal": { "next_seq": w.next_seq, "committed": w.committed, "segments": w.segments,
                         "backlog": backlog_now, "backlog_limit": backlog_limit },
                "pipeline": {
                    "events_written": pm.events_written.load(Ordering::Relaxed),
                    "batches_written": pm.batches_written.load(Ordering::Relaxed),
                    "store_errors": pm.store_errors.load(Ordering::Relaxed),
                    "store_failing": store_failing,
                    "last_store_error": pm.last_store_error.lock().ok().and_then(|l| l.clone()),
                    "decode_errors": pm.decode_errors.load(Ordering::Relaxed),
                    "duplicates_dropped": pm.duplicates_dropped.load(Ordering::Relaxed),
                },
                "dead_letter": dl.count(),
                "sources": sources,
                "stopped_sources": stopped,
                "alerts": alerts_health,
                "detections": detections_now,
                "decoys": decoys,
                "intel": intel_now,
                "archive": archive_now,
                "silent_assets": match &silent_now {
                    Ok(quiet) => json!(quiet),
                    Err(e) => json!({ "error": e }),
                },
                "lists": {
                    "count": lists.summaries().len(),
                    "problems": list_problems
                        .iter()
                        .map(|(n, e)| json!({ "list": n, "error": e }))
                        .collect::<Vec<_>>(),
                },
            })
        })
    };

    // Accounts and API.
    if api_token.is_none() && !auth.has_users() {
        tracing::warn!(
            "no users and no API token ({}): the API is open. Create the first admin with `soc-server create-admin <name>` while the server is stopped",
            cfg.api.token_env
        );
    }
    soc_cases::workflow::check_templates(&cfg.case_templates)
        .map_err(|e| anyhow::anyhow!("[[case_templates]]: {e}"))?;
    let cases = soc_cases::CaseService::open(&cfg.data_dir, alerts.history().clone())
        .context("opening cases")?
        .with_users(soc_api::cases::assignees(auth.clone()))
        .with_templates(cfg.case_templates.clone());
    // Response playbooks: proposed on matching alerts, run after approval.
    let responder = soc_respond::Responder::new(
        cfg.playbooks.clone(),
        alerts.channels().clone(),
        cases.clone(),
        alerts.history().clone(),
        Some(&cfg.data_dir),
    )
    .context("checking [[playbooks]]")?
    .with_actions(cfg.actions.clone(), {
        let secrets = secrets.clone();
        move |name| soc_secrets::Secrets::get(secrets.as_ref(), name)
    })
    .context("checking [[actions]]")?
    .with_origins({
        let alerts = alerts.clone();
        move |rule_id| alerts.get(rule_id).ok().and_then(|v| v.rule.origin)
    })
    .on_approved({
        let audit = audit.clone();
        move |run| {
            audit.record(
                "response.approve",
                run.decided_by.as_deref(),
                serde_json::json!({ "id": run.id, "playbook": run.playbook, "alert_id": run.alert_id, "plan": run.plan }),
            )
        }
    })
    .on_finished({
        let audit = audit.clone();
        move |run| {
            audit.record(
                "response.finished",
                run.decided_by.as_deref(),
                serde_json::json!({ "id": run.id, "playbook": run.playbook, "alert_id": run.alert_id,
                                    "status": run.status, "results": run.results }),
            )
        }
    });
    // Enrichment before approval (ADR 0044): keys from the secret store,
    // the internal lists and inventory for `lists`.
    let enricher = soc_respond::Enricher::new(
        cfg.enrich.clone(),
        {
            let secrets = secrets.clone();
            std::sync::Arc::new(move |name: &str| soc_secrets::Secrets::get(secrets.as_ref(), name))
        },
        {
            let lists = lists.clone();
            std::sync::Arc::new(move |kind: &str, value: &str| {
                enrich_list_tags(&lists, kind, value)
            })
        },
    )
    .map_err(|e| anyhow::anyhow!("[enrich]: {e}"))?;
    let responder = responder.with_enricher(std::sync::Arc::new(enricher));
    if cfg.alerts.enabled && !cfg.playbooks.is_empty() {
        tasks.spawn(responder.clone().watch(
            Duration::from_secs(cfg.alerts.tick_secs.max(1)),
            shutdown.clone(),
        ));
    }
    // Related alerts into cases.
    if cfg.alerts.enabled && cfg.cases.auto_group {
        let grouper = soc_cases::grouping::Grouper::new(
            cases.clone(),
            alerts.history().clone(),
            soc_cases::grouping::GroupOptions {
                window: chrono::TimeDelta::minutes(
                    cfg.cases.group_window_mins.clamp(1, 7 * 24 * 60) as i64,
                ),
                escalate_after_rules: cfg.cases.escalate_after_rules,
            },
        );
        tasks.spawn(grouper.run(
            Duration::from_secs(cfg.alerts.tick_secs.max(1)),
            shutdown.clone(),
        ));
    }
    // Automatic AI triage; it does nothing until `auto_investigate` is set,
    // and follows the AI settings as they change on the web.
    if cfg.alerts.enabled {
        let triage = soc_api::autotriage::AutoTriage::new(
            {
                let ai = ai.clone();
                move || ai.auto_triage()
            },
            cases.clone(),
            alerts.history().clone(),
            engine.clone(),
            audit.clone(),
            alerts.channels().clone(),
        )
        .with_entities(soc_api::entities::Entities::new(
            lists.clone(),
            intel_store.clone(),
            alerts.history().clone(),
            cases.clone(),
            seen_agents.clone(),
        ));
        tasks.spawn(triage.run(
            Duration::from_secs(cfg.alerts.tick_secs.max(1)),
            shutdown.clone(),
        ));
    }
    cfg.hunting
        .check(cfg.query.max_range_days * 24)
        .map_err(anyhow::Error::msg)
        .context("checking [hunting]")?;
    let hunter = soc_api::hunting::Hunter::new(
        {
            let ai = ai.clone();
            move || ai.investigator()
        },
        cfg.hunting.clone(),
        cases.clone(),
        alerts.history().clone(),
        engine.clone(),
        audit.clone(),
        Some(cfg.data_dir.join("hunts.json")),
    );
    if cfg.alerts.enabled {
        tasks.spawn(
            hunter
                .clone()
                .run(Duration::from_secs(60), shutdown.clone()),
        );
    }
    let oidc = match &cfg.auth.oidc {
        Some(o) => {
            if o.open_to_anyone() {
                tracing::warn!(
                    issuer = %o.issuer,
                    "single sign-on lets anyone with an account at this provider in as a viewer, who can search all logs, unless the provider's own client settings limit it; set [auth.oidc] allowed_domains"
                );
            } else if o.default_role.is_none()
                && o.everyone_else() == soc_auth::oidc::DefaultRole::None
            {
                tracing::warn!(
                    issuer = %o.issuer,
                    "single sign-on refuses users in no admin or analyst group: people of any organization can have an account at this provider; set [auth.oidc] allowed_domains to let yours in as viewers"
                );
            }
            let secret = match &o.client_secret_env {
                Some(name) => Some(
                    secrets
                        .get(name)
                        .filter(|s| !s.is_empty())
                        .with_context(|| format!("[auth.oidc] secret {name} is not set"))?,
                ),
                None => None,
            };
            Some(Arc::new(
                soc_auth::oidc::Oidc::new(o.clone(), secret)
                    .map_err(anyhow::Error::msg)
                    .context("[auth.oidc]")?,
            ))
        }
        None => None,
    };
    let checks = open_checks(
        &cfg,
        &audit,
        secrets.clone(),
        mcp.clone(),
        soc_api::checks::AlertsAndCases {
            history: alerts.history().clone(),
            cases: cases.clone(),
            responder: responder.clone(),
        },
        lists.clone(),
    )?;
    if let Some(c) = &checks {
        responder.set_guard(c.guard());
    }
    let known = checks.as_ref().map(|c| c.list().0).unwrap_or_default();
    for (playbook, check) in cfg.playbook_checks() {
        if !known.iter().any(|v| v.id.as_str() == check) {
            tracing::warn!(
                playbook,
                check,
                "this server has no such check, so nothing proposes the playbook for it"
            );
        }
    }
    let state = AppState {
        hunter,
        engine,
        ai,
        http_sources: registry.http_receivers(),
        saved: SavedSearches::open(cfg.data_dir.join("saved_searches.json"))?,
        alerts,
        cases,
        responder,
        dashboards: soc_api::dashboards::Dashboards::open(cfg.data_dir.join("dashboards.json"))
            .context("opening dashboards")?,
        audit,
        health,
        api_token,
        // On a reachable production server the admin token is not a
        // forwarder credential: pushes need the source's own token.
        ingest_takes_api_token: !(exposed && cfg.api.profile == config::Profile::Production),
        auth,
        sign_ins: Default::default(),
        cookie_secure: cfg.auth.cookie_secure,
        oidc,
        secrets: secrets.as_ref().clone(),
        intel: intel_store,
        agents: seen_agents,
        mcp_calls,
        lists,
        lists_in_use: {
            let dcfg = cfg.detections.clone();
            Arc::new(move || {
                if dcfg.enabled {
                    detections::lists_in_use(&dcfg)
                } else {
                    Default::default()
                }
            })
        },
        coverage_replays: Some(cfg.data_dir.join(COVERAGE_REPLAYS)),
        retrohunts: soc_detect::Retrohunts::open(cfg.data_dir.join("retrohunts.json")),
        archive: archive.as_ref().map(|a| {
            Arc::new(soc_archive::ArchiveSearch {
                archive: Arc::clone(a),
                hot_dir: local_store.as_ref().map(LocalStore::events_path),
                hot_days,
                limits: QueryLimits {
                    max_rows: cfg.query.max_rows,
                    max_range: Duration::from_secs(
                        cfg.archive.as_ref().map_or(366, |c| c.max_range_days) * 86_400,
                    ),
                    // Object storage is slower than the store.
                    timeout: Duration::from_secs(cfg.query.timeout_secs.max(30) * 4),
                },
            })
        }),
        checks,
        mcp_server: cfg.mcp_server.clone(),
    };
    let listener = tokio::net::TcpListener::bind(&cfg.api.listen)
        .await
        .with_context(|| format!("binding {}", cfg.api.listen))?;
    let addr = listener.local_addr()?;
    // With the caller's address, for limiting failed sign-ins.
    let app = soc_api::router(state).into_make_service_with_connect_info::<std::net::SocketAddr>();
    {
        let stop = shutdown.clone();
        tasks.spawn(async move {
            let r = axum::serve(listener, app)
                .with_graceful_shutdown(async move { stop.cancelled().await })
                .await;
            if let Err(e) = r {
                tracing::error!(error = %e, "API server failed");
            }
        });
    }
    tracing::info!(%addr, store = store.name(), "rust-soc started");
    Ok(Server {
        addr,
        shutdown,
        tasks,
    })
}

/// The on-demand checks. Opening them reads local state only: no provider
/// is contacted until an operator asks.
fn open_checks(
    cfg: &Config,
    audit: &AuditLog,
    secrets: Arc<dyn soc_secrets::Secrets>,
    mcp: soc_mcp::Servers,
    workflow: soc_api::checks::AlertsAndCases,
    lists: soc_lists::ListStore,
) -> anyhow::Result<Option<soc_checks::Checks>> {
    if !cfg.checks.enabled {
        return Ok(None);
    }
    let bundled = soc_checks::file::BUNDLED
        .iter()
        .map(|(name, text)| (format!("bundled/{name}"), text.to_string()));
    let packs = match &cfg.detections.packs_dir {
        Some(dir) => soc_content::installed_checks(dir).context("reading the content packs")?,
        None => Vec::new(),
    };
    let audit = audit.clone();
    let checks = soc_checks::Builder::open(cfg.checks.clone(), &cfg.data_dir)
        .context("opening the checks' state")?
        .secrets(secrets)
        .mcp(mcp)
        .workflow(Arc::new(workflow))
        .files(bundled.chain(packs))
        .listed_owner(move |i| soc_api::checks::listed_owner(&lists.inventory(), i))
        .on_finished(move |r| {
            audit.record(
                "checks.run.finished",
                Some(&r.operator),
                json!({ "id": r.id, "status": r.status, "error": r.error.as_ref().map(|e| e.kind),
                        "changes": r.changes, "report_sha256": r.report, "scopes": r.scopes.iter().map(|s| json!({
                            "scope": s.scope, "status": s.status, "requests": s.requests,
                            "retries": s.retries, "pages": s.pages, "records": s.records,
                            "elapsed_ms": s.elapsed_ms, "error": s.error.as_ref().map(|e| e.kind),
                        })).collect::<Vec<_>>() }),
            )
        })
        .build()
        .map_err(|e| anyhow::anyhow!("[checks]: {e}"))?;
    Ok(Some(checks))
}

/// Brings the decoy rules in step with `[decoys]`. A bad decoy stops the
/// server: a decoy that never fires would look like quiet.
async fn sync_decoys(
    cfg: &Config,
    alerts: &soc_detect::AlertService,
) -> anyhow::Result<serde_json::Value> {
    let rules = decoys::rules(
        &cfg.decoys,
        &cfg.detections.channels,
        cfg.query.max_range_days,
    )
    .context("checking [decoys]")?;
    // Every decoy is checked before anything changes: a sync that skipped
    // one would remove its rule and run state, and a fixed config would
    // start it afresh, missing what happened in between.
    for r in &rules {
        if let Err(e) = alerts.check_managed(r).await {
            anyhow::bail!("checking [decoys]: {}: {e}", r.origin);
        }
    }
    let count = rules.len();
    let ids: Vec<String> = rules.iter().map(|r| r.id.clone()).collect();
    let report = alerts
        .sync_managed(decoys::ORIGIN_PREFIX, rules)
        .await
        .context("adding decoy rules")?;
    if let Some((origin, e)) = report.failed.first() {
        anyhow::bail!("decoy rule {origin}: {e}");
    }
    // Decoys are always on; one switched off by an earlier version is
    // switched back on.
    for id in &ids {
        if alerts.get(id).is_ok_and(|v| !v.rule.enabled) {
            alerts
                .set_enabled(id, true)
                .context("switching a decoy back on")?;
            tracing::warn!(rule = %id, "a decoy rule was off; decoys are removed in [decoys], so it is on again");
        }
    }
    if count > 0 || report.removed > 0 {
        tracing::info!(
            decoys = count,
            removed = report.removed,
            "decoy rules synced"
        );
    }
    Ok(json!({ "rules": count }))
}

/// Brings the Sigma detections in step with the rule files. Problems are
/// logged and reported on the health page; they never stop the server.
async fn sync_detections(
    cfg: &Config,
    alerts: &soc_detect::AlertService,
    lists: &soc_lists::ListStore,
) -> serde_json::Value {
    if !cfg.detections.enabled {
        // Turned off: remove the rules earlier starts added.
        match alerts
            .sync_managed(detections::ORIGIN_PREFIX, Vec::new())
            .await
        {
            Ok(r) if r.removed > 0 => {
                tracing::info!(removed = r.removed, "Sigma detections turned off")
            }
            Ok(_) => {}
            Err(e) => tracing::error!(error = %e, "removing Sigma detections"),
        }
        return json!({ "enabled": false });
    }
    let (rules, mut failed) = match detections::load_with(&cfg.detections, &lists.values()) {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(error = %format!("{e:#}"), "loading Sigma detections");
            return json!({ "enabled": true, "error": format!("{e:#}") });
        }
    };
    let loaded = rules.len();
    match alerts.sync_managed(detections::ORIGIN_PREFIX, rules).await {
        Ok(report) => {
            failed.extend(report.failed.iter().cloned());
            for (origin, err) in &failed {
                tracing::warn!(rule = %origin, error = %err, "Sigma rule skipped");
            }
            tracing::info!(
                rules = loaded - report.failed.len(),
                added = report.added,
                updated = report.updated,
                removed = report.removed,
                skipped = failed.len(),
                "Sigma detections synced"
            );
            json!({
                "enabled": true,
                "rules": loaded - report.failed.len(),
                "failed": failed.iter().map(|(o, e)| json!({ "origin": o, "error": e })).collect::<Vec<_>>(),
            })
        }
        Err(e) => {
            tracing::error!(error = %e, "syncing Sigma detections");
            json!({ "enabled": true, "error": e.to_string() })
        }
    }
}

/// Tags the internal lists give an observable: the inventory's importance
/// (`asset:critical`, `identity:high`) and each list with a matching value
/// in a column named after the kind (`list:office_nets`).
fn enrich_list_tags(lists: &soc_lists::ListStore, kind: &str, value: &str) -> Vec<String> {
    let mut tags = Vec::new();
    if let Some(c) = lists.inventory().context(&format!("{kind}:{value}")) {
        tags.push(format!(
            "{}:{}",
            c.kind,
            format!("{:?}", c.importance).to_lowercase()
        ));
    }
    let column = match kind {
        "ip" => ["ip", "src_ip", "cidr", "address"].as_slice(),
        "host" => ["host", "hostname"].as_slice(),
        "user" => ["user", "username"].as_slice(),
        "domain" => ["domain"].as_slice(),
        "hash" => ["hash", "sha256", "md5", "sha1"].as_slice(),
        _ => [].as_slice(),
    };
    for (name, list) in lists.snapshot() {
        if name == "assets" || name == "identities" {
            continue;
        }
        let Some(i) = list
            .columns
            .iter()
            .position(|c| column.contains(&c.to_lowercase().as_str()))
        else {
            continue;
        };
        let hit = list.rows.iter().any(|r| {
            r.get(i).is_some_and(|v| {
                let v = v.trim();
                v.eq_ignore_ascii_case(value)
                    || (kind == "ip"
                        && v.contains('/')
                        && soc_schema::cidr::Cidr::parse(v).is_ok_and(|c| c.contains(value)))
            })
        });
        if hit {
            tags.push(format!("list:{name}"));
        }
    }
    tags
}
