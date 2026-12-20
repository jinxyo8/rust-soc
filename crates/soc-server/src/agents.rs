//! AI agent monitoring in the server (ADR 0047): the managed alert rules
//! over agent activity, and the seen-agents file.
//!
//! The pipeline's [`soc_agentmon::AgentTagger`] marks each event an agent
//! made (`agent_id`, and `unmapped.agent` with `role`, `status`, `kind`,
//! `program`, `action`), so the rules here are plain SQL over those
//! fields. Each selects `agent_id`, so an alert is about one agent (ADR
//! 0031) and automatic cases group by agent.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use soc_agentmon::{AgentsConfig, Directory};
use soc_detect::ManagedRule;
use tokio_util::sync::CancellationToken;

/// Every agent rule's origin starts with this.
pub const ORIGIN_PREFIX: &str = "agent:";
const UNDECLARED: &str = "agent:undeclared";

/// Reads a text field of the `agent` object the tagger adds.
pub fn field(name: &str) -> String {
    format!("json_get_string(parse_json(unmapped), 'agent.{name}')")
}

/// The columns every agent rule returns.
fn columns() -> String {
    format!(
        "time, source_type, agent_id, device_hostname, actor_user_name, {} AS agent_kind, \
         {} AS agent_program, message, uid",
        field("kind"),
        field("program")
    )
}

/// The rules `[agents]` asks for.
pub fn rules(cfg: &AgentsConfig, default_channels: &[String]) -> Vec<ManagedRule> {
    if !cfg.enabled {
        return Vec::new();
    }
    let channels = if cfg.channels.is_empty() {
        default_channels.to_vec()
    } else {
        cfg.channels.clone()
    };
    let rule = |origin: &str, name: &str, description: &str, sql: String| ManagedRule {
        id: uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, origin.as_bytes()).to_string(),
        origin: origin.to_string(),
        name: name.to_string(),
        description: Some(description.to_string()),
        sql,
        severity: cfg.severity,
        interval_secs: cfg.interval_secs,
        channels: channels.clone(),
        throttle_secs: 0,
        enabled_when_new: true,
        correlation: None,
        group_by: None,
        attack: Vec::new(),
        tags: vec!["agent".into()],
        source_types: Vec::new(),
        mode: soc_detect::RuleMode::Live,
        new_terms: None,
    };
    let window = "time > now() - INTERVAL '7 days' \
                  AND received_time >= $window_start AND received_time < $window_end \
                  AND agent_id IS NOT NULL";
    let mut undeclared = rule(
        UNDECLARED,
        "Undeclared AI agent / 未登記的 AI 代理",
        "A coding agent or an MCP server started that no row of the agents list names \
         (shadow AI). Declare it in the agents list, with its owner and what it may do, \
         or find out who runs it. One alert per agent a day. \
         有程式碼代理或 MCP 伺服器啟動，但 agents 清單中沒有任何一列登記它（影子 AI）。\
         請在 agents 清單中登記它及其負責人與權限，或查明是誰在執行。每個代理每天一則告警。",
        format!(
            "SELECT {} FROM events WHERE {window} AND {} = 'self' AND {} = 'undeclared'",
            columns(),
            field("role"),
            field("status"),
        ),
    );
    undeclared.throttle_secs = cfg.undeclared_throttle_hours.max(1) * 3600;
    undeclared.tags.push("shadow-ai".into());
    vec![undeclared]
}

/// Brings the agent rules in step with `[agents]`.
pub async fn sync(
    cfg: &AgentsConfig,
    default_channels: &[String],
    alerts: &soc_detect::AlertService,
) -> anyhow::Result<()> {
    let rules = rules(cfg, default_channels);
    for r in &rules {
        if let Err(e) = alerts.check_managed(r).await {
            anyhow::bail!("checking [agents]: {}: {e}", r.origin);
        }
    }
    let report = alerts
        .sync_managed(ORIGIN_PREFIX, rules)
        .await
        .context("adding agent rules")?;
    if let Some((origin, e)) = report.failed.first() {
        anyhow::bail!("agent rule {origin}: {e}");
    }
    Ok(())
}

/// The source name of the MCP server's call records.
pub const MCP_CALLS_SOURCE: &str = "rust-soc-mcp";

/// Turns the MCP server's call records into `mcp:call` events (through the
/// `mcp_call` parser, as an external MCP proxy's log would be) and stores
/// them. Stops at shutdown, after storing what is already queued.
pub async fn record_mcp_calls(
    mut rx: tokio::sync::mpsc::Receiver<serde_json::Value>,
    sink: soc_ingest::EventSink,
    stop: CancellationToken,
) {
    use soc_ingest::parsers::Parser;
    let parser = soc_ingest::parsers::McpCallParser;
    let mut buf = Vec::new();
    loop {
        let n = tokio::select! {
            n = rx.recv_many(&mut buf, 256) => n,
            _ = stop.cancelled() => {
                rx.close();
                rx.recv_many(&mut buf, 10_000).await
            }
        };
        if n == 0 && buf.is_empty() {
            return;
        }
        let events: Vec<soc_schema::Event> = buf
            .drain(..)
            .filter_map(|r| parser.parse(MCP_CALLS_SOURCE, &r.to_string()).ok())
            .flatten()
            .collect();
        if let Err(e) = sink.send(events).await {
            tracing::warn!(error = %e, "storing MCP call records");
        }
        if stop.is_cancelled() {
            return;
        }
    }
}

/// Saves the seen agents once a minute when they changed, and at shutdown.
pub async fn save_task(directory: Arc<Directory>, stop: CancellationToken) {
    loop {
        let stopping = tokio::select! {
            _ = stop.cancelled() => true,
            _ = tokio::time::sleep(Duration::from_secs(60)) => false,
        };
        if let Err(e) = directory.save() {
            tracing::warn!(error = %e, "saving the seen agents");
        }
        if stopping {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use chrono::Utc;
    use soc_detect::{AlertService, DetectOptions};
    use soc_ingest::parsers::Parser;
    use soc_pipeline::Transform;
    use soc_query::{QueryEngine, QueryLimits};
    use soc_store::Store;
    use soc_store::local::LocalStore;

    /// An auditd program start, as soc-agent sends it.
    fn exec(serial: u64, host: &str, user: &str, exe: &str, args: &[&str]) -> String {
        let t = Utc::now().timestamp();
        let argv: String = args
            .iter()
            .enumerate()
            .map(|(i, a)| format!(" a{i}=\"{a}\""))
            .collect();
        format!(
            "node={host} type=SYSCALL msg=audit({t}.000:{serial}): arch=c000003e syscall=59 success=yes exit=0 ppid=812 pid={} uid=1000 comm=\"x\" exe=\"{exe}\" key=\"rust-soc-exec\"\u{1d}UID=\"{user}\"\u{1e}\
             node={host} type=EXECVE msg=audit({t}.000:{serial}): argc={}{argv}",
            4000 + serial,
            args.len()
        )
    }

    #[tokio::test]
    async fn undeclared_agents_alert_once_and_declared_ones_do_not() {
        let dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn Store> = Arc::new(LocalStore::new(dir.path().join("store")));
        store.init().await.unwrap();
        let lists = soc_lists::ListStore::in_memory();
        let (c, r) = soc_lists::parse_csv(
            "agent,kind,owner,programs,hosts\nbuild-bot,coding_cli,platform,codex,build01\n",
        )
        .unwrap();
        lists.put("agents", "", c, r, None).unwrap();
        let directory = Arc::new(Directory::in_memory());
        let tagger = soc_agentmon::AgentTagger::new(
            AgentsConfig::default(),
            lists.clone(),
            directory.clone(),
        );
        let parser = soc_ingest::parsers::auditd::AuditdParser;
        let lines = [
            exec(
                1,
                "web01",
                "alice",
                "/usr/bin/node",
                &["node", "/usr/local/bin/claude", "-p", "hi"],
            ),
            exec(
                2,
                "web01",
                "alice",
                "/usr/bin/node",
                &["node", "/usr/local/bin/claude"],
            ),
            exec(
                3,
                "build01",
                "ci",
                "/usr/local/bin/codex",
                &["codex", "exec"],
            ),
            exec(4, "web01", "alice", "/usr/bin/git", &["git", "status"]),
        ];
        let mut events = Vec::new();
        for l in &lines {
            for mut e in parser.parse("audit", l).unwrap() {
                tagger.apply(&mut e);
                events.push(e);
            }
        }
        assert_eq!(
            events
                .iter()
                .map(|e| e.agent_id.as_deref())
                .collect::<Vec<_>>(),
            [
                Some("claude:alice@web01"),
                Some("claude:alice@web01"),
                Some("build-bot"),
                None
            ]
        );
        store
            .write(soc_schema::to_record_batch(&events).unwrap())
            .await
            .unwrap();

        let engine = QueryEngine::new(store.clone(), QueryLimits::default());
        let alerts = AlertService::in_memory(
            engine,
            Default::default(),
            DetectOptions {
                settle: Duration::ZERO,
                ..Default::default()
            },
        );
        let mut cfg = AgentsConfig::default();
        sync(&cfg, &[], &alerts).await.unwrap();
        let out = alerts.run_due(Utc::now()).await;
        assert!(
            out.iter()
                .all(|(_, o)| !matches!(o, soc_detect::Outcome::Error(_))),
            "{out:?}"
        );
        let fired = alerts.history().recent(100, None).unwrap();
        assert_eq!(fired.len(), 1, "{fired:?}");
        let a = &fired[0].alert;
        assert_eq!(a.entity.as_deref(), Some("agent:claude:alice@web01"));
        assert!(a.rule_name.starts_with("Undeclared AI agent"));
        assert_eq!(a.rows.len(), 2);
        let seen = directory.list();
        assert_eq!(seen.len(), 2);
        assert!(seen.iter().any(|s| s.agent_id == "build-bot" && s.declared));

        // Turned off, the rule goes.
        cfg.enabled = false;
        sync(&cfg, &[], &alerts).await.unwrap();
        assert!(
            alerts
                .list()
                .iter()
                .all(|v| v.rule.origin.as_deref() != Some(UNDECLARED))
        );
    }

    #[tokio::test]
    async fn mcp_call_records_are_stored_as_events_and_tagged() {
        let dir = tempfile::tempdir().unwrap();
        let wal = soc_wal::Wal::open(dir.path(), Default::default()).unwrap();
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        let stop = CancellationToken::new();
        let task = tokio::spawn(record_mcp_calls(
            rx,
            soc_ingest::EventSink::new(wal.clone()),
            stop.clone(),
        ));
        tx.send(serde_json::json!({"time": Utc::now().to_rfc3339(), "server": "rust-soc",
            "tool": "list_cases", "caller": "bot", "key_id": "k1", "outcome": "ok", "read_only": true}))
            .await
            .unwrap();
        tx.send(serde_json::json!({"no": "tool"})).await.unwrap();
        drop(tx);
        task.await.unwrap();
        let mut events: Vec<_> = wal
            .reader()
            .next_batch(10)
            .unwrap()
            .into_iter()
            .map(|(_, b)| soc_schema::decode_event(&b).unwrap())
            .collect();
        assert_eq!(events.len(), 1, "the record with no tool is dropped");
        assert_eq!(events[0].source_name, MCP_CALLS_SOURCE);
        assert_eq!(events[0].source_type, "mcp:call");
        let lists = soc_lists::ListStore::in_memory();
        let tagger = soc_agentmon::AgentTagger::new(
            AgentsConfig::default(),
            lists,
            Arc::new(Directory::in_memory()),
        );
        tagger.apply(&mut events[0]);
        assert_eq!(events[0].agent_id.as_deref(), Some("mcp:bot"));
    }
}
