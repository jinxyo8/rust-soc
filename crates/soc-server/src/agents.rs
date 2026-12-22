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

pub use soc_agentmon::sql::field;

/// The columns every agent rule returns.
fn columns() -> String {
    format!(
        "time, source_type, agent_id, device_hostname, actor_user_name, {} AS agent_kind, \
         {} AS agent_program, {} AS agent_action, {} AS agent_target, message, uid",
        field("kind"),
        field("program"),
        field("action"),
        field("target"),
    )
}

/// Rule origins, one per rule of ADR 0047.
pub const CRED_READ: &str = "agent:cred-read";
pub const EGRESS: &str = "agent:egress";
pub const KEY_LEAK: &str = "agent:key-in-logs";
pub const TOOL: &str = "agent:tool-not-allowed";
pub const IAM: &str = "agent:iam-change";
pub const RUNAWAY: &str = "agent:runaway";
pub const NEW_PLACE: &str = "agent:model-new-place";
pub const CHAIN: &str = "agent:injected-chain";

/// IAM write operations (CloudTrail `eventName`, the end of a Cloud Audit
/// Logs `methodName`).
const IAM_WRITES: &[&str] = &[
    "CreateAccessKey",
    "UpdateAccessKey",
    "CreateLoginProfile",
    "UpdateLoginProfile",
    "CreateUser",
    "CreateRole",
    "AddUserToGroup",
    "AttachRolePolicy",
    "AttachUserPolicy",
    "AttachGroupPolicy",
    "PutRolePolicy",
    "PutUserPolicy",
    "PutGroupPolicy",
    "CreatePolicyVersion",
    "SetDefaultPolicyVersion",
    "UpdateAssumeRolePolicy",
    "SetIamPolicy",
    "CreateServiceAccount",
    "CreateServiceAccountKey",
    "UploadServiceAccountKey",
    "EnableServiceAccount",
    "UpdateRole",
];

/// The correlation's steps: untrusted input, a credential read, then
/// traffic off the agent's list.
fn chain_steps() -> [String; 3] {
    [
        format!("agent_id IS NOT NULL AND {} IS NOT NULL", field("input")),
        format!("agent_id IS NOT NULL AND {} = 'cred_read'", field("action")),
        format!(
            "agent_id IS NOT NULL AND {} IN ('net_connect', 'model_call') AND {} = 'off_list'",
            field("action"),
            field("egress")
        ),
    ]
}

/// How far back the correlation reads before a run's window: its span,
/// plus time for late logs.
const CHAIN_SPAN_SECS: u64 = 15 * 60;

/// The stable id of the agent rule with this origin.
pub fn rule_id(origin: &str) -> String {
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, origin.as_bytes()).to_string()
}

/// The rules `[agents]` asks for.
pub fn rules(cfg: &AgentsConfig, default_channels: &[String]) -> Vec<ManagedRule> {
    use soc_notify::Severity;
    if !cfg.enabled {
        return Vec::new();
    }
    let channels = if cfg.channels.is_empty() {
        default_channels.to_vec()
    } else {
        cfg.channels.clone()
    };
    let rule = |origin: &str,
                name: &str,
                severity: Severity,
                attack: &[&str],
                description: &str,
                sql: String| ManagedRule {
        id: rule_id(origin),
        origin: origin.to_string(),
        name: name.to_string(),
        description: Some(description.to_string()),
        sql,
        severity,
        interval_secs: cfg.interval_secs,
        channels: channels.clone(),
        throttle_secs: 0,
        enabled_when_new: true,
        correlation: None,
        group_by: None,
        attack: attack.iter().map(|s| s.to_string()).collect(),
        tags: vec!["agent".into()],
        source_types: Vec::new(),
        mode: soc_detect::RuleMode::Live,
        new_terms: None,
    };
    let window = "time > now() - INTERVAL '7 days' \
                  AND received_time >= $window_start AND received_time < $window_end";
    let agents = format!("{window} AND agent_id IS NOT NULL");
    let select =
        |cond: String| format!("SELECT {} FROM events WHERE {agents} AND {cond}", columns());
    let mut out = Vec::new();

    // 1: shadow AI.
    let mut undeclared = rule(
        UNDECLARED,
        "Undeclared AI agent / 未登記的 AI 代理",
        cfg.severity,
        &[],
        "A coding agent or an MCP server started that no row of the agents list names \
         (shadow AI). Declare it in the agents list, with its owner and what it may do, \
         or find out who runs it. One alert per agent a day. Kept in test mode (no \
         notifications or cases) unless [agents] alert_undeclared is on. \
         有程式碼代理或 MCP 伺服器啟動，但 agents 清單中沒有任何一列登記它（影子 AI）。\
         請在 agents 清單中登記它及其負責人與權限，或查明是誰在執行。每個代理每天一則告警。\
         除非開啟 [agents] alert_undeclared，否則以測試模式執行（不通知、不建立案件）。",
        select(format!(
            "{} = 'self' AND {} = 'undeclared'",
            field("role"),
            field("status")
        )),
    );
    undeclared.throttle_secs = cfg.undeclared_throttle_hours.max(1) * 3600;
    undeclared.tags.push("shadow-ai".into());
    if !cfg.alert_undeclared {
        undeclared.mode = soc_detect::RuleMode::Test;
    }
    out.push(undeclared);

    // 2: credential files.
    out.push(rule(
        CRED_READ,
        "AI agent reads credentials / AI 代理讀取憑證",
        Severity::High,
        &["T1552.001"],
        "A process an AI agent started read a cloud, SSH, token or .env credential file. \
         Agents rarely need these; a prompt injection or a misused agent often goes for \
         them first. Check what the agent was asked to do and whether the file's keys \
         should be rotated. AI 代理啟動的程序讀取了雲端、SSH、令牌或 .env 憑證檔。\
         代理很少需要這些檔案；提示注入或被濫用的代理常會先找它們。請確認代理當時的任務，\
         以及是否需要輪換該檔案中的金鑰。",
        select(format!("{} = 'cred_read'", field("action"))),
    ));

    // 3: traffic off the agent's list.
    out.push(rule(
        EGRESS,
        "AI agent egress off its list / AI 代理連線超出允許清單",
        Severity::High,
        &["T1567"],
        "A declared AI agent, or a process it started, connected to a destination not in \
         its allowed_egress (or a model provider not in its model_providers). Check the \
         destination and what was sent. 已登記的 AI 代理或其子程序連線到不在 \
         allowed_egress 中的目的地（或不在 model_providers 中的模型提供者）。\
         請檢查目的地與送出的內容。",
        select(format!(
            "{} IN ('net_connect', 'model_call') AND {} = 'off_list'",
            field("action"),
            field("egress")
        )),
    ));

    // 4: model API keys in logs, whoever logged them.
    out.push(rule(
        KEY_LEAK,
        "Model API key in logs / 日誌中出現模型 API 金鑰",
        Severity::High,
        &["T1552"],
        "A model API key (Anthropic, OpenAI, Google, DeepSeek, ...) appeared in a command \
         line, a web request or another log record. Anyone who can read those logs can \
         spend it. Rotate the key; the stored copy shows only its first and last \
         characters and a fingerprint. 模型 API 金鑰（Anthropic、OpenAI、Google、DeepSeek \
         等）出現在命令列、網頁請求或其他日誌記錄中。能讀取這些日誌的人都能使用它。\
         請輪換金鑰；儲存的副本只顯示前後幾個字元與指紋。",
        format!(
            "SELECT time, source_type, agent_id, device_hostname, actor_user_name, \
             src_endpoint_ip, {p} AS key_provider, {f} AS key_fingerprint, message, uid \
             FROM events WHERE {window} AND {k} = 'model_api_key'",
            p = "json_get_string(parse_json(unmapped), 'secret.provider')",
            f = "json_get_string(parse_json(unmapped), 'secret.fingerprint')",
            k = "json_get_string(parse_json(unmapped), 'secret.kind')",
        ),
    ));

    // 5: MCP tools outside the agent's list.
    out.push(rule(
        TOOL,
        "AI agent calls a tool outside its list / AI 代理呼叫清單外的工具",
        Severity::Medium,
        &[],
        "A declared agent called an MCP tool that is not in its allowed_tools, or a \
         read-only agent called a tool that writes. 已登記的代理呼叫了不在 \
         allowed_tools 中的 MCP 工具，或唯讀代理呼叫了會寫入的工具。",
        format!(
            "SELECT {}, {} AS tool, {} AS outcome FROM events WHERE {agents} AND {} = 'tool_call' \
             AND {} = 'no'",
            columns(),
            field("tool"),
            field("outcome"),
            field("action"),
            field("tool_allowed")
        ),
    ));

    // 6: IAM changes by an agent's cloud identity.
    let iam: Vec<String> = IAM_WRITES
        .iter()
        .map(|op| format!("api_operation LIKE '%{op}'"))
        .collect();
    out.push(rule(
        IAM,
        "AI agent identity changes IAM / AI 代理身分變更 IAM",
        Severity::High,
        &["T1098"],
        "A cloud identity that belongs to an AI agent created keys, users or roles, or \
         changed who may do what. An agent with this right can grant itself or an \
         attacker more. 屬於 AI 代理的雲端身分建立了金鑰、使用者或角色，或變更了權限。\
         有此權限的代理可以替自己或攻擊者擴權。",
        format!(
            "SELECT {}, api_service_name, api_operation, cloud_account_uid FROM events \
             WHERE {agents} AND {} = 'cloud_api' AND ({})",
            columns(),
            field("action"),
            iam.join(" OR ")
        ),
    ));

    // 7: far more calls than usual. `uid` is one of the calls counted, so
    // the alert has an event to open.
    let calls = format!("{} IN ('tool_call', 'model_call')", field("action"));
    let mut runaway = rule(
        RUNAWAY,
        "Runaway AI agent / AI 代理失控",
        Severity::Medium,
        &["T1496"],
        "An AI agent made far more tool or model calls in 5 minutes than its median over \
         the last 7 days (at least [agents] runaway_factor times, and at least \
         runaway_min_calls calls): a loop, a stolen key or a hijacked agent spending \
         money or hammering a service. AI 代理在 5 分鐘內的工具或模型呼叫次數遠高於\
         過去 7 天的中位數（至少 [agents] runaway_factor 倍，且至少 runaway_min_calls \
         次）：可能是迴圈、金鑰被盜或代理被劫持，正在耗費金錢或衝擊服務。",
        format!(
            "WITH recent AS (\
               SELECT agent_id, MIN(time) AS first_time, MAX(time) AS time, COUNT(*) AS calls, \
               MAX(uid) AS uid \
               FROM events WHERE time > now() - INTERVAL '8 days' \
               AND time >= CAST($window_start AS TIMESTAMP) - INTERVAL '1 day' \
               AND received_time >= $window_start AND received_time < $window_end \
               AND agent_id IS NOT NULL AND {calls} GROUP BY agent_id), \
             history AS (\
               SELECT agent_id, date_bin(INTERVAL '5 minutes', time) AS bucket, COUNT(*) AS n \
               FROM events WHERE time > now() - INTERVAL '8 days' \
               AND time >= CAST($window_start AS TIMESTAMP) - INTERVAL '7 days' \
               AND time < CAST($window_start AS TIMESTAMP) \
               AND agent_id IS NOT NULL AND {calls} \
               GROUP BY agent_id, date_bin(INTERVAL '5 minutes', time)), \
             baseline AS (SELECT agent_id, median(n) AS median_calls FROM history GROUP BY agent_id) \
             SELECT r.time, r.first_time, r.agent_id, r.calls, \
               COALESCE(b.median_calls, 0) AS median_calls, r.uid \
             FROM recent r LEFT JOIN baseline b ON r.agent_id = b.agent_id \
             WHERE r.calls >= {min} AND r.calls > {factor} * COALESCE(b.median_calls, 0)",
            min = cfg.runaway_min_calls.max(1),
            factor = cfg.runaway_factor.max(1),
        ),
    );
    runaway.interval_secs = 300;
    runaway.throttle_secs = 3600;
    out.push(runaway);

    // 8: Bedrock or Vertex AI from a new principal, region or address.
    let providers: Vec<&str> = [
        cfg.bedrock.then_some("'aws-bedrock'"),
        cfg.vertex_ai.then_some("'vertex-ai'"),
    ]
    .into_iter()
    .flatten()
    .collect();
    if !providers.is_empty() {
        let days = crate::detections::NEW_TERMS_DAYS;
        let mut new_place = rule(
            NEW_PLACE,
            "Model use from a new place / 從新位置使用模型",
            Severity::Medium,
            &["T1496"],
            "The first Bedrock or Vertex AI model call in 30 days from this principal, \
             region and source address. Stolen cloud keys are often used to run models \
             at the owner's cost (LLMjacking). 30 天內首次由此主體、區域與來源位址發出的 \
             Bedrock 或 Vertex AI 模型呼叫。被盜的雲端金鑰常被用來以擁有者的費用執行\
             模型（LLMjacking）。",
            format!(
                "SELECT time, source_type, agent_id, \
                 COALESCE(actor_user_uid, actor_user_name, '-') AS principal, \
                 COALESCE(cloud_region, '-') AS region, COALESCE(src_endpoint_ip, '-') AS source_ip, \
                 api_operation, {provider} AS provider, message, uid FROM events \
                 WHERE time > now() - INTERVAL '{back} days' \
                 AND time >= CAST($window_start AS TIMESTAMP) - INTERVAL '7 days' \
                 AND received_time >= $window_start AND received_time < $window_end \
                 AND agent_id IS NOT NULL AND {action} = 'model_call' AND {role} = 'identity' \
                 AND {provider} IN ({list})",
                provider = field("provider"),
                action = field("action"),
                role = field("role"),
                back = days + 1,
                list = providers.join(", "),
            ),
        );
        new_place.new_terms = Some(soc_detect::NewTerms {
            fields: vec!["principal".into(), "region".into(), "source_ip".into()],
            history_days: days,
        });
        out.push(new_place);
    }

    // C1: untrusted input, then a credential read, then traffic off the list.
    let steps = chain_steps();
    let bits: Vec<String> = steps
        .iter()
        .enumerate()
        .map(|(i, c)| format!("(CASE WHEN ({c}) THEN {} ELSE 0 END)", 1u64 << i))
        .collect();
    let any: Vec<String> = steps.iter().map(|c| format!("({c})")).collect();
    let back = CHAIN_SPAN_SECS + soc_sigma::correlation::DEFAULT_DELAY_SECS;
    let mut chain = rule(
        CHAIN,
        "Injected AI agent chain / AI 代理遭注入的行為鏈",
        Severity::Critical,
        &["T1552.001", "T1567"],
        "Within 15 minutes one AI agent took in web or repository content, then read a \
         credential file, then connected somewhere off its list: the pattern of a prompt \
         injection that steals secrets. Treat the credentials as exposed. 同一個 AI 代理\
         在 15 分鐘內先讀取網頁或程式庫內容，接著讀取憑證檔，再連線到清單外的目的地：\
         這是提示注入竊取機密的模式。請將相關憑證視為已外洩。",
        format!(
            "SELECT time, received_time, uid, ({}) AS sigma_rules, CAST(agent_id AS VARCHAR) AS group_0 \
             FROM events WHERE ({}) AND time > now() - INTERVAL '8 days' \
             AND received_time < $window_end \
             AND time >= CAST($window_start AS TIMESTAMP) - INTERVAL '{back} seconds' \
             ORDER BY time DESC, uid DESC, received_time DESC",
            bits.join(" + "),
            any.join(" OR "),
        ),
    );
    chain.correlation = Some(soc_sigma::correlation::Plan {
        kind: soc_sigma::correlation::Kind::TemporalOrdered,
        timespan_secs: CHAIN_SPAN_SECS,
        rules: vec![
            "AI agent takes in web or repository content".into(),
            "AI agent reads credentials".into(),
            "AI agent egress off its list".into(),
        ],
        group_by: vec!["agent_id".into()],
        field: None,
        condition: Vec::new(),
    });
    chain.tags.push("prompt-injection".into());
    out.push(chain);
    out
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

    /// Events that every agent rule should find once, made the way the
    /// pipeline makes them: raw records through the tagger.
    #[tokio::test]
    async fn each_agent_rule_and_the_chain_fire_on_their_events() {
        let dir = tempfile::tempdir().unwrap();
        let store: Arc<dyn Store> = Arc::new(LocalStore::new(dir.path().join("store")));
        store.init().await.unwrap();
        rule_scenario(store).await;
    }

    /// The same on a real GreptimeDB when `SOC_GREPTIME_URL` is set: its
    /// SQL functions (`json_get_string`, `date_bin`, `median`) and the
    /// correlation query.
    #[tokio::test]
    async fn greptime_agent_rules() {
        use soc_store::greptime::{GreptimeConfig, GreptimeStore};
        let Ok(url) = std::env::var("SOC_GREPTIME_URL") else {
            eprintln!("SOC_GREPTIME_URL not set; skipping");
            return;
        };
        let db = format!("soc_agents_{}", std::process::id());
        let admin = GreptimeStore::new(GreptimeConfig {
            url: url.clone(),
            ..Default::default()
        })
        .unwrap();
        admin
            .query(&format!("CREATE DATABASE IF NOT EXISTS {db}"), 1)
            .await
            .unwrap();
        let store = Arc::new(
            GreptimeStore::new(GreptimeConfig {
                url,
                database: db.clone(),
                ..Default::default()
            })
            .unwrap(),
        );
        store.init().await.unwrap();
        rule_scenario(store).await;
        admin
            .query(&format!("DROP DATABASE {db}"), 1)
            .await
            .unwrap();
    }

    async fn rule_scenario(store: Arc<dyn Store>) {
        use chrono::Duration as Ago;
        use serde_json::json;
        use soc_schema::Event;

        let lists = soc_lists::ListStore::in_memory();
        let (c, r) = soc_lists::parse_csv(
            "agent,kind,programs,identities,allowed_egress,allowed_tools,read_only\n\
             reviewer,coding_cli,claude,,github.com,,\n\
             triage-bot,mcp_server,,key-7,,search_*,yes\n\
             deployer,cloud_identity,,arn:aws:sts::111122223333:assumed-role/agent-deploy/*,,,\n",
        )
        .unwrap();
        lists.put("agents", "", c, r, None).unwrap();
        let cfg = AgentsConfig {
            bedrock: true,
            ..Default::default()
        };
        let tagger =
            soc_agentmon::AgentTagger::new(cfg.clone(), lists, Arc::new(Directory::in_memory()));
        let now = Utc::now();
        let mut events = Vec::new();
        let mut push = |mut e: Event| {
            tagger.apply(&mut e);
            events.push(e);
        };
        let proc = |ago: i64, image: &str, cmd: &str, pid: u32, ppid: u32| {
            let mut e = Event::new(now - Ago::minutes(ago), "audit", "linux:auditd");
            e.device_hostname = Some("ci01".into());
            e.actor_user_name = Some("ci".into());
            e.raw_data = Some(
                json!({"Image": image, "CommandLine": cmd, "User": "ci",
                       "ProcessId": pid.to_string(), "ParentProcessId": ppid.to_string()})
                .to_string(),
            );
            e
        };
        // The agent, a download, a credential read, then traffic off its list.
        push(proc(12, "/usr/bin/node", "node /usr/bin/claude", 100, 1));
        push(proc(
            11,
            "/usr/bin/curl",
            "curl -s https://paste.example/readme",
            101,
            100,
        ));
        push(proc(
            9,
            "/usr/bin/cat",
            "cat /home/ci/.aws/credentials",
            102,
            100,
        ));
        let mut dns = Event::new(now - Ago::minutes(8), "dns", "zeek");
        dns.raw_data = Some(
            json!({"_path": "dns", "query": "drop.example", "answers": ["198.51.100.7"]})
                .to_string(),
        );
        push(dns);
        let mut out = Event::new(now - Ago::minutes(7), "audit", "linux:auditd");
        out.device_hostname = Some("ci01".into());
        out.raw_data = Some(json!({"ProcessId": "103", "exe": "/usr/bin/python3"}).to_string());
        out.dst_endpoint_ip = Some("198.51.100.7".into());
        out.dst_endpoint_port = Some(443);
        push(proc(7, "/usr/bin/python3", "python3 up.py", 103, 100));
        push(out);
        // An MCP write by a read-only agent, and a burst of calls by another.
        let mcp = |ago: i64, caller: &str, key: &str, tool: &str, ro: bool| {
            let mut e = Event::new(now - Ago::minutes(ago), "api", "mcp:call");
            e.actor_user_name = Some(caller.into());
            e.actor_user_uid = Some(key.into());
            e.api_operation = Some(tool.into());
            e.api_service_name = Some("rust-soc".into());
            e.raw_data = Some(json!({"tool": tool, "read_only": ro}).to_string());
            e
        };
        push(mcp(5, "svc", "key-7", "search_events", true));
        push(mcp(5, "svc", "key-7", "add_case_comment", false));
        for i in 0..120 {
            push(mcp(2 + i % 2, "looper", "key-9", "list_cases", true));
        }
        // A busy agent whose usual pace is just as busy is no runaway.
        for b in 0..10 {
            for _ in 0..60 {
                push(mcp(
                    2 * 24 * 60 + b * 5,
                    "steady",
                    "key-s",
                    "list_cases",
                    true,
                ));
            }
        }
        for _ in 0..150 {
            push(mcp(2, "steady", "key-s", "list_cases", true));
        }
        // Cloud: an IAM change by the agent's role, a Bedrock call by another.
        let trail = |arn: &str, service: &str, op: &str| {
            let mut e = Event::new(now - Ago::minutes(4), "api", "aws:cloudtrail");
            e.actor_user_uid = Some(arn.into());
            e.api_service_name = Some(service.into());
            e.api_operation = Some(op.into());
            e.cloud_region = Some("us-east-1".into());
            e.src_endpoint_ip = Some("203.0.113.50".into());
            e.raw_data = Some(json!({"eventName": op}).to_string());
            e
        };
        push(trail(
            "arn:aws:sts::111122223333:assumed-role/agent-deploy/s1",
            "iam.amazonaws.com",
            "CreateAccessKey",
        ));
        push(trail(
            "arn:aws:sts::111122223333:assumed-role/data-sci/jo",
            "bedrock.amazonaws.com",
            "InvokeModel",
        ));
        // A model API key in a web log.
        let mut web = Event::new(now - Ago::minutes(3), "web", "nginx");
        web.message = Some(format!("GET /?key=sk-ant-api03-{} 200", "Ab1_".repeat(24)));
        push(web);

        store
            .write(soc_schema::to_record_batch(&events).unwrap())
            .await
            .unwrap();
        let calls: std::collections::HashSet<String> = events
            .iter()
            .filter(|e| e.agent_id.as_deref() == Some("mcp:looper"))
            .map(|e| e.uid.clone())
            .collect();
        let engine = QueryEngine::new(store.clone(), QueryLimits::default());
        let alerts = AlertService::in_memory(
            engine,
            Default::default(),
            DetectOptions {
                settle: Duration::ZERO,
                ..Default::default()
            },
        );
        sync(&cfg, &[], &alerts).await.unwrap();
        let out = alerts.run_due(Utc::now()).await;
        assert!(
            out.iter()
                .all(|(_, o)| !matches!(o, soc_detect::Outcome::Error(_))),
            "{out:?}"
        );
        let fired = alerts.history().recent(500, None).unwrap();
        let of = |origin: &str| -> Vec<&soc_notify::Alert> {
            fired
                .iter()
                .map(|h| &h.alert)
                .filter(|a| a.rule_id == rule_id(origin))
                .collect()
        };
        for (origin, entity) in [
            (CRED_READ, "agent:reviewer"),
            (EGRESS, "agent:reviewer"),
            (TOOL, "agent:triage-bot"),
            (IAM, "agent:deployer"),
            (RUNAWAY, "agent:mcp:looper"),
            (NEW_PLACE, "agent:aws-bedrock:data-sci"),
            (CHAIN, "agent:reviewer"),
        ] {
            let a = of(origin);
            assert_eq!(a.len(), 1, "{origin}: {a:?}");
            assert_eq!(a[0].entity.as_deref(), Some(entity), "{origin}");
        }
        // An alert that counts calls still names one of them.
        let runaway = of(RUNAWAY)[0];
        let uid = runaway.columns.iter().position(|c| c == "uid").unwrap();
        assert!(calls.contains(runaway.rows[0][uid].as_str().unwrap()));
        let leak = of(KEY_LEAK);
        assert_eq!(leak.len(), 1, "{leak:?}");
        let row = serde_json::to_string(&leak[0].rows).unwrap();
        assert!(
            row.contains("anthropic") && !row.contains(&"Ab1_".repeat(24)),
            "{row}"
        );
        // Shadow AI is discovery only until alert_undeclared is on.
        let undeclared_rule = alerts
            .list()
            .into_iter()
            .find(|v| v.rule.origin.as_deref() == Some(UNDECLARED))
            .unwrap();
        assert_eq!(undeclared_rule.rule.mode, soc_detect::RuleMode::Test);
        // The entity page reads the same fields (ADR 0035, ADR 0047).
        let engine = QueryEngine::new(store.clone(), QueryLimits::default());
        let seen = async |id: &str| {
            soc_api::entities::activity(&engine, "agent", id)
                .await
                .unwrap()
        };
        let a = seen("reviewer").await;
        assert_eq!(a["events_24h"], 5, "{a}");
        assert_eq!(a["related"][0]["values"][0]["value"], "ci01", "{a}");
        let actions = a["actions_24h"].as_array().unwrap();
        assert!(
            actions.contains(&json!({"action": "cred_read", "count": 1})),
            "{a}"
        );
        assert_eq!(
            a["egress_24h"],
            json!([{"destination": "drop.example", "egress": "off_list", "count": 1}])
        );
        assert_eq!(a["tools_24h"], json!([]));
        let a = seen("triage-bot").await;
        let tools = a["tools_24h"].as_array().unwrap();
        assert_eq!(tools.len(), 2, "{a}");
        assert!(
            tools.contains(&json!({"tool": "add_case_comment", "tool_allowed": "no", "count": 1}))
        );
        // Rule 8 only with a model-provider flag.
        let off = rules(&AgentsConfig::default(), &[]);
        assert!(off.iter().all(|r| r.origin != NEW_PLACE));
        assert!(off.iter().any(|r| r.origin == CHAIN));
    }
}
