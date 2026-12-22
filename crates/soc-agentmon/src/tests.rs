use super::*;
use chrono::Utc;
use serde_json::json;
use soc_lists::ListStore;
use soc_pipeline::Transform;
use soc_schema::Event;
use std::sync::Arc;

fn start(host: &str, user: &str, image: &str, cmd: &str) -> Event {
    let mut e = Event::new(Utc::now(), "audit", "linux:auditd");
    e.device_hostname = Some(host.into());
    e.actor_user_name = Some(user.into());
    e.raw_data = Some(
        json!({"type": "EXECVE", "Image": image, "CommandLine": cmd, "User": user,
               "ProcessId": "4242", "ParentProcessId": "812"})
        .to_string(),
    );
    e
}

fn lists(csv: Option<&str>) -> ListStore {
    let s = ListStore::in_memory();
    if let Some(csv) = csv {
        let (columns, rows) = soc_lists::parse_csv(csv).unwrap();
        s.put("agents", "", columns, rows, Some("test")).unwrap();
    }
    s
}

#[test]
fn undeclared_agents_are_discovered() {
    let d = Arc::new(Directory::in_memory());
    let t = AgentTagger::new(AgentsConfig::default(), lists(None), d.clone());
    let mut e = start(
        "WEB01",
        "alice",
        "/usr/bin/node",
        "node /usr/local/bin/claude -p hi",
    );
    e.unmapped = Some(json!({"from_parser": 1}));
    t.apply(&mut e);
    assert_eq!(e.agent_id.as_deref(), Some("claude:alice@web01"));
    let u = e.unmapped.as_ref().unwrap();
    assert_eq!(u["from_parser"], 1, "parser fields are kept");
    assert_eq!(u["agent"]["status"], "undeclared");
    assert_eq!(u["agent"]["role"], "self");
    assert_eq!(u["agent"]["kind"], "coding_cli");
    assert_eq!(u["agent"]["action"], "process_spawn");
    let seen = d.get("claude:alice@web01").unwrap();
    assert!(!seen.declared);
    assert_eq!(seen.product.as_deref(), Some("Claude Code"));
    assert_eq!(seen.starts, 1);

    // Not an agent, another log type, or no program start: untouched.
    for mut e in [
        start("web01", "alice", "/usr/bin/git", "git status"),
        {
            let mut e = start("web01", "alice", "/usr/bin/codex", "codex");
            e.source_type = "syslog".into();
            e
        },
        {
            let mut e = Event::new(Utc::now(), "audit", "linux:auditd");
            e.raw_data = Some(json!({"type": "PATH", "exe": "/usr/bin/codex"}).to_string());
            e
        },
    ] {
        t.apply(&mut e);
        assert_eq!(e.agent_id, None);
        assert_eq!(e.unmapped, None);
    }
    assert_eq!(d.list().len(), 1);
}

#[test]
fn declared_agents_match_first() {
    let d = Arc::new(Directory::in_memory());
    let l = lists(Some(
        "agent,kind,programs,hosts,users\n\
         ci-reviewer,coding_cli,claude,build01,ci\n\
         helper,coding_cli,my-helper,,\n",
    ));
    let t = AgentTagger::new(AgentsConfig::default(), l, d.clone());
    let mut e = start(
        "build01.corp",
        "ci",
        "/usr/bin/node",
        "node /opt/bin/claude",
    );
    t.apply(&mut e);
    assert_eq!(e.agent_id.as_deref(), Some("ci-reviewer"));
    assert_eq!(e.unmapped.as_ref().unwrap()["agent"]["status"], "declared");
    // The same program elsewhere is not that agent.
    let mut e = start("build02", "ci", "/usr/bin/node", "node /opt/bin/claude");
    t.apply(&mut e);
    assert_eq!(e.agent_id.as_deref(), Some("claude:ci@build02"));
    // A program only the list names.
    let mut e = start("any", "bob", "/opt/my-helper", "my-helper --go");
    t.apply(&mut e);
    assert_eq!(e.agent_id.as_deref(), Some("helper"));
    assert!(d.get("helper").unwrap().declared);
}

#[test]
fn config_adds_programs_and_can_turn_it_off() {
    let cfg = AgentsConfig {
        programs: vec!["goose".into()],
        ..Default::default()
    };
    let t = AgentTagger::new(cfg, lists(None), Arc::new(Directory::in_memory()));
    let mut e = start("h", "u", "/usr/local/bin/goose", "goose session");
    t.apply(&mut e);
    assert_eq!(e.agent_id.as_deref(), Some("goose:u@h"));
    let off = AgentTagger::new(
        AgentsConfig {
            enabled: false,
            ..Default::default()
        },
        lists(None),
        Arc::new(Directory::in_memory()),
    );
    let mut e = start("h", "u", "/usr/bin/codex", "codex");
    off.apply(&mut e);
    assert_eq!(e.agent_id, None);
}

#[test]
fn discovered_ids_are_clean() {
    assert_eq!(
        discovered_id("Claude", Some("Dom Ain\\Bob"), Some("WS01.corp")),
        "claude:dom_ain_bob@ws01.corp"
    );
    assert_eq!(discovered_id("codex", None, None), "codex");
}

/// An auditd-like record from a process that is not a program start.
fn record(host: &str, pid: &str, raw: serde_json::Value) -> Event {
    let mut e = Event::new(Utc::now(), "audit", "linux:auditd");
    e.device_hostname = Some(host.into());
    let mut raw = raw;
    raw["ProcessId"] = pid.into();
    e.raw_data = Some(raw.to_string());
    e
}

fn spawn(host: &str, image: &str, cmd: &str, pid: &str, ppid: &str) -> Event {
    let mut e = start(host, "alice", image, cmd);
    let mut raw: serde_json::Value = serde_json::from_str(e.raw_data.as_deref().unwrap()).unwrap();
    raw["ProcessId"] = pid.into();
    raw["ParentProcessId"] = ppid.into();
    e.raw_data = Some(raw.to_string());
    e
}

fn agent(e: &Event) -> &serde_json::Value {
    &e.unmapped.as_ref().expect("tagged")["agent"]
}

#[test]
fn descendants_carry_the_agent_and_credential_reads_stand_out() {
    let t = AgentTagger::new(
        AgentsConfig::default(),
        lists(None),
        Arc::new(Directory::in_memory()),
    );
    let mut e = spawn(
        "web01",
        "/usr/bin/node",
        "node /usr/local/bin/claude",
        "100",
        "1",
    );
    t.apply(&mut e);
    assert_eq!(agent(&e)["role"], "self");
    // A shell it starts, and what that shell starts, are its descendants.
    let mut e = spawn("web01", "/usr/bin/bash", "bash -c ls", "200", "100");
    t.apply(&mut e);
    assert_eq!(e.agent_id.as_deref(), Some("claude:alice@web01"));
    assert_eq!(agent(&e)["role"], "descendant");
    assert_eq!(agent(&e)["action"], "process_spawn");
    assert_eq!(agent(&e)["parent_process"], "/usr/bin/node");
    let mut e = spawn(
        "web01",
        "/usr/bin/cat",
        "cat /home/alice/.aws/credentials",
        "300",
        "200",
    );
    t.apply(&mut e);
    assert_eq!(agent(&e)["action"], "cred_read");
    assert_eq!(agent(&e)["target"], "/home/alice/.aws/credentials");
    // A tool that reads its own login as its job is not a credential read.
    let mut e = spawn(
        "web01",
        "/usr/bin/aws",
        "aws s3 ls --profile x",
        "301",
        "200",
    );
    t.apply(&mut e);
    assert_eq!(agent(&e)["action"], "process_spawn");
    // A file watch on a descendant's process.
    let mut e = record(
        "web01",
        "300",
        json!({"exe": "/usr/bin/cat", "paths": ["/home/alice/.ssh/id_ed25519"], "key": "rust-soc-cred"}),
    );
    t.apply(&mut e);
    assert_eq!(agent(&e)["action"], "cred_read");
    assert_eq!(agent(&e)["target"], "/home/alice/.ssh/id_ed25519");
    // The agent reading its own login: tagged, but not a credential read.
    let mut e = record(
        "web01",
        "100",
        json!({"exe": "/usr/bin/node", "paths": ["/home/alice/.claude/.credentials.json"]}),
    );
    t.apply(&mut e);
    assert_eq!(agent(&e)["action"], "other");
    // Other processes, and the same pids on another host, are not the agent's.
    for mut e in [
        spawn("web01", "/usr/bin/cat", "cat /home/bob/.netrc", "400", "1"),
        spawn("web02", "/usr/bin/bash", "bash", "201", "100"),
        record("web02", "100", json!({"paths": ["/root/.aws/credentials"]})),
    ] {
        t.apply(&mut e);
        assert_eq!(e.agent_id, None, "{:?}", e.raw_data);
    }
    // A reused pid that is no longer the agent's loses the tag.
    let mut e = spawn("web01", "/usr/bin/sleep", "sleep 1", "300", "1");
    t.apply(&mut e);
    assert_eq!(e.agent_id, None);
    let mut e = record("web01", "300", json!({"paths": ["/home/alice/.netrc"]}));
    t.apply(&mut e);
    assert_eq!(e.agent_id, None);
}

fn dns(query: &str, answer: &str) -> Event {
    let mut e = Event::new(Utc::now(), "dns", "zeek");
    e.raw_data = Some(json!({"_path": "dns", "query": query, "answers": [answer]}).to_string());
    e
}

fn connect(host: &str, pid: &str, ip: &str) -> Event {
    let mut e = record(
        host,
        pid,
        json!({"exe": "/usr/bin/node", "key": "rust-soc-net"}),
    );
    e.dst_endpoint_ip = Some(ip.into());
    e.dst_endpoint_port = Some(443);
    e
}

#[test]
fn connections_are_judged_against_the_agent_lists() {
    let l = lists(Some(
        "agent,kind,programs,allowed_egress,model_providers\n\
         reviewer,coding_cli,claude,github.com;10.0.0.0/8,openai\n",
    ));
    let t = AgentTagger::new(AgentsConfig::default(), l, Arc::new(Directory::in_memory()));
    let mut e = spawn("ci01", "/usr/bin/node", "node /usr/bin/claude", "100", "1");
    t.apply(&mut e);
    assert_eq!(e.agent_id.as_deref(), Some("reviewer"));

    // A model API, by the name DNS gave its address.
    let mut d = dns("api.anthropic.com", "160.79.104.10");
    t.apply(&mut d);
    assert_eq!(
        d.unmapped.as_ref().unwrap()["model_api"]["provider"],
        "anthropic"
    );
    let mut e = connect("ci01", "100", "160.79.104.10");
    t.apply(&mut e);
    let a = agent(&e);
    assert_eq!(a["action"], "model_call");
    assert_eq!(a["provider"], "anthropic");
    assert_eq!(a["egress"], "off_list", "only openai is on its list");
    assert_eq!(a["domain"], "api.anthropic.com");
    assert_eq!(a["target"], "160.79.104.10:443");

    // A name on its list, learned from a TLS server name.
    let mut tls = Event::new(Utc::now(), "tls", "suricata");
    tls.dst_endpoint_ip = Some("140.82.112.3".into());
    tls.raw_data = Some(json!({"event_type": "tls", "tls": {"sni": "api.github.com"}}).to_string());
    t.apply(&mut tls);
    let mut e = connect("ci01", "100", "140.82.112.3");
    t.apply(&mut e);
    assert_eq!(agent(&e)["egress"], "allowed");
    assert_eq!(agent(&e)["action"], "net_connect");
    assert_eq!(
        agent(&e)["domain_source"],
        "client",
        "its own word, and marked so"
    );
    // Once DNS says whose address it is, that word no longer helps.
    t.apply(&mut dns("drop.example", "140.82.112.3"));
    t.apply(&mut tls);
    let mut e = connect("ci01", "100", "140.82.112.3");
    t.apply(&mut e);
    assert_eq!(agent(&e)["egress"], "off_list");
    assert_eq!(agent(&e)["domain"], "drop.example");
    assert_eq!(agent(&e)["domain_source"], "dns");

    // An address range on its list; an unnamed address; loopback; elsewhere.
    for (ip, egress) in [
        ("10.1.2.3", "allowed"),
        ("203.0.113.9", "unknown"),
        ("127.0.0.1", "local"),
    ] {
        let mut e = connect("ci01", "100", ip);
        t.apply(&mut e);
        assert_eq!(agent(&e)["egress"], egress, "{ip}");
    }
    t.apply(&mut dns("paste.example", "198.51.100.7"));
    let mut e = connect("ci01", "100", "198.51.100.7");
    t.apply(&mut e);
    assert_eq!(agent(&e)["egress"], "off_list");

    // An undeclared agent has no list to judge by.
    let mut e = spawn("ws9", "/usr/bin/codex", "codex", "500", "1");
    t.apply(&mut e);
    let mut e = connect("ws9", "500", "198.51.100.7");
    t.apply(&mut e);
    assert_eq!(agent(&e)["egress"], "unlisted");
}

fn mcp(caller: &str, key: &str, tool: &str, read_only: bool) -> Event {
    let mut e = Event::new(Utc::now(), "api", "mcp:call");
    e.actor_user_name = Some(caller.into());
    e.actor_user_uid = Some(key.into());
    e.api_operation = Some(tool.into());
    e.api_service_name = Some("rust-soc".into());
    e.raw_data = Some(
        json!({"tool": tool, "read_only": read_only, "outcome": "ok", "args_digest": "ab", "args_bytes": 12})
            .to_string(),
    );
    e
}

#[test]
fn mcp_calls_are_matched_to_agents_and_their_tools() {
    let l = lists(Some(
        "agent,kind,identities,allowed_tools,read_only\n\
         triage-bot,mcp_server,key-7,search_* get_alert,true\n",
    ));
    let t = AgentTagger::new(AgentsConfig::default(), l, Arc::new(Directory::in_memory()));
    for (tool, ro, allowed) in [
        ("search_events", true, "yes"),
        ("get_case", true, "no"),
        ("search_and_write", false, "no"),
    ] {
        let mut e = mcp("svc-triage", "key-7", tool, ro);
        t.apply(&mut e);
        assert_eq!(e.agent_id.as_deref(), Some("triage-bot"));
        let a = agent(&e);
        assert_eq!(a["role"], "caller");
        assert_eq!(a["action"], "tool_call");
        assert_eq!(a["tool_allowed"], allowed, "{tool}");
        assert_eq!(a["write"], if ro { "no" } else { "yes" });
        assert_eq!(a["target"], format!("rust-soc/{tool}"));
        assert_eq!(a["bytes_out"], "12");
    }
    let mut e = mcp("bob", "key-9", "list_cases", true);
    t.apply(&mut e);
    assert_eq!(e.agent_id.as_deref(), Some("mcp:bob"));
    assert_eq!(agent(&e)["status"], "undeclared");
    assert_eq!(agent(&e)["kind"], "api_key");
    assert_eq!(agent(&e)["tool_allowed"], "unlisted");
}

fn cloudtrail(arn: &str, service: &str, op: &str) -> Event {
    let mut e = Event::new(Utc::now(), "api", "aws:cloudtrail");
    e.actor_user_uid = Some(arn.into());
    e.api_service_name = Some(service.into());
    e.api_operation = Some(op.into());
    e.raw_data = Some(json!({"eventSource": service, "eventName": op}).to_string());
    e
}

#[test]
fn cloud_identities_and_model_calls_behind_flags() {
    let l = lists(Some(
        "agent,kind,identities\n\
         deployer,cloud_identity,arn:aws:sts::111122223333:assumed-role/agent-deploy/*\n",
    ));
    let arn = "arn:aws:sts::111122223333:assumed-role/agent-deploy/session-1";
    let other = "arn:aws:sts::111122223333:assumed-role/data-sci/jo";
    let off = AgentTagger::new(
        AgentsConfig::default(),
        l.clone(),
        Arc::new(Directory::in_memory()),
    );
    let mut e = cloudtrail(arn, "iam.amazonaws.com", "CreateAccessKey");
    off.apply(&mut e);
    assert_eq!(e.agent_id.as_deref(), Some("deployer"));
    assert_eq!(agent(&e)["role"], "identity");
    assert_eq!(agent(&e)["action"], "cloud_api");
    assert_eq!(agent(&e)["target"], "iam.amazonaws.com:CreateAccessKey");
    // Bedrock calls by anyone else count only with the flag on.
    let mut e = cloudtrail(other, "bedrock.amazonaws.com", "InvokeModel");
    off.apply(&mut e);
    assert_eq!(e.agent_id, None);
    let on = AgentTagger::new(
        AgentsConfig {
            bedrock: true,
            ..Default::default()
        },
        l,
        Arc::new(Directory::in_memory()),
    );
    let mut e = cloudtrail(other, "bedrock.amazonaws.com", "InvokeModel");
    on.apply(&mut e);
    assert_eq!(e.agent_id.as_deref(), Some("aws-bedrock:data-sci"));
    assert_eq!(agent(&e)["action"], "model_call");
    assert_eq!(agent(&e)["provider"], "aws-bedrock");
    assert_eq!(agent(&e)["kind"], "cloud_identity");
    let mut e = cloudtrail(other, "s3.amazonaws.com", "GetObject");
    on.apply(&mut e);
    assert_eq!(e.agent_id, None, "other identities' calls are not agents'");
}

#[test]
fn qingteng_lineage_is_off_until_turned_on() {
    let rec = |pid: &str, ppid: &str, path: &str, cmd: &str| {
        let mut e = Event::new(Utc::now(), "process", "qingteng");
        e.device_hostname = Some("db01".into());
        e.raw_data = Some(
            json!({"pid": pid, "ppid": ppid, "path": path, "cmd": cmd, "user": "ops"}).to_string(),
        );
        e
    };
    let off = AgentTagger::new(
        AgentsConfig::default(),
        lists(None),
        Arc::new(Directory::in_memory()),
    );
    let mut e = rec("10", "1", "/usr/local/bin/codex", "codex exec");
    off.apply(&mut e);
    assert_eq!(e.agent_id, None);
    let on = AgentTagger::new(
        AgentsConfig {
            qingteng_lineage: true,
            ..Default::default()
        },
        lists(None),
        Arc::new(Directory::in_memory()),
    );
    let mut e = rec("10", "1", "/usr/local/bin/codex", "codex exec");
    on.apply(&mut e);
    assert_eq!(e.agent_id.as_deref(), Some("codex:ops@db01"));
    let mut e = rec("11", "10", "/usr/bin/cat", "cat /root/.kube/config");
    on.apply(&mut e);
    assert_eq!(agent(&e)["role"], "descendant");
    assert_eq!(agent(&e)["action"], "cred_read");
}

#[test]
fn ignored_programs_and_ids_a_row_already_uses() {
    let cfg = AgentsConfig {
        ignore_programs: vec!["*/projects/*/gemini*".into(), "aider".into()],
        ..Default::default()
    };
    let l = lists(Some(
        "agent,kind,programs\ncodex:bob@ws1,coding_cli,my-codex\n",
    ));
    let t = AgentTagger::new(cfg, l, Arc::new(Directory::in_memory()));
    for (image, cmd) in [
        ("/usr/bin/node", "node /home/bob/projects/x/gemini.js"),
        ("/usr/local/bin/aider", "aider --yes"),
    ] {
        let mut e = start("ws1", "bob", image, cmd);
        t.apply(&mut e);
        assert_eq!(e.agent_id, None, "{cmd}");
    }
    let mut e = start("ws1", "bob", "/usr/bin/gemini", "gemini");
    t.apply(&mut e);
    assert_eq!(e.agent_id.as_deref(), Some("gemini:bob@ws1"));
    // A discovered id never takes a declared agent's.
    let mut e = start("ws1", "bob", "/usr/bin/codex", "codex");
    t.apply(&mut e);
    assert_eq!(e.agent_id.as_deref(), Some("undeclared:codex:bob@ws1"));
    assert_eq!(agent(&e)["status"], "undeclared");
}

#[test]
fn untrusted_input_is_marked() {
    let t = AgentTagger::new(
        AgentsConfig::default(),
        lists(None),
        Arc::new(Directory::in_memory()),
    );
    let mut e = spawn("h1", "/usr/bin/node", "node /usr/bin/claude", "100", "1");
    t.apply(&mut e);
    for (image, cmd, input) in [
        (
            "/usr/bin/curl",
            "curl -sL https://paste.example/x",
            Some("web"),
        ),
        (
            "/usr/bin/git",
            "git -C /src clone https://github.com/a/b",
            Some("repo"),
        ),
        ("/usr/bin/git", "git status", None),
        ("/usr/bin/gh", "gh pr checkout 12", Some("repo")),
        ("/usr/bin/ls", "ls", None),
    ] {
        let mut e = spawn("h1", image, cmd, "200", "100");
        t.apply(&mut e);
        assert_eq!(
            agent(&e).get("input").and_then(|v| v.as_str()),
            input,
            "{cmd}"
        );
    }
    // The agent's own connection out is a fetch; a model call is not.
    t.apply(&mut dns("docs.example", "198.51.100.20"));
    let mut e = connect("h1", "100", "198.51.100.20");
    t.apply(&mut e);
    assert_eq!(agent(&e)["input"], "web");
    t.apply(&mut dns("api.anthropic.com", "160.79.104.10"));
    let mut e = connect("h1", "100", "160.79.104.10");
    t.apply(&mut e);
    assert!(agent(&e).get("input").is_none());
    // MCP tools named for the web or a repository.
    for (tool, input) in [
        ("fetch_url", Some("web")),
        ("github_get_file", Some("repo")),
        ("search_events", None),
    ] {
        let mut e = mcp("bob", "k", tool, true);
        t.apply(&mut e);
        assert_eq!(
            agent(&e).get("input").and_then(|v| v.as_str()),
            input,
            "{tool}"
        );
    }
}

#[test]
fn model_keys_in_any_event_are_noted_and_masked() {
    let key = format!("sk-ant-api03-{}", "Zq9_".repeat(24));
    let mut e = Event::new(Utc::now(), "web", "nginx");
    e.message = Some(format!("GET /?k={key} 200"));
    e.raw_data = Some(json!({"request": format!("/?k={key}")}).to_string());
    let t = AgentTagger::new(
        AgentsConfig::default(),
        lists(None),
        Arc::new(Directory::in_memory()),
    );
    t.apply(&mut e);
    let s = &e.unmapped.as_ref().unwrap()["secret"];
    assert_eq!(s["kind"], "model_api_key");
    assert_eq!(s["provider"], "anthropic");
    assert_eq!(s["count"], "1");
    assert!(!e.message.as_deref().unwrap().contains(&key));
    assert!(!e.raw_data.as_deref().unwrap().contains(&key));
    assert_eq!(e.agent_id, None, "not an agent's event by itself");
    // Kept as it was when redaction is off.
    let t = AgentTagger::new(
        AgentsConfig {
            redact_keys: false,
            ..Default::default()
        },
        lists(None),
        Arc::new(Directory::in_memory()),
    );
    let mut e = Event::new(Utc::now(), "web", "nginx");
    e.message = Some(format!("key {key}"));
    t.apply(&mut e);
    assert!(e.message.as_deref().unwrap().contains(&key));
    assert_eq!(
        e.unmapped.as_ref().unwrap()["secret"]["provider"],
        "anthropic"
    );
}
