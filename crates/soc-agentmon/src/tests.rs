use super::*;
use chrono::Utc;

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
