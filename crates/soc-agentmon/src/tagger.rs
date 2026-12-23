//! The pipeline transform that tags agent activity (ADR 0047).

use std::sync::{Arc, Mutex};

use serde_json::{Map, Value, json};
use soc_lists::ListStore;
use soc_lists::agents::{AgentDecl, AgentKind, glob_match};
use soc_pipeline::Transform;
use soc_schema::Event;

use crate::state::{AgentRef, NameSource, Names, ProcessTable};
use crate::{AgentsConfig, Directory, Sighting, catalog, credentials, discovered_id, keys, models};

/// What the tagger decided about one event, stored as `unmapped.agent`.
/// Every value is text, so SQL reads it with `json_get_string` the same way
/// on every store. Empty fields are left out.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Tag {
    pub agent_id: String,
    pub kind: Option<AgentKind>,
    /// `self` (the agent's own process), `descendant` (a process it
    /// started, at any depth: the agent-descendant lineage tag),
    /// `identity` (a cloud identity or key it acts as) or `caller` (it made
    /// an MCP call).
    pub role: &'static str,
    pub declared: bool,
    pub program: Option<String>,
    /// The account it runs as.
    pub user: Option<String>,
    /// `process_spawn`, `cred_read`, `net_connect`, `model_call`,
    /// `tool_call`, `cloud_api` or `other`.
    pub action: &'static str,
    /// This process's program, and its parent's.
    pub process: Option<String>,
    pub parent_process: Option<String>,
    /// For an MCP server an agent started: that agent.
    pub parent_agent: Option<String>,
    /// What was touched: a file, `address:port`, a cloud operation.
    pub target: Option<String>,
    /// The name the destination was looked up by.
    pub domain: Option<String>,
    /// `dns`, or `client` when only the program that connected gave the name
    /// (a TLS server name or an HTTP host, which it can make up).
    pub domain_source: Option<&'static str>,
    /// The model provider, for a model call.
    pub provider: Option<String>,
    /// For connections: `allowed`, `off_list`, `model_api`, `local`,
    /// `unlisted` (the agent has no list) or `unknown` (no name to judge).
    pub egress: Option<&'static str>,
    pub tool: Option<String>,
    /// For tool calls: `yes`, `no` or `unlisted`.
    pub tool_allowed: Option<&'static str>,
    /// `yes` when the tool writes.
    pub write: Option<&'static str>,
    pub outcome: Option<String>,
    pub args_digest: Option<String>,
    pub bytes_out: Option<String>,
    /// Untrusted content the agent took in: `web` (a download, a web
    /// fetch tool, a connection of its own out) or `repo` (a clone or
    /// pull). The first step of the injected-chain correlation.
    pub input: Option<&'static str>,
}

impl Tag {
    fn json(&self) -> Value {
        let mut o = Map::new();
        let mut put = |k: &str, v: Option<&str>| {
            if let Some(v) = v.filter(|v| !v.is_empty()) {
                o.insert(k.into(), v.into());
            }
        };
        put("role", Some(self.role));
        put(
            "status",
            Some(if self.declared {
                "declared"
            } else {
                "undeclared"
            }),
        );
        put("kind", self.kind.map(AgentKind::label));
        put("action", Some(self.action));
        put("program", self.program.as_deref());
        put("user", self.user.as_deref());
        put("process", self.process.as_deref());
        put("parent_process", self.parent_process.as_deref());
        put("parent_agent", self.parent_agent.as_deref());
        put("target", self.target.as_deref());
        put("domain", self.domain.as_deref());
        put("domain_source", self.domain_source);
        put("provider", self.provider.as_deref());
        put("egress", self.egress);
        put("tool", self.tool.as_deref());
        put("tool_allowed", self.tool_allowed);
        put("write", self.write);
        put("outcome", self.outcome.as_deref());
        put("args_digest", self.args_digest.as_deref());
        put("bytes_out", self.bytes_out.as_deref());
        put("input", self.input);
        Value::Object(o)
    }

    /// Sets `agent_id` and `unmapped.agent` on `e`.
    pub fn apply(&self, e: &mut Event) {
        e.agent_id = Some(self.agent_id.clone());
        let agent = self.json();
        match &mut e.unmapped {
            Some(Value::Object(m)) => {
                m.insert("agent".into(), agent);
            }
            Some(_) => {} // not an object: leave it as the parser made it
            None => {
                let mut m = Map::new();
                m.insert("agent".into(), agent);
                e.unmapped = Some(Value::Object(m));
            }
        }
    }

    fn from_ref(a: &AgentRef, role: &'static str, action: &'static str) -> Tag {
        Tag {
            agent_id: a.agent_id.clone(),
            kind: Some(a.kind),
            role,
            declared: a.declared,
            program: a.program.clone(),
            action,
            ..Default::default()
        }
    }
}

/// A text or number value at `k`: a key of its own (Zeek's `id.resp_h`)
/// or a dotted path into nested objects.
fn text(v: &Value, k: &str) -> Option<String> {
    let found = v
        .get(k)
        .or_else(|| k.split('.').try_fold(v, |cur, k| cur.get(k)));
    match found? {
        Value::String(s) if !s.trim().is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn first(v: &Value, keys: &[&str]) -> Option<String> {
    keys.iter().find_map(|k| text(v, k))
}

/// A program start, read from a process log type's raw record.
#[derive(Debug, Default)]
pub struct ProcessStart {
    pub image: Option<String>,
    pub command_line: Option<String>,
    pub pid: Option<String>,
    pub ppid: Option<String>,
    pub user: Option<String>,
}

impl ProcessStart {
    /// The program start an event records, if it is one: a raw record
    /// with `Image` (the process parsers set it on starts only).
    pub fn of(e: &Event) -> Option<ProcessStart> {
        let raw = e.raw_data.as_deref()?;
        if !raw.contains("\"Image\"") {
            return None;
        }
        let v: Value = serde_json::from_str(raw).ok()?;
        Self::from_raw(&v, e)
    }

    fn from_raw(v: &Value, e: &Event) -> Option<ProcessStart> {
        Some(ProcessStart {
            image: Some(text(v, "Image")?),
            command_line: text(v, "CommandLine"),
            pid: text(v, "ProcessId"),
            ppid: text(v, "ParentProcessId"),
            user: text(v, "User").or_else(|| e.actor_user_name.clone()),
        })
    }

    /// Qingteng HIDS records (`[agents] qingteng_lineage`): their own
    /// field names, as far as the export documents them.
    fn from_qingteng(v: &Value, e: &Event) -> Option<ProcessStart> {
        let pid = first(v, &["pid", "proc_pid", "process.pid"])?;
        Some(ProcessStart {
            image: first(v, &["path", "proc_path", "exe", "process.path"]),
            command_line: first(v, &["cmd", "cmdline", "proc_cmdline", "process.cmdline"]),
            pid: Some(pid),
            ppid: first(v, &["ppid", "parent_pid", "proc_ppid", "process.ppid"]),
            user: first(v, &["user", "uname", "proc_user"]).or_else(|| e.actor_user_name.clone()),
        })
    }
}

/// The base name of a path.
fn base(p: &str) -> String {
    p.rsplit('/').next().unwrap_or(p).to_lowercase()
}

/// Loopback and link-local addresses: the agent talking to its own host.
fn local(ip: &str) -> bool {
    match ip.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => a.is_loopback() || a.is_unspecified() || a.is_link_local(),
        Ok(std::net::IpAddr::V6(a)) => a.is_loopback() || a.is_unspecified(),
        Err(_) => false,
    }
}

/// Whether a program start takes in content from outside: `web` for
/// downloads, `repo` for source fetched from a repository.
fn fetches(program: &str, cmd: Option<&str>) -> Option<&'static str> {
    let args: Vec<&str> = cmd
        .unwrap_or_default()
        .split_whitespace()
        .skip(1)
        .filter(|a| !a.starts_with('-'))
        .collect();
    // Options can take values (`git -C dir clone`): any word counts.
    let has = |words: &[&str]| args.iter().any(|a| words.contains(a));
    match program {
        "curl" | "wget" | "aria2c" | "http" | "https" | "xh" | "lynx" | "w3m" | "links" => {
            Some("web")
        }
        "git" if has(&["clone", "pull", "fetch", "submodule"]) => Some("repo"),
        "gh" if has(&["repo", "pr", "issue", "api", "release", "gist"]) => Some("repo"),
        "glab" if !args.is_empty() => Some("repo"),
        "svn" if has(&["checkout", "co", "update", "up", "export"]) => Some("repo"),
        "hg" if has(&["clone", "pull"]) => Some("repo"),
        _ => None,
    }
}

/// Whether an MCP tool's name says it reads from the web or a repository.
fn fetch_tool(tool: &str) -> Option<&'static str> {
    let t = tool.to_ascii_lowercase();
    if ["github", "gitlab", "repo", "git_", "pull_request", "issue"]
        .iter()
        .any(|w| t.contains(w))
    {
        return Some("repo");
    }
    [
        "fetch", "web", "browse", "browser", "http", "url", "scrape", "crawl", "download",
        "navigate",
    ]
    .iter()
    .any(|w| t.contains(w))
    .then_some("web")
}

/// Bedrock and Vertex AI calls that run a model.
fn cloud_model_call(cfg: &AgentsConfig, service: &str, op: &str) -> Option<&'static str> {
    let s = service.to_ascii_lowercase();
    if cfg.bedrock
        && s.starts_with("bedrock")
        && (op.starts_with("InvokeModel")
            || op.starts_with("Converse")
            || op == "InvokeAgent"
            || op == "InvokeInlineAgent"
            || op.starts_with("RetrieveAndGenerate"))
    {
        return Some("aws-bedrock");
    }
    if cfg.vertex_ai
        && s == "aiplatform.googleapis.com"
        && ["Predict", "GenerateContent", "ChatCompletions", "Embed"]
            .iter()
            .any(|w| op.contains(w))
    {
        return Some("vertex-ai");
    }
    None
}

struct State {
    procs: ProcessTable,
    names: Names,
}

/// Tags agent activity as events pass through the pipeline.
pub struct AgentTagger {
    cfg: AgentsConfig,
    lists: ListStore,
    directory: Arc<Directory>,
    models: models::ModelDomains,
    readers: Vec<String>,
    state: Mutex<State>,
}

impl AgentTagger {
    pub fn new(cfg: AgentsConfig, lists: ListStore, directory: Arc<Directory>) -> Self {
        let models = models::ModelDomains::new(&cfg.model_domains, cfg.bedrock, cfg.vertex_ai);
        let readers = cfg
            .credential_readers
            .clone()
            .unwrap_or_else(|| credentials::READERS.iter().map(|s| s.to_string()).collect());
        Self {
            cfg,
            lists,
            directory,
            models,
            readers,
            state: Mutex::new(State {
                procs: ProcessTable::default(),
                names: Names::default(),
            }),
        }
    }

    pub fn directory(&self) -> &Arc<Directory> {
        &self.directory
    }

    fn process_type(&self, st: &str) -> bool {
        self.cfg.process_source_types.iter().any(|t| t == st) || self.qingteng(st)
    }

    fn qingteng(&self, st: &str) -> bool {
        self.cfg.qingteng_lineage && st == self.cfg.qingteng_source_type
    }

    /// What `e` is, as agent activity; `None` for anything else. Process
    /// records also update what the tagger remembers.
    pub fn tag(&self, e: &Event) -> Option<Tag> {
        self.tag_with(e, network_record(e).as_ref())
    }

    /// [`tag`](Self::tag), with a Zeek or Suricata record already parsed.
    fn tag_with(&self, e: &Event, net: Option<&Value>) -> Option<Tag> {
        let now = e.time.timestamp();
        let mut st = self.state.lock().expect("tagger lock");
        // Names only matter for connections by an agent's processes.
        if let Some(v) = net.filter(|_| !st.procs.is_empty()) {
            self.learn_names(&mut st.names, v, e, now);
        }
        if self.process_type(&e.source_type) {
            return self.process_event(&mut st, e, now);
        }
        drop(st);
        match e.source_type.as_str() {
            "mcp:call" => self.mcp_call(e),
            "aws:cloudtrail" | "gcp:audit" => self.cloud_event(e),
            _ => None,
        }
    }

    /// Address names from DNS answers, TLS server names and HTTP hosts
    /// (Zeek and Suricata).
    fn learn_names(&self, names: &mut Names, v: &Value, e: &Event, now: i64) {
        // Zeek dns: query + answers.
        if let (Some(q), Some(answers)) =
            (text(v, "query"), v.get("answers").and_then(Value::as_array))
        {
            for a in answers.iter().filter_map(Value::as_str) {
                names.learn(a, &q, NameSource::Dns, now);
            }
        }
        // Suricata dns answers: rrname with rdata, answers[], grouped.
        if let Some(d) = v.get("dns") {
            let q = text(d, "rrname").or_else(|| {
                d.get("queries")?
                    .as_array()?
                    .first()
                    .and_then(|q| text(q, "rrname"))
            });
            if let Some(q) = q {
                if let Some(r) = text(d, "rdata") {
                    names.learn(&r, &q, NameSource::Dns, now);
                }
                for a in d
                    .get("answers")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                {
                    if let Some(r) = text(a, "rdata") {
                        names.learn(&r, &q, NameSource::Dns, now);
                    }
                }
                for t in ["A", "AAAA"] {
                    for a in d
                        .pointer(&format!("/grouped/{t}"))
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                    {
                        names.learn(a, &q, NameSource::Dns, now);
                    }
                }
            }
        }
        // TLS server name and HTTP host, with the address they went to.
        let dst = e
            .dst_endpoint_ip
            .clone()
            .or_else(|| first(v, &["id.resp_h", "dest_ip"]));
        let name = first(v, &["server_name", "tls.sni", "http.hostname"]).or_else(|| {
            (text(v, "_path").as_deref() == Some("http"))
                .then(|| text(v, "host"))
                .flatten()
        });
        if let (Some(ip), Some(n)) = (dst, name) {
            names.learn(
                &ip,
                n.split(':').next().unwrap_or(&n),
                NameSource::Client,
                now,
            );
        }
    }

    /// Whether `[agents] ignore_programs` says this start is no agent.
    fn ignored(&self, program: &str, image: Option<&str>, cmd: Option<&str>) -> bool {
        self.cfg.ignore_programs.iter().any(|p| {
            p.eq_ignore_ascii_case(program)
                || image.is_some_and(|i| glob_match(p, i))
                || cmd.is_some_and(|c| glob_match(p, c))
        })
    }

    /// The id of an agent no row names. One that a row's id already uses
    /// gets an `undeclared:` prefix, so the two never share an entity.
    fn discovered(&self, program: &str, user: Option<&str>, host: Option<&str>) -> String {
        let id = discovered_id(program, user, host);
        if self.lists.inventory().agent(&id).is_some() {
            let mut id = format!("undeclared:{id}");
            id.truncate(128);
            id
        } else {
            id
        }
    }

    fn decl_for_start(
        &self,
        names: &[String],
        host: Option<&str>,
        user: Option<&str>,
    ) -> Option<(AgentDecl, String)> {
        let inv = self.lists.inventory();
        inv.agents().iter().find_map(|d| {
            names
                .iter()
                .find(|n| d.runs(n, host, user))
                .map(|n| (d.clone(), n.clone()))
        })
    }

    fn process_event(&self, st: &mut State, e: &Event, now: i64) -> Option<Tag> {
        let host = e.device_hostname.as_deref()?;
        let raw = e.raw_data.as_deref()?;
        let qt = self.qingteng(&e.source_type);
        let start_like = raw.contains("\"Image\"") || qt;
        // Other records only matter on hosts with an agent's process.
        if !start_like && !st.procs.has_host(host) {
            return None;
        }
        let v: Value = serde_json::from_str(raw).ok()?;
        let start = if qt {
            ProcessStart::from_qingteng(&v, e)
        } else {
            ProcessStart::from_raw(&v, e)
        };
        match start {
            Some(p) => self.process_start(st, host, p, now),
            None => self.process_record(st, e, host, &v, now),
        }
    }

    fn process_start(&self, st: &mut State, host: &str, p: ProcessStart, now: i64) -> Option<Tag> {
        let names = catalog::names(p.image.as_deref(), p.command_line.as_deref());
        let user = p.user.as_deref();
        let parent = p.ppid.as_deref().and_then(|pp| st.procs.get(host, pp, now));
        // The process itself is an agent: declared, known, or an MCP server.
        let own = match self.decl_for_start(&names, Some(host), user) {
            Some((d, n)) => Some(AgentRef {
                agent_id: d.agent.clone(),
                kind: d.kind.unwrap_or(AgentKind::CodingCli),
                declared: true,
                program: Some(n),
            }),
            None => catalog::recognise(
                p.image.as_deref(),
                p.command_line.as_deref(),
                &names,
                &self.cfg.programs,
            )
            .filter(|r| !self.ignored(&r.program, p.image.as_deref(), p.command_line.as_deref()))
            .map(|r| AgentRef {
                agent_id: self.discovered(&r.program, user, Some(host)),
                kind: r.kind,
                declared: false,
                program: Some(r.program),
            }),
        };
        let image = p.image.clone();
        let parent_image = parent.as_ref().and_then(|x| x.image.clone());
        if let Some(a) = own {
            // The same program started again by itself (a CLI restarting,
            // a worker) is still that agent's process, not a new agent.
            if let Some(par) = parent
                .as_ref()
                .filter(|par| par.agent.agent_id == a.agent_id)
            {
                let mut t = Tag::from_ref(
                    &par.agent,
                    if par.own { "self" } else { "descendant" },
                    "process_spawn",
                );
                t.user = p.user.clone();
                t.process = image.clone();
                t.parent_process = parent_image;
                if let Some(pid) = &p.pid {
                    st.procs
                        .insert(host, pid, par.agent.clone(), par.own, image, now);
                }
                return Some(t);
            }
            let a = Arc::new(a);
            if let Some(pid) = &p.pid {
                st.procs
                    .insert(host, pid, a.clone(), true, image.clone(), now);
            }
            let mut t = Tag::from_ref(&a, "self", "process_spawn");
            t.user = p.user.clone();
            t.process = image;
            t.parent_process = parent_image;
            t.parent_agent = parent.map(|x| x.agent.agent_id.clone());
            return Some(t);
        }
        let Some(par) = parent else {
            // Not an agent's: the process id belongs to something else now.
            if let Some(pid) = &p.pid {
                st.procs.forget(host, pid);
            }
            return None;
        };
        if let Some(pid) = &p.pid {
            st.procs
                .insert(host, pid, par.agent.clone(), false, image.clone(), now);
        }
        let mut t = Tag::from_ref(&par.agent, "descendant", "process_spawn");
        t.user = p.user.clone();
        t.process = image.clone();
        t.parent_process = parent_image;
        let program = image.as_deref().map(base).unwrap_or_default();
        t.input = fetches(&program, p.command_line.as_deref());
        if !self
            .readers
            .iter()
            .any(|r| r.eq_ignore_ascii_case(&program))
            && let Some(path) = p
                .command_line
                .as_deref()
                .and_then(|c| credentials::in_command_line(c, &self.cfg.credential_paths))
        {
            t.action = "cred_read";
            t.target = Some(path);
        }
        Some(t)
    }

    /// A record with a process id that is not a program start: a file
    /// watch or a connection, by an agent's process or one it started.
    fn process_record(
        &self,
        st: &mut State,
        e: &Event,
        host: &str,
        v: &Value,
        now: i64,
    ) -> Option<Tag> {
        let pid = text(v, "ProcessId").or_else(|| text(v, "pid"))?;
        let proc = st.procs.get(host, &pid, now)?;
        let mut t = Tag::from_ref(
            &proc.agent,
            if proc.own { "self" } else { "descendant" },
            "other",
        );
        let exe = text(v, "exe");
        t.process = exe.clone().or(proc.image.clone());
        t.user = text(v, "User").or_else(|| e.actor_user_name.clone());
        let program = t.process.as_deref().map(base).unwrap_or_default();
        let paths: Vec<String> = v
            .get("paths")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default();
        let cred_key = text(v, "key").as_deref() == Some("rust-soc-cred");
        let cred_path = paths
            .iter()
            .find(|p| credentials::is_credential(p, &self.cfg.credential_paths))
            .cloned()
            .or_else(|| cred_key.then(|| paths.last().cloned()).flatten());
        if let Some(path) = cred_path {
            // The agent's own process reading its own login is its job.
            if proc.own
                || self
                    .readers
                    .iter()
                    .any(|r| r.eq_ignore_ascii_case(&program))
            {
                t.target = Some(path);
                return Some(t);
            }
            t.action = "cred_read";
            t.target = Some(path);
            return Some(t);
        }
        if let Some(ip) = e.dst_endpoint_ip.clone() {
            let port = e
                .dst_endpoint_port
                .map(|p| p.to_string())
                .unwrap_or_default();
            t.action = "net_connect";
            t.target = Some(if port.is_empty() {
                ip.clone()
            } else {
                format!("{ip}:{port}")
            });
            if let Some((name, source)) = st.names.name(&ip, now) {
                t.domain = Some(name);
                t.domain_source = Some(source.as_str());
            }
            self.judge_egress(&mut t, &ip);
            // The agent itself reaching a web site (a fetch tool built in).
            if proc.own && t.action == "net_connect" && t.egress != Some("local") {
                t.input = Some("web");
            }
            return Some(t);
        }
        Some(t)
    }

    /// Whether a connection was within the agent's list.
    fn judge_egress(&self, t: &mut Tag, ip: &str) {
        if local(ip) {
            t.egress = Some("local");
            return;
        }
        let inv = self.lists.inventory();
        let decl = inv.agent(&t.agent_id).filter(|_| t.declared);
        if let Some(p) = t.domain.as_deref().and_then(|d| self.models.provider(d)) {
            t.action = "model_call";
            let off = decl
                .is_some_and(|d| !d.model_providers.is_empty() && !d.model_providers.contains(&p));
            t.provider = Some(p);
            t.egress = Some(if off { "off_list" } else { "model_api" });
            return;
        }
        let Some(d) = decl else {
            t.egress = Some("unlisted");
            return;
        };
        t.egress = Some(match d.egress_allowed(t.domain.as_deref(), Some(ip)) {
            None => "unlisted",
            Some(true) => "allowed",
            // A bare address against a list of names: nothing to judge by.
            Some(false)
                if t.domain.is_none()
                    && d.allowed_egress
                        .iter()
                        .any(|e| soc_schema::cidr::Cidr::parse(e).is_err()) =>
            {
                "unknown"
            }
            Some(false) => "off_list",
        });
    }

    /// The declared agent whose identities include one of `ids`.
    fn agent_acting_as(&self, ids: &[&str]) -> Option<AgentDecl> {
        let inv = self.lists.inventory();
        inv.agents()
            .iter()
            .find(|d| ids.iter().any(|i| d.acts_as(i)))
            .cloned()
    }

    fn mcp_call(&self, e: &Event) -> Option<Tag> {
        let v: Value = e
            .raw_data
            .as_deref()
            .and_then(|r| serde_json::from_str(r).ok())
            .unwrap_or(Value::Null);
        let caller = e.actor_user_name.clone();
        let key = e.actor_user_uid.clone();
        let ids: Vec<&str> = [key.as_deref(), caller.as_deref()]
            .into_iter()
            .flatten()
            .collect();
        let tool = e.api_operation.clone()?;
        let write = v.get("read_only").and_then(Value::as_bool).map(|ro| !ro);
        let mut t = match self.agent_acting_as(&ids) {
            Some(d) => {
                let allowed = match d.tool_allowed(&tool) {
                    _ if d.read_only && write == Some(true) => "no",
                    Some(true) => "yes",
                    Some(false) => "no",
                    None => "unlisted",
                };
                let mut t = Tag {
                    agent_id: d.agent.clone(),
                    kind: d.kind,
                    declared: true,
                    ..Default::default()
                };
                t.tool_allowed = Some(allowed);
                t
            }
            None => {
                let who = caller.as_deref().or(key.as_deref())?;
                Tag {
                    agent_id: self.discovered("mcp", Some(who), None),
                    kind: Some(AgentKind::ApiKey),
                    declared: false,
                    tool_allowed: Some("unlisted"),
                    ..Default::default()
                }
            }
        };
        t.role = "caller";
        t.action = "tool_call";
        t.user = caller;
        t.input = fetch_tool(&tool);
        t.tool = Some(tool.clone());
        t.target = e.api_service_name.clone().map(|s| format!("{s}/{tool}"));
        t.write = write.map(|w| if w { "yes" } else { "no" });
        t.outcome = text(&v, "outcome");
        t.args_digest = text(&v, "args_digest");
        t.bytes_out = text(&v, "args_bytes");
        Some(t)
    }

    fn cloud_event(&self, e: &Event) -> Option<Tag> {
        let v: Value = e
            .raw_data
            .as_deref()
            .and_then(|r| serde_json::from_str(r).ok())
            .unwrap_or(Value::Null);
        let extra = [
            text(&v, "userIdentity.sessionContext.sessionIssuer.arn"),
            text(&v, "userIdentity.accessKeyId"),
        ];
        let ids: Vec<&str> = [e.actor_user_uid.as_deref(), e.actor_user_name.as_deref()]
            .into_iter()
            .flatten()
            .chain(extra.iter().flatten().map(String::as_str))
            .collect();
        let op = e.api_operation.clone().unwrap_or_default();
        let service = e.api_service_name.clone().unwrap_or_default();
        let model = cloud_model_call(&self.cfg, &service, &op);
        let mut t = match self.agent_acting_as(&ids) {
            Some(d) => Tag {
                agent_id: d.agent.clone(),
                kind: d.kind,
                declared: true,
                ..Default::default()
            },
            // Who calls Bedrock or Vertex AI is an agent too, declared or not.
            None if model.is_some() => {
                let who = e
                    .actor_user_uid
                    .as_deref()
                    .or(e.actor_user_name.as_deref())?;
                let who = who
                    .rsplit('/')
                    .nth(1)
                    .filter(|_| who.contains(":assumed-role/"))
                    .unwrap_or(who);
                Tag {
                    agent_id: self.discovered(model.unwrap_or("cloud"), Some(who), None),
                    kind: Some(AgentKind::CloudIdentity),
                    declared: false,
                    ..Default::default()
                }
            }
            None => return None,
        };
        t.role = "identity";
        t.action = if model.is_some() {
            "model_call"
        } else {
            "cloud_api"
        };
        t.provider = model.map(str::to_string);
        t.user = e
            .actor_user_uid
            .clone()
            .or_else(|| e.actor_user_name.clone());
        t.target = Some(if service.is_empty() {
            op
        } else {
            format!("{service}:{op}")
        });
        Some(t)
    }
}

impl AgentTagger {
    /// Model API keys in the raw record or the message: `unmapped.secret`
    /// (`kind`, `provider`, `fingerprint`, `count`), and the keys masked in
    /// the stored text unless `[agents] redact_keys` is off.
    fn scan_keys(&self, e: &mut Event) {
        let (mut keys, raw) = e.raw_data.as_deref().map(keys::scan).unwrap_or_default();
        let (more, message) = e.message.as_deref().map(keys::scan).unwrap_or_default();
        for k in more {
            if !keys.iter().any(|x| x.fingerprint == k.fingerprint) {
                keys.push(k);
            }
        }
        let Some(first) = keys.first() else {
            return;
        };
        let secret = json!({
            "kind": "model_api_key",
            "provider": first.provider,
            "fingerprint": first.fingerprint,
            "count": keys.len().to_string(),
        });
        if self.cfg.redact_keys {
            if let Some(r) = raw {
                e.raw_data = Some(r);
            }
            if let Some(m) = message {
                e.message = Some(m);
            }
        }
        match &mut e.unmapped {
            Some(Value::Object(o)) => {
                o.insert("secret".into(), secret);
            }
            Some(_) => {}
            None => e.unmapped = Some(json!({ "secret": secret })),
        }
    }
}

impl Transform for AgentTagger {
    fn apply(&self, e: &mut Event) {
        if !self.cfg.enabled {
            return;
        }
        self.scan_keys(e);
        let net = network_record(e);
        if let Some(m) = net.as_ref().and_then(|v| model_api_in(&self.models, v)) {
            match &mut e.unmapped {
                Some(Value::Object(o)) => {
                    o.insert("model_api".into(), m);
                }
                Some(_) => {}
                None => e.unmapped = Some(json!({ "model_api": m })),
            }
        }
        let Some(tag) = self.tag_with(e, net.as_ref()) else {
            return;
        };
        let product = tag.program.as_deref().and_then(|p| {
            catalog::KNOWN
                .iter()
                .find(|k| k.program == p)
                .map(|k| k.product)
        });
        self.directory.saw(
            &tag.agent_id,
            tag.kind.unwrap_or(AgentKind::CodingCli),
            tag.declared,
            e.time,
            Sighting {
                program: tag.program.as_deref(),
                product,
                host: e.device_hostname.as_deref(),
                user: tag.user.as_deref(),
                start: tag.role == "self" && tag.action == "process_spawn",
            },
        );
        tag.apply(e);
    }
}

/// Model API calls seen by name on the network, whoever made them: Zeek
/// and Suricata TLS, HTTP and DNS records naming a model API get
/// `unmapped.model_api` (`provider`, `domain`). Kept apart from `agent`,
/// because a network record does not say which program made it.
fn model_api_in(models: &models::ModelDomains, v: &Value) -> Option<Value> {
    let name = first(
        v,
        &[
            "server_name",
            "query",
            "tls.sni",
            "http.hostname",
            "dns.rrname",
        ],
    )
    .or_else(|| {
        (text(v, "_path").as_deref() == Some("http"))
            .then(|| text(v, "host"))
            .flatten()
    })?;
    let p = models.provider(name.split(':').next().unwrap_or(&name))?;
    Some(json!({"provider": p, "domain": name.to_lowercase()}))
}

/// A Zeek or Suricata event's raw record, parsed.
fn network_record(e: &Event) -> Option<Value> {
    if !matches!(e.source_type.as_str(), "zeek" | "suricata") {
        return None;
    }
    serde_json::from_str(e.raw_data.as_deref()?).ok()
}
