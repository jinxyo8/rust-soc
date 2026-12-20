//! The agent inventory: the reserved list `agents` (ADR 0047).
//!
//! One row per AI agent the organisation runs on purpose: a coding agent
//! CLI, an MCP server, a model API key or a cloud identity that an agent
//! uses. Columns (only `agent` and `kind` are required; lists of values are
//! separated by `;`, `,` or spaces):
//!
//! - `agent`: the agent's id, as alerts and the entity page name it
//!   (`agent:ci-reviewer`). Lower case letters, digits and `-_.:@/`.
//! - `kind`: `coding_cli`, `mcp_server`, `api_key` or `cloud_identity`.
//! - `owner` (a person or team) and `importance` (as for assets).
//! - `programs`: program names that are this agent when they start
//!   (`claude`, `codex`, `my-agent`); the name of the program, or of the
//!   script an interpreter runs.
//! - `hosts` and `users`: where and as whom it runs; empty means anywhere
//!   and anyone. Hosts match by full or short name.
//! - `identities`: the cloud identities and accounts it acts as (an IAM
//!   role or user ARN, a service account email, an API key id); `*` is a
//!   wildcard (`arn:aws:sts::*:assumed-role/ci-agent/*`).
//! - `allowed_tools`: the MCP tools it may call (`*` wildcards).
//! - `allowed_egress`: where its processes may connect besides the model
//!   APIs: domains (a domain covers its subdomains) and address ranges.
//! - `model_providers`: the model APIs it uses (`anthropic`, `openai`, ...).
//! - `read_only`: `yes` when it must only read (calls to tools that write
//!   are then outside its list).
//!
//! A row is checked when the list is saved or read, like `assets`.

use soc_notify::Importance;
use soc_schema::cidr::Cidr;

use crate::{ListError, Result};

pub const AGENTS: &str = "agents";

/// What kind of agent a row or a discovered agent is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentKind {
    /// A coding agent CLI (Claude Code, Codex, Gemini CLI, Aider).
    CodingCli,
    /// An MCP server an agent starts or calls.
    McpServer,
    /// A model API key.
    ApiKey,
    /// A cloud identity (IAM role, service account) an agent acts as.
    CloudIdentity,
}

impl AgentKind {
    pub fn parse(s: &str) -> Option<AgentKind> {
        match s.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "coding_cli" | "cli" => Some(AgentKind::CodingCli),
            "mcp_server" | "mcp" => Some(AgentKind::McpServer),
            "api_key" | "key" => Some(AgentKind::ApiKey),
            "cloud_identity" | "cloud" => Some(AgentKind::CloudIdentity),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            AgentKind::CodingCli => "coding_cli",
            AgentKind::McpServer => "mcp_server",
            AgentKind::ApiKey => "api_key",
            AgentKind::CloudIdentity => "cloud_identity",
        }
    }
}

/// One declared agent, as read from the `agents` list.
#[derive(Debug, Clone, PartialEq, Default, serde::Serialize)]
pub struct AgentDecl {
    pub agent: String,
    pub kind: Option<AgentKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    pub importance: Importance,
    pub programs: Vec<String>,
    pub hosts: Vec<String>,
    pub users: Vec<String>,
    pub identities: Vec<String>,
    pub allowed_tools: Vec<String>,
    pub allowed_egress: Vec<String>,
    pub model_providers: Vec<String>,
    pub read_only: bool,
}

/// Allowed characters of an agent id.
pub fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_.:@/".contains(&b))
}

/// The values of a cell that lists several.
pub fn split_values(cell: &str) -> Vec<String> {
    cell.split(|c: char| c == ';' || c == ',' || c.is_whitespace())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

fn col(columns: &[String], name: &str) -> Option<usize> {
    columns.iter().position(|c| c.eq_ignore_ascii_case(name))
}

fn cell(row: &[String], i: Option<usize>) -> Option<&str> {
    i.and_then(|i| row.get(i))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
}

fn bad<T>(msg: String) -> Result<T> {
    Err(ListError::Invalid(msg))
}

/// `*` wildcard match, without case. Only `*` is special.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while ti < t.len() {
        if pi < p.len() && p[pi] != '*' && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            pi += 1;
            mark = ti;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ti = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|c| *c == '*')
}

/// A host name compared by its full or short name, without case.
pub fn host_matches(pattern: &str, host: &str) -> bool {
    let (p, h) = (pattern.trim().to_lowercase(), host.trim().to_lowercase());
    let short = |s: &str| s.split('.').next().unwrap_or("").to_string();
    p == h || (!p.contains('.') && p == short(&h)) || (!h.contains('.') && short(&p) == h)
}

/// Whether `host` (a domain) is covered by an `allowed_egress` entry: the
/// same domain or a subdomain of it (`*.` in front is allowed and means the
/// same). Address entries never cover a domain.
pub fn domain_covered(entry: &str, domain: &str) -> bool {
    let e = entry.trim().trim_start_matches("*.").to_lowercase();
    let d = domain.trim().trim_end_matches('.').to_lowercase();
    !e.is_empty() && (d == e || d.ends_with(&format!(".{e}")))
}

impl AgentDecl {
    /// Whether this agent runs `program` on `host` as `user` (each only
    /// checked when the row restricts it).
    pub fn runs(&self, program: &str, host: Option<&str>, user: Option<&str>) -> bool {
        self.programs
            .iter()
            .any(|p| p.eq_ignore_ascii_case(program))
            && (self.hosts.is_empty()
                || host.is_some_and(|h| self.hosts.iter().any(|p| host_matches(p, h))))
            && (self.users.is_empty()
                || user.is_some_and(|u| self.users.iter().any(|p| p.eq_ignore_ascii_case(u))))
    }

    /// Whether `identity` (an ARN, an email, a key id, a user) is one of
    /// this agent's.
    pub fn acts_as(&self, identity: &str) -> bool {
        !identity.trim().is_empty()
            && self
                .identities
                .iter()
                .any(|p| glob_match(p, identity.trim()))
    }

    /// Whether the agent may call `tool`; `None` when the row has no list.
    pub fn tool_allowed(&self, tool: &str) -> Option<bool> {
        (!self.allowed_tools.is_empty())
            .then(|| self.allowed_tools.iter().any(|p| glob_match(p, tool)))
    }

    /// Whether the agent may connect to `dest` (a domain name or an
    /// address); `None` when the row has no list.
    pub fn egress_allowed(&self, domain: Option<&str>, ip: Option<&str>) -> Option<bool> {
        if self.allowed_egress.is_empty() {
            return None;
        }
        Some(self.allowed_egress.iter().any(|e| match Cidr::parse(e) {
            Ok(c) => ip.is_some_and(|ip| c.contains(ip)),
            Err(_) => domain.is_some_and(|d| domain_covered(e, d)),
        }))
    }
}

/// Reads the `agents` list; fails on the first bad row.
pub fn agents(columns: &[String], rows: &[Vec<String>]) -> Result<Vec<AgentDecl>> {
    let Some(id) = col(columns, "agent") else {
        return bad("the agents list needs an agent column".into());
    };
    let Some(kind) = col(columns, "kind") else {
        return bad("the agents list needs a kind column".into());
    };
    let c = |n| col(columns, n);
    let (owner, imp, programs, hosts, users, identities, tools, egress, providers, ro) = (
        c("owner"),
        c("importance"),
        c("programs"),
        c("hosts"),
        c("users"),
        c("identities"),
        c("allowed_tools"),
        c("allowed_egress"),
        c("model_providers"),
        c("read_only"),
    );
    let mut seen = std::collections::HashSet::new();
    rows.iter()
        .enumerate()
        .map(|(i, r)| {
            let n = i + 1;
            let Some(agent) = cell(r, Some(id)).map(str::to_lowercase) else {
                return bad(format!("row {n} has no agent"));
            };
            if !valid_id(&agent) {
                return bad(format!(
                    "row {n}: agent {agent:?} may only hold lower case letters, digits and -_.:@/ (at most 128)"
                ));
            }
            if !seen.insert(agent.clone()) {
                return bad(format!("row {n}: agent {agent} is listed twice"));
            }
            let text = cell(r, Some(kind)).unwrap_or("");
            let Some(k) = AgentKind::parse(text) else {
                return bad(format!(
                    "row {n}: kind {text:?} is not coding_cli, mcp_server, api_key or cloud_identity"
                ));
            };
            let importance = {
                let t = cell(r, imp).unwrap_or("");
                Importance::parse(t).map_or_else(
                    || bad(format!("row {n}: importance {t:?} is not critical, high, medium or low")),
                    Ok,
                )?
            };
            let list = |i| cell(r, i).map(split_values).unwrap_or_default();
            let allowed_egress = list(egress);
            for e in &allowed_egress {
                let looks_ip = e.chars().next().is_some_and(|c| c.is_ascii_digit()) || e.contains(':');
                if looks_ip && Cidr::parse(e).is_err() {
                    return bad(format!("row {n}: allowed_egress {e:?} is not an address or range"));
                }
            }
            let read_only = match cell(r, ro).map(str::to_ascii_lowercase).as_deref() {
                None | Some("no" | "false" | "0") => false,
                Some("yes" | "true" | "1") => true,
                Some(t) => return bad(format!("row {n}: read_only {t:?} is not yes or no")),
            };
            let programs = list(programs);
            let identities = list(identities);
            if matches!(k, AgentKind::CodingCli | AgentKind::McpServer) && programs.is_empty() && identities.is_empty() {
                return bad(format!(
                    "row {n}: a {} agent needs programs (or identities) to be recognised",
                    k.label()
                ));
            }
            Ok(AgentDecl {
                agent,
                kind: Some(k),
                owner: cell(r, owner).map(str::to_string),
                importance,
                programs,
                hosts: list(hosts),
                users: list(users),
                identities,
                allowed_tools: list(tools),
                allowed_egress,
                model_providers: list(providers).into_iter().map(|p| p.to_lowercase()).collect(),
                read_only,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(csv: &str) -> Result<Vec<AgentDecl>> {
        let (c, r) = crate::parse_csv(csv).unwrap();
        agents(&c, &r)
    }

    #[test]
    fn rows_read_and_match() {
        let a = read(
            "agent,kind,owner,importance,programs,hosts,users,identities,allowed_tools,allowed_egress,model_providers,read_only\n\
             ci-reviewer,coding_cli,platform,high,claude,build01;build02,ci,arn:aws:sts::*:assumed-role/ci-agent/*,search;get_*,github.com 10.0.0.0/8,anthropic,yes\n\
             soc-mcp,mcp_server,,,,,,socak_1234,,,,\n",
        )
        .unwrap();
        assert_eq!(a.len(), 2);
        let r = &a[0];
        assert_eq!(r.kind, Some(AgentKind::CodingCli));
        assert_eq!(r.importance, Importance::High);
        assert!(r.read_only);
        assert!(r.runs("claude", Some("build01.corp.example"), Some("ci")));
        assert!(r.runs("CLAUDE", Some("BUILD02"), Some("CI")));
        assert!(!r.runs("claude", Some("web01"), Some("ci")));
        assert!(!r.runs("claude", Some("build01"), Some("root")));
        assert!(!r.runs("codex", Some("build01"), Some("ci")));
        assert!(r.acts_as("arn:aws:sts::123456789012:assumed-role/ci-agent/session-1"));
        assert!(!r.acts_as("arn:aws:sts::123456789012:assumed-role/admin/x"));
        assert_eq!(r.tool_allowed("get_alert"), Some(true));
        assert_eq!(r.tool_allowed("add_case_comment"), Some(false));
        assert_eq!(a[1].tool_allowed("anything"), None);
        assert_eq!(r.egress_allowed(Some("api.github.com"), None), Some(true));
        assert_eq!(r.egress_allowed(Some("evilgithub.com"), None), Some(false));
        assert_eq!(r.egress_allowed(None, Some("10.2.3.4")), Some(true));
        assert_eq!(r.egress_allowed(None, Some("8.8.8.8")), Some(false));
        assert_eq!(a[1].egress_allowed(None, Some("8.8.8.8")), None);
    }

    #[test]
    fn bad_rows_are_refused() {
        for (csv, needle) in [
            ("name,kind\nx,cli\n", "agent column"),
            ("agent\nx\n", "kind column"),
            ("agent,kind,programs\n,cli,claude\n", "no agent"),
            ("agent,kind,programs\nBad Name,cli,claude\n", "lower case"),
            ("agent,kind,programs\na,robot,claude\n", "not coding_cli"),
            ("agent,kind\na,coding_cli\n", "needs programs"),
            ("agent,kind,programs\na,cli,x\na,cli,y\n", "twice"),
            (
                "agent,kind,identities,importance\na,api_key,k,urgent\n",
                "importance",
            ),
            (
                "agent,kind,identities,read_only\na,api_key,k,maybe\n",
                "read_only",
            ),
            (
                "agent,kind,identities,allowed_egress\na,api_key,k,10.0.0.0/40\n",
                "allowed_egress",
            ),
        ] {
            let e = read(csv).unwrap_err().to_string();
            assert!(e.contains(needle), "{csv}: {e}");
        }
    }

    #[test]
    fn wildcards_and_domains() {
        assert!(glob_match("a*c", "abbbc"));
        assert!(glob_match("*", ""));
        assert!(glob_match("GET_*", "get_case"));
        assert!(!glob_match("get_*", "list_get"));
        assert!(domain_covered("*.github.com", "api.github.com"));
        assert!(domain_covered("github.com", "github.com."));
        assert!(!domain_covered("github.com", "notgithub.com"));
        assert!(host_matches("web01", "web01.corp"));
        assert!(host_matches("web01.corp", "WEB01"));
        assert!(!host_matches("web01", "web02"));
    }
}
