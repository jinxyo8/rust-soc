//! Which programs are AI agents (ADR 0047).
//!
//! A program start names an image (`/usr/bin/node`) and a command line
//! (`node /usr/local/bin/claude -p ...`). Agents written for Node or Python
//! start as their interpreter, so the names looked at are the image's file
//! name and, for an interpreter, the scripts and packages it is asked to
//! run. Those names are checked against the declared agents first, then
//! against the coding agents rust-soc knows, then against the usual names
//! of MCP servers.

use soc_lists::agents::AgentKind;

/// A coding agent rust-soc recognises without being told.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Known {
    /// The program name (`claude`).
    pub program: &'static str,
    /// What people call it.
    pub product: &'static str,
    /// Parts of a path that only this agent's installs have.
    pub markers: &'static [&'static str],
}

/// The coding agent CLIs recognised out of the box. Names that other
/// common programs share (`goose` is also a database migration tool) are
/// left out; add them with `[agents] programs`.
pub const KNOWN: &[Known] = &[
    Known {
        program: "claude",
        product: "Claude Code",
        markers: &["/@anthropic-ai/claude-code/", "/claude/versions/"],
    },
    Known {
        program: "codex",
        product: "Codex CLI",
        markers: &["/@openai/codex/"],
    },
    Known {
        program: "gemini",
        product: "Gemini CLI",
        markers: &["/@google/gemini-cli/"],
    },
    Known {
        program: "aider",
        product: "Aider",
        markers: &["/aider-chat/", "/site-packages/aider/"],
    },
    Known {
        program: "cursor-agent",
        product: "Cursor Agent",
        markers: &["/cursor-agent/"],
    },
    Known {
        program: "opencode",
        product: "OpenCode",
        markers: &["/opencode-ai/"],
    },
    Known {
        program: "qwen",
        product: "Qwen Code",
        markers: &["/@qwen-code/"],
    },
];

/// Programs that run the agent's code rather than being it.
fn interpreter(name: &str) -> bool {
    matches!(
        name,
        "node"
            | "nodejs"
            | "bun"
            | "deno"
            | "npx"
            | "npm"
            | "pnpm"
            | "pnpx"
            | "yarn"
            | "uv"
            | "uvx"
            | "pipx"
            | "env"
            | "python"
            | "python2"
            | "python3"
    ) || name
        .strip_prefix("python3.")
        .is_some_and(|v| v.bytes().all(|b| b.is_ascii_digit()))
}

/// The last part of a path, without a package version (`pkg@1.2.3`) or a
/// scope (`@scope/pkg`).
fn base(token: &str) -> String {
    let t = token.trim_matches(|c| c == '"' || c == '\'');
    let t = t.rsplit(['/', '\\']).next().unwrap_or(t);
    // `name@1.2.3`: keep the name (a leading `@` is a scope, gone above).
    let t = match t.find('@') {
        Some(i) if i > 0 => &t[..i],
        _ => t,
    };
    t.to_lowercase()
}

/// The program names a start goes by: the image's, then, for an
/// interpreter, its first few arguments that are not options.
pub fn names(image: Option<&str>, command_line: Option<&str>) -> Vec<String> {
    let mut out = Vec::new();
    let image_base = image.map(base).filter(|b| !b.is_empty());
    let mut args = command_line.unwrap_or("").split_whitespace();
    // The command line repeats the program as its first word.
    let first = args.next().map(base);
    let program = image_base.clone().or(first.clone());
    if let Some(p) = &program {
        out.push(p.clone());
    }
    if program.as_deref().is_some_and(interpreter) || first.as_deref().is_some_and(interpreter) {
        for a in args.filter(|a| !a.starts_with('-')).take(4) {
            let b = base(a);
            if !b.is_empty() && !interpreter(&b) && !out.contains(&b) {
                out.push(b);
            }
        }
    }
    out
}

/// What a program start was recognised as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recognised {
    pub program: String,
    pub kind: AgentKind,
    /// The product (`Claude Code`), when rust-soc knows it.
    pub product: Option<&'static str>,
}

/// Whether a name is an MCP server's: `mcp-server-git`, `github-mcp-server`,
/// `server-filesystem` from `@modelcontextprotocol/`, `mcp_server_time`,
/// `slack-mcp`.
fn mcp_name(name: &str) -> bool {
    name.starts_with("mcp-server-")
        || name.starts_with("mcp_server_")
        || name.ends_with("-mcp-server")
        || name.ends_with("_mcp_server")
        || name.ends_with("-mcp")
        || name == "mcp-server"
}

/// Recognises a coding agent or an MCP server among `names` (see
/// [`names`]); `extra` are more coding agent program names from the
/// config. Declared agents are matched before this.
pub fn recognise(
    image: Option<&str>,
    command_line: Option<&str>,
    names: &[String],
    extra: &[String],
) -> Option<Recognised> {
    for n in names {
        if let Some(k) = KNOWN.iter().find(|k| k.program == n) {
            return Some(Recognised {
                program: k.program.into(),
                kind: AgentKind::CodingCli,
                product: Some(k.product),
            });
        }
        if extra.iter().any(|x| x.eq_ignore_ascii_case(n)) {
            return Some(Recognised {
                program: n.clone(),
                kind: AgentKind::CodingCli,
                product: None,
            });
        }
    }
    // An install path only one agent uses (Claude Code's native installer
    // names the program by its version).
    let paths = [image.unwrap_or(""), command_line.unwrap_or("")];
    if let Some(k) = KNOWN.iter().find(|k| {
        k.markers
            .iter()
            .any(|m| paths.iter().any(|p| p.contains(m)))
    }) {
        return Some(Recognised {
            program: k.program.into(),
            kind: AgentKind::CodingCli,
            product: Some(k.product),
        });
    }
    let scoped = command_line
        .unwrap_or("")
        .split_whitespace()
        .take(6)
        .find_map(|t| t.split("@modelcontextprotocol/").nth(1).map(base));
    if let Some(s) = scoped.filter(|s| !s.is_empty()) {
        return Some(Recognised {
            program: s,
            kind: AgentKind::McpServer,
            product: None,
        });
    }
    names.iter().find(|n| mcp_name(n)).map(|n| Recognised {
        program: n.clone(),
        kind: AgentKind::McpServer,
        product: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(image: &str, cmd: &str) -> Option<(String, AgentKind)> {
        let n = names(Some(image), Some(cmd));
        recognise(Some(image), Some(cmd), &n, &["my-agent".into()]).map(|r| (r.program, r.kind))
    }

    #[test]
    fn coding_agents_are_recognised() {
        let cli = |p: &str| Some((p.to_string(), AgentKind::CodingCli));
        assert_eq!(
            rec("/usr/local/bin/codex", "codex exec fix the tests"),
            cli("codex")
        );
        assert_eq!(
            rec("/usr/bin/node", "node /usr/local/bin/claude -p hello"),
            cli("claude")
        );
        assert_eq!(
            rec(
                "/usr/bin/node",
                "node /usr/lib/node_modules/@google/gemini-cli/dist/index.js"
            ),
            cli("gemini")
        );
        assert_eq!(
            rec("/home/a/.local/share/claude/versions/2.0.14", "claude"),
            cli("claude")
        );
        assert_eq!(
            rec("/usr/bin/python3.12", "python3.12 -m aider --yes"),
            cli("aider")
        );
        assert_eq!(rec("/opt/bin/my-agent", "my-agent run"), cli("my-agent"));
        // Not agents.
        assert_eq!(rec("/usr/bin/git", "git status"), None);
        assert_eq!(rec("/usr/bin/node", "node server.js"), None);
        assert_eq!(rec("/usr/bin/grep", "grep claude notes.txt"), None);
    }

    #[test]
    fn mcp_servers_are_recognised() {
        let mcp = |p: &str| Some((p.to_string(), AgentKind::McpServer));
        assert_eq!(
            rec(
                "/usr/bin/node",
                "npm exec @modelcontextprotocol/server-filesystem@2025.1.0 /srv"
            ),
            mcp("server-filesystem")
        );
        assert_eq!(
            rec(
                "/usr/local/bin/github-mcp-server",
                "github-mcp-server stdio"
            ),
            mcp("github-mcp-server")
        );
        assert_eq!(
            rec("/usr/bin/python3", "python3 /opt/uv/bin/mcp-server-git"),
            mcp("mcp-server-git")
        );
        assert_eq!(
            rec("/usr/bin/uvx", "uvx mcp-server-fetch"),
            mcp("mcp-server-fetch")
        );
    }

    #[test]
    fn names_of_a_start() {
        assert_eq!(
            names(
                Some("/usr/bin/node"),
                Some("node --max-old-space-size=4096 /x/cli.js")
            ),
            ["node", "cli.js"]
        );
        assert_eq!(names(None, Some("/opt/x/codex exec")), ["codex"]);
        assert_eq!(names(Some("/bin/bash"), Some("bash -c claude")), ["bash"]);
    }
}
