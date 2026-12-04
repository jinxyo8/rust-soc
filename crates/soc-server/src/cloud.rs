//! Cloud data through MCP servers (`[[mcp.servers]]`): the servers, and
//! their `agent_tools` as read-only tools for the AI investigators.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde_json::Value;
use soc_investigate::{ToolCall, ToolSpec, Tools};
use soc_mcp::{Servers, ToolInfo};
use tokio_util::sync::CancellationToken;

/// The investigators' view of the servers' `agent_tools`, named
/// `server.tool`. A server is asked for its tools at startup and then
/// every ten minutes until it answers; until then its tools are not
/// offered.
pub struct McpTools {
    servers: Servers,
    specs: RwLock<Vec<(String, ToolSpec)>>,
}

impl McpTools {
    pub fn new(servers: Servers) -> Arc<Self> {
        Arc::new(Self {
            servers,
            specs: RwLock::new(Vec::new()),
        })
    }

    /// Whether any server offers tools to the investigators.
    pub fn any(&self) -> bool {
        self.servers
            .all()
            .any(|s| !s.config().agent_tools.is_empty())
    }

    /// Asks each server not yet known for its tools. Returns whether all
    /// have answered.
    pub async fn refresh(&self, stop: &CancellationToken) -> bool {
        let mut all = true;
        for s in self.servers.all() {
            if stop.is_cancelled() {
                return true;
            }
            let cfg = s.config();
            if cfg.agent_tools.is_empty() {
                continue;
            }
            let known = self
                .specs
                .read()
                .expect("specs lock")
                .iter()
                .any(|(server, _)| server == s.name());
            if known {
                continue;
            }
            let listed = tokio::select! {
                r = s.tools() => r,
                _ = stop.cancelled() => return true,
            };
            match listed {
                Ok(infos) => {
                    let mut specs = self.specs.write().expect("specs lock");
                    for t in infos.iter().filter(|t| cfg.agent_tools.contains(&t.name)) {
                        let fixed: Vec<&String> = cfg
                            .fixed_args
                            .get(&t.name)
                            .map(|m| m.keys().collect())
                            .unwrap_or_default();
                        specs.push((
                            s.name().to_string(),
                            ToolSpec {
                                name: format!("{}.{}", s.name(), t.name),
                                about: about(t, &fixed),
                            },
                        ));
                    }
                    tracing::info!(server = %s.name(), tools = ?cfg.agent_tools, "MCP tools offered to AI investigators");
                }
                Err(e) => {
                    all = false;
                    tracing::warn!(server = %s.name(), error = %e, "MCP server's tools are not available to AI investigators yet");
                }
            }
        }
        all
    }

    /// Refreshes until every server has answered.
    pub async fn run(self: Arc<Self>, stop: CancellationToken) {
        loop {
            if self.refresh(&stop).await {
                return;
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(600)) => {}
                _ = stop.cancelled() => return,
            }
        }
    }
}

/// What the model is told about a tool: its description and arguments as
/// the server gives them (shown as data), and which arguments the SOC sets.
fn about(t: &ToolInfo, fixed: &[&String]) -> String {
    let mut s = t.description.trim().to_string();
    if let Some(props) = t.input_schema.get("properties").and_then(Value::as_object) {
        let required: Vec<&str> = t
            .input_schema
            .get("required")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        let args: Vec<String> = props
            .iter()
            .filter(|(k, _)| !fixed.contains(k))
            .map(|(k, v)| {
                let ty = v.get("type").and_then(Value::as_str).unwrap_or("any");
                let desc: String = v
                    .get("description")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .chars()
                    .take(200)
                    .collect();
                let req = if required.contains(&k.as_str()) {
                    ", required"
                } else {
                    ""
                };
                format!("{k} ({ty}{req}) {desc}").trim().to_string()
            })
            .collect();
        if !args.is_empty() {
            s.push_str(&format!(" Arguments: {}.", args.join("; ")));
        }
    }
    if !fixed.is_empty() {
        s.push_str(&format!(
            " Set by the SOC, not by you: {}.",
            fixed
                .iter()
                .map(|k| k.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
    }
    s
}

#[async_trait::async_trait]
impl Tools for McpTools {
    fn specs(&self) -> Vec<ToolSpec> {
        self.specs
            .read()
            .expect("specs lock")
            .iter()
            .map(|(_, s)| s.clone())
            .collect()
    }

    async fn call(&self, name: &str, args: Value) -> ToolCall {
        let refused = |m: String| ToolCall {
            sent: None,
            result: Err(m),
        };
        let Some((server, tool)) = name.split_once('.') else {
            return refused(format!("{name} is not server.tool"));
        };
        let Some(s) = self.servers.get(server) else {
            return refused(format!("there is no server {server}"));
        };
        let out = s.agent_call(tool, args).await;
        ToolCall {
            sent: out.sent,
            result: out.result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn about_names_arguments_and_what_the_soc_sets() {
        let t = ToolInfo {
            name: "list_log_entries".into(),
            description: "Lists log entries.".into(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "resourceNames": {"type": "array", "description": "projects/ID"},
                    "filter": {"type": "string", "description": "Logging query language"},
                },
                "required": ["resourceNames"],
            }),
            read_only: Some(true),
            destructive: None,
            headers: Vec::new(),
            header_error: None,
        };
        let project = "resourceNames".to_string();
        assert_eq!(
            about(&t, &[&project]),
            "Lists log entries. Arguments: filter (string) Logging query language. Set by the SOC, not by you: resourceNames."
        );
        assert_eq!(
            about(&t, &[]),
            "Lists log entries. Arguments: filter (string) Logging query language; resourceNames (array, required) projects/ID."
        );
    }
}
