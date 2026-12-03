//! Builds sources from config. One line per source type in
//! [`SourceRegistry::with_builtins`].

use std::collections::HashMap;
use std::sync::Arc;

use serde::Deserialize;

use crate::parsers::ParserRegistry;
use crate::sources::http::HttpReceivers;
use crate::sources::{http, m365, mcp, object_store, syslog};
use crate::{IngestError, Result, Source};

/// One `[[sources]]` entry. Fields other than `name` and `type` belong to
/// the source type and are passed to its builder.
#[derive(Debug, Clone, Deserialize)]
pub struct SourceConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    #[serde(flatten)]
    pub options: serde_json::Map<String, serde_json::Value>,
}

fn default_enabled() -> bool {
    true
}

impl SourceConfig {
    /// Decodes the type-specific options.
    pub fn options<T: for<'de> Deserialize<'de>>(&self) -> Result<T> {
        serde_json::from_value(serde_json::Value::Object(self.options.clone()))
            .map_err(|e| IngestError::Config(format!("source {}: {e}", self.name)))
    }
}

/// What builders may use.
#[derive(Clone)]
pub struct BuildEnv {
    pub parsers: ParserRegistry,
    pub http: HttpReceivers,
    /// MCP servers (`[[mcp.servers]]`) that `mcp` sources poll.
    pub mcp: soc_mcp::Servers,
}

type Builder = fn(&SourceConfig, &BuildEnv) -> Result<Arc<dyn Source>>;

/// Source types by name.
pub struct SourceRegistry {
    builders: HashMap<&'static str, Builder>,
    env: BuildEnv,
}

impl SourceRegistry {
    /// All built-in source types.
    pub fn with_builtins() -> Self {
        let mut r = Self {
            builders: HashMap::new(),
            env: BuildEnv {
                parsers: ParserRegistry::with_builtins(),
                http: HttpReceivers::default(),
                mcp: soc_mcp::Servers::default(),
            },
        };
        r.register("syslog", syslog::build);
        r.register("http", http::build);
        r.register("object_store", object_store::build);
        r.register("m365", m365::build);
        r.register("mcp", mcp::build);
        r
    }

    /// Registers a source type (used by add-ons and private editions).
    pub fn register(&mut self, kind: &'static str, builder: Builder) {
        self.builders.insert(kind, builder);
    }

    /// Parsers available to sources.
    pub fn parsers(&self) -> &ParserRegistry {
        &self.env.parsers
    }

    /// Parsers available to sources; add-ons can register more.
    pub fn parsers_mut(&mut self) -> &mut ParserRegistry {
        &mut self.env.parsers
    }

    /// The MCP servers `mcp` sources may poll.
    pub fn set_mcp(&mut self, servers: soc_mcp::Servers) {
        self.env.mcp = servers;
    }

    /// Receivers for HTTP push sources, used by the REST API.
    pub fn http_receivers(&self) -> HttpReceivers {
        self.env.http.clone()
    }

    #[cfg(test)]
    pub(crate) fn env_for_test(&self) -> &BuildEnv {
        &self.env
    }

    pub fn build(&self, cfg: &SourceConfig) -> Result<Arc<dyn Source>> {
        let b = self.builders.get(cfg.kind.as_str()).ok_or_else(|| {
            let mut known: Vec<_> = self.builders.keys().collect();
            known.sort();
            IngestError::Config(format!(
                "source {}: unknown type {:?} (known: {known:?})",
                cfg.name, cfg.kind
            ))
        })?;
        b(cfg, &self.env)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_from_json_config() {
        let r = SourceRegistry::with_builtins();
        let cfg: SourceConfig = serde_json::from_value(serde_json::json!({
            "name": "s1", "type": "syslog", "listen": "127.0.0.1:0", "protocol": "udp"
        }))
        .unwrap();
        assert_eq!(r.build(&cfg).unwrap().name(), "s1");
        let bad: SourceConfig =
            serde_json::from_value(serde_json::json!({"name": "x", "type": "nope"})).unwrap();
        assert!(r.build(&bad).is_err());
    }
}
