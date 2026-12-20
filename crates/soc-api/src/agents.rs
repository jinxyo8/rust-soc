//! The AI agent inventory under `/api/v1/agents` (ADR 0047).
//!
//! | Method | Path | Role | Purpose |
//! |---|---|---|---|
//! | GET | `/agents` | viewer | Declared agents (the `agents` list) and agents seen in events, merged by id |
//!
//! Each agent has `agent_id`, `kind`, `declared` (a row of the `agents`
//! list names it), the row's fields when declared (`owner`, `importance`,
//! `programs`, `hosts`, `users`, `identities`, `allowed_tools`,
//! `allowed_egress`, `model_providers`, `read_only`), and what events
//! showed (`seen`: `first_seen`, `last_seen`, `hosts`, `users`, `programs`,
//! `starts`). A declared agent not seen yet has no `seen`; an agent seen
//! but not declared is shadow AI, and the rule "Undeclared AI agent"
//! alerts on it. `undeclared` counts the undeclared agents seen starting
//! as a program; `unknown_identities` the MCP callers and cloud
//! identities that no row names (`mcp:<caller>`, `aws-bedrock:<role>`).

use axum::Json;
use axum::extract::State;
use serde_json::{Value, json};
use utoipa_axum::{router::OpenApiRouter, routes};

use crate::AppState;

pub(crate) fn read_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(list))
}

/// The merged inventory: declared rows in list order, then agents seen but
/// not declared, most recently seen first.
pub fn inventory(s: &AppState) -> Vec<Value> {
    let inv = s.lists.inventory();
    let seen = s.agents.list();
    let mut out: Vec<Value> = inv
        .agents()
        .iter()
        .map(|d| {
            let mut v = serde_json::to_value(d).expect("agent serializes");
            let o = v.as_object_mut().expect("an object");
            let id = o.remove("agent").unwrap_or_default();
            o.insert("agent_id".into(), id);
            o.insert("declared".into(), true.into());
            if let Some(a) = seen.iter().find(|a| a.agent_id == d.agent) {
                o.insert("seen".into(), seen_json(a));
            }
            v
        })
        .collect();
    for a in seen.iter().filter(|a| inv.agent(&a.agent_id).is_none()) {
        out.push(json!({
            "agent_id": a.agent_id,
            "kind": a.kind,
            "declared": false,
            "product": a.product,
            "seen": seen_json(a),
        }));
    }
    out
}

fn seen_json(a: &soc_agentmon::SeenAgent) -> Value {
    json!({
        "first_seen": a.first_seen,
        "last_seen": a.last_seen,
        "hosts": a.hosts,
        "users": a.users,
        "programs": a.programs,
        "starts": a.starts,
        "declared_when_seen": a.declared,
    })
}

#[utoipa::path(
    get,
    path = "/agents",
    tag = "agents",
    operation_id = "agents_list",
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn list(State(s): State<AppState>) -> Json<Value> {
    let agents = inventory(&s);
    // Shadow AI is a program that started; keys and cloud identities that
    // no row names are counted apart (no rule alerts on them as such).
    let started = |a: &&Value| a["seen"]["starts"].as_u64().unwrap_or(0) > 0;
    let undeclared = agents
        .iter()
        .filter(|a| a["declared"] == false)
        .filter(started)
        .count();
    let unknown_identities = agents
        .iter()
        .filter(|a| a["declared"] == false)
        .filter(|a| !started(a))
        .count();
    Json(json!({
        "agents": agents,
        "undeclared": undeclared,
        "unknown_identities": unknown_identities,
    }))
}
