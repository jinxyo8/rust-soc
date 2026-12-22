//! What rust-soc knows about one host, user, address, session or AI agent
//! (ADR 0035, ADR 0047), under `/api/v1/entities`, and the same facts for AI
//! briefs.
//!
//! | Method | Path | Role | Purpose |
//! |---|---|---|---|
//! | GET | `/entities/{kind}/{value}` | viewer | Inventory record, threat-intel hits, alerts and cases about it, and its activity in the last 7 days; for an AI agent also its row of the `agents` list, where it was seen, and its actions, tools and destinations in the last 24 hours |
//!
//! An analyst who opens an alert about `host:web01` asks the same questions
//! every time: what is this machine, who owns it, is anything it talks to
//! known bad, what else fired about it, is there a case already, and what
//! does it normally do. The page answers them in one place; the AI
//! investigators get the same answers (without owners, which can name
//! people) so they stop re-deriving them with queries.

use std::collections::HashSet;
use std::sync::Arc;
use utoipa_axum::{router::OpenApiRouter, routes};

use axum::Json;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use chrono::{DateTime, Duration, Utc};
use serde::Serialize;
use serde_json::{Value, json};
use soc_agentmon::sql::field;
use soc_agentmon::{Directory, SeenAgent};
use soc_cases::{CaseFilter, CaseService, CaseStatus};
use soc_detect::AlertHistory;
use soc_intel::IntelStore;
use soc_lists::ListStore;
use soc_lists::agents::{AgentDecl, valid_id};
use soc_notify::{EntityContext, Severity};
use soc_query::QueryEngine;

use crate::{ApiError, ApiResult, AppState};

/// The kinds an entity page can be about.
pub const KINDS: &[&str] = &["host", "user", "ip", "session", "agent"];
/// Alerts read from the history for one page.
const HISTORY_READ: usize = 5_000;
/// Alerts and cases listed on a page.
const LISTED: usize = 20;
/// Entities described in one AI brief.
const BRIEF_ENTITIES: usize = 5;
/// Values of one of an agent's lists named in an AI brief, and about how
/// many characters they may take together.
const BRIEF_VALUES: usize = 10;
const BRIEF_LIST_CHARS: usize = 130;
/// Tools and destinations listed on an agent's page.
const AGENT_TOP: usize = 10;

/// The parts of the server an entity page reads.
#[derive(Clone)]
pub struct Entities {
    lists: ListStore,
    intel: IntelStore,
    history: AlertHistory,
    cases: CaseService,
    agents: Arc<Directory>,
}

/// An alert about the entity.
#[derive(Debug, Clone, Serialize)]
pub struct AlertRef {
    pub id: String,
    pub rule_name: String,
    pub severity: Severity,
    pub fired_at: DateTime<Utc>,
    pub row_count: usize,
}

/// A case about the entity.
#[derive(Debug, Clone, Serialize)]
pub struct CaseRef {
    pub id: String,
    pub title: String,
    pub status: CaseStatus,
    pub severity: Severity,
    pub priority: u8,
    pub updated: DateTime<Utc>,
}

/// A threat-intel feed that lists the entity.
#[derive(Debug, Clone, Serialize)]
pub struct IntelRef {
    pub feed: String,
    pub kind: soc_intel::Kind,
    pub indicator: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// What is known about an AI agent besides alerts and cases (ADR 0047).
#[derive(Debug, Clone, Serialize)]
pub struct AgentFacts {
    /// A row of the `agents` list names it; `false` is shadow AI.
    pub declared: bool,
    /// That row: who owns the agent and what it may do.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decl: Option<AgentDecl>,
    /// Where and as whom events showed it; left out when none has.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seen: Option<SeenAgent>,
}

/// What the inventory, the feeds, the alert history and the cases say.
#[derive(Debug, Clone, Serialize)]
pub struct Facts {
    pub entity: String,
    pub kind: String,
    pub value: String,
    pub inventory: Option<EntityContext>,
    pub intel: Vec<IntelRef>,
    pub alerts_24h: usize,
    pub alerts_7d: usize,
    /// The newest alerts about it, newest first.
    pub alerts: Vec<AlertRef>,
    pub open_cases: usize,
    /// Its cases, open ones first, then by last change.
    pub cases: Vec<CaseRef>,
    /// The alert counts come from only the newest alerts in the history
    /// (5,000), which did not reach back 7 days.
    pub alerts_limited: bool,
    /// Only for an AI agent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub agent: Option<AgentFacts>,
}

/// One read of the alert history and the cases, shared by every entity of
/// a brief.
struct Snapshot {
    alerts: Vec<soc_detect::HistoryEntry>,
    cases: Vec<soc_cases::Case>,
}

/// `kind:value` with the kind checked and the value trimmed; hosts, users
/// and addresses compare without case. An agent's id is lower case and has
/// its own characters ([`valid_id`]).
pub fn parse(entity: &str) -> Option<(String, String)> {
    let (kind, value) = entity.split_once(':')?;
    let kind = kind.trim().to_ascii_lowercase();
    let mut value = value.trim().to_string();
    if kind == "agent" {
        value.make_ascii_lowercase();
        if !valid_id(&value) {
            return None;
        }
    }
    (KINDS.contains(&kind.as_str()) && !value.is_empty() && value.chars().count() <= 256)
        .then_some((kind, value))
}

/// The values of an agent's list for a brief: at most [`BRIEF_VALUES`] and
/// about [`BRIEF_LIST_CHARS`] characters, then how many were left out.
fn brief_list(label: &str, values: &[String]) -> String {
    if values.is_empty() {
        return format!("no {label} list");
    }
    let mut out = format!("allowed {label}: ");
    let (mut shown, mut chars) = (0, 0);
    for v in values.iter().take(BRIEF_VALUES) {
        let v: String = v.chars().take(80).collect();
        let n = v.chars().count() + 2;
        if shown > 0 && chars + n > BRIEF_LIST_CHARS {
            break;
        }
        if shown > 0 {
            out.push_str(", ");
        }
        out.push_str(&v);
        shown += 1;
        chars += n;
    }
    if shown < values.len() {
        out.push_str(&format!(" (+{} more)", values.len() - shown));
    }
    out
}

impl AgentFacts {
    /// The agent for an AI brief: whether it is declared and what it may
    /// do. Its owner, users and identities can name people, so they stay
    /// out (ADR 0035).
    fn brief(&self) -> String {
        let Some(d) = &self.decl else {
            return match &self.seen {
                Some(s) => format!(
                    "undeclared AI agent (kind {}): not in the agents list, seen{} since {}",
                    s.kind.label(),
                    // An MCP caller or a cloud identity names no host.
                    match s.hosts.len() {
                        0 => String::new(),
                        n => format!(" on {n} host(s)"),
                    },
                    s.first_seen.format("%Y-%m-%d")
                ),
                None => "undeclared AI agent: not in the agents list, not seen in events".into(),
            };
        };
        let mut parts = vec![
            format!(
                "declared AI agent (kind {}, importance {})",
                d.kind.map_or("unknown", |k| k.label()),
                d.importance.label()
            ),
            brief_list("tools", &d.allowed_tools),
            brief_list("egress", &d.allowed_egress),
            brief_list("model providers", &d.model_providers),
        ];
        if d.read_only {
            parts.push("read-only".into());
        }
        parts.join("; ")
    }
}

fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

impl Entities {
    pub fn new(
        lists: ListStore,
        intel: IntelStore,
        history: AlertHistory,
        cases: CaseService,
        agents: Arc<Directory>,
    ) -> Self {
        Self {
            lists,
            intel,
            history,
            cases,
            agents,
        }
    }

    pub fn from_state(s: &AppState) -> Self {
        Self::new(
            s.lists.clone(),
            s.intel.clone(),
            s.alerts.history().clone(),
            s.cases.clone(),
            s.agents.clone(),
        )
    }

    fn snapshot(&self) -> Snapshot {
        Snapshot {
            alerts: self.history.recent(HISTORY_READ, None).unwrap_or_default(),
            cases: self.cases.cases(&CaseFilter {
                status: None,
                open: false,
                assignee: None,
                limit: usize::MAX,
            }),
        }
    }

    /// The facts about `kind:value`, leaving out the alerts and cases whose
    /// ids are in `exclude` (the alert or case being investigated).
    pub fn facts(&self, kind: &str, value: &str, exclude: &[String], now: DateTime<Utc>) -> Facts {
        self.facts_in(&self.snapshot(), kind, value, exclude, now)
    }

    fn facts_in(
        &self,
        snap: &Snapshot,
        kind: &str,
        value: &str,
        exclude: &[String],
        now: DateTime<Utc>,
    ) -> Facts {
        let entity = format!("{kind}:{value}");
        let inventory = self.lists.inventory().context(&entity);
        let intel = match kind {
            "ip" => self
                .intel
                .check(value, now)
                .into_iter()
                .map(|h| IntelRef {
                    feed: h.feed,
                    kind: h.kind,
                    indicator: h.indicator,
                    note: h.note,
                })
                .collect(),
            _ => Vec::new(),
        };
        let agent = (kind == "agent").then(|| {
            let decl = self.lists.inventory().agent(value).cloned();
            AgentFacts {
                declared: decl.is_some(),
                decl,
                seen: self.agents.get(value),
            }
        });
        let alerts_limited = snap.alerts.len() >= HISTORY_READ
            && snap
                .alerts
                .iter()
                .map(|h| h.alert.fired_at)
                .min()
                .is_some_and(|t| t > now - Duration::days(7));
        let mut alerts: Vec<AlertRef> = snap
            .alerts
            .iter()
            .filter(|h| {
                h.alert.entity.as_deref().is_some_and(|e| same(e, &entity))
                    && !exclude.contains(&h.alert.id)
            })
            .map(|h| AlertRef {
                id: h.alert.id.clone(),
                rule_name: h.alert.rule_name.clone(),
                severity: h.alert.severity,
                fired_at: h.alert.fired_at,
                row_count: h.alert.row_count,
            })
            .collect();
        alerts.sort_by_key(|a| std::cmp::Reverse(a.fired_at));
        let count_since = |d: Duration| alerts.iter().filter(|a| a.fired_at > now - d).count();
        let (alerts_24h, alerts_7d) = (
            count_since(Duration::hours(24)),
            count_since(Duration::days(7)),
        );
        alerts.truncate(LISTED);
        let mut cases: Vec<CaseRef> = snap
            .cases
            .iter()
            .filter(|c| c.entities.iter().any(|e| same(e, &entity)) && !exclude.contains(&c.id))
            .map(|c| CaseRef {
                priority: c.priority(),
                id: c.id.clone(),
                title: c.title.clone(),
                status: c.status,
                severity: c.severity,
                updated: c.updated,
            })
            .collect();
        cases.sort_by(|a, b| {
            (a.status == CaseStatus::Closed)
                .cmp(&(b.status == CaseStatus::Closed))
                .then(b.updated.cmp(&a.updated))
        });
        let open_cases = cases
            .iter()
            .filter(|c| c.status != CaseStatus::Closed)
            .count();
        cases.truncate(LISTED);
        Facts {
            entity,
            kind: kind.to_string(),
            value: value.to_string(),
            inventory,
            intel,
            alerts_24h,
            alerts_7d,
            alerts,
            open_cases,
            cases,
            alerts_limited,
            agent,
        }
    }

    /// The facts about the entities of a brief, as text for the AI, or
    /// `None` when there is nothing to say. `first` (the alert's own
    /// entity) comes first; owners are left out, since they can name
    /// people and the provider may be outside.
    pub fn brief_text(
        &self,
        first: Option<&str>,
        others: &[String],
        exclude: &[String],
        now: DateTime<Utc>,
    ) -> Option<String> {
        let mut seen = HashSet::new();
        let mut lines = Vec::new();
        let mut snap = None;
        for e in first.into_iter().chain(others.iter().map(String::as_str)) {
            let Some((kind, value)) = parse(e) else {
                continue;
            };
            if kind == "session" || !seen.insert(format!("{kind}:{}", value.to_lowercase())) {
                continue;
            }
            if lines.len() >= BRIEF_ENTITIES {
                break;
            }
            let snap = snap.get_or_insert_with(|| self.snapshot());
            let f = self.facts_in(snap, &kind, &value, exclude, now);
            let mut parts = Vec::new();
            if let Some(a) = &f.agent {
                parts.push(a.brief());
            } else if let Some(c) = &f.inventory {
                let mut p = format!("{} {} in the inventory", c.importance.label(), c.kind);
                if let Some(r) = &c.role {
                    p.push_str(&format!(" (role {r})"));
                }
                parts.push(p);
            }
            if !f.intel.is_empty() {
                let hits: Vec<String> = f
                    .intel
                    .iter()
                    .map(|h| match &h.note {
                        Some(n) => format!("{} in feed {} ({n})", h.indicator, h.feed),
                        None => format!("{} in feed {}", h.indicator, h.feed),
                    })
                    .collect();
                parts.push(format!("listed by threat intel: {}", hits.join("; ")));
            }
            if f.alerts_7d > 0 {
                let mut rules: Vec<&str> = Vec::new();
                for a in &f.alerts {
                    if a.fired_at > now - Duration::days(7)
                        && !rules.contains(&a.rule_name.as_str())
                    {
                        rules.push(&a.rule_name);
                    }
                }
                parts.push(format!(
                    "{}{} other alert(s) about it in the last 7 days ({} in 24 hours; rules: {})",
                    if f.alerts_limited { "at least " } else { "" },
                    f.alerts_7d,
                    f.alerts_24h,
                    rules.iter().take(5).copied().collect::<Vec<_>>().join("; ")
                ));
            }
            if f.open_cases > 0 {
                let open: Vec<String> = f
                    .cases
                    .iter()
                    .filter(|c| c.status != CaseStatus::Closed)
                    .take(3)
                    .map(|c| format!("P{} {}", c.priority, c.title))
                    .collect();
                parts.push(format!(
                    "{} open case(s): {}",
                    f.open_cases,
                    open.join("; ")
                ));
            }
            if parts.is_empty() {
                parts.push(
                    "not in the inventory, no threat-intel listing, no other alerts or open cases"
                        .into(),
                );
            }
            lines.push(format!("- {}: {}.", f.entity, parts.join(". ")));
        }
        (!lines.is_empty()).then(|| {
            format!(
                "Entity facts from rust-soc's asset inventory, threat-intel feeds, alert history and cases \
                 (the names come from logs):\n{}\n",
                lines.join("\n")
            )
        })
    }

    /// Adds the facts to a brief. The text names hosts and users from the
    /// logs, so it is also scanned as log data.
    pub fn add_to_brief(
        &self,
        brief: &mut soc_investigate::Brief,
        first: Option<&str>,
        exclude: &[String],
        now: DateTime<Utc>,
    ) {
        let others = brief.entities.clone();
        if let Some(text) = self.brief_text(first, &others, exclude, now) {
            brief.text.push('\n');
            brief.text.push_str(&text);
            brief.from_logs.push(text);
        }
    }
}

/// The columns that name each kind in events.
fn columns(kind: &str) -> &'static [&'static str] {
    match kind {
        "host" => &["device_hostname"],
        "user" => &["actor_user_name"],
        "ip" => &["src_endpoint_ip", "dst_endpoint_ip"],
        "agent" => &["agent_id"],
        _ => &[],
    }
}

/// What else the entity's events name, by kind.
fn related(kind: &str) -> &'static [(&'static str, &'static str)] {
    match kind {
        "host" => &[
            ("user", "actor_user_name"),
            ("ip", "src_endpoint_ip"),
            ("source", "source_type"),
        ],
        "user" => &[
            ("host", "device_hostname"),
            ("ip", "src_endpoint_ip"),
            ("source", "source_type"),
        ],
        "ip" => &[
            ("host", "device_hostname"),
            ("user", "actor_user_name"),
            ("source", "source_type"),
        ],
        "agent" => &[
            ("host", "device_hostname"),
            ("user", "actor_user_name"),
            ("source", "source_type"),
        ],
        _ => &[],
    }
}

fn lit(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// The entity's events in the last 7 days: how many, first and last, and
/// the users, hosts, addresses and sources most often seen with it. For an
/// AI agent also what it did in the last 24 hours ([`agent_activity`]).
pub async fn activity(engine: &QueryEngine, kind: &str, value: &str) -> Result<Value, String> {
    let cols = columns(kind);
    if cols.is_empty() {
        return Ok(Value::Null);
    }
    let cond = cols
        .iter()
        .map(|c| match kind {
            // Agent ids are stored in lower case.
            "ip" | "agent" => format!("{c} = {}", lit(value)),
            _ => format!("lower({c}) = {}", lit(&value.to_lowercase())),
        })
        .collect::<Vec<_>>()
        .join(" OR ");
    let base = format!("FROM events WHERE time > now() - INTERVAL '7 days' AND ({cond})");
    let run = |sql: String| async move { engine.run(&sql).await.map_err(|e| e.to_string()) };
    let totals = run(format!(
        "SELECT count(*) AS n, min(time) AS first, max(time) AS last {base}"
    ))
    .await?;
    let day = run(format!(
        "SELECT count(*) AS n FROM events WHERE time > now() - INTERVAL '1 day' AND ({cond})"
    ))
    .await?;
    let cell = |o: &soc_query::QueryOutput, i: usize| {
        o.result
            .rows
            .first()
            .and_then(|r| r.get(i))
            .cloned()
            .unwrap_or(Value::Null)
    };
    let mut rel = Vec::new();
    for (k, c) in related(kind) {
        let out = run(format!(
            "SELECT {c} AS v, count(*) AS n {base} AND {c} IS NOT NULL GROUP BY {c} ORDER BY n DESC, v LIMIT 5"
        ))
        .await?;
        let values: Vec<Value> = out
            .result
            .rows
            .iter()
            .filter_map(|r| {
                let v = r.first()?.as_str()?;
                (!v.is_empty() && !(*k != "source" && same(v, value))).then(
                    || json!({ "value": v, "count": r.get(1).cloned().unwrap_or(Value::Null) }),
                )
            })
            .collect();
        rel.push(json!({ "kind": k, "values": values }));
    }
    let mut out = json!({
        "events_7d": cell(&totals, 0),
        "events_24h": cell(&day, 0),
        "first_seen": cell(&totals, 1),
        "last_seen": cell(&totals, 2),
        "related": rel,
    });
    if kind == "agent" {
        agent_activity(engine, &cond, &mut out).await?;
    }
    Ok(out)
}

/// What an AI agent did in the last 24 hours (ADR 0047): how often it took
/// each action, the MCP tools it called and whether its list allows them,
/// and the places it connected to and how they compare with its list.
async fn agent_activity(engine: &QueryEngine, cond: &str, out: &mut Value) -> Result<(), String> {
    let base = format!("FROM events WHERE time > now() - INTERVAL '1 day' AND ({cond})");
    let action = field("action");
    let destination = format!("COALESCE({}, {})", field("domain"), field("target"));
    let top = |keys: &[(&str, String)], and: &str, limit: usize| {
        let select: Vec<String> = keys.iter().map(|(k, e)| format!("{e} AS {k}")).collect();
        let by: Vec<&str> = keys.iter().map(|(_, e)| e.as_str()).collect();
        let order: Vec<&str> = keys.iter().map(|(k, _)| *k).collect();
        format!(
            "SELECT {}, count(*) AS n {base}{and} GROUP BY {} ORDER BY n DESC, {} LIMIT {limit}",
            select.join(", "),
            by.join(", "),
            order.join(", ")
        )
    };
    let lists = [
        (
            "actions_24h",
            vec![("action", action.clone())],
            String::new(),
            LISTED,
        ),
        (
            "tools_24h",
            vec![
                ("tool", field("tool")),
                ("tool_allowed", field("tool_allowed")),
            ],
            format!(" AND {action} = 'tool_call'"),
            AGENT_TOP,
        ),
        (
            "egress_24h",
            vec![("destination", destination), ("egress", field("egress"))],
            format!(" AND {action} IN ('net_connect', 'model_call')"),
            AGENT_TOP,
        ),
    ];
    for (name, keys, and, limit) in lists {
        let res = engine
            .run(&top(&keys, &and, limit))
            .await
            .map_err(|e| e.to_string())?;
        let rows: Vec<Value> = res
            .result
            .rows
            .iter()
            .map(|r| {
                let mut o = serde_json::Map::new();
                for (i, k) in keys.iter().map(|(k, _)| *k).chain(["count"]).enumerate() {
                    o.insert(k.into(), r.get(i).cloned().unwrap_or(Value::Null));
                }
                Value::Object(o)
            })
            .collect();
        out[name] = rows.into();
    }
    Ok(())
}

pub(crate) fn read_routes() -> OpenApiRouter<AppState> {
    OpenApiRouter::new().routes(routes!(show))
}

#[utoipa::path(
    get,
    path = "/entities/{kind}/{value}",
    tag = "entities",
    operation_id = "entities_show",
    params(
        ("kind" = String, Path, description = "One of `host`, `user`, `ip`, `session` and `agent`"),
        ("value" = String, Path, description = "The host name, user, address, session id or AI agent id (`claude:alice@web01`)")
    ),
    responses((status = "2XX", description = "Success", body = serde_json::Value), (status = "4XX", description = "Refused, with {\"error\": \"...\"}", body = crate::openapi::ErrorBody))
)]
async fn show(
    State(s): State<AppState>,
    Path((kind, value)): Path<(String, String)>,
) -> ApiResult<Value> {
    let Some((kind, value)) = parse(&format!("{kind}:{value}")) else {
        return Err(ApiError(
            StatusCode::BAD_REQUEST,
            format!(
                "an entity is one of {} and a value of 1 to 256 characters (for an agent, \
                 1 to 128 letters, digits and -_.:@/)",
                KINDS.join(", ")
            ),
        ));
    };
    let facts = Entities::from_state(&s).facts(&kind, &value, &[], Utc::now());
    let mut out = serde_json::to_value(&facts).expect("facts serialize");
    match activity(&s.engine, &kind, &value).await {
        Ok(a) => out["activity"] = a,
        Err(e) => out["activity_error"] = json!(e),
    }
    Ok(Json(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert(id: &str, entity: &str, rule: &str, minutes_ago: i64) -> soc_detect::HistoryEntry {
        soc_detect::HistoryEntry {
            alert: soc_notify::Alert {
                id: id.into(),
                rule_id: rule.into(),
                rule_name: rule.into(),
                severity: Severity::High,
                fired_at: Utc::now() - Duration::minutes(minutes_ago),
                entity: Some(entity.into()),
                row_count: 1,
                ..Default::default()
            },
            deliveries: Vec::new(),
        }
    }

    /// The brief names the importance, intel, other alerts and open cases,
    /// leaves out owners and the alert itself, and skips sessions.
    #[test]
    fn briefs_carry_entity_facts_without_owners() {
        let lists = ListStore::open(None, Vec::new()).unwrap();
        let (cols, rows) = soc_lists::parse_csv(
            "host,importance,owner,role\nweb01,critical,Alice Wong,payments\n",
        )
        .unwrap();
        lists.put("assets", "", cols, rows, None).unwrap();
        let cfg = soc_intel::IntelConfig {
            feeds: vec![soc_intel::FeedConfig {
                name: "c2".into(),
                url: None,
                path: Some("/x".into()),
                format: soc_intel::Format::Plain,
                kind: None,
                column: None,
                key_env: None,
                key_header: "Authorization".into(),
                body: None,
                refresh_secs: 3600,
                expire_after_days: 7,
                description: None,
                max_indicators: 10,
                enabled: true,
                to_ids_only: true,
            }],
            ..Default::default()
        };
        let intel = IntelStore::in_memory(&cfg);
        intel
            .update(
                "c2",
                Ok(soc_intel::parse::plain("198.51.100.7\n", None)),
                Utc::now(),
                None,
            )
            .unwrap();
        let history = AlertHistory::in_memory();
        history
            .append(&alert("now", "host:web01", "Brute force", 0))
            .unwrap();
        history
            .append(&alert("before", "host:web01", "Port scan", 30))
            .unwrap();
        history
            .append(&alert("old", "HOST:web01", "Old rule", 60 * 24 * 9))
            .unwrap();
        history
            .append(&alert("other", "host:db01", "Port scan", 60))
            .unwrap();
        let cases = CaseService::in_memory(history.clone());
        let recent = history.recent(100, None).unwrap();
        let opts = soc_cases::grouping::GroupOptions::default();
        for e in recent
            .iter()
            .filter(|e| e.alert.id == "before" || e.alert.id == "now")
        {
            cases.group_alert(e, &recent, &opts, Utc::now()).unwrap();
        }
        let e = Entities::new(
            lists,
            intel,
            history,
            cases,
            Arc::new(Directory::in_memory()),
        );

        let f = e.facts("host", "web01", &[], Utc::now());
        assert_eq!(
            f.inventory.as_ref().unwrap().owner.as_deref(),
            Some("Alice Wong")
        );
        assert_eq!((f.alerts_24h, f.alerts_7d, f.alerts.len()), (2, 2, 3));
        assert_eq!(f.alerts[0].id, "now");
        assert_eq!(f.open_cases, 1);
        assert!(!f.alerts_limited);
        // The case being investigated is not listed as an open case of its own entity.
        let own = f.cases[0].id.clone();
        let f = e.facts("host", "web01", &[own], Utc::now());
        assert_eq!((f.open_cases, f.cases.len()), (0, 0));

        let text = e
            .brief_text(
                Some("host:web01"),
                &[
                    "session:abc".into(),
                    "ip:198.51.100.7".into(),
                    "host:WEB01".into(),
                ],
                &["now".into()],
                Utc::now(),
            )
            .unwrap();
        assert!(
            text.contains("- host:web01: critical asset in the inventory (role payments)"),
            "{text}"
        );
        assert!(
            text.contains(
                "1 other alert(s) about it in the last 7 days (1 in 24 hours; rules: Port scan)"
            ),
            "{text}"
        );
        assert!(text.contains("1 open case(s): P2 "), "{text}");
        assert!(
            text.contains("- ip:198.51.100.7: listed by threat intel: 198.51.100.7 in feed c2"),
            "{text}"
        );
        assert!(!text.contains("Alice"), "owners stay out of AI briefs");
        assert!(!text.contains("session"));
        assert_eq!(text.matches("- host:").count(), 1);

        let mut brief = soc_investigate::Brief::default();
        e.add_to_brief(&mut brief, Some("user:nobody"), &[], Utc::now());
        assert!(brief.text.contains("user:nobody: not in the inventory"));
        assert_eq!(brief.from_logs.len(), 1);
    }

    fn with_agents(csv: &str) -> Entities {
        let lists = ListStore::in_memory();
        let (cols, rows) = soc_lists::parse_csv(csv).unwrap();
        lists.put("agents", "", cols, rows, None).unwrap();
        let history = AlertHistory::in_memory();
        let seen = Directory::in_memory();
        for (id, declared) in [("reviewer", true), ("codex:bob@web02", false)] {
            seen.saw(
                id,
                soc_lists::agents::AgentKind::CodingCli,
                declared,
                "2026-12-09T08:00:00Z".parse().unwrap(),
                soc_agentmon::Sighting {
                    host: Some("web02"),
                    user: Some("bob"),
                    start: true,
                    ..Default::default()
                },
            );
        }
        Entities::new(
            lists,
            IntelStore::in_memory(&Default::default()),
            history.clone(),
            CaseService::in_memory(history),
            Arc::new(seen),
        )
    }

    #[test]
    fn agents_have_their_row_and_where_they_were_seen() {
        let e = with_agents(
            "agent,kind,owner,importance,programs,allowed_tools\n\
             reviewer,coding_cli,Alice Wong,high,claude,search_*\n",
        );
        let facts = |id: &str| e.facts("agent", id, &[], Utc::now());
        let f = facts("reviewer");
        let a = f.agent.as_ref().unwrap();
        assert!(a.declared);
        let d = a.decl.as_ref().unwrap();
        assert_eq!(d.owner.as_deref(), Some("Alice Wong"));
        assert_eq!(d.allowed_tools, ["search_*"]);
        assert_eq!(a.seen.as_ref().unwrap().starts, 1);
        assert_eq!(f.inventory.unwrap().kind, "agent");

        let f = facts("codex:bob@web02");
        let a = f.agent.as_ref().unwrap();
        assert!(!a.declared && a.decl.is_none() && f.inventory.is_none());
        assert!(a.seen.as_ref().unwrap().hosts.contains("web02"));

        let v = serde_json::to_value(facts("nobody")).unwrap();
        assert_eq!(v["agent"], json!({"declared": false}));
        // Other kinds have no such part.
        let v = serde_json::to_value(e.facts("host", "web02", &[], Utc::now())).unwrap();
        assert!(v.get("agent").is_none());
    }

    #[test]
    fn briefs_say_what_an_agent_may_do() {
        let hosts: Vec<String> = (0..14).map(|i| format!("h{i}.example")).collect();
        let e = with_agents(&format!(
            "agent,kind,owner,importance,programs,users,identities,allowed_tools,allowed_egress,read_only\n\
             reviewer,coding_cli,Alice Wong,high,claude,awong,key-7,search_*;get_case,{},yes\n",
            hosts.join(";")
        ));
        let line = |id: &str| {
            e.brief_text(Some(id), &["session:abc".into()], &[], Utc::now())
                .unwrap()
        };
        let t = line("agent:reviewer");
        assert!(
            t.contains(
                "- agent:reviewer: declared AI agent (kind coding_cli, importance high); \
                 allowed tools: search_*, get_case; allowed egress: h0.example, "
            ),
            "{t}"
        );
        assert!(
            t.contains("h9.example (+4 more); no model providers list; read-only"),
            "{t}"
        );
        for private in ["Alice", "awong", "key-7", "session"] {
            assert!(!t.contains(private), "{private} in {t}");
        }
        let t = line("agent:codex:bob@web02");
        assert!(
            t.contains(
                "undeclared AI agent (kind coding_cli): not in the agents list, \
                 seen on 1 host(s) since 2026-12-09"
            ),
            "{t}"
        );
        assert!(line("agent:nobody").contains("not seen in events"));

        // Long lists stay short.
        let long: Vec<String> = (0..50).map(|i| format!("{i}{}", "x".repeat(200))).collect();
        let f = AgentFacts {
            declared: true,
            decl: Some(AgentDecl {
                allowed_tools: long.clone(),
                allowed_egress: long.clone(),
                model_providers: long,
                ..Default::default()
            }),
            seen: None,
        };
        assert!(f.brief().chars().count() <= 600, "{}", f.brief());
        assert!(f.brief().contains("(+49 more)"));
    }

    #[test]
    fn entities_are_parsed() {
        assert_eq!(
            parse(" Host : web01 "),
            Some(("host".into(), "web01".into()))
        );
        assert_eq!(parse("domain:x"), None);
        // An agent's id keeps its own colons, `@` and `/`.
        let agent = |v: &str| Some(("agent".to_string(), v.to_string()));
        assert_eq!(
            parse("agent:claude:alice@web01"),
            agent("claude:alice@web01")
        );
        assert_eq!(parse("agent:MCP:Bot"), agent("mcp:bot"));
        assert_eq!(parse("agent:ci/reviewer"), agent("ci/reviewer"));
        assert_eq!(parse(&format!("agent:{}", "a".repeat(129))), None);
        for bad in ["agent:", "agent:a b", "agent:x' OR 1=1", "agent:代理"] {
            assert_eq!(parse(bad), None, "{bad}");
        }
        assert_eq!(parse("host:"), None);
        assert_eq!(parse(&format!("user:{}", "a".repeat(300))), None);
    }
}
