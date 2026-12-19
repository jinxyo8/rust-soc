//! MITRE ATT&CK coverage (ADR 0036).
//!
//! | Method | Path | Purpose |
//! |---|---|---|
//! | GET | `/coverage?days=30` | Per technique: its rules, their log sources, alerts and true positives in the window, and a level (covered, blind, none) |
//! | GET | `/coverage/navigator?days=30` | The same as an ATT&CK Navigator layer (scores 2, 1, 0) to download |
//!
//! A technique is **covered** when an enabled rule names it and that
//! rule's log source sent events in the last 7 days, **blind** when rules
//! name it but none is like that (switched off, or its source is silent),
//! and **none** without a rule. Alerts and true positives come from the
//! alert history (see `/alerts/volume`); whether a log source is live comes
//! from one grouped query over the last 7 days. A technique an emulation
//! replay ran (`soc-server harness caldera`) shows how many of its steps
//! were detected. Viewers can read both.

use std::collections::{BTreeMap, HashMap};

use axum::extract::{Query, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use chrono::{DateTime, Utc};
use serde::Deserialize;
use soc_attack::{Coverage, CoverageInput, Matrix, RuleFacts, coverage, navigator};
use soc_cases::volume::{RuleInfo, VolumeQuery};
use soc_query::QueryEngine;

use crate::{ApiError, ApiResult, AppState};

/// Days alerts are counted over when the caller does not say.
pub const DEFAULT_DAYS: u32 = 30;
/// A log source is live when it sent an event this many days back.
pub const ACTIVE_DAYS: u32 = 7;

pub(crate) fn read_routes() -> Router<AppState> {
    Router::new()
        .route("/coverage", get(read))
        .route("/coverage/navigator", get(layer))
}

#[derive(Deserialize)]
struct Params {
    days: Option<u32>,
}

async fn read(State(s): State<AppState>, Query(p): Query<Params>) -> ApiResult<Coverage> {
    Ok(Json(build(&s, p.days.unwrap_or(DEFAULT_DAYS)).await?))
}

async fn layer(State(s): State<AppState>, Query(p): Query<Params>) -> Result<Response, ApiError> {
    let c = build(&s, p.days.unwrap_or(DEFAULT_DAYS)).await?;
    let date = c.to.format("%Y-%m-%d");
    let body = navigator::layer(&c, &format!("rust-soc coverage {date}"));
    Ok((
        StatusCode::OK,
        [(
            header::CONTENT_DISPOSITION,
            format!("attachment; filename=\"rust-soc-attack-coverage-{date}.json\""),
        )],
        Json(body),
    )
        .into_response())
}

async fn build(s: &AppState, days: u32) -> Result<Coverage, ApiError> {
    let q = VolumeQuery::new(days, "UTC")?;
    let now = Utc::now();
    let views = s.alerts.list();
    let infos: Vec<RuleInfo> = views
        .iter()
        .map(|v| RuleInfo {
            id: v.rule.id.clone(),
            name: v.rule.name.clone(),
            severity: v.rule.severity,
            enabled: v.rule.enabled,
            created: v.rule.created,
        })
        .collect();
    let volume = s.cases.volume(&q, &infos, now)?;
    let counts: HashMap<&str, (usize, usize)> = volume
        .rules
        .iter()
        .map(|r| {
            (
                r.rule_id.as_str(),
                (r.counts.alerts, r.counts.true_positive),
            )
        })
        .collect();
    let last_seen = last_seen(&s.engine, ACTIVE_DAYS).await?;
    let rules = views
        .iter()
        .map(|v| {
            let (alerts, true_positives) =
                counts.get(v.rule.id.as_str()).copied().unwrap_or((0, 0));
            RuleFacts {
                id: v.rule.id.clone(),
                name: v.rule.name.clone(),
                enabled: v.rule.enabled,
                origin: v.rule.origin.clone(),
                attack: v.rule.attack.clone(),
                source_types: v.rule.source_types.clone(),
                alerts,
                true_positives,
            }
        })
        .collect();
    Ok(coverage(CoverageInput {
        matrix: Matrix::bundled(),
        rules,
        last_seen,
        now,
        days,
        from: volume.from,
        active_days: ACTIVE_DAYS,
        replays: s
            .coverage_replays
            .as_deref()
            .map(soc_attack::replays::read)
            .unwrap_or_default(),
    }))
}

/// The newest `received_time` of each `source_type` in the last `days`
/// days: one checked query.
pub async fn last_seen(
    engine: &QueryEngine,
    days: u32,
) -> Result<BTreeMap<String, DateTime<Utc>>, ApiError> {
    let sql = format!(
        "SELECT source_type, max(received_time) AS last FROM events \
         WHERE \"time\" > now() - INTERVAL '{} days' GROUP BY source_type",
        days + 1
    );
    let out = engine.run(&sql).await?;
    if out.result.truncated {
        return Err(ApiError(
            StatusCode::BAD_GATEWAY,
            "too many log source types to check coverage".into(),
        ));
    }
    let mut seen = BTreeMap::new();
    for row in &out.result.rows {
        let (Some(st), Some(t)) = (row.first().and_then(|v| v.as_str()), row.get(1)) else {
            continue;
        };
        let t = match t {
            serde_json::Value::String(s) => s.parse::<DateTime<Utc>>().ok(),
            serde_json::Value::Number(n) => {
                n.as_i64().and_then(DateTime::<Utc>::from_timestamp_millis)
            }
            _ => None,
        };
        if let Some(t) = t {
            seen.insert(st.to_string(), t);
        }
    }
    Ok(seen)
}
