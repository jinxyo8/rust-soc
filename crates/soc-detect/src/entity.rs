//! What an alert is about: the agent, host, session, user or source address
//! in its rows (ADR 0031, ADR 0047).
//!
//! A single-event rule raises one alert per entity in a run, and automatic
//! cases group alerts by the same entity (ADR 0021), so both use the order
//! here: an AI agent first, since a rule that names one is about what that
//! agent did, wherever it ran; then the host, because accounts such as
//! `root` or `www-data` exist on every server; then the session, the user
//! and the source address.

use serde_json::Value;
use soc_notify::Alert;

/// The kinds of entity, each with the columns that name it, most specific
/// first. Column names are compared without case.
pub const KINDS: &[(&str, &[&str])] = &[
    ("agent", &["agent_id"]),
    (
        "host",
        &["device_hostname", "computername", "hostname", "host"],
    ),
    ("session", &["session_id", "sessionid"]),
    (
        "user",
        &[
            "actor_user_name",
            "user",
            "username",
            "user_name",
            "targetusername",
        ],
    ),
    (
        "ip",
        &["src_endpoint_ip", "src_ip", "c-ip", "clientip", "source_ip"],
    ),
];

/// A cell as entity text, or `None` when it names nothing (empty, `-`, `?`,
/// null, an object).
pub fn value_text(v: Option<&Value>) -> Option<String> {
    let v = match v? {
        Value::String(s) => s.trim().to_string(),
        Value::Number(n) => n.to_string(),
        Value::Bool(b) => b.to_string(),
        _ => return None,
    };
    (!v.is_empty() && v != "-" && v != "?").then_some(v)
}

/// The columns of a result, lower-cased once for lookups.
pub fn lower(columns: &[String]) -> Vec<String> {
    columns.iter().map(|c| c.to_ascii_lowercase()).collect()
}

/// The entity of one row, as `kind:value`, from the first kind (in
/// [`KINDS`] order) whose column the row fills.
pub fn of_row(cols: &[String], row: &[Value]) -> Option<String> {
    for (kind, names) in KINDS {
        if let Some(v) = kind_value(cols, row, names) {
            return Some(format!("{kind}:{v}"));
        }
    }
    None
}

fn kind_value(cols: &[String], row: &[Value], names: &[&str]) -> Option<String> {
    names.iter().find_map(|name| {
        let i = cols.iter().position(|c| c == name)?;
        value_text(row.get(i))
    })
}

/// The columns of one kind, or `None` for a name that is not a kind.
pub fn kind_columns(kind: &str) -> Option<&'static [&'static str]> {
    KINDS
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(kind))
        .map(|(_, c)| *c)
}

/// The group of one row for a rule that names its own `group_by`: each
/// entry is a kind (`host`, `session`, `user`, `ip`) or a result column.
/// With one kind the group reads `kind:value`, like an automatic one, so
/// cases group it; otherwise `name=value` pairs joined by `, `. `None` when
/// the row fills none of them.
pub fn of_row_by(cols: &[String], row: &[Value], group_by: &[String]) -> Option<String> {
    let mut parts = Vec::new();
    for g in group_by {
        let v = match kind_columns(g) {
            Some(names) => kind_value(cols, row, names),
            None => {
                let g = g.to_ascii_lowercase();
                cols.iter()
                    .position(|c| *c == g)
                    .and_then(|i| value_text(row.get(i)))
            }
        };
        if let Some(v) = v {
            parts.push((g.as_str(), v));
        }
    }
    match parts.as_slice() {
        [] => None,
        [(g, v)] if kind_columns(g).is_some() => Some(format!("{}:{v}", g.to_ascii_lowercase())),
        _ => Some(
            parts
                .iter()
                .map(|(g, v)| format!("{g}={v}"))
                .collect::<Vec<_>>()
                .join(", "),
        ),
    }
}

/// The entity of a correlation group: `kind:value` when it is grouped by
/// one column that names a kind (`ComputerName` is a host), else
/// `column=value` pairs. `None` for a correlation grouped by nothing.
pub fn of_group(names: &[String], values: &[Option<String>]) -> Option<String> {
    let parts: Vec<(&String, &str)> = names
        .iter()
        .zip(values)
        .filter_map(|(n, v)| Some((n, v.as_deref()?)).filter(|(_, v)| !v.trim().is_empty()))
        .collect();
    match parts.as_slice() {
        [] => None,
        [(n, v)] => {
            let lower = n.to_ascii_lowercase();
            match KINDS
                .iter()
                .find(|(_, cols)| cols.contains(&lower.as_str()))
            {
                Some((kind, _)) => Some(format!("{kind}:{v}")),
                None => Some(format!("{n}={v}")),
            }
        }
        _ => Some(
            parts
                .iter()
                .map(|(n, v)| format!("{n}={v}"))
                .collect::<Vec<_>>()
                .join(", "),
        ),
    }
}

/// Checks a rule's `group_by`: at most 8 entries, each a kind or a column
/// name (letters, digits, `_`, `-`, `.`).
pub fn check_group_by(g: &[String]) -> Result<(), String> {
    if g.len() > 8 {
        return Err("group_by takes at most 8 entries".into());
    }
    for name in g {
        let ok = !name.is_empty()
            && name.len() <= 64
            && name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'));
        if !ok {
            return Err(format!(
                "group_by entry `{name}` is not a kind (host, session, user, ip) or a column name"
            ));
        }
    }
    Ok(())
}

/// What an alert is about, as `kind:value`, for grouping into cases: its
/// [`Alert::entity`] when that names a kind, else the first row that
/// names one. A summary of many entities (and a digest) is about none.
pub fn subject(a: &Alert) -> Option<String> {
    if a.summary_of.is_some() || !a.digest_of.is_empty() {
        return None;
    }
    if let Some(e) = &a.entity
        && let Some((kind, v)) = e.split_once(':')
        && kind_columns(kind).is_some()
        && !v.is_empty()
        && !e.contains(", ")
    {
        return Some(e.clone());
    }
    let cols = lower(&a.columns);
    a.rows.iter().find_map(|row| of_row(&cols, row))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cols(c: &[&str]) -> Vec<String> {
        lower(&c.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn host_comes_before_user_and_ip() {
        let c = cols(&["actor_user_name", "device_hostname", "src_endpoint_ip"]);
        assert_eq!(
            of_row(&c, &[json!("root"), json!("web01"), json!("10.0.0.1")]).as_deref(),
            Some("host:web01")
        );
        assert_eq!(
            of_row(&c, &[json!("root"), json!(""), json!("10.0.0.1")]).as_deref(),
            Some("user:root")
        );
        assert_eq!(
            of_row(&c, &[json!(null), json!("-"), json!("10.0.0.1")]).as_deref(),
            Some("ip:10.0.0.1")
        );
        assert_eq!(of_row(&c, &[json!(null), json!("?"), json!(null)]), None);
    }

    #[test]
    fn named_groups_use_kinds_or_columns() {
        let c = cols(&["Device_Hostname", "actor_user_name", "api_operation"]);
        let row = [json!("web01"), json!("bob"), json!("DeleteBucket")];
        let by = |g: &[&str]| {
            of_row_by(
                &c,
                &row,
                &g.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            )
        };
        assert_eq!(by(&["user"]).as_deref(), Some("user:bob"));
        assert_eq!(by(&["USER"]).as_deref(), Some("user:bob"));
        assert_eq!(
            by(&["host", "api_operation"]).as_deref(),
            Some("host=web01, api_operation=DeleteBucket")
        );
        assert_eq!(
            by(&["api_operation"]).as_deref(),
            Some("api_operation=DeleteBucket")
        );
        assert_eq!(by(&["ip"]), None);
    }

    #[test]
    fn correlation_groups_name_their_kind() {
        let n = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            of_group(&n(&["ComputerName"]), &[Some("web01".into())]).as_deref(),
            Some("host:web01")
        );
        assert_eq!(
            of_group(&n(&["session_id", "x"]), &[Some("s1".into()), None]).as_deref(),
            Some("session:s1")
        );
        assert_eq!(
            of_group(&n(&["a", "b"]), &[Some("1".into()), Some("2".into())]).as_deref(),
            Some("a=1, b=2")
        );
        assert_eq!(of_group(&[], &[]), None);
        assert!(check_group_by(&n(&["host", "api_operation"])).is_ok());
        assert!(check_group_by(&n(&["a b"])).is_err());
    }

    #[test]
    fn subject_prefers_the_alert_entity_and_skips_summaries() {
        let mut a = Alert {
            columns: vec!["device_hostname".into(), "actor_user_name".into()],
            rows: vec![vec![json!("web01"), json!("bob")]],
            ..Default::default()
        };
        assert_eq!(subject(&a).as_deref(), Some("host:web01"));
        a.entity = Some("user:bob".into());
        assert_eq!(subject(&a).as_deref(), Some("user:bob"));
        a.entity = Some("host=web01, api_operation=x".into());
        assert_eq!(
            subject(&a).as_deref(),
            Some("host:web01"),
            "pairs fall back to rows"
        );
        a.summary_of = Some(60);
        assert_eq!(subject(&a), None);
    }
}
