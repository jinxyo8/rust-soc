//! Microsoft 365 unified audit log records, as returned by the Office 365
//! Management Activity API (one JSON object per record).
//!
//! - Entra ID sign-ins (`UserLoggedIn`, `UserLoginFailed`) map to OCSF
//!   Authentication, with `status` Success or Failure.
//! - Everything else (Exchange, SharePoint, OneDrive, Teams, admin actions)
//!   maps to API Activity, with the operation in `api_operation` and the
//!   workload in `api_service_name`.
//!
//! The event id is derived from the record's own `Id`, so a record read twice
//! (an overlapping listing, a retry) produces the same id.

use chrono::{DateTime, NaiveDateTime, Utc};
use serde_json::Value;
use soc_schema::{Event, ocsf};

use super::{ParseError, Parser, parse_json, str_at, unmapped};

pub struct M365AuditParser;

/// `CreationTime` is UTC without a zone (`2026-11-26T08:15:02`); accept RFC 3339 too.
fn creation_time(v: &Value) -> Result<DateTime<Utc>, ParseError> {
    let s =
        str_at(v, "CreationTime").ok_or_else(|| ParseError::new("record without CreationTime"))?;
    DateTime::parse_from_rfc3339(&s)
        .map(|d| d.with_timezone(&Utc))
        .or_else(|_| NaiveDateTime::parse_from_str(&s, "%Y-%m-%dT%H:%M:%S%.f").map(|n| n.and_utc()))
        .map_err(|_| ParseError::new(format!("bad CreationTime {s:?}")))
}

/// Strips a port: `1.2.3.4:5678` → `1.2.3.4`, `[2001:db8::1]:443` → `2001:db8::1`.
fn clean_ip(raw: &str) -> Option<String> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
        return rest.split(']').next().map(str::to_string);
    }
    match s.matches(':').count() {
        1 => s.split(':').next().map(str::to_string),
        _ => Some(s.to_string()),
    }
}

/// Value of `{"Name": name, "Value": ...}` in a list such as `ExtendedProperties`.
fn named(v: &Value, list: &str, name: &str) -> Option<String> {
    v.get(list)?
        .as_array()?
        .iter()
        .find(|p| p.get("Name").and_then(Value::as_str) == Some(name))
        .and_then(|p| p.get("Value"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// Success, Failure, or unknown, across the spellings workloads use.
fn outcome(v: &Value) -> Option<bool> {
    match str_at(v, "ResultStatus")?.to_ascii_lowercase().as_str() {
        "success" | "succeeded" | "true" | "partiallysucceeded" => Some(true),
        "failed" | "failure" | "false" => Some(false),
        _ => None,
    }
}

/// Activity id for an operation: Exchange cmdlets (`New-InboxRule`) by verb,
/// other operations by the shared name heuristic.
fn activity_for(op: &str) -> i32 {
    match op
        .split_once('-')
        .map(|(verb, _)| verb.to_ascii_lowercase())
    {
        Some(v) if v == "new" || v == "add" => ocsf::activity::CREATE,
        Some(v) if v == "get" => ocsf::activity::READ,
        Some(v) if v == "set" || v == "enable" || v == "disable" => ocsf::activity::UPDATE,
        Some(v) if v == "remove" => ocsf::activity::DELETE,
        _ => ocsf::activity::api_operation(op),
    }
}

impl Parser for M365AuditParser {
    fn source_type(&self) -> &'static str {
        "m365:audit"
    }

    fn parse(&self, source_name: &str, record: &str) -> Result<Vec<Event>, ParseError> {
        let v = parse_json(record)?;
        let time = creation_time(&v)?;
        let op =
            str_at(&v, "Operation").ok_or_else(|| ParseError::new("record without Operation"))?;
        let workload = str_at(&v, "Workload").unwrap_or_else(|| "Unknown".into());
        let ok = outcome(&v);

        let sign_in = matches!(op.as_str(), "UserLoggedIn" | "UserLoginFailed");
        let mut e = if sign_in {
            Event::new(time, source_name, self.source_type())
                .with_class(ocsf::class::AUTHENTICATION, ocsf::activity::LOGON)
        } else {
            Event::new(time, source_name, self.source_type())
                .with_class(ocsf::class::API_ACTIVITY, activity_for(&op))
        };
        if let Some(id) = str_at(&v, "Id") {
            e.uid = uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_URL, format!("m365/{id}").as_bytes())
                .to_string();
        }
        let failed = op == "UserLoginFailed" || ok == Some(false);
        e.status = match (failed, ok) {
            (true, _) => Some("Failure".into()),
            (false, Some(true)) => Some("Success".into()),
            _ => None,
        };
        e.severity_id = if failed {
            ocsf::severity::LOW
        } else {
            ocsf::severity::INFORMATIONAL
        };
        e.product_name = Some(format!("Microsoft 365 {workload}"));
        e.product_vendor_name = Some("Microsoft".into());
        e.cloud_provider = Some("M365".into());
        e.cloud_account_uid = str_at(&v, "OrganizationId");
        e.api_operation = Some(op.clone());
        e.api_service_name = Some(workload.clone());
        e.actor_user_name = str_at(&v, "UserId");
        e.actor_user_uid = str_at(&v, "UserKey").or_else(|| e.actor_user_name.clone());
        e.src_endpoint_ip = str_at(&v, "ClientIP")
            .or_else(|| str_at(&v, "ClientIPAddress"))
            .or_else(|| str_at(&v, "ActorIpAddress"))
            .and_then(|ip| clean_ip(&ip));
        e.http_request_user_agent =
            named(&v, "ExtendedProperties", "UserAgent").or_else(|| str_at(&v, "UserAgent"));
        e.message = Some(format!(
            "{workload} {op} by {} from {}{}",
            e.actor_user_name.as_deref().unwrap_or("?"),
            e.src_endpoint_ip.as_deref().unwrap_or("?"),
            match str_at(&v, "LogonError") {
                Some(err) => format!(" (failed: {err})"),
                None if failed => " (failed)".into(),
                None => String::new(),
            }
        ));
        e.unmapped = unmapped(
            &v,
            &[
                "Id",
                "RecordType",
                "UserType",
                "ObjectId",
                "ResultStatus",
                "LogonError",
                "ErrorNumber",
                "ApplicationId",
                "Parameters",
                "ModifiedProperties",
                "ExtendedProperties",
                "Target",
                "SiteUrl",
                "SourceFileName",
                "OrganizationName",
                "ExternalAccess",
            ],
        );
        e.raw_data = Some(record.to_string());
        Ok(vec![e])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = include_str!("../../testdata/m365_audit.jsonl");

    fn nth(i: usize) -> Event {
        M365AuditParser
            .parse("m365", SAMPLE.lines().nth(i).unwrap())
            .unwrap()
            .remove(0)
    }

    #[test]
    fn successful_sign_in() {
        let e = nth(0);
        assert_eq!(e.class_uid, ocsf::class::AUTHENTICATION);
        assert_eq!(e.activity_id, ocsf::activity::LOGON);
        assert_eq!(e.status.as_deref(), Some("Success"));
        assert_eq!(e.actor_user_name.as_deref(), Some("alice@example.com"));
        assert_eq!(e.src_endpoint_ip.as_deref(), Some("203.0.113.7"));
        assert_eq!(
            e.http_request_user_agent.as_deref(),
            Some("Mozilla/5.0 (Windows NT 10.0; Win64; x64)")
        );
        assert_eq!(e.time.to_rfc3339(), "2026-11-26T08:15:02+00:00");
        assert_eq!(
            e.cloud_account_uid.as_deref(),
            Some("7d2f6a4e-0000-4c1b-9a1e-5f3e2a1b0c9d")
        );
        assert_eq!(e.severity_id, ocsf::severity::INFORMATIONAL);
    }

    #[test]
    fn failed_sign_in() {
        let e = nth(1);
        assert_eq!(e.class_uid, ocsf::class::AUTHENTICATION);
        assert_eq!(e.status.as_deref(), Some("Failure"));
        assert_eq!(e.severity_id, ocsf::severity::LOW);
        assert!(
            e.message
                .as_deref()
                .unwrap()
                .ends_with("(failed: InvalidUserNameOrPassword)")
        );
        assert_eq!(e.unmapped.unwrap()["ErrorNumber"], "50126");
    }

    #[test]
    fn exchange_inbox_rule_keeps_parameters() {
        let e = nth(2);
        assert_eq!(e.class_uid, ocsf::class::API_ACTIVITY);
        assert_eq!(e.activity_id, ocsf::activity::CREATE);
        assert_eq!(e.api_operation.as_deref(), Some("New-InboxRule"));
        assert_eq!(e.api_service_name.as_deref(), Some("Exchange"));
        assert_eq!(e.src_endpoint_ip.as_deref(), Some("198.51.100.20"));
        assert_eq!(e.status.as_deref(), Some("Success"));
        // Forwarding targets stay searchable for detections.
        let u = e.unmapped.unwrap();
        assert!(u.to_string().contains("outside@mail.example.net"), "{u}");
    }

    #[test]
    fn sharepoint_download_with_ipv6_and_no_status() {
        let e = nth(3);
        assert_eq!(e.api_operation.as_deref(), Some("FileDownloaded"));
        assert_eq!(e.src_endpoint_ip.as_deref(), Some("2001:db8::5"));
        assert_eq!(
            e.http_request_user_agent.as_deref(),
            Some("Microsoft SkyDriveSync 24.201")
        );
        assert_eq!(e.status, None);
    }

    #[test]
    fn ids_are_stable() {
        assert_eq!(nth(0).uid, nth(0).uid);
        assert_ne!(nth(0).uid, nth(1).uid);
    }

    #[test]
    fn ip_cleanup() {
        assert_eq!(clean_ip("1.2.3.4:5678").as_deref(), Some("1.2.3.4"));
        assert_eq!(
            clean_ip("[2001:db8::1]:443").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(clean_ip("2001:db8::1").as_deref(), Some("2001:db8::1"));
        assert_eq!(clean_ip(" "), None);
    }

    #[test]
    fn rejects_records_without_time_or_operation() {
        assert!(M365AuditParser.parse("m", r#"{"Operation":"X"}"#).is_err());
        assert!(
            M365AuditParser
                .parse("m", r#"{"CreationTime":"2026-11-26T08:15:02"}"#)
                .is_err()
        );
        assert!(
            M365AuditParser
                .parse("m", r#"{"CreationTime":"yesterday","Operation":"X"}"#)
                .is_err()
        );
    }
}
