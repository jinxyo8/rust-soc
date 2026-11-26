//! GCP Cloud Audit Logs and Cloud Armor parsers (Cloud Logging LogEntry JSON,
//! as exported to Cloud Storage or Pub/Sub).

use serde_json::Value;
use soc_schema::{Event, ocsf};

use super::{ParseError, Parser, int_at, parse_json, str_at, time_from, unmapped};

fn entry_time(v: &Value) -> Result<chrono::DateTime<chrono::Utc>, ParseError> {
    v.get("timestamp")
        .or_else(|| v.get("receiveTimestamp"))
        .and_then(time_from)
        .ok_or_else(|| ParseError::new("LogEntry without timestamp"))
}

fn severity(v: &Value) -> i32 {
    match str_at(v, "severity").as_deref() {
        Some("EMERGENCY") => ocsf::severity::FATAL,
        Some("ALERT" | "CRITICAL") => ocsf::severity::CRITICAL,
        Some("ERROR") => ocsf::severity::HIGH,
        Some("WARNING") => ocsf::severity::MEDIUM,
        Some("NOTICE") => ocsf::severity::LOW,
        _ => ocsf::severity::INFORMATIONAL,
    }
}

/// Cloud Audit Logs (`protoPayload` of type AuditLog), mapped to API Activity.
pub struct GcpAuditParser;

impl Parser for GcpAuditParser {
    fn source_type(&self) -> &'static str {
        "gcp:audit"
    }

    fn parse(&self, source_name: &str, record: &str) -> Result<Vec<Event>, ParseError> {
        let v = parse_json(record)?;
        let time = entry_time(&v)?;
        let method = str_at(&v, "protoPayload.methodName")
            .ok_or_else(|| ParseError::new("audit entry without protoPayload.methodName"))?;
        // "google.iam.admin.v1.CreateServiceAccountKey" -> "CreateServiceAccountKey"
        let short = method.rsplit('.').next().unwrap_or(&method).to_string();
        let mut e = Event::new(time, source_name, self.source_type()).with_class(
            ocsf::class::API_ACTIVITY,
            ocsf::activity::api_operation(&short),
        );
        e.severity_id = severity(&v);
        e.product_name = Some("Cloud Audit Logs".into());
        e.product_vendor_name = Some("Google".into());
        e.cloud_provider = Some("GCP".into());
        e.api_operation = Some(method);
        e.api_service_name = str_at(&v, "protoPayload.serviceName");
        e.actor_user_name = str_at(&v, "protoPayload.authenticationInfo.principalEmail");
        e.actor_user_uid = str_at(&v, "protoPayload.authenticationInfo.principalSubject")
            .or_else(|| e.actor_user_name.clone());
        e.src_endpoint_ip = str_at(&v, "protoPayload.requestMetadata.callerIp");
        e.http_request_user_agent =
            str_at(&v, "protoPayload.requestMetadata.callerSuppliedUserAgent");
        e.cloud_account_uid = str_at(&v, "resource.labels.project_id");
        e.cloud_region =
            str_at(&v, "resource.labels.location").or_else(|| str_at(&v, "resource.labels.region"));
        let code = int_at(&v, "protoPayload.status.code").unwrap_or(0);
        e.status = Some(if code == 0 { "Success" } else { "Failure" }.into());
        e.message = Some(format!(
            "{} {} by {}",
            e.api_service_name.as_deref().unwrap_or("?"),
            short,
            e.actor_user_name.as_deref().unwrap_or("?")
        ));
        e.unmapped = unmapped(
            &v,
            &[
                "logName",
                "insertId",
                "resource.type",
                "protoPayload.resourceName",
                "protoPayload.status",
            ],
        );
        e.raw_data = Some(record.to_string());
        Ok(vec![e])
    }
}

/// Cloud Armor request logs (HTTP(S) load balancer entries with
/// `jsonPayload.enforcedSecurityPolicy`), mapped to HTTP Activity.
pub struct GcpCloudArmorParser;

impl Parser for GcpCloudArmorParser {
    fn source_type(&self) -> &'static str {
        "gcp:cloud_armor"
    }

    fn parse(&self, source_name: &str, record: &str) -> Result<Vec<Event>, ParseError> {
        let v = parse_json(record)?;
        let time = entry_time(&v)?;
        let method = str_at(&v, "httpRequest.requestMethod").unwrap_or_default();
        let mut e = Event::new(time, source_name, self.source_type()).with_class(
            ocsf::class::HTTP_ACTIVITY,
            ocsf::activity::http_method(&method),
        );
        e.product_name = Some("Cloud Armor".into());
        e.product_vendor_name = Some("Google".into());
        e.cloud_provider = Some("GCP".into());
        let outcome = str_at(&v, "jsonPayload.enforcedSecurityPolicy.outcome").unwrap_or_default();
        let denied = outcome == "DENY";
        e.action = Some(if denied { "Denied" } else { "Allowed" }.into());
        e.severity_id = if denied {
            ocsf::severity::MEDIUM
        } else {
            ocsf::severity::INFORMATIONAL
        };
        e.http_request_method = (!method.is_empty()).then_some(method);
        e.http_request_url = str_at(&v, "httpRequest.requestUrl");
        e.http_request_user_agent = str_at(&v, "httpRequest.userAgent");
        e.http_response_code = int_at(&v, "httpRequest.status").map(|c| c as i32);
        e.src_endpoint_ip = str_at(&v, "httpRequest.remoteIp");
        e.dst_endpoint_ip = str_at(&v, "httpRequest.serverIp");
        e.cloud_account_uid = str_at(&v, "resource.labels.project_id");
        e.message = Some(format!(
            "Cloud Armor {} {} {}",
            if outcome.is_empty() { "-" } else { &outcome },
            e.http_request_method.as_deref().unwrap_or("-"),
            e.http_request_url.as_deref().unwrap_or("-")
        ));
        e.unmapped = unmapped(
            &v,
            &[
                "jsonPayload.enforcedSecurityPolicy.name",
                "jsonPayload.enforcedSecurityPolicy.configuredAction",
                "jsonPayload.enforcedSecurityPolicy.priority",
                "jsonPayload.enforcedSecurityPolicy.preconfiguredExprIds",
                "jsonPayload.statusDetails",
                "resource.labels.backend_service_name",
            ],
        );
        e.raw_data = Some(record.to_string());
        Ok(vec![e])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AUDIT: &str = include_str!("../../testdata/gcp_audit.jsonl");
    const ARMOR: &str = include_str!("../../testdata/gcp_cloud_armor.jsonl");

    #[test]
    fn audit_entry() {
        let line = AUDIT.lines().next().unwrap();
        let e = &GcpAuditParser.parse("gcp", line).unwrap()[0];
        assert_eq!(
            e.api_operation.as_deref(),
            Some("google.iam.admin.v1.CreateServiceAccountKey")
        );
        assert_eq!(e.activity_id, ocsf::activity::CREATE);
        assert_eq!(e.actor_user_name.as_deref(), Some("ops@example.com"));
        assert_eq!(e.cloud_account_uid.as_deref(), Some("my-project"));
        assert_eq!(e.status.as_deref(), Some("Success"));
        assert_eq!(e.severity_id, ocsf::severity::LOW);
    }

    #[test]
    fn armor_entries() {
        let mut lines = ARMOR.lines();
        let deny = &GcpCloudArmorParser
            .parse("armor", lines.next().unwrap())
            .unwrap()[0];
        assert_eq!(deny.action.as_deref(), Some("Denied"));
        assert_eq!(deny.http_response_code, Some(403));
        assert_eq!(deny.src_endpoint_ip.as_deref(), Some("203.0.113.50"));
        let allow = &GcpCloudArmorParser
            .parse("armor", lines.next().unwrap())
            .unwrap()[0];
        assert_eq!(allow.action.as_deref(), Some("Allowed"));
    }
}
