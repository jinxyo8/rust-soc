//! AWS CloudTrail and AWS WAF parsers.

use serde_json::Value;
use soc_schema::{Event, ocsf};

use super::{ParseError, Parsed, Parser, int_at, parse_json, path, str_at, time_from, unmapped};

/// CloudTrail. Accepts one record, or a file object `{"Records": [...]}` as
/// CloudTrail writes it to S3.
pub struct CloudTrailParser;

impl CloudTrailParser {
    fn record(&self, source_name: &str, r: &Value) -> Result<Event, ParseError> {
        let time = r
            .get("eventTime")
            .and_then(time_from)
            .ok_or_else(|| ParseError::new("CloudTrail record without eventTime"))?;
        let op = str_at(r, "eventName").unwrap_or_default();
        let mut e = if op == "ConsoleLogin" {
            Event::new(time, source_name, "aws:cloudtrail")
                .with_class(ocsf::class::AUTHENTICATION, ocsf::activity::LOGON)
        } else {
            Event::new(time, source_name, "aws:cloudtrail").with_class(
                ocsf::class::API_ACTIVITY,
                ocsf::activity::api_operation(&op),
            )
        };
        e.product_name = Some("CloudTrail".into());
        e.product_vendor_name = Some("AWS".into());
        e.cloud_provider = Some("AWS".into());
        e.api_operation = (!op.is_empty()).then_some(op);
        e.api_service_name = str_at(r, "eventSource");
        e.cloud_region = str_at(r, "awsRegion");
        e.cloud_account_uid =
            str_at(r, "recipientAccountId").or_else(|| str_at(r, "userIdentity.accountId"));
        e.src_endpoint_ip = str_at(r, "sourceIPAddress");
        e.http_request_user_agent = str_at(r, "userAgent");
        e.actor_user_uid =
            str_at(r, "userIdentity.arn").or_else(|| str_at(r, "userIdentity.principalId"));
        e.actor_user_name = str_at(r, "userIdentity.userName")
            .or_else(|| str_at(r, "userIdentity.sessionContext.sessionIssuer.userName"))
            .or_else(|| {
                // Assumed roles: ".../role-name/session-name" -> session name.
                e.actor_user_uid
                    .as_deref()
                    .and_then(|arn| arn.rsplit('/').next())
                    .map(str::to_string)
            });
        let failed = str_at(r, "errorCode").is_some()
            || str_at(r, "responseElements.ConsoleLogin").as_deref() == Some("Failure");
        e.status = Some(if failed { "Failure" } else { "Success" }.into());
        e.message = Some(format!(
            "{} {} by {}",
            e.api_service_name.as_deref().unwrap_or("?"),
            e.api_operation.as_deref().unwrap_or("?"),
            e.actor_user_name.as_deref().unwrap_or("?")
        ));
        e.unmapped = unmapped(
            r,
            &[
                "eventID",
                "eventType",
                "errorCode",
                "errorMessage",
                "userIdentity.type",
                "requestParameters",
                "readOnly",
            ],
        );
        e.raw_data = Some(r.to_string());
        Ok(e)
    }
}

impl Parser for CloudTrailParser {
    fn source_type(&self) -> &'static str {
        "aws:cloudtrail"
    }

    fn parse(&self, source_name: &str, record: &str) -> Result<Vec<Event>, ParseError> {
        let v = parse_json(record)?;
        match v.get("Records").and_then(Value::as_array) {
            Some(records) => records
                .iter()
                .map(|r| self.record(source_name, r))
                .collect(),
            None => Ok(vec![self.record(source_name, &v)?]),
        }
    }

    /// A file holds many records: a bad one is set aside on its own.
    fn parse_each(&self, source_name: &str, record: &str) -> Result<Parsed, ParseError> {
        let v = parse_json(record)?;
        let mut out = Parsed::default();
        match v.get("Records").and_then(Value::as_array) {
            Some(records) => {
                for r in records {
                    match self.record(source_name, r) {
                        Ok(e) => out.events.push(e),
                        Err(e) => out.failed.push((e, r.to_string())),
                    }
                }
            }
            None => out.events.push(self.record(source_name, &v)?),
        }
        Ok(out)
    }
}

/// AWS WAF logs, mapped to OCSF HTTP Activity.
pub struct AwsWafParser;

impl Parser for AwsWafParser {
    fn source_type(&self) -> &'static str {
        "aws:waf"
    }

    fn parse(&self, source_name: &str, record: &str) -> Result<Vec<Event>, ParseError> {
        let v = parse_json(record)?;
        let time = v
            .get("timestamp")
            .and_then(time_from)
            .ok_or_else(|| ParseError::new("WAF record without timestamp"))?;
        let method = str_at(&v, "httpRequest.httpMethod").unwrap_or_default();
        let mut e = Event::new(time, source_name, self.source_type()).with_class(
            ocsf::class::HTTP_ACTIVITY,
            ocsf::activity::http_method(&method),
        );
        e.product_name = Some("AWS WAF".into());
        e.product_vendor_name = Some("AWS".into());
        e.cloud_provider = Some("AWS".into());
        let action = str_at(&v, "action").unwrap_or_default();
        let blocked = matches!(action.as_str(), "BLOCK" | "CAPTCHA" | "CHALLENGE");
        e.action = Some(if blocked { "Denied" } else { "Allowed" }.into());
        e.severity_id = if blocked {
            ocsf::severity::MEDIUM
        } else {
            ocsf::severity::INFORMATIONAL
        };
        e.src_endpoint_ip = str_at(&v, "httpRequest.clientIp");
        e.http_request_method = (!method.is_empty()).then_some(method);
        let uri = str_at(&v, "httpRequest.uri");
        let args = str_at(&v, "httpRequest.args");
        e.http_request_url = match (uri, args) {
            (Some(u), Some(a)) => Some(format!("{u}?{a}")),
            (u, _) => u,
        };
        e.http_response_code = int_at(&v, "responseCodeSent").map(|c| c as i32);
        if let Some(headers) = path(&v, "httpRequest.headers").and_then(Value::as_array) {
            for h in headers {
                let name = h.get("name").and_then(Value::as_str).unwrap_or("");
                let value = h.get("value").and_then(Value::as_str);
                if name.eq_ignore_ascii_case("user-agent") {
                    e.http_request_user_agent = value.map(str::to_string);
                } else if name.eq_ignore_ascii_case("host") {
                    e.device_hostname = value.map(str::to_string);
                }
            }
        }
        // webaclId: arn:aws:wafv2:REGION:ACCOUNT:...
        if let Some(acl) = str_at(&v, "webaclId") {
            let parts: Vec<&str> = acl.split(':').collect();
            if parts.len() > 4 {
                e.cloud_region = Some(parts[3].to_string()).filter(|s| !s.is_empty());
                e.cloud_account_uid = Some(parts[4].to_string());
            }
        }
        e.message = Some(format!(
            "WAF {} {} {}",
            action,
            e.http_request_method.as_deref().unwrap_or("-"),
            e.http_request_url.as_deref().unwrap_or("-")
        ));
        e.unmapped = unmapped(
            &v,
            &[
                "webaclId",
                "terminatingRuleId",
                "terminatingRuleType",
                "httpSourceName",
                "httpSourceId",
                "httpRequest.country",
                "httpRequest.requestId",
                "labels",
            ],
        );
        e.raw_data = Some(record.to_string());
        Ok(vec![e])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CT: &str = include_str!("../../testdata/cloudtrail.json");
    const WAF: &str = include_str!("../../testdata/aws_waf.jsonl");

    #[test]
    fn cloudtrail_file_object() {
        let ev = CloudTrailParser.parse("ct", CT).unwrap();
        assert_eq!(ev.len(), 3);
        let key = &ev[0];
        assert_eq!(key.api_operation.as_deref(), Some("CreateAccessKey"));
        assert_eq!(key.actor_user_name.as_deref(), Some("alice"));
        assert_eq!(key.class_uid, ocsf::class::API_ACTIVITY);
        assert_eq!(key.activity_id, ocsf::activity::CREATE);
        assert_eq!(key.cloud_account_uid.as_deref(), Some("123456789012"));
        let login = &ev[1];
        assert_eq!(login.class_uid, ocsf::class::AUTHENTICATION);
        assert_eq!(login.status.as_deref(), Some("Failure"));
        let role = &ev[2];
        assert_eq!(role.actor_user_name.as_deref(), Some("deploy-bot"));
        assert_eq!(role.status.as_deref(), Some("Failure"));
    }

    #[test]
    fn waf_lines() {
        let lines: Vec<&str> = WAF.lines().collect();
        let block = &AwsWafParser.parse("waf", lines[0]).unwrap()[0];
        assert_eq!(block.class_uid, ocsf::class::HTTP_ACTIVITY);
        assert_eq!(block.action.as_deref(), Some("Denied"));
        assert_eq!(block.src_endpoint_ip.as_deref(), Some("198.51.100.7"));
        assert_eq!(
            block.http_request_url.as_deref(),
            Some("/login?user=admin'--")
        );
        assert_eq!(block.http_request_user_agent.as_deref(), Some("sqlmap/1.7"));
        assert_eq!(block.cloud_account_uid.as_deref(), Some("123456789012"));
        let allow = &AwsWafParser.parse("waf", lines[1]).unwrap()[0];
        assert_eq!(allow.action.as_deref(), Some("Allowed"));
        assert_eq!(allow.activity_id, ocsf::activity::HTTP_GET);
    }

    #[test]
    fn rejects_records_without_time() {
        assert!(AwsWafParser.parse("waf", "{}").is_err());
        assert!(
            CloudTrailParser
                .parse("ct", r#"{"eventName":"X"}"#)
                .is_err()
        );
    }
}
