//! Bucket event notifications: SQS (S3 events) and Pub/Sub (Cloud Storage
//! notifications). They tell the bucket source which object just landed, so
//! it reads it within seconds instead of waiting for the next listing.
//!
//! Message formats understood:
//!
//! - **S3 event notification** (`{"Records": [{"s3": {...}}]}`), sent to SQS
//!   directly or wrapped in an SNS notification (`{"Type": "Notification",
//!   "Message": "..."}`). Keys are URL-encoded in these events.
//! - **EventBridge** "Object Created" events delivered to SQS.
//! - **Cloud Storage** Pub/Sub notifications (`OBJECT_FINALIZE`, from the
//!   message attributes `bucketId` and `objectId`).
//!
//! S3 test events and other event types carry no object and are acknowledged.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use object_store::CredentialProvider;
use object_store::aws::{AwsAuthorizer, AwsCredential};
use object_store::client::HttpRequest;
use object_store::gcp::GcpCredential;
use serde_json::{Value, json};

use crate::{IngestError, Result};

/// An object an event points at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectRef {
    pub bucket: String,
    pub key: String,
}

/// One queue message: zero or more objects, and the handle to acknowledge it.
#[derive(Debug, Clone)]
pub struct QueueMessage {
    pub handle: String,
    pub objects: Vec<ObjectRef>,
    /// Set when the body could not be read; the message is dead-lettered and acknowledged.
    pub unreadable: Option<String>,
    pub raw: String,
}

/// A queue of bucket events.
#[async_trait]
pub trait EventQueue: Send + Sync {
    /// Waits briefly (long poll) and returns up to a batch of messages.
    async fn receive(&self) -> Result<Vec<QueueMessage>>;
    /// Deletes or acknowledges messages so they are not delivered again.
    async fn ack(&self, handles: &[String]) -> Result<()>;
}

fn err(what: &str, e: impl std::fmt::Display) -> IngestError {
    IngestError::Other(format!("{what}: {e}"))
}

/// S3 event keys are form-encoded: `+` is a space, `%xx` an escaped byte.
fn decode_s3_key(k: &str) -> String {
    url::form_urlencoded::parse(format!("k={k}").as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_else(|| k.to_string())
}

/// Objects in an SQS message body (S3 event, SNS-wrapped S3 event, or EventBridge).
pub fn parse_s3_body(body: &str) -> std::result::Result<Vec<ObjectRef>, String> {
    let v: Value = serde_json::from_str(body).map_err(|e| format!("not JSON: {e}"))?;
    // SNS envelope: the S3 event is a JSON string in `Message`.
    if v.get("Type").and_then(Value::as_str) == Some("Notification")
        && let Some(inner) = v.get("Message").and_then(Value::as_str)
    {
        return parse_s3_body(inner);
    }
    // EventBridge: one object, key not encoded.
    if v.get("source").and_then(Value::as_str) == Some("aws.s3") {
        let created = v.get("detail-type").and_then(Value::as_str) == Some("Object Created");
        let bucket = v.pointer("/detail/bucket/name").and_then(Value::as_str);
        let key = v.pointer("/detail/object/key").and_then(Value::as_str);
        return Ok(match (created, bucket, key) {
            (true, Some(b), Some(k)) => vec![ObjectRef {
                bucket: b.into(),
                key: k.into(),
            }],
            _ => vec![],
        });
    }
    if v.get("Event").and_then(Value::as_str) == Some("s3:TestEvent") {
        return Ok(vec![]);
    }
    let records = v
        .get("Records")
        .and_then(Value::as_array)
        .ok_or("no Records, SNS Message or EventBridge detail")?;
    Ok(records
        .iter()
        .filter(|r| {
            r.get("eventName")
                .and_then(Value::as_str)
                .is_some_and(|n| n.starts_with("ObjectCreated:"))
        })
        .filter_map(|r| {
            Some(ObjectRef {
                bucket: r.pointer("/s3/bucket/name")?.as_str()?.to_string(),
                key: decode_s3_key(r.pointer("/s3/object/key")?.as_str()?),
            })
        })
        .collect())
}

/// SQS over its JSON API, signed with AWS Signature Version 4.
pub struct SqsQueue {
    http: reqwest::Client,
    queue_url: String,
    endpoint: String,
    region: String,
    credentials: Arc<dyn CredentialProvider<Credential = AwsCredential>>,
    pub wait_secs: u32,
    pub visibility_secs: u32,
}

/// The region in an SQS queue URL (`https://sqs.eu-west-1.amazonaws.com/...`).
pub fn region_from_queue_url(url: &str) -> Option<String> {
    let host = url::Url::parse(url).ok()?.host_str()?.to_string();
    let mut parts = host.split('.');
    match (parts.next(), parts.next()) {
        (Some("sqs"), Some(r)) => Some(r.to_string()),
        (Some(r), Some("queue")) => Some(r.to_string()),
        _ => None,
    }
}

impl SqsQueue {
    pub fn new(
        queue_url: &str,
        region: &str,
        credentials: Arc<dyn CredentialProvider<Credential = AwsCredential>>,
    ) -> Result<Self> {
        let u = url::Url::parse(queue_url)
            .map_err(|e| IngestError::Config(format!("queue_url {queue_url}: {e}")))?;
        let endpoint = format!("{}://{}", u.scheme(), u.host_str().unwrap_or_default())
            + &u.port().map(|p| format!(":{p}")).unwrap_or_default();
        Ok(Self {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(60))
                .build()
                .map_err(|e| IngestError::Config(e.to_string()))?,
            queue_url: queue_url.to_string(),
            endpoint,
            region: region.to_string(),
            credentials,
            wait_secs: 20,
            visibility_secs: 300,
        })
    }

    async fn call(&self, action: &str, body: Value) -> Result<Value> {
        let cred = self
            .credentials
            .get_credential()
            .await
            .map_err(|e| err("AWS credentials", e))?;
        let bytes = serde_json::to_vec(&body).expect("request serializes");
        let mut req: HttpRequest = http::Request::builder()
            .method("POST")
            .uri(format!("{}/", self.endpoint))
            .header("content-type", "application/x-amz-json-1.0")
            .header("x-amz-target", format!("AmazonSQS.{action}"))
            .body(bytes.clone().into())
            .map_err(|e| err("SQS request", e))?;
        AwsAuthorizer::new(&cred, "sqs", &self.region)
            .try_authorize(&mut req, None)
            .map_err(|e| err("signing SQS request", e))?;
        let mut rb = self.http.post(format!("{}/", self.endpoint)).body(bytes);
        for (k, v) in req.headers() {
            rb = rb.header(k.as_str(), v.as_bytes());
        }
        let resp = rb.send().await.map_err(|e| err("SQS", e))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| err("SQS", e))?;
        if !status.is_success() {
            return Err(err(&format!("SQS {action}"), format!("{status}: {text}")));
        }
        Ok(serde_json::from_str(&text).unwrap_or(Value::Null))
    }
}

#[async_trait]
impl EventQueue for SqsQueue {
    async fn receive(&self) -> Result<Vec<QueueMessage>> {
        let v = self
            .call(
                "ReceiveMessage",
                json!({
                    "QueueUrl": self.queue_url,
                    "MaxNumberOfMessages": 10,
                    "WaitTimeSeconds": self.wait_secs,
                    "VisibilityTimeout": self.visibility_secs,
                }),
            )
            .await?;
        Ok(v.get("Messages")
            .and_then(Value::as_array)
            .map(|ms| {
                ms.iter()
                    .filter_map(|m| {
                        let handle = m.get("ReceiptHandle")?.as_str()?.to_string();
                        let raw = m
                            .get("Body")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let (objects, unreadable) = match parse_s3_body(&raw) {
                            Ok(o) => (o, None),
                            Err(e) => (vec![], Some(e)),
                        };
                        Some(QueueMessage {
                            handle,
                            objects,
                            unreadable,
                            raw,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    async fn ack(&self, handles: &[String]) -> Result<()> {
        for chunk in handles.chunks(10) {
            let entries: Vec<Value> = chunk
                .iter()
                .enumerate()
                .map(|(i, h)| json!({ "Id": i.to_string(), "ReceiptHandle": h }))
                .collect();
            let v = self
                .call(
                    "DeleteMessageBatch",
                    json!({ "QueueUrl": self.queue_url, "Entries": entries }),
                )
                .await?;
            if let Some(failed) = v
                .get("Failed")
                .and_then(Value::as_array)
                .filter(|f| !f.is_empty())
            {
                return Err(err(
                    "SQS DeleteMessageBatch",
                    format!(
                        "{} not deleted: {}",
                        failed.len(),
                        Value::Array(failed.clone())
                    ),
                ));
            }
        }
        Ok(())
    }
}

/// Pub/Sub over its REST API (pull and acknowledge).
pub struct PubSubQueue {
    http: reqwest::Client,
    endpoint: String,
    subscription: String,
    credentials: Arc<dyn CredentialProvider<Credential = GcpCredential>>,
}

impl PubSubQueue {
    /// `subscription` is `projects/<project>/subscriptions/<name>`.
    pub fn new(
        endpoint: &str,
        subscription: &str,
        credentials: Arc<dyn CredentialProvider<Credential = GcpCredential>>,
    ) -> Result<Self> {
        let ok = subscription.starts_with("projects/") && subscription.contains("/subscriptions/");
        if !ok {
            return Err(IngestError::Config(format!(
                "subscription must look like projects/<project>/subscriptions/<name>, got {subscription}"
            )));
        }
        Ok(Self {
            http: reqwest::Client::builder()
                .timeout(Duration::from_secs(90))
                .build()
                .map_err(|e| IngestError::Config(e.to_string()))?,
            endpoint: endpoint.trim_end_matches('/').to_string(),
            subscription: subscription.to_string(),
            credentials,
        })
    }

    async fn call(&self, verb: &str, body: Value) -> Result<Value> {
        let cred = self
            .credentials
            .get_credential()
            .await
            .map_err(|e| err("GCP credentials", e))?;
        let resp = self
            .http
            .post(format!("{}/v1/{}:{verb}", self.endpoint, self.subscription))
            .bearer_auth(&cred.bearer)
            .json(&body)
            .send()
            .await
            .map_err(|e| err("Pub/Sub", e))?;
        let status = resp.status();
        let text = resp.text().await.map_err(|e| err("Pub/Sub", e))?;
        if !status.is_success() {
            return Err(err(&format!("Pub/Sub {verb}"), format!("{status}: {text}")));
        }
        Ok(serde_json::from_str(&text).unwrap_or(Value::Null))
    }
}

/// The object in a Cloud Storage notification, if it is a finished upload.
pub fn parse_gcs_message(message: &Value) -> Option<ObjectRef> {
    let a = message.get("attributes")?;
    if a.get("eventType")?.as_str()? != "OBJECT_FINALIZE" {
        return None;
    }
    Some(ObjectRef {
        bucket: a.get("bucketId")?.as_str()?.to_string(),
        key: a.get("objectId")?.as_str()?.to_string(),
    })
}

#[async_trait]
impl EventQueue for PubSubQueue {
    async fn receive(&self) -> Result<Vec<QueueMessage>> {
        let v = self.call("pull", json!({ "maxMessages": 10 })).await?;
        Ok(v.get("receivedMessages")
            .and_then(Value::as_array)
            .map(|ms| {
                ms.iter()
                    .filter_map(|m| {
                        let handle = m.get("ackId")?.as_str()?.to_string();
                        let msg = m.get("message").cloned().unwrap_or(Value::Null);
                        let has_type = msg.pointer("/attributes/eventType").is_some();
                        Some(QueueMessage {
                            handle,
                            objects: parse_gcs_message(&msg).into_iter().collect(),
                            unreadable: (!has_type).then(|| {
                                "no eventType attribute; is this a Cloud Storage notification?"
                                    .to_string()
                            }),
                            raw: msg.to_string(),
                        })
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    async fn ack(&self, handles: &[String]) -> Result<()> {
        if handles.is_empty() {
            return Ok(());
        }
        self.call("acknowledge", json!({ "ackIds": handles }))
            .await
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s3_event(bucket: &str, key: &str, name: &str) -> String {
        json!({"Records": [{"eventSource": "aws:s3", "eventName": name, "s3": {"bucket": {"name": bucket}, "object": {"key": key, "size": 10, "eTag": "abc"}}}]}).to_string()
    }

    #[test]
    fn s3_events_direct_sns_and_eventbridge() {
        let direct = s3_event(
            "logs",
            "AWSLogs/2026/11/27/a+b%3Dc.json.gz",
            "ObjectCreated:Put",
        );
        assert_eq!(
            parse_s3_body(&direct).unwrap(),
            vec![ObjectRef {
                bucket: "logs".into(),
                key: "AWSLogs/2026/11/27/a b=c.json.gz".into()
            }]
        );

        let sns = json!({"Type": "Notification", "Message": direct}).to_string();
        assert_eq!(parse_s3_body(&sns).unwrap().len(), 1);

        let eb = json!({"source": "aws.s3", "detail-type": "Object Created", "detail": {"bucket": {"name": "logs"}, "object": {"key": "x y.json"}}}).to_string();
        assert_eq!(parse_s3_body(&eb).unwrap()[0].key, "x y.json");

        assert!(
            parse_s3_body(&s3_event("logs", "k", "ObjectRemoved:Delete"))
                .unwrap()
                .is_empty()
        );
        assert!(
            parse_s3_body(r#"{"Event":"s3:TestEvent","Bucket":"logs"}"#)
                .unwrap()
                .is_empty()
        );
        assert!(parse_s3_body("not json").is_err());
        assert!(parse_s3_body(r#"{"hello":1}"#).is_err());
    }

    #[test]
    fn gcs_notifications() {
        let m = json!({"attributes": {"eventType": "OBJECT_FINALIZE", "bucketId": "armor", "objectId": "requests/2026/11/27/00:00:00_00:59:59_S0.json"}});
        assert_eq!(
            parse_gcs_message(&m).unwrap().key,
            "requests/2026/11/27/00:00:00_00:59:59_S0.json"
        );
        let del = json!({"attributes": {"eventType": "OBJECT_DELETE", "bucketId": "armor", "objectId": "x"}});
        assert_eq!(parse_gcs_message(&del), None);
    }

    #[test]
    fn regions_from_queue_urls() {
        assert_eq!(
            region_from_queue_url("https://sqs.eu-west-1.amazonaws.com/123456789012/waf")
                .as_deref(),
            Some("eu-west-1")
        );
        assert_eq!(
            region_from_queue_url("https://us-east-2.queue.amazonaws.com/123456789012/waf")
                .as_deref(),
            Some("us-east-2")
        );
        assert_eq!(
            region_from_queue_url("http://127.0.0.1:4566/000000000000/q"),
            None
        );
    }
}
