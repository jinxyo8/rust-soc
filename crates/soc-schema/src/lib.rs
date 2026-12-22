//! OCSF-oriented event schema and its Arrow mapping.
//!
//! This crate is one of the three stable contracts of the platform (see
//! `docs/adr/0001-modular-workspace.md`). Every module that touches events
//! (ingest, pipeline, storage, detection, query) depends on it.
//!
//! Change rule: fields may be added freely. Renaming or removing a field
//! needs a bump of [`SCHEMA_VERSION`] and an ADR.
//!
//! Events are stored in one wide table, [`EVENTS_TABLE`]. Column names are
//! OCSF attribute paths flattened with `_` (for example OCSF
//! `actor.user.name` becomes `actor_user_name`), so they can be used in SQL
//! without quoting. Attributes without a column go into `unmapped` as JSON.

use std::sync::{Arc, LazyLock};

use arrow::array::{
    ArrayRef, Int32Builder, RecordBatch, StringBuilder, TimestampMillisecondBuilder, UInt16Builder,
    UInt32Builder,
};
use arrow::datatypes::{DataType, Field, Schema, SchemaRef, TimeUnit};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

pub mod agent;
pub mod cidr;
pub mod ocsf;

/// Version of the event schema. Bump on any rename or removal.
pub const SCHEMA_VERSION: u32 = 1;

/// Name of the table that holds all events.
pub const EVENTS_TABLE: &str = "events";

/// Oldest event time that is kept, in days before the event was received
/// (ten years). See [`Event::bound_time`].
pub const MAX_EVENT_AGE_DAYS: i64 = 3653;

/// Newest event time that is kept, in days after the event was received: room
/// for a log that gives local time without a zone, and for a clock that is
/// somewhat ahead. See [`Event::bound_time`].
pub const MAX_EVENT_AHEAD_DAYS: i64 = 1;

/// Key in `unmapped` that holds the time an event claimed when
/// [`Event::bound_time`] replaced it.
pub const ORIGINAL_TIME_KEY: &str = "event_time_original";

/// Errors raised while converting events.
#[derive(Debug, thiserror::Error)]
pub enum SchemaError {
    #[error("arrow error: {0}")]
    Arrow(#[from] arrow::error::ArrowError),
    #[error("invalid event: {0}")]
    Invalid(String),
}

/// One normalized security event.
///
/// `time` is when the event happened; `received_time` is when the platform
/// received it. Detection and correlation use `time`, so late batches from
/// cloud services still match.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    /// Unique id of the event (UUID v7, so ids sort by arrival).
    pub uid: String,
    /// When the event happened (OCSF `time`).
    pub time: DateTime<Utc>,
    /// When the platform received the event.
    pub received_time: DateTime<Utc>,

    // OCSF classification.
    pub class_uid: u32,
    pub category_uid: u32,
    pub activity_id: i32,
    pub type_uid: u32,
    pub severity_id: i32,
    pub status: Option<String>,
    pub action: Option<String>,

    // Where the event came from.
    /// Configured source name, for example `aws_waf`.
    pub source_name: String,
    /// Log type, for example `aws:cloudtrail` or `syslog`.
    pub source_type: String,
    pub product_name: Option<String>,
    pub product_vendor_name: Option<String>,

    // Common OCSF objects, flattened.
    pub message: Option<String>,
    pub actor_user_name: Option<String>,
    pub actor_user_uid: Option<String>,
    pub src_endpoint_ip: Option<String>,
    pub src_endpoint_port: Option<u16>,
    pub dst_endpoint_ip: Option<String>,
    pub dst_endpoint_port: Option<u16>,
    pub device_hostname: Option<String>,
    pub api_operation: Option<String>,
    pub api_service_name: Option<String>,
    pub cloud_provider: Option<String>,
    pub cloud_region: Option<String>,
    pub cloud_account_uid: Option<String>,
    pub http_request_method: Option<String>,
    pub http_request_url: Option<String>,
    pub http_request_user_agent: Option<String>,
    pub http_response_code: Option<i32>,

    /// Attributes with no column, as a JSON object.
    pub unmapped: Option<serde_json::Value>,
    /// The original input line, kept for full-text search.
    pub raw_data: Option<String>,
    /// The AI agent that did this (ADR 0047): the agent's own process, or
    /// one it started; set by the agent tagger in the pipeline, never by a
    /// parser. Missing in WAL records written before the column existed.
    #[serde(default)]
    pub agent_id: Option<String>,
}

impl Event {
    /// A new base event (OCSF class 0) with the given times and source.
    pub fn new(time: DateTime<Utc>, source_name: &str, source_type: &str) -> Self {
        Self {
            uid: uuid::Uuid::now_v7().to_string(),
            time,
            received_time: Utc::now(),
            class_uid: ocsf::class::BASE_EVENT,
            category_uid: 0,
            activity_id: 0,
            type_uid: 0,
            severity_id: ocsf::severity::INFORMATIONAL,
            status: None,
            action: None,
            source_name: source_name.to_string(),
            source_type: source_type.to_string(),
            product_name: None,
            product_vendor_name: None,
            message: None,
            actor_user_name: None,
            actor_user_uid: None,
            src_endpoint_ip: None,
            src_endpoint_port: None,
            dst_endpoint_ip: None,
            dst_endpoint_port: None,
            device_hostname: None,
            api_operation: None,
            api_service_name: None,
            cloud_provider: None,
            cloud_region: None,
            cloud_account_uid: None,
            http_request_method: None,
            http_request_url: None,
            http_request_user_agent: None,
            http_response_code: None,
            unmapped: None,
            raw_data: None,
            agent_id: None,
        }
    }

    /// Sets the OCSF class and activity, and derives category and type ids.
    pub fn with_class(mut self, class_uid: u32, activity_id: i32) -> Self {
        self.class_uid = class_uid;
        self.category_uid = class_uid / 1000;
        self.activity_id = activity_id;
        self.type_uid = class_uid * 100 + activity_id.max(0) as u32;
        self
    }

    /// Replaces an event time that cannot be right with `received_time`, and
    /// keeps the claimed one in `unmapped` under [`ORIGINAL_TIME_KEY`].
    /// Returns whether it did.
    ///
    /// Senders choose the event time, some of them without signing in. A time
    /// centuries away is outside what the storage backends can compare
    /// (nanoseconds end in the year 2262), and the pipeline holds a batch it
    /// cannot check or write, so one such event would hold up all others. The
    /// arrival time keeps the event where rules and searches look for it.
    ///
    /// The result depends only on the event, so a record replayed from the
    /// WAL gets the same time again.
    pub fn bound_time(&mut self) -> bool {
        let day = chrono::TimeDelta::days;
        let oldest = self
            .received_time
            .checked_sub_signed(day(MAX_EVENT_AGE_DAYS))
            .unwrap_or(DateTime::<Utc>::MIN_UTC);
        let newest = self
            .received_time
            .checked_add_signed(day(MAX_EVENT_AHEAD_DAYS))
            .unwrap_or(DateTime::<Utc>::MAX_UTC);
        if (oldest..=newest).contains(&self.time) {
            return false;
        }
        let claimed = std::mem::replace(&mut self.time, self.received_time).to_rfc3339();
        if let serde_json::Value::Object(extra) = self
            .unmapped
            .get_or_insert_with(|| serde_json::Value::Object(Default::default()))
        {
            extra.insert(ORIGINAL_TIME_KEY.into(), claimed.into());
        }
        true
    }
}

/// Namespace of [`stable_uid`]s.
const STABLE_UID_NS: uuid::Uuid = uuid::Uuid::from_u128(0x6c1f_3a7e_52d4_4b0e_9a61_0f2c_8e35_d7b9);

/// An event id made from where the event came from and what it says (a
/// name-based UUID, version 5): the same source record sent again (an agent
/// that did not hear the server's answer) gets the same id, so the pipeline
/// can store it once. [`Event::new`] gives random ids (version 7).
pub fn stable_uid(parts: &[&str]) -> String {
    uuid::Uuid::new_v5(&STABLE_UID_NS, parts.join("\u{1f}").as_bytes()).to_string()
}

/// True for an id made by [`stable_uid`].
pub fn is_stable_uid(uid: &str) -> bool {
    uuid::Uuid::parse_str(uid).is_ok_and(|u| u.get_version_num() == 5)
}

/// Encodes an event for the WAL (JSON, one record per event).
pub fn encode_event(e: &Event) -> Vec<u8> {
    serde_json::to_vec(e).expect("events always serialize")
}

/// Decodes an event written by [`encode_event`].
pub fn decode_event(bytes: &[u8]) -> Result<Event, SchemaError> {
    serde_json::from_slice(bytes).map_err(|e| SchemaError::Invalid(e.to_string()))
}

/// Kind of a column, used by the field catalogue.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    Timestamp,
    String,
    Int,
    UInt,
}

impl FieldKind {
    fn data_type(self) -> DataType {
        match self {
            FieldKind::Timestamp => DataType::Timestamp(TimeUnit::Millisecond, Some("UTC".into())),
            FieldKind::String => DataType::Utf8,
            FieldKind::Int => DataType::Int32,
            FieldKind::UInt => DataType::UInt32,
        }
    }

    /// SQL type name shown to analysts and the AI.
    pub fn sql_type(self) -> &'static str {
        match self {
            FieldKind::Timestamp => "TIMESTAMP",
            FieldKind::String => "VARCHAR",
            FieldKind::Int | FieldKind::UInt => "INT",
        }
    }
}

/// One column of the events table.
#[derive(Debug, Clone, Serialize)]
pub struct FieldDef {
    pub name: &'static str,
    pub kind: FieldKind,
    pub nullable: bool,
    /// The OCSF attribute path this column maps to.
    pub ocsf_path: &'static str,
    pub description: &'static str,
}

macro_rules! fields {
    ($( $name:literal, $kind:ident, $nullable:literal, $path:literal, $desc:literal; )*) => {
        &[ $( FieldDef { name: $name, kind: FieldKind::$kind, nullable: $nullable, ocsf_path: $path, description: $desc }, )* ]
    };
}

/// Columns of the events table, in order. This is the field catalogue that
/// the query layer and the AI ask mode use.
pub static FIELDS: &[FieldDef] = fields! {
    "uid", String, false, "metadata.uid", "Unique event id";
    "time", Timestamp, false, "time", "When the event happened (UTC). Always filter on this column";
    "received_time", Timestamp, false, "metadata.logged_time", "When the platform received the event (UTC)";
    "class_uid", UInt, false, "class_uid", "OCSF class: 3002 Authentication, 4001 Network Activity, 4002 HTTP Activity, 6003 API Activity, 0 Base Event";
    "category_uid", UInt, false, "category_uid", "OCSF category: 1 System, 3 IAM, 4 Network, 6 Application";
    "activity_id", Int, false, "activity_id", "OCSF activity id within the class";
    "type_uid", UInt, false, "type_uid", "class_uid * 100 + activity_id";
    "severity_id", Int, false, "severity_id", "0 Unknown, 1 Informational, 2 Low, 3 Medium, 4 High, 5 Critical, 6 Fatal";
    "status", String, true, "status", "Outcome: Success or Failure";
    "action", String, true, "action", "Allowed or Denied (WAF, firewall)";
    "source_name", String, false, "metadata.product.feature.name", "Configured source name";
    "source_type", String, false, "metadata.log_name", "Log type, e.g. aws:cloudtrail, aws:waf, gcp:cloud_armor, gcp:audit, m365:audit, syslog, http";
    "product_name", String, true, "metadata.product.name", "Product that produced the log";
    "product_vendor_name", String, true, "metadata.product.vendor_name", "Vendor of the product";
    "message", String, true, "message", "Human-readable message";
    "actor_user_name", String, true, "actor.user.name", "User who performed the action";
    "actor_user_uid", String, true, "actor.user.uid", "Id or ARN of the acting user";
    "src_endpoint_ip", String, true, "src_endpoint.ip", "Source IP address";
    "src_endpoint_port", Int, true, "src_endpoint.port", "Source port";
    "dst_endpoint_ip", String, true, "dst_endpoint.ip", "Destination IP address";
    "dst_endpoint_port", Int, true, "dst_endpoint.port", "Destination port";
    "device_hostname", String, true, "device.hostname", "Host that produced the event";
    "api_operation", String, true, "api.operation", "Cloud API call, e.g. CreateAccessKey, ConsoleLogin";
    "api_service_name", String, true, "api.service.name", "Cloud service, e.g. iam.amazonaws.com";
    "cloud_provider", String, true, "cloud.provider", "AWS, GCP, Azure or M365";
    "cloud_region", String, true, "cloud.region", "Cloud region";
    "cloud_account_uid", String, true, "cloud.account.uid", "Cloud account or project id";
    "http_request_method", String, true, "http_request.http_method", "HTTP method";
    "http_request_url", String, true, "http_request.url", "Requested URL or path";
    "http_request_user_agent", String, true, "http_request.user_agent", "HTTP user agent";
    "http_response_code", Int, true, "http_response.code", "HTTP status code";
    "unmapped", String, true, "unmapped", "Other attributes as a JSON string; use json functions to read";
    "raw_data", String, true, "raw_data", "Original log line, for full-text search";
    "agent_id", String, true, "actor.agent.uid", "AI agent that did this (its own process, a process it started, its cloud identity or its MCP calls); see the agent inventory";
};

static SCHEMA: LazyLock<SchemaRef> = LazyLock::new(|| {
    let fields: Vec<Field> = FIELDS
        .iter()
        .map(|f| {
            let dt = match (f.name, f.kind) {
                // Ports are small; keep their real width in storage.
                ("src_endpoint_port" | "dst_endpoint_port", _) => DataType::UInt16,
                (_, k) => k.data_type(),
            };
            Field::new(f.name, dt, f.nullable)
        })
        .collect();
    Arc::new(Schema::new(fields))
});

/// The Arrow schema of the events table.
pub fn arrow_schema() -> SchemaRef {
    SCHEMA.clone()
}

/// Converts events into one Arrow record batch with [`arrow_schema`].
pub fn to_record_batch(events: &[Event]) -> Result<RecordBatch, SchemaError> {
    let n = events.len();
    let ts = |f: &dyn Fn(&Event) -> i64| -> ArrayRef {
        let mut b = TimestampMillisecondBuilder::with_capacity(n).with_timezone("UTC");
        for e in events {
            b.append_value(f(e));
        }
        Arc::new(b.finish())
    };
    let s = |f: &dyn Fn(&Event) -> Option<&str>| -> ArrayRef {
        let mut b = StringBuilder::with_capacity(n, n * 16);
        for e in events {
            b.append_option(f(e));
        }
        Arc::new(b.finish())
    };
    let u32c = |f: &dyn Fn(&Event) -> u32| -> ArrayRef {
        let mut b = UInt32Builder::with_capacity(n);
        for e in events {
            b.append_value(f(e));
        }
        Arc::new(b.finish())
    };
    let i32c = |f: &dyn Fn(&Event) -> Option<i32>| -> ArrayRef {
        let mut b = Int32Builder::with_capacity(n);
        for e in events {
            b.append_option(f(e));
        }
        Arc::new(b.finish())
    };
    let u16c = |f: &dyn Fn(&Event) -> Option<u16>| -> ArrayRef {
        let mut b = UInt16Builder::with_capacity(n);
        for e in events {
            b.append_option(f(e));
        }
        Arc::new(b.finish())
    };

    let unmapped: Vec<Option<String>> = events
        .iter()
        .map(|e| e.unmapped.as_ref().map(|v| v.to_string()))
        .collect();

    let columns: Vec<ArrayRef> = vec![
        s(&|e| Some(&e.uid)),
        ts(&|e| e.time.timestamp_millis()),
        ts(&|e| e.received_time.timestamp_millis()),
        u32c(&|e| e.class_uid),
        u32c(&|e| e.category_uid),
        i32c(&|e| Some(e.activity_id)),
        u32c(&|e| e.type_uid),
        i32c(&|e| Some(e.severity_id)),
        s(&|e| e.status.as_deref()),
        s(&|e| e.action.as_deref()),
        s(&|e| Some(&e.source_name)),
        s(&|e| Some(&e.source_type)),
        s(&|e| e.product_name.as_deref()),
        s(&|e| e.product_vendor_name.as_deref()),
        s(&|e| e.message.as_deref()),
        s(&|e| e.actor_user_name.as_deref()),
        s(&|e| e.actor_user_uid.as_deref()),
        s(&|e| e.src_endpoint_ip.as_deref()),
        u16c(&|e| e.src_endpoint_port),
        s(&|e| e.dst_endpoint_ip.as_deref()),
        u16c(&|e| e.dst_endpoint_port),
        s(&|e| e.device_hostname.as_deref()),
        s(&|e| e.api_operation.as_deref()),
        s(&|e| e.api_service_name.as_deref()),
        s(&|e| e.cloud_provider.as_deref()),
        s(&|e| e.cloud_region.as_deref()),
        s(&|e| e.cloud_account_uid.as_deref()),
        s(&|e| e.http_request_method.as_deref()),
        s(&|e| e.http_request_url.as_deref()),
        s(&|e| e.http_request_user_agent.as_deref()),
        i32c(&|e| e.http_response_code),
        {
            let mut b = StringBuilder::with_capacity(n, n * 32);
            for v in &unmapped {
                b.append_option(v.as_deref());
            }
            Arc::new(b.finish())
        },
        s(&|e| e.raw_data.as_deref()),
        s(&|e| e.agent_id.as_deref()),
    ];
    debug_assert_eq!(columns.len(), FIELDS.len());
    Ok(RecordBatch::try_new(arrow_schema(), columns)?)
}

/// Renders the field catalogue as SQL `CREATE TABLE` text, for prompts and docs.
pub fn catalog_ddl() -> String {
    let mut out = format!("CREATE TABLE {EVENTS_TABLE} (\n");
    for (i, f) in FIELDS.iter().enumerate() {
        let comma = if i + 1 < FIELDS.len() { "," } else { "" };
        out.push_str(&format!(
            "  {} {}{}{}  -- {}\n",
            f.name,
            f.kind.sql_type(),
            if f.nullable { "" } else { " NOT NULL" },
            comma,
            f.description
        ));
    }
    out.push_str(");\n");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Event {
        let mut e = Event::new(Utc::now(), "test", "aws:cloudtrail")
            .with_class(ocsf::class::API_ACTIVITY, ocsf::activity::CREATE);
        e.api_operation = Some("CreateAccessKey".into());
        e.actor_user_name = Some("alice".into());
        e.src_endpoint_port = Some(443);
        e.unmapped = Some(serde_json::json!({"a": 1}));
        e
    }

    #[test]
    fn schema_matches_catalogue() {
        let schema = arrow_schema();
        assert_eq!(schema.fields().len(), FIELDS.len());
        for (f, d) in schema.fields().iter().zip(FIELDS) {
            assert_eq!(f.name(), d.name);
        }
    }

    #[test]
    fn batch_round_trip_shape() {
        let batch = to_record_batch(&[sample(), sample()]).unwrap();
        assert_eq!(batch.num_rows(), 2);
        assert_eq!(batch.num_columns(), FIELDS.len());
    }

    #[test]
    fn class_derives_type_uid() {
        let e = sample();
        assert_eq!(e.category_uid, 6);
        assert_eq!(e.type_uid, 600301);
    }

    #[test]
    fn event_json_round_trip() {
        let e = sample();
        let s = serde_json::to_string(&e).unwrap();
        let back: Event = serde_json::from_str(&s).unwrap();
        assert_eq!(e, back);
        assert_eq!(decode_event(&encode_event(&e)).unwrap(), e);
        assert!(decode_event(b"not json").is_err());
    }

    #[test]
    fn impossible_times_become_the_arrival_time() {
        let days = chrono::TimeDelta::days;
        let at = |s: &str| s.parse::<DateTime<Utc>>().unwrap();
        for claimed in [
            at("9999-12-31T23:59:59Z"),
            at("2300-01-01T00:00:00Z"),
            at("1970-01-01T00:00:00Z"),
            at("0001-01-01T00:00:00Z"),
            DateTime::<Utc>::MAX_UTC,
            DateTime::<Utc>::MIN_UTC,
            Utc::now() + days(MAX_EVENT_AHEAD_DAYS) + chrono::TimeDelta::minutes(1),
        ] {
            let mut e = sample();
            e.time = claimed;
            assert!(e.bound_time(), "{claimed}");
            assert_eq!(e.time, e.received_time);
            let extra = e.unmapped.as_ref().unwrap();
            assert_eq!(extra[ORIGINAL_TIME_KEY], claimed.to_rfc3339());
            assert_eq!(extra["a"], 1, "other attributes stay");
            // Again (a replay) changes nothing.
            let once = e.clone();
            assert!(!e.bound_time());
            assert_eq!(e, once);
        }
        // Without other attributes the claimed time is still kept.
        let mut e = Event::new(at("9999-12-31T23:59:59Z"), "t", "syslog");
        assert!(e.bound_time());
        assert!(e.unmapped.unwrap().get(ORIGINAL_TIME_KEY).is_some());
    }

    #[test]
    fn late_and_slightly_early_events_keep_their_time() {
        for off in [-3650, -400, -1, 0, MAX_EVENT_AHEAD_DAYS] {
            let mut e = sample();
            e.time = e.received_time + chrono::TimeDelta::days(off);
            let before = e.clone();
            assert!(!e.bound_time(), "{off} days");
            assert_eq!(e, before);
        }
    }

    #[test]
    fn ddl_lists_every_field() {
        let ddl = catalog_ddl();
        for f in FIELDS {
            assert!(ddl.contains(f.name));
        }
    }
}
