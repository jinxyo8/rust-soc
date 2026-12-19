//! Network log parsers: AWS VPC flow logs, Zeek JSON logs, Suricata EVE
//! JSON and Linux netfilter (iptables, nftables, UFW) kernel log lines.
//!
//! None of them adds columns. Source and destination go to the endpoint
//! columns; everything else stays in `raw_data` as a JSON object under the
//! log's own field names, which Sigma reads through `json: true` mappings.

use chrono::{DateTime, Utc};
use serde_json::{Map, Value};
use soc_schema::{Event, ocsf};

use super::{ParseError, Parser, syslog, time_from};

fn proto_name(n: &str) -> Option<&'static str> {
    match n {
        "1" => Some("icmp"),
        "6" => Some("tcp"),
        "17" => Some("udp"),
        "47" => Some("gre"),
        "50" => Some("esp"),
        "58" => Some("ipv6-icmp"),
        _ => None,
    }
}

fn port(s: &str) -> Option<u16> {
    s.parse().ok()
}

fn endpoints(
    proto: &str,
    src: Option<&str>,
    sp: Option<u16>,
    dst: Option<&str>,
    dp: Option<u16>,
) -> String {
    let side = |ip: Option<&str>, p: Option<u16>| match (ip, p) {
        (Some(ip), Some(p)) => format!("{ip}:{p}"),
        (Some(ip), None) => ip.to_string(),
        _ => "?".to_string(),
    };
    format!("{proto} {} -> {}", side(src, sp), side(dst, dp))
}

// ---- AWS VPC flow logs ----

/// AWS VPC flow logs in the default format (version 2):
///
/// ```text
/// 2 123456789010 eni-0a1b2c3d 10.0.0.5 203.0.113.9 44321 22 6 10 840 1796180520 1796180580 REJECT OK
/// ```
///
/// Header lines, `NODATA` and `SKIPDATA` records make no events. Fields
/// after the 14th (custom formats) are ignored.
pub struct AwsVpcFlowParser;

const VPC_FIELDS: [&str; 14] = [
    "version",
    "account-id",
    "interface-id",
    "srcaddr",
    "dstaddr",
    "srcport",
    "dstport",
    "protocol",
    "packets",
    "bytes",
    "start",
    "end",
    "action",
    "log-status",
];

impl Parser for AwsVpcFlowParser {
    fn source_type(&self) -> &'static str {
        "aws:vpcflow"
    }

    fn parse(&self, source_name: &str, line: &str) -> Result<Vec<Event>, ParseError> {
        let line = line.trim();
        if line.is_empty() || line.starts_with("version") {
            return Ok(vec![]);
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < VPC_FIELDS.len() || !f[0].bytes().all(|b| b.is_ascii_digit()) {
            return Err(ParseError::new(
                "not a VPC flow log line: expected 14 space-separated fields (version 2)",
            ));
        }
        let status = f[13];
        if matches!(status, "NODATA" | "SKIPDATA") {
            return Ok(vec![]);
        }
        let secs = |s: &str| {
            s.parse::<i64>()
                .ok()
                .and_then(|n| DateTime::from_timestamp(n, 0))
        };
        let time = secs(f[10])
            .or_else(|| secs(f[11]))
            .ok_or_else(|| ParseError::new("VPC flow log line without a start time"))?;
        let dash = |s: &str| (s != "-").then(|| s.to_string());
        let action = dash(f[12]).map(|a| a.to_ascii_uppercase());
        let refused = action.as_deref() == Some("REJECT");
        let (sp, dp) = (port(f[5]), port(f[6]));
        let mut e = Event::new(time, source_name, self.source_type()).with_class(
            ocsf::class::NETWORK_ACTIVITY,
            if refused {
                ocsf::activity::NETWORK_REFUSE
            } else {
                ocsf::activity::NETWORK_TRAFFIC
            },
        );
        e.product_name = Some("VPC Flow Logs".into());
        e.product_vendor_name = Some("AWS".into());
        e.cloud_provider = Some("aws".into());
        e.cloud_account_uid = dash(f[1]);
        e.src_endpoint_ip = dash(f[3]);
        e.dst_endpoint_ip = dash(f[4]);
        e.src_endpoint_port = sp;
        e.dst_endpoint_port = dp;
        e.action = action.clone();
        e.status = dash(status);
        let proto = proto_name(f[7]).map_or_else(|| f[7].to_string(), str::to_string);
        e.message = Some(format!(
            "{} {}",
            action.as_deref().unwrap_or("-"),
            endpoints(&proto, f[3].into(), sp, f[4].into(), dp)
        ));
        let mut raw = Map::new();
        for (k, v) in VPC_FIELDS.iter().zip(&f) {
            raw.insert((*k).to_string(), (*v).into());
        }
        e.raw_data = Some(Value::Object(raw).to_string());
        let mut extra = Map::new();
        extra.insert("interface_id".into(), f[2].into());
        extra.insert("protocol".into(), f[7].into());
        extra.insert("packets".into(), f[8].into());
        extra.insert("bytes".into(), f[9].into());
        e.unmapped = Some(Value::Object(extra));
        Ok(vec![e])
    }
}

// ---- Zeek ----

/// Zeek logs written as JSON (`redef LogAscii::use_json = T;`), one object
/// per line. `conn`, `dns`, `http` and `ssl` are told apart by `_path` when
/// the line has it (the `json-streaming-logs` package adds it), otherwise by
/// their fields.
///
/// Sigma rules read the original names: `query`, `qtype_name`, `method`,
/// `host`, `uri`, `server_name`, `service`, `conn_state`, ... and the
/// endpoints as `id.orig_h`, `id.orig_p`, `id.resp_h`, `id.resp_p`. Zeek
/// writes those as flat keys with a dot in them, and the Sigma engine reads
/// a dot as nesting, so `raw_data` also holds an `id` object; the endpoint
/// names are mapped to the event columns as well.
pub struct ZeekParser;

fn zstr(o: &Map<String, Value>, k: &str) -> Option<String> {
    match o.get(k)? {
        Value::String(s) if !s.is_empty() && s != "-" => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// `id.orig_h` as a flat key, or inside a nested `id` object.
fn zid(o: &Map<String, Value>, part: &str) -> Option<Value> {
    o.get(&format!("id.{part}"))
        .or_else(|| o.get("id").and_then(|id| id.get(part)))
        .filter(|v| !v.is_null())
        .cloned()
}

fn zid_str(o: &Map<String, Value>, part: &str) -> Option<String> {
    match zid(o, part)? {
        Value::String(s) if !s.is_empty() => Some(s),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn zeek_time(v: &Value) -> Option<DateTime<Utc>> {
    let from_f64 = |f: f64| {
        (f.is_finite() && (0.0..1e11).contains(&f))
            .then(|| DateTime::from_timestamp(f.floor() as i64, (f.fract() * 1e9) as u32))
            .flatten()
    };
    match v {
        Value::Number(n) => n.as_f64().and_then(from_f64),
        Value::String(s) => s
            .parse::<f64>()
            .ok()
            .and_then(from_f64)
            .or_else(|| time_from(v)),
        _ => None,
    }
}

/// Which Zeek log an object is from.
fn zeek_path(o: &Map<String, Value>) -> Option<String> {
    if let Some(p) = o.get("_path").and_then(Value::as_str) {
        return Some(p.to_string());
    }
    let has = |k: &str| o.contains_key(k);
    let kind = if has("query") {
        "dns"
    } else if has("method") || has("uri") {
        "http"
    } else if has("server_name") || has("cipher") || has("established") || has("curve") {
        "ssl"
    } else if has("conn_state") || has("orig_bytes") || has("orig_pkts") || has("proto") {
        "conn"
    } else {
        return None;
    };
    Some(kind.to_string())
}

impl Parser for ZeekParser {
    fn source_type(&self) -> &'static str {
        "zeek"
    }

    fn parse(&self, source_name: &str, line: &str) -> Result<Vec<Event>, ParseError> {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return Ok(vec![]); // TSV headers: this parser reads JSON only
        }
        let o = match serde_json::from_str::<Value>(line) {
            Ok(Value::Object(o)) => o,
            Ok(_) => return Err(ParseError::new("Zeek JSON log line must be an object")),
            Err(e) => return Err(ParseError::new(format!("invalid JSON: {e}"))),
        };
        let path = zeek_path(&o)
            .ok_or_else(|| ParseError::new("not a recognised Zeek log (conn, dns, http, ssl)"))?;
        let time = o
            .get("ts")
            .and_then(zeek_time)
            .ok_or_else(|| ParseError::new("Zeek log line without a usable ts"))?;
        let (src, dst) = (zid_str(&o, "orig_h"), zid_str(&o, "resp_h"));
        let sp = zid_str(&o, "orig_p").and_then(|p| port(&p));
        let dp = zid_str(&o, "resp_p").and_then(|p| port(&p));
        let proto = zstr(&o, "proto").unwrap_or_default();

        let mut e = Event::new(time, source_name, self.source_type());
        e.product_name = Some("Zeek".into());
        e.src_endpoint_ip = src.clone();
        e.dst_endpoint_ip = dst.clone();
        e.src_endpoint_port = sp;
        e.dst_endpoint_port = dp;
        let flow = endpoints(&proto, src.as_deref(), sp, dst.as_deref(), dp);
        e = match path.as_str() {
            "dns" => {
                e = e.with_class(ocsf::class::DNS_ACTIVITY, ocsf::activity::DNS_QUERY);
                e.message = Some(
                    [
                        zstr(&o, "qtype_name"),
                        zstr(&o, "query"),
                        zstr(&o, "rcode_name"),
                    ]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(" "),
                );
                e
            }
            "http" => {
                let method = zstr(&o, "method");
                e = e.with_class(
                    ocsf::class::HTTP_ACTIVITY,
                    method
                        .as_deref()
                        .map_or(ocsf::activity::OTHER, ocsf::activity::http_method),
                );
                let uri = zstr(&o, "uri").unwrap_or_default();
                let url = match zstr(&o, "host") {
                    Some(h) => format!("{h}{uri}"),
                    None => uri,
                };
                e.http_request_url = (!url.is_empty()).then_some(url);
                e.http_request_method = method;
                e.http_request_user_agent = zstr(&o, "user_agent");
                e.http_response_code = zstr(&o, "status_code").and_then(|c| c.parse().ok());
                e.message = Some(format!(
                    "{} {} {}",
                    e.http_request_method.as_deref().unwrap_or("-"),
                    e.http_request_url.as_deref().unwrap_or("-"),
                    e.http_response_code
                        .map(|c| c.to_string())
                        .unwrap_or_default()
                ));
                e
            }
            "conn" | "ssl" => {
                e = e.with_class(
                    ocsf::class::NETWORK_ACTIVITY,
                    ocsf::activity::NETWORK_TRAFFIC,
                );
                e.message = Some(match zstr(&o, "server_name") {
                    Some(n) => format!("{flow} {n}"),
                    None => flow,
                });
                e
            }
            other => {
                return Err(ParseError::new(format!("unsupported Zeek log: {other}")));
            }
        };
        let mut raw = o.clone();
        raw.insert("_path".into(), path.into());
        if !raw.get("id").is_some_and(Value::is_object) {
            let mut id = Map::new();
            for part in ["orig_h", "orig_p", "resp_h", "resp_p"] {
                if let Some(v) = zid(&o, part) {
                    id.insert(part.into(), v);
                }
            }
            if !id.is_empty() {
                raw.insert("id".into(), Value::Object(id));
            }
        }
        e.raw_data = Some(Value::Object(raw).to_string());
        Ok(vec![e])
    }
}

// ---- Suricata EVE ----

/// Suricata's EVE JSON output (`eve.json`), one record a line: `alert`,
/// `dns`, `http`, `tls` and `flow` records (and `anomaly`, `fileinfo`,
/// `ssh` as plain network events); `stats` and other housekeeping records
/// make no events.
///
/// * `alert`: a Detection Finding whose severity is the signature's
///   (Suricata 1 = high, 2 = medium, 3 = low, others informational), the
///   signature as the message and the alert's action (`allowed`, `blocked`)
///   as `action`.
/// * `dns`: DNS Activity; both the v2 layout (`dns.rrname`) and Suricata 8's
///   (`dns.queries[0].rrname`) are read.
/// * `http`: HTTP Activity with method, host + URL, user agent and status.
/// * `tls` and `flow`: Network Activity; the SNI or the flow's state goes in
///   the message.
///
/// The record stays in `raw_data` with Suricata's own names, plus `_path`
/// (the event type, as Zeek names its logs) and, for DNS, `query`, so
/// Sigma's `dns`, `proxy` and `firewall` categories read Zeek and Suricata
/// alike.
pub struct SuricataEveParser;

fn suricata_time(v: &Value) -> Option<DateTime<Utc>> {
    let s = v.as_str()?;
    // `2026-11-26T10:00:00.123456+0000`: RFC 3339 needs the colon.
    DateTime::parse_from_rfc3339(s)
        .or_else(|_| DateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f%z"))
        .ok()
        .map(|d| d.with_timezone(&Utc))
}

/// Suricata's signature severity (1 highest) as an OCSF severity id.
pub fn suricata_severity(n: i64) -> i32 {
    match n {
        1 => ocsf::severity::HIGH,
        2 => ocsf::severity::MEDIUM,
        3 => ocsf::severity::LOW,
        _ => ocsf::severity::INFORMATIONAL,
    }
}

fn at<'a>(o: &'a Map<String, Value>, path: &str) -> Option<&'a Value> {
    let mut parts = path.split('.');
    let mut cur = o.get(parts.next()?)?;
    for p in parts {
        cur = cur.get(p)?;
    }
    Some(cur)
}

fn at_str(o: &Map<String, Value>, path: &str) -> Option<String> {
    match at(o, path)? {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

impl Parser for SuricataEveParser {
    fn source_type(&self) -> &'static str {
        "suricata"
    }

    fn parse(&self, source_name: &str, line: &str) -> Result<Vec<Event>, ParseError> {
        let line = line.trim();
        if line.is_empty() {
            return Ok(vec![]);
        }
        let mut o = match serde_json::from_str::<Value>(line) {
            Ok(Value::Object(o)) => o,
            Ok(_) => return Err(ParseError::new("EVE record must be a JSON object")),
            Err(e) => return Err(ParseError::new(format!("invalid JSON: {e}"))),
        };
        let kind = at_str(&o, "event_type")
            .ok_or_else(|| ParseError::new("EVE record without event_type"))?;
        if matches!(kind.as_str(), "stats" | "netflow" | "engine") {
            return Ok(vec![]);
        }
        let time = o
            .get("timestamp")
            .and_then(suricata_time)
            .ok_or_else(|| ParseError::new("EVE record without a usable timestamp"))?;
        let src = at_str(&o, "src_ip");
        let dst = at_str(&o, "dest_ip");
        let sp = at(&o, "src_port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok());
        let dp = at(&o, "dest_port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok());
        let proto = at_str(&o, "proto").unwrap_or_default().to_lowercase();
        let flow = endpoints(&proto, src.as_deref(), sp, dst.as_deref(), dp);

        let mut e = Event::new(time, source_name, self.source_type());
        e.product_name = Some("Suricata".into());
        e.product_vendor_name = Some("OISF".into());
        e.device_hostname = at_str(&o, "host");
        e.src_endpoint_ip = src;
        e.dst_endpoint_ip = dst;
        e.src_endpoint_port = sp;
        e.dst_endpoint_port = dp;
        match kind.as_str() {
            "alert" => {
                e = e.with_class(ocsf::class::DETECTION_FINDING, 1);
                e.severity_id = at(&o, "alert.severity")
                    .and_then(Value::as_i64)
                    .map_or(ocsf::severity::INFORMATIONAL, suricata_severity);
                e.action = at_str(&o, "alert.action");
                let sig = at_str(&o, "alert.signature").unwrap_or_else(|| "Suricata alert".into());
                e.message = Some(format!("{sig} ({flow})"));
                if let Some(h) = at(&o, "http") {
                    let h = h.as_object().cloned().unwrap_or_default();
                    e.http_request_method = at_str(&h, "http_method");
                    e.http_request_url = at_str(&h, "url");
                    e.http_request_user_agent = at_str(&h, "http_user_agent");
                }
            }
            "dns" => {
                e = e.with_class(ocsf::class::DNS_ACTIVITY, ocsf::activity::DNS_QUERY);
                let name = at_str(&o, "dns.rrname").or_else(|| {
                    at(&o, "dns.queries")
                        .and_then(|q| q.get(0))
                        .and_then(|q| q.get("rrname"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                });
                let rtype = at_str(&o, "dns.rrtype").or_else(|| {
                    at(&o, "dns.queries")
                        .and_then(|q| q.get(0))
                        .and_then(|q| q.get("rrtype"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                });
                e.message = Some(
                    [
                        at_str(&o, "dns.type"),
                        rtype,
                        name.clone(),
                        at_str(&o, "dns.rcode"),
                    ]
                    .into_iter()
                    .flatten()
                    .collect::<Vec<_>>()
                    .join(" "),
                );
                if let Some(n) = name {
                    o.entry("query").or_insert(Value::String(n));
                }
            }
            "http" => {
                let method = at_str(&o, "http.http_method");
                e = e.with_class(
                    ocsf::class::HTTP_ACTIVITY,
                    method
                        .as_deref()
                        .map_or(ocsf::activity::OTHER, ocsf::activity::http_method),
                );
                let url = at_str(&o, "http.url").unwrap_or_default();
                let url = match at_str(&o, "http.hostname") {
                    Some(h) if url.starts_with('/') => format!("{h}{url}"),
                    _ => url,
                };
                e.http_request_url = (!url.is_empty()).then_some(url);
                e.http_request_method = method;
                e.http_request_user_agent = at_str(&o, "http.http_user_agent");
                e.http_response_code = at(&o, "http.status")
                    .and_then(|v| v.as_i64().or_else(|| v.as_str()?.parse().ok()))
                    .and_then(|c| i32::try_from(c).ok());
                e.message = Some(format!(
                    "{} {} {}",
                    e.http_request_method.as_deref().unwrap_or("-"),
                    e.http_request_url.as_deref().unwrap_or("-"),
                    e.http_response_code
                        .map(|c| c.to_string())
                        .unwrap_or_default()
                ));
            }
            _ => {
                e = e.with_class(
                    ocsf::class::NETWORK_ACTIVITY,
                    ocsf::activity::NETWORK_TRAFFIC,
                );
                let detail = match kind.as_str() {
                    "tls" => at_str(&o, "tls.sni"),
                    "flow" => at_str(&o, "flow.state"),
                    _ => None,
                };
                e.message = Some(match detail {
                    Some(d) => format!("{kind} {flow} {d}"),
                    None => format!("{kind} {flow}"),
                });
            }
        }
        o.insert("_path".into(), Value::String(kind));
        e.raw_data = Some(Value::Object(o).to_string());
        Ok(vec![e])
    }
}

// ---- netfilter ----

/// Kernel firewall log lines from iptables/nftables `LOG` rules and UFW:
///
/// ```text
/// Dec  3 01:02:03 fw01 kernel: [ 1234.5] [UFW BLOCK] IN=eth0 OUT= MAC=... SRC=203.0.113.9 DST=10.0.0.5 LEN=60 ... PROTO=TCP SPT=44321 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0
/// ```
///
/// With or without a syslog header. `action` is `Denied` when the log
/// prefix says BLOCK, DROP, REJECT or DENY, `Allowed` for ALLOW or ACCEPT.
pub struct NetfilterParser;

/// The log prefix: the text before `IN=`, without the kernel timestamp.
fn netfilter_prefix(head: &str) -> Option<String> {
    let mut h = head.trim();
    if let Some(rest) = h.strip_prefix('[')
        && let Some((inner, after)) = rest.split_once(']')
        && inner.trim().parse::<f64>().is_ok()
    {
        h = after.trim();
    }
    (!h.is_empty()).then(|| h.to_string())
}

fn netfilter_action(prefix: &str) -> Option<&'static str> {
    let p = prefix.to_ascii_uppercase();
    let has = |words: &[&str]| words.iter().any(|w| p.contains(w));
    if has(&["BLOCK", "DROP", "REJECT", "DENY", "DENIED"]) {
        Some("Denied")
    } else if has(&["ALLOW", "ACCEPT"]) {
        Some("Allowed")
    } else {
        None
    }
}

impl Parser for NetfilterParser {
    fn source_type(&self) -> &'static str {
        "linux:netfilter"
    }

    fn parse(&self, source_name: &str, line: &str) -> Result<Vec<Event>, ParseError> {
        let un = syslog::unwrap_line(line);
        let body = un.body.as_str();
        let at = body
            .find("IN=")
            .or_else(|| body.find("SRC="))
            .ok_or_else(|| ParseError::new("not a netfilter log line: no IN= or SRC="))?;
        let prefix = netfilter_prefix(&body[..at]);
        let mut pairs: Vec<(&str, &str)> = Vec::new();
        for tok in body[at..].split_whitespace() {
            if let Some((k, v)) = tok.split_once('=')
                && !k.is_empty()
                && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                pairs.push((k, v));
            }
        }
        let get = |k: &str| {
            pairs
                .iter()
                .find(|(key, _)| *key == k)
                .map(|(_, v)| *v)
                .filter(|v| !v.is_empty())
        };
        let src = get("SRC").ok_or_else(|| ParseError::new("netfilter line without SRC="))?;
        let dst = get("DST");
        let action = prefix.as_deref().and_then(netfilter_action);
        let denied = action == Some("Denied");
        let mut e = Event::new(
            un.time.unwrap_or_else(Utc::now),
            source_name,
            self.source_type(),
        )
        .with_class(
            ocsf::class::NETWORK_ACTIVITY,
            if denied {
                ocsf::activity::NETWORK_REFUSE
            } else {
                ocsf::activity::NETWORK_TRAFFIC
            },
        );
        e.product_name = Some("netfilter".into());
        e.product_vendor_name = Some("Linux".into());
        e.device_hostname = un.hostname;
        e.action = action.map(str::to_string);
        e.src_endpoint_ip = Some(src.to_string());
        e.dst_endpoint_ip = dst.map(str::to_string);
        e.src_endpoint_port = get("SPT").and_then(port);
        e.dst_endpoint_port = get("DPT").and_then(port);
        let proto = get("PROTO").unwrap_or("?").to_ascii_lowercase();
        e.message = Some(format!(
            "{}{}",
            prefix
                .as_deref()
                .map(|p| format!("{p} "))
                .unwrap_or_default(),
            endpoints(
                &proto,
                Some(src),
                e.src_endpoint_port,
                dst,
                e.dst_endpoint_port
            )
        ));
        let mut raw = Map::new();
        for (k, v) in &pairs {
            raw.entry((*k).to_string())
                .or_insert_with(|| (*v).to_string().into());
        }
        if let Some(p) = &prefix {
            raw.insert("prefix".into(), p.clone().into());
        }
        e.raw_data = Some(Value::Object(raw).to_string());
        Ok(vec![e])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(e: &Event) -> Value {
        serde_json::from_str(e.raw_data.as_deref().unwrap()).unwrap()
    }

    // ---- VPC flow ----

    #[test]
    fn vpc_flow_accept_and_reject() {
        let p = AwsVpcFlowParser;
        let v = p
            .parse(
                "flow",
                "2 123456789010 eni-0a1b2c3d 10.0.0.5 203.0.113.9 44321 22 6 10 840 1796180520 1796180580 REJECT OK",
            )
            .unwrap();
        assert_eq!(v.len(), 1);
        let e = &v[0];
        assert_eq!(e.source_type, "aws:vpcflow");
        assert_eq!(e.class_uid, ocsf::class::NETWORK_ACTIVITY);
        assert_eq!(e.time.timestamp(), 1_796_180_520);
        assert_eq!(e.src_endpoint_ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(e.dst_endpoint_ip.as_deref(), Some("203.0.113.9"));
        assert_eq!(e.src_endpoint_port, Some(44321));
        assert_eq!(e.dst_endpoint_port, Some(22));
        assert_eq!(e.action.as_deref(), Some("REJECT"));
        assert_eq!(e.status.as_deref(), Some("OK"));
        assert_eq!(e.cloud_provider.as_deref(), Some("aws"));
        assert_eq!(e.cloud_account_uid.as_deref(), Some("123456789010"));
        assert_eq!(e.activity_id, ocsf::activity::NETWORK_REFUSE);
        let r = raw(e);
        assert_eq!(r["srcaddr"], "10.0.0.5");
        assert_eq!(r["dstport"], "22");
        assert_eq!(r["protocol"], "6");
        assert_eq!(r["bytes"], "840");
        assert_eq!(r["log-status"], "OK");

        let ok = p
            .parse(
                "flow",
                "2 123456789010 eni-0a1b2c3d 10.0.0.5 10.0.1.9 55000 5432 6 12 1500 1796180521 1796180581 ACCEPT OK",
            )
            .unwrap();
        assert_eq!(ok[0].action.as_deref(), Some("ACCEPT"));
        assert_eq!(ok[0].activity_id, ocsf::activity::NETWORK_TRAFFIC);
    }

    #[test]
    fn vpc_flow_skips_headers_and_nodata() {
        let p = AwsVpcFlowParser;
        assert!(
            p.parse("f", "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status")
                .unwrap()
                .is_empty()
        );
        assert!(
            p.parse(
                "f",
                "2 123456789010 eni-0a1b2c3d - - - - - - - 1796180520 1796180580 - NODATA"
            )
            .unwrap()
            .is_empty()
        );
        assert!(
            p.parse(
                "f",
                "2 123456789010 eni-0a1b2c3d - - - - - - - 1796180520 1796180580 - SKIPDATA"
            )
            .unwrap()
            .is_empty()
        );
        assert!(p.parse("f", "").unwrap().is_empty());
    }

    #[test]
    fn vpc_flow_bad_lines_are_errors() {
        let p = AwsVpcFlowParser;
        assert!(p.parse("f", "2 123 eni-1 10.0.0.1").is_err());
        assert!(
            p.parse("f", "hello world this is not a flow log line at all, no")
                .is_err()
        );
        assert!(
            p.parse("f", "2 123 eni-1 10.0.0.1 10.0.0.2 1 2 6 1 1 x y ACCEPT OK")
                .is_err()
        );
        assert!(p.parse("f", "é é é é é é é é é é é é é é").is_err());
    }

    // ---- Zeek ----

    fn zeek(line: &str) -> Event {
        let mut v = ZeekParser.parse("zeek", line).unwrap();
        assert_eq!(v.len(), 1);
        v.remove(0)
    }

    #[test]
    fn zeek_dns() {
        let e = zeek(
            r#"{"ts":1796180520.123456,"uid":"CYa7kV3TZmJ0c9Rm4","id.orig_h":"10.0.0.5","id.orig_p":53012,"id.resp_h":"10.0.0.2","id.resp_p":53,"proto":"udp","trans_id":4242,"query":"x7q.ntfy.sh","qclass":1,"qclass_name":"C_INTERNET","qtype":1,"qtype_name":"A","rcode":0,"rcode_name":"NOERROR","AA":false,"answers":["203.0.113.50"],"TTLs":[60.0]}"#,
        );
        assert_eq!(e.source_type, "zeek");
        assert_eq!(e.class_uid, ocsf::class::DNS_ACTIVITY);
        assert_eq!(e.time.timestamp_millis(), 1_796_180_520_123);
        assert_eq!(e.src_endpoint_ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(e.src_endpoint_port, Some(53012));
        assert_eq!(e.dst_endpoint_port, Some(53));
        assert_eq!(e.message.as_deref(), Some("A x7q.ntfy.sh NOERROR"));
        let r = raw(&e);
        assert_eq!(r["_path"], "dns");
        assert_eq!(r["query"], "x7q.ntfy.sh");
        assert_eq!(r["id.orig_h"], "10.0.0.5");
        assert_eq!(r["id"]["orig_h"], "10.0.0.5");
        assert_eq!(r["id"]["resp_p"], 53);
    }

    #[test]
    fn zeek_http_with_iso_time_and_path() {
        let e = zeek(
            r#"{"_path":"http","ts":"2026-12-03T01:02:03.500Z","uid":"C1","id.orig_h":"10.0.0.5","id.orig_p":40000,"id.resp_h":"10.0.0.9","id.resp_p":80,"trans_depth":1,"method":"POST","host":"intranet.corp","uri":"/upload.php?x=1","user_agent":"curl/8.5","status_code":200}"#,
        );
        assert_eq!(e.class_uid, ocsf::class::HTTP_ACTIVITY);
        assert_eq!(e.activity_id, ocsf::activity::HTTP_POST);
        assert_eq!(e.time.timestamp_millis(), 1_796_259_723_500);
        assert_eq!(e.http_request_method.as_deref(), Some("POST"));
        assert_eq!(
            e.http_request_url.as_deref(),
            Some("intranet.corp/upload.php?x=1")
        );
        assert_eq!(e.http_request_user_agent.as_deref(), Some("curl/8.5"));
        assert_eq!(e.http_response_code, Some(200));
        assert_eq!(raw(&e)["uri"], "/upload.php?x=1");
    }

    #[test]
    fn zeek_conn_and_ssl_detected_by_fields() {
        let c = zeek(
            r#"{"ts":1796180520.0,"uid":"C2","id.orig_h":"10.0.0.5","id.orig_p":44321,"id.resp_h":"203.0.113.9","id.resp_p":443,"proto":"tcp","service":"ssl","duration":1.5,"orig_bytes":517,"resp_bytes":4000,"conn_state":"SF"}"#,
        );
        assert_eq!(c.class_uid, ocsf::class::NETWORK_ACTIVITY);
        assert_eq!(raw(&c)["_path"], "conn");
        let s = zeek(
            r#"{"ts":1796180520.0,"uid":"C2","id.orig_h":"10.0.0.5","id.orig_p":44321,"id.resp_h":"203.0.113.9","id.resp_p":443,"version":"TLSv13","cipher":"TLS_AES_128_GCM_SHA256","server_name":"example.com","established":true}"#,
        );
        assert_eq!(s.class_uid, ocsf::class::NETWORK_ACTIVITY);
        assert_eq!(raw(&s)["_path"], "ssl");
        assert!(s.message.unwrap().ends_with("example.com"));
    }

    #[test]
    fn zeek_nested_id_is_read() {
        let e = zeek(
            r#"{"ts":1796180520,"id":{"orig_h":"10.1.1.1","orig_p":1,"resp_h":"10.1.1.2","resp_p":2},"proto":"udp"}"#,
        );
        assert_eq!(e.src_endpoint_ip.as_deref(), Some("10.1.1.1"));
        assert_eq!(e.dst_endpoint_port, Some(2));
    }

    #[test]
    fn zeek_bad_input_is_an_error_or_skipped() {
        let p = ZeekParser;
        assert!(p.parse("z", "not json").is_err());
        assert!(p.parse("z", "[1,2]").is_err());
        assert!(p.parse("z", r#"{"hello":"world"}"#).is_err());
        assert!(p.parse("z", r#"{"proto":"tcp"}"#).is_err()); // no ts
        assert!(p.parse("z", r#"{"ts":"yesterday","proto":"tcp"}"#).is_err());
        assert!(p.parse("z", r#"{"ts":1e400,"proto":"tcp"}"#).is_err());
        assert!(p.parse("z", r#"{"_path":"files","ts":1.0}"#).is_err());
        assert!(p.parse("z", "#separator \\x09").unwrap().is_empty());
        assert!(p.parse("z", "é").is_err());
    }

    // ---- netfilter ----

    fn eve(line: &str) -> Event {
        let mut v = SuricataEveParser.parse("ids", line).unwrap();
        assert_eq!(v.len(), 1);
        v.remove(0)
    }

    #[test]
    fn suricata_alert_keeps_signature_severity() {
        let e = eve(
            r#"{"timestamp":"2026-11-26T10:00:00.123456+0000","flow_id":1,"event_type":"alert","src_ip":"203.0.113.9","src_port":44321,"dest_ip":"10.0.0.5","dest_port":80,"proto":"TCP","host":"sensor1","alert":{"action":"allowed","gid":1,"signature_id":2024897,"rev":3,"signature":"ET EXPLOIT Apache Struts RCE","category":"Attempted Administrator Privilege Gain","severity":1},"http":{"hostname":"web","url":"/x","http_method":"POST"}}"#,
        );
        assert_eq!(e.source_type, "suricata");
        assert_eq!(e.class_uid, ocsf::class::DETECTION_FINDING);
        assert_eq!(e.severity_id, ocsf::severity::HIGH);
        assert_eq!(e.action.as_deref(), Some("allowed"));
        assert_eq!(e.device_hostname.as_deref(), Some("sensor1"));
        assert_eq!(e.dst_endpoint_port, Some(80));
        assert!(
            e.message
                .unwrap()
                .starts_with("ET EXPLOIT Apache Struts RCE")
        );
        assert_eq!(e.time.to_rfc3339(), "2026-11-26T10:00:00.123456+00:00");
        let raw = raw(&eve(
            r#"{"timestamp":"2026-11-26T10:00:00+00:00","event_type":"alert","alert":{"severity":3}}"#,
        ));
        assert_eq!(raw["_path"], "alert");
        assert_eq!(suricata_severity(3), ocsf::severity::LOW);
        assert_eq!(suricata_severity(4), ocsf::severity::INFORMATIONAL);
    }

    #[test]
    fn suricata_dns_both_layouts_http_tls_flow() {
        let v2 = eve(
            r#"{"timestamp":"2026-11-26T10:00:01.000000+0000","event_type":"dns","src_ip":"10.0.0.5","dest_ip":"10.0.0.2","proto":"UDP","dns":{"type":"query","rrname":"x.oast.fun","rrtype":"A"}}"#,
        );
        assert_eq!(v2.class_uid, ocsf::class::DNS_ACTIVITY);
        assert_eq!(raw(&v2)["query"], "x.oast.fun");
        assert_eq!(raw(&v2)["_path"], "dns");
        let v3 = eve(
            r#"{"timestamp":"2026-11-26T10:00:01.000000+0000","event_type":"dns","dns":{"type":"request","queries":[{"rrname":"example.org","rrtype":"AAAA"}]}}"#,
        );
        assert_eq!(raw(&v3)["query"], "example.org");
        let h = eve(
            r#"{"timestamp":"2026-11-26T10:00:02.000000+0000","event_type":"http","src_ip":"10.0.0.5","dest_ip":"198.51.100.7","dest_port":80,"proto":"TCP","http":{"hostname":"198.51.100.7","url":"/a.sh","http_user_agent":"curl/8.5","http_method":"GET","status":200}}"#,
        );
        assert_eq!(h.class_uid, ocsf::class::HTTP_ACTIVITY);
        assert_eq!(h.http_request_url.as_deref(), Some("198.51.100.7/a.sh"));
        assert_eq!(h.http_response_code, Some(200));
        let t = eve(
            r#"{"timestamp":"2026-11-26T10:00:03.000000+0000","event_type":"tls","src_ip":"10.0.0.5","dest_ip":"192.0.2.1","dest_port":443,"proto":"TCP","tls":{"sni":"evil.example"}}"#,
        );
        assert_eq!(t.class_uid, ocsf::class::NETWORK_ACTIVITY);
        assert!(t.message.unwrap().ends_with("evil.example"));
        let f = eve(
            r#"{"timestamp":"2026-11-26T10:00:04.000000+0000","event_type":"flow","src_ip":"10.0.0.5","dest_ip":"192.0.2.1","proto":"TCP","flow":{"state":"closed"}}"#,
        );
        assert!(f.message.unwrap().starts_with("flow tcp"));
    }

    #[test]
    fn suricata_skips_stats_and_refuses_junk() {
        assert!(
            SuricataEveParser
                .parse(
                    "ids",
                    r#"{"timestamp":"2026-11-26T10:00:00+0000","event_type":"stats","stats":{}}"#
                )
                .unwrap()
                .is_empty()
        );
        assert!(SuricataEveParser.parse("ids", "[1]").is_err());
        assert!(
            SuricataEveParser
                .parse("ids", r#"{"timestamp":"x","event_type":"dns"}"#)
                .is_err()
        );
        assert!(
            SuricataEveParser
                .parse("ids", r#"{"event_type":"dns"}"#)
                .is_err()
        );
        assert!(SuricataEveParser.parse("ids", "{").is_err());
    }

    #[test]
    fn netfilter_ufw_block_with_syslog_header() {
        let p = NetfilterParser;
        let v = p
            .parse(
                "fw",
                "<4>Dec  3 01:02:03 fw01 kernel: [ 1234.567890] [UFW BLOCK] IN=eth0 OUT= MAC=00:11:22:33:44:55:66:77:88:99:aa:bb:08:00 SRC=203.0.113.9 DST=10.0.0.5 LEN=60 TOS=0x00 PREC=0x00 TTL=52 ID=54321 DF PROTO=TCP SPT=44321 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0",
            )
            .unwrap();
        let e = &v[0];
        assert_eq!(e.source_type, "linux:netfilter");
        assert_eq!(e.class_uid, ocsf::class::NETWORK_ACTIVITY);
        assert_eq!(e.action.as_deref(), Some("Denied"));
        assert_eq!(e.device_hostname.as_deref(), Some("fw01"));
        assert_eq!(e.src_endpoint_ip.as_deref(), Some("203.0.113.9"));
        assert_eq!(e.dst_endpoint_ip.as_deref(), Some("10.0.0.5"));
        assert_eq!(e.src_endpoint_port, Some(44321));
        assert_eq!(e.dst_endpoint_port, Some(22));
        let r = raw(e);
        assert_eq!(r["prefix"], "[UFW BLOCK]");
        assert_eq!(r["IN"], "eth0");
        assert_eq!(r["PROTO"], "TCP");
        assert_eq!(r["TTL"], "52");
    }

    #[test]
    fn netfilter_without_syslog_header_and_allow() {
        let p = NetfilterParser;
        let e = &p
            .parse(
                "fw",
                "[UFW ALLOW] IN=lo OUT= SRC=127.0.0.1 DST=127.0.0.1 LEN=52 PROTO=UDP SPT=5353 DPT=5353 LEN=32",
            )
            .unwrap()[0];
        assert_eq!(e.action.as_deref(), Some("Allowed"));
        assert_eq!(e.device_hostname, None);
        // iptables --log-prefix "DROP: " and the BSD stamp without <PRI>.
        let e = &p
            .parse(
                "fw",
                "Dec  3 01:02:03 gw kernel: [99.1] DROP: IN=eth1 OUT=eth0 SRC=10.9.9.9 DST=8.8.8.8 PROTO=ICMP TYPE=8 CODE=0",
            )
            .unwrap()[0];
        assert_eq!(e.action.as_deref(), Some("Denied"));
        assert_eq!(e.device_hostname.as_deref(), Some("gw"));
        assert_eq!(e.src_endpoint_port, None);
        assert_eq!(raw(e)["prefix"], "DROP:");
        // No prefix: no action.
        let e = &p
            .parse(
                "fw",
                "IN=eth0 OUT= SRC=1.2.3.4 DST=5.6.7.8 PROTO=TCP SPT=1 DPT=2",
            )
            .unwrap()[0];
        assert_eq!(e.action, None);
        assert!(raw(e).get("prefix").is_none());
    }

    #[test]
    fn netfilter_rsyslog_file_format_and_ipv6() {
        let e = &NetfilterParser
            .parse(
                "fw",
                "2026-12-03T01:02:03.123456+00:00 fw02 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=2001:db8::1 DST=2001:db8::2 PROTO=TCP SPT=1000 DPT=443",
            )
            .unwrap()[0];
        assert_eq!(e.device_hostname.as_deref(), Some("fw02"));
        assert_eq!(e.time.timestamp(), 1_796_259_723);
        assert_eq!(e.src_endpoint_ip.as_deref(), Some("2001:db8::1"));
    }

    #[test]
    fn netfilter_bad_lines_are_errors_not_panics() {
        let p = NetfilterParser;
        assert!(p.parse("fw", "").is_err());
        assert!(p.parse("fw", "just some kernel text").is_err());
        assert!(p.parse("fw", "IN=eth0 OUT= DST=1.2.3.4").is_err()); // no SRC
        assert!(p.parse("fw", "<4>é é é é é é é é é é IN=é é é").is_err());
        assert!(p.parse("fw", "é[UFW BLOCK]é IN=é SRC=é DST=é").is_ok());
        assert!(p.parse("fw", "<999>Dec  3 é").is_err());
    }
}
