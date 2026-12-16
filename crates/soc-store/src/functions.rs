//! SQL functions that some backends run beyond DataFusion's built-ins.
//!
//! The query layer checks SQL on a local DataFusion context, which only knows
//! DataFusion's functions. Each [`Store`](crate::Store) lists the functions
//! from [`BACKEND_FUNCTIONS`] that it can run, so the checker can plan them
//! and refuse the others with a clear error before anything runs.
//!
//! Most are search predicates (string arguments, boolean result); the JSON
//! functions read fields out of `raw_data` for detection rules.

use std::sync::Arc;

use datafusion::arrow::array::{Array, ArrayRef, BooleanArray, StringArray};
use datafusion::arrow::compute::cast;
use datafusion::arrow::datatypes::DataType;
use datafusion::common::{Result as DfResult, ScalarValue, exec_err};
use datafusion::logical_expr::{
    ColumnarValue, ScalarFunctionArgs, ScalarUDF, ScalarUDFImpl, Signature, Volatility,
};

/// A backend-specific SQL function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
pub struct SqlFunction {
    pub name: &'static str,
    /// Number of arguments.
    pub args: usize,
    /// One line on how to use it, for prompts and docs.
    pub usage: &'static str,
    /// Argument and result types, for the query checker.
    #[serde(skip)]
    pub kind: FnKind,
}

/// Types of a backend function, as the query checker plans it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FnKind {
    /// Text arguments, boolean result.
    Predicate,
    /// Text to a JSON value (GreptimeDB: binary JSONB).
    ParseJson,
    /// JSON value and a path to text.
    JsonGetString,
}

/// GreptimeDB's whole-term match: `matches_term(text, term)`.
pub const MATCHES_TERM: SqlFunction = SqlFunction {
    name: "matches_term",
    args: 2,
    usage: "matches_term(message, 'word') is true when the text contains the word or phrase \
            as a whole term (not part of a longer word); it is case-sensitive, so use \
            matches_term(lower(message), 'word') with a lowercase word for any case; \
            it uses the full-text index on message and raw_data",
    kind: FnKind::Predicate,
};

/// GreptimeDB's full-text query: `matches(text, query)`, with its own query
/// syntax (`a OR b`, `+required`, `-excluded`, `"a phrase"`).
pub const MATCHES: SqlFunction = SqlFunction {
    name: "matches",
    args: 2,
    usage: "matches(message, 'error -timeout') runs a full-text query on message or raw_data \
            (terms, AND, OR, +required, -excluded, \"phrases\")",
    kind: FnKind::Predicate,
};

/// GreptimeDB's JSON parser: `parse_json(text)`. Fails the query on text
/// that is not JSON, so only call it on rows known to hold JSON (inside
/// `CASE WHEN source_type IN (...) THEN ... END`).
pub const PARSE_JSON: SqlFunction = SqlFunction {
    name: "parse_json",
    args: 1,
    usage: "parse_json(raw_data) parses the original JSON record; it fails on text that is \
            not JSON, so always guard it: CASE WHEN source_type IN ('aws:cloudtrail', \
            'gcp:audit', 'm365:audit') THEN json_get_string(parse_json(raw_data), 'path') END",
    kind: FnKind::ParseJson,
};

/// GreptimeDB's JSON field reader: `json_get_string(json, 'a.b[0].c')`.
/// Strings, numbers and booleans come back as text; objects, arrays, nulls
/// and missing paths as NULL.
pub const JSON_GET_STRING: SqlFunction = SqlFunction {
    name: "json_get_string",
    args: 2,
    usage: "json_get_string(parse_json(raw_data), 'userIdentity.type') reads a field of the \
            original JSON record as text",
    kind: FnKind::JsonGetString,
};

/// GreptimeDB's `ipv4_in_range(ip, 'net/len')`. Fails the query on text
/// that is not an IPv4 address (an empty string too), so guard it.
pub const IPV4_IN_RANGE: SqlFunction = SqlFunction {
    name: "ipv4_in_range",
    args: 2,
    usage: "ipv4_in_range(src_endpoint_ip, '10.0.0.0/8') is true for addresses in the range; \
            it fails on text that is not an IPv4 address, so in pipes prefer \
            cidrmatch('10.0.0.0/8', src_endpoint_ip), which guards it",
    kind: FnKind::Predicate,
};

/// GreptimeDB's `ipv6_in_range(ip, 'net/len')`; fails like
/// [`IPV4_IN_RANGE`] on text that is not an IPv6 address.
pub const IPV6_IN_RANGE: SqlFunction = SqlFunction {
    name: "ipv6_in_range",
    args: 2,
    usage: "ipv6_in_range(src_endpoint_ip, '2001:db8::/32') is true for addresses in the range; \
            it fails on text that is not an IPv6 address, so guard it",
    kind: FnKind::Predicate,
};

/// Every backend-specific function the query layer knows about.
pub static BACKEND_FUNCTIONS: &[SqlFunction] = &[
    MATCHES_TERM,
    MATCHES,
    PARSE_JSON,
    JSON_GET_STRING,
    IPV4_IN_RANGE,
    IPV6_IN_RANGE,
];

/// Character classes that decide where a term may start and end. They follow
/// GreptimeDB's `term_token::classify_char`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CharClass {
    /// `[0-9A-Za-z]`.
    AsciiWord,
    /// Characters of the Han script.
    Han,
    /// Other alphanumerics, such as `é` or `д`.
    UnicodeWord,
    /// Everything else, including `_`.
    Other,
}

fn classify(c: char) -> CharClass {
    use icu_properties::props::Script;
    use icu_properties::{CodePointMapData, CodePointMapDataBorrowed};
    static SCRIPT: CodePointMapDataBorrowed<'static, Script> = CodePointMapData::<Script>::new();
    if c.is_ascii_alphanumeric() {
        CharClass::AsciiWord
    } else if SCRIPT.get(c) == Script::Han {
        CharClass::Han
    } else if c.is_alphanumeric() {
        CharClass::UnicodeWord
    } else {
        CharClass::Other
    }
}

/// Which neighbours end a term, by what the term contains.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TermKind {
    /// Only ASCII word characters: an ASCII letter or digit next to it blocks.
    Ascii,
    /// Non-ASCII letters: any letter, digit or Han character blocks.
    Unicode,
    /// Han characters: a plain substring is enough.
    Han,
}

fn term_kind(term: &str) -> TermKind {
    let mut kind = TermKind::Ascii;
    for c in term.chars() {
        match classify(c) {
            CharClass::Han => return TermKind::Han,
            CharClass::UnicodeWord => kind = TermKind::Unicode,
            _ => {}
        }
    }
    kind
}

fn boundary_ok(kind: TermKind, neighbour: Option<char>) -> bool {
    let class = neighbour.map(classify);
    match kind {
        TermKind::Ascii => class != Some(CharClass::AsciiWord),
        TermKind::Unicode => matches!(class, None | Some(CharClass::Other)),
        TermKind::Han => true,
    }
}

/// Whether `text` contains `term` as a whole term, with the rules of
/// GreptimeDB's `matches_term`:
///
/// - The match is exact and case-sensitive; spaces in the term are literal,
///   so a term can be a phrase.
/// - An ASCII term may not touch an ASCII letter or digit (`_` and
///   punctuation are boundaries); a term with other letters may not touch
///   any letter, digit or Han character; a term with Han characters matches
///   anywhere.
/// - A term that starts or ends with punctuation needs no boundary on that
///   side.
/// - An empty term matches only empty text.
pub fn matches_term(text: &str, term: &str) -> bool {
    let (Some(first), Some(last)) = (term.chars().next(), term.chars().next_back()) else {
        return text.is_empty();
    };
    let kind = term_kind(term);
    let open_start = classify(first) == CharClass::Other;
    let open_end = classify(last) == CharClass::Other;
    let mut from = 0;
    while let Some(i) = text[from..].find(term) {
        let at = from + i;
        let end = at + term.len();
        let before = open_start || boundary_ok(kind, text[..at].chars().next_back());
        let after = open_end || boundary_ok(kind, text[end..].chars().next());
        if before && after {
            return true;
        }
        from = at + first.len_utf8();
    }
    false
}

/// `matches_term` as a DataFusion function, for backends built on DataFusion.
pub fn matches_term_udf() -> ScalarUDF {
    ScalarUDF::new_from_impl(MatchesTerm {
        signature: Signature::string(2, Volatility::Immutable),
    })
}

#[derive(Debug, PartialEq, Eq, Hash)]
struct MatchesTerm {
    signature: Signature,
}

impl ScalarUDFImpl for MatchesTerm {
    fn name(&self) -> &str {
        MATCHES_TERM.name
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    fn return_type(&self, _: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Boolean)
    }

    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let [text, term] = args.args.as_slice() else {
            return exec_err!("matches_term takes two arguments");
        };
        // The usual call has a literal term; handle that without an array.
        if let ColumnarValue::Scalar(term) = term {
            let term = utf8_scalar(term)?;
            return Ok(match text {
                ColumnarValue::Scalar(text) => {
                    let out = match (utf8_scalar(text)?, term) {
                        (Some(text), Some(term)) => Some(matches_term(&text, &term)),
                        _ => None,
                    };
                    ColumnarValue::Scalar(ScalarValue::Boolean(out))
                }
                ColumnarValue::Array(text) => {
                    let text = utf8_array(text)?;
                    let out: BooleanArray = match term {
                        Some(term) => text
                            .iter()
                            .map(|t| t.map(|t| matches_term(t, &term)))
                            .collect(),
                        None => BooleanArray::new_null(text.len()),
                    };
                    ColumnarValue::Array(Arc::new(out))
                }
            });
        }
        let text = utf8_array(&text.to_array(args.number_rows)?)?;
        let term = utf8_array(&term.to_array(args.number_rows)?)?;
        let out: BooleanArray = text
            .iter()
            .zip(term.iter())
            .map(|(a, b)| Some(matches_term(a?, b?)))
            .collect();
        Ok(ColumnarValue::Array(Arc::new(out)))
    }
}

fn utf8_scalar(v: &ScalarValue) -> DfResult<Option<String>> {
    match v.cast_to(&DataType::Utf8)? {
        ScalarValue::Utf8(s) => Ok(s),
        other => exec_err!("matches_term expects text, got {}", other.data_type()),
    }
}

fn utf8_array(a: &ArrayRef) -> DfResult<StringArray> {
    let a = cast(a, &DataType::Utf8)?;
    Ok(a.as_any()
        .downcast_ref::<StringArray>()
        .expect("cast to Utf8 gives a StringArray")
        .clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Cases from GreptimeDB's own `matches_term` tests (v1.3.1).
    #[test]
    fn matches_greptime_rules() {
        let cases = [
            ("warning:hello world!", "hello world", true),
            ("hello-world", "hello world", false),
            ("hello world2023", "hello world", false),
            ("ERROR:critical error!", "critical error", true),
            ("critical_errors", "critical error", false),
            ("", "", true),
            ("any", "", false),
            ("Cat", "Cat", true),
            ("cat", "Cat", false),
            ("Cat", "cat", false),
            ("cat!", "cat", true),
            ("!dog", "dog", true),
            ("hello-world", "hello-world", true),
            ("test: 'foo bar'", "'foo bar'", true),
            ("start...", "start", true),
            ("...end", "end", true),
            ("category", "cat", false),
            ("rebooted", "boot", false),
            ("hello world", "foo", false),
            ("", "test", false),
            ("café>", "café", true),
            ("口café>", "café", false),
            ("café口", "café", false),
            ("cafémore", "café", false),
            ("русский!", "русский", true),
            ("русский！", "русский", true),
            ("v1.0!", "v1.0", true),
            ("v1.0a", "v1.0", false),
            ("登录手机号18888888888的动态key", "手机号", true),
            ("登录手机号18888888888的动态key", "18888888888", true),
            ("登录手机号18888888888的动态key", "机号1888", true),
            ("中国农业银行", "农业", true),
            ("错误error日志", "error", true),
            ("hello_world", "world", true),
            ("trace_id=abc", "id", true),
            ("criticalerrors", "error", false),
            ("cat5", "cat", false),
            ("dogcat", "dog", false),
            ("dog/cat", "/cat", true),
            ("dog/cat", "dog/", true),
            ("bloglog!", "log", false),
            ("bloglog log", "log", true),
            ("alogblog_log!", "log", true),
            ("database_datastore", "data", false),
            ("catalog.txt_log.txt!", "log.txt", true),
            ("catalog.txtlog.txt!", "log.txt", false),
            ("bigdata-set_data-set!", "data-set", true),
            ("这是中文测试，中文！", "中文", true),
            ("中国农业银行账号", "行账号", true),
        ];
        for (text, term, want) in cases {
            assert_eq!(matches_term(text, term), want, "{text:?} ~ {term:?}");
        }
    }
}

// ---- JSON functions for the local store ----

/// Reads a dotted path with optional `[n]` indexes, the way GreptimeDB's
/// `json_get_string` does: scalars as text, anything else as `None`.
pub fn json_get_string(json: &str, path: &str) -> Option<String> {
    let mut cur: serde_json::Value = serde_json::from_str(json).ok()?;
    for part in path.split('.') {
        let (key, rest) = match part.find('[') {
            Some(i) => (&part[..i], &part[i..]),
            None => (part, ""),
        };
        if !key.is_empty() {
            cur = cur.get_mut(key)?.take();
        }
        for idx in rest.split('[').filter(|x| !x.is_empty()) {
            let n: usize = idx.strip_suffix(']')?.parse().ok()?;
            cur = cur.get_mut(n)?.take();
        }
    }
    match cur {
        serde_json::Value::String(s) => Some(s),
        serde_json::Value::Number(n) => Some(n.to_string()),
        serde_json::Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// `parse_json` for the local store: passes valid JSON text through and
/// turns anything else into NULL (GreptimeDB fails instead; rules guard it).
#[derive(Debug, PartialEq, Eq, Hash)]
struct ParseJsonUdf {
    signature: Signature,
}

impl ScalarUDFImpl for ParseJsonUdf {
    fn name(&self) -> &str {
        PARSE_JSON.name
    }
    fn signature(&self) -> &Signature {
        &self.signature
    }
    fn return_type(&self, _: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Utf8)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let [text] = args.args.as_slice() else {
            return exec_err!("parse_json takes one argument");
        };
        let arr = text.to_array(args.number_rows)?;
        let out: StringArray = utf8_array(&arr)?
            .iter()
            .map(|t| t.filter(|t| serde_json::from_str::<serde_json::Value>(t).is_ok()))
            .collect();
        Ok(ColumnarValue::Array(Arc::new(out)))
    }
}

#[derive(Debug, PartialEq, Eq, Hash)]
struct JsonGetStringUdf {
    signature: Signature,
}

impl ScalarUDFImpl for JsonGetStringUdf {
    fn name(&self) -> &str {
        JSON_GET_STRING.name
    }
    fn signature(&self) -> &Signature {
        &self.signature
    }
    fn return_type(&self, _: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Utf8)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        let [json, path] = args.args.as_slice() else {
            return exec_err!("json_get_string takes two arguments");
        };
        let n = args.number_rows;
        let (json, path) = (json.to_array(n)?, path.to_array(n)?);
        let (json, path) = (utf8_array(&json)?, utf8_array(&path)?);
        let out: StringArray = json
            .iter()
            .zip(path.iter())
            .map(|(j, p)| match (j, p) {
                (Some(j), Some(p)) => json_get_string(j, p),
                _ => None,
            })
            .collect();
        Ok(ColumnarValue::Array(Arc::new(out)))
    }
}

/// `parse_json` and `json_get_string` for the local store.
pub fn json_udfs() -> [ScalarUDF; 2] {
    [
        ScalarUDF::new_from_impl(ParseJsonUdf {
            signature: Signature::string(1, Volatility::Immutable),
        }),
        ScalarUDF::new_from_impl(JsonGetStringUdf {
            signature: Signature::string(2, Volatility::Immutable),
        }),
    ]
}

/// `ipv4_in_range` and `ipv6_in_range` for the local store. Text that is
/// not an address of the function's family gives NULL (GreptimeDB fails
/// instead; generated SQL guards the call).
#[derive(Debug, PartialEq, Eq, Hash)]
struct InRangeUdf {
    signature: Signature,
    v6: bool,
}

impl ScalarUDFImpl for InRangeUdf {
    fn name(&self) -> &str {
        if self.v6 {
            IPV6_IN_RANGE.name
        } else {
            IPV4_IN_RANGE.name
        }
    }
    fn signature(&self) -> &Signature {
        &self.signature
    }
    fn return_type(&self, _: &[DataType]) -> DfResult<DataType> {
        Ok(DataType::Boolean)
    }
    fn invoke_with_args(&self, args: ScalarFunctionArgs) -> DfResult<ColumnarValue> {
        use soc_schema::cidr::Cidr;
        let [ip, range] = args.args.as_slice() else {
            return exec_err!("{} takes two arguments", self.name());
        };
        let n = args.number_rows;
        let (ip, range) = (
            utf8_array(&ip.to_array(n)?)?,
            utf8_array(&range.to_array(n)?)?,
        );
        let v6 = self.v6;
        let out: BooleanArray = ip
            .iter()
            .zip(range.iter())
            .map(|(ip, range)| {
                let (ip, range) = (ip?, range?);
                let family_ok = if v6 {
                    ip.parse::<std::net::Ipv6Addr>().is_ok()
                } else {
                    ip.parse::<std::net::Ipv4Addr>().is_ok()
                };
                match Cidr::parse(range).ok()? {
                    c @ Cidr::V6(..) if v6 && family_ok => Some(c.contains(ip)),
                    c @ Cidr::V4(..) if !v6 && family_ok => Some(c.contains(ip)),
                    _ => None,
                }
            })
            .collect();
        Ok(ColumnarValue::Array(Arc::new(out)))
    }
}

/// `ipv4_in_range` and `ipv6_in_range` for the local store.
pub fn ip_udfs() -> [ScalarUDF; 2] {
    [false, true].map(|v6| {
        ScalarUDF::new_from_impl(InRangeUdf {
            signature: Signature::string(2, Volatility::Immutable),
            v6,
        })
    })
}

#[cfg(test)]
mod json_tests {
    use super::json_get_string as get;

    #[test]
    fn matches_greptime_semantics() {
        let j = r#"{"a":{"b":1},"t":true,"f":1.5,"n":null,"arr":[{"k":"v"},2],"s":"x","userIdentity":{"type":"Root"}}"#;
        assert_eq!(get(j, "userIdentity.type").as_deref(), Some("Root"));
        assert_eq!(get(j, "t").as_deref(), Some("true"));
        assert_eq!(get(j, "f").as_deref(), Some("1.5"));
        assert_eq!(get(j, "arr[0].k").as_deref(), Some("v"));
        assert_eq!(get(j, "arr[1]").as_deref(), Some("2"));
        for none in ["a", "n", "arr", "missing", "s.deeper", "arr[9]"] {
            assert_eq!(get(j, none), None, "{none}");
        }
        assert_eq!(get("not json", "x"), None);
    }
}
