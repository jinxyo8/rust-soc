//! Sigma rules (<https://sigmahq.io>) translated to SQL over the OCSF events
//! table, so they run through the same query checks and the alert scheduler
//! as any other detection.
//!
//! - **Log sources.** A [`Mappings`] file ties a rule's `logsource`
//!   (`product`, `service`, `category`) to event `source_type`s, and maps
//!   Sigma field names to event columns.
//! - **Fields.** A mapped field reads its column. Other fields of log types
//!   that keep their original record as JSON (CloudTrail, GCP audit, M365)
//!   are read from `raw_data` with `json_get_string(parse_json(raw_data), path)`,
//!   inside `CASE WHEN source_type IN (...)` so text records are never parsed.
//!   Rules can therefore use the vendor's own field names (`eventName`,
//!   `userIdentity.type`, `protoPayload.methodName`, `Operation`).
//! - **Matching.** As Sigma specifies: case-insensitive, `*` and `?`
//!   wildcards, lists are OR (AND with `|all`), modifiers `contains`,
//!   `startswith`, `endswith`, `re` (with `i`, `m`, `s` flags), `exists`,
//!   `null` values, and keyword lists searched in `raw_data`.
//! - **Conditions.** `and`, `or`, `not`, parentheses, `1 of x*`, `all of x*`,
//!   `1 of them`, `all of them`.
//!
//! - **Correlation rules** (`event_count`, `value_count`, `temporal`,
//!   `temporal_ordered`) over other rules: see [`correlation`] and
//!   [`load_all`].
//!
//! - **Ranges and lists.** `cidr` matches IPv4 and IPv6 ranges the same way
//!   on every store (see [`soc_schema::cidr`]); `expand` replaces `%name%`
//!   placeholders with the values of a named list ([`Mappings::with_lists`]).
//!
//! Anything else (`base64`, `windash`, comparisons, aggregation pipes) is
//! refused with an error naming it, rather than translated into something
//! that silently does not match.

pub mod correlation;
pub mod exceptions;

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_yaml_ng::Value as Yaml;
use soc_schema::{FIELDS, FieldKind};

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum SigmaError {
    #[error("not a valid Sigma rule: {0}")]
    Parse(String),
    #[error("{0}")]
    Unsupported(String),
    #[error("{0}")]
    Invalid(String),
}

pub type Result<T> = std::result::Result<T, SigmaError>;

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
pub struct LogSource {
    #[serde(default)]
    pub product: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
}

/// A Sigma rule. Unknown keys are allowed, as Sigma permits custom fields.
#[derive(Debug, Clone, Deserialize)]
pub struct SigmaRule {
    pub title: String,
    #[serde(default)]
    pub id: Option<String>,
    /// Name correlation rules can refer to this rule by.
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub level: Option<String>,
    pub logsource: LogSource,
    pub detection: BTreeMap<String, Yaml>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub falsepositives: Vec<String>,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default)]
    pub author: Option<String>,
    /// rust-soc's own key: how the rule's matches split into alerts. Unset,
    /// one alert per host, session, user or source address; a list of kinds
    /// (`host`, `session`, `user`, `ip`) or detection result columns; or `[]`
    /// for one alert per run. See ADR 0031.
    #[serde(default, rename = "group-by")]
    pub group_by: Option<Vec<String>>,
    /// rust-soc's extensions, kept out of the Sigma namespace (ADR 0038).
    #[serde(default, rename = "x-rust-soc")]
    pub x_rust_soc: Option<Extensions>,
}

/// `x-rust-soc:` keys of a Sigma rule.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Extensions {
    /// A first-seen rule: of the events the detection matches, only those
    /// whose value (or values) of these fields is new for `history_days`.
    #[serde(default)]
    pub new_terms: Option<NewTermsSpec>,
}

/// `x-rust-soc: new_terms:` in a Sigma rule.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewTermsSpec {
    /// Sigma field names, as in the detection (`userIdentity.arn`,
    /// `eventName`, `ComputerName`).
    pub fields: Vec<String>,
    #[serde(default)]
    pub history_days: Option<u32>,
}

pub fn parse_rule(yaml: &str) -> Result<SigmaRule> {
    let v: Yaml = serde_yaml_ng::from_str(yaml).map_err(|e| SigmaError::Parse(e.to_string()))?;
    if v.get("correlation").is_some() {
        return Err(SigmaError::Unsupported(
            "this is a correlation rule; it is loaded together with its base rules".into(),
        ));
    }
    let r: SigmaRule =
        serde_yaml_ng::from_value(v).map_err(|e| SigmaError::Parse(e.to_string()))?;
    if !r.detection.contains_key("condition") {
        return Err(SigmaError::Parse("detection has no condition".into()));
    }
    Ok(r)
}

/// How one Sigma log source maps onto events.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceMap {
    #[serde(default)]
    pub product: Option<String>,
    #[serde(default)]
    pub service: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    /// Event `source_type`s this log source covers.
    pub source_types: Vec<String>,
    /// These log types keep the original record as JSON in `raw_data`.
    #[serde(default)]
    pub json: bool,
    /// Sigma field name → event column.
    #[serde(default)]
    pub fields: BTreeMap<String, String>,
    /// How late these logs can arrive after they happen (`5m`, `1h`):
    /// minutes for agents and syslog, up to an hour for logs read from
    /// buckets. A correlation looks this far back for events that a late
    /// one completes. Default: one hour.
    #[serde(default)]
    pub delay: Option<String>,
    /// Fields of the original record that must have these values, for
    /// log types that share a `source_type` (Zeek `_path: dns`). JSON
    /// log types only.
    #[serde(default, rename = "where")]
    pub only: BTreeMap<String, String>,
    /// Fields read from the original record even where an event column
    /// has the same name: the vendor's value, not the normalized one (AWS
    /// WAF `action` is `BLOCK`; the event's `action` column says `Denied`
    /// for CAPTCHA and CHALLENGE too). JSON log types only.
    #[serde(default)]
    pub native: Vec<String>,
}

impl SourceMap {
    /// [`delay`](Self::delay) in seconds, or the one-hour default.
    pub fn delay_secs(&self) -> Result<u64> {
        match &self.delay {
            Some(d) => correlation::timespan_secs(d)
                .map_err(|e| SigmaError::Invalid(format!("mappings: delay: {e}"))),
            None => Ok(correlation::DEFAULT_DELAY_SECS),
        }
    }
}

impl SourceMap {
    /// Every key the map sets must equal the rule's; the rule may set more
    /// only if the map leaves them open.
    fn matches(&self, ls: &LogSource) -> bool {
        let eq = |m: &Option<String>, r: &Option<String>| match m {
            Some(m) => r.as_deref().is_some_and(|r| r.eq_ignore_ascii_case(m)),
            None => true,
        };
        (self.product.is_some() || self.service.is_some() || self.category.is_some())
            && eq(&self.product, &ls.product)
            && eq(&self.service, &ls.service)
            && eq(&self.category, &ls.category)
    }

    fn specificity(&self) -> usize {
        [&self.product, &self.service, &self.category]
            .iter()
            .filter(|x| x.is_some())
            .count()
    }
}

/// Log source mappings, as content (`content/sigma/mappings.yml`).
#[derive(Debug, Clone, Deserialize)]
pub struct Mappings {
    pub sources: Vec<SourceMap>,
    /// Named lists for the `expand` modifier: `%office_nets%` in a value
    /// stands for each value of the list `office_nets`. Not part of the
    /// mappings file; see [`Mappings::with_lists`].
    #[serde(skip)]
    pub lists: BTreeMap<String, Vec<String>>,
}

impl Mappings {
    pub fn from_yaml(yaml: &str) -> Result<Self> {
        let m: Mappings = serde_yaml_ng::from_str(yaml)
            .map_err(|e| SigmaError::Parse(format!("mappings: {e}")))?;
        for s in &m.sources {
            for col in s.fields.values() {
                if !FIELDS.iter().any(|f| f.name == col) {
                    return Err(SigmaError::Invalid(format!(
                        "mappings: {col} is not an events column"
                    )));
                }
            }
            s.delay_secs()?;
        }
        Ok(m)
    }

    /// The bundled mappings.
    pub fn bundled() -> Self {
        Self::from_yaml(include_str!("../../../content/sigma/mappings.yml"))
            .expect("bundled mappings are valid")
    }

    /// The same mappings with these lists for `expand`.
    pub fn with_lists(mut self, lists: BTreeMap<String, Vec<String>>) -> Self {
        self.lists = lists;
        self
    }

    /// The most specific map for a log source.
    pub fn find(&self, ls: &LogSource) -> Result<&SourceMap> {
        self.sources
            .iter()
            .filter(|s| s.matches(ls))
            .max_by_key(|s| s.specificity())
            .ok_or_else(|| {
                SigmaError::Unsupported(format!(
                    "no mapping for logsource product={} service={} category={}",
                    ls.product.as_deref().unwrap_or("-"),
                    ls.service.as_deref().unwrap_or("-"),
                    ls.category.as_deref().unwrap_or("-")
                ))
            })
    }
}

/// A rule turned into SQL.
#[derive(Debug, Clone, PartialEq)]
pub struct Translated {
    /// A boolean SQL expression over `events`, including the log source filter.
    pub condition: String,
    pub source_types: Vec<String>,
    /// For a first-seen rule: each key field as (result column, SQL
    /// expression), to select beside the usual columns (ADR 0038).
    pub new_terms: Vec<(String, String)>,
}

/// The result column for a first-seen key field: `userIdentity.arn`
/// becomes `term_useridentity_arn`.
pub fn term_column(field: &str) -> String {
    let mut s = String::from("term_");
    for c in field.chars() {
        s.push(if c.is_ascii_alphanumeric() {
            c.to_ascii_lowercase()
        } else {
            '_'
        });
    }
    s
}

/// SQL string literal.
fn lit(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// Translates a rule's detection into a SQL condition.
pub fn translate(rule: &SigmaRule, mappings: &Mappings) -> Result<Translated> {
    let map = mappings.find(&rule.logsource)?;
    let cx = Ctx {
        map,
        lists: &mappings.lists,
    };
    let mut selections = BTreeMap::new();
    for (name, body) in &rule.detection {
        if name == "condition" || name == "timeframe" {
            continue;
        }
        selections.insert(name.clone(), cx.selection(name, body)?);
    }
    let cond = match rule.detection.get("condition") {
        Some(Yaml::String(c)) => c.clone(),
        Some(Yaml::Sequence(list)) => {
            let parts: Vec<String> = list
                .iter()
                .filter_map(|c| c.as_str().map(|c| format!("({c})")))
                .collect();
            if parts.len() != list.len() {
                return Err(SigmaError::Parse("condition list must hold strings".into()));
            }
            parts.join(" or ")
        }
        _ => return Err(SigmaError::Parse("condition must be a string".into())),
    };
    if rule.detection.contains_key("timeframe") {
        return Err(SigmaError::Unsupported(
            "timeframe is replaced by correlation rules; write one with a timespan".into(),
        ));
    }
    let expr = Condition::parse(&cond, &selections)?;
    let mut source = format!(
        "source_type IN ({})",
        map.source_types
            .iter()
            .map(|s| lit(s))
            .collect::<Vec<_>>()
            .join(", ")
    );
    if !map.only.is_empty() && !map.json {
        return Err(SigmaError::Parse(
            "a mapping's `where` needs `json: true`".into(),
        ));
    }
    for (field, value) in &map.only {
        source.push_str(&format!(
            " AND json_get_string(parse_json(raw_data), {}) = {}",
            lit(field),
            lit(value)
        ));
    }
    let mut new_terms = Vec::new();
    if let Some(nt) = rule.x_rust_soc.as_ref().and_then(|x| x.new_terms.as_ref()) {
        if nt.fields.is_empty() {
            return Err(SigmaError::Parse(
                "x-rust-soc: new_terms: fields is empty".into(),
            ));
        }
        for f in &nt.fields {
            let col = term_column(f);
            if new_terms.iter().any(|(c, _)| *c == col) {
                return Err(SigmaError::Parse(format!(
                    "x-rust-soc: new_terms names {f} twice"
                )));
            }
            new_terms.push((col, cx.field(f)?));
        }
    }
    Ok(Translated {
        condition: format!("{source} AND ({expr})"),
        source_types: map.source_types.clone(),
        new_terms,
    })
}

struct Ctx<'a> {
    map: &'a SourceMap,
    lists: &'a BTreeMap<String, Vec<String>>,
}

/// Values one `expand` placeholder may stand for, after expansion; a longer
/// list belongs in a lookup, not in a rule's SQL.
pub const MAX_EXPANDED_VALUES: usize = 1000;

#[derive(Clone, Copy, PartialEq)]
enum Op {
    Equals,
    Contains,
    StartsWith,
    EndsWith,
}

impl Ctx<'_> {
    /// SQL text expression for a Sigma field.
    fn field(&self, name: &str) -> Result<String> {
        let native = self.map.json && self.map.native.iter().any(|n| n == name);
        let column = self
            .map
            .fields
            .get(name)
            .map(String::as_str)
            .or_else(|| FIELDS.iter().find(|f| f.name == name).map(|f| f.name))
            .filter(|_| !native);
        if let Some(col) = column {
            let numeric = FIELDS
                .iter()
                .any(|f| f.name == col && !matches!(f.kind, FieldKind::String));
            return Ok(if numeric {
                format!("CAST({col} AS VARCHAR)")
            } else {
                col.to_string()
            });
        }
        if self.map.json {
            let types = self
                .map
                .source_types
                .iter()
                .map(|s| lit(s))
                .collect::<Vec<_>>()
                .join(", ");
            return Ok(format!(
                "(CASE WHEN source_type IN ({types}) THEN json_get_string(parse_json(raw_data), {}) END)",
                lit(name)
            ));
        }
        Err(SigmaError::Unsupported(format!(
            "field {name} is not mapped for log types {}",
            self.map.source_types.join(", ")
        )))
    }

    fn selection(&self, name: &str, body: &Yaml) -> Result<String> {
        match body {
            Yaml::Mapping(m) => self.field_map(m),
            Yaml::Sequence(items) if items.iter().all(|i| i.is_mapping()) => {
                let parts = items
                    .iter()
                    .map(|i| self.field_map(i.as_mapping().expect("checked")))
                    .collect::<Result<Vec<_>>>()?;
                Ok(balanced(&parts, " OR "))
            }
            Yaml::Sequence(items) => {
                let parts = items
                    .iter()
                    .map(|v| self.keyword(v))
                    .collect::<Result<Vec<_>>>()?;
                Ok(balanced(&parts, " OR "))
            }
            Yaml::String(_) | Yaml::Number(_) => self.keyword(body),
            _ => Err(SigmaError::Parse(format!(
                "selection {name} must be a map, a list of maps or a list of keywords"
            ))),
        }
    }

    /// Keywords search the original record.
    fn keyword(&self, v: &Yaml) -> Result<String> {
        let s = scalar(v)
            .ok_or_else(|| SigmaError::Parse("keywords must be strings or numbers".into()))?;
        Ok(format!(
            "lower(raw_data) LIKE {} ESCAPE '\\'",
            lit(&like_pattern(&s.to_lowercase(), Op::Contains))
        ))
    }

    fn field_map(&self, m: &serde_yaml_ng::Mapping) -> Result<String> {
        if m.is_empty() {
            return Err(SigmaError::Parse("empty selection".into()));
        }
        let mut parts = Vec::new();
        for (k, v) in m {
            let key = k
                .as_str()
                .ok_or_else(|| SigmaError::Parse("field names must be strings".into()))?;
            parts.push(self.field_match(key, v)?);
        }
        Ok(balanced(&parts, " AND "))
    }

    fn field_match(&self, key: &str, v: &Yaml) -> Result<String> {
        let mut it = key.split('|');
        let name = it.next().unwrap_or_default();
        let mut op = Op::Equals;
        let (mut all, mut re, mut exists) = (false, false, false);
        let (mut cidr, mut expand) = (false, false);
        let mut re_flags = String::new();
        for m in it {
            match m {
                "contains" => op = Op::Contains,
                "startswith" => op = Op::StartsWith,
                "endswith" => op = Op::EndsWith,
                "all" => all = true,
                "re" => re = true,
                "i" | "m" | "s" if re => re_flags.push_str(m),
                "exists" => exists = true,
                "cidr" => cidr = true,
                "expand" => expand = true,
                "cased" => {
                    return Err(SigmaError::Unsupported(
                        "the cased modifier is not supported yet".into(),
                    ));
                }
                other => {
                    return Err(SigmaError::Unsupported(format!(
                        "the {other} modifier is not supported"
                    )));
                }
            }
        }
        let field = self.field(name)?;
        if exists {
            return match v {
                Yaml::Bool(true) => Ok(format!("{field} IS NOT NULL")),
                Yaml::Bool(false) => Ok(format!("{field} IS NULL")),
                _ => Err(SigmaError::Parse(format!("{key} needs true or false"))),
            };
        }
        if cidr && (re || op != Op::Equals) {
            return Err(SigmaError::Parse(format!(
                "{key}: cidr cannot be combined with re, contains, startswith or endswith"
            )));
        }
        let given: Vec<&Yaml> = match v {
            Yaml::Sequence(list) if list.is_empty() => {
                return Err(SigmaError::Parse(format!("{key} has an empty list")));
            }
            Yaml::Sequence(list) => list.iter().collect(),
            one => vec![one],
        };
        let mut values: Vec<Option<String>> = Vec::new();
        for v in given {
            if v.is_null() {
                values.push(None);
                continue;
            }
            let s = scalar(v).ok_or_else(|| {
                SigmaError::Parse(format!("{key}: values must be strings, numbers or null"))
            })?;
            if expand {
                values.extend(self.expand(key, &s)?.into_iter().map(Some));
            } else {
                values.push(Some(s));
            }
        }
        if values.is_empty() {
            // Only expanded lists can be empty: nothing to match.
            return Ok("FALSE".into());
        }
        let parts = values
            .iter()
            .map(|v| {
                let Some(s) = v else {
                    return Ok(format!("{field} IS NULL"));
                };
                let s = s.clone();
                if cidr {
                    return soc_schema::cidr::condition(&field, &s)
                        .map_err(|e| SigmaError::Parse(format!("{key}: {e}")));
                }
                if re {
                    let flags = if re_flags.is_empty() {
                        String::new()
                    } else {
                        format!("(?{re_flags})")
                    };
                    return Ok(format!(
                        "regexp_like({field}, {})",
                        lit(&format!("{flags}{s}"))
                    ));
                }
                let pattern = like_pattern(&s.to_lowercase(), op);
                if op == Op::Equals && !has_wildcard(&s) {
                    Ok(format!(
                        "lower({field}) = {}",
                        lit(&unescape(&s).to_lowercase())
                    ))
                } else {
                    Ok(format!("lower({field}) LIKE {} ESCAPE '\\'", lit(&pattern)))
                }
            })
            .collect::<Result<Vec<_>>>()?;
        let join = if all { " AND " } else { " OR " };
        Ok(if parts.len() == 1 {
            parts[0].clone()
        } else {
            balanced(&parts, join)
        })
    }
}

impl Ctx<'_> {
    /// A value with `%name%` placeholders, once for each combination of
    /// the named lists' values. List values are Sigma values: `*` and `?`
    /// are wildcards there too.
    fn expand(&self, key: &str, value: &str) -> Result<Vec<String>> {
        if !value.contains('%') {
            return Err(SigmaError::Parse(format!(
                "{key}: expand needs a %placeholder% in the value"
            )));
        }
        let mut out = vec![String::new()];
        let mut rest = value;
        while let Some(start) = rest.find('%') {
            let Some(len) = rest[start + 1..].find('%') else {
                break;
            };
            let name = &rest[start + 1..start + 1 + len];
            let list = self.lists.get(name).ok_or_else(|| {
                SigmaError::Invalid(format!(
                    "{key}: the placeholder %{name}% names no list (add one in Settings, Lists)"
                ))
            })?;
            let head = &rest[..start];
            let mut next = Vec::with_capacity(out.len() * list.len());
            for o in &out {
                for v in list {
                    next.push(format!("{o}{head}{v}"));
                }
            }
            if next.len() > MAX_EXPANDED_VALUES {
                return Err(SigmaError::Invalid(format!(
                    "{key}: %{name}% expands to more than {MAX_EXPANDED_VALUES} values; \
                     match a long list with a lookup instead"
                )));
            }
            out = next;
            rest = &rest[start + len + 2..];
        }
        for o in &mut out {
            o.push_str(rest);
        }
        Ok(out)
    }
}

fn scalar(v: &Yaml) -> Option<String> {
    match v {
        Yaml::String(s) => Some(s.clone()),
        Yaml::Number(n) => Some(n.to_string()),
        Yaml::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

/// True if the value has an unescaped `*` or `?`.
fn has_wildcard(s: &str) -> bool {
    let mut esc = false;
    for c in s.chars() {
        match (esc, c) {
            (true, _) => esc = false,
            (false, '\\') => esc = true,
            (false, '*' | '?') => return true,
            _ => {}
        }
    }
    false
}

/// Sigma escapes (`\*`, `\?`, `\\`) resolved to plain text.
fn unescape(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\\' && matches!(chars.peek(), Some('*' | '?' | '\\')) {
            out.push(chars.next().expect("peeked"));
        } else {
            out.push(c);
        }
    }
    out
}

/// A Sigma value as a SQL LIKE pattern with `\` as the escape character.
fn like_pattern(s: &str, op: Op) -> String {
    let mut out = String::new();
    if matches!(op, Op::Contains | Op::EndsWith) {
        out.push('%');
    }
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if matches!(chars.peek(), Some('*' | '?' | '\\')) => {
                let n = chars.next().expect("peeked");
                if n == '\\' {
                    out.push_str("\\\\")
                } else {
                    out.push(n)
                }
            }
            '*' => out.push('%'),
            '?' => out.push('_'),
            '%' | '_' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            other => out.push(other),
        }
    }
    if matches!(op, Op::Contains | Op::StartsWith) {
        out.push('%');
    }
    out
}

/// Parentheses and `not`s nested deeper than this in a condition are
/// refused: the parser recurses on them.
const MAX_CONDITION_NESTING: usize = 64;

/// `(a OR b OR c)`, with a long list nested in balanced halves: a value
/// list of hundreds (common in community rules) would otherwise be one long
/// chain, which the query engine refuses because its planner recurses on it.
fn balanced(parts: &[String], sep: &str) -> String {
    if parts.len() <= 8 {
        format!("({})", parts.join(sep))
    } else {
        let (a, b) = parts.split_at(parts.len() / 2);
        format!("({}{sep}{})", balanced(a, sep), balanced(b, sep))
    }
}

/// The condition expression.
struct Condition<'a> {
    tokens: Vec<String>,
    pos: usize,
    selections: &'a BTreeMap<String, String>,
    /// Parentheses and `not`s open around the current position.
    depth: usize,
}

impl<'a> Condition<'a> {
    fn parse(src: &str, selections: &'a BTreeMap<String, String>) -> Result<String> {
        if src.contains('|') {
            return Err(SigmaError::Unsupported(
                "aggregations in the condition (| count() ...) are not supported; use a scheduled SQL alert".into(),
            ));
        }
        let tokens = src
            .replace('(', " ( ")
            .replace(')', " ) ")
            .split_whitespace()
            .map(str::to_string)
            .collect();
        let mut p = Condition {
            tokens,
            pos: 0,
            selections,
            depth: 0,
        };
        let e = p.or()?;
        if p.pos != p.tokens.len() {
            return Err(SigmaError::Parse(format!(
                "unexpected {:?} in condition",
                p.tokens[p.pos]
            )));
        }
        Ok(e)
    }

    fn peek(&self) -> Option<String> {
        self.tokens.get(self.pos).map(|t| t.to_lowercase())
    }

    fn next(&mut self) -> Option<String> {
        let t = self.tokens.get(self.pos).cloned();
        self.pos += 1;
        t
    }

    /// One level deeper, unless that is too deep.
    fn nest(&mut self) -> Result<()> {
        self.depth += 1;
        if self.depth > MAX_CONDITION_NESTING {
            return Err(SigmaError::Parse(format!(
                "the condition nests parentheses or not more than {MAX_CONDITION_NESTING} deep"
            )));
        }
        Ok(())
    }

    fn or(&mut self) -> Result<String> {
        let mut parts = vec![self.and()?];
        while self.peek().as_deref() == Some("or") {
            self.pos += 1;
            parts.push(self.and()?);
        }
        Ok(if parts.len() == 1 {
            parts.remove(0)
        } else {
            balanced(&parts, " OR ")
        })
    }

    fn and(&mut self) -> Result<String> {
        let mut parts = vec![self.not()?];
        while self.peek().as_deref() == Some("and") {
            self.pos += 1;
            parts.push(self.not()?);
        }
        Ok(if parts.len() == 1 {
            parts.remove(0)
        } else {
            balanced(&parts, " AND ")
        })
    }

    fn not(&mut self) -> Result<String> {
        if self.peek().as_deref() == Some("not") {
            self.pos += 1;
            // NULL comparisons count as "no match", as Sigma means.
            self.nest()?;
            let inner = self.not()?;
            self.depth -= 1;
            return Ok(format!("NOT COALESCE({inner}, FALSE)"));
        }
        self.atom()
    }

    fn atom(&mut self) -> Result<String> {
        let t = self
            .next()
            .ok_or_else(|| SigmaError::Parse("condition ends too early".into()))?;
        let lower = t.to_lowercase();
        if t == "(" {
            self.nest()?;
            let e = self.or()?;
            if self.next().as_deref() != Some(")") {
                return Err(SigmaError::Parse("missing ) in condition".into()));
            }
            self.depth -= 1;
            return Ok(e);
        }
        if lower == "1" || lower == "all" {
            if self.next().map(|t| t.to_lowercase()).as_deref() != Some("of") {
                return Err(SigmaError::Parse(format!("expected `of` after {t}")));
            }
            let target = self
                .next()
                .ok_or_else(|| SigmaError::Parse("expected a name after `of`".into()))?;
            let names: Vec<&String> = if target.eq_ignore_ascii_case("them") {
                self.selections
                    .keys()
                    .filter(|k| !k.starts_with('_'))
                    .collect()
            } else {
                self.selections
                    .keys()
                    .filter(|k| glob(&target, k))
                    .collect()
            };
            if names.is_empty() {
                return Err(SigmaError::Parse(format!("no selection matches {target}")));
            }
            let parts: Vec<String> = names.iter().map(|n| self.selections[*n].clone()).collect();
            let join = if lower == "all" { " AND " } else { " OR " };
            return Ok(balanced(&parts, join));
        }
        if lower.chars().all(|c| c.is_ascii_digit()) {
            return Err(SigmaError::Unsupported(format!(
                "`{t} of` is not supported; use 1 of or all of"
            )));
        }
        self.selections.get(&t).cloned().ok_or_else(|| {
            SigmaError::Parse(format!("condition refers to {t}, which is not defined"))
        })
    }
}

/// `selection*` style name matching.
fn glob(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((pre, post)) => {
            name.len() >= pre.len() + post.len() && name.starts_with(pre) && name.ends_with(post)
        }
    }
}

/// Rules shipped with the platform: (file name, YAML).
pub static BUNDLED_RULES: &[(&str, &str)] = &[
    (
        "aws_first_iam_write_by_principal.yml",
        include_str!("../../../content/sigma/cloud/aws_first_iam_write_by_principal.yml"),
    ),
    (
        "aws_first_access_key_in_account.yml",
        include_str!("../../../content/sigma/cloud/aws_first_access_key_in_account.yml"),
    ),
    (
        "gcp_first_service_account_key_in_project.yml",
        include_str!("../../../content/sigma/cloud/gcp_first_service_account_key_in_project.yml"),
    ),
    (
        "linux_first_sudo_by_user_on_host.yml",
        include_str!("../../../content/sigma/linux/linux_first_sudo_by_user_on_host.yml"),
    ),
    (
        "linux_first_program_from_tmp_on_host.yml",
        include_str!("../../../content/sigma/linux/linux_first_program_from_tmp_on_host.yml"),
    ),
    (
        "linux_first_ssh_source_for_user.yml",
        include_str!("../../../content/sigma/linux/linux_first_ssh_source_for_user.yml"),
    ),
    (
        "linux_ssh_root_login.yml",
        include_str!("../../../content/sigma/linux/linux_ssh_root_login.yml"),
    ),
    (
        "linux_user_created.yml",
        include_str!("../../../content/sigma/linux/linux_user_created.yml"),
    ),
    (
        "linux_user_added_to_admin_group.yml",
        include_str!("../../../content/sigma/linux/linux_user_added_to_admin_group.yml"),
    ),
    (
        "linux_sudo_failed.yml",
        include_str!("../../../content/sigma/linux/linux_sudo_failed.yml"),
    ),
    (
        "linux_sudo_shadow_access.yml",
        include_str!("../../../content/sigma/linux/linux_sudo_shadow_access.yml"),
    ),
    (
        "linux_web_user_shell.yml",
        include_str!("../../../content/sigma/linux/linux_web_user_shell.yml"),
    ),
    (
        "linux_exec_authorized_keys.yml",
        include_str!("../../../content/sigma/linux/linux_exec_authorized_keys.yml"),
    ),
    (
        "linux_exec_exfil_webhook.yml",
        include_str!("../../../content/sigma/linux/linux_exec_exfil_webhook.yml"),
    ),
    (
        "linux_pkexec_refused.yml",
        include_str!("../../../content/sigma/linux/linux_pkexec_refused.yml"),
    ),
    (
        "linux_suid_search.yml",
        include_str!("../../../content/sigma/linux/linux_suid_search.yml"),
    ),
    (
        "linux_process_start.yml",
        include_str!("../../../content/sigma/linux/linux_process_start.yml"),
    ),
    (
        "linux_ssh_key_file_written.yml",
        include_str!("../../../content/sigma/linux/linux_ssh_key_file_written.yml"),
    ),
    (
        "linux_service_account_crontab.yml",
        include_str!("../../../content/sigma/linux/linux_service_account_crontab.yml"),
    ),
    (
        "linux_web_user_ssh.yml",
        include_str!("../../../content/sigma/linux/linux_web_user_ssh.yml"),
    ),
    (
        "linux_discovery_command.yml",
        include_str!("../../../content/sigma/linux/linux_discovery_command.yml"),
    ),
    (
        "linux_shell_from_daemon.yml",
        include_str!("../../../content/sigma/linux/linux_shell_from_daemon.yml"),
    ),
    (
        "linux_cloud_metadata_credentials.yml",
        include_str!("../../../content/sigma/linux/linux_cloud_metadata_credentials.yml"),
    ),
    (
        "linux_credential_file_search.yml",
        include_str!("../../../content/sigma/linux/linux_credential_file_search.yml"),
    ),
    (
        "linux_k8s_service_account_token.yml",
        include_str!("../../../content/sigma/linux/linux_k8s_service_account_token.yml"),
    ),
    (
        "linux_network_scanner.yml",
        include_str!("../../../content/sigma/linux/linux_network_scanner.yml"),
    ),
    // Intrusion steps of coinminer and botnet campaigns (2026-12-07).
    (
        "linux_download_piped_to_shell.yml",
        include_str!("../../../content/sigma/linux/linux_download_piped_to_shell.yml"),
    ),
    (
        "linux_security_tool_stopped.yml",
        include_str!("../../../content/sigma/linux/linux_security_tool_stopped.yml"),
    ),
    (
        "linux_firewall_disabled.yml",
        include_str!("../../../content/sigma/linux/linux_firewall_disabled.yml"),
    ),
    (
        "linux_program_in_shm_or_hidden_tmp.yml",
        include_str!("../../../content/sigma/linux/linux_program_in_shm_or_hidden_tmp.yml"),
    ),
    (
        "linux_kernel_thread_name.yml",
        include_str!("../../../content/sigma/linux/linux_kernel_thread_name.yml"),
    ),
    (
        "linux_coin_miner.yml",
        include_str!("../../../content/sigma/linux/linux_coin_miner.yml"),
    ),
    (
        "linux_cron_changed.yml",
        include_str!("../../../content/sigma/linux/linux_cron_changed.yml"),
    ),
    (
        "linux_systemd_unit_written.yml",
        include_str!("../../../content/sigma/linux/linux_systemd_unit_written.yml"),
    ),
    (
        "linux_shell_profile_changed.yml",
        include_str!("../../../content/sigma/linux/linux_shell_profile_changed.yml"),
    ),
    (
        "linux_ld_so_preload_written.yml",
        include_str!("../../../content/sigma/linux/linux_ld_so_preload_written.yml"),
    ),
    (
        "linux_reverse_shell.yml",
        include_str!("../../../content/sigma/linux/linux_reverse_shell.yml"),
    ),
    (
        "linux_history_cleared.yml",
        include_str!("../../../content/sigma/linux/linux_history_cleared.yml"),
    ),
    (
        "linux_logs_cleared.yml",
        include_str!("../../../content/sigma/linux/linux_logs_cleared.yml"),
    ),
    (
        "linux_audit_disabled.yml",
        include_str!("../../../content/sigma/linux/linux_audit_disabled.yml"),
    ),
    // Other SIEM and HIDS products (content/sigma/siem).
    (
        "wazuh_high_level_alert.yml",
        include_str!("../../../content/sigma/siem/wazuh_high_level_alert.yml"),
    ),
    // Correlation rules (content/sigma/correlation).
    (
        "web_post_burst_one_page.yml",
        include_str!("../../../content/sigma/correlation/web_post_burst_one_page.yml"),
    ),
    (
        "linux_command_burst.yml",
        include_str!("../../../content/sigma/correlation/linux_command_burst.yml"),
    ),
    (
        "linux_discovery_burst.yml",
        include_str!("../../../content/sigma/correlation/linux_discovery_burst.yml"),
    ),
    (
        "linux_daemon_shell_commands.yml",
        include_str!("../../../content/sigma/correlation/linux_daemon_shell_commands.yml"),
    ),
    (
        "linux_web_shell_then_ssh_key.yml",
        include_str!("../../../content/sigma/correlation/linux_web_shell_then_ssh_key.yml"),
    ),
    (
        "linux_web_shell_then_exfil.yml",
        include_str!("../../../content/sigma/correlation/linux_web_shell_then_exfil.yml"),
    ),
    (
        "net_vpcflow_rejected_scan.yml",
        include_str!("../../../content/sigma/correlation/net_vpcflow_rejected_scan.yml"),
    ),
    (
        "aws_access_key_created.yml",
        include_str!("../../../content/sigma/cloud/aws_access_key_created.yml"),
    ),
    (
        "aws_cloudtrail_logging_stopped.yml",
        include_str!("../../../content/sigma/cloud/aws_cloudtrail_logging_stopped.yml"),
    ),
    (
        "aws_console_login_without_mfa.yml",
        include_str!("../../../content/sigma/cloud/aws_console_login_without_mfa.yml"),
    ),
    (
        "aws_guardduty_disabled.yml",
        include_str!("../../../content/sigma/cloud/aws_guardduty_disabled.yml"),
    ),
    (
        "aws_iam_admin_policy_attached.yml",
        include_str!("../../../content/sigma/cloud/aws_iam_admin_policy_attached.yml"),
    ),
    (
        "aws_root_account_usage.yml",
        include_str!("../../../content/sigma/cloud/aws_root_account_usage.yml"),
    ),
    (
        "aws_s3_public_access.yml",
        include_str!("../../../content/sigma/cloud/aws_s3_public_access.yml"),
    ),
    (
        "aws_user_added_to_admin_group.yml",
        include_str!("../../../content/sigma/cloud/aws_user_added_to_admin_group.yml"),
    ),
    (
        "gcp_logging_sink_changed.yml",
        include_str!("../../../content/sigma/cloud/gcp_logging_sink_changed.yml"),
    ),
    (
        "gcp_owner_role_granted.yml",
        include_str!("../../../content/sigma/cloud/gcp_owner_role_granted.yml"),
    ),
    (
        "gcp_service_account_key_created.yml",
        include_str!("../../../content/sigma/cloud/gcp_service_account_key_created.yml"),
    ),
    (
        "m365_admin_role_assigned.yml",
        include_str!("../../../content/sigma/cloud/m365_admin_role_assigned.yml"),
    ),
    (
        "m365_inbox_rule_forwarding.yml",
        include_str!("../../../content/sigma/cloud/m365_inbox_rule_forwarding.yml"),
    ),
    (
        "m365_mailbox_smtp_forwarding.yml",
        include_str!("../../../content/sigma/cloud/m365_mailbox_smtp_forwarding.yml"),
    ),
    (
        "web_path_traversal.yml",
        include_str!("../../../content/sigma/cloud/web_path_traversal.yml"),
    ),
    (
        "web_shell_in_upload_dir.yml",
        include_str!("../../../content/sigma/cloud/web_shell_in_upload_dir.yml"),
    ),
    (
        "web_prompt_injection.yml",
        include_str!("../../../content/sigma/cloud/web_prompt_injection.yml"),
    ),
    (
        "web_scanner_user_agent.yml",
        include_str!("../../../content/sigma/cloud/web_scanner_user_agent.yml"),
    ),
    (
        "web_sensitive_file_probe.yml",
        include_str!("../../../content/sigma/cloud/web_sensitive_file_probe.yml"),
    ),
    (
        "web_post_to_server_page.yml",
        include_str!("../../../content/sigma/cloud/web_post_to_server_page.yml"),
    ),
    (
        "web_large_post_reply.yml",
        include_str!("../../../content/sigma/cloud/web_large_post_reply.yml"),
    ),
    (
        "net_dns_exfil_service.yml",
        include_str!("../../../content/sigma/network/net_dns_exfil_service.yml"),
    ),
    (
        "net_internal_web_upload.yml",
        include_str!("../../../content/sigma/network/net_internal_web_upload.yml"),
    ),
    (
        "suricata_high_severity_alert.yml",
        include_str!("../../../content/sigma/network/suricata_high_severity_alert.yml"),
    ),
    (
        "proc_access_win_lsass_read.yml",
        include_str!("../../../content/sigma/windows/proc_access_win_lsass_read.yml"),
    ),
    (
        "proc_creation_win_certutil_download.yml",
        include_str!("../../../content/sigma/windows/proc_creation_win_certutil_download.yml"),
    ),
    (
        "proc_creation_win_encoded_powershell.yml",
        include_str!("../../../content/sigma/windows/proc_creation_win_encoded_powershell.yml"),
    ),
    (
        "proc_creation_win_lsass_dump_comsvcs.yml",
        include_str!("../../../content/sigma/windows/proc_creation_win_lsass_dump_comsvcs.yml"),
    ),
    (
        "proc_creation_win_mshta_remote.yml",
        include_str!("../../../content/sigma/windows/proc_creation_win_mshta_remote.yml"),
    ),
    (
        "proc_creation_win_office_spawns_shell.yml",
        include_str!("../../../content/sigma/windows/proc_creation_win_office_spawns_shell.yml"),
    ),
    (
        "proc_creation_win_shadow_copy_deletion.yml",
        include_str!("../../../content/sigma/windows/proc_creation_win_shadow_copy_deletion.yml"),
    ),
    (
        "ps_script_win_download_cradle.yml",
        include_str!("../../../content/sigma/windows/ps_script_win_download_cradle.yml"),
    ),
    (
        "registry_set_win_run_key.yml",
        include_str!("../../../content/sigma/windows/registry_set_win_run_key.yml"),
    ),
    (
        "win_security_audit_log_cleared.yml",
        include_str!("../../../content/sigma/windows/win_security_audit_log_cleared.yml"),
    ),
    (
        "win_security_rdp_logon_from_public_ip.yml",
        include_str!("../../../content/sigma/windows/win_security_rdp_logon_from_public_ip.yml"),
    ),
    (
        "win_security_scheduled_task_created.yml",
        include_str!("../../../content/sigma/windows/win_security_scheduled_task_created.yml"),
    ),
    (
        "win_security_service_installed.yml",
        include_str!("../../../content/sigma/windows/win_security_service_installed.yml"),
    ),
    (
        "win_security_user_added_to_admins.yml",
        include_str!("../../../content/sigma/windows/win_security_user_added_to_admins.yml"),
    ),
    (
        "net_vpcflow_rejected.yml",
        include_str!("../../../content/sigma/network/net_vpcflow_rejected.yml"),
    ),
    (
        "db_postgres_copy_program.yml",
        include_str!("../../../content/sigma/database/db_postgres_copy_program.yml"),
    ),
    (
        "db_file_access_functions.yml",
        include_str!("../../../content/sigma/database/db_file_access_functions.yml"),
    ),
    (
        "db_privilege_change.yml",
        include_str!("../../../content/sigma/database/db_privilege_change.yml"),
    ),
];

/// A rule file read from disk or bundled content.
#[derive(Debug)]
pub struct LoadedRule {
    /// File name or path, for messages and as the rule's origin.
    pub origin: String,
    pub rule: SigmaRule,
    pub translated: Translated,
}

/// Parses and translates rules; returns the good ones and an error per bad file.
pub fn load(
    files: impl IntoIterator<Item = (String, String)>,
    mappings: &Mappings,
) -> (Vec<LoadedRule>, Vec<(String, SigmaError)>) {
    let mut ok = Vec::new();
    let mut bad = Vec::new();
    for (origin, yaml) in files {
        match parse_rule(&yaml).and_then(|rule| translate(&rule, mappings).map(|t| (rule, t))) {
            Ok((rule, translated)) => ok.push(LoadedRule {
                origin,
                rule,
                translated,
            }),
            Err(e) => bad.push((origin, e)),
        }
    }
    (ok, bad)
}

/// A correlation rule with its query.
#[derive(Debug)]
pub struct LoadedCorrelation {
    pub origin: String,
    pub rule: correlation::CorrelationRule,
    pub translated: correlation::TranslatedCorrelation,
}

/// Rule files of both kinds, loaded together so correlations find their
/// base rules in any file.
#[derive(Debug, Default)]
pub struct Loaded {
    pub rules: Vec<LoadedRule>,
    pub correlations: Vec<LoadedCorrelation>,
    pub failed: Vec<(String, SigmaError)>,
}

impl Loaded {
    /// Rules that alert on their own: all but those used only by
    /// correlations with `generate: false` (Sigma's default).
    pub fn standalone(&self) -> Vec<&LoadedRule> {
        let mut quiet = std::collections::HashSet::new();
        let mut loud = std::collections::HashSet::new();
        for c in &self.correlations {
            for name in &c.rule.correlation.rules {
                if let Some(r) = correlation::find_rule(&self.rules, name) {
                    let set = if c.rule.correlation.generate {
                        &mut loud
                    } else {
                        &mut quiet
                    };
                    set.insert(r.origin.as_str());
                }
            }
        }
        self.rules
            .iter()
            .filter(|r| loud.contains(r.origin.as_str()) || !quiet.contains(r.origin.as_str()))
            .collect()
    }
}

/// Parses and translates single rules and correlation rules.
pub fn load_all(files: impl IntoIterator<Item = (String, String)>, mappings: &Mappings) -> Loaded {
    let mut out = Loaded::default();
    let mut correlations = Vec::new();
    for (origin, yaml) in files {
        if correlation::is_correlation(&yaml) {
            match correlation::parse_correlation(&yaml) {
                Ok(c) => correlations.push((origin, c)),
                Err(e) => out.failed.push((origin, e)),
            }
            continue;
        }
        match parse_rule(&yaml).and_then(|rule| translate(&rule, mappings).map(|t| (rule, t))) {
            Ok((rule, translated)) => out.rules.push(LoadedRule {
                origin,
                rule,
                translated,
            }),
            Err(e) => out.failed.push((origin, e)),
        }
    }
    for (origin, rule) in correlations {
        match correlation::translate_correlation(&rule, &out.rules, mappings) {
            Ok(translated) => out.correlations.push(LoadedCorrelation {
                origin,
                rule,
                translated,
            }),
            Err(e) => out.failed.push((origin, e)),
        }
    }
    out
}

/// `*.yml` and `*.yaml` files in a folder (not recursive), sorted by name.
pub fn read_dir(dir: &std::path::Path) -> std::io::Result<Vec<(String, String)>> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if matches!(
            path.extension().and_then(|e| e.to_str()),
            Some("yml" | "yaml")
        ) {
            out.push((path.display().to_string(), std::fs::read_to_string(&path)?));
        }
    }
    out.sort();
    Ok(out)
}

/// Sigma level to alert severity name (`info`, `low`, `medium`, `high`, `critical`).
pub fn severity(level: Option<&str>) -> &'static str {
    match level.map(str::to_lowercase).as_deref() {
        Some("informational") => "info",
        Some("low") => "low",
        Some("high") => "high",
        Some("critical") => "critical",
        _ => "medium",
    }
}

#[cfg(test)]
mod tests;
