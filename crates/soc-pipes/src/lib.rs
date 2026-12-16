//! A piped search language, in the style of Splunk's SPL, compiled to SQL.
//!
//! ```text
//! sourcetype=aws:cloudtrail user=root earliest=-7d | stats count by src_endpoint_ip | sort -count | head 5
//! ```
//!
//! The part before the first `|` selects events: `field=value` (case-insensitive,
//! `*` wildcards), `!=`, `<`, `>`, `<=`, `>=`, bare words and "quoted phrases"
//! (full-text on the message), `AND`, `OR`, `NOT` and parentheses, and the time
//! range with `earliest=-24h` and `latest=-1h` (or ISO timestamps). Each command
//! after a `|` becomes one more `SELECT` around the previous one. The result is
//! a single SQL statement that goes through [`QueryEngine::check`] like any
//! other query, so every guard on SQL holds for pipes too.
//!
//! Commands: `where`, `eval`, `stats`, `timechart`, `top`, `rare`, `sort`,
//! `head`, `fields`, `table`, `rename`, `dedup`, `lookup`. See [`COMMANDS`].
//!
//! Address fields (`src_ip=10.0.0.0/8`, `dest_ip!=192.168.0.0/16`) match a
//! CIDR range when the value is one, and `cidrmatch('10.0.0.0/8', field)`
//! does the same in `where` and `eval` (see [`soc_schema::cidr`]).

use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::sync::Arc;

use async_trait::async_trait;
use soc_query::{CheckedQuery, QueryEngine, QueryError, QueryFrontend};
use soc_schema::{FIELDS, FieldKind};
use sqlparser::ast::{Expr, Ident, visit_expressions, visit_expressions_mut};
use sqlparser::dialect::GenericDialect;
use sqlparser::parser::Parser;
use sqlparser::tokenizer::Token;

#[cfg(test)]
mod tests;

/// One line per command, for help text and the catalog.
pub const COMMANDS: &[(&str, &str)] = &[
    ("where <expr>", "keep rows where a SQL expression is true"),
    (
        "eval <name> = <expr>, ...",
        "add or replace columns computed with SQL expressions",
    ),
    (
        "stats <agg> [as <name>], ... [by <field>, ...]",
        "aggregate: count, count(f), dc(f), sum(f), avg(f), min(f), max(f)",
    ),
    (
        "timechart [span=1h] <agg>, ... [by <field>]",
        "aggregate per time bucket",
    ),
    (
        "top [limit=10] <field>, ...",
        "most common values, with count and percent",
    ),
    (
        "rare [limit=10] <field>, ...",
        "least common values, with count and percent",
    ),
    (
        "sort [N] [-]<field>, ...",
        "order rows; - for descending; N keeps the first N",
    ),
    ("head [N]", "keep the first N rows (default 10)"),
    (
        "fields [-] <field>, ...",
        "keep only these fields, or drop them with -",
    ),
    ("table <field>, ...", "keep these fields in this order"),
    ("rename <field> as <name>, ...", "rename fields"),
    (
        "dedup [N] <field>, ...",
        "keep the first N rows (default 1) for each value",
    ),
    (
        "lookup <list> <column> [as <field>] [output <column> [as <name>], ...]",
        "add columns from a list (Settings, Lists) where its column equals the field",
    ),
];

/// Rows a list may have to be used by `lookup`: each becomes a branch of a
/// `CASE` in the SQL.
pub const MAX_LOOKUP_ROWS: usize = 5000;

/// Short names for common fields, as in Splunk's common information model.
const ALIASES: &[(&str, &str)] = &[
    ("sourcetype", "source_type"),
    ("source", "source_name"),
    ("user", "actor_user_name"),
    ("src", "src_endpoint_ip"),
    ("src_ip", "src_endpoint_ip"),
    ("dest", "dst_endpoint_ip"),
    ("dest_ip", "dst_endpoint_ip"),
    ("dest_port", "dst_endpoint_port"),
    ("src_port", "src_endpoint_port"),
    ("host", "device_hostname"),
    ("status", "http_response_code"),
    ("uri", "http_request_url"),
    ("url", "http_request_url"),
    ("method", "http_request_method"),
    ("user_agent", "http_request_user_agent"),
    ("_time", "time"),
    ("_raw", "raw_data"),
];

#[derive(Debug, Clone, PartialEq, thiserror::Error)]
#[error("{0}")]
pub struct PipeError(pub String);

type Result<T> = std::result::Result<T, PipeError>;

fn err<T>(msg: impl Into<String>) -> Result<T> {
    Err(PipeError(msg.into()))
}

/// What the compiler may use.
#[derive(Debug, Clone)]
pub struct Options {
    /// Time range when the search gives no `earliest`, e.g. `-24h`.
    pub default_earliest: String,
    /// `matches_term` is available for bare words.
    pub full_text: bool,
    /// Lists for `lookup`, by name.
    pub lists: Arc<BTreeMap<String, Arc<soc_lists::List>>>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            default_earliest: "-24h".into(),
            full_text: false,
            lists: Arc::default(),
        }
    }
}

/// The piped frontend for [`QueryEngine::run_frontend`].
pub struct PipeFrontend {
    pub options: Options,
}

#[async_trait]
impl QueryFrontend for PipeFrontend {
    fn name(&self) -> &'static str {
        "pipe"
    }

    async fn to_sql(
        &self,
        input: &str,
        engine: &QueryEngine,
    ) -> std::result::Result<CheckedQuery, QueryError> {
        let opts = Options {
            full_text: engine.catalog().has_function("matches_term"),
            ..self.options.clone()
        };
        let sql =
            compile(input, &opts).map_err(|e| QueryError::Frontend(format!("pipe: {}", e.0)))?;
        engine.check(&sql).await
    }
}

/// A column of an intermediate result.
#[derive(Debug, Clone, PartialEq)]
struct Col {
    name: String,
    /// Known for event fields; `None` for computed columns.
    kind: Option<FieldKind>,
}

/// The query so far.
#[derive(Debug, Clone)]
struct State {
    sql: String,
    cols: Vec<Col>,
    /// The order the rows are in, re-applied by commands that keep rows.
    order: Vec<(String, bool)>,
    /// The time range, in seconds back from now, for automatic spans.
    range_secs: i64,
    depth: usize,
}

/// `"name"`, with embedded quotes doubled.
fn q(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

/// A SQL string literal.
fn lit(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

impl State {
    fn has(&self, name: &str) -> bool {
        self.cols.iter().any(|c| c.name == name)
    }

    fn col(&self, name: &str) -> Result<&Col> {
        let name = resolve(name);
        self.cols.iter().find(|c| c.name == name).ok_or_else(|| {
            let known: Vec<&str> = self.cols.iter().map(|c| c.name.as_str()).take(12).collect();
            PipeError(format!(
                "unknown field `{name}`; fields here: {}{}",
                known.join(", "),
                if self.cols.len() > 12 { ", ..." } else { "" }
            ))
        })
    }

    fn order_clause(&self) -> String {
        let keys: Vec<String> = self
            .order
            .iter()
            .filter(|(c, _)| self.has(c))
            .map(|(c, desc)| format!("{}{}", q(c), if *desc { " DESC" } else { "" }))
            .collect();
        if keys.is_empty() {
            String::new()
        } else {
            format!(" ORDER BY {}", keys.join(", "))
        }
    }

    /// Wraps the query in `SELECT <list> FROM (...) <tail>`; `cols` and
    /// `order` must already describe the result.
    fn wrap(&mut self, list: &[String], tail: &str) {
        self.depth += 1;
        self.sql = format!(
            "SELECT {} FROM ({}) AS s{}{}",
            list.join(", "),
            self.sql,
            self.depth,
            tail
        );
    }

    fn plain_list(&self) -> Vec<String> {
        self.cols.iter().map(|c| q(&c.name)).collect()
    }
}

/// A field name or short name to a column. A real column wins over a short
/// name with the same spelling (`status`).
fn resolve(name: &str) -> String {
    if FIELDS.iter().any(|f| f.name == name) {
        return name.to_string();
    }
    ALIASES
        .iter()
        .find(|(a, _)| a.eq_ignore_ascii_case(name))
        .map(|(_, f)| f.to_string())
        .unwrap_or_else(|| name.to_string())
}

/// The column a comparison is on. `status` compared with a number is the
/// HTTP status code, as in Splunk (`status>=400`); with anything else it is
/// the event's own `status` (`status=Failure`).
fn resolve_for(field: &str, value: &str) -> String {
    if field.eq_ignore_ascii_case("status") && is_number(value) {
        return "http_response_code".to_string();
    }
    resolve(field)
}

fn valid_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if ok {
        Ok(())
    } else {
        err(format!(
            "`{name}` is not a valid name; use letters, digits and _"
        ))
    }
}

/// Compiles a pipe to SQL. The SQL still has to pass [`QueryEngine::check`].
pub fn compile(input: &str, opts: &Options) -> Result<String> {
    let stages = split_stages(input)?;
    let mut stages = stages.into_iter();
    let first = stages.next().unwrap_or_default();
    let mut st = base(&first, opts)?;
    for stage in stages {
        let stage = stage.trim();
        if stage.is_empty() {
            return err("empty command between `|`");
        }
        let (cmd, rest) = stage.split_once(char::is_whitespace).unwrap_or((stage, ""));
        let rest = rest.trim();
        match cmd.to_ascii_lowercase().as_str() {
            "where" => where_(&mut st, rest)?,
            "eval" => eval(&mut st, rest)?,
            "stats" => stats(&mut st, rest)?,
            "timechart" => timechart(&mut st, rest)?,
            "top" => top(&mut st, rest, true)?,
            "rare" => top(&mut st, rest, false)?,
            "sort" => sort(&mut st, rest)?,
            "head" => head(&mut st, rest)?,
            "fields" => fields(&mut st, rest)?,
            "table" => table(&mut st, rest)?,
            "rename" => rename(&mut st, rest)?,
            "dedup" => dedup(&mut st, rest)?,
            "lookup" => lookup(&mut st, rest, &opts.lists)?,
            "search" => {
                return err("`search` is only allowed at the start; use `where` to filter later");
            }
            other => {
                let names: Vec<&str> = COMMANDS
                    .iter()
                    .map(|(c, _)| c.split(' ').next().unwrap_or(""))
                    .collect();
                return err(format!(
                    "unknown command `{other}`; commands: {}",
                    names.join(", ")
                ));
            }
        }
    }
    Ok(st.sql)
}

/// Splits on `|` outside quotes and parentheses; `||` is SQL's concatenation.
fn split_stages(input: &str) -> Result<Vec<String>> {
    let mut out = vec![String::new()];
    let mut quote: Option<char> = None;
    let mut depth = 0i32;
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match quote {
            Some(qc) => {
                if c == '\\' && i + 1 < chars.len() {
                    out.last_mut().unwrap().push(c);
                    out.last_mut().unwrap().push(chars[i + 1]);
                    i += 2;
                    continue;
                }
                if c == qc {
                    quote = None;
                }
                out.last_mut().unwrap().push(c);
            }
            None => match c {
                '"' | '\'' => {
                    quote = Some(c);
                    out.last_mut().unwrap().push(c);
                }
                '(' => {
                    depth += 1;
                    out.last_mut().unwrap().push(c);
                }
                ')' => {
                    depth -= 1;
                    out.last_mut().unwrap().push(c);
                }
                '|' if chars.get(i + 1) == Some(&'|') => {
                    out.last_mut().unwrap().push_str("||");
                    i += 2;
                    continue;
                }
                '|' if depth == 0 => out.push(String::new()),
                _ => out.last_mut().unwrap().push(c),
            },
        }
        i += 1;
    }
    if quote.is_some() {
        return err("a quote is not closed");
    }
    if depth != 0 {
        return err("parentheses do not match");
    }
    Ok(out)
}

// ---- The search stage ----

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Word(String),
    Quoted(String),
    Op(&'static str),
    Open,
    Close,
}

fn lex_search(s: &str) -> Result<Vec<Tok>> {
    lex(s, false)
}

/// `kql`: `:` is `=`, and `and`, `or`, `not` work in any case.
fn lex(s: &str, kql: bool) -> Result<Vec<Tok>> {
    let chars: Vec<char> = s.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
        } else if c == '(' {
            out.push(Tok::Open);
            i += 1;
        } else if c == ')' {
            out.push(Tok::Close);
            i += 1;
        } else if c == '"' || c == '\'' {
            let mut v = String::new();
            i += 1;
            loop {
                match chars.get(i) {
                    None => return err("a quote is not closed"),
                    Some('\\') if chars.get(i + 1).is_some() => {
                        v.push(chars[i + 1]);
                        i += 2;
                    }
                    Some(&ch) if ch == c => {
                        i += 1;
                        break;
                    }
                    Some(&ch) => {
                        v.push(ch);
                        i += 1;
                    }
                }
            }
            out.push(Tok::Quoted(v));
        } else if kql && c == ':' {
            out.push(Tok::Op("="));
            i += 1;
        } else if let Some(op) = ["!=", "<=", ">=", "=", "<", ">"]
            .iter()
            .find(|op| s_at(&chars, i, op))
        {
            out.push(Tok::Op(op));
            i += op.chars().count();
        } else {
            let start = i;
            let stop = if kql { "()=!<>\"':" } else { "()=!<>\"'" };
            while i < chars.len() && !chars[i].is_whitespace() && !stop.contains(chars[i]) {
                i += 1;
            }
            let w: String = chars[start..i].iter().collect();
            let upper = w.to_ascii_uppercase();
            if kql && matches!(upper.as_str(), "AND" | "OR" | "NOT") {
                out.push(Tok::Word(upper));
            } else {
                out.push(Tok::Word(w));
            }
        }
    }
    Ok(out)
}

fn s_at(chars: &[char], i: usize, pat: &str) -> bool {
    pat.chars()
        .enumerate()
        .all(|(k, p)| chars.get(i + k) == Some(&p))
}

/// Parentheses and `NOT`s nested deeper than this are refused: the parser
/// recurses on them, and a search nested thousands deep would overflow the
/// stack and abort the server.
const MAX_NESTING: usize = 32;

struct SearchParser<'a> {
    toks: Vec<Tok>,
    pos: usize,
    opts: &'a Options,
    /// `field:(a or b)` value groups are allowed.
    kql: bool,
    earliest: Option<String>,
    latest: Option<String>,
    /// Parentheses and `NOT`s open around the current position.
    depth: usize,
}

impl SearchParser<'_> {
    fn peek(&self) -> Option<&Tok> {
        self.toks.get(self.pos)
    }

    /// One level deeper, unless that is too deep.
    fn nest(&mut self) -> Result<()> {
        self.depth += 1;
        if self.depth > MAX_NESTING {
            return err(format!(
                "the search nests parentheses or NOT more than {MAX_NESTING} deep"
            ));
        }
        Ok(())
    }

    fn keyword(&self, kw: &str) -> bool {
        matches!(self.peek(), Some(Tok::Word(w)) if w == kw)
    }

    /// `None` when the expression only set the time range.
    fn or(&mut self) -> Result<Option<String>> {
        let mut parts = vec![self.and()?];
        while self.keyword("OR") {
            self.pos += 1;
            parts.push(self.and()?);
        }
        Ok(join(parts, " OR "))
    }

    fn and(&mut self) -> Result<Option<String>> {
        let mut parts = vec![self.not()?];
        loop {
            match self.peek() {
                None | Some(Tok::Close) => break,
                Some(Tok::Word(w)) if w == "OR" => break,
                Some(Tok::Word(w)) if w == "AND" => self.pos += 1,
                _ => {}
            }
            parts.push(self.not()?);
        }
        Ok(join(parts, " AND "))
    }

    fn not(&mut self) -> Result<Option<String>> {
        if self.keyword("NOT") {
            self.pos += 1;
            self.nest()?;
            let inner = self.not()?;
            self.depth -= 1;
            return Ok(inner.map(|e| format!("NOT COALESCE({e}, FALSE)")));
        }
        self.atom()
    }

    fn atom(&mut self) -> Result<Option<String>> {
        let Some(tok) = self.toks.get(self.pos).cloned() else {
            return err("the search ends too early");
        };
        self.pos += 1;
        match tok {
            Tok::Open => {
                self.nest()?;
                let e = self.or()?;
                if self.peek() != Some(&Tok::Close) {
                    return err("missing `)`");
                }
                self.pos += 1;
                self.depth -= 1;
                Ok(e)
            }
            Tok::Close => err("unexpected `)`"),
            Tok::Op("=") if self.kql => err(
                "`:` needs a field name before it; quote values that contain `:`, like src:\"fe80::1\" or url:\"http://x\"",
            ),
            Tok::Op(op) => err(format!("`{op}` needs a field name before it")),
            Tok::Word(w) if matches!(self.peek(), Some(Tok::Op(_))) => {
                let Some(Tok::Op(op)) = self.peek().cloned() else {
                    unreachable!()
                };
                self.pos += 1;
                if self.kql && op == "=" && self.peek() == Some(&Tok::Open) {
                    return self.value_group(&w);
                }
                let value = match self.toks.get(self.pos).cloned() {
                    Some(Tok::Word(v)) => (v, false),
                    Some(Tok::Quoted(v)) => (v, true),
                    _ => return err(format!("`{w}{op}` needs a value")),
                };
                self.pos += 1;
                self.comparison(&w, op, &value.0, value.1)
            }
            Tok::Word(w) => Ok(self.term(&w)),
            Tok::Quoted(v) => Ok(self.term(&v)),
        }
    }

    /// `field:(a or b)`, `field:(a and b)`, `field:(not a)`: values joined
    /// like terms, each compared to the field.
    fn value_group(&mut self, field: &str) -> Result<Option<String>> {
        self.pos += 1; // (
        let mut parts: Vec<String> = Vec::new();
        let mut joins: Vec<&str> = Vec::new();
        loop {
            let mut negate = false;
            if self.keyword("NOT") {
                self.pos += 1;
                negate = true;
            }
            let (v, quoted) = match self.toks.get(self.pos).cloned() {
                Some(Tok::Word(v)) => (v, false),
                Some(Tok::Quoted(v)) => (v, true),
                _ => {
                    return err(format!(
                        "`{field}:(...)` needs values, like {field}:(a or b)"
                    ));
                }
            };
            self.pos += 1;
            let c = self
                .comparison(field, "=", &v, quoted)?
                .unwrap_or_else(|| "TRUE".into());
            parts.push(if negate {
                format!("NOT COALESCE({c}, FALSE)")
            } else {
                c
            });
            match self.peek() {
                Some(Tok::Close) => {
                    self.pos += 1;
                    break;
                }
                Some(Tok::Word(w)) if w == "OR" => joins.push(" OR "),
                Some(Tok::Word(w)) if w == "AND" => joins.push(" AND "),
                _ => {
                    return err(format!(
                        "in `{field}:(...)`, put or / and between values and close with `)`"
                    ));
                }
            }
            self.pos += 1;
        }
        // `and` binds tighter than `or`.
        let mut groups: Vec<Vec<String>> = vec![vec![parts.remove(0)]];
        for (j, p) in joins.into_iter().zip(parts) {
            if j == " OR " {
                groups.push(vec![p]);
            } else {
                groups.last_mut().expect("one group").push(p);
            }
        }
        let ors: Vec<String> = groups
            .into_iter()
            .map(|g| {
                if g.len() == 1 {
                    g.into_iter().next().unwrap()
                } else {
                    balanced(&g, " AND ")
                }
            })
            .collect();
        Ok(Some(if ors.len() == 1 {
            ors.into_iter().next().unwrap()
        } else {
            balanced(&ors, " OR ")
        }))
    }

    fn comparison(
        &mut self,
        field: &str,
        op: &str,
        value: &str,
        quoted: bool,
    ) -> Result<Option<String>> {
        match field.to_ascii_lowercase().as_str() {
            "earliest" | "latest" => {
                if op != "=" {
                    return err(format!("use {field}=<time>"));
                }
                time_expr(value)?;
                if field.eq_ignore_ascii_case("earliest") {
                    self.earliest = Some(value.to_string());
                } else {
                    self.latest = Some(value.to_string());
                }
                return Ok(None);
            }
            "index" => return Ok(None),
            _ => {}
        }
        let name = resolve_for(field, value);
        let Some(def) = FIELDS.iter().find(|f| f.name == name) else {
            return err(if self.kql {
                format!("unknown field `{field}`; the field list shows the fields you can use")
            } else {
                format!(
                    "unknown field `{field}`; for other fields use | where with json_get_string(parse_json(raw_data), 'path')"
                )
            });
        };
        let col = q(def.name);
        if value == "*" && !quoted {
            return match op {
                "=" => Ok(Some(format!("{col} IS NOT NULL"))),
                "!=" => Ok(Some(format!("{col} IS NULL"))),
                _ => err(format!("`{field}{op}*` is not a comparison")),
            };
        }
        let sql_op = if op == "!=" { "<>" } else { op };
        match def.kind {
            FieldKind::Int | FieldKind::UInt => {
                if !is_number(value) {
                    return err(format!("`{field}` is a number; `{value}` is not"));
                }
                Ok(Some(format!("{col} {sql_op} {value}")))
            }
            FieldKind::Timestamp => {
                let t = time_expr(value)?;
                Ok(Some(format!("{col} {sql_op} {t}")))
            }
            FieldKind::String => {
                if let Some(c) = cidr_match(def.name, value, quoted)? {
                    return Ok(Some(match op {
                        "=" => c,
                        "!=" => format!("NOT COALESCE({c}, FALSE)"),
                        _ => return err(format!("compare `{field}` with a range using = or !=")),
                    }));
                }
                if value.contains('*') && (op == "=" || op == "!=") {
                    let pattern = like_pattern(&value.to_lowercase());
                    let e = format!("lower({col}) LIKE {} ESCAPE '\\'", lit(&pattern));
                    return Ok(Some(if op == "=" { e } else { format!("NOT ({e})") }));
                }
                if op == "=" || op == "!=" {
                    return Ok(Some(format!(
                        "lower({col}) {sql_op} {}",
                        lit(&value.to_lowercase())
                    )));
                }
                Ok(Some(format!("{col} {sql_op} {}", lit(value))))
            }
        }
    }

    /// A bare word or phrase: full-text on the message. `*` alone matches
    /// everything.
    fn term(&self, t: &str) -> Option<String> {
        let low = t.to_lowercase();
        if low.trim_matches('*').is_empty() {
            return None;
        }
        if low.contains('*') || !self.opts.full_text {
            let pattern = like_pattern(&format!("*{}*", low.trim_matches('*')));
            return Some(format!(
                "lower(\"message\") LIKE {} ESCAPE '\\'",
                lit(&pattern)
            ));
        }
        Some(format!("matches_term(lower(\"message\"), {})", lit(&low)))
    }
}

/// The parts joined by `sep` (` AND ` or ` OR `), in parentheses.
fn join(parts: Vec<Option<String>>, sep: &str) -> Option<String> {
    let parts: Vec<String> = parts.into_iter().flatten().collect();
    match parts.len() {
        0 => None,
        1 => parts.into_iter().next(),
        _ => Some(balanced(&parts, sep)),
    }
}

/// `(a OR b OR c)`, with a long list nested in balanced halves, so the SQL
/// never holds a chain hundreds of terms long: the query planner walks
/// expressions recursively, and the engine refuses deep ones.
fn balanced(parts: &[String], sep: &str) -> String {
    if parts.len() <= 8 {
        format!("({})", parts.join(sep))
    } else {
        let (a, b) = parts.split_at(parts.len() / 2);
        format!("({}{sep}{})", balanced(a, sep), balanced(b, sep))
    }
}

/// `*` to `%`; `%`, `_` and `\` escaped.
fn like_pattern(v: &str) -> String {
    let mut out = String::new();
    for c in v.chars() {
        match c {
            '*' => out.push('%'),
            '%' | '_' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out
}

/// `-15m`, `-24h`, `-7d`, `-2w`, `now`, or an ISO timestamp, as SQL.
fn time_expr(v: &str) -> Result<String> {
    if v.eq_ignore_ascii_case("now") {
        return Ok("now()".into());
    }
    if let Some(secs) = relative_secs(v) {
        return Ok(format!("now() - INTERVAL '{secs} seconds'"));
    }
    let iso = v.len() >= 10
        && v.chars().take(4).all(|c| c.is_ascii_digit())
        && v.chars()
            .all(|c| c.is_ascii_alphanumeric() || "-:.+TZ ".contains(c));
    if iso {
        return Ok(lit(v));
    }
    err(format!(
        "`{v}` is not a time; use -15m, -24h, -7d, now or an ISO timestamp"
    ))
}

fn relative_secs(v: &str) -> Option<i64> {
    let rest = v.strip_prefix('-')?;
    let unit_at = rest.find(|c: char| !c.is_ascii_digit())?;
    let n: i64 = rest[..unit_at].parse().ok()?;
    let mult = match &rest[unit_at..] {
        "s" => 1,
        "m" | "min" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 7 * 86_400,
        _ => return None,
    };
    n.checked_mul(mult)
}

/// A plain decimal number: `12`, `-3`, `4.5`. Not `inf`, `NaN` or `1e5`.
fn is_number(v: &str) -> bool {
    let v = v.strip_prefix('-').unwrap_or(v);
    let digits = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit());
    match v.split_once('.') {
        Some((int, frac)) => digits(int) && digits(frac),
        None => digits(v),
    }
}

/// A filter pill: `field` is (or with `negate`, is not) `value`.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Filter {
    pub field: String,
    pub value: String,
    #[serde(default)]
    pub negate: bool,
    /// Kept in the list but not applied.
    #[serde(default)]
    pub disabled: bool,
}

/// The SQL condition for a KQL-style query and filter pills, without the
/// time range. `None` matches everything.
///
/// KQL here: `field:value` (case-insensitive, `*` wildcards), `field:*`,
/// `field:(a or b)`, `field > 10` (and `<`, `>=`, `<=`), bare words and
/// "phrases" (full text on the message), `and`, `or`, `not` in any case,
/// and parentheses. The time range comes from the time picker.
pub fn filter_condition(kql: &str, filters: &[Filter], opts: &Options) -> Result<Option<String>> {
    let mut p = SearchParser {
        toks: lex(kql.trim(), true)?,
        pos: 0,
        opts,
        kql: true,
        earliest: None,
        latest: None,
        depth: 0,
    };
    let query = if p.toks.is_empty() { None } else { p.or()? };
    if p.pos < p.toks.len() {
        return err("unexpected `)` in the query");
    }
    if p.earliest.is_some() || p.latest.is_some() {
        return err("set the time range with the time picker, not earliest/latest");
    }
    let mut parts: Vec<Option<String>> = vec![query];
    for f in filters.iter().filter(|f| !f.disabled) {
        let c = exact(&f.field, &f.value)?;
        parts.push(Some(if f.negate {
            format!("NOT COALESCE({c}, FALSE)")
        } else {
            c
        }));
    }
    Ok(join(parts, " AND "))
}

/// `field` equals `value` exactly (case-insensitive for text); no wildcards.
fn exact(field: &str, value: &str) -> Result<String> {
    let name = resolve_for(field, value);
    let Some(def) = FIELDS.iter().find(|f| f.name == name) else {
        return err(format!("unknown field `{field}`"));
    };
    let col = q(def.name);
    Ok(match def.kind {
        FieldKind::Int | FieldKind::UInt => {
            if !is_number(value) {
                return err(format!("`{field}` is a number; `{value}` is not"));
            }
            format!("{col} = {value}")
        }
        FieldKind::Timestamp => {
            return err(format!(
                "`{field}` is a time; set the time range instead of a filter"
            ));
        }
        FieldKind::String => match cidr_match(def.name, value, false)? {
            Some(c) => c,
            None => format!("lower({col}) = {}", lit(&value.to_lowercase())),
        },
    })
}

/// For an address field and a value with a `/` (`10.0.0.0/8`), the range
/// match; `None` for anything else. Quoted values are compared as text.
fn cidr_match(column: &str, value: &str, quoted: bool) -> Result<Option<String>> {
    if quoted || !column.ends_with("_ip") || !value.contains('/') {
        return Ok(None);
    }
    soc_schema::cidr::condition(&q(column), value)
        .map(Some)
        .map_err(PipeError)
}

fn base(search: &str, opts: &Options) -> Result<State> {
    let mut text = search.trim();
    if let Some(rest) = text.strip_prefix("search ") {
        text = rest.trim();
    } else if text == "search" {
        text = "";
    }
    let mut p = SearchParser {
        toks: lex_search(text)?,
        pos: 0,
        opts,
        kql: false,
        earliest: None,
        latest: None,
        depth: 0,
    };
    let filter = if p.toks.is_empty() { None } else { p.or()? };
    if p.pos < p.toks.len() {
        return err("unexpected `)` in the search");
    }
    let earliest = p.earliest.unwrap_or_else(|| opts.default_earliest.clone());
    let mut conds = vec![format!("\"time\" >= {}", time_expr(&earliest)?)];
    if let Some(l) = &p.latest {
        conds.push(format!("\"time\" < {}", time_expr(l)?));
    }
    conds.extend(filter);
    let cols: Vec<Col> = FIELDS
        .iter()
        .map(|f| Col {
            name: f.name.to_string(),
            kind: Some(f.kind),
        })
        .collect();
    let list: Vec<String> = cols.iter().map(|c| q(&c.name)).collect();
    let range_secs = relative_secs(&earliest)
        .unwrap_or(86_400)
        .saturating_sub(p.latest.as_deref().and_then(relative_secs).unwrap_or(0));
    Ok(State {
        sql: format!(
            "SELECT {} FROM events WHERE {} ORDER BY \"time\" DESC",
            list.join(", "),
            conds.join(" AND ")
        ),
        cols,
        order: vec![("time".into(), true)],
        range_secs: range_secs.max(60),
        depth: 0,
    })
}

// ---- SQL expressions in where and eval ----

/// Parses one SQL expression, checks its column names and quotes them.
fn expr(st: &State, text: &str) -> Result<String> {
    if text.trim().is_empty() {
        return err("an expression is missing");
    }
    let dialect = GenericDialect {};
    let mut parser = Parser::new(&dialect)
        .try_with_sql(text)
        .map_err(|e| PipeError(format!("in `{text}`: {e}")))?;
    let mut e: Expr = parser
        .parse_expr()
        .map_err(|e| PipeError(format!("in `{text}`: {e}")))?;
    if parser.peek_token().token != Token::EOF {
        return err(format!(
            "in `{text}`: unexpected `{}`",
            parser.peek_token().token
        ));
    }
    // `status` compared with numbers is the HTTP code, as before the first
    // `|` (`| where status>=400`, `status IN (404, 500)`, `BETWEEN`).
    // After `stats` or `fields` the HTTP code may be gone: say so rather
    // than let the database answer "No field named".
    let has_http = st.has("http_response_code");
    let mut missing_http = false;
    let mut to_http = |x: &mut Expr| {
        if is_plain_status(x) {
            if has_http {
                *x = Expr::Identifier(Ident::new("http_response_code"));
            } else {
                missing_http = true;
            }
        }
    };
    let _ = visit_expressions_mut(&mut e, |x| {
        match x {
            Expr::BinaryOp { left, op, right } if is_comparison(op) => {
                if is_number_literal(right) {
                    to_http(left);
                } else if is_number_literal(left) {
                    to_http(right);
                }
            }
            Expr::InList { expr, list, .. } if list.iter().all(is_number_literal) => to_http(expr),
            Expr::Between {
                expr, low, high, ..
            } if is_number_literal(low) && is_number_literal(high) => to_http(expr),
            _ => {}
        }
        ControlFlow::<()>::Continue(())
    });
    if missing_http {
        return err(
            "`status` compared with a number is the HTTP status code, which this stage no longer has; \
             keep it, e.g. `stats count by http_response_code | where http_response_code >= 400`",
        );
    }
    let mut unknown = None;
    let _ = visit_expressions(&e, |x| {
        if let Expr::Identifier(Ident { value, .. }) = x
            && !st.has(&resolve(value))
        {
            unknown = Some(value.clone());
            return ControlFlow::Break(());
        }
        // `a.b`: the pipe has no table names, so this is never a field here.
        if let Expr::CompoundIdentifier(parts) = x {
            let name: Vec<&str> = parts.iter().map(|p| p.value.as_str()).collect();
            unknown = Some(name.join("."));
            return ControlFlow::Break(());
        }
        if matches!(
            x,
            Expr::Subquery(_) | Expr::Exists { .. } | Expr::InSubquery { .. }
        ) {
            unknown = Some(String::new());
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    });
    match unknown {
        Some(n) if n.is_empty() => return err("subqueries are not allowed in pipe expressions"),
        Some(n) => {
            st.col(&n)?;
        }
        None => {}
    }
    let _ = visit_expressions_mut(&mut e, |x| {
        if let Expr::Identifier(id) = x {
            id.value = resolve(&id.value);
            id.quote_style = Some('"');
        }
        ControlFlow::<()>::Continue(())
    });
    let mut bad = None;
    let _ = visit_expressions_mut(&mut e, |x| {
        if let Expr::Function(f) = x
            && f.name.to_string().eq_ignore_ascii_case("cidrmatch")
        {
            match cidrmatch(f) {
                Ok(c) => *x = c,
                Err(e) => {
                    bad = Some(e);
                    return ControlFlow::Break(());
                }
            }
        }
        ControlFlow::Continue(())
    });
    if let Some(e) = bad {
        return Err(e);
    }
    Ok(e.to_string())
}

/// `cidrmatch('10.0.0.0/8', field)` as the range match on the field.
fn cidrmatch(f: &sqlparser::ast::Function) -> Result<Expr> {
    use sqlparser::ast::{FunctionArg, FunctionArgExpr, FunctionArguments, Value};
    let usage = "use cidrmatch('10.0.0.0/8', field)";
    let FunctionArguments::List(list) = &f.args else {
        return err(usage);
    };
    let args: Vec<&Expr> = list
        .args
        .iter()
        .filter_map(|a| match a {
            FunctionArg::Unnamed(FunctionArgExpr::Expr(e)) => Some(e),
            _ => None,
        })
        .collect();
    let [range, field] = args.as_slice() else {
        return err(usage);
    };
    let range = match range {
        Expr::Value(v) => match &v.value {
            Value::SingleQuotedString(s) => s.clone(),
            _ => return err(usage),
        },
        _ => return err(usage),
    };
    let sql = soc_schema::cidr::condition(&field.to_string(), &range).map_err(PipeError)?;
    Parser::new(&GenericDialect {})
        .try_with_sql(&sql)
        .and_then(|mut p| p.parse_expr())
        .map(|e| Expr::Nested(Box::new(e)))
        .map_err(|e| PipeError(format!("cidrmatch: {e}")))
}

fn is_comparison(op: &sqlparser::ast::BinaryOperator) -> bool {
    use sqlparser::ast::BinaryOperator::*;
    matches!(op, Eq | NotEq | Lt | LtEq | Gt | GtEq)
}

fn is_number_literal(e: &Expr) -> bool {
    match e {
        Expr::Value(v) => matches!(v.value, sqlparser::ast::Value::Number(..)),
        Expr::UnaryOp { expr, .. } => is_number_literal(expr),
        Expr::Nested(inner) => is_number_literal(inner),
        _ => false,
    }
}

/// An unquoted `status`, which a number comparison reads as the HTTP code.
fn is_plain_status(e: &Expr) -> bool {
    matches!(e, Expr::Identifier(id) if id.quote_style.is_none() && id.value.eq_ignore_ascii_case("status"))
}

/// Splits on commas outside quotes and parentheses.
fn split_commas(s: &str) -> Vec<String> {
    let mut out = vec![String::new()];
    let mut quote = None;
    let mut depth = 0;
    for c in s.chars() {
        match quote {
            Some(qc) if c == qc => {
                quote = None;
                out.last_mut().unwrap().push(c);
            }
            Some(_) => out.last_mut().unwrap().push(c),
            None => match c {
                '\'' | '"' => {
                    quote = Some(c);
                    out.last_mut().unwrap().push(c);
                }
                '(' => {
                    depth += 1;
                    out.last_mut().unwrap().push(c);
                }
                ')' => {
                    depth -= 1;
                    out.last_mut().unwrap().push(c);
                }
                ',' if depth == 0 => out.push(String::new()),
                _ => out.last_mut().unwrap().push(c),
            },
        }
    }
    out.into_iter()
        .map(|p| p.trim().to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

/// Field names separated by commas or spaces.
fn field_list(s: &str) -> Vec<String> {
    s.split([',', ' ', '\t'])
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .map(str::to_string)
        .collect()
}

// ---- Commands ----

fn where_(st: &mut State, rest: &str) -> Result<()> {
    let cond = expr(st, rest)?;
    let list = st.plain_list();
    let tail = format!(" WHERE {cond}{}", st.order_clause());
    st.wrap(&list, &tail);
    Ok(())
}

fn eval(st: &mut State, rest: &str) -> Result<()> {
    let mut assigns = Vec::new();
    for part in split_commas(rest) {
        let Some((name, e)) = part.split_once('=') else {
            return err(format!("eval needs <name> = <expression>, got `{part}`"));
        };
        let name = name.trim();
        valid_name(name)?;
        assigns.push((resolve(name), expr(st, e.trim())?));
    }
    if assigns.is_empty() {
        return err("eval needs <name> = <expression>");
    }
    let mut list = Vec::new();
    for c in &st.cols {
        match assigns.iter().find(|(n, _)| *n == c.name) {
            Some((n, e)) => list.push(format!("{e} AS {}", q(n))),
            None => list.push(q(&c.name)),
        }
    }
    for (n, e) in &assigns {
        if !st.has(n) {
            list.push(format!("{e} AS {}", q(n)));
            st.cols.push(Col {
                name: n.clone(),
                kind: None,
            });
        }
    }
    for c in st.cols.iter_mut() {
        if assigns.iter().any(|(n, _)| *n == c.name) {
            c.kind = None;
        }
    }
    let tail = st.order_clause();
    st.wrap(&list, &tail);
    Ok(())
}

/// One aggregation: (SQL, output name).
fn aggregation(st: &State, text: &str) -> Result<(String, String)> {
    let (call, alias) = match text.to_ascii_lowercase().find(" as ") {
        Some(i) => (text[..i].trim(), Some(text[i + 4..].trim())),
        None => (text.trim(), None),
    };
    let (func, arg) = match call.split_once('(') {
        Some((f, a)) => {
            let a = a
                .strip_suffix(')')
                .ok_or_else(|| PipeError(format!("`{call}` is missing `)`")))?;
            (f.trim().to_ascii_lowercase(), Some(a.trim()))
        }
        None => (call.to_ascii_lowercase(), None),
    };
    let arg = match arg {
        Some(a) if !a.is_empty() => Some(st.col(a)?.name.clone()),
        _ => None,
    };
    let (sql, default) = match (func.as_str(), &arg) {
        ("count" | "c", None) => ("count(*)".to_string(), "count".to_string()),
        ("count" | "c", Some(a)) => (format!("count({})", q(a)), format!("count_{a}")),
        ("dc" | "distinct_count", Some(a)) => {
            (format!("count(DISTINCT {})", q(a)), format!("dc_{a}"))
        }
        ("sum" | "avg" | "min" | "max", Some(a)) => {
            (format!("{func}({})", q(a)), format!("{func}_{a}"))
        }
        ("mean", Some(a)) => (format!("avg({})", q(a)), format!("avg_{a}")),
        (f, None) if f != "count" => return err(format!("`{f}` needs a field, as in {f}(bytes)")),
        (f, _) => {
            return err(format!(
                "unknown aggregation `{f}`; use count, dc, sum, avg, min or max"
            ));
        }
    };
    let name = alias.map(str::to_string).unwrap_or(default);
    valid_name(&name)?;
    Ok((sql, name))
}

/// Splits `aggs ... by fields` and parses both.
/// (SQL, output name) of each aggregation.
type Aggs = Vec<(String, String)>;

fn aggs_and_by(st: &State, rest: &str) -> Result<(Aggs, Vec<String>)> {
    let lower = rest.to_ascii_lowercase();
    let (aggs_text, by_text) = if lower.starts_with("by ") {
        ("", &rest[3..])
    } else if let Some(i) = lower.rfind(" by ") {
        (&rest[..i], &rest[i + 4..])
    } else {
        (rest, "")
    };
    let mut aggs = Vec::new();
    for a in split_commas(aggs_text) {
        // `count dc(user)`: several aggregations separated by spaces.
        for piece in split_spaced_aggs(&a) {
            aggs.push(aggregation(st, &piece)?);
        }
    }
    if aggs.is_empty() {
        aggs.push(("count(*)".into(), "count".into()));
    }
    let mut by = Vec::new();
    for f in field_list(by_text) {
        by.push(st.col(&f)?.name.clone());
    }
    let mut names: Vec<&str> = aggs.iter().map(|(_, n)| n.as_str()).collect();
    names.extend(by.iter().map(String::as_str));
    let mut sorted = names.clone();
    sorted.sort();
    sorted.dedup();
    if sorted.len() != names.len() {
        return err("two output columns have the same name; use `as` to rename one");
    }
    Ok((aggs, by))
}

/// `count dc(user) as users` → ["count", "dc(user) as users"].
fn split_spaced_aggs(s: &str) -> Vec<String> {
    let words: Vec<&str> = s.split_whitespace().collect();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < words.len() {
        if words[i].eq_ignore_ascii_case("as") && i + 1 < words.len() && !out.is_empty() {
            let last = out.last_mut().unwrap();
            last.push_str(" as ");
            last.push_str(words[i + 1]);
            i += 2;
        } else {
            out.push(words[i].to_string());
            i += 1;
        }
    }
    out
}

fn stats(st: &mut State, rest: &str) -> Result<()> {
    let (aggs, by) = aggs_and_by(st, rest)?;
    let mut list: Vec<String> = by.iter().map(|b| q(b)).collect();
    list.extend(aggs.iter().map(|(sql, n)| format!("{sql} AS {}", q(n))));
    let tail = if by.is_empty() {
        String::new()
    } else {
        let keys: Vec<String> = by.iter().map(|b| q(b)).collect();
        format!(" GROUP BY {} ORDER BY {}", keys.join(", "), keys.join(", "))
    };
    st.cols = by
        .iter()
        .map(|b| Col {
            name: b.clone(),
            kind: None,
        })
        .collect();
    st.cols.extend(aggs.iter().map(|(_, n)| Col {
        name: n.clone(),
        kind: None,
    }));
    st.order = by.iter().map(|b| (b.clone(), false)).collect();
    st.wrap(&list, &tail);
    Ok(())
}

fn span_text(secs: i64) -> String {
    match secs {
        s if s % 86_400 == 0 => format!("{} days", s / 86_400),
        s if s % 3600 == 0 => format!("{} hours", s / 3600),
        s if s % 60 == 0 => format!("{} minutes", s / 60),
        s => format!("{s} seconds"),
    }
}

/// About 60 buckets over the range, rounded to a readable size.
fn auto_span(range: i64) -> i64 {
    const STEPS: &[i64] = &[
        60,
        300,
        900,
        1800,
        3600,
        3 * 3600,
        6 * 3600,
        12 * 3600,
        86_400,
    ];
    let want = range / 60;
    *STEPS.iter().find(|s| **s >= want).unwrap_or(&86_400)
}

fn timechart(st: &mut State, rest: &str) -> Result<()> {
    if !st.has("time") {
        return err("timechart needs the `time` field; put it before stats or fields that drop it");
    }
    let mut rest = rest.trim();
    let mut span = auto_span(st.range_secs);
    if let Some(r) = rest.strip_prefix("span=") {
        let (v, after) = r.split_once(char::is_whitespace).unwrap_or((r, ""));
        span = relative_secs(&format!("-{v}"))
            .filter(|s| *s > 0)
            .ok_or_else(|| PipeError(format!("`span={v}` is not a span; use 5m, 1h or 1d")))?;
        rest = after.trim();
    }
    let (aggs, by) = aggs_and_by(st, rest)?;
    if by.len() > 1 {
        return err("timechart splits by one field at most");
    }
    let bucket = format!("date_bin(INTERVAL '{}', \"time\")", span_text(span));
    let mut list = vec![format!("{bucket} AS \"time\"")];
    list.extend(by.iter().map(|b| q(b)));
    list.extend(aggs.iter().map(|(sql, n)| format!("{sql} AS {}", q(n))));
    let mut keys = vec!["1".to_string()];
    keys.extend(by.iter().map(|b| q(b)));
    let tail = format!(" GROUP BY {} ORDER BY 1", keys.join(", "));
    st.cols = vec![Col {
        name: "time".into(),
        kind: Some(FieldKind::Timestamp),
    }];
    st.cols.extend(by.iter().map(|b| Col {
        name: b.clone(),
        kind: None,
    }));
    st.cols.extend(aggs.iter().map(|(_, n)| Col {
        name: n.clone(),
        kind: None,
    }));
    st.order = vec![("time".into(), false)];
    st.wrap(&list, &tail);
    Ok(())
}

/// `limit=N` at the start of the arguments.
fn take_limit(rest: &str, default: usize) -> Result<(usize, &str)> {
    let rest = rest.trim();
    if let Some(r) = rest.strip_prefix("limit=") {
        let (v, after) = r.split_once(char::is_whitespace).unwrap_or((r, ""));
        let n = v
            .parse::<usize>()
            .map_err(|_| PipeError(format!("`limit={v}` is not a number")))?;
        return Ok((n.clamp(1, 10_000), after.trim()));
    }
    Ok((default, rest))
}

fn top(st: &mut State, rest: &str, most: bool) -> Result<()> {
    let (limit, rest) = take_limit(rest, 10)?;
    let mut by = Vec::new();
    for f in field_list(rest) {
        by.push(st.col(&f)?.name.clone());
    }
    if by.is_empty() {
        return err(format!(
            "{} needs at least one field",
            if most { "top" } else { "rare" }
        ));
    }
    let keys: Vec<String> = by.iter().map(|b| q(b)).collect();
    let mut list = keys.clone();
    list.push("count(*) AS \"count\"".into());
    list.push("round(100.0 * count(*) / sum(count(*)) OVER (), 2) AS \"percent\"".into());
    let not_null: Vec<String> = keys.iter().map(|k| format!("{k} IS NOT NULL")).collect();
    let dir = if most { "DESC" } else { "ASC" };
    let tail = format!(
        " WHERE {} GROUP BY {} ORDER BY \"count\" {dir}, {} LIMIT {limit}",
        not_null.join(" AND "),
        keys.join(", "),
        keys.join(", ")
    );
    st.cols = by
        .iter()
        .map(|b| Col {
            name: b.clone(),
            kind: None,
        })
        .collect();
    st.cols.push(Col {
        name: "count".into(),
        kind: None,
    });
    st.cols.push(Col {
        name: "percent".into(),
        kind: None,
    });
    st.order = vec![("count".into(), most)];
    st.order.extend(by.iter().map(|b| (b.clone(), false)));
    st.wrap(&list, &tail);
    Ok(())
}

fn sort(st: &mut State, rest: &str) -> Result<()> {
    let mut parts = field_list(rest);
    let limit = match parts.first().map(|p| p.parse::<usize>()) {
        Some(Ok(n)) => {
            parts.remove(0);
            Some(n.clamp(1, 100_000))
        }
        _ => None,
    };
    if parts.is_empty() {
        return err("sort needs at least one field");
    }
    let mut order = Vec::new();
    for p in parts {
        let (desc, name) = match p.strip_prefix('-') {
            Some(n) => (true, n),
            None => (false, p.strip_prefix('+').unwrap_or(&p)),
        };
        order.push((st.col(name)?.name.clone(), desc));
    }
    st.order = order;
    let list = st.plain_list();
    let mut tail = st.order_clause();
    if let Some(n) = limit {
        tail.push_str(&format!(" LIMIT {n}"));
    }
    st.wrap(&list, &tail);
    Ok(())
}

fn head(st: &mut State, rest: &str) -> Result<()> {
    let rest = rest.trim().strip_prefix("limit=").unwrap_or(rest.trim());
    let n = if rest.is_empty() {
        10
    } else {
        rest.parse::<usize>()
            .map_err(|_| PipeError(format!("head takes a number, not `{rest}`")))?
    };
    let list = st.plain_list();
    let tail = format!("{} LIMIT {}", st.order_clause(), n.clamp(1, 100_000));
    st.wrap(&list, &tail);
    Ok(())
}

fn fields(st: &mut State, rest: &str) -> Result<()> {
    let rest = rest.trim();
    let (drop, rest) = match rest.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, rest.strip_prefix('+').unwrap_or(rest)),
    };
    let mut named = Vec::new();
    for f in field_list(rest) {
        named.push(st.col(&f)?.name.clone());
    }
    if named.is_empty() {
        return err("fields needs at least one field");
    }
    let keep: Vec<Col> = if drop {
        st.cols
            .iter()
            .filter(|c| !named.contains(&c.name))
            .cloned()
            .collect()
    } else {
        named
            .iter()
            .map(|n| st.cols.iter().find(|c| &c.name == n).cloned().unwrap())
            .collect()
    };
    if keep.is_empty() {
        return err("fields would drop every field");
    }
    // Order by what is still there, before it goes.
    let tail = {
        let probe = State {
            cols: keep.clone(),
            ..st.clone()
        };
        probe.order_clause()
    };
    st.cols = keep;
    let list = st.plain_list();
    st.wrap(&list, &tail);
    Ok(())
}

fn table(st: &mut State, rest: &str) -> Result<()> {
    let rest = rest.trim();
    if rest.starts_with('-') {
        return err("table lists the fields to keep; use fields - to drop some");
    }
    fields(st, rest)
}

fn rename(st: &mut State, rest: &str) -> Result<()> {
    let mut pairs = Vec::new();
    for part in split_commas(rest) {
        let words: Vec<&str> = part.split_whitespace().collect();
        let [from, as_, to] = words[..] else {
            return err(format!("rename needs <field> as <name>, got `{part}`"));
        };
        if !as_.eq_ignore_ascii_case("as") {
            return err(format!("rename needs <field> as <name>, got `{part}`"));
        }
        valid_name(to)?;
        pairs.push((st.col(from)?.name.clone(), to.to_string()));
    }
    if pairs.is_empty() {
        return err("rename needs <field> as <name>");
    }
    let mut list = Vec::new();
    for c in st.cols.iter_mut() {
        match pairs.iter().find(|(f, _)| *f == c.name) {
            Some((f, t)) => {
                list.push(format!("{} AS {}", q(f), q(t)));
                for (o, _) in st.order.iter_mut() {
                    if o == f {
                        *o = t.clone();
                    }
                }
                c.name = t.clone();
            }
            None => list.push(q(&c.name)),
        }
    }
    let mut names: Vec<&str> = st.cols.iter().map(|c| c.name.as_str()).collect();
    names.sort();
    let before = names.len();
    names.dedup();
    if names.len() != before {
        return err("rename would give two fields the same name");
    }
    let tail = st.order_clause();
    st.wrap(&list, &tail);
    Ok(())
}

fn dedup(st: &mut State, rest: &str) -> Result<()> {
    let mut parts = field_list(rest);
    let keep = match parts.first().map(|p| p.parse::<usize>()) {
        Some(Ok(n)) => {
            parts.remove(0);
            n.max(1)
        }
        _ => 1,
    };
    let mut by = Vec::new();
    for f in parts {
        by.push(q(&st.col(&f)?.name.clone()));
    }
    if by.is_empty() {
        return err("dedup needs at least one field");
    }
    let order = {
        let o = st.order_clause();
        if o.is_empty() {
            String::new()
        } else {
            format!(" {}", o.trim())
        }
    };
    let mut inner = st.plain_list();
    inner.push(format!(
        "row_number() OVER (PARTITION BY {}{order}) AS \"_dedup\"",
        by.join(", ")
    ));
    st.wrap(&inner, "");
    let list = st.plain_list();
    let tail = format!(" WHERE \"_dedup\" <= {keep}{}", st.order_clause());
    st.wrap(&list, &tail);
    Ok(())
}

/// `lookup <list> <column> [as <field>] [output <column> [as <name>], ...]`:
/// for each row, the list's other columns (or the named ones) where the
/// list's `column` equals the row's field, case-insensitively. A key that
/// appears twice takes its first row; no match gives NULL.
fn lookup(
    st: &mut State,
    rest: &str,
    lists: &BTreeMap<String, Arc<soc_lists::List>>,
) -> Result<()> {
    let usage = "lookup needs <list> <column> [as <field>] [output <column> [as <name>], ...]";
    let lower = rest.to_ascii_lowercase();
    let (head, outputs) = match lower.find(" output ") {
        Some(i) => (&rest[..i], Some(rest[i + 8..].trim())),
        None => (rest, None),
    };
    let words: Vec<&str> = head.split_whitespace().collect();
    let (name, column, field) = match words.as_slice() {
        [n, c] => (*n, *c, *c),
        [n, c, a, f] if a.eq_ignore_ascii_case("as") => (*n, *c, *f),
        _ => return err(usage),
    };
    let Some(list) = lists.get(name) else {
        let known: Vec<&str> = lists.keys().map(String::as_str).collect();
        return err(format!(
            "no list named `{name}`{}",
            if known.is_empty() {
                "; add lists in Settings, Lists".to_string()
            } else {
                format!("; lists: {}", known.join(", "))
            }
        ));
    };
    if list.rows.len() > MAX_LOOKUP_ROWS {
        return err(format!(
            "list `{name}` has {} rows; lookup takes at most {MAX_LOOKUP_ROWS}",
            list.rows.len()
        ));
    }
    let col_index = |c: &str| {
        list.columns
            .iter()
            .position(|x| x.eq_ignore_ascii_case(c))
            .ok_or_else(|| {
                PipeError(format!(
                    "list `{name}` has no column `{c}`; its columns: {}",
                    list.columns.join(", ")
                ))
            })
    };
    let key = col_index(column)?;
    let field = st.col(field)?.name.clone();
    let mut outs: Vec<(usize, String)> = Vec::new();
    match outputs {
        Some(o) => {
            for part in split_commas(o) {
                let words: Vec<&str> = part.split_whitespace().collect();
                let (c, n) = match words.as_slice() {
                    [c] => (*c, *c),
                    [c, a, n] if a.eq_ignore_ascii_case("as") => (*c, *n),
                    _ => return err(usage),
                };
                valid_name(n)?;
                outs.push((col_index(c)?, n.to_string()));
            }
        }
        None => {
            for (i, c) in list.columns.iter().enumerate() {
                if i != key {
                    outs.push((i, c.clone()));
                }
            }
        }
    }
    if outs.is_empty() {
        return err(format!(
            "list `{name}` has only the column `{column}`; to keep rows in a list, \
             use where with cidrmatch or IN, or a Sigma rule with expand"
        ));
    }
    // First row per key wins.
    let mut seen = std::collections::BTreeSet::new();
    let rows: Vec<&Vec<String>> = list
        .rows
        .iter()
        .filter(|r| !r[key].is_empty() && seen.insert(r[key].to_lowercase()))
        .collect();
    let subject = format!("lower(CAST({} AS VARCHAR))", q(&field));
    let case = |i: usize| {
        let whens: Vec<String> = rows
            .iter()
            .filter(|r| !r[i].is_empty())
            .map(|r| format!("WHEN {} THEN {}", lit(&r[key].to_lowercase()), lit(&r[i])))
            .collect();
        if whens.is_empty() {
            "CAST(NULL AS VARCHAR)".to_string()
        } else {
            format!("CASE {subject} {} END", whens.join(" "))
        }
    };
    let mut list_sql = Vec::new();
    for c in &st.cols {
        match outs.iter().find(|(_, n)| resolve(n) == c.name) {
            Some((i, n)) => list_sql.push(format!("{} AS {}", case(*i), q(&resolve(n)))),
            None => list_sql.push(q(&c.name)),
        }
    }
    for (i, n) in &outs {
        let n = resolve(n);
        if !st.has(&n) {
            list_sql.push(format!("{} AS {}", case(*i), q(&n)));
            st.cols.push(Col {
                name: n.clone(),
                kind: None,
            });
        } else if let Some(c) = st.cols.iter_mut().find(|c| c.name == n) {
            c.kind = None;
        }
    }
    let tail = st.order_clause();
    st.wrap(&list_sql, &tail);
    Ok(())
}
