//! Query layer: the [`QueryFrontend`] trait and the guarded SQL engine.
//!
//! SQL is the base layer. Every way of searching (SQL today, AI ask mode,
//! later piped and filter modes) produces SQL that this crate checks by
//! parsing and planning it on DataFusion against the events catalogue,
//! before anything runs. The checks are the guardrails from the design:
//!
//! - **Read-only.** Exactly one `SELECT` (or `WITH ... SELECT`) statement.
//! - **Known fields.** The plan must resolve against the catalogue.
//! - **Known functions.** DataFusion's built-ins, plus the backend-specific
//!   functions (such as GreptimeDB's `matches_term`) that the active
//!   [`Store`] reports it can run. The checker plans those with placeholders
//!   that never run here; calls to ones the backend lacks are refused.
//! - **Time range.** Every scan of the events table needs a lower bound on
//!   `time`, and the range may not exceed [`QueryLimits::max_range`].
//! - **Budget.** Results are capped at [`QueryLimits::max_rows`] and queries
//!   time out after [`QueryLimits::timeout`].
//! - **Growth.** Functions that make long values out of short ones
//!   (`repeat`, `range`, `replace`, ...) may not add up to more than
//!   [`MAX_VALUE_BYTES`] for one value. The planner evaluates constant
//!   calls in this process, so `repeat('x', 1000000000)` took gigabytes of
//!   the server's memory before the query ever ran.
//! - **Size.** SQL longer than [`MAX_SQL_LEN`], or with expressions nested
//!   deeper than [`MAX_EXPR_DEPTH`], is refused before it is planned. The
//!   planner walks expressions recursively: a chain of a few hundred
//!   `OR`s overflowed a thread's stack and aborted the whole server.
//!
//! Saved searches, dashboards and detection rules store the checked SQL,
//! never the natural-language question, so results are repeatable.

mod growth;

use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use datafusion::arrow::datatypes::DataType;
use datafusion::common::tree_node::{TreeNode, TreeNodeRecursion};
use datafusion::common::{ScalarValue, exec_err};
use datafusion::datasource::MemTable;
use datafusion::logical_expr::utils::split_conjunction;
use datafusion::logical_expr::{
    BinaryExpr, ColumnarValue, Expr, LogicalPlan, Operator, ScalarFunctionArgs, ScalarUDF,
    ScalarUDFImpl, Signature, Volatility,
};
use datafusion::prelude::SessionContext;
use serde::{Deserialize, Serialize};
use soc_schema::{EVENTS_TABLE, FIELDS, FieldDef, arrow_schema};
use soc_store::functions::{BACKEND_FUNCTIONS, FnKind};
use soc_store::{QueryResult, SqlFunction, Store};
use sqlparser::ast::{Statement, Visit, Visitor};
use sqlparser::dialect::GenericDialect;
use sqlparser::parser::Parser;

/// SQL longer than this (in bytes) is refused before it is parsed.
/// Big enough for generated correlation SQL, which repeats each base
/// rule's condition; depth, not length, is what overflowed the stack.
pub const MAX_SQL_LEN: usize = 1024 * 1024;

/// A query whose functions could build one value longer than this (in
/// bytes, by estimate) is refused.
pub const MAX_VALUE_BYTES: u64 = 256 * 1024;

/// Expressions nested deeper than this are refused before planning. Long
/// lists belong in `IN (...)`; the pipe and Sigma compilers nest theirs in
/// balanced halves.
pub const MAX_EXPR_DEPTH: usize = 128;

/// Query errors. Messages are written for analysts.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum QueryError {
    #[error("SQL syntax error: {0}")]
    Syntax(String),
    #[error("only one SELECT statement is allowed")]
    NotReadOnly,
    #[error("query does not match the catalogue: {0}")]
    Plan(String),
    #[error("function `{function}` is not available on the {backend} storage backend")]
    Unsupported { function: String, backend: String },
    #[error("add a time range on `time`, for example: WHERE time > now() - INTERVAL '1 day'")]
    MissingTimeRange,
    #[error("time range of {got_days:.1} days is longer than the limit of {max_days} days")]
    RangeTooLong { got_days: f64, max_days: u64 },
    #[error("query timed out after {0} seconds")]
    Timeout(u64),
    #[error("query failed: {0}")]
    Execution(String),
    #[error("{0}")]
    Frontend(String),
    #[error("the query is too complex: {0}")]
    TooComplex(String),
}

pub type Result<T> = std::result::Result<T, QueryError>;

/// The engine's budget for one query.
#[derive(Debug, Clone)]
pub struct QueryLimits {
    pub max_rows: usize,
    pub max_range: Duration,
    pub timeout: Duration,
}

impl Default for QueryLimits {
    fn default() -> Self {
        Self {
            max_rows: 10_000,
            max_range: Duration::from_secs(31 * 86_400),
            timeout: Duration::from_secs(30),
        }
    }
}

/// The tables, fields and functions a query may use.
#[derive(Clone)]
pub struct Catalog {
    ctx: SessionContext,
    functions: &'static [SqlFunction],
}

impl Default for Catalog {
    fn default() -> Self {
        Self::new()
    }
}

impl Catalog {
    /// The events catalogue from `soc-schema`, with no backend functions.
    pub fn new() -> Self {
        Self::with_functions(&[])
    }

    /// The events catalogue plus the backend functions in `functions`.
    pub fn with_functions(functions: &'static [SqlFunction]) -> Self {
        let ctx = SessionContext::new();
        let table = MemTable::try_new(arrow_schema(), vec![vec![]]).expect("valid schema");
        ctx.register_table(EVENTS_TABLE, Arc::new(table))
            .expect("register events");
        // Every known backend function plans, so a call the backend lacks
        // gets a clear error instead of "Invalid function".
        for f in BACKEND_FUNCTIONS {
            ctx.register_udf(PlanOnly::udf(f));
        }
        Self { ctx, functions }
    }

    pub fn fields(&self) -> &'static [FieldDef] {
        FIELDS
    }

    /// The backend functions queries may call, beyond DataFusion's built-ins.
    pub fn functions(&self) -> &'static [SqlFunction] {
        self.functions
    }

    /// Whether queries may call the backend function `name`.
    pub fn has_function(&self, name: &str) -> bool {
        self.functions.iter().any(|f| f.name == name)
    }

    /// The catalogue as `CREATE TABLE` text, for prompts.
    pub fn ddl(&self) -> String {
        soc_schema::catalog_ddl()
    }
}

/// Stands in for a backend function while planning. It is never run: the
/// backend runs the SQL text, not this plan.
#[derive(Debug, PartialEq, Eq, Hash)]
struct PlanOnly {
    name: &'static str,
    signature: Signature,
    kind: FnKind,
}

impl PlanOnly {
    fn udf(f: &SqlFunction) -> ScalarUDF {
        ScalarUDF::new_from_impl(Self {
            name: f.name,
            signature: match f.kind {
                FnKind::JsonGetString => Signature::exact(
                    vec![DataType::Binary, DataType::Utf8],
                    Volatility::Immutable,
                ),
                _ => Signature::string(f.args, Volatility::Immutable),
            },
            kind: f.kind,
        })
    }
}

impl ScalarUDFImpl for PlanOnly {
    fn name(&self) -> &str {
        self.name
    }

    fn signature(&self) -> &Signature {
        &self.signature
    }

    fn return_type(&self, _: &[DataType]) -> datafusion::common::Result<DataType> {
        Ok(match self.kind {
            FnKind::Predicate => DataType::Boolean,
            FnKind::ParseJson => DataType::Binary,
            FnKind::JsonGetString => DataType::Utf8,
        })
    }

    fn invoke_with_args(&self, _: ScalarFunctionArgs) -> datafusion::common::Result<ColumnarValue> {
        exec_err!(
            "{} runs in the storage backend, not in the query checker",
            self.name
        )
    }
}

/// A query that passed every check.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CheckedQuery {
    /// The SQL as written; this is what saved searches store.
    pub sql: String,
    /// Start of the time range.
    pub from: DateTime<Utc>,
    /// End of the time range (now when open-ended).
    pub to: DateTime<Utc>,
}

/// Turns some input into checked SQL. SQL, AI ask, piped and filter modes
/// are frontends; all of them end in [`QueryEngine::check`].
#[async_trait]
pub trait QueryFrontend: Send + Sync {
    fn name(&self) -> &'static str;
    async fn to_sql(&self, input: &str, engine: &QueryEngine) -> Result<CheckedQuery>;
}

/// The plain SQL frontend.
pub struct SqlFrontend;

#[async_trait]
impl QueryFrontend for SqlFrontend {
    fn name(&self) -> &'static str {
        "sql"
    }
    async fn to_sql(&self, input: &str, engine: &QueryEngine) -> Result<CheckedQuery> {
        engine.check(input).await
    }
}

/// Rows plus what the analyst needs to trust them.
#[derive(Debug, Clone, Serialize)]
pub struct QueryOutput {
    pub query: CheckedQuery,
    #[serde(flatten)]
    pub result: QueryResult,
    pub elapsed_ms: u64,
}

/// What time it is for [`QueryEngine::with_clock`].
pub type Clock = Arc<dyn Fn() -> DateTime<Utc> + Send + Sync>;

/// Checks and runs queries against a [`Store`].
#[derive(Clone)]
pub struct QueryEngine {
    catalog: Catalog,
    store: Arc<dyn Store>,
    limits: QueryLimits,
    clock: Option<Clock>,
}

impl QueryEngine {
    pub fn new(store: Arc<dyn Store>, limits: QueryLimits) -> Self {
        Self {
            catalog: Catalog::with_functions(store.functions()),
            store,
            limits,
            clock: None,
        }
    }

    /// Runs every query as if it were the time `clock` says: `now()` in a
    /// query becomes that time before the store sees it, and time ranges
    /// are checked against it. For replays, which drive the alert scheduler
    /// through recorded logs on their own clock; a server uses the wall
    /// clock and never sets this.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = Some(clock);
        self
    }

    /// The time queries run at: the clock's, or the wall clock's.
    pub fn now(&self) -> DateTime<Utc> {
        self.clock.as_ref().map_or_else(Utc::now, |c| c())
    }

    /// `sql` with `now()` pinned to the clock's time, when there is a clock.
    fn pinned(&self, sql: &str) -> Result<String> {
        match &self.clock {
            None => Ok(sql.to_string()),
            Some(c) => pin_now(sql, c()),
        }
    }

    pub fn catalog(&self) -> &Catalog {
        &self.catalog
    }

    pub fn limits(&self) -> &QueryLimits {
        &self.limits
    }

    /// Parses and plans `sql` without running it.
    pub async fn check(&self, sql: &str) -> Result<CheckedQuery> {
        let sql = sql.trim().trim_end_matches(';').trim().to_string();
        if sql.len() > MAX_SQL_LEN {
            return Err(QueryError::TooComplex(format!(
                "{} KiB of SQL, at most {} KiB",
                sql.len().div_ceil(1024),
                MAX_SQL_LEN / 1024
            )));
        }
        let stmts = Parser::parse_sql(&GenericDialect {}, &sql)
            .map_err(|e| QueryError::Syntax(e.to_string()))?;
        if stmts.len() != 1 || !matches!(stmts[0], Statement::Query(_)) {
            return Err(QueryError::NotReadOnly);
        }
        if expr_depth(&stmts[0]) > MAX_EXPR_DEPTH {
            return Err(QueryError::TooComplex(format!(
                "expressions nest more than {MAX_EXPR_DEPTH} deep; \
                 put long lists of values in IN (...) instead of chains of OR"
            )));
        }
        let state = self.catalog.ctx.state();
        let planned = self.pinned(&sql)?;
        let plan = state
            .create_logical_plan(&planned)
            .await
            .map_err(|e| QueryError::Plan(clean_df_error(&e.to_string())))?;
        if !is_read_only(&plan) {
            return Err(QueryError::NotReadOnly);
        }
        if let Some(function) = unsupported_function(&plan, self.catalog.functions) {
            return Err(QueryError::Unsupported {
                function: function.to_string(),
                backend: self.store.name().to_string(),
            });
        }
        // Before the optimizer, which evaluates constant calls.
        growth::check(&plan)?;
        // Constant folding turns `now() - INTERVAL '1 day'` into a literal.
        let optimized = state
            .optimize(&plan)
            .map_err(|e| QueryError::Plan(clean_df_error(&e.to_string())))?;
        let now = self.now();
        let (from, to) = time_range(&optimized, now)?;
        let got = (to - from).num_seconds().max(0) as u64;
        if got > self.limits.max_range.as_secs() {
            return Err(QueryError::RangeTooLong {
                got_days: got as f64 / 86_400.0,
                max_days: self.limits.max_range.as_secs() / 86_400,
            });
        }
        Ok(CheckedQuery { sql, from, to })
    }

    /// Checks and runs SQL.
    pub async fn run(&self, sql: &str) -> Result<QueryOutput> {
        let checked = self.check(sql).await?;
        self.execute(checked).await
    }

    /// [`run`](Self::run), but a result larger than [`QueryLimits::max_rows`]
    /// is read whole, in pages, up to `max_total` rows. For a caller that
    /// must see every row of a query it did not write, such as a scheduled
    /// rule. The pages are kept apart by sorting on every column: rows that
    /// are still tied are the same, so none is lost or repeated. A query
    /// with its own `LIMIT` is run as it is.
    pub async fn run_whole(&self, sql: &str, max_total: usize) -> Result<QueryOutput> {
        let out = self.run(sql).await?;
        if !out.result.truncated || max_total <= self.limits.max_rows {
            return Ok(out);
        }
        match with_total_order(&out.query.sql, out.result.columns.len())? {
            Some(ordered) => self.run_paged(&ordered, max_total).await,
            None => Ok(out),
        }
    }

    /// Runs input through a frontend, then executes it.
    pub async fn run_frontend(&self, f: &dyn QueryFrontend, input: &str) -> Result<QueryOutput> {
        let checked = f.to_sql(input, self).await?;
        self.execute(checked).await
    }

    /// Checks and runs SQL a page of [`QueryLimits::max_rows`] at a time,
    /// until every row is read or there are more than `max_total`: then the
    /// first `max_total` rows come back with `truncated` set. The query must
    /// have an `ORDER BY` that orders its rows fully (rows it leaves tied
    /// must be the same row), and no `LIMIT`. `now()` is pinned once, so
    /// every page sees the same time range.
    ///
    /// For a caller that must see every row, such as a correlation that
    /// groups events itself: one capped query would silently leave rows out.
    pub async fn run_paged(&self, sql: &str, max_total: usize) -> Result<QueryOutput> {
        let started = Instant::now();
        let checked = self.check(sql).await?;
        let base = pin_now(&checked.sql, self.now())?;
        let page = self.limits.max_rows.max(1);
        let mut first: Option<QueryOutput> = None;
        let mut rows = Vec::new();
        loop {
            // One row past max_total shows that there are more.
            let want = page.min(max_total.saturating_add(1) - rows.len());
            let sql = with_page(&base, want, rows.len())?;
            let mut out = self
                .execute(CheckedQuery {
                    sql,
                    from: checked.from,
                    to: checked.to,
                })
                .await?;
            let got = std::mem::take(&mut out.result.rows);
            let n = got.len();
            rows.extend(got);
            first.get_or_insert(out);
            if n < want || rows.len() > max_total {
                break;
            }
        }
        let mut out = first.expect("at least one page");
        out.result.truncated = rows.len() > max_total;
        rows.truncate(max_total);
        out.result.rows = rows;
        out.query = checked;
        out.elapsed_ms = started.elapsed().as_millis() as u64;
        Ok(out)
    }

    async fn execute(&self, checked: CheckedQuery) -> Result<QueryOutput> {
        let started = Instant::now();
        // Cap rows inside the backend, not only after the fact.
        let capped = with_row_cap(&self.pinned(&checked.sql)?, self.limits.max_rows + 1)?;
        let fut = self.store.query(&capped, self.limits.max_rows);
        let result = tokio::time::timeout(self.limits.timeout, fut)
            .await
            .map_err(|_| QueryError::Timeout(self.limits.timeout.as_secs()))?
            .map_err(|e| QueryError::Execution(e.to_string()))?;
        Ok(QueryOutput {
            query: checked,
            result,
            elapsed_ms: started.elapsed().as_millis() as u64,
        })
    }
}

/// Replaces every `now()` (and `current_timestamp`) in `sql` with the
/// timestamp literal `now`.
fn pin_now(sql: &str, now: DateTime<Utc>) -> Result<String> {
    use sqlparser::ast::{Expr as SqlExpr, VisitMut, VisitorMut};
    struct Pin(SqlExpr);
    impl VisitorMut for Pin {
        type Break = ();
        fn post_visit_expr(&mut self, e: &mut SqlExpr) -> ControlFlow<()> {
            if let SqlExpr::Function(f) = e {
                let name = f.name.to_string().to_ascii_lowercase();
                if name == "now" || name == "current_timestamp" {
                    *e = self.0.clone();
                }
            }
            ControlFlow::Continue(())
        }
    }
    let lit = format!(
        "SELECT CAST('{}' AS TIMESTAMP)",
        now.format("%Y-%m-%dT%H:%M:%S%.3f")
    );
    let pinned = match Parser::parse_sql(&GenericDialect {}, &lit)
        .ok()
        .and_then(|mut v| v.pop())
    {
        Some(Statement::Query(q)) => match *q.body {
            sqlparser::ast::SetExpr::Select(s) => match s.projection.into_iter().next() {
                Some(sqlparser::ast::SelectItem::UnnamedExpr(e)) => e,
                _ => unreachable!("one expression"),
            },
            _ => unreachable!("a select"),
        },
        _ => unreachable!("valid SQL"),
    };
    let mut stmts = Parser::parse_sql(&GenericDialect {}, sql)
        .map_err(|e| QueryError::Syntax(e.to_string()))?;
    let _ = VisitMut::visit(&mut stmts, &mut Pin(pinned));
    Ok(stmts
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>()
        .join("; "))
}

/// Whether `sql` gives a row per event, whichever others it reads with it: a
/// plain `SELECT … FROM events WHERE …`. Such a query over a time window
/// finds the same rows as the same query over the window's parts.
pub fn one_row_per_event(sql: &str) -> bool {
    use sqlparser::ast::{GroupByExpr, SetExpr, TableFactor};
    use sqlparser::tokenizer::{Token, Tokenizer};
    let Ok(tokens) = Tokenizer::new(&GenericDialect {}, sql).tokenize() else {
        return false;
    };
    let words = |w: &str| {
        tokens
            .iter()
            .filter(|t| matches!(t, Token::Word(x) if x.quote_style.is_none() && x.value.eq_ignore_ascii_case(w)))
            .count()
    };
    // One SELECT (no subquery or CTE), and no window function.
    if words("SELECT") != 1 || words("OVER") != 0 {
        return false;
    }
    let Ok(stmts) = Parser::parse_sql(&GenericDialect {}, sql) else {
        return false;
    };
    let [Statement::Query(q)] = stmts.as_slice() else {
        return false;
    };
    let SetExpr::Select(s) = q.body.as_ref() else {
        return false;
    };
    q.limit_clause.is_none()
        && q.fetch.is_none()
        && s.distinct.is_none()
        && s.top.is_none()
        && s.having.is_none()
        && matches!(&s.group_by, GroupByExpr::Expressions(e, m) if e.is_empty() && m.is_empty())
        && matches!(s.from.as_slice(), [t] if t.joins.is_empty() && matches!(t.relation, TableFactor::Table { .. }))
}

/// `sql` ordered by its own `ORDER BY`, if any, and then by each of its
/// `columns`; `None` when it has a `LIMIT` of its own.
fn with_total_order(sql: &str, columns: usize) -> Result<Option<String>> {
    use sqlparser::ast::{Expr as SqlExpr, OrderBy, OrderByExpr, OrderByKind, Value};
    let mut stmts = Parser::parse_sql(&GenericDialect {}, sql)
        .map_err(|e| QueryError::Syntax(e.to_string()))?;
    let Some(Statement::Query(q)) = stmts.first_mut() else {
        return Err(QueryError::NotReadOnly);
    };
    if q.limit_clause.is_some() || q.fetch.is_some() || columns == 0 {
        return Ok(None);
    }
    let mut by = match q.order_by.take() {
        None => Vec::new(),
        Some(OrderBy {
            kind: OrderByKind::Expressions(e),
            ..
        }) => e,
        // `ORDER BY ALL` is a total order already.
        all => {
            q.order_by = all;
            return Ok(Some(q.to_string()));
        }
    };
    by.extend((1..=columns).map(|n| OrderByExpr {
        expr: SqlExpr::value(Value::Number(n.to_string(), false)),
        options: Default::default(),
        with_fill: None,
    }));
    q.order_by = Some(OrderBy {
        kind: OrderByKind::Expressions(by),
        interpolate: None,
    });
    Ok(Some(q.to_string()))
}

/// `sql` with `LIMIT limit OFFSET offset`. Refuses a query without an
/// `ORDER BY` (its pages could overlap or skip rows) or with its own limit.
fn with_page(sql: &str, limit: usize, offset: usize) -> Result<String> {
    use sqlparser::ast::{Expr as SqlExpr, LimitClause, Offset, OffsetRows, Value};
    let mut stmts = Parser::parse_sql(&GenericDialect {}, sql)
        .map_err(|e| QueryError::Syntax(e.to_string()))?;
    let Some(Statement::Query(q)) = stmts.first_mut() else {
        return Err(QueryError::NotReadOnly);
    };
    if q.order_by.is_none() {
        return Err(QueryError::Plan(
            "a query read in pages needs an ORDER BY".into(),
        ));
    }
    if q.limit_clause.is_some() {
        return Err(QueryError::Plan(
            "a query read in pages cannot set its own LIMIT".into(),
        ));
    }
    let n = |v: usize| SqlExpr::value(Value::Number(v.to_string(), false));
    q.limit_clause = Some(LimitClause::LimitOffset {
        limit: Some(n(limit)),
        offset: (offset > 0).then(|| Offset {
            value: n(offset),
            rows: OffsetRows::None,
        }),
        limit_by: vec![],
    });
    Ok(q.to_string())
}

/// Sets the outer `LIMIT` to `cap`, or keeps a smaller one already there.
fn with_row_cap(sql: &str, cap: usize) -> Result<String> {
    use sqlparser::ast::{Expr as SqlExpr, LimitClause, Value};
    let mut stmts = Parser::parse_sql(&GenericDialect {}, sql)
        .map_err(|e| QueryError::Syntax(e.to_string()))?;
    let Some(Statement::Query(q)) = stmts.first_mut() else {
        return Err(QueryError::NotReadOnly);
    };
    let cap_expr = SqlExpr::value(Value::Number(cap.to_string(), false));
    let small_enough = |e: &SqlExpr| e.to_string().parse::<usize>().is_ok_and(|n| n <= cap);
    match &mut q.limit_clause {
        None => {
            q.limit_clause = Some(LimitClause::LimitOffset {
                limit: Some(cap_expr),
                offset: None,
                limit_by: vec![],
            })
        }
        Some(LimitClause::LimitOffset { limit, .. }) => {
            if !limit.as_ref().is_some_and(small_enough) {
                *limit = Some(cap_expr);
            }
        }
        Some(LimitClause::OffsetCommaLimit { limit, .. }) => {
            if !small_enough(limit) {
                *limit = cap_expr;
            }
        }
    }
    Ok(q.to_string())
}

fn clean_df_error(s: &str) -> String {
    s.trim_start_matches("Error during planning: ")
        .trim_start_matches("Schema error: ")
        .to_string()
}

/// How deep expressions nest in `stmt`, counted up to just past
/// [`MAX_EXPR_DEPTH`]. sqlparser's visitor grows its stack as it needs, so
/// this is safe on any input the parser accepted.
fn expr_depth(stmt: &Statement) -> usize {
    struct Depth {
        now: usize,
        max: usize,
    }
    impl Visitor for Depth {
        type Break = ();
        fn pre_visit_expr(&mut self, _: &sqlparser::ast::Expr) -> ControlFlow<()> {
            self.now += 1;
            self.max = self.max.max(self.now);
            if self.max > MAX_EXPR_DEPTH {
                return ControlFlow::Break(());
            }
            ControlFlow::Continue(())
        }
        fn post_visit_expr(&mut self, _: &sqlparser::ast::Expr) -> ControlFlow<()> {
            self.now -= 1;
            ControlFlow::Continue(())
        }
    }
    let mut d = Depth { now: 0, max: 0 };
    let _ = stmt.visit(&mut d);
    d.max
}

fn is_read_only(plan: &LogicalPlan) -> bool {
    let mut ok = true;
    let _ = plan.apply(|p| {
        if matches!(
            p,
            LogicalPlan::Dml(_)
                | LogicalPlan::Ddl(_)
                | LogicalPlan::Copy(_)
                | LogicalPlan::Statement(_)
                | LogicalPlan::Extension(_)
        ) {
            ok = false;
        }
        Ok(TreeNodeRecursion::Continue)
    });
    ok
}

/// The first backend function in `plan` (subqueries included) that is not
/// in `supported`.
fn unsupported_function(plan: &LogicalPlan, supported: &[SqlFunction]) -> Option<&'static str> {
    let mut found = None;
    let _ = plan.apply_with_subqueries(|p| {
        p.apply_expressions(|e| {
            e.apply(|x| {
                if let Expr::ScalarFunction(call) = x
                    && let Some(f) = BACKEND_FUNCTIONS.iter().find(|f| f.name == call.name())
                    && !supported.contains(f)
                {
                    found = Some(f.name);
                    return Ok(TreeNodeRecursion::Stop);
                }
                Ok(TreeNodeRecursion::Continue)
            })
        })
    });
    found
}

/// Time bounds for one scan, in ms since epoch.
#[derive(Debug, Default, Clone, Copy)]
struct Bounds {
    lower: Option<i64>,
    upper: Option<i64>,
}

impl Bounds {
    fn lower(&mut self, v: i64) {
        self.lower = Some(self.lower.map_or(v, |x| x.max(v)));
    }
    fn upper(&mut self, v: i64) {
        self.upper = Some(self.upper.map_or(v, |x| x.min(v)));
    }
}

/// Finds the time range each scan of the events table is limited to, and
/// returns the widest one. Fails if any scan has no lower bound.
fn time_range(plan: &LogicalPlan, now: DateTime<Utc>) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
    let mut scans: Vec<Bounds> = Vec::new();
    collect_scans(plan, Bounds::default(), &mut scans);
    if scans.is_empty() {
        // No events scan (e.g. `SELECT 1`): nothing to bound.
        return Ok((now, now));
    }
    let mut from = i64::MAX;
    let mut to = i64::MIN;
    for b in scans {
        let lower = b.lower.ok_or(QueryError::MissingTimeRange)?;
        let upper = b.upper.unwrap_or(now.timestamp_millis());
        from = from.min(lower);
        to = to.max(upper);
    }
    let ms = |v: i64| DateTime::<Utc>::from_timestamp_millis(v).unwrap_or(now);
    Ok((ms(from), ms(to.max(from))))
}

/// Walks the plan; filters seen on the way down to a scan bound that scan.
fn collect_scans(plan: &LogicalPlan, mut bounds: Bounds, out: &mut Vec<Bounds>) {
    match plan {
        LogicalPlan::TableScan(scan) => {
            if scan.table_name.table() == EVENTS_TABLE {
                // A scan that stops after some rows does so before the
                // filters above it.
                if scan.fetch.is_some() {
                    bounds = Bounds::default();
                }
                for f in &scan.filters {
                    add_bounds(f, &mut bounds);
                }
                out.push(bounds);
            }
        }
        LogicalPlan::Filter(f) => {
            add_bounds(&f.predicate, &mut bounds);
            collect_scans(&f.input, bounds, out);
        }
        // A filter bounds the scan below only when it could as well stand
        // on the scan: through nodes that keep each row, and only while
        // `time` is still the table's column. The optimizer has already
        // moved such filters down through joins, unions and group keys, so
        // one that is left above a LIMIT, a window or an aggregate limits
        // what comes out, not what is read.
        LogicalPlan::SubqueryAlias(_) => {
            for i in plan.inputs() {
                collect_scans(i, bounds, out);
            }
        }
        LogicalPlan::Sort(s) if s.fetch.is_none() => collect_scans(&s.input, bounds, out),
        LogicalPlan::Projection(p) if keeps_time(p) => collect_scans(&p.input, bounds, out),
        _ => {
            for i in plan.inputs() {
                collect_scans(i, Bounds::default(), out);
            }
        }
    }
    // Subqueries inside expressions (IN, EXISTS, scalar) scan on their own.
    for e in plan.expressions() {
        let _ = e.apply(|x| {
            match x {
                Expr::ScalarSubquery(s) => collect_scans(&s.subquery, Bounds::default(), out),
                Expr::InSubquery(s) => collect_scans(&s.subquery.subquery, Bounds::default(), out),
                Expr::Exists(s) => collect_scans(&s.subquery.subquery, Bounds::default(), out),
                _ => {}
            }
            Ok(TreeNodeRecursion::Continue)
        });
    }
}

/// True when every column that `p` names `time` is its input's `time`.
fn keeps_time(p: &datafusion::logical_expr::Projection) -> bool {
    p.schema
        .fields()
        .iter()
        .zip(&p.expr)
        .filter(|(f, _)| f.name() == "time")
        .all(|(_, e)| is_time_col(e))
}

fn add_bounds(predicate: &Expr, b: &mut Bounds) {
    for e in split_conjunction(predicate) {
        match e {
            Expr::BinaryExpr(BinaryExpr { left, op, right }) => {
                if is_time_col(left)
                    && let Some(v) = ts_literal(right)
                {
                    match op {
                        Operator::Gt | Operator::GtEq => b.lower(v),
                        Operator::Lt | Operator::LtEq => b.upper(v),
                        Operator::Eq => {
                            b.lower(v);
                            b.upper(v);
                        }
                        _ => {}
                    }
                } else if is_time_col(right)
                    && let Some(v) = ts_literal(left)
                {
                    match op {
                        Operator::Lt | Operator::LtEq => b.lower(v),
                        Operator::Gt | Operator::GtEq => b.upper(v),
                        Operator::Eq => {
                            b.lower(v);
                            b.upper(v);
                        }
                        _ => {}
                    }
                }
            }
            Expr::Between(between) if !between.negated && is_time_col(&between.expr) => {
                if let Some(v) = ts_literal(&between.low) {
                    b.lower(v);
                }
                if let Some(v) = ts_literal(&between.high) {
                    b.upper(v);
                }
            }
            _ => {}
        }
    }
}

fn unwrap_cast(e: &Expr) -> &Expr {
    match e {
        Expr::Cast(c) => unwrap_cast(&c.expr),
        Expr::TryCast(c) => unwrap_cast(&c.expr),
        Expr::Alias(a) => unwrap_cast(&a.expr),
        other => other,
    }
}

fn is_time_col(e: &Expr) -> bool {
    matches!(unwrap_cast(e), Expr::Column(c) if c.name == "time")
}

fn ts_literal(e: &Expr) -> Option<i64> {
    match unwrap_cast(e) {
        Expr::Literal(v, _) => match v {
            ScalarValue::TimestampSecond(Some(x), _) => Some(x * 1000),
            ScalarValue::TimestampMillisecond(Some(x), _) => Some(*x),
            ScalarValue::TimestampMicrosecond(Some(x), _) => Some(x / 1000),
            ScalarValue::TimestampNanosecond(Some(x), _) => Some(x / 1_000_000),
            ScalarValue::Date32(Some(d)) => Some(*d as i64 * 86_400_000),
            ScalarValue::Utf8(Some(s)) => DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|d| d.timestamp_millis()),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration as CDuration;
    use soc_schema::{Event, ocsf, to_record_batch};
    use soc_store::local::LocalStore;

    #[tokio::test]
    async fn long_chains_and_huge_sql_are_refused_not_a_stack_overflow() {
        let (q, _dir) = engine().await;
        let with = |cond: &str| {
            format!("SELECT time FROM events WHERE time > now() - INTERVAL '1 hour' AND ({cond})")
        };
        // A few hundred ORs overflowed the planner's stack (2 MiB, like a
        // server thread) and aborted the whole process.
        for n in [400, 10_000] {
            let chain = vec!["message = 'x'"; n].join(" OR ");
            let e = q.check(&with(&chain)).await.unwrap_err();
            assert!(
                matches!(&e, QueryError::TooComplex(m) if m.contains("IN (...)")),
                "{n}: {e}"
            );
        }
        // Long lists belong in IN (...), and chains within the limit plan.
        let list: Vec<String> = (0..5_000).map(|i| format!("'u{i}'")).collect();
        q.run(&with(&format!("actor_user_name IN ({})", list.join(", "))))
            .await
            .unwrap();
        q.run(&with(&vec!["message = 'x'"; 100].join(" OR ")))
            .await
            .unwrap();
        let big = with(&format!("message = '{}'", "x".repeat(MAX_SQL_LEN)));
        assert!(matches!(
            q.check(&big).await,
            Err(QueryError::TooComplex(m)) if m.contains("KiB")
        ));
    }

    async fn engine() -> (QueryEngine, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(LocalStore::new(dir.path()));
        store.init().await.unwrap();
        let now = Utc::now();
        let mut events = Vec::new();
        for (i, user) in ["alice", "bob", "alice"].iter().enumerate() {
            let mut e = Event::new(now - CDuration::hours(i as i64 + 1), "ct", "aws:cloudtrail")
                .with_class(ocsf::class::API_ACTIVITY, ocsf::activity::CREATE);
            e.api_operation = Some("CreateAccessKey".into());
            e.actor_user_name = Some(user.to_string());
            e.message = Some(format!("CreateAccessKey failed for {user}"));
            events.push(e);
        }
        store
            .write(to_record_batch(&events).unwrap())
            .await
            .unwrap();
        let limits = QueryLimits {
            max_rows: 2,
            ..Default::default()
        };
        (QueryEngine::new(store, limits), dir)
    }

    /// With a clock, `now()` is the clock's time, for the range check and
    /// for the store; the SQL a caller saves stays as written.
    #[tokio::test]
    async fn a_clock_sets_what_now_means() {
        let (e, _d) = engine().await;
        let sql = "SELECT count(*) AS n FROM events WHERE time > now() - INTERVAL '90 minutes'";
        let count = |e: QueryEngine| async move {
            e.run(sql).await.unwrap().result.rows[0][0]
                .as_i64()
                .unwrap()
        };
        // Events are 1, 2 and 3 hours old.
        assert_eq!(count(e.clone()).await, 1);
        // Whole milliseconds, as the store keeps time.
        let then = DateTime::from_timestamp_millis(
            (Utc::now() - CDuration::minutes(150)).timestamp_millis(),
        )
        .unwrap();
        let past = e.clone().with_clock(Arc::new(move || then));
        assert_eq!(past.now(), then);
        // 90 minutes before the clock's time is 4 hours ago: all three.
        assert_eq!(count(past.clone()).await, 3);
        let checked = past.check(sql).await.unwrap();
        assert_eq!(checked.sql, sql);
        assert_eq!(checked.to, then);
        assert_eq!(checked.from, then - CDuration::minutes(90));
        // `current_timestamp` too: between 4 and 2.5 hours ago, one event.
        let out = past
            .run("SELECT count(*) AS n FROM events WHERE time > current_timestamp - INTERVAL '90 minutes' AND time < current_timestamp")
            .await
            .unwrap();
        assert_eq!(out.result.rows[0][0].as_i64(), Some(1));
        // A year ahead, none is recent; the range check uses the clock too.
        let later = Utc::now() + CDuration::days(365);
        let ahead = e.with_clock(Arc::new(move || later));
        assert_eq!(count(ahead.clone()).await, 0);
        assert_eq!(
            ahead
                .check("SELECT * FROM events WHERE time > TIMESTAMP '2020-01-01 00:00:00'")
                .await
                .map(|_| ())
                .map_err(|e| matches!(e, QueryError::RangeTooLong { .. })),
            Err(true)
        );
    }

    #[tokio::test]
    async fn runs_bounded_query() {
        let (e, _d) = engine().await;
        let out = e
            .run("SELECT actor_user_name, count(*) AS n FROM events WHERE api_operation = 'CreateAccessKey' AND time > now() - INTERVAL '7 days' GROUP BY 1 ORDER BY n DESC")
            .await
            .unwrap();
        assert_eq!(out.result.rows[0][0], serde_json::json!("alice"));
        assert_eq!(out.result.rows[0][1], serde_json::json!(2));
        let days = (out.query.to - out.query.from).num_days();
        assert_eq!(days, 7);
    }

    #[test]
    fn row_cap_rewrites_limit() {
        assert_eq!(
            with_row_cap("SELECT a FROM t ORDER BY a", 11).unwrap(),
            "SELECT a FROM t ORDER BY a LIMIT 11"
        );
        assert_eq!(
            with_row_cap("SELECT a FROM t LIMIT 5", 11).unwrap(),
            "SELECT a FROM t LIMIT 5"
        );
        assert_eq!(
            with_row_cap("SELECT a FROM t LIMIT 500 OFFSET 2", 11).unwrap(),
            "SELECT a FROM t LIMIT 11 OFFSET 2"
        );
    }

    /// Pages of max_rows (2 here) read every row, in order; past max_total
    /// the result says it was cut.
    #[tokio::test]
    async fn pages_read_every_row_or_say_they_were_cut() {
        let (e, _d) = engine().await;
        let sql = "SELECT actor_user_name, time FROM events \
                   WHERE time >= now() - INTERVAL '1 day' ORDER BY time DESC";
        let users = |o: &QueryOutput| -> Vec<String> {
            o.result
                .rows
                .iter()
                .map(|r| r[0].as_str().unwrap().to_string())
                .collect()
        };
        for max_total in [3, 4, 100] {
            let out = e.run_paged(sql, max_total).await.unwrap();
            assert_eq!(users(&out), ["alice", "bob", "alice"], "{max_total}");
            assert!(!out.result.truncated, "{max_total}");
        }
        let out = e.run_paged(sql, 2).await.unwrap();
        assert_eq!(users(&out), ["alice", "bob"]);
        assert!(out.result.truncated);
        for bad in [
            "SELECT uid FROM events WHERE time >= now() - INTERVAL '1 day'",
            "SELECT uid FROM events WHERE time >= now() - INTERVAL '1 day' ORDER BY time LIMIT 5",
        ] {
            assert!(
                matches!(e.run_paged(bad, 10).await, Err(QueryError::Plan(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_plain_select_gives_a_row_per_event() {
        let w = "FROM events WHERE time > now() - INTERVAL '7 days' AND received_time >= '2026-12-22T00:00:00Z'";
        for (sql, yes) in [
            (format!("SELECT time, uid {w}"), true),
            (format!("SELECT * {w} ORDER BY time DESC"), true),
            (format!("SELECT lower(message) AS \"select\" {w}"), true),
            (format!("SELECT uid, count(*) {w} GROUP BY uid"), false),
            (format!("SELECT DISTINCT uid {w}"), false),
            (format!("SELECT uid {w} LIMIT 5"), false),
            (
                format!("SELECT uid, row_number() OVER (ORDER BY time) {w}"),
                false,
            ),
            (format!("SELECT uid {w} AND uid IN (SELECT uid {w})"), false),
            ("SELECT a.uid FROM events a, events b".to_string(), false),
            (format!("SELECT uid {w} UNION SELECT uid {w}"), false),
            ("nonsense".to_string(), false),
        ] {
            assert_eq!(one_row_per_event(&sql), yes, "{sql}");
        }
    }

    /// A result over the row limit is read whole, whatever the query's own
    /// order; rows tied on every column are kept as often as they occur.
    #[tokio::test]
    async fn run_whole_reads_past_the_row_limit() {
        let (e, _d) = engine().await;
        let day = "time >= now() - INTERVAL '1 day'";
        let users = |o: &QueryOutput| -> Vec<String> {
            o.result
                .rows
                .iter()
                .map(|r| r[0].as_str().unwrap().to_string())
                .collect()
        };
        let out = e
            .run_whole(
                &format!("SELECT actor_user_name FROM events WHERE {day}"),
                100,
            )
            .await
            .unwrap();
        assert!(!out.result.truncated);
        assert_eq!(users(&out), ["alice", "alice", "bob"]);
        // Its own order comes first.
        let out = e
            .run_whole(
                &format!("SELECT actor_user_name, uid FROM events WHERE {day} ORDER BY 1 DESC"),
                100,
            )
            .await
            .unwrap();
        assert_eq!(users(&out), ["bob", "alice", "alice"]);
        // Groups, not only rows.
        let out = e
            .run_whole(
                &format!("SELECT uid, count(*) AS n FROM events WHERE {day} GROUP BY uid"),
                100,
            )
            .await
            .unwrap();
        assert_eq!((out.result.rows.len(), out.result.truncated), (3, false));
        // Past the total it says so, and a LIMIT of its own is kept.
        let sql = format!("SELECT uid FROM events WHERE {day}");
        let small = QueryEngine::new(
            e.store.clone(),
            QueryLimits {
                max_rows: 1,
                ..Default::default()
            },
        );
        let out = small.run_whole(&sql, 2).await.unwrap();
        assert_eq!((out.result.rows.len(), out.result.truncated), (2, true));
        let out = small
            .run_whole(&format!("{sql} LIMIT 1"), 100)
            .await
            .unwrap();
        assert_eq!((out.result.rows.len(), out.result.truncated), (1, false));
    }

    /// A bound that does not limit what is read does not count.
    #[tokio::test]
    async fn a_time_filter_above_a_limit_window_or_other_column_is_no_range() {
        let (e, _d) = engine().await;
        for sql in [
            "SELECT count(*) FROM (SELECT * FROM events LIMIT 1000000000) t WHERE time > now() - INTERVAL '1 day'",
            "SELECT * FROM (SELECT * FROM events ORDER BY time LIMIT 5) t WHERE time > now() - INTERVAL '1 day'",
            "SELECT * FROM (SELECT time, row_number() OVER (ORDER BY uid) AS n FROM events) t WHERE time > now() - INTERVAL '1 day'",
            "SELECT * FROM (SELECT max(time) AS time, uid FROM events GROUP BY uid) t WHERE time > now() - INTERVAL '1 day'",
            "SELECT * FROM (SELECT DISTINCT ON (uid) uid, time FROM events ORDER BY uid) t WHERE time > now() - INTERVAL '1 day'",
            "SELECT * FROM (SELECT now() AS time, uid FROM events) t WHERE time > now() - INTERVAL '1 day'",
            "SELECT * FROM (SELECT received_time AS time, uid FROM events) t WHERE time > now() - INTERVAL '1 day'",
            "SELECT * FROM (SELECT received_time AS time, uid FROM (SELECT * FROM events LIMIT 9) x) t WHERE time > now() - INTERVAL '1 day'",
            "WITH x AS (SELECT * FROM events) SELECT count(*) FROM x WHERE uid IN (SELECT uid FROM x WHERE time > now() - INTERVAL '1 day')",
        ] {
            assert_eq!(
                e.check(sql).await.map(|_| ()),
                Err(QueryError::MissingTimeRange),
                "{sql}"
            );
        }
        // The same shapes with a bound that does reach the table.
        for sql in [
            "SELECT count(*) FROM (SELECT * FROM events WHERE time > now() - INTERVAL '1 day' LIMIT 1000) t",
            "SELECT * FROM (SELECT time AS at, uid FROM events) t WHERE at > now() - INTERVAL '1 day'",
            "SELECT * FROM (SELECT time, uid FROM events ORDER BY uid) t WHERE time > now() - INTERVAL '1 day' LIMIT 5",
            "SELECT * FROM (SELECT time, count(*) AS n FROM events GROUP BY time) t WHERE time > now() - INTERVAL '1 day'",
            "SELECT * FROM (SELECT time, uid FROM events UNION ALL SELECT time, uid FROM events) t WHERE time > now() - INTERVAL '1 day'",
            "SELECT a.uid FROM events a JOIN events b ON a.uid = b.uid WHERE a.time > now() - INTERVAL '1 day' AND b.time > now() - INTERVAL '1 day'",
            "SELECT * FROM (SELECT time, row_number() OVER (ORDER BY uid) AS n FROM events WHERE time > now() - INTERVAL '1 day') t WHERE n < 5",
        ] {
            e.check(sql)
                .await
                .unwrap_or_else(|err| panic!("{sql}: {err}"));
        }
    }

    /// Calls that would build a huge value are refused before the optimizer
    /// runs them.
    #[tokio::test]
    async fn functions_that_build_huge_values_are_refused() {
        let (e, _d) = engine().await;
        let from = "FROM events WHERE time > now() - INTERVAL '1 day'";
        // Doubled 12 times over, one subquery at a time.
        let mut doubled = format!("SELECT message AS a {from}");
        for i in 0..12 {
            doubled = format!("SELECT concat(a, a) AS a FROM ({doubled}) t{i}");
        }
        for sql in [
            "SELECT repeat('x', 1000000000)".to_string(),
            "SELECT range(0, 1000000000)".into(),
            "SELECT generate_series(1, 1000000000, 2)".into(),
            "SELECT length(lpad('x', 2000000000, 'y'))".into(),
            "SELECT array_repeat(1, 1000000000)".into(),
            "SELECT array_resize([1], 1000000000, 0)".into(),
            "SELECT repeat('x', 1000 * 1000 * 1000)".into(),
            "SELECT repeat(repeat(repeat('x', 1000), 1000), 1000)".into(),
            format!("SELECT repeat(message, 1000000) {from}"),
            format!("SELECT repeat('x', severity_id * 1000000000) {from}"),
            format!("SELECT uid {from} AND length(repeat('x', 1000000000)) > 1"),
            format!("SELECT uid {from} AND uid IN (SELECT repeat('x', 1000000000))"),
            format!("SELECT count(*) {from} GROUP BY repeat('x', 1000000000)"),
            // A count below zero does not make room for another part.
            "SELECT concat(repeat('x', -1000000), repeat('x', 1000000))".into(),
            "SELECT replace(replace(replace('aaaaaaaa', 'a', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'), 'a', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'), 'a', 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')".into(),
            doubled,
            "WITH RECURSIVE t AS (SELECT 'x' AS a UNION ALL SELECT concat(a, a) FROM t) SELECT count(*) FROM t".into(),
        ] {
            let started = Instant::now();
            assert!(
                matches!(e.check(&sql).await, Err(QueryError::TooComplex(_))),
                "{}",
                &sql[..sql.len().min(120)]
            );
            assert!(started.elapsed().as_secs() < 5);
        }
        // Ordinary uses pass.
        for sql in [
            format!("SELECT lpad(CAST(severity_id AS VARCHAR), 4, '0') {from}"),
            format!("SELECT repeat('#', 40), range(0, 24) {from}"),
            format!(
                "SELECT regexp_replace(regexp_replace(message, '[0-9]+', '<n>', 'g'), '[a-f0-9]{{8,}}', '<hex>', 'g') AS pattern, count(*) {from} GROUP BY 1"
            ),
            format!("SELECT concat_ws(' ', actor_user_name, device_hostname, message) {from}"),
            format!("SELECT split_part(lower(message), ' ', 2) || '-' || uid {from}"),
        ] {
            e.check(&sql)
                .await
                .unwrap_or_else(|err| panic!("{sql}: {err}"));
        }
    }

    #[test]
    fn pages_set_limit_and_offset() {
        assert_eq!(
            with_page("SELECT a FROM t ORDER BY a", 10, 0).unwrap(),
            "SELECT a FROM t ORDER BY a LIMIT 10"
        );
        assert_eq!(
            with_page("SELECT a FROM t ORDER BY a", 10, 20).unwrap(),
            "SELECT a FROM t ORDER BY a LIMIT 10 OFFSET 20"
        );
    }

    #[tokio::test]
    async fn caps_rows() {
        let (e, _d) = engine().await;
        let out = e
            .run("SELECT * FROM events WHERE time >= now() - INTERVAL '1 day'")
            .await
            .unwrap();
        assert_eq!(out.result.rows.len(), 2);
        assert!(out.result.truncated);
    }

    #[tokio::test]
    async fn rejects_writes_and_multiple_statements() {
        let (e, _d) = engine().await;
        for sql in [
            "DELETE FROM events",
            "DROP TABLE events",
            "INSERT INTO events (uid) VALUES ('x')",
            "SELECT 1; SELECT 2",
            "CREATE TABLE x AS SELECT * FROM events",
        ] {
            let err = e.check(sql).await.unwrap_err();
            assert_eq!(err, QueryError::NotReadOnly, "{sql}");
        }
    }

    #[tokio::test]
    async fn requires_time_range() {
        let (e, _d) = engine().await;
        assert_eq!(
            e.check("SELECT count(*) FROM events").await.unwrap_err(),
            QueryError::MissingTimeRange
        );
        assert_eq!(
            e.check("SELECT count(*) FROM events WHERE time < now()")
                .await
                .unwrap_err(),
            QueryError::MissingTimeRange
        );
        // A subquery needs its own range.
        assert_eq!(
            e.check("SELECT * FROM events WHERE time > now() - INTERVAL '1 hour' AND actor_user_name IN (SELECT actor_user_name FROM events)")
                .await
                .unwrap_err(),
            QueryError::MissingTimeRange
        );
    }

    #[tokio::test]
    async fn accepts_range_forms() {
        let (e, _d) = engine().await;
        for sql in [
            "SELECT * FROM events WHERE time BETWEEN TIMESTAMP '2026-11-01T00:00:00Z' AND TIMESTAMP '2026-11-08T00:00:00Z'",
            "SELECT * FROM events WHERE now() - INTERVAL '2 hours' < time",
            "SELECT * FROM events WHERE time >= '2026-11-20T00:00:00Z' AND time < '2026-11-21T00:00:00Z'",
            "WITH x AS (SELECT * FROM events WHERE time > now() - INTERVAL '1 day') SELECT count(*) FROM x",
            "SELECT 1",
        ] {
            e.check(sql)
                .await
                .unwrap_or_else(|err| panic!("{sql}: {err}"));
        }
    }

    #[tokio::test]
    async fn rejects_long_ranges_and_unknown_fields() {
        let (e, _d) = engine().await;
        assert!(matches!(
            e.check("SELECT * FROM events WHERE time > now() - INTERVAL '90 days'")
                .await,
            Err(QueryError::RangeTooLong { .. })
        ));
        assert!(matches!(
            e.check("SELECT nope FROM events WHERE time > now() - INTERVAL '1 day'")
                .await,
            Err(QueryError::Plan(_))
        ));
        assert!(matches!(
            e.check("SELEC 1").await,
            Err(QueryError::Syntax(_))
        ));
    }

    /// Records the SQL it is asked to run; reports GreptimeDB's functions.
    #[derive(Default)]
    struct Recording(std::sync::Mutex<Vec<String>>);

    #[async_trait]
    impl Store for Recording {
        fn name(&self) -> &'static str {
            "recording"
        }
        async fn init(&self) -> soc_store::Result<()> {
            Ok(())
        }
        async fn write(&self, _: soc_store::RecordBatch) -> soc_store::Result<()> {
            Ok(())
        }
        async fn query(&self, sql: &str, _: usize) -> soc_store::Result<QueryResult> {
            self.0.lock().unwrap().push(sql.to_string());
            Ok(QueryResult::default())
        }
        fn functions(&self) -> &'static [SqlFunction] {
            &[
                soc_store::functions::MATCHES_TERM,
                soc_store::functions::MATCHES,
            ]
        }
        async fn health(&self) -> soc_store::Result<()> {
            Ok(())
        }
    }

    #[tokio::test]
    async fn full_text_functions_plan_and_reach_the_backend() {
        let store = Arc::new(Recording::default());
        let e = QueryEngine::new(store.clone(), Default::default());
        for sql in [
            "SELECT count(*) FROM events WHERE time > now() - INTERVAL '1 day' AND matches_term(message, 'failed')",
            "SELECT * FROM events WHERE time > now() - INTERVAL '1 day' AND matches_term(lower(raw_data), 'failed password')",
            "SELECT * FROM events WHERE time > now() - INTERVAL '1 day' AND (matches(message, 'error OR timeout') OR NOT matches_term(message, 'ok'))",
            // All-literal arguments are not folded by running the placeholder.
            "SELECT * FROM events WHERE time > now() - INTERVAL '1 day' AND matches_term('a b', 'a')",
            "SELECT matches_term(message, 'x') AS hit FROM events WHERE time > now() - INTERVAL '1 hour'",
        ] {
            e.check(sql)
                .await
                .unwrap_or_else(|err| panic!("{sql}: {err}"));
        }
        e.run("SELECT count(*) FROM events WHERE time > now() - INTERVAL '1 day' AND matches_term(message, 'failed')")
            .await
            .unwrap();
        let sent = store.0.lock().unwrap().pop().unwrap();
        assert!(sent.contains("matches_term(message, 'failed')"), "{sent}");
        assert!(sent.ends_with("LIMIT 10001"), "{sent}");
    }

    #[tokio::test]
    async fn full_text_functions_keep_the_guardrails() {
        let e = QueryEngine::new(Arc::new(Recording::default()), Default::default());
        assert_eq!(
            e.check("SELECT * FROM events WHERE matches_term(message, 'failed')")
                .await
                .unwrap_err(),
            QueryError::MissingTimeRange
        );
        // OR with a full-text predicate is no time range.
        assert_eq!(
            e.check("SELECT * FROM events WHERE time > now() - INTERVAL '1 day' OR matches_term(message, 'failed')")
                .await
                .unwrap_err(),
            QueryError::MissingTimeRange
        );
        assert!(matches!(
            e.check("SELECT * FROM events WHERE time > now() - INTERVAL '90 days' AND matches_term(message, 'x')")
                .await,
            Err(QueryError::RangeTooLong { .. })
        ));
        assert!(matches!(
            e.check("SELECT * FROM events WHERE time > now() - INTERVAL '1 day' AND matches_term(nope, 'x')")
                .await,
            Err(QueryError::Plan(_))
        ));
        assert!(matches!(
            e.check("SELECT * FROM events WHERE time > now() - INTERVAL '1 day' AND matches_term(message)")
                .await,
            Err(QueryError::Plan(_))
        ));
    }

    #[tokio::test]
    async fn local_runs_matches_term_and_refuses_matches() {
        let (e, _d) = engine().await;
        assert!(e.catalog().has_function("matches_term"));
        assert!(!e.catalog().has_function("matches"));
        let out = e
            .run("SELECT count(*) FROM events WHERE time > now() - INTERVAL '1 day' AND matches_term(message, 'failed')")
            .await
            .unwrap();
        assert_eq!(out.result.rows[0][0], serde_json::json!(3));
        let out = e
            .run("SELECT count(*) FROM events WHERE time > now() - INTERVAL '1 day' AND matches_term(message, 'bob')")
            .await
            .unwrap();
        assert_eq!(out.result.rows[0][0], serde_json::json!(1));
        let unsupported = QueryError::Unsupported {
            function: "matches".into(),
            backend: "local".into(),
        };
        for sql in [
            "SELECT * FROM events WHERE time > now() - INTERVAL '1 day' AND matches(message, 'failed')",
            "SELECT * FROM events WHERE time > now() - INTERVAL '1 day' AND uid IN (SELECT uid FROM events WHERE time > now() - INTERVAL '1 day' AND matches(message, 'x'))",
        ] {
            assert_eq!(e.check(sql).await.unwrap_err(), unsupported, "{sql}");
        }
        assert_eq!(
            unsupported.to_string(),
            "function `matches` is not available on the local storage backend"
        );
    }
}
