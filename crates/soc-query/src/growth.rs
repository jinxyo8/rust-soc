//! Refuses queries whose functions could build huge values.
//!
//! The optimizer runs calls with constant arguments while it plans, in this
//! process and with no time limit, and the local backend runs the rest here
//! too: one `repeat('x', 1000000000)` or `range(0, 1000000000)` took
//! gigabytes and could end the server. So the size of the longest value
//! each expression can make is estimated first, from the plan as written:
//! a column counts as [`COLUMN_BYTES`], most functions as the sum of their
//! arguments, and the ones that multiply are worked out. The estimate
//! follows columns through subqueries, where doubling a value a few dozen
//! times over would otherwise add up unseen.

use datafusion::common::ScalarValue;
use datafusion::common::tree_node::{TreeNode, TreeNodeRecursion};
use datafusion::logical_expr::expr::ScalarFunction;
use datafusion::logical_expr::{Expr, LogicalPlan, Operator};

use crate::{MAX_VALUE_BYTES, QueryError, Result, unwrap_cast};

/// What a stored field counts as. Larger ones exist; this is about how much
/// a function multiplies them.
const COLUMN_BYTES: f64 = 256.0;
/// A number, a time, a truth value.
const SMALL: f64 = 8.0;

/// Checks every expression of `plan`, subqueries included.
pub(crate) fn check(plan: &LogicalPlan) -> Result<()> {
    columns(plan).map(|_| ())
}

fn too_big(what: &str) -> QueryError {
    QueryError::TooComplex(format!(
        "{what} could build a value of more than {} KiB",
        MAX_VALUE_BYTES / 1024
    ))
}

/// The size of each output column of `plan`, by position.
fn columns(plan: &LogicalPlan) -> Result<Vec<f64>> {
    if matches!(plan, LogicalPlan::RecursiveQuery(_)) {
        return Err(QueryError::TooComplex(
            "WITH RECURSIVE is not supported".into(),
        ));
    }
    let mut below = Vec::new();
    for i in plan.inputs() {
        below.push((i.schema().clone(), columns(i)?));
    }
    let of = |c: &datafusion::common::Column| {
        below
            .iter()
            .find_map(|(schema, sizes)| {
                schema
                    .maybe_index_of_column(c)
                    .and_then(|i| sizes.get(i).copied())
            })
            .unwrap_or(COLUMN_BYTES)
    };
    let own = plan
        .expressions()
        .iter()
        .map(|e| size(e, &of))
        .collect::<Result<Vec<f64>>>()?;
    let mut out: Vec<f64> = match plan {
        LogicalPlan::Projection(_) | LogicalPlan::Aggregate(_) => own,
        LogicalPlan::Union(_) => {
            let n = plan.schema().fields().len();
            (0..n)
                .map(|i| {
                    below
                        .iter()
                        .filter_map(|(_, s)| s.get(i).copied())
                        .fold(SMALL, f64::max)
                })
                .collect()
        }
        // Joins put their inputs side by side; a window adds its columns.
        _ => {
            let mut v: Vec<f64> = below.iter().flat_map(|(_, s)| s.clone()).collect();
            if matches!(plan, LogicalPlan::Window(_)) {
                v.extend(own);
            }
            v
        }
    };
    out.resize(plan.schema().fields().len(), COLUMN_BYTES);
    Ok(out)
}

/// The longest value `e` can make, in bytes; an error when that is too long
/// anywhere inside it.
fn size(e: &Expr, of: &dyn Fn(&datafusion::common::Column) -> f64) -> Result<f64> {
    let n = match e {
        Expr::Column(c) => return Ok(of(c)),
        Expr::Literal(v, _) => return Ok(literal(v)),
        Expr::OuterReferenceColumn(..) => return Ok(COLUMN_BYTES),
        Expr::ScalarSubquery(s) => {
            return Ok(columns(&s.subquery)?.into_iter().fold(SMALL, f64::max));
        }
        Expr::InSubquery(s) => {
            size(&s.expr, of)?;
            columns(&s.subquery.subquery)?;
            return Ok(SMALL);
        }
        Expr::Exists(s) => {
            columns(&s.subquery.subquery)?;
            return Ok(SMALL);
        }
        Expr::ScalarFunction(f) => call(f, of)?,
        Expr::Case(c) => {
            if let Some(x) = &c.expr {
                size(x, of)?;
            }
            let mut n = SMALL;
            for (when, then) in &c.when_then_expr {
                size(when, of)?;
                n = n.max(size(then, of)?);
            }
            match &c.else_expr {
                Some(x) => n.max(size(x, of)?),
                None => n,
            }
        }
        _ => {
            let mut sum = SMALL;
            let mut failed = None;
            let _ = e.apply_children(|x| {
                Ok(match size(x, of) {
                    Ok(n) => {
                        sum += n;
                        TreeNodeRecursion::Continue
                    }
                    Err(e) => {
                        failed = Some(e);
                        TreeNodeRecursion::Stop
                    }
                })
            });
            if let Some(e) = failed {
                return Err(e);
            }
            match e {
                // Conditions and arithmetic; their operands were checked.
                Expr::BinaryExpr(b) if b.op != Operator::StringConcat => SMALL,
                Expr::Not(_)
                | Expr::IsNull(_)
                | Expr::IsNotNull(_)
                | Expr::IsTrue(_)
                | Expr::IsFalse(_)
                | Expr::Like(_)
                | Expr::SimilarTo(_)
                | Expr::InList(_)
                | Expr::Between(_) => SMALL,
                _ => sum,
            }
        }
    };
    if n > MAX_VALUE_BYTES as f64 {
        return Err(too_big("a part of the query"));
    }
    Ok(n)
}

fn literal(v: &ScalarValue) -> f64 {
    match v {
        ScalarValue::Utf8(Some(s))
        | ScalarValue::LargeUtf8(Some(s))
        | ScalarValue::Utf8View(Some(s)) => s.len() as f64,
        ScalarValue::Binary(Some(b))
        | ScalarValue::LargeBinary(Some(b))
        | ScalarValue::BinaryView(Some(b)) => b.len() as f64,
        ScalarValue::List(_) | ScalarValue::LargeList(_) | ScalarValue::Struct(_) => {
            v.size() as f64
        }
        _ => SMALL,
    }
}

/// What a function can return at most, given what its arguments can be.
fn call(f: &ScalarFunction, of: &dyn Fn(&datafusion::common::Column) -> f64) -> Result<f64> {
    let args = f
        .args
        .iter()
        .map(|a| size(a, of))
        .collect::<Result<Vec<f64>>>()?;
    let arg = |i: usize| args.get(i).copied().unwrap_or(SMALL);
    let name = f.func.name();
    // How many: a plain number, so it is known before the call is run.
    let count = |i: usize| -> Result<f64> {
        f.args.get(i).map_or(Some(0.0), number).ok_or_else(|| {
            QueryError::TooComplex(format!(
                "argument {} of {name} must be a plain number",
                i + 1
            ))
        })
    };
    let n = match name {
        "repeat" | "array_repeat" | "list_repeat" => arg(0).max(1.0) * count(1)?.max(0.0),
        "lpad" | "rpad" => count(1)? * 4.0,
        "array_resize" | "list_resize" => count(1)? * arg(2).max(SMALL),
        "range" | "generate_series" => {
            let (from, to) = match args.len() {
                1 => (0.0, count(0)?),
                _ => (count(0)?, count(1)?),
            };
            let step = if args.len() > 2 { count(2)? } else { 1.0 };
            (to - from).abs() / step.abs().max(1.0) * SMALL
        }
        // Each byte (and the gap after it) may become the replacement.
        "replace" => arg(0) * arg(2).max(1.0),
        "regexp_replace" => (arg(0) + 1.0) * arg(2).max(1.0),
        "regexp_match" => arg(0) * arg(1).max(1.0),
        "array_replace" | "array_replace_n" | "array_replace_all" | "list_replace"
        | "list_replace_n" | "list_replace_all" => arg(0) * arg(2).max(1.0),
        // An element per byte, and the text between or around each.
        "string_to_array" | "string_to_list" => arg(0) * 16.0,
        "array_to_string" | "list_to_string" | "array_join" | "list_join" => {
            arg(0) * arg(1).max(arg(2)).max(1.0)
        }
        "concat_ws" => args.iter().sum::<f64>() + arg(0) * args.len() as f64,
        "array_transform" | "list_transform" => args.iter().map(|a| a.max(1.0)).product(),
        // Names one long argument, not the sum of them.
        "coalesce" | "nullif" | "nvl" | "nvl2" | "greatest" | "least" => {
            args.iter().copied().fold(SMALL, f64::max)
        }
        _ => args.iter().sum::<f64>() + SMALL,
    };
    if n > MAX_VALUE_BYTES as f64 {
        return Err(too_big(name));
    }
    Ok(n.max(SMALL))
}

/// The value of a number written out, with its sign.
fn number(e: &Expr) -> Option<f64> {
    match unwrap_cast(e) {
        Expr::Negative(x) => number(x).map(|n| -n),
        Expr::Literal(v, _) => match v {
            ScalarValue::Int8(Some(n)) => Some(f64::from(*n)),
            ScalarValue::Int16(Some(n)) => Some(f64::from(*n)),
            ScalarValue::Int32(Some(n)) => Some(f64::from(*n)),
            ScalarValue::Int64(Some(n)) => Some(*n as f64),
            ScalarValue::UInt8(Some(n)) => Some(f64::from(*n)),
            ScalarValue::UInt16(Some(n)) => Some(f64::from(*n)),
            ScalarValue::UInt32(Some(n)) => Some(f64::from(*n)),
            ScalarValue::UInt64(Some(n)) => Some(*n as f64),
            ScalarValue::Float64(Some(n)) if n.is_finite() => Some(*n),
            v if v.is_null() => Some(0.0),
            _ => None,
        },
        _ => None,
    }
}
