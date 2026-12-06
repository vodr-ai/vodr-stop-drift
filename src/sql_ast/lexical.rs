use crate::policy::SqlDialect;
use sqlparser::ast::{
    Distinct, Expr, FunctionArg, FunctionArgExpr, FunctionArgumentClause, FunctionArguments,
    GroupByExpr, HavingBound, JoinConstraint, JoinOperator, JsonPathElem, ListAggOnOverflow,
    NamedWindowExpr, Query, SelectItem, SetExpr, Statement, Subscript, TableFactor,
    WindowFrameBound, WindowSpec, WindowType,
};
use sqlparser::dialect::{GenericDialect, MySqlDialect, PostgreSqlDialect, SQLiteDialect};
use sqlparser::parser::{Parser, ParserError};
use std::cell::Cell;
use std::sync::Once;

fn contains_ascii_word_ci(haystack: &str, needle_lower: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle_lower.as_bytes();
    if n.is_empty() || h.len() < n.len() {
        return false;
    }
    for i in 0..=(h.len() - n.len()) {
        let left_ok = i == 0 || !(h[i - 1].is_ascii_alphanumeric() || h[i - 1] == b'_');
        let right_pos = i + n.len();
        let right_ok =
            right_pos == h.len() || !(h[right_pos].is_ascii_alphanumeric() || h[right_pos] == b'_');
        if left_ok
            && right_ok
            && h[i..right_pos]
                .iter()
                .zip(n.iter())
                .all(|(hb, nb)| hb.to_ascii_lowercase() == *nb)
        {
            return true;
        }
    }
    false
}

pub(super) fn contains_sql_comment(sql: &str) -> bool {
    sql.contains("--") || sql.contains("/*") || sql.contains("*/")
}

fn contains_hash_outside_quotes(sql: &str, backslash_escapes: bool) -> bool {
    let bytes = sql.as_bytes();
    let mut i = 0;
    let mut in_single_quote = false;
    let mut in_double_quote = false;
    let mut in_backtick = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single_quote {
            if backslash_escapes && b == b'\\' {
                i += if i + 1 < bytes.len() { 2 } else { 1 };
                continue;
            }
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single_quote = false;
            }
            i += 1;
            continue;
        }
        if in_double_quote {
            if backslash_escapes && b == b'\\' {
                i += if i + 1 < bytes.len() { 2 } else { 1 };
                continue;
            }
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double_quote = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            if b == b'`' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'`' {
                    i += 2;
                    continue;
                }
                in_backtick = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single_quote = true,
            b'"' => in_double_quote = true,
            b'`' => in_backtick = true,
            b'#' => return true,
            _ => {}
        }
        i += 1;
    }
    false
}

pub(super) fn contains_mysql_hash_comment(sql: &str) -> bool {
    contains_hash_outside_quotes(sql, false) || contains_hash_outside_quotes(sql, true)
}

pub(super) fn contains_disallowed_control_or_format_char(sql: &str) -> bool {
    sql.chars().any(|c| {
        c == '\r'
            || (c.is_control() && c != '\n' && c != '\t')
            || matches!(
                c,
                '\u{00AD}'
                    | '\u{061C}'
                    | '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{202F}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{FEFF}'
            )
    })
}

pub(super) fn contains_postgres_dollar_quote(sql: &str) -> bool {
    let chars: Vec<char> = sql.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '$' {
            let mut j = i + 1;
            while j < chars.len() && (chars[j].is_alphanumeric() || chars[j] == '_') {
                j += 1;
            }
            if j < chars.len() && chars[j] == '$' {
                return true;
            }
        }
        i += 1;
    }
    false
}

pub(super) fn contains_postgres_escape_string(sql: &str) -> bool {
    let bytes = sql.as_bytes();
    let mut i = 0;
    let mut in_single_quote = false;
    let mut in_double_quote = false;
    let mut in_backtick = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single_quote {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single_quote = false;
            }
            i += 1;
            continue;
        }
        if in_double_quote {
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double_quote = false;
            }
            i += 1;
            continue;
        }
        if in_backtick {
            if b == b'`' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'`' {
                    i += 2;
                    continue;
                }
                in_backtick = false;
            }
            i += 1;
            continue;
        }
        if matches!(b, b'e' | b'E') && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
            let left_ok = i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if left_ok {
                return true;
            }
        }
        match b {
            b'\'' => in_single_quote = true,
            b'"' => in_double_quote = true,
            b'`' => in_backtick = true,
            _ => {}
        }
        i += 1;
    }
    false
}

pub(super) fn contains_postgres_unicode_escape(sql: &str) -> bool {
    let lower = sql.to_ascii_lowercase();
    lower.contains("u&\"") || lower.contains("u&'") || contains_ascii_word_ci(sql, "uescape")
}

pub(super) fn contains_any_disallowed_lexical_sequence(sql: &str, dialect: SqlDialect) -> bool {
    sql.contains("/*!")
        || contains_sql_comment(sql)
        || (matches!(dialect, SqlDialect::Mysql | SqlDialect::Generic)
            && contains_mysql_hash_comment(sql))
        || contains_disallowed_control_or_format_char(sql)
        || contains_postgres_dollar_quote(sql)
        || contains_postgres_escape_string(sql)
        || contains_postgres_unicode_escape(sql)
}

thread_local! {
    static SUPPRESS_SQL_PANIC_HOOK: Cell<bool> = const { Cell::new(false) };
}

pub(super) struct SqlPanicHookGuard {
    prev: bool,
}

impl SqlPanicHookGuard {
    pub(super) fn enter() -> Self {
        let prev = SUPPRESS_SQL_PANIC_HOOK.with(|flag| {
            let old = flag.get();
            flag.set(true);
            old
        });
        Self { prev }
    }
}

impl Drop for SqlPanicHookGuard {
    fn drop(&mut self) {
        SUPPRESS_SQL_PANIC_HOOK.with(|flag| flag.set(self.prev));
    }
}

pub(super) fn install_sql_panic_hook_once() {
    static HOOK_INIT: Once = Once::new();
    HOOK_INIT.call_once(|| {
        let prev_hook = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let suppress = SUPPRESS_SQL_PANIC_HOOK.with(Cell::get);
            if !suppress {
                prev_hook(info);
            }
        }));
    });
}

pub(super) fn parse_with_dialect(
    dialect: SqlDialect,
    sql: &str,
) -> Result<Vec<Statement>, ParserError> {
    install_sql_panic_hook_once();
    let _guard = SqlPanicHookGuard::enter();
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match dialect {
        SqlDialect::Postgres => Parser::parse_sql(&PostgreSqlDialect {}, sql),
        SqlDialect::Mysql => Parser::parse_sql(&MySqlDialect {}, sql),
        SqlDialect::Sqlite => Parser::parse_sql(&SQLiteDialect {}, sql),
        SqlDialect::Generic => Parser::parse_sql(&GenericDialect {}, sql),
    })) {
        Ok(res) => res,
        Err(_) => Err(ParserError::ParserError(
            "SQL parser panicked on malformed input".to_string(),
        )),
    }
}

/// Iterative (non-recursive) AST expression-depth guard over `Expr` trees.
fn expr_exceeds_max_depth(root: &Expr, max_depth: usize) -> bool {
    let mut stack: Vec<(&Expr, usize)> = vec![(root, 1)];
    while let Some((expr, depth)) = stack.pop() {
        if depth > max_depth {
            return true;
        }
        let next = depth + 1;
        match expr {
            Expr::BinaryOp { left, right, .. } => {
                stack.push((left, next));
                stack.push((right, next));
            }
            Expr::UnaryOp { expr: inner, .. }
            | Expr::Nested(inner)
            | Expr::IsNull(inner)
            | Expr::IsNotNull(inner)
            | Expr::IsTrue(inner)
            | Expr::IsFalse(inner)
            | Expr::IsNotTrue(inner)
            | Expr::IsNotFalse(inner)
            | Expr::Cast { expr: inner, .. }
            | Expr::Collate { expr: inner, .. }
            | Expr::Extract { expr: inner, .. }
            | Expr::CompositeAccess { expr: inner, .. }
            | Expr::Ceil { expr: inner, .. }
            | Expr::Floor { expr: inner, .. }
            | Expr::AtTimeZone {
                timestamp: inner, ..
            } => {
                stack.push((inner, next));
            }
            Expr::Between {
                expr: target,
                low,
                high,
                ..
            } => {
                stack.push((target, next));
                stack.push((low, next));
                stack.push((high, next));
            }
            Expr::InList {
                expr: target, list, ..
            } => {
                stack.push((target, next));
                for item in list {
                    stack.push((item, next));
                }
            }
            Expr::Like {
                expr: target,
                pattern,
                ..
            }
            | Expr::ILike {
                expr: target,
                pattern,
                ..
            }
            | Expr::SimilarTo {
                expr: target,
                pattern,
                ..
            }
            | Expr::RLike {
                expr: target,
                pattern,
                ..
            }
            | Expr::Position {
                expr: target,
                r#in: pattern,
            } => {
                stack.push((target, next));
                stack.push((pattern, next));
            }
            Expr::Tuple(exprs) => {
                for e in exprs {
                    stack.push((e, next));
                }
            }
            Expr::Array(arr) => {
                for e in &arr.elem {
                    stack.push((e, next));
                }
            }
            Expr::Subscript {
                expr: target,
                subscript,
            } => {
                stack.push((target, next));
                match subscript.as_ref() {
                    Subscript::Index { index } => stack.push((index, next)),
                    Subscript::Slice {
                        lower_bound,
                        upper_bound,
                        stride,
                    } => {
                        if let Some(lb) = lower_bound {
                            stack.push((lb, next));
                        }
                        if let Some(ub) = upper_bound {
                            stack.push((ub, next));
                        }
                        if let Some(st) = stride {
                            stack.push((st, next));
                        }
                    }
                }
            }
            Expr::JsonAccess { value, path } => {
                stack.push((value, next));
                for elem in &path.path {
                    if let JsonPathElem::Bracket { key } = elem {
                        stack.push((key, next));
                    }
                }
            }
            Expr::MapAccess { column, keys } => {
                stack.push((column, next));
                for k in keys {
                    stack.push((&k.key, next));
                }
            }
            Expr::Substring {
                expr: target,
                substring_from,
                substring_for,
                ..
            } => {
                stack.push((target, next));
                if let Some(e) = substring_from {
                    stack.push((e, next));
                }
                if let Some(e) = substring_for {
                    stack.push((e, next));
                }
            }
            Expr::Trim {
                expr: target,
                trim_what,
                trim_characters,
                ..
            } => {
                stack.push((target, next));
                if let Some(e) = trim_what {
                    stack.push((e, next));
                }
                if let Some(chars) = trim_characters {
                    for c in chars {
                        stack.push((c, next));
                    }
                }
            }
            Expr::Overlay {
                expr: target,
                overlay_what,
                overlay_from,
                overlay_for,
            } => {
                stack.push((target, next));
                stack.push((overlay_what, next));
                stack.push((overlay_from, next));
                if let Some(e) = overlay_for {
                    stack.push((e, next));
                }
            }
            Expr::Convert {
                expr: target,
                styles,
                ..
            } => {
                stack.push((target, next));
                for st in styles {
                    stack.push((st, next));
                }
            }
            Expr::Interval(iv) => {
                stack.push((&iv.value, next));
            }
            Expr::Function(func) => {
                for fargs in [&func.parameters, &func.args] {
                    if let FunctionArguments::List(arg_list) = fargs {
                        for arg in &arg_list.args {
                            let ae = match arg {
                                FunctionArg::Unnamed(ae) | FunctionArg::Named { arg: ae, .. } => ae,
                                FunctionArg::ExprNamed { name, arg: ae, .. } => {
                                    stack.push((name, next));
                                    ae
                                }
                            };
                            if let FunctionArgExpr::Expr(e) = ae {
                                stack.push((e, next));
                            }
                        }
                        for clause_item in &arg_list.clauses {
                            match clause_item {
                                FunctionArgumentClause::OrderBy(obs) => {
                                    for ob in obs {
                                        stack.push((&ob.expr, next));
                                    }
                                }
                                FunctionArgumentClause::Limit(e) => {
                                    stack.push((e, next));
                                }
                                FunctionArgumentClause::Having(HavingBound(_, e)) => {
                                    stack.push((e, next));
                                }
                                FunctionArgumentClause::OnOverflow(
                                    ListAggOnOverflow::Truncate {
                                        filler: Some(e), ..
                                    },
                                ) => {
                                    stack.push((e, next));
                                }
                                FunctionArgumentClause::IgnoreOrRespectNulls(_)
                                | FunctionArgumentClause::Separator(_)
                                | FunctionArgumentClause::JsonNullClause(_)
                                | FunctionArgumentClause::OnOverflow(_) => {}
                            }
                        }
                    }
                }
                if let Some(f) = &func.filter {
                    stack.push((f, next));
                }
                for ob in &func.within_group {
                    stack.push((&ob.expr, next));
                }
                if let Some(WindowType::WindowSpec(spec)) = &func.over {
                    push_window_spec_depth_exprs(spec, next, &mut stack);
                }
            }
            Expr::Case {
                operand,
                conditions,
                results,
                else_result,
            } => {
                if let Some(op) = operand {
                    stack.push((op, next));
                }
                for c in conditions {
                    stack.push((c, next));
                }
                for r in results {
                    stack.push((r, next));
                }
                if let Some(el) = else_result {
                    stack.push((el, next));
                }
            }
            Expr::AnyOp { left, right, .. } | Expr::AllOp { left, right, .. } => {
                stack.push((left, next));
                stack.push((right, next));
            }
            Expr::InSubquery { expr: target, .. } => {
                stack.push((target, next));
            }
            _ => {}
        }
    }
    false
}

fn push_window_spec_depth_exprs<'a>(
    spec: &'a WindowSpec,
    next_depth: usize,
    stack: &mut Vec<(&'a Expr, usize)>,
) {
    for e in &spec.partition_by {
        stack.push((e, next_depth));
    }
    for ob in &spec.order_by {
        stack.push((&ob.expr, next_depth));
    }
    if let Some(frame) = &spec.window_frame {
        for bound in [Some(&frame.start_bound), frame.end_bound.as_ref()]
            .into_iter()
            .flatten()
        {
            if let WindowFrameBound::Preceding(Some(e)) | WindowFrameBound::Following(Some(e)) =
                bound
            {
                stack.push((e, next_depth));
            }
        }
    }
}

fn window_spec_exceeds_max_depth(spec: &WindowSpec, max_depth: usize) -> bool {
    let mut exprs = Vec::new();
    push_window_spec_depth_exprs(spec, 1, &mut exprs);
    exprs
        .into_iter()
        .any(|(e, _)| expr_exceeds_max_depth(e, max_depth))
}

/// Checks every top-level expression position in a parsed `Query` against `max_depth`.
pub(super) fn query_exceeds_expr_depth(query: &Query, max_depth: usize) -> bool {
    if let SetExpr::Select(select) = query.body.as_ref() {
        for item in &select.projection {
            match item {
                SelectItem::UnnamedExpr(e) | SelectItem::ExprWithAlias { expr: e, .. } => {
                    if expr_exceeds_max_depth(e, max_depth) {
                        return true;
                    }
                }
                SelectItem::Wildcard(opts) | SelectItem::QualifiedWildcard(_, opts) => {
                    if let Some(replace) = &opts.opt_replace {
                        for elem in &replace.items {
                            if expr_exceeds_max_depth(&elem.expr, max_depth) {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        for twj in &select.from {
            if let TableFactor::Table { with_hints, .. } = &twj.relation {
                for hint_expr in with_hints {
                    if expr_exceeds_max_depth(hint_expr, max_depth) {
                        return true;
                    }
                }
            }
            for join in &twj.joins {
                if let TableFactor::Table { with_hints, .. } = &join.relation {
                    for hint_expr in with_hints {
                        if expr_exceeds_max_depth(hint_expr, max_depth) {
                            return true;
                        }
                    }
                }
                let join_constraint = match &join.join_operator {
                    JoinOperator::Inner(c)
                    | JoinOperator::LeftOuter(c)
                    | JoinOperator::RightOuter(c)
                    | JoinOperator::FullOuter(c)
                    | JoinOperator::Semi(c)
                    | JoinOperator::LeftSemi(c)
                    | JoinOperator::RightSemi(c)
                    | JoinOperator::Anti(c)
                    | JoinOperator::LeftAnti(c)
                    | JoinOperator::RightAnti(c) => Some(c),
                    JoinOperator::AsOf {
                        match_condition,
                        constraint,
                    } => {
                        if expr_exceeds_max_depth(match_condition, max_depth) {
                            return true;
                        }
                        Some(constraint)
                    }
                    JoinOperator::CrossJoin
                    | JoinOperator::CrossApply
                    | JoinOperator::OuterApply => None,
                };
                if let Some(JoinConstraint::On(on_expr)) = join_constraint {
                    if expr_exceeds_max_depth(on_expr, max_depth) {
                        return true;
                    }
                }
            }
        }
        if let Some(pre) = &select.prewhere {
            if expr_exceeds_max_depth(pre, max_depth) {
                return true;
            }
        }
        if let Some(sel) = &select.selection {
            if expr_exceeds_max_depth(sel, max_depth) {
                return true;
            }
        }
        if let Some(hav) = &select.having {
            if expr_exceeds_max_depth(hav, max_depth) {
                return true;
            }
        }
        if let Some(qual) = &select.qualify {
            if expr_exceeds_max_depth(qual, max_depth) {
                return true;
            }
        }
        if let GroupByExpr::Expressions(exprs, _) = &select.group_by {
            for e in exprs {
                if expr_exceeds_max_depth(e, max_depth) {
                    return true;
                }
            }
        }
        for e in &select.cluster_by {
            if expr_exceeds_max_depth(e, max_depth) {
                return true;
            }
        }
        for e in &select.distribute_by {
            if expr_exceeds_max_depth(e, max_depth) {
                return true;
            }
        }
        for e in &select.sort_by {
            if expr_exceeds_max_depth(e, max_depth) {
                return true;
            }
        }
        for nw in &select.named_window {
            if let NamedWindowExpr::WindowSpec(spec) = &nw.1 {
                if window_spec_exceeds_max_depth(spec, max_depth) {
                    return true;
                }
            }
        }
        if let Some(Distinct::On(exprs)) = &select.distinct {
            for e in exprs {
                if expr_exceeds_max_depth(e, max_depth) {
                    return true;
                }
            }
        }
    }
    if let Some(order_by) = &query.order_by {
        for ob in &order_by.exprs {
            if expr_exceeds_max_depth(&ob.expr, max_depth) {
                return true;
            }
        }
    }
    for lb in &query.limit_by {
        if expr_exceeds_max_depth(lb, max_depth) {
            return true;
        }
    }
    if let Some(lim) = &query.limit {
        if expr_exceeds_max_depth(lim, max_depth) {
            return true;
        }
    }
    if let Some(off) = &query.offset {
        if expr_exceeds_max_depth(&off.value, max_depth) {
            return true;
        }
    }
    false
}

pub(super) fn has_escape_or_control_char(s: &str) -> bool {
    s.chars().any(|c| {
        c == '\\'
            || c.is_control()
            || matches!(
                c,
                '\u{200B}'..='\u{200F}'
                    | '\u{2028}'..='\u{202F}'
                    | '\u{2060}'..='\u{206F}'
                    | '\u{FEFF}'
            )
    })
}
