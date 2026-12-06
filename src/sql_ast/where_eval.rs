use super::{
    collect_identifiers, collect_resolved_identifiers, field_allowed_for_table,
    field_denied_for_table, is_col_allowed, is_sql_pseudo_ident, normalize_sql_ident,
    table_has_any_col_in_allowed, ResolvedCol, SqlCheckOutput, SqlCheckParams, TableQualifiers,
    DATE_COLS, ENTITY_COLS, TENANT_COLS,
};
use crate::enforce::DriftViolation;
use crate::policy::{parse_plain_iso_date, DriftAxis, SqlDialect};
use jiff::civil::Date;
use jiff::Span;
use serde_json::Value;
use sqlparser::ast::{
    BinaryOperator, DataType, Expr, FunctionArg, FunctionArgExpr, FunctionArgumentClause,
    FunctionArgumentList, FunctionArguments, HavingBound, JsonPathElem, ListAggOnOverflow,
    Subscript, UnaryOperator, Value as SqlValue, WindowFrameBound, WindowType,
};
use std::collections::{BTreeMap, BTreeSet};

pub(super) fn required_date_table_indices(
    qualifiers: &TableQualifiers,
    params: &SqlCheckParams<'_>,
) -> Vec<usize> {
    match params.date_column {
        Some(dc) => {
            if let Some((req_table, _)) = dc.rsplit_once('.') {
                let req_table_lower = req_table.to_ascii_lowercase();
                qualifiers
                    .bound_tables
                    .iter()
                    .filter(|bt| bt.canonical_table == req_table_lower)
                    .map(|bt| bt.index)
                    .collect()
            } else {
                // Bare date_column on a multi-table JOIN: ALWAYS require EVERY bound table
                // instance unconditionally — NEVER infer required date tables from allowed_fields
                // (otherwise narrowing allowed_fields could drop a table from the required set
                // and break lease monotonicity). Operators wanting single-table date bounds MUST
                // configure an explicit table-qualified date_column = "table.column".
                qualifiers.bound_tables.iter().map(|bt| bt.index).collect()
            }
        }
        None => {
            // No date_column configured on a multi-table JOIN with active time bounds:
            // require EVERY bound table instance to carry sound time bounds in WHERE (or
            // configure an explicit table-qualified date_column = "table.column").
            qualifiers.bound_tables.iter().map(|bt| bt.index).collect()
        }
    }
}

fn is_required_where_date_col(
    resolved: &ResolvedCol,
    qualifiers: &TableQualifiers,
    params: &SqlCheckParams<'_>,
) -> bool {
    let col_lower = resolved.column.as_str();
    let is_multi_table = !qualifiers.is_single_table && qualifiers.bound_tables.len() >= 2;
    let eff_table: Option<&str> = resolved.canonical_table.as_deref().or_else(|| {
        if qualifiers.is_single_table {
            qualifiers
                .bound_tables
                .first()
                .map(|t| t.canonical_table.as_str())
        } else {
            None
        }
    });
    let is_required_date_table = !is_multi_table
        || resolved
            .table_index
            .is_some_and(|idx| required_date_table_indices(qualifiers, params).contains(&idx));

    if (params.earliest_allowed.is_some() || params.latest_allowed.is_some())
        && !(is_multi_table && resolved.table_index.is_none())
    {
        if let Some(dc) = params.date_column {
            if dc.contains('.') {
                if is_authoritative_date_col_resolved(resolved, qualifiers, params) {
                    return true;
                }
            } else if is_required_date_table && col_lower.eq_ignore_ascii_case(dc) {
                return true;
            }
        } else if is_required_date_table {
            let af_has_date = params.allowed_fields.is_some_and(|af| {
                table_has_any_col_in_allowed(eff_table, DATE_COLS, af, params.denied_fields)
            });
            // Pin SQL enforcement fallback strictly to `"invoice_date"` (never walking
            // `DATE_COLS` skipping `denied_fields`, which would make denying `invoice_date`
            // non-monotonically shift enforcement onto `updated_at`).
            if !af_has_date
                && col_lower == "invoice_date"
                && !field_denied_for_table(
                    params.denied_fields,
                    eff_table.unwrap_or(""),
                    "invoice_date",
                )
            {
                return true;
            }
        }
    }
    false
}

pub(super) fn is_required_where_scope_or_date_col(
    resolved: &ResolvedCol,
    qualifiers: &TableQualifiers,
    params: &SqlCheckParams<'_>,
) -> bool {
    if is_required_where_date_col(resolved, qualifiers, params) {
        return true;
    }
    let col_lower = resolved.column.as_str();
    let is_multi_table = !qualifiers.is_single_table && qualifiers.bound_tables.len() >= 2;
    let eff_table: Option<&str> = resolved.canonical_table.as_deref().or_else(|| {
        if qualifiers.is_single_table {
            qualifiers
                .bound_tables
                .first()
                .map(|t| t.canonical_table.as_str())
        } else {
            None
        }
    });

    let is_driving_or_single = !is_multi_table || resolved.table_index == Some(0);
    let require_tenant_where =
        params.allowed_tenants.is_some() && (params.require_tenant_in_sql || is_multi_table);
    if require_tenant_where && is_driving_or_single && TENANT_COLS.contains(&col_lower) {
        let af_has_tenant_here = params.allowed_fields.is_some_and(|af| {
            table_has_any_col_in_allowed(eff_table, TENANT_COLS, af, params.denied_fields)
        });
        if !af_has_tenant_here {
            let explicit_other_match = is_multi_table
                && params.allowed_fields.is_some_and(|af| {
                    qualifiers
                        .bound_tables
                        .iter()
                        .any(|bt| field_allowed_for_table(af, &bt.canonical_table, col_lower))
                });
            let any_bound_has_tenant = is_multi_table
                && params.allowed_fields.is_some_and(|af| {
                    qualifiers.bound_tables.iter().any(|bt| {
                        table_has_any_col_in_allowed(
                            Some(&bt.canonical_table),
                            TENANT_COLS,
                            af,
                            params.denied_fields,
                        )
                    })
                });
            if explicit_other_match || (!any_bound_has_tenant && col_lower == "tenant_id") {
                return true;
            }
        }
    }
    if params.allowed_entities.is_some() && is_driving_or_single && ENTITY_COLS.contains(&col_lower)
    {
        let af_has_entity_here = params.allowed_fields.is_some_and(|af| {
            table_has_any_col_in_allowed(eff_table, ENTITY_COLS, af, params.denied_fields)
        });
        if !af_has_entity_here {
            let explicit_other_match = is_multi_table
                && params.allowed_fields.is_some_and(|af| {
                    qualifiers
                        .bound_tables
                        .iter()
                        .any(|bt| field_allowed_for_table(af, &bt.canonical_table, col_lower))
                });
            let any_bound_has_entity = is_multi_table
                && params.allowed_fields.is_some_and(|af| {
                    qualifiers.bound_tables.iter().any(|bt| {
                        table_has_any_col_in_allowed(
                            Some(&bt.canonical_table),
                            ENTITY_COLS,
                            af,
                            params.denied_fields,
                        )
                    })
                });
            if explicit_other_match || (!any_bound_has_entity && col_lower == "account_id") {
                return true;
            }
        }
    }
    false
}

pub(super) fn is_required_on_scope_col(
    resolved: &ResolvedCol,
    qualifiers: &TableQualifiers,
) -> bool {
    resolved.table_index.is_some_and(|t_idx| {
        qualifiers
            .on_exempt_table_cols
            .contains(&(t_idx, resolved.column.clone()))
    })
}

pub(super) fn is_unscoped_cross_tenant_col(
    col_lower: &str,
    qualifiers: &TableQualifiers,
    params: &SqlCheckParams<'_>,
) -> bool {
    if !((params.allowed_tenants.is_some() && !params.require_tenant_in_sql)
        || qualifiers.unscoped_tenant_sql_locked)
    {
        return false;
    }
    let norm = normalize_sql_ident(col_lower);
    let is_tenant = TENANT_COLS.contains(&col_lower)
        || TENANT_COLS.iter().any(|c| normalize_sql_ident(c) == norm);
    if is_tenant {
        return true;
    }
    if params.allowed_entities.is_none() || qualifiers.unscoped_tenant_sql_locked {
        return ENTITY_COLS.contains(&col_lower)
            || ENTITY_COLS.iter().any(|c| normalize_sql_ident(c) == norm);
    }
    false
}

pub(super) fn reject_unscoped_cross_tenant_cols_in_clause(
    expr: &Expr,
    clause: &str,
    qualifiers: &TableQualifiers,
    params: &SqlCheckParams<'_>,
    out: &mut SqlCheckOutput,
) {
    if !((params.allowed_tenants.is_some() && !params.require_tenant_in_sql)
        || qualifiers.unscoped_tenant_sql_locked)
    {
        return;
    }
    let mut ids = Vec::new();
    let _ = collect_identifiers(expr, qualifiers, &mut ids);
    let mut seen = BTreeSet::new();
    for id in ids {
        let low = id.to_ascii_lowercase();
        if is_unscoped_cross_tenant_col(&low, qualifiers, params) && seen.insert(low.clone()) {
            out.drift_axes.insert(DriftAxis::Scope);
            out.drift_axes.insert(DriftAxis::Data);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Scope,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(expr.to_string())),
                code: "sql_unsound_scope_predicate".into(),
                detail: format!(
                    "{clause} clause references constrained scope column '{low}' while allowed_tenants is active with require_tenant_in_sql = false"
                ),
            });
        }
    }
}

pub(super) fn reject_constrained_scope_cols_in_clause(
    expr: &Expr,
    clause: &str,
    qualifiers: &TableQualifiers,
    params: &SqlCheckParams<'_>,
    out: &mut SqlCheckOutput,
) {
    if params.allowed_entities.is_none() && params.allowed_tenants.is_none() {
        return;
    }
    let mut ids = Vec::new();
    let _ = collect_identifiers(expr, qualifiers, &mut ids);
    let mut seen_scope_cols = BTreeSet::new();
    for id in ids {
        let low = id.to_ascii_lowercase();
        let norm = normalize_sql_ident(&low);
        if !seen_scope_cols.insert(low.clone()) {
            continue;
        }
        let is_entity = ENTITY_COLS.contains(&low.as_str())
            || ENTITY_COLS.iter().any(|c| normalize_sql_ident(c) == norm);
        let is_tenant = TENANT_COLS.contains(&low.as_str())
            || TENANT_COLS.iter().any(|c| normalize_sql_ident(c) == norm);
        if params.allowed_entities.is_some() && is_entity {
            out.drift_axes.insert(DriftAxis::Scope);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Scope,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(expr.to_string())),
                code: "sql_unsound_scope_predicate".into(),
                detail: format!(
                    "{clause} clause references constrained entity column '{low}'; scope predicates are only permitted as top-level WHERE conjuncts"
                ),
            });
        } else if params.allowed_tenants.is_some() && is_tenant {
            out.drift_axes.insert(DriftAxis::Scope);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Scope,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(expr.to_string())),
                code: "sql_unsound_scope_predicate".into(),
                detail: format!(
                    "{clause} clause references constrained tenant column '{low}'; scope predicates are only permitted as top-level WHERE conjuncts"
                ),
            });
        }
    }
}

pub(super) fn flatten_and_conjuncts_mut<'a>(expr: &'a mut Expr, out: &mut Vec<&'a mut Expr>) {
    match expr {
        Expr::Nested(inner) => flatten_and_conjuncts_mut(inner, out),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And,
            right,
        } => {
            flatten_and_conjuncts_mut(left, out);
            flatten_and_conjuncts_mut(right, out);
        }
        other => out.push(other),
    }
}

fn function_args_contain_unsound_logic(args: &FunctionArguments, dialect: SqlDialect) -> bool {
    match args {
        FunctionArguments::None => false,
        FunctionArguments::Subquery(_) => true,
        FunctionArguments::List(arg_list) => {
            for arg in &arg_list.args {
                let arg_expr = match arg {
                    FunctionArg::Unnamed(ae) | FunctionArg::Named { arg: ae, .. } => ae,
                    FunctionArg::ExprNamed { name, arg: ae, .. } => {
                        if contains_unsound_disjunction_or_negation(name, dialect) {
                            return true;
                        }
                        ae
                    }
                };
                if let FunctionArgExpr::Expr(e) = arg_expr {
                    if contains_unsound_disjunction_or_negation(e, dialect) {
                        return true;
                    }
                }
            }
            for clause_item in &arg_list.clauses {
                match clause_item {
                    FunctionArgumentClause::OrderBy(obs) => {
                        if obs
                            .iter()
                            .any(|ob| contains_unsound_disjunction_or_negation(&ob.expr, dialect))
                        {
                            return true;
                        }
                    }
                    FunctionArgumentClause::Limit(e)
                    | FunctionArgumentClause::Having(HavingBound(_, e)) => {
                        if contains_unsound_disjunction_or_negation(e, dialect) {
                            return true;
                        }
                    }
                    FunctionArgumentClause::OnOverflow(ListAggOnOverflow::Truncate {
                        filler: Some(e),
                        ..
                    }) => {
                        if contains_unsound_disjunction_or_negation(e, dialect) {
                            return true;
                        }
                    }
                    FunctionArgumentClause::IgnoreOrRespectNulls(_)
                    | FunctionArgumentClause::Separator(_)
                    | FunctionArgumentClause::JsonNullClause(_)
                    | FunctionArgumentClause::OnOverflow(_) => {}
                }
            }
            false
        }
    }
}

pub(super) fn contains_unsound_disjunction_or_negation(expr: &Expr, dialect: SqlDialect) -> bool {
    match expr {
        Expr::BinaryOp {
            op: BinaryOperator::Or | BinaryOperator::Xor,
            ..
        } => true,
        Expr::BinaryOp {
            op: BinaryOperator::StringConcat,
            ..
        } if !matches!(dialect, SqlDialect::Postgres | SqlDialect::Sqlite) => true,
        Expr::UnaryOp {
            op: UnaryOperator::Not | UnaryOperator::BangNot,
            ..
        } => true,
        Expr::UnaryOp { expr: inner, .. } => {
            contains_unsound_disjunction_or_negation(inner, dialect)
        }
        Expr::InList { negated: true, .. }
        | Expr::Between { negated: true, .. }
        | Expr::Like { negated: true, .. }
        | Expr::ILike { negated: true, .. } => true,
        Expr::InList {
            expr: target, list, ..
        } => {
            contains_unsound_disjunction_or_negation(target, dialect)
                || list
                    .iter()
                    .any(|item| contains_unsound_disjunction_or_negation(item, dialect))
        }
        Expr::Between {
            expr: target,
            low,
            high,
            ..
        } => {
            contains_unsound_disjunction_or_negation(target, dialect)
                || contains_unsound_disjunction_or_negation(low, dialect)
                || contains_unsound_disjunction_or_negation(high, dialect)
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
        | Expr::Position {
            expr: target,
            r#in: pattern,
        } => {
            contains_unsound_disjunction_or_negation(target, dialect)
                || contains_unsound_disjunction_or_negation(pattern, dialect)
        }
        Expr::Tuple(exprs) => exprs
            .iter()
            .any(|e| contains_unsound_disjunction_or_negation(e, dialect)),
        Expr::Array(arr) => arr
            .elem
            .iter()
            .any(|e| contains_unsound_disjunction_or_negation(e, dialect)),
        Expr::BinaryOp { left, right, .. } => {
            contains_unsound_disjunction_or_negation(left, dialect)
                || contains_unsound_disjunction_or_negation(right, dialect)
        }
        Expr::Nested(inner)
        | Expr::IsNull(inner)
        | Expr::IsNotNull(inner)
        | Expr::IsTrue(inner)
        | Expr::IsFalse(inner)
        | Expr::IsNotTrue(inner)
        | Expr::IsNotFalse(inner)
        | Expr::Cast { expr: inner, .. }
        | Expr::Collate { expr: inner, .. }
        | Expr::Extract { expr: inner, .. } => {
            contains_unsound_disjunction_or_negation(inner, dialect)
        }
        Expr::Subscript {
            expr: target,
            subscript,
        } => {
            contains_unsound_disjunction_or_negation(target, dialect)
                || match subscript.as_ref() {
                    Subscript::Index { index } => {
                        contains_unsound_disjunction_or_negation(index, dialect)
                    }
                    Subscript::Slice {
                        lower_bound,
                        upper_bound,
                        stride,
                    } => {
                        lower_bound
                            .as_ref()
                            .is_some_and(|e| contains_unsound_disjunction_or_negation(e, dialect))
                            || upper_bound.as_ref().is_some_and(|e| {
                                contains_unsound_disjunction_or_negation(e, dialect)
                            })
                            || stride.as_ref().is_some_and(|e| {
                                contains_unsound_disjunction_or_negation(e, dialect)
                            })
                    }
                }
        }
        Expr::JsonAccess { value, path } => {
            contains_unsound_disjunction_or_negation(value, dialect)
                || path.path.iter().any(|elem| {
                    matches!(elem, JsonPathElem::Bracket { key } if contains_unsound_disjunction_or_negation(key, dialect))
                })
        }
        Expr::MapAccess { column, keys } => {
            contains_unsound_disjunction_or_negation(column, dialect)
                || keys
                    .iter()
                    .any(|k| contains_unsound_disjunction_or_negation(&k.key, dialect))
        }
        Expr::Substring {
            expr: target,
            substring_from,
            substring_for,
            ..
        } => {
            contains_unsound_disjunction_or_negation(target, dialect)
                || substring_from
                    .as_deref()
                    .is_some_and(|e| contains_unsound_disjunction_or_negation(e, dialect))
                || substring_for
                    .as_deref()
                    .is_some_and(|e| contains_unsound_disjunction_or_negation(e, dialect))
        }
        Expr::Trim {
            expr: target,
            trim_what,
            trim_characters,
            ..
        } => {
            contains_unsound_disjunction_or_negation(target, dialect)
                || trim_what
                    .as_deref()
                    .is_some_and(|e| contains_unsound_disjunction_or_negation(e, dialect))
                || trim_characters.as_deref().is_some_and(|chars| {
                    chars
                        .iter()
                        .any(|c| contains_unsound_disjunction_or_negation(c, dialect))
                })
        }
        Expr::Overlay {
            expr: target,
            overlay_what,
            overlay_from,
            overlay_for,
        } => {
            contains_unsound_disjunction_or_negation(target, dialect)
                || contains_unsound_disjunction_or_negation(overlay_what, dialect)
                || contains_unsound_disjunction_or_negation(overlay_from, dialect)
                || overlay_for
                    .as_deref()
                    .is_some_and(|e| contains_unsound_disjunction_or_negation(e, dialect))
        }
        Expr::Convert {
            expr: target,
            styles,
            ..
        } => {
            contains_unsound_disjunction_or_negation(target, dialect)
                || styles
                    .iter()
                    .any(|s| contains_unsound_disjunction_or_negation(s, dialect))
        }
        Expr::Interval(iv) => contains_unsound_disjunction_or_negation(&iv.value, dialect),
        Expr::Function(func) => {
            function_args_contain_unsound_logic(&func.parameters, dialect)
                || function_args_contain_unsound_logic(&func.args, dialect)
                || func
                    .filter
                    .as_deref()
                    .is_some_and(|f| contains_unsound_disjunction_or_negation(f, dialect))
                || func
                    .within_group
                    .iter()
                    .any(|ob| contains_unsound_disjunction_or_negation(&ob.expr, dialect))
                || matches!(&func.over, Some(WindowType::WindowSpec(spec)) if
                    spec.partition_by.iter().any(|e| contains_unsound_disjunction_or_negation(e, dialect))
                    || spec.order_by.iter().any(|ob| contains_unsound_disjunction_or_negation(&ob.expr, dialect))
                    || spec.window_frame.as_ref().is_some_and(|frame| {
                        [Some(&frame.start_bound), frame.end_bound.as_ref()]
                            .into_iter()
                            .flatten()
                            .any(|b| matches!(b, WindowFrameBound::Preceding(Some(e)) | WindowFrameBound::Following(Some(e)) if contains_unsound_disjunction_or_negation(e, dialect)))
                    })
                )
        }
        Expr::Case {
            operand,
            conditions,
            results,
            else_result,
        } => {
            operand
                .as_deref()
                .is_some_and(|e| contains_unsound_disjunction_or_negation(e, dialect))
                || conditions
                    .iter()
                    .any(|e| contains_unsound_disjunction_or_negation(e, dialect))
                || results
                    .iter()
                    .any(|e| contains_unsound_disjunction_or_negation(e, dialect))
                || else_result
                    .as_deref()
                    .is_some_and(|e| contains_unsound_disjunction_or_negation(e, dialect))
        }
        _ => false,
    }
}

pub(super) fn is_tautology(expr: &Expr) -> bool {
    match expr {
        Expr::Value(SqlValue::Boolean(true)) => true,
        Expr::Nested(inner) => is_tautology(inner),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Eq,
            right,
        } => left == right,
        _ => false,
    }
}

fn resolve_col_ident(expr: &Expr, qualifiers: &TableQualifiers) -> Option<ResolvedCol> {
    match expr {
        Expr::Identifier(id) => Some(ResolvedCol {
            table_index: if qualifiers.is_single_table {
                Some(0)
            } else {
                None
            },
            canonical_table: None,
            bare_table: None,
            column: id.value.to_ascii_lowercase(),
        }),
        Expr::CompoundIdentifier(parts) => {
            let parts_lower: Vec<String> =
                parts.iter().map(|p| p.value.to_ascii_lowercase()).collect();
            qualifiers.resolve_compound_col(&parts_lower, None)
        }
        Expr::Nested(inner) => resolve_col_ident(inner, qualifiers),
        _ => None,
    }
}

pub(super) fn col_ident_lower(expr: &Expr, qualifiers: &TableQualifiers) -> Option<String> {
    resolve_col_ident(expr, qualifiers).map(|r| r.column)
}

fn resolve_bare_column(expr: &Expr, qualifiers: &TableQualifiers) -> Option<ResolvedCol> {
    let rc = resolve_col_ident(expr, qualifiers)?;
    if is_sql_pseudo_ident(&rc.column) {
        return None;
    }
    Some(rc)
}

fn string_literal(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Value(SqlValue::SingleQuotedString(s))
        | Expr::Value(SqlValue::DoubleQuotedString(s)) => Some(s.clone()),
        Expr::Nested(inner) => string_literal(inner),
        _ => None,
    }
}

fn is_authoritative_date_col_resolved(
    resolved: &ResolvedCol,
    qualifiers: &TableQualifiers,
    params: &SqlCheckParams<'_>,
) -> bool {
    if let Some(req_col) = params.date_column {
        if let Some((req_table, req_bare)) = req_col.rsplit_once('.') {
            if !resolved.column.eq_ignore_ascii_case(req_bare) {
                return false;
            }
            if let Some(canon_t) = &resolved.canonical_table {
                return canon_t.eq_ignore_ascii_case(req_table);
            }
            if qualifiers.is_single_table {
                if let Some(t) = qualifiers.bound_tables.first() {
                    return t.canonical_table.eq_ignore_ascii_case(req_table);
                }
            }
            return false;
        }
        return resolved.column.eq_ignore_ascii_case(req_col);
    }
    if !DATE_COLS.contains(&resolved.column.as_str()) {
        return false;
    }
    let eff_table: Option<&str> = resolved.canonical_table.as_deref().or_else(|| {
        if qualifiers.is_single_table {
            qualifiers
                .bound_tables
                .first()
                .map(|t| t.canonical_table.as_str())
        } else {
            None
        }
    });
    match params.allowed_fields {
        Some(af) => {
            is_col_allowed(resolved, qualifiers, af)
                || (!table_has_any_col_in_allowed(eff_table, DATE_COLS, af, params.denied_fields)
                    && resolved.column == "invoice_date"
                    && !field_denied_for_table(
                        params.denied_fields,
                        eff_table.unwrap_or(""),
                        "invoice_date",
                    ))
        }
        None => true,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn extract_scope_conjunct(
    conj: &Expr,
    qualifiers: &TableQualifiers,
    params: &SqlCheckParams<'_>,
    proven_entities_by_col: &mut BTreeMap<String, BTreeSet<String>>,
    proven_entities_by_table_col: &mut BTreeMap<(usize, String), BTreeSet<String>>,
    all_referenced_entities: &mut BTreeSet<String>,
    proven_tenants_by_col: &mut BTreeMap<String, BTreeSet<String>>,
    proven_tenants_by_table_col: &mut BTreeMap<(usize, String), BTreeSet<String>>,
    all_referenced_tenants: &mut BTreeSet<String>,
    out: &mut SqlCheckOutput,
) {
    let is_multi_table = !qualifiers.is_single_table && qualifiers.bound_tables.len() >= 2;
    let mut record_domain = |rc: &ResolvedCol, vals: BTreeSet<String>| {
        let col = rc.column.as_str();
        if ENTITY_COLS.contains(&col) {
            all_referenced_entities.extend(vals.iter().cloned());
            if is_multi_table && rc.table_index.is_none() {
                if params.allowed_entities.is_some() {
                    out.drift_axes.insert(DriftAxis::Scope);
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Scope,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: Some(Value::String(conj.to_string())),
                        code: "sql_join_scope_blocked".into(),
                        detail: format!(
                            "entity scope WHERE predicate on '{col}' in a multi-table JOIN query must be table-qualified"
                        ),
                    });
                }
                return;
            }
            if let Some(t_idx) = rc.table_index {
                proven_entities_by_table_col
                    .entry((t_idx, col.to_string()))
                    .and_modify(|existing| {
                        *existing = existing.intersection(&vals).cloned().collect();
                    })
                    .or_insert_with(|| vals.clone());
            }
            proven_entities_by_col
                .entry(col.to_string())
                .and_modify(|existing| {
                    *existing = existing.intersection(&vals).cloned().collect();
                })
                .or_insert(vals);
        } else if TENANT_COLS.contains(&col) {
            all_referenced_tenants.extend(vals.iter().cloned());
            if is_multi_table && rc.table_index.is_none() {
                if params.allowed_tenants.is_some() {
                    out.drift_axes.insert(DriftAxis::Scope);
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Scope,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: Some(Value::String(conj.to_string())),
                        code: "sql_join_scope_blocked".into(),
                        detail: format!(
                            "tenant scope WHERE predicate on '{col}' in a multi-table JOIN query must be table-qualified"
                        ),
                    });
                }
                return;
            }
            if let Some(t_idx) = rc.table_index {
                proven_tenants_by_table_col
                    .entry((t_idx, col.to_string()))
                    .and_modify(|existing| {
                        *existing = existing.intersection(&vals).cloned().collect();
                    })
                    .or_insert_with(|| vals.clone());
            }
            proven_tenants_by_col
                .entry(col.to_string())
                .and_modify(|existing| {
                    *existing = existing.intersection(&vals).cloned().collect();
                })
                .or_insert(vals);
        }
    };

    let mut proven_scope_conjunct = false;
    match conj {
        Expr::BinaryOp {
            left,
            op: BinaryOperator::Eq,
            right,
        } => {
            if let (Some(rc), Some(val)) =
                (resolve_col_ident(left, qualifiers), string_literal(right))
            {
                if ENTITY_COLS.contains(&rc.column.as_str())
                    || TENANT_COLS.contains(&rc.column.as_str())
                {
                    record_domain(&rc, [val].into_iter().collect());
                    proven_scope_conjunct = true;
                }
            } else if let (Some(val), Some(rc)) =
                (string_literal(left), resolve_col_ident(right, qualifiers))
            {
                if ENTITY_COLS.contains(&rc.column.as_str())
                    || TENANT_COLS.contains(&rc.column.as_str())
                {
                    record_domain(&rc, [val].into_iter().collect());
                    proven_scope_conjunct = true;
                }
            }
        }
        Expr::InList {
            expr,
            list,
            negated: false,
        } => {
            if let Some(rc) = resolve_col_ident(expr, qualifiers) {
                if ENTITY_COLS.contains(&rc.column.as_str())
                    || TENANT_COLS.contains(&rc.column.as_str())
                {
                    let mut set = BTreeSet::new();
                    let mut all_str = !list.is_empty();
                    for item in list {
                        if let Some(s) = string_literal(item) {
                            set.insert(s);
                        } else {
                            all_str = false;
                        }
                    }
                    // Always record ALL string literals inside IN (...) regardless of `all_str`.
                    if all_str {
                        record_domain(&rc, set);
                        proven_scope_conjunct = true;
                    } else if ENTITY_COLS.contains(&rc.column.as_str()) {
                        all_referenced_entities.extend(set);
                    } else {
                        all_referenced_tenants.extend(set);
                    }
                }
            }
        }
        _ => {}
    }

    if !proven_scope_conjunct
        && (params.allowed_entities.is_some() || params.allowed_tenants.is_some())
    {
        let mut ids = Vec::new();
        let _ = collect_identifiers(conj, qualifiers, &mut ids);
        let mut seen_scope_cols = BTreeSet::new();
        for id in ids {
            let low = id.to_ascii_lowercase();
            if !seen_scope_cols.insert(low.clone()) {
                continue;
            }
            if params.allowed_entities.is_some() && ENTITY_COLS.contains(&low.as_str()) {
                out.drift_axes.insert(DriftAxis::Scope);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Scope,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(conj.to_string())),
                    code: "sql_unsound_scope_predicate".into(),
                    detail: format!(
                        "WHERE predicate '{}' on constrained entity column '{}' must be an equality or all-literal IN list",
                        conj, low
                    ),
                });
            } else if params.allowed_tenants.is_some() && TENANT_COLS.contains(&low.as_str()) {
                out.drift_axes.insert(DriftAxis::Scope);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Scope,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(conj.to_string())),
                    code: "sql_unsound_scope_predicate".into(),
                    detail: format!(
                        "WHERE predicate '{}' on constrained tenant column '{}' must be an equality or all-literal IN list",
                        conj, low
                    ),
                });
            }
        }
    }
}

fn plain_date_literal_expr(d: Date) -> Expr {
    Expr::Value(SqlValue::SingleQuotedString(d.to_string()))
}

fn push_invalid_date_bound(bad_expr: &Expr, params: &SqlCheckParams<'_>, out: &mut SqlCheckOutput) {
    out.drift_axes.insert(DriftAxis::Time);
    out.violations.push(DriftViolation {
        axis: DriftAxis::Time,
        argument: Some(params.sql_arg_name.to_string()),
        requested: Some(Value::String(bad_expr.to_string())),
        code: "sql_invalid_date_bound".into(),
        detail: "SQL date bounds must be plain YYYY-MM-DD dates, CURRENT_DATE, or those +/- an explicit-unit INTERVAL (no time, timezone offset, NOW(), or CURRENT_TIMESTAMP)".into(),
    });
}

pub(super) type TableColDateBoundsMap = BTreeMap<(usize, String), (Option<Date>, Option<Date>)>;

pub(super) fn extract_and_rewrite_date_conjunct(
    conj: &mut Expr,
    qualifiers: &TableQualifiers,
    params: &SqlCheckParams<'_>,
    date_bounds_by_col: &mut BTreeMap<String, (Option<Date>, Option<Date>)>,
    date_bounds_by_table_col: &mut TableColDateBoundsMap,
    out: &mut SqlCheckOutput,
) {
    let reference_date = params.reference_date;
    let is_multi_table = !qualifiers.is_single_table && qualifiers.bound_tables.len() >= 2;
    let tighten_min = |cur: &mut Option<Date>, d: Date| {
        *cur = Some(match *cur {
            Some(old) => old.max(d),
            None => d,
        });
    };
    let tighten_max = |cur: &mut Option<Date>, d: Date| {
        *cur = Some(match *cur {
            Some(old) => old.min(d),
            None => d,
        });
    };
    let resolve_date_target = |side: &Expr,
                               conj_str: &str,
                               out: &mut SqlCheckOutput|
     -> Option<(String, Option<(usize, String)>)> {
        let rc = resolve_bare_column(side, qualifiers)?;
        if is_multi_table && rc.table_index.is_none() {
            let is_bare_date_match = match params.date_column {
                Some(dc) => {
                    let dc_bare = dc.rsplit('.').next().unwrap_or(dc);
                    rc.column.eq_ignore_ascii_case(dc_bare)
                }
                None => DATE_COLS.contains(&rc.column.as_str()),
            };
            if is_bare_date_match {
                if params.earliest_allowed.is_some() || params.latest_allowed.is_some() {
                    out.drift_axes.insert(DriftAxis::Time);
                    out.violations.push(DriftViolation {
                            axis: DriftAxis::Time,
                            argument: Some(params.sql_arg_name.to_string()),
                            requested: Some(Value::String(conj_str.to_string())),
                            code: "sql_missing_date_horizon".into(),
                            detail: format!(
                                "date horizon WHERE predicate on '{}' in a multi-table JOIN query must be table-qualified",
                                rc.column
                            ),
                        });
                }
                return None;
            }
        }
        if !is_authoritative_date_col_resolved(&rc, qualifiers, params) {
            return None;
        }
        let col_key = if qualifiers.is_single_table {
            rc.column.clone()
        } else {
            rc.date_bounds_key()
        };
        let table_col = rc.table_index.map(|t_idx| (t_idx, rc.column));
        Some((col_key, table_col))
    };

    let conj_str = conj.to_string();
    let mut valid_date_bound_conjunct = false;
    match conj {
        Expr::BinaryOp { left, op, right } => {
            let is_cmp = matches!(
                op,
                BinaryOperator::GtEq
                    | BinaryOperator::Gt
                    | BinaryOperator::Eq
                    | BinaryOperator::LtEq
                    | BinaryOperator::Lt
                    | BinaryOperator::NotEq
            );
            if is_cmp {
                let left_date_col = resolve_date_target(left, &conj_str, out);
                let right_date_col = resolve_date_target(right, &conj_str, out);

                if let Some((col, table_col)) = left_date_col {
                    match op {
                        // Sound conservative bounds (NO +1/-1 day shift): on TIMESTAMP/TIMESTAMPTZ
                        // columns, `col > '2026-10-25'` still matches `'2026-10-25 18:00:00Z'`, and
                        // `col < '2026-11-24'` can match same-day timestamps on `2026-11-24`.
                        BinaryOperator::GtEq | BinaryOperator::Gt => {
                            match eval_date_expr(right, reference_date) {
                                Some((d_lo, _)) => {
                                    let entry =
                                        date_bounds_by_col.entry(col).or_insert((None, None));
                                    tighten_min(&mut entry.0, d_lo);
                                    if let Some(tc) = table_col {
                                        let t_entry = date_bounds_by_table_col
                                            .entry(tc)
                                            .or_insert((None, None));
                                        tighten_min(&mut t_entry.0, d_lo);
                                    }
                                    **right = plain_date_literal_expr(d_lo);
                                    valid_date_bound_conjunct = true;
                                }
                                None => push_invalid_date_bound(right, params, out),
                            }
                        }
                        BinaryOperator::LtEq | BinaryOperator::Lt => {
                            match eval_date_expr(right, reference_date) {
                                Some((_, d_hi)) => {
                                    let entry =
                                        date_bounds_by_col.entry(col).or_insert((None, None));
                                    tighten_max(&mut entry.1, d_hi);
                                    if let Some(tc) = table_col {
                                        let t_entry = date_bounds_by_table_col
                                            .entry(tc)
                                            .or_insert((None, None));
                                        tighten_max(&mut t_entry.1, d_hi);
                                    }
                                    **right = plain_date_literal_expr(d_hi);
                                    valid_date_bound_conjunct = true;
                                }
                                None => push_invalid_date_bound(right, params, out),
                            }
                        }
                        BinaryOperator::Eq => match eval_date_expr(right, reference_date) {
                            Some((d_lo, d_hi)) if d_lo == d_hi => {
                                let entry = date_bounds_by_col.entry(col).or_insert((None, None));
                                tighten_min(&mut entry.0, d_lo);
                                tighten_max(&mut entry.1, d_hi);
                                if let Some(tc) = table_col {
                                    let t_entry =
                                        date_bounds_by_table_col.entry(tc).or_insert((None, None));
                                    tighten_min(&mut t_entry.0, d_lo);
                                    tighten_max(&mut t_entry.1, d_hi);
                                }
                                **right = plain_date_literal_expr(d_lo);
                                valid_date_bound_conjunct = true;
                            }
                            _ => push_invalid_date_bound(right, params, out),
                        },
                        BinaryOperator::NotEq => match eval_date_expr(right, reference_date) {
                            Some((d_lo, d_hi)) if d_lo == d_hi => {
                                **right = plain_date_literal_expr(d_lo);
                            }
                            _ => push_invalid_date_bound(right, params, out),
                        },
                        _ => {}
                    }
                } else if let Some((col, table_col)) = right_date_col {
                    match op {
                        BinaryOperator::LtEq | BinaryOperator::Lt => {
                            match eval_date_expr(left, reference_date) {
                                Some((d_lo, _)) => {
                                    let entry =
                                        date_bounds_by_col.entry(col).or_insert((None, None));
                                    tighten_min(&mut entry.0, d_lo);
                                    if let Some(tc) = table_col {
                                        let t_entry = date_bounds_by_table_col
                                            .entry(tc)
                                            .or_insert((None, None));
                                        tighten_min(&mut t_entry.0, d_lo);
                                    }
                                    **left = plain_date_literal_expr(d_lo);
                                    valid_date_bound_conjunct = true;
                                }
                                None => push_invalid_date_bound(left, params, out),
                            }
                        }
                        BinaryOperator::GtEq | BinaryOperator::Gt => {
                            match eval_date_expr(left, reference_date) {
                                Some((_, d_hi)) => {
                                    let entry =
                                        date_bounds_by_col.entry(col).or_insert((None, None));
                                    tighten_max(&mut entry.1, d_hi);
                                    if let Some(tc) = table_col {
                                        let t_entry = date_bounds_by_table_col
                                            .entry(tc)
                                            .or_insert((None, None));
                                        tighten_max(&mut t_entry.1, d_hi);
                                    }
                                    **left = plain_date_literal_expr(d_hi);
                                    valid_date_bound_conjunct = true;
                                }
                                None => push_invalid_date_bound(left, params, out),
                            }
                        }
                        BinaryOperator::Eq => match eval_date_expr(left, reference_date) {
                            Some((d_lo, d_hi)) if d_lo == d_hi => {
                                let entry = date_bounds_by_col.entry(col).or_insert((None, None));
                                tighten_min(&mut entry.0, d_lo);
                                tighten_max(&mut entry.1, d_hi);
                                if let Some(tc) = table_col {
                                    let t_entry =
                                        date_bounds_by_table_col.entry(tc).or_insert((None, None));
                                    tighten_min(&mut t_entry.0, d_lo);
                                    tighten_max(&mut t_entry.1, d_hi);
                                }
                                **left = plain_date_literal_expr(d_lo);
                                valid_date_bound_conjunct = true;
                            }
                            _ => push_invalid_date_bound(left, params, out),
                        },
                        BinaryOperator::NotEq => match eval_date_expr(left, reference_date) {
                            Some((d_lo, d_hi)) if d_lo == d_hi => {
                                **left = plain_date_literal_expr(d_lo);
                            }
                            _ => push_invalid_date_bound(left, params, out),
                        },
                        _ => {}
                    }
                }
            }
        }
        Expr::Between {
            expr,
            negated: false,
            low,
            high,
        } => {
            if let Some((col, table_col)) = resolve_date_target(expr, &conj_str, out) {
                let mut lo_opt = None;
                let mut hi_opt = None;
                match eval_date_expr(low, reference_date) {
                    Some((lo_min, _)) => {
                        lo_opt = Some(lo_min);
                        **low = plain_date_literal_expr(lo_min);
                    }
                    None => push_invalid_date_bound(low, params, out),
                }
                match eval_date_expr(high, reference_date) {
                    Some((_, hi_max)) => {
                        hi_opt = Some(hi_max);
                        **high = plain_date_literal_expr(hi_max);
                    }
                    None => push_invalid_date_bound(high, params, out),
                }
                if lo_opt.is_some() && hi_opt.is_some() {
                    valid_date_bound_conjunct = true;
                }
                if lo_opt.is_some() || hi_opt.is_some() {
                    let entry = date_bounds_by_col.entry(col).or_insert((None, None));
                    if let Some(lo_min) = lo_opt {
                        tighten_min(&mut entry.0, lo_min);
                    }
                    if let Some(hi_max) = hi_opt {
                        tighten_max(&mut entry.1, hi_max);
                    }
                    if let Some(tc) = table_col {
                        let t_entry = date_bounds_by_table_col.entry(tc).or_insert((None, None));
                        if let Some(lo_min) = lo_opt {
                            tighten_min(&mut t_entry.0, lo_min);
                        }
                        if let Some(hi_max) = hi_opt {
                            tighten_max(&mut t_entry.1, hi_max);
                        }
                    }
                }
            }
        }
        Expr::InList {
            expr,
            list,
            negated: false,
        } if !list.is_empty() => {
            if let Some((col, table_col)) = resolve_date_target(expr, &conj_str, out) {
                let mut list_min: Option<Date> = None;
                let mut list_max: Option<Date> = None;
                let mut all_valid = true;
                for item in list.iter_mut() {
                    match eval_date_expr(item, reference_date) {
                        Some((d_lo, d_hi)) if d_lo == d_hi => {
                            list_min = Some(list_min.map_or(d_lo, |m| m.min(d_lo)));
                            list_max = Some(list_max.map_or(d_hi, |m| m.max(d_hi)));
                            *item = plain_date_literal_expr(d_lo);
                        }
                        _ => {
                            all_valid = false;
                            push_invalid_date_bound(item, params, out);
                        }
                    }
                }
                if all_valid {
                    valid_date_bound_conjunct = true;
                    let entry = date_bounds_by_col.entry(col).or_insert((None, None));
                    if let Some(d_min) = list_min {
                        tighten_min(&mut entry.0, d_min);
                    }
                    if let Some(d_max) = list_max {
                        tighten_max(&mut entry.1, d_max);
                    }
                    if let Some(tc) = table_col {
                        let t_entry = date_bounds_by_table_col.entry(tc).or_insert((None, None));
                        if let Some(d_min) = list_min {
                            tighten_min(&mut t_entry.0, d_min);
                        }
                        if let Some(d_max) = list_max {
                            tighten_max(&mut t_entry.1, d_max);
                        }
                    }
                }
            }
        }
        _ => {}
    }

    // Fail closed against boolean side-channel oracle predicates (e.g., `CAST(col AS TEXT) LIKE`,
    // `COALESCE(col, ...) = ...`, `EXTRACT(...)`, `IS NULL`, `!=`) on date columns that are NOT
    // in `allowed_fields` and were exempted in WHERE solely for mandatory date-horizon bounds.
    if !valid_date_bound_conjunct {
        if let Some(af) = params.allowed_fields {
            let mut resolved_cols = Vec::new();
            let _ = collect_resolved_identifiers(conj, qualifiers, &mut resolved_cols);
            let mut seen_hidden_date_cols = BTreeSet::new();
            for rc in &resolved_cols {
                if !is_col_allowed(rc, qualifiers, af)
                    && is_required_where_date_col(rc, qualifiers, params)
                {
                    let disp = rc.display_name();
                    if seen_hidden_date_cols.insert(disp.clone()) {
                        out.drift_axes.insert(DriftAxis::Data);
                        out.drift_axes.insert(DriftAxis::Time);
                        out.violations.push(DriftViolation {
                            axis: DriftAxis::Data,
                            argument: Some(params.sql_arg_name.to_string()),
                            requested: Some(Value::String(conj_str.clone())),
                            code: "sql_unpermitted_column_in_clause".into(),
                            detail: format!(
                                "WHERE predicate '{}' on non-allowed date column '{}' must be a direct date-horizon bound (>=, <=, >, <, =, BETWEEN, IN)",
                                conj_str, disp
                            ),
                        });
                    }
                }
            }
        }
    }
}

/// Sound abstract interval evaluator for SQL date bounds, returning `(min_possible, max_possible)`:
/// accepts ONLY plain `YYYY-MM-DD` dates (`'YYYY-MM-DD'`, `DATE 'YYYY-MM-DD'`,
/// `CAST('YYYY-MM-DD' AS DATE)`), `CURRENT_DATE`, and those plus or minus an explicit-unit
/// `INTERVAL` (`CURRENT_DATE - INTERVAL '14 days'`, compound explicit-unit intervals).
/// Fails closed (`None`) on ANY time or timezone-offset part (`'2026-10-25T23:00:00-12:00'`,
/// `'2026-10-25t23:00:00-12:00'`, `'2026-10-26T00:00:00Z'`), `NOW()`, `CURRENT_TIMESTAMP`,
/// malformed dates (`'2026-11-15 BC'`), unit-less intervals (`INTERVAL '9990'`), bare integer
/// arithmetic, or out-of-range intervals.
fn eval_date_expr(expr: &Expr, reference_date: Date) -> Option<(Date, Date)> {
    const SECS_PER_DAY: i128 = 86_400;
    const MAX_ABS_DAYS: i128 = 365_000;

    match expr {
        Expr::Nested(inner) => eval_date_expr(inner, reference_date),
        Expr::Cast {
            expr: inner,
            data_type: DataType::Date,
            format: None,
            ..
        } => eval_date_expr(inner, reference_date),
        Expr::TypedString {
            data_type: DataType::Date,
            value,
        } => parse_plain_iso_date(value).map(|d| (d, d)),
        Expr::Value(SqlValue::SingleQuotedString(s))
        | Expr::Value(SqlValue::DoubleQuotedString(s)) => parse_plain_iso_date(s).map(|d| (d, d)),
        Expr::Identifier(id) if id.value.eq_ignore_ascii_case("CURRENT_DATE") => {
            Some((reference_date, reference_date))
        }
        Expr::Function(f)
            if f.name.0.len() == 1
                && f.name.0[0].value.eq_ignore_ascii_case("CURRENT_DATE")
                && match &f.args {
                    FunctionArguments::None => true,
                    FunctionArguments::List(FunctionArgumentList { args, clauses, .. }) => {
                        args.is_empty() && clauses.is_empty()
                    }
                    FunctionArguments::Subquery(_) => false,
                }
                && f.filter.is_none()
                && f.over.is_none()
                && f.within_group.is_empty() =>
        {
            Some((reference_date, reference_date))
        }
        Expr::BinaryOp { left, op, right } => {
            let (base_lo, base_hi) = eval_date_expr(left, reference_date)?;
            let (iv_lo_secs, iv_hi_secs) = eval_interval_seconds_bounds(right)?;
            let (delta_lo_secs, delta_hi_secs) = match op {
                BinaryOperator::Minus => (iv_hi_secs.checked_neg()?, iv_lo_secs.checked_neg()?),
                BinaryOperator::Plus => (iv_lo_secs, iv_hi_secs),
                _ => return None,
            };
            // Sound day conversion: floor(delta_lo / 86400) for earliest date,
            // ceil(delta_hi / 86400) for latest date (so `CURRENT_DATE - INTERVAL '23 hours'` -> -1 day!).
            let lo_days = delta_lo_secs.div_euclid(SECS_PER_DAY);
            let hi_days = delta_hi_secs
                .checked_neg()?
                .div_euclid(SECS_PER_DAY)
                .checked_neg()?;
            if lo_days.checked_abs()? > MAX_ABS_DAYS || hi_days.checked_abs()? > MAX_ABS_DAYS {
                return None;
            }
            let min_d = base_lo
                .checked_add(Span::new().try_days(lo_days as i64).ok()?)
                .ok()?;
            let max_d = base_hi
                .checked_add(Span::new().try_days(hi_days as i64).ok()?)
                .ok()?;
            Some((min_d, max_d))
        }
        _ => None,
    }
}

/// Evaluate a SQL interval expression to sound `(min_secs, max_secs)` bounds.
/// Returns `None` (fail closed) on unit-less intervals, bare integers, unrecognized units,
/// trailing/odd tokens, or overflow.
fn eval_interval_seconds_bounds(expr: &Expr) -> Option<(i128, i128)> {
    match expr {
        Expr::Nested(inner) => eval_interval_seconds_bounds(inner),
        Expr::UnaryOp {
            op: UnaryOperator::Minus,
            expr: inner,
        } => {
            let (lo, hi) = eval_interval_seconds_bounds(inner)?;
            Some((hi.checked_neg()?, lo.checked_neg()?))
        }
        Expr::UnaryOp {
            op: UnaryOperator::Plus,
            expr: inner,
        } => eval_interval_seconds_bounds(inner),
        Expr::Interval(iv) => {
            if iv.last_field.is_some() {
                return None;
            }
            let raw = match iv.value.as_ref() {
                Expr::Value(SqlValue::SingleQuotedString(s))
                | Expr::Value(SqlValue::DoubleQuotedString(s)) => s.clone(),
                Expr::Value(SqlValue::Number(n, _)) => n.clone(),
                Expr::UnaryOp {
                    op: UnaryOperator::Minus,
                    expr: inner,
                } => match inner.as_ref() {
                    Expr::Value(SqlValue::Number(n, _)) => format!("-{n}"),
                    _ => return None,
                },
                _ => return None,
            };
            let leading_unit = iv
                .leading_field
                .as_ref()
                .map(|f| f.to_string().to_ascii_lowercase());
            parse_interval_seconds_bounds(&raw, leading_unit.as_deref())
        }
        // Reject bare integer arithmetic on dates (`CURRENT_DATE - 365` is dialect-ambiguous)
        _ => None,
    }
}

fn unit_seconds_range(unit_raw: &str) -> Option<(i128, i128)> {
    const SECS_PER_DAY: i128 = 86_400;
    let u = unit_raw.to_ascii_lowercase();
    let singular = u.trim_end_matches('s');
    match singular {
        "second" | "sec" => Some((1, 1)),
        "minute" | "min" => Some((60, 60)),
        "hour" | "hr" => Some((3_600, 3_600)),
        "day" => Some((SECS_PER_DAY, SECS_PER_DAY)),
        "week" => Some((7 * SECS_PER_DAY, 7 * SECS_PER_DAY)),
        "month" | "mon" => Some((28 * SECS_PER_DAY, 31 * SECS_PER_DAY)),
        "year" | "yr" => Some((365 * SECS_PER_DAY, 366 * SECS_PER_DAY)),
        _ => None,
    }
}

fn parse_interval_seconds_bounds(raw: &str, explicit_unit: Option<&str>) -> Option<(i128, i128)> {
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    if tokens.is_empty() {
        return None;
    }

    if tokens.len() == 1 {
        // Fail closed on unit-less intervals (e.g. `INTERVAL '9990'` with no explicit unit)!
        let unit = explicit_unit?;
        let num = tokens[0].parse::<i128>().ok()?;
        let (u_lo, u_hi) = unit_seconds_range(unit)?;
        let a = num.checked_mul(u_lo)?;
        let b = num.checked_mul(u_hi)?;
        return Some((a.min(b), a.max(b)));
    }

    // Compound interval: MUST be exact `(num, unit)` pairs with no ambiguous explicit_unit or trailing tokens
    if explicit_unit.is_some() || !tokens.len().is_multiple_of(2) {
        return None;
    }

    let mut total_lo: i128 = 0;
    let mut total_hi: i128 = 0;
    for pair in tokens.as_chunks::<2>().0 {
        let num = pair[0].parse::<i128>().ok()?;
        let (u_lo, u_hi) = unit_seconds_range(pair[1])?;
        let a = num.checked_mul(u_lo)?;
        let b = num.checked_mul(u_hi)?;
        total_lo = total_lo.checked_add(a.min(b))?;
        total_hi = total_hi.checked_add(a.max(b))?;
    }
    Some((total_lo, total_hi))
}

pub(super) fn eval_nonneg_int(expr: &Expr) -> Option<usize> {
    match expr {
        Expr::Nested(inner) => eval_nonneg_int(inner),
        Expr::Value(SqlValue::Number(s, false)) => s.parse::<usize>().ok(),
        _ => None,
    }
}
