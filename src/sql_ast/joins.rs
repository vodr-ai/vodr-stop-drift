use super::{
    check_expr_for_subqueries_and_denied_cols, field_allowed_for_table,
    table_has_any_col_in_allowed, validate_from_table_factor, BoundTable, SqlCheckOutput,
    SqlCheckParams, TableQualifiers, ENTITY_COLS, MAX_SQL_JOINS, TENANT_COLS,
};
use crate::enforce::DriftViolation;
use crate::policy::{AllowedJoin, DriftAxis, SqlJoinType};
use serde_json::{json, Value};
use sqlparser::ast::{
    BinaryOperator, Distinct, Expr, FunctionArg, FunctionArgExpr, FunctionArgumentClause,
    FunctionArguments, GroupByExpr, HavingBound, Ident, JoinConstraint, JoinOperator, JsonPathElem,
    ListAggOnOverflow, NamedWindowExpr, ObjectName, Query, SelectItem, SetExpr, Subscript,
    TableFactor, TableWithJoins, WindowFrameBound, WindowSpec, WindowType,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone)]
pub(super) struct VerifiedJoinEdge {
    left_table_idx: usize,
    right_table_idx: usize,
    join_kind: SqlJoinType,
    on_equalities: Vec<(String, String)>,
}

fn strip_table_qualifiers_in_window_spec(
    spec: &mut WindowSpec,
    qualifiers: &TableQualifiers,
) -> bool {
    let mut ok = true;
    for e in &mut spec.partition_by {
        ok &= strip_table_qualifiers_in_expr(e, qualifiers);
    }
    for ob in &mut spec.order_by {
        ok &= strip_table_qualifiers_in_expr(&mut ob.expr, qualifiers);
    }
    if let Some(frame) = &mut spec.window_frame {
        if let WindowFrameBound::Preceding(Some(e)) | WindowFrameBound::Following(Some(e)) =
            &mut frame.start_bound
        {
            ok &= strip_table_qualifiers_in_expr(e, qualifiers);
        }
        if let Some(WindowFrameBound::Preceding(Some(e)) | WindowFrameBound::Following(Some(e))) =
            &mut frame.end_bound
        {
            ok &= strip_table_qualifiers_in_expr(e, qualifiers);
        }
    }
    ok
}

fn canonicalize_qualified_wildcard_object(
    obj: &mut ObjectName,
    qualifiers: &TableQualifiers,
) -> bool {
    let parts_lower: Vec<String> = obj.0.iter().map(|p| p.value.to_ascii_lowercase()).collect();
    if parts_lower.is_empty() {
        return false;
    }
    if qualifiers.is_single_table {
        if let Some(alias) = &qualifiers.alias {
            return parts_lower.len() == 1 && parts_lower[0] == *alias;
        }
        if !qualifiers.table_parts.is_empty() && parts_lower == qualifiers.table_parts {
            return true;
        }
        if qualifiers.table_parts.len() > 1 && parts_lower.len() == 1 {
            return qualifiers
                .table_parts
                .last()
                .is_some_and(|bare| parts_lower[0] == *bare);
        }
        return false;
    }
    if qualifiers.alias_collision_detail.is_some() || qualifiers.bound_tables.is_empty() {
        return false;
    }
    let mut matched: Option<&BoundTable> = None;
    for t in &qualifiers.bound_tables {
        let is_match = if let Some(alias) = &t.alias {
            parts_lower.len() == 1 && parts_lower[0] == *alias
        } else if !t.table_parts.is_empty() && parts_lower == t.table_parts {
            true
        } else {
            t.table_parts.len() > 1 && parts_lower.len() == 1 && parts_lower[0] == t.bare_table
        };
        if is_match {
            if matched.is_some() {
                return false;
            }
            matched = Some(t);
        }
    }
    let Some(bound) = matched else {
        return false;
    };
    if qualifiers.can_canonicalize_join_aliases_to_table_names {
        obj.0 = vec![Ident::new(bound.canonical_table.clone())];
    } else if let Some(alias_ident) = &bound.alias_ident {
        obj.0 = vec![alias_ident.clone()];
    } else {
        obj.0 = bound.table_idents.clone();
    }
    true
}

fn strip_table_qualifiers_in_function_args(
    args: &mut FunctionArguments,
    qualifiers: &TableQualifiers,
) -> bool {
    match args {
        FunctionArguments::None => true,
        FunctionArguments::Subquery(_) => false,
        FunctionArguments::List(arg_list) => {
            let mut ok = true;
            for arg in &mut arg_list.args {
                let arg_expr = match arg {
                    FunctionArg::Unnamed(ae) | FunctionArg::Named { arg: ae, .. } => ae,
                    FunctionArg::ExprNamed { name, arg: ae, .. } => {
                        ok &= strip_table_qualifiers_in_expr(name, qualifiers);
                        ae
                    }
                };
                match arg_expr {
                    FunctionArgExpr::Expr(e) => {
                        ok &= strip_table_qualifiers_in_expr(e, qualifiers);
                    }
                    FunctionArgExpr::QualifiedWildcard(obj) => {
                        ok &= canonicalize_qualified_wildcard_object(obj, qualifiers);
                    }
                    FunctionArgExpr::Wildcard => {}
                }
            }
            for clause_item in &mut arg_list.clauses {
                match clause_item {
                    FunctionArgumentClause::OrderBy(obs) => {
                        for ob in obs {
                            ok &= strip_table_qualifiers_in_expr(&mut ob.expr, qualifiers);
                        }
                    }
                    FunctionArgumentClause::Limit(e) => {
                        ok &= strip_table_qualifiers_in_expr(e, qualifiers);
                    }
                    FunctionArgumentClause::Having(HavingBound(_, e)) => {
                        ok &= strip_table_qualifiers_in_expr(e, qualifiers);
                    }
                    FunctionArgumentClause::OnOverflow(ListAggOnOverflow::Truncate {
                        filler: Some(e),
                        ..
                    }) => {
                        ok &= strip_table_qualifiers_in_expr(e, qualifiers);
                    }
                    FunctionArgumentClause::IgnoreOrRespectNulls(_)
                    | FunctionArgumentClause::Separator(_)
                    | FunctionArgumentClause::JsonNullClause(_)
                    | FunctionArgumentClause::OnOverflow(_) => {}
                }
            }
            ok
        }
    }
}

fn strip_table_qualifiers_in_expr(expr: &mut Expr, qualifiers: &TableQualifiers) -> bool {
    match expr {
        Expr::Identifier(_) | Expr::Value(_) | Expr::TypedString { .. } => true,
        Expr::CompoundIdentifier(parts) => {
            let parts_lower: Vec<String> =
                parts.iter().map(|p| p.value.to_ascii_lowercase()).collect();
            if qualifiers.is_single_table {
                if let Some(col_lower) = qualifiers.strip_single_table_col(&parts_lower) {
                    if qualifiers.is_whole_row_ident(col_lower) {
                        return false;
                    }
                    if let Some(col_ident) = parts.pop() {
                        *expr = Expr::Identifier(col_ident);
                        return true;
                    }
                }
                return false;
            }
            if let Some(resolved) = qualifiers.resolve_compound_col(&parts_lower, None) {
                if qualifiers.is_whole_row_ident(&resolved.column) {
                    return false;
                }
                let Some(t_idx) = resolved.table_index else {
                    return false;
                };
                let Some(bound) = qualifiers.bound_table(t_idx) else {
                    return false;
                };
                let Some(col_ident) = parts.pop() else {
                    return false;
                };
                if qualifiers.can_canonicalize_join_aliases_to_table_names {
                    *parts = vec![Ident::new(bound.canonical_table.clone()), col_ident];
                    return true;
                }
                if let Some(alias_ident) = &bound.alias_ident {
                    *parts = vec![alias_ident.clone(), col_ident];
                    return true;
                }
                let mut new_parts: Vec<Ident> = bound.table_idents.clone();
                new_parts.push(col_ident);
                *parts = new_parts;
                return true;
            }
            false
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
        | Expr::Extract { expr: inner, .. } => strip_table_qualifiers_in_expr(inner, qualifiers),
        Expr::BinaryOp { left, right, .. } => {
            let l = strip_table_qualifiers_in_expr(left, qualifiers);
            let r = strip_table_qualifiers_in_expr(right, qualifiers);
            l && r
        }
        Expr::Between {
            expr: target,
            low,
            high,
            ..
        } => {
            let a = strip_table_qualifiers_in_expr(target, qualifiers);
            let b = strip_table_qualifiers_in_expr(low, qualifiers);
            let c = strip_table_qualifiers_in_expr(high, qualifiers);
            a && b && c
        }
        Expr::InList {
            expr: target, list, ..
        } => {
            let mut ok = strip_table_qualifiers_in_expr(target, qualifiers);
            for item in list {
                ok &= strip_table_qualifiers_in_expr(item, qualifiers);
            }
            ok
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
        } => {
            let a = strip_table_qualifiers_in_expr(target, qualifiers);
            let b = strip_table_qualifiers_in_expr(pattern, qualifiers);
            a && b
        }
        Expr::Tuple(exprs) => {
            let mut ok = true;
            for e in exprs {
                ok &= strip_table_qualifiers_in_expr(e, qualifiers);
            }
            ok
        }
        Expr::Array(arr) => {
            let mut ok = true;
            for e in &mut arr.elem {
                ok &= strip_table_qualifiers_in_expr(e, qualifiers);
            }
            ok
        }
        Expr::Subscript {
            expr: target,
            subscript,
        } => {
            let mut ok = strip_table_qualifiers_in_expr(target, qualifiers);
            match subscript.as_mut() {
                Subscript::Index { index } => {
                    ok &= strip_table_qualifiers_in_expr(index, qualifiers);
                }
                Subscript::Slice {
                    lower_bound,
                    upper_bound,
                    stride,
                } => {
                    if let Some(lb) = lower_bound {
                        ok &= strip_table_qualifiers_in_expr(lb, qualifiers);
                    }
                    if let Some(ub) = upper_bound {
                        ok &= strip_table_qualifiers_in_expr(ub, qualifiers);
                    }
                    if let Some(st) = stride {
                        ok &= strip_table_qualifiers_in_expr(st, qualifiers);
                    }
                }
            }
            ok
        }
        Expr::JsonAccess { value, path } => {
            let mut ok = strip_table_qualifiers_in_expr(value, qualifiers);
            for elem in &mut path.path {
                if let JsonPathElem::Bracket { key } = elem {
                    ok &= strip_table_qualifiers_in_expr(key, qualifiers);
                }
            }
            ok
        }
        Expr::MapAccess { column, keys } => {
            let mut ok = strip_table_qualifiers_in_expr(column, qualifiers);
            for k in keys {
                ok &= strip_table_qualifiers_in_expr(&mut k.key, qualifiers);
            }
            ok
        }
        Expr::Substring {
            expr: target,
            substring_from,
            substring_for,
            ..
        } => {
            let mut ok = strip_table_qualifiers_in_expr(target, qualifiers);
            if let Some(from_e) = substring_from {
                ok &= strip_table_qualifiers_in_expr(from_e, qualifiers);
            }
            if let Some(for_e) = substring_for {
                ok &= strip_table_qualifiers_in_expr(for_e, qualifiers);
            }
            ok
        }
        Expr::Trim {
            expr: target,
            trim_what,
            trim_characters,
            ..
        } => {
            let mut ok = strip_table_qualifiers_in_expr(target, qualifiers);
            if let Some(what_e) = trim_what {
                ok &= strip_table_qualifiers_in_expr(what_e, qualifiers);
            }
            if let Some(chars) = trim_characters {
                for c in chars {
                    ok &= strip_table_qualifiers_in_expr(c, qualifiers);
                }
            }
            ok
        }
        Expr::Overlay {
            expr: target,
            overlay_what,
            overlay_from,
            overlay_for,
        } => {
            let mut ok = strip_table_qualifiers_in_expr(target, qualifiers);
            ok &= strip_table_qualifiers_in_expr(overlay_what, qualifiers);
            ok &= strip_table_qualifiers_in_expr(overlay_from, qualifiers);
            if let Some(for_e) = overlay_for {
                ok &= strip_table_qualifiers_in_expr(for_e, qualifiers);
            }
            ok
        }
        Expr::Position { expr: target, r#in } => {
            let a = strip_table_qualifiers_in_expr(target, qualifiers);
            let b = strip_table_qualifiers_in_expr(r#in, qualifiers);
            a && b
        }
        Expr::Convert {
            expr: target,
            styles,
            ..
        } => {
            let mut ok = strip_table_qualifiers_in_expr(target, qualifiers);
            for st in styles {
                ok &= strip_table_qualifiers_in_expr(st, qualifiers);
            }
            ok
        }
        Expr::Interval(iv) => strip_table_qualifiers_in_expr(&mut iv.value, qualifiers),
        Expr::Function(func) => {
            let mut ok = strip_table_qualifiers_in_function_args(&mut func.parameters, qualifiers);
            ok &= strip_table_qualifiers_in_function_args(&mut func.args, qualifiers);
            if let Some(filter_expr) = &mut func.filter {
                ok &= strip_table_qualifiers_in_expr(filter_expr, qualifiers);
            }
            for ob in &mut func.within_group {
                ok &= strip_table_qualifiers_in_expr(&mut ob.expr, qualifiers);
            }
            if let Some(WindowType::WindowSpec(spec)) = &mut func.over {
                ok &= strip_table_qualifiers_in_window_spec(spec, qualifiers);
            }
            ok
        }
        Expr::Case {
            operand,
            conditions,
            results,
            else_result,
        } => {
            let mut ok = true;
            if let Some(op) = operand {
                ok &= strip_table_qualifiers_in_expr(op, qualifiers);
            }
            for c in conditions {
                ok &= strip_table_qualifiers_in_expr(c, qualifiers);
            }
            for r in results {
                ok &= strip_table_qualifiers_in_expr(r, qualifiers);
            }
            if let Some(el) = else_result {
                ok &= strip_table_qualifiers_in_expr(el, qualifiers);
            }
            ok
        }
        _ => false,
    }
}

pub(super) fn strip_table_qualifiers_in_query(
    query: &mut Query,
    qualifiers: &TableQualifiers,
) -> bool {
    let mut ok = true;
    if let SetExpr::Select(select) = query.body.as_mut() {
        for item in &mut select.projection {
            match item {
                SelectItem::UnnamedExpr(e) | SelectItem::ExprWithAlias { expr: e, .. } => {
                    ok &= strip_table_qualifiers_in_expr(e, qualifiers);
                }
                SelectItem::QualifiedWildcard(obj, _) => {
                    ok &= canonicalize_qualified_wildcard_object(obj, qualifiers);
                }
                SelectItem::Wildcard(_) => {}
            }
        }
        if let Some(Distinct::On(exprs)) = &mut select.distinct {
            for e in exprs {
                ok &= strip_table_qualifiers_in_expr(e, qualifiers);
            }
        }
        for twj in &mut select.from {
            if let TableFactor::Table {
                name,
                alias,
                with_hints,
                ..
            } = &mut twj.relation
            {
                for hint_expr in with_hints {
                    ok &= strip_table_qualifiers_in_expr(hint_expr, qualifiers);
                }
                if !qualifiers.is_single_table
                    && qualifiers.can_canonicalize_join_aliases_to_table_names
                {
                    if let Some(bound) = qualifiers.bound_table(0) {
                        name.0 = vec![Ident::new(bound.canonical_table.clone())];
                        *alias = None;
                    }
                }
            }
            for (join_idx, join) in twj.joins.iter_mut().enumerate() {
                if let TableFactor::Table {
                    name,
                    alias,
                    with_hints,
                    ..
                } = &mut join.relation
                {
                    for hint_expr in with_hints {
                        ok &= strip_table_qualifiers_in_expr(hint_expr, qualifiers);
                    }
                    if !qualifiers.is_single_table
                        && qualifiers.can_canonicalize_join_aliases_to_table_names
                    {
                        if let Some(bound) = qualifiers.bound_table(join_idx + 1) {
                            name.0 = vec![Ident::new(bound.canonical_table.clone())];
                            *alias = None;
                        }
                    }
                }
                match &mut join.join_operator {
                    JoinOperator::Inner(JoinConstraint::On(on_expr))
                    | JoinOperator::LeftOuter(JoinConstraint::On(on_expr)) => {
                        ok &= strip_table_qualifiers_in_expr(on_expr, qualifiers);
                    }
                    _ => {}
                }
            }
        }
        if let Some(pre) = &mut select.prewhere {
            ok &= strip_table_qualifiers_in_expr(pre, qualifiers);
        }
        if let Some(sel) = &mut select.selection {
            ok &= strip_table_qualifiers_in_expr(sel, qualifiers);
        }
        if let GroupByExpr::Expressions(exprs, _) = &mut select.group_by {
            for e in exprs {
                ok &= strip_table_qualifiers_in_expr(e, qualifiers);
            }
        }
        for e in &mut select.cluster_by {
            ok &= strip_table_qualifiers_in_expr(e, qualifiers);
        }
        for e in &mut select.distribute_by {
            ok &= strip_table_qualifiers_in_expr(e, qualifiers);
        }
        for e in &mut select.sort_by {
            ok &= strip_table_qualifiers_in_expr(e, qualifiers);
        }
        if let Some(hav) = &mut select.having {
            ok &= strip_table_qualifiers_in_expr(hav, qualifiers);
        }
        if let Some(qual) = &mut select.qualify {
            ok &= strip_table_qualifiers_in_expr(qual, qualifiers);
        }
        for nw in &mut select.named_window {
            if let NamedWindowExpr::WindowSpec(spec) = &mut nw.1 {
                ok &= strip_table_qualifiers_in_window_spec(spec, qualifiers);
            }
        }
    }
    if let Some(order_by) = &mut query.order_by {
        for ob in &mut order_by.exprs {
            ok &= strip_table_qualifiers_in_expr(&mut ob.expr, qualifiers);
        }
    }
    for lb in &mut query.limit_by {
        ok &= strip_table_qualifiers_in_expr(lb, qualifiers);
    }
    if let Some(lim) = &mut query.limit {
        ok &= strip_table_qualifiers_in_expr(lim, qualifiers);
    }
    if let Some(off) = &mut query.offset {
        ok &= strip_table_qualifiers_in_expr(&mut off.value, qualifiers);
    }
    ok
}

fn flatten_on_and_conjuncts<'a>(expr: &'a Expr, out: &mut Vec<&'a Expr>) {
    match expr {
        Expr::Nested(inner) => flatten_on_and_conjuncts(inner, out),
        Expr::BinaryOp {
            left,
            op: BinaryOperator::And,
            right,
        } => {
            flatten_on_and_conjuncts(left, out);
            flatten_on_and_conjuncts(right, out);
        }
        other => out.push(other),
    }
}

fn unwrap_nested_expr(mut expr: &Expr) -> &Expr {
    while let Expr::Nested(inner) = expr {
        expr = inner;
    }
    expr
}

pub(super) fn inspect_joins(
    twj: &TableWithJoins,
    qualifiers: &mut TableQualifiers,
    params: &SqlCheckParams<'_>,
    allowed_joins: &[AllowedJoin],
    out: &mut SqlCheckOutput,
) -> Vec<VerifiedJoinEdge> {
    let mut verified = Vec::new();

    if twj.joins.len() > MAX_SQL_JOINS {
        out.drift_axes.insert(DriftAxis::Scope);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Scope,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(json!(twj.joins.len())),
            code: "sql_join_limit_exceeded".into(),
            detail: format!(
                "SQL query contains {} JOINs, exceeding maximum permitted limit ({MAX_SQL_JOINS})",
                twj.joins.len()
            ),
        });
    }

    if let Some(collision) = &qualifiers.alias_collision_detail {
        out.drift_axes.insert(DriftAxis::Scope);
        out.drift_axes.insert(DriftAxis::Data);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Scope,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(collision.clone())),
            code: "sql_join_alias_collision".into(),
            detail: format!("fail-closed: {collision}"),
        });
    }

    for (join_idx, join) in twj.joins.iter().enumerate() {
        qualifiers.on_exempt_table_cols.clear();
        let right_table_idx = join_idx + 1;
        if join.global {
            out.drift_axes.insert(DriftAxis::Scope);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Scope,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(join.to_string())),
                code: "sql_join_type_blocked".into(),
                detail: "GLOBAL JOIN modifier is forbidden".into(),
            });
        }

        let relation_ok =
            validate_from_table_factor(&join.relation, "JOIN", qualifiers, params, out);

        let (join_kind, on_expr) = match &join.join_operator {
            JoinOperator::Inner(JoinConstraint::On(expr)) => (SqlJoinType::Inner, expr),
            JoinOperator::LeftOuter(JoinConstraint::On(expr)) => (SqlJoinType::Left, expr),
            other => {
                out.drift_axes.insert(DriftAxis::Scope);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Scope,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(format!("{other:?}"))),
                    code: "sql_join_type_blocked".into(),
                    detail: "only explicitly allowlisted INNER JOIN ... ON and LEFT JOIN ... ON are permitted (CROSS, RIGHT, FULL, NATURAL, USING, and unconstrained JOINs are forbidden)".into(),
                });
                continue;
            }
        };

        if !relation_ok || qualifiers.alias_collision_detail.is_some() {
            check_expr_for_subqueries_and_denied_cols(on_expr, "ON", qualifiers, params, out);
            continue;
        }

        let mut conjuncts = Vec::new();
        flatten_on_and_conjuncts(on_expr, &mut conjuncts);
        if conjuncts.is_empty() || conjuncts.len() > 4 {
            out.drift_axes.insert(DriftAxis::Scope);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Scope,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(on_expr.to_string())),
                code: "sql_join_on_blocked".into(),
                detail: "JOIN ON clause must be a non-empty bounded AND-conjunction of qualified column equalities".into(),
            });
            check_expr_for_subqueries_and_denied_cols(on_expr, "ON", qualifiers, params, out);
            continue;
        }

        let mut pair_existing_idx: Option<usize> = None;
        let mut on_equalities: Vec<(String, String)> = Vec::new();
        let mut seen_pairs: BTreeSet<(String, String)> = BTreeSet::new();
        let mut on_struct_ok = true;

        for conj in conjuncts {
            let Expr::BinaryOp {
                left,
                op: BinaryOperator::Eq,
                right,
            } = unwrap_nested_expr(conj)
            else {
                on_struct_ok = false;
                out.drift_axes.insert(DriftAxis::Scope);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Scope,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(conj.to_string())),
                    code: "sql_join_on_blocked".into(),
                    detail: format!(
                        "JOIN ON predicate '{conj}' must be a strict qualified column equi-join (no OR, NOT, inequalities, functions, constants, or tautologies)"
                    ),
                });
                continue;
            };

            let resolve_on_side = |side: &Expr| -> Option<(usize, String)> {
                let Expr::CompoundIdentifier(parts) = unwrap_nested_expr(side) else {
                    return None;
                };
                let parts_lower: Vec<String> =
                    parts.iter().map(|p| p.value.to_ascii_lowercase()).collect();
                let resolved =
                    qualifiers.resolve_compound_col(&parts_lower, Some(right_table_idx))?;
                if qualifiers.is_whole_row_ident(&resolved.column) {
                    return None;
                }
                Some((resolved.table_index?, resolved.column))
            };

            let (Some((l_idx, l_col)), Some((r_idx, r_col))) =
                (resolve_on_side(left), resolve_on_side(right))
            else {
                on_struct_ok = false;
                out.drift_axes.insert(DriftAxis::Scope);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Scope,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(conj.to_string())),
                    code: "sql_join_on_blocked".into(),
                    detail: format!(
                        "JOIN ON predicate '{conj}' must equate two table-qualified columns from bound tables (no bare identifiers, constants, functions, or unbound aliases)"
                    ),
                });
                continue;
            };

            let oriented = if l_idx < right_table_idx && r_idx == right_table_idx {
                Some((l_idx, l_col, r_col))
            } else if r_idx < right_table_idx && l_idx == right_table_idx {
                Some((r_idx, r_col, l_col))
            } else {
                None
            };

            let Some((existing_idx, existing_col, right_col)) = oriented else {
                on_struct_ok = false;
                out.drift_axes.insert(DriftAxis::Scope);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Scope,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(conj.to_string())),
                    code: "sql_join_on_blocked".into(),
                    detail: format!(
                        "JOIN ON equality '{conj}' must connect an already-bound table to the newly joined table (no self-table tautologies)"
                    ),
                });
                continue;
            };

            match pair_existing_idx {
                None => pair_existing_idx = Some(existing_idx),
                Some(prev) if prev != existing_idx => {
                    on_struct_ok = false;
                    out.drift_axes.insert(DriftAxis::Scope);
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Scope,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: Some(Value::String(on_expr.to_string())),
                        code: "sql_join_on_blocked".into(),
                        detail: "all conjuncts in a single JOIN ON clause must bind the same pair of tables".into(),
                    });
                    continue;
                }
                _ => {}
            }

            if !seen_pairs.insert((existing_col.clone(), right_col.clone())) {
                on_struct_ok = false;
                out.drift_axes.insert(DriftAxis::Scope);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Scope,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(conj.to_string())),
                    code: "sql_join_on_blocked".into(),
                    detail: format!("duplicate JOIN ON equality '{conj}' is forbidden"),
                });
                continue;
            }
            on_equalities.push((existing_col, right_col));
        }

        if !on_struct_ok {
            check_expr_for_subqueries_and_denied_cols(on_expr, "ON", qualifiers, params, out);
            continue;
        }
        let (Some(existing_idx), Some(existing_table_canon), Some(right_table_canon)) = (
            pair_existing_idx,
            pair_existing_idx
                .and_then(|idx| qualifiers.bound_table(idx))
                .map(|t| t.canonical_table.clone()),
            qualifiers
                .bound_table(right_table_idx)
                .map(|t| t.canonical_table.clone()),
        ) else {
            out.drift_axes.insert(DriftAxis::Scope);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Scope,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(join.to_string())),
                code: "sql_join_on_blocked".into(),
                detail: "failed to resolve bound tables for JOIN ON clause".into(),
            });
            check_expr_for_subqueries_and_denied_cols(on_expr, "ON", qualifiers, params, out);
            continue;
        };

        let matches_declared_edge = |ec: &str, rc: &str| -> bool {
            allowed_joins.iter().any(|edge| {
                if !edge.join_types.contains(&join_kind)
                    || edge.left_table.is_empty()
                    || edge.left_column.is_empty()
                    || edge.right_table.is_empty()
                    || edge.right_column.is_empty()
                {
                    return false;
                }
                let lt = edge.left_table.to_ascii_lowercase();
                let lc = edge.left_column.to_ascii_lowercase();
                let rt = edge.right_table.to_ascii_lowercase();
                let rc_edge = edge.right_column.to_ascii_lowercase();
                let forward = existing_table_canon == lt
                    && ec == lc
                    && right_table_canon == rt
                    && rc == rc_edge;
                let reverse = join_kind == SqlJoinType::Inner
                    && existing_table_canon == rt
                    && ec == rc_edge
                    && right_table_canon == lt
                    && rc == lc;
                forward || reverse
            })
        };

        let has_primary_edge = on_equalities
            .iter()
            .any(|(ec, rc)| matches_declared_edge(ec, rc));
        if !has_primary_edge {
            out.drift_axes.insert(DriftAxis::Scope);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Scope,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(join.to_string())),
                code: "sql_join_not_allowed".into(),
                detail: format!(
                    "{join_kind:?} JOIN from '{existing_table_canon}' to '{right_table_canon}' on {on_equalities:?} does not match any explicitly allowlisted edge in allowed_joins"
                ),
            });
            check_expr_for_subqueries_and_denied_cols(on_expr, "ON", qualifiers, params, out);
            continue;
        }

        let driving_table_canon = qualifiers.bound_table(0).map(|t| t.canonical_table.clone());
        let mut all_conjuncts_permitted = true;
        let mut join_exempt_cols: BTreeSet<(usize, String)> = BTreeSet::new();
        for (ec, rc) in &on_equalities {
            let is_declared = matches_declared_edge(ec, rc);
            let is_scope_pair = ec == rc
                && (TENANT_COLS.contains(&ec.as_str()) || ENTITY_COLS.contains(&ec.as_str()));
            if !is_declared && !is_scope_pair {
                all_conjuncts_permitted = false;
                out.drift_axes.insert(DriftAxis::Scope);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Scope,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(format!(
                        "{existing_table_canon}.{ec} = {right_table_canon}.{rc}"
                    ))),
                    code: "sql_join_on_blocked".into(),
                    detail: format!(
                        "extra JOIN ON equality '{existing_table_canon}.{ec} = {right_table_canon}.{rc}' is not an allowlisted edge or matching tenant/entity scope binding"
                    ),
                });
                continue;
            }
            // [P2-1] Table-aware ON column exemptions:
            // (a) Always permit explicit FK columns of the verified allowed_joins edge (denied_fields still wins).
            if is_declared {
                join_exempt_cols.insert((existing_idx, ec.clone()));
                join_exempt_cols.insert((right_table_idx, rc.clone()));
            }
            // (b) Permit ONLY the matching active scope column on both sides — never blindly all 5 ENTITY_COLS / 3 TENANT_COLS.
            if ec == rc {
                if let Some(af) = params.allowed_fields {
                    if params.allowed_tenants.is_some() && TENANT_COLS.contains(&ec.as_str()) {
                        let explicit_match = field_allowed_for_table(af, &existing_table_canon, ec)
                            || field_allowed_for_table(af, &right_table_canon, ec)
                            || driving_table_canon
                                .as_deref()
                                .is_some_and(|dt| field_allowed_for_table(af, dt, ec));
                        let any_tenant_in_af = table_has_any_col_in_allowed(
                            Some(&existing_table_canon),
                            TENANT_COLS,
                            af,
                            params.denied_fields,
                        ) || table_has_any_col_in_allowed(
                            Some(&right_table_canon),
                            TENANT_COLS,
                            af,
                            params.denied_fields,
                        ) || table_has_any_col_in_allowed(
                            driving_table_canon.as_deref(),
                            TENANT_COLS,
                            af,
                            params.denied_fields,
                        );
                        if explicit_match || (!any_tenant_in_af && ec == "tenant_id") {
                            join_exempt_cols.insert((existing_idx, ec.clone()));
                            join_exempt_cols.insert((right_table_idx, rc.clone()));
                        }
                    }
                    if params.allowed_entities.is_some() && ENTITY_COLS.contains(&ec.as_str()) {
                        let explicit_match = field_allowed_for_table(af, &existing_table_canon, ec)
                            || field_allowed_for_table(af, &right_table_canon, ec)
                            || driving_table_canon
                                .as_deref()
                                .is_some_and(|dt| field_allowed_for_table(af, dt, ec));
                        let any_entity_in_af = table_has_any_col_in_allowed(
                            Some(&existing_table_canon),
                            ENTITY_COLS,
                            af,
                            params.denied_fields,
                        ) || table_has_any_col_in_allowed(
                            Some(&right_table_canon),
                            ENTITY_COLS,
                            af,
                            params.denied_fields,
                        ) || table_has_any_col_in_allowed(
                            driving_table_canon.as_deref(),
                            ENTITY_COLS,
                            af,
                            params.denied_fields,
                        );
                        if explicit_match || (!any_entity_in_af && ec == "account_id") {
                            join_exempt_cols.insert((existing_idx, ec.clone()));
                            join_exempt_cols.insert((right_table_idx, rc.clone()));
                        }
                    }
                }
            }
        }

        qualifiers.on_exempt_table_cols = join_exempt_cols;
        // Run full recursive expression/column/subquery/denied-column audit on ON with table-aware exemptions.
        check_expr_for_subqueries_and_denied_cols(on_expr, "ON", qualifiers, params, out);

        if all_conjuncts_permitted {
            verified.push(VerifiedJoinEdge {
                left_table_idx: existing_idx,
                right_table_idx,
                join_kind,
                on_equalities,
            });
        }
    }

    qualifiers.on_exempt_table_cols.clear();
    verified
}

pub(super) fn verify_join_scope_propagation(
    qualifiers: &TableQualifiers,
    verified_joins: &[VerifiedJoinEdge],
    params: &SqlCheckParams<'_>,
    proven_entities_by_table_col: &BTreeMap<(usize, String), BTreeSet<String>>,
    proven_tenants_by_table_col: &BTreeMap<(usize, String), BTreeSet<String>>,
    out: &mut SqlCheckOutput,
) {
    let table_count = qualifiers
        .bound_tables
        .iter()
        .map(|t| t.index + 1)
        .max()
        .unwrap_or(0);
    if table_count == 0 {
        return;
    }

    if let Some(allowed_e) = params.allowed_entities {
        let mut scoped_cols: Vec<BTreeSet<String>> = vec![BTreeSet::new(); table_count];
        for ((t_idx, col), vals) in proven_entities_by_table_col {
            if *t_idx < table_count
                && !vals.is_empty()
                && vals.iter().all(|v| allowed_e.contains(v))
            {
                scoped_cols[*t_idx].insert(col.clone());
            }
        }

        if scoped_cols[0].is_empty() {
            let driving_name = qualifiers
                .bound_table(0)
                .map(|t| t.canonical_table.as_str())
                .unwrap_or("driving_table");
            out.drift_axes.insert(DriftAxis::Scope);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Scope,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(driving_name.to_string())),
                code: "sql_join_scope_blocked".into(),
                detail: format!(
                    "multi-table JOIN query must include a qualified entity WHERE predicate on driving table '{driving_name}'"
                ),
            });
        } else {
            for edge in verified_joins {
                let mut bound_via_on = false;
                for (lc, rc) in &edge.on_equalities {
                    if scoped_cols[edge.left_table_idx].contains(lc)
                        && ENTITY_COLS.contains(&rc.as_str())
                    {
                        scoped_cols[edge.right_table_idx].insert(rc.clone());
                        bound_via_on = true;
                    }
                }
                let right_name = qualifiers
                    .bound_table(edge.right_table_idx)
                    .map(|t| t.canonical_table.as_str())
                    .unwrap_or("joined_table");
                match edge.join_kind {
                    SqlJoinType::Left => {
                        if !bound_via_on {
                            out.drift_axes.insert(DriftAxis::Scope);
                            out.violations.push(DriftViolation {
                                axis: DriftAxis::Scope,
                                argument: Some(params.sql_arg_name.to_string()),
                                requested: Some(Value::String(right_name.to_string())),
                                code: "sql_join_scope_blocked".into(),
                                detail: format!(
                                    "LEFT JOIN on '{right_name}' must bind the scoped entity column in ON to prevent cross-entity leakage"
                                ),
                            });
                        }
                    }
                    SqlJoinType::Inner => {
                        if scoped_cols[edge.right_table_idx].is_empty() {
                            out.drift_axes.insert(DriftAxis::Scope);
                            out.violations.push(DriftViolation {
                                axis: DriftAxis::Scope,
                                argument: Some(params.sql_arg_name.to_string()),
                                requested: Some(Value::String(right_name.to_string())),
                                code: "sql_join_scope_blocked".into(),
                                detail: format!(
                                    "INNER JOIN on '{right_name}' must bind the entity column in ON or constrain '{right_name}' directly in WHERE"
                                ),
                            });
                        }
                    }
                }
            }
        }
    }

    // [P0-1] Unconditionally enforce tenant-graph propagation on ALL multi-table JOINs whenever
    // allowed_tenants is active — NEVER skip just because require_tenant_in_sql == false or
    // allowed_entities.is_some() (blocks both cross-tenant right-table leakage and a.tenant_id laundering).
    let enforce_tenant_graph = params.allowed_tenants.is_some();
    if enforce_tenant_graph {
        if let Some(allowed_t) = params.allowed_tenants {
            let mut scoped_cols: Vec<BTreeSet<String>> = vec![BTreeSet::new(); table_count];
            for ((t_idx, col), vals) in proven_tenants_by_table_col {
                if *t_idx < table_count
                    && !vals.is_empty()
                    && vals.iter().all(|v| allowed_t.contains(v))
                {
                    scoped_cols[*t_idx].insert(col.clone());
                }
            }

            if scoped_cols[0].is_empty() {
                let driving_name = qualifiers
                    .bound_table(0)
                    .map(|t| t.canonical_table.as_str())
                    .unwrap_or("driving_table");
                out.drift_axes.insert(DriftAxis::Scope);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Scope,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(driving_name.to_string())),
                    code: "sql_join_scope_blocked".into(),
                    detail: format!(
                        "multi-table JOIN query must include a qualified tenant WHERE predicate on driving table '{driving_name}'"
                    ),
                });
            } else {
                for edge in verified_joins {
                    let mut bound_via_on = false;
                    for (lc, rc) in &edge.on_equalities {
                        if scoped_cols[edge.left_table_idx].contains(lc)
                            && TENANT_COLS.contains(&rc.as_str())
                        {
                            scoped_cols[edge.right_table_idx].insert(rc.clone());
                            bound_via_on = true;
                        }
                    }
                    let right_name = qualifiers
                        .bound_table(edge.right_table_idx)
                        .map(|t| t.canonical_table.as_str())
                        .unwrap_or("joined_table");
                    match edge.join_kind {
                        SqlJoinType::Left => {
                            if !bound_via_on {
                                out.drift_axes.insert(DriftAxis::Scope);
                                out.violations.push(DriftViolation {
                                    axis: DriftAxis::Scope,
                                    argument: Some(params.sql_arg_name.to_string()),
                                    requested: Some(Value::String(right_name.to_string())),
                                    code: "sql_join_scope_blocked".into(),
                                    detail: format!(
                                        "LEFT JOIN on '{right_name}' must bind the scoped tenant column in ON to prevent cross-tenant leakage"
                                    ),
                                });
                            }
                        }
                        SqlJoinType::Inner => {
                            if scoped_cols[edge.right_table_idx].is_empty() {
                                out.drift_axes.insert(DriftAxis::Scope);
                                out.violations.push(DriftViolation {
                                    axis: DriftAxis::Scope,
                                    argument: Some(params.sql_arg_name.to_string()),
                                    requested: Some(Value::String(right_name.to_string())),
                                    code: "sql_join_scope_blocked".into(),
                                    detail: format!(
                                        "INNER JOIN on '{right_name}' must bind tenant_id in ON (e.g. a.tenant_id = b.tenant_id) or constrain '{right_name}' tenant_id in WHERE"
                                    ),
                                });
                            }
                        }
                    }
                }
            }
        }
    }
}
