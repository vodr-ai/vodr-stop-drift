use super::{
    collect_identifiers, field_allowed_for_table, field_denied_for_table, field_in_set_ci,
    is_system_table_parts, is_table_allowed, normalize_sql_ident, raw_table_parts_lower,
    SqlCheckParams, TableQualifiers, DATE_COLS, ENTITY_COLS, TENANT_COLS,
};
use sqlparser::ast::{Query, SetExpr, TableFactor};
use std::collections::BTreeSet;

fn choose_compliant_table(
    requested: &str,
    allowed_tables: Option<&BTreeSet<String>>,
    preferred_date_table: Option<&str>,
) -> String {
    if let Some(pref) = preferred_date_table {
        let pref_parts = raw_table_parts_lower(pref);
        if !pref_parts.is_empty() && !is_system_table_parts(&pref_parts) {
            match allowed_tables {
                Some(set) => {
                    let pref_full = pref_parts.join(".");
                    if let Some(matched) = set.iter().find(|entry| {
                        let entry_lower = raw_table_parts_lower(entry).join(".");
                        !entry_lower.is_empty() && entry_lower == pref_full
                    }) {
                        return matched.clone();
                    }
                }
                None => return pref.to_string(),
            }
        }
    }

    let parts = raw_table_parts_lower(requested);

    let requested_ok = !parts.is_empty()
        && !is_system_table_parts(&parts)
        && match allowed_tables {
            Some(set) => is_table_allowed(&parts, set),
            None => true,
        };

    if requested_ok {
        return requested.to_string();
    }

    if let Some(set) = allowed_tables {
        if let Some(first_safe) = set
            .iter()
            .find(|t| !is_system_table_parts(&raw_table_parts_lower(t)))
        {
            return first_safe.clone();
        }
    }

    "invoices".to_string()
}

fn fallback_non_denied_date_col(params: &SqlCheckParams<'_>) -> &'static str {
    DATE_COLS
        .iter()
        .copied()
        .find(|c| !field_in_set_ci(params.denied_fields, c))
        .unwrap_or("invoice_date")
}

pub(super) fn extract_primary_table(query: &Query) -> Option<String> {
    if let SetExpr::Select(sel) = query.body.as_ref() {
        if let Some(twj) = sel.from.first() {
            if let TableFactor::Table {
                name, args: None, ..
            } = &twj.relation
            {
                return Some(name.to_string());
            }
        }
    }
    None
}

pub(super) fn extract_entity_col(query: &Query) -> Option<String> {
    if let SetExpr::Select(sel) = query.body.as_ref() {
        let qualifiers = TableQualifiers::from_select(sel);
        if let Some(w) = &sel.selection {
            let mut ids = Vec::new();
            let _ = collect_identifiers(w, &qualifiers, &mut ids);
            for id in ids {
                let low = id.to_ascii_lowercase();
                if ENTITY_COLS.contains(&low.as_str()) {
                    return Some(low);
                }
            }
        }
    }
    None
}

pub(super) fn extract_date_col(query: &Query) -> Option<String> {
    if let SetExpr::Select(sel) = query.body.as_ref() {
        let qualifiers = TableQualifiers::from_select(sel);
        if let Some(w) = &sel.selection {
            let mut ids = Vec::new();
            let _ = collect_identifiers(w, &qualifiers, &mut ids);
            for id in ids {
                let low = id.to_ascii_lowercase();
                if DATE_COLS.contains(&low.as_str()) {
                    return Some(low);
                }
            }
        }
    }
    None
}

fn choose_compliant_entity_col(
    extracted: Option<&str>,
    table_lower: &str,
    params: &SqlCheckParams<'_>,
) -> String {
    if let Some(c) = extracted {
        let low = c.to_ascii_lowercase();
        if ENTITY_COLS.contains(&low.as_str())
            && !field_denied_for_table(params.denied_fields, table_lower, &low)
            && params
                .allowed_fields
                .is_none_or(|af| field_allowed_for_table(af, table_lower, &low))
        {
            return low;
        }
    }
    if let Some(af) = params.allowed_fields {
        for cand in ENTITY_COLS {
            if field_allowed_for_table(af, table_lower, cand)
                && !field_denied_for_table(params.denied_fields, table_lower, cand)
            {
                return (*cand).to_string();
            }
        }
        for cand in ENTITY_COLS {
            let any_qualified = af.iter().any(|entry| {
                entry
                    .rsplit_once('.')
                    .is_some_and(|(_, col)| col.eq_ignore_ascii_case(cand))
            });
            if any_qualified && !field_denied_for_table(params.denied_fields, table_lower, cand) {
                return (*cand).to_string();
            }
        }
    } else if let Some(cand) = ENTITY_COLS
        .iter()
        .copied()
        .find(|c| !field_denied_for_table(params.denied_fields, table_lower, c))
    {
        return cand.to_string();
    }
    "account_id".to_string()
}

fn choose_compliant_tenant_col(table_lower: &str, params: &SqlCheckParams<'_>) -> String {
    if let Some(af) = params.allowed_fields {
        for cand in TENANT_COLS {
            if field_allowed_for_table(af, table_lower, cand)
                && !field_denied_for_table(params.denied_fields, table_lower, cand)
            {
                return (*cand).to_string();
            }
        }
        for cand in TENANT_COLS {
            let any_qualified = af.iter().any(|entry| {
                entry
                    .rsplit_once('.')
                    .is_some_and(|(_, col)| col.eq_ignore_ascii_case(cand))
            });
            if any_qualified && !field_denied_for_table(params.denied_fields, table_lower, cand) {
                return (*cand).to_string();
            }
        }
    } else if let Some(cand) = TENANT_COLS
        .iter()
        .copied()
        .find(|c| !field_denied_for_table(params.denied_fields, table_lower, c))
    {
        return cand.to_string();
    }
    "tenant_id".to_string()
}

fn choose_compliant_date_col(
    extracted: Option<&str>,
    table_lower: &str,
    params: &SqlCheckParams<'_>,
) -> String {
    if let Some(req_col) = params.date_column {
        return req_col.rsplit('.').next().unwrap_or(req_col).to_string();
    }
    if let Some(c) = extracted {
        let low = c.to_ascii_lowercase();
        if DATE_COLS.contains(&low.as_str())
            && !field_denied_for_table(params.denied_fields, table_lower, &low)
            && params
                .allowed_fields
                .is_none_or(|af| field_allowed_for_table(af, table_lower, &low))
        {
            return low;
        }
    }
    if let Some(af) = params.allowed_fields {
        for cand in DATE_COLS {
            if field_allowed_for_table(af, table_lower, cand)
                && !field_denied_for_table(params.denied_fields, table_lower, cand)
            {
                return (*cand).to_string();
            }
        }
    }
    fallback_non_denied_date_col(params).to_string()
}

pub(super) fn synthesize_compliant_sql(
    table: &str,
    entity_col: Option<&str>,
    date_col: Option<&str>,
    params: &SqlCheckParams<'_>,
) -> String {
    let preferred_date_table =
        if params.earliest_allowed.is_some() || params.latest_allowed.is_some() {
            params
                .date_column
                .and_then(|dc| dc.rsplit_once('.'))
                .map(|(tbl, _)| tbl)
        } else {
            None
        };
    let safe_table = choose_compliant_table(table, params.allowed_tables, preferred_date_table);
    let safe_table_lower = raw_table_parts_lower(&safe_table).join(".");
    let has_time_bounds = params.earliest_allowed.is_some() || params.latest_allowed.is_some();
    let chosen_date_col =
        has_time_bounds.then(|| choose_compliant_date_col(date_col, &safe_table_lower, params));
    let chosen_date_col_norm = chosen_date_col.as_deref().map(normalize_sql_ident);
    let is_unbounded_secondary_date_col = |col: &str| -> bool {
        if !has_time_bounds {
            return false;
        }
        let norm = normalize_sql_ident(col);
        DATE_COLS.iter().any(|d| normalize_sql_ident(d) == norm)
            && chosen_date_col_norm.as_deref() != Some(norm.as_str())
    };

    let cols = match params.allowed_fields {
        Some(af) => {
            let safe_cols: Vec<String> = af
                .iter()
                .filter_map(|c| {
                    let c_low = c.to_ascii_lowercase();
                    if let Some((tbl, col)) = c_low.rsplit_once('.') {
                        if tbl == safe_table_lower
                            && !field_denied_for_table(params.denied_fields, &safe_table_lower, col)
                            && !is_unbounded_secondary_date_col(col)
                        {
                            Some(col.to_string())
                        } else {
                            None
                        }
                    } else if !field_denied_for_table(
                        params.denied_fields,
                        &safe_table_lower,
                        &c_low,
                    ) && !is_unbounded_secondary_date_col(&c_low)
                    {
                        Some(c.clone())
                    } else {
                        None
                    }
                })
                .collect();
            if safe_cols.is_empty() {
                "1".to_string()
            } else {
                safe_cols.join(", ")
            }
        }
        None => {
            const SAFE_FALLBACK_COLS: &[&str] = &[
                "id",
                "status",
                "total",
                "account_id",
                "invoice_date",
                "created_at",
            ];
            SAFE_FALLBACK_COLS
                .iter()
                .copied()
                .find(|c| {
                    !field_denied_for_table(params.denied_fields, &safe_table_lower, c)
                        && !is_unbounded_secondary_date_col(c)
                })
                .unwrap_or("1")
                .to_string()
        }
    };

    let mut predicates = Vec::new();
    if let Some(entities) = params.allowed_entities {
        if let Some(first_e) = entities.iter().next() {
            let col = choose_compliant_entity_col(entity_col, &safe_table_lower, params);
            let escaped = first_e.replace('\'', "''");
            predicates.push(format!("{col} = '{escaped}'"));
        }
    }
    if params.require_tenant_in_sql {
        if let Some(tenants) = params.allowed_tenants {
            if let Some(first_t) = tenants.iter().next() {
                let col = choose_compliant_tenant_col(&safe_table_lower, params);
                let escaped = first_t.replace('\'', "''");
                predicates.push(format!("{col} = '{escaped}'"));
            }
        }
    }
    if let Some(col) = chosen_date_col {
        if let Some(earliest) = params.earliest_allowed {
            predicates.push(format!("{col} >= '{earliest}'"));
        }
        if let Some(latest) = params.latest_allowed {
            predicates.push(format!("{col} <= '{latest}'"));
        }
    }

    let where_part = if predicates.is_empty() {
        String::new()
    } else {
        format!(" WHERE {}", predicates.join(" AND "))
    };

    let cap = match (params.max_records, params.remaining_cumulative_records) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let limit_part = match cap {
        Some(c) => format!(" LIMIT {c}"),
        None => String::new(),
    };

    format!("SELECT {cols} FROM {safe_table}{where_part}{limit_part}")
}
