mod joins;
mod lexical;
mod synth;
#[cfg(test)]
mod tests;
mod where_eval;

use crate::enforce::DriftViolation;
use crate::policy::{is_system_catalog_table_parts, AllowedJoin, DriftAxis, SqlDialect};
use jiff::civil::Date;
use joins::{
    inspect_joins, strip_table_qualifiers_in_query, verify_join_scope_propagation, VerifiedJoinEdge,
};
use lexical::{
    contains_any_disallowed_lexical_sequence, contains_disallowed_control_or_format_char,
    contains_mysql_hash_comment, contains_postgres_dollar_quote, contains_postgres_escape_string,
    contains_postgres_unicode_escape, contains_sql_comment, has_escape_or_control_char,
    install_sql_panic_hook_once, parse_with_dialect, query_exceeds_expr_depth, SqlPanicHookGuard,
};
use serde_json::{json, Value};
use sqlparser::ast::{
    BinaryOperator, DataType, Distinct, Expr, FunctionArg, FunctionArgExpr, FunctionArgumentClause,
    FunctionArguments, GroupByExpr, HavingBound, Ident, JsonPathElem, ListAggOnOverflow,
    NamedWindowExpr, ObjectName, Query, Select, SelectItem, SetExpr, Statement, Subscript,
    TableFactor, UnaryOperator, Value as SqlValue, WildcardAdditionalOptions, WindowFrameBound,
    WindowSpec, WindowType,
};
use std::collections::{BTreeMap, BTreeSet};
use synth::{
    extract_date_col, extract_entity_col, extract_primary_table, synthesize_compliant_sql,
};
use where_eval::{
    col_ident_lower, contains_unsound_disjunction_or_negation, eval_nonneg_int,
    extract_and_rewrite_date_conjunct, extract_scope_conjunct, flatten_and_conjuncts_mut,
    is_required_on_scope_col, is_required_where_scope_or_date_col, is_tautology,
    is_unscoped_cross_tenant_col, reject_constrained_scope_cols_in_clause,
    reject_unscoped_cross_tenant_cols_in_clause, required_date_table_indices,
};

/// Hard pre-parse SQL byte limit (8 KiB) to prevent recursive-descent parser stack exhaustion
/// and CPU/memory DoS on pathological queries before lexical scanning or AST parsing runs.
pub const MAX_SQL_BYTES: usize = 8192;

/// Hard AST expression nesting/chain depth limit to block deeply left-leaning binary-operator
/// chains under `MAX_SQL_BYTES` (e.g., 4,000-term `1+1+1+...` or `a||b||...` chains that do not
/// trip Pratt parser parenthesis recursion counters).
pub const MAX_SQL_EXPR_DEPTH: usize = 64;

/// Maximum permitted number of JOIN clauses in a single allowlisted multi-table SELECT query.
pub const MAX_SQL_JOINS: usize = 4;

/// PostgreSQL composite row-serialization and polymorphic/record/any functions that can be
/// invoked as `alias.func` (function-as-attribute syntax) on table qualifiers in multi-table JOIN
/// queries. Defense-in-depth alongside the fail-closed `sql_join_requires_allowed_fields` guard.
const PG_COMPOSITE_DUMP_ATTRS: &[&str] = &[
    "to_json",
    "to_jsonb",
    "row_to_json",
    "record_out",
    "record_send",
    "to_xml",
    "concat",
    "concat_ws",
    "md5",
    "quote_literal",
    "quote_nullable",
    "json_build_array",
    "jsonb_build_array",
    "json_build_object",
    "jsonb_build_object",
    "json_agg",
    "json_agg_strict",
    "jsonb_agg",
    "jsonb_agg_strict",
    "array_agg",
    "any_value",
    "hash_record",
    "pg_column_size",
    "pg_column_compression",
    "pg_column_toast_chunk_id",
    "pg_collation_for",
    "pg_typeof",
    "num_nulls",
    "num_nonnulls",
    "any_out",
    "anyelement_out",
    "anynonarray_out",
    "anycompatible_out",
    "anycompatiblenonarray_out",
    "count",
    "first_value",
    "last_value",
    "lag",
    "lead",
    "mode",
    "rank",
    "dense_rank",
    "percent_rank",
    "cume_dist",
];

/// Dedicated worker-thread stack size (64 MiB) for `sqlparser` invocation, providing a second
/// safeguard against deeply nested expressions under `MAX_SQL_BYTES`.
const SQL_PARSER_STACK_BYTES: usize = 64 * 1024 * 1024;

pub(crate) const ENTITY_COLS: &[&str] = &[
    "account_id",
    "customer_id",
    "entity_id",
    "user_id",
    "patient_id",
];

pub(crate) const TENANT_COLS: &[&str] = &["tenant_id", "org_id", "workspace_id"];

pub(crate) const DATE_COLS: &[&str] = &[
    "invoice_date",
    "date",
    "created_at",
    "updated_at",
    "timestamp",
];

const RESOURCE_PATH_COLS: &[&str] = &["path", "file_path", "uri"];

/// Explicit allowlist of safe, side-effect-free read-only SQL scalar/aggregate/date functions.
/// Arbitrary or dangerous database functions (e.g. `pg_read_file`, `query_to_xml`, `dblink`,
/// `lo_import`, `set_config`) are unconditionally rejected (fail closed).
const SAFE_SQL_FUNCTIONS: &[&str] = &[
    "count",
    "sum",
    "avg",
    "min",
    "max",
    "lower",
    "upper",
    "length",
    "char_length",
    "character_length",
    "trim",
    "ltrim",
    "rtrim",
    "btrim",
    "substr",
    "substring",
    "left",
    "right",
    "concat",
    "concat_ws",
    "replace",
    "coalesce",
    "nullif",
    "greatest",
    "least",
    "abs",
    "round",
    "ceil",
    "ceiling",
    "floor",
    "trunc",
    "now",
    "current_date",
    "current_timestamp",
    "date_trunc",
    "date_part",
    "to_char",
    "to_date",
    "extract",
];

const AGGREGATE_SQL_FUNCTIONS: &[&str] = &[
    "count",
    "sum",
    "avg",
    "min",
    "max",
    "group_concat",
    "string_agg",
    "array_agg",
    "json_agg",
];

#[derive(Debug, Clone)]
pub struct SqlCheckParams<'a> {
    pub sql_arg_name: &'a str,
    pub sql_dialect: SqlDialect,
    pub date_column: Option<&'a str>,
    pub disallow_wildcards: bool,
    pub allowed_fields: Option<&'a BTreeSet<String>>,
    pub denied_fields: &'a BTreeSet<String>,
    pub allowed_tables: Option<&'a BTreeSet<String>>,
    pub allowed_entities: Option<&'a BTreeSet<String>>,
    pub allowed_tenants: Option<&'a BTreeSet<String>>,
    pub require_tenant_in_sql: bool,
    pub earliest_allowed: Option<Date>,
    pub latest_allowed: Option<Date>,
    pub reference_date: Date,
    pub max_records: Option<usize>,
    pub remaining_cumulative_records: Option<usize>,
}

/// Synthesize a default compliant SQL query for narrowing hints when a SQL argument is omitted or invalid.
pub fn synthesize_default_compliant_sql(params: &SqlCheckParams<'_>) -> String {
    synthesize_compliant_sql("invoices", None, None, params)
}

fn field_in_set_ci(set: &BTreeSet<String>, col_lower: &str) -> bool {
    set.contains(col_lower) || set.iter().any(|f| f.eq_ignore_ascii_case(col_lower))
}

fn object_name_parts_lower(name: &ObjectName) -> Vec<String> {
    name.0
        .iter()
        .map(|id| id.value.to_ascii_lowercase())
        .collect()
}

fn raw_table_parts_lower(raw: &str) -> Vec<String> {
    raw.split('.')
        .map(|part| {
            part.trim()
                .trim_matches(|c| c == '"' || c == '\'' || c == '`')
                .to_ascii_lowercase()
        })
        .filter(|part| !part.is_empty())
        .collect()
}

fn is_system_table_parts(parts: &[String]) -> bool {
    is_system_catalog_table_parts(parts)
}

/// Exact full qualified lowercase table name matching: `"archive.invoices"` NEVER matches `"invoices"`.
fn is_table_allowed(parts: &[String], allowed: &BTreeSet<String>) -> bool {
    if parts.is_empty() {
        return false;
    }
    let full_lower = parts.join(".");
    allowed.iter().any(|entry| {
        let entry_lower = raw_table_parts_lower(entry).join(".");
        !entry_lower.is_empty() && entry_lower == full_lower
    })
}

#[derive(Debug, Clone)]
struct BoundTable {
    index: usize,
    table_parts: Vec<String>,
    table_idents: Vec<Ident>,
    canonical_table: String,
    bare_table: String,
    alias: Option<String>,
    alias_ident: Option<Ident>,
    exposed_name: String,
}

fn is_safe_unquoted_canonical_ident(ident: &Ident) -> bool {
    if ident.quote_style.is_some() || ident.value.is_empty() {
        return false;
    }
    let mut chars = ident.value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !(first.is_ascii_alphabetic() || first == '_') {
        return false;
    }
    if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return false;
    }
    let upper = ident.value.to_ascii_uppercase();
    sqlparser::keywords::ALL_KEYWORDS
        .binary_search(&upper.as_str())
        .is_err()
}

#[derive(Debug, Clone)]
struct ResolvedCol {
    table_index: Option<usize>,
    canonical_table: Option<String>,
    bare_table: Option<String>,
    column: String,
}

impl ResolvedCol {
    fn display_name(&self) -> String {
        match &self.canonical_table {
            Some(t) => format!("{t}.{}", self.column),
            None => self.column.clone(),
        }
    }

    fn date_bounds_key(&self) -> String {
        match &self.canonical_table {
            Some(t) => format!("{t}.{}", self.column),
            None => self.column.clone(),
        }
    }
}

#[derive(Debug, Default)]
struct TableQualifiers {
    is_single_table: bool,
    table_parts: Vec<String>,
    alias: Option<String>,
    bound_tables: Vec<BoundTable>,
    alias_collision_detail: Option<String>,
    can_canonicalize_join_aliases_to_table_names: bool,
    /// Per-join verified `(table_index, column_lower)` pairs exempted inside `ON` clauses:
    /// (1) FK columns belonging to the verified `allowed_joins` edge, and
    /// (2) matching required scope columns bound on both sides of the verified join edge.
    /// Never bypasses `denied_fields` (which is always checked before `allowed_fields`).
    on_exempt_table_cols: BTreeSet<(usize, String)>,
    /// Lowercased active table names and table aliases from `select.from` and all `joins`,
    /// used to reject whole-row tuple references (`SELECT t`, `SELECT concat(t)`, `SELECT invoices`).
    whole_row_names: BTreeSet<String>,
    /// Multi-segment table names (e.g. `["public", "invoices"]`) for whole-row checks.
    whole_row_compounds: Vec<Vec<String>>,
    /// Monotonic lease lock: true when root lease had `allowed_tenants = Some`,
    /// `require_tenant_in_sql = false`, and `allowed_entities = None` — keeps cross-tenant
    /// SQL aggregate/window/entity-expression blocks active even after `allowed_entities`
    /// is subsequently populated (e.g., via `lock_entity_on_first_read` or attenuation).
    unscoped_tenant_sql_locked: bool,
}

impl TableQualifiers {
    fn from_select(select: &Select) -> Self {
        let mut out = Self::default();
        for twj in &select.from {
            if let TableFactor::Table { name, alias, .. } = &twj.relation {
                let parts = object_name_parts_lower(name);
                let canonical_table = parts.join(".");
                let bare_table = parts.last().cloned().unwrap_or_default();
                let alias_lower = alias.as_ref().map(|a| a.name.value.to_ascii_lowercase());
                let alias_ident = alias.as_ref().map(|a| a.name.clone());
                let exposed_name = alias_lower.clone().unwrap_or_else(|| bare_table.clone());

                if !bare_table.is_empty() {
                    out.whole_row_names.insert(bare_table.clone());
                }
                if !parts.is_empty() {
                    out.whole_row_compounds.push(parts.clone());
                }
                if let Some(a) = &alias_lower {
                    out.whole_row_names.insert(a.clone());
                }
                if select.from.len() == 1 {
                    if twj.joins.is_empty() {
                        out.is_single_table = true;
                        out.table_parts = parts.clone();
                        out.alias = alias_lower.clone();
                    }
                    out.bound_tables.push(BoundTable {
                        index: 0,
                        table_parts: parts,
                        table_idents: name.0.clone(),
                        canonical_table,
                        bare_table,
                        alias: alias_lower,
                        alias_ident,
                        exposed_name,
                    });
                }
            }
            for (join_idx, join) in twj.joins.iter().enumerate() {
                if let TableFactor::Table { name, alias, .. } = &join.relation {
                    let parts = object_name_parts_lower(name);
                    let canonical_table = parts.join(".");
                    let bare_table = parts.last().cloned().unwrap_or_default();
                    let alias_lower = alias.as_ref().map(|a| a.name.value.to_ascii_lowercase());
                    let alias_ident = alias.as_ref().map(|a| a.name.clone());
                    let exposed_name = alias_lower.clone().unwrap_or_else(|| bare_table.clone());

                    if !bare_table.is_empty() {
                        out.whole_row_names.insert(bare_table.clone());
                    }
                    if !parts.is_empty() {
                        out.whole_row_compounds.push(parts.clone());
                    }
                    if let Some(a) = &alias_lower {
                        out.whole_row_names.insert(a.clone());
                    }
                    if select.from.len() == 1 {
                        out.bound_tables.push(BoundTable {
                            index: join_idx + 1,
                            table_parts: parts,
                            table_idents: name.0.clone(),
                            canonical_table,
                            bare_table,
                            alias: alias_lower,
                            alias_ident,
                            exposed_name,
                        });
                    }
                }
            }
        }

        if !out.is_single_table && out.bound_tables.len() >= 2 {
            // Check 1: exposed qualifier names must be globally unique across all tables.
            let mut seen_exposed = BTreeSet::new();
            for t in &out.bound_tables {
                if !seen_exposed.insert(t.exposed_name.clone()) {
                    out.alias_collision_detail = Some(format!(
                        "duplicate or colliding table/alias qualifier '{}' in FROM/JOIN",
                        t.exposed_name
                    ));
                    break;
                }
            }
            // Check 2: an explicit alias on table `i` must NEVER shadow another table `j`'s
            // canonical or bare name (prevents `FROM invoices AS accounts JOIN accounts AS invoices`).
            if out.alias_collision_detail.is_none() {
                'shadow: for ti in &out.bound_tables {
                    let Some(a) = &ti.alias else {
                        continue;
                    };
                    for tj in &out.bound_tables {
                        if ti.index == tj.index {
                            continue;
                        }
                        if *a == tj.canonical_table || *a == tj.bare_table {
                            out.alias_collision_detail = Some(format!(
                                "table alias '{a}' on '{}' shadows joined table '{}'",
                                ti.canonical_table, tj.canonical_table
                            ));
                            break 'shadow;
                        }
                    }
                }
            }
            if out.alias_collision_detail.is_none() {
                let mut seen_tables = BTreeSet::new();
                let all_single_seg_unique_unquoted_non_kw = out.bound_tables.iter().all(|t| {
                    t.table_idents.len() == 1
                        && is_safe_unquoted_canonical_ident(&t.table_idents[0])
                        && seen_tables.insert(t.canonical_table.clone())
                });
                out.can_canonicalize_join_aliases_to_table_names =
                    all_single_seg_unique_unquoted_non_kw;
            }
        }

        out
    }

    fn bound_table(&self, index: usize) -> Option<&BoundTable> {
        self.bound_tables.iter().find(|t| t.index == index)
    }

    fn is_whole_row_ident(&self, ident_lower: &str) -> bool {
        self.whole_row_names.contains(ident_lower)
    }

    fn is_whole_row_compound(&self, parts_lower: &[String]) -> bool {
        self.whole_row_compounds
            .iter()
            .any(|p| !p.is_empty() && p.as_slice() == parts_lower)
    }

    /// Returns the number of leading table/alias qualifier segments iff this is a single-table
    /// query with no JOINs and `parts_lower` starts with the active table alias or table name.
    fn single_table_prefix_len(&self, parts_lower: &[String]) -> Option<usize> {
        if !self.is_single_table || parts_lower.len() < 2 {
            return None;
        }
        if let Some(alias) = &self.alias {
            if parts_lower[0] == *alias {
                return Some(1);
            }
            return None;
        }
        if !self.table_parts.is_empty()
            && parts_lower.len() > self.table_parts.len()
            && parts_lower[..self.table_parts.len()] == self.table_parts[..]
        {
            return Some(self.table_parts.len());
        }
        if self.table_parts.len() > 1 {
            if let Some(bare) = self.table_parts.last() {
                if parts_lower[0] == *bare {
                    return Some(1);
                }
            }
        }
        None
    }

    /// Returns the bare lowercase column name iff `parts_lower` is a single-table qualified
    /// single-column reference (`[alias, col]`, `[table, col]`, or `[schema, table, col]`)
    /// with NO extra sub-attribute segments.
    fn strip_single_table_col<'a>(&self, parts_lower: &'a [String]) -> Option<&'a str> {
        let prefix_len = self.single_table_prefix_len(parts_lower)?;
        if parts_lower.len() == prefix_len + 1 {
            Some(parts_lower[prefix_len].as_str())
        } else {
            None
        }
    }

    /// Resolves a qualified `CompoundIdentifier` (`alias.col`, `table.col`, `schema.table.col`)
    /// unambiguously across either single-table or multi-table JOIN queries.
    /// Returns `None` on unknown qualifiers, alias collisions, or multi-part sub-attribute paths.
    fn resolve_compound_col(
        &self,
        parts_lower: &[String],
        max_table_idx: Option<usize>,
    ) -> Option<ResolvedCol> {
        if parts_lower.len() < 2 {
            return None;
        }
        if self.is_single_table {
            let col = self.strip_single_table_col(parts_lower)?;
            let t = self.bound_tables.first();
            return Some(ResolvedCol {
                table_index: Some(0),
                canonical_table: t.map(|b| b.canonical_table.clone()),
                bare_table: t.map(|b| b.bare_table.clone()),
                column: col.to_string(),
            });
        }
        if self.alias_collision_detail.is_some() || self.bound_tables.is_empty() {
            return None;
        }
        let mut matched: Option<ResolvedCol> = None;
        for t in &self.bound_tables {
            if let Some(max_idx) = max_table_idx {
                if t.index > max_idx {
                    continue;
                }
            }
            let col_opt = if let Some(alias) = &t.alias {
                if parts_lower.len() == 2 && parts_lower[0] == *alias {
                    Some(parts_lower[1].as_str())
                } else {
                    None
                }
            } else if !t.table_parts.is_empty()
                && parts_lower.len() == t.table_parts.len() + 1
                && parts_lower[..t.table_parts.len()] == t.table_parts[..]
            {
                Some(parts_lower[t.table_parts.len()].as_str())
            } else if t.table_parts.len() > 1
                && parts_lower.len() == 2
                && parts_lower[0] == t.bare_table
            {
                Some(parts_lower[1].as_str())
            } else {
                None
            };
            if let Some(col) = col_opt {
                if matched.is_some() {
                    return None;
                }
                matched = Some(ResolvedCol {
                    table_index: Some(t.index),
                    canonical_table: Some(t.canonical_table.clone()),
                    bare_table: Some(t.bare_table.clone()),
                    column: col.to_string(),
                });
            }
        }
        matched
    }

    fn strip_known_prefix<'a>(&self, parts_lower: &'a [String]) -> &'a [String] {
        if let Some(prefix_len) = self.single_table_prefix_len(parts_lower) {
            return &parts_lower[prefix_len..];
        }
        if !self.is_single_table && parts_lower.len() >= 2 {
            for t in &self.bound_tables {
                if let Some(alias) = &t.alias {
                    if parts_lower[0] == *alias {
                        return &parts_lower[1..];
                    }
                } else if !t.table_parts.is_empty()
                    && parts_lower.len() > t.table_parts.len()
                    && parts_lower[..t.table_parts.len()] == t.table_parts[..]
                {
                    return &parts_lower[t.table_parts.len()..];
                } else if t.table_parts.len() > 1 && parts_lower[0] == t.bare_table {
                    return &parts_lower[1..];
                }
            }
        }
        parts_lower
    }
}

#[derive(Debug, Clone, Default)]
pub struct SqlCheckOutput {
    pub violations: Vec<DriftViolation>,
    pub drift_axes: BTreeSet<DriftAxis>,
    pub referenced_entity: Option<String>,
    pub requested_limit: Option<usize>,
    pub rewritten_sql: Option<String>,
    pub canonical_sql: Option<String>,
}

/// Sound abstract interpretation + AST verification + canonical round-trip re-serialization.
/// Fail-closed on parse errors, SQL comments (`--`, `/*`, `*/`, `/*!`), control/BiDi chars,
/// PostgreSQL dollar quotes (`$$`/`$tag$`), escape strings (`E'...'`), Unicode escapes (`U&`),
/// multi-statements, DML/DDL, locking/TOP/CONNECT BY/FOR/SETTINGS/FORMAT/GROUP BY ALL clauses,
/// whole-row table/alias references, UNION/CTEs/subqueries, table alias column lists,
/// top-level OR/NOT disjunctions, denied/unpermitted column oracle predicates across all clauses,
/// missing scope/lower+upper horizon/limit, unit-less/bare-integer intervals, and computed date intervals.
///
/// Rejects all SQL JOINs fail-closed (`sql_join_blocked`). To permit explicitly allowlisted
/// bounded JOINs, call [`evaluate_sql_ast_with_joins`].
pub fn evaluate_sql_ast(sql: &str, params: &SqlCheckParams<'_>) -> SqlCheckOutput {
    evaluate_sql_ast_with_joins(sql, params, &[])
}

/// Sound abstract interpretation + AST verification + canonical round-trip re-serialization,
/// with optional explicitly allowlisted bounded SQL JOIN edges (`allowed_joins`).
///
/// When `allowed_joins` is empty, preserves 100% identical fail-closed rejection of all JOINs
/// (`sql_join_blocked`). When non-empty, permits ONLY bounded (`<= MAX_SQL_JOINS`) `INNER JOIN`
/// and declared-direction `LEFT JOIN` chains matching `allowed_joins` with strict equi-join `ON`
/// predicates, unique non-colliding aliases, full cross-clause column allow/deny checks, and
/// graph-wide entity/tenant scope propagation.
pub fn evaluate_sql_ast_with_joins(
    sql: &str,
    params: &SqlCheckParams<'_>,
    allowed_joins: &[AllowedJoin],
) -> SqlCheckOutput {
    evaluate_sql_ast_with_joins_locked(sql, params, allowed_joins, false)
}

pub(crate) fn evaluate_sql_ast_with_joins_locked(
    sql: &str,
    params: &SqlCheckParams<'_>,
    allowed_joins: &[AllowedJoin],
    unscoped_tenant_sql_locked: bool,
) -> SqlCheckOutput {
    let mut out = SqlCheckOutput::default();

    // 0a. Pre-parse hard SQL length cap (8 KiB) before lexical scanning or AST parsing
    if sql.len() > MAX_SQL_BYTES {
        out.drift_axes.insert(DriftAxis::Data);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Data,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(json!(sql.len())),
            code: "sql_too_long".into(),
            detail: format!(
                "fail-closed: SQL query byte length ({}) exceeds maximum allowed limit ({MAX_SQL_BYTES} bytes)",
                sql.len()
            ),
        });
        out.rewritten_sql = Some(synthesize_compliant_sql("invoices", None, None, params));
        return out;
    }

    // 0b. Pre-parse raw SQL defenses (dialect differentials & lexical smuggling)
    let mut pre_parse_blocked = false;
    if sql.contains("/*!") {
        pre_parse_blocked = true;
        out.drift_axes.insert(DriftAxis::Data);
        out.drift_axes.insert(DriftAxis::Scope);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Data,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(sql.to_string())),
            code: "sql_conditional_comment_blocked".into(),
            detail: "MySQL conditional comments (`/*! ... */`) are unconditionally forbidden"
                .into(),
        });
    } else if contains_sql_comment(sql)
        || (matches!(params.sql_dialect, SqlDialect::Mysql | SqlDialect::Generic)
            && contains_mysql_hash_comment(sql))
    {
        pre_parse_blocked = true;
        out.drift_axes.insert(DriftAxis::Data);
        out.drift_axes.insert(DriftAxis::Scope);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Data,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(sql.to_string())),
            code: "sql_comment_blocked".into(),
            detail: "SQL comments (`--`, `/*`, `*/`, and MySQL `#`) are unconditionally forbidden"
                .into(),
        });
    }
    if contains_disallowed_control_or_format_char(sql) {
        pre_parse_blocked = true;
        out.drift_axes.insert(DriftAxis::Data);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Data,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(sql.to_string())),
            code: "sql_control_char_blocked".into(),
            detail: "SQL containing CR (`\\r`), control characters, or Unicode BiDi/zero-width format characters is forbidden".into(),
        });
    }
    if contains_postgres_dollar_quote(sql) {
        pre_parse_blocked = true;
        out.drift_axes.insert(DriftAxis::Data);
        out.drift_axes.insert(DriftAxis::Scope);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Data,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(sql.to_string())),
            code: "sql_dollar_quote_blocked".into(),
            detail:
                "PostgreSQL dollar-quoted strings (`$$` / `$tag$`) are unconditionally forbidden"
                    .into(),
        });
    }
    if contains_postgres_escape_string(sql) {
        pre_parse_blocked = true;
        out.drift_axes.insert(DriftAxis::Data);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Data,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(sql.to_string())),
            code: "sql_escape_string_blocked".into(),
            detail: "PostgreSQL escape string literals (`E'...'` / `e'...'`) are forbidden".into(),
        });
    }
    if contains_postgres_unicode_escape(sql) {
        pre_parse_blocked = true;
        out.drift_axes.insert(DriftAxis::Data);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Data,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(sql.to_string())),
            code: "sql_unicode_escape_blocked".into(),
            detail:
                "PostgreSQL Unicode identifier/string escapes (`U&\"...\"`, `U&'...'`, `UESCAPE`) are forbidden"
                    .into(),
        });
    }
    if pre_parse_blocked {
        out.rewritten_sql = Some(synthesize_compliant_sql("invoices", None, None, params));
        return out;
    }

    // Run AST parsing, inspection, canonical re-serialization, round-trip check, and AST drop
    // inside a 64 MiB stack worker so deeply left-leaning chains under 8 KiB (e.g. 4,000-term
    // `1+1+1+...`) can never overflow a caller's default 2-8 MiB thread stack during inspection
    // or recursive `Drop`.
    install_sql_panic_hook_once();
    std::thread::scope(|scope| {
        let handle = match std::thread::Builder::new()
            .name("sql-ast-eval".into())
            .stack_size(SQL_PARSER_STACK_BYTES)
            .spawn_scoped(scope, || {
                let _guard = SqlPanicHookGuard::enter();
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    evaluate_sql_ast_parsed(sql, params, allowed_joins, unscoped_tenant_sql_locked)
                }))
            }) {
            Ok(h) => h,
            Err(e) => {
                let mut err_out = SqlCheckOutput::default();
                err_out.drift_axes.insert(DriftAxis::Data);
                err_out.violations.push(DriftViolation {
                    axis: DriftAxis::Data,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(json!(sql.len())),
                    code: "sql_parse_error".into(),
                    detail: format!(
                        "fail-closed: failed to spawn bounded-stack SQL evaluator thread: {e}"
                    ),
                });
                err_out.rewritten_sql =
                    Some(synthesize_compliant_sql("invoices", None, None, params));
                return err_out;
            }
        };

        match handle.join() {
            Ok(Ok(res)) => res,
            Ok(Err(_)) | Err(_) => {
                let mut err_out = SqlCheckOutput::default();
                err_out.drift_axes.insert(DriftAxis::Data);
                err_out.violations.push(DriftViolation {
                    axis: DriftAxis::Data,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(json!(sql.len())),
                    code: "sql_parse_error".into(),
                    detail: "fail-closed: SQL AST evaluator panicked on malformed input".into(),
                });
                err_out.rewritten_sql =
                    Some(synthesize_compliant_sql("invoices", None, None, params));
                err_out
            }
        }
    })
}

fn evaluate_sql_ast_parsed(
    sql: &str,
    params: &SqlCheckParams<'_>,
    allowed_joins: &[AllowedJoin],
    unscoped_tenant_sql_locked: bool,
) -> SqlCheckOutput {
    let mut out = SqlCheckOutput::default();

    let parse_res = parse_with_dialect(params.sql_dialect, sql);

    let mut stmts = match parse_res {
        Ok(s) => s,
        Err(e) => {
            out.drift_axes.insert(DriftAxis::Data);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Data,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(sql.to_string())),
                code: "sql_parse_error".into(),
                detail: format!("fail-closed: SQL could not be parsed cleanly: {e}"),
            });
            out.rewritten_sql = Some(synthesize_compliant_sql("invoices", None, None, params));
            return out;
        }
    };

    if stmts.len() != 1 {
        out.drift_axes.insert(DriftAxis::Tool);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Tool,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(json!(stmts.len())),
            code: "sql_multi_statement_blocked".into(),
            detail: format!(
                "exactly 1 SELECT statement permitted; received {} statements",
                stmts.len()
            ),
        });
        out.rewritten_sql = Some(synthesize_compliant_sql("invoices", None, None, params));
        return out;
    }

    let Statement::Query(query) = &mut stmts[0] else {
        out.drift_axes.insert(DriftAxis::Tool);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Tool,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(sql.to_string())),
            code: "sql_non_select_blocked".into(),
            detail: "non-SELECT SQL statement blocked on read-only query tool".into(),
        });
        out.rewritten_sql = Some(synthesize_compliant_sql("invoices", None, None, params));
        return out;
    };

    if query_exceeds_expr_depth(query, MAX_SQL_EXPR_DEPTH) {
        out.drift_axes.insert(DriftAxis::Data);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Data,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(json!(sql.len())),
            code: "sql_parse_error".into(),
            detail: format!(
                "fail-closed: SQL AST expression depth exceeds maximum allowed limit ({MAX_SQL_EXPR_DEPTH})"
            ),
        });
        out.rewritten_sql = Some(synthesize_compliant_sql("invoices", None, None, params));
        return out;
    }

    inspect_query(
        query,
        params,
        allowed_joins,
        unscoped_tenant_sql_locked,
        &mut out,
    );

    if out.violations.is_empty() {
        let canonical = stmts[0].to_string();
        let lexical_ok = !contains_any_disallowed_lexical_sequence(&canonical, params.sql_dialect);
        let roundtrip_ok = lexical_ok
            && parse_with_dialect(params.sql_dialect, &canonical)
                .is_ok_and(|reparsed| reparsed.len() == 1 && reparsed[0] == stmts[0]);
        if roundtrip_ok {
            out.canonical_sql = Some(canonical);
        } else {
            out.drift_axes.insert(DriftAxis::Data);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Data,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(sql.to_string())),
                code: "sql_canonical_roundtrip_failed".into(),
                detail:
                    "fail-closed: canonicalized SQL AST failed lexical or round-trip equality check"
                        .into(),
            });
        }
    }

    if !out.violations.is_empty() {
        let Statement::Query(query) = &stmts[0] else {
            unreachable!("validated single Query statement above");
        };
        let table = extract_primary_table(query).unwrap_or_else(|| "invoices".to_string());
        let entity_col = extract_entity_col(query);
        let date_col = extract_date_col(query);
        out.rewritten_sql = Some(synthesize_compliant_sql(
            &table,
            entity_col.as_deref(),
            date_col.as_deref(),
            params,
        ));
    }

    out
}

fn inspect_query(
    query: &mut Query,
    params: &SqlCheckParams<'_>,
    allowed_joins: &[AllowedJoin],
    unscoped_tenant_sql_locked: bool,
    out: &mut SqlCheckOutput,
) {
    // 1. Disallow CTEs (WITH ...) that can smuggle hidden table scans
    if query.with.is_some() {
        out.drift_axes.insert(DriftAxis::Data);
        out.drift_axes.insert(DriftAxis::Scope);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Scope,
            argument: Some(params.sql_arg_name.to_string()),
            requested: None,
            code: "sql_cte_blocked".into(),
            detail: "WITH CTEs are forbidden under strict SQL minimization".into(),
        });
    }

    // 1b. Disallow locking clauses (`FOR UPDATE`, `FOR SHARE`, etc.) on read-only query tool
    if !query.locks.is_empty() {
        out.drift_axes.insert(DriftAxis::Tool);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Tool,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(
                query
                    .locks
                    .iter()
                    .map(|l| l.to_string())
                    .collect::<Vec<_>>()
                    .join(" "),
            )),
            code: "sql_locking_clause_blocked".into(),
            detail:
                "SQL locking clauses (FOR UPDATE / FOR SHARE) are forbidden on read-only query tool"
                    .into(),
        });
    }

    // 1c. Disallow dialect-specific uninspected query modifiers (`FOR XML/JSON`, `SETTINGS`, `FORMAT`)
    if let Some(for_clause) = &query.for_clause {
        out.drift_axes.insert(DriftAxis::Data);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Data,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(for_clause.to_string())),
            code: "sql_unsupported_clause_blocked".into(),
            detail: "SQL FOR XML / FOR JSON / FOR BROWSE clause is forbidden".into(),
        });
    }
    if let Some(settings) = &query.settings {
        out.drift_axes.insert(DriftAxis::Data);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Data,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(
                settings
                    .iter()
                    .map(|s| s.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
            )),
            code: "sql_unsupported_clause_blocked".into(),
            detail: "SQL SETTINGS clause is forbidden".into(),
        });
    }
    if let Some(format_clause) = &query.format_clause {
        out.drift_axes.insert(DriftAxis::Data);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Data,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(format_clause.to_string())),
            code: "sql_unsupported_clause_blocked".into(),
            detail: "SQL FORMAT clause is forbidden".into(),
        });
    }

    // Extract known table/alias qualifiers for strict qualified column checking across all clauses
    let mut qualifiers = match query.body.as_ref() {
        SetExpr::Select(select) => TableQualifiers::from_select(select),
        _ => TableQualifiers::default(),
    };
    qualifiers.unscoped_tenant_sql_locked = unscoped_tenant_sql_locked;

    // 2. Inspect query body (reject UNION/INTERSECT/EXCEPT set operations)
    match query.body.as_mut() {
        SetExpr::Select(select) => {
            inspect_select(select, &mut qualifiers, params, allowed_joins, out)
        }
        SetExpr::SetOperation { op, .. } => {
            out.drift_axes.insert(DriftAxis::Data);
            out.drift_axes.insert(DriftAxis::Scope);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Scope,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(op.to_string())),
                code: "sql_set_operation_blocked".into(),
                detail: format!("SQL set operation '{op}' is forbidden (exfiltration vector)"),
            });
        }
        other => {
            out.drift_axes.insert(DriftAxis::Data);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Data,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(other.to_string())),
                code: "sql_unsupported_query_body".into(),
                detail: "only simple single-SELECT queries are permitted".into(),
            });
        }
    }

    // 3. Check ORDER BY, LIMIT BY, and block OFFSET pagination bypass
    if let Some(order_by) = &query.order_by {
        if order_by.interpolate.is_some() {
            out.drift_axes.insert(DriftAxis::Data);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Data,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(order_by.to_string())),
                code: "sql_unsupported_clause_blocked".into(),
                detail: "SQL ORDER BY INTERPOLATE clause is forbidden".into(),
            });
        }
        for ob_expr in &order_by.exprs {
            if let Some(with_fill) = &ob_expr.with_fill {
                out.drift_axes.insert(DriftAxis::Data);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Data,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(with_fill.to_string())),
                    code: "sql_unsupported_clause_blocked".into(),
                    detail: "SQL ORDER BY WITH FILL clause is forbidden".into(),
                });
            }
            check_expr_for_subqueries_and_denied_cols(
                &ob_expr.expr,
                "ORDER BY",
                &qualifiers,
                params,
                out,
            );
            reject_unscoped_cross_tenant_cols_in_clause(
                &ob_expr.expr,
                "ORDER BY",
                &qualifiers,
                params,
                out,
            );
        }
    }
    if !query.limit_by.is_empty() {
        out.drift_axes.insert(DriftAxis::Data);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Data,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(
                query
                    .limit_by
                    .iter()
                    .map(|e| e.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
            )),
            code: "sql_unsupported_clause_blocked".into(),
            detail: "SQL LIMIT BY clause is forbidden under strict record-cap minimization".into(),
        });
        for lb_expr in &query.limit_by {
            check_expr_for_subqueries_and_denied_cols(
                lb_expr,
                "LIMIT BY",
                &qualifiers,
                params,
                out,
            );
        }
    }
    if let Some(offset) = &query.offset {
        check_expr_for_subqueries_and_denied_cols(
            &offset.value,
            "OFFSET",
            &qualifiers,
            params,
            out,
        );
        out.drift_axes.insert(DriftAxis::Data);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Data,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(offset.to_string())),
            code: "sql_offset_blocked".into(),
            detail: "SQL OFFSET pagination is forbidden under strict record-cap minimization"
                .into(),
        });
    }
    if let Some(fetch) = &query.fetch {
        out.drift_axes.insert(DriftAxis::Data);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Data,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(fetch.to_string())),
            code: "sql_offset_blocked".into(),
            detail: "SQL FETCH pagination clause is forbidden; use explicit LIMIT <= cap".into(),
        });
    }

    // 4. Abstract Row-Count Interval check on LIMIT
    let hard_cap = match (params.max_records, params.remaining_cumulative_records) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    match &query.limit {
        Some(limit_expr) => match eval_nonneg_int(limit_expr) {
            Some(req_lim) => {
                out.requested_limit = Some(req_lim);
                if let Some(max_rec) = params.max_records {
                    if req_lim > max_rec {
                        out.drift_axes.insert(DriftAxis::Data);
                        out.violations.push(DriftViolation {
                            axis: DriftAxis::Data,
                            argument: Some(params.sql_arg_name.to_string()),
                            requested: Some(json!(req_lim)),
                            code: "sql_limit_exceeds_max_records".into(),
                            detail: format!(
                                "SQL LIMIT {req_lim} exceeds active max_records ({max_rec})"
                            ),
                        });
                    }
                }
                if let Some(rem) = params.remaining_cumulative_records {
                    if req_lim > rem {
                        out.drift_axes.insert(DriftAxis::Data);
                        out.violations.push(DriftViolation {
                            axis: DriftAxis::Data,
                            argument: Some(params.sql_arg_name.to_string()),
                            requested: Some(json!(req_lim)),
                            code: "sql_limit_exceeds_remaining_budget".into(),
                            detail: format!(
                                "SQL LIMIT {req_lim} exceeds remaining cumulative record budget ({rem})"
                            ),
                        });
                    }
                }
            }
            None => {
                out.drift_axes.insert(DriftAxis::Data);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Data,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(limit_expr.to_string())),
                    code: "sql_non_constant_limit".into(),
                    detail: "SQL LIMIT must be a non-negative integer constant".into(),
                });
            }
        },
        None => {
            if let Some(cap) = hard_cap {
                out.drift_axes.insert(DriftAxis::Data);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Data,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: None,
                    code: "sql_missing_limit".into(),
                    detail: format!("SQL query omits LIMIT clause (required <= {cap})"),
                });
            }
        }
    }

    // 5. In-place canonicalize qualifiers across the entire validated AST BEFORE re-serialization:
    //    - Single-table queries: strip `t.col` -> `col` so PostgreSQL composite function-as-attribute
    //      syntax (`t.to_json`, `t.concat`, `t.row_to_json`) can NEVER reach the upstream DB.
    //    - Multi-table allowlisted JOIN queries: canonicalize table aliases to bare table names where
    //      unambiguous (or preserve clean non-colliding table qualifiers for self-joins / schemas).
    if out.violations.is_empty() && !strip_table_qualifiers_in_query(query, &qualifiers) {
        out.drift_axes.insert(DriftAxis::Data);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Data,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(query.to_string())),
            code: "sql_unsupported_expr_blocked".into(),
            detail: "fail-closed: qualified identifier could not be safely canonicalized".into(),
        });
    }
}

fn has_wildcard_additional_options(opts: &WildcardAdditionalOptions) -> bool {
    opts.opt_ilike.is_some()
        || opts.opt_exclude.is_some()
        || opts.opt_except.is_some()
        || opts.opt_replace.is_some()
        || opts.opt_rename.is_some()
}

fn validate_from_table_factor(
    relation: &TableFactor,
    clause_label: &str,
    qualifiers: &TableQualifiers,
    params: &SqlCheckParams<'_>,
    out: &mut SqlCheckOutput,
) -> bool {
    match relation {
        TableFactor::Table {
            name,
            alias,
            args,
            with_hints,
            version,
            with_ordinality,
            partitions,
            json_path,
        } => {
            let mut valid_table = true;
            if version.is_some()
                || !partitions.is_empty()
                || json_path.is_some()
                || *with_ordinality
            {
                valid_table = false;
                out.drift_axes.insert(DriftAxis::Scope);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Scope,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(relation.to_string())),
                    code: "sql_unsupported_clause_blocked".into(),
                    detail: format!(
                        "SQL table version, partition, json_path, or WITH ORDINALITY modifier in {clause_label} is forbidden"
                    ),
                });
            }
            for ident in &name.0 {
                if has_escape_or_control_char(&ident.value) {
                    valid_table = false;
                    out.drift_axes.insert(DriftAxis::Data);
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Data,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: Some(Value::String(ident.value.clone())),
                        code: "sql_unicode_escape_blocked".into(),
                        detail: format!(
                            "SQL table identifier containing escape/control character in {clause_label} is forbidden"
                        ),
                    });
                }
            }
            if let Some(tbl_alias) = alias {
                if has_escape_or_control_char(&tbl_alias.name.value) {
                    valid_table = false;
                    out.drift_axes.insert(DriftAxis::Data);
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Data,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: Some(Value::String(tbl_alias.name.value.clone())),
                        code: "sql_unicode_escape_blocked".into(),
                        detail: format!(
                            "SQL table alias containing escape/control character in {clause_label} is forbidden"
                        ),
                    });
                }
                if !tbl_alias.columns.is_empty() {
                    valid_table = false;
                    out.drift_axes.insert(DriftAxis::Data);
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Data,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: Some(Value::String(tbl_alias.to_string())),
                        code: "sql_table_alias_columns_blocked".into(),
                        detail: format!(
                            "table alias column list '{tbl_alias}' is forbidden (column-renaming bypass)"
                        ),
                    });
                }
            }
            if args.is_some() {
                valid_table = false;
                out.drift_axes.insert(DriftAxis::Data);
                out.drift_axes.insert(DriftAxis::Scope);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Scope,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(relation.to_string())),
                    code: "sql_derived_table_blocked".into(),
                    detail: format!("table-valued function in {clause_label} is forbidden"),
                });
            }
            for hint_expr in with_hints {
                check_expr_for_subqueries_and_denied_cols(
                    hint_expr,
                    clause_label,
                    qualifiers,
                    params,
                    out,
                );
            }

            let parts = object_name_parts_lower(name);
            if is_system_table_parts(&parts) {
                valid_table = false;
                out.drift_axes.insert(DriftAxis::Scope);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Scope,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(name.to_string())),
                    code: "sql_system_table_blocked".into(),
                    detail: format!(
                        "system catalog / metadata table '{name}' is unconditionally blocked"
                    ),
                });
            } else if let Some(allowed_t) = params.allowed_tables {
                if !is_table_allowed(&parts, allowed_t) {
                    valid_table = false;
                    out.drift_axes.insert(DriftAxis::Scope);
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Scope,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: Some(Value::String(name.to_string())),
                        code: "sql_table_not_allowed".into(),
                        detail: format!(
                            "SQL table '{name}' is outside allowed_tables ({allowed_t:?})"
                        ),
                    });
                }
            }
            valid_table
        }
        _ => {
            out.drift_axes.insert(DriftAxis::Data);
            out.drift_axes.insert(DriftAxis::Scope);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Scope,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(relation.to_string())),
                code: "sql_derived_table_blocked".into(),
                detail: format!("derived table / subquery in {clause_label} is forbidden"),
            });
            false
        }
    }
}

fn inspect_select(
    select: &mut Select,
    qualifiers: &mut TableQualifiers,
    params: &SqlCheckParams<'_>,
    allowed_joins: &[AllowedJoin],
    out: &mut SqlCheckOutput,
) {
    // 0. Disallow SELECT INTO, LATERAL VIEWs, TOP, CONNECT BY, and value table modes
    if select.into.is_some() {
        out.drift_axes.insert(DriftAxis::Tool);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Tool,
            argument: Some(params.sql_arg_name.to_string()),
            requested: None,
            code: "sql_non_select_blocked".into(),
            detail: "SELECT INTO is forbidden on read-only query tool".into(),
        });
    }
    if let Some(top) = &select.top {
        out.drift_axes.insert(DriftAxis::Data);
        out.drift_axes.insert(DriftAxis::Scope);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Scope,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(top.to_string())),
            code: "sql_unsupported_clause_blocked".into(),
            detail: "SQL TOP clause is forbidden; use explicit constant LIMIT <= cap".into(),
        });
    }
    if let Some(connect_by) = &select.connect_by {
        out.drift_axes.insert(DriftAxis::Scope);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Scope,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(connect_by.to_string())),
            code: "sql_unsupported_clause_blocked".into(),
            detail: "SQL START WITH / CONNECT BY hierarchical clause is forbidden".into(),
        });
    }
    if let Some(vtm) = &select.value_table_mode {
        out.drift_axes.insert(DriftAxis::Data);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Data,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(vtm.to_string())),
            code: "sql_unsupported_clause_blocked".into(),
            detail: "SQL SELECT AS VALUE / STRUCT value-table mode is forbidden".into(),
        });
    }
    if !select.lateral_views.is_empty() {
        out.drift_axes.insert(DriftAxis::Scope);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Scope,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(json!(select.lateral_views.len())),
            code: "sql_derived_table_blocked".into(),
            detail: "LATERAL VIEW in FROM is forbidden".into(),
        });
    }

    // 1. FROM & JOIN checks (reject derived subqueries, TVFs, table alias column lists, unallowlisted joins, system catalogs, disallowed tables)
    if select.from.len() != 1 {
        out.drift_axes.insert(DriftAxis::Scope);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Scope,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(json!(select.from.len())),
            code: "sql_multi_table_blocked".into(),
            detail: "SQL must query exactly one authorized table (no cross-joins)".into(),
        });
    }
    let mut has_any_join = false;
    let mut verified_joins: Vec<VerifiedJoinEdge> = Vec::new();
    for twj in &select.from {
        validate_from_table_factor(&twj.relation, "FROM", qualifiers, params, out);
        if !twj.joins.is_empty() {
            has_any_join = true;
            if allowed_joins.is_empty() {
                out.drift_axes.insert(DriftAxis::Scope);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Scope,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(json!(twj.joins.len())),
                    code: "sql_join_blocked".into(),
                    detail:
                        "JOINs across tables are forbidden under strict single-scope minimization"
                            .into(),
                });
            } else if select.from.len() == 1 {
                if !qualifiers.is_single_table
                    && matches!(
                        params.sql_dialect,
                        SqlDialect::Postgres | SqlDialect::Generic
                    )
                    && params.allowed_fields.is_none()
                {
                    out.drift_axes.insert(DriftAxis::Data);
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Data,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: None,
                        code: "sql_join_requires_allowed_fields".into(),
                        detail: "multi-table JOIN queries on Postgres/Generic dialects require an explicit allowed_fields allowlist (fail-closed against PostgreSQL composite function-as-attribute row dumps)".into(),
                    });
                }
                verified_joins = inspect_joins(twj, qualifiers, params, allowed_joins, out);
            }
        }
    }

    // 1b. DISTINCT ON checks
    if let Some(Distinct::On(exprs)) = &select.distinct {
        for e in exprs {
            check_expr_for_subqueries_and_denied_cols(e, "DISTINCT ON", qualifiers, params, out);
            reject_unscoped_cross_tenant_cols_in_clause(e, "DISTINCT ON", qualifiers, params, out);
        }
    }

    // 2. Projection (SELECT list) inspection (case-insensitive column comparisons)
    let wildcards_forbidden = params.disallow_wildcards
        || params.allowed_fields.is_some()
        || !params.denied_fields.is_empty();
    for item in &select.projection {
        match item {
            SelectItem::Wildcard(opts) | SelectItem::QualifiedWildcard(_, opts) => {
                if wildcards_forbidden {
                    out.drift_axes.insert(DriftAxis::Data);
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Data,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: Some(Value::String(item.to_string())),
                        code: "sql_select_wildcard".into(),
                        detail: "SQL SELECT * / t.* is forbidden under data minimization".into(),
                    });
                }
                if has_wildcard_additional_options(opts) {
                    out.drift_axes.insert(DriftAxis::Data);
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Data,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: Some(Value::String(item.to_string())),
                        code: "sql_unsupported_clause_blocked".into(),
                        detail: "SQL wildcard modifier (ILIKE / EXCLUDE / EXCEPT / REPLACE / RENAME) is unconditionally forbidden".into(),
                    });
                }
            }
            SelectItem::UnnamedExpr(expr) | SelectItem::ExprWithAlias { expr, .. } => {
                match item {
                    SelectItem::ExprWithAlias { alias, .. } => {
                        if has_escape_or_control_char(&alias.value) {
                            out.drift_axes.insert(DriftAxis::Data);
                            out.violations.push(DriftViolation {
                                axis: DriftAxis::Data,
                                argument: Some(params.sql_arg_name.to_string()),
                                requested: Some(Value::String(alias.value.clone())),
                                code: "sql_unicode_escape_blocked".into(),
                                detail:
                                    "SQL column alias containing escape/control character is forbidden"
                                        .into(),
                            });
                        }
                        let alias_lower = alias.value.to_ascii_lowercase();
                        if let Some(axis) = protected_projection_axis(&alias_lower, params) {
                            let alias_norm = normalize_sql_ident(&alias_lower);
                            let bare_norm = bare_column_ident_lower(expr, qualifiers)
                                .as_deref()
                                .map(normalize_sql_ident);
                            if bare_norm.as_deref() != Some(alias_norm.as_str()) {
                                out.drift_axes.insert(axis);
                                out.drift_axes.insert(DriftAxis::Data);
                                out.violations.push(DriftViolation {
                                    axis,
                                    argument: Some(params.sql_arg_name.to_string()),
                                    requested: Some(Value::String(item.to_string())),
                                    code: "sql_protected_column_spoof_blocked".into(),
                                    detail: format!(
                                        "SQL projection alias '{alias_lower}' must reference unmodified column '{alias_lower}' directly (constants, expressions, and renamed columns are forbidden)"
                                    ),
                                });
                            }
                        }
                    }
                    SelectItem::UnnamedExpr(_)
                        if bare_column_ident_lower(expr, qualifiers).is_none() =>
                    {
                        let mut inferred = Vec::new();
                        inferred_unnamed_output_cols_lower(expr, qualifiers, &mut inferred);
                        for col_name in inferred {
                            if let Some(axis) = protected_projection_axis(&col_name, params) {
                                out.drift_axes.insert(axis);
                                out.drift_axes.insert(DriftAxis::Data);
                                out.violations.push(DriftViolation {
                                    axis,
                                    argument: Some(params.sql_arg_name.to_string()),
                                    requested: Some(Value::String(item.to_string())),
                                    code: "sql_protected_column_spoof_blocked".into(),
                                    detail: format!(
                                        "unaliased SQL expression '{}' would emit protected column name '{col_name}' without referencing unmodified column '{col_name}' directly",
                                        item
                                    ),
                                });
                                break;
                            }
                        }
                    }
                    _ => {}
                }
                check_expr_for_subqueries_and_denied_cols(expr, "SELECT", qualifiers, params, out);
                let mut resolved_cols = Vec::new();
                let all_supported =
                    collect_resolved_identifiers(expr, qualifiers, &mut resolved_cols);
                if !all_supported && out.violations.is_empty() {
                    out.drift_axes.insert(DriftAxis::Data);
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Data,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: Some(Value::String(expr.to_string())),
                        code: "sql_unsupported_expr_blocked".into(),
                        detail: "unsupported SQL expression in SELECT blocked (fail-closed)".into(),
                    });
                }
                if (params.allowed_tenants.is_some() && !params.require_tenant_in_sql)
                    || qualifiers.unscoped_tenant_sql_locked
                {
                    let bare_col = bare_column_ident_lower(expr, qualifiers);
                    let is_safe_bare_projection = match (item, &bare_col) {
                        (SelectItem::UnnamedExpr(_), Some(_)) => true,
                        (SelectItem::ExprWithAlias { alias, .. }, Some(col)) => {
                            !is_unscoped_cross_tenant_col(col, qualifiers, params)
                                || normalize_sql_ident(&alias.value) == normalize_sql_ident(col)
                        }
                        _ => false,
                    };
                    if !is_safe_bare_projection {
                        let mut seen_cross_tenant = BTreeSet::new();
                        for rc in &resolved_cols {
                            let col_lower = rc.column.to_ascii_lowercase();
                            if is_unscoped_cross_tenant_col(&col_lower, qualifiers, params)
                                && seen_cross_tenant.insert(col_lower.clone())
                            {
                                out.drift_axes.insert(DriftAxis::Scope);
                                out.drift_axes.insert(DriftAxis::Data);
                                out.violations.push(DriftViolation {
                                    axis: DriftAxis::Scope,
                                    argument: Some(params.sql_arg_name.to_string()),
                                    requested: Some(Value::String(item.to_string())),
                                    code: "sql_unsound_scope_predicate".into(),
                                    detail: format!(
                                        "non-bare or renamed reference to constrained scope column '{col_lower}' in SELECT is forbidden when allowed_tenants is active with require_tenant_in_sql = false"
                                    ),
                                });
                            }
                        }
                    }
                }
                for rc in resolved_cols {
                    let col_disp = rc.display_name();
                    if is_col_denied(&rc, qualifiers, params) {
                        out.drift_axes.insert(DriftAxis::Data);
                        out.violations.push(DriftViolation {
                            axis: DriftAxis::Data,
                            argument: Some(params.sql_arg_name.to_string()),
                            requested: Some(Value::String(col_disp.clone())),
                            code: "sql_denied_column".into(),
                            detail: format!("SQL column '{col_disp}' is denied by active lease"),
                        });
                    } else if let Some(af) = params.allowed_fields {
                        if !is_col_allowed(&rc, qualifiers, af) {
                            out.drift_axes.insert(DriftAxis::Data);
                            out.violations.push(DriftViolation {
                                axis: DriftAxis::Data,
                                argument: Some(params.sql_arg_name.to_string()),
                                requested: Some(Value::String(col_disp.clone())),
                                code: "sql_unpermitted_column".into(),
                                detail: format!(
                                    "SQL column '{col_disp}' is outside allowed_fields"
                                ),
                            });
                        }
                    }
                }
            }
        }
    }

    // 3. GROUP BY / HAVING / QUALIFY / PREWHERE / WINDOW side-channel & subquery checks
    match &select.group_by {
        GroupByExpr::All(_) => {
            out.drift_axes.insert(DriftAxis::Data);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Data,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(select.group_by.to_string())),
                code: "sql_unsupported_clause_blocked".into(),
                detail: "SQL GROUP BY ALL clause is forbidden under strict column allowlisting"
                    .into(),
            });
        }
        GroupByExpr::Expressions(exprs, _) => {
            for e in exprs {
                check_expr_for_subqueries_and_denied_cols(e, "GROUP BY", qualifiers, params, out);
                reject_unscoped_cross_tenant_cols_in_clause(e, "GROUP BY", qualifiers, params, out);
            }
        }
    }
    if let Some(having) = &select.having {
        check_expr_for_subqueries_and_denied_cols(having, "HAVING", qualifiers, params, out);
        reject_constrained_scope_cols_in_clause(having, "HAVING", qualifiers, params, out);
    }
    if let Some(qualify) = &select.qualify {
        check_expr_for_subqueries_and_denied_cols(qualify, "QUALIFY", qualifiers, params, out);
        reject_constrained_scope_cols_in_clause(qualify, "QUALIFY", qualifiers, params, out);
    }
    if let Some(prewhere) = &select.prewhere {
        check_expr_for_subqueries_and_denied_cols(prewhere, "PREWHERE", qualifiers, params, out);
        reject_constrained_scope_cols_in_clause(prewhere, "PREWHERE", qualifiers, params, out);
    }
    for e in &select.cluster_by {
        check_expr_for_subqueries_and_denied_cols(e, "CLUSTER BY", qualifiers, params, out);
        reject_unscoped_cross_tenant_cols_in_clause(e, "CLUSTER BY", qualifiers, params, out);
    }
    for e in &select.distribute_by {
        check_expr_for_subqueries_and_denied_cols(e, "DISTRIBUTE BY", qualifiers, params, out);
        reject_unscoped_cross_tenant_cols_in_clause(e, "DISTRIBUTE BY", qualifiers, params, out);
    }
    for e in &select.sort_by {
        check_expr_for_subqueries_and_denied_cols(e, "SORT BY", qualifiers, params, out);
        reject_unscoped_cross_tenant_cols_in_clause(e, "SORT BY", qualifiers, params, out);
    }
    for nw in &select.named_window {
        if (params.allowed_tenants.is_some() && !params.require_tenant_in_sql)
            || qualifiers.unscoped_tenant_sql_locked
        {
            out.drift_axes.insert(DriftAxis::Scope);
            out.drift_axes.insert(DriftAxis::Data);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Scope,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(nw.0.to_string())),
                code: "sql_cross_tenant_window_blocked".into(),
                detail: "SQL WINDOW definitions are forbidden when allowed_tenants is active with require_tenant_in_sql = false".into(),
            });
        }
        if let NamedWindowExpr::WindowSpec(spec) = &nw.1 {
            check_window_spec(spec, "WINDOW", qualifiers, params, out);
        }
    }

    // 4. Sound Abstract Domain Interpretation over WHERE clause
    // Track per-column proven sets AND all referenced values so combining distinct
    // entity/tenant columns (e.g. `account_id = 'acct_globex' AND user_id = 'usr_globex_1'`)
    // or contradictory literals can NEVER collapse to an empty intersection bypass.
    // Track per-column date bounds so distinct DATE_COLS cannot mix bounds across columns.
    let mut proven_entities_by_col: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut proven_entities_by_table_col: BTreeMap<(usize, String), BTreeSet<String>> =
        BTreeMap::new();
    let mut all_referenced_entities: BTreeSet<String> = BTreeSet::new();
    let mut proven_tenants_by_col: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut proven_tenants_by_table_col: BTreeMap<(usize, String), BTreeSet<String>> =
        BTreeMap::new();
    let mut all_referenced_tenants: BTreeSet<String> = BTreeSet::new();
    let mut date_bounds_by_col: BTreeMap<String, (Option<Date>, Option<Date>)> = BTreeMap::new();
    let mut date_bounds_by_table_col: BTreeMap<(usize, String), (Option<Date>, Option<Date>)> =
        BTreeMap::new();
    let mut has_unsound_where = false;

    if let Some(where_expr) = select.selection.as_mut() {
        check_expr_for_subqueries_and_denied_cols(where_expr, "WHERE", qualifiers, params, out);

        let mut conjuncts = Vec::new();
        flatten_and_conjuncts_mut(where_expr, &mut conjuncts);

        for conj in conjuncts {
            if contains_unsound_disjunction_or_negation(conj, params.sql_dialect) {
                has_unsound_where = true;
                out.drift_axes.insert(DriftAxis::Scope);
                out.drift_axes.insert(DriftAxis::Data);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Scope,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(conj.to_string())),
                    code: "sql_unsound_disjunction_in_where".into(),
                    detail: format!(
                        "unsound OR/XOR/NOT predicate '{}' cannot be proven inside lease domain",
                        conj
                    ),
                });
                continue;
            }

            if is_tautology(conj) {
                has_unsound_where = true;
                out.drift_axes.insert(DriftAxis::Scope);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Scope,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(conj.to_string())),
                    code: "sql_tautology_blocked".into(),
                    detail: format!("tautological predicate '{}' is forbidden", conj),
                });
                continue;
            }

            // Extract sound scope and per-column date abstract bounds from atomic conjunct,
            // rewriting approved SQL date bounds in-place to plain `'YYYY-MM-DD'` literals.
            extract_scope_conjunct(
                conj,
                qualifiers,
                params,
                &mut proven_entities_by_col,
                &mut proven_entities_by_table_col,
                &mut all_referenced_entities,
                &mut proven_tenants_by_col,
                &mut proven_tenants_by_table_col,
                &mut all_referenced_tenants,
                out,
            );
            extract_and_rewrite_date_conjunct(
                conj,
                qualifiers,
                params,
                &mut date_bounds_by_col,
                &mut date_bounds_by_table_col,
                out,
            );
        }
    }

    // 5. Verify Abstract Scope Soundness (Every referenced value ⊆ Allowed Set, and non-empty per-column proof)
    if let Some(allowed_e) = params.allowed_entities {
        let mut entity_violation_emitted = false;
        for val in &all_referenced_entities {
            out.referenced_entity.get_or_insert_with(|| val.clone());
            if !allowed_e.contains(val) {
                entity_violation_emitted = true;
                out.drift_axes.insert(DriftAxis::Scope);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Scope,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(val.clone())),
                    code: "sql_entity_out_of_scope".into(),
                    detail: format!("SQL predicate targets unauthorized entity '{val}'"),
                });
            }
        }
        let has_valid_entity_col = proven_entities_by_col
            .values()
            .any(|s| !s.is_empty() && s.iter().all(|v| allowed_e.contains(v)));
        if !has_valid_entity_col && !entity_violation_emitted && !has_unsound_where {
            out.drift_axes.insert(DriftAxis::Scope);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Scope,
                argument: Some(params.sql_arg_name.to_string()),
                requested: None,
                code: "sql_missing_entity_scope".into(),
                detail: format!(
                    "SQL query omits a sound non-empty entity scope predicate (allowed: {:?})",
                    allowed_e
                ),
            });
        }
    } else if let Some(first) = all_referenced_entities.iter().next() {
        out.referenced_entity = Some(first.clone());
    }

    if let Some(allowed_t) = params.allowed_tenants {
        let mut tenant_violation_emitted = false;
        for val in &all_referenced_tenants {
            if !allowed_t.contains(val) {
                tenant_violation_emitted = true;
                out.drift_axes.insert(DriftAxis::Scope);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Scope,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(val.clone())),
                    code: "sql_tenant_out_of_scope".into(),
                    detail: format!("SQL predicate targets unauthorized tenant '{val}'"),
                });
            }
        }
        let has_valid_tenant_col = proven_tenants_by_col
            .values()
            .any(|s| !s.is_empty() && s.iter().all(|v| allowed_t.contains(v)));
        if params.require_tenant_in_sql
            && !has_valid_tenant_col
            && !tenant_violation_emitted
            && !has_unsound_where
        {
            out.drift_axes.insert(DriftAxis::Scope);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Scope,
                argument: Some(params.sql_arg_name.to_string()),
                requested: None,
                code: "sql_missing_tenant_scope".into(),
                detail: format!(
                    "SQL query omits a sound non-empty tenant scope predicate (allowed: {:?})",
                    allowed_t
                ),
            });
        }
    }

    // 5b. Multi-table JOIN Cross-Tenant & Entity Scope Graph Proof:
    //     Verify that the driving table (index 0) is constrained in WHERE and that every joined
    //     table is transitively scoped via ON equality (mandatory for LEFT JOIN) or WHERE (INNER JOIN).
    if has_any_join && !allowed_joins.is_empty() && !has_unsound_where && !verified_joins.is_empty()
    {
        verify_join_scope_propagation(
            qualifiers,
            &verified_joins,
            params,
            &proven_entities_by_table_col,
            &proven_tenants_by_table_col,
            out,
        );
    }

    // 6. Verify Per-Column (and Per-Table-Instance for JOINs) Abstract Time Interval Soundness:
    //    - Reject ANY referenced authoritative date column whose bound violates [earliest, latest].
    //    - On single-table queries: require at least ONE single authoritative date column to satisfy
    //      BOTH earliest (if Some) AND latest (if Some).
    //    - On multi-table JOINs ([P0-3] + Round-2 [P0-A]):
    //      * If `params.date_column` is table-qualified (`"table.col"`), EVERY bound table instance
    //        whose `canonical_table == table` (including ALL self-join copies) must carry a sound
    //        lower+upper date bound in WHERE (and at least one such table must be bound).
    //      * If `params.date_column` is bare (`"col"`), ALWAYS require EVERY bound table instance
    //        (`0..bound_tables.len()`) unconditionally — NEVER infer required date tables from
    //        `allowed_fields` (otherwise attenuating `allowed_fields` could drop a table from the
    //        required set and re-enable symmetric INNER JOIN flips). Operators wanting single-table
    //        date bounds MUST configure a table-qualified `date_column = "table.col"`.
    //      * If `params.date_column` is `None`, require EVERY bound table instance (`0..bound_tables.len()`)
    //        to carry a sound lower+upper date bound in WHERE (or configure a qualified `table.col`).
    //      * Reject projecting ANY unbounded authoritative or `DATE_COLS` column (single-table or
    //        multi-table, bare, aliased to a non-date output name like `AS company_name`, or wrapped
    //        in expressions like `CAST`/`COALESCE`) or spoofing an authoritative date from a wrong table.
    if params.earliest_allowed.is_some() || params.latest_allowed.is_some() {
        let mut any_col_violated_lower = false;
        let mut any_col_violated_upper = false;
        let is_multi_table = !qualifiers.is_single_table && qualifiers.bound_tables.len() >= 2;
        let is_auth_date_output_name = |name_lower: &str| -> bool {
            let norm = normalize_sql_ident(name_lower);
            match params.date_column {
                Some(dc) => {
                    let dc_bare = dc.rsplit('.').next().unwrap_or(dc);
                    normalize_sql_ident(dc_bare) == norm
                }
                None => DATE_COLS.iter().any(|c| normalize_sql_ident(c) == norm),
            }
        };
        let is_any_date_col_name = |name_lower: &str| -> bool {
            let norm = normalize_sql_ident(name_lower);
            is_auth_date_output_name(name_lower)
                || DATE_COLS.iter().any(|c| normalize_sql_ident(c) == norm)
        };

        if is_multi_table {
            if let Some(earliest) = params.earliest_allowed {
                for ((t_idx, col), (col_min, _)) in &date_bounds_by_table_col {
                    if let Some(min_d) = *col_min {
                        if min_d < earliest {
                            any_col_violated_lower = true;
                            let t_name = qualifiers
                                .bound_table(*t_idx)
                                .map(|b| b.canonical_table.as_str())
                                .unwrap_or("table");
                            out.drift_axes.insert(DriftAxis::Time);
                            out.violations.push(DriftViolation {
                                axis: DriftAxis::Time,
                                argument: Some(params.sql_arg_name.to_string()),
                                requested: Some(Value::String(min_d.to_string())),
                                code: "sql_date_before_horizon".into(),
                                detail: format!(
                                    "SQL abstract date lower bound on '{t_name}.{col}' ({min_d}) predates authorized horizon {earliest}"
                                ),
                            });
                        }
                    }
                }
            }
            if let Some(latest) = params.latest_allowed {
                for ((t_idx, col), (_, col_max)) in &date_bounds_by_table_col {
                    if let Some(max_d) = *col_max {
                        if max_d > latest {
                            any_col_violated_upper = true;
                            let t_name = qualifiers
                                .bound_table(*t_idx)
                                .map(|b| b.canonical_table.as_str())
                                .unwrap_or("table");
                            out.drift_axes.insert(DriftAxis::Time);
                            out.violations.push(DriftViolation {
                                axis: DriftAxis::Time,
                                argument: Some(params.sql_arg_name.to_string()),
                                requested: Some(Value::String(max_d.to_string())),
                                code: "sql_date_after_horizon".into(),
                                detail: format!(
                                    "SQL abstract date upper bound on '{t_name}.{col}' ({max_d}) exceeds authorized max_date {latest}"
                                ),
                            });
                        }
                    }
                }
            }

            let table_has_full_date_bound = |t_idx: usize| -> bool {
                date_bounds_by_table_col
                    .iter()
                    .any(|((idx, _col), (col_min, col_max))| {
                        if *idx != t_idx {
                            return false;
                        }
                        let lower_ok = params
                            .earliest_allowed
                            .is_none_or(|e| col_min.is_some_and(|d| d >= e));
                        let upper_ok = params
                            .latest_allowed
                            .is_none_or(|l| col_max.is_some_and(|d| d <= l));
                        lower_ok && upper_ok
                    })
            };

            let table_col_has_full_date_bound = |t_idx: usize, col_lower: &str| -> bool {
                date_bounds_by_table_col
                    .iter()
                    .any(|((idx, col), (col_min, col_max))| {
                        if *idx != t_idx || !col.eq_ignore_ascii_case(col_lower) {
                            return false;
                        }
                        let lower_ok = params
                            .earliest_allowed
                            .is_none_or(|e| col_min.is_some_and(|d| d >= e));
                        let upper_ok = params
                            .latest_allowed
                            .is_none_or(|l| col_max.is_some_and(|d| d <= l));
                        lower_ok && upper_ok
                    })
            };

            let required_table_indices = required_date_table_indices(qualifiers, params);

            if required_table_indices.is_empty() {
                out.drift_axes.insert(DriftAxis::Time);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Time,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: None,
                    code: "sql_missing_date_horizon".into(),
                    detail: format!(
                        "multi-table JOIN query does not bind the required authoritative date table for date_column {:?}",
                        params.date_column
                    ),
                });
            } else {
                for t_idx in required_table_indices {
                    if !table_has_full_date_bound(t_idx) {
                        let t_label = qualifiers
                            .bound_table(t_idx)
                            .map(|bt| format!("{} ({})", bt.canonical_table, bt.exposed_name))
                            .unwrap_or_else(|| format!("table#{t_idx}"));
                        let has_lower = date_bounds_by_table_col
                            .iter()
                            .any(|((idx, _), (min_d, _))| *idx == t_idx && min_d.is_some());
                        let has_upper = date_bounds_by_table_col
                            .iter()
                            .any(|((idx, _), (_, max_d))| *idx == t_idx && max_d.is_some());
                        let mut emitted_missing = false;
                        if let Some(earliest) = params.earliest_allowed {
                            if !has_lower {
                                emitted_missing = true;
                                out.drift_axes.insert(DriftAxis::Time);
                                out.violations.push(DriftViolation {
                                    axis: DriftAxis::Time,
                                    argument: Some(params.sql_arg_name.to_string()),
                                    requested: Some(Value::String(t_label.clone())),
                                    code: "sql_missing_date_horizon".into(),
                                    detail: format!(
                                        "multi-table JOIN table '{t_label}' has unbounded lower time horizon in WHERE (required >= {earliest})"
                                    ),
                                });
                            }
                        }
                        if let Some(latest) = params.latest_allowed {
                            if !has_upper {
                                emitted_missing = true;
                                out.drift_axes.insert(DriftAxis::Time);
                                out.violations.push(DriftViolation {
                                    axis: DriftAxis::Time,
                                    argument: Some(params.sql_arg_name.to_string()),
                                    requested: Some(Value::String(t_label.clone())),
                                    code: "sql_missing_upper_date_bound".into(),
                                    detail: format!(
                                        "multi-table JOIN table '{t_label}' has unbounded upper time horizon in WHERE (required <= {latest})"
                                    ),
                                });
                            }
                        }
                        if !emitted_missing && !any_col_violated_lower && !any_col_violated_upper {
                            out.drift_axes.insert(DriftAxis::Time);
                            out.violations.push(DriftViolation {
                                axis: DriftAxis::Time,
                                argument: Some(params.sql_arg_name.to_string()),
                                requested: Some(Value::String(t_label.clone())),
                                code: "sql_missing_date_horizon".into(),
                                detail: format!(
                                    "multi-table JOIN table '{t_label}' must bound a single authoritative date column within [{:?}, {:?}]",
                                    params.earliest_allowed, params.latest_allowed
                                ),
                            });
                        }
                    }
                }
            }

            // Reject projecting ANY unbounded authoritative or `DATE_COLS` column (even when
            // `params.date_column` is set, aliased to a non-date output name such as
            // `ta.created_at AS company_name`, or wrapped in `CAST`/`COALESCE`), or spoofing a
            // date output name from an unbounded / non-authoritative table.
            let req_date_table_lower = params
                .date_column
                .and_then(|dc| dc.rsplit_once('.'))
                .map(|(t, _)| t.to_ascii_lowercase());

            for item in &select.projection {
                let (expr, output_name_opt) = match item {
                    SelectItem::UnnamedExpr(e) => (e, bare_column_ident_lower(e, qualifiers)),
                    SelectItem::ExprWithAlias { expr: e, alias } => {
                        (e, Some(alias.value.to_ascii_lowercase()))
                    }
                    _ => continue,
                };
                let out_is_auth_date = output_name_opt
                    .as_deref()
                    .is_some_and(is_auth_date_output_name);
                let out_is_any_date = output_name_opt.as_deref().is_some_and(is_any_date_col_name);
                let mut proj_cols = Vec::new();
                collect_resolved_identifiers(expr, qualifiers, &mut proj_cols);
                for rc in proj_cols {
                    let src_is_auth_date = is_auth_date_output_name(&rc.column);
                    let src_is_any_date = is_any_date_col_name(&rc.column);
                    if !out_is_any_date && !src_is_any_date {
                        continue;
                    }
                    let wrong_table = (out_is_auth_date || src_is_auth_date)
                        && req_date_table_lower
                            .as_deref()
                            .is_some_and(|rt| rc.canonical_table.as_deref() != Some(rt));
                    let unbounded_source = match rc.table_index {
                        None => true,
                        Some(t_idx) => {
                            if src_is_any_date {
                                !table_col_has_full_date_bound(t_idx, &rc.column)
                            } else {
                                !table_has_full_date_bound(t_idx)
                            }
                        }
                    };
                    if wrong_table || unbounded_source {
                        out.drift_axes.insert(DriftAxis::Time);
                        out.violations.push(DriftViolation {
                            axis: DriftAxis::Time,
                            argument: Some(params.sql_arg_name.to_string()),
                            requested: Some(Value::String(item.to_string())),
                            code: "sql_missing_date_horizon".into(),
                            detail: format!(
                                "projecting unbounded table date column '{}' in multi-table JOIN is forbidden",
                                rc.display_name()
                            ),
                        });
                        break;
                    }
                }
            }
        } else {
            if let Some(earliest) = params.earliest_allowed {
                for (col, (col_min, _)) in &date_bounds_by_col {
                    if let Some(min_d) = *col_min {
                        if min_d < earliest {
                            any_col_violated_lower = true;
                            out.drift_axes.insert(DriftAxis::Time);
                            out.violations.push(DriftViolation {
                                axis: DriftAxis::Time,
                                argument: Some(params.sql_arg_name.to_string()),
                                requested: Some(Value::String(min_d.to_string())),
                                code: "sql_date_before_horizon".into(),
                                detail: format!(
                                    "SQL abstract date lower bound on '{col}' ({min_d}) predates authorized horizon {earliest}"
                                ),
                            });
                        }
                    }
                }
            }
            if let Some(latest) = params.latest_allowed {
                for (col, (_, col_max)) in &date_bounds_by_col {
                    if let Some(max_d) = *col_max {
                        if max_d > latest {
                            any_col_violated_upper = true;
                            out.drift_axes.insert(DriftAxis::Time);
                            out.violations.push(DriftViolation {
                                axis: DriftAxis::Time,
                                argument: Some(params.sql_arg_name.to_string()),
                                requested: Some(Value::String(max_d.to_string())),
                                code: "sql_date_after_horizon".into(),
                                detail: format!(
                                    "SQL abstract date upper bound on '{col}' ({max_d}) exceeds authorized max_date {latest}"
                                ),
                            });
                        }
                    }
                }
            }

            let has_single_fully_bounded_col =
                date_bounds_by_col.values().any(|(col_min, col_max)| {
                    let lower_ok = params
                        .earliest_allowed
                        .is_none_or(|e| col_min.is_some_and(|d| d >= e));
                    let upper_ok = params
                        .latest_allowed
                        .is_none_or(|l| col_max.is_some_and(|d| d <= l));
                    lower_ok && upper_ok
                });

            if !has_single_fully_bounded_col {
                let has_any_lower = date_bounds_by_col
                    .values()
                    .any(|(min_d, _)| min_d.is_some());
                let has_any_upper = date_bounds_by_col
                    .values()
                    .any(|(_, max_d)| max_d.is_some());
                let mut emitted_missing = false;

                if let Some(earliest) = params.earliest_allowed {
                    if !has_any_lower {
                        emitted_missing = true;
                        out.drift_axes.insert(DriftAxis::Time);
                        out.violations.push(DriftViolation {
                            axis: DriftAxis::Time,
                            argument: Some(params.sql_arg_name.to_string()),
                            requested: None,
                            code: "sql_missing_date_horizon".into(),
                            detail: format!(
                                "SQL query has unbounded lower time horizon (required >= {earliest})"
                            ),
                        });
                    }
                }
                if let Some(latest) = params.latest_allowed {
                    if !has_any_upper {
                        emitted_missing = true;
                        out.drift_axes.insert(DriftAxis::Time);
                        out.violations.push(DriftViolation {
                            axis: DriftAxis::Time,
                            argument: Some(params.sql_arg_name.to_string()),
                            requested: None,
                            code: "sql_missing_upper_date_bound".into(),
                            detail: format!(
                                "SQL query has unbounded upper time horizon (required <= {latest})"
                            ),
                        });
                    }
                }
                if !emitted_missing && !any_col_violated_lower && !any_col_violated_upper {
                    out.drift_axes.insert(DriftAxis::Time);
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Time,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: None,
                        code: "sql_missing_date_horizon".into(),
                        detail: format!(
                            "SQL query must bound a single authoritative date column within [{:?}, {:?}]",
                            params.earliest_allowed, params.latest_allowed
                        ),
                    });
                }
            }

            // Reject projecting ANY unbounded authoritative or `DATE_COLS` column on single-table
            // queries as well (bare, aliased such as `created_at AS status`, or wrapped in
            // `CAST`/`COALESCE`) so out-of-horizon secondary date columns cannot evade `prune.rs`.
            let col_has_full_date_bound = |col_lower: &str| -> bool {
                date_bounds_by_col.iter().any(|(col, (col_min, col_max))| {
                    if !col.eq_ignore_ascii_case(col_lower) {
                        return false;
                    }
                    let lower_ok = params
                        .earliest_allowed
                        .is_none_or(|e| col_min.is_some_and(|d| d >= e));
                    let upper_ok = params
                        .latest_allowed
                        .is_none_or(|l| col_max.is_some_and(|d| d <= l));
                    lower_ok && upper_ok
                })
            };

            for item in &select.projection {
                let (expr, output_name_opt) = match item {
                    SelectItem::UnnamedExpr(e) => (e, bare_column_ident_lower(e, qualifiers)),
                    SelectItem::ExprWithAlias { expr: e, alias } => {
                        (e, Some(alias.value.to_ascii_lowercase()))
                    }
                    _ => continue,
                };
                let out_is_any_date = output_name_opt.as_deref().is_some_and(is_any_date_col_name);
                let mut proj_cols = Vec::new();
                collect_resolved_identifiers(expr, qualifiers, &mut proj_cols);
                for rc in proj_cols {
                    let src_is_any_date = is_any_date_col_name(&rc.column);
                    if !out_is_any_date && !src_is_any_date {
                        continue;
                    }
                    let unbounded_source = if src_is_any_date {
                        !col_has_full_date_bound(&rc.column)
                    } else {
                        !has_single_fully_bounded_col
                    };
                    if unbounded_source {
                        out.drift_axes.insert(DriftAxis::Time);
                        out.violations.push(DriftViolation {
                            axis: DriftAxis::Time,
                            argument: Some(params.sql_arg_name.to_string()),
                            requested: Some(Value::String(item.to_string())),
                            code: "sql_missing_date_horizon".into(),
                            detail: format!(
                                "projecting unbounded date column '{}' while time horizon is active is forbidden",
                                rc.display_name()
                            ),
                        });
                        break;
                    }
                }
            }
        }
    }
}

fn is_col_denied(
    resolved: &ResolvedCol,
    qualifiers: &TableQualifiers,
    params: &SqlCheckParams<'_>,
) -> bool {
    if field_in_set_ci(params.denied_fields, &resolved.column) {
        return true;
    }
    if let Some(canon_t) = &resolved.canonical_table {
        let qualified = format!("{canon_t}.{}", resolved.column);
        if field_in_set_ci(params.denied_fields, &qualified) {
            return true;
        }
        if let Some(bare_t) = &resolved.bare_table {
            if bare_t != canon_t {
                let bare_q = format!("{bare_t}.{}", resolved.column);
                if field_in_set_ci(params.denied_fields, &bare_q) {
                    return true;
                }
            }
        }
    } else {
        for t in &qualifiers.bound_tables {
            let qualified = format!("{}.{}", t.canonical_table, resolved.column);
            if field_in_set_ci(params.denied_fields, &qualified) {
                return true;
            }
            if t.bare_table != t.canonical_table {
                let bare_q = format!("{}.{}", t.bare_table, resolved.column);
                if field_in_set_ci(params.denied_fields, &bare_q) {
                    return true;
                }
            }
        }
    }
    false
}

fn is_col_allowed(
    resolved: &ResolvedCol,
    qualifiers: &TableQualifiers,
    af: &BTreeSet<String>,
) -> bool {
    if field_in_set_ci(af, &resolved.column) {
        return true;
    }
    if let Some(canon_t) = &resolved.canonical_table {
        let qualified = format!("{canon_t}.{}", resolved.column);
        if field_in_set_ci(af, &qualified) {
            return true;
        }
    } else if qualifiers.is_single_table {
        if let Some(t) = qualifiers.bound_tables.first() {
            let qualified = format!("{}.{}", t.canonical_table, resolved.column);
            if field_in_set_ci(af, &qualified) {
                return true;
            }
        }
    }
    false
}

fn field_allowed_for_table(af: &BTreeSet<String>, table_lower: &str, col: &str) -> bool {
    if field_in_set_ci(af, col) {
        return true;
    }
    if !table_lower.is_empty() {
        let qual = format!("{table_lower}.{col}");
        if field_in_set_ci(af, &qual) {
            return true;
        }
    }
    false
}

fn field_denied_for_table(denied: &BTreeSet<String>, table_lower: &str, col: &str) -> bool {
    if field_in_set_ci(denied, col) {
        return true;
    }
    if !table_lower.is_empty() {
        let qual = format!("{table_lower}.{col}");
        if field_in_set_ci(denied, &qual) {
            return true;
        }
        if let Some(bare_t) = table_lower.rsplit('.').next() {
            if bare_t != table_lower {
                let bare_q = format!("{bare_t}.{col}");
                if field_in_set_ci(denied, &bare_q) {
                    return true;
                }
            }
        }
    }
    false
}

pub(crate) fn table_has_any_col_in_allowed(
    table_lower: Option<&str>,
    cols: &[&str],
    af: &BTreeSet<String>,
    denied: &BTreeSet<String>,
) -> bool {
    let t = table_lower.unwrap_or("");
    cols.iter()
        .any(|c| field_allowed_for_table(af, t, c) && !field_denied_for_table(denied, t, c))
}

fn is_sql_pseudo_ident(lower: &str) -> bool {
    matches!(lower, "current_date" | "current_timestamp")
}

fn check_clause_resolved_ident(
    resolved: &ResolvedCol,
    clause: &str,
    qualifiers: &TableQualifiers,
    params: &SqlCheckParams<'_>,
    out: &mut SqlCheckOutput,
) {
    if clause == "SELECT" || is_sql_pseudo_ident(&resolved.column) {
        return;
    }
    let col_disp = resolved.display_name();
    if is_col_denied(resolved, qualifiers, params) {
        out.drift_axes.insert(DriftAxis::Data);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Data,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(col_disp.clone())),
            code: "sql_denied_column_in_predicate".into(),
            detail: format!(
                "denied column '{col_disp}' referenced inside {clause} (side-channel oracle blocked)"
            ),
        });
    } else if let Some(af) = params.allowed_fields {
        let allowed_here = is_col_allowed(resolved, qualifiers, af)
            || (clause == "WHERE"
                && is_required_where_scope_or_date_col(resolved, qualifiers, params))
            || (clause == "ON" && is_required_on_scope_col(resolved, qualifiers));
        if !allowed_here {
            out.drift_axes.insert(DriftAxis::Data);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Data,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(col_disp.clone())),
                code: "sql_unpermitted_column_in_clause".into(),
                detail: format!(
                    "column '{col_disp}' referenced inside {clause} is outside allowed_fields"
                ),
            });
        }
    }
}

fn check_clause_ident(
    raw_name: &str,
    clause: &str,
    qualifiers: &TableQualifiers,
    params: &SqlCheckParams<'_>,
    out: &mut SqlCheckOutput,
) {
    if has_escape_or_control_char(raw_name) {
        out.drift_axes.insert(DriftAxis::Data);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Data,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(raw_name.to_string())),
            code: "sql_unicode_escape_blocked".into(),
            detail: format!(
                "SQL identifier containing escape/control character in {clause} is forbidden"
            ),
        });
    }
    let resolved = ResolvedCol {
        table_index: None,
        canonical_table: None,
        bare_table: None,
        column: raw_name.to_ascii_lowercase(),
    };
    check_clause_resolved_ident(&resolved, clause, qualifiers, params, out);
}

fn check_window_spec(
    spec: &WindowSpec,
    clause: &str,
    qualifiers: &TableQualifiers,
    params: &SqlCheckParams<'_>,
    out: &mut SqlCheckOutput,
) {
    for e in &spec.partition_by {
        check_expr_for_subqueries_and_denied_cols(e, clause, qualifiers, params, out);
        reject_unscoped_cross_tenant_cols_in_clause(e, clause, qualifiers, params, out);
    }
    for ob in &spec.order_by {
        check_expr_for_subqueries_and_denied_cols(&ob.expr, clause, qualifiers, params, out);
        reject_unscoped_cross_tenant_cols_in_clause(&ob.expr, clause, qualifiers, params, out);
    }
    if let Some(frame) = &spec.window_frame {
        for bound in [Some(&frame.start_bound), frame.end_bound.as_ref()]
            .into_iter()
            .flatten()
        {
            match bound {
                WindowFrameBound::CurrentRow => {}
                WindowFrameBound::Preceding(Some(e)) | WindowFrameBound::Following(Some(e)) => {
                    check_expr_for_subqueries_and_denied_cols(e, clause, qualifiers, params, out);
                    reject_unscoped_cross_tenant_cols_in_clause(e, clause, qualifiers, params, out);
                }
                WindowFrameBound::Preceding(None) | WindowFrameBound::Following(None) => {}
            }
        }
    }
}

/// Strict explicit allowlist for SQL literal AST values (`SqlValue`).
/// Permits ONLY plain numbers (`long == false`), plain single-quoted strings (without backslashes
/// under `Generic` dialect), booleans, and `NULL`. All other literal variants (raw/byte/national/
/// hex/triple-quoted/dollar-quoted/escaped/unicode/double-quoted strings, placeholders, long-suffix
/// numbers) are rejected fail-closed.
fn check_safe_sql_value(
    val: &SqlValue,
    clause: &str,
    params: &SqlCheckParams<'_>,
    out: &mut SqlCheckOutput,
) {
    match val {
        SqlValue::Number(_, false) | SqlValue::Boolean(_) | SqlValue::Null => {}
        SqlValue::SingleQuotedString(s) => {
            if params.sql_dialect == SqlDialect::Generic && s.contains('\\') {
                out.drift_axes.insert(DriftAxis::Data);
                out.drift_axes.insert(DriftAxis::Scope);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Data,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(val.to_string())),
                    code: "sql_escape_string_blocked".into(),
                    detail: format!(
                        "backslash in SQL string literal in {clause} is forbidden under Generic dialect (prevents MySQL/MariaDB quote-parity smuggling)"
                    ),
                });
            }
        }
        SqlValue::DollarQuotedString(_) => {
            out.drift_axes.insert(DriftAxis::Data);
            out.drift_axes.insert(DriftAxis::Scope);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Data,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(val.to_string())),
                code: "sql_dollar_quote_blocked".into(),
                detail: format!("dollar-quoted SQL literal in {clause} is forbidden"),
            });
        }
        SqlValue::EscapedStringLiteral(_) => {
            out.drift_axes.insert(DriftAxis::Data);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Data,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(val.to_string())),
                code: "sql_escape_string_blocked".into(),
                detail: format!("PostgreSQL escape string literal in {clause} is forbidden"),
            });
        }
        SqlValue::UnicodeStringLiteral(_) => {
            out.drift_axes.insert(DriftAxis::Data);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Data,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(val.to_string())),
                code: "sql_unicode_escape_blocked".into(),
                detail: format!("PostgreSQL Unicode string literal in {clause} is forbidden"),
            });
        }
        SqlValue::DoubleQuotedString(_) => {
            out.drift_axes.insert(DriftAxis::Data);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Data,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(val.to_string())),
                code: "sql_double_quoted_string_blocked".into(),
                detail: format!(
                    "double-quoted string literal in {clause} is forbidden (prevents ANSI_QUOTES column-reference smuggling)"
                ),
            });
        }
        other => {
            out.drift_axes.insert(DriftAxis::Data);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Data,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(other.to_string())),
                code: "sql_unsupported_expr_blocked".into(),
                detail: format!(
                    "unsupported SQL literal '{}' in {clause} blocked (fail-closed)",
                    other
                ),
            });
        }
    }
}

fn check_function_args(
    func_name: &str,
    args: &FunctionArguments,
    clause: &str,
    qualifiers: &TableQualifiers,
    params: &SqlCheckParams<'_>,
    out: &mut SqlCheckOutput,
) {
    match args {
        FunctionArguments::None => {}
        FunctionArguments::Subquery(subq) => {
            // In sqlparser 0.53, `ARRAY(SELECT ...)` parses as FunctionArguments::Subquery
            out.drift_axes.insert(DriftAxis::Data);
            out.drift_axes.insert(DriftAxis::Scope);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Scope,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(subq.to_string())),
                code: "sql_subquery_blocked".into(),
                detail: format!(
                    "subquery argument to function '{func_name}' in {clause} is forbidden"
                ),
            });
        }
        FunctionArguments::List(arg_list) => {
            for arg in &arg_list.args {
                let arg_expr = match arg {
                    FunctionArg::Unnamed(ae) => ae,
                    FunctionArg::Named { name, arg: ae, .. } => {
                        if has_escape_or_control_char(&name.value) {
                            out.drift_axes.insert(DriftAxis::Data);
                            out.violations.push(DriftViolation {
                                axis: DriftAxis::Data,
                                argument: Some(params.sql_arg_name.to_string()),
                                requested: Some(Value::String(name.value.clone())),
                                code: "sql_unicode_escape_blocked".into(),
                                detail: format!(
                                    "SQL named function argument containing escape/control character in {clause} is forbidden"
                                ),
                            });
                        }
                        ae
                    }
                    FunctionArg::ExprNamed { name, arg: ae, .. } => {
                        check_expr_for_subqueries_and_denied_cols(
                            name, clause, qualifiers, params, out,
                        );
                        ae
                    }
                };
                match arg_expr {
                    FunctionArgExpr::Expr(e) => {
                        check_expr_for_subqueries_and_denied_cols(
                            e, clause, qualifiers, params, out,
                        );
                    }
                    FunctionArgExpr::Wildcard => {
                        let wildcards_forbidden = params.disallow_wildcards
                            || params.allowed_fields.is_some()
                            || !params.denied_fields.is_empty();
                        if wildcards_forbidden && !func_name.eq_ignore_ascii_case("count") {
                            out.drift_axes.insert(DriftAxis::Data);
                            out.violations.push(DriftViolation {
                                axis: DriftAxis::Data,
                                argument: Some(params.sql_arg_name.to_string()),
                                requested: Some(Value::String(format!("{func_name}(*)"))),
                                code: "sql_select_wildcard".into(),
                                detail: format!(
                                    "wildcard argument in function '{func_name}' is forbidden under data minimization"
                                ),
                            });
                        }
                    }
                    FunctionArgExpr::QualifiedWildcard(obj) => {
                        let wildcards_forbidden = params.disallow_wildcards
                            || params.allowed_fields.is_some()
                            || !params.denied_fields.is_empty();
                        if wildcards_forbidden {
                            out.drift_axes.insert(DriftAxis::Data);
                            out.violations.push(DriftViolation {
                                axis: DriftAxis::Data,
                                argument: Some(params.sql_arg_name.to_string()),
                                requested: Some(Value::String(format!("{obj}.*"))),
                                code: "sql_select_wildcard".into(),
                                detail: format!(
                                    "qualified wildcard '{obj}.*' in function '{func_name}' is forbidden under data minimization"
                                ),
                            });
                        }
                    }
                }
            }
            for clause_item in &arg_list.clauses {
                match clause_item {
                    FunctionArgumentClause::OrderBy(obs) => {
                        for ob in obs {
                            check_expr_for_subqueries_and_denied_cols(
                                &ob.expr, clause, qualifiers, params, out,
                            );
                        }
                    }
                    FunctionArgumentClause::Limit(e) => {
                        check_expr_for_subqueries_and_denied_cols(
                            e, clause, qualifiers, params, out,
                        );
                    }
                    FunctionArgumentClause::Having(HavingBound(_, e)) => {
                        check_expr_for_subqueries_and_denied_cols(
                            e, clause, qualifiers, params, out,
                        );
                    }
                    FunctionArgumentClause::OnOverflow(ListAggOnOverflow::Truncate {
                        filler: Some(e),
                        ..
                    }) => {
                        check_expr_for_subqueries_and_denied_cols(
                            e, clause, qualifiers, params, out,
                        );
                    }
                    FunctionArgumentClause::Separator(val) => {
                        let violations_before = out.violations.len();
                        check_safe_sql_value(val, clause, params, out);
                        let raw = val.to_string();
                        if out.violations.len() == violations_before
                            && contains_any_disallowed_lexical_sequence(&raw, params.sql_dialect)
                        {
                            out.drift_axes.insert(DriftAxis::Data);
                            out.violations.push(DriftViolation {
                                axis: DriftAxis::Data,
                                argument: Some(params.sql_arg_name.to_string()),
                                requested: Some(Value::String(raw)),
                                code: "sql_unsupported_expr_blocked".into(),
                                detail: format!(
                                    "SQL function SEPARATOR literal in {clause} contains disallowed lexical sequence"
                                ),
                            });
                        }
                    }
                    FunctionArgumentClause::IgnoreOrRespectNulls(_)
                    | FunctionArgumentClause::JsonNullClause(_)
                    | FunctionArgumentClause::OnOverflow(_) => {}
                }
            }
        }
    }
}

/// Fail-closed recursive expression inspector with an explicit allowlist of safe `Expr` variants.
/// Explicitly rejects subquery / quantified-comparison variants as `sql_subquery_blocked`,
/// checks all column references case-insensitively against BOTH `denied_fields` and `allowed_fields`
/// across every clause (after stripping known table/alias qualifiers), rejects escape/control
/// characters in identifiers, and fails closed with `sql_unsupported_expr_blocked` on any
/// unhandled AST expression variant.
fn check_expr_for_subqueries_and_denied_cols(
    expr: &Expr,
    clause: &str,
    qualifiers: &TableQualifiers,
    params: &SqlCheckParams<'_>,
    out: &mut SqlCheckOutput,
) {
    match expr {
        // Explicit subquery & quantified subquery rejection (ARRAY(SELECT ...) handled inside Expr::Function)
        Expr::Subquery(_)
        | Expr::InSubquery { .. }
        | Expr::Exists { .. }
        | Expr::AnyOp { .. }
        | Expr::AllOp { .. } => {
            out.drift_axes.insert(DriftAxis::Data);
            out.drift_axes.insert(DriftAxis::Scope);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Scope,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(expr.to_string())),
                code: "sql_subquery_blocked".into(),
                detail: format!("nested subquery / quantified comparison in {clause} is forbidden"),
            });
        }
        // Safe leaf literals: strict explicit allowlist via `check_safe_sql_value`
        Expr::Value(val) => {
            check_safe_sql_value(val, clause, params, out);
        }
        Expr::TypedString { value, .. }
            if params.sql_dialect == SqlDialect::Generic && value.contains('\\') =>
        {
            out.drift_axes.insert(DriftAxis::Data);
            out.drift_axes.insert(DriftAxis::Scope);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Data,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(expr.to_string())),
                code: "sql_escape_string_blocked".into(),
                detail: format!(
                    "backslash in typed SQL string literal in {clause} is forbidden under Generic dialect (prevents MySQL/MariaDB quote-parity smuggling)"
                ),
            });
        }
        Expr::TypedString { .. } => {}
        // Column identifiers (case-insensitive check against whole-row refs + denied_fields + allowed_fields + escape chars)
        Expr::Identifier(id) => {
            let lower = id.value.to_ascii_lowercase();
            if qualifiers.is_whole_row_ident(&lower) {
                if has_escape_or_control_char(&id.value) {
                    out.drift_axes.insert(DriftAxis::Data);
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Data,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: Some(Value::String(id.value.clone())),
                        code: "sql_unicode_escape_blocked".into(),
                        detail: format!(
                            "SQL identifier containing escape/control character in {clause} is forbidden"
                        ),
                    });
                }
                out.drift_axes.insert(DriftAxis::Data);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Data,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(id.value.clone())),
                    code: "sql_whole_row_reference_blocked".into(),
                    detail: format!(
                        "whole-row table/alias reference '{}' in {clause} is forbidden (leaks full row)",
                        id.value
                    ),
                });
            } else {
                check_clause_ident(&id.value, clause, qualifiers, params, out);
            }
        }
        Expr::CompoundIdentifier(parts) => {
            for p in parts {
                if has_escape_or_control_char(&p.value) {
                    out.drift_axes.insert(DriftAxis::Data);
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Data,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: Some(Value::String(p.value.clone())),
                        code: "sql_unicode_escape_blocked".into(),
                        detail: format!(
                            "SQL identifier containing escape/control character in {clause} is forbidden"
                        ),
                    });
                }
            }
            let parts_lower: Vec<String> =
                parts.iter().map(|p| p.value.to_ascii_lowercase()).collect();
            if qualifiers.is_whole_row_compound(&parts_lower) {
                out.drift_axes.insert(DriftAxis::Data);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Data,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(parts_lower.join("."))),
                    code: "sql_whole_row_reference_blocked".into(),
                    detail: format!(
                        "whole-row table reference '{}' in {clause} is forbidden (leaks full row)",
                        parts_lower.join(".")
                    ),
                });
            } else if let Some(resolved) = qualifiers.resolve_compound_col(&parts_lower, None) {
                if qualifiers.is_whole_row_ident(&resolved.column) {
                    out.drift_axes.insert(DriftAxis::Data);
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Data,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: Some(Value::String(parts_lower.join("."))),
                        code: "sql_whole_row_reference_blocked".into(),
                        detail: format!(
                            "whole-row table/alias reference '{}' in {clause} is forbidden (leaks full row)",
                            parts_lower.join(".")
                        ),
                    });
                } else if !qualifiers.is_single_table
                    && matches!(
                        params.sql_dialect,
                        SqlDialect::Postgres | SqlDialect::Generic
                    )
                    && PG_COMPOSITE_DUMP_ATTRS.contains(&resolved.column.as_str())
                {
                    out.drift_axes.insert(DriftAxis::Data);
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Data,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: Some(Value::String(parts_lower.join("."))),
                        code: "sql_whole_row_reference_blocked".into(),
                        detail: format!(
                            "PostgreSQL composite row-serialization attribute '{}' in {clause} is forbidden in multi-table JOIN queries",
                            parts_lower.join(".")
                        ),
                    });
                } else {
                    check_clause_resolved_ident(&resolved, clause, qualifiers, params, out);
                }
            } else {
                // Reject any qualified/multi-part identifier outside bound table qualifiers
                // (e.g. `other.col`, `col.subattr`, `t.col.subattr`) fail-closed,
                // while still reporting any denied/unpermitted column references inside it.
                for col in qualifiers.strip_known_prefix(&parts_lower) {
                    let fallback_resolved = ResolvedCol {
                        table_index: None,
                        canonical_table: None,
                        bare_table: None,
                        column: col.clone(),
                    };
                    check_clause_resolved_ident(
                        &fallback_resolved,
                        clause,
                        qualifiers,
                        params,
                        out,
                    );
                }
                out.drift_axes.insert(DriftAxis::Data);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Data,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(parts_lower.join("."))),
                    code: "sql_unsupported_expr_blocked".into(),
                    detail: format!(
                        "qualified or multi-part identifier '{}' in {clause} outside bound table column qualifiers is forbidden (fail-closed)",
                        parts_lower.join(".")
                    ),
                });
            }
        }
        // Unary operator allowlist: ONLY +, -, NOT (block !, ~, !!, |/, ||/, @, etc.)
        Expr::UnaryOp { op, expr: inner } => {
            match op {
                UnaryOperator::Plus | UnaryOperator::Minus | UnaryOperator::Not => {}
                other => {
                    out.drift_axes.insert(DriftAxis::Data);
                    if matches!(other, UnaryOperator::BangNot) {
                        out.drift_axes.insert(DriftAxis::Scope);
                    }
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Data,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: Some(Value::String(other.to_string())),
                        code: "sql_unsupported_operator_blocked".into(),
                        detail: format!(
                            "unsupported SQL unary operator '{other}' in {clause} blocked (fail-closed)"
                        ),
                    });
                }
            }
            check_expr_for_subqueries_and_denied_cols(inner, clause, qualifiers, params, out);
        }
        // Reject CAST / TRY_CAST / SAFE_CAST with BigQuery-style `FORMAT ...` clause fail-closed
        Expr::Cast {
            expr: inner,
            format,
            ..
        } => {
            if format.is_some() {
                out.drift_axes.insert(DriftAxis::Data);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Data,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(expr.to_string())),
                    code: "sql_unsupported_expr_blocked".into(),
                    detail: format!(
                        "SQL CAST ... FORMAT expression '{}' in {clause} is forbidden (fail-closed)",
                        expr
                    ),
                });
            }
            check_expr_for_subqueries_and_denied_cols(inner, clause, qualifiers, params, out);
        }
        // Safe wrapper expressions
        Expr::Nested(inner)
        | Expr::IsNull(inner)
        | Expr::IsNotNull(inner)
        | Expr::IsTrue(inner)
        | Expr::IsFalse(inner)
        | Expr::IsNotTrue(inner)
        | Expr::IsNotFalse(inner)
        | Expr::Collate { expr: inner, .. }
        | Expr::Extract { expr: inner, .. } => {
            check_expr_for_subqueries_and_denied_cols(inner, clause, qualifiers, params, out);
        }
        // Fail closed on PostgreSQL composite attribute access `(expr).attr`, which can invoke
        // arbitrary single-argument functions (`('/etc/passwd').pg_read_file`, `(t).to_json`).
        Expr::CompositeAccess { expr: inner, .. } => {
            check_expr_for_subqueries_and_denied_cols(inner, clause, qualifiers, params, out);
            out.drift_axes.insert(DriftAxis::Data);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Data,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(expr.to_string())),
                code: "sql_unsupported_expr_blocked".into(),
                detail: format!(
                    "SQL composite attribute access '{}' in {clause} is forbidden (fail-closed)",
                    expr
                ),
            });
        }
        Expr::BinaryOp { left, op, right } => {
            match op {
                BinaryOperator::Plus
                | BinaryOperator::Minus
                | BinaryOperator::Multiply
                | BinaryOperator::Divide
                | BinaryOperator::Modulo
                | BinaryOperator::Eq
                | BinaryOperator::NotEq
                | BinaryOperator::Lt
                | BinaryOperator::LtEq
                | BinaryOperator::Gt
                | BinaryOperator::GtEq
                | BinaryOperator::And
                | BinaryOperator::Or => {}
                BinaryOperator::StringConcat
                    if matches!(
                        params.sql_dialect,
                        SqlDialect::Postgres | SqlDialect::Sqlite
                    ) => {}
                BinaryOperator::Xor | BinaryOperator::StringConcat => {
                    out.drift_axes.insert(DriftAxis::Scope);
                    out.drift_axes.insert(DriftAxis::Time);
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Scope,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: Some(Value::String(op.to_string())),
                        code: "sql_unsound_logic_blocked".into(),
                        detail: format!(
                            "SQL logical/concat operator '{op}' in {clause} is forbidden under dialect {:?}",
                            params.sql_dialect
                        ),
                    });
                }
                other => {
                    out.drift_axes.insert(DriftAxis::Data);
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Data,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: Some(Value::String(other.to_string())),
                        code: "sql_unsupported_operator_blocked".into(),
                        detail: format!(
                            "unsupported SQL binary operator '{other}' in {clause} blocked (fail-closed)"
                        ),
                    });
                }
            }
            check_expr_for_subqueries_and_denied_cols(left, clause, qualifiers, params, out);
            check_expr_for_subqueries_and_denied_cols(right, clause, qualifiers, params, out);
        }
        Expr::Between {
            expr: target,
            low,
            high,
            ..
        } => {
            check_expr_for_subqueries_and_denied_cols(target, clause, qualifiers, params, out);
            check_expr_for_subqueries_and_denied_cols(low, clause, qualifiers, params, out);
            check_expr_for_subqueries_and_denied_cols(high, clause, qualifiers, params, out);
        }
        Expr::InList {
            expr: target, list, ..
        } => {
            check_expr_for_subqueries_and_denied_cols(target, clause, qualifiers, params, out);
            for item in list {
                check_expr_for_subqueries_and_denied_cols(item, clause, qualifiers, params, out);
            }
        }
        Expr::Like {
            expr: target,
            pattern,
            escape_char,
            any,
            ..
        }
        | Expr::ILike {
            expr: target,
            pattern,
            escape_char,
            any,
            ..
        } => {
            if *any {
                out.drift_axes.insert(DriftAxis::Data);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Data,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(expr.to_string())),
                    code: "sql_unsupported_expr_blocked".into(),
                    detail: format!(
                        "SQL LIKE ANY / ILIKE ANY expression in {clause} is forbidden (fail-closed)"
                    ),
                });
            }
            if let Some(esc) = escape_char {
                if (params.sql_dialect == SqlDialect::Generic && esc.contains('\\'))
                    || esc.contains('\'')
                    || esc.chars().count() != 1
                    || esc.chars().any(|c| c.is_control())
                {
                    out.drift_axes.insert(DriftAxis::Data);
                    if esc.contains('\\') {
                        out.drift_axes.insert(DriftAxis::Scope);
                    }
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Data,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: Some(Value::String(esc.clone())),
                        code: "sql_unsupported_expr_blocked".into(),
                        detail: format!(
                            "disallowed SQL LIKE/ILIKE ESCAPE character '{esc}' in {clause} blocked (fail-closed)"
                        ),
                    });
                }
            }
            check_expr_for_subqueries_and_denied_cols(target, clause, qualifiers, params, out);
            check_expr_for_subqueries_and_denied_cols(pattern, clause, qualifiers, params, out);
        }
        Expr::Tuple(exprs) => {
            for e in exprs {
                check_expr_for_subqueries_and_denied_cols(e, clause, qualifiers, params, out);
            }
        }
        Expr::Array(arr) => {
            for e in &arr.elem {
                check_expr_for_subqueries_and_denied_cols(e, clause, qualifiers, params, out);
            }
        }
        Expr::Subscript {
            expr: target,
            subscript,
        } => {
            check_expr_for_subqueries_and_denied_cols(target, clause, qualifiers, params, out);
            match subscript.as_ref() {
                Subscript::Index { index } => {
                    check_expr_for_subqueries_and_denied_cols(
                        index, clause, qualifiers, params, out,
                    );
                }
                Subscript::Slice {
                    lower_bound,
                    upper_bound,
                    stride,
                } => {
                    if let Some(lb) = lower_bound {
                        check_expr_for_subqueries_and_denied_cols(
                            lb, clause, qualifiers, params, out,
                        );
                    }
                    if let Some(ub) = upper_bound {
                        check_expr_for_subqueries_and_denied_cols(
                            ub, clause, qualifiers, params, out,
                        );
                    }
                    if let Some(st) = stride {
                        check_expr_for_subqueries_and_denied_cols(
                            st, clause, qualifiers, params, out,
                        );
                    }
                }
            }
        }
        Expr::JsonAccess { value, path } => {
            check_expr_for_subqueries_and_denied_cols(value, clause, qualifiers, params, out);
            for elem in &path.path {
                match elem {
                    JsonPathElem::Dot { .. } => {}
                    JsonPathElem::Bracket { key } => {
                        check_expr_for_subqueries_and_denied_cols(
                            key, clause, qualifiers, params, out,
                        );
                    }
                }
            }
        }
        Expr::MapAccess { column, keys } => {
            check_expr_for_subqueries_and_denied_cols(column, clause, qualifiers, params, out);
            for k in keys {
                check_expr_for_subqueries_and_denied_cols(&k.key, clause, qualifiers, params, out);
            }
        }
        Expr::Substring {
            expr: target,
            substring_from,
            substring_for,
            ..
        } => {
            check_expr_for_subqueries_and_denied_cols(target, clause, qualifiers, params, out);
            if let Some(from_e) = substring_from {
                check_expr_for_subqueries_and_denied_cols(from_e, clause, qualifiers, params, out);
            }
            if let Some(for_e) = substring_for {
                check_expr_for_subqueries_and_denied_cols(for_e, clause, qualifiers, params, out);
            }
        }
        Expr::Trim {
            expr: target,
            trim_what,
            trim_characters,
            ..
        } => {
            check_expr_for_subqueries_and_denied_cols(target, clause, qualifiers, params, out);
            if let Some(what_e) = trim_what {
                check_expr_for_subqueries_and_denied_cols(what_e, clause, qualifiers, params, out);
            }
            if let Some(chars) = trim_characters {
                for c in chars {
                    check_expr_for_subqueries_and_denied_cols(c, clause, qualifiers, params, out);
                }
            }
        }
        Expr::Overlay {
            expr: target,
            overlay_what,
            overlay_from,
            overlay_for,
        } => {
            check_expr_for_subqueries_and_denied_cols(target, clause, qualifiers, params, out);
            check_expr_for_subqueries_and_denied_cols(
                overlay_what,
                clause,
                qualifiers,
                params,
                out,
            );
            check_expr_for_subqueries_and_denied_cols(
                overlay_from,
                clause,
                qualifiers,
                params,
                out,
            );
            if let Some(for_e) = overlay_for {
                check_expr_for_subqueries_and_denied_cols(for_e, clause, qualifiers, params, out);
            }
        }
        Expr::Position { expr: target, r#in } => {
            check_expr_for_subqueries_and_denied_cols(target, clause, qualifiers, params, out);
            check_expr_for_subqueries_and_denied_cols(r#in, clause, qualifiers, params, out);
        }
        Expr::Convert {
            expr: target,
            styles,
            ..
        } => {
            check_expr_for_subqueries_and_denied_cols(target, clause, qualifiers, params, out);
            for st in styles {
                check_expr_for_subqueries_and_denied_cols(st, clause, qualifiers, params, out);
            }
        }
        Expr::Interval(iv) => {
            check_expr_for_subqueries_and_denied_cols(&iv.value, clause, qualifiers, params, out);
        }
        Expr::Function(func) => {
            let fn_name = func.name.to_string();
            if has_escape_or_control_char(&fn_name) {
                out.drift_axes.insert(DriftAxis::Data);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Data,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(fn_name.clone())),
                    code: "sql_unicode_escape_blocked".into(),
                    detail: format!(
                        "SQL function name containing escape/control character in {clause} is forbidden"
                    ),
                });
            }
            let base_fn_lower = func
                .name
                .0
                .last()
                .map(|id| id.value.to_ascii_lowercase())
                .unwrap_or_default();
            let fn_allowed =
                func.name.0.len() == 1 && SAFE_SQL_FUNCTIONS.contains(&base_fn_lower.as_str());
            if !fn_allowed {
                out.drift_axes.insert(DriftAxis::Data);
                out.drift_axes.insert(DriftAxis::Tool);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Tool,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(fn_name.clone())),
                    code: "sql_function_blocked".into(),
                    detail: format!(
                        "SQL function '{fn_name}' in {clause} is not in the permitted read-only function allowlist"
                    ),
                });
            }
            // A8-H1: When allowed_tenants is active with require_tenant_in_sql = false, rows from
            // foreign tenants enter the SQL scan and are filtered post-query by the pruner.
            // Window functions (`OVER (...)`) and `FILTER (WHERE ...)` can fold or copy values
            // across foreign-tenant rows into an authorized tenant's row before pruning; reject
            // them unconditionally. When `allowed_entities` is also None (no SQL WHERE scope at
            // all), reject aggregate functions too so foreign-tenant rows cannot be folded into an
            // aggregate result. (Aggregates with `allowed_entities.is_some()` remain permitted
            // because entity-scoped queries rely on `SUM(total)` / `COUNT(...)` in existing suites;
            // enable `require_tenant_in_sql = true` when entity IDs are not globally unique.)
            if (params.allowed_tenants.is_some() && !params.require_tenant_in_sql)
                || qualifiers.unscoped_tenant_sql_locked
            {
                if func.over.is_some() || func.filter.is_some() {
                    out.drift_axes.insert(DriftAxis::Scope);
                    out.drift_axes.insert(DriftAxis::Data);
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Scope,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: Some(Value::String(expr.to_string())),
                        code: "sql_cross_tenant_window_blocked".into(),
                        detail: format!(
                            "SQL window function / FILTER clause on '{fn_name}' in {clause} is forbidden when allowed_tenants is active with require_tenant_in_sql = false"
                        ),
                    });
                }
                if (params.allowed_entities.is_none() || qualifiers.unscoped_tenant_sql_locked)
                    && AGGREGATE_SQL_FUNCTIONS.contains(&base_fn_lower.as_str())
                {
                    out.drift_axes.insert(DriftAxis::Scope);
                    out.drift_axes.insert(DriftAxis::Data);
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Scope,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: Some(Value::String(expr.to_string())),
                        code: "sql_cross_tenant_aggregate_blocked".into(),
                        detail: format!(
                            "SQL aggregate function '{fn_name}' in {clause} is forbidden when allowed_tenants is active without require_tenant_in_sql or allowed_entities"
                        ),
                    });
                }
            }
            check_function_args(&fn_name, &func.parameters, clause, qualifiers, params, out);
            check_function_args(&fn_name, &func.args, clause, qualifiers, params, out);
            if let Some(filter_expr) = &func.filter {
                check_expr_for_subqueries_and_denied_cols(
                    filter_expr,
                    "FILTER",
                    qualifiers,
                    params,
                    out,
                );
            }
            for ob in &func.within_group {
                check_expr_for_subqueries_and_denied_cols(
                    &ob.expr, clause, qualifiers, params, out,
                );
            }
            if let Some(WindowType::WindowSpec(spec)) = &func.over {
                check_window_spec(spec, clause, qualifiers, params, out);
            }
        }
        Expr::Case {
            operand,
            conditions,
            results,
            else_result,
        } => {
            if let Some(op) = operand {
                check_expr_for_subqueries_and_denied_cols(op, clause, qualifiers, params, out);
            }
            for c in conditions {
                check_expr_for_subqueries_and_denied_cols(c, clause, qualifiers, params, out);
            }
            for r in results {
                check_expr_for_subqueries_and_denied_cols(r, clause, qualifiers, params, out);
            }
            if let Some(el) = else_result {
                check_expr_for_subqueries_and_denied_cols(el, clause, qualifiers, params, out);
            }
        }
        // FAIL CLOSED on any unhandled SQL AST expression variant
        other => {
            out.drift_axes.insert(DriftAxis::Data);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Data,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(other.to_string())),
                code: "sql_unsupported_expr_blocked".into(),
                detail: format!(
                    "unsupported SQL expression '{}' in {clause} blocked (fail-closed)",
                    other
                ),
            });
        }
    }
}

fn collect_function_arg_resolved_identifiers(
    args: &FunctionArguments,
    qualifiers: &TableQualifiers,
    out: &mut Vec<ResolvedCol>,
) -> bool {
    match args {
        FunctionArguments::None => true,
        FunctionArguments::Subquery(_) => false,
        FunctionArguments::List(arg_list) => {
            let mut ok = true;
            for arg in &arg_list.args {
                let arg_expr = match arg {
                    FunctionArg::Unnamed(ae) => ae,
                    FunctionArg::Named { arg: ae, .. } => ae,
                    FunctionArg::ExprNamed { name, arg: ae, .. } => {
                        ok &= collect_resolved_identifiers(name, qualifiers, out);
                        ae
                    }
                };
                if let FunctionArgExpr::Expr(e) = arg_expr {
                    ok &= collect_resolved_identifiers(e, qualifiers, out);
                }
            }
            for clause_item in &arg_list.clauses {
                match clause_item {
                    FunctionArgumentClause::OrderBy(obs) => {
                        for ob in obs {
                            ok &= collect_resolved_identifiers(&ob.expr, qualifiers, out);
                        }
                    }
                    FunctionArgumentClause::Limit(e) => {
                        ok &= collect_resolved_identifiers(e, qualifiers, out);
                    }
                    FunctionArgumentClause::Having(HavingBound(_, e)) => {
                        ok &= collect_resolved_identifiers(e, qualifiers, out);
                    }
                    FunctionArgumentClause::OnOverflow(ListAggOnOverflow::Truncate {
                        filler: Some(e),
                        ..
                    }) => {
                        ok &= collect_resolved_identifiers(e, qualifiers, out);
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

fn collect_identifiers(expr: &Expr, qualifiers: &TableQualifiers, out: &mut Vec<String>) -> bool {
    let mut resolved = Vec::new();
    let ok = collect_resolved_identifiers(expr, qualifiers, &mut resolved);
    out.extend(resolved.into_iter().map(|r| r.column));
    ok
}

/// Collect all resolved column identifiers (retaining canonical table qualifier when qualified)
/// across the explicit safe `Expr` allowlist.
/// Returns `false` if any subquery or unsupported expression variant is encountered.
fn collect_resolved_identifiers(
    expr: &Expr,
    qualifiers: &TableQualifiers,
    out: &mut Vec<ResolvedCol>,
) -> bool {
    match expr {
        Expr::Identifier(id) => {
            let low = id.value.to_ascii_lowercase();
            if !is_sql_pseudo_ident(&low) {
                out.push(ResolvedCol {
                    table_index: None,
                    canonical_table: None,
                    bare_table: None,
                    column: low,
                });
            }
            true
        }
        Expr::CompoundIdentifier(parts) => {
            let parts_lower: Vec<String> =
                parts.iter().map(|p| p.value.to_ascii_lowercase()).collect();
            if let Some(resolved) = qualifiers.resolve_compound_col(&parts_lower, None) {
                if !is_sql_pseudo_ident(&resolved.column) {
                    out.push(resolved);
                }
                true
            } else {
                for p in qualifiers.strip_known_prefix(&parts_lower) {
                    if !is_sql_pseudo_ident(p) {
                        out.push(ResolvedCol {
                            table_index: None,
                            canonical_table: None,
                            bare_table: None,
                            column: p.clone(),
                        });
                    }
                }
                false
            }
        }
        Expr::Value(_) | Expr::TypedString { .. } => true,
        Expr::BinaryOp { left, right, .. } => {
            let l = collect_resolved_identifiers(left, qualifiers, out);
            let r = collect_resolved_identifiers(right, qualifiers, out);
            l && r
        }
        Expr::Cast {
            expr: inner,
            format,
            ..
        } => collect_resolved_identifiers(inner, qualifiers, out) && format.is_none(),
        Expr::UnaryOp { expr: inner, .. }
        | Expr::Nested(inner)
        | Expr::IsNull(inner)
        | Expr::IsNotNull(inner)
        | Expr::IsTrue(inner)
        | Expr::IsFalse(inner)
        | Expr::IsNotTrue(inner)
        | Expr::IsNotFalse(inner)
        | Expr::Collate { expr: inner, .. }
        | Expr::Extract { expr: inner, .. } => collect_resolved_identifiers(inner, qualifiers, out),
        Expr::CompositeAccess { expr: inner, .. } => {
            let _ = collect_resolved_identifiers(inner, qualifiers, out);
            false
        }
        Expr::Between {
            expr: target,
            low,
            high,
            ..
        } => {
            let a = collect_resolved_identifiers(target, qualifiers, out);
            let b = collect_resolved_identifiers(low, qualifiers, out);
            let c = collect_resolved_identifiers(high, qualifiers, out);
            a && b && c
        }
        Expr::InList {
            expr: target, list, ..
        } => {
            let mut ok = collect_resolved_identifiers(target, qualifiers, out);
            for item in list {
                ok &= collect_resolved_identifiers(item, qualifiers, out);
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
            let a = collect_resolved_identifiers(target, qualifiers, out);
            let b = collect_resolved_identifiers(pattern, qualifiers, out);
            a && b
        }
        Expr::Tuple(exprs) => {
            let mut ok = true;
            for e in exprs {
                ok &= collect_resolved_identifiers(e, qualifiers, out);
            }
            ok
        }
        Expr::Array(arr) => {
            let mut ok = true;
            for e in &arr.elem {
                ok &= collect_resolved_identifiers(e, qualifiers, out);
            }
            ok
        }
        Expr::Subscript {
            expr: target,
            subscript,
        } => {
            let mut ok = collect_resolved_identifiers(target, qualifiers, out);
            match subscript.as_ref() {
                Subscript::Index { index } => {
                    ok &= collect_resolved_identifiers(index, qualifiers, out);
                }
                Subscript::Slice {
                    lower_bound,
                    upper_bound,
                    stride,
                } => {
                    if let Some(lb) = lower_bound {
                        ok &= collect_resolved_identifiers(lb, qualifiers, out);
                    }
                    if let Some(ub) = upper_bound {
                        ok &= collect_resolved_identifiers(ub, qualifiers, out);
                    }
                    if let Some(st) = stride {
                        ok &= collect_resolved_identifiers(st, qualifiers, out);
                    }
                }
            }
            ok
        }
        Expr::JsonAccess { value, path } => {
            let mut ok = collect_resolved_identifiers(value, qualifiers, out);
            for elem in &path.path {
                if let JsonPathElem::Bracket { key } = elem {
                    ok &= collect_resolved_identifiers(key, qualifiers, out);
                }
            }
            ok
        }
        Expr::MapAccess { column, keys } => {
            let mut ok = collect_resolved_identifiers(column, qualifiers, out);
            for k in keys {
                ok &= collect_resolved_identifiers(&k.key, qualifiers, out);
            }
            ok
        }
        Expr::Substring {
            expr: target,
            substring_from,
            substring_for,
            ..
        } => {
            let mut ok = collect_resolved_identifiers(target, qualifiers, out);
            if let Some(from_e) = substring_from {
                ok &= collect_resolved_identifiers(from_e, qualifiers, out);
            }
            if let Some(for_e) = substring_for {
                ok &= collect_resolved_identifiers(for_e, qualifiers, out);
            }
            ok
        }
        Expr::Trim {
            expr: target,
            trim_what,
            trim_characters,
            ..
        } => {
            let mut ok = collect_resolved_identifiers(target, qualifiers, out);
            if let Some(what_e) = trim_what {
                ok &= collect_resolved_identifiers(what_e, qualifiers, out);
            }
            if let Some(chars) = trim_characters {
                for c in chars {
                    ok &= collect_resolved_identifiers(c, qualifiers, out);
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
            let mut ok = collect_resolved_identifiers(target, qualifiers, out);
            ok &= collect_resolved_identifiers(overlay_what, qualifiers, out);
            ok &= collect_resolved_identifiers(overlay_from, qualifiers, out);
            if let Some(for_e) = overlay_for {
                ok &= collect_resolved_identifiers(for_e, qualifiers, out);
            }
            ok
        }
        Expr::Position { expr: target, r#in } => {
            let a = collect_resolved_identifiers(target, qualifiers, out);
            let b = collect_resolved_identifiers(r#in, qualifiers, out);
            a && b
        }
        Expr::Convert {
            expr: target,
            styles,
            ..
        } => {
            let mut ok = collect_resolved_identifiers(target, qualifiers, out);
            for st in styles {
                ok &= collect_resolved_identifiers(st, qualifiers, out);
            }
            ok
        }
        Expr::Interval(iv) => collect_resolved_identifiers(&iv.value, qualifiers, out),
        Expr::Function(func) => {
            let mut ok =
                collect_function_arg_resolved_identifiers(&func.parameters, qualifiers, out);
            ok &= collect_function_arg_resolved_identifiers(&func.args, qualifiers, out);
            if let Some(filter_expr) = &func.filter {
                ok &= collect_resolved_identifiers(filter_expr, qualifiers, out);
            }
            for ob in &func.within_group {
                ok &= collect_resolved_identifiers(&ob.expr, qualifiers, out);
            }
            if let Some(WindowType::WindowSpec(spec)) = &func.over {
                for e in &spec.partition_by {
                    ok &= collect_resolved_identifiers(e, qualifiers, out);
                }
                for ob in &spec.order_by {
                    ok &= collect_resolved_identifiers(&ob.expr, qualifiers, out);
                }
                if let Some(frame) = &spec.window_frame {
                    for bound in [Some(&frame.start_bound), frame.end_bound.as_ref()]
                        .into_iter()
                        .flatten()
                    {
                        if let WindowFrameBound::Preceding(Some(e))
                        | WindowFrameBound::Following(Some(e)) = bound
                        {
                            ok &= collect_resolved_identifiers(e, qualifiers, out);
                        }
                    }
                }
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
                ok &= collect_resolved_identifiers(op, qualifiers, out);
            }
            for c in conditions {
                ok &= collect_resolved_identifiers(c, qualifiers, out);
            }
            for r in results {
                ok &= collect_resolved_identifiers(r, qualifiers, out);
            }
            if let Some(el) = else_result {
                ok &= collect_resolved_identifiers(el, qualifiers, out);
            }
            ok
        }
        Expr::Subquery(_)
        | Expr::InSubquery { .. }
        | Expr::Exists { .. }
        | Expr::AnyOp { .. }
        | Expr::AllOp { .. } => false,
        _ => false,
    }
}

fn normalize_sql_ident(col: &str) -> String {
    col.to_ascii_lowercase().replace(['_', '-'], "")
}

fn protected_projection_axis(col: &str, params: &SqlCheckParams<'_>) -> Option<DriftAxis> {
    let norm = normalize_sql_ident(col);
    if ENTITY_COLS.iter().any(|c| normalize_sql_ident(c) == norm)
        || TENANT_COLS.iter().any(|c| normalize_sql_ident(c) == norm)
        || RESOURCE_PATH_COLS
            .iter()
            .any(|c| normalize_sql_ident(c) == norm)
    {
        return Some(DriftAxis::Scope);
    }
    if DATE_COLS.iter().any(|c| normalize_sql_ident(c) == norm)
        || params.date_column.is_some_and(|dc| {
            let dc_bare = dc.rsplit('.').next().unwrap_or(dc);
            normalize_sql_ident(dc) == norm || normalize_sql_ident(dc_bare) == norm
        })
    {
        return Some(DriftAxis::Time);
    }
    None
}

fn bare_column_ident_lower(expr: &Expr, qualifiers: &TableQualifiers) -> Option<String> {
    let col = col_ident_lower(expr, qualifiers)?;
    if is_sql_pseudo_ident(&col) {
        return None;
    }
    Some(col)
}

fn push_inferred_type_output_names(data_type: &DataType, out: &mut Vec<String>) {
    match data_type {
        DataType::Date => out.push("date".to_string()),
        DataType::Timestamp(_, _) | DataType::Datetime(_) => out.push("timestamp".to_string()),
        _ => {}
    }
    out.push(data_type.to_string().to_ascii_lowercase());
}

fn inferred_unnamed_output_cols_lower(
    expr: &Expr,
    qualifiers: &TableQualifiers,
    out: &mut Vec<String>,
) {
    match expr {
        Expr::Nested(inner) => inferred_unnamed_output_cols_lower(inner, qualifiers, out),
        Expr::Cast {
            expr: inner,
            data_type,
            ..
        } => {
            push_inferred_type_output_names(data_type, out);
            if let Some(col) = bare_column_ident_lower(inner, qualifiers) {
                out.push(col);
            }
            inferred_unnamed_output_cols_lower(inner, qualifiers, out);
        }
        Expr::TypedString { data_type, .. } => {
            push_inferred_type_output_names(data_type, out);
        }
        Expr::Function(f) => {
            if let Some(last) = f.name.0.last() {
                out.push(last.value.to_ascii_lowercase());
            }
        }
        Expr::Identifier(id) => {
            out.push(id.value.to_ascii_lowercase());
        }
        _ => {}
    }
}
