use crate::enforce::DriftViolation;
use crate::policy::{
    is_system_catalog_table_parts, parse_plain_iso_date, AllowedJoin, DriftAxis, SqlDialect,
    SqlJoinType,
};
use jiff::civil::Date;
use jiff::Span;
use serde_json::{json, Value};
use sqlparser::ast::{
    BinaryOperator, DataType, Distinct, Expr, FunctionArg, FunctionArgExpr, FunctionArgumentClause,
    FunctionArgumentList, FunctionArguments, GroupByExpr, HavingBound, Ident, JoinConstraint,
    JoinOperator, JsonPathElem, ListAggOnOverflow, NamedWindowExpr, ObjectName, Query, Select,
    SelectItem, SetExpr, Statement, Subscript, TableFactor, TableWithJoins, UnaryOperator,
    Value as SqlValue, WildcardAdditionalOptions, WindowFrameBound, WindowSpec, WindowType,
};
use sqlparser::dialect::{GenericDialect, MySqlDialect, PostgreSqlDialect, SQLiteDialect};
use sqlparser::parser::{Parser, ParserError};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Once;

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

fn contains_sql_comment(sql: &str) -> bool {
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

fn contains_mysql_hash_comment(sql: &str) -> bool {
    contains_hash_outside_quotes(sql, false) || contains_hash_outside_quotes(sql, true)
}

fn contains_disallowed_control_or_format_char(sql: &str) -> bool {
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

fn contains_postgres_dollar_quote(sql: &str) -> bool {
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

fn contains_postgres_escape_string(sql: &str) -> bool {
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

fn contains_postgres_unicode_escape(sql: &str) -> bool {
    let lower = sql.to_ascii_lowercase();
    lower.contains("u&\"") || lower.contains("u&'") || contains_ascii_word_ci(sql, "uescape")
}

fn contains_any_disallowed_lexical_sequence(sql: &str, dialect: SqlDialect) -> bool {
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

struct SqlPanicHookGuard {
    prev: bool,
}

impl SqlPanicHookGuard {
    fn enter() -> Self {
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

fn install_sql_panic_hook_once() {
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

fn parse_with_dialect(dialect: SqlDialect, sql: &str) -> Result<Vec<Statement>, ParserError> {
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

#[derive(Debug, Clone)]
struct VerifiedJoinEdge {
    left_table_idx: usize,
    right_table_idx: usize,
    join_kind: SqlJoinType,
    on_equalities: Vec<(String, String)>,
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
fn query_exceeds_expr_depth(query: &Query, max_depth: usize) -> bool {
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

fn strip_table_qualifiers_in_query(query: &mut Query, qualifiers: &TableQualifiers) -> bool {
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

fn inspect_joins(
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

fn verify_join_scope_propagation(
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

fn has_escape_or_control_char(s: &str) -> bool {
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

fn fallback_non_denied_date_col(params: &SqlCheckParams<'_>) -> &'static str {
    DATE_COLS
        .iter()
        .copied()
        .find(|c| !field_in_set_ci(params.denied_fields, c))
        .unwrap_or("invoice_date")
}

fn required_date_table_indices(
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

fn is_required_where_scope_or_date_col(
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

fn is_required_on_scope_col(resolved: &ResolvedCol, qualifiers: &TableQualifiers) -> bool {
    resolved.table_index.is_some_and(|t_idx| {
        qualifiers
            .on_exempt_table_cols
            .contains(&(t_idx, resolved.column.clone()))
    })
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

fn is_unscoped_cross_tenant_col(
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

fn reject_unscoped_cross_tenant_cols_in_clause(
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

fn reject_constrained_scope_cols_in_clause(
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

fn flatten_and_conjuncts_mut<'a>(expr: &'a mut Expr, out: &mut Vec<&'a mut Expr>) {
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

fn contains_unsound_disjunction_or_negation(expr: &Expr, dialect: SqlDialect) -> bool {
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

fn is_tautology(expr: &Expr) -> bool {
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

fn col_ident_lower(expr: &Expr, qualifiers: &TableQualifiers) -> Option<String> {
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
fn extract_scope_conjunct(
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

type TableColDateBoundsMap = BTreeMap<(usize, String), (Option<Date>, Option<Date>)>;

fn extract_and_rewrite_date_conjunct(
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

fn eval_nonneg_int(expr: &Expr) -> Option<usize> {
    match expr {
        Expr::Nested(inner) => eval_nonneg_int(inner),
        Expr::Value(SqlValue::Number(s, false)) => s.parse::<usize>().ok(),
        _ => None,
    }
}

fn extract_primary_table(query: &Query) -> Option<String> {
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

fn extract_entity_col(query: &Query) -> Option<String> {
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

fn extract_date_col(query: &Query) -> Option<String> {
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

fn synthesize_compliant_sql(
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

#[cfg(test)]
mod tests {
    use super::*;

    fn test_sql_params<'a>(
        dialect: SqlDialect,
        denied: &'a BTreeSet<String>,
    ) -> SqlCheckParams<'a> {
        SqlCheckParams {
            sql_arg_name: "sql",
            sql_dialect: dialect,
            date_column: Some("invoice_date"),
            disallow_wildcards: true,
            allowed_fields: None,
            denied_fields: denied,
            allowed_tables: None,
            allowed_entities: None,
            allowed_tenants: None,
            require_tenant_in_sql: false,
            earliest_allowed: None,
            latest_allowed: None,
            reference_date: Date::new(2026, 11, 25).unwrap(),
            max_records: Some(25),
            remaining_cumulative_records: Some(25),
        }
    }

    #[test]
    fn mysql_div_parser_panic_converts_to_sql_parse_error() {
        let denied = BTreeSet::new();
        let params = test_sql_params(SqlDialect::Mysql, &denied);
        let out = evaluate_sql_ast("SELECT 1 DIV", &params);
        assert!(
            out.violations.iter().any(|v| v.code == "sql_parse_error"),
            "expected sql_parse_error, got: {:?}",
            out.violations
        );
        assert!(out.canonical_sql.is_none());
    }

    #[test]
    fn oversized_40kb_arithmetic_chain_rejected_pre_parse_without_crashing() {
        let denied = BTreeSet::new();
        let params = test_sql_params(SqlDialect::Postgres, &denied);
        let expr = vec!["1"; 20_000].join("+");
        let sql = format!("SELECT {expr} FROM invoices LIMIT 1");
        assert!(sql.len() > 40_000);

        let out = evaluate_sql_ast(&sql, &params);
        assert!(out.drift_axes.contains(&DriftAxis::Data));
        assert!(
            out.violations.iter().any(|v| v.code == "sql_too_long"),
            "expected sql_too_long, got: {:?}",
            out.violations
        );
        assert!(out.violations[0].detail.contains("8192"));
        assert!(out.canonical_sql.is_none());
        assert!(out.rewritten_sql.is_some());
    }

    #[test]
    fn deeply_nested_parens_under_8kb_rejected_cleanly_without_stack_overflow() {
        let denied = BTreeSet::new();
        let params = test_sql_params(SqlDialect::Postgres, &denied);
        let sql = format!("SELECT {}1{}", "(".repeat(4_000), ")".repeat(4_000));
        assert!(sql.len() <= MAX_SQL_BYTES);

        let out = evaluate_sql_ast(&sql, &params);
        assert!(out.drift_axes.contains(&DriftAxis::Data));
        assert!(
            out.violations.iter().any(|v| v.code == "sql_parse_error"),
            "expected sql_parse_error, got: {:?}",
            out.violations
        );
        assert!(out.canonical_sql.is_none());
        assert!(out.rewritten_sql.is_some());
    }

    #[test]
    fn arithmetic_chain_under_8kb_does_not_stack_overflow() {
        let denied = BTreeSet::new();
        let params = test_sql_params(SqlDialect::Postgres, &denied);
        let expr = vec!["1"; 4_000].join("+");
        let sql = format!("SELECT {expr} FROM invoices LIMIT 1");
        assert!(sql.len() <= MAX_SQL_BYTES);

        let out = evaluate_sql_ast(&sql, &params);
        assert!(out.drift_axes.contains(&DriftAxis::Data));
        assert!(
            out.violations.iter().any(|v| v.code == "sql_parse_error"),
            "expected sql_parse_error for 4,000-term arithmetic chain under 8 KiB, got: {:?}",
            out.violations
        );
        assert!(out.canonical_sql.is_none());
        assert!(out.rewritten_sql.is_some());
    }

    #[test]
    fn c1_m7_binary_operator_allowlist_and_mysql_xor_concat_blocked() {
        let denied = BTreeSet::new();
        let entities = BTreeSet::from(["acct_acme".to_string()]);
        let earliest = Date::new(2026, 10, 26).unwrap();

        let make_params = |dialect| {
            let mut p = test_sql_params(dialect, &denied);
            p.allowed_entities = Some(&entities);
            p.earliest_allowed = Some(earliest);
            p
        };

        // Postgres & SQLite allow `||` string concat in SELECT
        for dialect in [SqlDialect::Postgres, SqlDialect::Sqlite] {
            let p = make_params(dialect);
            let out = evaluate_sql_ast(
                "SELECT id || status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
                &p,
            );
            assert!(
                out.violations.is_empty(),
                "{dialect:?}: {:?}",
                out.violations
            );
        }

        // MySQL & Generic reject `||` and `XOR` with sql_unsound_logic_blocked (Scope + Time)
        for dialect in [SqlDialect::Mysql, SqlDialect::Generic] {
            let p = make_params(dialect);
            let out_concat = evaluate_sql_ast(
                "SELECT id FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' || 1 = 1 LIMIT 5",
                &p,
            );
            assert!(
                out_concat
                    .violations
                    .iter()
                    .any(|v| v.code == "sql_unsound_logic_blocked"),
                "{dialect:?} ||: {:?}",
                out_concat.violations
            );
            assert!(out_concat.drift_axes.contains(&DriftAxis::Scope));
            assert!(out_concat.drift_axes.contains(&DriftAxis::Time));

            let out_xor = evaluate_sql_ast(
                "SELECT id FROM invoices WHERE account_id = 'acct_acme' XOR invoice_date >= '2026-10-26' LIMIT 5",
                &p,
            );
            assert!(
                out_xor
                    .violations
                    .iter()
                    .any(|v| v.code == "sql_unsound_logic_blocked"),
                "{dialect:?} XOR: {:?}",
                out_xor.violations
            );
        }

        // Unsupported operators (PG regex ~, custom OPERATOR(...), bitwise &) blocked fail-closed
        let pg = make_params(SqlDialect::Postgres);
        for sql in [
            "SELECT id FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' AND status ~ 'paid' LIMIT 5",
            "SELECT id FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' AND status OPERATOR(pg_catalog.=) 'paid' LIMIT 5",
            "SELECT total & 1 FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
        ] {
            let out = evaluate_sql_ast(sql, &pg);
            assert!(
                out.violations
                    .iter()
                    .any(|v| v.code == "sql_unsupported_operator_blocked"),
                "sql={sql} got {:?}",
                out.violations
            );
        }
    }

    #[test]
    fn c2_single_table_qualifiers_stripped_and_composite_access_blocked() {
        let denied = BTreeSet::from(["ssn_owner".to_string()]);
        let entities = BTreeSet::from(["acct_acme".to_string()]);
        let earliest = Date::new(2026, 10, 26).unwrap();
        let mut p = test_sql_params(SqlDialect::Postgres, &denied);
        p.allowed_entities = Some(&entities);
        p.earliest_allowed = Some(earliest);

        // Qualified compliant query round-trips cleanly with qualifiers stripped in canonical SQL
        let ok = evaluate_sql_ast(
            "SELECT t.id, t.account_id AS account_id, t.invoice_date AS invoice_date, t.total, t.status FROM invoices AS t WHERE t.account_id = 'acct_acme' AND t.invoice_date >= '2026-10-26' LIMIT 25",
            &p,
        );
        assert!(ok.violations.is_empty(), "{:?}", ok.violations);
        let canon = ok.canonical_sql.expect("canonical_sql");
        assert!(!canon.contains("t."), "qualifier must be stripped: {canon}");

        // Composite function-as-attribute (`t.to_json::text`, `invoices.row_to_json`) stripped to unqualified column
        let to_json = evaluate_sql_ast(
            "SELECT t.to_json::text FROM invoices AS t WHERE t.account_id = 'acct_acme' AND t.invoice_date >= '2026-10-26' LIMIT 5",
            &p,
        );
        assert!(to_json.violations.is_empty(), "{:?}", to_json.violations);
        let canon_tj = to_json.canonical_sql.expect("canonical_sql");
        assert!(!canon_tj.contains("t."), "must not contain t.: {canon_tj}");

        let bare_tbl = evaluate_sql_ast(
            "SELECT invoices.row_to_json FROM invoices WHERE invoices.account_id = 'acct_acme' AND invoices.invoice_date >= '2026-10-26' LIMIT 5",
            &p,
        );
        assert!(bare_tbl.violations.is_empty(), "{:?}", bare_tbl.violations);
        let canon_bt = bare_tbl.canonical_sql.expect("canonical_sql");
        assert!(
            !canon_bt.contains("invoices."),
            "must not contain invoices.: {canon_bt}"
        );

        // Multi-part field access, foreign alias, and CompositeAccess `(expr).attr` blocked
        for bad in [
            "SELECT t.id.subattr FROM invoices AS t WHERE t.account_id = 'acct_acme' AND t.invoice_date >= '2026-10-26' LIMIT 5",
            "SELECT other.id FROM invoices AS t WHERE t.account_id = 'acct_acme' AND t.invoice_date >= '2026-10-26' LIMIT 5",
            "SELECT id.subattr FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
            "SELECT (t).to_json FROM invoices AS t WHERE t.account_id = 'acct_acme' AND t.invoice_date >= '2026-10-26' LIMIT 5",
            "SELECT ('/etc/passwd').pg_read_file FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
        ] {
            let out = evaluate_sql_ast(bad, &p);
            assert!(!out.violations.is_empty(), "must block: {bad}");
        }
    }

    #[test]
    fn h4_wildcards_and_wildcard_additional_options_blocked() {
        let denied = BTreeSet::from(["ssn_owner".to_string()]);
        let empty = BTreeSet::new();
        let allowed = BTreeSet::from(["id".to_string()]);

        // disallow_wildcards = false STILL blocks wildcards when denied_fields is non-empty or allowed_fields is Some
        let mut p_denied = test_sql_params(SqlDialect::Postgres, &denied);
        p_denied.disallow_wildcards = false;
        assert!(
            evaluate_sql_ast("SELECT * FROM invoices LIMIT 5", &p_denied)
                .violations
                .iter()
                .any(|v| v.code == "sql_select_wildcard")
        );
        assert!(
            evaluate_sql_ast("SELECT concat(*) FROM invoices LIMIT 5", &p_denied)
                .violations
                .iter()
                .any(|v| v.code == "sql_select_wildcard")
        );

        let mut p_allowed = test_sql_params(SqlDialect::Postgres, &empty);
        p_allowed.disallow_wildcards = false;
        p_allowed.allowed_fields = Some(&allowed);
        assert!(
            evaluate_sql_ast("SELECT invoices.* FROM invoices LIMIT 5", &p_allowed)
                .violations
                .iter()
                .any(|v| v.code == "sql_select_wildcard")
        );

        // WildcardAdditionalOptions unconditionally rejected even when disallow_wildcards=false & no field bounds
        let mut p_open = test_sql_params(SqlDialect::Generic, &empty);
        p_open.disallow_wildcards = false;
        for sql in [
            "SELECT * REPLACE (1 AS id) FROM invoices LIMIT 5",
            "SELECT * EXCLUDE (id) FROM invoices LIMIT 5",
            "SELECT * EXCEPT (id) FROM invoices LIMIT 5",
            "SELECT * RENAME (id AS x) FROM invoices LIMIT 5",
        ] {
            let out = evaluate_sql_ast(sql, &p_open);
            assert!(
                out.violations
                    .iter()
                    .any(|v| v.code == "sql_unsupported_clause_blocked"),
                "must reject wildcard option: {sql} -> {:?}",
                out.violations
            );
        }
    }

    #[test]
    fn h7_per_column_date_bounds_prevent_cross_column_smuggling() {
        let denied = BTreeSet::new();
        let mut p = test_sql_params(SqlDialect::Postgres, &denied);
        p.date_column = None;
        p.earliest_allowed = Some(Date::new(2026, 10, 26).unwrap());
        p.latest_allowed = Some(Date::new(2026, 11, 24).unwrap());

        // Violating bound on invoice_date alongside valid bound on updated_at MUST be rejected
        let out_mixed = evaluate_sql_ast(
            "SELECT id FROM invoices WHERE invoice_date >= '2000-01-01' AND updated_at >= '2026-11-01' AND updated_at <= '2026-11-24' LIMIT 5",
            &p,
        );
        assert!(
            out_mixed
                .violations
                .iter()
                .any(|v| v.code == "sql_date_before_horizon"),
            "mixed date columns must reject violating column: {:?}",
            out_mixed.violations
        );

        // Split lower/upper bounds across distinct columns MUST be rejected
        let out_split = evaluate_sql_ast(
            "SELECT id FROM invoices WHERE invoice_date >= '2026-10-26' AND updated_at <= '2026-11-24' LIMIT 5",
            &p,
        );
        assert!(
            !out_split.violations.is_empty(),
            "split date bounds across distinct columns must be rejected"
        );

        // Single column bounded on both sides MUST pass
        let out_ok = evaluate_sql_ast(
            "SELECT id FROM invoices WHERE invoice_date >= '2026-10-26' AND invoice_date <= '2026-11-24' LIMIT 5",
            &p,
        );
        assert!(out_ok.violations.is_empty(), "{:?}", out_ok.violations);
    }

    #[test]
    fn m4_m6_m8_l2_l3_sql_hardening_regression_guards() {
        let denied = BTreeSet::from(["id".to_string()]);
        let tenants = BTreeSet::from(["tenant_acme".to_string()]);
        let entities = BTreeSet::from(["acct_acme".to_string()]);
        let mut p = test_sql_params(SqlDialect::Postgres, &denied);
        p.allowed_tenants = Some(&tenants);
        p.allowed_entities = Some(&entities);
        p.require_tenant_in_sql = false;

        // M4: i128::MIN negation does not panic
        let out_min = evaluate_sql_ast(
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= CURRENT_DATE - (-INTERVAL '-170141183460469231731687303715884105728 seconds') LIMIT 5",
            &p,
        );
        assert!(!out_min.violations.is_empty());

        // M6: ClickHouse LIMIT n BY expr blocked (parses into query.limit_by under GenericDialect)
        let mut p_generic = test_sql_params(SqlDialect::Generic, &denied);
        p_generic.allowed_entities = Some(&entities);
        let out_lb = evaluate_sql_ast(
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' LIMIT 5 BY status",
            &p_generic,
        );
        assert!(
            out_lb
                .violations
                .iter()
                .any(|v| v.code == "sql_unsupported_clause_blocked"),
            "expected sql_unsupported_clause_blocked for LIMIT BY, got: {:?}",
            out_lb.violations
        );

        // M8: Partial-literal IN list and != on constrained scope col blocked even with require_tenant_in_sql=false
        let out_in = evaluate_sql_ast(
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND tenant_id IN ('tenant_evil', lower('x')) LIMIT 5",
            &p,
        );
        assert!(out_in
            .violations
            .iter()
            .any(|v| v.code == "sql_tenant_out_of_scope"));
        assert!(out_in
            .violations
            .iter()
            .any(|v| v.code == "sql_unsound_scope_predicate"));

        let out_neq = evaluate_sql_ast(
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND tenant_id != 'tenant_acme' LIMIT 5",
            &p,
        );
        assert!(out_neq
            .violations
            .iter()
            .any(|v| v.code == "sql_unsound_scope_predicate"));

        // L2: MySQL `#` comment & Unicode Postgres dollar-quote blocked
        let mut p_mysql = test_sql_params(SqlDialect::Mysql, &denied);
        p_mysql.allowed_entities = Some(&entities);
        assert!(evaluate_sql_ast(
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' # comment",
            &p_mysql,
        )
        .violations
        .iter()
        .any(|v| v.code == "sql_comment_blocked"));
        assert!(evaluate_sql_ast(
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND status = '#ok' LIMIT 5",
            &p_mysql,
        )
        .violations
        .is_empty());
        assert!(evaluate_sql_ast(
            "SELECT $é$x$é$ FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
            &p,
        )
        .violations
        .iter()
        .any(|v| v.code == "sql_dollar_quote_blocked"));

        // L3: Synthesized SQL avoids denied `id` and passes re-evaluation when date_column=None & allowed_fields omits date col
        let synth_denied_id = synthesize_default_compliant_sql(&p);
        assert!(
            !synth_denied_id.starts_with("SELECT id "),
            "must not project denied id: {synth_denied_id}"
        );
        assert!(
            evaluate_sql_ast(&synth_denied_id, &p).violations.is_empty(),
            "synthesized SQL must pass re-evaluation: {synth_denied_id}"
        );

        let no_denied = BTreeSet::new();
        let af_no_date = BTreeSet::from(["id".to_string(), "total".to_string()]);
        let mut p_no_date = test_sql_params(SqlDialect::Postgres, &no_denied);
        p_no_date.date_column = None;
        p_no_date.allowed_fields = Some(&af_no_date);
        p_no_date.allowed_entities = Some(&entities);
        p_no_date.earliest_allowed = Some(Date::new(2026, 10, 26).unwrap());
        let synth_nd = synthesize_default_compliant_sql(&p_no_date);
        let re_eval = evaluate_sql_ast(&synth_nd, &p_no_date);
        assert!(
            re_eval.violations.is_empty(),
            "synthesized hint with date_column=None must pass re-eval: {synth_nd} -> {:?}",
            re_eval.violations
        );
    }

    #[test]
    fn r2_r3_r7_r9_re_audit_sql_hardening_guards() {
        let denied = BTreeSet::from(["ssn_owner".to_string()]);
        let entities = BTreeSet::from(["acct_acme".to_string()]);
        let tenants = BTreeSet::from(["tenant_acme".to_string()]);

        // R2: Quote-parity hash comment flip blocked under both Generic & MySQL
        for dialect in [SqlDialect::Generic, SqlDialect::Mysql] {
            let mut p = test_sql_params(dialect, &denied);
            p.allowed_entities = Some(&entities);
            let hash_flip = "SELECT id FROM invoices WHERE account_id = 'acct_acme' AND note = '\\' AND status = ' UNION SELECT ssn_owner FROM invoices #' LIMIT 5";
            let out = evaluate_sql_ast(hash_flip, &p);
            assert!(
                out.violations
                    .iter()
                    .any(|v| v.code == "sql_comment_blocked"),
                "{dialect:?} must block quote-parity hash comment: {:?}",
                out.violations
            );
        }

        // R2: Backslash inside string literal under Generic dialect blocked even without '#'
        let mut p_gen = test_sql_params(SqlDialect::Generic, &denied);
        p_gen.allowed_entities = Some(&entities);
        let bs_no_hash = "SELECT id FROM invoices WHERE account_id = 'acct_acme' AND note = '\\' AND status = ' UNION SELECT ssn_owner FROM invoices WHERE '' = ''' LIMIT 5";
        let out_bs = evaluate_sql_ast(bs_no_hash, &p_gen);
        assert!(
            out_bs
                .violations
                .iter()
                .any(|v| v.code == "sql_escape_string_blocked"),
            "Generic must reject backslash in string literal: {:?}",
            out_bs.violations
        );
        assert!(out_bs.drift_axes.contains(&DriftAxis::Data));
        assert!(out_bs.drift_axes.contains(&DriftAxis::Scope));

        // R3: Normalized protected projection alias spoofing rejected; faithful camelCase alias allowed
        let mut p_pg = test_sql_params(SqlDialect::Postgres, &denied);
        p_pg.allowed_entities = Some(&entities);
        for (spoof_sql, expected_axis) in [
            (
                "SELECT 'acct_victim' AS accountid FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
                DriftAxis::Scope,
            ),
            (
                "SELECT id AS \"account-id\" FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
                DriftAxis::Scope,
            ),
            (
                "SELECT '2026-11-20' AS invoicedate FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
                DriftAxis::Time,
            ),
        ] {
            let out = evaluate_sql_ast(spoof_sql, &p_pg);
            assert!(
                out.violations
                    .iter()
                    .any(|v| v.code == "sql_protected_column_spoof_blocked"),
                "must block spoof alias: {spoof_sql} -> {:?}",
                out.violations
            );
            assert!(out.drift_axes.contains(&expected_axis));
        }
        let mut p_custom_date = test_sql_params(SqlDialect::Postgres, &denied);
        p_custom_date.allowed_entities = Some(&entities);
        p_custom_date.date_column = Some("billed_on");
        assert!(evaluate_sql_ast(
            "SELECT '2026-11-20' AS billedOn FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
            &p_custom_date,
        )
        .violations
        .iter()
        .any(|v| v.code == "sql_protected_column_spoof_blocked"));

        let ok_camel = evaluate_sql_ast(
            "SELECT account_id AS accountId, invoice_date AS invoiceDate FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
            &p_pg,
        );
        assert!(
            ok_camel.violations.is_empty(),
            "faithful camelCase alias of unmodified column must pass: {:?}",
            ok_camel.violations
        );

        // R7: Constrained entity/tenant cols rejected in HAVING / PREWHERE / QUALIFY
        let mut p_scope_gen = test_sql_params(SqlDialect::Generic, &denied);
        p_scope_gen.allowed_entities = Some(&entities);
        p_scope_gen.allowed_tenants = Some(&tenants);
        p_scope_gen.require_tenant_in_sql = false;
        for bad_clause_sql in [
            "SELECT account_id FROM invoices WHERE account_id = 'acct_acme' GROUP BY account_id HAVING account_id != 'acct_globex' LIMIT 5",
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' GROUP BY status, tenant_id HAVING tenant_id = 'tenant_evil' LIMIT 5",
            "SELECT status FROM invoices PREWHERE account_id = 'acct_evil' WHERE account_id = 'acct_acme' LIMIT 5",
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' QUALIFY tenant_id = 'tenant_evil' LIMIT 5",
        ] {
            let out = evaluate_sql_ast(bad_clause_sql, &p_scope_gen);
            assert!(
                out.violations
                    .iter()
                    .any(|v| v.code == "sql_unsound_scope_predicate"),
                "must reject constrained scope col outside WHERE: {bad_clause_sql} -> {:?}",
                out.violations
            );
            assert!(out.drift_axes.contains(&DriftAxis::Scope));
        }
        let ok_having = evaluate_sql_ast(
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' GROUP BY status HAVING COUNT(status) > 1 LIMIT 5",
            &p_scope_gen,
        );
        assert!(
            ok_having.violations.is_empty(),
            "HAVING without scope columns must pass: {:?}",
            ok_having.violations
        );

        // R9: MySQL double-quoted string literals blocked (prevents ANSI_QUOTES column smuggling)
        let mut p_mysql = test_sql_params(SqlDialect::Mysql, &denied);
        p_mysql.allowed_entities = Some(&entities);
        for dq_sql in [
            "SELECT \"ssn_owner\" FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND status = \"paid\" LIMIT 5",
        ] {
            let out = evaluate_sql_ast(dq_sql, &p_mysql);
            assert!(
                out.violations
                    .iter()
                    .any(|v| v.code == "sql_double_quoted_string_blocked"),
                "MySQL must block double-quoted string literal: {dq_sql} -> {:?}",
                out.violations
            );
            assert!(out.drift_axes.contains(&DriftAxis::Data));
        }
    }

    #[test]
    fn a8_h1_cross_tenant_window_filter_nonbare_and_unscoped_aggregates_blocked() {
        let denied = BTreeSet::from(["ssn_owner".to_string()]);
        let tenants = BTreeSet::from(["tenant_acme".to_string()]);
        let entities = BTreeSet::from(["acct_acme".to_string()]);
        let earliest = Date::new(2026, 10, 26).unwrap();

        // Case 1: allowed_tenants = Some, require_tenant_in_sql = false, allowed_entities = Some
        let mut p_with_ent = test_sql_params(SqlDialect::Postgres, &denied);
        p_with_ent.allowed_tenants = Some(&tenants);
        p_with_ent.allowed_entities = Some(&entities);
        p_with_ent.require_tenant_in_sql = false;
        p_with_ent.earliest_allowed = Some(earliest);

        for window_or_filter_sql in [
            "SELECT MAX(CASE WHEN tenant_id = 'tenant_evil' THEN status END) OVER () AS status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
            "SELECT SUM(total) OVER () AS total FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
            "SELECT COUNT(*) FILTER (WHERE tenant_id = 'tenant_evil') FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
            "SELECT tenant_id, invoice_date, total FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' WINDOW w AS (PARTITION BY status) LIMIT 5",
        ] {
            let out = evaluate_sql_ast(window_or_filter_sql, &p_with_ent);
            assert!(
                out.violations
                    .iter()
                    .any(|v| v.code == "sql_cross_tenant_window_blocked"),
                "must block window/FILTER under require_tenant_in_sql=false: {window_or_filter_sql} -> {:?}",
                out.violations
            );
            assert!(out.drift_axes.contains(&DriftAxis::Scope));
        }

        // Non-bare tenant_id / tenantid references in SELECT, ORDER BY, GROUP BY, DISTINCT ON blocked
        for scope_leak_sql in [
            "SELECT CASE WHEN tenant_id = 'tenant_evil' THEN status END FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
            "SELECT LOWER(tenantid) FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
            "SELECT CAST(tenant_id AS TEXT) FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
            "SELECT tenant_id || status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
            "SELECT tenant_id AS status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' ORDER BY tenant_id LIMIT 5",
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' GROUP BY tenant_id, status LIMIT 5",
            "SELECT DISTINCT ON (tenant_id) status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
        ] {
            let out = evaluate_sql_ast(scope_leak_sql, &p_with_ent);
            assert!(
                out.violations
                    .iter()
                    .any(|v| v.code == "sql_unsound_scope_predicate"),
                "must block cross-tenant scope col usage: {scope_leak_sql} -> {:?}",
                out.violations
            );
            assert!(out.drift_axes.contains(&DriftAxis::Scope));
        }

        // Entity-scoped aggregate and bare tenant_id projections still pass
        for ok_sql in [
            "SELECT tenant_id, invoice_date, total FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
            "SELECT tenant_id AS tenant_id, invoice_date, total FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
            "SELECT SUM(total) AS total FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' LIMIT 5",
        ] {
            let out = evaluate_sql_ast(ok_sql, &p_with_ent);
            assert!(
                out.violations.is_empty(),
                "compliant query must pass: {ok_sql} -> {:?}",
                out.violations
            );
        }

        // Case 2: allowed_tenants = Some, require_tenant_in_sql = false, allowed_entities = None
        let mut p_unscoped = test_sql_params(SqlDialect::Postgres, &denied);
        p_unscoped.allowed_tenants = Some(&tenants);
        p_unscoped.allowed_entities = None;
        p_unscoped.require_tenant_in_sql = false;
        p_unscoped.earliest_allowed = Some(earliest);

        for agg_sql in [
            "SELECT SUM(total) AS total FROM invoices WHERE invoice_date >= '2026-10-26' LIMIT 5",
            "SELECT COUNT(*) FROM invoices WHERE invoice_date >= '2026-10-26' LIMIT 5",
            "SELECT AVG(total), MIN(total), MAX(total) FROM invoices WHERE invoice_date >= '2026-10-26' LIMIT 5",
        ] {
            let out = evaluate_sql_ast(agg_sql, &p_unscoped);
            assert!(
                out.violations
                    .iter()
                    .any(|v| v.code == "sql_cross_tenant_aggregate_blocked"),
                "unscoped aggregate must be blocked: {agg_sql} -> {:?}",
                out.violations
            );
            assert!(out.drift_axes.contains(&DriftAxis::Scope));
        }

        // Non-bare entity column also blocked when allowed_entities = None under unscoped tenant SQL
        let ent_expr_out = evaluate_sql_ast(
            "SELECT CASE WHEN account_id = 'acct_evil' THEN status END FROM invoices WHERE invoice_date >= '2026-10-26' LIMIT 5",
            &p_unscoped,
        );
        assert!(
            ent_expr_out
                .violations
                .iter()
                .any(|v| v.code == "sql_unsound_scope_predicate"),
            "non-bare entity col under unscoped tenant SQL must be blocked: {:?}",
            ent_expr_out.violations
        );

        // Compliant bare projection without aggregates/windows passes cleanly
        let ok_bare = evaluate_sql_ast(
            "SELECT tenant_id, invoice_date, total FROM invoices WHERE invoice_date >= '2026-10-26' LIMIT 5",
            &p_unscoped,
        );
        assert!(
            ok_bare.violations.is_empty(),
            "compliant bare SELECT tenant_id, invoice_date, total must pass: {:?}",
            ok_bare.violations
        );
        let ok_bare_alias = evaluate_sql_ast(
            "SELECT tenant_id AS tenant_id, account_id, invoice_date, total FROM invoices WHERE invoice_date >= '2026-10-26' LIMIT 5",
            &p_unscoped,
        );
        assert!(
            ok_bare_alias.violations.is_empty(),
            "compliant bare SELECT tenant_id AS tenant_id must pass: {:?}",
            ok_bare_alias.violations
        );
    }

    #[test]
    fn a8_h2_literal_allowlist_cast_format_like_escape_unary_op_and_negation_hardening() {
        let denied = BTreeSet::from(["ssn_owner".to_string()]);
        let entities = BTreeSet::from(["acct_acme".to_string()]);
        let mut p_gen = test_sql_params(SqlDialect::Generic, &denied);
        p_gen.allowed_entities = Some(&entities);
        let mut p_pg = test_sql_params(SqlDialect::Postgres, &denied);
        p_pg.allowed_entities = Some(&entities);
        let mut p_mysql = test_sql_params(SqlDialect::Mysql, &denied);
        p_mysql.allowed_entities = Some(&entities);

        // 1. Disallowed SQL literal variants (raw, byte, national, hex, placeholder, long number)
        for (dialect_name, p, bad_sql) in [
            (
                "Generic R'a\\'",
                &p_gen,
                "SELECT R'a\\' FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
            ),
            (
                "Generic B'a\\'",
                &p_gen,
                "SELECT B'a\\' FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
            ),
            (
                "Generic B\"ssn\"",
                &p_gen,
                "SELECT B\"ssn\" FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
            ),
            (
                "Generic N'foo'",
                &p_gen,
                "SELECT N'foo' FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
            ),
            (
                "Generic X'deadbeef'",
                &p_gen,
                "SELECT X'deadbeef' FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
            ),
            (
                "Postgres $1",
                &p_pg,
                "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND status = $1 LIMIT 5",
            ),
            (
                "Generic $1",
                &p_gen,
                "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND status = $1 LIMIT 5",
            ),
        ] {
            let out = evaluate_sql_ast(bad_sql, p);
            assert!(
                out.violations
                    .iter()
                    .any(|v| v.code == "sql_unsupported_expr_blocked"),
                "{dialect_name} must hit AST sql_unsupported_expr_blocked: {:?}",
                out.violations
            );
        }

        // 2. CAST ... FORMAT blocked (both backslash string and double-quoted format)
        for bad_cast in [
            "SELECT CAST(status AS TEXT FORMAT 'a\\') FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
            "SELECT CAST(status AS TEXT FORMAT \"ssn\") FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
            "SELECT CAST(status AS TEXT FORMAT 'YYYY-MM-DD') FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
        ] {
            let out = evaluate_sql_ast(bad_cast, &p_gen);
            assert!(
                out.violations
                    .iter()
                    .any(|v| v.code == "sql_unsupported_expr_blocked"),
                "CAST FORMAT must hit AST sql_unsupported_expr_blocked for {bad_cast}: {:?}",
                out.violations
            );
        }

        // 3. LIKE / ILIKE ESCAPE '\' under Generic and malformed escapes blocked; clean ESCAPE '!' allowed
        for bad_escape in [
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND status LIKE 'paid%' ESCAPE '\\' LIMIT 5",
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND status ILIKE 'paid%' ESCAPE '\\' LIMIT 5",
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND status LIKE 'paid%' ESCAPE 'ab' LIMIT 5",
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND status LIKE 'paid%' ESCAPE '''' LIMIT 5",
        ] {
            let out = evaluate_sql_ast(bad_escape, &p_gen);
            assert!(
                out.violations
                    .iter()
                    .any(|v| v.code == "sql_unsupported_expr_blocked"),
                "must block disallowed ESCAPE: {bad_escape} -> {:?}",
                out.violations
            );
        }
        let ok_escape = evaluate_sql_ast(
            "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND status LIKE 'paid%' ESCAPE '!' LIMIT 5",
            &p_gen,
        );
        assert!(
            ok_escape.violations.is_empty(),
            "safe single-char ESCAPE '!' must pass: {:?}",
            ok_escape.violations
        );

        // 4. Unary operator allowlist (`!`, `!!`, `~`, `@`, `|/` blocked; `+`, `-` allowed outside unsound WHERE)
        for (p, bad_unary) in [
            (
                &p_pg,
                "SELECT total! FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
            ),
            (
                &p_pg,
                "SELECT !!total FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
            ),
            (
                &p_pg,
                "SELECT ~total FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
            ),
            (
                &p_pg,
                "SELECT |/total FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
            ),
            (
                &p_pg,
                "SELECT @total FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
            ),
            (
                &p_pg,
                "SELECT ||/total FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
            ),
        ] {
            let out = evaluate_sql_ast(bad_unary, p);
            assert!(
                out.violations
                    .iter()
                    .any(|v| v.code == "sql_unsupported_operator_blocked"),
                "must block disallowed unary operator: {bad_unary} -> {:?}",
                out.violations
            );
        }
        // Prefix `!` also fails closed at parse time in Postgres/MySQL/Generic, AND direct AST
        // `UnaryOperator::BangNot` is rejected by both `check_expr_for_subqueries_and_denied_cols`
        // and `contains_unsound_disjunction_or_negation`.
        for p in [&p_gen, &p_mysql, &p_pg] {
            let out = evaluate_sql_ast(
                "SELECT !status FROM invoices WHERE account_id = 'acct_acme' LIMIT 5",
                p,
            );
            assert!(!out.violations.is_empty(), "prefix `!` must fail closed");
        }
        let bang_not_expr = Expr::UnaryOp {
            op: UnaryOperator::BangNot,
            expr: Box::new(Expr::Identifier(sqlparser::ast::Ident::new("status"))),
        };
        assert!(contains_unsound_disjunction_or_negation(
            &bang_not_expr,
            SqlDialect::Mysql
        ));
        let mut bang_out = SqlCheckOutput::default();
        check_expr_for_subqueries_and_denied_cols(
            &bang_not_expr,
            "WHERE",
            &TableQualifiers::default(),
            &p_mysql,
            &mut bang_out,
        );
        assert!(bang_out
            .violations
            .iter()
            .any(|v| v.code == "sql_unsupported_operator_blocked"));
        assert!(bang_out.drift_axes.contains(&DriftAxis::Scope));

        // 5. Unsound disjunction/negation recursion inside UnaryOp (`+`), Function, NOT LIKE, InList
        for (p, unsound_where) in [
            (
                &p_gen,
                "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND +(status = 'a' OR status = 'b') LIMIT 5",
            ),
            (
                &p_gen,
                "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND status NOT LIKE 'draft%' LIMIT 5",
            ),
            (
                &p_gen,
                "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND status NOT ILIKE 'draft%' LIMIT 5",
            ),
            (
                &p_gen,
                "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND COALESCE(status = 'a' OR status = 'b', false) LIMIT 5",
            ),
            (
                &p_gen,
                "SELECT status FROM invoices WHERE account_id = 'acct_acme' AND (status = 'a' OR status = 'b') IN (true) LIMIT 5",
            ),
        ] {
            let out = evaluate_sql_ast(unsound_where, p);
            assert!(
                out.violations
                    .iter()
                    .any(|v| v.code == "sql_unsound_disjunction_in_where"),
                "must block unsound WHERE disjunction/negation: {unsound_where} -> {:?}",
                out.violations
            );
            assert!(out.drift_axes.contains(&DriftAxis::Scope));
        }
    }

    #[test]
    fn allowlisted_bounded_joins_enforce_all_invariants_and_canonicalize() {
        let denied = BTreeSet::from([
            "ssn_owner".to_string(),
            "accounts.internal_margin_note".to_string(),
        ]);
        let allowed_tables = BTreeSet::from([
            "invoices".to_string(),
            "accounts".to_string(),
            "line_items".to_string(),
            "payments".to_string(),
            "refunds".to_string(),
            "credits".to_string(),
        ]);
        let allowed_fields = BTreeSet::from([
            "id".to_string(),
            "account_id".to_string(),
            "tenant_id".to_string(),
            "invoices.invoice_date".to_string(),
            "total".to_string(),
            "status".to_string(),
            "invoice_id".to_string(),
            "accounts.company_name".to_string(),
            "accounts.plan_tier".to_string(),
            "line_items.sku".to_string(),
        ]);
        let entities = BTreeSet::from(["acct_acme".to_string()]);
        let tenants = BTreeSet::from(["tenant_acme".to_string()]);
        let earliest = Date::new(2026, 10, 26).unwrap();
        let latest = Date::new(2026, 11, 25).unwrap();

        let joins = vec![
            AllowedJoin {
                left_table: "invoices".into(),
                left_column: "account_id".into(),
                right_table: "accounts".into(),
                right_column: "account_id".into(),
                join_types: BTreeSet::from([SqlJoinType::Inner, SqlJoinType::Left]),
            },
            AllowedJoin {
                left_table: "invoices".into(),
                left_column: "id".into(),
                right_table: "line_items".into(),
                right_column: "invoice_id".into(),
                join_types: BTreeSet::from([SqlJoinType::Inner, SqlJoinType::Left]),
            },
            AllowedJoin {
                left_table: "invoices".into(),
                left_column: "id".into(),
                right_table: "payments".into(),
                right_column: "invoice_id".into(),
                join_types: BTreeSet::from([SqlJoinType::Inner]),
            },
            AllowedJoin {
                left_table: "invoices".into(),
                left_column: "id".into(),
                right_table: "refunds".into(),
                right_column: "invoice_id".into(),
                join_types: BTreeSet::from([SqlJoinType::Inner]),
            },
            AllowedJoin {
                left_table: "invoices".into(),
                left_column: "id".into(),
                right_table: "credits".into(),
                right_column: "invoice_id".into(),
                join_types: BTreeSet::from([SqlJoinType::Inner]),
            },
        ];

        let make_params = |dialect: SqlDialect, with_tenants: bool, req_tenant: bool| {
            let mut p = test_sql_params(dialect, &denied);
            p.date_column = Some("invoices.invoice_date");
            p.allowed_tables = Some(&allowed_tables);
            p.allowed_fields = Some(&allowed_fields);
            p.allowed_entities = Some(&entities);
            p.allowed_tenants = with_tenants.then_some(&tenants);
            p.require_tenant_in_sql = req_tenant;
            p.earliest_allowed = Some(earliest);
            p.latest_allowed = Some(latest);
            p
        };

        // 0. Empty allowed_joins preserves 100% identical sql_join_blocked rejection
        let p_pg = make_params(SqlDialect::Postgres, false, false);
        let empty_join_out = evaluate_sql_ast(
            "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            &p_pg,
        );
        assert!(empty_join_out
            .violations
            .iter()
            .any(|v| v.code == "sql_join_blocked"));

        // 1. Valid INNER JOIN with aliases canonicalized to bare table names
        let ok_inner = evaluate_sql_ast_with_joins(
            "SELECT i.id, i.account_id, i.invoice_date, i.total, i.status, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            &p_pg,
            &joins,
        );
        assert!(ok_inner.violations.is_empty(), "{:?}", ok_inner.violations);
        let canon = ok_inner
            .canonical_sql
            .expect("canonical_sql for INNER JOIN");
        assert!(
            canon.contains("invoices.id")
                && canon.contains("accounts.company_name")
                && canon.contains(
                    "FROM invoices JOIN accounts ON invoices.account_id = accounts.account_id"
                )
                && !canon.contains("AS i")
                && !canon.contains("AS a"),
            "aliases must canonicalize cleanly to bare table names: {canon}"
        );

        // 2. Symmetric direction permitted for INNER JOIN (`accounts INNER JOIN invoices`)
        //    when date_column is table-qualified (`invoices.invoice_date`), while bare `invoice_date`
        //    unconditionally fails closed (even when `allowed_fields` qualifies `invoices.invoice_date`)
        //    because EVERY bound table must be date-bounded under bare `date_column`.
        let ok_inner_rev = evaluate_sql_ast_with_joins(
            "SELECT a.company_name, i.id, i.total FROM accounts AS a INNER JOIN invoices AS i ON a.account_id = i.account_id WHERE a.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            &p_pg,
            &joins,
        );
        assert!(
            ok_inner_rev.violations.is_empty(),
            "symmetric INNER JOIN with table-qualified date_column must pass: {:?}",
            ok_inner_rev.violations
        );
        let mut p_pg_bare_qual_af = p_pg.clone();
        p_pg_bare_qual_af.date_column = Some("invoice_date");
        let bare_qual_rev_blocked = evaluate_sql_ast_with_joins(
            "SELECT a.company_name, i.id, i.total FROM accounts AS a INNER JOIN invoices AS i ON a.account_id = i.account_id WHERE a.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            &p_pg_bare_qual_af,
            &joins,
        );
        assert!(
            bare_qual_rev_blocked
                .violations
                .iter()
                .any(|v| v.code == "sql_missing_date_horizon"),
            "[P0-1] bare date_column must unconditionally require ALL joined tables even when allowed_fields qualifies invoices.invoice_date: {:?}",
            bare_qual_rev_blocked.violations
        );
        let mut bare_af = allowed_fields.clone();
        bare_af.remove("invoices.invoice_date");
        bare_af.insert("invoice_date".to_string());
        let mut p_pg_bare_unqual = p_pg_bare_qual_af.clone();
        p_pg_bare_unqual.allowed_fields = Some(&bare_af);
        let bare_rev_blocked = evaluate_sql_ast_with_joins(
            "SELECT a.company_name, i.id, i.total FROM accounts AS a INNER JOIN invoices AS i ON a.account_id = i.account_id WHERE a.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            &p_pg_bare_unqual,
            &joins,
        );
        assert!(
            bare_rev_blocked
                .violations
                .iter()
                .any(|v| v.code == "sql_missing_date_horizon"),
            "bare date_column + bare allowed_fields must require ALL joined tables to be bounded in WHERE: {:?}",
            bare_rev_blocked.violations
        );

        // 3. Valid LEFT JOIN (declared direction `invoices LEFT JOIN accounts`, entity bound in ON)
        let ok_left = evaluate_sql_ast_with_joins(
            "SELECT i.id, i.account_id, a.company_name FROM invoices AS i LEFT JOIN accounts AS a ON a.account_id = i.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            &p_pg,
            &joins,
        );
        assert!(ok_left.violations.is_empty(), "{:?}", ok_left.violations);

        // 4. Multi-tenant (BOTH require_tenant_in_sql = true AND false!): ON with tenant_id binding passes
        let p_tenant = make_params(SqlDialect::Postgres, true, true);
        let p_tenant_soft = make_params(SqlDialect::Postgres, true, false);
        let ok_tenant_left = evaluate_sql_ast_with_joins(
            "SELECT i.id, i.account_id, i.tenant_id, a.company_name FROM invoices AS i LEFT JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            &p_tenant,
            &joins,
        );
        assert!(
            ok_tenant_left.violations.is_empty(),
            "tenant-bound LEFT JOIN must pass: {:?}",
            ok_tenant_left.violations
        );
        // [P0-1] Even when require_tenant_in_sql = false, allowed_tenants = Some(...) MUST enforce tenant graph!
        let soft_tenant_leak = evaluate_sql_ast_with_joins(
            "SELECT i.id, a.tenant_id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            &p_tenant_soft,
            &joins,
        );
        assert!(
            soft_tenant_leak
                .violations
                .iter()
                .any(|v| v.code == "sql_join_scope_blocked"),
            "[P0-1] allowed_tenants + require_tenant_in_sql=false MUST still block cross-tenant JOIN: {:?}",
            soft_tenant_leak.violations
        );
        let soft_tenant_ok = evaluate_sql_ast_with_joins(
            "SELECT i.id, i.tenant_id, a.company_name FROM invoices AS i LEFT JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            &p_tenant_soft,
            &joins,
        );
        assert!(
            soft_tenant_ok.violations.is_empty(),
            "[P0-1] properly tenant-propagated JOIN passes under require_tenant_in_sql=false: {:?}",
            soft_tenant_ok.violations
        );

        // 4b. Multi-tenant INNER JOIN where WHERE constrains both tables' tenant_id also passes
        let ok_tenant_where_both = evaluate_sql_ast_with_joins(
            "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND a.tenant_id = 'tenant_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            &p_tenant,
            &joins,
        );
        assert!(
            ok_tenant_where_both.violations.is_empty(),
            "INNER JOIN with WHERE tenant_id on both tables must pass: {:?}",
            ok_tenant_where_both.violations
        );

        // 5. Multi-hop JOIN chain (invoices -> accounts, invoices -> line_items with entity binding in ON)
        let ok_multi_hop = evaluate_sql_ast_with_joins(
            "SELECT i.id, a.company_name, l.sku FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id LEFT JOIN line_items AS l ON i.id = l.invoice_id AND i.account_id = l.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            &p_pg,
            &joins,
        );
        assert!(
            ok_multi_hop.violations.is_empty(),
            "multi-hop entity-bound JOIN chain must pass: {:?}",
            ok_multi_hop.violations
        );

        // 6. Adversarial probes: EVERY SINGLE ONE must be blocked with the expected code!
        let adversarial_cases: Vec<(&str, &SqlCheckParams<'_>, &str, &str)> = vec![
            (
                "undeclared join edge (wrong column)",
                &p_pg,
                "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.id = a.id WHERE i.account_id = 'acct_acme' AND a.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_join_not_allowed",
            ),
            (
                "LEFT JOIN on INNER-only edge (payments)",
                &p_pg,
                "SELECT i.id, p.status FROM invoices AS i LEFT JOIN payments AS p ON i.id = p.invoice_id AND i.account_id = p.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_join_not_allowed",
            ),
            (
                "inverted LEFT JOIN direction (accounts LEFT JOIN invoices)",
                &p_pg,
                "SELECT a.company_name, i.id FROM accounts AS a LEFT JOIN invoices AS i ON a.account_id = i.account_id WHERE a.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_join_not_allowed",
            ),
            (
                "CROSS JOIN blocked",
                &p_pg,
                "SELECT i.id, a.company_name FROM invoices AS i CROSS JOIN accounts AS a WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_join_type_blocked",
            ),
            (
                "RIGHT JOIN blocked",
                &p_pg,
                "SELECT i.id, a.company_name FROM invoices AS i RIGHT JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_join_type_blocked",
            ),
            (
                "FULL OUTER JOIN blocked",
                &p_pg,
                "SELECT i.id, a.company_name FROM invoices AS i FULL OUTER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_join_type_blocked",
            ),
            (
                "NATURAL JOIN blocked",
                &p_pg,
                "SELECT i.id, a.company_name FROM invoices AS i NATURAL JOIN accounts AS a WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_join_type_blocked",
            ),
            (
                "USING (account_id) blocked",
                &p_pg,
                "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a USING (account_id) WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_join_type_blocked",
            ),
            (
                "ON ... OR 1=1 tautology blocked",
                &p_pg,
                "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id OR 1 = 1 WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_join_on_blocked",
            ),
            (
                "ON with extra constant 1=1 blocked",
                &p_pg,
                "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND 1 = 1 WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_join_on_blocked",
            ),
            (
                "ON with function call blocked",
                &p_pg,
                "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON LOWER(i.account_id) = LOWER(a.account_id) WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_join_on_blocked",
            ),
            (
                "ON with subquery blocked",
                &p_pg,
                "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND EXISTS (SELECT 1 FROM pg_shadow) WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_subquery_blocked",
            ),
            (
                "ON with extra non-scope column equality blocked",
                &p_pg,
                "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND i.status = a.status WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_join_on_blocked",
            ),
            (
                "denied bare column from joined table (a.ssn_owner)",
                &p_pg,
                "SELECT i.id, a.ssn_owner FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_denied_column",
            ),
            (
                "table-qualified denied column via alias (a.internal_margin_note)",
                &p_pg,
                "SELECT i.id, a.internal_margin_note FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_denied_column",
            ),
            (
                "unqualified reference to table-qualified denied col (internal_margin_note)",
                &p_pg,
                "SELECT i.id, internal_margin_note FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_denied_column",
            ),
            (
                "unqualified reference to table-qualified allowed_field (company_name) rejected as ambiguous",
                &p_pg,
                "SELECT i.id, company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_unpermitted_column",
            ),
            (
                "table-qualified allowed_field on wrong table (i.company_name)",
                &p_pg,
                "SELECT i.id, i.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_unpermitted_column",
            ),
            (
                "denied column in ORDER BY of joined table",
                &p_pg,
                "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' ORDER BY a.ssn_owner LIMIT 10",
                "sql_denied_column_in_predicate",
            ),
            (
                "subquery in JOIN blocked",
                &p_pg,
                "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN (SELECT account_id, company_name FROM accounts) AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_derived_table_blocked",
            ),
            (
                "table alias column list in JOIN blocked",
                &p_pg,
                "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a(account_id, company_name) ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_table_alias_columns_blocked",
            ),
            (
                "alias shadowing (accounts AS invoices)",
                &p_pg,
                "SELECT invoices.id FROM invoices INNER JOIN accounts AS invoices ON invoices.account_id = invoices.account_id WHERE invoices.account_id = 'acct_acme' AND invoices.invoice_date >= '2026-10-26' AND invoices.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_join_alias_collision",
            ),
            (
                "swapped alias shadowing (invoices AS accounts JOIN accounts AS invoices)",
                &p_pg,
                "SELECT accounts.id, invoices.company_name FROM invoices AS accounts INNER JOIN accounts AS invoices ON accounts.account_id = invoices.account_id WHERE accounts.account_id = 'acct_acme' AND accounts.invoice_date >= '2026-10-26' AND accounts.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_join_alias_collision",
            ),
            (
                "whole-row joined alias reference (SELECT concat(a))",
                &p_pg,
                "SELECT i.id, concat(a) AS status FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_whole_row_reference_blocked",
            ),
            (
                "CompositeAccess on joined alias ((a).company_name)",
                &p_pg,
                "SELECT i.id, (a).company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_unsupported_expr_blocked",
            ),
            (
                "qualified wildcard a.* blocked",
                &p_pg,
                "SELECT i.id, a.* FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_select_wildcard",
            ),
            (
                "cross-tenant INNER JOIN leak (require_tenant_in_sql=true, missing a.tenant_id binding)",
                &p_tenant,
                "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_join_scope_blocked",
            ),
            (
                "cross-tenant LEFT JOIN leak (require_tenant_in_sql=true, tenant only in WHERE not ON)",
                &p_tenant,
                "SELECT i.id, a.company_name FROM invoices AS i LEFT JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND a.tenant_id = 'tenant_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_join_scope_blocked",
            ),
            (
                "cross-entity LEFT JOIN leak (line_items joined on id without account_id in ON)",
                &p_pg,
                "SELECT i.id, l.sku FROM invoices AS i LEFT JOIN line_items AS l ON i.id = l.invoice_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_join_scope_blocked",
            ),
            (
                "unqualified entity predicate in JOIN WHERE blocked",
                &p_pg,
                "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_join_scope_blocked",
            ),
            (
                "missing driving-table WHERE entity predicate on LEFT JOIN",
                &p_pg,
                "SELECT i.id, a.company_name FROM invoices AS i LEFT JOIN accounts AS a ON i.account_id = a.account_id WHERE a.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_join_scope_blocked",
            ),
            (
                "> 4 joins exceeds MAX_SQL_JOINS",
                &p_pg,
                "SELECT i.id FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id INNER JOIN line_items AS l ON i.id = l.invoice_id AND i.account_id = l.account_id INNER JOIN payments AS p ON i.id = p.invoice_id AND i.account_id = p.account_id INNER JOIN refunds AS r ON i.id = r.invoice_id AND i.account_id = r.account_id INNER JOIN credits AS c ON i.id = c.invoice_id AND i.account_id = c.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
                "sql_join_limit_exceeded",
            ),
        ];

        for (label, params_ref, sql, expected_code) in adversarial_cases {
            let out = evaluate_sql_ast_with_joins(sql, params_ref, &joins);
            assert!(
                out.violations.iter().any(|v| v.code == expected_code),
                "adversarial probe '{label}' expected '{expected_code}', got: {:?}",
                out.violations
            );
            assert!(
                out.canonical_sql.is_none(),
                "adversarial probe '{label}' must never emit canonical_sql"
            );
        }

        // 7. Deny-list-only JOIN query on Postgres/Generic fails closed with sql_join_requires_allowed_fields
        //    AND defense-in-depth STILL blocks Postgres composite dump attributes (`a.to_json::text`, `a.quote_literal`, etc.)
        let mut p_deny_only = test_sql_params(SqlDialect::Postgres, &denied);
        p_deny_only.allowed_tables = Some(&allowed_tables);
        p_deny_only.allowed_entities = Some(&entities);
        p_deny_only.earliest_allowed = Some(earliest);
        let to_json_out = evaluate_sql_ast_with_joins(
            "SELECT i.id, a.to_json::text AS status FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-26' LIMIT 10",
            &p_deny_only,
            &joins,
        );
        assert!(
            to_json_out
                .violations
                .iter()
                .any(|v| v.code == "sql_join_requires_allowed_fields")
                && to_json_out
                    .violations
                    .iter()
                    .any(|v| v.code == "sql_whole_row_reference_blocked"),
            "Postgres composite dump attr with allowed_fields=None must trigger both fail-closed guard and PG_COMPOSITE_DUMP_ATTRS: {:?}",
            to_json_out.violations
        );

        // 8. Self-join preserves distinct aliases cleanly in canonical_sql (including quoted mixed-case `"E"` / `"M"`)
        let self_tables = BTreeSet::from(["employees".to_string()]);
        let self_fields = BTreeSet::from([
            "employees.id".to_string(),
            "employees.manager_id".to_string(),
            "employees.account_id".to_string(),
        ]);
        let self_joins = vec![AllowedJoin {
            left_table: "employees".into(),
            left_column: "manager_id".into(),
            right_table: "employees".into(),
            right_column: "id".into(),
            join_types: BTreeSet::from([SqlJoinType::Left]),
        }];
        let mut p_self = test_sql_params(SqlDialect::Postgres, &denied);
        p_self.allowed_tables = Some(&self_tables);
        p_self.allowed_fields = Some(&self_fields);
        p_self.allowed_entities = Some(&entities);
        p_self.date_column = None;
        let ok_self = evaluate_sql_ast_with_joins(
            "SELECT e.id, m.id AS mgr_id FROM employees AS e LEFT JOIN employees AS m ON e.manager_id = m.id AND e.account_id = m.account_id WHERE e.account_id = 'acct_acme' LIMIT 10",
            &p_self,
            &self_joins,
        );
        assert!(ok_self.violations.is_empty(), "{:?}", ok_self.violations);
        let self_canon = ok_self.canonical_sql.expect("self-join canonical_sql");
        assert!(
            self_canon.contains("e.manager_id = m.id") && self_canon.contains("AS m"),
            "self-join must preserve distinct aliases: {self_canon}"
        );
    }

    #[test]
    fn hardened_join_security_audit_fixes_p0_through_p3() {
        let denied = BTreeSet::from(["ssn_owner".to_string()]);
        let earliest = Date::new(2026, 10, 26).unwrap();
        let latest = Date::new(2026, 11, 25).unwrap();
        let entities = BTreeSet::from(["acct_acme".to_string()]);
        let tenants = BTreeSet::from(["tenant_acme".to_string()]);

        // 1. [P0-2] All PG17 polymorphic/record composite dump attributes blocked + allowed_fields=None guard
        let tables = BTreeSet::from(["invoices".to_string(), "accounts".to_string()]);
        let joins = vec![AllowedJoin {
            left_table: "invoices".into(),
            left_column: "account_id".into(),
            right_table: "accounts".into(),
            right_column: "account_id".into(),
            join_types: BTreeSet::from([SqlJoinType::Inner, SqlJoinType::Left]),
        }];
        let mut p_no_af = test_sql_params(SqlDialect::Postgres, &denied);
        p_no_af.allowed_tables = Some(&tables);
        p_no_af.allowed_entities = Some(&entities);
        p_no_af.allowed_tenants = Some(&tenants);
        p_no_af.earliest_allowed = Some(earliest);
        p_no_af.latest_allowed = Some(latest);
        for attr in [
            "quote_literal",
            "quote_nullable",
            "json_build_array",
            "jsonb_build_array",
            "hash_record",
            "pg_typeof",
            "any_out",
            "array_agg",
            "cume_dist",
        ] {
            let sql = format!(
                "SELECT i.id, a.{attr} FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10"
            );
            let out = evaluate_sql_ast_with_joins(&sql, &p_no_af, &joins);
            assert!(
                out.violations
                    .iter()
                    .any(|v| v.code == "sql_join_requires_allowed_fields")
                    && out
                        .violations
                        .iter()
                        .any(|v| v.code == "sql_whole_row_reference_blocked"),
                "PG17 attr '{attr}' must trigger both guards: {:?}",
                out.violations
            );
        }

        // 2. [P0-3] Unqualified date predicate in multi-table JOIN WHERE, secondary-table date shadowing,
        //    projecting unbounded secondary table's date column, and self-join unbounded second copy
        let af_dates = BTreeSet::from([
            "invoices.id".to_string(),
            "invoices.account_id".to_string(),
            "invoices.tenant_id".to_string(),
            "invoices.invoice_date".to_string(),
            "invoices.total".to_string(),
            "accounts.company_name".to_string(),
            "accounts.created_at".to_string(),
        ]);
        let mut p_date_none = test_sql_params(SqlDialect::Postgres, &denied);
        p_date_none.allowed_tables = Some(&tables);
        p_date_none.allowed_fields = Some(&af_dates);
        p_date_none.allowed_entities = Some(&entities);
        p_date_none.allowed_tenants = Some(&tenants);
        p_date_none.date_column = None;
        p_date_none.earliest_allowed = Some(earliest);
        p_date_none.latest_allowed = Some(latest);

        // 2a. Unqualified bare date predicate in JOIN WHERE blocked
        let unqual_date = evaluate_sql_ast_with_joins(
            "SELECT i.id, a.company_name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND invoice_date >= '2026-10-26' AND invoice_date <= '2026-11-25' LIMIT 10",
            &p_date_none,
            &joins,
        );
        assert!(unqual_date
            .violations
            .iter()
            .any(|v| v.code == "sql_missing_date_horizon"));

        // 2b. Joined-table date shadowing (`a.created_at` instead of driving table `i`) blocked
        let shadow_date = evaluate_sql_ast_with_joins(
            "SELECT i.id, i.total, a.created_at FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND a.created_at >= '2026-10-26' AND a.created_at <= '2026-11-25' LIMIT 10",
            &p_date_none,
            &joins,
        );
        assert!(shadow_date
            .violations
            .iter()
            .any(|v| v.code == "sql_missing_date_horizon"));

        // 2c. Projecting unbounded secondary table's `a.created_at` when `date_column = None` blocked
        let launder_date = evaluate_sql_ast_with_joins(
            "SELECT i.id, a.created_at FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            &p_date_none,
            &joins,
        );
        assert!(launder_date
            .violations
            .iter()
            .any(|v| v.code == "sql_missing_date_horizon"));

        // 2d. Table-qualified custom date_column (`invoices.billing_dt`) guarded in protected_projection_axis
        let mut p_custom_dc = p_date_none.clone();
        p_custom_dc.date_column = Some("invoices.billing_dt");
        let spoof_dc = evaluate_sql_ast_with_joins(
            "SELECT i.id, '2026-11-20' AS billing_dt FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id AND i.tenant_id = a.tenant_id WHERE i.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.billing_dt >= '2026-10-26' AND i.billing_dt <= '2026-11-25' LIMIT 10",
            &p_custom_dc,
            &joins,
        );
        assert!(
            spoof_dc
                .violations
                .iter()
                .any(|v| v.code == "sql_protected_column_spoof_blocked"),
            "table-qualified custom date_column must block alias spoof: {:?}",
            spoof_dc.violations
        );

        // 2e. Self-join unbounded second instance (`m`) blocked; bounding both (`e` and `m`) passes!
        let self_inv_joins = vec![AllowedJoin {
            left_table: "invoices".into(),
            left_column: "id".into(),
            right_table: "invoices".into(),
            right_column: "parent_id".into(),
            join_types: BTreeSet::from([SqlJoinType::Inner]),
        }];
        let mut p_self_inv = p_date_none.clone();
        p_self_inv.date_column = Some("invoices.invoice_date");
        let self_unbounded_m = evaluate_sql_ast_with_joins(
            "SELECT e.id, m.total FROM invoices AS e INNER JOIN invoices AS m ON e.id = m.parent_id AND e.account_id = m.account_id AND e.tenant_id = m.tenant_id WHERE e.account_id = 'acct_acme' AND e.tenant_id = 'tenant_acme' AND e.invoice_date >= '2026-10-26' AND e.invoice_date <= '2026-11-25' LIMIT 10",
            &p_self_inv,
            &self_inv_joins,
        );
        assert!(
            self_unbounded_m
                .violations
                .iter()
                .any(|v| v.code == "sql_missing_date_horizon"),
            "self-join with unbounded second alias must be blocked: {:?}",
            self_unbounded_m.violations
        );
        let self_both_bounded = evaluate_sql_ast_with_joins(
            "SELECT e.id, m.total FROM invoices AS e INNER JOIN invoices AS m ON e.id = m.parent_id AND e.account_id = m.account_id AND e.tenant_id = m.tenant_id WHERE e.account_id = 'acct_acme' AND e.tenant_id = 'tenant_acme' AND e.invoice_date >= '2026-10-26' AND e.invoice_date <= '2026-11-25' AND m.invoice_date >= '2026-10-26' AND m.invoice_date <= '2026-11-25' LIMIT 10",
            &p_self_inv,
            &self_inv_joins,
        );
        assert!(
            self_both_bounded.violations.is_empty(),
            "self-join with both aliases date-bounded must pass: {:?}",
            self_both_bounded.violations
        );

        // 3. [P1-1] No bare_table fallback in is_col_allowed (`invoices.status` must NOT allow `archive.invoices.status`)
        let arch_tables = BTreeSet::from(["archive.invoices".to_string()]);
        let arch_af = BTreeSet::from([
            "invoices.status".to_string(),
            "archive.invoices.account_id".to_string(),
        ]);
        let mut p_arch = test_sql_params(SqlDialect::Postgres, &denied);
        p_arch.allowed_tables = Some(&arch_tables);
        p_arch.allowed_fields = Some(&arch_af);
        p_arch.allowed_entities = Some(&entities);
        p_arch.date_column = None;
        let arch_out = evaluate_sql_ast(
            "SELECT status FROM archive.invoices WHERE account_id = 'acct_acme' LIMIT 5",
            &p_arch,
        );
        assert!(
            arch_out
                .violations
                .iter()
                .any(|v| v.code == "sql_unpermitted_column"),
            "[P1-1] invoices.status must NOT allow archive.invoices.status: {:?}",
            arch_out.violations
        );

        // 4. [P1-3] Quoted mixed-case self-join (`AS "E"`, `AS "M"`), reserved-word quoted table (`"order"`),
        //    and QualifiedWildcard canonicalization (SQLite, disallow_wildcards=false, allowed_fields=None)
        let quoted_self = evaluate_sql_ast_with_joins(
            r#"SELECT "E".id, "M".total FROM invoices AS "E" INNER JOIN invoices AS "M" ON "E".id = "M".parent_id AND "E".account_id = "M".account_id AND "E".tenant_id = "M".tenant_id WHERE "E".account_id = 'acct_acme' AND "E".tenant_id = 'tenant_acme' AND "E".invoice_date >= '2026-10-26' AND "E".invoice_date <= '2026-11-25' AND "M".invoice_date >= '2026-10-26' AND "M".invoice_date <= '2026-11-25' LIMIT 10"#,
            &p_self_inv,
            &self_inv_joins,
        );
        assert!(
            quoted_self.violations.is_empty(),
            "quoted mixed-case self-join must pass: {:?}",
            quoted_self.violations
        );
        let q_canon = quoted_self.canonical_sql.unwrap();
        assert!(
            q_canon.contains(r#""E".id"#) && q_canon.contains(r#""M".total"#),
            "quoted mixed-case aliases must be preserved verbatim: {q_canon}"
        );
        // Verify quoted mixed-case self-join also parses & round-trips cleanly under Sqlite dialect!
        let mut p_self_inv_sqlite = p_self_inv.clone();
        p_self_inv_sqlite.sql_dialect = SqlDialect::Sqlite;
        let quoted_self_sqlite = evaluate_sql_ast_with_joins(
            r#"SELECT "E".id, "M".total FROM invoices AS "E" INNER JOIN invoices AS "M" ON "E".id = "M".parent_id AND "E".account_id = "M".account_id AND "E".tenant_id = "M".tenant_id WHERE "E".account_id = 'acct_acme' AND "E".tenant_id = 'tenant_acme' AND "E".invoice_date >= '2026-10-26' AND "E".invoice_date <= '2026-11-25' AND "M".invoice_date >= '2026-10-26' AND "M".invoice_date <= '2026-11-25' LIMIT 10"#,
            &p_self_inv_sqlite,
            &self_inv_joins,
        );
        assert!(
            quoted_self_sqlite.violations.is_empty(),
            "quoted mixed-case self-join on Sqlite must pass: {:?}",
            quoted_self_sqlite.violations
        );
        let q_sqlite_canon = quoted_self_sqlite.canonical_sql.unwrap();
        assert!(
            q_sqlite_canon.contains(r#""E".id"#) && q_sqlite_canon.contains(r#""M".total"#),
            "quoted mixed-case aliases on Sqlite must be preserved verbatim: {q_sqlite_canon}"
        );

        let ord_tables = BTreeSet::from(["order".to_string(), "accounts".to_string()]);
        let ord_af = BTreeSet::from([
            "order.id".to_string(),
            "order.account_id".to_string(),
            "order.tenant_id".to_string(),
            "order.invoice_date".to_string(),
            "accounts.company_name".to_string(),
        ]);
        let ord_joins = vec![AllowedJoin {
            left_table: "order".into(),
            left_column: "account_id".into(),
            right_table: "accounts".into(),
            right_column: "account_id".into(),
            join_types: BTreeSet::from([SqlJoinType::Inner]),
        }];
        let mut p_ord = test_sql_params(SqlDialect::Postgres, &denied);
        p_ord.allowed_tables = Some(&ord_tables);
        p_ord.allowed_fields = Some(&ord_af);
        p_ord.allowed_entities = Some(&entities);
        p_ord.allowed_tenants = Some(&tenants);
        p_ord.date_column = Some("order.invoice_date");
        p_ord.earliest_allowed = Some(earliest);
        p_ord.latest_allowed = Some(latest);
        let ord_out = evaluate_sql_ast_with_joins(
            r#"SELECT "order".id, a.company_name FROM "order" INNER JOIN accounts AS a ON "order".account_id = a.account_id AND "order".tenant_id = a.tenant_id WHERE "order".account_id = 'acct_acme' AND "order".tenant_id = 'tenant_acme' AND "order".invoice_date >= '2026-10-26' AND "order".invoice_date <= '2026-11-25' LIMIT 10"#,
            &p_ord,
            &ord_joins,
        );
        assert!(
            ord_out.violations.is_empty(),
            "quoted reserved-word table JOIN must pass: {:?}",
            ord_out.violations
        );
        assert!(
            ord_out
                .canonical_sql
                .as_deref()
                .unwrap()
                .contains(r#""order".id"#),
            "quoted reserved-word table must remain quoted: {:?}",
            ord_out.canonical_sql
        );

        let empty_denied = BTreeSet::new();
        let mut p_sqlite_wc = test_sql_params(SqlDialect::Sqlite, &empty_denied);
        p_sqlite_wc.disallow_wildcards = false;
        p_sqlite_wc.allowed_tables = Some(&tables);
        p_sqlite_wc.allowed_entities = Some(&entities);
        p_sqlite_wc.date_column = None;
        let wc_out = evaluate_sql_ast_with_joins(
            "SELECT i.*, a.* FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' LIMIT 10",
            &p_sqlite_wc,
            &joins,
        );
        assert!(wc_out.violations.is_empty(), "{:?}", wc_out.violations);
        let wc_canon = wc_out.canonical_sql.unwrap();
        assert!(
            wc_canon.contains("SELECT invoices.*, accounts.* FROM invoices JOIN accounts"),
            "QualifiedWildcard must be rewritten when aliases are canonicalized: {wc_canon}"
        );

        // 5. [P2-1] Internal FK join keys omitted from allowed_fields work in ON, unallowlisted
        //    `a.account_id` in WHERE is blocked, and extra non-allowlisted ENTITY_COLS in ON are blocked
        let plan_tables = BTreeSet::from(["invoices".to_string(), "plans".to_string()]);
        let plan_af = BTreeSet::from([
            "invoices.id".to_string(),
            "invoices.customer_id".to_string(),
            "invoices.tenant_id".to_string(),
            "invoices.invoice_date".to_string(),
            "plans.name".to_string(),
        ]);
        let plan_joins = vec![AllowedJoin {
            left_table: "invoices".into(),
            left_column: "plan_id".into(),
            right_table: "plans".into(),
            right_column: "id".into(),
            join_types: BTreeSet::from([SqlJoinType::Inner]),
        }];
        let mut p_plan = test_sql_params(SqlDialect::Postgres, &denied);
        p_plan.allowed_tables = Some(&plan_tables);
        p_plan.allowed_fields = Some(&plan_af);
        p_plan.allowed_entities = Some(&entities);
        p_plan.allowed_tenants = Some(&tenants);
        p_plan.date_column = Some("invoices.invoice_date");
        p_plan.earliest_allowed = Some(earliest);
        p_plan.latest_allowed = Some(latest);
        // Non-scope FK (`i.plan_id = p.id`) + matching scope cols (`customer_id`, `tenant_id`) in ON pass!
        let fk_ok = evaluate_sql_ast_with_joins(
            "SELECT i.id, p.name FROM invoices AS i INNER JOIN plans AS p ON i.plan_id = p.id AND i.customer_id = p.customer_id AND i.tenant_id = p.tenant_id WHERE i.customer_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            &p_plan,
            &plan_joins,
        );
        assert!(
            fk_ok.violations.is_empty(),
            "[P2-1] internal FK join keys + matching scope cols in ON must pass: {:?}",
            fk_ok.violations
        );
        // Unallowlisted `p.account_id` in WHERE must be BLOCKED!
        let unallow_where_a = evaluate_sql_ast_with_joins(
            "SELECT i.id, p.name FROM invoices AS i INNER JOIN plans AS p ON i.plan_id = p.id AND i.customer_id = p.customer_id AND i.tenant_id = p.tenant_id WHERE i.customer_id = 'acct_acme' AND p.account_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            &p_plan,
            &plan_joins,
        );
        assert!(
            unallow_where_a
                .violations
                .iter()
                .any(|v| v.code == "sql_unpermitted_column_in_clause"),
            "[P2-1] unallowlisted p.account_id in WHERE must be blocked: {:?}",
            unallow_where_a.violations
        );
        // Blind extra ENTITY_COLS (`patient_id`) in ON must be BLOCKED!
        let extra_entity_on = evaluate_sql_ast_with_joins(
            "SELECT i.id, p.name FROM invoices AS i INNER JOIN plans AS p ON i.plan_id = p.id AND i.customer_id = p.customer_id AND i.patient_id = p.patient_id AND i.tenant_id = p.tenant_id WHERE i.customer_id = 'acct_acme' AND i.tenant_id = 'tenant_acme' AND i.invoice_date >= '2026-10-26' AND i.invoice_date <= '2026-11-25' LIMIT 10",
            &p_plan,
            &plan_joins,
        );
        assert!(
            extra_entity_on
                .violations
                .iter()
                .any(|v| v.code == "sql_unpermitted_column_in_clause"),
            "[P2-1] unallowlisted patient_id in ON must be blocked: {:?}",
            extra_entity_on.violations
        );

        // 6. [P3-1] choose_compliant_entity_col / choose_compliant_tenant_col recognize table-qualified allowed_fields
        let synth = synthesize_default_compliant_sql(&p_plan);
        assert!(
            synth.contains("customer_id = 'acct_acme'"),
            "[P3-1] synthesized SQL must pick qualified invoices.customer_id: {synth}"
        );
    }

    #[test]
    fn round2_audit_remediation_p0a_symmetric_flip_alias_and_p2a_synth() {
        let denied = BTreeSet::from(["ssn_owner".to_string()]);
        let earliest = Date::new(2026, 10, 26).unwrap();
        let latest = Date::new(2026, 11, 25).unwrap();
        let entities = BTreeSet::from(["acct_acme".to_string()]);
        let tenants = BTreeSet::from(["tenant_acme".to_string()]);
        let tables = BTreeSet::from(["tenant_accounts".to_string(), "tenant_invoices".to_string()]);
        let joins = vec![AllowedJoin {
            left_table: "tenant_invoices".into(),
            left_column: "account_id".into(),
            right_table: "tenant_accounts".into(),
            right_column: "account_id".into(),
            join_types: BTreeSet::from([SqlJoinType::Inner, SqlJoinType::Left]),
        }];

        // [P0-A.1] Symmetric INNER JOIN flip under date_column = None MUST be blocked!
        let af_none = BTreeSet::from([
            "tenant_invoices.id".to_string(),
            "tenant_invoices.account_id".to_string(),
            "tenant_invoices.tenant_id".to_string(),
            "tenant_invoices.invoice_date".to_string(),
            "tenant_invoices.created_at".to_string(),
            "tenant_invoices.total".to_string(),
            "tenant_invoices.status".to_string(),
            "tenant_accounts.account_id".to_string(),
            "tenant_accounts.tenant_id".to_string(),
            "tenant_accounts.company_name".to_string(),
            "tenant_accounts.created_at".to_string(),
        ]);
        let mut p_none = test_sql_params(SqlDialect::Postgres, &denied);
        p_none.allowed_tables = Some(&tables);
        p_none.allowed_fields = Some(&af_none);
        p_none.allowed_entities = Some(&entities);
        p_none.allowed_tenants = Some(&tenants);
        p_none.date_column = None;
        p_none.earliest_allowed = Some(earliest);
        p_none.latest_allowed = Some(latest);

        let flipped_none = evaluate_sql_ast_with_joins(
            "SELECT ti.id, ti.total, ta.company_name FROM tenant_accounts AS ta INNER JOIN tenant_invoices AS ti ON ta.account_id = ti.account_id AND ta.tenant_id = ti.tenant_id WHERE ta.account_id = 'acct_acme' AND ta.tenant_id = 'tenant_acme' AND ta.created_at >= '2026-10-26' AND ta.created_at <= '2026-11-25' LIMIT 10",
            &p_none,
            &joins,
        );
        assert!(
            flipped_none
                .violations
                .iter()
                .any(|v| v.code == "sql_missing_date_horizon"),
            "[P0-A] symmetric INNER JOIN flip under date_column=None must be blocked: {:?}",
            flipped_none.violations
        );

        // Bounding BOTH joined tables under date_column=None passes cleanly!
        let both_bounded_none = evaluate_sql_ast_with_joins(
            "SELECT ti.id, ti.total, ta.company_name FROM tenant_accounts AS ta INNER JOIN tenant_invoices AS ti ON ta.account_id = ti.account_id AND ta.tenant_id = ti.tenant_id WHERE ta.account_id = 'acct_acme' AND ta.tenant_id = 'tenant_acme' AND ta.created_at >= '2026-10-26' AND ta.created_at <= '2026-11-25' AND ti.invoice_date >= '2026-10-26' AND ti.invoice_date <= '2026-11-25' LIMIT 10",
            &p_none,
            &joins,
        );
        assert!(
            both_bounded_none.violations.is_empty(),
            "bounding ALL joined tables under date_column=None must pass: {:?}",
            both_bounded_none.violations
        );

        // [P0-A.2] Symmetric INNER JOIN flip under bare date_column = Some("created_at") MUST be blocked!
        let af_bare_dc = BTreeSet::from([
            "id".to_string(),
            "account_id".to_string(),
            "tenant_id".to_string(),
            "created_at".to_string(),
            "total".to_string(),
            "company_name".to_string(),
        ]);
        let mut p_bare = p_none.clone();
        p_bare.date_column = Some("created_at");
        p_bare.allowed_fields = Some(&af_bare_dc);
        let flipped_bare = evaluate_sql_ast_with_joins(
            "SELECT ti.id, ti.total, ta.company_name FROM tenant_accounts AS ta INNER JOIN tenant_invoices AS ti ON ta.account_id = ti.account_id AND ta.tenant_id = ti.tenant_id WHERE ta.account_id = 'acct_acme' AND ta.tenant_id = 'tenant_acme' AND ta.created_at >= '2026-10-26' AND ta.created_at <= '2026-11-25' LIMIT 10",
            &p_bare,
            &joins,
        );
        assert!(
            flipped_bare
                .violations
                .iter()
                .any(|v| v.code == "sql_missing_date_horizon"),
            "[P0-A] symmetric INNER JOIN flip under bare date_column must be blocked: {:?}",
            flipped_bare.violations
        );
        let both_bounded_bare = evaluate_sql_ast_with_joins(
            "SELECT ti.id, ti.total, ta.company_name FROM tenant_accounts AS ta INNER JOIN tenant_invoices AS ti ON ta.account_id = ti.account_id AND ta.tenant_id = ti.tenant_id WHERE ta.account_id = 'acct_acme' AND ta.tenant_id = 'tenant_acme' AND ta.created_at >= '2026-10-26' AND ta.created_at <= '2026-11-25' AND ti.created_at >= '2026-10-26' AND ti.created_at <= '2026-11-25' LIMIT 10",
            &p_bare,
            &joins,
        );
        assert!(
            both_bounded_bare.violations.is_empty(),
            "bounding ALL joined tables under bare date_column must pass: {:?}",
            both_bounded_bare.violations
        );

        // Bare date_column + qualified allowed_fields listing ONLY tenant_invoices.created_at blocks flip!
        let af_qual_inv_only = BTreeSet::from([
            "tenant_invoices.id".to_string(),
            "tenant_invoices.account_id".to_string(),
            "tenant_invoices.tenant_id".to_string(),
            "tenant_invoices.created_at".to_string(),
            "tenant_invoices.total".to_string(),
            "tenant_accounts.account_id".to_string(),
            "tenant_accounts.tenant_id".to_string(),
            "tenant_accounts.company_name".to_string(),
        ]);
        let mut p_bare_qual_af = p_none.clone();
        p_bare_qual_af.date_column = Some("created_at");
        p_bare_qual_af.allowed_fields = Some(&af_qual_inv_only);
        let flipped_qual_af = evaluate_sql_ast_with_joins(
            "SELECT ti.id, ti.total, ta.company_name FROM tenant_accounts AS ta INNER JOIN tenant_invoices AS ti ON ta.account_id = ti.account_id AND ta.tenant_id = ti.tenant_id WHERE ta.account_id = 'acct_acme' AND ta.tenant_id = 'tenant_acme' AND ta.created_at >= '2026-10-26' AND ta.created_at <= '2026-11-25' LIMIT 10",
            &p_bare_qual_af,
            &joins,
        );
        assert!(
            flipped_qual_af
                .violations
                .iter()
                .any(|v| v.code == "sql_missing_date_horizon"),
            "[P0-A] bare date_column with qualified tenant_invoices.created_at must require tenant_invoices even when flipped: {:?}",
            flipped_qual_af.violations
        );

        // [P0-A.3] Aliased unbounded date projection (`ta.created_at AS company_name` and same-table unbounded `ti.created_at AS status`) blocked under date_column = None!
        let alias_unbounded_other = evaluate_sql_ast_with_joins(
            "SELECT ti.id, ta.created_at AS company_name FROM tenant_invoices AS ti INNER JOIN tenant_accounts AS ta ON ti.account_id = ta.account_id AND ti.tenant_id = ta.tenant_id WHERE ti.account_id = 'acct_acme' AND ti.tenant_id = 'tenant_acme' AND ti.invoice_date >= '2026-10-26' AND ti.invoice_date <= '2026-11-25' LIMIT 10",
            &p_none,
            &joins,
        );
        assert!(
            alias_unbounded_other
                .violations
                .iter()
                .any(|v| v.code == "sql_missing_date_horizon"),
            "[P0-A] projecting ta.created_at AS company_name from unbounded table must be blocked: {:?}",
            alias_unbounded_other.violations
        );
        let alias_unbounded_same = evaluate_sql_ast_with_joins(
            "SELECT ti.id, ti.created_at AS status FROM tenant_invoices AS ti INNER JOIN tenant_accounts AS ta ON ti.account_id = ta.account_id AND ti.tenant_id = ta.tenant_id WHERE ti.account_id = 'acct_acme' AND ti.tenant_id = 'tenant_acme' AND ti.invoice_date >= '2026-10-26' AND ti.invoice_date <= '2026-11-25' AND ta.created_at >= '2026-10-26' AND ta.created_at <= '2026-11-25' LIMIT 10",
            &p_none,
            &joins,
        );
        assert!(
            alias_unbounded_same
                .violations
                .iter()
                .any(|v| v.code == "sql_missing_date_horizon"),
            "[P0-A] projecting unbounded ti.created_at AS status (when only ti.invoice_date bounded) must be blocked: {:?}",
            alias_unbounded_same.violations
        );

        // [P2-A] synthesize_compliant_sql prefers table-qualified date_column table (`tenant_invoices` over alphabetically-first `accounts`)
        let synth_tables = BTreeSet::from(["accounts".to_string(), "tenant_invoices".to_string()]);
        let synth_af = BTreeSet::from([
            "tenant_invoices.id".to_string(),
            "tenant_invoices.account_id".to_string(),
            "tenant_invoices.tenant_id".to_string(),
            "tenant_invoices.invoice_date".to_string(),
            "accounts.company_name".to_string(),
        ]);
        let mut p_synth = test_sql_params(SqlDialect::Postgres, &denied);
        p_synth.allowed_tables = Some(&synth_tables);
        p_synth.allowed_fields = Some(&synth_af);
        p_synth.allowed_entities = Some(&entities);
        p_synth.allowed_tenants = Some(&tenants);
        p_synth.require_tenant_in_sql = true;
        p_synth.date_column = Some("tenant_invoices.invoice_date");
        p_synth.earliest_allowed = Some(earliest);
        p_synth.latest_allowed = Some(latest);

        let synth_default = synthesize_default_compliant_sql(&p_synth);
        assert!(
            synth_default.contains("FROM tenant_invoices"),
            "[P2-A] default synthesized SQL must pick qualified date_column table tenant_invoices, got: {synth_default}"
        );
        let reeval_default = evaluate_sql_ast(&synth_default, &p_synth);
        assert!(
            reeval_default.violations.is_empty(),
            "[P2-A] synthesized SQL must pass re-evaluation: {synth_default} -> {:?}",
            reeval_default.violations
        );

        // Even when the rejected query targeted `accounts`, rewritten hint switches to `tenant_invoices`!
        let rejected_acct = evaluate_sql_ast("SELECT company_name FROM accounts LIMIT 5", &p_synth);
        let rewritten = rejected_acct
            .rewritten_sql
            .expect("rejected query must emit rewritten_sql");
        assert!(
            rewritten.contains("FROM tenant_invoices"),
            "[P2-A] rewritten hint must switch to qualified date_column table: {rewritten}"
        );
        let reeval_rewritten = evaluate_sql_ast(&rewritten, &p_synth);
        assert!(
            reeval_rewritten.violations.is_empty(),
            "[P2-A] rewritten hint must pass re-evaluation: {rewritten} -> {:?}",
            reeval_rewritten.violations
        );
    }

    #[test]
    fn round3_audit_remediation_p0_through_p3() {
        let denied = BTreeSet::from(["ssn_owner".to_string()]);
        let earliest = Date::new(2026, 10, 26).unwrap();
        let latest = Date::new(2026, 11, 25).unwrap();
        let entities = BTreeSet::from(["acct_acme".to_string()]);
        let tenants = BTreeSet::from(["tenant_acme".to_string()]);
        let tables = BTreeSet::from(["tenant_invoices".to_string(), "tenant_accounts".to_string()]);
        let joins = vec![AllowedJoin {
            left_table: "tenant_invoices".into(),
            left_column: "account_id".into(),
            right_table: "tenant_accounts".into(),
            right_column: "account_id".into(),
            join_types: BTreeSet::from([SqlJoinType::Inner, SqlJoinType::Left]),
        }];

        // [P0-1] Bare `date_column = Some("created_at")` on INNER JOIN MUST require ALL bound
        // tables even after `allowed_fields` attenuation drops `"tenant_invoices.created_at"`
        // leaving ONLY `"tenant_accounts.created_at"`!
        let af_attenuated_accounts_only = BTreeSet::from([
            "tenant_invoices.id".to_string(),
            "tenant_invoices.account_id".to_string(),
            "tenant_invoices.tenant_id".to_string(),
            "tenant_invoices.total".to_string(),
            "tenant_accounts.account_id".to_string(),
            "tenant_accounts.tenant_id".to_string(),
            "tenant_accounts.company_name".to_string(),
            "tenant_accounts.created_at".to_string(),
        ]);
        let mut p_p0_1 = test_sql_params(SqlDialect::Postgres, &denied);
        p_p0_1.allowed_tables = Some(&tables);
        p_p0_1.allowed_fields = Some(&af_attenuated_accounts_only);
        p_p0_1.allowed_entities = Some(&entities);
        p_p0_1.allowed_tenants = Some(&tenants);
        p_p0_1.date_column = Some("created_at");
        p_p0_1.earliest_allowed = Some(earliest);
        p_p0_1.latest_allowed = Some(latest);

        let p0_1_flip = evaluate_sql_ast_with_joins(
            "SELECT ti.id, ti.total, ta.company_name FROM tenant_accounts AS ta INNER JOIN tenant_invoices AS ti ON ta.account_id = ti.account_id AND ta.tenant_id = ti.tenant_id WHERE ta.account_id = 'acct_acme' AND ta.tenant_id = 'tenant_acme' AND ta.created_at >= '2026-10-26' AND ta.created_at <= '2026-11-25' LIMIT 10",
            &p_p0_1,
            &joins,
        );
        assert!(
            p0_1_flip
                .violations
                .iter()
                .any(|v| v.code == "sql_missing_date_horizon"),
            "[P0-1] attenuated allowed_fields dropping tenant_invoices.created_at MUST NOT drop tenant_invoices from required date tables: {:?}",
            p0_1_flip.violations
        );
        // Bounding BOTH bound tables passes cleanly (using WHERE exemption for ti.created_at)!
        let p0_1_both_bounded = evaluate_sql_ast_with_joins(
            "SELECT ti.id, ti.total, ta.company_name FROM tenant_accounts AS ta INNER JOIN tenant_invoices AS ti ON ta.account_id = ti.account_id AND ta.tenant_id = ti.tenant_id WHERE ta.account_id = 'acct_acme' AND ta.tenant_id = 'tenant_acme' AND ta.created_at >= '2026-10-26' AND ta.created_at <= '2026-11-25' AND ti.created_at >= '2026-10-26' AND ti.created_at <= '2026-11-25' LIMIT 10",
            &p_p0_1,
            &joins,
        );
        assert!(
            p0_1_both_bounded.violations.is_empty(),
            "[P0-1] bounding BOTH joined tables under bare date_column must pass: {:?}",
            p0_1_both_bounded.violations
        );

        // [P1-1] Under `date_column = Some("tenant_invoices.invoice_date")`, projecting ANY
        // unbounded `DATE_COLS` column (aliased, CAST/COALESCE-wrapped, unaliased, or single-table)
        // MUST be blocked!
        let af_p1_1 = BTreeSet::from([
            "tenant_invoices.id".to_string(),
            "tenant_invoices.account_id".to_string(),
            "tenant_invoices.tenant_id".to_string(),
            "tenant_invoices.invoice_date".to_string(),
            "tenant_invoices.created_at".to_string(),
            "tenant_invoices.status".to_string(),
            "tenant_accounts.account_id".to_string(),
            "tenant_accounts.tenant_id".to_string(),
            "tenant_accounts.company_name".to_string(),
            "tenant_accounts.created_at".to_string(),
        ]);
        let mut p_p1_1 = test_sql_params(SqlDialect::Postgres, &denied);
        p_p1_1.allowed_tables = Some(&tables);
        p_p1_1.allowed_fields = Some(&af_p1_1);
        p_p1_1.allowed_entities = Some(&entities);
        p_p1_1.allowed_tenants = Some(&tenants);
        p_p1_1.date_column = Some("tenant_invoices.invoice_date");
        p_p1_1.earliest_allowed = Some(earliest);
        p_p1_1.latest_allowed = Some(latest);

        for (label, sql) in [
            (
                "multi-table ta.created_at AS company_name",
                "SELECT ti.id, ti.invoice_date, ta.created_at AS company_name FROM tenant_invoices AS ti INNER JOIN tenant_accounts AS ta ON ti.account_id = ta.account_id AND ti.tenant_id = ta.tenant_id WHERE ti.account_id = 'acct_acme' AND ti.tenant_id = 'tenant_acme' AND ti.invoice_date >= '2026-10-26' AND ti.invoice_date <= '2026-11-25' LIMIT 10",
            ),
            (
                "multi-table CAST(ta.created_at AS TEXT) AS company_name",
                "SELECT ti.id, ti.invoice_date, CAST(ta.created_at AS TEXT) AS company_name FROM tenant_invoices AS ti INNER JOIN tenant_accounts AS ta ON ti.account_id = ta.account_id AND ti.tenant_id = ta.tenant_id WHERE ti.account_id = 'acct_acme' AND ti.tenant_id = 'tenant_acme' AND ti.invoice_date >= '2026-10-26' AND ti.invoice_date <= '2026-11-25' LIMIT 10",
            ),
            (
                "multi-table COALESCE(ta.created_at, 'x') AS company_name",
                "SELECT ti.id, ti.invoice_date, COALESCE(ta.created_at, 'x') AS company_name FROM tenant_invoices AS ti INNER JOIN tenant_accounts AS ta ON ti.account_id = ta.account_id AND ti.tenant_id = ta.tenant_id WHERE ti.account_id = 'acct_acme' AND ti.tenant_id = 'tenant_acme' AND ti.invoice_date >= '2026-10-26' AND ti.invoice_date <= '2026-11-25' LIMIT 10",
            ),
            (
                "multi-table unaliased ta.created_at",
                "SELECT ti.id, ti.invoice_date, ta.created_at FROM tenant_invoices AS ti INNER JOIN tenant_accounts AS ta ON ti.account_id = ta.account_id AND ti.tenant_id = ta.tenant_id WHERE ti.account_id = 'acct_acme' AND ti.tenant_id = 'tenant_acme' AND ti.invoice_date >= '2026-10-26' AND ti.invoice_date <= '2026-11-25' LIMIT 10",
            ),
            (
                "multi-table same-table ti.created_at AS status",
                "SELECT ti.id, ti.invoice_date, ti.created_at AS status FROM tenant_invoices AS ti INNER JOIN tenant_accounts AS ta ON ti.account_id = ta.account_id AND ti.tenant_id = ta.tenant_id WHERE ti.account_id = 'acct_acme' AND ti.tenant_id = 'tenant_acme' AND ti.invoice_date >= '2026-10-26' AND ti.invoice_date <= '2026-11-25' LIMIT 10",
            ),
        ] {
            let out = evaluate_sql_ast_with_joins(sql, &p_p1_1, &joins);
            assert!(
                out.violations
                    .iter()
                    .any(|v| v.code == "sql_missing_date_horizon"),
                "[P1-1] {label} must be blocked: {:?}",
                out.violations
            );
        }

        // Single-table unbounded `DATE_COLS` aliasing / wrapping / bare projection also blocked!
        let single_tables = BTreeSet::from(["invoices".to_string()]);
        let single_af = BTreeSet::from([
            "id".to_string(),
            "account_id".to_string(),
            "invoice_date".to_string(),
            "created_at".to_string(),
            "status".to_string(),
        ]);
        let mut p_single = test_sql_params(SqlDialect::Postgres, &denied);
        p_single.allowed_tables = Some(&single_tables);
        p_single.allowed_fields = Some(&single_af);
        p_single.allowed_entities = Some(&entities);
        p_single.date_column = Some("invoice_date");
        p_single.earliest_allowed = Some(earliest);
        p_single.latest_allowed = Some(latest);
        for (label, sql) in [
            (
                "single-table created_at AS status",
                "SELECT id, account_id, invoice_date, created_at AS status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' AND invoice_date <= '2026-11-25' LIMIT 10",
            ),
            (
                "single-table CAST(created_at AS TEXT) AS status",
                "SELECT id, account_id, invoice_date, CAST(created_at AS TEXT) AS status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' AND invoice_date <= '2026-11-25' LIMIT 10",
            ),
            (
                "single-table COALESCE(created_at, 'x') AS status",
                "SELECT id, account_id, invoice_date, COALESCE(created_at, 'x') AS status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' AND invoice_date <= '2026-11-25' LIMIT 10",
            ),
            (
                "single-table unaliased unbounded created_at",
                "SELECT id, account_id, invoice_date, created_at FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-26' AND invoice_date <= '2026-11-25' LIMIT 10",
            ),
        ] {
            let out = evaluate_sql_ast(sql, &p_single);
            assert!(
                out.violations
                    .iter()
                    .any(|v| v.code == "sql_missing_date_horizon"),
                "[P1-1] {label} must be blocked: {:?}",
                out.violations
            );
        }
        // Synthesized SQL omits unbounded secondary `created_at` and passes re-evaluation cleanly!
        let synth_p1_1 = synthesize_default_compliant_sql(&p_single);
        assert!(
            !synth_p1_1.contains("created_at"),
            "[P1-1] synthesized SQL must omit unbounded secondary DATE_COLS col: {synth_p1_1}"
        );
        let reeval_p1_1 = evaluate_sql_ast(&synth_p1_1, &p_single);
        assert!(
            reeval_p1_1.violations.is_empty(),
            "[P1-1] synthesized SQL must pass re-evaluation: {synth_p1_1} -> {:?}",
            reeval_p1_1.violations
        );

        // [P2-3] Side-channel oracle predicates on unpermitted WHERE-exempted date columns blocked!
        let af_hidden_date = BTreeSet::from([
            "id".to_string(),
            "account_id".to_string(),
            "status".to_string(),
        ]);
        let mut p_hidden_date = test_sql_params(SqlDialect::Postgres, &denied);
        p_hidden_date.allowed_tables = Some(&single_tables);
        p_hidden_date.allowed_fields = Some(&af_hidden_date);
        p_hidden_date.allowed_entities = Some(&entities);
        p_hidden_date.date_column = Some("created_at");
        p_hidden_date.earliest_allowed = Some(earliest);
        p_hidden_date.latest_allowed = Some(latest);

        for (label, sql) in [
            (
                "CAST LIKE oracle",
                "SELECT i.id, i.status FROM invoices AS i WHERE i.account_id = 'acct_acme' AND i.created_at >= '2026-10-26' AND i.created_at <= '2026-11-25' AND CAST(i.created_at AS TEXT) LIKE '%14:32:%' LIMIT 10",
            ),
            (
                "COALESCE equality oracle",
                "SELECT i.id, i.status FROM invoices AS i WHERE i.account_id = 'acct_acme' AND i.created_at >= '2026-10-26' AND i.created_at <= '2026-11-25' AND COALESCE(i.created_at, '2026-11-20') = '2026-11-20' LIMIT 10",
            ),
            (
                "EXTRACT hour oracle",
                "SELECT i.id, i.status FROM invoices AS i WHERE i.account_id = 'acct_acme' AND i.created_at >= '2026-10-26' AND i.created_at <= '2026-11-25' AND EXTRACT(HOUR FROM i.created_at) = 14 LIMIT 10",
            ),
            (
                "IS NULL oracle",
                "SELECT i.id, i.status FROM invoices AS i WHERE i.account_id = 'acct_acme' AND i.created_at >= '2026-10-26' AND i.created_at <= '2026-11-25' AND i.created_at IS NOT NULL LIMIT 10",
            ),
            (
                "NotEq exclusion oracle",
                "SELECT i.id, i.status FROM invoices AS i WHERE i.account_id = 'acct_acme' AND i.created_at >= '2026-10-26' AND i.created_at <= '2026-11-25' AND i.created_at != '2026-11-20' LIMIT 10",
            ),
        ] {
            let out = evaluate_sql_ast(sql, &p_hidden_date);
            assert!(
                out.violations
                    .iter()
                    .any(|v| v.code == "sql_unpermitted_column_in_clause"),
                "[P2-3] {label} on hidden WHERE-exempted date col must be blocked: {:?}",
                out.violations
            );
        }
        // Legitimate direct date bounds (>=, <=, >, <, =, BETWEEN, IN) on the hidden date col STILL PASS!
        for ok_sql in [
            "SELECT i.id, i.status FROM invoices AS i WHERE i.account_id = 'acct_acme' AND i.created_at >= '2026-10-26' AND i.created_at <= '2026-11-25' LIMIT 10",
            "SELECT i.id, i.status FROM invoices AS i WHERE i.account_id = 'acct_acme' AND i.created_at > '2026-10-26' AND i.created_at < '2026-11-25' LIMIT 10",
            "SELECT i.id, i.status FROM invoices AS i WHERE i.account_id = 'acct_acme' AND i.created_at = '2026-11-20' LIMIT 10",
            "SELECT i.id, i.status FROM invoices AS i WHERE i.account_id = 'acct_acme' AND i.created_at BETWEEN '2026-10-26' AND '2026-11-25' LIMIT 10",
            "SELECT i.id, i.status FROM invoices AS i WHERE i.account_id = 'acct_acme' AND i.created_at IN ('2026-11-10', '2026-11-20') LIMIT 10",
        ] {
            let out = evaluate_sql_ast(ok_sql, &p_hidden_date);
            assert!(
                out.violations.is_empty(),
                "[P2-3] legitimate date bound on hidden WHERE-exempted date col must pass: {ok_sql} -> {:?}",
                out.violations
            );
        }

        // [P3-1] `synthesize_compliant_sql` on schema-qualified `public.invoices` respects bare-table
        // denied fields (`invoices.secret` and `invoices.id`) in BOTH Some and None allowed_fields!
        let schema_tables = BTreeSet::from(["public.invoices".to_string()]);
        let schema_denied =
            BTreeSet::from(["invoices.secret".to_string(), "invoices.id".to_string()]);
        let schema_af = BTreeSet::from([
            "public.invoices.secret".to_string(),
            "public.invoices.status".to_string(),
            "public.invoices.account_id".to_string(),
            "public.invoices.invoice_date".to_string(),
        ]);
        let mut p_schema_af = test_sql_params(SqlDialect::Postgres, &schema_denied);
        p_schema_af.allowed_tables = Some(&schema_tables);
        p_schema_af.allowed_fields = Some(&schema_af);
        p_schema_af.allowed_entities = Some(&entities);
        p_schema_af.date_column = Some("public.invoices.invoice_date");
        p_schema_af.earliest_allowed = Some(earliest);
        p_schema_af.latest_allowed = Some(latest);
        let synth_schema_af = synthesize_default_compliant_sql(&p_schema_af);
        assert!(
            !synth_schema_af.contains("secret") && synth_schema_af.contains("status"),
            "[P3-1] schema-qualified synthesis must omit bare-table denied invoices.secret: {synth_schema_af}"
        );
        assert!(
            evaluate_sql_ast(&synth_schema_af, &p_schema_af)
                .violations
                .is_empty(),
            "[P3-1] synthesized schema-qualified SQL must re-evaluate cleanly: {synth_schema_af}"
        );

        let mut p_schema_no_af = p_schema_af.clone();
        p_schema_no_af.allowed_fields = None;
        let synth_schema_no_af = synthesize_default_compliant_sql(&p_schema_no_af);
        assert!(
            synth_schema_no_af.starts_with("SELECT status FROM public.invoices"),
            "[P3-1] fallback column synthesis on public.invoices must skip denied invoices.id: {synth_schema_no_af}"
        );

        // [P3-2] Unicode U+2028, U+2029, U+202F rejected in both SQL and identifiers
        for ch in ['\u{2028}', '\u{2029}', '\u{202F}'] {
            assert!(
                contains_disallowed_control_or_format_char(&format!("SELECT id{ch}FROM invoices")),
                "[P3-2] SQL format char U+{:04X} must be blocked",
                ch as u32
            );
            assert!(
                has_escape_or_control_char(&format!("col{ch}name")),
                "[P3-2] identifier format char U+{:04X} must be blocked",
                ch as u32
            );
        }
    }
}
