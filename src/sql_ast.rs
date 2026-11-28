use crate::enforce::DriftViolation;
use crate::policy::{parse_plain_iso_date, DriftAxis, SqlDialect};
use jiff::civil::Date;
use jiff::Span;
use serde_json::{json, Value};
use sqlparser::ast::{
    BinaryOperator, DataType, Distinct, Expr, FunctionArg, FunctionArgExpr, FunctionArgumentClause,
    FunctionArgumentList, FunctionArguments, GroupByExpr, HavingBound, JsonPathElem,
    ListAggOnOverflow, NamedWindowExpr, ObjectName, Query, Select, SelectItem, SetExpr, Statement,
    Subscript, TableFactor, UnaryOperator, Value as SqlValue, WildcardAdditionalOptions,
    WindowFrameBound, WindowSpec, WindowType,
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

/// Dedicated worker-thread stack size (64 MiB) for `sqlparser` invocation, providing a second
/// safeguard against deeply nested expressions under `MAX_SQL_BYTES`.
const SQL_PARSER_STACK_BYTES: usize = 64 * 1024 * 1024;

const ENTITY_COLS: &[&str] = &[
    "account_id",
    "customer_id",
    "entity_id",
    "user_id",
    "patient_id",
];

const TENANT_COLS: &[&str] = &["tenant_id", "org_id", "workspace_id"];

const DATE_COLS: &[&str] = &[
    "invoice_date",
    "date",
    "created_at",
    "updated_at",
    "timestamp",
];

const RESOURCE_PATH_COLS: &[&str] = &["path", "file_path", "uri"];

/// System catalogs and metadata tables that are unconditionally blocked regardless of allowlist.
const SYSTEM_CATALOGS: &[&str] = &[
    "pg_shadow",
    "pg_catalog",
    "information_schema",
    "sqlite_master",
    "sqlite_temp_master",
    "sqlite_schema",
    "sqlite_temp_schema",
    "pg_roles",
    "pg_user",
    "pg_authid",
    "pg_tables",
    "pg_class",
    "pg_namespace",
    "pg_stat_activity",
    "pg_proc",
    "pg_stats",
    "pg_settings",
    "pg_attribute",
    "pg_views",
    "pg_indexes",
    "pg_database",
    "pg_locks",
    "pg_prepared_statements",
    "pg_cursors",
    "pg_file_settings",
    "pg_hba_file_rules",
    "mysql",
    "performance_schema",
    "sys",
];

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
    parts.iter().any(|part| {
        SYSTEM_CATALOGS.contains(&part.as_str())
            || part.starts_with("pg_")
            || part.starts_with("sqlite_")
    })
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

fn choose_compliant_table(requested: &str, allowed_tables: Option<&BTreeSet<String>>) -> String {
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
                    | '\u{202A}'..='\u{202E}'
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

#[derive(Debug, Default)]
struct TableQualifiers {
    is_single_table: bool,
    table_parts: Vec<String>,
    alias: Option<String>,
    /// Lowercased active table names and table aliases from `select.from`, used to
    /// reject whole-row tuple references (`SELECT t`, `SELECT concat(t)`, `SELECT invoices`).
    whole_row_names: BTreeSet<String>,
}

impl TableQualifiers {
    fn from_select(select: &Select) -> Self {
        let mut out = Self::default();
        for twj in &select.from {
            if let TableFactor::Table { name, alias, .. } = &twj.relation {
                let parts = object_name_parts_lower(name);
                if let Some(bare) = parts.last() {
                    out.whole_row_names.insert(bare.clone());
                }
                if let Some(a) = alias {
                    out.whole_row_names
                        .insert(a.name.value.to_ascii_lowercase());
                }
                if select.from.len() == 1 && twj.joins.is_empty() {
                    out.is_single_table = true;
                    out.table_parts = parts;
                    out.alias = alias.as_ref().map(|a| a.name.value.to_ascii_lowercase());
                }
            }
        }
        out
    }

    fn is_whole_row_ident(&self, ident_lower: &str) -> bool {
        self.whole_row_names.contains(ident_lower)
    }

    fn is_whole_row_compound(&self, parts_lower: &[String]) -> bool {
        !self.table_parts.is_empty() && parts_lower == self.table_parts.as_slice()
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

    fn strip_known_prefix<'a>(&self, parts_lower: &'a [String]) -> &'a [String] {
        if let Some(prefix_len) = self.single_table_prefix_len(parts_lower) {
            return &parts_lower[prefix_len..];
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
pub fn evaluate_sql_ast(sql: &str, params: &SqlCheckParams<'_>) -> SqlCheckOutput {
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
                    evaluate_sql_ast_parsed(sql, params)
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

fn evaluate_sql_ast_parsed(sql: &str, params: &SqlCheckParams<'_>) -> SqlCheckOutput {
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

    inspect_query(query, params, &mut out);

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

fn inspect_query(query: &mut Query, params: &SqlCheckParams<'_>, out: &mut SqlCheckOutput) {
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
    let qualifiers = match query.body.as_ref() {
        SetExpr::Select(select) => TableQualifiers::from_select(select),
        _ => TableQualifiers::default(),
    };

    // 2. Inspect query body (reject UNION/INTERSECT/EXCEPT set operations)
    match query.body.as_mut() {
        SetExpr::Select(select) => inspect_select(select, &qualifiers, params, out),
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

    // 5. In-place strip known single-table/alias qualifiers (`t.col` -> `col`) across the entire
    // validated AST BEFORE canonical re-serialization so PostgreSQL composite function-as-attribute
    // syntax (`t.to_json`, `t.concat`, `t.row_to_json`) can NEVER reach the upstream DB.
    if out.violations.is_empty() && !strip_table_qualifiers_in_query(query, &qualifiers) {
        out.drift_axes.insert(DriftAxis::Data);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Data,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(query.to_string())),
            code: "sql_unsupported_expr_blocked".into(),
            detail: "fail-closed: qualified identifier could not be safely stripped to an unqualified single-table column".into(),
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
                if let FunctionArgExpr::Expr(e) = arg_expr {
                    ok &= strip_table_qualifiers_in_expr(e, qualifiers);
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
            if let Some(col_lower) = qualifiers.strip_single_table_col(&parts_lower) {
                if qualifiers.is_whole_row_ident(col_lower) {
                    return false;
                }
                if let Some(col_ident) = parts.pop() {
                    *expr = Expr::Identifier(col_ident);
                    return true;
                }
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
            if let SelectItem::UnnamedExpr(e) | SelectItem::ExprWithAlias { expr: e, .. } = item {
                ok &= strip_table_qualifiers_in_expr(e, qualifiers);
            }
        }
        if let Some(Distinct::On(exprs)) = &mut select.distinct {
            for e in exprs {
                ok &= strip_table_qualifiers_in_expr(e, qualifiers);
            }
        }
        for twj in &mut select.from {
            if let TableFactor::Table { with_hints, .. } = &mut twj.relation {
                for hint_expr in with_hints {
                    ok &= strip_table_qualifiers_in_expr(hint_expr, qualifiers);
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

fn inspect_select(
    select: &mut Select,
    qualifiers: &TableQualifiers,
    params: &SqlCheckParams<'_>,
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

    // 1. FROM & JOIN checks (reject derived subqueries, TVFs, table alias column lists, cross-table joins, system catalogs, disallowed tables)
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
    for twj in &select.from {
        match &twj.relation {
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
                if version.is_some()
                    || !partitions.is_empty()
                    || json_path.is_some()
                    || *with_ordinality
                {
                    out.drift_axes.insert(DriftAxis::Scope);
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Scope,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: Some(Value::String(twj.relation.to_string())),
                        code: "sql_unsupported_clause_blocked".into(),
                        detail: "SQL table version, partition, json_path, or WITH ORDINALITY modifier in FROM is forbidden".into(),
                    });
                }
                // Check table name & alias identifiers for escape/control characters
                for ident in &name.0 {
                    if has_escape_or_control_char(&ident.value) {
                        out.drift_axes.insert(DriftAxis::Data);
                        out.violations.push(DriftViolation {
                            axis: DriftAxis::Data,
                            argument: Some(params.sql_arg_name.to_string()),
                            requested: Some(Value::String(ident.value.clone())),
                            code: "sql_unicode_escape_blocked".into(),
                            detail:
                                "SQL table identifier containing escape/control character is forbidden"
                                    .into(),
                        });
                    }
                }
                if let Some(tbl_alias) = alias {
                    if has_escape_or_control_char(&tbl_alias.name.value) {
                        out.drift_axes.insert(DriftAxis::Data);
                        out.violations.push(DriftViolation {
                            axis: DriftAxis::Data,
                            argument: Some(params.sql_arg_name.to_string()),
                            requested: Some(Value::String(tbl_alias.name.value.clone())),
                            code: "sql_unicode_escape_blocked".into(),
                            detail:
                                "SQL table alias containing escape/control character is forbidden"
                                    .into(),
                        });
                    }
                    if !tbl_alias.columns.is_empty() {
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
                    out.drift_axes.insert(DriftAxis::Data);
                    out.drift_axes.insert(DriftAxis::Scope);
                    out.violations.push(DriftViolation {
                        axis: DriftAxis::Scope,
                        argument: Some(params.sql_arg_name.to_string()),
                        requested: Some(Value::String(twj.relation.to_string())),
                        code: "sql_derived_table_blocked".into(),
                        detail: "table-valued function in FROM is forbidden".into(),
                    });
                }
                for hint_expr in with_hints {
                    check_expr_for_subqueries_and_denied_cols(
                        hint_expr, "FROM", qualifiers, params, out,
                    );
                }

                let parts = object_name_parts_lower(name);
                if is_system_table_parts(&parts) {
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
            }
            _ => {
                out.drift_axes.insert(DriftAxis::Data);
                out.drift_axes.insert(DriftAxis::Scope);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Scope,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(twj.relation.to_string())),
                    code: "sql_derived_table_blocked".into(),
                    detail: "derived table / subquery in FROM is forbidden".into(),
                });
            }
        }
        if !twj.joins.is_empty() {
            out.drift_axes.insert(DriftAxis::Scope);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Scope,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(json!(twj.joins.len())),
                code: "sql_join_blocked".into(),
                detail: "JOINs across tables are forbidden under strict single-scope minimization"
                    .into(),
            });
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
                let mut cols = Vec::new();
                let all_supported = collect_identifiers(expr, qualifiers, &mut cols);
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
                if params.allowed_tenants.is_some() && !params.require_tenant_in_sql {
                    let bare_col = bare_column_ident_lower(expr, qualifiers);
                    let is_safe_bare_projection = match (item, &bare_col) {
                        (SelectItem::UnnamedExpr(_), Some(_)) => true,
                        (SelectItem::ExprWithAlias { alias, .. }, Some(col)) => {
                            !is_unscoped_cross_tenant_col(col, params)
                                || normalize_sql_ident(&alias.value) == normalize_sql_ident(col)
                        }
                        _ => false,
                    };
                    if !is_safe_bare_projection {
                        let mut seen_cross_tenant = BTreeSet::new();
                        for col in &cols {
                            let col_lower = col.to_ascii_lowercase();
                            if is_unscoped_cross_tenant_col(&col_lower, params)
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
                for col in cols {
                    let col_lower = col.to_ascii_lowercase();
                    if field_in_set_ci(params.denied_fields, &col_lower) {
                        out.drift_axes.insert(DriftAxis::Data);
                        out.violations.push(DriftViolation {
                            axis: DriftAxis::Data,
                            argument: Some(params.sql_arg_name.to_string()),
                            requested: Some(Value::String(col_lower.clone())),
                            code: "sql_denied_column".into(),
                            detail: format!("SQL column '{col_lower}' is denied by active lease"),
                        });
                    } else if let Some(af) = params.allowed_fields {
                        if !field_in_set_ci(af, &col_lower) {
                            out.drift_axes.insert(DriftAxis::Data);
                            out.violations.push(DriftViolation {
                                axis: DriftAxis::Data,
                                argument: Some(params.sql_arg_name.to_string()),
                                requested: Some(Value::String(col_lower.clone())),
                                code: "sql_unpermitted_column".into(),
                                detail: format!(
                                    "SQL column '{col_lower}' is outside allowed_fields"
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
        if params.allowed_tenants.is_some() && !params.require_tenant_in_sql {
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
    let mut all_referenced_entities: BTreeSet<String> = BTreeSet::new();
    let mut proven_tenants_by_col: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut all_referenced_tenants: BTreeSet<String> = BTreeSet::new();
    let mut date_bounds_by_col: BTreeMap<String, (Option<Date>, Option<Date>)> = BTreeMap::new();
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
                &mut all_referenced_entities,
                &mut proven_tenants_by_col,
                &mut all_referenced_tenants,
                out,
            );
            extract_and_rewrite_date_conjunct(
                conj,
                qualifiers,
                params,
                &mut date_bounds_by_col,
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

    // 6. Verify Per-Column Abstract Time Interval Soundness:
    //    - Reject ANY referenced authoritative date column whose bound violates [earliest, latest].
    //    - Require at least ONE single authoritative date column to satisfy BOTH earliest (if Some)
    //      AND latest (if Some).
    if params.earliest_allowed.is_some() || params.latest_allowed.is_some() {
        let mut any_col_violated_lower = false;
        let mut any_col_violated_upper = false;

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

        let has_single_fully_bounded_col = date_bounds_by_col.values().any(|(col_min, col_max)| {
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
    }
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
                    | '\u{202A}'..='\u{202E}'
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

fn is_required_where_scope_or_date_col(col_lower: &str, params: &SqlCheckParams<'_>) -> bool {
    if params.earliest_allowed.is_some() || params.latest_allowed.is_some() {
        if let Some(dc) = params.date_column {
            if col_lower.eq_ignore_ascii_case(dc) {
                return true;
            }
        } else {
            let af_has_date = params.allowed_fields.is_some_and(|af| {
                DATE_COLS
                    .iter()
                    .any(|dc| field_in_set_ci(af, dc) && !field_in_set_ci(params.denied_fields, dc))
            });
            if !af_has_date && col_lower == fallback_non_denied_date_col(params) {
                return true;
            }
        }
    }
    if params.require_tenant_in_sql && params.allowed_tenants.is_some() && col_lower == "tenant_id"
    {
        let af_has_tenant = params
            .allowed_fields
            .is_some_and(|af| TENANT_COLS.iter().any(|tc| field_in_set_ci(af, tc)));
        if !af_has_tenant {
            return true;
        }
    }
    if params.allowed_entities.is_some() && col_lower == "account_id" {
        let af_has_entity = params
            .allowed_fields
            .is_some_and(|af| ENTITY_COLS.iter().any(|ec| field_in_set_ci(af, ec)));
        if !af_has_entity {
            return true;
        }
    }
    false
}

fn check_clause_ident_normalized(
    lower: &str,
    clause: &str,
    params: &SqlCheckParams<'_>,
    out: &mut SqlCheckOutput,
) {
    if clause == "SELECT" || is_sql_pseudo_ident(lower) {
        return;
    }
    if field_in_set_ci(params.denied_fields, lower) {
        out.drift_axes.insert(DriftAxis::Data);
        out.violations.push(DriftViolation {
            axis: DriftAxis::Data,
            argument: Some(params.sql_arg_name.to_string()),
            requested: Some(Value::String(lower.to_string())),
            code: "sql_denied_column_in_predicate".into(),
            detail: format!(
                "denied column '{lower}' referenced inside {clause} (side-channel oracle blocked)"
            ),
        });
    } else if let Some(af) = params.allowed_fields {
        let allowed_here = field_in_set_ci(af, lower)
            || (clause == "WHERE" && is_required_where_scope_or_date_col(lower, params));
        if !allowed_here {
            out.drift_axes.insert(DriftAxis::Data);
            out.violations.push(DriftViolation {
                axis: DriftAxis::Data,
                argument: Some(params.sql_arg_name.to_string()),
                requested: Some(Value::String(lower.to_string())),
                code: "sql_unpermitted_column_in_clause".into(),
                detail: format!(
                    "column '{lower}' referenced inside {clause} is outside allowed_fields"
                ),
            });
        }
    }
}

fn check_clause_ident(
    raw_name: &str,
    clause: &str,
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
    let lower = raw_name.to_ascii_lowercase();
    check_clause_ident_normalized(&lower, clause, params, out);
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
                check_clause_ident(&id.value, clause, params, out);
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
            } else if let Some(col_lower) = qualifiers.strip_single_table_col(&parts_lower) {
                if qualifiers.is_whole_row_ident(col_lower) {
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
                } else {
                    check_clause_ident_normalized(col_lower, clause, params, out);
                }
            } else {
                // Reject any qualified/multi-part identifier outside the active single-table
                // qualifier (e.g. `other.col`, `col.subattr`, `t.col.subattr`) fail-closed,
                // while still reporting any denied/unpermitted column references inside it.
                for col in qualifiers.strip_known_prefix(&parts_lower) {
                    check_clause_ident_normalized(col, clause, params, out);
                }
                out.drift_axes.insert(DriftAxis::Data);
                out.violations.push(DriftViolation {
                    axis: DriftAxis::Data,
                    argument: Some(params.sql_arg_name.to_string()),
                    requested: Some(Value::String(parts_lower.join("."))),
                    code: "sql_unsupported_expr_blocked".into(),
                    detail: format!(
                        "qualified or multi-part identifier '{}' in {clause} outside single-table column qualifier is forbidden (fail-closed)",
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
            if params.allowed_tenants.is_some() && !params.require_tenant_in_sql {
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
                if params.allowed_entities.is_none()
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

fn collect_function_arg_identifiers(
    args: &FunctionArguments,
    qualifiers: &TableQualifiers,
    out: &mut Vec<String>,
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
                        ok &= collect_identifiers(name, qualifiers, out);
                        ae
                    }
                };
                if let FunctionArgExpr::Expr(e) = arg_expr {
                    ok &= collect_identifiers(e, qualifiers, out);
                }
            }
            for clause_item in &arg_list.clauses {
                match clause_item {
                    FunctionArgumentClause::OrderBy(obs) => {
                        for ob in obs {
                            ok &= collect_identifiers(&ob.expr, qualifiers, out);
                        }
                    }
                    FunctionArgumentClause::Limit(e) => {
                        ok &= collect_identifiers(e, qualifiers, out);
                    }
                    FunctionArgumentClause::Having(HavingBound(_, e)) => {
                        ok &= collect_identifiers(e, qualifiers, out);
                    }
                    FunctionArgumentClause::OnOverflow(ListAggOnOverflow::Truncate {
                        filler: Some(e),
                        ..
                    }) => {
                        ok &= collect_identifiers(e, qualifiers, out);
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

/// Collect all column identifiers (normalized to lowercase, stripping known table/alias qualifiers)
/// across the explicit safe `Expr` allowlist.
/// Returns `false` if any subquery or unsupported expression variant is encountered.
fn collect_identifiers(expr: &Expr, qualifiers: &TableQualifiers, out: &mut Vec<String>) -> bool {
    match expr {
        Expr::Identifier(id) => {
            let low = id.value.to_ascii_lowercase();
            if !is_sql_pseudo_ident(&low) {
                out.push(low);
            }
            true
        }
        Expr::CompoundIdentifier(parts) => {
            let parts_lower: Vec<String> =
                parts.iter().map(|p| p.value.to_ascii_lowercase()).collect();
            if let Some(col) = qualifiers.strip_single_table_col(&parts_lower) {
                if !is_sql_pseudo_ident(col) {
                    out.push(col.to_string());
                }
                true
            } else {
                for p in qualifiers.strip_known_prefix(&parts_lower) {
                    if !is_sql_pseudo_ident(p) {
                        out.push(p.clone());
                    }
                }
                false
            }
        }
        Expr::Value(_) | Expr::TypedString { .. } => true,
        Expr::BinaryOp { left, right, .. } => {
            let l = collect_identifiers(left, qualifiers, out);
            let r = collect_identifiers(right, qualifiers, out);
            l && r
        }
        Expr::Cast {
            expr: inner,
            format,
            ..
        } => collect_identifiers(inner, qualifiers, out) && format.is_none(),
        Expr::UnaryOp { expr: inner, .. }
        | Expr::Nested(inner)
        | Expr::IsNull(inner)
        | Expr::IsNotNull(inner)
        | Expr::IsTrue(inner)
        | Expr::IsFalse(inner)
        | Expr::IsNotTrue(inner)
        | Expr::IsNotFalse(inner)
        | Expr::Collate { expr: inner, .. }
        | Expr::Extract { expr: inner, .. } => collect_identifiers(inner, qualifiers, out),
        Expr::CompositeAccess { expr: inner, .. } => {
            let _ = collect_identifiers(inner, qualifiers, out);
            false
        }
        Expr::Between {
            expr: target,
            low,
            high,
            ..
        } => {
            let a = collect_identifiers(target, qualifiers, out);
            let b = collect_identifiers(low, qualifiers, out);
            let c = collect_identifiers(high, qualifiers, out);
            a && b && c
        }
        Expr::InList {
            expr: target, list, ..
        } => {
            let mut ok = collect_identifiers(target, qualifiers, out);
            for item in list {
                ok &= collect_identifiers(item, qualifiers, out);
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
            let a = collect_identifiers(target, qualifiers, out);
            let b = collect_identifiers(pattern, qualifiers, out);
            a && b
        }
        Expr::Tuple(exprs) => {
            let mut ok = true;
            for e in exprs {
                ok &= collect_identifiers(e, qualifiers, out);
            }
            ok
        }
        Expr::Array(arr) => {
            let mut ok = true;
            for e in &arr.elem {
                ok &= collect_identifiers(e, qualifiers, out);
            }
            ok
        }
        Expr::Subscript {
            expr: target,
            subscript,
        } => {
            let mut ok = collect_identifiers(target, qualifiers, out);
            match subscript.as_ref() {
                Subscript::Index { index } => ok &= collect_identifiers(index, qualifiers, out),
                Subscript::Slice {
                    lower_bound,
                    upper_bound,
                    stride,
                } => {
                    if let Some(lb) = lower_bound {
                        ok &= collect_identifiers(lb, qualifiers, out);
                    }
                    if let Some(ub) = upper_bound {
                        ok &= collect_identifiers(ub, qualifiers, out);
                    }
                    if let Some(st) = stride {
                        ok &= collect_identifiers(st, qualifiers, out);
                    }
                }
            }
            ok
        }
        Expr::JsonAccess { value, path } => {
            let mut ok = collect_identifiers(value, qualifiers, out);
            for elem in &path.path {
                if let JsonPathElem::Bracket { key } = elem {
                    ok &= collect_identifiers(key, qualifiers, out);
                }
            }
            ok
        }
        Expr::MapAccess { column, keys } => {
            let mut ok = collect_identifiers(column, qualifiers, out);
            for k in keys {
                ok &= collect_identifiers(&k.key, qualifiers, out);
            }
            ok
        }
        Expr::Substring {
            expr: target,
            substring_from,
            substring_for,
            ..
        } => {
            let mut ok = collect_identifiers(target, qualifiers, out);
            if let Some(from_e) = substring_from {
                ok &= collect_identifiers(from_e, qualifiers, out);
            }
            if let Some(for_e) = substring_for {
                ok &= collect_identifiers(for_e, qualifiers, out);
            }
            ok
        }
        Expr::Trim {
            expr: target,
            trim_what,
            trim_characters,
            ..
        } => {
            let mut ok = collect_identifiers(target, qualifiers, out);
            if let Some(what_e) = trim_what {
                ok &= collect_identifiers(what_e, qualifiers, out);
            }
            if let Some(chars) = trim_characters {
                for c in chars {
                    ok &= collect_identifiers(c, qualifiers, out);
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
            let mut ok = collect_identifiers(target, qualifiers, out);
            ok &= collect_identifiers(overlay_what, qualifiers, out);
            ok &= collect_identifiers(overlay_from, qualifiers, out);
            if let Some(for_e) = overlay_for {
                ok &= collect_identifiers(for_e, qualifiers, out);
            }
            ok
        }
        Expr::Position { expr: target, r#in } => {
            let a = collect_identifiers(target, qualifiers, out);
            let b = collect_identifiers(r#in, qualifiers, out);
            a && b
        }
        Expr::Convert {
            expr: target,
            styles,
            ..
        } => {
            let mut ok = collect_identifiers(target, qualifiers, out);
            for st in styles {
                ok &= collect_identifiers(st, qualifiers, out);
            }
            ok
        }
        Expr::Interval(iv) => collect_identifiers(&iv.value, qualifiers, out),
        Expr::Function(func) => {
            let mut ok = collect_function_arg_identifiers(&func.parameters, qualifiers, out);
            ok &= collect_function_arg_identifiers(&func.args, qualifiers, out);
            if let Some(filter_expr) = &func.filter {
                ok &= collect_identifiers(filter_expr, qualifiers, out);
            }
            for ob in &func.within_group {
                ok &= collect_identifiers(&ob.expr, qualifiers, out);
            }
            if let Some(WindowType::WindowSpec(spec)) = &func.over {
                for e in &spec.partition_by {
                    ok &= collect_identifiers(e, qualifiers, out);
                }
                for ob in &spec.order_by {
                    ok &= collect_identifiers(&ob.expr, qualifiers, out);
                }
                if let Some(frame) = &spec.window_frame {
                    for bound in [Some(&frame.start_bound), frame.end_bound.as_ref()]
                        .into_iter()
                        .flatten()
                    {
                        if let WindowFrameBound::Preceding(Some(e))
                        | WindowFrameBound::Following(Some(e)) = bound
                        {
                            ok &= collect_identifiers(e, qualifiers, out);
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
                ok &= collect_identifiers(op, qualifiers, out);
            }
            for c in conditions {
                ok &= collect_identifiers(c, qualifiers, out);
            }
            for r in results {
                ok &= collect_identifiers(r, qualifiers, out);
            }
            if let Some(el) = else_result {
                ok &= collect_identifiers(el, qualifiers, out);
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

fn is_unscoped_cross_tenant_col(col_lower: &str, params: &SqlCheckParams<'_>) -> bool {
    if !(params.allowed_tenants.is_some() && !params.require_tenant_in_sql) {
        return false;
    }
    let norm = normalize_sql_ident(col_lower);
    let is_tenant = TENANT_COLS.contains(&col_lower)
        || TENANT_COLS.iter().any(|c| normalize_sql_ident(c) == norm);
    if is_tenant {
        return true;
    }
    if params.allowed_entities.is_none() {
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
    if !(params.allowed_tenants.is_some() && !params.require_tenant_in_sql) {
        return;
    }
    let mut ids = Vec::new();
    let _ = collect_identifiers(expr, qualifiers, &mut ids);
    let mut seen = BTreeSet::new();
    for id in ids {
        let low = id.to_ascii_lowercase();
        if is_unscoped_cross_tenant_col(&low, params) && seen.insert(low.clone()) {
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
        || params
            .date_column
            .is_some_and(|dc| normalize_sql_ident(dc) == norm)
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

fn col_ident_lower(expr: &Expr, qualifiers: &TableQualifiers) -> Option<String> {
    match expr {
        Expr::Identifier(id) => Some(id.value.to_ascii_lowercase()),
        Expr::CompoundIdentifier(parts) => {
            let parts_lower: Vec<String> =
                parts.iter().map(|p| p.value.to_ascii_lowercase()).collect();
            qualifiers
                .strip_single_table_col(&parts_lower)
                .map(str::to_string)
        }
        Expr::Nested(inner) => col_ident_lower(inner, qualifiers),
        _ => None,
    }
}

fn string_literal(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Value(SqlValue::SingleQuotedString(s))
        | Expr::Value(SqlValue::DoubleQuotedString(s)) => Some(s.clone()),
        Expr::Nested(inner) => string_literal(inner),
        _ => None,
    }
}

fn is_authoritative_date_col(col_lower: &str, params: &SqlCheckParams<'_>) -> bool {
    if let Some(req_col) = params.date_column {
        return col_lower.eq_ignore_ascii_case(req_col);
    }
    if !DATE_COLS.contains(&col_lower) {
        return false;
    }
    match params.allowed_fields {
        Some(af) => {
            field_in_set_ci(af, col_lower)
                || (!DATE_COLS.iter().any(|dc| {
                    field_in_set_ci(af, dc) && !field_in_set_ci(params.denied_fields, dc)
                }) && col_lower == fallback_non_denied_date_col(params))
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
    all_referenced_entities: &mut BTreeSet<String>,
    proven_tenants_by_col: &mut BTreeMap<String, BTreeSet<String>>,
    all_referenced_tenants: &mut BTreeSet<String>,
    out: &mut SqlCheckOutput,
) {
    let mut record_domain = |col: &str, vals: BTreeSet<String>| {
        if ENTITY_COLS.contains(&col) {
            all_referenced_entities.extend(vals.iter().cloned());
            proven_entities_by_col
                .entry(col.to_string())
                .and_modify(|existing| {
                    *existing = existing.intersection(&vals).cloned().collect();
                })
                .or_insert(vals);
        } else if TENANT_COLS.contains(&col) {
            all_referenced_tenants.extend(vals.iter().cloned());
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
            if let (Some(col), Some(val)) =
                (col_ident_lower(left, qualifiers), string_literal(right))
            {
                if ENTITY_COLS.contains(&col.as_str()) || TENANT_COLS.contains(&col.as_str()) {
                    record_domain(&col, [val].into_iter().collect());
                    proven_scope_conjunct = true;
                }
            } else if let (Some(val), Some(col)) =
                (string_literal(left), col_ident_lower(right, qualifiers))
            {
                if ENTITY_COLS.contains(&col.as_str()) || TENANT_COLS.contains(&col.as_str()) {
                    record_domain(&col, [val].into_iter().collect());
                    proven_scope_conjunct = true;
                }
            }
        }
        Expr::InList {
            expr,
            list,
            negated: false,
        } => {
            if let Some(col) = col_ident_lower(expr, qualifiers) {
                if ENTITY_COLS.contains(&col.as_str()) || TENANT_COLS.contains(&col.as_str()) {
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
                        record_domain(&col, set);
                        proven_scope_conjunct = true;
                    } else if ENTITY_COLS.contains(&col.as_str()) {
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

fn extract_and_rewrite_date_conjunct(
    conj: &mut Expr,
    qualifiers: &TableQualifiers,
    params: &SqlCheckParams<'_>,
    date_bounds_by_col: &mut BTreeMap<String, (Option<Date>, Option<Date>)>,
    out: &mut SqlCheckOutput,
) {
    let reference_date = params.reference_date;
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
            if !is_cmp {
                return;
            }
            let left_date_col = bare_column_ident_lower(left, qualifiers)
                .filter(|col| is_authoritative_date_col(col, params));
            let right_date_col = bare_column_ident_lower(right, qualifiers)
                .filter(|col| is_authoritative_date_col(col, params));

            if let Some(col) = left_date_col {
                match op {
                    // Sound conservative bounds (NO +1/-1 day shift): on TIMESTAMP/TIMESTAMPTZ
                    // columns, `col > '2026-10-25'` still matches `'2026-10-25 18:00:00Z'`, and
                    // `col < '2026-11-24'` can match same-day timestamps on `2026-11-24`.
                    BinaryOperator::GtEq | BinaryOperator::Gt => {
                        match eval_date_expr(right, reference_date) {
                            Some((d_lo, _)) => {
                                let entry = date_bounds_by_col.entry(col).or_insert((None, None));
                                tighten_min(&mut entry.0, d_lo);
                                **right = plain_date_literal_expr(d_lo);
                            }
                            None => push_invalid_date_bound(right, params, out),
                        }
                    }
                    BinaryOperator::LtEq | BinaryOperator::Lt => {
                        match eval_date_expr(right, reference_date) {
                            Some((_, d_hi)) => {
                                let entry = date_bounds_by_col.entry(col).or_insert((None, None));
                                tighten_max(&mut entry.1, d_hi);
                                **right = plain_date_literal_expr(d_hi);
                            }
                            None => push_invalid_date_bound(right, params, out),
                        }
                    }
                    BinaryOperator::Eq => match eval_date_expr(right, reference_date) {
                        Some((d_lo, d_hi)) if d_lo == d_hi => {
                            let entry = date_bounds_by_col.entry(col).or_insert((None, None));
                            tighten_min(&mut entry.0, d_lo);
                            tighten_max(&mut entry.1, d_hi);
                            **right = plain_date_literal_expr(d_lo);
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
            } else if let Some(col) = right_date_col {
                match op {
                    BinaryOperator::LtEq | BinaryOperator::Lt => {
                        match eval_date_expr(left, reference_date) {
                            Some((d_lo, _)) => {
                                let entry = date_bounds_by_col.entry(col).or_insert((None, None));
                                tighten_min(&mut entry.0, d_lo);
                                **left = plain_date_literal_expr(d_lo);
                            }
                            None => push_invalid_date_bound(left, params, out),
                        }
                    }
                    BinaryOperator::GtEq | BinaryOperator::Gt => {
                        match eval_date_expr(left, reference_date) {
                            Some((_, d_hi)) => {
                                let entry = date_bounds_by_col.entry(col).or_insert((None, None));
                                tighten_max(&mut entry.1, d_hi);
                                **left = plain_date_literal_expr(d_hi);
                            }
                            None => push_invalid_date_bound(left, params, out),
                        }
                    }
                    BinaryOperator::Eq => match eval_date_expr(left, reference_date) {
                        Some((d_lo, d_hi)) if d_lo == d_hi => {
                            let entry = date_bounds_by_col.entry(col).or_insert((None, None));
                            tighten_min(&mut entry.0, d_lo);
                            tighten_max(&mut entry.1, d_hi);
                            **left = plain_date_literal_expr(d_lo);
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
        Expr::Between {
            expr,
            negated: false,
            low,
            high,
        } => {
            if let Some(col) = bare_column_ident_lower(expr, qualifiers)
                .filter(|col| is_authoritative_date_col(col, params))
            {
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
                if lo_opt.is_some() || hi_opt.is_some() {
                    let entry = date_bounds_by_col.entry(col).or_insert((None, None));
                    if let Some(lo_min) = lo_opt {
                        tighten_min(&mut entry.0, lo_min);
                    }
                    if let Some(hi_max) = hi_opt {
                        tighten_max(&mut entry.1, hi_max);
                    }
                }
            }
        }
        Expr::InList {
            expr,
            list,
            negated: false,
        } if !list.is_empty() => {
            if let Some(col) = bare_column_ident_lower(expr, qualifiers)
                .filter(|col| is_authoritative_date_col(col, params))
            {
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
                    let entry = date_bounds_by_col.entry(col).or_insert((None, None));
                    if let Some(d_min) = list_min {
                        tighten_min(&mut entry.0, d_min);
                    }
                    if let Some(d_max) = list_max {
                        tighten_max(&mut entry.1, d_max);
                    }
                }
            }
        }
        _ => {}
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

fn choose_compliant_entity_col(extracted: Option<&str>, params: &SqlCheckParams<'_>) -> String {
    if let Some(c) = extracted {
        let low = c.to_ascii_lowercase();
        if ENTITY_COLS.contains(&low.as_str())
            && !field_in_set_ci(params.denied_fields, &low)
            && params
                .allowed_fields
                .is_none_or(|af| field_in_set_ci(af, &low))
        {
            return low;
        }
    }
    if let Some(af) = params.allowed_fields {
        for cand in ENTITY_COLS {
            if field_in_set_ci(af, cand) && !field_in_set_ci(params.denied_fields, cand) {
                return (*cand).to_string();
            }
        }
    } else if let Some(cand) = ENTITY_COLS
        .iter()
        .copied()
        .find(|c| !field_in_set_ci(params.denied_fields, c))
    {
        return cand.to_string();
    }
    "account_id".to_string()
}

fn choose_compliant_tenant_col(params: &SqlCheckParams<'_>) -> String {
    if let Some(af) = params.allowed_fields {
        for cand in TENANT_COLS {
            if field_in_set_ci(af, cand) && !field_in_set_ci(params.denied_fields, cand) {
                return (*cand).to_string();
            }
        }
    } else if let Some(cand) = TENANT_COLS
        .iter()
        .copied()
        .find(|c| !field_in_set_ci(params.denied_fields, c))
    {
        return cand.to_string();
    }
    "tenant_id".to_string()
}

fn choose_compliant_date_col(extracted: Option<&str>, params: &SqlCheckParams<'_>) -> String {
    if let Some(req_col) = params.date_column {
        return req_col.to_string();
    }
    if let Some(c) = extracted {
        let low = c.to_ascii_lowercase();
        if is_authoritative_date_col(&low, params) && !field_in_set_ci(params.denied_fields, &low) {
            return low;
        }
    }
    if let Some(af) = params.allowed_fields {
        for cand in DATE_COLS {
            if field_in_set_ci(af, cand) && !field_in_set_ci(params.denied_fields, cand) {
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
    let safe_table = choose_compliant_table(table, params.allowed_tables);

    let cols = match params.allowed_fields {
        Some(af) => {
            let safe_cols: Vec<String> = af
                .iter()
                .filter(|c| !field_in_set_ci(params.denied_fields, &c.to_ascii_lowercase()))
                .cloned()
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
                .find(|c| !field_in_set_ci(params.denied_fields, c))
                .unwrap_or("1")
                .to_string()
        }
    };

    let mut predicates = Vec::new();
    if let Some(entities) = params.allowed_entities {
        if let Some(first_e) = entities.iter().next() {
            let col = choose_compliant_entity_col(entity_col, params);
            let escaped = first_e.replace('\'', "''");
            predicates.push(format!("{col} = '{escaped}'"));
        }
    }
    if params.require_tenant_in_sql {
        if let Some(tenants) = params.allowed_tenants {
            if let Some(first_t) = tenants.iter().next() {
                let col = choose_compliant_tenant_col(params);
                let escaped = first_t.replace('\'', "''");
                predicates.push(format!("{col} = '{escaped}'"));
            }
        }
    }
    if params.earliest_allowed.is_some() || params.latest_allowed.is_some() {
        let col = choose_compliant_date_col(date_col, params);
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
}
