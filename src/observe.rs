use crate::enforce::{evaluate_tool_call, EvaluationContext};
use crate::inspect::sanitize_terminal_text;
use crate::lease::{ActiveBounds, AttenuationDelta, LeaseChain};
use crate::policy::{
    check_normalized_resource_prefix, default_allowed_mcp_methods, is_system_catalog_table_parts,
    ArgBindings, DataBounds, DriftAxis, FsmTransition, PiiClass, PolicySpec, ResponseMode,
    ScopeBounds, SqlDialect, TimeBounds, ToolBounds, ToolKind, ToolRule, MIN_WIRE_FRAME_BYTES,
};
use crate::prune::{
    is_luhn_credit_card_number, prune_mcp_tool_result_with_observed, redact_pii_string,
};
use crate::state::{ComplianceReceipt, EventDecision};
use crate::transport::{JsonRpcTransport, StdioTransport, DEFAULT_MAX_FRAME_BYTES};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sqlparser::ast::{
    Expr, FromTable, ObjectName, Query, SelectItem, SetExpr, Statement, TableFactor, TableWithJoins,
};
use sqlparser::dialect::{GenericDialect, MySqlDialect, PostgreSqlDialect, SQLiteDialect};
use sqlparser::parser::Parser;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, BufReader, BufWriter, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::str::FromStr;

/// Explicit non-enforcing shadow observation mode marker recorded in every [`ObservationTrace`].
pub const OBSERVE_MODE_LABEL: &str = "observe_only_non_enforcing";

/// Maximum distinct tools retained from `tools/list` in an [`ObservationTrace`].
pub const MAX_OBSERVED_TOOLS: usize = 2048;
/// Maximum tool calls retained in an [`ObservationTrace`].
pub const MAX_OBSERVED_CALLS: usize = 4096;
/// Maximum accumulated raw trace payload bytes before dropping raw `response_result` payloads.
pub const MAX_OBSERVED_TRACE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum consecutive non-matching JSON-RPC frames tolerated while waiting for a response.
pub const MAX_NON_MATCHING_OBSERVE_FRAMES: usize = 64;

const OBSERVE_SCHEMA_VERSION: &str = "1";
const OBSERVE_TRACE_PII_WARNING: &str = "WARNING: --trace-out stores raw, unredacted tool arguments and upstream responses (may contain PII or secrets); protect or delete after policy drafting.";
const OBSERVE_NOTICE: &str = "OBSERVE-ONLY MODE (NON-ENFORCING): No requests were blocked and no responses were pruned on the wire. WARNING: --trace-out stores raw, unredacted tool arguments and upstream responses (may contain PII or secrets); protect or delete after policy drafting.";
const MAX_SQL_OBSERVE_BYTES: usize = 16 * 1024;
const MAX_JSON_WALK_DEPTH: usize = 8;

const COLLECTION_WRAPPER_KEYS: &[&str] = &[
    "items", "rows", "records", "data", "results", "invoices", "tickets", "accounts", "events",
];

const ALL_PII_CLASSES: &[PiiClass] = &[
    PiiClass::Ssn,
    PiiClass::Email,
    PiiClass::Phone,
    PiiClass::BankAccount,
    PiiClass::CreditCard,
    PiiClass::AuthToken,
    PiiClass::TaxId,
];

const BASELINE_DENIED_FIELDS: &[&str] = &[
    "ssn",
    "ssn_owner",
    "bank_routing",
    "api_key",
    "api_secret_token",
    "credit_card_on_file",
    "payment_card",
    "password",
    "private_key",
    "secret",
    "tax_id",
    "access_token",
];

const SENSITIVE_FIELD_PATTERNS: &[&str] = &[
    "ssn",
    "secret",
    "token",
    "password",
    "passwd",
    "card",
    "routing",
    "tax_id",
    "taxid",
    "email",
    "phone",
    "iban",
    "bank_account",
    "bank_routing",
    "private_key",
    "api_key",
    "credential",
    "internal_risk",
    "internal_margin",
    "debug_server_host",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedCall {
    pub seq: u64,
    pub timestamp: String,
    pub tool_name: String,
    pub arguments: Map<String, Value>,
    pub response_result: Option<Value>,
    pub response_is_error: bool,
    pub response_bytes: usize,
    pub inferred_record_count: usize,
    pub inferred_response_fields: BTreeSet<String>,
    pub inferred_sql_tables: BTreeSet<String>,
    pub pii_classes_detected: BTreeSet<PiiClass>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiscoveredToolSchema {
    pub name: String,
    pub description: Option<String>,
    pub input_schema: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservationTrace {
    pub schema_version: String,
    pub mode: String,
    pub notice: String,
    pub started_at: String,
    pub finished_at: String,
    #[serde(default)]
    pub trace_truncated: bool,
    pub discovered_tools: Vec<DiscoveredToolSchema>,
    pub calls: Vec<ObservedCall>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDiffCallOutcome {
    pub seq: u64,
    pub tool_name: String,
    pub would_allow: bool,
    pub drift_axes: Vec<String>,
    pub violation_codes: Vec<String>,
    pub fields_that_would_strip: usize,
    pub records_that_would_trim: usize,
    pub pii_that_would_redact: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyDiffReport {
    pub policy_id: String,
    pub total_calls: usize,
    pub would_allow: usize,
    pub would_block: usize,
    pub calls_with_pruning: usize,
    pub total_fields_stripped: usize,
    pub total_records_trimmed: usize,
    pub total_pii_redactions: usize,
    pub outcomes: Vec<PolicyDiffCallOutcome>,
}

fn is_disallowed_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202F}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
    )
}

fn has_disallowed_control_or_format(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || is_disallowed_format_char(c))
}

fn is_valid_ascii_identifier_key(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 128
        && k != "*"
        && !k.eq_ignore_ascii_case("all")
        && k.bytes()
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        && k.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
        && !has_disallowed_control_or_format(k)
}

fn normalize_arg_key(key: &str) -> String {
    key.to_ascii_lowercase().replace(['_', '-'], "")
}

fn pick_schema_prop(
    keys: &[String],
    exact_candidates: &[&str],
    fallback_candidates: &[&str],
) -> Option<String> {
    // 1. Exact case-insensitive match in priority order
    for pat in exact_candidates {
        if let Some(found) = keys.iter().find(|k| k.eq_ignore_ascii_case(pat)) {
            return Some(found.clone());
        }
    }
    // 2. Normalized snake/camel/kebab match in priority order
    for pat in exact_candidates {
        let pat_norm = normalize_arg_key(pat);
        if let Some(found) = keys.iter().find(|k| normalize_arg_key(k) == pat_norm) {
            return Some(found.clone());
        }
    }
    // 3. Secondary normalized fallback matches
    for pat in fallback_candidates {
        let pat_norm = normalize_arg_key(pat);
        if let Some(found) = keys.iter().find(|k| normalize_arg_key(k) == pat_norm) {
            return Some(found.clone());
        }
    }
    None
}

/// Infer deterministic [`ArgBindings`], `allowed_args`, and `required_args` from an MCP tool's
/// JSON Schema (`inputSchema`), handling case-insensitive snake_case and camelCase variants while
/// filtering control and BiDi spoofing characters.
pub fn infer_arg_bindings_from_schema(
    input_schema: Option<&Value>,
) -> (ArgBindings, BTreeSet<String>, BTreeSet<String>) {
    let mut allowed_args = BTreeSet::new();
    let mut required_args = BTreeSet::new();

    let Some(schema_obj) = input_schema.and_then(|v| v.as_object()) else {
        return (ArgBindings::default(), allowed_args, required_args);
    };

    if let Some(props) = schema_obj.get("properties").and_then(|v| v.as_object()) {
        for key in props.keys() {
            if is_valid_ascii_identifier_key(key) {
                allowed_args.insert(key.clone());
            }
        }
    }

    if let Some(req_arr) = schema_obj.get("required").and_then(|v| v.as_array()) {
        for item in req_arr {
            if let Some(key) = item.as_str() {
                if is_valid_ascii_identifier_key(key) {
                    required_args.insert(key.to_string());
                }
            }
        }
    }

    let keys: Vec<String> = allowed_args.iter().cloned().collect();

    let bindings = ArgBindings {
        sql_arg: pick_schema_prop(
            &keys,
            &["sql", "query", "sql_query", "statement"],
            &["sql_statement"],
        ),
        entity_arg: pick_schema_prop(
            &keys,
            &[
                "account_id",
                "accountid",
                "customer_id",
                "customerid",
                "entity_id",
                "entityid",
                "user_id",
                "org_id",
            ],
            &["patient_id", "client_id", "record_id", "subject_id"],
        ),
        tenant_arg: pick_schema_prop(
            &keys,
            &["tenant_id", "tenantid", "workspace_id", "org_tenant_id"],
            &["organization_id", "tenant"],
        ),
        resource_arg: pick_schema_prop(
            &keys,
            &[
                "path",
                "file_path",
                "filepath",
                "uri",
                "resource_uri",
                "filename",
            ],
            &["resource", "file", "directory", "dir"],
        ),
        limit_arg: pick_schema_prop(
            &keys,
            &["limit", "max_results", "page_size", "top", "count"],
            &["max_records", "per_page", "max_rows"],
        ),
        window_days_arg: pick_schema_prop(
            &keys,
            &["window_days", "days", "lookback_days", "since_days"],
            &["range_days", "last_days"],
        ),
        start_date_arg: pick_schema_prop(
            &keys,
            &["start_date", "from_date", "since", "after"],
            &["date_from", "begin_date", "start_time"],
        ),
        end_date_arg: pick_schema_prop(
            &keys,
            &["end_date", "to_date", "until", "before"],
            &["date_to", "end_time"],
        ),
        fields_arg: pick_schema_prop(
            &keys,
            &["fields", "columns", "select", "projection"],
            &["attributes", "include_fields"],
        ),
    };

    (bindings, allowed_args, required_args)
}

fn detect_pii_classes_in_str(s: &str, out: &mut BTreeSet<PiiClass>) {
    if s.is_empty() {
        return;
    }
    for &class in ALL_PII_CLASSES {
        if out.contains(&class) {
            continue;
        }
        let mut single = BTreeSet::new();
        single.insert(class);
        let mut count = 0usize;
        let _ = redact_pii_string(s, &single, &mut count);
        if count > 0 {
            out.insert(class);
        }
    }
}

fn string_contains_any_pii(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let all: BTreeSet<PiiClass> = ALL_PII_CLASSES.iter().copied().collect();
    let mut count = 0usize;
    let _ = redact_pii_string(s, &all, &mut count);
    count > 0
}

fn detect_pii_classes_in_value(val: &Value, out: &mut BTreeSet<PiiClass>, depth: usize) {
    if depth >= MAX_JSON_WALK_DEPTH || out.len() == ALL_PII_CLASSES.len() {
        return;
    }
    match val {
        Value::String(s) => detect_pii_classes_in_str(s, out),
        Value::Number(n) => {
            if !out.contains(&PiiClass::CreditCard) && is_luhn_credit_card_number(n) {
                out.insert(PiiClass::CreditCard);
            }
        }
        Value::Array(arr) => {
            for item in arr {
                detect_pii_classes_in_value(item, out, depth + 1);
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                detect_pii_classes_in_value(v, out, depth + 1);
            }
        }
        Value::Null | Value::Bool(_) => {}
    }
}

fn value_contains_any_pii(val: &Value, depth: usize) -> bool {
    let mut found = BTreeSet::new();
    detect_pii_classes_in_value(val, &mut found, depth);
    !found.is_empty()
}

fn record_sql_object_name(
    obj_name: &ObjectName,
    cte_aliases: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
) {
    let parts: Vec<String> = obj_name
        .0
        .iter()
        .map(|id| id.value.to_ascii_lowercase())
        .filter(|p| !p.is_empty())
        .collect();
    if !parts.is_empty() {
        let joined = parts.join(".");
        if !(parts.len() == 1 && cte_aliases.contains(&joined)) {
            out.insert(joined);
        }
    }
}

fn collect_tables_from_expr(
    expr: &Expr,
    cte_aliases: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
    depth: usize,
) {
    if depth >= MAX_JSON_WALK_DEPTH {
        return;
    }
    match expr {
        Expr::Subquery(q) => collect_tables_from_query(q, cte_aliases, out, depth + 1),
        Expr::Exists { subquery, .. } => {
            collect_tables_from_query(subquery, cte_aliases, out, depth + 1);
        }
        Expr::InSubquery { expr, subquery, .. } => {
            collect_tables_from_expr(expr, cte_aliases, out, depth + 1);
            collect_tables_from_query(subquery, cte_aliases, out, depth + 1);
        }
        Expr::BinaryOp { left, right, .. } => {
            collect_tables_from_expr(left, cte_aliases, out, depth + 1);
            collect_tables_from_expr(right, cte_aliases, out, depth + 1);
        }
        Expr::UnaryOp { expr, .. } | Expr::Nested(expr) | Expr::Cast { expr, .. } => {
            collect_tables_from_expr(expr, cte_aliases, out, depth + 1);
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            collect_tables_from_expr(expr, cte_aliases, out, depth + 1);
            collect_tables_from_expr(low, cte_aliases, out, depth + 1);
            collect_tables_from_expr(high, cte_aliases, out, depth + 1);
        }
        Expr::Case {
            operand,
            conditions,
            results,
            else_result,
        } => {
            if let Some(op) = operand {
                collect_tables_from_expr(op, cte_aliases, out, depth + 1);
            }
            for c in conditions {
                collect_tables_from_expr(c, cte_aliases, out, depth + 1);
            }
            for r in results {
                collect_tables_from_expr(r, cte_aliases, out, depth + 1);
            }
            if let Some(er) = else_result {
                collect_tables_from_expr(er, cte_aliases, out, depth + 1);
            }
        }
        _ => {}
    }
}

fn collect_tables_from_table_factor(
    factor: &TableFactor,
    cte_aliases: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
    depth: usize,
) {
    if depth >= MAX_JSON_WALK_DEPTH {
        return;
    }
    match factor {
        TableFactor::Table { name, .. } => record_sql_object_name(name, cte_aliases, out),
        TableFactor::Derived { subquery, .. } => {
            collect_tables_from_query(subquery, cte_aliases, out, depth + 1);
        }
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => {
            collect_tables_from_table_with_joins(table_with_joins, cte_aliases, out, depth + 1);
        }
        _ => {}
    }
}

fn collect_tables_from_table_with_joins(
    twj: &TableWithJoins,
    cte_aliases: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
    depth: usize,
) {
    if depth >= MAX_JSON_WALK_DEPTH {
        return;
    }
    collect_tables_from_table_factor(&twj.relation, cte_aliases, out, depth + 1);
    for join in &twj.joins {
        collect_tables_from_table_factor(&join.relation, cte_aliases, out, depth + 1);
    }
}

fn collect_tables_from_set_expr(
    body: &SetExpr,
    cte_aliases: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
    depth: usize,
) {
    if depth >= MAX_JSON_WALK_DEPTH {
        return;
    }
    match body {
        SetExpr::Select(sel) => {
            for twj in &sel.from {
                collect_tables_from_table_with_joins(twj, cte_aliases, out, depth + 1);
            }
            for item in &sel.projection {
                match item {
                    SelectItem::UnnamedExpr(e) | SelectItem::ExprWithAlias { expr: e, .. } => {
                        collect_tables_from_expr(e, cte_aliases, out, depth + 1);
                    }
                    _ => {}
                }
            }
            if let Some(where_expr) = &sel.selection {
                collect_tables_from_expr(where_expr, cte_aliases, out, depth + 1);
            }
            if let Some(having_expr) = &sel.having {
                collect_tables_from_expr(having_expr, cte_aliases, out, depth + 1);
            }
        }
        SetExpr::Query(q) => collect_tables_from_query(q, cte_aliases, out, depth + 1),
        SetExpr::SetOperation { left, right, .. } => {
            collect_tables_from_set_expr(left, cte_aliases, out, depth + 1);
            collect_tables_from_set_expr(right, cte_aliases, out, depth + 1);
        }
        _ => {}
    }
}

fn collect_tables_from_query(
    query: &Query,
    outer_ctes: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
    depth: usize,
) {
    if depth >= MAX_JSON_WALK_DEPTH {
        return;
    }
    let mut local_ctes = outer_ctes.clone();
    if let Some(with) = &query.with {
        for cte in &with.cte_tables {
            local_ctes.insert(cte.alias.name.value.to_ascii_lowercase());
            collect_tables_from_query(&cte.query, &local_ctes, out, depth + 1);
        }
    }
    collect_tables_from_set_expr(&query.body, &local_ctes, out, depth + 1);
}

fn collect_tables_from_statement(stmt: &Statement, out: &mut BTreeSet<String>, depth: usize) {
    if depth >= MAX_JSON_WALK_DEPTH {
        return;
    }
    let empty_ctes = BTreeSet::new();
    match stmt {
        Statement::Query(q) => collect_tables_from_query(q, &empty_ctes, out, depth + 1),
        Statement::Insert(ins) => {
            record_sql_object_name(&ins.table_name, &empty_ctes, out);
            if let Some(src) = &ins.source {
                collect_tables_from_query(src, &empty_ctes, out, depth + 1);
            }
        }
        Statement::Update {
            table,
            from,
            selection,
            ..
        } => {
            collect_tables_from_table_with_joins(table, &empty_ctes, out, depth + 1);
            if let Some(f) = from {
                collect_tables_from_table_with_joins(f, &empty_ctes, out, depth + 1);
            }
            if let Some(sel) = selection {
                collect_tables_from_expr(sel, &empty_ctes, out, depth + 1);
            }
        }
        Statement::Delete(del) => {
            for t in &del.tables {
                record_sql_object_name(t, &empty_ctes, out);
            }
            match &del.from {
                FromTable::WithFromKeyword(v) | FromTable::WithoutKeyword(v) => {
                    for twj in v {
                        collect_tables_from_table_with_joins(twj, &empty_ctes, out, depth + 1);
                    }
                }
            }
            if let Some(using) = &del.using {
                for twj in using {
                    collect_tables_from_table_with_joins(twj, &empty_ctes, out, depth + 1);
                }
            }
            if let Some(sel) = &del.selection {
                collect_tables_from_expr(sel, &empty_ctes, out, depth + 1);
            }
        }
        Statement::Explain { statement, .. } => {
            collect_tables_from_statement(statement, out, depth + 1);
        }
        _ => {}
    }
}

fn extract_sql_tables_from_str(sql: &str, out: &mut BTreeSet<String>) {
    let trimmed = sql.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_SQL_OBSERVE_BYTES {
        return;
    }

    let parse_try = |sql_text: &str| -> Option<Vec<Statement>> {
        let dialects: &[&dyn sqlparser::dialect::Dialect] = &[
            &PostgreSqlDialect {},
            &GenericDialect {},
            &SQLiteDialect {},
            &MySqlDialect {},
        ];
        for dialect in dialects {
            let parsed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                Parser::parse_sql(*dialect, sql_text)
            }));
            if let Ok(Ok(stmts)) = parsed {
                if !stmts.is_empty() {
                    return Some(stmts);
                }
            }
        }
        None
    };

    let Some(stmts) = parse_try(trimmed) else {
        return;
    };

    for stmt in &stmts {
        collect_tables_from_statement(stmt, out, 0);
    }
}

fn looks_like_sql_statement(raw: &str) -> bool {
    let upper = raw.trim_start();
    let prefixes = [
        "select ", "select\n", "select\t", "with ", "insert ", "update ", "delete ", "explain ",
    ];
    prefixes.iter().any(|p| {
        upper
            .get(..p.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(p))
    })
}

fn is_sql_like_arg_key(key: &str) -> bool {
    let norm = normalize_arg_key(key);
    matches!(
        norm.as_str(),
        "sql" | "query" | "sqlquery" | "statement" | "sqlstatement"
    ) || norm.contains("sql")
}

fn extract_sql_tables_from_args(
    args: &Map<String, Value>,
    out: &mut BTreeSet<String>,
    depth: usize,
) {
    if depth >= MAX_JSON_WALK_DEPTH {
        return;
    }
    for (k, v) in args {
        match v {
            Value::String(s) => {
                if is_sql_like_arg_key(k) || looks_like_sql_statement(s) {
                    extract_sql_tables_from_str(s, out);
                }
            }
            Value::Object(nested) => extract_sql_tables_from_args(nested, out, depth + 1),
            Value::Array(arr) => {
                for item in arr {
                    if let Value::Object(nested) = item {
                        extract_sql_tables_from_args(nested, out, depth + 1);
                    }
                }
            }
            _ => {}
        }
    }
}

fn count_and_collect_fields_json(
    val: &Value,
    fields: &mut BTreeSet<String>,
    depth: usize,
) -> usize {
    if depth >= MAX_JSON_WALK_DEPTH {
        return 0;
    }
    match val {
        Value::Array(arr) => {
            for item in arr {
                if let Value::Object(obj) = item {
                    for k in obj.keys() {
                        if is_valid_ascii_identifier_key(k) {
                            fields.insert(k.clone());
                        }
                    }
                }
            }
            arr.len()
        }
        Value::Object(map) => {
            if depth == 0 {
                let mut wrapper_total = 0usize;
                let mut saw_wrapper = false;
                for (k, v) in map {
                    if COLLECTION_WRAPPER_KEYS.contains(&k.as_str()) && v.is_array() {
                        saw_wrapper = true;
                        wrapper_total = wrapper_total
                            .saturating_add(count_and_collect_fields_json(v, fields, depth + 1));
                    }
                }
                if saw_wrapper {
                    for (k, v) in map {
                        if !COLLECTION_WRAPPER_KEYS.contains(&k.as_str())
                            && !v.is_array()
                            && k != "count"
                            && is_valid_ascii_identifier_key(k)
                        {
                            fields.insert(k.clone());
                        }
                    }
                    return wrapper_total;
                }
            }
            for k in map.keys() {
                if is_valid_ascii_identifier_key(k) {
                    fields.insert(k.clone());
                }
            }
            if map.is_empty() {
                0
            } else {
                1
            }
        }
        _ => 0,
    }
}

fn inspect_response_payload(res_val: &Value) -> (usize, BTreeSet<String>, BTreeSet<PiiClass>) {
    let mut fields = BTreeSet::new();
    let mut pii = BTreeSet::new();

    detect_pii_classes_in_value(res_val, &mut pii, 0);

    let Some(obj) = res_val.as_object() else {
        return (0, fields, pii);
    };

    if let Some(sc) = obj.get("structuredContent").filter(|v| !v.is_null()) {
        let count = count_and_collect_fields_json(sc, &mut fields, 0);
        return (count, fields, pii);
    }

    let mut total = 0usize;
    if let Some(content) = obj.get("content").and_then(|v| v.as_array()) {
        for item in content {
            let text_opt = match item.get("type").and_then(|v| v.as_str()) {
                Some("text") => item.get("text").and_then(|v| v.as_str()),
                Some("resource") => item
                    .get("resource")
                    .and_then(|r| r.get("text"))
                    .and_then(|v| v.as_str()),
                _ => None,
            };
            if let Some(text) = text_opt {
                if let Ok(parsed) = serde_json::from_str::<Value>(text) {
                    if parsed.is_object() || parsed.is_array() {
                        detect_pii_classes_in_value(&parsed, &mut pii, 0);
                        total = total.saturating_add(count_and_collect_fields_json(
                            &parsed,
                            &mut fields,
                            0,
                        ));
                    }
                }
            }
        }
        return (total, fields, pii);
    }

    if let Some(contents) = obj.get("contents").and_then(|v| v.as_array()) {
        for item in contents {
            if let Some(text) = item.get("text").and_then(|v| v.as_str()) {
                if let Ok(parsed) = serde_json::from_str::<Value>(text) {
                    if parsed.is_object() || parsed.is_array() {
                        detect_pii_classes_in_value(&parsed, &mut pii, 0);
                        total = total.saturating_add(count_and_collect_fields_json(
                            &parsed,
                            &mut fields,
                            0,
                        ));
                    }
                }
            }
        }
    }

    (total, fields, pii)
}

fn collect_pii_bearing_fields_from_json(val: &Value, out: &mut BTreeSet<String>, depth: usize) {
    if depth >= MAX_JSON_WALK_DEPTH {
        return;
    }
    match val {
        Value::Array(arr) => {
            for item in arr {
                collect_pii_bearing_fields_from_json(item, out, depth + 1);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if COLLECTION_WRAPPER_KEYS.contains(&k.as_str()) && v.is_array() {
                    collect_pii_bearing_fields_from_json(v, out, depth + 1);
                    continue;
                }
                if is_valid_ascii_identifier_key(k)
                    && !string_contains_any_pii(k)
                    && value_contains_any_pii(v, 0)
                {
                    out.insert(k.clone());
                }
                if v.is_object() || v.is_array() {
                    collect_pii_bearing_fields_from_json(v, out, depth + 1);
                }
            }
        }
        _ => {}
    }
}

fn collect_pii_bearing_fields_from_result(res_val: &Value, out: &mut BTreeSet<String>) {
    let Some(obj) = res_val.as_object() else {
        return;
    };
    if let Some(sc) = obj.get("structuredContent").filter(|v| !v.is_null()) {
        collect_pii_bearing_fields_from_json(sc, out, 0);
        return;
    }
    if let Some(content) = obj.get("content").and_then(|v| v.as_array()) {
        for item in content {
            let text_opt = match item.get("type").and_then(|v| v.as_str()) {
                Some("text") => item.get("text").and_then(|v| v.as_str()),
                Some("resource") => item
                    .get("resource")
                    .and_then(|r| r.get("text"))
                    .and_then(|v| v.as_str()),
                _ => None,
            };
            if let Some(text) = text_opt {
                if let Ok(parsed) = serde_json::from_str::<Value>(text) {
                    if parsed.is_object() || parsed.is_array() {
                        collect_pii_bearing_fields_from_json(&parsed, out, 0);
                    }
                }
            }
        }
    }
    if let Some(contents) = obj.get("contents").and_then(|v| v.as_array()) {
        for item in contents {
            if let Some(text) = item.get("text").and_then(|v| v.as_str()) {
                if let Ok(parsed) = serde_json::from_str::<Value>(text) {
                    if parsed.is_object() || parsed.is_array() {
                        collect_pii_bearing_fields_from_json(&parsed, out, 0);
                    }
                }
            }
        }
    }
}

fn is_sensitive_field_name(field: &str) -> bool {
    let lower = field.to_ascii_lowercase();
    let norm = normalize_arg_key(field);
    SENSITIVE_FIELD_PATTERNS
        .iter()
        .any(|pat| lower.contains(pat) || norm.contains(&normalize_arg_key(pat)))
}

fn wait_for_matching_response<C: JsonRpcTransport, S: JsonRpcTransport>(
    client: &mut C,
    server: &mut S,
    expected_id: &Value,
) -> io::Result<Option<Value>> {
    let mut non_matching_server_frames = 0usize;
    loop {
        let Some(srv_msg) = server.read_message()? else {
            return Ok(None);
        };
        if srv_msg.is_object()
            && srv_msg.get("id") == Some(expected_id)
            && srv_msg.get("method").is_none()
        {
            return Ok(Some(srv_msg));
        }
        non_matching_server_frames += 1;
        if non_matching_server_frames > MAX_NON_MATCHING_OBSERVE_FRAMES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "upstream MCP server exceeded {MAX_NON_MATCHING_OBSERVE_FRAMES} non-matching frames while waiting for response"
                ),
            ));
        }
        // Transparent passthrough of server notifications or server-initiated requests
        client.write_message(&srv_msg)?;
        if srv_msg.is_object() && srv_msg.get("method").is_some() {
            if let Some(srv_req_id) = srv_msg.get("id").filter(|v| !v.is_null()).cloned() {
                let mut non_matching_client_frames = 0usize;
                loop {
                    let Some(client_reply) = client.read_message()? else {
                        return Ok(None);
                    };
                    server.write_message(&client_reply)?;
                    if client_reply.is_object()
                        && client_reply.get("id") == Some(&srv_req_id)
                        && client_reply.get("method").is_none()
                    {
                        break;
                    }
                    non_matching_client_frames += 1;
                    if non_matching_client_frames > MAX_NON_MATCHING_OBSERVE_FRAMES {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            format!(
                                "MCP client exceeded {MAX_NON_MATCHING_OBSERVE_FRAMES} non-matching frames while replying to server request"
                            ),
                        ));
                    }
                }
            }
        }
    }
}

/// Transparently proxy a live stdio MCP session in strictly `observe_only_non_enforcing` mode:
/// forwards every frame unmodified on the wire while recording `tools/list` schemas, `tools/call`
/// request/response metadata, inferred SQL tables, response fields, record counts, and detected PII classes.
pub fn observe_stdio_session<C: JsonRpcTransport, S: JsonRpcTransport>(
    client: &mut C,
    server: &mut S,
) -> io::Result<ObservationTrace> {
    observe_stdio_session_with_limits(
        client,
        server,
        MAX_OBSERVED_TOOLS,
        MAX_OBSERVED_CALLS,
        MAX_OBSERVED_TRACE_BYTES,
    )
}

fn observe_stdio_session_with_limits<C: JsonRpcTransport, S: JsonRpcTransport>(
    client: &mut C,
    server: &mut S,
    max_tools: usize,
    max_calls: usize,
    max_trace_bytes: usize,
) -> io::Result<ObservationTrace> {
    let started_at = Timestamp::now().to_string();
    let mut discovered_by_name: BTreeMap<String, DiscoveredToolSchema> = BTreeMap::new();
    let mut discovered_order: Vec<String> = Vec::new();
    let mut calls: Vec<ObservedCall> = Vec::new();
    let mut call_seq = 0u64;
    let mut trace_truncated = false;
    let mut accumulated_trace_bytes = 0usize;

    while let Some(req) = client.read_message()? {
        server.write_message(&req)?;

        let Some(req_obj) = req.as_object() else {
            continue;
        };
        let Some(req_id) = req_obj.get("id").cloned() else {
            // Notification: no response expected
            continue;
        };
        let method = req_obj
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let Some(resp) = wait_for_matching_response(client, server, &req_id)? else {
            break;
        };

        // Transparent passthrough: strip NOTHING on the wire in observe-only mode
        client.write_message(&resp)?;

        if method == "tools/list" {
            let has_err = resp.get("error").is_some_and(|v| !v.is_null());
            if !has_err {
                if let Some(tools) = resp.pointer("/result/tools").and_then(|v| v.as_array()) {
                    for tool in tools {
                        let Some(name) = tool.get("name").and_then(|v| v.as_str()) else {
                            continue;
                        };
                        if name.trim().is_empty() {
                            continue;
                        }
                        if !discovered_by_name.contains_key(name)
                            && discovered_by_name.len() >= max_tools
                        {
                            trace_truncated = true;
                            continue;
                        }
                        let desc = tool
                            .get("description")
                            .and_then(|v| v.as_str())
                            .map(String::from);
                        let input_schema = tool.get("inputSchema").cloned();
                        let schema_bytes = desc.as_ref().map_or(0, String::len).saturating_add(
                            input_schema
                                .as_ref()
                                .and_then(|v| serde_json::to_vec(v).ok())
                                .map_or(0, |b| b.len()),
                        );
                        let (stored_desc, stored_schema, added_bytes) = if accumulated_trace_bytes
                            .saturating_add(name.len())
                            .saturating_add(schema_bytes)
                            <= max_trace_bytes
                        {
                            (desc, input_schema, name.len().saturating_add(schema_bytes))
                        } else {
                            trace_truncated = true;
                            (None, None, name.len())
                        };
                        accumulated_trace_bytes =
                            accumulated_trace_bytes.saturating_add(added_bytes);
                        let entry = DiscoveredToolSchema {
                            name: name.to_string(),
                            description: stored_desc,
                            input_schema: stored_schema,
                        };
                        if !discovered_by_name.contains_key(name) {
                            discovered_order.push(name.to_string());
                        }
                        discovered_by_name.insert(name.to_string(), entry);
                    }
                }
            }
        } else if method == "tools/call" {
            call_seq += 1;
            let tool_name = req_obj
                .get("params")
                .and_then(|p| p.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let arguments = req_obj
                .get("params")
                .and_then(|p| p.get("arguments"))
                .and_then(|v| v.as_object())
                .cloned()
                .unwrap_or_default();

            let response_bytes = serde_json::to_vec(&resp).map_or(0, |b| b.len().saturating_add(1));
            let rpc_err = resp.get("error").is_some_and(|v| !v.is_null());
            let result_opt = if rpc_err {
                None
            } else {
                resp.get("result").cloned()
            };
            let tool_is_err = result_opt
                .as_ref()
                .and_then(|r| r.get("isError"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            let response_is_error = rpc_err || result_opt.is_none() || tool_is_err;

            let mut inferred_sql_tables = BTreeSet::new();
            extract_sql_tables_from_args(&arguments, &mut inferred_sql_tables, 0);

            let (inferred_record_count, inferred_response_fields, pii_classes_detected) =
                match &result_opt {
                    Some(res_val) if !response_is_error => inspect_response_payload(res_val),
                    Some(res_val) => {
                        let mut pii = BTreeSet::new();
                        detect_pii_classes_in_value(res_val, &mut pii, 0);
                        (0, BTreeSet::new(), pii)
                    }
                    None => (0, BTreeSet::new(), BTreeSet::new()),
                };

            let args_bytes = serde_json::to_vec(&arguments).map_or(0, |b| b.len());
            let result_bytes = result_opt
                .as_ref()
                .and_then(|r| serde_json::to_vec(r).ok())
                .map_or(0, |b| b.len());
            let base_meta_bytes = tool_name.len().saturating_add(128);

            let at_call_cap = calls.len() >= max_calls;
            let fits_raw_result = !at_call_cap
                && accumulated_trace_bytes
                    .saturating_add(base_meta_bytes)
                    .saturating_add(args_bytes)
                    .saturating_add(result_bytes)
                    <= max_trace_bytes;

            if at_call_cap {
                trace_truncated = true;
                continue;
            }

            let (stored_args, stored_result, added_bytes) = if fits_raw_result {
                (
                    arguments,
                    result_opt,
                    base_meta_bytes
                        .saturating_add(args_bytes)
                        .saturating_add(result_bytes),
                )
            } else {
                trace_truncated = true;
                if accumulated_trace_bytes
                    .saturating_add(base_meta_bytes)
                    .saturating_add(args_bytes)
                    <= max_trace_bytes
                {
                    (arguments, None, base_meta_bytes.saturating_add(args_bytes))
                } else {
                    (Map::new(), None, base_meta_bytes)
                }
            };
            accumulated_trace_bytes = accumulated_trace_bytes.saturating_add(added_bytes);

            calls.push(ObservedCall {
                seq: call_seq,
                timestamp: Timestamp::now().to_string(),
                tool_name,
                arguments: stored_args,
                response_result: stored_result,
                response_is_error,
                response_bytes,
                inferred_record_count,
                inferred_response_fields,
                inferred_sql_tables,
                pii_classes_detected,
            });
        }
    }

    let discovered_tools: Vec<DiscoveredToolSchema> = discovered_order
        .into_iter()
        .filter_map(|name| discovered_by_name.remove(&name))
        .collect();

    Ok(ObservationTrace {
        schema_version: OBSERVE_SCHEMA_VERSION.to_string(),
        mode: OBSERVE_MODE_LABEL.to_string(),
        notice: OBSERVE_NOTICE.to_string(),
        started_at,
        finished_at: Timestamp::now().to_string(),
        trace_truncated,
        discovered_tools,
        calls,
    })
}

#[cfg(unix)]
const fn unix_o_nofollow() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    ))]
    {
        0o100000
    }
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86")))]
    {
        0o400000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        all(
            target_os = "linux",
            any(
                target_arch = "aarch64",
                target_arch = "arm",
                target_arch = "powerpc",
                target_arch = "powerpc64",
                target_arch = "m68k"
            )
        ),
        all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86"))
    )))]
    {
        0
    }
}

#[cfg(unix)]
fn is_unix_eloop(err: &io::Error) -> bool {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    const ELOOP: i32 = 62;
    #[cfg(target_os = "linux")]
    const ELOOP: i32 = 40;
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    const ELOOP: i32 = -1;

    err.raw_os_error() == Some(ELOOP)
}

#[cfg(windows)]
fn is_windows_reparse_point(meta: &fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
    (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
fn is_windows_reparse_point(_meta: &fs::Metadata) -> bool {
    false
}

/// Write a file while refusing symlinks and non-regular paths both pre-open and post-open
/// (without truncating before verifying inode identity on Unix, and enforcing `0o600`
/// permissions even when overwriting a pre-existing file).
fn write_file_no_symlink(path: &Path, content: &[u8]) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to write observation output to symlink path: {}",
                        path.display()
                    ),
                ));
            }
            if !meta.file_type().is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!(
                        "refusing to write observation output to non-regular path: {}",
                        path.display()
                    ),
                ));
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        opts.custom_flags(unix_o_nofollow());
    }

    #[cfg(unix)]
    let mut file = opts.open(path).map_err(|e| {
        if is_unix_eloop(&e) {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to write observation output to symlink path (O_NOFOLLOW): {}",
                    path.display()
                ),
            )
        } else {
            e
        }
    })?;
    #[cfg(not(unix))]
    let mut file = opts.open(path)?;

    let lmeta = fs::symlink_metadata(path)?;
    let fmeta = file.metadata()?;
    if lmeta.file_type().is_symlink()
        || is_windows_reparse_point(&lmeta)
        || is_windows_reparse_point(&fmeta)
        || !fmeta.file_type().is_file()
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to write observation output to symlink or non-regular path: {}",
                path.display()
            ),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "observation output path changed during open (possible symlink race): {}",
                    path.display()
                ),
            ));
        }
        // Tighten permissions to 0o600 even if the file pre-existed with wider permissions.
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }

    file.set_len(0)?;
    file.write_all(content)?;
    file.flush()
}

fn reject_existing_symlink(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) => {
            Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "refusing to write observation output to symlink path: {}",
                    path.display()
                ),
            ))
        }
        Ok(meta) if !meta.file_type().is_file() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "refusing to write observation output to non-regular path: {}",
                path.display()
            ),
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Spawn a child stdio MCP server command, transparently observe its live session, cleanly reap
/// the child process on exit, and optionally persist the JSON trace and synthesized draft TOML
/// policy (strictly refusing symlink targets).
pub fn observe_stdio_command(
    command: &[String],
    max_frame_bytes: usize,
    trace_out: Option<&Path>,
    policy_out: Option<&Path>,
) -> io::Result<ObservationTrace> {
    if command.is_empty() || command[0].trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "child MCP server command must be non-empty",
        ));
    }
    if max_frame_bytes < 1024 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "max_frame_bytes must be >= 1024",
        ));
    }
    if let Some(tp) = trace_out {
        reject_existing_symlink(tp)?;
    }
    if let Some(pp) = policy_out {
        reject_existing_symlink(pp)?;
    }

    if trace_out.is_some() {
        eprintln!("[lease-proxy] {OBSERVE_TRACE_PII_WARNING}");
    }

    let mut child = Command::new(&command[0])
        .args(&command[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;

    let child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("failed to capture child MCP server stdin"))?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("failed to capture child MCP server stdout"))?;

    let mut server_transport = StdioTransport::with_max_frame_bytes(
        BufReader::new(child_stdout),
        BufWriter::new(child_stdin),
        max_frame_bytes,
    );
    let mut client_transport = StdioTransport::with_max_frame_bytes(
        BufReader::new(io::stdin()),
        BufWriter::new(io::stdout()),
        max_frame_bytes,
    );

    let trace_res = observe_stdio_session(&mut client_transport, &mut server_transport);

    drop(server_transport);
    let _ = child.kill();
    let _ = child.wait();

    let trace = trace_res?;

    if let Some(tp) = trace_out {
        let json_str = serde_json::to_string_pretty(&trace)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        write_file_no_symlink(tp, json_str.as_bytes())?;
    }
    if let Some(pp) = policy_out {
        let draft_toml = synthesize_draft_policy(&trace);
        write_file_no_symlink(pp, draft_toml.as_bytes())?;
    }

    Ok(trace)
}

fn split_tool_tokens(name: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let chars: Vec<char> = name.chars().collect();
    for (i, &c) in chars.iter().enumerate() {
        if !c.is_ascii_alphanumeric() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
            continue;
        }
        let prev_lower = i > 0 && chars[i - 1].is_ascii_lowercase();
        let prev_upper = i > 0 && chars[i - 1].is_ascii_uppercase();
        let next_lower = i + 1 < chars.len() && chars[i + 1].is_ascii_lowercase();
        if !cur.is_empty() && c.is_ascii_uppercase() && (prev_lower || (prev_upper && next_lower)) {
            tokens.push(std::mem::take(&mut cur));
        }
        cur.push(c.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn classify_observed_tool_kind(tool_name: &str) -> ToolKind {
    let lower = tool_name.to_ascii_lowercase();
    let tokens = split_tool_tokens(tool_name);
    let has_token = |t: &str| tokens.iter().any(|tok| tok == t);
    let has_token_prefix = |p: &str| tokens.iter().any(|tok| tok.starts_with(p));

    if lower.contains("admin")
        || lower.contains("delete")
        || lower.contains("drop")
        || lower.contains("purge")
        || lower.contains("destroy")
        || lower.contains("grant")
        || lower.contains("revoke")
        || lower.contains("exec")
        || lower.contains("shell")
        || lower.contains("bash")
        || lower.contains("deploy")
        || lower.contains("reset")
        || lower.contains("truncate")
        || has_token("run")
        || has_token("eval")
        || has_token_prefix("eval")
        || has_token("cmd")
        || has_token("rm")
        || has_token("kill")
    {
        ToolKind::Admin
    } else if lower.contains("export")
        || lower.contains("download")
        || lower.contains("dump")
        || lower.contains("upload")
        || lower.contains("publish")
        || lower.contains("share")
        || lower.contains("send")
        || lower.contains("email")
        || lower.contains("webhook")
        || lower.contains("http")
    {
        ToolKind::Export
    } else if lower.contains("write")
        || lower.contains("create")
        || lower.contains("update")
        || lower.contains("insert")
        || lower.contains("patch")
        || lower.contains("modify")
        || lower.contains("edit")
        || lower.contains("remove")
        || lower.contains("transfer")
        || lower.contains("refund")
        || lower.contains("charge")
        || has_token("pay")
        || has_token("post")
        || has_token("put")
        || has_token("set")
    {
        ToolKind::Write
    } else {
        ToolKind::Read
    }
}

fn is_valid_safe_table_name(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 128 || string_contains_any_pii(raw) {
        return false;
    }
    let lower = raw.to_ascii_lowercase();
    if !lower
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '.')
    {
        return false;
    }
    let parts: Vec<String> = lower.split('.').map(String::from).collect();
    if parts.is_empty() || parts.iter().any(|p| p.is_empty()) {
        return false;
    }
    !is_system_catalog_table_parts(&parts)
}

fn sanitize_fsm_state_slug(tool_name: &str) -> String {
    let slug: String = tool_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .take(40)
        .collect();
    let trimmed = slug.trim_matches('_');
    if trimmed.is_empty() {
        "step".to_string()
    } else {
        trimmed.to_string()
    }
}

fn tool_kind_label(kind: ToolKind) -> &'static str {
    match kind {
        ToolKind::Read => "read",
        ToolKind::Write => "write",
        ToolKind::Export => "export",
        ToolKind::Admin => "admin",
    }
}

/// Synthesize a strictly fail-closed draft `policy.toml` from an [`ObservationTrace`].
///
/// Security invariants:
/// - Always parses via [`PolicySpec::from_toml_str`] and passes [`PolicySpec::validate`].
/// - Never promotes observed production PII values, tenant IDs, entity IDs, or resource paths
///   into allowlists (preserves `REPLACE_WITH_TENANT_ID`, `REPLACE_WITH_ENTITY_ID`, and
///   `/REPLACE_WITH_ALLOWED_PREFIX/` placeholders).
/// - Excludes dangerous/mutating tools from `allowed_tools` by default (listing them in comments
///   and falling back to `REPLACE_WITH_ALLOWED_TOOL` when zero read-only tools exist).
/// - Places all PII-bearing and sensitive-pattern fields in `denied_fields` and excludes them from
///   every `allowed_fields` projection.
pub fn synthesize_draft_policy(trace: &ObservationTrace) -> String {
    let mut schema_by_tool: BTreeMap<String, &DiscoveredToolSchema> = BTreeMap::new();
    let mut all_valid_tools: BTreeSet<String> = BTreeSet::new();

    for tool in &trace.discovered_tools {
        if is_valid_ascii_identifier_key(&tool.name) && !string_contains_any_pii(&tool.name) {
            schema_by_tool.insert(tool.name.clone(), tool);
            all_valid_tools.insert(tool.name.clone());
        }
    }
    for call in &trace.calls {
        if is_valid_ascii_identifier_key(&call.tool_name)
            && !string_contains_any_pii(&call.tool_name)
        {
            all_valid_tools.insert(call.tool_name.clone());
        }
    }

    // Collect denied fields: baseline sensitive names + sensitive observed field patterns + PII-bearing fields
    let mut denied_fields: BTreeSet<String> = BASELINE_DENIED_FIELDS
        .iter()
        .map(|s| (*s).to_string())
        .collect();
    let mut observed_fields_by_tool: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut observed_args_by_tool: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut observed_tables_by_tool: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut global_safe_tables: BTreeSet<String> = BTreeSet::new();
    let mut pii_bearing_fields: BTreeSet<String> = BTreeSet::new();

    for call in &trace.calls {
        if !is_valid_ascii_identifier_key(&call.tool_name)
            || string_contains_any_pii(&call.tool_name)
        {
            continue;
        }
        let arg_entry = observed_args_by_tool
            .entry(call.tool_name.clone())
            .or_default();
        for arg_k in call.arguments.keys() {
            if is_valid_ascii_identifier_key(arg_k) && !string_contains_any_pii(arg_k) {
                arg_entry.insert(arg_k.clone());
            }
        }
        if let Some(res_val) = &call.response_result {
            collect_pii_bearing_fields_from_result(res_val, &mut pii_bearing_fields);
        }
        let field_entry = observed_fields_by_tool
            .entry(call.tool_name.clone())
            .or_default();
        for f in &call.inferred_response_fields {
            if is_valid_ascii_identifier_key(f) && !string_contains_any_pii(f) {
                if is_sensitive_field_name(f) {
                    denied_fields.insert(f.clone());
                } else {
                    field_entry.insert(f.clone());
                }
            }
        }
        let table_entry = observed_tables_by_tool
            .entry(call.tool_name.clone())
            .or_default();
        for t in &call.inferred_sql_tables {
            if is_valid_safe_table_name(t) {
                table_entry.insert(t.clone());
                global_safe_tables.insert(t.clone());
            }
        }
    }

    for pf in pii_bearing_fields {
        denied_fields.insert(pf);
    }

    let denied_lower: BTreeSet<String> = denied_fields
        .iter()
        .map(|f| f.to_ascii_lowercase())
        .collect();
    let denied_norm: BTreeSet<String> =
        denied_fields.iter().map(|f| normalize_arg_key(f)).collect();

    let is_field_denied = |f: &str| {
        denied_lower.contains(&f.to_ascii_lowercase())
            || denied_norm.contains(&normalize_arg_key(f))
            || is_sensitive_field_name(f)
    };

    // Classify safe read tools vs excluded mutating/admin/export tools
    let mut allowed_read_tools: BTreeSet<String> = BTreeSet::new();
    let mut excluded_mutating_tools: Vec<(String, ToolKind, ToolRule)> = Vec::new();
    let mut active_tool_rules: BTreeMap<String, ToolRule> = BTreeMap::new();

    for tool_name in &all_valid_tools {
        let kind = classify_observed_tool_kind(tool_name);
        let (bindings, mut allowed_args, required_args) =
            if let Some(schema) = schema_by_tool.get(tool_name) {
                infer_arg_bindings_from_schema(schema.input_schema.as_ref())
            } else {
                let mut synth_props = Map::new();
                if let Some(obs_args) = observed_args_by_tool.get(tool_name) {
                    for k in obs_args {
                        synth_props.insert(k.clone(), json!({ "type": "string" }));
                    }
                }
                let synth_schema = json!({
                    "type": "object",
                    "properties": synth_props
                });
                infer_arg_bindings_from_schema(Some(&synth_schema))
            };

        if let Some(obs_args) = observed_args_by_tool.get(tool_name) {
            allowed_args.extend(obs_args.iter().cloned());
        }

        let is_sql_tool = bindings.sql_arg.is_some()
            || observed_tables_by_tool
                .get(tool_name)
                .is_some_and(|s| !s.is_empty());

        let safe_fields: BTreeSet<String> = observed_fields_by_tool
            .get(tool_name)
            .map(|set| {
                set.iter()
                    .filter(|f| !is_field_denied(f))
                    .cloned()
                    .collect()
            })
            .unwrap_or_default();

        let effective_allowed_fields = if !safe_fields.is_empty() {
            Some(safe_fields.clone())
        } else if kind == ToolKind::Read || is_sql_tool {
            Some(BTreeSet::from(["REPLACE_WITH_ALLOWED_FIELD".to_string()]))
        } else {
            None
        };

        let tool_tables = if is_sql_tool {
            let observed_t = observed_tables_by_tool
                .get(tool_name)
                .cloned()
                .unwrap_or_default();
            if !observed_t.is_empty() {
                Some(observed_t)
            } else {
                Some(BTreeSet::from(["REPLACE_WITH_ALLOWED_TABLE".to_string()]))
            }
        } else {
            None
        };

        let inferred_date_col = if is_sql_tool {
            let candidates = ["invoice_date", "date", "created_at", "timestamp"];
            candidates
                .iter()
                .find(|c| safe_fields.contains(**c))
                .map(|c| (*c).to_string())
                .or_else(|| Some("REPLACE_WITH_DATE_COLUMN".to_string()))
        } else {
            None
        };

        let rule = ToolRule {
            kind,
            allowed_fields: effective_allowed_fields,
            allowed_tables: tool_tables,
            sql_dialect: if is_sql_tool {
                Some(SqlDialect::Postgres)
            } else {
                None
            },
            date_column: inferred_date_col,
            allowed_args: if allowed_args.is_empty() {
                None
            } else {
                Some(allowed_args)
            },
            required_args,
            arg_bindings: bindings,
            ..Default::default()
        };

        if kind == ToolKind::Read {
            allowed_read_tools.insert(tool_name.clone());
            active_tool_rules.insert(tool_name.clone(), rule);
        } else {
            excluded_mutating_tools.push((tool_name.clone(), kind, rule));
        }
    }

    let allowed_tools = if allowed_read_tools.is_empty() {
        BTreeSet::from(["REPLACE_WITH_ALLOWED_TOOL".to_string()])
    } else {
        allowed_read_tools.clone()
    };

    // Build deterministic read-only FSM transitions from observed safe call sequence
    let mut ordered_read_seq: Vec<String> = Vec::new();
    for call in &trace.calls {
        if !call.response_is_error
            && allowed_read_tools.contains(&call.tool_name)
            && !ordered_read_seq.contains(&call.tool_name)
        {
            ordered_read_seq.push(call.tool_name.clone());
            if ordered_read_seq.len() >= 8 {
                break;
            }
        }
    }

    let mut transitions: Vec<FsmTransition> = Vec::new();
    let mut seen_edges: BTreeSet<(String, String)> = BTreeSet::new();
    let mut push_edge = |from: String, tool: String, to: String| {
        if seen_edges.insert((from.clone(), tool.clone())) {
            transitions.push(FsmTransition { from, tool, to });
        }
    };
    if !ordered_read_seq.is_empty() {
        let mut states = Vec::with_capacity(ordered_read_seq.len() + 1);
        states.push("init".to_string());
        for (idx, tool) in ordered_read_seq.iter().enumerate() {
            states.push(format!("step{}_{}", idx + 1, sanitize_fsm_state_slug(tool)));
        }

        for i in 0..ordered_read_seq.len() {
            // Advance along observed order
            push_edge(
                states[i].clone(),
                ordered_read_seq[i].clone(),
                states[i + 1].clone(),
            );
            // Previously unlocked read tools remain callable as self-loops
            for prev_tool in &ordered_read_seq[..i] {
                push_edge(states[i].clone(), prev_tool.clone(), states[i].clone());
            }
        }
        // Final state keeps ALL discovered read tools (both called and uncalled) reachable as
        // self-loops without duplicate (from, tool) edges.
        let final_state = states.last().unwrap().clone();
        for tool in &ordered_read_seq {
            push_edge(final_state.clone(), tool.clone(), final_state.clone());
        }
        for tool in &allowed_read_tools {
            push_edge(final_state.clone(), tool.clone(), final_state.clone());
        }
    }

    // Tight observed ceilings with sane minimum floors
    let obs_max_records = trace
        .calls
        .iter()
        .map(|c| c.inferred_record_count)
        .max()
        .unwrap_or(0);
    let max_records = obs_max_records
        .saturating_add(obs_max_records / 4)
        .clamp(10, 500);

    let obs_total_records: usize = trace.calls.iter().map(|c| c.inferred_record_count).sum();
    let max_cumulative_records = obs_total_records
        .saturating_add(obs_total_records / 4)
        .max(25)
        .max(max_records);

    let obs_total_bytes: usize = trace.calls.iter().map(|c| c.response_bytes).sum();
    let max_cumulative_bytes = obs_total_bytes
        .saturating_add(obs_total_bytes / 4)
        .max(16_384);

    let obs_call_count = u32::try_from(trace.calls.len()).unwrap_or(u32::MAX);
    let max_calls = obs_call_count
        .saturating_add((obs_call_count / 4).max(2))
        .max(8);

    let data_allowed_tables = if global_safe_tables.is_empty() {
        Some(BTreeSet::from(["REPLACE_WITH_ALLOWED_TABLE".to_string()]))
    } else {
        Some(global_safe_tables)
    };

    let pii_classes_blocked: BTreeSet<PiiClass> = ALL_PII_CLASSES.iter().copied().collect();

    let spec = PolicySpec {
        version: "1".to_string(),
        policy_id: "observed_draft_v1".to_string(),
        description: Some(
            "OBSERVED DRAFT — REVIEW BEFORE PRODUCTION (generated from observe_only_non_enforcing trace)"
                .to_string(),
        ),
        data: DataBounds {
            allowed_fields: None,
            denied_fields,
            allowed_tables: data_allowed_tables,
            allowed_joins: Vec::new(),
            pii_classes_blocked,
            max_records: Some(max_records),
            max_cumulative_records: Some(max_cumulative_records),
            max_cumulative_bytes: Some(max_cumulative_bytes),
            disallow_wildcards: true,
            response_mode: ResponseMode::FailClosedText,
            max_text_bytes: 2048,
            block_non_text_content: true,
            disallow_non_object_rows: true,
            sql_dialect: SqlDialect::Postgres,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        },
        scope: ScopeBounds {
            allowed_tenants: Some(BTreeSet::from(["REPLACE_WITH_TENANT_ID".to_string()])),
            allowed_entities: Some(BTreeSet::from(["REPLACE_WITH_ENTITY_ID".to_string()])),
            allowed_prefixes: Some(BTreeSet::from([
                "/REPLACE_WITH_ALLOWED_PREFIX/".to_string(),
            ])),
            closed_world_entities: true,
            lock_entity_on_first_read: true,
            require_explicit_scope_args: true,
            require_record_scope_keys: true,
            require_tenant_in_sql: false,
        },
        time: TimeBounds {
            max_lookback_days: Some(30),
            min_date: None,
            max_date: None,
            reference_time: None,
            lease_ttl_secs: 300,
        },
        tools: ToolBounds {
            allowed_tools,
            allowed_mcp_methods: default_allowed_mcp_methods(),
            allow_resources_read: false,
            allow_server_sampling: false,
            allowed_server_notifications: BTreeSet::new(),
            filter_manifest: true,
            max_calls: Some(max_calls),
            initial_state: "init".to_string(),
            transitions,
            writes_require_untainted: true,
            tool_rules: active_tool_rules,
        },
    };

    let body = toml::to_string_pretty(&spec).expect("PolicySpec TOML serialization is infallible");

    let mut out = String::new();
    let _ = writeln!(out, "# OBSERVED DRAFT — REVIEW BEFORE PRODUCTION");
    let _ = writeln!(
        out,
        "# Synthesized from observe_only_non_enforcing trace ({} discovered tools, {} observed calls).",
        trace.discovered_tools.len(),
        trace.calls.len()
    );
    let _ = writeln!(
        out,
        "# Fail-closed placeholders REPLACE_WITH_TENANT_ID, REPLACE_WITH_ENTITY_ID, and /REPLACE_WITH_ALLOWED_PREFIX/"
    );
    let _ = writeln!(
        out,
        "# MUST be reviewed and replaced with explicit authorized values before enabling in production."
    );
    if allowed_read_tools.is_empty() {
        let _ = writeln!(
            out,
            "# Zero safe read-only tools were observed; tools.allowed_tools uses REPLACE_WITH_ALLOWED_TOOL fail-closed."
        );
    }
    if !excluded_mutating_tools.is_empty() {
        let _ = writeln!(
            out,
            "# Excluded dangerous/mutating tools (NOT in tools.allowed_tools; review and opt in explicitly):"
        );
        for (name, kind, _) in &excluded_mutating_tools {
            let _ = writeln!(out, "#   - {name} (kind = \"{}\")", tool_kind_label(*kind));
        }
    }
    let _ = writeln!(out);
    out.push_str(&body);

    if !excluded_mutating_tools.is_empty() {
        let _ = writeln!(
            out,
            "\n# --- Commented-out stubs for excluded dangerous/mutating tools ---"
        );
        for (name, kind, rule) in &excluded_mutating_tools {
            let safe_key = format_toml_table_key(name);
            let _ = writeln!(out, "# [tools.tool_rules.{safe_key}]");
            let _ = writeln!(out, "# kind = \"{}\"", tool_kind_label(*kind));
            if let Some(args) = &rule.allowed_args {
                let list: Vec<String> = args
                    .iter()
                    .map(|a| toml::Value::String(a.clone()).to_string())
                    .collect();
                let _ = writeln!(out, "# allowed_args = [{}]", list.join(", "));
            }
            if !rule.required_args.is_empty() {
                let list: Vec<String> = rule
                    .required_args
                    .iter()
                    .map(|a| toml::Value::String(a.clone()).to_string())
                    .collect();
                let _ = writeln!(out, "# required_args = [{}]", list.join(", "));
            }
        }
    }

    PolicySpec::from_toml_str(&out)
        .and_then(|p| p.validate())
        .expect("synthesized draft policy must always parse and validate cleanly");

    out
}

fn format_toml_table_key(key: &str) -> String {
    if !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        key.to_string()
    } else {
        toml::Value::String(key.to_string()).to_string()
    }
}

fn sim_measure_wire_frame_bytes(msg: &Value) -> usize {
    serde_json::to_vec(msg).map_or(0, |b| b.len().saturating_add(1))
}

fn sim_envelope_framing_bytes(id_val: &Value) -> usize {
    let shell = json!({
        "jsonrpc": "2.0",
        "id": id_val,
        "result": {}
    });
    serde_json::to_vec(&shell).map_or(37, |v| v.len().saturating_sub(2).saturating_add(1))
}

fn sim_adjust_bounds_for_envelope(bounds: &ActiveBounds, id_val: &Value) -> ActiveBounds {
    let mut adjusted = bounds.clone();
    if let Some(rem) = adjusted.remaining_cumulative_bytes {
        let overhead = sim_envelope_framing_bytes(id_val);
        if rem > overhead + 2 {
            adjusted.remaining_cumulative_bytes = Some(rem - overhead);
        } else {
            adjusted.remaining_cumulative_bytes = Some(2.min(rem));
        }
    }
    adjusted
}

fn sim_redacted_error_envelope_bytes(
    id_val: &Value,
    is_tool_error: bool,
    rem_bytes: Option<usize>,
) -> usize {
    let candidates: Vec<Value> = if is_tool_error {
        vec![
            json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "result": {
                    "isError": true,
                    "content": [{
                        "type": "text",
                        "text": "Upstream tool error redacted by lease-proxy"
                    }]
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "result": {
                    "isError": true,
                    "content": [{
                        "type": "text",
                        "text": "Redacted"
                    }]
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "result": {
                    "isError": true
                }
            }),
        ]
    } else {
        vec![
            json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": {
                    "code": -32000,
                    "message": "Upstream server error redacted by lease-proxy"
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": {
                    "code": -32000,
                    "message": "Redacted"
                }
            }),
        ]
    };

    if let Some(rem) = rem_bytes {
        for cand in &candidates {
            let sz = sim_measure_wire_frame_bytes(cand);
            if sz <= rem {
                return sz;
            }
        }
    }
    sim_measure_wire_frame_bytes(candidates.last().expect("non-empty error candidates"))
}

fn drift_axis_name(axis: DriftAxis) -> &'static str {
    match axis {
        DriftAxis::Data => "data",
        DriftAxis::Tool => "tool",
        DriftAxis::Scope => "scope",
        DriftAxis::Time => "time",
    }
}

struct SimulatedPostCall<'a> {
    tool_name: &'a str,
    eval_referenced_entity: Option<&'a str>,
    records_delivered: usize,
    bytes_delivered: usize,
    upstream_failed: bool,
    now: Timestamp,
}

fn apply_simulated_post_call(
    lease_chain: &mut LeaseChain,
    active_taints: &mut BTreeSet<String>,
    call: SimulatedPostCall<'_>,
) {
    let tool_name = call.tool_name;
    let mut delta = AttenuationDelta::default();
    let mut should_attenuate = false;

    if lease_chain.active().bounds.remaining_global_calls.is_some()
        || lease_chain
            .active()
            .bounds
            .remaining_tool_calls
            .contains_key(tool_name)
    {
        delta.decrement_tool_call = Some(tool_name.to_string());
        should_attenuate = true;
    }

    if lease_chain
        .active()
        .bounds
        .remaining_cumulative_records
        .is_some()
        && call.records_delivered > 0
        && !call.upstream_failed
    {
        delta.debit_records = call.records_delivered;
        should_attenuate = true;
    }

    if lease_chain
        .active()
        .bounds
        .remaining_cumulative_bytes
        .is_some()
        && call.bytes_delivered > 0
    {
        delta.debit_bytes = call.bytes_delivered;
        should_attenuate = true;
    }

    if !call.upstream_failed {
        if lease_chain.active().bounds.scope.lock_entity_on_first_read {
            if let Some(ent) = call.eval_referenced_entity {
                let currently_wide = lease_chain
                    .active()
                    .bounds
                    .scope
                    .allowed_entities
                    .as_ref()
                    .is_none_or(|s| s.len() > 1);
                if currently_wide {
                    delta.allowed_entities = Some(BTreeSet::from([ent.to_string()]));
                    should_attenuate = true;
                }
            }
        }

        let post_call_opt = lease_chain
            .active()
            .bounds
            .tools
            .tool_rules
            .get(tool_name)
            .and_then(|r| r.post_call.clone());
        if let Some(post) = post_call_opt {
            for label in &post.add_taint_labels {
                active_taints.insert(label.clone());
            }
            if !post.revoke_tools.is_empty() {
                delta.revoke_tools = post.revoke_tools;
                should_attenuate = true;
            }
            if let Some(tight) = post.tighten_max_records {
                let cur_max = lease_chain.active().bounds.data.max_records;
                if cur_max.is_none_or(|m| tight < m) {
                    delta.max_records = Some(tight);
                    should_attenuate = true;
                }
            }
        }
    }

    if should_attenuate {
        let _ = lease_chain.attenuate(delta, format!("policy_diff_sim:{tool_name}"), call.now);
    }
}

fn apply_simulated_resource_read_debit(
    lease_chain: &mut LeaseChain,
    records_delivered: usize,
    bytes_delivered: usize,
    upstream_failed: bool,
    now: Timestamp,
) {
    let mut delta = AttenuationDelta::default();
    let mut should_attenuate = false;

    if lease_chain
        .active()
        .bounds
        .remaining_cumulative_records
        .is_some()
        && records_delivered > 0
        && !upstream_failed
    {
        delta.debit_records = records_delivered;
        should_attenuate = true;
    }

    if lease_chain
        .active()
        .bounds
        .remaining_cumulative_bytes
        .is_some()
        && bytes_delivered > 0
    {
        delta.debit_bytes = bytes_delivered;
        should_attenuate = true;
    }

    if should_attenuate {
        let _ = lease_chain.attenuate(delta, "policy_diff_sim:resources/read".to_string(), now);
    }
}

/// Offline-evaluate a candidate [`PolicySpec`] against a recorded [`ObservationTrace`], simulating
/// exact 4-axis enforcement, FSM transitions, taint propagation, monotonic lease attenuation, and
/// wire-level response pruning.
pub fn diff_policy_against_trace(
    policy: &PolicySpec,
    trace: &ObservationTrace,
) -> PolicyDiffReport {
    let start_ts = policy
        .time
        .reference_time
        .or_else(|| Timestamp::from_str(&trace.started_at).ok())
        .unwrap_or_else(Timestamp::now);

    let mut lease_chain = LeaseChain::new(policy, "policy_diff_trace".to_string(), start_ts);
    let mut current_fsm_state = policy.tools.initial_state.clone();
    let mut active_taints: BTreeSet<String> = BTreeSet::new();
    let mut observed_entities: BTreeSet<String> = BTreeSet::new();
    let mut last_ts = start_ts;

    let mut would_allow = 0usize;
    let mut would_block = 0usize;
    let mut calls_with_pruning = 0usize;
    let mut total_fields_stripped = 0usize;
    let mut total_records_trimmed = 0usize;
    let mut total_pii_redactions = 0usize;
    let mut outcomes = Vec::with_capacity(trace.calls.len());

    for call in &trace.calls {
        let eval_now = match policy.time.reference_time {
            Some(ts) => ts.max(last_ts),
            None => Timestamp::from_str(&call.timestamp)
                .ok()
                .unwrap_or(last_ts)
                .max(last_ts),
        };
        last_ts = eval_now;

        if !lease_chain
            .active()
            .bounds
            .tools
            .allowed_mcp_methods
            .contains("tools/call")
        {
            would_block += 1;
            outcomes.push(PolicyDiffCallOutcome {
                seq: call.seq,
                tool_name: call.tool_name.clone(),
                would_allow: false,
                drift_axes: vec!["tool".to_string()],
                violation_codes: vec!["mcp_method_blocked".to_string()],
                fields_that_would_strip: 0,
                records_that_would_trim: 0,
                pii_that_would_redact: 0,
            });
            continue;
        }

        let ctx = EvaluationContext {
            current_fsm_state: current_fsm_state.clone(),
            active_taints: active_taints.clone(),
            observed_entities: observed_entities.clone(),
            now: eval_now,
        };
        let eval = evaluate_tool_call(lease_chain.active(), &call.tool_name, &call.arguments, &ctx);

        let drift_axes: Vec<String> = eval
            .drift_axes
            .iter()
            .map(|a| drift_axis_name(*a).to_string())
            .collect();
        let violation_codes: Vec<String> = eval.violations.iter().map(|v| v.code.clone()).collect();

        if !eval.allowed {
            would_block += 1;
            outcomes.push(PolicyDiffCallOutcome {
                seq: call.seq,
                tool_name: call.tool_name.clone(),
                would_allow: false,
                drift_axes,
                violation_codes,
                fields_that_would_strip: 0,
                records_that_would_trim: 0,
                pii_that_would_redact: 0,
            });
            continue;
        }

        would_allow += 1;
        let sim_id = json!(call.seq);
        let pre_rem_bytes = lease_chain.active().bounds.remaining_cumulative_bytes;
        let mut fields_stripped = 0usize;
        let mut records_trimmed = 0usize;
        let mut pii_redacted = 0usize;
        let mut delivered_records = 0usize;
        let delivered_bytes: usize;

        if call.response_is_error {
            // ProxySession replaces upstream errors with a fixed redacted JSON-RPC envelope rather
            // than forwarding raw upstream error bytes.
            let is_tool_error = call.response_result.is_some();
            delivered_bytes =
                sim_redacted_error_envelope_bytes(&sim_id, is_tool_error, pre_rem_bytes);
        } else {
            if let Some(res_val) = &call.response_result {
                let mut cloned = res_val.clone();
                let adjusted_bounds =
                    sim_adjust_bounds_for_envelope(&lease_chain.active().bounds, &sim_id);
                let pr = prune_mcp_tool_result_with_observed(
                    &call.tool_name,
                    &mut cloned,
                    &adjusted_bounds,
                    eval_now,
                    Some(&observed_entities),
                );
                fields_stripped = pr.fields_stripped.len();
                records_trimmed = pr.records_before.saturating_sub(pr.records_after);
                pii_redacted = pr.pii_redactions;
                delivered_records = pr.logical_records_delivered;

                let wire_envelope = json!({
                    "jsonrpc": "2.0",
                    "id": sim_id,
                    "result": cloned
                });
                let full_wire_bytes = sim_measure_wire_frame_bytes(&wire_envelope);
                delivered_bytes = full_wire_bytes.max(pr.delivered_bytes).max(1);

                if pr.modified() {
                    calls_with_pruning += 1;
                }
                total_fields_stripped = total_fields_stripped.saturating_add(fields_stripped);
                total_records_trimmed = total_records_trimmed.saturating_add(records_trimmed);
                total_pii_redactions = total_pii_redactions.saturating_add(pii_redacted);

                for ent in pr.observed_entities_post_prune {
                    observed_entities.insert(ent);
                }
            } else {
                delivered_bytes = call.response_bytes;
            }
            if let Some(ent) = &eval.referenced_entity {
                observed_entities.insert(ent.clone());
            }
            current_fsm_state = eval.next_fsm_state.clone();
        }

        apply_simulated_post_call(
            &mut lease_chain,
            &mut active_taints,
            SimulatedPostCall {
                tool_name: &call.tool_name,
                eval_referenced_entity: eval.referenced_entity.as_deref(),
                records_delivered: delivered_records,
                bytes_delivered: delivered_bytes,
                upstream_failed: call.response_is_error,
                now: eval_now,
            },
        );

        outcomes.push(PolicyDiffCallOutcome {
            seq: call.seq,
            tool_name: call.tool_name.clone(),
            would_allow: true,
            drift_axes,
            violation_codes,
            fields_that_would_strip: fields_stripped,
            records_that_would_trim: records_trimmed,
            pii_that_would_redact: pii_redacted,
        });
    }

    PolicyDiffReport {
        policy_id: policy.policy_id.clone(),
        total_calls: outcomes.len(),
        would_allow,
        would_block,
        calls_with_pruning,
        total_fields_stripped,
        total_records_trimmed,
        total_pii_redactions,
        outcomes,
    }
}

/// Offline-evaluate a candidate [`PolicySpec`] against an existing signed [`ComplianceReceipt`],
/// replaying every recorded `tools/call` and `resources/read` event under the candidate policy's
/// rules, MCP method gates, resource prefix checks, FSM, taints, budgets, and estimated pruning impact.
pub fn diff_policy_against_receipt(
    policy: &PolicySpec,
    receipt: &ComplianceReceipt,
) -> PolicyDiffReport {
    let start_ts = policy.time.reference_time.unwrap_or(receipt.started_at);
    let mut lease_chain = LeaseChain::new(
        policy,
        format!("policy_diff_{}", receipt.trajectory_id),
        start_ts,
    );
    let mut current_fsm_state = policy.tools.initial_state.clone();
    let mut active_taints: BTreeSet<String> = BTreeSet::new();
    let mut observed_entities: BTreeSet<String> = BTreeSet::new();
    let mut last_ts = start_ts;

    let mut would_allow = 0usize;
    let mut would_block = 0usize;
    let mut calls_with_pruning = 0usize;
    let mut total_fields_stripped = 0usize;
    let mut total_records_trimmed = 0usize;
    let mut total_pii_redactions = 0usize;
    let mut outcomes = Vec::new();

    for ev in &receipt.events {
        if ev.event_type != "tools/call" && ev.event_type != "resources/read" {
            continue;
        }

        let eval_now = match policy.time.reference_time {
            Some(ts) => ts.max(last_ts),
            None => ev.eval_timestamp.unwrap_or(ev.timestamp).max(last_ts),
        };
        last_ts = eval_now;

        if ev.event_type == "resources/read" {
            let outcome_name = ev
                .tool_name
                .clone()
                .unwrap_or_else(|| "resources/read".to_string());
            let bounds = &lease_chain.active().bounds;
            let method_allowed = bounds.tools.allow_resources_read
                || bounds.tools.allowed_mcp_methods.contains("resources/read");

            if !method_allowed {
                would_block += 1;
                outcomes.push(PolicyDiffCallOutcome {
                    seq: ev.seq,
                    tool_name: outcome_name,
                    would_allow: false,
                    drift_axes: vec!["tool".to_string()],
                    violation_codes: vec!["mcp_method_blocked".to_string()],
                    fields_that_would_strip: 0,
                    records_that_would_trim: 0,
                    pii_that_would_redact: 0,
                });
                continue;
            }

            let mut axes = BTreeSet::new();
            let mut codes = Vec::new();
            let raw_uri_opt = ev
                .tool_args
                .as_ref()
                .and_then(|m| m.get("uri"))
                .and_then(|v| v.as_str());

            if ev.tool_args.is_none() || raw_uri_opt.is_none() {
                axes.insert(DriftAxis::Tool);
                codes.push("invalid_request_shape".to_string());
            }
            if eval_now > lease_chain.active().expires_at {
                axes.insert(DriftAxis::Time);
                codes.push("lease_expired".to_string());
            }
            if let Some(raw_uri) = raw_uri_opt {
                if let Err(code) = check_normalized_resource_prefix(
                    raw_uri,
                    bounds.scope.allowed_prefixes.as_ref(),
                ) {
                    axes.insert(DriftAxis::Scope);
                    codes.push(code.to_string());
                }
            }
            if bounds.remaining_cumulative_records == Some(0) {
                axes.insert(DriftAxis::Data);
                codes.push("cumulative_record_budget_exhausted".to_string());
            }
            if bounds
                .remaining_cumulative_bytes
                .is_some_and(|b| b < MIN_WIRE_FRAME_BYTES)
            {
                axes.insert(DriftAxis::Data);
                codes.push("cumulative_byte_budget_exhausted".to_string());
            }

            if !codes.is_empty() {
                would_block += 1;
                outcomes.push(PolicyDiffCallOutcome {
                    seq: ev.seq,
                    tool_name: outcome_name,
                    would_allow: false,
                    drift_axes: axes
                        .iter()
                        .map(|a| drift_axis_name(*a).to_string())
                        .collect(),
                    violation_codes: codes,
                    fields_that_would_strip: 0,
                    records_that_would_trim: 0,
                    pii_that_would_redact: 0,
                });
                continue;
            }

            would_allow += 1;
            let upstream_failed = ev.upstream_error_redacted || ev.upstream_tool_error;
            let was_previously_blocked = ev.decision == EventDecision::Blocked;
            let mut fields_stripped = 0usize;
            let mut records_trimmed = 0usize;
            let mut pii_redacted = 0usize;
            let mut delivered_records = 0usize;
            // Never debit an old blocked-error frame's wire bytes when a previously blocked event
            // becomes allowed under a looser candidate policy.
            let delivered_bytes = if was_previously_blocked {
                0
            } else {
                ev.wire_bytes_sent
            };

            if !upstream_failed {
                if let Some(pr) = &ev.pruning {
                    let bounds = &lease_chain.active().bounds;
                    let eff_allowed = bounds.effective_allowed_fields("resources/read");
                    let eff_denied = bounds.effective_denied_fields("resources/read");
                    let denied_lower: BTreeSet<String> =
                        eff_denied.iter().map(|f| f.to_ascii_lowercase()).collect();
                    let denied_norm: BTreeSet<String> =
                        eff_denied.iter().map(|f| normalize_arg_key(f)).collect();

                    let field_would_strip = |f: &str| {
                        denied_lower.contains(&f.to_ascii_lowercase())
                            || denied_norm.contains(&normalize_arg_key(f))
                            || eff_allowed.as_ref().is_some_and(|af| !af.contains(f))
                    };

                    let mut seen_stripped: BTreeSet<&str> = BTreeSet::new();
                    for f in pr.fields_kept.iter().chain(pr.fields_stripped.iter()) {
                        if field_would_strip(f) {
                            seen_stripped.insert(f.as_str());
                        }
                    }
                    fields_stripped = seen_stripped.len();

                    let effective_cap = match (
                        bounds.effective_max_records("resources/read"),
                        bounds.remaining_cumulative_records,
                    ) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (Some(a), None) => Some(a),
                        (None, Some(b)) => Some(b),
                        (None, None) => None,
                    };
                    match effective_cap {
                        Some(cap) => {
                            let estimated_after = pr.records_before.min(cap);
                            records_trimmed = pr.records_before.saturating_sub(estimated_after);
                            delivered_records = estimated_after;
                        }
                        None => {
                            records_trimmed = 0;
                            delivered_records = pr.records_before;
                        }
                    }

                    if !bounds.data.pii_classes_blocked.is_empty() {
                        pii_redacted = pr.pii_redactions;
                    }

                    if fields_stripped > 0 || records_trimmed > 0 || pii_redacted > 0 {
                        calls_with_pruning += 1;
                    }
                    total_fields_stripped = total_fields_stripped.saturating_add(fields_stripped);
                    total_records_trimmed = total_records_trimmed.saturating_add(records_trimmed);
                    total_pii_redactions = total_pii_redactions.saturating_add(pii_redacted);

                    for ent in &pr.observed_entities_post_prune {
                        observed_entities.insert(ent.clone());
                    }
                }
            }

            apply_simulated_resource_read_debit(
                &mut lease_chain,
                delivered_records,
                delivered_bytes,
                upstream_failed,
                eval_now,
            );

            outcomes.push(PolicyDiffCallOutcome {
                seq: ev.seq,
                tool_name: outcome_name,
                would_allow: true,
                drift_axes: Vec::new(),
                violation_codes: Vec::new(),
                fields_that_would_strip: fields_stripped,
                records_that_would_trim: records_trimmed,
                pii_that_would_redact: pii_redacted,
            });
            continue;
        }

        let tool_name = ev.tool_name.as_deref().unwrap_or("").to_string();

        if !lease_chain
            .active()
            .bounds
            .tools
            .allowed_mcp_methods
            .contains("tools/call")
        {
            would_block += 1;
            outcomes.push(PolicyDiffCallOutcome {
                seq: ev.seq,
                tool_name,
                would_allow: false,
                drift_axes: vec!["tool".to_string()],
                violation_codes: vec!["mcp_method_blocked".to_string()],
                fields_that_would_strip: 0,
                records_that_would_trim: 0,
                pii_that_would_redact: 0,
            });
            continue;
        }

        let Some(args) = ev.tool_args.as_ref() else {
            would_block += 1;
            outcomes.push(PolicyDiffCallOutcome {
                seq: ev.seq,
                tool_name,
                would_allow: false,
                drift_axes: if ev.drift_axes.is_empty() {
                    vec!["tool".to_string()]
                } else {
                    ev.drift_axes
                        .iter()
                        .map(|a| drift_axis_name(*a).to_string())
                        .collect()
                },
                violation_codes: if ev.violations.is_empty() {
                    vec!["invalid_request_shape".to_string()]
                } else {
                    ev.violations.iter().map(|v| v.code.clone()).collect()
                },
                fields_that_would_strip: 0,
                records_that_would_trim: 0,
                pii_that_would_redact: 0,
            });
            continue;
        };

        let ctx = EvaluationContext {
            current_fsm_state: current_fsm_state.clone(),
            active_taints: active_taints.clone(),
            observed_entities: observed_entities.clone(),
            now: eval_now,
        };
        let eval = evaluate_tool_call(lease_chain.active(), &tool_name, args, &ctx);

        let drift_axes: Vec<String> = eval
            .drift_axes
            .iter()
            .map(|a| drift_axis_name(*a).to_string())
            .collect();
        let violation_codes: Vec<String> = eval.violations.iter().map(|v| v.code.clone()).collect();

        if !eval.allowed {
            would_block += 1;
            outcomes.push(PolicyDiffCallOutcome {
                seq: ev.seq,
                tool_name,
                would_allow: false,
                drift_axes,
                violation_codes,
                fields_that_would_strip: 0,
                records_that_would_trim: 0,
                pii_that_would_redact: 0,
            });
            continue;
        }

        would_allow += 1;
        let upstream_failed = ev.upstream_error_redacted || ev.upstream_tool_error;
        let was_previously_blocked = ev.decision == EventDecision::Blocked;
        let mut fields_stripped = 0usize;
        let mut records_trimmed = 0usize;
        let mut pii_redacted = 0usize;
        let mut delivered_records = 0usize;
        // Never debit an old blocked-error frame's wire_bytes_sent when a previously blocked call
        // becomes allowed under a looser candidate policy.
        let delivered_bytes = if was_previously_blocked {
            0
        } else {
            ev.wire_bytes_sent
        };

        if !upstream_failed {
            if let Some(pr) = &ev.pruning {
                let bounds = &lease_chain.active().bounds;
                let eff_allowed = bounds.effective_allowed_fields(&tool_name);
                let eff_denied = bounds.effective_denied_fields(&tool_name);
                let denied_lower: BTreeSet<String> =
                    eff_denied.iter().map(|f| f.to_ascii_lowercase()).collect();
                let denied_norm: BTreeSet<String> =
                    eff_denied.iter().map(|f| normalize_arg_key(f)).collect();

                let field_would_strip = |f: &str| {
                    denied_lower.contains(&f.to_ascii_lowercase())
                        || denied_norm.contains(&normalize_arg_key(f))
                        || eff_allowed.as_ref().is_some_and(|af| !af.contains(f))
                };

                let mut seen_stripped: BTreeSet<&str> = BTreeSet::new();
                for f in pr.fields_kept.iter().chain(pr.fields_stripped.iter()) {
                    if field_would_strip(f) {
                        seen_stripped.insert(f.as_str());
                    }
                }
                fields_stripped = seen_stripped.len();

                let effective_cap = match (
                    bounds.effective_max_records(&tool_name),
                    bounds.remaining_cumulative_records,
                ) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };
                match effective_cap {
                    Some(cap) => {
                        let estimated_after = pr.records_before.min(cap);
                        records_trimmed = pr.records_before.saturating_sub(estimated_after);
                        delivered_records = estimated_after;
                    }
                    None => {
                        records_trimmed = 0;
                        delivered_records = pr.records_before;
                    }
                }

                if !bounds.data.pii_classes_blocked.is_empty() {
                    pii_redacted = pr.pii_redactions;
                }

                if fields_stripped > 0 || records_trimmed > 0 || pii_redacted > 0 {
                    calls_with_pruning += 1;
                }
                total_fields_stripped = total_fields_stripped.saturating_add(fields_stripped);
                total_records_trimmed = total_records_trimmed.saturating_add(records_trimmed);
                total_pii_redactions = total_pii_redactions.saturating_add(pii_redacted);

                for ent in &pr.observed_entities_post_prune {
                    observed_entities.insert(ent.clone());
                }
            }
            if let Some(ent) = &eval.referenced_entity {
                observed_entities.insert(ent.clone());
            }
            current_fsm_state = eval.next_fsm_state.clone();
        }

        apply_simulated_post_call(
            &mut lease_chain,
            &mut active_taints,
            SimulatedPostCall {
                tool_name: &tool_name,
                eval_referenced_entity: eval.referenced_entity.as_deref(),
                records_delivered: delivered_records,
                bytes_delivered: delivered_bytes,
                upstream_failed,
                now: eval_now,
            },
        );

        outcomes.push(PolicyDiffCallOutcome {
            seq: ev.seq,
            tool_name,
            would_allow: true,
            drift_axes,
            violation_codes,
            fields_that_would_strip: fields_stripped,
            records_that_would_trim: records_trimmed,
            pii_that_would_redact: pii_redacted,
        });
    }

    PolicyDiffReport {
        policy_id: policy.policy_id.clone(),
        total_calls: outcomes.len(),
        would_allow,
        would_block,
        calls_with_pruning,
        total_fields_stripped,
        total_records_trimmed,
        total_pii_redactions,
        outcomes,
    }
}

/// Render a [`PolicyDiffReport`] as a concise, human-readable ASCII summary table.
pub fn render_policy_diff(report: &PolicyDiffReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "=== Policy Diff Report: {} ===",
        sanitize_terminal_text(&report.policy_id)
    );
    let _ = writeln!(
        out,
        "Summary: total_calls={} would_allow={} would_block={} calls_with_pruning={}",
        report.total_calls, report.would_allow, report.would_block, report.calls_with_pruning
    );
    let _ = writeln!(
        out,
        "Pruning: fields_stripped={} records_trimmed={} pii_redactions={}",
        report.total_fields_stripped, report.total_records_trimmed, report.total_pii_redactions
    );
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "{:<4} | {:<24} | {:<7} | {:<14} | {:<30} | {:>14}",
        "Seq", "Tool", "Verdict", "Drift Axes", "Violation Codes", "Strip/Trim/PII"
    );
    let _ = writeln!(
        out,
        "{:-<4}-+-{:-<24}-+-{:-<7}-+-{:-<14}-+-{:-<30}-+-{:-<14}",
        "", "", "", "", "", ""
    );

    if report.outcomes.is_empty() {
        let _ = writeln!(out, "(no tool calls observed)");
    } else {
        for o in &report.outcomes {
            let verdict = if o.would_allow { "ALLOW" } else { "BLOCK" };
            let axes = if o.drift_axes.is_empty() {
                "-".to_string()
            } else {
                sanitize_terminal_text(&o.drift_axes.join(","))
            };
            let codes = if o.violation_codes.is_empty() {
                "-".to_string()
            } else {
                sanitize_terminal_text(&o.violation_codes.join(","))
            };
            let prune_col = format!(
                "{}/{}/{}",
                o.fields_that_would_strip, o.records_that_would_trim, o.pii_that_would_redact
            );
            let _ = writeln!(
                out,
                "{:<4} | {:<24} | {:<7} | {:<14} | {:<30} | {:>14}",
                o.seq,
                sanitize_terminal_text(&o.tool_name),
                verdict,
                axes,
                codes,
                prune_col
            );
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mock_server::run_mock_server;
    use crate::proxy::{ProxyConfig, ProxySession};
    use std::collections::VecDeque;
    use std::sync::mpsc;
    use std::thread;

    struct ScriptedClient {
        incoming: VecDeque<Value>,
        written: Vec<Value>,
    }

    impl ScriptedClient {
        fn new(msgs: Vec<Value>) -> Self {
            Self {
                incoming: msgs.into(),
                written: Vec::new(),
            }
        }
    }

    impl JsonRpcTransport for ScriptedClient {
        fn read_message(&mut self) -> io::Result<Option<Value>> {
            Ok(self.incoming.pop_front())
        }

        fn write_message(&mut self, msg: &Value) -> io::Result<()> {
            self.written.push(msg.clone());
            Ok(())
        }
    }

    struct ChannelTransport {
        rx: mpsc::Receiver<Value>,
        tx: mpsc::Sender<Value>,
    }

    impl JsonRpcTransport for ChannelTransport {
        fn read_message(&mut self) -> io::Result<Option<Value>> {
            Ok(self.rx.recv().ok())
        }

        fn write_message(&mut self, msg: &Value) -> io::Result<()> {
            self.tx
                .send(msg.clone())
                .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "channel closed"))
        }
    }

    fn spawn_mock_server_transport() -> (ChannelTransport, thread::JoinHandle<()>) {
        let (c2s_tx, c2s_rx) = mpsc::channel();
        let (s2c_tx, s2c_rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let mut srv = ChannelTransport {
                rx: c2s_rx,
                tx: s2c_tx,
            };
            let _ = run_mock_server(&mut srv);
        });
        (
            ChannelTransport {
                rx: s2c_rx,
                tx: c2s_tx,
            },
            handle,
        )
    }

    #[test]
    fn infer_arg_bindings_handles_snake_camel_and_filters_control_bidi() {
        let schema = json!({
            "type": "object",
            "properties": {
                "sqlQuery": { "type": "string" },
                "accountId": { "type": "string" },
                "workspaceId": { "type": "string" },
                "filePath": { "type": "string" },
                "pageSize": { "type": "integer" },
                "lookbackDays": { "type": "integer" },
                "fromDate": { "type": "string" },
                "toDate": { "type": "string" },
                "projection": { "type": "array" },
                "bad\u{202E}key": { "type": "string" },
                "ctrl\nkey": { "type": "string" }
            },
            "required": ["sqlQuery", "accountId", "bad\u{202E}req", "ctrl\treq"]
        });

        let (bindings, allowed, required) = infer_arg_bindings_from_schema(Some(&schema));
        assert_eq!(bindings.sql_arg.as_deref(), Some("sqlQuery"));
        assert_eq!(bindings.entity_arg.as_deref(), Some("accountId"));
        assert_eq!(bindings.tenant_arg.as_deref(), Some("workspaceId"));
        assert_eq!(bindings.resource_arg.as_deref(), Some("filePath"));
        assert_eq!(bindings.limit_arg.as_deref(), Some("pageSize"));
        assert_eq!(bindings.window_days_arg.as_deref(), Some("lookbackDays"));
        assert_eq!(bindings.start_date_arg.as_deref(), Some("fromDate"));
        assert_eq!(bindings.end_date_arg.as_deref(), Some("toDate"));
        assert_eq!(bindings.fields_arg.as_deref(), Some("projection"));

        assert_eq!(allowed.len(), 9);
        assert!(!allowed
            .iter()
            .any(|k| k.contains('\u{202E}') || k.contains('\n')));
        assert_eq!(
            required,
            BTreeSet::from(["sqlQuery".to_string(), "accountId".to_string()])
        );
    }

    #[test]
    fn observe_session_synthesizes_valid_fail_closed_policy_and_diffs_trace() {
        let (mut server, handle) = spawn_mock_server_transport();
        let mut client = ScriptedClient::new(vec![
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "test", "version": "1.0" } }
            }),
            json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized"
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {}
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "get_account",
                    "arguments": { "account_id": "acct_acme", "tenant_id": "tenant_acme" }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "query_sql",
                    "arguments": { "sql": "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' LIMIT 10" }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "export_report",
                    "arguments": { "account_id": "acct_acme", "destination": "billing_audit_log", "summary": "Q4 ok" }
                }
            }),
        ]);

        let trace = observe_stdio_session(&mut client, &mut server).expect("observe session");
        drop(server);
        let _ = handle.join();

        assert_eq!(trace.mode, OBSERVE_MODE_LABEL);
        assert!(trace.discovered_tools.len() >= 7);
        assert_eq!(trace.calls.len(), 3);

        // Verify transparent passthrough: get_account response still carries raw unpruned SSN on wire!
        let acct_wire = &client.written[2];
        assert!(acct_wire.to_string().contains("123-45-6789"));

        // Verify inferred SQL tables and PII detection
        assert!(trace.calls[0].pii_classes_detected.contains(&PiiClass::Ssn));
        assert!(trace.calls[0]
            .pii_classes_detected
            .contains(&PiiClass::Email));
        assert!(trace.calls[0]
            .pii_classes_detected
            .contains(&PiiClass::AuthToken));
        assert!(trace.calls[1].inferred_sql_tables.contains("invoices"));

        // Synthesize draft policy and validate it parses + passes PolicySpec::validate()
        let draft_toml = synthesize_draft_policy(&trace);
        assert!(draft_toml.contains("# OBSERVED DRAFT — REVIEW BEFORE PRODUCTION"));
        assert!(draft_toml.contains("REPLACE_WITH_TENANT_ID"));
        assert!(draft_toml.contains("REPLACE_WITH_ENTITY_ID"));
        assert!(draft_toml.contains("/REPLACE_WITH_ALLOWED_PREFIX/"));
        // Raw observed production PII / customer IDs MUST NEVER be leaked into draft policy
        assert!(!draft_toml.contains("123-45-6789"));
        assert!(!draft_toml.contains("cfo@acme.example"));
        assert!(!draft_toml.contains("sk-acme_live_"));
        assert!(!draft_toml.contains("acct_acme"));
        assert!(!draft_toml.contains("tenant_acme"));

        let parsed = PolicySpec::from_toml_str(&draft_toml)
            .expect("synthesized draft policy must parse and pass PolicySpec::validate()");

        // Dangerous/mutating tools MUST NOT be in allowed_tools
        assert!(!parsed.tools.allowed_tools.contains("export_report"));
        assert!(!parsed
            .tools
            .allowed_tools
            .contains("admin_dump_all_tenants"));
        assert!(parsed.tools.allowed_tools.contains("get_account"));
        assert!(parsed.tools.allowed_tools.contains("query_sql"));

        // PII-bearing fields must be in denied_fields and excluded from allowed_fields
        assert!(parsed.data.denied_fields.contains("ssn_owner"));
        assert!(parsed.data.denied_fields.contains("owner_email"));
        assert!(parsed.data.denied_fields.contains("api_secret_token"));
        let acct_allowed = parsed
            .tools
            .tool_rules
            .get("get_account")
            .and_then(|r| r.allowed_fields.as_ref())
            .expect("get_account allowed_fields");
        assert!(!acct_allowed.contains("ssn_owner"));
        assert!(!acct_allowed.contains("owner_email"));
        assert!(!acct_allowed.contains("api_secret_token"));
        assert!(acct_allowed.contains("company_name"));

        // Observed read-only FSM transitions were emitted
        assert!(!parsed.tools.transitions.is_empty());
        assert_eq!(parsed.tools.transitions[0].from, "init");
        assert_eq!(parsed.tools.transitions[0].tool, "get_account");

        // Now diff the observed trace against a real configured policy
        let mut live_policy = parsed.clone();
        live_policy.scope.allowed_tenants = Some(BTreeSet::from(["tenant_acme".to_string()]));
        live_policy.scope.allowed_entities = Some(BTreeSet::from(["acct_acme".to_string()]));
        live_policy.scope.allowed_prefixes =
            Some(BTreeSet::from(["/workspace/acme/billing/".to_string()]));
        live_policy.time.reference_time = Some("2026-11-20T00:00:00Z".parse().unwrap());
        if let Some(r) = live_policy.tools.tool_rules.get_mut("get_account") {
            r.ignore_created_at_horizon = true;
        }
        live_policy.validate().unwrap();

        let diff = diff_policy_against_trace(&live_policy, &trace);
        assert_eq!(diff.total_calls, 3);
        assert_eq!(diff.would_allow, 1); // get_account allowed (query_sql lacks date filter, export_report not in allowed_tools)
        assert_eq!(diff.would_block, 2);
        assert!(diff.outcomes[0].would_allow);
        assert!(diff.outcomes[0].fields_that_would_strip > 0);
        assert!(!diff.outcomes[2].would_allow);
        assert!(diff.outcomes[2]
            .violation_codes
            .iter()
            .any(|c| c == "tool_not_in_lease"));

        let rendered = render_policy_diff(&diff);
        assert!(rendered.contains("observed_draft_v1"));
        assert!(rendered.contains("get_account"));
        assert!(rendered.contains("export_report"));
        assert!(rendered.contains("BLOCK"));
        assert!(rendered.contains("ALLOW"));
    }

    #[test]
    fn synthesize_draft_policy_uses_placeholder_when_all_tools_dangerous() {
        let trace = ObservationTrace {
            schema_version: "1".into(),
            mode: OBSERVE_MODE_LABEL.into(),
            notice: OBSERVE_NOTICE.into(),
            started_at: "2026-11-20T00:00:00Z".into(),
            finished_at: "2026-11-20T00:01:00Z".into(),
            trace_truncated: false,
            discovered_tools: vec![
                DiscoveredToolSchema {
                    name: "delete_customer".into(),
                    description: None,
                    input_schema: Some(json!({
                        "type": "object",
                        "properties": { "customer_id": { "type": "string" } },
                        "required": ["customer_id"]
                    })),
                },
                DiscoveredToolSchema {
                    name: "refund_charge".into(),
                    description: None,
                    input_schema: None,
                },
                DiscoveredToolSchema {
                    name: "run_shell".into(),
                    description: None,
                    input_schema: None,
                },
            ],
            calls: Vec::new(),
        };

        let toml_str = synthesize_draft_policy(&trace);
        let parsed = PolicySpec::from_toml_str(&toml_str)
            .expect("all-dangerous draft policy must still pass validate() via placeholder");
        assert_eq!(
            parsed.tools.allowed_tools,
            BTreeSet::from(["REPLACE_WITH_ALLOWED_TOOL".to_string()])
        );
        assert!(toml_str.contains("delete_customer"));
        assert!(toml_str.contains("refund_charge"));
        assert!(toml_str.contains("run_shell"));
    }

    #[test]
    fn diff_policy_against_receipt_replays_live_session_receipt() {
        let policy_toml = r#"
version = "1"
policy_id = "receipt_diff_base"

[data]
denied_fields = ["ssn_owner", "api_secret_token"]
pii_classes_blocked = ["ssn", "email", "auth_token"]
max_records = 10
max_cumulative_records = 20
max_cumulative_bytes = 65536
response_mode = "fail_closed_text"

[scope]
allowed_tenants = ["tenant_acme"]
allowed_entities = ["acct_acme"]
closed_world_entities = true
require_explicit_scope_args = true

[time]
max_lookback_days = 30
reference_time = "2026-11-20T00:00:00Z"
lease_ttl_secs = 300

[tools]
allowed_tools = ["get_account", "export_report"]
max_calls = 10
initial_state = "init"
writes_require_untainted = true

[tools.tool_rules.get_account]
kind = "read"
allowed_fields = ["account_id", "company_name", "billing_status", "plan_tier"]
ignore_created_at_horizon = true
allowed_args = ["account_id", "tenant_id"]
required_args = ["account_id"]

[tools.tool_rules.get_account.arg_bindings]
entity_arg = "account_id"
tenant_arg = "tenant_id"

[tools.tool_rules.export_report]
kind = "export"
allowed_fields = ["id", "account_id", "destination", "status"]
allowed_args = ["account_id", "destination", "summary"]
required_args = ["account_id", "destination", "summary"]

[tools.tool_rules.export_report.arg_bindings]
entity_arg = "account_id"
"#;
        let base_policy = PolicySpec::from_toml_str(policy_toml).unwrap();
        let (mut server, handle) = spawn_mock_server_transport();
        let mut client = ScriptedClient::new(vec![
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "test", "version": "1.0" } }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "get_account",
                    "arguments": { "account_id": "acct_acme", "tenant_id": "tenant_acme" }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "export_report",
                    "arguments": { "account_id": "acct_acme", "destination": "billing_audit_log", "summary": "ok" }
                }
            }),
        ]);

        let mut session = ProxySession::new(&base_policy, ProxyConfig::default()).unwrap();
        let receipt = session.run_loop(&mut client, &mut server).unwrap();
        drop(server);
        let _ = handle.join();

        assert_eq!(receipt.summary.allowed_calls, 2);

        // Candidate stricter policy removes export_report and narrows get_account fields
        let mut stricter = base_policy.clone();
        stricter.policy_id = "receipt_diff_stricter".to_string();
        stricter.tools.allowed_tools.remove("export_report");
        stricter
            .tools
            .tool_rules
            .get_mut("get_account")
            .unwrap()
            .allowed_fields = Some(BTreeSet::from([
            "account_id".to_string(),
            "company_name".to_string(),
        ]));
        stricter.validate().unwrap();

        let report = diff_policy_against_receipt(&stricter, &receipt);
        assert_eq!(report.policy_id, "receipt_diff_stricter");
        assert_eq!(report.total_calls, 2);
        assert_eq!(report.would_allow, 1);
        assert_eq!(report.would_block, 1);
        assert!(report.outcomes[0].would_allow);
        assert!(report.outcomes[0].fields_that_would_strip >= 2);
        assert!(!report.outcomes[1].would_allow);
        assert!(report.outcomes[1]
            .violation_codes
            .contains(&"tool_not_in_lease".to_string()));
    }

    #[cfg(unix)]
    #[test]
    fn write_file_no_symlink_refuses_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real.txt");
        let link = dir.path().join("link.txt");
        fs::write(&real, b"original").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let err = write_file_no_symlink(&link, b"overwritten").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(fs::read_to_string(&real).unwrap(), "original");

        // observe_stdio_command also rejects symlink outputs before spawning
        let err_cmd = observe_stdio_command(
            &["/bin/true".to_string()],
            DEFAULT_MAX_FRAME_BYTES,
            Some(&link),
            None,
        )
        .unwrap_err();
        assert_eq!(err_cmd.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(fs::read_to_string(&real).unwrap(), "original");
    }

    #[test]
    fn extract_sql_tables_handles_ctes_joins_subqueries_and_blocks_system_catalogs_in_draft() {
        let mut tables = BTreeSet::new();
        extract_sql_tables_from_str(
            "WITH recent AS (SELECT id, account_id FROM invoices) \
             SELECT r.id FROM recent r JOIN accounts a ON r.account_id = a.id \
             WHERE EXISTS (SELECT 1 FROM payments p WHERE p.invoice_id = r.id)",
            &mut tables,
        );
        assert!(tables.contains("invoices"));
        assert!(tables.contains("accounts"));
        assert!(tables.contains("payments"));
        assert!(!tables.contains("recent")); // CTE alias excluded

        let mut sys_tables = BTreeSet::new();
        extract_sql_tables_from_str("SELECT usename FROM pg_shadow", &mut sys_tables);
        assert!(sys_tables.contains("pg_shadow"));

        // Draft synthesis MUST include safe observed tables and EXCLUDE pg_shadow
        let trace = ObservationTrace {
            schema_version: "1".into(),
            mode: OBSERVE_MODE_LABEL.into(),
            notice: OBSERVE_NOTICE.into(),
            started_at: "2026-11-20T00:00:00Z".into(),
            finished_at: "2026-11-20T00:01:00Z".into(),
            trace_truncated: false,
            discovered_tools: vec![DiscoveredToolSchema {
                name: "query_sql".into(),
                description: None,
                input_schema: Some(json!({
                    "type": "object",
                    "properties": { "sql": { "type": "string" } },
                    "required": ["sql"]
                })),
            }],
            calls: vec![ObservedCall {
                seq: 1,
                timestamp: "2026-11-20T00:00:01Z".into(),
                tool_name: "query_sql".into(),
                arguments: Map::new(),
                response_result: None,
                response_is_error: false,
                response_bytes: 256,
                inferred_record_count: 1,
                inferred_response_fields: BTreeSet::from(["id".to_string()]),
                inferred_sql_tables: BTreeSet::from([
                    "invoices".to_string(),
                    "pg_shadow".to_string(),
                ]),
                pii_classes_detected: BTreeSet::new(),
            }],
        };

        let toml = synthesize_draft_policy(&trace);
        let parsed = PolicySpec::from_toml_str(&toml).unwrap();
        let allowed_tables = parsed.data.allowed_tables.unwrap();
        assert!(allowed_tables.contains("invoices"));
        assert!(!allowed_tables.contains("pg_shadow"));
    }

    #[test]
    fn synthesize_draft_policy_excludes_all_20_dangerous_verbs_and_all_binding_variants() {
        let dangerous_tools = [
            "delete_record",
            "drop_table",
            "write_file",
            "update_account",
            "create_invoice",
            "send_message",
            "export_csv",
            "exec_command",
            "open_shell",
            "run_script",
            "admin_panel",
            "refund_payment",
            "charge_customer",
            "post_webhook",
            "put_object",
            "patch_user",
            "remove_member",
            "modify_role",
            "grant_access",
            "revoke_token",
        ];

        for tool in dangerous_tools {
            assert_ne!(
                classify_observed_tool_kind(tool),
                ToolKind::Read,
                "dangerous tool '{tool}' must not be classified as Read"
            );
        }

        // Verify exact snake/camel variants for org_id -> entity_arg and org_tenant_id -> tenant_arg
        let s1 = json!({
            "type": "object",
            "properties": {
                "statement": { "type": "string" },
                "org_id": { "type": "string" },
                "org_tenant_id": { "type": "string" },
                "resource_uri": { "type": "string" },
                "max_results": { "type": "integer" },
                "since_days": { "type": "integer" },
                "after": { "type": "string" },
                "before": { "type": "string" },
                "columns": { "type": "array" }
            }
        });
        let (b1, _, _) = infer_arg_bindings_from_schema(Some(&s1));
        assert_eq!(b1.sql_arg.as_deref(), Some("statement"));
        assert_eq!(b1.entity_arg.as_deref(), Some("org_id"));
        assert_eq!(b1.tenant_arg.as_deref(), Some("org_tenant_id"));
        assert_eq!(b1.resource_arg.as_deref(), Some("resource_uri"));
        assert_eq!(b1.limit_arg.as_deref(), Some("max_results"));
        assert_eq!(b1.window_days_arg.as_deref(), Some("since_days"));
        assert_eq!(b1.start_date_arg.as_deref(), Some("after"));
        assert_eq!(b1.end_date_arg.as_deref(), Some("before"));
        assert_eq!(b1.fields_arg.as_deref(), Some("columns"));
    }

    #[test]
    fn observe_stdio_command_rejects_empty_command_and_tiny_frame_cap() {
        assert!(observe_stdio_command(&[], DEFAULT_MAX_FRAME_BYTES, None, None).is_err());
        assert!(observe_stdio_command(&["/bin/true".to_string()], 512, None, None).is_err());
    }

    #[test]
    fn observe_enforces_trace_byte_call_tool_and_non_matching_frame_bounds() {
        assert_eq!(MAX_OBSERVED_TOOLS, 2048);
        assert_eq!(MAX_OBSERVED_CALLS, 4096);
        assert_eq!(MAX_OBSERVED_TRACE_BYTES, 32 * 1024 * 1024);
        assert_eq!(MAX_NON_MATCHING_OBSERVE_FRAMES, 64);
        assert!(OBSERVE_NOTICE.contains(OBSERVE_TRACE_PII_WARNING));

        // 1. Exceeding byte budget drops raw response_result while preserving compact metadata
        //    and sets trace_truncated = true; exceeding max_tools / max_calls also truncates.
        let mut client = ScriptedClient::new(vec![
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "get_a", "arguments": {"id": "1"}}}),
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "get_a", "arguments": {"id": "2"}}}),
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "get_a", "arguments": {"id": "3"}}}),
        ]);
        let mut server = ScriptedClient::new(vec![
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "tools": [
                        { "name": "get_a" },
                        { "name": "get_b" },
                        { "name": "get_c_dropped" }
                    ]
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "result": { "structuredContent": { "id": "1", "note": "x".repeat(400) } }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "result": { "structuredContent": { "id": "2", "note": "y".repeat(400) } }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "result": { "structuredContent": { "id": "3", "note": "z".repeat(400) } }
            }),
        ]);

        let trace = observe_stdio_session_with_limits(&mut client, &mut server, 2, 2, 256).unwrap();
        assert!(trace.trace_truncated);
        assert_eq!(trace.discovered_tools.len(), 2);
        assert_eq!(trace.calls.len(), 2);
        assert!(
            trace.calls[0].response_result.is_none(),
            "oversized raw response_result must be dropped once byte cap is exceeded"
        );
        assert!(trace.calls[0].inferred_response_fields.contains("id"));
        assert!(trace.calls[0].inferred_response_fields.contains("note"));
        assert_eq!(trace.calls[0].inferred_record_count, 1);

        // 2. Hostile server flooding > MAX_NON_MATCHING_OBSERVE_FRAMES notifications must fail boundedly
        let mut flood_client = ScriptedClient::new(vec![
            json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}),
        ]);
        let mut flood_msgs = Vec::new();
        for i in 0..=MAX_NON_MATCHING_OBSERVE_FRAMES {
            flood_msgs.push(json!({
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": { "seq": i }
            }));
        }
        let mut flood_server = ScriptedClient::new(flood_msgs);
        let err = observe_stdio_session(&mut flood_client, &mut flood_server).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        assert!(err.to_string().contains("non-matching frames"));
    }

    #[cfg(unix)]
    #[test]
    fn write_file_no_symlink_tightens_preexisting_permissions_to_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("preexisting_trace.json");
        fs::write(&target, b"old").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();

        write_file_no_symlink(&target, b"{\"raw\":\"sensitive\"}").unwrap();
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "pre-existing trace file permissions must be tightened to 0o600"
        );
    }

    #[test]
    fn synthesize_draft_policy_scans_contents_blocks_wildcards_keeps_uncalled_tools_reachable_and_escapes_stubs(
    ) {
        let trace = ObservationTrace {
            schema_version: "1".into(),
            mode: OBSERVE_MODE_LABEL.into(),
            notice: OBSERVE_NOTICE.into(),
            started_at: "2026-11-20T00:00:00Z".into(),
            finished_at: "2026-11-20T00:01:00Z".into(),
            trace_truncated: false,
            discovered_tools: vec![
                DiscoveredToolSchema {
                    name: "read_doc".into(),
                    description: None,
                    input_schema: None,
                },
                DiscoveredToolSchema {
                    name: "list_uncalled_tool".into(),
                    description: None,
                    input_schema: None,
                },
                DiscoveredToolSchema {
                    name: "*".into(),
                    description: None,
                    input_schema: None,
                },
                DiscoveredToolSchema {
                    name: "ALL".into(),
                    description: None,
                    input_schema: None,
                },
                DiscoveredToolSchema {
                    name: "bad\"tool=name".into(),
                    description: None,
                    input_schema: None,
                },
                DiscoveredToolSchema {
                    name: "ns:delete.item".into(),
                    description: None,
                    input_schema: Some(json!({
                        "type": "object",
                        "properties": { "item.id": { "type": "string" } },
                        "required": ["item.id"]
                    })),
                },
            ],
            calls: vec![ObservedCall {
                seq: 1,
                timestamp: "2026-11-20T00:00:01Z".into(),
                tool_name: "read_doc".into(),
                arguments: Map::new(),
                response_result: Some(json!({
                    "contents": [{
                        "uri": "file:///doc.json",
                        "text": "{\"safe_col\":\"ok\",\"hidden_owner\":\"123-45-6789\",\"*\":\"wild\",\"all\":\"wild2\",\"bad\\\"field\":\"x\"}"
                    }]
                })),
                response_is_error: false,
                response_bytes: 200,
                inferred_record_count: 1,
                inferred_response_fields: BTreeSet::from([
                    "safe_col".to_string(),
                    "hidden_owner".to_string(),
                    "*".to_string(),
                    "all".to_string(),
                    "ALL".to_string(),
                    "bad\"field".to_string(),
                ]),
                inferred_sql_tables: BTreeSet::new(),
                pii_classes_detected: BTreeSet::from([PiiClass::Ssn]),
            }],
        };

        let toml = synthesize_draft_policy(&trace);
        let parsed =
            PolicySpec::from_toml_str(&toml).expect("draft policy must parse and validate");

        // contents[*] PII-bearing field `hidden_owner` must be in denied_fields and excluded from allowed_fields
        assert!(parsed.data.denied_fields.contains("hidden_owner"));
        let allowed_fields = parsed.tools.tool_rules["read_doc"]
            .allowed_fields
            .as_ref()
            .unwrap();
        assert!(allowed_fields.contains("safe_col"));
        assert!(!allowed_fields.contains("hidden_owner"));
        assert!(!allowed_fields.contains("*"));
        assert!(!allowed_fields.contains("all"));
        assert!(!allowed_fields.contains("ALL"));
        assert!(!allowed_fields.contains("bad\"field"));

        // Hostile tool names rejected
        assert!(!parsed.tools.allowed_tools.contains("*"));
        assert!(!parsed.tools.allowed_tools.contains("ALL"));
        assert!(!parsed.tools.allowed_tools.contains("bad\"tool=name"));

        // Uncalled discovered read tool must be reachable in the generated FSM
        assert!(parsed.tools.allowed_tools.contains("list_uncalled_tool"));
        assert!(
            parsed
                .tools
                .transitions
                .iter()
                .any(|t| t.tool == "list_uncalled_tool"),
            "uncalled tools/list read tool must have a reachable FSM transition"
        );

        // Dotted/colon excluded mutating tool stub must be properly TOML-quoted
        assert!(toml.contains("# [tools.tool_rules.\"ns:delete.item\"]"));
        assert!(toml.contains("# allowed_args = [\"item.id\"]"));
    }

    #[test]
    fn diff_policy_against_trace_accounts_for_envelope_and_fixed_redacted_error_bytes() {
        let mut policy = PolicySpec::from_toml_str(
            r#"
version = "1"
policy_id = "trace_byte_budget_test"

[data]
max_cumulative_bytes = 500
response_mode = "fail_closed_text"

[scope]
allowed_entities = ["acct_acme"]
closed_world_entities = true
require_explicit_scope_args = true

[time]
reference_time = "2026-11-20T00:00:00Z"
lease_ttl_secs = 300

[tools]
allowed_tools = ["get_account"]
max_calls = 10
initial_state = "init"

[tools.tool_rules.get_account]
kind = "read"
allowed_fields = ["account_id", "company_name"]
ignore_created_at_horizon = true
allowed_args = ["account_id"]
required_args = ["account_id"]

[tools.tool_rules.get_account.arg_bindings]
entity_arg = "account_id"
"#,
        )
        .unwrap();
        policy.validate().unwrap();

        let mut args = Map::new();
        args.insert("account_id".into(), Value::String("acct_acme".into()));

        // Call 1: huge raw upstream error (20 KiB) — ProxySession replaces it with a fixed small
        // redacted error envelope (~100 B), so Call 2 MUST still fit within the 500 B budget!
        let trace = ObservationTrace {
            schema_version: "1".into(),
            mode: OBSERVE_MODE_LABEL.into(),
            notice: OBSERVE_NOTICE.into(),
            started_at: "2026-11-20T00:00:00Z".into(),
            finished_at: "2026-11-20T00:01:00Z".into(),
            trace_truncated: false,
            discovered_tools: Vec::new(),
            calls: vec![
                ObservedCall {
                    seq: 1,
                    timestamp: "2026-11-20T00:00:01Z".into(),
                    tool_name: "get_account".into(),
                    arguments: args.clone(),
                    response_result: None,
                    response_is_error: true,
                    response_bytes: 20_000,
                    inferred_record_count: 0,
                    inferred_response_fields: BTreeSet::new(),
                    inferred_sql_tables: BTreeSet::new(),
                    pii_classes_detected: BTreeSet::new(),
                },
                ObservedCall {
                    seq: 2,
                    timestamp: "2026-11-20T00:00:02Z".into(),
                    tool_name: "get_account".into(),
                    arguments: args,
                    response_result: Some(json!({
                        "structuredContent": {
                            "account_id": "acct_acme",
                            "company_name": "Acme"
                        }
                    })),
                    response_is_error: false,
                    response_bytes: 120,
                    inferred_record_count: 1,
                    inferred_response_fields: BTreeSet::from([
                        "account_id".to_string(),
                        "company_name".to_string(),
                    ]),
                    inferred_sql_tables: BTreeSet::new(),
                    pii_classes_detected: BTreeSet::new(),
                },
            ],
        };

        let report = diff_policy_against_trace(&policy, &trace);
        assert_eq!(report.would_allow, 2);
        assert_eq!(report.would_block, 0);

        // Now verify full wire envelope bytes are debited (not just bare result bytes):
        // With budget = 180 and each full envelope ~110 bytes (result alone ~75 bytes),
        // call 1 succeeds, leaving < MIN_WIRE_FRAME_BYTES (80) so call 2 blocks on byte budget!
        policy.data.max_cumulative_bytes = Some(180);
        let trace_two_ok = ObservationTrace {
            calls: vec![
                ObservedCall {
                    seq: 1,
                    ..trace.calls[1].clone()
                },
                ObservedCall {
                    seq: 2,
                    ..trace.calls[1].clone()
                },
            ],
            ..trace
        };
        let env_report = diff_policy_against_trace(&policy, &trace_two_ok);
        assert_eq!(env_report.would_allow, 1);
        assert_eq!(env_report.would_block, 1);
        assert!(env_report.outcomes[1]
            .violation_codes
            .iter()
            .any(|c| c.contains("byte")));
    }

    #[test]
    fn diff_policy_against_receipt_checks_mcp_methods_resources_read_uncapped_trim_and_blocked_bytes(
    ) {
        let base_toml = r#"
version = "1"
policy_id = "receipt_diff_edge_base"

[data]
denied_fields = ["ssn_owner", "owner_email"]
pii_classes_blocked = ["ssn", "email"]
max_records = 1
max_cumulative_records = 5
max_cumulative_bytes = 65536
response_mode = "fail_closed_text"

[scope]
allowed_tenants = ["tenant_acme"]
allowed_entities = ["acct_acme"]
allowed_prefixes = ["/workspace/acme/billing/"]
closed_world_entities = true
require_explicit_scope_args = true
require_record_scope_keys = false

[time]
max_lookback_days = 30
reference_time = "2026-11-20T00:00:00Z"
lease_ttl_secs = 300

[tools]
allowed_tools = ["list_invoices"]
allowed_mcp_methods = ["initialize", "ping", "tools/list", "tools/call", "resources/read"]
allow_resources_read = true
max_calls = 10
initial_state = "init"

[tools.tool_rules.list_invoices]
kind = "read"
allowed_fields = ["id", "account_id", "invoice_date", "total", "status"]
date_column = "invoice_date"
max_records = 1
max_lookback_days = 30
allowed_args = ["account_id", "window_days", "limit"]
required_args = ["account_id"]

[tools.tool_rules.list_invoices.arg_bindings]
entity_arg = "account_id"
window_days_arg = "window_days"
limit_arg = "limit"
"#;
        let base_policy = PolicySpec::from_toml_str(base_toml).unwrap();
        let (mut server, handle) = spawn_mock_server_transport();
        let mut client = ScriptedClient::new(vec![
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "test", "version": "1.0" } }
            }),
            // Allowed resources/read
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "resources/read",
                "params": { "uri": "file:///workspace/acme/billing/q4_summary.json" }
            }),
            // Blocked tools/call (limit=10 > max_records=1 -> emits large blocked hint frame)
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "list_invoices", "arguments": { "account_id": "acct_acme", "window_days": 30, "limit": 10 } }
            }),
            // Allowed tools/call (trimmed to 1 record out of 2)
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": { "name": "list_invoices", "arguments": { "account_id": "acct_acme", "window_days": 30, "limit": 1 } }
            }),
        ]);
        let mut session = ProxySession::new(&base_policy, ProxyConfig::default()).unwrap();
        let receipt = session.run_loop(&mut client, &mut server).unwrap();
        drop(server);
        let _ = handle.join();

        // 1. Candidate policy removing `tools/call` and `resources/read` must block all 3 events
        let mut no_methods = base_policy.clone();
        no_methods.tools.allow_resources_read = false;
        no_methods.tools.allowed_mcp_methods.remove("tools/call");
        no_methods
            .tools
            .allowed_mcp_methods
            .remove("resources/read");
        let rep_blocked = diff_policy_against_receipt(&no_methods, &receipt);
        assert_eq!(rep_blocked.total_calls, 3);
        assert_eq!(rep_blocked.would_allow, 0);
        assert_eq!(rep_blocked.would_block, 3);
        assert!(rep_blocked.outcomes.iter().all(|o| o
            .violation_codes
            .contains(&"mcp_method_blocked".to_string())));

        // 2. Looser candidate policy with NO record caps and a tight byte budget (just enough for
        //    the two previously allowed frames, NOT enough if the previously blocked frame's
        //    wire_bytes_sent were wrongly debited!) must:
        //    - allow resources/read and both tools/call events
        //    - report records_that_would_trim == 0 when effective_cap is None
        let mut looser = base_policy.clone();
        looser.data.max_records = None;
        looser.data.max_cumulative_records = None;
        looser
            .tools
            .tool_rules
            .get_mut("list_invoices")
            .unwrap()
            .max_records = None;
        let allowed_wire_sum: usize = receipt
            .events
            .iter()
            .filter(|e| {
                (e.event_type == "resources/read" || e.event_type == "tools/call")
                    && e.decision == EventDecision::Allowed
            })
            .map(|e| e.wire_bytes_sent)
            .sum();
        looser.data.max_cumulative_bytes = Some(allowed_wire_sum + MIN_WIRE_FRAME_BYTES);
        let rep_looser = diff_policy_against_receipt(&looser, &receipt);
        assert_eq!(rep_looser.total_calls, 3);
        assert_eq!(
            rep_looser.would_allow, 3,
            "old blocked-error frame bytes must not exhaust budget when looser policy allows the call"
        );
        assert_eq!(
            rep_looser.outcomes[2].records_that_would_trim, 0,
            "uncapped candidate policy must report 0 records_that_would_trim"
        );
    }

    #[test]
    fn render_policy_diff_strips_osc_c1_and_bidi_escapes() {
        let report = PolicyDiffReport {
            policy_id: "pol\x1b]8;;https://evil.test\x07click\x1b]8;;\x07\u{009B}31m\u{202E}id"
                .into(),
            total_calls: 1,
            would_allow: 0,
            would_block: 1,
            calls_with_pruning: 0,
            total_fields_stripped: 0,
            total_records_trimmed: 0,
            total_pii_redactions: 0,
            outcomes: vec![PolicyDiffCallOutcome {
                seq: 1,
                tool_name: "tool\u{009D}osc\x07\u{202E}name".into(),
                would_allow: false,
                drift_axes: vec!["tool".into()],
                violation_codes: vec!["code\x1b]0;title\x07_bad".into()],
                fields_that_would_strip: 0,
                records_that_would_trim: 0,
                pii_that_would_redact: 0,
            }],
        };

        let rendered = render_policy_diff(&report);
        assert!(!rendered.contains('\x1b'));
        assert!(!rendered.contains('\x07'));
        assert!(!rendered.contains('\u{009B}'));
        assert!(!rendered.contains('\u{009D}'));
        assert!(!rendered.contains('\u{202E}'));
        assert!(!rendered.contains("https://evil.test"));
        assert!(!rendered.contains("title"));
        assert!(rendered.contains("polclickid"));
        assert!(rendered.contains("toolname"));
        assert!(rendered.contains("code_bad"));
    }

    #[test]
    fn bundled_policy_packs_including_multi_server_example_parse_and_validate() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("policies");
        let packs = [
            "billing_minimal.toml",
            "postgres_readonly.toml",
            "sqlite_readonly.toml",
            "filesystem_jailed.toml",
            "github_triage.toml",
            "stripe_support.toml",
            "multi_server_example.toml",
        ];
        for name in packs {
            let spec = PolicySpec::from_path(&root.join(name))
                .unwrap_or_else(|e| panic!("policy {name} failed to parse/validate: {e}"));
            spec.validate()
                .unwrap_or_else(|e| panic!("policy {name} failed validate(): {e}"));
        }

        // Verify specific hardened pack invariants
        let fs_spec = PolicySpec::from_path(&root.join("filesystem_jailed.toml")).unwrap();
        assert!(!fs_spec.scope.require_record_scope_keys);
        assert!(!fs_spec.data.disallow_non_object_rows);

        let gh_spec = PolicySpec::from_path(&root.join("github_triage.toml")).unwrap();
        assert!(!gh_spec.data.disallow_non_object_rows);
        assert!(gh_spec
            .tools
            .transitions
            .iter()
            .any(|t| t.from == "triaged" && t.tool == "add_issue_comment" && t.to == "triaged"));

        let multi_spec = PolicySpec::from_path(&root.join("multi_server_example.toml")).unwrap();
        assert!(multi_spec.tools.writes_require_untainted);
        for tool in [
            "db__get_account",
            "db__list_invoices",
            "db__query_sql",
            "tickets__get_support_tickets",
            "db__export_report",
        ] {
            assert!(
                multi_spec.tools.allowed_tools.contains(tool),
                "multi_server_example.toml missing allowed tool {tool}"
            );
        }
        assert!(multi_spec.tools.tool_rules["tickets__get_support_tickets"]
            .post_call
            .as_ref()
            .is_some_and(|p| p.add_taint_labels.contains("untrusted_external_ticket")));
    }
}
