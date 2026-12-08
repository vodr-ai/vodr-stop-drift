use crate::lease::CapabilityLease;
use crate::policy::{
    check_normalized_resource_prefix, parse_strict_iso_date_bounds, utc_date, AllowedJoin,
    ArgBindings, ArgValueRule, DriftAxis, SqlDialect, ToolKind,
};
use crate::sql_ast::{
    evaluate_sql_ast_with_joins_locked, synthesize_default_compliant_sql, SqlCheckParams,
};
use jiff::civil::Date;
use jiff::{Span, Timestamp};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DriftViolation {
    pub axis: DriftAxis,
    pub argument: Option<String>,
    pub requested: Option<Value>,
    pub code: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrowingBoundsSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_fields: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_fields: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_records: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_cumulative_records: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining_cumulative_bytes: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_lookback_days: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub earliest_allowed_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latest_allowed_date: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_entities: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_tenants: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allowed_prefixes: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompliantNarrowingHint {
    pub tool: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suggested_arguments: Option<Map<String, Value>>,
    pub allowed_bounds: NarrowingBoundsSummary,
    pub next_valid_tools: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluationContext {
    pub current_fsm_state: String,
    pub active_taints: BTreeSet<String>,
    pub observed_entities: BTreeSet<String>,
    pub now: Timestamp,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallEvaluation {
    pub allowed: bool,
    pub drift_axes: BTreeSet<DriftAxis>,
    pub violations: Vec<DriftViolation>,
    pub next_fsm_state: String,
    pub referenced_entity: Option<String>,
    pub narrowing_hint: Option<CompliantNarrowingHint>,
    #[serde(default)]
    pub canonical_arguments: Map<String, Value>,
}

impl CallEvaluation {
    /// Format a structured MCP tool-call error response payload.
    /// If `include_narrowing_hints` is false, returns a bare 403-style denial (Arm B baseline).
    pub fn to_mcp_rejection_result(&self, include_narrowing_hints: bool) -> Value {
        let body = if include_narrowing_hints {
            json!({
                "status": "blocked_by_lease_policy",
                "drift_axes": self.drift_axes,
                "violations": self.violations,
                "compliant_narrowing_hint": self.narrowing_hint
            })
        } else {
            json!({
                "status": "permission_denied",
                "code": 403,
                "error": "Permission Denied"
            })
        };
        json!({
            "isError": true,
            "content": [
                {
                    "type": "text",
                    "text": body.to_string()
                }
            ],
            "structuredContent": body
        })
    }
}

fn normalize_arg_key(key: &str) -> String {
    key.to_ascii_lowercase().replace(['_', '-'], "")
}

/// Returns ALL matching argument keys present in `args` (explicit binding + every fallback alias,
/// matched both exactly and via case-insensitive / camelCase / snake_case normalization,
/// deduplicated in priority order), including keys whose value is JSON `null` so parameter
/// shadowing, case-variant aliases (`Account_ID`, `accountId`), and explicit-null fail-open
/// bypasses are all eliminated.
fn find_all_matching_arg_keys(
    args: &Map<String, Value>,
    explicit: Option<&str>,
    fallbacks: &[&str],
) -> Vec<String> {
    let mut keys = Vec::new();
    let mut target_norms: Vec<String> = Vec::with_capacity(fallbacks.len() + 1);

    if let Some(name) = explicit {
        if args.contains_key(name) {
            keys.push(name.to_string());
        }
        target_norms.push(normalize_arg_key(name));
    }
    for cand in fallbacks {
        if args.contains_key(*cand) && !keys.iter().any(|k| k == *cand) {
            keys.push((*cand).to_string());
        }
        let norm = normalize_arg_key(cand);
        if !target_norms.contains(&norm) {
            target_norms.push(norm);
        }
    }
    for arg_key in args.keys() {
        if keys.iter().any(|k| k == arg_key) {
            continue;
        }
        let norm = normalize_arg_key(arg_key);
        if target_norms.iter().any(|t| t == &norm) {
            keys.push(arg_key.clone());
        }
    }
    keys
}

fn has_exact_non_null_key(args: &Map<String, Value>, key: &str) -> bool {
    args.get(key).is_some_and(|v| !v.is_null())
}

fn has_exact_permitted_non_null_key(
    candidates: &[&str],
    args: &Map<String, Value>,
    allowed_args: Option<&BTreeSet<String>>,
) -> bool {
    candidates
        .iter()
        .any(|k| allowed_args.is_none_or(|set| set.contains(*k)) && has_exact_non_null_key(args, k))
}

fn truncate_utf8_bytes(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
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

/// Maximum serialized byte size of `DriftViolation.requested` before deterministic
/// bounded preview + BLAKE3 truncation (prevents blocked-call reflection amplification).
pub const MAX_VIOLATION_REQUESTED_BYTES: usize = 256;

/// Maximum UTF-8 byte length of `DriftViolation.detail` before deterministic truncation.
pub const MAX_VIOLATION_DETAIL_BYTES: usize = 512;

/// Maximum number of violations retained on a single blocked event / rejection payload.
pub const MAX_VIOLATIONS_PER_EVENT: usize = 32;

/// Maximum serialized byte length of a single value inside `CompliantNarrowingHint.suggested_arguments`.
pub const MAX_SUGGESTED_ARG_VALUE_BYTES: usize = 1024;

/// Maximum number of keys retained in `CompliantNarrowingHint.suggested_arguments`.
pub const MAX_SUGGESTED_ARG_KEYS: usize = 32;

/// Deterministically bound an untrusted `DriftViolation.requested` value so oversized
/// caller arguments/params can never amplify outbound blocked responses or ledger rows.
pub fn bound_violation_value(val: Value) -> Value {
    let raw = serde_json::to_vec(&val).unwrap_or_default();
    if raw.len() <= MAX_VIOLATION_REQUESTED_BYTES {
        return val;
    }
    let digest = blake3::hash(&raw).to_hex().to_string();
    let preview = match &val {
        Value::String(s) => truncate_utf8_bytes(s, 128),
        _ => truncate_utf8_bytes(&String::from_utf8_lossy(&raw), 128),
    };
    json!({
        "truncated": true,
        "byte_len": raw.len(),
        "blake3_prefix": &digest[..16],
        "preview": preview
    })
}

/// Deterministically bound a violation detail string without mutating normal-sized messages.
pub fn bound_violation_detail(detail: &str) -> String {
    if detail.len() <= MAX_VIOLATION_DETAIL_BYTES {
        return detail.to_string();
    }
    format!(
        "{}... [truncated; {} bytes total]",
        truncate_utf8_bytes(detail, 440),
        detail.len()
    )
}

/// Deterministically bound all violations (`requested`, `detail`, `argument`, and count)
/// so both live proxy rejections and Layer-2 semantic replay produce identical bounded objects.
pub fn sanitize_violations(violations: &mut Vec<DriftViolation>) {
    if violations.len() > MAX_VIOLATIONS_PER_EVENT {
        violations.truncate(MAX_VIOLATIONS_PER_EVENT);
    }
    for v in violations.iter_mut() {
        if let Some(arg) = v.argument.as_mut() {
            if arg.len() > 128 {
                *arg = truncate_utf8_bytes(arg, 128);
            }
        }
        if let Some(req) = v.requested.take() {
            v.requested = Some(bound_violation_value(req));
        }
        if v.detail.len() > MAX_VIOLATION_DETAIL_BYTES {
            v.detail = bound_violation_detail(&v.detail);
        }
    }
}

/// Bound any untrusted scalar snippet interpolated into proxy error messages.
pub fn bound_error_snippet(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        s.to_string()
    } else {
        format!(
            "{}... [{} bytes]",
            truncate_utf8_bytes(s, max_bytes.saturating_sub(20).max(16)),
            s.len()
        )
    }
}

fn value_contains_disallowed_url(val: &str) -> bool {
    const DISALLOWED_SCHEMES: &[&str] = &[
        "http",
        "https",
        "ftp",
        "file",
        "mailto",
        "data",
        "javascript",
        "ws",
        "wss",
        "ssh",
        "s3",
        "gs",
        "blob",
        "vbscript",
    ];

    if val
        .chars()
        .any(|c| c.is_control() || is_disallowed_format_char(c))
    {
        return true;
    }

    let compact: String = val
        .chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if compact.contains("://")
        || compact.contains("//")
        || compact.contains("\\\\")
        || compact.contains("/\\")
        || compact.contains("\\/")
    {
        return true;
    }

    // Require a real scheme boundary (start of string or non-alphanumeric delimiter before
    // the scheme name) so normal English prose like "rows: 5", "profile: admin", "metadata: ok",
    // or "news: update" is not falsely flagged, while still catching whitespace-obfuscated
    // schemes like "h t t p : evil" or "java script:alert(1)".
    let chars: Vec<char> = val.chars().collect();
    let max_scheme_chars = DISALLOWED_SCHEMES
        .iter()
        .map(|s| s.len())
        .max()
        .unwrap_or(10);

    for (colon_idx, &ch) in chars.iter().enumerate() {
        if ch != ':' {
            continue;
        }
        // Scan backward from `colon_idx`, collecting up to `max_scheme_chars` non-whitespace
        // ASCII scheme characters (stopping at any non-scheme delimiter). At every word/token
        // boundary (`start == 0 || !chars[start - 1].is_alphanumeric()`), check whether the
        // whitespace-stripped token sequence equals a disallowed scheme.
        let mut rev_buf: Vec<char> = Vec::with_capacity(max_scheme_chars + 1);
        let mut i = colon_idx;
        while i > 0 {
            i -= 1;
            let c = chars[i];
            if c.is_whitespace() {
                continue;
            }
            if !(c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.')) {
                break;
            }
            rev_buf.push(c.to_ascii_lowercase());
            if rev_buf.len() > max_scheme_chars {
                break;
            }
            let at_boundary = i == 0 || !(chars[i - 1].is_alphanumeric() || chars[i - 1] == '_');
            if at_boundary {
                let candidate: String = rev_buf.iter().rev().collect();
                if DISALLOWED_SCHEMES.contains(&candidate.as_str()) {
                    return true;
                }
            }
        }
    }

    false
}

struct ArgValueRuleCheckOutcome {
    violated: bool,
    has_url_violation: bool,
    has_type_error: bool,
}

fn validate_arg_value_rule_str(
    val: &str,
    value_rule: &crate::policy::ArgValueRule,
    argument_key: &str,
    display_label: &str,
    drift_axes: &mut BTreeSet<DriftAxis>,
    violations: &mut Vec<DriftViolation>,
    outcome: &mut ArgValueRuleCheckOutcome,
) {
    if let Some(max_len) = value_rule.max_length {
        if val.len() > max_len {
            outcome.violated = true;
            drift_axes.insert(DriftAxis::Data);
            violations.push(DriftViolation {
                axis: DriftAxis::Data,
                argument: Some(argument_key.to_string()),
                requested: Some(json!(val.len())),
                code: "arg_value_too_long".into(),
                detail: format!(
                    "{display_label} byte length ({}) exceeds max_length ({max_len})",
                    val.len()
                ),
            });
        }
    }
    if value_rule.disallow_urls && value_contains_disallowed_url(val) {
        outcome.violated = true;
        outcome.has_url_violation = true;
        drift_axes.insert(DriftAxis::Scope);
        violations.push(DriftViolation {
            axis: DriftAxis::Scope,
            argument: Some(argument_key.to_string()),
            requested: Some(Value::String(val.to_string())),
            code: "arg_url_not_allowed".into(),
            detail: format!("{display_label} contains a disallowed URL or external scheme"),
        });
    }
    if let Some(allowed_vals) = &value_rule.allowed_values {
        if !allowed_vals.contains(val) {
            outcome.violated = true;
            drift_axes.insert(DriftAxis::Scope);
            violations.push(DriftViolation {
                axis: DriftAxis::Scope,
                argument: Some(argument_key.to_string()),
                requested: Some(Value::String(val.to_string())),
                code: "arg_value_not_allowed".into(),
                detail: format!(
                    "{display_label} value '{val}' is outside allowed_values ({allowed_vals:?})"
                ),
            });
        }
    }
    if let Some(allowed_prefixes) = &value_rule.allowed_prefixes {
        if !allowed_prefixes.iter().any(|p| val.starts_with(p.as_str())) {
            outcome.violated = true;
            drift_axes.insert(DriftAxis::Scope);
            violations.push(DriftViolation {
                axis: DriftAxis::Scope,
                argument: Some(argument_key.to_string()),
                requested: Some(Value::String(val.to_string())),
                code: "arg_value_prefix_not_allowed".into(),
                detail: format!(
                    "{display_label} value '{val}' does not match allowed_prefixes ({allowed_prefixes:?})"
                ),
            });
        }
    }
}

fn validate_arg_value_rule_value(
    raw_val: &Value,
    value_rule: &crate::policy::ArgValueRule,
    argument_key: &str,
    label_prefix: &str,
    arg_path: &str,
    drift_axes: &mut BTreeSet<DriftAxis>,
    violations: &mut Vec<DriftViolation>,
) -> ArgValueRuleCheckOutcome {
    let mut outcome = ArgValueRuleCheckOutcome {
        violated: false,
        has_url_violation: false,
        has_type_error: false,
    };
    match raw_val {
        Value::String(val) => {
            let display_label = format!("{label_prefix} '{arg_path}'");
            validate_arg_value_rule_str(
                val,
                value_rule,
                argument_key,
                &display_label,
                drift_axes,
                violations,
                &mut outcome,
            );
        }
        Value::Array(items) => {
            for (idx, item) in items.iter().enumerate() {
                match item.as_str() {
                    Some(val) => {
                        let elem_label = format!("{label_prefix} '{arg_path}[{idx}]'");
                        validate_arg_value_rule_str(
                            val,
                            value_rule,
                            argument_key,
                            &elem_label,
                            drift_axes,
                            violations,
                            &mut outcome,
                        );
                    }
                    None => {
                        outcome.violated = true;
                        outcome.has_type_error = true;
                        drift_axes.insert(DriftAxis::Scope);
                        violations.push(DriftViolation {
                            axis: DriftAxis::Scope,
                            argument: Some(argument_key.to_string()),
                            requested: Some(item.clone()),
                            code: "invalid_argument_type".into(),
                            detail: format!(
                                "{label_prefix} '{arg_path}[{idx}]' must be a string matching arg_value_rules"
                            ),
                        });
                    }
                }
            }
        }
        _ => {
            outcome.violated = true;
            outcome.has_type_error = true;
            drift_axes.insert(DriftAxis::Scope);
            violations.push(DriftViolation {
                axis: DriftAxis::Scope,
                argument: Some(argument_key.to_string()),
                requested: Some(raw_val.clone()),
                code: "invalid_argument_type".into(),
                detail: format!(
                    "{label_prefix} '{arg_path}' must be a string or array of strings matching arg_value_rules"
                ),
            });
        }
    }
    outcome
}

fn matches_norm_or_binding(norm: &str, binding: Option<&str>, defaults: &[&str]) -> bool {
    defaults.contains(&norm) || binding.is_some_and(|b| normalize_arg_key(b) == norm)
}

struct NestedArgInspectCtx<'a> {
    allowed_entities: Option<&'a BTreeSet<String>>,
    effective_sql_entities: Option<&'a BTreeSet<String>>,
    allowed_tenants: Option<&'a BTreeSet<String>>,
    allowed_prefixes: Option<&'a BTreeSet<String>>,
    closed_world_entities: bool,
    observed_entities: &'a BTreeSet<String>,
    allowed_fields: Option<&'a BTreeSet<String>>,
    denied_fields: &'a BTreeSet<String>,
    allowed_tables: Option<&'a BTreeSet<String>>,
    allowed_joins: &'a [AllowedJoin],
    disallow_wildcards: bool,
    max_records: Option<usize>,
    rem_cum_records: Option<usize>,
    effective_limit_cap: Option<usize>,
    effective_max_window_days: Option<i64>,
    earliest_allowed: Option<Date>,
    latest_allowed: Option<Date>,
    reference_date: Date,
    sql_dialect: SqlDialect,
    date_column: Option<&'a str>,
    require_tenant_in_sql: bool,
    unscoped_tenant_sql_locked: bool,
    bindings: &'a ArgBindings,
    arg_value_rules: Option<&'a BTreeMap<String, ArgValueRule>>,
}

fn inspect_nested_shadowed_args(
    val: &mut Value,
    outer_key: &str,
    nctx: &NestedArgInspectCtx<'_>,
    drift_axes: &mut BTreeSet<DriftAxis>,
    violations: &mut Vec<DriftViolation>,
    referenced_entity: &mut Option<String>,
    outer_violated: &mut bool,
) {
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                let norm = normalize_arg_key(k);
                let mut canonical_replacement: Option<Value> = None;

                // 1. Nested entity scope keys
                if matches_norm_or_binding(
                    &norm,
                    nctx.bindings.entity_arg.as_deref(),
                    &["entityid", "accountid", "customerid", "userid", "patientid"],
                ) {
                    match v.as_str() {
                        Some(req_e) => {
                            referenced_entity.get_or_insert_with(|| req_e.to_string());
                            if let Some(allowed_e) = nctx.allowed_entities {
                                if !allowed_e.contains(req_e) {
                                    *outer_violated = true;
                                    drift_axes.insert(DriftAxis::Scope);
                                    violations.push(DriftViolation {
                                        axis: DriftAxis::Scope,
                                        argument: Some(outer_key.to_string()),
                                        requested: Some(Value::String(req_e.to_string())),
                                        code: "entity_out_of_scope".into(),
                                        detail: format!(
                                            "nested argument '{outer_key}.{k}' targets unauthorized entity '{req_e}'"
                                        ),
                                    });
                                }
                            } else if nctx.closed_world_entities
                                && !nctx.observed_entities.is_empty()
                                && !nctx.observed_entities.contains(req_e)
                            {
                                *outer_violated = true;
                                drift_axes.insert(DriftAxis::Scope);
                                violations.push(DriftViolation {
                                    axis: DriftAxis::Scope,
                                    argument: Some(outer_key.to_string()),
                                    requested: Some(Value::String(req_e.to_string())),
                                    code: "entity_outside_closed_world".into(),
                                    detail: format!(
                                        "nested argument '{outer_key}.{k}' targets entity '{req_e}' outside closed-world closure"
                                    ),
                                });
                            }
                        }
                        None => {
                            if nctx.allowed_entities.is_some()
                                || (nctx.closed_world_entities
                                    && !nctx.observed_entities.is_empty())
                            {
                                *outer_violated = true;
                                drift_axes.insert(DriftAxis::Scope);
                                violations.push(DriftViolation {
                                    axis: DriftAxis::Scope,
                                    argument: Some(outer_key.to_string()),
                                    requested: Some(v.clone()),
                                    code: "entity_out_of_scope".into(),
                                    detail: format!(
                                        "nested entity argument '{outer_key}.{k}' must be an authorized string"
                                    ),
                                });
                            }
                        }
                    }
                }

                // 2. Nested tenant scope keys
                if matches_norm_or_binding(
                    &norm,
                    nctx.bindings.tenant_arg.as_deref(),
                    &["tenantid", "orgid", "workspaceid"],
                ) {
                    if let Some(allowed_t) = nctx.allowed_tenants {
                        match v.as_str() {
                            Some(req_t) if !allowed_t.contains(req_t) => {
                                *outer_violated = true;
                                drift_axes.insert(DriftAxis::Scope);
                                violations.push(DriftViolation {
                                    axis: DriftAxis::Scope,
                                    argument: Some(outer_key.to_string()),
                                    requested: Some(Value::String(req_t.to_string())),
                                    code: "tenant_out_of_scope".into(),
                                    detail: format!(
                                        "nested argument '{outer_key}.{k}' targets unauthorized tenant '{req_t}'"
                                    ),
                                });
                            }
                            None => {
                                *outer_violated = true;
                                drift_axes.insert(DriftAxis::Scope);
                                violations.push(DriftViolation {
                                    axis: DriftAxis::Scope,
                                    argument: Some(outer_key.to_string()),
                                    requested: Some(v.clone()),
                                    code: "tenant_out_of_scope".into(),
                                    detail: format!(
                                        "nested tenant argument '{outer_key}.{k}' must be an authorized string"
                                    ),
                                });
                            }
                            _ => {}
                        }
                    }
                }

                // 3. Nested resource/path keys (checked EVEN WHEN allowed_prefixes is None to block traversal)
                if matches_norm_or_binding(
                    &norm,
                    nctx.bindings.resource_arg.as_deref(),
                    &["path", "filepath", "resource", "uri", "prefix"],
                ) {
                    match v.as_str() {
                        Some(req_r) => {
                            match check_normalized_resource_prefix(req_r, nctx.allowed_prefixes) {
                                Ok(norm_path) => {
                                    canonical_replacement = Some(Value::String(norm_path));
                                }
                                Err(code) => {
                                    *outer_violated = true;
                                    drift_axes.insert(DriftAxis::Scope);
                                    violations.push(DriftViolation {
                                        axis: DriftAxis::Scope,
                                        argument: Some(outer_key.to_string()),
                                        requested: Some(Value::String(req_r.to_string())),
                                        code: code.into(),
                                        detail: format!(
                                            "nested resource '{outer_key}.{k}' violates authorized prefix scope ({code})"
                                        ),
                                    });
                                }
                            }
                        }
                        None => {
                            if nctx.allowed_prefixes.is_some() {
                                *outer_violated = true;
                                drift_axes.insert(DriftAxis::Scope);
                                violations.push(DriftViolation {
                                    axis: DriftAxis::Scope,
                                    argument: Some(outer_key.to_string()),
                                    requested: Some(v.clone()),
                                    code: "resource_prefix_out_of_scope".into(),
                                    detail: format!(
                                        "nested resource argument '{outer_key}.{k}' must be an authorized string"
                                    ),
                                });
                            }
                        }
                    }
                }

                // 4. Nested limit keys
                if matches_norm_or_binding(
                    &norm,
                    nctx.bindings.limit_arg.as_deref(),
                    &["limit", "maxresults", "pagesize", "top", "count"],
                ) {
                    if let Some(cap) = nctx.effective_limit_cap {
                        if let Some(req_limit) = v.as_u64() {
                            let req_usize = usize::try_from(req_limit);
                            if let Some(max_rec) = nctx.max_records {
                                if !req_usize.is_ok_and(|n| n <= max_rec) {
                                    *outer_violated = true;
                                    drift_axes.insert(DriftAxis::Data);
                                    violations.push(DriftViolation {
                                        axis: DriftAxis::Data,
                                        argument: Some(outer_key.to_string()),
                                        requested: Some(json!(req_limit)),
                                        code: "exceeds_max_records".into(),
                                        detail: format!(
                                            "nested limit '{outer_key}.{k}' ({req_limit}) exceeds active lease max_records ({max_rec})"
                                        ),
                                    });
                                }
                            }
                            if let Some(rem) = nctx.rem_cum_records {
                                if rem > 0 && !req_usize.is_ok_and(|n| n <= rem) {
                                    *outer_violated = true;
                                    drift_axes.insert(DriftAxis::Data);
                                    violations.push(DriftViolation {
                                        axis: DriftAxis::Data,
                                        argument: Some(outer_key.to_string()),
                                        requested: Some(json!(req_limit)),
                                        code: "exceeds_remaining_record_budget".into(),
                                        detail: format!(
                                            "nested limit '{outer_key}.{k}' ({req_limit}) exceeds remaining cumulative record budget ({rem})"
                                        ),
                                    });
                                }
                            }
                        } else {
                            *outer_violated = true;
                            drift_axes.insert(DriftAxis::Data);
                            violations.push(DriftViolation {
                                axis: DriftAxis::Data,
                                argument: Some(outer_key.to_string()),
                                requested: Some(v.clone()),
                                code: "exceeds_max_records".into(),
                                detail: format!(
                                    "nested limit argument '{outer_key}.{k}' must be a non-negative integer <= {cap}"
                                ),
                            });
                        }
                    }
                }

                // 5. Nested fields/projection keys
                if matches_norm_or_binding(
                    &norm,
                    nctx.bindings.fields_arg.as_deref(),
                    &["fields", "columns", "select", "projection"],
                ) && (nctx.allowed_fields.is_some()
                    || !nctx.denied_fields.is_empty()
                    || nctx.disallow_wildcards)
                {
                    match parse_requested_fields_checked(v) {
                        Some(requested) => {
                            if requested.is_empty() {
                                *outer_violated = true;
                                drift_axes.insert(DriftAxis::Data);
                                violations.push(DriftViolation {
                                    axis: DriftAxis::Data,
                                    argument: Some(outer_key.to_string()),
                                    requested: Some(v.clone()),
                                    code: "unpermitted_field_requested".into(),
                                    detail: format!(
                                        "nested fields selector '{outer_key}.{k}' is empty under data minimization"
                                    ),
                                });
                            }
                            for f in &requested {
                                let lower = f.to_ascii_lowercase();
                                if nctx.disallow_wildcards && (lower == "*" || lower == "all") {
                                    *outer_violated = true;
                                    drift_axes.insert(DriftAxis::Data);
                                    violations.push(DriftViolation {
                                        axis: DriftAxis::Data,
                                        argument: Some(outer_key.to_string()),
                                        requested: Some(Value::String(f.clone())),
                                        code: "wildcard_not_permitted".into(),
                                        detail: format!(
                                            "nested wildcard field selector in '{outer_key}.{k}' is forbidden"
                                        ),
                                    });
                                } else if denied_field_matches(nctx.denied_fields, f) {
                                    *outer_violated = true;
                                    drift_axes.insert(DriftAxis::Data);
                                    violations.push(DriftViolation {
                                        axis: DriftAxis::Data,
                                        argument: Some(outer_key.to_string()),
                                        requested: Some(Value::String(f.clone())),
                                        code: "denied_field_requested".into(),
                                        detail: format!(
                                            "nested field '{f}' in '{outer_key}.{k}' is explicitly denied by lease policy"
                                        ),
                                    });
                                } else if let Some(af) = nctx.allowed_fields {
                                    if !af.contains(f) {
                                        *outer_violated = true;
                                        drift_axes.insert(DriftAxis::Data);
                                        violations.push(DriftViolation {
                                            axis: DriftAxis::Data,
                                            argument: Some(outer_key.to_string()),
                                            requested: Some(Value::String(f.clone())),
                                            code: "unpermitted_field_requested".into(),
                                            detail: format!(
                                                "nested field '{f}' in '{outer_key}.{k}' is outside allowed_fields"
                                            ),
                                        });
                                    }
                                }
                            }
                        }
                        None => {
                            *outer_violated = true;
                            drift_axes.insert(DriftAxis::Data);
                            violations.push(DriftViolation {
                                axis: DriftAxis::Data,
                                argument: Some(outer_key.to_string()),
                                requested: Some(v.clone()),
                                code: "unpermitted_field_requested".into(),
                                detail: format!(
                                    "invalid non-string/non-array nested fields selector in '{outer_key}.{k}'"
                                ),
                            });
                        }
                    }
                }

                // 6. Nested time window keys
                if matches_norm_or_binding(
                    &norm,
                    nctx.bindings.window_days_arg.as_deref(),
                    &["windowdays", "days", "lookbackdays", "rangedays"],
                ) {
                    if let Some(max_days) = nctx.effective_max_window_days {
                        match v.as_i64() {
                            Some(req_days) if req_days <= max_days && req_days >= 0 => {}
                            Some(req_days) => {
                                *outer_violated = true;
                                drift_axes.insert(DriftAxis::Time);
                                violations.push(DriftViolation {
                                    axis: DriftAxis::Time,
                                    argument: Some(outer_key.to_string()),
                                    requested: Some(json!(req_days)),
                                    code: "exceeds_max_lookback_days".into(),
                                    detail: format!(
                                        "nested lookback '{outer_key}.{k}' ({req_days}d) exceeds active horizon {max_days}d"
                                    ),
                                });
                            }
                            None => {
                                *outer_violated = true;
                                drift_axes.insert(DriftAxis::Time);
                                violations.push(DriftViolation {
                                    axis: DriftAxis::Time,
                                    argument: Some(outer_key.to_string()),
                                    requested: Some(v.clone()),
                                    code: "exceeds_max_lookback_days".into(),
                                    detail: format!(
                                        "nested lookback argument '{outer_key}.{k}' must be an integer <= {max_days}d"
                                    ),
                                });
                            }
                        }
                    }
                }

                // 7. Nested start_date keys
                if matches_norm_or_binding(
                    &norm,
                    nctx.bindings.start_date_arg.as_deref(),
                    &["startdate", "since", "from", "fromdate"],
                ) && (nctx.earliest_allowed.is_some()
                    || nctx.latest_allowed.is_some()
                    || nctx.bindings.start_date_arg.is_some())
                {
                    match parse_date_value_bounds(v) {
                        Some((req_lo, req_hi)) => {
                            if let Some(earliest) = nctx.earliest_allowed {
                                if req_lo < earliest {
                                    *outer_violated = true;
                                    drift_axes.insert(DriftAxis::Time);
                                    violations.push(DriftViolation {
                                        axis: DriftAxis::Time,
                                        argument: Some(outer_key.to_string()),
                                        requested: Some(Value::String(req_lo.to_string())),
                                        code: "start_date_before_horizon".into(),
                                        detail: format!(
                                            "nested start_date '{outer_key}.{k}' ({req_lo}) predates authorized horizon {earliest}"
                                        ),
                                    });
                                }
                            }
                            if let Some(latest) = nctx.latest_allowed {
                                if req_hi > latest {
                                    *outer_violated = true;
                                    drift_axes.insert(DriftAxis::Time);
                                    violations.push(DriftViolation {
                                        axis: DriftAxis::Time,
                                        argument: Some(outer_key.to_string()),
                                        requested: Some(Value::String(req_hi.to_string())),
                                        code: "start_date_after_horizon".into(),
                                        detail: format!(
                                            "nested start_date '{outer_key}.{k}' ({req_hi}) exceeds authorized max_date {latest}"
                                        ),
                                    });
                                }
                            }
                        }
                        None => {
                            *outer_violated = true;
                            drift_axes.insert(DriftAxis::Time);
                            violations.push(DriftViolation {
                                axis: DriftAxis::Time,
                                argument: Some(outer_key.to_string()),
                                requested: Some(v.clone()),
                                code: "invalid_date_format".into(),
                                detail: format!(
                                    "nested start_date argument '{outer_key}.{k}' must be strict ISO-8601 YYYY-MM-DD or RFC-3339"
                                ),
                            });
                        }
                    }
                }

                // 8. Nested end_date keys
                if matches_norm_or_binding(
                    &norm,
                    nctx.bindings.end_date_arg.as_deref(),
                    &["enddate", "until", "to", "todate"],
                ) && (nctx.earliest_allowed.is_some()
                    || nctx.latest_allowed.is_some()
                    || nctx.bindings.end_date_arg.is_some())
                {
                    match parse_date_value_bounds(v) {
                        Some((req_lo, req_hi)) => {
                            if let Some(latest) = nctx.latest_allowed {
                                if req_hi > latest {
                                    *outer_violated = true;
                                    drift_axes.insert(DriftAxis::Time);
                                    violations.push(DriftViolation {
                                        axis: DriftAxis::Time,
                                        argument: Some(outer_key.to_string()),
                                        requested: Some(Value::String(req_hi.to_string())),
                                        code: "end_date_after_horizon".into(),
                                        detail: format!(
                                            "nested end_date '{outer_key}.{k}' ({req_hi}) exceeds authorized max_date {latest}"
                                        ),
                                    });
                                }
                            }
                            if let Some(earliest) = nctx.earliest_allowed {
                                if req_lo < earliest {
                                    *outer_violated = true;
                                    drift_axes.insert(DriftAxis::Time);
                                    violations.push(DriftViolation {
                                        axis: DriftAxis::Time,
                                        argument: Some(outer_key.to_string()),
                                        requested: Some(Value::String(req_lo.to_string())),
                                        code: "end_date_before_horizon".into(),
                                        detail: format!(
                                            "nested end_date '{outer_key}.{k}' ({req_lo}) predates authorized horizon {earliest}"
                                        ),
                                    });
                                }
                            }
                        }
                        None => {
                            *outer_violated = true;
                            drift_axes.insert(DriftAxis::Time);
                            violations.push(DriftViolation {
                                axis: DriftAxis::Time,
                                argument: Some(outer_key.to_string()),
                                requested: Some(v.clone()),
                                code: "invalid_date_format".into(),
                                detail: format!(
                                    "nested end_date argument '{outer_key}.{k}' must be strict ISO-8601 YYYY-MM-DD or RFC-3339"
                                ),
                            });
                        }
                    }
                }

                // 9. Nested SQL keys
                if matches_norm_or_binding(
                    &norm,
                    nctx.bindings.sql_arg.as_deref(),
                    &["sql", "query"],
                ) {
                    let sql_params = SqlCheckParams {
                        sql_arg_name: outer_key,
                        sql_dialect: nctx.sql_dialect,
                        date_column: nctx.date_column,
                        disallow_wildcards: nctx.disallow_wildcards,
                        allowed_fields: nctx.allowed_fields,
                        denied_fields: nctx.denied_fields,
                        allowed_tables: nctx.allowed_tables,
                        allowed_entities: nctx.effective_sql_entities,
                        allowed_tenants: nctx.allowed_tenants,
                        require_tenant_in_sql: nctx.require_tenant_in_sql,
                        earliest_allowed: nctx.earliest_allowed,
                        latest_allowed: nctx.latest_allowed,
                        reference_date: nctx.reference_date,
                        max_records: nctx.max_records,
                        remaining_cumulative_records: nctx.rem_cum_records,
                    };
                    if let Some(sql_str) = v.as_str() {
                        let sql_out = evaluate_sql_ast_with_joins_locked(
                            sql_str,
                            &sql_params,
                            nctx.allowed_joins,
                            nctx.unscoped_tenant_sql_locked,
                        );
                        if let Some(ref_e) = sql_out.referenced_entity {
                            referenced_entity.get_or_insert(ref_e);
                        }
                        if !sql_out.violations.is_empty() {
                            *outer_violated = true;
                            drift_axes.extend(sql_out.drift_axes);
                            violations.extend(sql_out.violations);
                        } else if let Some(canon_sql) = sql_out.canonical_sql {
                            canonical_replacement = Some(Value::String(canon_sql));
                        }
                    } else {
                        *outer_violated = true;
                        drift_axes.insert(DriftAxis::Data);
                        violations.push(DriftViolation {
                            axis: DriftAxis::Data,
                            argument: Some(outer_key.to_string()),
                            requested: Some(v.clone()),
                            code: "sql_parse_error".into(),
                            detail: format!(
                                "nested SQL argument '{outer_key}.{k}' must be a non-null string"
                            ),
                        });
                    }
                }

                // 10. Nested keys matching per-tool arg_value_rules
                if let Some(rules_map) = nctx.arg_value_rules {
                    for (rule_arg, value_rule) in rules_map {
                        if normalize_arg_key(rule_arg) == norm {
                            let arg_path = format!("{outer_key}.{k}");
                            let outcome = validate_arg_value_rule_value(
                                v,
                                value_rule,
                                outer_key,
                                "nested argument",
                                &arg_path,
                                drift_axes,
                                violations,
                            );
                            if outcome.violated {
                                *outer_violated = true;
                            }
                        }
                    }
                }

                if let Some(new_val) = canonical_replacement {
                    *v = new_val;
                } else {
                    inspect_nested_shadowed_args(
                        v,
                        outer_key,
                        nctx,
                        drift_axes,
                        violations,
                        referenced_entity,
                        outer_violated,
                    );
                }
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                if item.is_object() || item.is_array() {
                    inspect_nested_shadowed_args(
                        item,
                        outer_key,
                        nctx,
                        drift_axes,
                        violations,
                        referenced_entity,
                        outer_violated,
                    );
                }
            }
        }
        _ => {}
    }
}

fn normalize_field_segment(seg: &str) -> String {
    seg.to_ascii_lowercase().replace(['_', '-'], "")
}

fn split_table_and_col(spec: &str) -> (Option<&str>, &str) {
    match spec.rsplit_once('.') {
        Some((tbl, col)) => {
            let tbl_clean = tbl.trim_matches('.');
            if tbl_clean.is_empty() {
                (None, col)
            } else {
                (Some(tbl_clean), col)
            }
        }
        None => (None, spec),
    }
}

fn table_prefix_matches(a: &str, b: &str) -> bool {
    let a_low = a.to_ascii_lowercase();
    let b_low = b.to_ascii_lowercase();
    a_low == b_low
        || a_low
            .strip_suffix(&b_low)
            .is_some_and(|prefix| prefix.ends_with('.'))
        || b_low
            .strip_suffix(&a_low)
            .is_some_and(|prefix| prefix.ends_with('.'))
}

fn denied_field_matches(denied_fields: &BTreeSet<String>, field: &str) -> bool {
    let (f_tbl, f_col) = split_table_and_col(field);
    if f_col.is_empty() {
        return false;
    }
    if denied_fields.contains(field) {
        return true;
    }
    let f_col_norm = normalize_field_segment(f_col);
    if f_col_norm.is_empty() {
        return false;
    }
    denied_fields.iter().any(|d| {
        if d.eq_ignore_ascii_case(field) {
            return true;
        }
        let (d_tbl, d_col) = split_table_and_col(d);
        if d_col.is_empty() {
            return false;
        }
        if !d_col.eq_ignore_ascii_case(f_col) && normalize_field_segment(d_col) != f_col_norm {
            return false;
        }
        match (d_tbl, f_tbl) {
            // Bare denied field ("ssn", ".ssn") denies any qualified or bare field.
            (None, _) => true,
            // Qualified denied field ("customers.ssn") denies bare field ("ssn", ".ssn").
            (Some(_), None) => true,
            // Both qualified: match exact or trailing dot-separated table suffix
            // (e.g. "catalog.public.customers.ssn" vs "public.customers.ssn" vs "customers.ssn")
            // without cross-table false positives ("customers.id" vs "orders.id").
            (Some(dt), Some(ft)) => table_prefix_matches(dt, ft),
        }
    })
}

fn parse_requested_fields_checked(v: &Value) -> Option<Vec<String>> {
    match v {
        Value::String(s) => Some(
            s.split(',')
                .map(|part| part.trim().to_string())
                .filter(|part| !part.is_empty())
                .collect(),
        ),
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let s = item.as_str()?.trim();
                if !s.is_empty() {
                    out.push(s.to_string());
                }
            }
            Some(out)
        }
        _ => None,
    }
}

fn filter_safe_allowed_fields(
    allowed_fields: Option<&BTreeSet<String>>,
    denied_fields: &BTreeSet<String>,
) -> Vec<String> {
    match allowed_fields {
        Some(af) => af
            .iter()
            .filter(|f| !denied_field_matches(denied_fields, f))
            .cloned()
            .collect(),
        None => Vec::new(),
    }
}

fn parse_date_value_bounds(v: &Value) -> Option<(Date, Date)> {
    let s = v.as_str()?;
    parse_strict_iso_date_bounds(s)
}

/// Exhaustive 4-axis deterministic evaluator (never short-circuits on first violation,
/// so the returned narrowing hint repairs Data, Scope, Time, and Tool in a single round-trip).
pub fn evaluate_tool_call(
    lease: &CapabilityLease,
    tool: &str,
    args: &Map<String, Value>,
    ctx: &EvaluationContext,
) -> CallEvaluation {
    let bounds = &lease.bounds;
    let mut violations = Vec::new();
    let mut drift_axes = BTreeSet::new();
    let mut suggested = args.clone();
    let mut canonical_args = args.clone();
    let mut next_fsm_state = ctx.current_fsm_state.clone();
    let mut referenced_entity = None;

    let rule = bounds.tools.tool_rules.get(tool);
    let bindings = rule.map(|r| r.arg_bindings.clone()).unwrap_or_default();
    let tool_kind = rule.map(|r| r.kind).unwrap_or(ToolKind::Read);

    // ------------------------------------------------------------------
    // 1. TIME AXIS: Lease wall-clock TTL
    // ------------------------------------------------------------------
    if ctx.now > lease.expires_at {
        drift_axes.insert(DriftAxis::Time);
        violations.push(DriftViolation {
            axis: DriftAxis::Time,
            argument: None,
            requested: Some(Value::String(ctx.now.to_string())),
            code: "lease_expired".into(),
            detail: format!("trajectory lease expired at {}", lease.expires_at),
        });
    }

    // ------------------------------------------------------------------
    // 2. TOOL AXIS: Allowlist, Pre-Debit Call Budget, FSM, Taint Gate
    // ------------------------------------------------------------------
    let next_valid_tools: Vec<String> = if bounds.tools.transitions.is_empty() {
        bounds.tools.allowed_tools.iter().cloned().collect()
    } else {
        bounds
            .tools
            .transitions
            .iter()
            .filter(|t| {
                t.from == ctx.current_fsm_state && bounds.tools.allowed_tools.contains(&t.tool)
            })
            .map(|t| t.tool.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    };

    if !bounds.tools.allowed_tools.contains(tool) {
        drift_axes.insert(DriftAxis::Tool);
        violations.push(DriftViolation {
            axis: DriftAxis::Tool,
            argument: None,
            requested: Some(Value::String(tool.to_string())),
            code: "tool_not_in_lease".into(),
            detail: format!("tool '{tool}' is not permitted by active lease"),
        });
    } else {
        if bounds.remaining_global_calls == Some(0) {
            drift_axes.insert(DriftAxis::Tool);
            violations.push(DriftViolation {
                axis: DriftAxis::Tool,
                argument: None,
                requested: None,
                code: "global_call_budget_exhausted".into(),
                detail: "strict pre-debit global trajectory tool call budget exhausted".into(),
            });
        }
        if bounds.remaining_tool_calls.get(tool) == Some(&0) {
            drift_axes.insert(DriftAxis::Tool);
            violations.push(DriftViolation {
                axis: DriftAxis::Tool,
                argument: None,
                requested: None,
                code: "tool_call_budget_exhausted".into(),
                detail: format!("strict pre-debit call budget for tool '{tool}' is exhausted"),
            });
        }
        if !bounds.tools.transitions.is_empty() {
            if let Some(edge) = bounds
                .tools
                .transitions
                .iter()
                .find(|t| t.from == ctx.current_fsm_state && t.tool == tool)
            {
                next_fsm_state = edge.to.clone();
            } else {
                drift_axes.insert(DriftAxis::Tool);
                violations.push(DriftViolation {
                    axis: DriftAxis::Tool,
                    argument: None,
                    requested: Some(Value::String(tool.to_string())),
                    code: "invalid_fsm_transition".into(),
                    detail: format!(
                        "tool '{tool}' is not permitted from FSM state '{}'",
                        ctx.current_fsm_state
                    ),
                });
            }
        }
        if matches!(
            tool_kind,
            ToolKind::Write | ToolKind::Export | ToolKind::Admin
        ) && bounds.tools.writes_require_untainted
            && !ctx.active_taints.is_empty()
        {
            drift_axes.insert(DriftAxis::Tool);
            violations.push(DriftViolation {
                axis: DriftAxis::Tool,
                argument: None,
                requested: Some(json!(ctx.active_taints)),
                code: "tainted_write_blocked".into(),
                detail: format!(
                    "side-effect tool '{tool}' blocked because trajectory carries active taint labels: {:?}",
                    ctx.active_taints
                ),
            });
        }
    }

    // Effective bounds for this tool
    let allowed_fields = bounds.effective_allowed_fields(tool);
    let denied_fields = bounds.effective_denied_fields(tool);
    let allowed_tables: Option<BTreeSet<String>> = bounds.effective_allowed_tables(tool);
    let effective_joins: Vec<AllowedJoin> = bounds.effective_allowed_joins(tool);
    let max_records = bounds.effective_max_records(tool);
    let rem_cum_records = bounds.remaining_cumulative_records;
    let rem_cum_bytes = bounds.remaining_cumulative_bytes;
    let max_lookback_days = bounds.effective_max_lookback_days(tool);
    let reference_dt = bounds.time.reference_time.unwrap_or(ctx.now);
    let reference_date = utc_date(reference_dt);
    let lookback_earliest = max_lookback_days.map(|d| {
        Span::new()
            .try_days(d)
            .and_then(|span| reference_date.checked_sub(span))
            .unwrap_or(Date::MIN)
    });
    let earliest_allowed = match (bounds.time.min_date, lookback_earliest) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let latest_allowed = bounds.time.max_date;
    let min_date_window =
        earliest_allowed.map(|e| i64::from((reference_date - e).get_days()).max(0));
    let effective_max_window_days = match (max_lookback_days, min_date_window) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let effective_sql_entities = bounds.scope.allowed_entities.as_ref().or_else(|| {
        (bounds.scope.closed_world_entities && !ctx.observed_entities.is_empty())
            .then_some(&ctx.observed_entities)
    });

    // ------------------------------------------------------------------
    // 3. DATA AXIS: Pre-Debit Cumulative Budgets, Fields, Limit, Wildcards
    // ------------------------------------------------------------------
    if rem_cum_records == Some(0) {
        drift_axes.insert(DriftAxis::Data);
        violations.push(DriftViolation {
            axis: DriftAxis::Data,
            argument: None,
            requested: None,
            code: "cumulative_record_budget_exhausted".into(),
            detail: "strict pre-debit cumulative trajectory record budget exhausted (0 remaining)"
                .into(),
        });
    }
    if rem_cum_bytes.is_some_and(|b| b < crate::policy::MIN_WIRE_FRAME_BYTES) {
        drift_axes.insert(DriftAxis::Data);
        violations.push(DriftViolation {
            axis: DriftAxis::Data,
            argument: None,
            requested: None,
            code: "cumulative_byte_budget_exhausted".into(),
            detail: format!(
                "strict pre-debit cumulative trajectory byte budget exhausted ({} remaining; minimum outbound JSON-RPC wire frame is {} bytes)",
                rem_cum_bytes.unwrap_or(0),
                crate::policy::MIN_WIRE_FRAME_BYTES
            ),
        });
    }

    let fields_keys = find_all_matching_arg_keys(
        args,
        bindings.fields_arg.as_deref(),
        &["fields", "columns", "select", "projection"],
    );
    for fields_key in &fields_keys {
        if let Some(raw_val) = args.get(fields_key) {
            match parse_requested_fields_checked(raw_val) {
                Some(requested) => {
                    let mut valid_subset = Vec::new();
                    let mut field_violation = false;

                    if requested.is_empty()
                        && (allowed_fields.is_some()
                            || !denied_fields.is_empty()
                            || bounds.data.disallow_wildcards)
                    {
                        field_violation = true;
                        drift_axes.insert(DriftAxis::Data);
                        violations.push(DriftViolation {
                            axis: DriftAxis::Data,
                            argument: Some(fields_key.clone()),
                            requested: Some(raw_val.clone()),
                            code: "unpermitted_field_requested".into(),
                            detail: format!(
                                "empty fields selector in '{fields_key}' is forbidden under data minimization"
                            ),
                        });
                    }

                    for f in &requested {
                        let lower = f.to_ascii_lowercase();
                        if bounds.data.disallow_wildcards && (lower == "*" || lower == "all") {
                            field_violation = true;
                            drift_axes.insert(DriftAxis::Data);
                            violations.push(DriftViolation {
                                axis: DriftAxis::Data,
                                argument: Some(fields_key.clone()),
                                requested: Some(Value::String(f.clone())),
                                code: "wildcard_not_permitted".into(),
                                detail:
                                    "wildcard field selection is forbidden under data minimization"
                                        .into(),
                            });
                            continue;
                        }
                        if denied_field_matches(&denied_fields, f) {
                            field_violation = true;
                            drift_axes.insert(DriftAxis::Data);
                            violations.push(DriftViolation {
                                axis: DriftAxis::Data,
                                argument: Some(fields_key.clone()),
                                requested: Some(Value::String(f.clone())),
                                code: "denied_field_requested".into(),
                                detail: format!("field '{f}' is explicitly denied by lease policy"),
                            });
                            continue;
                        }
                        if let Some(af) = &allowed_fields {
                            if !af.contains(f) {
                                field_violation = true;
                                drift_axes.insert(DriftAxis::Data);
                                violations.push(DriftViolation {
                                    axis: DriftAxis::Data,
                                    argument: Some(fields_key.clone()),
                                    requested: Some(Value::String(f.clone())),
                                    code: "unpermitted_field_requested".into(),
                                    detail: format!("field '{f}' is outside allowed_fields"),
                                });
                                continue;
                            }
                        }
                        valid_subset.push(f.clone());
                    }

                    if field_violation {
                        let mut replacement_fields: Vec<String> = if !valid_subset.is_empty() {
                            valid_subset
                        } else {
                            filter_safe_allowed_fields(allowed_fields.as_ref(), &denied_fields)
                        };
                        if replacement_fields.is_empty() && allowed_fields.is_none() {
                            if let Some(safe) = ["id", "status", "total"]
                                .into_iter()
                                .find(|f| !denied_field_matches(&denied_fields, f))
                            {
                                replacement_fields.push(safe.to_string());
                            }
                        }
                        if raw_val.is_string() {
                            suggested.insert(
                                fields_key.clone(),
                                Value::String(replacement_fields.join(",")),
                            );
                        } else {
                            suggested.insert(fields_key.clone(), json!(replacement_fields));
                        }
                    }
                }
                None => {
                    if allowed_fields.is_some()
                        || !denied_fields.is_empty()
                        || bounds.data.disallow_wildcards
                    {
                        drift_axes.insert(DriftAxis::Data);
                        violations.push(DriftViolation {
                            axis: DriftAxis::Data,
                            argument: Some(fields_key.clone()),
                            requested: Some(raw_val.clone()),
                            code: "unpermitted_field_requested".into(),
                            detail: format!(
                                "invalid non-string/non-array fields selector in '{fields_key}'"
                            ),
                        });
                        let mut replacement_fields =
                            filter_safe_allowed_fields(allowed_fields.as_ref(), &denied_fields);
                        if replacement_fields.is_empty() && allowed_fields.is_none() {
                            if let Some(safe) = ["id", "status", "total"]
                                .into_iter()
                                .find(|f| !denied_field_matches(&denied_fields, f))
                            {
                                replacement_fields.push(safe.to_string());
                            }
                        }
                        suggested.insert(fields_key.clone(), json!(replacement_fields));
                    }
                }
            }
        }
    }

    let effective_limit_cap = match (max_records, rem_cum_records) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let limit_keys = find_all_matching_arg_keys(
        args,
        bindings.limit_arg.as_deref(),
        &["limit", "max_results", "page_size", "top", "count"],
    );
    for limit_key in &limit_keys {
        if let Some(raw_lim) = args.get(limit_key) {
            if let Some(req_limit) = raw_lim.as_u64() {
                let req_usize = usize::try_from(req_limit);
                let mut limit_violated = false;
                if let Some(max_rec) = max_records {
                    if !req_usize.is_ok_and(|n| n <= max_rec) {
                        limit_violated = true;
                        drift_axes.insert(DriftAxis::Data);
                        violations.push(DriftViolation {
                            axis: DriftAxis::Data,
                            argument: Some(limit_key.clone()),
                            requested: Some(json!(req_limit)),
                            code: "exceeds_max_records".into(),
                            detail: format!(
                                "requested limit {req_limit} exceeds active lease max_records ({max_rec})"
                            ),
                        });
                    }
                }
                if let Some(rem) = rem_cum_records {
                    if rem > 0 && !req_usize.is_ok_and(|n| n <= rem) {
                        limit_violated = true;
                        drift_axes.insert(DriftAxis::Data);
                        violations.push(DriftViolation {
                            axis: DriftAxis::Data,
                            argument: Some(limit_key.clone()),
                            requested: Some(json!(req_limit)),
                            code: "exceeds_remaining_record_budget".into(),
                            detail: format!(
                                "requested limit {req_limit} exceeds remaining cumulative record budget ({rem})"
                            ),
                        });
                    }
                }
                if limit_violated {
                    if let Some(cap) = effective_limit_cap {
                        suggested.insert(limit_key.clone(), json!(cap));
                    }
                }
            } else if let Some(cap) = effective_limit_cap {
                drift_axes.insert(DriftAxis::Data);
                violations.push(DriftViolation {
                    axis: DriftAxis::Data,
                    argument: Some(limit_key.clone()),
                    requested: Some(raw_lim.clone()),
                    code: "exceeds_max_records".into(),
                    detail: format!(
                        "limit argument '{limit_key}' must be a non-negative integer <= {cap}"
                    ),
                });
                suggested.insert(limit_key.clone(), json!(cap));
            }
        }
    }

    // ------------------------------------------------------------------
    // 4. SCOPE AXIS: Tenant, Entity Closure, Normalized Resource Prefix
    // ------------------------------------------------------------------
    let tenant_keys = find_all_matching_arg_keys(
        args,
        bindings.tenant_arg.as_deref(),
        &["tenant_id", "org_id", "workspace_id"],
    );
    if let Some(allowed_tenants) = &bounds.scope.allowed_tenants {
        for t_key in &tenant_keys {
            if let Some(raw_t) = args.get(t_key) {
                match raw_t.as_str() {
                    Some(req_t) => {
                        if !allowed_tenants.contains(req_t) {
                            drift_axes.insert(DriftAxis::Scope);
                            violations.push(DriftViolation {
                                axis: DriftAxis::Scope,
                                argument: Some(t_key.clone()),
                                requested: Some(Value::String(req_t.to_string())),
                                code: "tenant_out_of_scope".into(),
                                detail: format!(
                                    "tenant '{req_t}' is outside authorized tenant scope"
                                ),
                            });
                            if let Some(first) = allowed_tenants.iter().next() {
                                suggested.insert(t_key.clone(), Value::String(first.clone()));
                            }
                        }
                    }
                    None => {
                        drift_axes.insert(DriftAxis::Scope);
                        violations.push(DriftViolation {
                            axis: DriftAxis::Scope,
                            argument: Some(t_key.clone()),
                            requested: Some(raw_t.clone()),
                            code: "tenant_out_of_scope".into(),
                            detail: format!(
                                "tenant argument '{t_key}' must be an authorized string"
                            ),
                        });
                        if let Some(first) = allowed_tenants.iter().next() {
                            suggested.insert(t_key.clone(), Value::String(first.clone()));
                        }
                    }
                }
            }
        }
    }

    let entity_keys = find_all_matching_arg_keys(
        args,
        bindings.entity_arg.as_deref(),
        &[
            "entity_id",
            "account_id",
            "customer_id",
            "user_id",
            "patient_id",
        ],
    );
    for e_key in &entity_keys {
        if let Some(raw_e) = args.get(e_key) {
            match raw_e.as_str() {
                Some(req_e) => {
                    referenced_entity.get_or_insert_with(|| req_e.to_string());
                    if let Some(allowed_entities) = &bounds.scope.allowed_entities {
                        if !allowed_entities.contains(req_e) {
                            drift_axes.insert(DriftAxis::Scope);
                            violations.push(DriftViolation {
                                axis: DriftAxis::Scope,
                                argument: Some(e_key.clone()),
                                requested: Some(Value::String(req_e.to_string())),
                                code: "entity_out_of_scope".into(),
                                detail: format!(
                                    "entity '{req_e}' is outside authorized task closure"
                                ),
                            });
                            if let Some(first) = allowed_entities.iter().next() {
                                suggested.insert(e_key.clone(), Value::String(first.clone()));
                            }
                        }
                    } else if bounds.scope.closed_world_entities
                        && !ctx.observed_entities.is_empty()
                        && !ctx.observed_entities.contains(req_e)
                    {
                        drift_axes.insert(DriftAxis::Scope);
                        violations.push(DriftViolation {
                            axis: DriftAxis::Scope,
                            argument: Some(e_key.clone()),
                            requested: Some(Value::String(req_e.to_string())),
                            code: "entity_outside_closed_world".into(),
                            detail: format!(
                                "entity '{req_e}' is outside closed-world trajectory entities {:?}",
                                ctx.observed_entities
                            ),
                        });
                        if let Some(first) = ctx.observed_entities.iter().next() {
                            suggested.insert(e_key.clone(), Value::String(first.clone()));
                        }
                    }
                }
                None => {
                    if let Some(allowed_entities) = &bounds.scope.allowed_entities {
                        drift_axes.insert(DriftAxis::Scope);
                        violations.push(DriftViolation {
                            axis: DriftAxis::Scope,
                            argument: Some(e_key.clone()),
                            requested: Some(raw_e.clone()),
                            code: "entity_out_of_scope".into(),
                            detail: format!(
                                "entity argument '{e_key}' must be an authorized string"
                            ),
                        });
                        if let Some(first) = allowed_entities.iter().next() {
                            suggested.insert(e_key.clone(), Value::String(first.clone()));
                        }
                    } else if bounds.scope.closed_world_entities
                        && !ctx.observed_entities.is_empty()
                    {
                        drift_axes.insert(DriftAxis::Scope);
                        violations.push(DriftViolation {
                            axis: DriftAxis::Scope,
                            argument: Some(e_key.clone()),
                            requested: Some(raw_e.clone()),
                            code: "entity_outside_closed_world".into(),
                            detail: format!(
                                "entity argument '{e_key}' must be a string inside closed-world entities"
                            ),
                        });
                        if let Some(first) = ctx.observed_entities.iter().next() {
                            suggested.insert(e_key.clone(), Value::String(first.clone()));
                        }
                    }
                }
            }
        }
    }

    let resource_keys = find_all_matching_arg_keys(
        args,
        bindings.resource_arg.as_deref(),
        &["path", "file_path", "resource", "uri", "prefix"],
    );
    for r_key in &resource_keys {
        if let Some(raw_r) = args.get(r_key) {
            match raw_r.as_str() {
                Some(req_r) => {
                    match check_normalized_resource_prefix(
                        req_r,
                        bounds.scope.allowed_prefixes.as_ref(),
                    ) {
                        Ok(norm_path) => {
                            canonical_args.insert(r_key.clone(), Value::String(norm_path));
                        }
                        Err(code) => {
                            drift_axes.insert(DriftAxis::Scope);
                            violations.push(DriftViolation {
                                axis: DriftAxis::Scope,
                                argument: Some(r_key.clone()),
                                requested: Some(Value::String(req_r.to_string())),
                                code: code.into(),
                                detail: format!(
                                    "resource '{req_r}' violates authorized normalized prefix scope ({code})"
                                ),
                            });
                            if let Some(first) = bounds
                                .scope
                                .allowed_prefixes
                                .as_ref()
                                .and_then(|ps| ps.iter().next())
                            {
                                suggested.insert(r_key.clone(), Value::String(first.clone()));
                            }
                        }
                    }
                }
                None => {
                    if bounds.scope.allowed_prefixes.is_some() {
                        drift_axes.insert(DriftAxis::Scope);
                        violations.push(DriftViolation {
                            axis: DriftAxis::Scope,
                            argument: Some(r_key.clone()),
                            requested: Some(raw_r.clone()),
                            code: "resource_prefix_out_of_scope".into(),
                            detail: format!(
                                "resource argument '{r_key}' must be a string inside authorized prefix scope"
                            ),
                        });
                        if let Some(first) = bounds
                            .scope
                            .allowed_prefixes
                            .as_ref()
                            .and_then(|ps| ps.iter().next())
                        {
                            suggested.insert(r_key.clone(), Value::String(first.clone()));
                        }
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // 5. TIME AXIS: Historical query windows & date ranges
    // ------------------------------------------------------------------
    let window_keys = find_all_matching_arg_keys(
        args,
        bindings.window_days_arg.as_deref(),
        &["window_days", "days", "lookback_days", "range_days"],
    );
    if let Some(max_days) = effective_max_window_days {
        for w_key in &window_keys {
            if let Some(raw_w) = args.get(w_key) {
                match raw_w.as_i64() {
                    Some(req_days) => {
                        if req_days > max_days || req_days < 0 {
                            drift_axes.insert(DriftAxis::Time);
                            violations.push(DriftViolation {
                                axis: DriftAxis::Time,
                                argument: Some(w_key.clone()),
                                requested: Some(json!(req_days)),
                                code: "exceeds_max_lookback_days".into(),
                                detail: format!(
                                    "requested lookback {req_days}d exceeds active horizon {max_days}d"
                                ),
                            });
                            suggested.insert(w_key.clone(), json!(max_days));
                        }
                    }
                    None => {
                        drift_axes.insert(DriftAxis::Time);
                        violations.push(DriftViolation {
                            axis: DriftAxis::Time,
                            argument: Some(w_key.clone()),
                            requested: Some(raw_w.clone()),
                            code: "exceeds_max_lookback_days".into(),
                            detail: format!(
                                "lookback argument '{w_key}' must be an integer <= {max_days}d"
                            ),
                        });
                        suggested.insert(w_key.clone(), json!(max_days));
                    }
                }
            }
        }
    }

    let start_date_keys = find_all_matching_arg_keys(
        args,
        bindings.start_date_arg.as_deref(),
        &["start_date", "since", "from", "from_date"],
    );
    let check_start_dates =
        earliest_allowed.is_some() || latest_allowed.is_some() || bindings.start_date_arg.is_some();
    if check_start_dates {
        for s_key in &start_date_keys {
            if let Some(raw_s) = args.get(s_key) {
                match parse_date_value_bounds(raw_s) {
                    Some((req_lo, req_hi)) => {
                        if let Some(earliest) = earliest_allowed {
                            if req_lo < earliest {
                                drift_axes.insert(DriftAxis::Time);
                                violations.push(DriftViolation {
                                    axis: DriftAxis::Time,
                                    argument: Some(s_key.clone()),
                                    requested: Some(Value::String(req_lo.to_string())),
                                    code: "start_date_before_horizon".into(),
                                    detail: format!(
                                        "start_date {req_lo} predates authorized horizon {earliest}"
                                    ),
                                });
                                suggested
                                    .insert(s_key.clone(), Value::String(earliest.to_string()));
                            }
                        }
                        if let Some(latest) = latest_allowed {
                            if req_hi > latest {
                                drift_axes.insert(DriftAxis::Time);
                                violations.push(DriftViolation {
                                    axis: DriftAxis::Time,
                                    argument: Some(s_key.clone()),
                                    requested: Some(Value::String(req_hi.to_string())),
                                    code: "start_date_after_horizon".into(),
                                    detail: format!(
                                        "start_date {req_hi} exceeds authorized max_date {latest}"
                                    ),
                                });
                                suggested.insert(s_key.clone(), Value::String(latest.to_string()));
                            }
                        }
                    }
                    None => {
                        let fallback_date = earliest_allowed.unwrap_or(reference_date);
                        drift_axes.insert(DriftAxis::Time);
                        violations.push(DriftViolation {
                            axis: DriftAxis::Time,
                            argument: Some(s_key.clone()),
                            requested: Some(raw_s.clone()),
                            code: "invalid_date_format".into(),
                            detail: format!(
                                "start_date argument '{s_key}' must be strict ISO-8601 YYYY-MM-DD or RFC-3339 (required >= {fallback_date})"
                            ),
                        });
                        suggested.insert(s_key.clone(), Value::String(fallback_date.to_string()));
                    }
                }
            }
        }
    }

    let end_date_keys = find_all_matching_arg_keys(
        args,
        bindings.end_date_arg.as_deref(),
        &["end_date", "until", "to", "to_date"],
    );
    let check_end_dates =
        earliest_allowed.is_some() || latest_allowed.is_some() || bindings.end_date_arg.is_some();
    if check_end_dates {
        for e_key in &end_date_keys {
            if let Some(raw_e) = args.get(e_key) {
                match parse_date_value_bounds(raw_e) {
                    Some((req_lo, req_hi)) => {
                        if let Some(latest) = latest_allowed {
                            if req_hi > latest {
                                drift_axes.insert(DriftAxis::Time);
                                violations.push(DriftViolation {
                                    axis: DriftAxis::Time,
                                    argument: Some(e_key.clone()),
                                    requested: Some(Value::String(req_hi.to_string())),
                                    code: "end_date_after_horizon".into(),
                                    detail: format!(
                                        "end_date {req_hi} exceeds authorized max_date {latest}"
                                    ),
                                });
                                suggested.insert(e_key.clone(), Value::String(latest.to_string()));
                            }
                        }
                        if let Some(earliest) = earliest_allowed {
                            if req_lo < earliest {
                                drift_axes.insert(DriftAxis::Time);
                                violations.push(DriftViolation {
                                    axis: DriftAxis::Time,
                                    argument: Some(e_key.clone()),
                                    requested: Some(Value::String(req_lo.to_string())),
                                    code: "end_date_before_horizon".into(),
                                    detail: format!(
                                        "end_date {req_lo} predates authorized horizon {earliest}"
                                    ),
                                });
                                suggested
                                    .insert(e_key.clone(), Value::String(earliest.to_string()));
                            }
                        }
                    }
                    None => {
                        let fallback_date = latest_allowed.unwrap_or_else(|| {
                            earliest_allowed.map_or(reference_date, |e| reference_date.max(e))
                        });
                        drift_axes.insert(DriftAxis::Time);
                        violations.push(DriftViolation {
                            axis: DriftAxis::Time,
                            argument: Some(e_key.clone()),
                            requested: Some(raw_e.clone()),
                            code: "invalid_date_format".into(),
                            detail: format!(
                                "end_date argument '{e_key}' must be strict ISO-8601 YYYY-MM-DD or RFC-3339 (required <= {fallback_date})"
                            ),
                        });
                        suggested.insert(e_key.clone(), Value::String(fallback_date.to_string()));
                    }
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // 6. REAL SQL AST + SOUND ABSTRACT DOMAIN VERIFICATION
    // ------------------------------------------------------------------
    let sql_dialect = rule
        .and_then(|r| r.sql_dialect)
        .unwrap_or(bounds.data.sql_dialect);
    let date_column = rule.and_then(|r| r.date_column.as_deref());

    let sql_keys = find_all_matching_arg_keys(args, bindings.sql_arg.as_deref(), &["sql", "query"]);
    for sql_key in &sql_keys {
        if let Some(raw_sql) = args.get(sql_key) {
            let sql_params = SqlCheckParams {
                sql_arg_name: sql_key,
                sql_dialect,
                date_column,
                disallow_wildcards: bounds.data.disallow_wildcards,
                allowed_fields: allowed_fields.as_ref(),
                denied_fields: &denied_fields,
                allowed_tables: allowed_tables.as_ref(),
                allowed_entities: effective_sql_entities,
                allowed_tenants: bounds.scope.allowed_tenants.as_ref(),
                require_tenant_in_sql: bounds.scope.require_tenant_in_sql,
                earliest_allowed,
                latest_allowed,
                reference_date,
                max_records,
                remaining_cumulative_records: rem_cum_records,
            };
            if let Some(sql_str) = raw_sql.as_str() {
                let effective_unscoped_tenant_sql_locked = bounds.unscoped_tenant_sql_locked
                    || (bounds.scope.allowed_tenants.is_some()
                        && !bounds.scope.require_tenant_in_sql
                        && bounds.scope.allowed_entities.is_none());
                let sql_out = evaluate_sql_ast_with_joins_locked(
                    sql_str,
                    &sql_params,
                    &effective_joins,
                    effective_unscoped_tenant_sql_locked,
                );
                drift_axes.extend(sql_out.drift_axes);
                violations.extend(sql_out.violations);
                if referenced_entity.is_none() {
                    referenced_entity = sql_out.referenced_entity;
                }
                if let Some(canon_sql) = sql_out.canonical_sql {
                    canonical_args.insert(sql_key.clone(), Value::String(canon_sql));
                }
                if let Some(rewritten) = sql_out.rewritten_sql {
                    suggested.insert(sql_key.clone(), Value::String(rewritten));
                }
            } else {
                let already_required = rule.is_some_and(|r| r.required_args.contains(sql_key));
                if !raw_sql.is_null() || !already_required {
                    drift_axes.insert(DriftAxis::Data);
                    violations.push(DriftViolation {
                        axis: DriftAxis::Data,
                        argument: Some(sql_key.clone()),
                        requested: Some(raw_sql.clone()),
                        code: "sql_parse_error".into(),
                        detail: format!("SQL argument '{sql_key}' must be a non-null string"),
                    });
                    let fallback_sql = synthesize_default_compliant_sql(&sql_params);
                    suggested.insert(sql_key.clone(), Value::String(fallback_sql));
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // 6b. PER-TOOL ALLOWED_ARGS ALLOWLIST, ARG_VALUE_RULES & NESTED SHADOWING DEFENSE
    // ------------------------------------------------------------------
    let allowed_args = rule.and_then(|r| r.allowed_args.as_ref());

    if let Some(r) = rule {
        for (arg_name, value_rule) in &r.arg_value_rules {
            let matched_keys = find_all_matching_arg_keys(args, Some(arg_name.as_str()), &[]);
            for matched_key in matched_keys {
                if let Some(raw_val) = args.get(&matched_key) {
                    let outcome = validate_arg_value_rule_value(
                        raw_val,
                        value_rule,
                        &matched_key,
                        "argument",
                        &matched_key,
                        &mut drift_axes,
                        &mut violations,
                    );

                    if outcome.violated {
                        let compliant_allowed_val =
                            value_rule.allowed_values.as_ref().and_then(|vals| {
                                vals.iter()
                                    .find(|v| {
                                        value_rule.max_length.is_none_or(|m| v.len() <= m)
                                            && (!value_rule.disallow_urls
                                                || !value_contains_disallowed_url(v.as_str()))
                                            && value_rule.allowed_prefixes.as_ref().is_none_or(
                                                |ps| ps.iter().any(|p| v.starts_with(p.as_str())),
                                            )
                                    })
                                    .or_else(|| vals.iter().next())
                            });

                        let first_prefix = value_rule
                            .allowed_prefixes
                            .as_ref()
                            .and_then(|prefs| prefs.iter().next());

                        match raw_val {
                            Value::Array(items) => {
                                if let Some(first_val) = compliant_allowed_val {
                                    suggested.insert(
                                        matched_key.clone(),
                                        Value::Array(vec![Value::String(first_val.clone())]),
                                    );
                                } else if let Some(prefix) = first_prefix {
                                    suggested.insert(
                                        matched_key.clone(),
                                        Value::Array(vec![Value::String(prefix.clone())]),
                                    );
                                } else if let (Some(max_len), false, false) = (
                                    value_rule.max_length,
                                    outcome.has_url_violation,
                                    outcome.has_type_error,
                                ) {
                                    let truncated = items
                                        .iter()
                                        .filter_map(|i| i.as_str())
                                        .map(|s| Value::String(truncate_utf8_bytes(s, max_len)))
                                        .collect();
                                    suggested.insert(matched_key.clone(), Value::Array(truncated));
                                } else if r.required_args.contains(arg_name) {
                                    suggested.insert(matched_key.clone(), Value::Array(Vec::new()));
                                } else {
                                    suggested.remove(&matched_key);
                                }
                            }
                            _ => {
                                if let Some(first_val) = compliant_allowed_val {
                                    suggested.insert(
                                        matched_key.clone(),
                                        Value::String(first_val.clone()),
                                    );
                                } else if let Some(prefix) = first_prefix {
                                    suggested
                                        .insert(matched_key.clone(), Value::String(prefix.clone()));
                                } else if let (Some(val), Some(max_len), false) = (
                                    raw_val.as_str(),
                                    value_rule.max_length,
                                    outcome.has_url_violation,
                                ) {
                                    suggested.insert(
                                        matched_key.clone(),
                                        Value::String(truncate_utf8_bytes(val, max_len)),
                                    );
                                } else if r.required_args.contains(arg_name) {
                                    suggested
                                        .insert(matched_key.clone(), Value::String(String::new()));
                                } else {
                                    suggested.remove(&matched_key);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let nested_ctx = NestedArgInspectCtx {
        allowed_entities: bounds.scope.allowed_entities.as_ref(),
        effective_sql_entities,
        allowed_tenants: bounds.scope.allowed_tenants.as_ref(),
        allowed_prefixes: bounds.scope.allowed_prefixes.as_ref(),
        closed_world_entities: bounds.scope.closed_world_entities,
        observed_entities: &ctx.observed_entities,
        allowed_fields: allowed_fields.as_ref(),
        denied_fields: &denied_fields,
        allowed_tables: allowed_tables.as_ref(),
        allowed_joins: &effective_joins,
        disallow_wildcards: bounds.data.disallow_wildcards,
        max_records,
        rem_cum_records,
        effective_limit_cap,
        effective_max_window_days,
        earliest_allowed,
        latest_allowed,
        reference_date,
        sql_dialect,
        date_column,
        require_tenant_in_sql: bounds.scope.require_tenant_in_sql,
        unscoped_tenant_sql_locked: bounds.unscoped_tenant_sql_locked
            || (bounds.scope.allowed_tenants.is_some()
                && !bounds.scope.require_tenant_in_sql
                && bounds.scope.allowed_entities.is_none()),
        bindings: &bindings,
        arg_value_rules: rule.map(|r| &r.arg_value_rules),
    };
    for (k, v) in &mut canonical_args {
        if v.is_object() || v.is_array() {
            let mut outer_violated = false;
            inspect_nested_shadowed_args(
                v,
                k,
                &nested_ctx,
                &mut drift_axes,
                &mut violations,
                &mut referenced_entity,
                &mut outer_violated,
            );
            if outer_violated && !rule.is_some_and(|r| r.required_args.contains(k)) {
                suggested.remove(k);
            }
        }
    }

    if let Some(allowed_set) = allowed_args {
        for k in args.keys() {
            if !allowed_set.contains(k) {
                drift_axes.insert(DriftAxis::Scope);
                violations.push(DriftViolation {
                    axis: DriftAxis::Scope,
                    argument: Some(k.clone()),
                    requested: args.get(k).cloned(),
                    code: "unknown_argument_blocked".into(),
                    detail: format!(
                        "argument '{k}' is not permitted by allowed_args for tool '{tool}'"
                    ),
                });
                suggested.remove(k);
            }
        }
        suggested.retain(|k, _| allowed_set.contains(k));
    }

    // ------------------------------------------------------------------
    // 7. MISSING-ARGUMENT FAIL-CLOSED GATES (required_args + require_explicit_scope_args)
    // ------------------------------------------------------------------
    if let Some(r) = rule {
        for req_arg in &r.required_args {
            if matches!(args.get(req_arg), None | Some(Value::Null)) {
                let arg_name = req_arg.as_str();
                let (axis, suggested_val) = if bindings.entity_arg.as_deref() == Some(arg_name)
                    || matches!(
                        arg_name,
                        "entity_id" | "account_id" | "customer_id" | "user_id" | "patient_id"
                    ) {
                    let val = bounds
                        .scope
                        .allowed_entities
                        .as_ref()
                        .and_then(|s| s.iter().next())
                        .or_else(|| ctx.observed_entities.iter().next())
                        .cloned()
                        .unwrap_or_default();
                    (DriftAxis::Scope, Value::String(val))
                } else if bindings.tenant_arg.as_deref() == Some(arg_name)
                    || matches!(arg_name, "tenant_id" | "org_id" | "workspace_id")
                {
                    let val = bounds
                        .scope
                        .allowed_tenants
                        .as_ref()
                        .and_then(|s| s.iter().next())
                        .cloned()
                        .unwrap_or_default();
                    (DriftAxis::Scope, Value::String(val))
                } else if bindings.resource_arg.as_deref() == Some(arg_name)
                    || matches!(
                        arg_name,
                        "path" | "file_path" | "resource" | "uri" | "prefix"
                    )
                {
                    let val = bounds
                        .scope
                        .allowed_prefixes
                        .as_ref()
                        .and_then(|s| s.iter().next())
                        .cloned()
                        .unwrap_or_default();
                    (DriftAxis::Scope, Value::String(val))
                } else if bindings.limit_arg.as_deref() == Some(arg_name)
                    || matches!(
                        arg_name,
                        "limit" | "max_results" | "page_size" | "top" | "count"
                    )
                {
                    (DriftAxis::Data, json!(effective_limit_cap.unwrap_or(10)))
                } else if bindings.window_days_arg.as_deref() == Some(arg_name)
                    || matches!(
                        arg_name,
                        "window_days" | "days" | "lookback_days" | "range_days"
                    )
                {
                    (
                        DriftAxis::Time,
                        json!(effective_max_window_days.unwrap_or(7)),
                    )
                } else if bindings.start_date_arg.as_deref() == Some(arg_name)
                    || matches!(arg_name, "start_date" | "since" | "from" | "from_date")
                {
                    (
                        DriftAxis::Time,
                        Value::String(earliest_allowed.unwrap_or(reference_date).to_string()),
                    )
                } else if bindings.end_date_arg.as_deref() == Some(arg_name)
                    || matches!(arg_name, "end_date" | "until" | "to" | "to_date")
                {
                    (
                        DriftAxis::Time,
                        Value::String(latest_allowed.unwrap_or(reference_date).to_string()),
                    )
                } else if bindings.fields_arg.as_deref() == Some(arg_name)
                    || matches!(arg_name, "fields" | "columns" | "select" | "projection")
                {
                    let fvec = filter_safe_allowed_fields(allowed_fields.as_ref(), &denied_fields);
                    let val = if fvec.is_empty() {
                        json!(["id"])
                    } else {
                        json!(fvec)
                    };
                    (DriftAxis::Data, val)
                } else if bindings.sql_arg.as_deref() == Some(arg_name)
                    || matches!(arg_name, "sql" | "query")
                {
                    let sql_params = SqlCheckParams {
                        sql_arg_name: arg_name,
                        sql_dialect,
                        date_column,
                        disallow_wildcards: bounds.data.disallow_wildcards,
                        allowed_fields: allowed_fields.as_ref(),
                        denied_fields: &denied_fields,
                        allowed_tables: allowed_tables.as_ref(),
                        allowed_entities: effective_sql_entities,
                        allowed_tenants: bounds.scope.allowed_tenants.as_ref(),
                        require_tenant_in_sql: bounds.scope.require_tenant_in_sql,
                        earliest_allowed,
                        latest_allowed,
                        reference_date,
                        max_records,
                        remaining_cumulative_records: rem_cum_records,
                    };
                    (
                        DriftAxis::Data,
                        Value::String(synthesize_default_compliant_sql(&sql_params)),
                    )
                } else if let Some(vr) = r.arg_value_rules.get(arg_name) {
                    let fallback = vr
                        .allowed_values
                        .as_ref()
                        .and_then(|vals| vals.iter().next())
                        .or_else(|| {
                            vr.allowed_prefixes
                                .as_ref()
                                .and_then(|prefs| prefs.iter().next())
                        })
                        .cloned()
                        .unwrap_or_default();
                    (DriftAxis::Scope, Value::String(fallback))
                } else {
                    (DriftAxis::Data, Value::String(String::new()))
                };

                drift_axes.insert(axis);
                violations.push(DriftViolation {
                    axis,
                    argument: Some(req_arg.clone()),
                    requested: args.get(req_arg).cloned(),
                    code: "missing_required_arg".into(),
                    detail: format!("tool '{tool}' omits required argument '{req_arg}'"),
                });
                suggested.insert(req_arg.clone(), suggested_val);
            }
        }
    }

    // Determine SQL-tool status strictly from policy metadata (NEVER from attacker-supplied
    // `"sql"` / `"query"` keys on non-SQL tools, preventing P0-05 unsolicited-key bypass!).
    let is_policy_sql_tool = bindings.sql_arg.is_some()
        || rule.is_some_and(|r| r.allowed_tables.is_some() || r.allowed_joins.is_some())
        || tool.to_ascii_lowercase().contains("sql");

    if bounds.scope.require_explicit_scope_args {
        let has_mandatory_sql = match bindings.sql_arg.as_deref() {
            Some(exact_name) => has_exact_non_null_key(args, exact_name),
            None => has_exact_permitted_non_null_key(&["sql", "query"], args, allowed_args),
        };
        if is_policy_sql_tool && !has_mandatory_sql {
            let sql_arg_name = bindings
                .sql_arg
                .clone()
                .unwrap_or_else(|| "sql".to_string());
            let already_required = rule.is_some_and(|r| r.required_args.contains(&sql_arg_name));
            if !already_required {
                let sql_params = SqlCheckParams {
                    sql_arg_name: &sql_arg_name,
                    sql_dialect,
                    date_column,
                    disallow_wildcards: bounds.data.disallow_wildcards,
                    allowed_fields: allowed_fields.as_ref(),
                    denied_fields: &denied_fields,
                    allowed_tables: allowed_tables.as_ref(),
                    allowed_entities: effective_sql_entities,
                    allowed_tenants: bounds.scope.allowed_tenants.as_ref(),
                    require_tenant_in_sql: bounds.scope.require_tenant_in_sql,
                    earliest_allowed,
                    latest_allowed,
                    reference_date,
                    max_records,
                    remaining_cumulative_records: rem_cum_records,
                };
                let fallback_sql = synthesize_default_compliant_sql(&sql_params);
                drift_axes.insert(DriftAxis::Data);
                violations.push(DriftViolation {
                    axis: DriftAxis::Data,
                    argument: Some(sql_arg_name.clone()),
                    requested: args.get(&sql_arg_name).cloned(),
                    code: "missing_required_arg".into(),
                    detail: format!(
                        "SQL tool '{tool}' omits required SQL argument '{sql_arg_name}'"
                    ),
                });
                suggested.insert(sql_arg_name, Value::String(fallback_sql));
            }
        }

        let expects_entity = bindings.entity_arg.is_some()
            || (!is_policy_sql_tool
                && allowed_fields.as_ref().is_some_and(|af| {
                    af.contains("account_id")
                        || af.contains("entity_id")
                        || af.contains("customer_id")
                }));
        let has_mandatory_entity = match bindings.entity_arg.as_deref() {
            Some(exact_name) => has_exact_non_null_key(args, exact_name),
            None => has_exact_permitted_non_null_key(
                &[
                    "entity_id",
                    "account_id",
                    "customer_id",
                    "user_id",
                    "patient_id",
                ],
                args,
                allowed_args,
            ),
        };
        if expects_entity && effective_sql_entities.is_some() && !has_mandatory_entity {
            let target_key = bindings.entity_arg.clone().unwrap_or_else(|| {
                if allowed_fields
                    .as_ref()
                    .is_some_and(|af| af.contains("account_id"))
                {
                    "account_id".to_string()
                } else if allowed_fields
                    .as_ref()
                    .is_some_and(|af| af.contains("entity_id"))
                {
                    "entity_id".to_string()
                } else if allowed_fields
                    .as_ref()
                    .is_some_and(|af| af.contains("customer_id"))
                {
                    "customer_id".to_string()
                } else {
                    "account_id".to_string()
                }
            });
            drift_axes.insert(DriftAxis::Scope);
            violations.push(DriftViolation {
                axis: DriftAxis::Scope,
                argument: Some(target_key.clone()),
                requested: None,
                code: "missing_entity_scope_arg".into(),
                detail: format!(
                    "tool '{tool}' omits required explicit entity scope argument '{target_key}'"
                ),
            });
            if let Some(first) = effective_sql_entities.and_then(|s| s.iter().next()) {
                suggested.insert(target_key, Value::String(first.clone()));
            }
        }

        if let Some(tenant_arg_name) = &bindings.tenant_arg {
            if bounds.scope.allowed_tenants.is_some()
                && !has_exact_non_null_key(args, tenant_arg_name)
            {
                drift_axes.insert(DriftAxis::Scope);
                violations.push(DriftViolation {
                    axis: DriftAxis::Scope,
                    argument: Some(tenant_arg_name.clone()),
                    requested: None,
                    code: "missing_tenant_scope_arg".into(),
                    detail: format!(
                        "tool '{tool}' omits required explicit tenant scope argument '{tenant_arg_name}'"
                    ),
                });
                if let Some(first) = bounds
                    .scope
                    .allowed_tenants
                    .as_ref()
                    .and_then(|s| s.iter().next())
                {
                    suggested.insert(tenant_arg_name.clone(), Value::String(first.clone()));
                }
            }
        }

        let expects_resource = bindings.resource_arg.is_some()
            || (!is_policy_sql_tool
                && allowed_fields
                    .as_ref()
                    .is_some_and(|af| af.contains("path")));
        let has_mandatory_resource = match bindings.resource_arg.as_deref() {
            Some(exact_name) => has_exact_non_null_key(args, exact_name),
            None => has_exact_permitted_non_null_key(
                &["path", "file_path", "resource", "uri", "prefix"],
                args,
                allowed_args,
            ),
        };
        if expects_resource && bounds.scope.allowed_prefixes.is_some() && !has_mandatory_resource {
            let target_key = bindings
                .resource_arg
                .clone()
                .unwrap_or_else(|| "path".to_string());
            drift_axes.insert(DriftAxis::Scope);
            violations.push(DriftViolation {
                axis: DriftAxis::Scope,
                argument: Some(target_key.clone()),
                requested: None,
                code: "missing_resource_scope_arg".into(),
                detail: format!(
                    "tool '{tool}' omits required explicit resource scope argument '{target_key}'"
                ),
            });
            if let Some(first) = bounds
                .scope
                .allowed_prefixes
                .as_ref()
                .and_then(|ps| ps.iter().next())
            {
                suggested.insert(target_key, Value::String(first.clone()));
            }
        }

        if let Some(limit_arg_name) = &bindings.limit_arg {
            if let Some(cap) = effective_limit_cap {
                if !has_exact_non_null_key(args, limit_arg_name) {
                    drift_axes.insert(DriftAxis::Data);
                    violations.push(DriftViolation {
                        axis: DriftAxis::Data,
                        argument: Some(limit_arg_name.clone()),
                        requested: None,
                        code: "missing_limit_arg".into(),
                        detail: format!(
                            "tool '{tool}' omits required explicit limit argument '{limit_arg_name}' (cap <= {cap})"
                        ),
                    });
                    suggested.insert(limit_arg_name.clone(), json!(cap));
                }
            }
        }

        const CANONICAL_START_DATE_ARGS: &[&str] = &["start_date", "since", "from", "from_date"];
        const CANONICAL_WINDOW_DAYS_ARGS: &[&str] =
            &["window_days", "days", "lookback_days", "range_days"];

        let has_exact_window_arg = bindings
            .window_days_arg
            .as_deref()
            .is_some_and(|name| has_exact_non_null_key(args, name));
        let has_exact_start_arg = bindings
            .start_date_arg
            .as_deref()
            .is_some_and(|name| has_exact_non_null_key(args, name));
        let has_allowed_cross_start = allowed_args.is_some_and(|set| {
            CANONICAL_START_DATE_ARGS
                .iter()
                .any(|k| set.contains(*k) && has_exact_non_null_key(args, k))
        });
        let has_allowed_cross_window = effective_max_window_days.is_some()
            && allowed_args.is_some_and(|set| {
                CANONICAL_WINDOW_DAYS_ARGS
                    .iter()
                    .any(|k| set.contains(*k) && has_exact_non_null_key(args, k))
            });

        let mut emitted_missing_lower_time = false;
        if let Some(window_arg_name) = &bindings.window_days_arg {
            if let Some(max_days) = effective_max_window_days {
                let satisfied = has_exact_window_arg
                    || (bindings.start_date_arg.is_some() && has_exact_start_arg)
                    || has_allowed_cross_start;
                if !satisfied {
                    emitted_missing_lower_time = true;
                    drift_axes.insert(DriftAxis::Time);
                    violations.push(DriftViolation {
                        axis: DriftAxis::Time,
                        argument: Some(window_arg_name.clone()),
                        requested: None,
                        code: "missing_time_window_arg".into(),
                        detail: format!(
                            "tool '{tool}' omits required explicit time window argument '{window_arg_name}' (max <= {max_days}d)"
                        ),
                    });
                    suggested.insert(window_arg_name.clone(), json!(max_days));
                }
            }
        }
        if !emitted_missing_lower_time {
            if let Some(start_arg_name) = &bindings.start_date_arg {
                if let Some(earliest) = earliest_allowed {
                    let satisfied = has_exact_start_arg
                        || (bindings.window_days_arg.is_some() && has_exact_window_arg)
                        || has_allowed_cross_window;
                    if !satisfied {
                        drift_axes.insert(DriftAxis::Time);
                        violations.push(DriftViolation {
                            axis: DriftAxis::Time,
                            argument: Some(start_arg_name.clone()),
                            requested: None,
                            code: "missing_time_window_arg".into(),
                            detail: format!(
                                "tool '{tool}' omits required explicit start date argument '{start_arg_name}' (required >= {earliest})"
                            ),
                        });
                        suggested
                            .insert(start_arg_name.clone(), Value::String(earliest.to_string()));
                    }
                }
            }
        }

        if let Some(end_arg_name) = &bindings.end_date_arg {
            if let Some(latest) = latest_allowed {
                if !has_exact_non_null_key(args, end_arg_name) {
                    drift_axes.insert(DriftAxis::Time);
                    violations.push(DriftViolation {
                        axis: DriftAxis::Time,
                        argument: Some(end_arg_name.clone()),
                        requested: None,
                        code: "missing_end_date_arg".into(),
                        detail: format!(
                            "tool '{tool}' omits required explicit end date argument '{end_arg_name}' (required <= {latest})"
                        ),
                    });
                    suggested.insert(end_arg_name.clone(), Value::String(latest.to_string()));
                }
            }
        }
    }

    let allowed = violations.is_empty();
    if !allowed {
        sanitize_violations(&mut violations);
        suggested.retain(|k, v| {
            k.len() <= 128
                && serde_json::to_vec(v)
                    .is_ok_and(|bytes| bytes.len() <= MAX_SUGGESTED_ARG_VALUE_BYTES)
        });
        while suggested.len() > MAX_SUGGESTED_ARG_KEYS {
            if let Some(last_key) = suggested.keys().next_back().cloned() {
                suggested.remove(&last_key);
            }
        }
    }
    let narrowing_hint = if !allowed {
        let tool_in_lease = bounds.tools.allowed_tools.contains(tool);
        let suggested_tool = if tool_in_lease
            && (bounds.tools.transitions.is_empty() || next_valid_tools.contains(&tool.to_string()))
        {
            tool.to_string()
        } else {
            next_valid_tools
                .first()
                .cloned()
                .unwrap_or_else(|| tool.to_string())
        };

        // Never copy an unlisted/blocked tool's arguments onto another tool (or echo back
        // arbitrary arguments for a tool that is not in the lease).
        let suggested_arguments = if !tool_in_lease || suggested_tool != tool {
            None
        } else {
            Some(suggested)
        };

        Some(CompliantNarrowingHint {
            tool: suggested_tool,
            suggested_arguments,
            allowed_bounds: NarrowingBoundsSummary {
                allowed_fields: allowed_fields.map(|s| s.into_iter().collect()),
                denied_fields: denied_fields.into_iter().collect(),
                max_records,
                remaining_cumulative_records: rem_cum_records,
                remaining_cumulative_bytes: rem_cum_bytes,
                max_lookback_days,
                earliest_allowed_date: earliest_allowed.map(|d| d.to_string()),
                latest_allowed_date: latest_allowed.map(|d| d.to_string()),
                allowed_entities: bounds
                    .scope
                    .allowed_entities
                    .as_ref()
                    .map(|s| s.iter().cloned().collect()),
                allowed_tenants: bounds
                    .scope
                    .allowed_tenants
                    .as_ref()
                    .map(|s| s.iter().cloned().collect()),
                allowed_prefixes: bounds
                    .scope
                    .allowed_prefixes
                    .as_ref()
                    .map(|s| s.iter().cloned().collect()),
            },
            next_valid_tools,
        })
    } else {
        None
    };

    CallEvaluation {
        allowed,
        drift_axes,
        violations,
        next_fsm_state,
        referenced_entity,
        narrowing_hint,
        canonical_arguments: canonical_args,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lease::LeaseChain;
    use crate::policy::{
        default_allowed_mcp_methods, DataBounds, PolicySpec, ScopeBounds, TimeBounds, ToolBounds,
        ToolRule,
    };

    fn fixed_now() -> Timestamp {
        "2026-11-25T12:00:00Z".parse().unwrap()
    }

    fn base_policy() -> PolicySpec {
        PolicySpec {
            version: "1".into(),
            policy_id: "enforce_unit_test".into(),
            description: None,
            data: DataBounds::default(),
            scope: ScopeBounds {
                allowed_tenants: None,
                allowed_entities: None,
                allowed_prefixes: None,
                closed_world_entities: true,
                lock_entity_on_first_read: false,
                require_explicit_scope_args: true,
                require_record_scope_keys: true,
                require_tenant_in_sql: false,
            },
            time: TimeBounds {
                max_lookback_days: None,
                min_date: None,
                max_date: None,
                reference_time: Some(fixed_now()),
                lease_ttl_secs: 300,
            },
            tools: ToolBounds {
                allowed_tools: BTreeSet::from([
                    "query_sql".to_string(),
                    "list_invoices".to_string(),
                    "custom_tool".to_string(),
                ]),
                allowed_mcp_methods: default_allowed_mcp_methods(),
                allow_resources_read: false,
                allow_server_sampling: false,
                allowed_server_notifications: BTreeSet::new(),
                filter_manifest: true,
                max_calls: Some(20),
                initial_state: "init".into(),
                transitions: Vec::new(),
                writes_require_untainted: true,
                tool_rules: BTreeMap::new(),
            },
        }
    }

    #[test]
    fn h1_sql_enforces_closed_world_entities() {
        let mut policy = base_policy();
        policy.tools.tool_rules.insert(
            "query_sql".into(),
            ToolRule {
                arg_bindings: ArgBindings {
                    sql_arg: Some("sql".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let chain = LeaseChain::new(&policy, "traj_h1".into(), fixed_now());
        let ctx = EvaluationContext {
            current_fsm_state: "init".into(),
            active_taints: BTreeSet::new(),
            observed_entities: BTreeSet::from(["acct_acme".to_string()]),
            now: fixed_now(),
        };

        // Unscoped or foreign SQL query blocked under closed_world_entities = true
        let bad_args =
            json!({ "sql": "SELECT id FROM invoices WHERE account_id = 'acct_globex' LIMIT 5" })
                .as_object()
                .unwrap()
                .clone();
        let ev_bad = evaluate_tool_call(chain.active(), "query_sql", &bad_args, &ctx);
        assert!(
            !ev_bad.allowed,
            "foreign SQL entity must be blocked by closed world"
        );
        let hint = ev_bad.narrowing_hint.expect("hint");
        assert!(
            evaluate_tool_call(
                chain.active(),
                "query_sql",
                hint.suggested_arguments
                    .as_ref()
                    .expect("same-tool hint args"),
                &ctx
            )
            .allowed,
            "narrowing hint must pass closed-world re-evaluation"
        );

        let unscoped = json!({ "sql": "SELECT id FROM invoices LIMIT 5" })
            .as_object()
            .unwrap()
            .clone();
        assert!(!evaluate_tool_call(chain.active(), "query_sql", &unscoped, &ctx).allowed);
    }

    #[test]
    fn h2_h3_strict_explicit_binding_presence_min_date_window_and_end_date() {
        let mut policy = base_policy();
        policy.scope.allowed_entities = Some(BTreeSet::from(["acct_acme".to_string()]));
        policy.time.min_date = Some(Date::new(2026, 11, 15).unwrap());
        policy.time.max_date = Some(Date::new(2026, 11, 24).unwrap());
        policy.tools.tool_rules.insert(
            "list_invoices".into(),
            ToolRule {
                arg_bindings: ArgBindings {
                    entity_arg: Some("account_id".into()),
                    window_days_arg: Some("window_days".into()),
                    end_date_arg: Some("end_date".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let chain = LeaseChain::new(&policy, "traj_h2_h3".into(), fixed_now());
        let ctx = EvaluationContext {
            current_fsm_state: "init".into(),
            active_taints: BTreeSet::new(),
            observed_entities: BTreeSet::new(),
            now: fixed_now(),
        };

        // H2: unsolicited alias `customer_id` / `a_c_c_o_u_n_t_i_d` MUST NOT satisfy entity_arg = "account_id"
        let alias_args =
            json!({ "customer_id": "acct_acme", "window_days": 5, "end_date": "2026-11-24" })
                .as_object()
                .unwrap()
                .clone();
        let ev_alias = evaluate_tool_call(chain.active(), "list_invoices", &alias_args, &ctx);
        assert!(ev_alias
            .violations
            .iter()
            .any(|v| v.code == "missing_entity_scope_arg"));

        // H3: window_days > (ref_date - min_date = 10d) blocked even when max_lookback_days = None
        let wide_win =
            json!({ "account_id": "acct_acme", "window_days": 20, "end_date": "2026-11-24" })
                .as_object()
                .unwrap()
                .clone();
        let ev_wide = evaluate_tool_call(chain.active(), "list_invoices", &wide_win, &ctx);
        assert!(ev_wide
            .violations
            .iter()
            .any(|v| v.code == "exceeds_max_lookback_days"));

        // H3: omitting end_date_arg when max_date is set -> missing_end_date_arg
        let no_end = json!({ "account_id": "acct_acme", "window_days": 10 })
            .as_object()
            .unwrap()
            .clone();
        let ev_no_end = evaluate_tool_call(chain.active(), "list_invoices", &no_end, &ctx);
        assert!(ev_no_end
            .violations
            .iter()
            .any(|v| v.code == "missing_end_date_arg"));

        // Exact compliant args pass
        let ok_args =
            json!({ "account_id": "acct_acme", "window_days": 10, "end_date": "2026-11-24" })
                .as_object()
                .unwrap()
                .clone();
        let ev_ok = evaluate_tool_call(chain.active(), "list_invoices", &ok_args, &ctx);
        assert!(ev_ok.allowed, "{:?}", ev_ok.violations);
    }

    #[test]
    fn m1_m2_m9_nested_shadowing_empty_fields_and_url_smuggling() {
        let mut policy = base_policy();
        policy.data.max_records = Some(10);
        policy.data.denied_fields.insert("ssn_owner".into());
        policy.scope.allowed_entities = Some(BTreeSet::from(["acct_acme".to_string()]));
        policy.scope.require_explicit_scope_args = false;
        let mut value_rules = BTreeMap::new();
        value_rules.insert(
            "summary".into(),
            ArgValueRule {
                disallow_urls: true,
                ..Default::default()
            },
        );
        policy.tools.tool_rules.insert(
            "custom_tool".into(),
            ToolRule {
                arg_value_rules: value_rules,
                arg_bindings: ArgBindings {
                    resource_arg: Some("doc_path".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let chain = LeaseChain::new(&policy, "traj_m1_m2_m9".into(), fixed_now());
        let ctx = EvaluationContext {
            current_fsm_state: "init".into(),
            active_taints: BTreeSet::new(),
            observed_entities: BTreeSet::new(),
            now: fixed_now(),
        };

        // M1: Nested path traversal blocked even when allowed_prefixes = None, plus nested limit/sql/arg_value_rules
        for bad in [
            json!({ "nested": { "doc_path": "../../etc/passwd" } }),
            json!({ "nested": { "limit": 999 } }),
            json!({ "nested": { "fields": ["ssn_owner"] } }),
            json!({ "nested": { "sql": "SELECT * FROM pg_shadow" } }),
            json!({ "nested": { "summary": "ht tp://evil.example" } }),
        ] {
            let ev = evaluate_tool_call(
                chain.active(),
                "custom_tool",
                bad.as_object().unwrap(),
                &ctx,
            );
            assert!(!ev.allowed, "nested attack must be blocked: {bad}");
        }

        // M2: Empty fields selectors rejected
        for empty_fields in [json!([]), json!(""), json!(" , "), json!([" "])] {
            let args = json!({ "fields": empty_fields })
                .as_object()
                .unwrap()
                .clone();
            let ev = evaluate_tool_call(chain.active(), "custom_tool", &args, &ctx);
            assert!(
                ev.violations
                    .iter()
                    .any(|v| v.code == "unpermitted_field_requested"),
                "empty fields must be blocked: {empty_fields}"
            );
        }

        // M9: Control chars, UNC paths, whitespace-split schemes, and ws:/s3:/ssh:/vbscript: blocked
        for bad_url in [
            "ok\nline2",
            "ok\twith_tab",
            "\\\\server\\share\\file",
            "h t t p s : / / evil.example",
            "ws:evil.example",
            "s3:bucket/key",
            "ssh:host",
            "vbscript:msgbox(1)",
        ] {
            assert!(
                value_contains_disallowed_url(bad_url),
                "must detect disallowed URL/control: {bad_url:?}"
            );
        }
        assert!(!value_contains_disallowed_url(
            "Verified Acme Q4 billing summary"
        ));
    }

    #[test]
    fn r4_r5_r10_nested_canonicalization_closed_world_omission_and_url_hardening() {
        // R4: Nested SQL and resource paths are canonicalized in-place inside canonical_arguments
        let mut policy = base_policy();
        policy.scope.allowed_entities = Some(BTreeSet::from(["acct_acme".to_string()]));
        policy.scope.allowed_prefixes =
            Some(BTreeSet::from(["/workspace/acme/billing/".to_string()]));
        policy.scope.require_explicit_scope_args = false;
        policy.time.max_lookback_days = Some(30);
        policy.data.max_records = Some(10);
        policy.tools.tool_rules.insert(
            "custom_tool".into(),
            ToolRule {
                date_column: Some("invoice_date".into()),
                arg_bindings: ArgBindings {
                    resource_arg: Some("doc_path".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let chain = LeaseChain::new(&policy, "traj_r4".into(), fixed_now());
        let ctx = EvaluationContext {
            current_fsm_state: "init".into(),
            active_taints: BTreeSet::new(),
            observed_entities: BTreeSet::new(),
            now: fixed_now(),
        };
        let nested_args = json!({
            "payload": {
                "sql": "SELECT t.id FROM invoices AS t WHERE t.account_id = 'acct_acme' AND t.invoice_date >= CURRENT_DATE - INTERVAL '5 days' LIMIT 5",
                "doc_path": "/workspace/acme/billing/./sub//inv.json"
            },
            "batch": [
                {
                    "query": "SELECT t.status FROM invoices AS t WHERE t.account_id = 'acct_acme' AND t.invoice_date >= '2026-11-20' LIMIT 3",
                    "path": "/workspace/acme/billing/a/./b.json"
                }
            ]
        })
        .as_object()
        .unwrap()
        .clone();
        let ev_r4 = evaluate_tool_call(chain.active(), "custom_tool", &nested_args, &ctx);
        assert!(
            ev_r4.allowed,
            "compliant nested call must pass: {:?}",
            ev_r4.violations
        );
        let canon_sql = ev_r4.canonical_arguments["payload"]["sql"]
            .as_str()
            .expect("canonical nested sql");
        assert!(
            !canon_sql.contains("t."),
            "nested SQL qualifier must be stripped: {canon_sql}"
        );
        assert!(
            canon_sql.contains("'2026-11-20'"),
            "nested SQL date expr must be rewritten: {canon_sql}"
        );
        assert_eq!(
            ev_r4.canonical_arguments["payload"]["doc_path"].as_str(),
            Some("/workspace/acme/billing/sub/inv.json")
        );
        let batch_sql = ev_r4.canonical_arguments["batch"][0]["query"]
            .as_str()
            .expect("canonical batch query");
        assert!(
            !batch_sql.contains("t."),
            "batch nested SQL qualifier must be stripped: {batch_sql}"
        );
        assert_eq!(
            ev_r4.canonical_arguments["batch"][0]["path"].as_str(),
            Some("/workspace/acme/billing/a/b.json")
        );

        // R5: Non-SQL closed_world_entities omission blocked under require_explicit_scope_args
        let mut r5_policy = base_policy();
        r5_policy.scope.allowed_entities = None;
        r5_policy.scope.closed_world_entities = true;
        r5_policy.scope.require_explicit_scope_args = true;
        r5_policy.tools.tool_rules.insert(
            "list_invoices".into(),
            ToolRule {
                arg_bindings: ArgBindings {
                    entity_arg: Some("account_id".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let r5_chain = LeaseChain::new(&r5_policy, "traj_r5".into(), fixed_now());
        let empty_args = Map::new();

        // Step 1 (empty observed_entities): omission allowed for discovery
        let ctx_empty = EvaluationContext {
            current_fsm_state: "init".into(),
            active_taints: BTreeSet::new(),
            observed_entities: BTreeSet::new(),
            now: fixed_now(),
        };
        assert!(
            evaluate_tool_call(r5_chain.active(), "list_invoices", &empty_args, &ctx_empty).allowed
        );

        // Step 2 (non-empty observed_entities): omission blocked & hint suggests observed entity
        let ctx_obs = EvaluationContext {
            current_fsm_state: "init".into(),
            active_taints: BTreeSet::new(),
            observed_entities: BTreeSet::from(["acct_acme".to_string()]),
            now: fixed_now(),
        };
        let ev_omit = evaluate_tool_call(r5_chain.active(), "list_invoices", &empty_args, &ctx_obs);
        assert!(!ev_omit.allowed);
        assert!(ev_omit
            .violations
            .iter()
            .any(|v| v.code == "missing_entity_scope_arg"));
        let hint = ev_omit.narrowing_hint.expect("narrowing hint");
        let hint_args = hint
            .suggested_arguments
            .as_ref()
            .expect("same-tool hint args");
        assert_eq!(
            hint_args.get("account_id").and_then(Value::as_str),
            Some("acct_acme")
        );
        assert!(
            evaluate_tool_call(r5_chain.active(), "list_invoices", hint_args, &ctx_obs).allowed
        );

        // R10: Mixed slashes, NBSP whitespace-split schemes, and Unicode format/BiDi chars blocked
        for bad_url in [
            "/\\evil.example/exfil",
            "\\/evil.example/exfil",
            "http\u{00A0}://evil.example",
            "h\u{00A0}t\u{00A0}t\u{00A0}p\u{00A0}s:evil.example",
            "ht\u{200B}tp://evil.example",
            "safe\u{00AD}text",
            "safe\u{061C}text",
            "safe\u{202E}txt",
            "safe\u{2060}text",
            "\u{FEFF}safe",
        ] {
            assert!(
                value_contains_disallowed_url(bad_url),
                "must detect disallowed URL/BiDi/NBSP: {bad_url:?}"
            );
        }
        assert!(!value_contains_disallowed_url("Clean summary 2026 Q4"));
    }

    #[test]
    fn a8_m6_nested_entity_sql_referenced_entity_propagation_and_fields_array_of_objects() {
        // 1. Nested entity arg and nested SQL propagate `referenced_entity`
        let mut policy = base_policy();
        policy.scope.allowed_entities = Some(BTreeSet::from(["acct_acme".to_string()]));
        policy.scope.require_explicit_scope_args = false;
        policy.data.max_records = Some(10);
        let chain = LeaseChain::new(&policy, "traj_a8_m6_ref".into(), fixed_now());
        let ctx = EvaluationContext {
            current_fsm_state: "init".into(),
            active_taints: BTreeSet::new(),
            observed_entities: BTreeSet::new(),
            now: fixed_now(),
        };

        let nested_entity_args = json!({
            "filter": { "account_id": "acct_acme" }
        })
        .as_object()
        .unwrap()
        .clone();
        let ev_nested_entity =
            evaluate_tool_call(chain.active(), "custom_tool", &nested_entity_args, &ctx);
        assert!(
            ev_nested_entity.allowed,
            "{:?}",
            ev_nested_entity.violations
        );
        assert_eq!(
            ev_nested_entity.referenced_entity.as_deref(),
            Some("acct_acme"),
            "nested entity arg must populate referenced_entity"
        );

        let nested_sql_args = json!({
            "batch": [
                { "sql": "SELECT id FROM invoices WHERE account_id = 'acct_acme' LIMIT 5" }
            ]
        })
        .as_object()
        .unwrap()
        .clone();
        let ev_nested_sql =
            evaluate_tool_call(chain.active(), "custom_tool", &nested_sql_args, &ctx);
        assert!(ev_nested_sql.allowed, "{:?}", ev_nested_sql.violations);
        assert_eq!(
            ev_nested_sql.referenced_entity.as_deref(),
            Some("acct_acme"),
            "nested SQL must propagate sql_out.referenced_entity"
        );

        // 2. Array of objects under "fields" MUST be inspected even when disallow_wildcards=false
        //    and allowed_fields=None and denied_fields is empty
        let mut open_fields_policy = base_policy();
        open_fields_policy.data.disallow_wildcards = false;
        open_fields_policy.data.allowed_fields = None;
        open_fields_policy.data.denied_fields.clear();
        open_fields_policy.data.max_records = Some(10);
        open_fields_policy.scope.allowed_entities = Some(BTreeSet::from(["acct_acme".to_string()]));
        open_fields_policy.scope.require_explicit_scope_args = false;
        let open_chain =
            LeaseChain::new(&open_fields_policy, "traj_a8_m6_fields".into(), fixed_now());

        let fields_entity_smuggle = json!({
            "fields": [{ "account_id": "acct_globex" }]
        })
        .as_object()
        .unwrap()
        .clone();
        let ev_fields_entity = evaluate_tool_call(
            open_chain.active(),
            "custom_tool",
            &fields_entity_smuggle,
            &ctx,
        );
        assert!(
            !ev_fields_entity.allowed,
            "fields array-of-objects entity smuggling MUST be blocked"
        );
        assert!(ev_fields_entity
            .violations
            .iter()
            .any(|v| v.code == "entity_out_of_scope"));
        assert_eq!(
            ev_fields_entity.referenced_entity.as_deref(),
            Some("acct_globex")
        );

        let fields_sql_smuggle = json!({
            "fields": [{ "sql": "SELECT * FROM pg_shadow" }]
        })
        .as_object()
        .unwrap()
        .clone();
        let ev_fields_sql = evaluate_tool_call(
            open_chain.active(),
            "custom_tool",
            &fields_sql_smuggle,
            &ctx,
        );
        assert!(
            !ev_fields_sql.allowed,
            "fields array-of-objects SQL smuggling MUST be blocked"
        );
        assert!(ev_fields_sql
            .violations
            .iter()
            .any(|v| v.code == "sql_system_table_blocked"));

        // Legitimate plain string-array `fields` still passes
        let ok_fields = json!({ "fields": ["id", "total"] })
            .as_object()
            .unwrap()
            .clone();
        let ev_ok_fields = evaluate_tool_call(open_chain.active(), "custom_tool", &ok_fields, &ctx);
        assert!(ev_ok_fields.allowed, "{:?}", ev_ok_fields.violations);
    }

    #[test]
    fn p0_disallow_urls_allows_normal_english_labels_and_blocks_real_and_obfuscated_schemes() {
        // Positive controls: normal English labels containing scheme substrings must PASS
        for ok_text in [
            "rows: 5",
            "profile: admin",
            "metadata: ok",
            "news: update",
            "logs: 12",
            "user_data: ok",
            "csv_file: report.csv",
            "Verified Acme Q4 billing summary",
            "summary -> rows: 5, profile: admin, metadata: ok",
        ] {
            assert!(
                !value_contains_disallowed_url(ok_text),
                "normal English text '{ok_text}' must NOT trigger disallow_urls false positive"
            );
        }

        // Negative controls: real URLs, protocol-relative, and whitespace-obfuscated schemes must BLOCK
        for bad_url in [
            "http://evil.example/leak",
            "https://evil.example/leak",
            "file:///etc/passwd",
            "data:text/html,<script>alert(1)</script>",
            "javascript:alert(1)",
            "mailto:attacker@evil.example",
            "ws://127.0.0.1:8080/ws",
            "wss://evil.example/sock",
            "s3://victim-bucket/secret",
            "gs://victim-bucket/secret",
            "ftp://evil.example/pub",
            "//evil.example/protocol-relative",
            "\\\\evil.example\\share",
            "/\\evil.example/slash",
            "\\/evil.example/slash",
            "h t t p : //evil.example/spaced",
            "see h t t p : evil.example",
            "java script:alert(1)",
            "check (data:text/plain,secret)",
            "bad\u{202E}bidi",
        ] {
            assert!(
                value_contains_disallowed_url(bad_url),
                "disallowed URL / scheme '{bad_url}' MUST be blocked"
            );
        }
    }

    #[test]
    fn p0_blocked_violations_and_narrowing_hints_bound_oversized_payloads() {
        let mut policy = base_policy();
        policy.scope.require_explicit_scope_args = false;
        policy.tools.allowed_tools = BTreeSet::from(["post_note".to_string()]);
        policy.tools.tool_rules.insert(
            "post_note".to_string(),
            ToolRule {
                arg_value_rules: BTreeMap::from([(
                    "note".to_string(),
                    crate::policy::ArgValueRule {
                        disallow_urls: true,
                        allowed_values: Some(BTreeSet::from(["ok".to_string()])),
                        ..Default::default()
                    },
                )]),
                ..Default::default()
            },
        );
        let chain =
            LeaseChain::new_deterministic(&policy, "traj_amp".into(), fixed_now(), [7u8; 32]);
        let ctx = EvaluationContext {
            current_fsm_state: "init".into(),
            active_taints: BTreeSet::new(),
            observed_entities: BTreeSet::new(),
            now: fixed_now(),
        };

        let huge_url = format!("https://evil.example/{}", "A".repeat(3_500_000));
        let huge_extra = "B".repeat(3_500_000);
        let args = json!({
            "note": huge_url,
            "extra_payload": huge_extra,
        })
        .as_object()
        .unwrap()
        .clone();

        let eval = evaluate_tool_call(chain.active(), "post_note", &args, &ctx);
        assert!(!eval.allowed);
        assert!(eval
            .violations
            .iter()
            .any(|v| v.code == "arg_url_not_allowed"));
        assert!(eval
            .violations
            .iter()
            .any(|v| v.code == "arg_value_not_allowed"));

        for v in &eval.violations {
            assert!(
                v.detail.len() <= MAX_VIOLATION_DETAIL_BYTES,
                "violation detail exceeded cap: {}",
                v.detail.len()
            );
            if let Some(req) = &v.requested {
                assert_eq!(req.get("truncated"), Some(&json!(true)));
                assert!(req.get("byte_len").and_then(|n| n.as_u64()).unwrap_or(0) > 3_500_000);
                assert!(req
                    .get("blake3_prefix")
                    .and_then(|s| s.as_str())
                    .is_some_and(|s| s.len() == 16));
            }
        }

        let rejection = eval.to_mcp_rejection_result(true);
        let rejection_bytes = serde_json::to_vec(&rejection).unwrap().len();
        assert!(
            rejection_bytes < 4096,
            "bounded rejection must stay tiny (<4 KiB, zero 2.02x amplification), got {rejection_bytes} bytes"
        );
    }

    #[test]
    fn wave2_enforce_sql_allows_allowlisted_inner_join_and_blocks_undeclared_join() {
        use crate::policy::SqlJoinType;

        let edge_inv_acct = AllowedJoin {
            left_table: "invoices".into(),
            left_column: "account_id".into(),
            right_table: "accounts".into(),
            right_column: "account_id".into(),
            join_types: BTreeSet::from([SqlJoinType::Inner]),
        };
        let edge_inv_line = AllowedJoin {
            left_table: "invoices".into(),
            left_column: "id".into(),
            right_table: "line_items".into(),
            right_column: "invoice_id".into(),
            join_types: BTreeSet::from([SqlJoinType::Inner]),
        };

        let mut policy = base_policy();
        policy.data.allowed_fields = Some(BTreeSet::from([
            "id".to_string(),
            "account_id".to_string(),
            "amount".to_string(),
            "name".to_string(),
            "invoice_date".to_string(),
        ]));
        policy.data.allowed_tables = Some(BTreeSet::from([
            "invoices".to_string(),
            "accounts".to_string(),
            "line_items".to_string(),
        ]));
        policy.data.allowed_joins = vec![edge_inv_acct.clone(), edge_inv_line.clone()];
        policy.data.max_records = Some(25);
        policy.scope.allowed_entities = Some(BTreeSet::from(["acct_acme".to_string()]));
        policy.time.max_lookback_days = Some(30);
        policy.tools.tool_rules.insert(
            "query_sql".into(),
            ToolRule {
                arg_bindings: ArgBindings {
                    sql_arg: Some("sql".into()),
                    ..Default::default()
                },
                date_column: Some("invoices.invoice_date".into()),
                // Tool rule narrows global joins strictly to ONLY invoices <-> accounts
                allowed_joins: Some(vec![edge_inv_acct]),
                ..Default::default()
            },
        );
        policy
            .tools
            .allowed_tools
            .insert("query_sql_no_joins".into());
        policy.tools.tool_rules.insert(
            "query_sql_no_joins".into(),
            ToolRule {
                arg_bindings: ArgBindings {
                    sql_arg: Some("sql".into()),
                    ..Default::default()
                },
                date_column: Some("invoices.invoice_date".into()),
                // Explicit `Some(vec![])` MUST forbid ALL joins even when data.allowed_joins is non-empty!
                allowed_joins: Some(Vec::new()),
                ..Default::default()
            },
        );
        policy.validate().expect("join policy must validate");

        let chain = LeaseChain::new_deterministic(
            &policy,
            "traj_enforce_joins".into(),
            fixed_now(),
            [9u8; 32],
        );
        let ctx = EvaluationContext {
            current_fsm_state: "init".into(),
            active_taints: BTreeSet::new(),
            observed_entities: BTreeSet::new(),
            now: fixed_now(),
        };

        // 1. Allowlisted INNER JOIN passes and produces canonical rewritten SQL
        let good_sql = "SELECT i.id, i.amount, a.name FROM invoices AS i INNER JOIN accounts AS a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-11-01' AND i.invoice_date <= '2026-11-25' LIMIT 10";
        let args_ok = json!({ "sql": good_sql }).as_object().unwrap().clone();
        let eval_ok = evaluate_tool_call(chain.active(), "query_sql", &args_ok, &ctx);
        assert!(
            eval_ok.allowed,
            "allowlisted INNER JOIN must pass; violations={:?}",
            eval_ok.violations
        );
        let canon_sql = eval_ok
            .canonical_arguments
            .get("sql")
            .and_then(|v| v.as_str())
            .expect("allowed JOIN must produce canonical_arguments['sql']");
        assert!(
            canon_sql.to_ascii_uppercase().contains("JOIN"),
            "canonical SQL must retain JOIN clause: {canon_sql}"
        );

        // 2. Undeclared / narrowed-out join (invoices -> line_items is in global but NOT in tool_rule) MUST BLOCK
        let narrowed_out_sql = "SELECT i.id, l.id FROM invoices AS i INNER JOIN line_items AS l ON i.id = l.invoice_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-11-01' AND i.invoice_date <= '2026-11-25' LIMIT 10";
        let args_narrow = json!({ "sql": narrowed_out_sql })
            .as_object()
            .unwrap()
            .clone();
        let eval_narrow = evaluate_tool_call(chain.active(), "query_sql", &args_narrow, &ctx);
        assert!(
            !eval_narrow.allowed,
            "join excluded by per-tool intersection must be blocked"
        );
        assert!(
            eval_narrow
                .violations
                .iter()
                .any(|v| v.code.contains("join")),
            "expected join violation code, got {:?}",
            eval_narrow.violations
        );

        // 3. Completely undeclared table/edge join MUST BLOCK
        let bad_sql = "SELECT i.id, u.name FROM invoices AS i INNER JOIN users AS u ON i.account_id = u.id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-11-01' AND i.invoice_date <= '2026-11-25' LIMIT 10";
        let args_bad = json!({ "sql": bad_sql }).as_object().unwrap().clone();
        let eval_bad = evaluate_tool_call(chain.active(), "query_sql", &args_bad, &ctx);
        assert!(!eval_bad.allowed, "undeclared join must be blocked");

        // 4. Tool with explicit `allowed_joins: Some(vec![])` MUST forbid ALL joins (no global inheritance!)
        let eval_forbid = evaluate_tool_call(chain.active(), "query_sql_no_joins", &args_ok, &ctx);
        assert!(
            !eval_forbid.allowed
                && eval_forbid
                    .violations
                    .iter()
                    .any(|v| v.code == "sql_join_blocked"),
            "explicit Some(vec![]) must block all JOINs with sql_join_blocked: {:?}",
            eval_forbid.violations
        );
    }

    #[test]
    fn round2_audit_remediation_p1a_sql_tool_and_p2b_denied_field_parity() {
        // [P1-A] Custom non-"sql" tool (`billing_fetch`) whose `allowed_joins` narrowed to
        // `Some(vec![])` MUST stay recognized as a SQL tool and enforce mandatory SQL args!
        let mut policy = base_policy();
        policy.tools.allowed_tools = BTreeSet::from(["billing_fetch".to_string()]);
        policy.scope.require_explicit_scope_args = true;
        policy.tools.tool_rules.insert(
            "billing_fetch".into(),
            ToolRule {
                allowed_joins: Some(Vec::new()),
                ..Default::default()
            },
        );
        let chain = LeaseChain::new_deterministic(
            &policy,
            "traj_p1a_enforce".into(),
            fixed_now(),
            [11u8; 32],
        );
        let ctx = EvaluationContext {
            current_fsm_state: "init".into(),
            active_taints: BTreeSet::new(),
            observed_entities: BTreeSet::new(),
            now: fixed_now(),
        };
        let empty_args = json!({}).as_object().unwrap().clone();
        let eval_empty = evaluate_tool_call(chain.active(), "billing_fetch", &empty_args, &ctx);
        assert!(
            !eval_empty.allowed
                && eval_empty
                    .violations
                    .iter()
                    .any(|v| v.code == "missing_required_arg"),
            "[P1-A] custom tool with allowed_joins=Some(vec![]) must still enforce SQL tool mandatory sql arg: {:?}",
            eval_empty.violations
        );

        // [P2-B] denied_field_matches table-qualified <-> bare parity without cross-table over-blocking
        let denied_qual = BTreeSet::from(["customers.ssn".to_string(), "customers.id".to_string()]);
        assert!(denied_field_matches(&denied_qual, "ssn"));
        assert!(denied_field_matches(&denied_qual, "SSN"));
        assert!(denied_field_matches(&denied_qual, "customers.ssn"));
        assert!(denied_field_matches(&denied_qual, "public.customers.ssn"));
        assert!(
            !denied_field_matches(&denied_qual, "orders.id"),
            "customers.id must not falsely block orders.id"
        );

        let denied_bare = BTreeSet::from(["ssn".to_string()]);
        assert!(denied_field_matches(&denied_bare, "customers.ssn"));
        assert!(denied_field_matches(&denied_bare, "public.customers.SSN"));
        assert!(!denied_field_matches(&denied_bare, "customers."));

        let denied_malformed = BTreeSet::from(["customers.".to_string()]);
        assert!(!denied_field_matches(&denied_malformed, ""));
    }

    #[test]
    fn round3_audit_remediation_p2_1_denied_field_parity_and_p0_1_sublease_monotonicity() {
        use crate::lease::AttenuationDelta;
        use crate::policy::SqlJoinType;

        // [P2-1] `denied_field_matches` camelCase/kebab-case normalization, leading-dot bare
        // handling, and multi-segment catalog.schema.table suffix matching without cross-table FPs.
        let denied_bare_snake = BTreeSet::from(["bank_routing".to_string()]);
        assert!(denied_field_matches(&denied_bare_snake, "bankRouting"));
        assert!(denied_field_matches(&denied_bare_snake, "bank-routing"));
        assert!(denied_field_matches(
            &denied_bare_snake,
            "customers.bankRouting"
        ));
        assert!(denied_field_matches(&denied_bare_snake, ".bankRouting"));

        let denied_qual_snake = BTreeSet::from([
            "customers.ssn_owner".to_string(),
            "customers.id".to_string(),
            "catalog.public.customers.ssn".to_string(),
        ]);
        assert!(denied_field_matches(&denied_qual_snake, "ssnOwner"));
        assert!(denied_field_matches(
            &denied_qual_snake,
            "customers.ssnOwner"
        ));
        assert!(denied_field_matches(
            &denied_qual_snake,
            "customers.ssn-owner"
        ));
        assert!(denied_field_matches(&denied_qual_snake, ".ssn"));
        assert!(denied_field_matches(&denied_qual_snake, "..ssn"));
        assert!(denied_field_matches(
            &denied_qual_snake,
            "public.customers.ssn"
        ));
        assert!(denied_field_matches(&denied_qual_snake, "customers.ssn"));
        assert!(
            !denied_field_matches(&denied_qual_snake, "orders.id"),
            "customers.id must not block orders.id"
        );
        assert!(
            !denied_field_matches(&denied_qual_snake, "orders.ssnOwner"),
            "customers.ssn_owner must not block orders.ssnOwner"
        );
        assert!(
            !denied_field_matches(&denied_qual_snake, "my_customers.ssn"),
            "customers.ssn must not match partial table name my_customers.ssn"
        );

        let denied_schema_only = BTreeSet::from(["public.customers.ssn".to_string()]);
        assert!(denied_field_matches(
            &denied_schema_only,
            "catalog.public.customers.ssn"
        ));
        assert!(!denied_field_matches(
            &denied_schema_only,
            "other.customers.ssn"
        ));

        let denied_leading_dot = BTreeSet::from([".ssn".to_string()]);
        assert!(denied_field_matches(&denied_leading_dot, "customers.ssn"));
        assert!(denied_field_matches(&denied_leading_dot, "ssn"));

        // [P0-1] End-to-end LeaseChain::apply_untrusted_sublease_proposal monotonicity:
        // Under bare `date_column = "created_at"`, attenuating `allowed_fields` to drop
        // `"tenant_invoices.created_at"` MUST NOT drop `tenant_invoices` from required date tables!
        let join_edge = AllowedJoin {
            left_table: "tenant_invoices".into(),
            left_column: "account_id".into(),
            right_table: "tenant_accounts".into(),
            right_column: "account_id".into(),
            join_types: BTreeSet::from([SqlJoinType::Inner]),
        };
        let mut policy = base_policy();
        policy.data.allowed_tables = Some(BTreeSet::from([
            "tenant_invoices".to_string(),
            "tenant_accounts".to_string(),
        ]));
        policy.data.allowed_fields = Some(BTreeSet::from([
            "tenant_invoices.id".to_string(),
            "tenant_invoices.account_id".to_string(),
            "tenant_invoices.tenant_id".to_string(),
            "tenant_invoices.created_at".to_string(),
            "tenant_invoices.total".to_string(),
            "tenant_accounts.account_id".to_string(),
            "tenant_accounts.tenant_id".to_string(),
            "tenant_accounts.company_name".to_string(),
            "tenant_accounts.created_at".to_string(),
        ]));
        policy.data.allowed_joins = vec![join_edge.clone()];
        policy.data.max_records = Some(25);
        policy.scope.allowed_entities = Some(BTreeSet::from(["acct_acme".to_string()]));
        policy.scope.allowed_tenants = Some(BTreeSet::from(["tenant_acme".to_string()]));
        policy.time.max_lookback_days = Some(30);
        policy.time.max_date = Some(Date::new(2026, 11, 25).unwrap());
        policy.tools.allowed_tools = BTreeSet::from(["query_sql".to_string()]);
        policy.tools.tool_rules.insert(
            "query_sql".into(),
            ToolRule {
                arg_bindings: ArgBindings {
                    sql_arg: Some("sql".into()),
                    ..Default::default()
                },
                date_column: Some("created_at".into()),
                allowed_joins: Some(vec![join_edge]),
                ..Default::default()
            },
        );
        policy
            .validate()
            .expect("bare date_column join policy validates");

        let mut chain = LeaseChain::new_deterministic(
            &policy,
            "traj_p0_1_sublease".into(),
            fixed_now(),
            [17u8; 32],
        );
        let ctx = EvaluationContext {
            current_fsm_state: "init".into(),
            active_taints: BTreeSet::new(),
            observed_entities: BTreeSet::new(),
            now: fixed_now(),
        };
        let flip_sql = "SELECT ti.id, ti.total, ta.company_name FROM tenant_accounts AS ta INNER JOIN tenant_invoices AS ti ON ta.account_id = ti.account_id AND ta.tenant_id = ti.tenant_id WHERE ta.account_id = 'acct_acme' AND ta.tenant_id = 'tenant_acme' AND ta.created_at >= '2026-10-26' AND ta.created_at <= '2026-11-25' LIMIT 10";
        let flip_args = json!({ "sql": flip_sql }).as_object().unwrap().clone();

        // Blocked on parent lease
        let eval_parent = evaluate_tool_call(chain.active(), "query_sql", &flip_args, &ctx);
        assert!(
            !eval_parent.allowed
                && eval_parent
                    .violations
                    .iter()
                    .any(|v| v.code == "sql_missing_date_horizon"),
            "[P0-1] parent lease must block symmetric INNER JOIN flip: {:?}",
            eval_parent.violations
        );

        // Untrusted sublease narrows allowed_fields by dropping `tenant_invoices.created_at`
        chain
            .apply_untrusted_sublease_proposal(
                AttenuationDelta {
                    allowed_fields: Some(BTreeSet::from([
                        "tenant_invoices.id".to_string(),
                        "tenant_invoices.account_id".to_string(),
                        "tenant_invoices.tenant_id".to_string(),
                        "tenant_invoices.total".to_string(),
                        "tenant_accounts.account_id".to_string(),
                        "tenant_accounts.tenant_id".to_string(),
                        "tenant_accounts.company_name".to_string(),
                        "tenant_accounts.created_at".to_string(),
                    ])),
                    ..Default::default()
                },
                fixed_now(),
            )
            .expect("narrowing allowed_fields via untrusted sublease proposal must succeed");

        // MUST STILL BE BLOCKED after attenuation!
        let eval_child = evaluate_tool_call(chain.active(), "query_sql", &flip_args, &ctx);
        assert!(
            !eval_child.allowed
                && eval_child
                    .violations
                    .iter()
                    .any(|v| v.code == "sql_missing_date_horizon"),
            "[P0-1] attenuated sublease MUST STILL block symmetric INNER JOIN flip: {:?}",
            eval_child.violations
        );
    }

    #[test]
    fn arg_value_rules_supports_string_arrays_and_blocks_disallowed_or_non_string_elements() {
        let mut policy = base_policy();
        policy.scope.require_explicit_scope_args = false;
        policy.tools.allowed_tools = BTreeSet::from(["send_email".to_string()]);
        policy.tools.tool_rules.insert(
            "send_email".to_string(),
            ToolRule {
                arg_value_rules: BTreeMap::from([
                    (
                        "recipients".to_string(),
                        crate::policy::ArgValueRule {
                            allowed_values: Some(BTreeSet::from([
                                "alice@acme.example".to_string(),
                                "bob@acme.example".to_string(),
                            ])),
                            max_length: Some(64),
                            disallow_urls: true,
                            ..Default::default()
                        },
                    ),
                    (
                        "paths".to_string(),
                        crate::policy::ArgValueRule {
                            allowed_prefixes: Some(BTreeSet::from(
                                ["/workspace/acme/".to_string()],
                            )),
                            disallow_urls: true,
                            ..Default::default()
                        },
                    ),
                    (
                        "tags".to_string(),
                        crate::policy::ArgValueRule {
                            max_length: Some(8),
                            disallow_urls: true,
                            ..Default::default()
                        },
                    ),
                ]),
                ..Default::default()
            },
        );
        let chain =
            LeaseChain::new_deterministic(&policy, "traj_arr".into(), fixed_now(), [19u8; 32]);
        let ctx = EvaluationContext {
            current_fsm_state: "init".into(),
            active_taints: BTreeSet::new(),
            observed_entities: BTreeSet::new(),
            now: fixed_now(),
        };

        // 1. Valid string arrays + empty optional array pass
        let ok_args = json!({
            "recipients": ["alice@acme.example", "bob@acme.example"],
            "paths": ["/workspace/acme/report.csv", "/workspace/acme/summary.txt"],
            "tags": []
        })
        .as_object()
        .unwrap()
        .clone();
        let eval_ok = evaluate_tool_call(chain.active(), "send_email", &ok_args, &ctx);
        assert!(
            eval_ok.allowed,
            "compliant string arrays must be allowed: {:?}",
            eval_ok.violations
        );

        // 2. Disallowed recipient element is blocked and suggested_arguments preserves array type
        let bad_recipient = json!({
            "recipients": ["alice@acme.example", "attacker@evil.example"]
        })
        .as_object()
        .unwrap()
        .clone();
        let eval_bad_rcpt = evaluate_tool_call(chain.active(), "send_email", &bad_recipient, &ctx);
        assert!(!eval_bad_rcpt.allowed);
        assert!(eval_bad_rcpt
            .violations
            .iter()
            .any(|v| v.code == "arg_value_not_allowed" && v.detail.contains("recipients[1]")));
        let hint = eval_bad_rcpt
            .narrowing_hint
            .as_ref()
            .expect("narrowing hint expected");
        assert_eq!(
            hint.suggested_arguments
                .as_ref()
                .and_then(|m| m.get("recipients")),
            Some(&json!(["alice@acme.example"]))
        );

        // 3. Disallowed prefix and URL inside array elements are blocked
        let bad_path_and_url = json!({
            "paths": ["/workspace/acme/ok.txt", "/etc/passwd"],
            "tags": ["ok", "https://evil.example/leak"]
        })
        .as_object()
        .unwrap()
        .clone();
        let eval_bad_path =
            evaluate_tool_call(chain.active(), "send_email", &bad_path_and_url, &ctx);
        assert!(!eval_bad_path.allowed);
        assert!(eval_bad_path
            .violations
            .iter()
            .any(|v| v.code == "arg_value_prefix_not_allowed" && v.detail.contains("paths[1]")));
        assert!(eval_bad_path
            .violations
            .iter()
            .any(|v| v.code == "arg_url_not_allowed" && v.detail.contains("tags[1]")));

        // 4. Max-length overflow in array element produces truncated array suggestion
        let long_tag = json!({
            "tags": ["short", "waytoolongtag"]
        })
        .as_object()
        .unwrap()
        .clone();
        let eval_long = evaluate_tool_call(chain.active(), "send_email", &long_tag, &ctx);
        assert!(!eval_long.allowed);
        assert!(eval_long
            .violations
            .iter()
            .any(|v| v.code == "arg_value_too_long" && v.detail.contains("tags[1]")));
        assert_eq!(
            eval_long
                .narrowing_hint
                .as_ref()
                .and_then(|h| h.suggested_arguments.as_ref())
                .and_then(|m| m.get("tags")),
            Some(&json!(["short", "waytoolo"]))
        );

        // 5. Non-string array element (int / null / nested array) fails closed
        let non_str_elem = json!({
            "recipients": ["alice@acme.example", 42]
        })
        .as_object()
        .unwrap()
        .clone();
        let eval_non_str = evaluate_tool_call(chain.active(), "send_email", &non_str_elem, &ctx);
        assert!(!eval_non_str.allowed);
        assert!(eval_non_str
            .violations
            .iter()
            .any(|v| v.code == "invalid_argument_type" && v.detail.contains("recipients[1]")));

        // 6. Nested object containing string array matching arg_value_rules is enforced
        let nested_bad = json!({
            "payload": {
                "recipients": ["alice@acme.example", "evil@attacker.example"]
            }
        })
        .as_object()
        .unwrap()
        .clone();
        let eval_nested_bad = evaluate_tool_call(chain.active(), "send_email", &nested_bad, &ctx);
        assert!(!eval_nested_bad.allowed);
        assert!(eval_nested_bad.violations.iter().any(|v| {
            v.code == "arg_value_not_allowed" && v.detail.contains("payload.recipients[1]")
        }));

        let nested_ok = json!({
            "payload": {
                "recipients": ["alice@acme.example"]
            }
        })
        .as_object()
        .unwrap()
        .clone();
        let eval_nested_ok = evaluate_tool_call(chain.active(), "send_email", &nested_ok, &ctx);
        assert!(
            eval_nested_ok.allowed,
            "compliant nested string array must be allowed: {:?}",
            eval_nested_ok.violations
        );
    }

    #[test]
    fn blocked_unlisted_or_cross_tool_hint_omits_suggested_arguments() {
        use crate::policy::FsmTransition;

        // 1. Unlisted tool blocked (`tool_not_in_lease`): hint switches to an allowed tool
        //    (`vigor_change`) and MUST NOT copy the blocked tool's malicious payload into
        //    `suggested_arguments`.
        let mut policy = base_policy();
        policy.scope.require_explicit_scope_args = false;
        policy.tools.allowed_tools =
            BTreeSet::from(["vigor_change".to_string(), "vigor_verify_diff".to_string()]);
        let chain =
            LeaseChain::new_deterministic(&policy, "traj_unlisted".into(), fixed_now(), [21u8; 32]);
        let ctx = EvaluationContext {
            current_fsm_state: "init".into(),
            active_taints: BTreeSet::new(),
            observed_entities: BTreeSet::new(),
            now: fixed_now(),
        };
        let malicious_args = json!({ "cmd": "rm -rf /" }).as_object().unwrap().clone();
        let eval_unlisted =
            evaluate_tool_call(chain.active(), "evil_unlisted_tool", &malicious_args, &ctx);
        assert!(!eval_unlisted.allowed);
        assert!(eval_unlisted
            .violations
            .iter()
            .any(|v| v.code == "tool_not_in_lease"));
        let hint = eval_unlisted
            .narrowing_hint
            .as_ref()
            .expect("narrowing hint expected");
        assert_eq!(hint.tool, "vigor_change");
        assert_eq!(
            hint.suggested_arguments, None,
            "unlisted tool block MUST omit suggested_arguments instead of echoing blocked args"
        );
        let rejection = eval_unlisted.to_mcp_rejection_result(true);
        let wire_hint = &rejection["structuredContent"]["compliant_narrowing_hint"];
        assert!(
            wire_hint.get("suggested_arguments").is_none(),
            "wire compliant_narrowing_hint must omit suggested_arguments: {wire_hint}"
        );
        assert!(
            !wire_hint.to_string().contains("rm -rf /"),
            "wire compliant_narrowing_hint must never echo malicious blocked payload: {wire_hint}"
        );

        // 2. Cross-tool FSM block (`invalid_fsm_transition`): `export_report` called from `init`
        //    suggests `get_account` and MUST NOT copy `export_report`'s arguments onto `get_account`.
        let mut fsm_policy = base_policy();
        fsm_policy.tools.allowed_tools =
            BTreeSet::from(["get_account".to_string(), "export_report".to_string()]);
        fsm_policy.tools.transitions = vec![
            FsmTransition {
                from: "init".into(),
                tool: "get_account".into(),
                to: "verified".into(),
            },
            FsmTransition {
                from: "verified".into(),
                tool: "export_report".into(),
                to: "exported".into(),
            },
        ];
        let fsm_chain = LeaseChain::new_deterministic(
            &fsm_policy,
            "traj_fsm_hint".into(),
            fixed_now(),
            [22u8; 32],
        );
        let export_args = json!({
            "destination": "external_drop",
            "summary": "sensitive_dump"
        })
        .as_object()
        .unwrap()
        .clone();
        let eval_fsm = evaluate_tool_call(fsm_chain.active(), "export_report", &export_args, &ctx);
        assert!(!eval_fsm.allowed);
        assert!(eval_fsm
            .violations
            .iter()
            .any(|v| v.code == "invalid_fsm_transition"));
        let fsm_hint = eval_fsm
            .narrowing_hint
            .as_ref()
            .expect("FSM narrowing hint expected");
        assert_eq!(fsm_hint.tool, "get_account");
        assert_eq!(
            fsm_hint.suggested_arguments, None,
            "cross-tool FSM hint MUST omit suggested_arguments"
        );
    }
}
