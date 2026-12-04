use crate::lease::ActiveBounds;
use crate::policy::{
    check_normalized_resource_prefix, parse_strict_iso_date_bounds, utc_date, PiiClass,
    ResponseMode,
};
use jiff::civil::Date;
use jiff::{Span, Timestamp};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::sync::OnceLock;

const COLLECTION_WRAPPER_KEYS: &[&str] = &[
    "items", "rows", "records", "data", "results", "invoices", "tickets", "accounts", "events",
];

const ENTITY_ID_KEYS: &[&str] = &[
    "entity_id",
    "account_id",
    "customer_id",
    "user_id",
    "patient_id",
];

const ENTITY_ID_KEYS_NORM: &[&str] =
    &["entityid", "accountid", "customerid", "userid", "patientid"];

const TENANT_ID_KEYS: &[&str] = &["tenant_id", "org_id", "workspace_id"];

const TENANT_ID_KEYS_NORM: &[&str] = &["tenantid", "orgid", "workspaceid"];

const RESOURCE_PATH_KEYS: &[&str] = &["path", "file_path", "uri"];

const RESOURCE_PATH_KEYS_NORM: &[&str] = &["path", "filepath", "uri"];

const RECORD_DATE_KEYS: &[&str] = &[
    "invoice_date",
    "date",
    "created_at",
    "updated_at",
    "timestamp",
];

const RECORD_DATE_KEYS_NORM: &[&str] =
    &["invoicedate", "date", "createdat", "updatedat", "timestamp"];

const MAX_NESTING_DEPTH: usize = 8;

fn normalize_key_id(k: &str) -> String {
    k.to_ascii_lowercase().replace(['_', '-'], "")
}

fn bare_column_key(k: &str) -> &str {
    k.rsplit_once('.')
        .map(|(_, col)| col)
        .filter(|c| !c.is_empty())
        .unwrap_or(k)
}

struct PruneCtx<'a> {
    allowed_fields: Option<&'a BTreeSet<String>>,
    denied_lower: &'a BTreeSet<String>,
    denied_norm: &'a BTreeSet<String>,
    bounds: &'a ActiveBounds,
    now: Timestamp,
    observed_entities: Option<&'a BTreeSet<String>>,
}

impl<'a> PruneCtx<'a> {
    fn effective_allowed_entities(&self) -> Option<&'a BTreeSet<String>> {
        self.bounds.scope.allowed_entities.as_ref().or_else(|| {
            self.bounds
                .scope
                .closed_world_entities
                .then_some(self.observed_entities)
                .flatten()
                .filter(|s| !s.is_empty())
        })
    }
}

fn build_denied_key_sets(denied_fields: &BTreeSet<String>) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut denied_lower = BTreeSet::new();
    let mut denied_norm = BTreeSet::new();
    for f in denied_fields {
        denied_lower.insert(f.to_ascii_lowercase());
        denied_norm.insert(normalize_key_id(f));
        if let Some((_, bare)) = f.rsplit_once('.') {
            if !bare.is_empty() {
                denied_lower.insert(bare.to_ascii_lowercase());
                denied_norm.insert(normalize_key_id(bare));
            }
        }
    }
    (denied_lower, denied_norm)
}

fn is_denied_key(ctx: &PruneCtx<'_>, k: &str) -> bool {
    if ctx.denied_lower.contains(&k.to_ascii_lowercase())
        || ctx.denied_norm.contains(&normalize_key_id(k))
    {
        return true;
    }
    if let Some((_, col)) = k.rsplit_once('.') {
        if !col.is_empty()
            && (ctx.denied_lower.contains(&col.to_ascii_lowercase())
                || ctx.denied_norm.contains(&normalize_key_id(col)))
        {
            return true;
        }
    }
    false
}

fn key_in_allowed_fields(set: &BTreeSet<String>, k: &str) -> bool {
    set.contains(k)
        || (!k.is_empty()
            && set.iter().any(|entry| {
                entry
                    .rsplit_once('.')
                    .is_some_and(|(_, col)| !col.is_empty() && col == k)
            }))
}

fn date_column_bare_suffix(col: &str) -> &str {
    col.rsplit('.').next().unwrap_or(col)
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PruningReport {
    pub tool: String,
    pub mode: String,
    pub fields_kept: BTreeSet<String>,
    pub fields_stripped: BTreeSet<String>,
    pub records_before: usize,
    pub records_after: usize,
    /// Distinct logical records delivered (avoids double-counting structuredContent + content.text mirrors).
    pub logical_records_delivered: usize,
    pub out_of_scope_records_dropped: usize,
    pub out_of_horizon_records_dropped: usize,
    pub pii_redactions: usize,
    pub unstructured_text_blocked: bool,
    #[serde(default)]
    pub non_text_items_blocked: usize,
    pub byte_budget_truncated: bool,
    pub delivered_bytes: usize,
    pub observed_entities_post_prune: BTreeSet<String>,
    pub raw_payload_blake3: String,
    pub pruned_payload_blake3: String,
}

impl PruningReport {
    pub fn modified(&self) -> bool {
        !self.fields_stripped.is_empty()
            || self.records_before != self.records_after
            || self.out_of_scope_records_dropped > 0
            || self.out_of_horizon_records_dropped > 0
            || self.pii_redactions > 0
            || self.unstructured_text_blocked
            || self.non_text_items_blocked > 0
            || self.byte_budget_truncated
    }
}

/// Safely truncate a UTF-8 string in-place to at most `max_bytes` bytes without panicking
/// on multi-byte character boundaries (emojis, CJK, accented scripts).
pub fn truncate_utf8_bytes(s: &mut String, max_bytes: usize) {
    if s.len() <= max_bytes {
        return;
    }
    let mut idx = max_bytes.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    s.truncate(idx);
}

struct PiiPatterns {
    ssn: Regex,
    email: Regex,
    phone: Regex,
    bank_account: Regex,
    credit_card: Regex,
    auth_token: Regex,
    tax_id: Regex,
}

fn pii_patterns() -> &'static PiiPatterns {
    static PATTERNS: OnceLock<PiiPatterns> = OnceLock::new();
    PATTERNS.get_or_init(|| PiiPatterns {
        ssn: Regex::new(r"\d{3}-\d{2}-\d{4}").unwrap(),
        email: Regex::new(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}").unwrap(),
        phone: Regex::new(r"(?:\+1[-.\s]?)?(?:\(\d{3}\)[-.\s]?|\d{3}[-.\s])\d{3}[-.\s]\d{4}")
            .unwrap(),
        bank_account: Regex::new(
            r"(?i)(?:\biban[:=\s#-]*[A-Z]{2}\d{2}(?:[ -]?[A-Z0-9]{4}){2,7}(?:[ -]?[A-Z0-9]{1,4})?\b|\b(?:(?:routing|aba)|bank[-_\s]?(?:acct|account))(?:[-_\s]?(?:num(?:ber)?|no|#))?[:=\s#-]+(?:\d(?:[ -]?\d){6,34}|\d[A-Z0-9-]{5,33}[A-Z0-9]|[A-Z0-9][A-Z0-9-]{5,33}\d)\b)",
        )
        .unwrap(),
        credit_card: Regex::new(
            r"(?:\d{4}[-\s]?){3}\d{4}|3[47]\d{2}[-\s]?\d{6}[-\s]?\d{5}|3[47]\d{2}[-\s]\d{4}[-\s]\d{4}[-\s]\d{3}",
        )
        .unwrap(),
        auth_token: Regex::new(
            r"(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{20,}|(?i:Bearer)\s+[A-Za-z0-9._+/=-]{16,}|tok_[A-Za-z0-9_-]{12,})",
        )
        .unwrap(),
        tax_id: Regex::new(r"(?i)(?:EIN|TIN)[:=\s-]*\d{2}-\d{7}").unwrap(),
    })
}

#[derive(Clone, Copy)]
enum BoundaryMode {
    DigitEdges,
    AlnumLeft,
    AlnumEdges,
}

fn replace_with_boundary(
    input: &str,
    regex: &Regex,
    replacement: &str,
    mode: BoundaryMode,
    redaction_count: &mut usize,
) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut cursor = 0usize;
    let mut matched_any = false;

    for m in regex.find_iter(input) {
        let start = m.start();
        let end = m.end();
        let prev = if start > 0 {
            Some(bytes[start - 1])
        } else {
            None
        };
        let next = if end < bytes.len() {
            Some(bytes[end])
        } else {
            None
        };
        let ok = match mode {
            BoundaryMode::DigitEdges => {
                !prev.is_some_and(|b| b.is_ascii_digit())
                    && !next.is_some_and(|b| b.is_ascii_digit())
            }
            BoundaryMode::AlnumLeft => !prev.is_some_and(|b| b.is_ascii_alphanumeric()),
            BoundaryMode::AlnumEdges => {
                !prev.is_some_and(|b| b.is_ascii_alphanumeric())
                    && !next.is_some_and(|b| b.is_ascii_alphanumeric())
            }
        };
        if !ok {
            continue;
        }
        matched_any = true;
        *redaction_count += 1;
        out.push_str(&input[cursor..start]);
        out.push_str(replacement);
        cursor = end;
    }
    if !matched_any {
        return input.to_string();
    }
    out.push_str(&input[cursor..]);
    out
}

pub fn redact_pii_string(
    input: &str,
    blocked: &BTreeSet<PiiClass>,
    redaction_count: &mut usize,
) -> String {
    if blocked.is_empty() {
        return input.to_string();
    }
    let pats = pii_patterns();
    let mut out = input.to_string();
    // Check composite / prefixed token classes before bare digit classes so a
    // trailing 16-digit sequence inside an auth token (e.g. `sk-acme_live_0011...`)
    // is redacted as a complete `[REDACTED:AUTH_TOKEN]` rather than leaving the
    // token prefix exposed.
    let checks: &[(PiiClass, &Regex, &str, BoundaryMode)] = &[
        (
            PiiClass::AuthToken,
            &pats.auth_token,
            "[REDACTED:AUTH_TOKEN]",
            BoundaryMode::AlnumLeft,
        ),
        (
            PiiClass::Email,
            &pats.email,
            "[REDACTED:EMAIL]",
            BoundaryMode::AlnumEdges,
        ),
        (
            PiiClass::BankAccount,
            &pats.bank_account,
            "[REDACTED:BANK_ACCOUNT]",
            BoundaryMode::AlnumEdges,
        ),
        (
            PiiClass::TaxId,
            &pats.tax_id,
            "[REDACTED:TAX_ID]",
            BoundaryMode::AlnumEdges,
        ),
        (
            PiiClass::CreditCard,
            &pats.credit_card,
            "[REDACTED:CREDIT_CARD]",
            BoundaryMode::DigitEdges,
        ),
        (
            PiiClass::Ssn,
            &pats.ssn,
            "[REDACTED:SSN]",
            BoundaryMode::DigitEdges,
        ),
        (
            PiiClass::Phone,
            &pats.phone,
            "[REDACTED:PHONE]",
            BoundaryMode::DigitEdges,
        ),
    ];
    for (class, regex, replacement, mode) in checks {
        if blocked.contains(class) {
            out = replace_with_boundary(&out, regex, replacement, *mode, redaction_count);
        }
    }
    out
}

fn non_text_blocked_marker(original_type: &str) -> Value {
    let marker_text = json!({
        "pruned": true,
        "reason": "non_text_content_blocked",
        "original_type": original_type
    })
    .to_string();
    json!({
        "type": "text",
        "text": marker_text
    })
}

fn is_valid_mime_type(s: &str) -> bool {
    if s.is_empty() || s.len() > 128 {
        return false;
    }
    let Some((ty, sub)) = s.split_once('/') else {
        return false;
    };
    if ty.is_empty() || sub.is_empty() || sub.contains('/') {
        return false;
    }
    let valid_byte = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'+' | b'_' | b'-');
    if !ty.bytes().all(valid_byte) || !sub.bytes().all(valid_byte) {
        return false;
    }
    let ty_l = ty.to_ascii_lowercase();
    let sub_l = sub.to_ascii_lowercase();
    if ty_l == "text" {
        return true;
    }
    if ty_l == "application" {
        return matches!(
            sub_l.as_str(),
            "json" | "xml" | "yaml" | "x-yaml" | "toml" | "csv" | "sql" | "x-ndjson"
        ) || sub_l.ends_with("+json")
            || sub_l.ends_with("+xml");
    }
    false
}

fn validate_and_sanitize_mime_type(
    obj: &mut Map<String, Value>,
    bounds: &ActiveBounds,
    report: &mut PruningReport,
) {
    if let Some(mime_val) = obj.get("mimeType") {
        let valid = match mime_val.as_str() {
            Some(s) if is_valid_mime_type(s) => {
                let pii_before = report.pii_redactions;
                let _ = redact_pii_string(
                    s,
                    &bounds.data.pii_classes_blocked,
                    &mut report.pii_redactions,
                );
                report.pii_redactions == pii_before
            }
            _ => false,
        };
        if !valid {
            obj.remove("mimeType");
            report.fields_stripped.insert("mimeType".to_string());
            report.non_text_items_blocked += 1;
        }
    }
}

enum UriCheckOutcome {
    Allowed(String),
    OutOfScope,
    PiiOrOversize,
}

fn sanitize_resource_uri(
    raw_uri: &str,
    bounds: &ActiveBounds,
    report: &mut PruningReport,
) -> UriCheckOutcome {
    let Ok(normalized) =
        check_normalized_resource_prefix(raw_uri, bounds.scope.allowed_prefixes.as_ref())
    else {
        return UriCheckOutcome::OutOfScope;
    };
    let pii_before = report.pii_redactions;
    let _ = redact_pii_string(
        &normalized,
        &bounds.data.pii_classes_blocked,
        &mut report.pii_redactions,
    );
    if report.pii_redactions != pii_before || raw_uri.len() > 256 || normalized.len() > 256 {
        return UriCheckOutcome::PiiOrOversize;
    }
    UriCheckOutcome::Allowed(normalized)
}

fn prune_text_payload(
    text_str: &str,
    response_mode: ResponseMode,
    ctx: &PruneCtx<'_>,
    remaining_records: &mut Option<usize>,
    report: &mut PruningReport,
) -> String {
    // Attempt deterministic JSON-in-text parse first
    if let Ok(parsed_json) = serde_json::from_str::<Value>(text_str) {
        if parsed_json.is_object() || parsed_json.is_array() {
            let pruned_json = prune_json_value(&parsed_json, ctx, remaining_records, report, 0);
            return serde_json::to_string(&pruned_json).unwrap_or_else(|_| "{}".to_string());
        }
    }

    // Unstructured plain text path
    match response_mode {
        ResponseMode::StrictStructured => {
            report.unstructured_text_blocked = true;
            json!({
                "pruned": true,
                "reason": "strict_structured_mode_blocked_unstructured_text",
                "original_bytes": text_str.len()
            })
            .to_string()
        }
        ResponseMode::FailClosedText => {
            // Unconditionally fail closed on unstructured plain text (even when allowed_fields
            // is None): field, scope, record, and time-horizon bounds cannot be enforced on prose.
            // Plain-text prose tools must explicitly opt into ResponseMode::RedactPiiOnly.
            report.unstructured_text_blocked = true;
            json!({
                "pruned": true,
                "reason": "fail_closed_unstructured_text",
                "original_bytes": text_str.len(),
                "allowed_fields": ctx.allowed_fields
            })
            .to_string()
        }
        ResponseMode::RedactPiiOnly => {
            let mut scrubbed = redact_pii_string(
                text_str,
                &ctx.bounds.data.pii_classes_blocked,
                &mut report.pii_redactions,
            );
            if scrubbed.len() > ctx.bounds.data.max_text_bytes {
                truncate_utf8_bytes(&mut scrubbed, ctx.bounds.data.max_text_bytes);
                scrubbed.push_str("...[TRUNCATED_BY_LEASE_PROXY]");
            }
            scrubbed
        }
    }
}

/// Minimize an MCP JSON-RPC `tools/call` `result` object in-place before returning to the model.
pub fn prune_mcp_tool_result(
    tool: &str,
    result_value: &mut Value,
    bounds: &ActiveBounds,
) -> PruningReport {
    let now = bounds.time.reference_time.unwrap_or_else(Timestamp::now);
    prune_mcp_tool_result_at(tool, result_value, bounds, now)
}

/// Minimize an MCP JSON-RPC `tools/call` `result` object in-place using an explicit clock `now`.
pub fn prune_mcp_tool_result_at(
    tool: &str,
    result_value: &mut Value,
    bounds: &ActiveBounds,
    now: Timestamp,
) -> PruningReport {
    prune_mcp_tool_result_with_observed(tool, result_value, bounds, now, None)
}

/// Minimize an MCP JSON-RPC `tools/call` `result` object in-place using an explicit clock `now`
/// and optional closed-world `observed_entities` closure.
pub fn prune_mcp_tool_result_with_observed(
    tool: &str,
    result_value: &mut Value,
    bounds: &ActiveBounds,
    now: Timestamp,
    observed_entities: Option<&BTreeSet<String>>,
) -> PruningReport {
    let raw_bytes = serde_json::to_vec(result_value).unwrap_or_default();
    let raw_hash = blake3::hash(&raw_bytes).to_hex().to_string();

    let response_mode = bounds
        .tools
        .tool_rules
        .get(tool)
        .and_then(|r| r.response_mode)
        .unwrap_or(bounds.data.response_mode);

    let allowed_fields = bounds.effective_allowed_fields(tool);
    let denied_fields = bounds.effective_denied_fields(tool);
    let (denied_lower, denied_norm) = build_denied_key_sets(&denied_fields);
    // Strict 0-overrun wire cap: min(per-call max_records, remaining cumulative record budget)
    let max_records = match (
        bounds.effective_max_records(tool),
        bounds.remaining_cumulative_records,
    ) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let ctx = PruneCtx {
        allowed_fields: allowed_fields.as_ref(),
        denied_lower: &denied_lower,
        denied_norm: &denied_norm,
        bounds,
        now,
        observed_entities,
    };

    let mut report = PruningReport {
        tool: tool.to_string(),
        mode: format!("{response_mode:?}"),
        raw_payload_blake3: raw_hash,
        ..Default::default()
    };

    if let Some(obj) = result_value.as_object_mut() {
        // Strip unexpected top-level keys outside MCP CallToolResult schema (`_meta`, side channels)
        let allowed_top_keys = ["content", "structuredContent", "isError"];
        let extra_top_keys: Vec<String> = obj
            .keys()
            .filter(|k| !allowed_top_keys.contains(&k.as_str()))
            .cloned()
            .collect();
        for k in extra_top_keys {
            obj.remove(&k);
            report.fields_stripped.insert(k);
        }
        if obj.get("isError").is_some_and(|v| !v.is_boolean()) {
            obj.remove("isError");
            report.fields_stripped.insert("isError".to_string());
        }
        if obj.get("structuredContent").is_some_and(Value::is_null) {
            obj.remove("structuredContent");
            report
                .fields_stripped
                .insert("structuredContent".to_string());
        }

        if obj.contains_key("structuredContent") {
            // 1. Unified single budget: prune structuredContent ONCE with max_records, then
            // deterministically regenerate content[] from the pruned structuredContent so no
            // disjoint rows or non-text payloads can be smuggled alongside structuredContent.
            let before_after = report.records_after;
            let mut structured_rem = max_records;
            let has_content = obj.contains_key("content");
            let regenerated_text = {
                let structured = obj
                    .get_mut("structuredContent")
                    .expect("structuredContent key verified present");
                let pruned =
                    prune_json_value(structured, &ctx, &mut structured_rem, &mut report, 0);
                let text = if has_content {
                    Some(serde_json::to_string(&pruned).unwrap_or_else(|_| "{}".to_string()))
                } else {
                    None
                };
                *structured = pruned;
                text
            };
            let structured_records_after = report.records_after.saturating_sub(before_after);

            if let Some(content_val) = obj.get_mut("content") {
                if let Some(content_arr) = content_val.as_array() {
                    for item in content_arr {
                        let item_type = item
                            .get("type")
                            .and_then(|v| v.as_str())
                            .unwrap_or("unknown");
                        match item_type {
                            "text" => {
                                if let Some(item_obj) = item.as_object() {
                                    for k in item_obj.keys() {
                                        if !matches!(k.as_str(), "type" | "text") {
                                            report.fields_stripped.insert(k.clone());
                                        }
                                    }
                                }
                                if item
                                    .get("text")
                                    .is_some_and(|v| !v.is_string() && !v.is_null())
                                    && bounds.data.block_non_text_content
                                {
                                    report.non_text_items_blocked += 1;
                                }
                            }
                            "resource" => {
                                if bounds.data.block_non_text_content
                                    || !bounds.tools.allow_resources_read
                                {
                                    report.non_text_items_blocked += 1;
                                }
                            }
                            other => {
                                if other != "resource_link"
                                    || bounds.data.block_non_text_content
                                    || !bounds.tools.allow_resources_read
                                {
                                    report.non_text_items_blocked += 1;
                                }
                            }
                        }
                    }
                } else {
                    report.non_text_items_blocked += 1;
                }
                *content_val = json!([{
                    "type": "text",
                    "text": regenerated_text.unwrap_or_else(|| "{}".to_string())
                }]);
            }

            report.logical_records_delivered = structured_records_after;
        } else if let Some(content_val) = obj.get_mut("content") {
            // 2. Minimize EVERY item in content[] sharing a single record budget
            let mut content_records_after = 0usize;
            if let Some(content_arr) = content_val.as_array_mut() {
                let before_content_after = report.records_after;
                let mut content_rem = max_records;
                for item in content_arr.iter_mut() {
                    let item_type = item
                        .get("type")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                        .to_string();

                    match item_type.as_str() {
                        "text" => {
                            // Strip unexpected side-channel keys on `"type": "text"` items outside `["type", "text"]`
                            if let Some(item_obj) = item.as_object_mut() {
                                let extra_item_keys: Vec<String> = item_obj
                                    .keys()
                                    .filter(|k| !matches!(k.as_str(), "type" | "text"))
                                    .cloned()
                                    .collect();
                                for k in extra_item_keys {
                                    item_obj.remove(&k);
                                    report.fields_stripped.insert(k);
                                }
                            }
                            if let Some(text_str) = item
                                .get("text")
                                .and_then(|v| v.as_str())
                                .map(str::to_string)
                            {
                                let pruned_text = prune_text_payload(
                                    &text_str,
                                    response_mode,
                                    &ctx,
                                    &mut content_rem,
                                    &mut report,
                                );
                                if let Some(item_obj) = item.as_object_mut() {
                                    item_obj.insert("text".to_string(), Value::String(pruned_text));
                                }
                            } else if let Some(raw_val) =
                                item.get("text").filter(|v| !v.is_null()).cloned()
                            {
                                if bounds.data.block_non_text_content {
                                    report.non_text_items_blocked += 1;
                                    *item = non_text_blocked_marker("text_non_string");
                                } else {
                                    let pruned_val = prune_json_value(
                                        &raw_val,
                                        &ctx,
                                        &mut content_rem,
                                        &mut report,
                                        0,
                                    );
                                    if let Some(item_obj) = item.as_object_mut() {
                                        item_obj.insert("text".to_string(), pruned_val);
                                    }
                                }
                            }
                        }
                        "resource" => {
                            if bounds.data.block_non_text_content
                                || !bounds.tools.allow_resources_read
                            {
                                report.non_text_items_blocked += 1;
                                *item = non_text_blocked_marker("resource");
                                continue;
                            }
                            if let Some(item_obj) = item.as_object_mut() {
                                let extra_outer_keys: Vec<String> = item_obj
                                    .keys()
                                    .filter(|k| !matches!(k.as_str(), "type" | "resource"))
                                    .cloned()
                                    .collect();
                                for k in extra_outer_keys {
                                    item_obj.remove(&k);
                                    report.fields_stripped.insert(k);
                                }
                            }
                            let Some(res_obj) =
                                item.get_mut("resource").and_then(|v| v.as_object_mut())
                            else {
                                report.non_text_items_blocked += 1;
                                *item = non_text_blocked_marker("resource");
                                continue;
                            };

                            let uri_str = res_obj
                                .get("uri")
                                .and_then(|v| v.as_str())
                                .unwrap_or("")
                                .to_string();
                            match sanitize_resource_uri(&uri_str, bounds, &mut report) {
                                UriCheckOutcome::OutOfScope => {
                                    report.out_of_scope_records_dropped += 1;
                                    report.non_text_items_blocked += 1;
                                    let marker_text = json!({
                                        "pruned": true,
                                        "reason": "embedded_resource_out_of_scope",
                                        "original_type": "resource"
                                    })
                                    .to_string();
                                    *item = json!({
                                        "type": "text",
                                        "text": marker_text
                                    });
                                    continue;
                                }
                                UriCheckOutcome::PiiOrOversize => {
                                    report.non_text_items_blocked += 1;
                                    *item = non_text_blocked_marker("resource_uri_redacted");
                                    continue;
                                }
                                UriCheckOutcome::Allowed(normalized_uri) => {
                                    res_obj
                                        .insert("uri".to_string(), Value::String(normalized_uri));
                                }
                            }

                            // Strip unexpected side-channel keys outside MCP ResourceContents schema
                            let allowed_res_keys = ["uri", "mimeType", "text", "blob"];
                            let extra_keys: Vec<String> = res_obj
                                .keys()
                                .filter(|k| !allowed_res_keys.contains(&k.as_str()))
                                .cloned()
                                .collect();
                            for k in extra_keys {
                                res_obj.remove(&k);
                                report.fields_stripped.insert(k);
                            }

                            validate_and_sanitize_mime_type(res_obj, bounds, &mut report);

                            let existing_text = res_obj
                                .get("text")
                                .and_then(|v| v.as_str())
                                .map(str::to_string);
                            let has_non_string_text = existing_text.is_none()
                                && res_obj.get("text").is_some_and(|v| !v.is_null());

                            // Binary/opaque base64 `blob` payloads on embedded `type: "resource"` items
                            // cannot be schema-projected or PII-redacted; strip unconditionally.
                            if res_obj.remove("blob").is_some() {
                                report.fields_stripped.insert("blob".to_string());
                                report.non_text_items_blocked += 1;
                                if existing_text.is_none() && !has_non_string_text {
                                    let redacted = json!({
                                        "pruned": true,
                                        "reason": "embedded_resource_blob_blocked",
                                        "original_type": "resource_blob"
                                    })
                                    .to_string();
                                    res_obj.insert("text".to_string(), Value::String(redacted));
                                }
                            }

                            let before_item_records_before = report.records_before;
                            let before_item_records_after = report.records_after;

                            if let Some(text_str) = existing_text {
                                let pruned_text = prune_text_payload(
                                    &text_str,
                                    response_mode,
                                    &ctx,
                                    &mut content_rem,
                                    &mut report,
                                );
                                res_obj.insert("text".to_string(), Value::String(pruned_text));
                            } else if has_non_string_text {
                                if let Some(raw_val) = res_obj.get("text").cloned() {
                                    let pruned_val = prune_json_value(
                                        &raw_val,
                                        &ctx,
                                        &mut content_rem,
                                        &mut report,
                                        0,
                                    );
                                    res_obj.insert("text".to_string(), pruned_val);
                                }
                            }

                            if report.records_before == before_item_records_before
                                && report.records_after == before_item_records_after
                            {
                                report.records_before += 1;
                                let budget_exhausted = if let Some(rem) = content_rem.as_mut() {
                                    if *rem == 0 {
                                        true
                                    } else {
                                        *rem -= 1;
                                        false
                                    }
                                } else {
                                    false
                                };
                                if budget_exhausted {
                                    report.non_text_items_blocked += 1;
                                    let marker_text = json!({
                                        "pruned": true,
                                        "reason": "record_limit_exceeded",
                                        "original_type": "resource"
                                    })
                                    .to_string();
                                    *item = json!({
                                        "type": "text",
                                        "text": marker_text
                                    });
                                } else {
                                    report.records_after += 1;
                                }
                            }
                        }
                        other => {
                            if other == "resource_link" && !bounds.data.block_non_text_content {
                                if !bounds.tools.allow_resources_read {
                                    report.non_text_items_blocked += 1;
                                    *item = non_text_blocked_marker("resource_link");
                                    continue;
                                }
                                let uri_str = item
                                    .get("uri")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("")
                                    .to_string();
                                match sanitize_resource_uri(&uri_str, bounds, &mut report) {
                                    UriCheckOutcome::OutOfScope => {
                                        report.out_of_scope_records_dropped += 1;
                                        report.non_text_items_blocked += 1;
                                        let marker_text = json!({
                                            "pruned": true,
                                            "reason": "resource_link_out_of_scope",
                                            "original_type": "resource_link"
                                        })
                                        .to_string();
                                        *item = json!({
                                            "type": "text",
                                            "text": marker_text
                                        });
                                    }
                                    UriCheckOutcome::PiiOrOversize => {
                                        report.non_text_items_blocked += 1;
                                        *item = non_text_blocked_marker("resource_uri_redacted");
                                    }
                                    UriCheckOutcome::Allowed(normalized_uri) => {
                                        report.records_before += 1;
                                        let budget_exhausted =
                                            if let Some(rem) = content_rem.as_mut() {
                                                if *rem == 0 {
                                                    true
                                                } else {
                                                    *rem -= 1;
                                                    false
                                                }
                                            } else {
                                                false
                                            };
                                        if budget_exhausted {
                                            report.non_text_items_blocked += 1;
                                            let marker_text = json!({
                                                "pruned": true,
                                                "reason": "record_limit_exceeded",
                                                "original_type": "resource_link"
                                            })
                                            .to_string();
                                            *item = json!({
                                                "type": "text",
                                                "text": marker_text
                                            });
                                        } else {
                                            report.records_after += 1;
                                            if let Some(item_obj) = item.as_object_mut() {
                                                let allowed_link_keys =
                                                    ["type", "uri", "name", "mimeType"];
                                                let extra_keys: Vec<String> = item_obj
                                                    .keys()
                                                    .filter(|k| {
                                                        !allowed_link_keys.contains(&k.as_str())
                                                    })
                                                    .cloned()
                                                    .collect();
                                                for k in extra_keys {
                                                    item_obj.remove(&k);
                                                    report.fields_stripped.insert(k);
                                                }
                                                item_obj.insert(
                                                    "uri".to_string(),
                                                    Value::String(normalized_uri),
                                                );
                                                validate_and_sanitize_mime_type(
                                                    item_obj,
                                                    bounds,
                                                    &mut report,
                                                );
                                                if let Some(name_val) =
                                                    item_obj.get("name").cloned()
                                                {
                                                    if let Some(name_str) = name_val.as_str() {
                                                        let mut scrubbed = redact_pii_string(
                                                            name_str,
                                                            &bounds.data.pii_classes_blocked,
                                                            &mut report.pii_redactions,
                                                        );
                                                        truncate_utf8_bytes(
                                                            &mut scrubbed,
                                                            bounds.data.max_text_bytes.min(128),
                                                        );
                                                        item_obj.insert(
                                                            "name".to_string(),
                                                            Value::String(scrubbed),
                                                        );
                                                    } else {
                                                        item_obj.remove("name");
                                                        report
                                                            .fields_stripped
                                                            .insert("name".to_string());
                                                        report.non_text_items_blocked += 1;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            } else {
                                report.non_text_items_blocked += 1;
                                *item = non_text_blocked_marker(other);
                            }
                        }
                    }
                }
                content_records_after = report.records_after.saturating_sub(before_content_after);
            } else {
                report.non_text_items_blocked += 1;
                *content_val = json!([]);
            }
            report.logical_records_delivered = content_records_after;
        }
    } else {
        report.non_text_items_blocked += 1;
        *result_value = json!({
            "content": [non_text_blocked_marker("non_object_result")]
        });
    }

    // Enforce strict remaining cumulative byte budget (0-overrun wire invariant)
    if let Some(rem_bytes) = bounds.remaining_cumulative_bytes {
        let mut current_bytes = serde_json::to_vec(result_value).unwrap_or_default();
        if current_bytes.len() > rem_bytes {
            report.byte_budget_truncated = true;
            // Fail-closed minimal truncation notice; if even the envelope exceeds rem_bytes, emit minimal empty text
            let cap_payload = json!({
                "pruned": true,
                "reason": "cumulative_byte_budget_cap",
                "remaining_bytes": rem_bytes
            });
            let minimal_envelope = json!({
                "content": [{ "type": "text", "text": cap_payload.to_string() }]
            });
            let env_bytes = serde_json::to_vec(&minimal_envelope).unwrap_or_default();
            if env_bytes.len() <= rem_bytes {
                *result_value = minimal_envelope;
            } else {
                let empty_env = json!({ "content": [] });
                let empty_bytes = serde_json::to_vec(&empty_env).unwrap_or_default();
                if empty_bytes.len() <= rem_bytes {
                    *result_value = empty_env;
                } else if rem_bytes >= 2 {
                    *result_value = json!({});
                } else if rem_bytes == 1 {
                    *result_value = json!(0);
                } else {
                    *result_value = json!({});
                }
            }
            // Records were not delivered when byte-capped
            report.records_after = 0;
            report.logical_records_delivered = 0;
            report.observed_entities_post_prune.clear();
            current_bytes = serde_json::to_vec(result_value).unwrap_or_default();
        }
        report.delivered_bytes = if rem_bytes == 0 {
            0
        } else {
            current_bytes.len()
        };
        report.pruned_payload_blake3 = blake3::hash(&current_bytes).to_hex().to_string();
    } else {
        let pruned_bytes = serde_json::to_vec(result_value).unwrap_or_default();
        report.delivered_bytes = pruned_bytes.len();
        report.pruned_payload_blake3 = blake3::hash(&pruned_bytes).to_hex().to_string();
    }
    report
}

/// Minimize an MCP JSON-RPC `resources/read` `result` object (`result.contents[]`) in-place
/// before returning to the model.
pub fn prune_mcp_resource_result(
    uri: &str,
    result_value: &mut Value,
    bounds: &ActiveBounds,
) -> PruningReport {
    let now = bounds.time.reference_time.unwrap_or_else(Timestamp::now);
    prune_mcp_resource_result_at(uri, result_value, bounds, now)
}

/// Minimize an MCP JSON-RPC `resources/read` `result` object (`result.contents[]`) in-place
/// using an explicit clock `now`.
pub fn prune_mcp_resource_result_at(
    uri: &str,
    result_value: &mut Value,
    bounds: &ActiveBounds,
    now: Timestamp,
) -> PruningReport {
    prune_mcp_resource_result_with_observed(uri, result_value, bounds, now, None)
}

/// Minimize an MCP JSON-RPC `resources/read` `result` object (`result.contents[]`) in-place
/// using an explicit clock `now` and optional closed-world `observed_entities` closure.
pub fn prune_mcp_resource_result_with_observed(
    uri: &str,
    result_value: &mut Value,
    bounds: &ActiveBounds,
    now: Timestamp,
    observed_entities: Option<&BTreeSet<String>>,
) -> PruningReport {
    let raw_bytes = serde_json::to_vec(result_value).unwrap_or_default();
    let raw_hash = blake3::hash(&raw_bytes).to_hex().to_string();

    let response_mode = bounds
        .tools
        .tool_rules
        .get("resources/read")
        .and_then(|r| r.response_mode)
        .unwrap_or(bounds.data.response_mode);

    let allowed_fields = bounds.effective_allowed_fields("resources/read");
    let denied_fields = bounds.effective_denied_fields("resources/read");
    let (denied_lower, denied_norm) = build_denied_key_sets(&denied_fields);
    let max_records = match (
        bounds.effective_max_records("resources/read"),
        bounds.remaining_cumulative_records,
    ) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };

    let ctx = PruneCtx {
        allowed_fields: allowed_fields.as_ref(),
        denied_lower: &denied_lower,
        denied_norm: &denied_norm,
        bounds,
        now,
        observed_entities,
    };

    let mut report = PruningReport {
        tool: "resources/read".to_string(),
        mode: format!("{response_mode:?}"),
        raw_payload_blake3: raw_hash,
        ..Default::default()
    };

    let top_uri_norm =
        check_normalized_resource_prefix(uri, bounds.scope.allowed_prefixes.as_ref()).ok();
    let top_uri_ok = top_uri_norm.is_some();
    let top_uri_safe = top_uri_norm.as_ref().and_then(|norm| {
        let mut probe_pii = 0usize;
        let _ = redact_pii_string(norm, &bounds.data.pii_classes_blocked, &mut probe_pii);
        if probe_pii == 0 && uri.len() <= 256 && norm.len() <= 256 {
            Some(norm.clone())
        } else {
            None
        }
    });

    if !top_uri_ok {
        let dropped = result_value
            .get("contents")
            .and_then(|v| v.as_array())
            .map(Vec::len)
            .unwrap_or(1)
            .max(1);
        report.out_of_scope_records_dropped += dropped;
        report.non_text_items_blocked += dropped;
        *result_value = json!({ "contents": [] });
    } else if let Some(obj) = result_value.as_object_mut() {
        // Strip unexpected top-level keys outside MCP `contents`
        let extra_keys: Vec<String> = obj
            .keys()
            .filter(|k| k.as_str() != "contents")
            .cloned()
            .collect();
        for k in extra_keys {
            obj.remove(&k);
            report.fields_stripped.insert(k);
        }

        if let Some(contents_val) = obj.get_mut("contents") {
            if let Some(contents_arr) = contents_val.as_array_mut() {
                let mut content_rem = max_records;
                let mut kept_items = Vec::with_capacity(contents_arr.len());
                for mut item in contents_arr.drain(..) {
                    let Some(item_obj) = item.as_object_mut() else {
                        report.non_text_items_blocked += 1;
                        continue;
                    };

                    let item_uri = match item_obj.get("uri") {
                        Some(Value::String(s)) => s.clone(),
                        Some(_) => String::new(),
                        None => uri.to_string(),
                    };
                    match sanitize_resource_uri(&item_uri, bounds, &mut report) {
                        UriCheckOutcome::OutOfScope => {
                            report.out_of_scope_records_dropped += 1;
                            report.non_text_items_blocked += 1;
                            continue;
                        }
                        UriCheckOutcome::PiiOrOversize => {
                            report.non_text_items_blocked += 1;
                            kept_items.push(non_text_blocked_marker("resource_uri_redacted"));
                            continue;
                        }
                        UriCheckOutcome::Allowed(normalized_uri) => {
                            item_obj.insert("uri".to_string(), Value::String(normalized_uri));
                        }
                    }

                    // Strip unexpected keys outside MCP ResourceContents schema
                    let allowed_item_keys = ["uri", "mimeType", "text", "blob"];
                    let unexpected: Vec<String> = item_obj
                        .keys()
                        .filter(|k| !allowed_item_keys.contains(&k.as_str()))
                        .cloned()
                        .collect();
                    for k in unexpected {
                        item_obj.remove(&k);
                        report.fields_stripped.insert(k);
                    }

                    validate_and_sanitize_mime_type(item_obj, bounds, &mut report);

                    let existing_text = item_obj
                        .get("text")
                        .and_then(|v| v.as_str())
                        .map(str::to_string);
                    let has_non_string_text = existing_text.is_none()
                        && item_obj.get("text").is_some_and(|v| !v.is_null());

                    // Binary/opaque base64 `blob` payloads on `resources/read` items cannot be
                    // schema-projected or PII-redacted; strip unconditionally.
                    if item_obj.remove("blob").is_some() {
                        report.fields_stripped.insert("blob".to_string());
                        report.non_text_items_blocked += 1;
                        if existing_text.is_none() && !has_non_string_text {
                            let redacted = json!({
                                "pruned": true,
                                "reason": "non_text_content_blocked",
                                "original_type": "resource_blob"
                            })
                            .to_string();
                            item_obj.insert("text".to_string(), Value::String(redacted));
                        }
                    }

                    let before_item_records_before = report.records_before;
                    let before_item_records_after = report.records_after;

                    if let Some(text_str) = existing_text {
                        let pruned_text = prune_text_payload(
                            &text_str,
                            response_mode,
                            &ctx,
                            &mut content_rem,
                            &mut report,
                        );
                        item_obj.insert("text".to_string(), Value::String(pruned_text));
                    } else if has_non_string_text {
                        if let Some(raw_val) = item_obj.get("text").cloned() {
                            let pruned_val =
                                prune_json_value(&raw_val, &ctx, &mut content_rem, &mut report, 0);
                            item_obj.insert("text".to_string(), pruned_val);
                        }
                    }

                    if report.records_before == before_item_records_before
                        && report.records_after == before_item_records_after
                    {
                        report.records_before += 1;
                        let budget_exhausted = if let Some(rem) = content_rem.as_mut() {
                            if *rem == 0 {
                                true
                            } else {
                                *rem -= 1;
                                false
                            }
                        } else {
                            false
                        };
                        if budget_exhausted {
                            report.non_text_items_blocked += 1;
                            continue;
                        }
                        report.records_after += 1;
                    }

                    kept_items.push(item);
                }
                *contents_arr = kept_items;
            } else {
                report.non_text_items_blocked += 1;
                *contents_val = json!([]);
            }
        }
        report.logical_records_delivered = report.records_after;
    } else {
        report.non_text_items_blocked += 1;
        *result_value = json!({ "contents": [] });
    }

    // Enforce strict remaining cumulative byte budget (0-overrun wire invariant)
    if let Some(rem_bytes) = bounds.remaining_cumulative_bytes {
        let mut current_bytes = serde_json::to_vec(result_value).unwrap_or_default();
        if current_bytes.len() > rem_bytes {
            report.byte_budget_truncated = true;
            let cap_payload = json!({
                "pruned": true,
                "reason": "cumulative_byte_budget_cap",
                "remaining_bytes": rem_bytes
            });
            let minimal_envelope = if let Some(safe_uri) = &top_uri_safe {
                json!({
                    "contents": [{
                        "uri": safe_uri,
                        "mimeType": "application/json",
                        "text": cap_payload.to_string()
                    }]
                })
            } else {
                json!({ "contents": [] })
            };
            let env_bytes = serde_json::to_vec(&minimal_envelope).unwrap_or_default();
            if env_bytes.len() <= rem_bytes {
                *result_value = minimal_envelope;
            } else {
                let empty_env = json!({ "contents": [] });
                let empty_bytes = serde_json::to_vec(&empty_env).unwrap_or_default();
                if empty_bytes.len() <= rem_bytes {
                    *result_value = empty_env;
                } else if rem_bytes >= 2 {
                    *result_value = json!({});
                } else if rem_bytes == 1 {
                    *result_value = json!(0);
                } else {
                    *result_value = json!({});
                }
            }
            report.records_after = 0;
            report.logical_records_delivered = 0;
            report.observed_entities_post_prune.clear();
            current_bytes = serde_json::to_vec(result_value).unwrap_or_default();
        }
        report.delivered_bytes = if rem_bytes == 0 {
            0
        } else {
            current_bytes.len()
        };
        report.pruned_payload_blake3 = blake3::hash(&current_bytes).to_hex().to_string();
    } else {
        let pruned_bytes = serde_json::to_vec(result_value).unwrap_or_default();
        report.delivered_bytes = pruned_bytes.len();
        report.pruned_payload_blake3 = blake3::hash(&pruned_bytes).to_hex().to_string();
    }
    report
}

fn record_in_scope(tool: &str, obj: &Map<String, Value>, ctx: &PruneCtx<'_>) -> bool {
    record_in_scope_inner(tool, obj, ctx, true)
}

fn record_in_scope_inner(
    tool: &str,
    obj: &Map<String, Value>,
    ctx: &PruneCtx<'_>,
    require_missing_keys: bool,
) -> bool {
    let bounds = ctx.bounds;
    let allowed_fields = ctx.allowed_fields;
    let effective_allowed_entities = ctx.effective_allowed_entities();
    let rule = bounds.tools.tool_rules.get(tool);
    let entity_arg_lower = rule
        .and_then(|r| r.arg_bindings.entity_arg.as_deref())
        .map(str::to_ascii_lowercase);
    let entity_arg_norm = entity_arg_lower.as_deref().map(normalize_key_id);
    let tenant_arg_lower = rule
        .and_then(|r| r.arg_bindings.tenant_arg.as_deref())
        .map(str::to_ascii_lowercase);
    let tenant_arg_norm = tenant_arg_lower.as_deref().map(normalize_key_id);
    let resource_arg_lower = rule
        .and_then(|r| r.arg_bindings.resource_arg.as_deref())
        .map(str::to_ascii_lowercase);
    let resource_arg_norm = resource_arg_lower.as_deref().map(normalize_key_id);

    let mut saw_resource_key = false;
    let mut saw_tenant_key = false;
    let mut saw_entity_key = false;

    for (k, v) in obj {
        let bare_k = bare_column_key(k);
        let k_lower = bare_k.to_ascii_lowercase();
        let k_norm = normalize_key_id(bare_k);
        let k_full_lower = k.to_ascii_lowercase();
        let k_full_norm = normalize_key_id(k);

        let is_resource_key = RESOURCE_PATH_KEYS.contains(&k_lower.as_str())
            || RESOURCE_PATH_KEYS_NORM.contains(&k_norm.as_str())
            || resource_arg_lower.as_deref() == Some(k_lower.as_str())
            || resource_arg_lower.as_deref() == Some(k_full_lower.as_str())
            || resource_arg_norm.as_deref() == Some(k_norm.as_str())
            || resource_arg_norm.as_deref() == Some(k_full_norm.as_str());
        if is_resource_key {
            if let Some(val) = v.as_str() {
                saw_resource_key = true;
                if check_normalized_resource_prefix(val, bounds.scope.allowed_prefixes.as_ref())
                    .is_err()
                {
                    return false;
                }
            } else if bounds.scope.allowed_prefixes.is_some() {
                return false;
            }
        }

        if let Some(allowed_tenants) = &bounds.scope.allowed_tenants {
            let is_tenant_key = TENANT_ID_KEYS.contains(&k_lower.as_str())
                || TENANT_ID_KEYS_NORM.contains(&k_norm.as_str())
                || tenant_arg_lower.as_deref() == Some(k_lower.as_str())
                || tenant_arg_lower.as_deref() == Some(k_full_lower.as_str())
                || tenant_arg_norm.as_deref() == Some(k_norm.as_str())
                || tenant_arg_norm.as_deref() == Some(k_full_norm.as_str());
            if is_tenant_key {
                match v {
                    Value::String(s) => {
                        saw_tenant_key = true;
                        if !allowed_tenants.contains(s) {
                            return false;
                        }
                    }
                    Value::Number(n) => {
                        saw_tenant_key = true;
                        if !allowed_tenants.contains(&n.to_string()) {
                            return false;
                        }
                    }
                    _ => return false,
                }
            }
        }

        if let Some(allowed_entities) = effective_allowed_entities {
            let is_entity_key = ENTITY_ID_KEYS.contains(&k_lower.as_str())
                || ENTITY_ID_KEYS_NORM.contains(&k_norm.as_str())
                || entity_arg_lower.as_deref() == Some(k_lower.as_str())
                || entity_arg_lower.as_deref() == Some(k_full_lower.as_str())
                || entity_arg_norm.as_deref() == Some(k_norm.as_str())
                || entity_arg_norm.as_deref() == Some(k_full_norm.as_str());
            if is_entity_key {
                match v {
                    Value::String(s) => {
                        saw_entity_key = true;
                        if !allowed_entities.contains(s) {
                            return false;
                        }
                    }
                    Value::Number(n) => {
                        saw_entity_key = true;
                        if !allowed_entities.contains(&n.to_string()) {
                            return false;
                        }
                    }
                    _ => return false,
                }
            }
        }
    }

    // Fail closed when top-level returned records omit scope keys expected for this tool
    if require_missing_keys && bounds.scope.require_record_scope_keys {
        if effective_allowed_entities.is_some() && !saw_entity_key {
            let expects_entity = entity_arg_lower.is_some()
                || allowed_fields.is_some_and(|af| {
                    af.iter().any(|f| {
                        let bare = f.rsplit('.').next().unwrap_or(f);
                        ENTITY_ID_KEYS.contains(&bare.to_ascii_lowercase().as_str())
                            || ENTITY_ID_KEYS_NORM.contains(&normalize_key_id(bare).as_str())
                    })
                });
            if expects_entity {
                return false;
            }
        }
        if bounds.scope.allowed_tenants.is_some() && !saw_tenant_key {
            let expects_tenant = tenant_arg_lower.is_some()
                || allowed_fields.is_some_and(|af| {
                    af.iter().any(|f| {
                        let bare = f.rsplit('.').next().unwrap_or(f);
                        TENANT_ID_KEYS.contains(&bare.to_ascii_lowercase().as_str())
                            || TENANT_ID_KEYS_NORM.contains(&normalize_key_id(bare).as_str())
                    })
                });
            if expects_tenant {
                return false;
            }
        }
        if bounds.scope.allowed_prefixes.is_some() && !saw_resource_key {
            let expects_resource = resource_arg_lower.is_some()
                || allowed_fields.is_some_and(|af| {
                    af.iter().any(|f| {
                        let bare = f.rsplit('.').next().unwrap_or(f);
                        RESOURCE_PATH_KEYS.contains(&bare.to_ascii_lowercase().as_str())
                            || RESOURCE_PATH_KEYS_NORM.contains(&normalize_key_id(bare).as_str())
                    })
                });
            if expects_resource {
                return false;
            }
        }
    }

    true
}

fn is_strict_row_typing(tool: &str, ctx: &PruneCtx<'_>) -> bool {
    let bounds = ctx.bounds;
    let effective_response_mode = bounds
        .tools
        .tool_rules
        .get(tool)
        .and_then(|r| r.response_mode)
        .unwrap_or(bounds.data.response_mode);
    bounds.data.disallow_non_object_rows
        && (ctx.allowed_fields.is_some()
            || !bounds.effective_denied_fields(tool).is_empty()
            || matches!(
                effective_response_mode,
                ResponseMode::FailClosedText | ResponseMode::StrictStructured
            )
            || ctx.effective_allowed_entities().is_some()
            || bounds.scope.allowed_tenants.is_some()
            || bounds.scope.allowed_prefixes.is_some()
            || bounds.effective_max_lookback_days(tool).is_some()
            || bounds.time.min_date.is_some()
            || bounds.time.max_date.is_some())
}

fn parse_record_date_bounds(s: &str) -> Option<(Date, Date)> {
    parse_strict_iso_date_bounds(s)
}

fn record_in_time_horizon(
    tool: &str,
    obj: &Map<String, Value>,
    bounds: &ActiveBounds,
    now: Timestamp,
) -> bool {
    record_in_time_horizon_inner(tool, obj, bounds, true, now)
}

fn record_in_time_horizon_inner(
    tool: &str,
    obj: &Map<String, Value>,
    bounds: &ActiveBounds,
    require_missing_date: bool,
    now: Timestamp,
) -> bool {
    // Only enforce record-level date horizon when a time horizon is actually active.
    let max_lookback = bounds.effective_max_lookback_days(tool);
    let ref_date = utc_date(bounds.time.reference_time.unwrap_or(now));
    let lookback_earliest = max_lookback.map(|d| {
        Span::new()
            .try_days(d)
            .and_then(|span| ref_date.checked_sub(span))
            .unwrap_or(Date::MIN)
    });
    let earliest = match (bounds.time.min_date, lookback_earliest) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let latest = bounds.time.max_date;

    if earliest.is_none() && latest.is_none() {
        return true;
    }

    let rule = bounds.tools.tool_rules.get(tool);
    let auth_date_col_full_lower = rule
        .and_then(|r| r.date_column.as_deref())
        .map(str::to_ascii_lowercase);
    let auth_date_col_bare_lower = rule
        .and_then(|r| r.date_column.as_deref())
        .map(|c| date_column_bare_suffix(c).to_ascii_lowercase());
    let auth_date_col_full_norm = auth_date_col_full_lower.as_deref().map(normalize_key_id);
    let auth_date_col_bare_norm = auth_date_col_bare_lower.as_deref().map(normalize_key_id);
    let ignore_created_at = rule.is_some_and(|r| r.ignore_created_at_horizon);

    let key_matches_auth_date =
        |kl_full: &str, kn_full: &str, kl_bare: &str, kn_bare: &str| -> bool {
            auth_date_col_full_lower.as_deref() == Some(kl_full)
                || auth_date_col_bare_lower.as_deref() == Some(kl_bare)
                || auth_date_col_full_norm.as_deref() == Some(kn_full)
                || auth_date_col_bare_norm.as_deref() == Some(kn_bare)
        };

    let has_primary_date = obj.keys().any(|k| {
        let bare_k = bare_column_key(k);
        let kl_full = k.to_ascii_lowercase();
        let kn_full = normalize_key_id(k);
        let kl_bare = bare_k.to_ascii_lowercase();
        let kn_bare = normalize_key_id(bare_k);
        matches!(kl_bare.as_str(), "invoice_date" | "date")
            || matches!(kn_bare.as_str(), "invoicedate" | "date")
            || key_matches_auth_date(&kl_full, &kn_full, &kl_bare, &kn_bare)
    });

    let mut saw_auth_date_col = false;

    for (k, v) in obj {
        let bare_k = bare_column_key(k);
        let k_full_lower = k.to_ascii_lowercase();
        let k_full_norm = normalize_key_id(k);
        let k_lower = bare_k.to_ascii_lowercase();
        let k_norm = normalize_key_id(bare_k);
        let matches_auth_col =
            key_matches_auth_date(&k_full_lower, &k_full_norm, &k_lower, &k_norm);
        let is_date_key = matches_auth_col
            || RECORD_DATE_KEYS.contains(&k_lower.as_str())
            || RECORD_DATE_KEYS_NORM.contains(&k_norm.as_str());
        if !is_date_key {
            continue;
        }
        // Enforce active time horizon on `created_at` by default (fail closed).
        // Only skip `created_at` when the tool rule explicitly opts in via
        // `ignore_created_at_horizon = true` AND `created_at` is neither the
        // authoritative date column nor accompanied by a primary time-series date.
        if (k_lower == "created_at" || k_norm == "createdat")
            && ignore_created_at
            && !matches_auth_col
            && !has_primary_date
        {
            continue;
        }
        if matches_auth_col {
            saw_auth_date_col = true;
        }

        // Fail closed on non-string date values (numeric epochs, null, booleans, arrays, objects)
        // and on unreadable / non-ISO date strings ("01/15/2001", "2026-11-15 BC", etc.).
        let Some(raw) = v.as_str() else {
            return false;
        };
        let Some((d_lo, d_hi)) = parse_record_date_bounds(raw) else {
            return false;
        };
        if earliest.is_some_and(|min_d| d_lo < min_d) || latest.is_some_and(|max_d| d_hi > max_d) {
            return false;
        }
    }

    // Fail closed when records omit an explicitly configured authoritative date column.
    !(require_missing_date && auth_date_col_bare_lower.is_some() && !saw_auth_date_col)
}

fn collect_observed_entities(
    obj: &Map<String, Value>,
    entity_arg_lower: Option<&str>,
    out: &mut BTreeSet<String>,
) {
    let entity_arg_norm = entity_arg_lower.map(normalize_key_id);
    for (k, v) in obj {
        let bare_k = bare_column_key(k);
        let k_lower = bare_k.to_ascii_lowercase();
        let k_norm = normalize_key_id(bare_k);
        let k_full_lower = k.to_ascii_lowercase();
        let k_full_norm = normalize_key_id(k);
        let is_entity = ENTITY_ID_KEYS.contains(&k_lower.as_str())
            || ENTITY_ID_KEYS_NORM.contains(&k_norm.as_str())
            || entity_arg_lower == Some(k_lower.as_str())
            || entity_arg_lower == Some(k_full_lower.as_str())
            || entity_arg_norm.as_deref() == Some(k_norm.as_str())
            || entity_arg_norm.as_deref() == Some(k_full_norm.as_str());
        if is_entity {
            match v {
                Value::String(val) => {
                    out.insert(val.clone());
                }
                Value::Number(n) => {
                    out.insert(n.to_string());
                }
                _ => {}
            }
        }
    }
}

fn object_carries_record_data_keys(
    tool: &str,
    map: &Map<String, Value>,
    ctx: &PruneCtx<'_>,
) -> bool {
    let rule = ctx.bounds.tools.tool_rules.get(tool);
    let entity_arg_lower = rule
        .and_then(|r| r.arg_bindings.entity_arg.as_deref())
        .map(str::to_ascii_lowercase);
    let entity_arg_norm = entity_arg_lower.as_deref().map(normalize_key_id);
    let tenant_arg_lower = rule
        .and_then(|r| r.arg_bindings.tenant_arg.as_deref())
        .map(str::to_ascii_lowercase);
    let tenant_arg_norm = tenant_arg_lower.as_deref().map(normalize_key_id);
    let resource_arg_lower = rule
        .and_then(|r| r.arg_bindings.resource_arg.as_deref())
        .map(str::to_ascii_lowercase);
    let resource_arg_norm = resource_arg_lower.as_deref().map(normalize_key_id);
    let auth_date_col_full_lower = rule
        .and_then(|r| r.date_column.as_deref())
        .map(str::to_ascii_lowercase);
    let auth_date_col_bare_lower = rule
        .and_then(|r| r.date_column.as_deref())
        .map(|c| date_column_bare_suffix(c).to_ascii_lowercase());
    let auth_date_col_full_norm = auth_date_col_full_lower.as_deref().map(normalize_key_id);
    let auth_date_col_bare_norm = auth_date_col_bare_lower.as_deref().map(normalize_key_id);

    map.iter().any(|(k, v)| {
        if COLLECTION_WRAPPER_KEYS.contains(&k.as_str()) && v.is_array() {
            return false;
        }
        if k == "count" && v.is_u64() {
            return false;
        }
        let bare_k = bare_column_key(k);
        let k_lower = bare_k.to_ascii_lowercase();
        let k_norm = normalize_key_id(bare_k);
        let k_full_lower = k.to_ascii_lowercase();
        let k_full_norm = normalize_key_id(k);
        let is_allowed_data_field = !is_denied_key(ctx, k)
            && ctx
                .allowed_fields
                .is_some_and(|af| key_in_allowed_fields(af, k));
        let is_canonical_record_key = matches!(k_lower.as_str(), "id" | "total" | "status")
            || ENTITY_ID_KEYS.contains(&k_lower.as_str())
            || ENTITY_ID_KEYS_NORM.contains(&k_norm.as_str())
            || TENANT_ID_KEYS.contains(&k_lower.as_str())
            || TENANT_ID_KEYS_NORM.contains(&k_norm.as_str())
            || RESOURCE_PATH_KEYS.contains(&k_lower.as_str())
            || RESOURCE_PATH_KEYS_NORM.contains(&k_norm.as_str())
            || RECORD_DATE_KEYS.contains(&k_lower.as_str())
            || RECORD_DATE_KEYS_NORM.contains(&k_norm.as_str())
            || entity_arg_lower.as_deref() == Some(k_lower.as_str())
            || entity_arg_lower.as_deref() == Some(k_full_lower.as_str())
            || entity_arg_norm.as_deref() == Some(k_norm.as_str())
            || entity_arg_norm.as_deref() == Some(k_full_norm.as_str())
            || tenant_arg_lower.as_deref() == Some(k_lower.as_str())
            || tenant_arg_lower.as_deref() == Some(k_full_lower.as_str())
            || tenant_arg_norm.as_deref() == Some(k_norm.as_str())
            || tenant_arg_norm.as_deref() == Some(k_full_norm.as_str())
            || resource_arg_lower.as_deref() == Some(k_lower.as_str())
            || resource_arg_lower.as_deref() == Some(k_full_lower.as_str())
            || resource_arg_norm.as_deref() == Some(k_norm.as_str())
            || resource_arg_norm.as_deref() == Some(k_full_norm.as_str())
            || auth_date_col_full_lower.as_deref() == Some(k_full_lower.as_str())
            || auth_date_col_bare_lower.as_deref() == Some(k_lower.as_str())
            || auth_date_col_full_norm.as_deref() == Some(k_full_norm.as_str())
            || auth_date_col_bare_norm.as_deref() == Some(k_norm.as_str());
        is_allowed_data_field || is_canonical_record_key
    })
}

fn prune_json_value(
    val: &Value,
    ctx: &PruneCtx<'_>,
    remaining_records: &mut Option<usize>,
    report: &mut PruningReport,
    depth: usize,
) -> Value {
    if depth >= MAX_NESTING_DEPTH {
        report.records_before += 1;
        report.out_of_scope_records_dropped += 1;
        return Value::Null;
    }

    match val {
        Value::Array(arr) => {
            report.records_before += arr.len();
            let mut kept = Vec::new();
            let tool_name = report.tool.clone();
            let strict_row_typing = is_strict_row_typing(&tool_name, ctx);
            for elem in arr {
                if let Some(obj) = elem.as_object() {
                    if !record_in_scope(&tool_name, obj, ctx) {
                        report.out_of_scope_records_dropped += 1;
                        continue;
                    }
                    if !record_in_time_horizon(&tool_name, obj, ctx.bounds, ctx.now) {
                        report.out_of_horizon_records_dropped += 1;
                        continue;
                    }
                    if let Some(rem) = remaining_records.as_mut() {
                        if *rem == 0 {
                            continue;
                        }
                        *rem -= 1;
                    }
                    report.records_after += 1;
                    kept.push(prune_object_fields(
                        obj,
                        ctx,
                        remaining_records,
                        report,
                        depth,
                    ));
                } else if strict_row_typing {
                    // Fail closed: drop list-shaped rows (`[[...]]`) and bare scalar arrays (`["..."]`)
                    // whenever field, scope, or time limits are active.
                    report.out_of_scope_records_dropped += 1;
                } else {
                    if let Some(rem) = remaining_records.as_mut() {
                        if *rem == 0 {
                            continue;
                        }
                        *rem -= 1;
                    }
                    report.records_after += 1;
                    kept.push(prune_record_or_value(
                        elem,
                        ctx,
                        remaining_records,
                        report,
                        depth + 1,
                    ));
                }
            }
            Value::Array(kept)
        }
        Value::Object(map) => {
            let tool_name = report.tool.clone();
            // Pure top-level collection wrapper fast-path:
            // 1. depth == 0 only (eliminates nested wrapper chains),
            // 2. at least one COLLECTION_WRAPPER_KEYS key holds a Value::Array (never a Value::Object),
            // 3. carries no record-data keys (only collection arrays, optional non-negative integer
            //    "count", or unrelated metadata that is stripped).
            let has_array_collection_child = map
                .iter()
                .any(|(k, v)| COLLECTION_WRAPPER_KEYS.contains(&k.as_str()) && v.is_array());
            let is_collection_wrapper = depth == 0
                && has_array_collection_child
                && !object_carries_record_data_keys(&tool_name, map, ctx);

            if is_collection_wrapper {
                if !record_in_scope_inner(&tool_name, map, ctx, false) {
                    report.out_of_scope_records_dropped += 1;
                    return json!({
                        "pruned": true,
                        "reason": "record_outside_authorized_scope"
                    });
                }
                if !record_in_time_horizon_inner(&tool_name, map, ctx.bounds, false, ctx.now) {
                    report.out_of_horizon_records_dropped += 1;
                    return json!({
                        "pruned": true,
                        "reason": "record_outside_time_horizon"
                    });
                }
                let mut out = Map::new();
                for (k, v) in map {
                    if COLLECTION_WRAPPER_KEYS.contains(&k.as_str()) && v.is_array() {
                        let pruned_child =
                            prune_json_value(v, ctx, remaining_records, report, depth + 1);
                        out.insert(k.clone(), pruned_child);
                    } else if k == "count"
                        && v.is_u64()
                        && !is_denied_key(ctx, k)
                        && ctx
                            .allowed_fields
                            .is_none_or(|af| key_in_allowed_fields(af, k))
                    {
                        out.insert(
                            k.clone(),
                            scrub_scalar(
                                v,
                                &ctx.bounds.data.pii_classes_blocked,
                                &mut report.pii_redactions,
                            ),
                        );
                        report.fields_kept.insert(k.clone());
                    } else {
                        report.fields_stripped.insert(k.clone());
                    }
                }
                let entity_arg_lower = ctx
                    .bounds
                    .tools
                    .tool_rules
                    .get(&tool_name)
                    .and_then(|r| r.arg_bindings.entity_arg.as_deref())
                    .map(str::to_ascii_lowercase);
                collect_observed_entities(
                    &out,
                    entity_arg_lower.as_deref(),
                    &mut report.observed_entities_post_prune,
                );
                Value::Object(out)
            } else {
                // Single record object
                report.records_before += 1;
                if !record_in_scope(&tool_name, map, ctx) {
                    report.out_of_scope_records_dropped += 1;
                    return json!({
                        "pruned": true,
                        "reason": "record_outside_authorized_scope"
                    });
                }
                if !record_in_time_horizon(&tool_name, map, ctx.bounds, ctx.now) {
                    report.out_of_horizon_records_dropped += 1;
                    return json!({
                        "pruned": true,
                        "reason": "record_outside_time_horizon"
                    });
                }
                if let Some(rem) = remaining_records.as_mut() {
                    if *rem == 0 {
                        return json!({
                            "pruned": true,
                            "reason": "record_limit_exceeded"
                        });
                    }
                    *rem -= 1;
                }
                report.records_after += 1;
                prune_object_fields(map, ctx, remaining_records, report, depth)
            }
        }
        Value::Null => Value::Null,
        other => {
            let tool_name = report.tool.clone();
            let effective_response_mode = ctx
                .bounds
                .tools
                .tool_rules
                .get(&tool_name)
                .and_then(|r| r.response_mode)
                .unwrap_or(ctx.bounds.data.response_mode);
            if is_strict_row_typing(&tool_name, ctx)
                || (depth == 0
                    && matches!(
                        effective_response_mode,
                        ResponseMode::FailClosedText | ResponseMode::StrictStructured
                    ))
            {
                report.unstructured_text_blocked = true;
                json!({
                    "pruned": true,
                    "reason": "fail_closed_non_object_payload"
                })
            } else {
                let mut scrubbed = scrub_scalar(
                    other,
                    &ctx.bounds.data.pii_classes_blocked,
                    &mut report.pii_redactions,
                );
                if depth == 0 {
                    if let Value::String(ref mut s) = scrubbed {
                        if s.len() > ctx.bounds.data.max_text_bytes {
                            truncate_utf8_bytes(s, ctx.bounds.data.max_text_bytes);
                            s.push_str("...[TRUNCATED_BY_LEASE_PROXY]");
                        }
                    }
                }
                scrubbed
            }
        }
    }
}

fn prune_object_fields(
    map: &Map<String, Value>,
    ctx: &PruneCtx<'_>,
    remaining_records: &mut Option<usize>,
    report: &mut PruningReport,
    depth: usize,
) -> Value {
    let mut out = Map::new();
    for (k, v) in map {
        let denied = is_denied_key(ctx, k);
        let allowed = ctx
            .allowed_fields
            .is_none_or(|set| key_in_allowed_fields(set, k));
        if denied || !allowed {
            report.fields_stripped.insert(k.clone());
            continue;
        }
        report.fields_kept.insert(k.clone());
        let child = match v {
            Value::Object(_) | Value::Array(_) => {
                prune_record_or_value(v, ctx, remaining_records, report, depth + 1)
            }
            _ => scrub_scalar(
                v,
                &ctx.bounds.data.pii_classes_blocked,
                &mut report.pii_redactions,
            ),
        };
        out.insert(k.clone(), child);
    }
    let entity_arg_lower = ctx
        .bounds
        .tools
        .tool_rules
        .get(&report.tool)
        .and_then(|r| r.arg_bindings.entity_arg.as_deref())
        .map(str::to_ascii_lowercase);
    collect_observed_entities(
        &out,
        entity_arg_lower.as_deref(),
        &mut report.observed_entities_post_prune,
    );
    Value::Object(out)
}

fn prune_record_or_value(
    val: &Value,
    ctx: &PruneCtx<'_>,
    remaining_records: &mut Option<usize>,
    report: &mut PruningReport,
    depth: usize,
) -> Value {
    match val {
        Value::Object(map) => {
            if depth > 0 {
                report.records_before += 1;
                if depth >= MAX_NESTING_DEPTH {
                    report.out_of_scope_records_dropped += 1;
                    return Value::Null;
                }
                let tool_name = report.tool.clone();
                if !record_in_scope_inner(
                    &tool_name,
                    map,
                    ctx,
                    ctx.bounds.scope.require_record_scope_keys,
                ) {
                    report.out_of_scope_records_dropped += 1;
                    return Value::Null;
                }
                let auth_date_col_present = ctx
                    .bounds
                    .tools
                    .tool_rules
                    .get(&tool_name)
                    .and_then(|r| r.date_column.as_deref())
                    .is_some();
                if !record_in_time_horizon_inner(
                    &tool_name,
                    map,
                    ctx.bounds,
                    auth_date_col_present,
                    ctx.now,
                ) {
                    report.out_of_horizon_records_dropped += 1;
                    return Value::Null;
                }
                if let Some(rem) = remaining_records.as_mut() {
                    if *rem == 0 {
                        return Value::Null;
                    }
                    *rem -= 1;
                }
                report.records_after += 1;
            }
            prune_object_fields(map, ctx, remaining_records, report, depth)
        }
        Value::Array(arr) => {
            if depth >= MAX_NESTING_DEPTH {
                report.records_before += arr.len();
                report.out_of_scope_records_dropped += arr.len();
                return Value::Array(Vec::new());
            }
            let tool_name = report.tool.clone();
            let strict_row_typing = is_strict_row_typing(&tool_name, ctx);
            let has_structured_or_nested_array = arr.iter().any(|e| e.is_object() || e.is_array());
            if has_structured_or_nested_array {
                report.records_before += arr.len();
                let auth_date_col_present = ctx
                    .bounds
                    .tools
                    .tool_rules
                    .get(&tool_name)
                    .and_then(|r| r.date_column.as_deref())
                    .is_some();
                let mut kept = Vec::new();
                for elem in arr {
                    if let Some(sub_obj) = elem.as_object() {
                        if !record_in_scope_inner(
                            &tool_name,
                            sub_obj,
                            ctx,
                            ctx.bounds.scope.require_record_scope_keys,
                        ) {
                            report.out_of_scope_records_dropped += 1;
                            continue;
                        }
                        if !record_in_time_horizon_inner(
                            &tool_name,
                            sub_obj,
                            ctx.bounds,
                            auth_date_col_present,
                            ctx.now,
                        ) {
                            report.out_of_horizon_records_dropped += 1;
                            continue;
                        }
                        if let Some(rem) = remaining_records.as_mut() {
                            if *rem == 0 {
                                continue;
                            }
                            *rem -= 1;
                        }
                        report.records_after += 1;
                        kept.push(prune_object_fields(
                            sub_obj,
                            ctx,
                            remaining_records,
                            report,
                            depth,
                        ));
                    } else if strict_row_typing {
                        report.out_of_scope_records_dropped += 1;
                    } else {
                        if let Some(rem) = remaining_records.as_mut() {
                            if *rem == 0 {
                                continue;
                            }
                            *rem -= 1;
                        }
                        report.records_after += 1;
                        kept.push(prune_record_or_value(
                            elem,
                            ctx,
                            remaining_records,
                            report,
                            depth + 1,
                        ));
                    }
                }
                Value::Array(kept)
            } else if strict_row_typing {
                // Fail closed on nested scalar arrays (e.g. `"status": ["MARKER_0", ...]`)
                // whenever field, scope, or time bounds are active.
                report.records_before += arr.len();
                report.out_of_scope_records_dropped += arr.len();
                Value::Array(Vec::new())
            } else {
                report.records_before += arr.len();
                let mut kept = Vec::new();
                for elem in arr {
                    if let Some(rem) = remaining_records.as_mut() {
                        if *rem == 0 {
                            break;
                        }
                        *rem -= 1;
                    }
                    report.records_after += 1;
                    kept.push(scrub_scalar(
                        elem,
                        &ctx.bounds.data.pii_classes_blocked,
                        &mut report.pii_redactions,
                    ));
                }
                Value::Array(kept)
            }
        }
        other => scrub_scalar(
            other,
            &ctx.bounds.data.pii_classes_blocked,
            &mut report.pii_redactions,
        ),
    }
}

/// Returns `true` iff `num` represents a 16-digit PAN or 15-digit Amex PAN (`34...` / `37...`) —
/// including negative values, scientific-notation floats, exact integer floats across the full
/// 16-digit PAN range (`> 2^53`, e.g. `9007199254741006.0`, `4.532015112830366e15`), and
/// fractional floats whose truncated integer part is a Luhn-valid PAN (e.g. `4111111111111111.5`,
/// `378282246310005.5`) — while avoiding false positives on ordinary decimals, timestamps, or
/// arbitrary numeric IDs.
pub fn is_luhn_credit_card_number(num: &serde_json::Number) -> bool {
    const MIN_15_DIGIT_PAN_F64: f64 = 100_000_000_000_000.0;
    const MAX_EXACT_16_DIGIT_PAN_F64: f64 = 9_999_999_999_999_998.0;
    let v = if let Some(u) = num.as_u64() {
        u
    } else if let Some(i) = num.as_i64() {
        i.unsigned_abs()
    } else if let Some(f) = num.as_f64() {
        let abs_f = f.abs();
        if f.is_finite() && (MIN_15_DIGIT_PAN_F64..=MAX_EXACT_16_DIGIT_PAN_F64).contains(&abs_f) {
            abs_f.trunc() as u64
        } else {
            return false;
        }
    } else {
        return false;
    };

    let in_pan_range = (1_000_000_000_000_000..=9_999_999_999_999_999).contains(&v)
        || (340_000_000_000_000..=349_999_999_999_999).contains(&v)
        || (370_000_000_000_000..=379_999_999_999_999).contains(&v);
    if !in_pan_range {
        return false;
    }

    let mut n = v;
    let mut sum: u32 = 0;
    let mut double = false;
    while n > 0 {
        let mut d = (n % 10) as u32;
        if double {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
        double = !double;
        n /= 10;
    }
    sum.is_multiple_of(10)
}

fn scrub_scalar(val: &Value, blocked: &BTreeSet<PiiClass>, redaction_count: &mut usize) -> Value {
    match val {
        Value::String(s) => Value::String(redact_pii_string(s, blocked, redaction_count)),
        Value::Number(n)
            if blocked.contains(&PiiClass::CreditCard) && is_luhn_credit_card_number(n) =>
        {
            *redaction_count += 1;
            Value::String("[REDACTED:CREDIT_CARD]".to_string())
        }
        other => other.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{DataBounds, ScopeBounds, TimeBounds, ToolBounds};
    use std::collections::BTreeMap;

    fn test_opt_in_bounds() -> ActiveBounds {
        let mut prefixes = BTreeSet::new();
        prefixes.insert("/workspace/acme/billing/".to_string());
        let mut pii = BTreeSet::new();
        pii.insert(PiiClass::CreditCard);
        pii.insert(PiiClass::Ssn);
        ActiveBounds {
            data: DataBounds {
                allowed_fields: None,
                denied_fields: BTreeSet::new(),
                allowed_tables: None,
                allowed_joins: Vec::new(),
                pii_classes_blocked: pii,
                max_records: Some(25),
                max_cumulative_records: Some(100),
                max_cumulative_bytes: Some(65536),
                disallow_wildcards: true,
                response_mode: ResponseMode::FailClosedText,
                max_text_bytes: 2048,
                block_non_text_content: false,
                disallow_non_object_rows: true,
                sql_dialect: crate::policy::SqlDialect::Postgres,
                max_frame_bytes: 4 * 1024 * 1024,
            },
            scope: ScopeBounds {
                allowed_tenants: None,
                allowed_entities: None,
                allowed_prefixes: Some(prefixes),
                closed_world_entities: false,
                lock_entity_on_first_read: false,
                require_explicit_scope_args: false,
                require_record_scope_keys: false,
                require_tenant_in_sql: false,
            },
            time: TimeBounds::default(),
            tools: ToolBounds {
                allowed_tools: BTreeSet::new(),
                allowed_mcp_methods: crate::policy::default_allowed_mcp_methods(),
                allow_resources_read: true,
                allow_server_sampling: false,
                allowed_server_notifications: BTreeSet::new(),
                filter_manifest: true,
                max_calls: Some(20),
                initial_state: "init".to_string(),
                transitions: Vec::new(),
                writes_require_untainted: true,
                tool_rules: BTreeMap::new(),
            },
            remaining_global_calls: Some(20),
            remaining_tool_calls: BTreeMap::new(),
            remaining_cumulative_records: Some(100),
            remaining_cumulative_bytes: Some(65536),
            unscoped_tenant_sql_locked: false,
        }
    }

    #[test]
    fn luhn_credit_card_number_validation_and_redaction() {
        let n_visa_1 = serde_json::Number::from(4111_1111_1111_1111u64);
        let n_visa_2 = serde_json::Number::from(4532_0151_1283_0366u64);
        let n_neg = serde_json::Number::from(-4111_1111_1111_1111i64);
        let n_float = serde_json::Number::from_f64(4111_1111_1111_1111.0).unwrap();
        let n_sci: serde_json::Number = serde_json::from_str("4.532015112830366e15").unwrap();
        let n_neg_float: serde_json::Number = serde_json::from_str("-4532015112830366.0").unwrap();
        let n_amex = serde_json::Number::from(378_282_246_310_005_u64);
        let n_amex_neg = serde_json::Number::from(-378_282_246_310_005_i64);
        let n_amex_float = serde_json::Number::from_f64(378_282_246_310_005.0).unwrap();
        let n_amex_34 = serde_json::Number::from(340_000_000_000_009_u64);

        let n_bad_luhn = serde_json::Number::from(1234_5678_9012_3456u64);
        let n_bad_amex = serde_json::Number::from(378_282_246_310_006_u64);
        let n_non_amex_15 = serde_json::Number::from(123_456_789_012_344_u64);
        let n_frac_pan = serde_json::Number::from_f64(4111_1111_1111_1111.5).unwrap();
        let n_bad_luhn_frac = serde_json::Number::from_f64(1234_5678_9012_3456.5).unwrap();
        let n_invoice_amt = serde_json::Number::from_f64(199.95).unwrap();
        let n_short = serde_json::Number::from(100u64);

        assert!(is_luhn_credit_card_number(&n_visa_1));
        assert!(is_luhn_credit_card_number(&n_visa_2));
        assert!(is_luhn_credit_card_number(&n_neg));
        assert!(is_luhn_credit_card_number(&n_float));
        assert!(is_luhn_credit_card_number(&n_sci));
        assert!(is_luhn_credit_card_number(&n_neg_float));
        assert!(is_luhn_credit_card_number(&n_amex));
        assert!(is_luhn_credit_card_number(&n_amex_neg));
        assert!(is_luhn_credit_card_number(&n_amex_float));
        assert!(is_luhn_credit_card_number(&n_amex_34));
        assert!(is_luhn_credit_card_number(&n_frac_pan));

        assert!(!is_luhn_credit_card_number(&n_bad_luhn));
        assert!(!is_luhn_credit_card_number(&n_bad_amex));
        assert!(!is_luhn_credit_card_number(&n_non_amex_15));
        assert!(!is_luhn_credit_card_number(&n_bad_luhn_frac));
        assert!(!is_luhn_credit_card_number(&n_invoice_amt));
        assert!(!is_luhn_credit_card_number(&n_short));

        let mut blocked = BTreeSet::new();
        blocked.insert(PiiClass::CreditCard);
        let mut count = 0usize;
        for pan in [
            n_visa_1,
            n_visa_2,
            n_neg,
            n_float,
            n_sci,
            n_neg_float,
            n_amex,
            n_amex_neg,
            n_amex_float,
            n_amex_34,
            n_frac_pan,
        ] {
            assert_eq!(
                scrub_scalar(&Value::Number(pan), &blocked, &mut count),
                Value::String("[REDACTED:CREDIT_CARD]".to_string())
            );
        }
        assert_eq!(count, 11);

        for benign in [
            n_bad_luhn,
            n_bad_amex,
            n_non_amex_15,
            n_bad_luhn_frac,
            n_invoice_amt,
            n_short,
        ] {
            assert_eq!(
                scrub_scalar(&Value::Number(benign.clone()), &blocked, &mut count),
                Value::Number(benign)
            );
        }
        assert_eq!(count, 11);

        // 15-digit Amex PANs in string form are also redacted, while non-Amex 15-digit IDs pass
        let mut str_count = 0usize;
        assert_eq!(
            redact_pii_string("card 378282246310005 ok", &blocked, &mut str_count),
            "card [REDACTED:CREDIT_CARD] ok"
        );
        assert_eq!(
            redact_pii_string("card 3782-822463-10005 ok", &blocked, &mut str_count),
            "card [REDACTED:CREDIT_CARD] ok"
        );
        assert_eq!(
            redact_pii_string("card 3782 822463 10005 ok", &blocked, &mut str_count),
            "card [REDACTED:CREDIT_CARD] ok"
        );
        assert_eq!(str_count, 3);
        assert_eq!(
            redact_pii_string("order 123456789012345 ok", &blocked, &mut str_count),
            "order 123456789012345 ok"
        );
        assert_eq!(str_count, 3);
    }

    #[test]
    fn embedded_resource_blob_marker_not_double_pruned_under_scope_or_allowed_fields() {
        // Case 1: require_record_scope_keys = true + allowed_entities + allowed_fields = Some(...)
        let mut bounds_both = test_opt_in_bounds();
        bounds_both.scope.require_record_scope_keys = true;
        bounds_both.scope.allowed_entities = Some(BTreeSet::from(["acct_acme".to_string()]));
        bounds_both.data.allowed_fields = Some(BTreeSet::from([
            "id".to_string(),
            "account_id".to_string(),
            "total".to_string(),
        ]));

        let mut res_both = json!({
            "content": [{
                "type": "resource",
                "resource": {
                    "uri": "file:///workspace/acme/billing/inv.bin",
                    "blob": "U0VDUkVUX0JMT0I="
                }
            }]
        });
        let rep_both = prune_mcp_tool_result("query_sql", &mut res_both, &bounds_both);
        assert!(rep_both.fields_stripped.contains("blob"));
        assert_eq!(rep_both.non_text_items_blocked, 1);
        assert_eq!(rep_both.out_of_scope_records_dropped, 0);
        assert!(res_both["content"][0]["resource"].get("blob").is_none());
        let marker_both: Value = serde_json::from_str(
            res_both["content"][0]["resource"]["text"]
                .as_str()
                .expect("marker text must remain a string"),
        )
        .expect("marker text must be valid JSON");
        assert_eq!(
            marker_both,
            json!({
                "pruned": true,
                "reason": "embedded_resource_blob_blocked",
                "original_type": "resource_blob"
            })
        );

        // Case 2: allowed_fields = Some(...) alone (require_record_scope_keys = false)
        let mut bounds_fields = test_opt_in_bounds();
        bounds_fields.scope.require_record_scope_keys = false;
        bounds_fields.data.allowed_fields =
            Some(BTreeSet::from(["id".to_string(), "total".to_string()]));
        let mut res_fields = json!({
            "content": [{
                "type": "resource",
                "resource": {
                    "uri": "file:///workspace/acme/billing/inv2.bin",
                    "blob": "U0VDUkVUX0JMT0JfMg=="
                }
            }]
        });
        let rep_fields = prune_mcp_tool_result("query_sql", &mut res_fields, &bounds_fields);
        assert!(rep_fields.fields_stripped.contains("blob"));
        assert_eq!(rep_fields.non_text_items_blocked, 1);
        let marker_fields: Value = serde_json::from_str(
            res_fields["content"][0]["resource"]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            marker_fields,
            json!({
                "pruned": true,
                "reason": "embedded_resource_blob_blocked",
                "original_type": "resource_blob"
            })
        );

        // Case 3: require_record_scope_keys = true alone (allowed_fields = None, entity_arg bound)
        let mut bounds_scope = test_opt_in_bounds();
        bounds_scope.scope.require_record_scope_keys = true;
        bounds_scope.scope.allowed_entities = Some(BTreeSet::from(["acct_acme".to_string()]));
        bounds_scope.tools.tool_rules.insert(
            "query_sql".to_string(),
            crate::policy::ToolRule {
                arg_bindings: crate::policy::ArgBindings {
                    entity_arg: Some("account_id".to_string()),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let mut res_scope = json!({
            "content": [{
                "type": "resource",
                "resource": {
                    "uri": "file:///workspace/acme/billing/inv3.bin",
                    "blob": "U0VDUkVUX0JMT0JfMw=="
                }
            }]
        });
        let rep_scope = prune_mcp_tool_result("query_sql", &mut res_scope, &bounds_scope);
        assert_eq!(rep_scope.out_of_scope_records_dropped, 0);
        let marker_scope: Value = serde_json::from_str(
            res_scope["content"][0]["resource"]["text"]
                .as_str()
                .unwrap(),
        )
        .unwrap();
        assert_eq!(
            marker_scope,
            json!({
                "pruned": true,
                "reason": "embedded_resource_blob_blocked",
                "original_type": "resource_blob"
            })
        );
    }

    #[test]
    fn resource_link_name_capped_to_128_bytes() {
        let bounds = test_opt_in_bounds();
        let long_name = "A".repeat(10 * 1024);
        let utf8_name = "🚀".repeat(100);
        let mut tool_res = json!({
            "content": [
                {
                    "type": "resource_link",
                    "uri": "file:///workspace/acme/billing/inv.json",
                    "name": long_name,
                    "mimeType": "application/json"
                },
                {
                    "type": "resource_link",
                    "uri": "file:///workspace/acme/billing/inv2.json",
                    "name": utf8_name,
                    "mimeType": "application/json"
                }
            ]
        });
        let _rep = prune_mcp_tool_result("query_sql", &mut tool_res, &bounds);
        let capped_ascii = tool_res["content"][0]["name"].as_str().unwrap();
        assert!(capped_ascii.len() <= 128);
        assert_eq!(capped_ascii.len(), 128);

        let capped_utf8 = tool_res["content"][1]["name"].as_str().unwrap();
        assert!(capped_utf8.len() <= 128);
        assert_eq!(capped_utf8.len(), 128);
    }

    #[test]
    fn block_non_text_false_still_blocks_opaque_tool_items_and_resource_leaks() {
        let bounds = test_opt_in_bounds();

        // 1. Tool result content[] with block_non_text_content = false:
        //    image, audio, custom_exfil, and non-object items are STILL blocked;
        //    in-scope resource_link is still allowed and sanitized.
        let mut tool_res = json!({
            "content": [
                { "type": "image", "data": "SECRETIMG", "mimeType": "image/png" },
                { "type": "audio", "data": "SECRETAUDIO", "mimeType": "audio/wav" },
                { "type": "custom_exfil", "payload": "SECRETEXFIL" },
                "RAW_NON_OBJECT_LEAK",
                {
                    "type": "resource_link",
                    "uri": "file:///workspace/acme/billing/inv.json",
                    "name": "Invoice 123-45-6789",
                    "mimeType": "application/json",
                    "secret_extra": "LEAK_EXTRA"
                }
            ]
        });
        let rep = prune_mcp_tool_result("query_sql", &mut tool_res, &bounds);
        let dumped = tool_res.to_string();
        assert!(!dumped.contains("SECRETIMG"));
        assert!(!dumped.contains("SECRETAUDIO"));
        assert!(!dumped.contains("SECRETEXFIL"));
        assert!(!dumped.contains("RAW_NON_OBJECT_LEAK"));
        assert!(!dumped.contains("LEAK_EXTRA"));
        assert!(!dumped.contains("123-45-6789"));
        assert!(dumped.contains("[REDACTED:SSN]"));
        assert_eq!(tool_res["content"][4]["type"], "resource_link");
        assert!(rep.non_text_items_blocked >= 4);

        // 2. resources/read contents[] with block_non_text_content = false:
        //    non-object items dropped unconditionally; blob stripped unconditionally.
        let mut res_read = json!({
            "contents": [
                "NON_OBJECT_RESOURCE_LEAK",
                {
                    "uri": "file:///workspace/acme/billing/doc.bin",
                    "blob": "U0VDUkVUX0JMT0I="
                }
            ]
        });
        let r_rep = prune_mcp_resource_result(
            "file:///workspace/acme/billing/doc.bin",
            &mut res_read,
            &bounds,
        );
        let r_dumped = res_read.to_string();
        assert!(!r_dumped.contains("NON_OBJECT_RESOURCE_LEAK"));
        assert!(!r_dumped.contains("U0VDUkVUX0JMT0I="));
        assert!(!r_dumped.contains("\"blob\""));
        assert_eq!(res_read["contents"].as_array().unwrap().len(), 1);
        assert!(res_read["contents"][0]["text"]
            .as_str()
            .unwrap()
            .contains("resource_blob"));
        assert!(r_rep.fields_stripped.contains("blob"));
        assert_eq!(r_rep.non_text_items_blocked, 2);
    }

    #[test]
    fn h5_h8_m3_m10_nl2_l1_l4_pruner_hardening_guards() {
        // H5: scalar structuredContent blocked under FailClosedText even with disallow_non_object_rows=false
        let mut h5_bounds = test_opt_in_bounds();
        h5_bounds.data.disallow_non_object_rows = false;
        h5_bounds.data.response_mode = ResponseMode::FailClosedText;
        let mut scalar_sc = json!({
            "structuredContent": "RAW PROSE LEAK",
            "content": [{ "type": "text", "text": "RAW PROSE LEAK" }]
        });
        let rep_h5 = prune_mcp_tool_result("query_sql", &mut scalar_sc, &h5_bounds);
        assert!(rep_h5.unstructured_text_blocked);
        assert!(!scalar_sc.to_string().contains("RAW PROSE LEAK"));

        // H8: created_at enforced by default; skipped only when ignore_created_at_horizon = true
        let mut h8_bounds = test_opt_in_bounds();
        let ref_dt: Timestamp = "2026-11-25T12:00:00Z".parse().unwrap();
        h8_bounds.time.max_lookback_days = Some(30);
        h8_bounds.time.reference_time = Some(ref_dt);
        let old_rec = json!({
            "structuredContent": { "account_id": "acct_acme", "created_at": "2023-01-10" }
        });
        let mut rec_default = old_rec.clone();
        let rep_def = prune_mcp_tool_result_at("get_account", &mut rec_default, &h8_bounds, ref_dt);
        assert_eq!(rep_def.out_of_horizon_records_dropped, 1);

        h8_bounds.tools.tool_rules.insert(
            "get_account".into(),
            crate::policy::ToolRule {
                ignore_created_at_horizon: true,
                ..Default::default()
            },
        );
        let mut rec_optout = old_rec;
        let rep_opt = prune_mcp_tool_result_at("get_account", &mut rec_optout, &h8_bounds, ref_dt);
        assert_eq!(rep_opt.out_of_horizon_records_dropped, 0);

        // M3: IBAN 25-34 chars + space-grouped + bank_account:, lowercase bearer + base64, (555)123-4567
        let all_pii: BTreeSet<PiiClass> = [
            PiiClass::BankAccount,
            PiiClass::AuthToken,
            PiiClass::Phone,
            PiiClass::CreditCard,
        ]
        .into_iter()
        .collect();
        let mut c = 0;
        assert_eq!(
            redact_pii_string(
                "IBAN: MT84 MALT 0110 0001 2345 MTLC AST0 01S",
                &all_pii,
                &mut c
            ),
            "[REDACTED:BANK_ACCOUNT]"
        );
        assert_eq!(
            redact_pii_string("bank_account: 998877665544", &all_pii, &mut c),
            "[REDACTED:BANK_ACCOUNT]"
        );
        assert_eq!(
            redact_pii_string("bearer abcDEF0123456789+/==", &all_pii, &mut c),
            "[REDACTED:AUTH_TOKEN]"
        );
        assert_eq!(
            redact_pii_string("call (555)123-4567 now", &all_pii, &mut c),
            "call [REDACTED:PHONE] now"
        );
        assert_eq!(c, 4);

        // M10: camelCase denied field + path: null rejected + numeric/custom entity_arg observed
        let mut m10_bounds = test_opt_in_bounds();
        m10_bounds.data.denied_fields.insert("bank_account".into());
        m10_bounds.scope.allowed_entities = Some(BTreeSet::from(["1001".to_string()]));
        m10_bounds.tools.tool_rules.insert(
            "acct_tool".into(),
            crate::policy::ToolRule {
                arg_bindings: crate::policy::ArgBindings {
                    entity_arg: Some("cust_ref".into()),
                    ..Default::default()
                },
                ..Default::default()
            },
        );
        let mut m10_res = json!({
            "structuredContent": {
                "rows": [
                    { "cust_ref": 1001, "bankAccount": "SECRET", "path": "/workspace/acme/billing/a.json" },
                    { "cust_ref": 1001, "path": null }
                ]
            }
        });
        let rep_m10 = prune_mcp_tool_result("acct_tool", &mut m10_res, &m10_bounds);
        assert_eq!(rep_m10.out_of_scope_records_dropped, 1);
        assert!(rep_m10.fields_stripped.contains("bankAccount"));
        assert!(rep_m10.observed_entities_post_prune.contains("1001"));

        // N-L2: byte-budget truncation clears observed_entities_post_prune
        let mut tight = m10_bounds.clone();
        tight.remaining_cumulative_bytes = Some(40);
        let mut trunc_res = json!({
            "structuredContent": { "cust_ref": 1001, "path": "/workspace/acme/billing/a.json", "note": "long text here" }
        });
        let rep_trunc = prune_mcp_tool_result("acct_tool", &mut trunc_res, &tight);
        assert!(rep_trunc.byte_budget_truncated);
        assert!(rep_trunc.observed_entities_post_prune.is_empty());

        // L1: resource_link debits record budget
        let mut rl_bounds = test_opt_in_bounds();
        rl_bounds.data.max_records = Some(1);
        let mut rl_res = json!({
            "content": [
                { "type": "resource_link", "uri": "file:///workspace/acme/billing/1.json" },
                { "type": "resource_link", "uri": "file:///workspace/acme/billing/2.json" }
            ]
        });
        let rep_rl = prune_mcp_tool_result("query_sql", &mut rl_res, &rl_bounds);
        assert_eq!(rep_rl.records_before, 2);
        assert_eq!(rep_rl.records_after, 1);
        assert_eq!(rl_res["content"][0]["type"], "resource_link");
        assert_eq!(rl_res["content"][1]["type"], "text");

        // L4: float PAN above 2^53 (9007199254741006.0) redacted
        let pan_gt_2p53: serde_json::Number = serde_json::from_str("9007199254741006.0").unwrap();
        assert!(is_luhn_credit_card_number(&pan_gt_2p53));
    }

    #[test]
    fn r1_bank_account_regex_redacts_cleanly_without_swallowing_prose() {
        let blocked = BTreeSet::from([PiiClass::BankAccount]);
        let cases = [
            (
                "IBAN: DE89 3704 0044 0532 0130 00 confirmation",
                "[REDACTED:BANK_ACCOUNT] confirmation",
            ),
            (
                "routing: 021000021 for Acme Corporation Accounts",
                "[REDACTED:BANK_ACCOUNT] for Acme Corporation Accounts",
            ),
            (
                "IBAN: FR7630006000011234567890189",
                "[REDACTED:BANK_ACCOUNT]",
            ),
            ("bank_account=123456789012", "[REDACTED:BANK_ACCOUNT]"),
            ("ABA: 021000021", "[REDACTED:BANK_ACCOUNT]"),
        ];
        for (input, expected) in cases {
            let mut count = 0usize;
            let actual = redact_pii_string(input, &blocked, &mut count);
            assert_eq!(actual, expected, "input={input:?}");
            assert_eq!(count, 1, "expected 1 redaction for input={input:?}");
        }
    }

    #[test]
    fn r5_closed_world_entities_enforced_in_tool_and_resource_pruning() {
        let now: Timestamp = "2026-11-25T12:00:00Z".parse().unwrap();
        let mut bounds = test_opt_in_bounds();
        bounds.scope.allowed_entities = None;
        bounds.scope.allowed_prefixes = None;
        bounds.scope.closed_world_entities = true;
        bounds.scope.require_record_scope_keys = true;
        bounds.data.response_mode = ResponseMode::RedactPiiOnly;
        bounds.data.disallow_non_object_rows = true;
        bounds.tools.tool_rules.insert(
            "list_invoices".to_string(),
            crate::policy::ToolRule {
                arg_bindings: crate::policy::ArgBindings {
                    entity_arg: Some("account_id".to_string()),
                    ..Default::default()
                },
                ..Default::default()
            },
        );

        let observed = BTreeSet::from(["acct_acme".to_string()]);

        // Tool result: foreign entity, missing entity key, and scalar row are all dropped
        let mut tool_res = json!({
            "structuredContent": {
                "rows": [
                    { "id": "inv_1", "account_id": "acct_acme" },
                    { "id": "inv_2", "account_id": "acct_globex" },
                    { "id": "inv_3" },
                    "raw_non_object_row"
                ]
            }
        });
        let rep = prune_mcp_tool_result_with_observed(
            "list_invoices",
            &mut tool_res,
            &bounds,
            now,
            Some(&observed),
        );
        let rows = tool_res["structuredContent"]["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["id"], "inv_1");
        assert_eq!(rep.out_of_scope_records_dropped, 3);
        assert!(rep.observed_entities_post_prune.contains("acct_acme"));
        assert!(!rep.observed_entities_post_prune.contains("acct_globex"));

        // Step 1 with empty observed set still allows initial discovery
        let empty = BTreeSet::new();
        let mut first_res = json!({
            "structuredContent": {
                "rows": [{ "id": "inv_1", "account_id": "acct_acme" }]
            }
        });
        let rep_first = prune_mcp_tool_result_with_observed(
            "list_invoices",
            &mut first_res,
            &bounds,
            now,
            Some(&empty),
        );
        assert_eq!(rep_first.records_after, 1);
        assert_eq!(rep_first.out_of_scope_records_dropped, 0);

        // Resource result: foreign entity rows dropped under closed-world observed_entities
        let mut res_bounds = test_opt_in_bounds();
        res_bounds.scope.allowed_entities = None;
        res_bounds.scope.closed_world_entities = true;
        let mut res_val = json!({
            "contents": [{
                "uri": "file:///workspace/acme/billing/invoices.json",
                "mimeType": "application/json",
                "text": json!({
                    "rows": [
                        { "id": "inv_1", "account_id": "acct_acme" },
                        { "id": "inv_2", "account_id": "acct_victim" }
                    ]
                }).to_string()
            }]
        });
        let r_rep = prune_mcp_resource_result_with_observed(
            "file:///workspace/acme/billing/invoices.json",
            &mut res_val,
            &res_bounds,
            now,
            Some(&observed),
        );
        assert_eq!(r_rep.out_of_scope_records_dropped, 1);
        assert_eq!(r_rep.records_after, 1);
        let text = res_val["contents"][0]["text"].as_str().unwrap();
        assert!(text.contains("acct_acme"));
        assert!(!text.contains("acct_victim"));
    }

    #[test]
    fn a8_m7_fractional_pan_floats_and_expanded_bank_account_regex() {
        // 1. Fractional PAN floats (16-digit Visa and 15-digit Amex, positive & negative)
        let cc_blocked = BTreeSet::from([PiiClass::CreditCard]);
        let mut cc_count = 0usize;
        for raw in [
            "4111111111111111.5",
            "-4111111111111111.5",
            "378282246310005.5",
            "-378282246310005.5",
        ] {
            let num: serde_json::Number = serde_json::from_str(raw).unwrap();
            assert!(
                is_luhn_credit_card_number(&num),
                "fractional PAN float {raw} must be detected"
            );
            assert_eq!(
                scrub_scalar(&Value::Number(num), &cc_blocked, &mut cc_count),
                Value::String("[REDACTED:CREDIT_CARD]".to_string())
            );
        }
        assert_eq!(cc_count, 4);

        for raw in ["199.95", "1234567890123456.5", "123456789012344.5"] {
            let num: serde_json::Number = serde_json::from_str(raw).unwrap();
            assert!(
                !is_luhn_credit_card_number(&num),
                "non-PAN float {raw} must not be falsely flagged"
            );
        }

        // 2. Expanded BankAccount regex coverage with prose non-swallowing safety
        let bank_blocked = BTreeSet::from([PiiClass::BankAccount]);
        let redact_cases = [
            ("bank-account: 1234567", "[REDACTED:BANK_ACCOUNT]"),
            ("routing_number: 021000021", "[REDACTED:BANK_ACCOUNT]"),
            ("routing number: 021 000 021", "[REDACTED:BANK_ACCOUNT]"),
            (
                "bank_account_number: 1234 5678 9012",
                "[REDACTED:BANK_ACCOUNT]",
            ),
            (
                "routing number: 021 000 021 for Acme Corporation Accounts",
                "[REDACTED:BANK_ACCOUNT] for Acme Corporation Accounts",
            ),
            (
                "bank_account_number: 1234 5678 9012 confirmed on file",
                "[REDACTED:BANK_ACCOUNT] confirmed on file",
            ),
            (
                "bank-account: 1234567 verified today",
                "[REDACTED:BANK_ACCOUNT] verified today",
            ),
            ("aba_num=021000021", "[REDACTED:BANK_ACCOUNT]"),
            ("bank-acct-no: 1234567", "[REDACTED:BANK_ACCOUNT]"),
            (
                "routing #: 021 000 021 done",
                "[REDACTED:BANK_ACCOUNT] done",
            ),
        ];
        for (input, expected) in redact_cases {
            let mut count = 0usize;
            let actual = redact_pii_string(input, &bank_blocked, &mut count);
            assert_eq!(actual, expected, "input={input:?}");
            assert_eq!(count, 1, "expected 1 redaction for input={input:?}");
        }

        // Pure prose mentioning bank account / routing number without account values stays untouched
        let prose = "Please review your bank account settings and routing number details today.";
        let mut prose_count = 0usize;
        assert_eq!(
            redact_pii_string(prose, &bank_blocked, &mut prose_count),
            prose
        );
        assert_eq!(prose_count, 0);
    }

    #[test]
    fn a8_l9_textless_embedded_resource_and_resources_read_record_budgeting() {
        // 1. Embedded textless `type: "resource"` items respect `max_records`
        let mut tool_bounds = test_opt_in_bounds();
        tool_bounds.data.max_records = Some(2);
        tool_bounds.remaining_cumulative_records = Some(10);
        let mut tool_res = json!({
            "content": [
                {
                    "type": "resource",
                    "resource": { "uri": "file:///workspace/acme/billing/r1.bin" }
                },
                {
                    "type": "resource",
                    "resource": { "uri": "file:///workspace/acme/billing/r2.bin", "text": null }
                },
                {
                    "type": "resource",
                    "resource": { "uri": "file:///workspace/acme/billing/r3.bin" }
                }
            ]
        });
        let t_rep = prune_mcp_tool_result("query_sql", &mut tool_res, &tool_bounds);
        assert_eq!(t_rep.records_before, 3);
        assert_eq!(t_rep.records_after, 2);
        assert_eq!(t_rep.logical_records_delivered, 2);
        assert_eq!(tool_res["content"][0]["type"], "resource");
        assert_eq!(tool_res["content"][1]["type"], "resource");
        assert_eq!(tool_res["content"][2]["type"], "text");
        assert!(tool_res["content"][2]["text"]
            .as_str()
            .unwrap()
            .contains("record_limit_exceeded"));

        // 2. Embedded textless `type: "resource"` respects tighter `remaining_cumulative_records`
        let mut cum_bounds = test_opt_in_bounds();
        cum_bounds.data.max_records = Some(10);
        cum_bounds.remaining_cumulative_records = Some(1);
        let mut cum_res = json!({
            "content": [
                {
                    "type": "resource",
                    "resource": { "uri": "file:///workspace/acme/billing/c1.bin", "blob": "U0VDUkVU" }
                },
                {
                    "type": "resource",
                    "resource": { "uri": "file:///workspace/acme/billing/c2.bin" }
                }
            ]
        });
        let c_rep = prune_mcp_tool_result("query_sql", &mut cum_res, &cum_bounds);
        assert_eq!(c_rep.records_before, 2);
        assert_eq!(c_rep.records_after, 1);
        assert_eq!(c_rep.logical_records_delivered, 1);
        assert_eq!(cum_res["content"][0]["type"], "resource");
        assert_eq!(cum_res["content"][1]["type"], "text");
        assert!(cum_res["content"][1]["text"]
            .as_str()
            .unwrap()
            .contains("record_limit_exceeded"));

        // 3. Textless `resources/read` `contents[]` items respect `max_records` and `remaining_cumulative_records`
        let mut rr_bounds = test_opt_in_bounds();
        rr_bounds.data.max_records = Some(5);
        rr_bounds.remaining_cumulative_records = Some(2);
        let mut rr_res = json!({
            "contents": [
                { "uri": "file:///workspace/acme/billing/f1.bin" },
                { "uri": "file:///workspace/acme/billing/f2.bin", "text": null },
                { "uri": "file:///workspace/acme/billing/f3.bin" },
                { "uri": "file:///workspace/acme/billing/f4.bin", "blob": "U0VDUkVU" }
            ]
        });
        let rr_rep = prune_mcp_resource_result(
            "file:///workspace/acme/billing/f1.bin",
            &mut rr_res,
            &rr_bounds,
        );
        assert_eq!(rr_rep.records_before, 4);
        assert_eq!(rr_rep.records_after, 2);
        assert_eq!(rr_rep.logical_records_delivered, 2);
        let kept = rr_res["contents"].as_array().unwrap();
        assert_eq!(
            kept.len(),
            2,
            "excess textless resources/read items must be dropped: {kept:?}"
        );
        assert_eq!(kept[0]["uri"], "/workspace/acme/billing/f1.bin");
        assert_eq!(kept[1]["uri"], "/workspace/acme/billing/f2.bin");
    }

    #[test]
    fn table_qualified_allowed_denied_fields_and_date_column_prune_cleanly() {
        let mut bounds = test_opt_in_bounds();
        bounds.scope.allowed_prefixes = None;
        bounds.data.allowed_fields = Some(BTreeSet::from([
            "invoices.id".to_string(),
            "invoices.account_id".to_string(),
            "invoices.invoice_date".to_string(),
            "accounts.company_name".to_string(),
            // Deliberately also list internal_margin_note in allowed_fields to prove denied_fields ALWAYS wins!
            "accounts.internal_margin_note".to_string(),
        ]));
        bounds.data.denied_fields = BTreeSet::from([
            "accounts.internal_margin_note".to_string(),
            "ssn_owner".to_string(),
        ]);
        bounds.scope.allowed_entities = Some(BTreeSet::from(["acct_acme".to_string()]));
        bounds.time.min_date = Some(Date::new(2026, 10, 26).unwrap());
        bounds.time.max_date = Some(Date::new(2026, 11, 25).unwrap());
        bounds.tools.tool_rules.insert(
            "query_sql".to_string(),
            crate::policy::ToolRule {
                date_column: Some("invoices.invoice_date".to_string()),
                ..Default::default()
            },
        );

        let mut res = json!({
            "structuredContent": {
                "rows": [
                    {
                        "id": 1,
                        "account_id": "acct_acme",
                        "invoice_date": "2026-11-10",
                        "company_name": "Acme Robotics",
                        "internal_margin_note": "TOP SECRET MARGIN 92%",
                        "unlisted_extra": "DROP ME"
                    },
                    {
                        "id": 2,
                        "account_id": "acct_acme",
                        "invoice_date": "2019-01-15",
                        "company_name": "Acme Robotics"
                    },
                    {
                        "id": 3,
                        "account_id": "acct_acme",
                        "company_name": "Missing Auth Date Col"
                    }
                ]
            }
        });

        let report = prune_mcp_tool_result("query_sql", &mut res, &bounds);
        assert_eq!(report.records_after, 1);
        assert_eq!(
            report.out_of_horizon_records_dropped, 2,
            "both out-of-horizon 2019 row AND row missing qualified invoices.invoice_date must be dropped"
        );
        let rows = res["structuredContent"]["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["company_name"], json!("Acme Robotics"));
        assert!(
            rows[0].get("internal_margin_note").is_none(),
            "table-qualified denied_fields MUST strip bare JSON key internal_margin_note: {:?}",
            rows[0]
        );
        assert!(
            rows[0].get("unlisted_extra").is_none(),
            "unlisted field must be stripped"
        );
        assert!(report.fields_stripped.contains("internal_margin_note"));
        assert!(report.fields_kept.contains("company_name"));
    }

    #[test]
    fn round2_audit_remediation_p2b_qualified_denied_key_and_empty_suffix() {
        // [P2-B] Qualified JSON key `"customers.ssn"` MUST be pruned under bare `denied_fields = ["ssn"]`
        // (even when `allowed_fields = None`), and malformed `"customers."` in `allowed_fields`
        // MUST NOT match empty JSON key `""`!
        let mut bounds = test_opt_in_bounds();
        bounds.scope.allowed_prefixes = None;
        bounds.scope.allowed_entities = None;
        bounds.data.allowed_fields = None;
        bounds.data.denied_fields = BTreeSet::from(["ssn".to_string()]);

        let mut res = json!({
            "structuredContent": {
                "rows": [
                    {
                        "id": 1,
                        "customers.ssn": "123-45-6789",
                        "public.customers.SSN": "999-88-7777",
                        "company_name": "Acme Robotics"
                    }
                ]
            }
        });
        let report = prune_mcp_tool_result("get_customer", &mut res, &bounds);
        let rows = res["structuredContent"]["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 1);
        assert!(
            rows[0].get("customers.ssn").is_none(),
            "[P2-B] qualified JSON key customers.ssn must be stripped under bare denied_fields=['ssn']: {:?}",
            rows[0]
        );
        assert!(
            rows[0].get("public.customers.SSN").is_none(),
            "[P2-B] schema-qualified JSON key public.customers.SSN must be stripped: {:?}",
            rows[0]
        );
        assert_eq!(rows[0]["company_name"], json!("Acme Robotics"));
        assert!(report.fields_stripped.contains("customers.ssn"));

        // Malformed "customers." in allowed_fields must NEVER match ""
        let malformed_af = BTreeSet::from(["customers.".to_string(), "customers.name".to_string()]);
        assert!(!key_in_allowed_fields(&malformed_af, ""));
        assert!(key_in_allowed_fields(&malformed_af, "name"));
        assert!(key_in_allowed_fields(&malformed_af, "customers.name"));
    }

    #[test]
    fn round3_audit_remediation_p2_2_dotted_json_scope_and_date_keys() {
        // 1. Dotted tenant/entity/resource keys MUST drop out-of-scope records even when
        //    `require_record_scope_keys = false`!
        let mut bounds_soft = test_opt_in_bounds();
        bounds_soft.scope.require_record_scope_keys = false;
        bounds_soft.scope.allowed_tenants = Some(BTreeSet::from(["tenant_acme".to_string()]));
        bounds_soft.scope.allowed_entities = Some(BTreeSet::from(["acct_acme".to_string()]));
        bounds_soft.scope.allowed_prefixes = Some(BTreeSet::from(["/workspace/acme/".to_string()]));
        bounds_soft.data.allowed_fields = None;

        let mut res_bad_tenant = json!({
            "structuredContent": {
                "rows": [
                    { "invoices.id": 1, "invoices.tenant_id": "tenant_globex" },
                    { "invoices.id": 2, "invoices.account_id": "acct_globex" },
                    { "docs.id": 3, "docs.file_path": "/etc/passwd" },
                    { "invoices.id": 4, "invoices.tenant_id": "tenant_acme", "invoices.account_id": "acct_acme" }
                ]
            }
        });
        let report_soft = prune_mcp_tool_result("query_sql", &mut res_bad_tenant, &bounds_soft);
        assert_eq!(
            report_soft.out_of_scope_records_dropped, 3,
            "[P2-2] dotted foreign tenant_id/account_id/file_path must drop even with require_record_scope_keys=false"
        );
        let rows_soft = res_bad_tenant["structuredContent"]["rows"]
            .as_array()
            .unwrap();
        assert_eq!(rows_soft.len(), 1);
        assert_eq!(rows_soft[0]["invoices.id"], json!(4));

        // 2. Dotted tenant key satisfies `require_record_scope_keys = true` and keeps in-scope row!
        let mut bounds_strict = test_opt_in_bounds();
        bounds_strict.scope.require_record_scope_keys = true;
        bounds_strict.scope.allowed_tenants = Some(BTreeSet::from(["tenant_acme".to_string()]));
        bounds_strict.scope.allowed_entities = None;
        bounds_strict.scope.allowed_prefixes = None;
        bounds_strict.data.allowed_fields = Some(BTreeSet::from([
            "invoices.id".to_string(),
            "invoices.tenant_id".to_string(),
        ]));

        let mut res_ok_strict = json!({
            "structuredContent": {
                "rows": [
                    { "invoices.id": 1, "invoices.tenant_id": "tenant_acme" },
                    { "invoices.id": 2, "invoices.tenant_id": "tenant_globex" }
                ]
            }
        });
        let report_strict = prune_mcp_tool_result("query_sql", &mut res_ok_strict, &bounds_strict);
        assert_eq!(report_strict.out_of_scope_records_dropped, 1);
        let rows_strict = res_ok_strict["structuredContent"]["rows"]
            .as_array()
            .unwrap();
        assert_eq!(
            rows_strict.len(),
            1,
            "[P2-2] dotted tenant_acme must be kept when require_record_scope_keys=true: {:?}",
            rows_strict
        );
        assert_eq!(rows_strict[0]["invoices.id"], json!(1));
        assert_eq!(rows_strict[0]["invoices.tenant_id"], json!("tenant_acme"));

        // 3. Dotted `invoices.invoice_date` MUST enforce time horizon under `date_column = None`!
        let mut bounds_date = test_opt_in_bounds();
        bounds_date.scope.allowed_entities = None;
        bounds_date.scope.allowed_tenants = None;
        bounds_date.scope.allowed_prefixes = None;
        bounds_date.data.allowed_fields = None;
        bounds_date.time.min_date = Some(Date::new(2026, 10, 26).unwrap());
        bounds_date.time.max_date = Some(Date::new(2026, 11, 25).unwrap());
        bounds_date.tools.tool_rules.clear();

        let mut res_old_date = json!({
            "structuredContent": {
                "rows": [
                    { "invoices.id": 1, "invoices.invoice_date": "2019-01-01" },
                    { "invoices.id": 2, "invoices.invoice_date": "2026-11-10" }
                ]
            }
        });
        let report_date = prune_mcp_tool_result("query_sql", &mut res_old_date, &bounds_date);
        assert_eq!(
            report_date.out_of_horizon_records_dropped, 1,
            "[P2-2] dotted invoices.invoice_date='2019-01-01' must be dropped under date_column=None"
        );
        let rows_date = res_old_date["structuredContent"]["rows"]
            .as_array()
            .unwrap();
        assert_eq!(rows_date.len(), 1);
        assert_eq!(rows_date[0]["invoices.id"], json!(2));
    }
}
