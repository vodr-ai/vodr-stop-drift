#[cfg(unix)]
use super::stdio::{unix_o_nofollow, unix_o_nonblock};
use super::{
    LiveStepUpRequest, ProxyConfig, ProxyError, StepUpAlertEvent, StepUpAppliedReceipt,
    LIVE_STEP_UP_CLAIMED, LIVE_STEP_UP_PENDING, MAX_STEP_UP_FILE_BYTES,
};
use crate::enforce::{
    bound_error_snippet, evaluate_tool_call, sanitize_violations, DriftViolation, EvaluationContext,
};
use crate::lease::{
    ActiveBounds, AttenuationDelta, KeyMode, LeaseChain, LeaseError, StepUpApproval,
};
use crate::policy::{
    check_normalized_resource_prefix, DriftAxis, PiiClass, PolicySpec, MIN_WIRE_FRAME_BYTES,
};
use crate::prune::{
    is_luhn_credit_card_number, prune_mcp_resource_result_with_observed,
    prune_mcp_tool_result_with_observed, redact_pii_string, truncate_utf8_bytes,
};
use crate::state::{
    ComplianceReceipt, EventDecision, PendingLedgerEvent, StateError, TrajectoryLedger,
    WireReplyMeta,
};
use crate::telemetry::TelemetrySink;
use crate::transport::JsonRpcTransport;
use ed25519_dalek::SigningKey;
use jiff::Timestamp;
use rand::rngs::OsRng;
use rand::RngCore;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Read};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TryRecvError};
use std::sync::Arc;
use uuid::Uuid;

fn redacted_upstream_error(id_val: &Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id_val,
        "error": {
            "code": -32000,
            "message": "Upstream error redacted by lease-proxy"
        }
    })
}

fn redacted_upstream_error_fitting(id_val: &Value, rem_bytes: Option<usize>) -> Value {
    let std_err = redacted_upstream_error(id_val);
    if let Some(rem) = rem_bytes {
        if measure_wire_frame(&std_err).0 > rem {
            return json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": {
                    "code": -32000,
                    "message": "Redacted"
                }
            });
        }
    }
    std_err
}

fn redacted_upstream_tool_error_fitting(id_val: &Value, rem_bytes: Option<usize>) -> Value {
    let std_err = json!({
        "jsonrpc": "2.0",
        "id": id_val,
        "result": {
            "isError": true,
            "content": [{
                "type": "text",
                "text": "Upstream tool error redacted by lease-proxy"
            }]
        }
    });
    let Some(rem) = rem_bytes else {
        return std_err;
    };
    if measure_wire_frame(&std_err).0 <= rem {
        return std_err;
    }
    let compact = json!({
        "jsonrpc": "2.0",
        "id": id_val,
        "result": {
            "isError": true,
            "content": [{
                "type": "text",
                "text": "Redacted"
            }]
        }
    });
    if measure_wire_frame(&compact).0 <= rem {
        return compact;
    }
    json!({
        "jsonrpc": "2.0",
        "id": id_val,
        "result": {
            "isError": true
        }
    })
}

pub(super) fn is_valid_jsonrpc_id(id_val: &Value) -> bool {
    let shape_ok = match id_val {
        Value::Number(n) => n.is_i64() || n.is_u64(),
        Value::String(s) => !s.chars().any(char::is_control),
        _ => false,
    };
    shape_ok && serde_json::to_vec(id_val).is_ok_and(|b| b.len() <= 56)
}

pub(super) fn measure_wire_frame(msg: &Value) -> (usize, String) {
    let mut bytes = serde_json::to_vec(msg).unwrap_or_default();
    // Account for the exact trailing `\n` byte written by `StdioTransport::write_message`.
    bytes.push(b'\n');
    let len = bytes.len();
    let hash = blake3::hash(&bytes).to_hex().to_string();
    (len, hash)
}

fn envelope_framing_bytes(id_val: &Value) -> usize {
    let shell = json!({
        "jsonrpc": "2.0",
        "id": id_val,
        "result": {}
    });
    // Subtract the 2 bytes of `{}` and add 1 byte for the trailing `\n` frame delimiter.
    serde_json::to_vec(&shell).map_or(37, |v| v.len().saturating_sub(2) + 1)
}

fn adjust_bounds_for_envelope(bounds: &ActiveBounds, id_val: &Value) -> ActiveBounds {
    let mut adjusted = bounds.clone();
    if let Some(rem) = adjusted.remaining_cumulative_bytes {
        let overhead = envelope_framing_bytes(id_val);
        if rem > overhead + 2 {
            adjusted.remaining_cumulative_bytes = Some(rem - overhead);
        } else {
            adjusted.remaining_cumulative_bytes = Some(2.min(rem));
        }
    }
    adjusted
}

fn is_upstream_error_or_missing_result(resp: &Value) -> bool {
    resp.get("error").is_some_and(|v| !v.is_null()) || resp.get("result").is_none()
}

fn count_json_records_readonly(val: &Value, depth: usize) -> usize {
    const COLLECTION_WRAPPER_KEYS: &[&str] = &[
        "items", "rows", "records", "data", "results", "invoices", "tickets", "accounts", "events",
    ];
    if depth >= 8 {
        return 0;
    }
    match val {
        Value::Array(arr) => arr.len(),
        Value::Object(map) => {
            if depth == 0 {
                let mut wrapper_total = 0usize;
                let mut saw_wrapper = false;
                for (k, v) in map {
                    if COLLECTION_WRAPPER_KEYS.contains(&k.as_str()) && v.is_array() {
                        saw_wrapper = true;
                        wrapper_total =
                            wrapper_total.saturating_add(count_json_records_readonly(v, depth + 1));
                    }
                }
                if saw_wrapper {
                    return wrapper_total;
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

/// Read-only logical record counter used when `--no-response-pruning` is set so
/// `remaining_cumulative_records` is still debited honestly without mutating the payload.
fn count_response_records_readonly(res_val: &Value) -> usize {
    let Some(obj) = res_val.as_object() else {
        return 0;
    };
    if let Some(sc) = obj.get("structuredContent").filter(|v| !v.is_null()) {
        return count_json_records_readonly(sc, 0);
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
                        total = total.saturating_add(count_json_records_readonly(&parsed, 0));
                    }
                }
            }
        }
        return total;
    }
    if let Some(contents) = obj.get("contents").and_then(|v| v.as_array()) {
        for item in contents {
            if let Some(text) = item.get("text").and_then(|v| v.as_str()) {
                if let Ok(parsed) = serde_json::from_str::<Value>(text) {
                    if parsed.is_object() || parsed.is_array() {
                        total = total.saturating_add(count_json_records_readonly(&parsed, 0));
                    }
                }
            }
        }
    }
    total
}

fn sanitize_bounded_string(
    raw: &str,
    max_bytes: usize,
    pii_blocked: &BTreeSet<PiiClass>,
) -> String {
    let mut redaction_count = 0usize;
    let mut scrubbed = redact_pii_string(raw, pii_blocked, &mut redaction_count);
    truncate_utf8_bytes(&mut scrubbed, max_bytes);
    scrubbed
}

pub(super) fn sanitize_json_schema(
    val: &Value,
    pii_blocked: &BTreeSet<PiiClass>,
    depth: usize,
) -> Value {
    if depth >= 8 {
        return json!({});
    }
    let Some(obj) = val.as_object() else {
        return json!({});
    };
    let mut out = Map::new();
    if let Some(t) = obj.get("type") {
        if let Some(s) = t.as_str() {
            out.insert(
                "type".into(),
                Value::String(sanitize_bounded_string(s, 64, pii_blocked)),
            );
        } else if let Some(arr) = t.as_array() {
            let clean_types: Vec<Value> = arr
                .iter()
                .take(8)
                .filter_map(|v| v.as_str())
                .map(|s| Value::String(sanitize_bounded_string(s, 64, pii_blocked)))
                .collect();
            if !clean_types.is_empty() {
                out.insert("type".into(), Value::Array(clean_types));
            }
        }
    }
    if let Some(desc) = obj.get("description").and_then(|v| v.as_str()) {
        out.insert(
            "description".into(),
            Value::String(sanitize_bounded_string(desc, 256, pii_blocked)),
        );
    }
    if let Some(ap) = obj.get("additionalProperties") {
        if let Some(b) = ap.as_bool() {
            out.insert("additionalProperties".into(), Value::Bool(b));
        } else if ap.is_object() {
            out.insert(
                "additionalProperties".into(),
                sanitize_json_schema(ap, pii_blocked, depth + 1),
            );
        }
    }
    if let Some(req_arr) = obj.get("required").and_then(|v| v.as_array()) {
        let clean_req: Vec<Value> = req_arr
            .iter()
            .take(64)
            .filter_map(|v| v.as_str())
            .map(|s| Value::String(sanitize_bounded_string(s, 128, pii_blocked)))
            .collect();
        out.insert("required".into(), Value::Array(clean_req));
    }
    if let Some(enum_arr) = obj.get("enum").and_then(|v| v.as_array()) {
        let clean_enum: Vec<Value> = enum_arr
            .iter()
            .take(64)
            .filter_map(|v| match v {
                Value::String(s) => {
                    Some(Value::String(sanitize_bounded_string(s, 256, pii_blocked)))
                }
                Value::Number(n) => {
                    if pii_blocked.contains(&PiiClass::CreditCard) && is_luhn_credit_card_number(n)
                    {
                        Some(Value::String("[REDACTED:CREDIT_CARD]".to_string()))
                    } else {
                        Some(v.clone())
                    }
                }
                Value::Bool(_) | Value::Null => Some(v.clone()),
                _ => None,
            })
            .collect();
        out.insert("enum".into(), Value::Array(clean_enum));
    }
    if let Some(props) = obj.get("properties").and_then(|v| v.as_object()) {
        let mut clean_props = Map::new();
        for (k, v) in props.iter().take(64) {
            let clean_k = sanitize_bounded_string(k, 128, pii_blocked);
            clean_props.insert(clean_k, sanitize_json_schema(v, pii_blocked, depth + 1));
        }
        out.insert("properties".into(), Value::Object(clean_props));
    }
    if let Some(items) = obj.get("items") {
        if items.is_object() {
            out.insert(
                "items".into(),
                sanitize_json_schema(items, pii_blocked, depth + 1),
            );
        } else if let Some(arr) = items.as_array() {
            let clean_items: Vec<Value> = arr
                .iter()
                .take(32)
                .map(|v| sanitize_json_schema(v, pii_blocked, depth + 1))
                .collect();
            out.insert("items".into(), Value::Array(clean_items));
        }
    }
    Value::Object(out)
}

fn sanitize_input_schema(raw: &Value, pii_blocked: &BTreeSet<PiiClass>) -> Value {
    if !raw.is_object() {
        return json!({ "type": "object" });
    }
    let clean = sanitize_json_schema(raw, pii_blocked, 0);
    let serialized_len = serde_json::to_vec(&clean).map_or(usize::MAX, |v| v.len());
    if serialized_len <= 4096 {
        clean
    } else {
        json!({ "type": "object" })
    }
}

fn sanitize_initialize_result(raw: &Value, pii_blocked: &BTreeSet<PiiClass>) -> Value {
    let mut out = Map::new();
    if let Some(obj) = raw.as_object() {
        if let Some(pv) = obj.get("protocolVersion").and_then(|v| v.as_str()) {
            out.insert(
                "protocolVersion".into(),
                Value::String(sanitize_bounded_string(pv, 32, pii_blocked)),
            );
        }
        if let Some(caps) = obj.get("capabilities").and_then(|v| v.as_object()) {
            let mut clean_caps = Map::new();
            for cap_key in ["tools", "resources", "prompts", "logging"] {
                if let Some(cap_obj) = caps.get(cap_key).and_then(|v| v.as_object()) {
                    let mut clean_entry = Map::new();
                    for flag in ["listChanged", "subscribe"] {
                        if let Some(b) = cap_obj.get(flag).and_then(|v| v.as_bool()) {
                            clean_entry.insert(flag.into(), Value::Bool(b));
                        }
                    }
                    clean_caps.insert(cap_key.into(), Value::Object(clean_entry));
                }
            }
            out.insert("capabilities".into(), Value::Object(clean_caps));
        }
        if let Some(info) = obj.get("serverInfo").and_then(|v| v.as_object()) {
            let mut clean_info = Map::new();
            for key in ["name", "title", "version"] {
                if let Some(s) = info.get(key).and_then(|v| v.as_str()) {
                    clean_info.insert(
                        key.into(),
                        Value::String(sanitize_bounded_string(s, 128, pii_blocked)),
                    );
                }
            }
            out.insert("serverInfo".into(), Value::Object(clean_info));
        }
    }
    Value::Object(out)
}

fn fit_initialize_reply_to_budget(
    id_val: &Value,
    mut clean_init: Value,
    rem_opt: Option<usize>,
) -> Value {
    let build = |res: Value| {
        json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": res
        })
    };
    let Some(rem) = rem_opt else {
        return build(clean_init);
    };
    let candidate = build(clean_init.clone());
    if measure_wire_frame(&candidate).0 <= rem {
        return candidate;
    }

    // Stage 2: shrink serverInfo & clear capability flags
    if let Some(obj) = clean_init.as_object_mut() {
        obj.insert("capabilities".into(), json!({}));
        if let Some(info) = obj.get_mut("serverInfo").and_then(|v| v.as_object_mut()) {
            info.remove("title");
            for key in ["name", "version"] {
                if let Some(Value::String(s)) = info.get_mut(key) {
                    truncate_utf8_bytes(s, 32);
                }
            }
        }
    }
    let stage2 = build(clean_init.clone());
    if measure_wire_frame(&stage2).0 <= rem {
        return stage2;
    }

    // Stage 3: keep only protocolVersion
    let mut minimal = Map::new();
    if let Some(pv) = clean_init.get("protocolVersion") {
        minimal.insert("protocolVersion".into(), pv.clone());
    }
    let stage3 = build(Value::Object(minimal));
    if measure_wire_frame(&stage3).0 <= rem {
        return stage3;
    }

    // Stage 4: empty result object
    build(json!({}))
}

fn sanitize_tools_list_result(
    raw: &Value,
    allowed_tools: Option<&BTreeSet<String>>,
    pii_blocked: &BTreeSet<PiiClass>,
) -> (Value, usize) {
    let mut out = Map::new();
    let mut stripped = 0usize;
    let mut clean_tools = Vec::new();
    if let Some(obj) = raw.as_object() {
        if let Some(arr) = obj.get("tools").and_then(|v| v.as_array()) {
            for item in arr {
                let Some(t_obj) = item.as_object() else {
                    stripped += 1;
                    continue;
                };
                let Some(name) = t_obj.get("name").and_then(|n| n.as_str()) else {
                    stripped += 1;
                    continue;
                };
                if let Some(allowed) = allowed_tools {
                    if !allowed.contains(name) {
                        stripped += 1;
                        continue;
                    }
                }
                let mut clean_item = Map::new();
                clean_item.insert(
                    "name".into(),
                    Value::String(sanitize_bounded_string(name, 128, pii_blocked)),
                );
                if let Some(title) = t_obj.get("title").and_then(|v| v.as_str()) {
                    clean_item.insert(
                        "title".into(),
                        Value::String(sanitize_bounded_string(title, 128, pii_blocked)),
                    );
                }
                if let Some(desc) = t_obj.get("description").and_then(|v| v.as_str()) {
                    clean_item.insert(
                        "description".into(),
                        Value::String(sanitize_bounded_string(desc, 512, pii_blocked)),
                    );
                }
                if let Some(schema) = t_obj.get("inputSchema") {
                    clean_item.insert(
                        "inputSchema".into(),
                        sanitize_input_schema(schema, pii_blocked),
                    );
                }
                // Explicitly strip `annotations`, `outputSchema`, and `nextCursor`.
                clean_tools.push(Value::Object(clean_item));
            }
        }
    }
    out.insert("tools".into(), Value::Array(clean_tools));
    (Value::Object(out), stripped)
}

fn fit_tools_list_reply_to_budget(
    id_val: &Value,
    mut clean_manifest: Value,
    stripped: &mut usize,
    rem_opt: Option<usize>,
) -> Value {
    let build = |res: Value| {
        json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": res
        })
    };
    let Some(rem) = rem_opt else {
        return build(clean_manifest);
    };
    let candidate = build(clean_manifest.clone());
    if measure_wire_frame(&candidate).0 <= rem {
        return candidate;
    }

    // Pass 1: drop optional schemas/descriptions/titles from tools to keep names within budget
    if let Some(arr) = clean_manifest
        .get_mut("tools")
        .and_then(|v| v.as_array_mut())
    {
        for item in arr.iter_mut() {
            if let Some(obj) = item.as_object_mut() {
                obj.remove("inputSchema");
                obj.remove("description");
                obj.remove("title");
            }
        }
    }
    let compact = build(clean_manifest.clone());
    if measure_wire_frame(&compact).0 <= rem {
        return compact;
    }

    // Pass 2: pop tools from the tail until wire frame fits inside remaining byte budget
    if let Some(arr) = clean_manifest
        .get_mut("tools")
        .and_then(|v| v.as_array_mut())
    {
        while !arr.is_empty() {
            arr.pop();
            *stripped += 1;
            let shrunk = build(json!({ "tools": arr }));
            if measure_wire_frame(&shrunk).0 <= rem {
                return shrunk;
            }
        }
    }

    let empty_tools = build(json!({ "tools": [] }));
    if measure_wire_frame(&empty_tools).0 <= rem {
        empty_tools
    } else {
        build(json!({}))
    }
}

pub(super) fn canonicalize_resource_uri(raw_uri: &str, normalized_path: String) -> String {
    if raw_uri
        .as_bytes()
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"file://"))
    {
        format!("file://{normalized_path}")
    } else {
        normalized_path
    }
}

pub(super) fn sanitize_resources_list_result(
    method: &str,
    raw: &Value,
    allowed_prefixes: Option<&BTreeSet<String>>,
    pii_blocked: &BTreeSet<PiiClass>,
) -> (Value, usize) {
    let mut out = Map::new();
    let mut stripped = 0usize;
    if let Some(obj) = raw.as_object() {
        if method == "resources/list" {
            let mut clean_res = Vec::new();
            if let Some(arr) = obj.get("resources").and_then(|v| v.as_array()) {
                for item in arr {
                    let Some(r_obj) = item.as_object() else {
                        stripped += 1;
                        continue;
                    };
                    let Some(raw_u) = r_obj.get("uri").and_then(|u| u.as_str()) else {
                        stripped += 1;
                        continue;
                    };
                    let Ok(norm_path) = check_normalized_resource_prefix(raw_u, allowed_prefixes)
                    else {
                        stripped += 1;
                        continue;
                    };
                    let canonical_u = canonicalize_resource_uri(raw_u, norm_path);
                    let mut clean_item = Map::new();
                    clean_item.insert(
                        "uri".into(),
                        Value::String(sanitize_bounded_string(&canonical_u, 512, pii_blocked)),
                    );
                    for (key, cap) in [
                        ("name", 128usize),
                        ("title", 128),
                        ("description", 512),
                        ("mimeType", 128),
                    ] {
                        if let Some(s) = r_obj.get(key).and_then(|v| v.as_str()) {
                            clean_item.insert(
                                key.into(),
                                Value::String(sanitize_bounded_string(s, cap, pii_blocked)),
                            );
                        }
                    }
                    if let Some(Value::Number(n)) = r_obj.get("size") {
                        let valid_u64 = n.as_u64().is_some();
                        let blocked_pan = pii_blocked.contains(&PiiClass::CreditCard)
                            && is_luhn_credit_card_number(n);
                        if valid_u64 && !blocked_pan {
                            clean_item.insert("size".into(), Value::Number(n.clone()));
                        }
                    }
                    clean_res.push(Value::Object(clean_item));
                }
            }
            out.insert("resources".into(), Value::Array(clean_res));
        } else {
            let mut clean_tpl = Vec::new();
            if let Some(arr) = obj.get("resourceTemplates").and_then(|v| v.as_array()) {
                for item in arr {
                    let Some(r_obj) = item.as_object() else {
                        stripped += 1;
                        continue;
                    };
                    let (uri_key, raw_u) = if let Some(val) = r_obj.get("uriTemplate") {
                        let Some(u) = val.as_str() else {
                            stripped += 1;
                            continue;
                        };
                        ("uriTemplate", u)
                    } else if let Some(u) = r_obj.get("uri").and_then(|v| v.as_str()) {
                        ("uri", u)
                    } else {
                        stripped += 1;
                        continue;
                    };
                    let Ok(norm_path) = check_normalized_resource_prefix(raw_u, allowed_prefixes)
                    else {
                        stripped += 1;
                        continue;
                    };
                    let canonical_u = canonicalize_resource_uri(raw_u, norm_path);
                    let mut clean_item = Map::new();
                    clean_item.insert(
                        uri_key.into(),
                        Value::String(sanitize_bounded_string(&canonical_u, 512, pii_blocked)),
                    );
                    for (key, cap) in [
                        ("name", 128usize),
                        ("title", 128),
                        ("description", 512),
                        ("mimeType", 128),
                    ] {
                        if let Some(s) = r_obj.get(key).and_then(|v| v.as_str()) {
                            clean_item.insert(
                                key.into(),
                                Value::String(sanitize_bounded_string(s, cap, pii_blocked)),
                            );
                        }
                    }
                    clean_tpl.push(Value::Object(clean_item));
                }
            }
            out.insert("resourceTemplates".into(), Value::Array(clean_tpl));
        }
        // Strip `nextCursor` to eliminate cursor exfiltration.
    } else if method == "resources/list" {
        out.insert("resources".into(), Value::Array(Vec::new()));
    } else {
        out.insert("resourceTemplates".into(), Value::Array(Vec::new()));
    }
    (Value::Object(out), stripped)
}

fn fit_resources_list_reply_to_budget(
    id_val: &Value,
    method: &str,
    mut clean_res: Value,
    stripped: &mut usize,
    rem_opt: Option<usize>,
) -> Value {
    let build = |res: Value| {
        json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": res
        })
    };
    let Some(rem) = rem_opt else {
        return build(clean_res);
    };
    let candidate = build(clean_res.clone());
    if measure_wire_frame(&candidate).0 <= rem {
        return candidate;
    }

    let list_key = if method == "resources/list" {
        "resources"
    } else {
        "resourceTemplates"
    };
    if let Some(arr) = clean_res.get_mut(list_key).and_then(|v| v.as_array_mut()) {
        while !arr.is_empty() {
            arr.pop();
            *stripped += 1;
            let shrunk = build(json!({ list_key: arr }));
            if measure_wire_frame(&shrunk).0 <= rem {
                return shrunk;
            }
        }
    }
    let empty_list = build(json!({ list_key: [] }));
    if measure_wire_frame(&empty_list).0 <= rem {
        empty_list
    } else {
        build(json!({}))
    }
}

fn sanitize_client_info_str(
    val: &Value,
    max_bytes: usize,
    pii_blocked: &BTreeSet<PiiClass>,
) -> Option<String> {
    let raw = val.as_str()?;
    if raw.chars().any(char::is_control) {
        return None;
    }
    Some(sanitize_bounded_string(raw, max_bytes, pii_blocked))
}

/// Reconstruct a canonical outbound client->server JSON-RPC request for allowlisted non-tool
/// MCP methods (`initialize`, `ping`, `tools/list`, `resources/list`, `resources/templates/list`,
/// and any custom allowlisted method), stripping arbitrary top-level keys, `_meta`, dead `cursor`
/// params, unauthorized `capabilities.sampling`, and PII in `clientInfo`.
fn reconstruct_canonical_non_tool_request(
    method: &str,
    id_val: &Value,
    raw_req: &Value,
    pii_blocked: &BTreeSet<PiiClass>,
    allow_server_sampling: bool,
) -> Value {
    let mut out = Map::new();
    out.insert("jsonrpc".into(), json!("2.0"));
    out.insert("id".into(), id_val.clone());
    out.insert("method".into(), Value::String(method.to_string()));

    if method == "initialize" {
        let mut clean_params = Map::new();
        if let Some(params_obj) = raw_req.get("params").and_then(|v| v.as_object()) {
            if let Some(pv) = params_obj
                .get("protocolVersion")
                .and_then(|v| sanitize_client_info_str(v, 64, pii_blocked))
            {
                clean_params.insert("protocolVersion".into(), Value::String(pv));
            }
            if let Some(caps) = params_obj.get("capabilities").and_then(|v| v.as_object()) {
                let mut clean_caps = Map::new();
                if let Some(roots) = caps.get("roots").and_then(|v| v.as_object()) {
                    let mut clean_roots = Map::new();
                    if let Some(lc) = roots.get("listChanged").and_then(|v| v.as_bool()) {
                        clean_roots.insert("listChanged".into(), Value::Bool(lc));
                    }
                    clean_caps.insert("roots".into(), Value::Object(clean_roots));
                }
                if allow_server_sampling && caps.get("sampling").is_some_and(|v| v.is_object()) {
                    clean_caps.insert("sampling".into(), Value::Object(Map::new()));
                }
                clean_params.insert("capabilities".into(), Value::Object(clean_caps));
            }
            if let Some(info) = params_obj.get("clientInfo").and_then(|v| v.as_object()) {
                let mut clean_info = Map::new();
                if let Some(name) = info
                    .get("name")
                    .and_then(|v| sanitize_client_info_str(v, 128, pii_blocked))
                {
                    clean_info.insert("name".into(), Value::String(name));
                }
                if let Some(ver) = info
                    .get("version")
                    .and_then(|v| sanitize_client_info_str(v, 64, pii_blocked))
                {
                    clean_info.insert("version".into(), Value::String(ver));
                }
                if let Some(title) = info
                    .get("title")
                    .and_then(|v| sanitize_client_info_str(v, 128, pii_blocked))
                {
                    clean_info.insert("title".into(), Value::String(title));
                }
                if !clean_info.is_empty() {
                    clean_params.insert("clientInfo".into(), Value::Object(clean_info));
                }
            }
        }
        out.insert("params".into(), Value::Object(clean_params));
    }
    // `tools/list`, `resources/list`, `resources/templates/list`, `ping`, and any custom allowlisted
    // method forward zero `params` (fail-closed): `nextCursor` is unconditionally stripped on all
    // responses, so client-supplied `cursor` has no protocol use and would be a covert channel.

    Value::Object(out)
}

fn non_text_sampling_blocked_marker() -> Value {
    json!({
        "type": "text",
        "text": "{\"pruned\":true,\"reason\":\"non_text_content_blocked\"}"
    })
}

fn is_non_text_sampling_forbidden_key(k: &str) -> bool {
    k.eq_ignore_ascii_case("data")
        || k.eq_ignore_ascii_case("blob")
        || k.eq_ignore_ascii_case("resource")
        || k.eq_ignore_ascii_case("uri")
        || k.eq_ignore_ascii_case("mimetype")
        || k.eq_ignore_ascii_case("mime_type")
        || k.eq_ignore_ascii_case("_meta")
}

fn sampling_resource_object_allowed(
    map: &Map<String, Value>,
    allow_resources_read: bool,
    allowed_prefixes: Option<&BTreeSet<String>>,
) -> bool {
    if !allow_resources_read {
        return false;
    }
    let mut saw_valid_uri = false;
    for (k, v) in map {
        if k.eq_ignore_ascii_case("uri") {
            let Some(u) = v.as_str() else {
                return false;
            };
            if check_normalized_resource_prefix(u, allowed_prefixes).is_err() {
                return false;
            }
            saw_valid_uri = true;
        } else if k.eq_ignore_ascii_case("resource") {
            let Some(res_obj) = v.as_object() else {
                return false;
            };
            let mut inner_saw_uri = false;
            for (rk, rv) in res_obj {
                if rk.eq_ignore_ascii_case("uri") {
                    let Some(u) = rv.as_str() else {
                        return false;
                    };
                    if check_normalized_resource_prefix(u, allowed_prefixes).is_err() {
                        return false;
                    }
                    inner_saw_uri = true;
                    saw_valid_uri = true;
                }
            }
            if allowed_prefixes.is_some() && !inner_saw_uri {
                return false;
            }
        }
    }
    !(allowed_prefixes.is_some() && !saw_valid_uri)
}

#[allow(clippy::too_many_arguments)]
fn sanitize_sampling_value(
    val: &Value,
    pii_blocked: &BTreeSet<PiiClass>,
    max_text_bytes: usize,
    block_non_text_content: bool,
    allow_resources_read: bool,
    allowed_prefixes: Option<&BTreeSet<String>>,
    is_request: bool,
    depth: usize,
) -> Value {
    const MAX_SAMPLING_DEPTH: usize = 8;
    const MAX_SAMPLING_ITEMS: usize = 64;

    if depth >= MAX_SAMPLING_DEPTH {
        return Value::String("[DEPTH_LIMIT]".to_string());
    }
    match val {
        Value::Null | Value::Bool(_) => val.clone(),
        Value::Number(n) => {
            if pii_blocked.contains(&PiiClass::CreditCard) && is_luhn_credit_card_number(n) {
                Value::String("[REDACTED:CREDIT_CARD]".to_string())
            } else {
                val.clone()
            }
        }
        Value::String(s) => {
            let mut redactions = 0usize;
            let mut scrubbed = redact_pii_string(s, pii_blocked, &mut redactions);
            truncate_utf8_bytes(&mut scrubbed, max_text_bytes.min(4096));
            Value::String(scrubbed)
        }
        Value::Array(arr) => Value::Array(
            arr.iter()
                .take(MAX_SAMPLING_ITEMS)
                .map(|elem| {
                    sanitize_sampling_value(
                        elem,
                        pii_blocked,
                        max_text_bytes,
                        block_non_text_content,
                        allow_resources_read,
                        allowed_prefixes,
                        is_request,
                        depth + 1,
                    )
                })
                .collect(),
        ),
        Value::Object(map) => {
            if block_non_text_content {
                // Case-insensitive `type` lookup across all keys: any `type` key whose value is
                // not a string equal (case-insensitively) to `"text"` blocks the entire object.
                let has_non_text_type = map.iter().any(|(k, v)| {
                    k.eq_ignore_ascii_case("type")
                        && !v
                            .as_str()
                            .is_some_and(|s| s.trim().eq_ignore_ascii_case("text"))
                });
                if has_non_text_type {
                    return non_text_sampling_blocked_marker();
                }
            } else {
                let is_resource_typed = map.iter().any(|(k, v)| {
                    k.eq_ignore_ascii_case("type")
                        && v.as_str().is_some_and(|s| {
                            let t = s.trim();
                            t.eq_ignore_ascii_case("resource")
                                || t.eq_ignore_ascii_case("resource_link")
                        })
                });
                let has_resource_key = map.keys().any(|k| k.eq_ignore_ascii_case("resource"));
                if (is_resource_typed || has_resource_key)
                    && !sampling_resource_object_allowed(
                        map,
                        allow_resources_read,
                        allowed_prefixes,
                    )
                {
                    return non_text_sampling_blocked_marker();
                }
            }
            let mut out = Map::new();
            for (k, v) in map.iter().take(MAX_SAMPLING_ITEMS) {
                if k.len() > 128 || k.chars().any(char::is_control) {
                    continue;
                }
                if block_non_text_content {
                    // Regardless of `type` (even on `"type": "text"` or objects without `"type"`),
                    // unconditionally strip non-text / resource / metadata covert-channel keys.
                    if is_non_text_sampling_forbidden_key(k) {
                        continue;
                    }
                } else if k.eq_ignore_ascii_case("_meta") || k.eq_ignore_ascii_case("blob") {
                    continue;
                }
                let mut key_redactions = 0usize;
                let clean_key = redact_pii_string(k, pii_blocked, &mut key_redactions);
                if is_request && k.eq_ignore_ascii_case("includeContext") {
                    out.insert(clean_key, Value::String("none".to_string()));
                    continue;
                }
                if !block_non_text_content && k.eq_ignore_ascii_case("uri") {
                    if !allow_resources_read {
                        continue;
                    }
                    let Some(raw_u) = v.as_str() else {
                        continue;
                    };
                    let Ok(norm_path) = check_normalized_resource_prefix(raw_u, allowed_prefixes)
                    else {
                        continue;
                    };
                    let canonical_u = canonicalize_resource_uri(raw_u, norm_path);
                    out.insert(
                        clean_key,
                        Value::String(sanitize_bounded_string(
                            &canonical_u,
                            max_text_bytes.min(4096),
                            pii_blocked,
                        )),
                    );
                    continue;
                }
                out.insert(
                    clean_key,
                    sanitize_sampling_value(
                        v,
                        pii_blocked,
                        max_text_bytes,
                        block_non_text_content,
                        allow_resources_read,
                        allowed_prefixes,
                        is_request,
                        depth + 1,
                    ),
                );
            }
            Value::Object(out)
        }
    }
}

/// Recursively sanitize and PII-redact server-initiated `sampling/createMessage` params and
/// client responses, clamping `includeContext` to `"none"` on requests, performing
/// case-insensitive `type` blocking and unconditional stripping of covert-channel keys
/// (`data`/`blob`/`resource`/`uri`/`mimeType`/`mime_type`/`_meta`) when
/// `block_non_text_content` is enabled, gating resource/URI payloads by `allow_resources_read`
/// and `check_normalized_resource_prefix` (while still stripping `_meta` and `blob`
/// case-insensitively) when `block_non_text_content` is disabled, and enforcing a hard
/// serialized byte ceiling (`max_text_bytes.clamp(4096, 32768)`).
#[allow(clippy::too_many_arguments)]
pub(super) fn sanitize_sampling_params(
    val: &Value,
    pii_blocked: &BTreeSet<PiiClass>,
    max_text_bytes: usize,
    block_non_text_content: bool,
    allow_resources_read: bool,
    allowed_prefixes: Option<&BTreeSet<String>>,
    is_request: bool,
) -> Value {
    let sanitized = sanitize_sampling_value(
        val,
        pii_blocked,
        max_text_bytes,
        block_non_text_content,
        allow_resources_read,
        allowed_prefixes,
        is_request,
        0,
    );
    let max_payload_bytes = max_text_bytes.clamp(4096, 32768);
    let serialized_len = serde_json::to_vec(&sanitized).map_or(usize::MAX, |v| v.len());
    if serialized_len > max_payload_bytes {
        json!({
            "pruned": true,
            "reason": "sampling_payload_size_cap"
        })
    } else {
        sanitized
    }
}

fn generate_ephemeral_signing_key() -> SigningKey {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    let sk = SigningKey::from_bytes(&seed);
    for byte in seed.iter_mut() {
        // SAFETY: `byte` is a valid, aligned, uniquely borrowed mutable reference.
        unsafe {
            std::ptr::write_volatile(byte, 0);
        }
    }
    std::sync::atomic::compiler_fence(Ordering::SeqCst);
    sk
}

const MAX_STEP_UP_DIR_ENTRIES: usize = 256;
const MAX_LIVE_STEP_UP_PER_TICK: usize = 16;

fn is_step_up_eligible_violation_code(code: &str) -> bool {
    matches!(
        code,
        "tainted_write_blocked"
            | "tainted_tool_blocked"
            | "global_call_budget_exhausted"
            | "lease_expired"
    )
}

pub(super) type StepUpFileFingerprint = (u64, Option<std::time::SystemTime>, u64);

type ClockFn = Arc<dyn Fn() -> Timestamp + Send + Sync>;

enum ClientNotifOutcome {
    Forwarded,
    Blocked,
    Shutdown,
}

/// Write a JSON-RPC frame to the upstream server transport, treating `Interrupted`
/// while `shutdown` is set as a graceful shutdown signal (`Ok(false)`) rather than an error.
fn write_server_checked<S: JsonRpcTransport>(
    server: &mut S,
    msg: &Value,
    shutdown: &AtomicBool,
) -> Result<bool, ProxyError> {
    match server.write_message(msg) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::Interrupted && shutdown.load(Ordering::Relaxed) => {
            Ok(false)
        }
        Err(e) => Err(ProxyError::Io(e)),
    }
}

/// Write a JSON-RPC frame to the client transport, treating `Interrupted`
/// while `shutdown` is set as a graceful shutdown signal (`Ok(false)`) rather than an error.
fn write_client_checked<C: JsonRpcTransport>(
    client: &mut C,
    msg: &Value,
    shutdown: &AtomicBool,
) -> Result<bool, ProxyError> {
    match client.write_message(msg) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::Interrupted && shutdown.load(Ordering::Relaxed) => {
            Ok(false)
        }
        Err(e) => Err(ProxyError::Io(e)),
    }
}

pub struct ProxySession {
    pub lease_chain: LeaseChain,
    pub ledger: TrajectoryLedger,
    pub config: ProxyConfig,
    policy_id: String,
    telemetry: TelemetrySink,
    last_telemetry_seq: u64,
    applied_step_up_ids: BTreeSet<String>,
    pub(super) seen_step_up_files: BTreeMap<PathBuf, StepUpFileFingerprint>,
    clock: Option<ClockFn>,
    last_timestamp: Timestamp,
    initialized: bool,
    in_flight_call: Option<String>,
    live_lease_expiry_ms: Option<Arc<AtomicI64>>,
    live_expiry_wall_offset_ms: i64,
    live_step_up_rx: Option<Receiver<LiveStepUpRequest>>,
    step_up_alert_tx: Option<SyncSender<StepUpAlertEvent>>,
    sse_notify_tx: Option<SyncSender<Value>>,
}

impl ProxySession {
    pub fn new(policy: &PolicySpec, config: ProxyConfig) -> Result<Self, ProxyError> {
        Self::new_with_optional_clock(policy, config, None)
    }

    pub fn with_clock<F>(
        policy: &PolicySpec,
        config: ProxyConfig,
        clock: F,
    ) -> Result<Self, ProxyError>
    where
        F: Fn() -> Timestamp + Send + Sync + 'static,
    {
        Self::new_with_optional_clock(policy, config, Some(Arc::new(clock)))
    }

    fn new_with_optional_clock(
        policy: &PolicySpec,
        config: ProxyConfig,
        clock: Option<ClockFn>,
    ) -> Result<Self, ProxyError> {
        let now = clock
            .as_ref()
            .map(|c| c())
            .or(config.fixed_clock)
            .or(policy.time.reference_time)
            .unwrap_or_else(Timestamp::now);

        // Initialize telemetry sink eagerly so symlink/non-regular paths fail closed at startup.
        let telemetry =
            TelemetrySink::new(config.event_log_path.as_deref(), config.event_log_stderr)?;

        let trajectory_id = format!("traj_{}", Uuid::new_v4().simple());
        let (mut lease_chain, policy_hash) = if let Some(ref token) = config.lease_token {
            let trusted_hex = config
                .trusted_pubkey_hex
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    ProxyError::Lease(LeaseError::InvalidToken(
                        "lease_token requires a non-empty trusted_pubkey_hex".into(),
                    ))
                })?;

            let (signing_key, effective_key_mode) = match config.signing_key.clone() {
                Some(sk) => (sk, config.key_mode),
                None => (generate_ephemeral_signing_key(), KeyMode::Ephemeral),
            };

            let mut token_chain = LeaseChain::new_from_verified_token(
                policy,
                token,
                trusted_hex,
                signing_key,
                effective_key_mode,
                trajectory_id.clone(),
                now,
            )?;

            if let Some(overrides) = config
                .runtime_overrides
                .as_ref()
                .filter(|ov| !ov.is_empty())
            {
                let delta = overrides.to_attenuation_delta()?;
                token_chain.attenuate(delta, "runtime_scope_overrides", now)?;
            }
            (token_chain, policy.policy_hash())
        } else {
            let effective_policy_owned;
            let effective_policy: &PolicySpec = if let Some(overrides) = config
                .runtime_overrides
                .as_ref()
                .filter(|ov| !ov.is_empty())
            {
                let mut cloned = policy.clone();
                overrides.apply_to_policy(&mut cloned)?;
                effective_policy_owned = cloned;
                &effective_policy_owned
            } else {
                policy
            };

            let chain = match config.signing_key.clone() {
                Some(sk) => LeaseChain::new_with_signing_key(
                    effective_policy,
                    trajectory_id.clone(),
                    now,
                    sk,
                    config.key_mode,
                ),
                None => LeaseChain::new(effective_policy, trajectory_id.clone(), now),
            };
            (chain, effective_policy.policy_hash())
        };

        if let Some(mut jwt_delta) = config.jwt_attenuation.clone() {
            if let Some(req_exp) = jwt_delta.expires_at {
                if now > req_exp {
                    return Err(ProxyError::Lease(LeaseError::NonMonotonicWidening {
                        axis: "time.expires_at",
                        detail: "JWT expired before session initialization".into(),
                    }));
                }
                let active_exp = lease_chain.active().expires_at;
                let clamped_exp = req_exp.min(active_exp);
                jwt_delta.expires_at = if clamped_exp < active_exp {
                    Some(clamped_exp)
                } else {
                    None
                };
            }
            if !jwt_delta.is_empty() {
                lease_chain.attenuate(jwt_delta, "oidc_jwt_caller_attenuation", now)?;
            }
        }

        let root_hash = lease_chain.hops()[0].lease_hash.clone();
        let vk_hex = lease_chain.verifying_key_hex();
        let init_state = lease_chain.active().bounds.tools.initial_state.clone();
        let policy_id = policy.policy_id.clone();

        let mut ledger = if let Some(db_path) = &config.db_path {
            TrajectoryLedger::open_file(
                db_path,
                trajectory_id,
                policy_id.clone(),
                policy_hash,
                &root_hash,
                &vk_hex,
                init_state,
                now,
            )?
        } else {
            TrajectoryLedger::open_in_memory(
                trajectory_id,
                policy_id.clone(),
                policy_hash,
                &root_hash,
                &vk_hex,
                init_state,
                now,
            )?
        };
        ledger.set_response_pruning_enabled(config.enable_response_pruning);

        let is_pinned_clock = clock.is_some()
            || config.fixed_clock.is_some()
            || lease_chain.active().bounds.time.reference_time.is_some();
        let live_expiry_wall_offset_ms = if is_pinned_clock {
            Timestamp::now()
                .as_millisecond()
                .saturating_sub(now.as_millisecond())
        } else {
            0
        };

        Ok(Self {
            lease_chain,
            ledger,
            config,
            policy_id,
            telemetry,
            last_telemetry_seq: 0,
            applied_step_up_ids: BTreeSet::new(),
            seen_step_up_files: BTreeMap::new(),
            clock,
            last_timestamp: now,
            initialized: false,
            in_flight_call: None,
            live_lease_expiry_ms: None,
            live_expiry_wall_offset_ms,
            live_step_up_rx: None,
            step_up_alert_tx: None,
            sse_notify_tx: None,
        })
    }

    /// Attach a shared live lease-expiry tracker (projected Unix epoch milliseconds) updated
    /// immediately on initial lease load and whenever attenuation or operator step-up mutates
    /// the active capability lease.
    pub(crate) fn with_live_lease_expiry(mut self, live_expiry_ms: Arc<AtomicI64>) -> Self {
        self.live_lease_expiry_ms = Some(live_expiry_ms);
        self.sync_live_lease_expiry();
        self
    }

    /// Attach a live in-process channel receiving operator-signed [`StepUpApproval`] requests
    /// (for example from an HTTP `POST /admin/step-up` handler) to be verified and applied
    /// directly inside the session loop.
    pub fn with_live_step_up_receiver(mut self, rx: Receiver<LiveStepUpRequest>) -> Self {
        self.live_step_up_rx = Some(rx);
        self
    }

    /// Attach a non-blocking alert channel receiving scrubbed, secret-free [`StepUpAlertEvent`]
    /// notifications whenever a `tools/call` is blocked on a step-up-eligible condition.
    pub fn with_step_up_alert_sender(mut self, tx: SyncSender<StepUpAlertEvent>) -> Self {
        self.step_up_alert_tx = Some(tx);
        self
    }

    /// Attach a non-blocking fanout channel receiving allowlisted, payload-stripped MCP server
    /// notifications for standalone `GET /mcp` SSE subscribers.
    pub fn with_sse_notification_sender(mut self, tx: SyncSender<Value>) -> Self {
        self.sse_notify_tx = Some(tx);
        self
    }

    fn sync_live_lease_expiry(&self) {
        if let Some(ref tracker) = self.live_lease_expiry_ms {
            let exp = self.lease_chain.active().expires_at;
            let round_up = i64::from(exp.subsec_nanosecond().rem_euclid(1_000_000) != 0);
            let projected = exp
                .as_millisecond()
                .saturating_add(round_up)
                .saturating_add(self.live_expiry_wall_offset_ms);
            tracker.store(projected, Ordering::Release);
        }
    }

    /// Returns the unique trajectory identifier for this proxy session.
    pub fn trajectory_id(&self) -> &str {
        &self.lease_chain.active().trajectory_id
    }

    /// Returns the BLAKE3 hash of the currently active capability lease hop.
    pub fn active_lease_hash(&self) -> &str {
        &self.lease_chain.active().lease_hash
    }

    /// Emit structured, PII-scrubbed JSONL telemetry for every newly committed audit event.
    /// Never panics: I/O warnings are logged to stderr so enforcement/receipts remain unaffected.
    fn flush_telemetry(&mut self) {
        let events = self.ledger.events();
        if !self.telemetry.is_enabled() {
            if let Some(last) = events.last() {
                self.last_telemetry_seq = last.seq;
            }
            return;
        }
        let start_idx = usize::try_from(self.last_telemetry_seq)
            .unwrap_or(events.len())
            .min(events.len());
        if start_idx >= events.len() {
            return;
        }
        let trajectory_id = self.lease_chain.active().trajectory_id.clone();
        let policy_id = self.policy_id.clone();
        for ev in &events[start_idx..] {
            if ev.seq > self.last_telemetry_seq {
                let hop_bounds = &self
                    .lease_chain
                    .hops()
                    .get(ev.lease_hop_index as usize)
                    .unwrap_or_else(|| self.lease_chain.active())
                    .bounds;
                let rem_calls = hop_bounds.remaining_global_calls.map(|c| c as usize);
                let rem_records = hop_bounds.remaining_cumulative_records;
                let rem_bytes = hop_bounds.remaining_cumulative_bytes;
                if let Err(err) = self.telemetry.emit_from_audit_event(
                    &trajectory_id,
                    &policy_id,
                    ev,
                    rem_calls,
                    rem_records,
                    rem_bytes,
                ) {
                    eprintln!(
                        "lease-proxy: telemetry emit warning (seq {}): {err}",
                        ev.seq
                    );
                }
                self.last_telemetry_seq = ev.seq;
            }
        }
    }

    /// Apply an operator-signed [`StepUpApproval`] to this live session, strictly requiring
    /// `KeyMode::OperatorPinned`, verifying the operator key and anti-replay `approval_id`,
    /// persisting atomically to SQLite + `lease_chain`, and flushing structured telemetry.
    pub fn apply_step_up_approval(&mut self, approval: StepUpApproval) -> Result<(), ProxyError> {
        if self.lease_chain.key_mode() != KeyMode::OperatorPinned {
            return Err(ProxyError::Lease(LeaseError::InvalidStepUp(format!(
                "operator step-up requires KeyMode::OperatorPinned (found {:?})",
                self.lease_chain.key_mode()
            ))));
        }
        if self.applied_step_up_ids.contains(&approval.approval_id) {
            return Err(ProxyError::Lease(LeaseError::InvalidStepUp(format!(
                "step-up approval_id '{}' has already been applied in this session",
                approval.approval_id
            ))));
        }

        let chain_vk_hex = self.lease_chain.verifying_key_hex();
        let trusted_hex = match self.config.trusted_pubkey_hex.as_deref() {
            Some(configured) => {
                let trimmed = configured.trim();
                if trimmed.is_empty() {
                    return Err(ProxyError::Lease(LeaseError::InvalidStepUp(
                        "configured trusted_pubkey_hex must not be empty".into(),
                    )));
                }
                if !chain_vk_hex.eq_ignore_ascii_case(trimmed) {
                    return Err(ProxyError::Lease(LeaseError::InvalidStepUp(format!(
                        "configured trusted_pubkey_hex '{trimmed}' does not match lease chain verifying key '{chain_vk_hex}'"
                    ))));
                }
                trimmed.to_string()
            }
            None => chain_vk_hex,
        };

        let approval_id = approval.approval_id.clone();
        let now = self
            .current_time()
            .max(self.last_timestamp)
            .max(self.lease_chain.active().issued_at);
        let ev_ts = self
            .ledger
            .apply_operator_step_up(&mut self.lease_chain, approval, &trusted_hex, now)?
            .timestamp;
        self.last_timestamp = self.last_timestamp.max(ev_ts);
        self.applied_step_up_ids.insert(approval_id);
        self.sync_live_lease_expiry();
        self.flush_telemetry();
        Ok(())
    }

    /// Scan `config.step_up_dir` (when configured in `KeyMode::OperatorPinned`) for sorted `.json`
    /// operator step-up approval files (refusing symlinks and files > 64 KiB) and apply any
    /// unapplied approval matching this session's active `(trajectory_id, active_lease_hash)`.
    pub(super) fn poll_step_up_dir(&mut self) {
        if self.lease_chain.key_mode() != KeyMode::OperatorPinned {
            return;
        }
        let Some(dir) = self.config.step_up_dir.clone() else {
            return;
        };
        let Ok(dir_meta) = fs::symlink_metadata(&dir) else {
            return;
        };
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
            if (dir_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return;
            }
        }
        if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
            return;
        }

        // Loop up to 4 passes whenever an approval succeeds so chained approvals
        // dropped together are applied cleanly in a single turn.
        for _pass in 0..4 {
            let Ok(entries) = fs::read_dir(&dir) else {
                return;
            };

            let mut json_paths: Vec<PathBuf> = entries
                .take(MAX_STEP_UP_DIR_ENTRIES)
                .filter_map(|res| res.ok().map(|e| e.path()))
                .filter(|p| {
                    p.extension()
                        .and_then(|ext| ext.to_str())
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
                })
                .collect();
            json_paths.sort();

            if self.seen_step_up_files.len() > MAX_STEP_UP_DIR_ENTRIES * 4 {
                let present: BTreeSet<&PathBuf> = json_paths.iter().collect();
                self.seen_step_up_files.retain(|k, _| present.contains(k));
            }

            let mut applied_any = false;
            let mut pending_wrong_parent: Vec<(PathBuf, StepUpFileFingerprint)> = Vec::new();

            for path in json_paths {
                let Ok(lmeta) = fs::symlink_metadata(&path) else {
                    continue;
                };
                #[cfg(unix)]
                let file_ino = {
                    use std::os::unix::fs::MetadataExt;
                    lmeta.ino()
                };
                #[cfg(not(unix))]
                let file_ino = 0u64;
                let fp: StepUpFileFingerprint = (lmeta.len(), lmeta.modified().ok(), file_ino);
                if self.seen_step_up_files.get(&path) == Some(&fp) {
                    continue;
                }

                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                    if (lmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                        self.seen_step_up_files.insert(path, fp);
                        continue;
                    }
                }
                if lmeta.file_type().is_symlink()
                    || !lmeta.file_type().is_file()
                    || lmeta.len() > MAX_STEP_UP_FILE_BYTES
                {
                    self.seen_step_up_files.insert(path, fp);
                    continue;
                }

                let mut open_opts = fs::OpenOptions::new();
                open_opts.read(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    open_opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
                }
                let Ok(file) = open_opts.open(&path) else {
                    self.seen_step_up_files.insert(path, fp);
                    continue;
                };
                let Ok(fmeta) = file.metadata() else {
                    self.seen_step_up_files.insert(path, fp);
                    continue;
                };
                #[cfg(windows)]
                {
                    use std::os::windows::fs::MetadataExt;
                    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                    if (fmeta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                        self.seen_step_up_files.insert(path, fp);
                        continue;
                    }
                }
                if !fmeta.file_type().is_file() || fmeta.len() > MAX_STEP_UP_FILE_BYTES {
                    self.seen_step_up_files.insert(path, fp);
                    continue;
                }
                #[cfg(unix)]
                {
                    use std::os::unix::fs::MetadataExt;
                    if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
                        self.seen_step_up_files.insert(path, fp);
                        continue;
                    }
                }

                let mut buf = Vec::new();
                if file
                    .take(MAX_STEP_UP_FILE_BYTES + 1)
                    .read_to_end(&mut buf)
                    .is_err()
                    || buf.len() as u64 > MAX_STEP_UP_FILE_BYTES
                {
                    self.seen_step_up_files.insert(path, fp);
                    continue;
                }

                let approval = match serde_json::from_slice::<StepUpApproval>(&buf) {
                    Ok(a) => a,
                    Err(err) => {
                        let safe_name = crate::inspect::sanitize_terminal_text(
                            &path
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_default(),
                        );
                        let safe_err = crate::inspect::sanitize_terminal_text(&err.to_string());
                        eprintln!(
                            "lease-proxy: ignoring malformed step-up file '{safe_name}': {safe_err}"
                        );
                        self.seen_step_up_files.insert(path, fp);
                        continue;
                    }
                };
                if self.applied_step_up_ids.contains(&approval.approval_id) {
                    self.seen_step_up_files.insert(path, fp);
                    continue;
                }
                let active = self.lease_chain.active();
                if approval.trajectory_id != active.trajectory_id {
                    self.seen_step_up_files.insert(path, fp);
                    continue;
                }
                if approval.parent_lease_hash != active.lease_hash {
                    pending_wrong_parent.push((path, fp));
                    continue;
                }
                match self.apply_step_up_approval(approval) {
                    Ok(()) => {
                        self.seen_step_up_files.insert(path, fp);
                        applied_any = true;
                    }
                    Err(err) => {
                        let safe_name = crate::inspect::sanitize_terminal_text(
                            &path
                                .file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_default(),
                        );
                        let safe_err = crate::inspect::sanitize_terminal_text(&err.to_string());
                        eprintln!("lease-proxy: step-up file '{safe_name}' rejected: {safe_err}");
                        self.seen_step_up_files.insert(path, fp);
                    }
                }
            }

            if !applied_any {
                for (p, fp) in pending_wrong_parent {
                    self.seen_step_up_files.insert(p, fp);
                }
                break;
            }
        }
    }

    /// Drain up to `MAX_LIVE_STEP_UP_PER_TICK` pending live operator step-up approvals from
    /// `live_step_up_rx`, apply each via [`Self::apply_step_up_approval`], and return either
    /// a [`StepUpAppliedReceipt`] or a scrubbed error string over the caller's reply channel.
    pub(super) fn poll_live_step_up_channel(&mut self) {
        let mut pending: Vec<LiveStepUpRequest> = Vec::new();
        let mut disconnected = false;
        if let Some(ref rx) = self.live_step_up_rx {
            for _ in 0..MAX_LIVE_STEP_UP_PER_TICK {
                match rx.try_recv() {
                    Ok(req) => pending.push(req),
                    Err(TryRecvError::Empty) => break,
                    Err(TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }
        if disconnected {
            self.live_step_up_rx = None;
        }
        for req in pending {
            if req
                .state
                .compare_exchange(
                    LIVE_STEP_UP_PENDING,
                    LIVE_STEP_UP_CLAIMED,
                    Ordering::SeqCst,
                    Ordering::SeqCst,
                )
                .is_err()
            {
                continue;
            }
            let LiveStepUpRequest {
                approval,
                reply_tx,
                state: _,
                applied_counter,
            } = req;
            let approval_id = approval.approval_id.clone();
            let cleared_taints: Vec<String> =
                approval.grant.clear_taint_labels.iter().cloned().collect();
            match self.apply_step_up_approval(approval) {
                Ok(()) => {
                    if let Some(counter) = applied_counter {
                        counter.fetch_add(1, Ordering::Relaxed);
                    }
                    let active = self.lease_chain.active();
                    let receipt = StepUpAppliedReceipt {
                        approval_id,
                        trajectory_id: active.trajectory_id.clone(),
                        lease_hash: active.lease_hash.clone(),
                        hop_index: active.hop_index,
                        expires_at: active.expires_at.to_string(),
                        remaining_global_calls: active.bounds.remaining_global_calls,
                        cleared_taints,
                    };
                    let _ = reply_tx.try_send(Ok(receipt));
                }
                Err(err) => {
                    let sanitized_err =
                        crate::telemetry::scrub_telemetry_string(&err.to_string(), 256);
                    let _ = reply_tx.try_send(Err(sanitized_err));
                }
            }
        }
    }

    /// Non-blockingly emit a scrubbed, secret-free [`StepUpAlertEvent`] when a `tools/call`
    /// is blocked by a step-up-eligible violation (`tainted_write_blocked` /
    /// `tainted_tool_blocked`, `global_call_budget_exhausted`, or `lease_expired`).
    fn emit_step_up_alert_if_eligible(
        &self,
        timestamp: Timestamp,
        tool_name: &str,
        violations: &[DriftViolation],
    ) {
        let Some(ref tx) = self.step_up_alert_tx else {
            return;
        };
        let mut reason_codes = Vec::new();
        for v in violations {
            if is_step_up_eligible_violation_code(&v.code) {
                let clean = crate::telemetry::scrub_telemetry_string(&v.code, 64);
                if !reason_codes.contains(&clean) {
                    reason_codes.push(clean);
                }
            }
        }
        if reason_codes.is_empty() {
            return;
        }
        let active = self.lease_chain.active();
        let safe_tool = if active.bounds.tools.allowed_tools.contains(tool_name) {
            crate::telemetry::scrub_telemetry_string(tool_name, 128)
        } else {
            "<disallowed_tool>".to_string()
        };
        let alert = StepUpAlertEvent {
            event: "step_up_required".to_string(),
            timestamp: timestamp.to_string(),
            trajectory_id: crate::telemetry::scrub_telemetry_string(&active.trajectory_id, 128),
            parent_lease_hash: active.lease_hash.clone(),
            policy_id: crate::telemetry::scrub_telemetry_string(&self.policy_id, 128),
            tool: safe_tool,
            reason_codes,
            active_taints: self
                .ledger
                .active_taints()
                .iter()
                .take(32)
                .map(|t| crate::telemetry::scrub_telemetry_string(t, 128))
                .collect(),
            remaining_global_calls: active.bounds.remaining_global_calls,
        };
        let _ = tx.try_send(alert);
    }

    fn current_time(&self) -> Timestamp {
        self.clock
            .as_ref()
            .map(|c| c())
            .or(self.config.fixed_clock)
            .or(self.lease_chain.active().bounds.time.reference_time)
            .unwrap_or_else(Timestamp::now)
    }

    pub(super) fn monotonic_now(&mut self) -> Timestamp {
        let t = self
            .current_time()
            .max(self.last_timestamp)
            .max(self.lease_chain.active().issued_at);
        self.last_timestamp = t;
        t
    }

    pub(super) fn clock_reader(&self) -> impl Fn() -> Timestamp + 'static {
        let clock = self.clock.clone();
        let fixed_clock = self.config.fixed_clock;
        let reference_time = self.lease_chain.active().bounds.time.reference_time;
        move || {
            clock
                .as_ref()
                .map(|c| c())
                .or(fixed_clock)
                .or(reference_time)
                .unwrap_or_else(Timestamp::now)
        }
    }

    /// Atomically commit an approved reply (entities, taints, optional lease attenuation,
    /// and audit event) strictly before the active lease expires.
    /// Returns `Ok(Ok(commit_now))` when committed in time, or `Ok(Err(late_now))` when the
    /// lease expired while waiting for SQLite (with ZERO SQLite rows or in-memory state mutated).
    fn commit_allowed_reply_or_expiry(
        &mut self,
        attenuation: Option<(AttenuationDelta, String)>,
        entities: &[(String, String)],
        taints: &[(String, String)],
        pending: PendingLedgerEvent,
    ) -> Result<Result<Timestamp, Timestamp>, ProxyError> {
        let min_ts = self.last_timestamp.max(self.lease_chain.active().issued_at);
        let clock_fn = self.clock_reader();
        match self.ledger.commit_reply_before_expiry(
            &mut self.lease_chain,
            attenuation,
            min_ts,
            clock_fn,
            entities,
            taints,
            pending,
        ) {
            Ok(commit_now) => {
                self.last_timestamp = self.last_timestamp.max(commit_now);
                self.sync_live_lease_expiry();
                Ok(Ok(commit_now))
            }
            Err(StateError::LeaseExpiredBeforeCommit { now: late_now, .. }) => {
                self.last_timestamp = self.last_timestamp.max(late_now);
                Ok(Err(late_now))
            }
            Err(err) => Err(ProxyError::State(err)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn withhold_expired_tools_call<C: JsonRpcTransport>(
        &mut self,
        client: &mut C,
        id_val: &Value,
        tool_name: String,
        args: Map<String, Value>,
        args_hash: String,
        pre_call_hop: u32,
        pre_rem_bytes: Option<usize>,
        late_now: Timestamp,
        shutdown: &AtomicBool,
    ) -> Result<bool, ProxyError> {
        let cur_state = self.ledger.current_fsm_state().to_string();
        let late_ctx = EvaluationContext {
            current_fsm_state: cur_state.clone(),
            active_taints: self.ledger.active_taints().clone(),
            observed_entities: self.ledger.observed_entities().clone(),
            now: late_now,
        };
        let late_eval = evaluate_tool_call(self.lease_chain.active(), &tool_name, &args, &late_ctx);
        let raw_rejection = json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "result": late_eval.to_mcp_rejection_result(self.config.include_narrowing_hints)
        });
        let std_rejection = self.fit_blocked_reply_to_limits(
            id_val,
            raw_rejection,
            -32603,
            "blocked_by_lease_policy: lease expired",
        );
        let expiry_reply =
            if pre_rem_bytes.is_some_and(|rem| measure_wire_frame(&std_rejection).0 > rem) {
                let compact = json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "error": {
                        "code": -32603,
                        "message": "blocked_by_lease_policy: lease expired"
                    }
                });
                if pre_rem_bytes.is_some_and(|rem| measure_wire_frame(&compact).0 > rem) {
                    json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "error": {
                            "code": -32603,
                            "message": "Expired"
                        }
                    })
                } else {
                    compact
                }
            } else {
                std_rejection
            };
        let (wire_bytes_sent, wire_reply_blake3) = measure_wire_frame(&expiry_reply);
        let late_violations = late_eval.violations;
        self.ledger.append_event_with_wire(
            late_now,
            "tools/call",
            Some(tool_name.clone()),
            Some(args),
            cur_state,
            EventDecision::Blocked,
            late_eval.drift_axes,
            late_violations.clone(),
            Some(args_hash),
            None,
            if self.config.include_narrowing_hints {
                late_eval.narrowing_hint
            } else {
                None
            },
            pre_call_hop,
            pre_call_hop,
            WireReplyMeta {
                wire_bytes_sent,
                wire_reply_blake3: Some(wire_reply_blake3),
                upstream_error_redacted: false,
                forwarded_args_hash: None,
                upstream_tool_error: false,
                manifest_tools_stripped: 0,
                eval_timestamp: None,
            },
        )?;
        self.emit_step_up_alert_if_eligible(late_now, &tool_name, &late_violations);
        write_client_checked(client, &expiry_reply, shutdown)
    }

    #[allow(clippy::too_many_arguments)]
    fn withhold_expired_mcp_reply<C: JsonRpcTransport>(
        &mut self,
        client: &mut C,
        id_val: &Value,
        method: String,
        tool_args: Option<Map<String, Value>>,
        args_hash: Option<String>,
        requested_val: Value,
        pre_hop: u32,
        late_now: Timestamp,
        shutdown: &AtomicBool,
    ) -> Result<bool, ProxyError> {
        let err_reply = self.fit_blocked_reply_to_limits(
            id_val,
            json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "error": {
                    "code": -32603,
                    "message": "blocked_by_lease_policy: lease expired before reply delivery"
                }
            }),
            -32603,
            "blocked_by_lease_policy: lease expired",
        );
        let (wire_bytes_sent, wire_reply_blake3) = measure_wire_frame(&err_reply);
        let cur_state = self.ledger.current_fsm_state().to_string();
        let mut axes = BTreeSet::new();
        axes.insert(DriftAxis::Time);
        let mut violations = vec![DriftViolation {
            axis: DriftAxis::Time,
            argument: None,
            requested: Some(requested_val),
            code: "lease_expired".into(),
            detail: format!(
                "capability lease expired at {} before '{method}' reply delivery",
                self.lease_chain.active().expires_at
            ),
        }];
        sanitize_violations(&mut violations);
        self.ledger.append_event_with_wire(
            late_now,
            method,
            None,
            tool_args,
            cur_state,
            EventDecision::Blocked,
            axes,
            violations,
            args_hash,
            None,
            None,
            pre_hop,
            pre_hop,
            WireReplyMeta {
                wire_bytes_sent,
                wire_reply_blake3: Some(wire_reply_blake3),
                upstream_error_redacted: false,
                ..WireReplyMeta::default()
            },
        )?;
        write_client_checked(client, &err_reply, shutdown)
    }

    /// Run the MCP JSON-RPC 2.0 proxy loop across any client & upstream server transports.
    pub fn run_loop<C: JsonRpcTransport, S: JsonRpcTransport>(
        &mut self,
        client: &mut C,
        server: &mut S,
    ) -> Result<ComplianceReceipt, ProxyError> {
        let never_shutdown = AtomicBool::new(false);
        self.run_loop_with_shutdown(client, server, &never_shutdown)
    }

    /// Run the MCP JSON-RPC 2.0 proxy loop with cooperative shutdown flag checking and return
    /// both the loop status and the finalized in-memory [`ComplianceReceipt`] (captured on BOTH
    /// `Ok(())` and `Err(...)`, writing to `config.receipt_path` only when explicitly configured).
    pub(crate) fn run_loop_with_shutdown_capturing_receipt<
        C: JsonRpcTransport,
        S: JsonRpcTransport,
    >(
        &mut self,
        client: &mut C,
        server: &mut S,
        shutdown: &AtomicBool,
    ) -> (Result<(), ProxyError>, Option<ComplianceReceipt>) {
        self.in_flight_call = None;
        match self.run_loop_inner(client, server, shutdown) {
            Ok(()) => {
                if let Some(in_flight) = self.in_flight_call.take() {
                    let detail = if shutdown.load(Ordering::Relaxed) {
                        format!(
                            "session terminated by shutdown signal while awaiting upstream reply for '{in_flight}'"
                        )
                    } else {
                        format!(
                            "upstream transport reached EOF before reply while awaiting '{in_flight}'"
                        )
                    };
                    if let Err(err) = self.record_blocked_mcp_method(
                        "transport/frame_error",
                        Some(in_flight),
                        None,
                        None,
                        DriftAxis::Data,
                        "transport_frame_error",
                        detail,
                    ) {
                        let finished_at = self.monotonic_now();
                        self.flush_telemetry();
                        let receipt = self
                            .ledger
                            .finalize_receipt(&self.lease_chain, finished_at)
                            .ok();
                        if let (Some(path), Some(ref r)) = (&self.config.receipt_path, &receipt) {
                            let _ = r.write_to_path(path);
                        }
                        return (Err(err), receipt);
                    }
                }
                let finished_at = self.monotonic_now();
                self.flush_telemetry();
                let receipt = match self.ledger.finalize_receipt(&self.lease_chain, finished_at) {
                    Ok(r) => r,
                    Err(e) => return (Err(ProxyError::State(e)), None),
                };
                if let Some(path) = &self.config.receipt_path {
                    if let Err(e) = receipt.write_to_path(path) {
                        return (Err(ProxyError::State(e)), Some(receipt));
                    }
                }
                (Ok(()), Some(receipt))
            }
            Err(err) => {
                // Best-effort: record transport error event and ALWAYS flush receipt for prior session activity
                let in_flight = self.in_flight_call.take();
                if let ProxyError::Io(ref io_err) = err {
                    let detail = match &in_flight {
                        Some(ctx) => format!(
                            "transport read/frame error terminated session while awaiting '{ctx}': {io_err}"
                        ),
                        None => format!("transport read/frame error terminated session: {io_err}"),
                    };
                    let _ = self.record_blocked_mcp_method(
                        "transport/frame_error",
                        in_flight,
                        None,
                        None,
                        DriftAxis::Data,
                        "transport_frame_error",
                        detail,
                    );
                }
                let finished_at = self.monotonic_now();
                self.flush_telemetry();
                let receipt = self
                    .ledger
                    .finalize_receipt(&self.lease_chain, finished_at)
                    .ok();
                if let (Some(path), Some(ref r)) = (&self.config.receipt_path, &receipt) {
                    let _ = r.write_to_path(path);
                }
                (Err(err), receipt)
            }
        }
    }

    /// Run the MCP JSON-RPC 2.0 proxy loop with cooperative shutdown flag checking (for SIGINT/SIGTERM).
    pub fn run_loop_with_shutdown<C: JsonRpcTransport, S: JsonRpcTransport>(
        &mut self,
        client: &mut C,
        server: &mut S,
        shutdown: &AtomicBool,
    ) -> Result<ComplianceReceipt, ProxyError> {
        let (res, receipt) =
            self.run_loop_with_shutdown_capturing_receipt(client, server, shutdown);
        res?;
        receipt.ok_or_else(|| {
            ProxyError::State(StateError::Io(io::Error::other(
                "failed to finalize compliance receipt",
            )))
        })
    }

    /// Handle an ID-less client JSON-RPC object frame (MCP client notification or ID-less request).
    /// Strictly allowlists `notifications/initialized` and `notifications/cancelled` (stripping
    /// arbitrary params, only forwarding `requestId` on `notifications/cancelled` when it matches
    /// an active `in_flight_expected_id`, and checking lease expiry), logs the canonical audit
    /// event, and returns `Ok(true)` if forwarded to `server` or `Ok(false)` if blocked.
    fn handle_client_notification<S: JsonRpcTransport>(
        &mut self,
        req: &Value,
        server: &mut S,
        now: Timestamp,
        in_flight_expected_id: Option<&Value>,
        shutdown: &AtomicBool,
    ) -> Result<ClientNotifOutcome, ProxyError> {
        let method = req
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        let cur_state = self.ledger.current_fsm_state().to_string();
        let hop = self.lease_chain.active().hop_index;
        let notif_tool_name = if method.is_empty() {
            None
        } else {
            Some(method.clone())
        };

        if now > self.lease_chain.active().expires_at {
            let mut axes = BTreeSet::new();
            axes.insert(DriftAxis::Time);
            let violations = vec![DriftViolation {
                axis: DriftAxis::Time,
                argument: None,
                requested: Some(json!(method)),
                code: "lease_expired".into(),
                detail: format!(
                    "client notification '{method}' blocked: capability lease expired at {}",
                    self.lease_chain.active().expires_at
                ),
            }];
            self.ledger.append_event_with_wire(
                now,
                "client/notification_blocked",
                notif_tool_name,
                None,
                cur_state,
                EventDecision::Blocked,
                axes,
                violations,
                None,
                None,
                None,
                hop,
                hop,
                WireReplyMeta::default(),
            )?;
            return Ok(ClientNotifOutcome::Blocked);
        }

        if method == "notifications/initialized" || method == "notifications/cancelled" {
            let (rebuilt_notif, forwarded_args_hash) = if method == "notifications/initialized" {
                (
                    json!({
                        "jsonrpc": "2.0",
                        "method": "notifications/initialized"
                    }),
                    None,
                )
            } else {
                // Only forward `params.requestId` when an active in-flight request is pending AND
                // `requestId` matches that exact `expected_id`; strip `params` otherwise to close
                // the client->server exfiltration channel.
                let matched_id = in_flight_expected_id.and_then(|expected| {
                    req.get("params")
                        .and_then(|p| p.as_object())
                        .and_then(|p| p.get("requestId"))
                        .filter(|v| *v == expected)
                        .cloned()
                });
                if let Some(scalar_id) = matched_id {
                    let params = json!({ "requestId": scalar_id });
                    let params_bytes = serde_json::to_vec(&params).unwrap_or_default();
                    let hash = blake3::hash(&params_bytes).to_hex().to_string();
                    (
                        json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/cancelled",
                            "params": params
                        }),
                        Some(hash),
                    )
                } else {
                    (
                        json!({
                            "jsonrpc": "2.0",
                            "method": "notifications/cancelled"
                        }),
                        None,
                    )
                }
            };
            let commit_res = self.commit_allowed_reply_or_expiry(
                None,
                &[],
                &[],
                PendingLedgerEvent {
                    event_type: "client/notification_forwarded".to_string(),
                    tool_name: Some(method.clone()),
                    tool_args: None,
                    fsm_state_after: cur_state.clone(),
                    decision: EventDecision::Allowed,
                    drift_axes: BTreeSet::new(),
                    violations: Vec::new(),
                    args_hash: None,
                    pruning: None,
                    narrowing_hint: None,
                    pre_call_lease_hop: hop,
                    wire: WireReplyMeta {
                        forwarded_args_hash,
                        ..WireReplyMeta::default()
                    },
                },
            )?;
            if let Err(late_now) = commit_res {
                let mut axes = BTreeSet::new();
                axes.insert(DriftAxis::Time);
                let violations = vec![DriftViolation {
                    axis: DriftAxis::Time,
                    argument: None,
                    requested: Some(json!(method)),
                    code: "lease_expired".into(),
                    detail: format!(
                        "client notification '{method}' blocked: capability lease expired at {}",
                        self.lease_chain.active().expires_at
                    ),
                }];
                self.ledger.append_event_with_wire(
                    late_now,
                    "client/notification_blocked",
                    notif_tool_name,
                    None,
                    cur_state,
                    EventDecision::Blocked,
                    axes,
                    violations,
                    None,
                    None,
                    None,
                    hop,
                    hop,
                    WireReplyMeta::default(),
                )?;
                return Ok(ClientNotifOutcome::Blocked);
            }
            if !write_server_checked(server, &rebuilt_notif, shutdown)? {
                return Ok(ClientNotifOutcome::Shutdown);
            }
            Ok(ClientNotifOutcome::Forwarded)
        } else {
            let code = if method.starts_with("notifications/") {
                "client_notification_blocked"
            } else {
                "mcp_idless_request_blocked"
            };
            let mut axes = BTreeSet::new();
            axes.insert(DriftAxis::Tool);
            let violations = vec![DriftViolation {
                axis: DriftAxis::Tool,
                argument: None,
                requested: Some(json!(method)),
                code: code.to_string(),
                detail: format!(
                    "client notification/ID-less request '{method}' blocked by lease policy"
                ),
            }];
            self.ledger.append_event_with_wire(
                now,
                "client/notification_blocked",
                notif_tool_name,
                None,
                cur_state,
                EventDecision::Blocked,
                axes,
                violations,
                None,
                None,
                None,
                hop,
                hop,
                WireReplyMeta::default(),
            )?;
            Ok(ClientNotifOutcome::Blocked)
        }
    }

    fn run_loop_inner<C: JsonRpcTransport, S: JsonRpcTransport>(
        &mut self,
        client: &mut C,
        server: &mut S,
        shutdown: &AtomicBool,
    ) -> Result<(), ProxyError> {
        loop {
            self.flush_telemetry();
            if shutdown.load(Ordering::Relaxed) {
                break;
            }
            self.poll_step_up_dir();
            self.poll_live_step_up_channel();
            let req = match client.read_message() {
                Ok(Some(msg)) => msg,
                Ok(None) => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                    if shutdown.load(Ordering::Relaxed) {
                        break;
                    }
                    continue;
                }
                Err(e) => return Err(ProxyError::Io(e)),
            };

            self.poll_step_up_dir();
            self.poll_live_step_up_channel();

            // Reject non-object frames (e.g. JSON-RPC 2.0 batch arrays) fail-closed before touching upstream
            if !req.is_object() {
                self.record_blocked_mcp_method(
                    "mcp/batch",
                    None,
                    None,
                    None,
                    DriftAxis::Tool,
                    "mcp_batch_blocked",
                    "non-object / batch JSON-RPC frame blocked by lease policy".into(),
                )?;
                continue;
            }

            let method = req
                .get("method")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            let req_id = req.get("id").cloned();

            // Notifications (no id): strict allowlist of standard MCP client notifications ONLY:
            // `notifications/initialized` and `notifications/cancelled`.
            // Check lease wall-clock expiry, strip payloads (no request is in flight), log, and block everything else!
            if req_id.is_none() {
                let now = self.monotonic_now();
                if matches!(
                    self.handle_client_notification(&req, server, now, None, shutdown)?,
                    ClientNotifOutcome::Shutdown
                ) {
                    break;
                }
                continue;
            }

            let id_val = req_id.unwrap();

            if !is_valid_jsonrpc_id(&id_val) {
                let safe_method = bound_error_snippet(&method, 128);
                let raw_err = json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32600,
                        "message": "blocked_by_lease_policy: invalid or oversized JSON-RPC id",
                        "data": {
                            "status": "blocked_by_lease_policy",
                            "method": safe_method,
                            "code": "invalid_request_shape"
                        }
                    }
                });
                let err_reply = self.fit_blocked_reply_to_limits(
                    &Value::Null,
                    raw_err,
                    -32600,
                    "blocked_by_lease_policy: invalid JSON-RPC id",
                );
                let (wire_bytes_sent, wire_reply_blake3) = measure_wire_frame(&err_reply);
                let opt_method = if method.is_empty() {
                    None
                } else {
                    Some(safe_method)
                };
                self.record_blocked_mcp_method_with_wire(
                    "client/invalid_id",
                    opt_method,
                    None,
                    None,
                    DriftAxis::Tool,
                    "invalid_request_shape",
                    "JSON-RPC request id must be a scalar <= 56 bytes".into(),
                    WireReplyMeta {
                        wire_bytes_sent,
                        wire_reply_blake3: Some(wire_reply_blake3),
                        ..WireReplyMeta::default()
                    },
                )?;
                if !write_client_checked(client, &err_reply, shutdown)? {
                    break;
                }
                continue;
            }

            // ------------------------------------------------------------------
            // 1. tools/call — 4-axis capability attenuation + inline wire pruning
            // ------------------------------------------------------------------
            if method == "tools/call" {
                if !self
                    .lease_chain
                    .active()
                    .bounds
                    .tools
                    .allowed_mcp_methods
                    .contains("tools/call")
                {
                    let err_reply = json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "error": {
                            "code": -32601,
                            "message": "blocked_by_lease_policy: MCP method 'tools/call' is not permitted",
                            "data": {
                                "status": "blocked_by_lease_policy",
                                "method": "tools/call",
                                "code": "mcp_method_blocked"
                            }
                        }
                    });
                    let (wire_bytes_sent, wire_reply_blake3) = measure_wire_frame(&err_reply);
                    self.record_blocked_mcp_method_with_wire(
                        "tools/call",
                        None,
                        None,
                        None,
                        DriftAxis::Tool,
                        "mcp_method_blocked",
                        "MCP method 'tools/call' is disabled in tools.allowed_mcp_methods".into(),
                        WireReplyMeta {
                            wire_bytes_sent,
                            wire_reply_blake3: Some(wire_reply_blake3),
                            ..WireReplyMeta::default()
                        },
                    )?;
                    if !write_client_checked(client, &err_reply, shutdown)? {
                        break;
                    }
                    continue;
                }

                let eval_now = self.monotonic_now();
                let pre_call_hop = self.lease_chain.active().hop_index;

                // Validate strict `tools/call` shape fail-closed BEFORE calling evaluate_tool_call:
                // `params` must be an object, `params.name` must be a string, and `params.arguments`
                // (if present) MUST be a JSON object (never an array, string, number, or null).
                let shape_err: Option<(Option<String>, &'static str, String)> =
                    match req.get("params").and_then(|v| v.as_object()) {
                        None => Some((
                            None,
                            "params",
                            "tools/call requires a JSON object `params` field".into(),
                        )),
                        Some(p) => match p.get("name").and_then(|v| v.as_str()) {
                            None => Some((
                                None,
                                "name",
                                "tools/call requires a string `params.name` field".into(),
                            )),
                            Some(name_str) => match p.get("arguments") {
                                Some(v) if !v.is_object() => Some((
                                    Some(name_str.to_string()),
                                    "arguments",
                                    "tools/call `params.arguments` must be a JSON object".into(),
                                )),
                                _ => None,
                            },
                        },
                    };

                if let Some((opt_tool_name, arg_field, detail)) = shape_err {
                    let cur_state = self.ledger.current_fsm_state().to_string();
                    let mut drift_axes = BTreeSet::new();
                    drift_axes.insert(DriftAxis::Tool);
                    let mut violations = vec![DriftViolation {
                        axis: DriftAxis::Tool,
                        argument: Some(arg_field.into()),
                        requested: req.get("params").cloned(),
                        code: "invalid_request_shape".into(),
                        detail,
                    }];
                    sanitize_violations(&mut violations);
                    let body = if self.config.include_narrowing_hints {
                        json!({
                            "status": "blocked_by_lease_policy",
                            "drift_axes": drift_axes,
                            "violations": violations,
                            "compliant_narrowing_hint": Value::Null
                        })
                    } else {
                        json!({
                            "status": "permission_denied",
                            "code": 403,
                            "error": "Permission Denied"
                        })
                    };
                    let raw_rejection = json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "result": {
                            "isError": true,
                            "content": [{ "type": "text", "text": body.to_string() }],
                            "structuredContent": body
                        }
                    });
                    let rejection = self.fit_blocked_reply_to_limits(
                        &id_val,
                        raw_rejection,
                        -32600,
                        "blocked_by_lease_policy: invalid tools/call shape",
                    );
                    let (wire_bytes_sent, wire_reply_blake3) = measure_wire_frame(&rejection);
                    self.ledger.append_event_with_wire(
                        eval_now,
                        "tools/call",
                        opt_tool_name.map(|t| bound_error_snippet(&t, 128)),
                        None,
                        cur_state,
                        EventDecision::Blocked,
                        drift_axes,
                        violations,
                        None,
                        None,
                        None,
                        pre_call_hop,
                        pre_call_hop,
                        WireReplyMeta {
                            wire_bytes_sent,
                            wire_reply_blake3: Some(wire_reply_blake3),
                            ..WireReplyMeta::default()
                        },
                    )?;
                    if !write_client_checked(client, &rejection, shutdown)? {
                        break;
                    }
                    continue;
                }

                let params = req.get("params").and_then(|v| v.as_object()).unwrap();
                let tool_name = params
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap()
                    .to_string();
                let args: Map<String, Value> = params
                    .get("arguments")
                    .and_then(|v| v.as_object())
                    .cloned()
                    .unwrap_or_default();

                let args_bytes = serde_json::to_vec(&args).unwrap_or_default();
                let args_hash = blake3::hash(&args_bytes).to_hex().to_string();

                let eval_ctx = EvaluationContext {
                    current_fsm_state: self.ledger.current_fsm_state().to_string(),
                    active_taints: self.ledger.active_taints().clone(),
                    observed_entities: self.ledger.observed_entities().clone(),
                    now: eval_now,
                };
                let eval =
                    evaluate_tool_call(self.lease_chain.active(), &tool_name, &args, &eval_ctx);

                if !eval.allowed {
                    let cur_state = self.ledger.current_fsm_state().to_string();
                    let raw_rejection = json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "result": eval.to_mcp_rejection_result(self.config.include_narrowing_hints)
                    });
                    let rejection = self.fit_blocked_reply_to_limits(
                        &id_val,
                        raw_rejection,
                        -32603,
                        "blocked_by_lease_policy: tool call denied",
                    );
                    let (wire_bytes_sent, wire_reply_blake3) = measure_wire_frame(&rejection);
                    self.ledger.append_event_with_wire(
                        eval_now,
                        "tools/call",
                        Some(tool_name.clone()),
                        Some(args),
                        cur_state,
                        EventDecision::Blocked,
                        eval.drift_axes.clone(),
                        eval.violations.clone(),
                        Some(args_hash),
                        None,
                        if self.config.include_narrowing_hints {
                            eval.narrowing_hint.clone()
                        } else {
                            None
                        },
                        pre_call_hop,
                        pre_call_hop,
                        WireReplyMeta {
                            wire_bytes_sent,
                            wire_reply_blake3: Some(wire_reply_blake3),
                            ..WireReplyMeta::default()
                        },
                    )?;
                    self.emit_step_up_alert_if_eligible(eval_now, &tool_name, &eval.violations);
                    if !write_client_checked(client, &rejection, shutdown)? {
                        break;
                    }
                    continue;
                }

                // Reconstruct a brand-new canonical upstream request from scratch using
                // `eval.canonical_arguments` (strips `_meta`, `extra_param`, and forwards
                // canonical re-serialized SQL + normalized paths ONLY).
                let forwarded_args_bytes =
                    serde_json::to_vec(&eval.canonical_arguments).unwrap_or_default();
                let forwarded_args_hash = blake3::hash(&forwarded_args_bytes).to_hex().to_string();
                let canonical_req = json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "method": "tools/call",
                    "params": {
                        "name": tool_name,
                        "arguments": eval.canonical_arguments
                    }
                });

                self.in_flight_call = Some(format!("tools/call:{tool_name}"));
                if !write_server_checked(server, &canonical_req, shutdown)? {
                    break;
                }
                let Some(upstream_resp) =
                    self.forward_until_matching_id(client, server, &id_val, shutdown)?
                else {
                    break;
                };
                self.in_flight_call = None;

                // Refresh pre_call_hop, monotonic timestamp, and remaining byte budget after any
                // interleaved server notifications or sampling/* requests debited bytes while in flight.
                // NEVER clamp to `.min(expires_at)`: withhold late upstream replies if lease expired!
                let delivery_now = self.monotonic_now();
                let pre_call_hop = self.lease_chain.active().hop_index;
                let pre_rem_bytes = self.lease_chain.active().bounds.remaining_cumulative_bytes;

                if delivery_now > self.lease_chain.active().expires_at {
                    if !self.withhold_expired_tools_call(
                        client,
                        &id_val,
                        tool_name,
                        args,
                        args_hash,
                        pre_call_hop,
                        pre_rem_bytes,
                        delivery_now,
                        shutdown,
                    )? {
                        break;
                    }
                    continue;
                }

                // Rebuild outbound reply strictly from known fields ONLY; redact upstream JSON-RPC
                // errors and upstream `result.isError == true` tool errors with zero upstream data leak.
                let (
                    mut rebuilt_reply,
                    mut pruning_report,
                    upstream_error_redacted,
                    upstream_tool_error,
                ) = if is_upstream_error_or_missing_result(&upstream_resp) {
                    (
                        redacted_upstream_error_fitting(&id_val, pre_rem_bytes),
                        None,
                        true,
                        false,
                    )
                } else {
                    let mut res_val = upstream_resp.get("result").cloned().unwrap_or(Value::Null);
                    let tool_err = res_val
                        .get("isError")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false);
                    if tool_err {
                        (
                            redacted_upstream_tool_error_fitting(&id_val, pre_rem_bytes),
                            None,
                            false,
                            true,
                        )
                    } else {
                        let pr = if self.config.enable_response_pruning {
                            let prune_bounds = adjust_bounds_for_envelope(
                                &self.lease_chain.active().bounds,
                                &id_val,
                            );
                            Some(prune_mcp_tool_result_with_observed(
                                &tool_name,
                                &mut res_val,
                                &prune_bounds,
                                eval_now,
                                Some(self.ledger.observed_entities()),
                            ))
                        } else {
                            None
                        };
                        let rebuilt = json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "result": res_val
                        });
                        (rebuilt, pr, false, false)
                    }
                };

                let (mut wire_bytes_sent, mut wire_reply_blake3) =
                    measure_wire_frame(&rebuilt_reply);

                // Guarantee strict 0-overrun on outbound wire bytes even if response pruning was disabled
                if let Some(rem) = pre_rem_bytes {
                    if wire_bytes_sent > rem && !upstream_error_redacted && !upstream_tool_error {
                        rebuilt_reply = json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "result": {}
                        });
                        if let Some(pr) = pruning_report.as_mut() {
                            pr.byte_budget_truncated = true;
                            pr.delivered_bytes = 2;
                            pr.records_after = 0;
                            pr.logical_records_delivered = 0;
                            pr.observed_entities_post_prune.clear();
                            pr.pruned_payload_blake3 = blake3::hash(b"{}").to_hex().to_string();
                        }
                        let (wb, wh) = measure_wire_frame(&rebuilt_reply);
                        wire_bytes_sent = wb;
                        wire_reply_blake3 = wh;
                    }
                }

                let upstream_failed = upstream_error_redacted || upstream_tool_error;

                // Stage observed entities ONLY when upstream succeeded (committed atomically with event)
                let mut staged_entities: Vec<(String, String)> = Vec::new();
                if !upstream_failed {
                    if let Some(ent) = &eval.referenced_entity {
                        staged_entities.push((ent.clone(), "request".to_string()));
                    }
                    if let Some(pr) = &pruning_report {
                        for ent in &pr.observed_entities_post_prune {
                            staged_entities.push((ent.clone(), "response_post_prune".to_string()));
                        }
                    }
                }

                // Compute post-call monotonic lease attenuation, cumulative debits & taint propagation
                let mut delta = AttenuationDelta::default();
                let mut should_attenuate = false;

                // Call budgets always decrement monotonically if configured (even on upstream error)
                if self
                    .lease_chain
                    .active()
                    .bounds
                    .remaining_global_calls
                    .is_some()
                    || self
                        .lease_chain
                        .active()
                        .bounds
                        .remaining_tool_calls
                        .contains_key(&tool_name)
                {
                    delta.decrement_tool_call = Some(tool_name.clone());
                    should_attenuate = true;
                }

                // Strict cumulative record budget debiting (honest even when --no-response-pruning)
                if let Some(rem_rec) = self
                    .lease_chain
                    .active()
                    .bounds
                    .remaining_cumulative_records
                {
                    if let Some(pr) = &pruning_report {
                        if pr.logical_records_delivered > 0 {
                            delta.debit_records = pr.logical_records_delivered;
                            should_attenuate = true;
                        }
                    } else if !self.config.enable_response_pruning && !upstream_failed {
                        let delivered = rebuilt_reply
                            .get("result")
                            .map_or(0, count_response_records_readonly)
                            .min(rem_rec);
                        if delivered > 0 {
                            delta.debit_records = delivered;
                            should_attenuate = true;
                        }
                    }
                }

                // Strict outbound wire-byte budget debiting (INCLUDING redacted upstream errors)
                if pre_rem_bytes.is_some() {
                    let payload_bytes = pruning_report.as_ref().map_or(0, |pr| pr.delivered_bytes);
                    let debit = wire_bytes_sent.max(payload_bytes);
                    if debit > 0 {
                        delta.debit_bytes = debit;
                        should_attenuate = true;
                    }
                }

                // Entity lock, post_call revocations/taints, and FSM advancement apply ONLY on success
                let mut staged_taints: Vec<(String, String)> = Vec::new();
                let fsm_state_after = if upstream_failed {
                    self.ledger.current_fsm_state().to_string()
                } else {
                    if self
                        .lease_chain
                        .active()
                        .bounds
                        .scope
                        .lock_entity_on_first_read
                    {
                        if let Some(ent) = &eval.referenced_entity {
                            let currently_wide = self
                                .lease_chain
                                .active()
                                .bounds
                                .scope
                                .allowed_entities
                                .as_ref()
                                .is_none_or(|s| s.len() > 1);
                            if currently_wide {
                                let mut singleton = BTreeSet::new();
                                singleton.insert(ent.clone());
                                delta.allowed_entities = Some(singleton);
                                should_attenuate = true;
                            }
                        }
                    }

                    let post_call_opt = self
                        .lease_chain
                        .active()
                        .bounds
                        .tools
                        .tool_rules
                        .get(&tool_name)
                        .and_then(|r| r.post_call.clone());

                    if let Some(post) = post_call_opt {
                        for label in &post.add_taint_labels {
                            staged_taints.push((label.clone(), tool_name.clone()));
                        }
                        if !post.revoke_tools.is_empty() {
                            delta.revoke_tools = post.revoke_tools;
                            should_attenuate = true;
                        }
                        if let Some(tight_rec) = post.tighten_max_records {
                            let current_max = self.lease_chain.active().bounds.data.max_records;
                            if current_max.is_none_or(|m| tight_rec < m) {
                                delta.max_records = Some(tight_rec);
                                should_attenuate = true;
                            }
                        }
                    }

                    eval.next_fsm_state
                };

                let attenuation = if should_attenuate {
                    Some((delta, format!("post_call_attenuation:{tool_name}")))
                } else {
                    None
                };

                let commit_res = self.commit_allowed_reply_or_expiry(
                    attenuation,
                    &staged_entities,
                    &staged_taints,
                    PendingLedgerEvent {
                        event_type: "tools/call".to_string(),
                        tool_name: Some(tool_name.clone()),
                        tool_args: Some(args.clone()),
                        fsm_state_after,
                        decision: EventDecision::Allowed,
                        drift_axes: BTreeSet::new(),
                        violations: Vec::new(),
                        args_hash: Some(args_hash.clone()),
                        pruning: pruning_report,
                        narrowing_hint: None,
                        pre_call_lease_hop: pre_call_hop,
                        wire: WireReplyMeta {
                            wire_bytes_sent,
                            wire_reply_blake3: Some(wire_reply_blake3),
                            upstream_error_redacted,
                            forwarded_args_hash: Some(forwarded_args_hash),
                            upstream_tool_error,
                            manifest_tools_stripped: 0,
                            eval_timestamp: Some(eval_now),
                        },
                    },
                )?;
                if let Err(late_now) = commit_res {
                    if !self.withhold_expired_tools_call(
                        client,
                        &id_val,
                        tool_name,
                        args,
                        args_hash,
                        pre_call_hop,
                        pre_rem_bytes,
                        late_now,
                        shutdown,
                    )? {
                        break;
                    }
                    continue;
                }

                if !write_client_checked(client, &rebuilt_reply, shutdown)? {
                    break;
                }
                continue;
            }

            // ------------------------------------------------------------------
            // 2. resources/list & resources/templates/list — gated, prefix-filtered & byte-debited
            // ------------------------------------------------------------------
            if method == "resources/list" || method == "resources/templates/list" {
                let now = self.monotonic_now();
                let allowed = {
                    let tools = &self.lease_chain.active().bounds.tools;
                    tools.allow_resources_read || tools.allowed_mcp_methods.contains(&method)
                };
                if !allowed {
                    let err_reply = json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "error": {
                            "code": -32603,
                            "message": format!("blocked_by_lease_policy: MCP method '{method}' is not permitted"),
                            "data": {
                                "status": "blocked_by_lease_policy",
                                "method": method,
                                "code": "mcp_method_blocked"
                            }
                        }
                    });
                    let (wire_bytes_sent, wire_reply_blake3) = measure_wire_frame(&err_reply);
                    self.record_blocked_mcp_method_with_wire(
                        &method,
                        None,
                        None,
                        None,
                        DriftAxis::Tool,
                        "mcp_method_blocked",
                        format!(
                            "MCP method '{method}' blocked by lease policy (allow_resources_read=false)"
                        ),
                        WireReplyMeta {
                            wire_bytes_sent,
                            wire_reply_blake3: Some(wire_reply_blake3),
                            ..WireReplyMeta::default()
                        },
                    )?;
                    if !write_client_checked(client, &err_reply, shutdown)? {
                        break;
                    }
                    continue;
                }

                if now > self.lease_chain.active().expires_at {
                    let err_reply = json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "error": {
                            "code": -32603,
                            "message": format!("blocked_by_lease_policy: lease expired before '{method}'"),
                            "data": {
                                "status": "blocked_by_lease_policy",
                                "method": method,
                                "code": "lease_expired"
                            }
                        }
                    });
                    let (wire_bytes_sent, wire_reply_blake3) = measure_wire_frame(&err_reply);
                    self.record_blocked_mcp_method_with_wire(
                        &method,
                        None,
                        None,
                        None,
                        DriftAxis::Time,
                        "lease_expired",
                        format!(
                            "capability lease expired at {}",
                            self.lease_chain.active().expires_at
                        ),
                        WireReplyMeta {
                            wire_bytes_sent,
                            wire_reply_blake3: Some(wire_reply_blake3),
                            ..WireReplyMeta::default()
                        },
                    )?;
                    if !write_client_checked(client, &err_reply, shutdown)? {
                        break;
                    }
                    continue;
                }

                if self
                    .lease_chain
                    .active()
                    .bounds
                    .remaining_cumulative_bytes
                    .is_some_and(|b| b < MIN_WIRE_FRAME_BYTES)
                {
                    let err_reply = json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "error": {
                            "code": -32603,
                            "message": format!("blocked_by_lease_policy: cumulative byte budget exhausted before '{method}'"),
                            "data": {
                                "status": "blocked_by_lease_policy",
                                "method": method,
                                "code": "cumulative_byte_budget_exhausted"
                            }
                        }
                    });
                    let (wire_bytes_sent, wire_reply_blake3) = measure_wire_frame(&err_reply);
                    self.record_blocked_mcp_method_with_wire(
                        &method,
                        None,
                        None,
                        None,
                        DriftAxis::Data,
                        "cumulative_byte_budget_exhausted",
                        format!(
                            "cumulative response byte budget is exhausted (< {MIN_WIRE_FRAME_BYTES} bytes remaining)"
                        ),
                        WireReplyMeta {
                            wire_bytes_sent,
                            wire_reply_blake3: Some(wire_reply_blake3),
                            ..WireReplyMeta::default()
                        },
                    )?;
                    if !write_client_checked(client, &err_reply, shutdown)? {
                        break;
                    }
                    continue;
                }

                let req_pii_blocked = self
                    .lease_chain
                    .active()
                    .bounds
                    .data
                    .pii_classes_blocked
                    .clone();
                let req_allow_sampling =
                    self.lease_chain.active().bounds.tools.allow_server_sampling;
                let canonical_req = reconstruct_canonical_non_tool_request(
                    &method,
                    &id_val,
                    &req,
                    &req_pii_blocked,
                    req_allow_sampling,
                );
                self.in_flight_call = Some(method.clone());
                if !write_server_checked(server, &canonical_req, shutdown)? {
                    break;
                }
                let Some(upstream_resp) =
                    self.forward_until_matching_id(client, server, &id_val, shutdown)?
                else {
                    break;
                };
                self.in_flight_call = None;

                let delivery_now = self.monotonic_now();
                let pre_hop = self.lease_chain.active().hop_index;
                let pre_rem_bytes = self.lease_chain.active().bounds.remaining_cumulative_bytes;

                if delivery_now > self.lease_chain.active().expires_at {
                    let req_val = json!(method);
                    if !self.withhold_expired_mcp_reply(
                        client,
                        &id_val,
                        method,
                        None,
                        None,
                        req_val,
                        pre_hop,
                        delivery_now,
                        shutdown,
                    )? {
                        break;
                    }
                    continue;
                }

                let allowed_prefixes = self
                    .lease_chain
                    .active()
                    .bounds
                    .scope
                    .allowed_prefixes
                    .clone();
                let pii_blocked = self
                    .lease_chain
                    .active()
                    .bounds
                    .data
                    .pii_classes_blocked
                    .clone();
                let (rebuilt_reply, stripped, upstream_error_redacted) =
                    if is_upstream_error_or_missing_result(&upstream_resp) {
                        (
                            redacted_upstream_error_fitting(&id_val, pre_rem_bytes),
                            0usize,
                            true,
                        )
                    } else {
                        let raw_res = upstream_resp.get("result").unwrap();
                        let (clean_res, mut stripped_cnt) = sanitize_resources_list_result(
                            &method,
                            raw_res,
                            allowed_prefixes.as_ref(),
                            &pii_blocked,
                        );
                        let rebuilt = fit_resources_list_reply_to_budget(
                            &id_val,
                            &method,
                            clean_res,
                            &mut stripped_cnt,
                            pre_rem_bytes,
                        );
                        (rebuilt, stripped_cnt, false)
                    };

                let (wire_bytes_sent, wire_reply_blake3) = measure_wire_frame(&rebuilt_reply);
                let attenuation = if pre_rem_bytes.is_some() && wire_bytes_sent > 0 {
                    Some((
                        AttenuationDelta {
                            debit_bytes: wire_bytes_sent,
                            ..Default::default()
                        },
                        format!("post_mcp_method_debit:{method}"),
                    ))
                } else {
                    None
                };
                let cur_state = self.ledger.current_fsm_state().to_string();
                let decision = if stripped > 0 {
                    EventDecision::FilteredManifest
                } else {
                    EventDecision::Allowed
                };
                let commit_res = self.commit_allowed_reply_or_expiry(
                    attenuation,
                    &[],
                    &[],
                    PendingLedgerEvent {
                        event_type: method.clone(),
                        tool_name: None,
                        tool_args: None,
                        fsm_state_after: cur_state,
                        decision,
                        drift_axes: BTreeSet::new(),
                        violations: Vec::new(),
                        args_hash: None,
                        pruning: None,
                        narrowing_hint: None,
                        pre_call_lease_hop: pre_hop,
                        wire: WireReplyMeta {
                            wire_bytes_sent,
                            wire_reply_blake3: Some(wire_reply_blake3),
                            upstream_error_redacted,
                            ..WireReplyMeta::default()
                        },
                    },
                )?;
                if let Err(late_now) = commit_res {
                    let req_val = json!(method);
                    if !self.withhold_expired_mcp_reply(
                        client, &id_val, method, None, None, req_val, pre_hop, late_now, shutdown,
                    )? {
                        break;
                    }
                    continue;
                }

                if !write_client_checked(client, &rebuilt_reply, shutdown)? {
                    break;
                }
                continue;
            }

            // ------------------------------------------------------------------
            // 3. resources/read — gated, prefix-checked, canonical-forwarded, response-pruned & byte-debited
            // ------------------------------------------------------------------
            if method == "resources/read" {
                let eval_now = self.monotonic_now();
                let params_obj = req.get("params").and_then(|v| v.as_object());
                let params_map: Map<String, Value> = params_obj.cloned().unwrap_or_default();
                let args_bytes = serde_json::to_vec(&params_map).unwrap_or_default();
                let args_hash = blake3::hash(&args_bytes).to_hex().to_string();
                let pre_hop = self.lease_chain.active().hop_index;

                let method_allowed = {
                    let tools = &self.lease_chain.active().bounds.tools;
                    tools.allow_resources_read
                        || tools.allowed_mcp_methods.contains("resources/read")
                };
                if !method_allowed {
                    let err_reply = json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "error": {
                            "code": -32603,
                            "message": "blocked_by_lease_policy: MCP method 'resources/read' is not permitted",
                            "data": {
                                "status": "blocked_by_lease_policy",
                                "method": "resources/read",
                                "code": "mcp_method_blocked"
                            }
                        }
                    });
                    let (wire_bytes_sent, wire_reply_blake3) = measure_wire_frame(&err_reply);
                    self.record_blocked_mcp_method_with_wire(
                        "resources/read",
                        None,
                        Some(params_map),
                        Some(args_hash),
                        DriftAxis::Tool,
                        "mcp_method_blocked",
                        "MCP method 'resources/read' blocked by lease policy (allow_resources_read=false)".into(),
                        WireReplyMeta {
                            wire_bytes_sent,
                            wire_reply_blake3: Some(wire_reply_blake3),
                            ..WireReplyMeta::default()
                        },
                    )?;
                    if !write_client_checked(client, &err_reply, shutdown)? {
                        break;
                    }
                    continue;
                }

                let mut drift_axes = BTreeSet::new();
                let mut violations = Vec::new();
                let raw_uri_opt = params_obj
                    .and_then(|p| p.get("uri"))
                    .and_then(|v| v.as_str())
                    .map(String::from);

                if params_obj.is_none() || raw_uri_opt.is_none() {
                    drift_axes.insert(DriftAxis::Tool);
                    violations.push(DriftViolation {
                        axis: DriftAxis::Tool,
                        argument: Some("uri".into()),
                        requested: req.get("params").cloned(),
                        code: "invalid_request_shape".into(),
                        detail: "resources/read requires a JSON object `params` with a string `uri` field".into(),
                    });
                }

                let uri = raw_uri_opt.clone().unwrap_or_default();

                if eval_now > self.lease_chain.active().expires_at {
                    drift_axes.insert(DriftAxis::Time);
                    violations.push(DriftViolation {
                        axis: DriftAxis::Time,
                        argument: None,
                        requested: Some(json!(uri)),
                        code: "lease_expired".into(),
                        detail: format!(
                            "capability lease expired at {}",
                            self.lease_chain.active().expires_at
                        ),
                    });
                }

                let mut normalized_path_opt = None;
                if let Some(ref raw_uri) = raw_uri_opt {
                    match check_normalized_resource_prefix(
                        raw_uri,
                        self.lease_chain
                            .active()
                            .bounds
                            .scope
                            .allowed_prefixes
                            .as_ref(),
                    ) {
                        Ok(norm_path) => normalized_path_opt = Some(norm_path),
                        Err(code) => {
                            drift_axes.insert(DriftAxis::Scope);
                            violations.push(DriftViolation {
                                axis: DriftAxis::Scope,
                                argument: Some("uri".into()),
                                requested: Some(json!(raw_uri)),
                                code: code.into(),
                                detail: format!(
                                    "resource URI '{raw_uri}' blocked by normalized prefix policy ({code})"
                                ),
                            });
                        }
                    }
                }

                if self
                    .lease_chain
                    .active()
                    .bounds
                    .remaining_cumulative_records
                    == Some(0)
                {
                    drift_axes.insert(DriftAxis::Data);
                    violations.push(DriftViolation {
                        axis: DriftAxis::Data,
                        argument: None,
                        requested: Some(json!(uri)),
                        code: "cumulative_record_budget_exhausted".into(),
                        detail:
                            "cumulative logical record budget is exhausted (0 records remaining)"
                                .into(),
                    });
                }

                if self
                    .lease_chain
                    .active()
                    .bounds
                    .remaining_cumulative_bytes
                    .is_some_and(|b| b < MIN_WIRE_FRAME_BYTES)
                {
                    drift_axes.insert(DriftAxis::Data);
                    violations.push(DriftViolation {
                        axis: DriftAxis::Data,
                        argument: None,
                        requested: Some(json!(uri)),
                        code: "cumulative_byte_budget_exhausted".into(),
                        detail: format!(
                            "cumulative response byte budget is exhausted (< {MIN_WIRE_FRAME_BYTES} bytes remaining)"
                        ),
                    });
                }

                if !violations.is_empty() {
                    sanitize_violations(&mut violations);
                    let cur_state = self.ledger.current_fsm_state().to_string();
                    let safe_uri = bound_error_snippet(&uri, 128);
                    let raw_err = json!({
                        "jsonrpc": "2.0",
                        "id": id_val,
                        "error": {
                            "code": -32603,
                            "message": format!("blocked_by_lease_policy: resources/read denied for '{safe_uri}'"),
                            "data": {
                                "status": "blocked_by_lease_policy",
                                "method": "resources/read",
                                "drift_axes": drift_axes,
                                "violations": violations
                            }
                        }
                    });
                    let err_reply = self.fit_blocked_reply_to_limits(
                        &id_val,
                        raw_err,
                        -32603,
                        "blocked_by_lease_policy: resources/read denied",
                    );
                    let (wire_bytes_sent, wire_reply_blake3) = measure_wire_frame(&err_reply);
                    self.ledger.append_event_with_wire(
                        eval_now,
                        "resources/read",
                        None,
                        Some(params_map),
                        cur_state,
                        EventDecision::Blocked,
                        drift_axes,
                        violations,
                        Some(args_hash),
                        None,
                        None,
                        pre_hop,
                        pre_hop,
                        WireReplyMeta {
                            wire_bytes_sent,
                            wire_reply_blake3: Some(wire_reply_blake3),
                            ..WireReplyMeta::default()
                        },
                    )?;
                    if !write_client_checked(client, &err_reply, shutdown)? {
                        break;
                    }
                    continue;
                }

                let normalized_path = normalized_path_opt.unwrap();
                let canonical_uri = canonicalize_resource_uri(&uri, normalized_path);
                let mut canonical_params = Map::new();
                canonical_params.insert("uri".into(), Value::String(canonical_uri.clone()));
                let forwarded_args_bytes =
                    serde_json::to_vec(&canonical_params).unwrap_or_default();
                let forwarded_args_hash = blake3::hash(&forwarded_args_bytes).to_hex().to_string();
                let canonical_req = json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "method": "resources/read",
                    "params": {
                        "uri": canonical_uri
                    }
                });

                self.in_flight_call = Some("resources/read".to_string());
                if !write_server_checked(server, &canonical_req, shutdown)? {
                    break;
                }
                let Some(upstream_resp) =
                    self.forward_until_matching_id(client, server, &id_val, shutdown)?
                else {
                    break;
                };
                self.in_flight_call = None;

                // Refresh pre_hop, monotonic timestamp, and remaining byte budget after any
                // interleaved server notifications or sampling/* requests debited bytes while in flight.
                // NEVER clamp to `.min(expires_at)`: withhold late upstream replies if lease expired!
                let delivery_now = self.monotonic_now();
                let pre_hop = self.lease_chain.active().hop_index;
                let pre_rem_bytes = self.lease_chain.active().bounds.remaining_cumulative_bytes;

                if delivery_now > self.lease_chain.active().expires_at {
                    if !self.withhold_expired_mcp_reply(
                        client,
                        &id_val,
                        "resources/read".to_string(),
                        Some(params_map),
                        Some(args_hash),
                        json!(uri),
                        pre_hop,
                        delivery_now,
                        shutdown,
                    )? {
                        break;
                    }
                    continue;
                }

                // Rebuild outbound reply strictly from known fields ONLY; redact upstream JSON-RPC errors
                let (mut rebuilt_reply, mut pruning_report, upstream_error_redacted) =
                    if is_upstream_error_or_missing_result(&upstream_resp) {
                        (
                            redacted_upstream_error_fitting(&id_val, pre_rem_bytes),
                            None,
                            true,
                        )
                    } else {
                        let mut res_val =
                            upstream_resp.get("result").cloned().unwrap_or(Value::Null);
                        let pr = if self.config.enable_response_pruning {
                            let prune_bounds = adjust_bounds_for_envelope(
                                &self.lease_chain.active().bounds,
                                &id_val,
                            );
                            Some(prune_mcp_resource_result_with_observed(
                                &canonical_uri,
                                &mut res_val,
                                &prune_bounds,
                                eval_now,
                                Some(self.ledger.observed_entities()),
                            ))
                        } else {
                            None
                        };
                        let rebuilt = json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "result": res_val
                        });
                        (rebuilt, pr, false)
                    };

                let (mut wire_bytes_sent, mut wire_reply_blake3) =
                    measure_wire_frame(&rebuilt_reply);

                if let Some(rem) = pre_rem_bytes {
                    if wire_bytes_sent > rem && !upstream_error_redacted {
                        rebuilt_reply = json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "result": {}
                        });
                        if let Some(pr) = pruning_report.as_mut() {
                            pr.byte_budget_truncated = true;
                            pr.delivered_bytes = 2;
                            pr.records_after = 0;
                            pr.logical_records_delivered = 0;
                            pr.observed_entities_post_prune.clear();
                            pr.pruned_payload_blake3 = blake3::hash(b"{}").to_hex().to_string();
                        }
                        let (wb, wh) = measure_wire_frame(&rebuilt_reply);
                        wire_bytes_sent = wb;
                        wire_reply_blake3 = wh;
                    }
                }

                let mut delta = AttenuationDelta::default();
                let mut should_attenuate = false;

                let mut staged_entities: Vec<(String, String)> = Vec::new();
                if let Some(pr) = &pruning_report {
                    if !upstream_error_redacted {
                        for ent in &pr.observed_entities_post_prune {
                            staged_entities.push((ent.clone(), "resource_post_prune".to_string()));
                        }
                    }
                }

                // Strict cumulative record budget debiting (honest even when --no-response-pruning)
                if let Some(rem_rec) = self
                    .lease_chain
                    .active()
                    .bounds
                    .remaining_cumulative_records
                {
                    if let Some(pr) = &pruning_report {
                        if pr.logical_records_delivered > 0 {
                            delta.debit_records = pr.logical_records_delivered;
                            should_attenuate = true;
                        }
                    } else if !self.config.enable_response_pruning && !upstream_error_redacted {
                        let delivered = rebuilt_reply
                            .get("result")
                            .map_or(0, count_response_records_readonly)
                            .min(rem_rec);
                        if delivered > 0 {
                            delta.debit_records = delivered;
                            should_attenuate = true;
                        }
                    }
                }

                // Always debit outbound wire bytes on resources/read (INCLUDING redacted upstream errors)
                if pre_rem_bytes.is_some() {
                    let payload_bytes = pruning_report.as_ref().map_or(0, |pr| pr.delivered_bytes);
                    let debit = wire_bytes_sent.max(payload_bytes);
                    if debit > 0 {
                        delta.debit_bytes = debit;
                        should_attenuate = true;
                    }
                }

                let attenuation = if should_attenuate {
                    Some((delta, format!("post_resource_read_debit:{canonical_uri}")))
                } else {
                    None
                };

                let cur_state = self.ledger.current_fsm_state().to_string();
                let commit_res = self.commit_allowed_reply_or_expiry(
                    attenuation,
                    &staged_entities,
                    &[],
                    PendingLedgerEvent {
                        event_type: "resources/read".to_string(),
                        tool_name: None,
                        tool_args: Some(params_map.clone()),
                        fsm_state_after: cur_state,
                        decision: EventDecision::Allowed,
                        drift_axes: BTreeSet::new(),
                        violations: Vec::new(),
                        args_hash: Some(args_hash.clone()),
                        pruning: pruning_report,
                        narrowing_hint: None,
                        pre_call_lease_hop: pre_hop,
                        wire: WireReplyMeta {
                            wire_bytes_sent,
                            wire_reply_blake3: Some(wire_reply_blake3),
                            upstream_error_redacted,
                            forwarded_args_hash: Some(forwarded_args_hash),
                            upstream_tool_error: false,
                            manifest_tools_stripped: 0,
                            eval_timestamp: None,
                        },
                    },
                )?;
                if let Err(late_now) = commit_res {
                    if !self.withhold_expired_mcp_reply(
                        client,
                        &id_val,
                        "resources/read".to_string(),
                        Some(params_map),
                        Some(args_hash),
                        json!(uri),
                        pre_hop,
                        late_now,
                        shutdown,
                    )? {
                        break;
                    }
                    continue;
                }

                if !write_client_checked(client, &rebuilt_reply, shutdown)? {
                    break;
                }
                continue;
            }

            // ------------------------------------------------------------------
            // 4. All other JSON-RPC methods (initialize, ping, tools/list, prompts/*, etc.)
            //    FAIL CLOSED unless explicitly listed in tools.allowed_mcp_methods!
            //    Client-originated `sampling/*` requests are ALWAYS blocked (server-to-client only).
            // ------------------------------------------------------------------
            if method.starts_with("sampling/")
                || !self
                    .lease_chain
                    .active()
                    .bounds
                    .tools
                    .allowed_mcp_methods
                    .contains(&method)
            {
                let safe_method = bound_error_snippet(&method, 128);
                let raw_err = json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "error": {
                        "code": -32601,
                        "message": format!("blocked_by_lease_policy: MCP method '{safe_method}' is not permitted"),
                        "data": {
                            "status": "blocked_by_lease_policy",
                            "method": safe_method,
                            "code": "mcp_method_blocked"
                        }
                    }
                });
                let err_reply = self.fit_blocked_reply_to_limits(
                    &id_val,
                    raw_err,
                    -32601,
                    "blocked_by_lease_policy: MCP method blocked",
                );
                let detail = if method.starts_with("sampling/") {
                    format!(
                        "client-originated MCP method '{safe_method}' is not permitted (sampling/* is server-to-client only)"
                    )
                } else {
                    format!(
                        "MCP method '{safe_method}' is not allowlisted in tools.allowed_mcp_methods"
                    )
                };
                let (wire_bytes_sent, wire_reply_blake3) = measure_wire_frame(&err_reply);
                self.record_blocked_mcp_method_with_wire(
                    "client/method_blocked",
                    Some(safe_method),
                    None,
                    None,
                    DriftAxis::Tool,
                    "mcp_method_blocked",
                    detail,
                    WireReplyMeta {
                        wire_bytes_sent,
                        wire_reply_blake3: Some(wire_reply_blake3),
                        ..WireReplyMeta::default()
                    },
                )?;
                if !write_client_checked(client, &err_reply, shutdown)? {
                    break;
                }
                continue;
            }

            if method == "initialize" && self.initialized {
                let err_reply = json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "error": {
                        "code": -32600,
                        "message": "blocked_by_lease_policy: duplicate initialize request is not permitted",
                        "data": {
                            "status": "blocked_by_lease_policy",
                            "method": "initialize",
                            "code": "duplicate_initialize_blocked"
                        }
                    }
                });
                let (wire_bytes_sent, wire_reply_blake3) = measure_wire_frame(&err_reply);
                self.record_blocked_mcp_method_with_wire(
                    "initialize",
                    None,
                    None,
                    None,
                    DriftAxis::Tool,
                    "duplicate_initialize_blocked",
                    "duplicate MCP initialize request blocked by lease policy (session already initialized)".into(),
                    WireReplyMeta {
                        wire_bytes_sent,
                        wire_reply_blake3: Some(wire_reply_blake3),
                        ..WireReplyMeta::default()
                    },
                )?;
                if !write_client_checked(client, &err_reply, shutdown)? {
                    break;
                }
                continue;
            }

            let now = self.monotonic_now();
            if now > self.lease_chain.active().expires_at {
                let err_reply = json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "error": {
                        "code": -32603,
                        "message": format!("blocked_by_lease_policy: lease expired before '{method}'"),
                        "data": {
                            "status": "blocked_by_lease_policy",
                            "method": method,
                            "code": "lease_expired"
                        }
                    }
                });
                let (wire_bytes_sent, wire_reply_blake3) = measure_wire_frame(&err_reply);
                self.record_blocked_mcp_method_with_wire(
                    &method,
                    None,
                    None,
                    None,
                    DriftAxis::Time,
                    "lease_expired",
                    format!(
                        "capability lease expired at {}",
                        self.lease_chain.active().expires_at
                    ),
                    WireReplyMeta {
                        wire_bytes_sent,
                        wire_reply_blake3: Some(wire_reply_blake3),
                        ..WireReplyMeta::default()
                    },
                )?;
                if !write_client_checked(client, &err_reply, shutdown)? {
                    break;
                }
                continue;
            }

            if self
                .lease_chain
                .active()
                .bounds
                .remaining_cumulative_bytes
                .is_some_and(|b| b < MIN_WIRE_FRAME_BYTES)
            {
                let err_reply = json!({
                    "jsonrpc": "2.0",
                    "id": id_val,
                    "error": {
                        "code": -32603,
                        "message": format!("blocked_by_lease_policy: cumulative byte budget exhausted before '{method}'"),
                        "data": {
                            "status": "blocked_by_lease_policy",
                            "method": method,
                            "code": "cumulative_byte_budget_exhausted"
                        }
                    }
                });
                let (wire_bytes_sent, wire_reply_blake3) = measure_wire_frame(&err_reply);
                self.record_blocked_mcp_method_with_wire(
                    &method,
                    None,
                    None,
                    None,
                    DriftAxis::Data,
                    "cumulative_byte_budget_exhausted",
                    format!(
                        "cumulative response byte budget is exhausted (< {MIN_WIRE_FRAME_BYTES} bytes remaining)"
                    ),
                    WireReplyMeta {
                        wire_bytes_sent,
                        wire_reply_blake3: Some(wire_reply_blake3),
                        ..WireReplyMeta::default()
                    },
                )?;
                if !write_client_checked(client, &err_reply, shutdown)? {
                    break;
                }
                continue;
            }

            // Reconstruct canonical outbound request for allowlisted non-tool MCP methods
            let req_pii_blocked = self
                .lease_chain
                .active()
                .bounds
                .data
                .pii_classes_blocked
                .clone();
            let req_allow_sampling = self.lease_chain.active().bounds.tools.allow_server_sampling;
            let canonical_req = reconstruct_canonical_non_tool_request(
                &method,
                &id_val,
                &req,
                &req_pii_blocked,
                req_allow_sampling,
            );
            self.in_flight_call = Some(method.clone());
            if !write_server_checked(server, &canonical_req, shutdown)? {
                break;
            }
            let Some(upstream_resp) =
                self.forward_until_matching_id(client, server, &id_val, shutdown)?
            else {
                break;
            };
            self.in_flight_call = None;

            let delivery_now = self.monotonic_now();
            let pre_hop = self.lease_chain.active().hop_index;
            let pre_rem_bytes = self.lease_chain.active().bounds.remaining_cumulative_bytes;

            if delivery_now > self.lease_chain.active().expires_at {
                let req_val = json!(method);
                if !self.withhold_expired_mcp_reply(
                    client,
                    &id_val,
                    method,
                    None,
                    None,
                    req_val,
                    pre_hop,
                    delivery_now,
                    shutdown,
                )? {
                    break;
                }
                continue;
            }

            let pii_blocked = self
                .lease_chain
                .active()
                .bounds
                .data
                .pii_classes_blocked
                .clone();

            // Rebuild outbound reply strictly from known fields ONLY; redact upstream JSON-RPC errors
            let (rebuilt_reply, decision, upstream_error_redacted, manifest_tools_stripped) =
                if is_upstream_error_or_missing_result(&upstream_resp) {
                    (
                        redacted_upstream_error_fitting(&id_val, pre_rem_bytes),
                        EventDecision::Allowed,
                        true,
                        0usize,
                    )
                } else {
                    let raw_result = upstream_resp.get("result").unwrap();
                    match method.as_str() {
                        "initialize" => {
                            let clean_init = sanitize_initialize_result(raw_result, &pii_blocked);
                            let rebuilt =
                                fit_initialize_reply_to_budget(&id_val, clean_init, pre_rem_bytes);
                            (rebuilt, EventDecision::Allowed, false, 0usize)
                        }
                        "ping" => {
                            let rebuilt = json!({
                                "jsonrpc": "2.0",
                                "id": id_val,
                                "result": {}
                            });
                            (rebuilt, EventDecision::Allowed, false, 0usize)
                        }
                        "tools/list" => {
                            let filter_tools = if self.config.enable_manifest_filtering
                                && self.lease_chain.active().bounds.tools.filter_manifest
                            {
                                Some(self.lease_chain.active().bounds.tools.allowed_tools.clone())
                            } else {
                                None
                            };
                            let (clean_manifest, mut stripped) = sanitize_tools_list_result(
                                raw_result,
                                filter_tools.as_ref(),
                                &pii_blocked,
                            );
                            let rebuilt = fit_tools_list_reply_to_budget(
                                &id_val,
                                clean_manifest,
                                &mut stripped,
                                pre_rem_bytes,
                            );
                            let dec = if stripped > 0 {
                                EventDecision::FilteredManifest
                            } else {
                                EventDecision::Allowed
                            };
                            (rebuilt, dec, false, stripped)
                        }
                        // Fail-closed: NEVER clone arbitrary raw upstream payloads on custom methods
                        _ => {
                            let rebuilt = json!({
                                "jsonrpc": "2.0",
                                "id": id_val,
                                "result": {}
                            });
                            (rebuilt, EventDecision::Allowed, false, 0usize)
                        }
                    }
                };

            let (wire_bytes_sent, wire_reply_blake3) = measure_wire_frame(&rebuilt_reply);
            let attenuation = if pre_rem_bytes.is_some() && wire_bytes_sent > 0 {
                Some((
                    AttenuationDelta {
                        debit_bytes: wire_bytes_sent,
                        ..Default::default()
                    },
                    format!("post_mcp_method_debit:{method}"),
                ))
            } else {
                None
            };
            let cur_state = self.ledger.current_fsm_state().to_string();
            let commit_res = self.commit_allowed_reply_or_expiry(
                attenuation,
                &[],
                &[],
                PendingLedgerEvent {
                    event_type: method.clone(),
                    tool_name: None,
                    tool_args: None,
                    fsm_state_after: cur_state,
                    decision,
                    drift_axes: BTreeSet::new(),
                    violations: Vec::new(),
                    args_hash: None,
                    pruning: None,
                    narrowing_hint: None,
                    pre_call_lease_hop: pre_hop,
                    wire: WireReplyMeta {
                        wire_bytes_sent,
                        wire_reply_blake3: Some(wire_reply_blake3),
                        upstream_error_redacted,
                        forwarded_args_hash: None,
                        upstream_tool_error: false,
                        manifest_tools_stripped,
                        eval_timestamp: None,
                    },
                },
            )?;
            if let Err(late_now) = commit_res {
                let req_val = json!(method);
                if !self.withhold_expired_mcp_reply(
                    client, &id_val, method, None, None, req_val, pre_hop, late_now, shutdown,
                )? {
                    break;
                }
                continue;
            }
            if method == "initialize" && !upstream_error_redacted {
                self.initialized = true;
            }

            if !write_client_checked(client, &rebuilt_reply, shutdown)? {
                break;
            }
        }

        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn record_blocked_mcp_method(
        &mut self,
        event_type: &str,
        tool_name: Option<String>,
        tool_args: Option<Map<String, Value>>,
        args_hash: Option<String>,
        axis: DriftAxis,
        code: &str,
        detail: String,
    ) -> Result<(), ProxyError> {
        self.record_blocked_mcp_method_with_wire(
            event_type,
            tool_name,
            tool_args,
            args_hash,
            axis,
            code,
            detail,
            WireReplyMeta::default(),
        )
    }

    /// Hard upper ceiling on any single blocked outbound JSON-RPC reply so oversized or
    /// multi-violation rejected requests can never amplify past `max_frame_bytes` or an
    /// active `remaining_cumulative_bytes` budget.
    fn fit_blocked_reply_to_limits(
        &self,
        id_val: &Value,
        candidate: Value,
        compact_code: i64,
        compact_msg: &str,
    ) -> Value {
        const MAX_BLOCKED_REPLY_BYTES: usize = 16 * 1024;
        let frame_cap = self
            .lease_chain
            .active()
            .bounds
            .data
            .max_frame_bytes
            .min(MAX_BLOCKED_REPLY_BYTES);
        let effective_cap = match self.lease_chain.active().bounds.remaining_cumulative_bytes {
            Some(rem) if rem >= MIN_WIRE_FRAME_BYTES => frame_cap.min(rem),
            _ => frame_cap,
        };
        if measure_wire_frame(&candidate).0 <= effective_cap {
            return candidate;
        }

        // Preserve machine-readable violation codes in a compact envelope when possible.
        let mut codes: Vec<Value> = Vec::new();
        if let Some(v_arr) = candidate
            .pointer("/result/structuredContent/violations")
            .or_else(|| candidate.pointer("/error/data/violations"))
            .and_then(|v| v.as_array())
        {
            for v in v_arr.iter().take(4) {
                if let Some(c) = v.get("code").and_then(|s| s.as_str()) {
                    codes.push(json!({ "code": c }));
                }
            }
        }
        if !codes.is_empty() && candidate.get("result").is_some() {
            let slim_body = json!({
                "status": "blocked_by_lease_policy",
                "violations": codes
            });
            let slim_mcp = json!({
                "jsonrpc": "2.0",
                "id": id_val,
                "result": {
                    "isError": true,
                    "structuredContent": slim_body
                }
            });
            if measure_wire_frame(&slim_mcp).0 <= effective_cap {
                return slim_mcp;
            }
        }

        let compact = json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "error": {
                "code": compact_code,
                "message": compact_msg
            }
        });
        if measure_wire_frame(&compact).0 <= effective_cap {
            return compact;
        }

        json!({
            "jsonrpc": "2.0",
            "id": id_val,
            "error": {
                "code": compact_code,
                "message": "Blocked"
            }
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn record_blocked_mcp_method_with_wire(
        &mut self,
        event_type: &str,
        tool_name: Option<String>,
        tool_args: Option<Map<String, Value>>,
        args_hash: Option<String>,
        axis: DriftAxis,
        code: &str,
        detail: String,
        wire: WireReplyMeta,
    ) -> Result<(), ProxyError> {
        let now = self.monotonic_now();
        let cur_state = self.ledger.current_fsm_state().to_string();
        let hop = self.lease_chain.active().hop_index;
        let mut axes = BTreeSet::new();
        axes.insert(axis);
        let requested_label = tool_name.as_deref().unwrap_or(event_type);
        let mut violations = vec![DriftViolation {
            axis,
            argument: None,
            requested: Some(json!(requested_label)),
            code: code.to_string(),
            detail,
        }];
        sanitize_violations(&mut violations);
        let bounded_tool_name = tool_name.map(|t| bound_error_snippet(&t, 128));
        self.ledger.append_event_with_wire(
            now,
            event_type.to_string(),
            bounded_tool_name,
            tool_args,
            cur_state,
            EventDecision::Blocked,
            axes,
            violations,
            args_hash,
            None,
            None,
            hop,
            hop,
            wire,
        )?;
        Ok(())
    }

    fn abort_server_flood(
        &mut self,
        axis: DriftAxis,
        code: &str,
        detail: String,
    ) -> Result<(), ProxyError> {
        let in_flight = self.in_flight_call.take();
        self.record_blocked_mcp_method(
            "server/flood_aborted",
            in_flight,
            None,
            None,
            axis,
            code,
            detail,
        )
    }

    /// Read server->client messages until the response matching `expected_id` arrives.
    /// Intercepts and blocks unauthorized server-initiated JSON-RPC requests (`sampling/createMessage`,
    /// `roots/list`, etc.), enforces strict allowlisting + payload stripping on server notifications,
    /// and bounds non-matching/interleaved frames to prevent OOM/disk-DoS from rogue servers.
    fn forward_until_matching_id<C: JsonRpcTransport, S: JsonRpcTransport>(
        &mut self,
        client: &mut C,
        server: &mut S,
        expected_id: &Value,
        shutdown: &AtomicBool,
    ) -> Result<Option<Value>, ProxyError> {
        const MAX_NON_MATCHING_SERVER_FRAMES: usize = 64;
        const MAX_TOTAL_INTERLEAVED_SERVER_FRAMES: usize = 128;
        const MAX_SAMPLING_WAIT_NOTIFS: usize = 4;

        let mut non_matching_frames = 0usize;
        let mut total_interleaved_frames = 0usize;

        loop {
            if shutdown.load(Ordering::Relaxed) {
                return Ok(None);
            }
            if non_matching_frames > 0
                && self.monotonic_now() > self.lease_chain.active().expires_at
            {
                let exp = self.lease_chain.active().expires_at;
                self.abort_server_flood(
                    DriftAxis::Time,
                    "lease_expired",
                    format!(
                        "upstream wait aborted after {non_matching_frames} non-matching frames: capability lease expired at {exp}"
                    ),
                )?;
                return Ok(None);
            }
            let msg = match server.read_message() {
                Ok(Some(m)) => m,
                Ok(None) => return Ok(None),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                    if shutdown.load(Ordering::Relaxed) {
                        return Ok(None);
                    }
                    continue;
                }
                Err(e) => return Err(ProxyError::Io(e)),
            };

            // Reject non-object server frames (e.g., JSON-RPC 2.0 batch arrays smuggling sampling/*)
            if !msg.is_object() {
                self.record_blocked_mcp_method(
                    "server/non_object_frame",
                    None,
                    None,
                    None,
                    DriftAxis::Tool,
                    "server_batch_blocked",
                    "non-object / batch JSON-RPC frame from upstream server blocked by lease-proxy policy".into(),
                )?;
                non_matching_frames += 1;
                total_interleaved_frames += 1;
                if non_matching_frames >= MAX_NON_MATCHING_SERVER_FRAMES {
                    self.abort_server_flood(
                        DriftAxis::Tool,
                        "server_flood_aborted",
                        format!(
                            "upstream wait aborted after {MAX_NON_MATCHING_SERVER_FRAMES} non-matching server frames"
                        ),
                    )?;
                    return Ok(None);
                }
                continue;
            }

            // Normal JSON-RPC response matching our pending request id (must NOT carry `method`)
            if msg.get("id") == Some(expected_id) && msg.get("method").is_none() {
                return Ok(Some(msg));
            }

            // Any server->client message carrying `method` (either a server-initiated request with `id`
            // OR a server notification without `id`)
            if let Some(srv_method) = msg.get("method").and_then(|v| v.as_str()) {
                let srv_id = msg.get("id");
                // Server notifications (no `id` and `notifications/*`): strict allowlist + ZERO-params rebuild
                if srv_id.is_none() && srv_method.starts_with("notifications/") {
                    let notif_allowed = self
                        .lease_chain
                        .active()
                        .bounds
                        .tools
                        .allowed_server_notifications
                        .contains(srv_method);
                    let now = self.monotonic_now();
                    let cur_state = self.ledger.current_fsm_state().to_string();
                    let hop = self.lease_chain.active().hop_index;
                    if !notif_allowed {
                        let mut axes = BTreeSet::new();
                        axes.insert(DriftAxis::Tool);
                        let violations = vec![DriftViolation {
                            axis: DriftAxis::Tool,
                            argument: None,
                            requested: Some(json!(srv_method)),
                            code: "server_notification_dropped".into(),
                            detail: format!(
                                "server notification '{srv_method}' dropped by lease-proxy policy (not in tools.allowed_server_notifications)"
                            ),
                        }];
                        self.ledger.append_event_with_wire(
                            now,
                            "server/notification_dropped",
                            Some(srv_method.to_string()),
                            None,
                            cur_state,
                            EventDecision::Blocked,
                            axes,
                            violations,
                            None,
                            None,
                            None,
                            hop,
                            hop,
                            WireReplyMeta::default(),
                        )?;
                        non_matching_frames += 1;
                        total_interleaved_frames += 1;
                        if non_matching_frames >= MAX_NON_MATCHING_SERVER_FRAMES {
                            self.abort_server_flood(
                                DriftAxis::Tool,
                                "server_flood_aborted",
                                format!(
                                    "upstream wait aborted after {MAX_NON_MATCHING_SERVER_FRAMES} non-matching server frames"
                                ),
                            )?;
                            return Ok(None);
                        }
                        continue;
                    }

                    if now > self.lease_chain.active().expires_at {
                        let mut axes = BTreeSet::new();
                        axes.insert(DriftAxis::Time);
                        let violations = vec![DriftViolation {
                            axis: DriftAxis::Time,
                            argument: None,
                            requested: Some(json!(srv_method)),
                            code: "lease_expired".into(),
                            detail: format!(
                                "server notification '{srv_method}' dropped: capability lease expired"
                            ),
                        }];
                        self.ledger.append_event_with_wire(
                            now,
                            "server/notification_dropped",
                            Some(srv_method.to_string()),
                            None,
                            cur_state,
                            EventDecision::Blocked,
                            axes,
                            violations,
                            None,
                            None,
                            None,
                            hop,
                            hop,
                            WireReplyMeta::default(),
                        )?;
                        non_matching_frames += 1;
                        total_interleaved_frames += 1;
                        if non_matching_frames >= MAX_NON_MATCHING_SERVER_FRAMES {
                            self.abort_server_flood(
                                DriftAxis::Time,
                                "lease_expired",
                                format!(
                                    "upstream wait aborted after {MAX_NON_MATCHING_SERVER_FRAMES} non-matching server frames"
                                ),
                            )?;
                            return Ok(None);
                        }
                        continue;
                    }

                    // Explicitly allowlisted notification: rebuild with ZERO params payload
                    let stripped_notif = json!({
                        "jsonrpc": "2.0",
                        "method": srv_method
                    });
                    let (wire_bytes_sent, wire_reply_blake3) = measure_wire_frame(&stripped_notif);
                    let pre_rem_bytes = self.lease_chain.active().bounds.remaining_cumulative_bytes;
                    // Reserve MIN_WIRE_FRAME_BYTES for the pending in-flight reply so interleaved
                    // notifications can never overrun or starve the in-flight response.
                    if pre_rem_bytes.is_some_and(|rem| {
                        wire_bytes_sent.saturating_add(MIN_WIRE_FRAME_BYTES) > rem
                    }) {
                        let mut axes = BTreeSet::new();
                        axes.insert(DriftAxis::Data);
                        let violations = vec![DriftViolation {
                            axis: DriftAxis::Data,
                            argument: None,
                            requested: Some(json!(srv_method)),
                            code: "cumulative_byte_budget_exhausted".into(),
                            detail: format!(
                                "server notification '{srv_method}' dropped: {wire_bytes_sent} bytes would breach cumulative byte budget reserve"
                            ),
                        }];
                        self.ledger.append_event_with_wire(
                            now,
                            "server/notification_dropped",
                            Some(srv_method.to_string()),
                            None,
                            cur_state,
                            EventDecision::Blocked,
                            axes,
                            violations,
                            None,
                            None,
                            None,
                            hop,
                            hop,
                            WireReplyMeta::default(),
                        )?;
                        non_matching_frames += 1;
                        total_interleaved_frames += 1;
                        if non_matching_frames >= MAX_NON_MATCHING_SERVER_FRAMES {
                            self.abort_server_flood(
                                DriftAxis::Data,
                                "server_flood_aborted",
                                format!(
                                    "upstream wait aborted after {MAX_NON_MATCHING_SERVER_FRAMES} non-matching server frames"
                                ),
                            )?;
                            return Ok(None);
                        }
                        continue;
                    }
                    let attenuation = if pre_rem_bytes.is_some() && wire_bytes_sent > 0 {
                        Some((
                            AttenuationDelta {
                                debit_bytes: wire_bytes_sent,
                                ..Default::default()
                            },
                            format!("post_server_notification_debit:{srv_method}"),
                        ))
                    } else {
                        None
                    };
                    let commit_res = self.commit_allowed_reply_or_expiry(
                        attenuation,
                        &[],
                        &[],
                        PendingLedgerEvent {
                            event_type: "server/notification_forwarded".to_string(),
                            tool_name: Some(srv_method.to_string()),
                            tool_args: None,
                            fsm_state_after: cur_state.clone(),
                            decision: EventDecision::Allowed,
                            drift_axes: BTreeSet::new(),
                            violations: Vec::new(),
                            args_hash: None,
                            pruning: None,
                            narrowing_hint: None,
                            pre_call_lease_hop: hop,
                            wire: WireReplyMeta {
                                wire_bytes_sent,
                                wire_reply_blake3: Some(wire_reply_blake3),
                                ..WireReplyMeta::default()
                            },
                        },
                    )?;
                    if let Err(late_now) = commit_res {
                        let mut axes = BTreeSet::new();
                        axes.insert(DriftAxis::Time);
                        let violations = vec![DriftViolation {
                            axis: DriftAxis::Time,
                            argument: None,
                            requested: Some(json!(srv_method)),
                            code: "lease_expired".into(),
                            detail: format!(
                                "server notification '{srv_method}' dropped: capability lease expired before delivery"
                            ),
                        }];
                        self.ledger.append_event_with_wire(
                            late_now,
                            "server/notification_dropped",
                            Some(srv_method.to_string()),
                            None,
                            cur_state,
                            EventDecision::Blocked,
                            axes,
                            violations,
                            None,
                            None,
                            None,
                            hop,
                            hop,
                            WireReplyMeta::default(),
                        )?;
                        non_matching_frames += 1;
                        total_interleaved_frames += 1;
                        if non_matching_frames >= MAX_NON_MATCHING_SERVER_FRAMES {
                            self.abort_server_flood(
                                DriftAxis::Time,
                                "lease_expired",
                                format!(
                                    "upstream wait aborted after {MAX_NON_MATCHING_SERVER_FRAMES} non-matching server frames"
                                ),
                            )?;
                            return Ok(None);
                        }
                        continue;
                    }
                    if !write_client_checked(client, &stripped_notif, shutdown)? {
                        return Ok(None);
                    }
                    if let Some(ref tx) = self.sse_notify_tx {
                        let _ = tx.try_send(stripped_notif);
                    }
                    total_interleaved_frames += 1;
                    if total_interleaved_frames >= MAX_TOTAL_INTERLEAVED_SERVER_FRAMES {
                        self.abort_server_flood(
                            DriftAxis::Tool,
                            "server_flood_aborted",
                            format!(
                                "upstream wait aborted after {MAX_TOTAL_INTERLEAVED_SERVER_FRAMES} interleaved server frames"
                            ),
                        )?;
                        return Ok(None);
                    }
                    continue;
                }

                let allowed = srv_id.is_some()
                    && srv_method == "sampling/createMessage"
                    && self.lease_chain.active().bounds.tools.allow_server_sampling;

                if !allowed {
                    self.record_blocked_mcp_method(
                        "server/request_blocked",
                        Some(srv_method.to_string()),
                        None,
                        None,
                        DriftAxis::Tool,
                        "server_initiated_request_blocked",
                        format!(
                            "server-initiated MCP message '{srv_method}' blocked by lease-proxy policy"
                        ),
                    )?;
                    if let Some(id_val) = srv_id.filter(|v| is_valid_jsonrpc_id(v) || v.is_null()) {
                        let err_to_server = json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "error": {
                                "code": -32601,
                                "message": "server-initiated request blocked by lease-proxy policy"
                            }
                        });
                        if !write_server_checked(server, &err_to_server, shutdown)? {
                            return Ok(None);
                        }
                    }
                    non_matching_frames += 1;
                    total_interleaved_frames += 1;
                    if non_matching_frames >= MAX_NON_MATCHING_SERVER_FRAMES {
                        self.abort_server_flood(
                            DriftAxis::Tool,
                            "server_flood_aborted",
                            format!(
                                "upstream wait aborted after {MAX_NON_MATCHING_SERVER_FRAMES} non-matching server frames"
                            ),
                        )?;
                        return Ok(None);
                    }
                    continue;
                }

                let now = self.monotonic_now();
                if now > self.lease_chain.active().expires_at {
                    self.record_blocked_mcp_method(
                        "server/request_blocked",
                        Some(srv_method.to_string()),
                        None,
                        None,
                        DriftAxis::Time,
                        "lease_expired",
                        format!(
                            "server-initiated request '{srv_method}' blocked: capability lease expired"
                        ),
                    )?;
                    if let Some(id_val) = srv_id.filter(|v| is_valid_jsonrpc_id(v) || v.is_null()) {
                        let err_to_server = json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "error": {
                                "code": -32603,
                                "message": "server-initiated request blocked: lease expired"
                            }
                        });
                        if !write_server_checked(server, &err_to_server, shutdown)? {
                            return Ok(None);
                        }
                    }
                    non_matching_frames += 1;
                    total_interleaved_frames += 1;
                    if non_matching_frames >= MAX_NON_MATCHING_SERVER_FRAMES {
                        self.abort_server_flood(
                            DriftAxis::Time,
                            "lease_expired",
                            format!(
                                "upstream wait aborted after {MAX_NON_MATCHING_SERVER_FRAMES} non-matching server frames"
                            ),
                        )?;
                        return Ok(None);
                    }
                    continue;
                }

                // Rebuild allowed server-initiated request from known JSON-RPC fields only,
                // validating `srv_id` (scalar integer or control-free string <= 56 B, no PII)
                // and PII-redacting/bounding `params` (stripping `_meta`, clamping `includeContext`,
                // blocking non-text content, and capping serialized payload bytes).
                let pii_blocked = self
                    .lease_chain
                    .active()
                    .bounds
                    .data
                    .pii_classes_blocked
                    .clone();
                let id_ok = srv_id.is_some_and(|id_val| {
                    if !is_valid_jsonrpc_id(id_val) {
                        return false;
                    }
                    if let Value::Number(n) = id_val {
                        if pii_blocked.contains(&PiiClass::CreditCard)
                            && is_luhn_credit_card_number(n)
                        {
                            return false;
                        }
                    }
                    let id_text = match id_val {
                        Value::String(s) => s.clone(),
                        other => other.to_string(),
                    };
                    let mut pii_hits = 0usize;
                    let _ = redact_pii_string(&id_text, &pii_blocked, &mut pii_hits);
                    pii_hits == 0
                });
                if !id_ok {
                    self.record_blocked_mcp_method(
                        "server/request_blocked",
                        Some(srv_method.to_string()),
                        None,
                        None,
                        DriftAxis::Data,
                        "invalid_server_request_shape",
                        format!(
                            "server-initiated request '{srv_method}' blocked: invalid or PII-bearing JSON-RPC id"
                        ),
                    )?;
                    if let Some(id_val) = srv_id.filter(|v| is_valid_jsonrpc_id(v)) {
                        let err_to_server = json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "error": {
                                "code": -32600,
                                "message": "server-initiated request blocked: invalid JSON-RPC id"
                            }
                        });
                        if !write_server_checked(server, &err_to_server, shutdown)? {
                            return Ok(None);
                        }
                    }
                    non_matching_frames += 1;
                    total_interleaved_frames += 1;
                    if non_matching_frames >= MAX_NON_MATCHING_SERVER_FRAMES {
                        self.abort_server_flood(
                            DriftAxis::Data,
                            "server_flood_aborted",
                            format!(
                                "upstream wait aborted after {MAX_NON_MATCHING_SERVER_FRAMES} non-matching server frames"
                            ),
                        )?;
                        return Ok(None);
                    }
                    continue;
                }
                let max_text_bytes = self.lease_chain.active().bounds.data.max_text_bytes;
                let block_non_text_content =
                    self.lease_chain.active().bounds.data.block_non_text_content;
                let allow_resources_read =
                    self.lease_chain.active().bounds.tools.allow_resources_read;
                let allowed_prefixes = self
                    .lease_chain
                    .active()
                    .bounds
                    .scope
                    .allowed_prefixes
                    .clone();
                let mut rebuilt_srv_req = Map::new();
                rebuilt_srv_req.insert("jsonrpc".into(), json!("2.0"));
                if let Some(id_val) = srv_id {
                    rebuilt_srv_req.insert("id".into(), id_val.clone());
                }
                rebuilt_srv_req.insert("method".into(), json!(srv_method));
                if let Some(params_val) = msg.get("params").filter(|v| v.is_object()) {
                    let clean_params = sanitize_sampling_params(
                        params_val,
                        &pii_blocked,
                        max_text_bytes,
                        block_non_text_content,
                        allow_resources_read,
                        allowed_prefixes.as_ref(),
                        true,
                    );
                    rebuilt_srv_req.insert("params".into(), clean_params);
                }
                let rebuilt_frame = Value::Object(rebuilt_srv_req);
                let (wire_bytes_sent, wire_reply_blake3) = measure_wire_frame(&rebuilt_frame);
                let pre_rem_bytes = self.lease_chain.active().bounds.remaining_cumulative_bytes;
                if pre_rem_bytes
                    .is_some_and(|rem| wire_bytes_sent.saturating_add(MIN_WIRE_FRAME_BYTES) > rem)
                {
                    self.record_blocked_mcp_method(
                        "server/request_blocked",
                        Some(srv_method.to_string()),
                        None,
                        None,
                        DriftAxis::Data,
                        "cumulative_byte_budget_exhausted",
                        format!(
                            "server-initiated request '{srv_method}' blocked: {wire_bytes_sent} bytes exceeds remaining cumulative byte budget reserve"
                        ),
                    )?;
                    if let Some(id_val) = srv_id.filter(|v| is_valid_jsonrpc_id(v)) {
                        let err_to_server = json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "error": {
                                "code": -32603,
                                "message": "server-initiated request blocked by cumulative byte budget"
                            }
                        });
                        if !write_server_checked(server, &err_to_server, shutdown)? {
                            return Ok(None);
                        }
                    }
                    non_matching_frames += 1;
                    total_interleaved_frames += 1;
                    if non_matching_frames >= MAX_NON_MATCHING_SERVER_FRAMES {
                        self.abort_server_flood(
                            DriftAxis::Data,
                            "server_flood_aborted",
                            format!(
                                "upstream wait aborted after {MAX_NON_MATCHING_SERVER_FRAMES} non-matching server frames"
                            ),
                        )?;
                        return Ok(None);
                    }
                    continue;
                }
                let cur_state = self.ledger.current_fsm_state().to_string();
                let pre_hop = self.lease_chain.active().hop_index;
                let attenuation = if pre_rem_bytes.is_some() && wire_bytes_sent > 0 {
                    Some((
                        AttenuationDelta {
                            debit_bytes: wire_bytes_sent,
                            ..Default::default()
                        },
                        format!("post_server_request_debit:{srv_method}"),
                    ))
                } else {
                    None
                };
                let commit_res = self.commit_allowed_reply_or_expiry(
                    attenuation,
                    &[],
                    &[],
                    PendingLedgerEvent {
                        event_type: srv_method.to_string(),
                        tool_name: None,
                        tool_args: None,
                        fsm_state_after: cur_state,
                        decision: EventDecision::Allowed,
                        drift_axes: BTreeSet::new(),
                        violations: Vec::new(),
                        args_hash: None,
                        pruning: None,
                        narrowing_hint: None,
                        pre_call_lease_hop: pre_hop,
                        wire: WireReplyMeta {
                            wire_bytes_sent,
                            wire_reply_blake3: Some(wire_reply_blake3),
                            ..WireReplyMeta::default()
                        },
                    },
                )?;
                if commit_res.is_err() {
                    self.record_blocked_mcp_method(
                        "server/request_blocked",
                        Some(srv_method.to_string()),
                        None,
                        None,
                        DriftAxis::Time,
                        "lease_expired",
                        format!(
                            "server-initiated request '{srv_method}' blocked: capability lease expired before delivery"
                        ),
                    )?;
                    if let Some(id_val) = srv_id.filter(|v| is_valid_jsonrpc_id(v) || v.is_null()) {
                        let err_to_server = json!({
                            "jsonrpc": "2.0",
                            "id": id_val,
                            "error": {
                                "code": -32603,
                                "message": "server-initiated request blocked: lease expired"
                            }
                        });
                        if !write_server_checked(server, &err_to_server, shutdown)? {
                            return Ok(None);
                        }
                    }
                    non_matching_frames += 1;
                    total_interleaved_frames += 1;
                    if non_matching_frames >= MAX_NON_MATCHING_SERVER_FRAMES {
                        self.abort_server_flood(
                            DriftAxis::Time,
                            "lease_expired",
                            format!(
                                "upstream wait aborted after {MAX_NON_MATCHING_SERVER_FRAMES} non-matching server frames"
                            ),
                        )?;
                        return Ok(None);
                    }
                    continue;
                }
                if !write_client_checked(client, &rebuilt_frame, shutdown)? {
                    return Ok(None);
                }

                // Wait for the client's JSON-RPC response matching this server-initiated
                // `sampling/createMessage` request and forward a canonically sanitized reply
                // back to the upstream server so bidirectional sampling completes without deadlock.
                let pending_srv_id = srv_id.unwrap().clone();
                let mut unexpected_client_msgs = 0usize;
                let mut sampling_wait_notifs = 0usize;
                const MAX_UNEXPECTED_CLIENT_MSGS: usize = 8;
                loop {
                    if shutdown.load(Ordering::Relaxed) {
                        return Ok(None);
                    }
                    if self.monotonic_now() > self.lease_chain.active().expires_at {
                        self.record_blocked_mcp_method(
                            "client/sampling_aborted",
                            Some("sampling/createMessage".to_string()),
                            None,
                            None,
                            DriftAxis::Time,
                            "lease_expired",
                            format!(
                                "client sampling wait aborted: capability lease expired at {}",
                                self.lease_chain.active().expires_at
                            ),
                        )?;
                        let abort_err = json!({
                            "jsonrpc": "2.0",
                            "id": pending_srv_id,
                            "error": {
                                "code": -32000,
                                "message": "Client sampling request aborted: lease expired"
                            }
                        });
                        if !write_server_checked(server, &abort_err, shutdown)? {
                            return Ok(None);
                        }
                        break;
                    }
                    let client_msg = match client.read_message() {
                        Ok(Some(m)) => m,
                        Ok(None) => return Ok(None),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                            if shutdown.load(Ordering::Relaxed) {
                                return Ok(None);
                            }
                            continue;
                        }
                        Err(e) => return Err(ProxyError::Io(e)),
                    };
                    let msg_now = self.monotonic_now();
                    if msg_now > self.lease_chain.active().expires_at {
                        self.record_blocked_mcp_method(
                            "client/sampling_aborted",
                            Some("sampling/createMessage".to_string()),
                            None,
                            None,
                            DriftAxis::Time,
                            "lease_expired",
                            format!(
                                "client sampling wait aborted: capability lease expired at {}",
                                self.lease_chain.active().expires_at
                            ),
                        )?;
                        let abort_err = json!({
                            "jsonrpc": "2.0",
                            "id": pending_srv_id,
                            "error": {
                                "code": -32000,
                                "message": "Client sampling request aborted: lease expired"
                            }
                        });
                        if !write_server_checked(server, &abort_err, shutdown)? {
                            return Ok(None);
                        }
                        break;
                    }
                    if client_msg.is_object()
                        && client_msg.get("id") == Some(&pending_srv_id)
                        && client_msg.get("method").is_none()
                    {
                        let clean_sampling_resp = if let Some(res) = client_msg
                            .get("result")
                            .filter(|_| client_msg.get("error").is_none_or(Value::is_null))
                        {
                            json!({
                                "jsonrpc": "2.0",
                                "id": pending_srv_id,
                                "result": sanitize_sampling_params(
                                    res,
                                    &pii_blocked,
                                    max_text_bytes,
                                    block_non_text_content,
                                    allow_resources_read,
                                    allowed_prefixes.as_ref(),
                                    false,
                                )
                            })
                        } else {
                            json!({
                                "jsonrpc": "2.0",
                                "id": pending_srv_id,
                                "error": {
                                    "code": -32000,
                                    "message": "Client sampling request declined"
                                }
                            })
                        };
                        let resp_bytes =
                            serde_json::to_vec(&clean_sampling_resp).unwrap_or_default();
                        let resp_hash = blake3::hash(&resp_bytes).to_hex().to_string();
                        let cur_state = self.ledger.current_fsm_state().to_string();
                        let hop = self.lease_chain.active().hop_index;
                        let commit_res = self.commit_allowed_reply_or_expiry(
                            None,
                            &[],
                            &[],
                            PendingLedgerEvent {
                                event_type: "client/sampling_response".to_string(),
                                tool_name: Some("sampling/createMessage".to_string()),
                                tool_args: None,
                                fsm_state_after: cur_state,
                                decision: EventDecision::Allowed,
                                drift_axes: BTreeSet::new(),
                                violations: Vec::new(),
                                args_hash: None,
                                pruning: None,
                                narrowing_hint: None,
                                pre_call_lease_hop: hop,
                                wire: WireReplyMeta {
                                    wire_bytes_sent: 0,
                                    forwarded_args_hash: Some(resp_hash),
                                    ..WireReplyMeta::default()
                                },
                            },
                        )?;
                        if commit_res.is_err() {
                            self.record_blocked_mcp_method(
                                "client/sampling_aborted",
                                Some("sampling/createMessage".to_string()),
                                None,
                                None,
                                DriftAxis::Time,
                                "lease_expired",
                                format!(
                                    "client sampling response aborted: capability lease expired at {}",
                                    self.lease_chain.active().expires_at
                                ),
                            )?;
                            let abort_err = json!({
                                "jsonrpc": "2.0",
                                "id": pending_srv_id,
                                "error": {
                                    "code": -32000,
                                    "message": "Client sampling request aborted: lease expired"
                                }
                            });
                            if !write_server_checked(server, &abort_err, shutdown)? {
                                return Ok(None);
                            }
                            break;
                        }
                        if !write_server_checked(server, &clean_sampling_resp, shutdown)? {
                            return Ok(None);
                        }
                        break;
                    }
                    if client_msg.is_object()
                        && client_msg.get("id").is_none()
                        && client_msg.get("method").is_some()
                    {
                        let notif_method = client_msg
                            .get("method")
                            .and_then(|v| v.as_str())
                            .unwrap_or("");
                        let is_allowlisted_notif = matches!(
                            notif_method,
                            "notifications/initialized" | "notifications/cancelled"
                        );
                        if is_allowlisted_notif && sampling_wait_notifs >= MAX_SAMPLING_WAIT_NOTIFS
                        {
                            let cur_state = self.ledger.current_fsm_state().to_string();
                            let hop = self.lease_chain.active().hop_index;
                            let mut axes = BTreeSet::new();
                            axes.insert(DriftAxis::Tool);
                            let violations = vec![DriftViolation {
                                axis: DriftAxis::Tool,
                                argument: None,
                                requested: Some(json!(notif_method)),
                                code: "sampling_wait_notification_cap".into(),
                                detail: format!(
                                    "client notification '{notif_method}' blocked during sampling wait: exceeded cap ({MAX_SAMPLING_WAIT_NOTIFS})"
                                ),
                            }];
                            self.ledger.append_event_with_wire(
                                msg_now,
                                "client/notification_blocked",
                                Some(notif_method.to_string()),
                                None,
                                cur_state,
                                EventDecision::Blocked,
                                axes,
                                violations,
                                None,
                                None,
                                None,
                                hop,
                                hop,
                                WireReplyMeta::default(),
                            )?;
                            unexpected_client_msgs += 1;
                        } else {
                            match self.handle_client_notification(
                                &client_msg,
                                server,
                                msg_now,
                                Some(expected_id),
                                shutdown,
                            )? {
                                ClientNotifOutcome::Forwarded => {
                                    sampling_wait_notifs += 1;
                                    continue;
                                }
                                ClientNotifOutcome::Blocked => {
                                    unexpected_client_msgs += 1;
                                }
                                ClientNotifOutcome::Shutdown => return Ok(None),
                            }
                        }
                        if unexpected_client_msgs >= MAX_UNEXPECTED_CLIENT_MSGS {
                            self.record_blocked_mcp_method(
                                "client/sampling_aborted",
                                Some("sampling/createMessage".to_string()),
                                None,
                                None,
                                DriftAxis::Tool,
                                "sampling_aborted_unexpected_messages",
                                format!(
                                    "client sampling wait aborted after {MAX_UNEXPECTED_CLIENT_MSGS} unexpected client messages"
                                ),
                            )?;
                            let decline_err = json!({
                                "jsonrpc": "2.0",
                                "id": pending_srv_id,
                                "error": {
                                    "code": -32000,
                                    "message": "Client sampling request declined"
                                }
                            });
                            if !write_server_checked(server, &decline_err, shutdown)? {
                                return Ok(None);
                            }
                            break;
                        }
                        continue;
                    }
                    unexpected_client_msgs += 1;
                    let stray_req = client_msg.as_object().and_then(|obj| {
                        match (obj.get("method"), obj.get("id")) {
                            (Some(m), Some(req_id)) => Some((m, req_id)),
                            _ => None,
                        }
                    });
                    if let Some((stray_method_val, req_id)) = stray_req {
                        let opt_stray_method = stray_method_val
                            .as_str()
                            .filter(|s| !s.is_empty())
                            .map(String::from);
                        let safe_id = if is_valid_jsonrpc_id(req_id) {
                            req_id.clone()
                        } else {
                            Value::Null
                        };
                        let stray_err = json!({
                            "jsonrpc": "2.0",
                            "id": safe_id,
                            "error": {
                                "code": -32603,
                                "message": "pending server sampling/createMessage request must be answered first"
                            }
                        });
                        let (measured_bytes, measured_hash) = measure_wire_frame(&stray_err);
                        let pre_hop = self.lease_chain.active().hop_index;
                        let pre_rem_bytes =
                            self.lease_chain.active().bounds.remaining_cumulative_bytes;
                        let can_send = pre_rem_bytes.is_none_or(|rem| {
                            measured_bytes.saturating_add(MIN_WIRE_FRAME_BYTES) <= rem
                        });
                        let cur_state = self.ledger.current_fsm_state().to_string();
                        let mut axes = BTreeSet::new();
                        axes.insert(DriftAxis::Tool);
                        let mut violations = vec![DriftViolation {
                            axis: DriftAxis::Tool,
                            argument: None,
                            requested: opt_stray_method.as_ref().map(|m| json!(m)),
                            code: "sampling_stray_request_blocked".into(),
                            detail: "stray client JSON-RPC request blocked while server sampling/createMessage is pending".into(),
                        }];
                        sanitize_violations(&mut violations);
                        if can_send {
                            let attenuation = if pre_rem_bytes.is_some() && measured_bytes > 0 {
                                Some((
                                    AttenuationDelta {
                                        debit_bytes: measured_bytes,
                                        ..Default::default()
                                    },
                                    "post_sampling_stray_debit".to_string(),
                                ))
                            } else {
                                None
                            };
                            let commit_res = self.commit_allowed_reply_or_expiry(
                                attenuation,
                                &[],
                                &[],
                                PendingLedgerEvent {
                                    event_type: "client/sampling_stray_blocked".to_string(),
                                    tool_name: opt_stray_method
                                        .map(|t| bound_error_snippet(&t, 128)),
                                    tool_args: None,
                                    fsm_state_after: cur_state,
                                    decision: EventDecision::Blocked,
                                    drift_axes: axes,
                                    violations,
                                    args_hash: None,
                                    pruning: None,
                                    narrowing_hint: None,
                                    pre_call_lease_hop: pre_hop,
                                    wire: WireReplyMeta {
                                        wire_bytes_sent: measured_bytes,
                                        wire_reply_blake3: Some(measured_hash),
                                        ..WireReplyMeta::default()
                                    },
                                },
                            )?;
                            if commit_res.is_err() {
                                self.record_blocked_mcp_method(
                                    "client/sampling_aborted",
                                    Some("sampling/createMessage".to_string()),
                                    None,
                                    None,
                                    DriftAxis::Time,
                                    "lease_expired",
                                    format!(
                                        "client sampling wait aborted: capability lease expired at {} before stray-request error delivery",
                                        self.lease_chain.active().expires_at
                                    ),
                                )?;
                                let abort_err = json!({
                                    "jsonrpc": "2.0",
                                    "id": pending_srv_id,
                                    "error": {
                                        "code": -32000,
                                        "message": "Client sampling request aborted: lease expired"
                                    }
                                });
                                if !write_server_checked(server, &abort_err, shutdown)? {
                                    return Ok(None);
                                }
                                break;
                            }
                            if !write_client_checked(client, &stray_err, shutdown)? {
                                return Ok(None);
                            }
                        } else {
                            self.ledger.append_event_with_wire(
                                msg_now,
                                "client/sampling_stray_blocked",
                                opt_stray_method.map(|t| bound_error_snippet(&t, 128)),
                                None,
                                cur_state,
                                EventDecision::Blocked,
                                axes,
                                violations,
                                None,
                                None,
                                None,
                                pre_hop,
                                pre_hop,
                                WireReplyMeta::default(),
                            )?;
                        }
                    } else {
                        let hop = self.lease_chain.active().hop_index;
                        let cur_state = self.ledger.current_fsm_state().to_string();
                        let mut axes = BTreeSet::new();
                        axes.insert(DriftAxis::Tool);
                        let violations = vec![DriftViolation {
                            axis: DriftAxis::Tool,
                            argument: None,
                            requested: None,
                            code: "sampling_stray_frame_blocked".into(),
                            detail: "unexpected client JSON-RPC frame blocked while server sampling/createMessage is pending".into(),
                        }];
                        self.ledger.append_event_with_wire(
                            msg_now,
                            "client/sampling_stray_blocked",
                            None,
                            None,
                            cur_state,
                            EventDecision::Blocked,
                            axes,
                            violations,
                            None,
                            None,
                            None,
                            hop,
                            hop,
                            WireReplyMeta::default(),
                        )?;
                    }
                    if unexpected_client_msgs >= MAX_UNEXPECTED_CLIENT_MSGS {
                        self.record_blocked_mcp_method(
                            "client/sampling_aborted",
                            Some("sampling/createMessage".to_string()),
                            None,
                            None,
                            DriftAxis::Tool,
                            "sampling_aborted_unexpected_messages",
                            format!(
                                "client sampling wait aborted after {MAX_UNEXPECTED_CLIENT_MSGS} unexpected client messages"
                            ),
                        )?;
                        let decline_err = json!({
                            "jsonrpc": "2.0",
                            "id": pending_srv_id,
                            "error": {
                                "code": -32000,
                                "message": "Client sampling request declined"
                            }
                        });
                        if !write_server_checked(server, &decline_err, shutdown)? {
                            return Ok(None);
                        }
                        break;
                    }
                }
                total_interleaved_frames += 1;
                if total_interleaved_frames >= MAX_TOTAL_INTERLEAVED_SERVER_FRAMES {
                    self.abort_server_flood(
                        DriftAxis::Tool,
                        "server_flood_aborted",
                        format!(
                            "upstream wait aborted after {MAX_TOTAL_INTERLEAVED_SERVER_FRAMES} interleaved server frames"
                        ),
                    )?;
                    return Ok(None);
                }
                continue;
            }

            // Drop stray unmatched non-notification server frames rather than leaking them to client
            self.record_blocked_mcp_method(
                "server/unmatched_frame",
                None,
                None,
                None,
                DriftAxis::Tool,
                "server_unmatched_frame_blocked",
                "unmatched non-notification frame from upstream server blocked by lease-proxy policy".into(),
            )?;
            non_matching_frames += 1;
            total_interleaved_frames += 1;
            if non_matching_frames >= MAX_NON_MATCHING_SERVER_FRAMES {
                self.abort_server_flood(
                    DriftAxis::Tool,
                    "server_flood_aborted",
                    format!(
                        "upstream wait aborted after {MAX_NON_MATCHING_SERVER_FRAMES} non-matching server frames"
                    ),
                )?;
                return Ok(None);
            }
        }
    }
}
