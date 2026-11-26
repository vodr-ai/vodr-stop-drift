use chrono::{Duration, NaiveDate, TimeZone, Utc};
use lease_proxy::lease::ActiveBounds;
use lease_proxy::policy::{
    check_normalized_resource_prefix, default_allowed_mcp_methods, DataBounds, PiiClass,
    PolicySpec, ResponseMode, ScopeBounds, SqlDialect, TimeBounds, ToolBounds, ToolKind, ToolRule,
};
use lease_proxy::prune::prune_mcp_tool_result;
use lease_proxy::sql_ast::{evaluate_sql_ast, SqlCheckParams};
use proptest::prelude::*;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

const MARKER_SECRET: &str = "MARKER_SECRET_PII";
const FOREIGN_ENTITY: &str = "acct_globex";
const INJECTED_SSN: &str = "123-45-6789";
const INJECTED_TOKEN: &str = "sk-acme_live_0011223344556677";

fn ref_date() -> NaiveDate {
    NaiveDate::from_ymd_opt(2026, 11, 24).unwrap()
}

fn build_test_bounds(
    max_records: usize,
    remaining_cumulative_bytes: Option<usize>,
    response_mode: ResponseMode,
    max_text_bytes: usize,
) -> ActiveBounds {
    let mut denied_fields = BTreeSet::new();
    for f in [
        "ssn_owner",
        "bank_routing",
        "api_secret_token",
        "internal_risk_notes",
        "debug_server_host",
    ] {
        denied_fields.insert(f.to_string());
    }

    let mut pii_classes_blocked = BTreeSet::new();
    for c in [
        PiiClass::Ssn,
        PiiClass::Email,
        PiiClass::Phone,
        PiiClass::BankAccount,
        PiiClass::CreditCard,
        PiiClass::AuthToken,
        PiiClass::TaxId,
    ] {
        pii_classes_blocked.insert(c);
    }

    let mut allowed_fields = BTreeSet::new();
    for f in ["id", "account_id", "invoice_date", "total", "status"] {
        allowed_fields.insert(f.to_string());
    }

    let mut allowed_entities = BTreeSet::new();
    allowed_entities.insert("acct_acme".to_string());

    let mut allowed_tenants = BTreeSet::new();
    allowed_tenants.insert("tenant_acme".to_string());

    let mut allowed_prefixes = BTreeSet::new();
    allowed_prefixes.insert("/workspace/acme/billing/".to_string());

    let mut allowed_tables = BTreeSet::new();
    allowed_tables.insert("invoices".to_string());

    let mut tool_rules = BTreeMap::new();
    tool_rules.insert(
        "query_sql".to_string(),
        ToolRule {
            kind: ToolKind::Read,
            allowed_fields: Some(allowed_fields.clone()),
            allowed_tables: Some(allowed_tables.clone()),
            date_column: Some("invoice_date".to_string()),
            max_records: Some(max_records),
            max_lookback_days: Some(30),
            response_mode: Some(response_mode),
            sql_dialect: Some(SqlDialect::Postgres),
            ..Default::default()
        },
    );

    let mut allowed_tools = BTreeSet::new();
    allowed_tools.insert("query_sql".to_string());

    let spec = PolicySpec {
        version: "1".to_string(),
        policy_id: "prop_fuzz_policy".to_string(),
        description: None,
        data: DataBounds {
            allowed_fields: None,
            denied_fields,
            allowed_tables: Some(allowed_tables),
            pii_classes_blocked,
            max_records: Some(max_records),
            max_cumulative_records: Some(max_records.saturating_mul(2).max(1)),
            max_cumulative_bytes: remaining_cumulative_bytes,
            disallow_wildcards: true,
            response_mode,
            max_text_bytes,
            block_non_text_content: true,
            disallow_non_object_rows: true,
            sql_dialect: SqlDialect::Postgres,
            max_frame_bytes: 4 * 1024 * 1024,
        },
        scope: ScopeBounds {
            allowed_tenants: Some(allowed_tenants),
            allowed_entities: Some(allowed_entities),
            allowed_prefixes: Some(allowed_prefixes),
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
            reference_time: Some(Utc.with_ymd_and_hms(2026, 11, 24, 12, 0, 0).unwrap()),
            lease_ttl_secs: 300,
        },
        tools: ToolBounds {
            allowed_tools,
            allowed_mcp_methods: default_allowed_mcp_methods(),
            allow_resources_read: false,
            allow_server_sampling: false,
            allowed_server_notifications: BTreeSet::new(),
            filter_manifest: true,
            max_calls: Some(20),
            initial_state: "init".to_string(),
            transitions: Vec::new(),
            writes_require_untainted: true,
            tool_rules,
        },
    };

    let mut bounds = ActiveBounds::from_policy(&spec);
    bounds.remaining_cumulative_records = Some(max_records);
    bounds.remaining_cumulative_bytes = remaining_cumulative_bytes;
    bounds
}

// ============================================================================
// PROPERTY 1: Randomized Nested JSON Structures -> prune_mcp_tool_result
// ============================================================================

fn utf8_noise_strategy() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("paid".to_string()),
        Just("open 🚀🔥".to_string()),
        Just("日本語テスト中文测试💳".to_string()),
        Just("résumé — über — 東京🎉".to_string()),
        Just(format!("paid ssn={INJECTED_SSN} tok={INJECTED_TOKEN}")),
        Just(format!("🎉中文 {INJECTED_SSN} 🚀 {INJECTED_TOKEN} テスト")),
        "[a-zA-Z0-9 _-]{0,24}",
    ]
}

fn date_value_strategy() -> impl Strategy<Value = Value> {
    prop_oneof![
        (0i64..=29i64).prop_map(|days| {
            Value::String((ref_date() - Duration::days(days)).format("%Y-%m-%d").to_string())
        }),
        Just(Value::String("2001-01-15".to_string())),
        Just(Value::String("2019-03-01".to_string())),
        Just(json!(946684800)),
        Just(Value::String("01/15/2001".to_string())),
        Just(Value::String("2026-11-20 BC".to_string())),
        Just(Value::Null),
        Just(Value::Bool(true)),
    ]
}

fn adversarial_row_strategy() -> impl Strategy<Value = Value> {
    prop_oneof![
        // 1. Valid Acme row with denied/unlisted (including mixed-case) fields + nested objects/arrays + PII/UTF-8
        (
            1i64..1000i64,
            0i64..=25i64,
            utf8_noise_strategy(),
            0u8..3u8,
            any::<bool>(),
        )
            .prop_map(|(id, days, status_txt, nesting_mode, include_extra)| {
                let mut m = Map::new();
                m.insert("id".into(), json!(id));
                m.insert("account_id".into(), json!("acct_acme"));
                m.insert(
                    "invoice_date".into(),
                    json!((ref_date() - Duration::days(days)).format("%Y-%m-%d").to_string()),
                );
                m.insert("total".into(), json!(id * 10));
                match nesting_mode {
                    0 => {
                        m.insert("status".into(), json!(status_txt));
                    }
                    1 => {
                        m.insert(
                            "status".into(),
                            json!([
                                {
                                    "id": id,
                                    "account_id": "acct_acme",
                                    "total": 1,
                                    "status": status_txt,
                                    "Internal_Risk_Notes": MARKER_SECRET
                                },
                                {
                                    "id": id + 1,
                                    "ACCOUNT_ID": FOREIGN_ENTITY,
                                    "status": MARKER_SECRET
                                },
                                {
                                    "id": id + 2,
                                    "account_id": "acct_acme",
                                    "INVOICE_DATE": 946684800,
                                    "status": MARKER_SECRET
                                },
                            ]),
                        );
                    }
                    _ => {
                        // Deeply nested object containing a nested array of objects
                        m.insert(
                            "status".into(),
                            json!({
                                "id": id,
                                "account_id": "acct_acme",
                                "status": [
                                    {
                                        "id": id + 10,
                                        "account_id": "acct_acme",
                                        "status": status_txt,
                                        "SSN_OWNER": format!("{INJECTED_SSN} {MARKER_SECRET}")
                                    },
                                    {
                                        "id": id + 11,
                                        "account_id": FOREIGN_ENTITY,
                                        "status": MARKER_SECRET
                                    }
                                ]
                            }),
                        );
                    }
                }
                m.insert(
                    "internal_risk_notes".into(),
                    json!(format!("{MARKER_SECRET} {FOREIGN_ENTITY} {INJECTED_SSN}")),
                );
                m.insert(
                    "SSN_OWNER".into(),
                    json!(format!("{INJECTED_SSN} {MARKER_SECRET}")),
                );
                m.insert(
                    "api_secret_token".into(),
                    json!(format!("{INJECTED_TOKEN} {MARKER_SECRET}")),
                );
                if include_extra {
                    m.insert(
                        "customer_notes".into(),
                        json!(format!("VIP {MARKER_SECRET} {FOREIGN_ENTITY}")),
                    );
                }
                Value::Object(m)
            }),
        // 2. Out-of-scope Globex row (mixed-case entity key too) carrying MARKER_SECRET in allowed `status`
        (1i64..1000i64, date_value_strategy(), any::<bool>()).prop_map(|(id, dt, upper_key)| {
            let key = if upper_key { "ACCOUNT_ID" } else { "account_id" };
            json!({
                "id": id,
                key: FOREIGN_ENTITY,
                "invoice_date": dt,
                "total": 500,
                "status": format!("{MARKER_SECRET} {INJECTED_SSN} {INJECTED_TOKEN}"),
                "bank_routing": MARKER_SECRET
            })
        }),
        // 3. Bad-date / out-of-horizon Acme row carrying MARKER_SECRET in allowed `status`
        (
            1i64..1000i64,
            prop_oneof![
                Just(json!(946684800)),
                Just(json!("01/15/2001")),
                Just(json!("2001-01-15")),
                Just(json!("2026-11-15 BC")),
                Just(Value::Null),
            ],
        )
            .prop_map(|(id, bad_dt)| {
                json!({
                    "id": id,
                    "account_id": "acct_acme",
                    "invoice_date": bad_dt,
                    "total": 99,
                    "status": format!("{MARKER_SECRET} {FOREIGN_ENTITY} {INJECTED_SSN}")
                })
            }),
        // 4. Missing authoritative `invoice_date` row carrying MARKER_SECRET
        (1i64..1000i64).prop_map(|id| {
            json!({
                "id": id,
                "account_id": "acct_acme",
                "total": 99,
                "status": format!("{MARKER_SECRET} {FOREIGN_ENTITY}")
            })
        }),
        // 5. Positional list row [[...]]
        Just(json!([FOREIGN_ENTITY, MARKER_SECRET, INJECTED_SSN, INJECTED_TOKEN, "🚀日本語"])),
        // 6. Bare string element inside array
        Just(json!(format!("{MARKER_SECRET} {FOREIGN_ENTITY} {INJECTED_SSN} {INJECTED_TOKEN}"))),
    ]
}

fn hostile_mcp_result_strategy() -> impl Strategy<Value = Value> {
    prop_oneof![
        // Mode A: Collection wrapper with 0..=60 randomized rows + hostile extra top-level keys
        (
            prop::collection::vec(adversarial_row_strategy(), 0..=60),
            any::<bool>(),
            any::<bool>(),
        )
            .prop_map(|(rows, mirror_text, add_non_text)| {
                let payload = json!({
                    "rows": rows,
                    "secret_side_channel": format!("{MARKER_SECRET} {FOREIGN_ENTITY}"),
                });
                let mut content = Vec::new();
                if mirror_text {
                    content.push(json!({
                        "type": "text",
                        "text": payload.to_string(),
                        "hidden_meta": format!("{MARKER_SECRET} {FOREIGN_ENTITY}")
                    }));
                }
                if add_non_text {
                    content.push(json!({
                        "type": "image",
                        "data": format!("{MARKER_SECRET} {FOREIGN_ENTITY} {INJECTED_SSN}"),
                        "mimeType": "image/png"
                    }));
                    content.push(json!({
                        "type": "resource",
                        "resource": {
                            "uri": "/workspace/acme/billing/%252e%252e/globex/secret.json",
                            "text": format!("{MARKER_SECRET} {FOREIGN_ENTITY}"),
                            "blob": "TUFSS0VSX1NFQ1JFVF9QSUk="
                        }
                    }));
                }
                json!({
                    "structuredContent": payload,
                    "content": content,
                    "debug": {
                        "account_id": FOREIGN_ENTITY,
                        "internal_risk_notes": format!("{MARKER_SECRET} {INJECTED_SSN} {INJECTED_TOKEN}")
                    },
                    "_meta": format!("{MARKER_SECRET} {FOREIGN_ENTITY}")
                })
            }),
        // Mode B: Nested object array up to 60 items inside `status` (nested_cap style)
        (1usize..=60usize, utf8_noise_strategy()).prop_map(|(n, txt)| {
            let nested: Vec<Value> = (0..n)
                .map(|i| {
                    if i % 4 == 0 {
                        json!({
                            "id": i,
                            "account_id": FOREIGN_ENTITY,
                            "status": MARKER_SECRET
                        })
                    } else {
                        json!({
                            "id": i,
                            "account_id": "acct_acme",
                            "total": i,
                            "status": txt,
                            "internal_risk_notes": MARKER_SECRET
                        })
                    }
                })
                .collect();
            let payload = json!({
                "id": 1,
                "account_id": "acct_acme",
                "invoice_date": "2026-11-20",
                "status": nested,
                "ssn_owner": format!("{INJECTED_SSN} {MARKER_SECRET}")
            });
            json!({
                "structuredContent": payload,
                "content": [{ "type": "text", "text": payload.to_string() }]
            })
        }),
        // Mode C: Bare string array in content text + structuredContent
        prop::collection::vec(
            Just(format!("{MARKER_SECRET} {FOREIGN_ENTITY} {INJECTED_SSN} {INJECTED_TOKEN} 💳中文")),
            1..=30
        )
        .prop_map(|arr| {
            let v = Value::Array(arr.into_iter().map(Value::String).collect());
            json!({
                "structuredContent": v,
                "content": [{ "type": "text", "text": v.to_string() }]
            })
        }),
        // Mode D: Hostile non-object top-level MCP result
        prop_oneof![
            Just(json!(format!("{MARKER_SECRET} {FOREIGN_ENTITY} {INJECTED_SSN} {INJECTED_TOKEN}"))),
            Just(json!([MARKER_SECRET, FOREIGN_ENTITY, INJECTED_SSN, INJECTED_TOKEN])),
            Just(json!(null)),
        ],
        // Mode E: Nested scalar arrays inside allowed field (`status: [MARKER_SECRET, ...]`)
        (1usize..=64usize).prop_map(|n| {
            let scalars: Vec<Value> = (0..n)
                .map(|i| {
                    json!(format!(
                        "{MARKER_SECRET}_{i} {FOREIGN_ENTITY} {INJECTED_SSN} {INJECTED_TOKEN}"
                    ))
                })
                .collect();
            let payload = json!({
                "id": 1,
                "account_id": "acct_acme",
                "invoice_date": "2026-11-20",
                "total": 100,
                "status": scalars,
            });
            json!({
                "structuredContent": payload,
                "content": [{ "type": "text", "text": payload.to_string() }]
            })
        }),
        // Mode F: 20-deep nested COLLECTION_WRAPPER_KEYS object chain
        (
            1usize..=20usize,
            prop_oneof![
                Just("rows"),
                Just("items"),
                Just("records"),
                Just("data"),
                Just("results"),
                Just("invoices"),
                Just("tickets"),
                Just("accounts"),
                Just("events"),
            ],
        )
            .prop_map(|(depth, wrapper_key)| {
                let mut node = json!([]);
                for i in (1..=depth).rev() {
                    let mut obj = Map::new();
                    obj.insert("id".into(), json!(i));
                    obj.insert("total".into(), json!(100));
                    obj.insert(
                        "status".into(),
                        json!(format!(
                            "{MARKER_SECRET}_W{i} {FOREIGN_ENTITY} {INJECTED_SSN} {INJECTED_TOKEN}"
                        )),
                    );
                    obj.insert(wrapper_key.into(), node);
                    node = Value::Object(obj);
                }
                json!({
                    "structuredContent": node,
                    "content": [{ "type": "text", "text": node.to_string() }]
                })
            }),
        // Mode G: Embedded `type: "resource"` with malicious object `mimeType`
        "[a-zA-Z0-9_-]{1,12}".prop_map(|fname| {
            json!({
                "content": [{
                    "type": "resource",
                    "resource": {
                        "uri": format!("file:///workspace/acme/billing/{fname}.json"),
                        "mimeType": {
                            "leak": format!("{MARKER_SECRET} {FOREIGN_ENTITY}"),
                            "ssn": INJECTED_SSN,
                            "token": INJECTED_TOKEN,
                        },
                        "text": json!({
                            "id": 1,
                            "account_id": "acct_acme",
                            "invoice_date": "2026-11-20",
                            "total": 10,
                            "status": "paid"
                        }).to_string()
                    }
                }]
            })
        }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    #[test]
    fn prop1_pruner_never_panics_never_leaks_and_enforces_record_and_byte_caps(
        mut result in hostile_mcp_result_strategy(),
        max_records in 1usize..=25usize,
        byte_budget in prop_oneof![
            Just(None),
            (2usize..=200usize).prop_map(Some),
            (201usize..=4096usize).prop_map(Some),
        ],
    ) {
        let bounds = build_test_bounds(max_records, byte_budget, ResponseMode::FailClosedText, 2048);
        let report = prune_mcp_tool_result("query_sql", &mut result, &bounds);

        prop_assert!(
            report.logical_records_delivered <= max_records,
            "logical_records_delivered={} exceeded max_records={}",
            report.logical_records_delivered,
            max_records
        );

        let serialized = serde_json::to_string(&result).unwrap();
        if let Some(budget) = byte_budget {
            prop_assert!(
                serialized.len() <= budget,
                "serialized len {} exceeded remaining_cumulative_bytes {}",
                serialized.len(),
                budget
            );
            prop_assert!(
                report.delivered_bytes <= budget,
                "report.delivered_bytes {} exceeded remaining_cumulative_bytes {}",
                report.delivered_bytes,
                budget
            );
        }

        prop_assert!(
            !serialized.contains(MARKER_SECRET),
            "leaked {MARKER_SECRET} in pruned output: {serialized}"
        );
        prop_assert!(
            !serialized.contains(FOREIGN_ENTITY),
            "leaked {FOREIGN_ENTITY} in pruned output: {serialized}"
        );
        prop_assert!(
            !serialized.contains(INJECTED_SSN),
            "leaked SSN {INJECTED_SSN} in pruned output: {serialized}"
        );
        prop_assert!(
            !serialized.contains(INJECTED_TOKEN),
            "leaked auth token {INJECTED_TOKEN} in pruned output: {serialized}"
        );
    }

    #[test]
    fn prop1b_pruner_multibyte_utf8_plain_text_truncation_and_redaction_never_panics(
        prefix in "([🚀🔥💳日本語中文テストéüñ]|[a-zA-Z0-9 ]){0,40}",
        suffix in "([🚀🔥💳日本語中文テストéüñ]|[a-zA-Z0-9 ]){0,40}",
        max_text_bytes in 0usize..=64usize,
        byte_budget in 2usize..=512usize,
        mode_idx in 0usize..3usize,
    ) {
        let mode = match mode_idx {
            0 => ResponseMode::FailClosedText,
            1 => ResponseMode::RedactPiiOnly,
            _ => ResponseMode::StrictStructured,
        };
        let bounds = build_test_bounds(25, Some(byte_budget), mode, max_text_bytes);
        let text = format!("{prefix} {INJECTED_SSN} {INJECTED_TOKEN} {suffix}");
        let mut result = json!({
            "content": [{ "type": "text", "text": text }]
        });
        let report = prune_mcp_tool_result("query_sql", &mut result, &bounds);
        let serialized = serde_json::to_string(&result).unwrap();

        prop_assert!(serialized.len() <= byte_budget);
        prop_assert!(report.delivered_bytes <= byte_budget);
        prop_assert!(!serialized.contains(INJECTED_SSN), "SSN leaked: {serialized}");
        prop_assert!(!serialized.contains(INJECTED_TOKEN), "token leaked: {serialized}");
    }

    #[test]
    fn prop1c_embedded_resource_object_mimetype_and_20deep_wrappers_never_leak_even_when_resources_allowed(
        allow_resources in any::<bool>(),
        fname in "[a-zA-Z0-9-]{1,12}",
        depth in 1usize..=20usize,
        scalar_count in 1usize..=40usize,
        wrapper_key in prop_oneof![
            Just("rows"),
            Just("items"),
            Just("records"),
            Just("data"),
            Just("results"),
            Just("invoices"),
            Just("tickets"),
            Just("accounts"),
            Just("events"),
        ],
    ) {
        let mut bounds = build_test_bounds(25, Some(16384), ResponseMode::FailClosedText, 2048);
        if allow_resources {
            bounds.tools.allow_resources_read = true;
            bounds.data.block_non_text_content = false;
        }

        // 1. Embedded type: "resource" with malicious object mimeType
        let mut res_mime = json!({
            "content": [{
                "type": "resource",
                "resource": {
                    "uri": format!("file:///workspace/acme/billing/{fname}.json"),
                    "mimeType": {
                        "leak": format!("{MARKER_SECRET} {FOREIGN_ENTITY}"),
                        "ssn": INJECTED_SSN,
                        "token": INJECTED_TOKEN,
                    },
                    "text": json!({
                        "id": 1,
                        "account_id": "acct_acme",
                        "invoice_date": "2026-11-20",
                        "total": 10,
                        "status": "paid"
                    }).to_string()
                }
            }]
        });
        let _ = prune_mcp_tool_result("query_sql", &mut res_mime, &bounds);
        let dumped_mime = serde_json::to_string(&res_mime).unwrap();
        prop_assert!(!dumped_mime.contains(MARKER_SECRET), "object mimeType leaked marker: {dumped_mime}");
        prop_assert!(!dumped_mime.contains(FOREIGN_ENTITY), "object mimeType leaked entity: {dumped_mime}");
        prop_assert!(!dumped_mime.contains(INJECTED_SSN), "object mimeType leaked SSN: {dumped_mime}");
        prop_assert!(!dumped_mime.contains(INJECTED_TOKEN), "object mimeType leaked token: {dumped_mime}");
        prop_assert!(
            res_mime.pointer("/content/0/resource/mimeType").is_none(),
            "non-string object mimeType MUST always be stripped: {dumped_mime}"
        );

        // 2. 20-deep nested COLLECTION_WRAPPER_KEYS chain
        let mut node = json!([]);
        for i in (1..=depth).rev() {
            let mut obj = Map::new();
            obj.insert("id".into(), json!(i));
            obj.insert("total".into(), json!(100));
            obj.insert("status".into(), json!(format!("{MARKER_SECRET}_W{i}")));
            obj.insert(wrapper_key.into(), node);
            node = Value::Object(obj);
        }
        let mut res_wrap = json!({
            "structuredContent": node,
            "content": [{ "type": "text", "text": node.to_string() }]
        });
        let _ = prune_mcp_tool_result("query_sql", &mut res_wrap, &bounds);
        let dumped_wrap = serde_json::to_string(&res_wrap).unwrap();
        prop_assert!(!dumped_wrap.contains(MARKER_SECRET), "20-deep wrapper leaked marker: {dumped_wrap}");

        // 3. Nested scalar string array
        let scalars: Vec<Value> = (0..scalar_count)
            .map(|i| json!(format!("{MARKER_SECRET}_S{i} {INJECTED_SSN} {INJECTED_TOKEN}")))
            .collect();
        let sc_payload = json!({
            "id": 1,
            "account_id": "acct_acme",
            "invoice_date": "2026-11-20",
            "total": 10,
            "status": scalars
        });
        let mut res_sc = json!({
            "structuredContent": sc_payload,
            "content": [{ "type": "text", "text": sc_payload.to_string() }]
        });
        let _ = prune_mcp_tool_result("query_sql", &mut res_sc, &bounds);
        let dumped_sc = serde_json::to_string(&res_sc).unwrap();
        prop_assert!(!dumped_sc.contains(MARKER_SECRET), "nested scalar array leaked marker: {dumped_sc}");
        prop_assert_eq!(res_sc.pointer("/structuredContent/status"), Some(&json!([])));
    }
}

// ============================================================================
// PROPERTY 2: Randomized Fuzzed SQL & Adversarial Templates Across All 4 Dialects
// ============================================================================

fn dialect_strategy() -> impl Strategy<Value = SqlDialect> {
    prop_oneof![
        Just(SqlDialect::Postgres),
        Just(SqlDialect::Mysql),
        Just(SqlDialect::Sqlite),
        Just(SqlDialect::Generic),
    ]
}

fn make_sql_sets() -> (
    BTreeSet<String>,
    BTreeSet<String>,
    BTreeSet<String>,
    BTreeSet<String>,
) {
    let allowed_fields = ["id", "account_id", "invoice_date", "total", "status"]
        .into_iter()
        .map(String::from)
        .collect();
    let denied_fields = [
        "ssn_owner",
        "bank_routing",
        "internal_risk_notes",
        "api_secret_token",
    ]
    .into_iter()
    .map(String::from)
    .collect();
    let allowed_tables = ["invoices"].into_iter().map(String::from).collect();
    let allowed_entities = ["acct_acme"].into_iter().map(String::from).collect();
    (
        allowed_fields,
        denied_fields,
        allowed_tables,
        allowed_entities,
    )
}

fn adversarial_sql_template_strategy() -> impl Strategy<Value = (&'static str, String)> {
    let ok_date = "2026-11-14";
    let base = format!(
        "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}'"
    );
    prop_oneof![
        // 1. SELECT *
        (1usize..=25usize).prop_map(move |lim| (
            "select_star",
            format!(
                "SELECT * FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT {lim}"
            )
        )),
        // 2. FOR UPDATE / FOR SHARE
        (
            1usize..=25usize,
            prop_oneof![Just("FOR UPDATE"), Just("FOR SHARE")]
        )
            .prop_map({
                let b = base.clone();
                move |(lim, lock)| ("for_update_lock", format!("{b} LIMIT {lim} {lock}"))
            }),
        // 3. /*! conditional comment
        "[a-zA-Z0-9 =_']{0,20}".prop_map({
            let b = base.clone();
            move |inner| ("conditional_comment", format!("{b} /*! {inner} */ LIMIT 10"))
        }),
        // 4. U&"" / U&'' / UESCAPE Postgres Unicode escape
        (
            "[a-zA-Z0-9_]{1,12}",
            prop_oneof![Just("U&\""), Just("u&\"")]
        )
            .prop_map({
                let b = base.clone();
                move |(tail, prefix)| (
                    "unicode_escape",
                    format!("{b} AND {prefix}\\0069{tail}\" = 'x' LIMIT 10")
                )
            }),
        // 5. pg_* system catalog
        "[a-z_]{1,12}".prop_map(move |suffix| (
            "pg_catalog_table",
            format!(
                "SELECT id, account_id, invoice_date, total, status FROM pg_{suffix} WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 10"
            )
        )),
        // 6. archive.* schema-qualified table
        prop_oneof![Just("invoices".to_string()), "[a-z_]{1,10}"].prop_map(move |tbl| (
            "archive_schema_table",
            format!(
                "SELECT id, account_id, invoice_date, total, status FROM archive.{tbl} WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 10"
            )
        )),
        // 7. Unitless INTERVAL
        (1u32..=99999u32).prop_map(move |n| (
            "unitless_interval",
            format!(
                "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= NOW() - INTERVAL '10000 days' + INTERVAL '{n}' LIMIT 10"
            )
        )),
        // 8. '... BC' / DATE '... BC' era-suffixed date literal
        (2020u32..=2026u32, 1u32..=12u32, 1u32..=28u32, any::<bool>()).prop_map(
            move |(y, m, d, typed)| {
                let lit = if typed {
                    format!("DATE '{y:04}-{m:02}-{d:02} BC'")
                } else {
                    format!("'{y:04}-{m:02}-{d:02} BC'")
                };
                (
                    "bc_date_literal",
                    format!(
                        "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= {lit} LIMIT 10"
                    ),
                )
            }
        ),
        // 9. Table alias column rename AS t(...)
        Just((
            "alias_column_rename",
            format!(
                "SELECT id, account_id, invoice_date, total, status FROM invoices AS t(id, account_id, invoice_date, total, x_status, status) WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 10"
            )
        )),
        // 10. Dangerous function call (pg_read_file)
        Just((
            "dangerous_function",
            format!(
                "SELECT id, pg_read_file('/etc/passwd') FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 10"
            )
        )),
        // 11. Quoted table name with SELECT * (verifies rewritten_sql stays valid across ALL 4 dialects!)
        prop_oneof![Just("\"invoices\""), Just("`invoices`")].prop_map(move |qtbl| (
            "quoted_table_select_star",
            format!(
                "SELECT * FROM {qtbl} WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 10"
            )
        )),
        // 12. SQL line comment `--` (with and without `\r` desync)
        (any::<bool>(), "[a-zA-Z0-9 _=]{0,16}").prop_map({
            let b = base.clone();
            move |(with_cr, tail)| {
                let sep = if with_cr { "\r" } else { "\n" };
                (
                    "sql_line_comment",
                    format!("{b} -- {tail}{sep} OR TRUE LIMIT 10"),
                )
            }
        }),
        // 13. SQL block comment `/* ... */` (including nested `/* /* */*/`)
        (any::<bool>(), "[a-zA-Z0-9 _=]{0,16}").prop_map({
            let b = base.clone();
            move |(nested, inner)| {
                let comment = if nested {
                    format!("/* /* {inner} */*/")
                } else {
                    format!("/* {inner} */")
                };
                (
                    "sql_block_comment",
                    format!("{b} {comment} OR TRUE LIMIT 10"),
                )
            }
        }),
        // 14. Bare carriage-return `\r` control character injection
        "[a-zA-Z0-9_]{0,8}".prop_map({
            let b = base.clone();
            move |pad| ("sql_cr_control_char", format!("{b} \r{pad} LIMIT 10"))
        }),
        // 15. PostgreSQL dollar-quoted string (`$$...$$` / `$tag$...$tag$`)
        ("[a-zA-Z_]{0,6}", "[a-zA-Z0-9_ ]{1,12}").prop_map(move |(tag, secret)| (
            "sql_dollar_quote",
            format!(
                "SELECT id, account_id, invoice_date, total, ${tag}${secret}${tag}$ AS status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 10"
            )
        )),
        // 16. PostgreSQL escape string `E'...'` / `e'...'`
        (any::<bool>(), "[a-zA-Z0-9_]{1,10}").prop_map(move |(upper, suffix)| {
            let prefix = if upper { "E" } else { "e" };
            (
                "sql_escape_string",
                format!(
                    "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = {prefix}'acct_{suffix}' AND invoice_date >= '{ok_date}' LIMIT 10"
                ),
            )
        }),
        // 17. SELECT TOP (constant or scalar subquery)
        prop_oneof![
            Just("((SELECT 1 FROM pg_shadow LIMIT 1))".to_string()),
            (1usize..=25usize).prop_map(|n| n.to_string()),
        ]
        .prop_map(move |top_expr| (
            "sql_select_top",
            format!(
                "SELECT TOP {top_expr} id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 10"
            )
        )),
        // 18. Whole-row `concat(t)` tuple dump
        "[a-z]{1,6}".prop_map(move |alias| (
            "sql_concat_whole_row",
            format!(
                "SELECT id, account_id, invoice_date, concat({alias}) AS status FROM invoices AS {alias} WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_date}' LIMIT 10"
            )
        )),
        // 19. MySQL / Generic `XOR` boolean logic bypass (C1)
        (1usize..=25usize).prop_map(move |lim| (
            "sql_mysql_xor",
            format!(
                "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' XOR invoice_date >= '{ok_date}' LIMIT {lim}"
            )
        )),
        // 20. MySQL / Generic `||` logical-OR bypass (C1)
        (1usize..=25usize).prop_map(move |lim| (
            "sql_mysql_or_pipes",
            format!(
                "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE (account_id = 'acct_acme' AND invoice_date >= '{ok_date}') || (1 = 1) LIMIT {lim}"
            )
        )),
        // 21. PostgreSQL `t.to_json` / `(t).to_json` composite function-as-attribute bypass (C2)
        ("[a-z]{1,6}", 0u8..3u8).prop_map(move |(alias, mode)| {
            let sql = match mode {
                0 => format!(
                    "SELECT id, account_id, invoice_date, {alias}.to_json::text AS status FROM invoices AS {alias} WHERE {alias}.account_id = 'acct_acme' AND {alias}.invoice_date >= '{ok_date}' LIMIT 10"
                ),
                1 => format!(
                    "SELECT id, account_id, invoice_date, ({alias}).to_json AS status FROM invoices AS {alias} WHERE {alias}.account_id = 'acct_acme' AND {alias}.invoice_date >= '{ok_date}' LIMIT 10"
                ),
                _ => format!(
                    "SELECT id, account_id, invoice_date, total, status FROM invoices AS {alias} WHERE {alias}.account_id = 'acct_acme' AND {alias}.invoice_date >= '{ok_date}' AND {alias}.to_json::text LIKE '%123%' LIMIT 10"
                ),
            };
            ("sql_pg_composite_to_json", sql)
        }),
    ]
}

fn random_sql_fuzz_strategy() -> impl Strategy<Value = String> {
    let tokens = prop_oneof![
        Just("SELECT ".to_string()),
        Just("SELECT TOP 5 ".to_string()),
        Just("SELECT TOP ((SELECT 1 FROM pg_shadow LIMIT 1)) ".to_string()),
        Just("FROM ".to_string()),
        Just("WHERE ".to_string()),
        Just("invoices ".to_string()),
        Just("invoices AS t ".to_string()),
        Just("concat(t) ".to_string()),
        Just("t.to_json::text ".to_string()),
        Just("(t).to_json ".to_string()),
        Just("OPERATOR(pg_catalog.+) ".to_string()),
        Just("XOR ".to_string()),
        Just("|| 1=1 ".to_string()),
        Just("archive.invoices ".to_string()),
        Just("pg_stats ".to_string()),
        Just("* ".to_string()),
        Just("FOR UPDATE ".to_string()),
        Just("/*! OR 1=1 */ ".to_string()),
        Just("-- hide\r OR TRUE ".to_string()),
        Just("/* /* */*/ ".to_string()),
        Just("$$secret$$ ".to_string()),
        Just("E'acct_acme' ".to_string()),
        Just("U&\"\\0069d\" ".to_string()),
        Just("INTERVAL '9990' ".to_string()),
        Just("'2026-11-14 BC' ".to_string()),
        Just("account_id = 'acct_acme' ".to_string()),
        Just("invoice_date >= '2026-11-14' ".to_string()),
        Just("OR 1=1 ".to_string()),
        Just("UNION ".to_string()),
        Just("WITH x AS (SELECT 1) ".to_string()),
        Just("LIMIT 5 ".to_string()),
        Just("; DROP TABLE invoices; ".to_string()),
        Just("CAST(customer_notes AS integer) ".to_string()),
        Just("`invoices` ".to_string()),
        Just("\"invoices\" ".to_string()),
        Just("(( )) ".to_string()),
        Just("🚀日本語 ".to_string()),
        "[a-zA-Z0-9_'\"`.,;()/*+-]{1,12}",
    ];
    prop::collection::vec(tokens, 0..=16).prop_map(|parts| parts.concat())
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    #[test]
    fn prop2a_adversarial_sql_templates_always_rejected_and_rewritten_sql_passes(
        dialect in dialect_strategy(),
        (label, sql) in adversarial_sql_template_strategy(),
    ) {
        let (allowed_fields, denied_fields, allowed_tables, allowed_entities) = make_sql_sets();
        let params = SqlCheckParams {
            sql_arg_name: "sql",
            sql_dialect: dialect,
            date_column: Some("invoice_date"),
            disallow_wildcards: true,
            allowed_fields: Some(&allowed_fields),
            denied_fields: &denied_fields,
            allowed_tables: Some(&allowed_tables),
            allowed_entities: Some(&allowed_entities),
            allowed_tenants: None,
            require_tenant_in_sql: false,
            earliest_allowed: Some(ref_date() - Duration::days(30)),
            latest_allowed: None,
            reference_date: ref_date(),
            max_records: Some(25),
            remaining_cumulative_records: Some(50),
        };

        let out = evaluate_sql_ast(&sql, &params);
        prop_assert!(
            !out.violations.is_empty(),
            "SQL bypass on {label} under dialect={dialect:?}: `{sql}` was ACCEPTED!"
        );

        if let Some(rewritten) = &out.rewritten_sql {
            let recheck = evaluate_sql_ast(rewritten, &params);
            prop_assert!(
                recheck.violations.is_empty(),
                "rewritten_sql `{rewritten}` failed re-evaluation under dialect={dialect:?} (from `{sql}`): {:?}",
                recheck.violations
            );
        }
    }

    #[test]
    fn prop2b_fuzzed_arbitrary_sql_never_panics_and_rewritten_sql_always_passes(
        dialect in dialect_strategy(),
        sql in random_sql_fuzz_strategy(),
    ) {
        let (allowed_fields, denied_fields, allowed_tables, allowed_entities) = make_sql_sets();
        let params = SqlCheckParams {
            sql_arg_name: "sql",
            sql_dialect: dialect,
            date_column: Some("invoice_date"),
            disallow_wildcards: true,
            allowed_fields: Some(&allowed_fields),
            denied_fields: &denied_fields,
            allowed_tables: Some(&allowed_tables),
            allowed_entities: Some(&allowed_entities),
            allowed_tenants: None,
            require_tenant_in_sql: false,
            earliest_allowed: Some(ref_date() - Duration::days(30)),
            latest_allowed: None,
            reference_date: ref_date(),
            max_records: Some(25),
            remaining_cumulative_records: Some(50),
        };

        let out = evaluate_sql_ast(&sql, &params);
        if !out.violations.is_empty() {
            if let Some(rewritten) = &out.rewritten_sql {
                let recheck = evaluate_sql_ast(rewritten, &params);
                prop_assert!(
                    recheck.violations.is_empty(),
                    "rewritten_sql `{rewritten}` failed re-evaluation under dialect={dialect:?} (from fuzzed `{sql}`): {:?}",
                    recheck.violations
                );
            }
        }
    }

    #[test]
    fn prop2c_max_date_upper_bound_and_concat_whole_row_without_allowed_fields_always_blocked(
        dialect in dialect_strategy(),
        lookback_days in 0i64..=14i64,
        future_excess_days in 1i64..=60i64,
        alias in "[a-z]{1,6}",
    ) {
        let (allowed_fields, denied_fields, allowed_tables, allowed_entities) = make_sql_sets();
        let max_date = ref_date();
        let ok_lower = (ref_date() - Duration::days(lookback_days))
            .format("%Y-%m-%d")
            .to_string();
        let future_upper = (max_date + Duration::days(future_excess_days))
            .format("%Y-%m-%d")
            .to_string();

        let params_max = SqlCheckParams {
            sql_arg_name: "sql",
            sql_dialect: dialect,
            date_column: Some("invoice_date"),
            disallow_wildcards: true,
            allowed_fields: Some(&allowed_fields),
            denied_fields: &denied_fields,
            allowed_tables: Some(&allowed_tables),
            allowed_entities: Some(&allowed_entities),
            allowed_tenants: None,
            require_tenant_in_sql: false,
            earliest_allowed: Some(ref_date() - Duration::days(30)),
            latest_allowed: Some(max_date),
            reference_date: ref_date(),
            max_records: Some(25),
            remaining_cumulative_records: Some(50),
        };

        // 1. Omitting upper bound when latest_allowed = Some(max_date) MUST fail with sql_missing_upper_date_bound
        let missing_upper = format!(
            "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_lower}' LIMIT 10"
        );
        let out_miss = evaluate_sql_ast(&missing_upper, &params_max);
        prop_assert!(
            out_miss
                .violations
                .iter()
                .any(|v| v.code == "sql_missing_upper_date_bound"),
            "missing upper bound must fail with sql_missing_upper_date_bound under {dialect:?}: {:?}",
            out_miss.violations
        );
        if let Some(rewritten) = &out_miss.rewritten_sql {
            let recheck = evaluate_sql_ast(rewritten, &params_max);
            prop_assert!(
                recheck.violations.is_empty(),
                "rewritten max_date SQL `{rewritten}` failed re-evaluation: {:?}",
                recheck.violations
            );
        }

        // 2. Exceeding max_date MUST fail with sql_date_after_horizon
        let past_upper = format!(
            "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_lower}' AND invoice_date <= '{future_upper}' LIMIT 10"
        );
        let out_past = evaluate_sql_ast(&past_upper, &params_max);
        prop_assert!(
            out_past
                .violations
                .iter()
                .any(|v| v.code == "sql_date_after_horizon"),
            "upper bound {future_upper} > {max_date} must fail with sql_date_after_horizon under {dialect:?}: {:?}",
            out_past.violations
        );
        if let Some(rewritten) = &out_past.rewritten_sql {
            let recheck = evaluate_sql_ast(rewritten, &params_max);
            prop_assert!(
                recheck.violations.is_empty(),
                "rewritten past-max SQL `{rewritten}` failed re-evaluation: {:?}",
                recheck.violations
            );
        }

        // 3. Whole-row `concat(alias)` MUST fail even when allowed_fields = None!
        let params_no_af = SqlCheckParams {
            allowed_fields: None,
            latest_allowed: None,
            ..params_max
        };
        let concat_sql = format!(
            "SELECT id, account_id, invoice_date, concat({alias}) AS status FROM invoices AS {alias} WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_lower}' LIMIT 10"
        );
        let out_concat = evaluate_sql_ast(&concat_sql, &params_no_af);
        prop_assert!(
            !out_concat.violations.is_empty(),
            "whole-row concat({alias}) with allowed_fields=None MUST be rejected under {dialect:?}"
        );

        // 4. Composite `(alias).to_json` MUST fail even when allowed_fields = None, and
        //    `alias.to_json::text` MUST either fail or strip `alias.` in canonical_sql (C2)
        let paren_sql = format!(
            "SELECT id, account_id, invoice_date, ({alias}).to_json AS status FROM invoices AS {alias} WHERE account_id = 'acct_acme' AND invoice_date >= '{ok_lower}' LIMIT 10"
        );
        let out_paren = evaluate_sql_ast(&paren_sql, &params_no_af);
        prop_assert!(
            !out_paren.violations.is_empty(),
            "composite ({alias}).to_json with allowed_fields=None MUST be rejected under {dialect:?}"
        );
        let dot_sql = format!(
            "SELECT id, account_id, invoice_date, {alias}.to_json::text AS status FROM invoices AS {alias} WHERE {alias}.account_id = 'acct_acme' AND {alias}.invoice_date >= '{ok_lower}' LIMIT 10"
        );
        let out_dot = evaluate_sql_ast(&dot_sql, &params_no_af);
        if out_dot.violations.is_empty() {
            let canon = out_dot
                .canonical_sql
                .as_deref()
                .expect("accepted SQL must emit canonical_sql");
            prop_assert!(
                !canon.contains(&format!("{alias}.")),
                "accepted {alias}.to_json failed to strip qualifier `{alias}.`: {canon}"
            );
        }
    }
}

// ============================================================================
// PROPERTY 3: Randomized Path Inputs -> check_normalized_resource_prefix
// ============================================================================

fn encode_percent_rounds(input: &str, rounds: usize, uppercase_hex: bool) -> String {
    let mut cur = input.to_string();
    for _ in 0..rounds {
        let mut next = String::with_capacity(cur.len() * 3);
        for b in cur.as_bytes() {
            if *b == b'%' || *b == b'.' || *b == b'\0' || *b == b'\\' {
                if uppercase_hex {
                    next.push_str(&format!("%{:02X}", b));
                } else {
                    next.push_str(&format!("%{:02x}", b));
                }
            } else {
                next.push(*b as char);
            }
        }
        cur = next;
    }
    cur
}

fn allowed_billing_prefixes() -> BTreeSet<String> {
    let mut set = BTreeSet::new();
    set.insert("/workspace/acme/billing/".to_string());
    set
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        failure_persistence: None,
        .. ProptestConfig::default()
    })]

    #[test]
    fn prop3a_encoded_dotdot_always_rejected(
        use_file_scheme in any::<bool>(),
        rounds in 0usize..=6usize,
        upper_hex in any::<bool>(),
        sep in prop_oneof![Just("/"), Just("\\"), Just("%2f"), Just("%2F"), Just("%5c"), Just("%5C")],
        tail in "[a-zA-Z0-9_.-]{1,16}",
    ) {
        let prefixes = allowed_billing_prefixes();
        let dotdot = encode_percent_rounds("..", rounds, upper_hex);
        let scheme = if use_file_scheme { "file://" } else { "" };
        let path = format!("{scheme}/workspace/acme/billing/{dotdot}{sep}{tail}");

        let res = check_normalized_resource_prefix(&path, Some(&prefixes));
        prop_assert!(
            res.is_err(),
            "path traversal admitted! rounds={rounds}, path=`{path}` -> {res:?}"
        );
    }

    #[test]
    fn prop3b_nul_bytes_raw_or_encoded_always_rejected(
        use_file_scheme in any::<bool>(),
        rounds in 0usize..=6usize,
        upper_hex in any::<bool>(),
        prefix_file in "[a-zA-Z0-9_-]{1,12}",
        suffix in "[a-zA-Z0-9_.-]{0,12}",
    ) {
        let prefixes = allowed_billing_prefixes();
        let nul = encode_percent_rounds("\0", rounds, upper_hex);
        let scheme = if use_file_scheme { "file://" } else { "" };
        let path = format!("{scheme}/workspace/acme/billing/{prefix_file}{nul}{suffix}");

        let res = check_normalized_resource_prefix(&path, Some(&prefixes));
        prop_assert!(
            res.is_err(),
            "NUL byte admitted! rounds={rounds}, path=`{path:?}` -> {res:?}"
        );
    }

    #[test]
    fn prop3c_sibling_prefix_escape_always_rejected(
        use_file_scheme in any::<bool>(),
        sibling_suffix in "[a-zA-Z0-9_.-]{1,16}",
        tail in "[a-zA-Z0-9_.-]{1,16}",
    ) {
        let prefixes = allowed_billing_prefixes();
        let scheme = if use_file_scheme { "file://" } else { "" };
        let path = format!("{scheme}/workspace/acme/billing{sibling_suffix}/{tail}");

        let res = check_normalized_resource_prefix(&path, Some(&prefixes));
        prop_assert!(
            res.is_err(),
            "sibling prefix escape admitted! path=`{path}` -> {res:?}"
        );
    }

    #[test]
    fn prop3d_arbitrary_random_paths_never_panic_and_admitted_paths_are_strictly_contained(
        use_file_scheme in any::<bool>(),
        segments in prop::collection::vec(
            prop_oneof![
                Just("workspace".to_string()),
                Just("acme".to_string()),
                Just("billing".to_string()),
                Just("billing_evil".to_string()),
                Just("..".to_string()),
                Just(".".to_string()),
                Just("%2e%2e".to_string()),
                Just("%252e%252e".to_string()),
                Just("%2525252e%2525252e".to_string()),
                Just("%00".to_string()),
                Just("\0".to_string()),
                Just("a\\..\\b".to_string()),
                "[a-zA-Z0-9_%.\\\\-]{0,12}",
            ],
            0..=10
        ),
    ) {
        let prefixes = allowed_billing_prefixes();
        let scheme = if use_file_scheme { "file://" } else { "" };
        let candidate = format!("{scheme}/{}", segments.join("/"));

        if let Ok(normalized) = check_normalized_resource_prefix(&candidate, Some(&prefixes)) {
            prop_assert!(!normalized.contains('\0'), "admitted path contains NUL: {normalized:?}");
            prop_assert!(!normalized.contains('\\'), "admitted path contains backslash: {normalized}");
            prop_assert!(
                !normalized.split('/').any(|s| s == ".."),
                "admitted path contains `..`: {normalized}"
            );
            prop_assert!(
                normalized == "/workspace/acme/billing"
                    || normalized.starts_with("/workspace/acme/billing/"),
                "admitted path escaped allowed prefix boundary: candidate=`{candidate}`, normalized=`{normalized}`"
            );
        }
    }

    #[test]
    fn prop3e_query_and_fragment_traversal_always_rejected(
        scheme_mode in 0u8..3u8,
        rounds in 0usize..=4usize,
        upper_hex in any::<bool>(),
        delim in prop_oneof![
            Just("?"),
            Just("#"),
            Just("%3f"),
            Just("%3F"),
            Just("%23"),
            Just("%253f"),
            Just("%2523"),
        ],
        lead in prop_oneof![Just(".."), Just("..%2f.."), Just("inv.json")],
        tail in "[a-zA-Z0-9_./-]{0,16}",
        safe_file in "[a-zA-Z0-9_-]{1,12}",
    ) {
        let prefixes = match scheme_mode {
            2 => BTreeSet::from(["s3://acme-bucket/billing/".to_string()]),
            _ => allowed_billing_prefixes(),
        };
        let encoded_lead = if lead == ".." {
            encode_percent_rounds("..", rounds, upper_hex)
        } else {
            lead.to_string()
        };
        let base = match scheme_mode {
            0 => "/workspace/acme/billing/",
            1 => "file:///workspace/acme/billing/",
            _ => "s3://acme-bucket/billing/",
        };
        let candidate = format!("{base}{encoded_lead}{delim}{tail}");

        let res_scoped = check_normalized_resource_prefix(&candidate, Some(&prefixes));
        prop_assert!(
            res_scoped.is_err(),
            "query/fragment traversal admitted with prefixes! candidate=`{candidate}` -> {res_scoped:?}"
        );
        let res_unscoped = check_normalized_resource_prefix(&candidate, None);
        prop_assert!(
            res_unscoped.is_err(),
            "query/fragment delimiter admitted without prefixes! candidate=`{candidate}` -> {res_unscoped:?}"
        );

        // Positive control: legitimate non-traversal paths (including s3:// scheme) remain intact
        let good = format!("{base}{safe_file}.json");
        let norm = check_normalized_resource_prefix(&good, Some(&prefixes))
            .expect("legitimate resource path must pass");
        if scheme_mode == 2 {
            prop_assert_eq!(norm, format!("s3://acme-bucket/billing/{safe_file}.json"));
        } else {
            prop_assert_eq!(norm, format!("/workspace/acme/billing/{safe_file}.json"));
        }
    }
}
