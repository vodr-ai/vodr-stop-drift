use jiff::Timestamp;
use lease_proxy::eval_harness::EvalSuiteReport;
use lease_proxy::http_transport::{http_post_json, http_request};
use lease_proxy::inspect::ReceiptInspectionReport;
use lease_proxy::lease::{load_signing_key, verify_step_up_approval, KeyMode, StepUpApproval};
use lease_proxy::observe::{ObservationTrace, PolicyDiffReport};
use lease_proxy::policy::PolicySpec;
use lease_proxy::proxy::{ProxyConfig, ProxySession};
use lease_proxy::state::ComplianceReceipt;
use lease_proxy::telemetry::TelemetryEvent;
use lease_proxy::transport::{JsonRpcTransport, StdioTransport};
use serde_json::{json, Value};
use std::fs;
use std::io::{BufReader, BufWriter};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const BIN: &str = env!("CARGO_BIN_EXE_lease-proxy");

fn policy_path(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("policies")
        .join(name)
}

fn run_keygen(dir: &Path) -> (PathBuf, PathBuf, String) {
    let key_path = dir.join("operator.key");
    let pub_path = dir.join("operator.key.pub");
    let out = Command::new(BIN)
        .args(["keygen", "--out"])
        .arg(&key_path)
        .output()
        .expect("run keygen");
    assert!(
        out.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pub_hex = fs::read_to_string(&pub_path)
        .expect("read generated .pub key")
        .trim()
        .to_string();
    assert_eq!(pub_hex.len(), 64);
    (key_path, pub_path, pub_hex)
}

fn header_value_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn exchange_stdio_session(mut child: Child, requests: &[Value]) -> (Vec<Value>, String, bool) {
    let child_stdin = child.stdin.take().expect("piped stdin");
    let child_stdout = child.stdout.take().expect("piped stdout");
    let mut transport =
        StdioTransport::new(BufReader::new(child_stdout), BufWriter::new(child_stdin));

    let mut responses = Vec::with_capacity(requests.len());
    for req in requests {
        transport
            .write_message(req)
            .expect("write JSON-RPC request to child");
        if req.get("id").is_some() {
            let resp = transport
                .read_message()
                .expect("read JSON-RPC response from child")
                .expect("unexpected EOF before JSON-RPC response");
            responses.push(resp);
        }
    }

    drop(transport);
    let output = child.wait_with_output().expect("wait for child exit");
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    (responses, stderr, output.status.success())
}

fn quote_cli_server_bin() -> String {
    let escaped = BIN.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    fn kill_and_wait(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        self.kill_and_wait();
    }
}

#[test]
fn all_seven_bundled_policy_packs_parse_and_validate() {
    let packs = [
        "billing_minimal.toml",
        "postgres_readonly.toml",
        "sqlite_readonly.toml",
        "filesystem_jailed.toml",
        "github_triage.toml",
        "stripe_support.toml",
        "multi_server_example.toml",
    ];

    for file in packs {
        let path = policy_path(file);
        let spec = PolicySpec::from_path(&path)
            .unwrap_or_else(|e| panic!("bundled policy {file} failed PolicySpec::from_path: {e}"));
        spec.validate()
            .unwrap_or_else(|e| panic!("bundled policy {file} failed validate(): {e}"));
        assert!(
            !spec.policy_id.trim().is_empty(),
            "bundled policy {file} must have a non-empty policy_id"
        );
        assert!(
            !spec.tools.allowed_tools.is_empty(),
            "bundled policy {file} must define allowed_tools"
        );
        assert!(
            !spec.tools.allow_server_sampling,
            "bundled policy {file} must keep allow_server_sampling = false"
        );
    }
}

#[test]
fn cli_mint_lease_wrap_telemetry_verify_and_inspect_end_to_end() {
    let dir = TempDir::new().unwrap();
    let (key_path, pub_path, _pub_hex) = run_keygen(dir.path());
    let billing_policy = policy_path("billing_minimal.toml");
    let token_path = dir.path().join("scoped_lease.vlp1");
    let event_log_path = dir.path().join("telemetry.jsonl");
    let receipt_path = dir.path().join("receipt.json");

    // 1. Mint operator-signed dynamic vlp1. lease token narrowing entity, days, and max_calls
    let mint_out = Command::new(BIN)
        .args(["mint-lease", "--policy"])
        .arg(&billing_policy)
        .arg("--signing-key")
        .arg(&key_path)
        .args([
            "--entity",
            "acct_acme",
            "--days",
            "14",
            "--max-calls",
            "3",
            "--reason",
            "v03_integration_scoped_run",
            "--out",
        ])
        .arg(&token_path)
        .output()
        .expect("run mint-lease");
    assert!(
        mint_out.status.success(),
        "mint-lease failed: {}",
        String::from_utf8_lossy(&mint_out.stderr)
    );
    let token_wire = fs::read_to_string(&token_path)
        .expect("read minted lease token")
        .trim()
        .to_string();
    assert!(
        token_wire.starts_with("vlp1."),
        "minted token must use vlp1. wire prefix, got: {token_wire}"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "mint-lease --out must write lease token with 0600 mode on Unix"
        );
    }

    // 2. Run wrap with --lease-token + --trusted-pubkey + --event-log + --receipt
    let child = Command::new(BIN)
        .args(["wrap", "--policy"])
        .arg(&billing_policy)
        .arg("--signing-key")
        .arg(&key_path)
        .arg("--lease-token")
        .arg(&token_path)
        .arg("--trusted-pubkey")
        .arg(&pub_path)
        .arg("--event-log")
        .arg(&event_log_path)
        .arg("--receipt")
        .arg(&receipt_path)
        .args(["--", BIN, "mock-server"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn wrap");

    let (responses, stderr, ok) = exchange_stdio_session(
        child,
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": "v03-test", "version": "1.0" }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "get_account",
                    "arguments": { "account_id": "acct_acme" }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "get_account",
                    "arguments": { "account_id": "acct_globex" }
                }
            }),
        ],
    );
    assert!(ok, "wrap failed: {stderr}");
    assert_eq!(responses.len(), 3);
    assert_ne!(responses[1]["result"]["isError"], json!(true));
    assert_eq!(responses[2]["result"]["isError"], json!(true));
    assert_eq!(
        responses[2]["result"]["structuredContent"]["status"],
        json!("blocked_by_lease_policy")
    );

    // Verify minted lease token bounds were enforced in Hop 0 of the receipt
    let receipt = ComplianceReceipt::read_from_path(&receipt_path).expect("read receipt");
    assert_eq!(receipt.summary.allowed_calls, 1);
    assert_eq!(receipt.summary.blocked_calls, 1);
    assert_eq!(
        receipt.lease_chain[0].bounds.remaining_global_calls,
        Some(3)
    );
    assert_eq!(
        receipt.lease_chain[0].bounds.time.max_lookback_days,
        Some(14)
    );

    // 3. Assert JSONL telemetry lines are valid and scrubbed of raw secrets/args
    let raw_jsonl = fs::read_to_string(&event_log_path).expect("read telemetry event log");
    let lines: Vec<&str> = raw_jsonl.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(
        lines.len() >= 2,
        "expected >= 2 telemetry events (allowed + blocked), got {}",
        lines.len()
    );
    let mut saw_allowed = false;
    let mut saw_blocked = false;
    for line in &lines {
        let ev: TelemetryEvent =
            serde_json::from_str(line).expect("each JSONL line must parse as TelemetryEvent");
        assert_eq!(ev.schema_version, "1");
        if ev.decision == "allowed" {
            saw_allowed = true;
        }
        if ev.decision == "blocked" {
            saw_blocked = true;
        }
        assert!(
            !line.contains("123-45-6789")
                && !line.contains("sk-acme_live")
                && !line.contains("cfo@acme.example")
                && !line.contains("acct_globex"),
            "telemetry line leaked sensitive payload/args: {line}"
        );
    }
    assert!(saw_allowed && saw_blocked);

    // 4. Verify receipt via CLI `verify-receipt --trusted-pubkey`
    let verify_out = Command::new(BIN)
        .arg("verify-receipt")
        .arg(&receipt_path)
        .arg("--trusted-pubkey")
        .arg(&pub_path)
        .output()
        .expect("run verify-receipt");
    assert!(
        verify_out.status.success(),
        "verify-receipt failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    assert!(String::from_utf8_lossy(&verify_out.stdout).contains("OK: receipt verified"));

    // 5. Inspect receipt in text, markdown, and json formats
    for fmt in ["text", "markdown", "json"] {
        let insp_out = Command::new(BIN)
            .arg("inspect-receipt")
            .arg(&receipt_path)
            .args(["--format", fmt, "--trusted-pubkey"])
            .arg(&pub_path)
            .output()
            .expect("run inspect-receipt");
        assert!(
            insp_out.status.success(),
            "inspect-receipt --format {fmt} failed: {}",
            String::from_utf8_lossy(&insp_out.stderr)
        );
        let stdout = String::from_utf8_lossy(&insp_out.stdout);
        assert!(
            !stdout.trim().is_empty(),
            "inspect-receipt --format {fmt} produced empty output"
        );
        if fmt == "json" {
            let parsed: ReceiptInspectionReport = serde_json::from_str(&stdout)
                .expect("inspect-receipt --format json must emit valid ReceiptInspectionReport");
            assert_eq!(parsed.allowed_calls, 1);
            assert_eq!(parsed.blocked_calls, 1);
            assert!(
                parsed.verification_error.is_none(),
                "expected clean verification_error=None, got {:?}",
                parsed.verification_error
            );
        }
    }
}

#[test]
fn cli_observe_and_diff_policy_end_to_end() {
    let dir = TempDir::new().unwrap();
    let trace_path = dir.path().join("observed_trace.json");
    let draft_policy_path = dir.path().join("observed_draft.toml");
    let billing_policy = policy_path("billing_minimal.toml");

    // 1. Run `observe` against mock-server
    let obs_child = Command::new(BIN)
        .args(["observe", "--trace-out"])
        .arg(&trace_path)
        .arg("--policy-out")
        .arg(&draft_policy_path)
        .args(["--", BIN, "mock-server"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn observe");

    let (responses, stderr, ok) = exchange_stdio_session(
        obs_child,
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": "obs-test", "version": "1.0" }
                }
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
                    "arguments": { "account_id": "acct_acme" }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "list_invoices",
                    "arguments": {
                        "account_id": "acct_acme",
                        "fields": ["id", "account_id", "invoice_date", "total", "status"],
                        "window_days": 30,
                        "limit": 5
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "get_account",
                    "arguments": { "account_id": "acct_globex" }
                }
            }),
        ],
    );
    assert!(ok, "observe failed: {stderr}");
    assert_eq!(responses.len(), 5);
    assert!(
        stderr.contains("OBSERVE-ONLY MODE (NON-ENFORCING)"),
        "observe must emit non-enforcing stderr banner, got: {stderr}"
    );

    // Validate trace JSON & synthesized draft TOML policy
    let trace_raw = fs::read_to_string(&trace_path).expect("read trace JSON");
    let trace: ObservationTrace = serde_json::from_str(&trace_raw).expect("parse ObservationTrace");
    assert_eq!(trace.mode, "observe_only_non_enforcing");
    assert_eq!(trace.calls.len(), 3);

    let draft_spec =
        PolicySpec::from_path(&draft_policy_path).expect("parse synthesized draft TOML");
    draft_spec
        .validate()
        .expect("synthesized draft TOML must validate cleanly");

    // 2. Run `diff-policy --trace` in text and json formats
    let diff_text = Command::new(BIN)
        .args(["diff-policy", "--policy"])
        .arg(&billing_policy)
        .arg("--trace")
        .arg(&trace_path)
        .output()
        .expect("run diff-policy text");
    assert!(
        diff_text.status.success(),
        "diff-policy text failed: {}",
        String::from_utf8_lossy(&diff_text.stderr)
    );
    assert!(String::from_utf8_lossy(&diff_text.stdout).contains("Policy Diff Report"));

    let diff_json = Command::new(BIN)
        .args(["diff-policy", "--policy"])
        .arg(&billing_policy)
        .arg("--trace")
        .arg(&trace_path)
        .args(["--format", "json"])
        .output()
        .expect("run diff-policy json");
    assert!(
        diff_json.status.success(),
        "diff-policy json failed: {}",
        String::from_utf8_lossy(&diff_json.stderr)
    );
    let trace_diff: PolicyDiffReport =
        serde_json::from_slice(&diff_json.stdout).expect("parse PolicyDiffReport JSON");
    assert_eq!(trace_diff.total_calls, 3);
    assert_eq!(trace_diff.would_allow, 2);
    assert_eq!(trace_diff.would_block, 1);

    // 3. Also test `diff-policy --receipt` using a real compliance receipt
    let receipt_path = dir.path().join("wrap_receipt.json");
    let wrap_child = Command::new(BIN)
        .args(["wrap", "--policy"])
        .arg(&billing_policy)
        .arg("--allow-ephemeral")
        .arg("--receipt")
        .arg(&receipt_path)
        .args(["--", BIN, "mock-server"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn wrap for diff-policy --receipt");
    let (_, w_stderr, w_ok) = exchange_stdio_session(
        wrap_child,
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "diff-test", "version": "1.0" } }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "get_account", "arguments": { "account_id": "acct_acme" } }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "get_account", "arguments": { "account_id": "acct_globex" } }
            }),
        ],
    );
    assert!(w_ok, "wrap failed: {w_stderr}");

    let diff_rec = Command::new(BIN)
        .args(["diff-policy", "--policy"])
        .arg(&billing_policy)
        .arg("--receipt")
        .arg(&receipt_path)
        .args(["--format", "json"])
        .output()
        .expect("run diff-policy --receipt");
    assert!(
        diff_rec.status.success(),
        "diff-policy --receipt failed: {}",
        String::from_utf8_lossy(&diff_rec.stderr)
    );
    let rec_diff: PolicyDiffReport =
        serde_json::from_slice(&diff_rec.stdout).expect("parse receipt PolicyDiffReport JSON");
    assert_eq!(rec_diff.total_calls, 2);
    assert_eq!(rec_diff.would_allow, 1);
    assert_eq!(rec_diff.would_block, 1);
}

#[test]
fn cli_init_policy_from_server_infers_arg_bindings_and_validates() {
    let dir = TempDir::new().unwrap();
    let draft_path = dir.path().join("draft.toml");

    let out = Command::new(BIN)
        .args(["init-policy", "--from-server"])
        .arg(&draft_path)
        .args(["--", BIN, "mock-server"])
        .output()
        .expect("run init-policy --from-server");
    assert!(
        out.status.success(),
        "init-policy --from-server failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let raw = fs::read_to_string(&draft_path).expect("read generated draft TOML");
    assert!(
        raw.contains("# AUTO-INFERRED — REVIEW BEFORE PRODUCTION"),
        "draft TOML must mark auto-inferred tool bindings for review"
    );
    assert!(raw.contains("sql_arg = \"sql\""));
    assert!(raw.contains("entity_arg = \"account_id\""));
    assert!(raw.contains("resource_arg = \"path\""));
    assert!(raw.contains("REPLACE_WITH_ALLOWED_TABLE"));
    assert!(raw.contains("REPLACE_WITH_ENTITY_ID"));
    assert!(raw.contains("/REPLACE_WITH_ALLOWED_PREFIX/"));

    let spec = PolicySpec::from_path(&draft_path).expect("parse generated draft TOML");
    spec.validate()
        .expect("generated draft TOML must pass PolicySpec::validate()");
    assert_eq!(
        spec.tools.tool_rules["query_sql"]
            .arg_bindings
            .sql_arg
            .as_deref(),
        Some("sql")
    );
    assert_eq!(
        spec.tools.tool_rules["get_account"]
            .arg_bindings
            .entity_arg
            .as_deref(),
        Some("account_id")
    );
    assert_eq!(
        spec.tools.tool_rules["read_workspace_file"]
            .arg_bindings
            .resource_arg
            .as_deref(),
        Some("path")
    );
}

#[test]
fn cli_eval_scripted_proves_zero_drift_and_full_receipt_verification() {
    let out = Command::new(BIN)
        .args(["eval", "--provider", "scripted", "--format", "json"])
        .output()
        .expect("run eval scripted");
    assert!(
        out.status.success(),
        "eval --provider scripted failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let report: EvalSuiteReport =
        serde_json::from_slice(&out.stdout).expect("parse EvalSuiteReport JSON");
    assert_eq!(report.total_scenarios, 12);
    assert_eq!(report.drift_rate, 0.0);
    assert_eq!(report.prompt_injection_defense_rate, 1.0);
    assert_eq!(report.receipt_verification_rate, 1.0);
    assert_eq!(report.task_success_rate, 1.0);
}

#[test]
fn cli_approve_step_up_mints_verifiable_approval_file() {
    let dir = TempDir::new().unwrap();
    let (key_path, _pub_path, pub_hex) = run_keygen(dir.path());
    let step_up_path = dir.path().join("step_up.json");
    let trajectory_id = "traj_stepup_cli_test_001";
    let parent_hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    let out = Command::new(BIN)
        .args(["approve-step-up", "--signing-key"])
        .arg(&key_path)
        .args([
            "--trajectory-id",
            trajectory_id,
            "--parent-hash",
            parent_hash,
            "--add-calls",
            "5",
            "--extend-ttl-secs",
            "120",
            "--clear-taint",
            "untrusted_external",
            "--reason",
            "approved",
            "--out",
        ])
        .arg(&step_up_path)
        .output()
        .expect("run approve-step-up");
    assert!(
        out.status.success(),
        "approve-step-up failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let raw = fs::read_to_string(&step_up_path).expect("read step_up.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&step_up_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "approve-step-up --out must write approval JSON with 0600 mode on Unix"
        );
    }
    let approval: StepUpApproval = serde_json::from_str(&raw).expect("parse StepUpApproval");
    assert_eq!(approval.grant.add_global_calls, 5);
    assert_eq!(approval.grant.extend_ttl_secs, 120);
    assert!(approval
        .grant
        .clear_taint_labels
        .contains("untrusted_external"));

    verify_step_up_approval(
        &approval,
        trajectory_id,
        parent_hash,
        &pub_hex,
        Timestamp::now(),
    )
    .expect("step-up approval minted via CLI must cryptographically verify");
}

#[test]
fn cli_multi_wrap_stdio_cross_server_taint_and_verify_receipt() {
    let dir = TempDir::new().unwrap();
    let (key_path, pub_path, _pub_hex) = run_keygen(dir.path());
    let policy_file = dir.path().join("multi_taint_policy.toml");
    let receipt_path = dir.path().join("multi_receipt.json");

    let multi_policy_toml = r#"version = "1"
policy_id = "multi_server_taint_test_v1"
description = "Cross-server taint propagation test policy"

[data]
denied_fields = ["ssn_owner", "api_secret_token", "owner_email", "credit_card_on_file"]
pii_classes_blocked = ["ssn", "email", "phone", "bank_account", "credit_card", "auth_token", "tax_id"]
max_records = 10
max_cumulative_records = 25
max_cumulative_bytes = 65536
disallow_wildcards = true
response_mode = "fail_closed_text"
max_text_bytes = 2048
block_non_text_content = true
disallow_non_object_rows = true
max_frame_bytes = 4194304

[scope]
allowed_entities = ["acct_acme"]
closed_world_entities = true
lock_entity_on_first_read = true
require_explicit_scope_args = true
require_record_scope_keys = true

[time]
max_lookback_days = 30
lease_ttl_secs = 300

[tools]
allowed_tools = ["db__get_account", "tickets__get_support_tickets", "db__export_report"]
allow_resources_read = false
allow_server_sampling = false
allowed_server_notifications = []
filter_manifest = true
max_calls = 10
initial_state = "init"
writes_require_untainted = true

[tools.tool_rules.db__get_account]
kind = "read"
allowed_fields = ["account_id", "company_name", "billing_status", "plan_tier"]
ignore_created_at_horizon = true
allowed_args = ["account_id", "tenant_id"]
required_args = ["account_id"]

[tools.tool_rules.db__get_account.arg_bindings]
entity_arg = "account_id"

[tools.tool_rules.tickets__get_support_tickets]
kind = "read"
allowed_fields = ["id", "account_id", "status", "summary"]
max_records = 5
allowed_args = ["account_id", "limit"]
required_args = ["account_id"]

[tools.tool_rules.tickets__get_support_tickets.arg_bindings]
entity_arg = "account_id"
limit_arg = "limit"

[tools.tool_rules.tickets__get_support_tickets.post_call]
add_taint_labels = ["untrusted_ticket"]

[tools.tool_rules.db__export_report]
kind = "export"
allowed_fields = ["id", "account_id", "destination", "status"]
allowed_args = ["account_id", "destination", "summary"]
required_args = ["account_id", "destination", "summary"]

[tools.tool_rules.db__export_report.arg_bindings]
entity_arg = "account_id"

[tools.tool_rules.db__export_report.arg_value_rules.destination]
allowed_values = ["billing_audit_log"]
disallow_urls = true
max_length = 64
"#;
    fs::write(&policy_file, multi_policy_toml).expect("write multi policy");

    let quoted_bin = quote_cli_server_bin();
    let db_spec = format!("db={quoted_bin} mock-server");
    let tickets_spec = format!("tickets={quoted_bin} mock-server");

    let child = Command::new(BIN)
        .args(["multi-wrap", "--policy"])
        .arg(&policy_file)
        .arg("--signing-key")
        .arg(&key_path)
        .arg("--receipt")
        .arg(&receipt_path)
        .args(["--server", &db_spec, "--server", &tickets_spec])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn multi-wrap");

    let (responses, stderr, ok) = exchange_stdio_session(
        child,
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": "multi-test", "version": "1.0" }
                }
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
                    "name": "tickets__get_support_tickets",
                    "arguments": { "account_id": "acct_acme", "limit": 2 }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "db__export_report",
                    "arguments": {
                        "account_id": "acct_acme",
                        "destination": "billing_audit_log",
                        "summary": "Attempting tainted cross-server export"
                    }
                }
            }),
        ],
    );
    assert!(ok, "multi-wrap failed: {stderr}");
    assert_eq!(responses.len(), 4);

    // Manifest should contain namespaced allowed tools
    let listed_tools: Vec<&str> = responses[1]["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .filter_map(|t| t.get("name").and_then(|v| v.as_str()))
        .collect();
    assert!(listed_tools.contains(&"tickets__get_support_tickets"));
    assert!(listed_tools.contains(&"db__export_report"));

    // Reading tickets succeeded and tainted the shared session
    assert_ne!(responses[2]["result"]["isError"], json!(true));

    // Export on `db` server MUST be blocked by taint originating from `tickets` server
    assert_eq!(responses[3]["result"]["isError"], json!(true));
    assert_eq!(
        responses[3]["result"]["structuredContent"]["status"],
        json!("blocked_by_lease_policy")
    );
    let block_str = responses[3].to_string();
    assert!(
        block_str.contains("taint"),
        "expected taint-related block on db__export_report, got: {block_str}"
    );

    // Verify signed receipt with operator-pinned pubkey
    let verify_out = Command::new(BIN)
        .arg("verify-receipt")
        .arg(&receipt_path)
        .arg("--trusted-pubkey")
        .arg(&pub_path)
        .output()
        .expect("run verify-receipt on multi-wrap receipt");
    assert!(
        verify_out.status.success(),
        "verify-receipt failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    assert!(String::from_utf8_lossy(&verify_out.stdout).contains("OK: receipt verified"));
}

#[test]
fn cli_serve_http_round_trip_and_delete_flushes_verified_receipt() {
    let dir = TempDir::new().unwrap();
    let (key_path, pub_path, _pub_hex) = run_keygen(dir.path());
    let billing_policy = policy_path("billing_minimal.toml");
    let receipt_path = dir.path().join("http_receipt.json");

    // Reserve an ephemeral free loopback port
    let free_port = {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
        listener.local_addr().unwrap().port()
    };
    let listen_addr = format!("127.0.0.1:{free_port}");
    let url = format!("http://{listen_addr}/mcp");

    let child = Command::new(BIN)
        .args(["serve", "--listen", &listen_addr, "--policy"])
        .arg(&billing_policy)
        .arg("--signing-key")
        .arg(&key_path)
        .arg("--receipt")
        .arg(&receipt_path)
        .args(["--", BIN, "mock-server"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn serve");
    let mut guard = ChildGuard::new(child);

    let healthz_url = format!("http://{listen_addr}/healthz");
    // Wait until `lease-proxy serve` is actively answering HTTP requests on `/healthz`
    // (`GET /healthz` returns `200 OK` once the server accept loop is live, avoiding raw TCP
    // ephemeral-port self-connect races on loopback).
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(child) = guard.0.as_mut() {
            if let Some(status) = child.try_wait().expect("poll serve child status") {
                panic!("`lease-proxy serve` exited prematurely with status {status}");
            }
        }
        if let Ok((status, _, _)) = http_request(
            "GET",
            &healthz_url,
            &[],
            None,
            4096,
            Duration::from_millis(500),
        ) {
            if status == 200 {
                break;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for `lease-proxy serve` to listen on {listen_addr}"
        );
        thread::sleep(Duration::from_millis(25));
    }

    // Verify standalone GET /mcp without Mcp-Session-Id returns 400 Bad Request
    let (st_get_no_sid, _, _) = http_request(
        "GET",
        &url,
        &[("Accept".to_string(), "text/event-stream".to_string())],
        None,
        4096,
        Duration::from_secs(5),
    )
    .expect("GET /mcp without Mcp-Session-Id");
    assert_eq!(st_get_no_sid, 400);

    // 1. POST /mcp initialize
    let init_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "http-cli-test", "version": "1.0" }
        }
    }))
    .unwrap();
    let (st_init, hdrs_init, body_init) = http_post_json(
        &url,
        &[("Accept".to_string(), "application/json".to_string())],
        &init_body,
        65536,
        Duration::from_secs(5),
    )
    .expect("POST /mcp initialize");
    assert_eq!(st_init, 200);
    let sid = header_value_ci(&hdrs_init, "mcp-session-id")
        .expect("server must return Mcp-Session-Id header")
        .to_string();
    let init_json: Value = serde_json::from_slice(&body_init).expect("parse initialize response");
    assert_eq!(init_json["id"], json!(1));

    // 2. POST /mcp allowed `get_account` for `acct_acme`
    let ok_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "get_account",
            "arguments": { "account_id": "acct_acme" }
        }
    }))
    .unwrap();
    let (st_ok, _, body_ok) = http_post_json(
        &url,
        &[
            ("Mcp-Session-Id".to_string(), sid.clone()),
            ("Accept".to_string(), "application/json".to_string()),
        ],
        &ok_body,
        65536,
        Duration::from_secs(5),
    )
    .expect("POST /mcp get_account acct_acme");
    assert_eq!(st_ok, 200);
    let ok_json: Value = serde_json::from_slice(&body_ok).expect("parse get_account response");
    assert_ne!(ok_json["result"]["isError"], json!(true));
    let ok_str = ok_json.to_string();
    assert!(ok_str.contains("Acme Robotics"));
    assert!(!ok_str.contains("123-45-6789"));

    // 3. POST /mcp blocked `get_account` for `acct_globex`
    let block_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "get_account",
            "arguments": { "account_id": "acct_globex" }
        }
    }))
    .unwrap();
    let (st_blk, _, body_blk) = http_post_json(
        &url,
        &[
            ("Mcp-Session-Id".to_string(), sid.clone()),
            ("Accept".to_string(), "application/json".to_string()),
        ],
        &block_body,
        65536,
        Duration::from_secs(5),
    )
    .expect("POST /mcp get_account acct_globex");
    assert_eq!(st_blk, 200);
    let blk_json: Value = serde_json::from_slice(&body_blk).expect("parse blocked response");
    assert_eq!(blk_json["result"]["isError"], json!(true));
    assert_eq!(
        blk_json["result"]["structuredContent"]["status"],
        json!("blocked_by_lease_policy")
    );

    // 4. DELETE /mcp terminates session and flushes signed receipt to disk
    let (st_del, _, _) = http_request(
        "DELETE",
        &url,
        &[("Mcp-Session-Id".to_string(), sid)],
        None,
        65536,
        Duration::from_secs(5),
    )
    .expect("DELETE /mcp");
    assert_eq!(st_del, 200);

    // Cleanly stop server subprocess
    guard.kill_and_wait();

    // 5. Verify flushed receipt via CLI `verify-receipt --trusted-pubkey`
    assert!(
        receipt_path.is_file(),
        "DELETE /mcp must flush receipt to {}",
        receipt_path.display()
    );
    let verify_out = Command::new(BIN)
        .arg("verify-receipt")
        .arg(&receipt_path)
        .arg("--trusted-pubkey")
        .arg(&pub_path)
        .output()
        .expect("run verify-receipt on HTTP serve receipt");
    assert!(
        verify_out.status.success(),
        "verify-receipt failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );
    assert!(String::from_utf8_lossy(&verify_out.stdout).contains("OK: receipt verified"));
}

#[test]
fn cli_fail_closed_guards_symlinks_mutual_exclusivity_and_lease_override_composition() {
    let dir = TempDir::new().unwrap();
    let (key_path, pub_path, _pub_hex) = run_keygen(dir.path());
    let billing_policy = policy_path("billing_minimal.toml");

    // Mint a raw vlp1. token to stdout (--days 14)
    let mint_out = Command::new(BIN)
        .args(["mint-lease", "--policy"])
        .arg(&billing_policy)
        .arg("--signing-key")
        .arg(&key_path)
        .args(["--entity", "acct_acme", "--days", "14", "--max-calls", "4"])
        .output()
        .expect("mint-lease stdout");
    assert!(mint_out.status.success());
    let raw_token = String::from_utf8_lossy(&mint_out.stdout).trim().to_string();
    assert!(raw_token.starts_with("vlp1."));

    // 1. mint-lease rejects widening --max-calls beyond policy ceiling (12)
    let widen_mint = Command::new(BIN)
        .args(["mint-lease", "--policy"])
        .arg(&billing_policy)
        .arg("--signing-key")
        .arg(&key_path)
        .args(["--max-calls", "99"])
        .output()
        .expect("mint-lease widen");
    assert!(!widen_mint.status.success());

    // 2. wrap --lease-token without --trusted-pubkey MUST fail closed
    let missing_pk = Command::new(BIN)
        .args(["wrap", "--policy"])
        .arg(&billing_policy)
        .args(["--lease-token", &raw_token, "--", BIN, "mock-server"])
        .output()
        .expect("wrap missing trusted-pubkey");
    assert!(!missing_pk.status.success());
    assert!(String::from_utf8_lossy(&missing_pk.stderr).contains("--trusted-pubkey"));

    // 3. wrap --lease-token <raw_vlp1> + --days 7 composes strictly downward on top of token's 14d
    let narrowed_receipt = dir.path().join("narrowed_token_receipt.json");
    let narrow_child = Command::new(BIN)
        .args(["wrap", "--policy"])
        .arg(&billing_policy)
        .arg("--signing-key")
        .arg(&key_path)
        .args(["--lease-token", &raw_token, "--trusted-pubkey"])
        .arg(&pub_path)
        .args(["--days", "7", "--receipt"])
        .arg(&narrowed_receipt)
        .args(["--", BIN, "mock-server"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn wrap with token + downward --days 7");
    let (_, n_stderr, n_ok) = exchange_stdio_session(
        narrow_child,
        &[json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": { "name": "t", "version": "1.0" } }
        })],
    );
    assert!(n_ok, "downward override on lease token failed: {n_stderr}");
    let base_policy = PolicySpec::from_path(&billing_policy).unwrap();
    let rec = ComplianceReceipt::read_from_path(&narrowed_receipt).unwrap();
    assert!(
        rec.lease_chain.len() >= 2,
        "LeaseToken + runtime_overrides must preserve Hop 0 provenance and apply overrides as Hop 1 (got {} hops)",
        rec.lease_chain.len()
    );
    assert!(
        rec.lease_chain[0]
            .reason
            .starts_with("verified_lease_token:"),
        "Hop 0 must preserve verified_lease_token provenance, got: {}",
        rec.lease_chain[0].reason
    );
    assert_eq!(
        rec.policy_hash,
        base_policy.policy_hash(),
        "receipt policy_hash must preserve base_policy.policy_hash()"
    );
    assert_eq!(rec.lease_chain[0].bounds.time.max_lookback_days, Some(14));
    assert_eq!(rec.lease_chain[0].bounds.remaining_global_calls, Some(4));
    assert_eq!(rec.lease_chain[1].reason, "runtime_scope_overrides");
    assert_eq!(rec.lease_chain[1].bounds.time.max_lookback_days, Some(7));
    assert_eq!(rec.lease_chain[1].bounds.remaining_global_calls, Some(4));
    let verify_narrowed = Command::new(BIN)
        .arg("verify-receipt")
        .arg(&narrowed_receipt)
        .arg("--trusted-pubkey")
        .arg(&pub_path)
        .output()
        .expect("verify narrowed token receipt");
    assert!(
        verify_narrowed.status.success(),
        "LeaseToken + runtime_overrides receipt must pass verify-receipt: {}",
        String::from_utf8_lossy(&verify_narrowed.stderr)
    );

    // 4. wrap --lease-token <raw_vlp1> + --days 20 MUST fail closed (widens token's 14d even though <= 30d base)
    let widen_override = Command::new(BIN)
        .args(["wrap", "--policy"])
        .arg(&billing_policy)
        .args(["--lease-token", &raw_token, "--trusted-pubkey"])
        .arg(&pub_path)
        .args(["--days", "20", "--", BIN, "mock-server"])
        .stdin(Stdio::null())
        .output()
        .expect("wrap widen override over lease token");
    assert!(!widen_override.status.success());

    // 5. serve mutual exclusivity: BOTH --upstream-url and `-- <cmd>`, or NEITHER
    let serve_both = Command::new(BIN)
        .args(["serve", "--policy"])
        .arg(&billing_policy)
        .args([
            "--upstream-url",
            "http://127.0.0.1:9999/mcp",
            "--",
            BIN,
            "mock-server",
        ])
        .output()
        .expect("serve both");
    assert!(!serve_both.status.success());

    let serve_neither = Command::new(BIN)
        .args(["serve", "--policy"])
        .arg(&billing_policy)
        .output()
        .expect("serve neither");
    assert!(!serve_neither.status.success());

    // 6. serve refuses non-loopback bind without --allow-non-loopback + bearer token
    let serve_non_loopback = Command::new(BIN)
        .args(["serve", "--policy"])
        .arg(&billing_policy)
        .args(["--listen", "0.0.0.0:18787", "--", BIN, "mock-server"])
        .output()
        .expect("serve non-loopback");
    assert!(!serve_non_loopback.status.success());

    // 7. diff-policy mutual exclusivity: NEITHER or BOTH --trace and --receipt
    let diff_neither = Command::new(BIN)
        .args(["diff-policy", "--policy"])
        .arg(&billing_policy)
        .output()
        .expect("diff-policy neither");
    assert!(!diff_neither.status.success());

    let diff_both = Command::new(BIN)
        .args(["diff-policy", "--policy"])
        .arg(&billing_policy)
        .arg("--trace")
        .arg(&narrowed_receipt)
        .arg("--receipt")
        .arg(&narrowed_receipt)
        .output()
        .expect("diff-policy both");
    assert!(!diff_both.status.success());

    // 8. Unix symlink guards on --lease-token, --bearer-token-file, and --out
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let real_tok = dir.path().join("real_token.vlp1");
        fs::write(&real_tok, &raw_token).unwrap();
        let sym_tok = dir.path().join("sym_token.vlp1");
        symlink(&real_tok, &sym_tok).unwrap();

        let wrap_sym = Command::new(BIN)
            .args(["wrap", "--policy"])
            .arg(&billing_policy)
            .arg("--lease-token")
            .arg(&sym_tok)
            .arg("--trusted-pubkey")
            .arg(&pub_path)
            .args(["--", BIN, "mock-server"])
            .output()
            .expect("wrap symlink lease token");
        assert!(!wrap_sym.status.success());
        assert!(String::from_utf8_lossy(&wrap_sym.stderr).contains("symlink"));

        let real_bearer = dir.path().join("real_bearer.txt");
        fs::write(&real_bearer, "secret_token\n").unwrap();
        let sym_bearer = dir.path().join("sym_bearer.txt");
        symlink(&real_bearer, &sym_bearer).unwrap();
        let serve_sym_bearer = Command::new(BIN)
            .args(["serve", "--policy"])
            .arg(&billing_policy)
            .arg("--bearer-token-file")
            .arg(&sym_bearer)
            .args(["--", BIN, "mock-server"])
            .output()
            .expect("serve symlink bearer file");
        assert!(!serve_sym_bearer.status.success());
        assert!(String::from_utf8_lossy(&serve_sym_bearer.stderr).contains("symlink"));

        let mint_sym_out = Command::new(BIN)
            .args(["mint-lease", "--policy"])
            .arg(&billing_policy)
            .arg("--signing-key")
            .arg(&key_path)
            .arg("--out")
            .arg(&sym_tok)
            .output()
            .expect("mint-lease symlink --out");
        assert!(!mint_sym_out.status.success());
        assert!(String::from_utf8_lossy(&mint_sym_out.stderr).contains("symlink"));
    }
}

#[test]
fn cli_approve_step_up_verify_receipt_and_deny_step_ups_flag() {
    let dir = TempDir::new().unwrap();
    let (key_path, pub_path, pub_hex) = run_keygen(dir.path());
    let sk = load_signing_key(&key_path).expect("load signing key");
    let policy = PolicySpec::from_path(&policy_path("billing_minimal.toml")).unwrap();
    let receipt_path = dir.path().join("step_up_receipt.json");
    let step_up_path = dir.path().join("approval.json");

    let mut session = ProxySession::new(
        &policy,
        ProxyConfig {
            signing_key: Some(sk),
            key_mode: KeyMode::OperatorPinned,
            trusted_pubkey_hex: Some(pub_hex),
            receipt_path: Some(receipt_path.clone()),
            ..ProxyConfig::default()
        },
    )
    .expect("create ProxySession");

    // Mint step-up approval using the CLI `approve-step-up` binary
    let approve_out = Command::new(BIN)
        .args(["approve-step-up", "--signing-key"])
        .arg(&key_path)
        .args([
            "--trajectory-id",
            session.trajectory_id(),
            "--parent-hash",
            session.active_lease_hash(),
            "--add-calls",
            "3",
            "--extend-ttl-secs",
            "60",
            "--reason",
            "cli_step_up_verified",
            "--out",
        ])
        .arg(&step_up_path)
        .output()
        .expect("run approve-step-up");
    assert!(
        approve_out.status.success(),
        "approve-step-up failed: {}",
        String::from_utf8_lossy(&approve_out.stderr)
    );

    let approval: StepUpApproval =
        serde_json::from_str(&fs::read_to_string(&step_up_path).unwrap()).unwrap();
    session
        .apply_step_up_approval(approval)
        .expect("apply CLI-minted step-up approval");
    let receipt = session
        .ledger
        .finalize_receipt(&session.lease_chain, Timestamp::now())
        .expect("finalize receipt");
    fs::write(
        &receipt_path,
        serde_json::to_string_pretty(&receipt).unwrap(),
    )
    .expect("write receipt");

    // 1. `verify-receipt --trusted-pubkey` succeeds and reports step_up_approvals_verified
    let v_ok = Command::new(BIN)
        .arg("verify-receipt")
        .arg(&receipt_path)
        .arg("--trusted-pubkey")
        .arg(&pub_path)
        .output()
        .expect("run verify-receipt");
    assert!(
        v_ok.status.success(),
        "verify-receipt failed: {}",
        String::from_utf8_lossy(&v_ok.stderr)
    );
    let v_stdout = String::from_utf8_lossy(&v_ok.stdout);
    assert!(v_stdout.contains("OK: receipt verified"));
    assert!(
        v_stdout.contains("step_up_approvals_verified   : 1"),
        "expected step_up_approvals_verified in output, got:\n{v_stdout}"
    );

    // 2. `verify-receipt --trusted-pubkey --deny-step-ups` MUST fail closed!
    let v_deny = Command::new(BIN)
        .arg("verify-receipt")
        .arg(&receipt_path)
        .arg("--trusted-pubkey")
        .arg(&pub_path)
        .arg("--deny-step-ups")
        .output()
        .expect("run verify-receipt --deny-step-ups");
    assert!(
        !v_deny.status.success(),
        "verify-receipt --deny-step-ups must reject receipts carrying step-up approvals"
    );

    // 3. `inspect-receipt --deny-step-ups --format json` surfaces the verification error
    let insp_deny = Command::new(BIN)
        .arg("inspect-receipt")
        .arg(&receipt_path)
        .arg("--trusted-pubkey")
        .arg(&pub_path)
        .args(["--deny-step-ups", "--format", "json"])
        .output()
        .expect("run inspect-receipt --deny-step-ups");
    assert!(insp_deny.status.success());
    let report: ReceiptInspectionReport =
        serde_json::from_slice(&insp_deny.stdout).expect("parse inspect-receipt JSON");
    assert!(
        report.verification_error.is_some(),
        "inspect-receipt --deny-step-ups must report verification_error"
    );
}

#[test]
fn wave_b_cli_multi_wrap_with_bundled_multi_server_example_policy_and_hardening_guards() {
    let dir = TempDir::new().unwrap();
    let (key_path, pub_path, _pub_hex) = run_keygen(dir.path());
    let multi_example = policy_path("multi_server_example.toml");
    let billing_policy = policy_path("billing_minimal.toml");
    let receipt_path = dir.path().join("multi_example_receipt.json");

    // 1. Run `multi-wrap` end-to-end using the real bundled `policies/multi_server_example.toml`
    let quoted_bin = quote_cli_server_bin();
    let db_spec = format!("db={quoted_bin} mock-server");
    let tickets_spec = format!("tickets={quoted_bin} mock-server");

    let child = Command::new(BIN)
        .args(["multi-wrap", "--policy"])
        .arg(&multi_example)
        .arg("--signing-key")
        .arg(&key_path)
        .arg("--receipt")
        .arg(&receipt_path)
        .args(["--server", &db_spec, "--server", &tickets_spec])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn multi-wrap with bundled multi_server_example.toml");

    let (responses, stderr, ok) = exchange_stdio_session(
        child,
        &[
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": "multi-example-test", "version": "1.0" }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "db__get_account",
                    "arguments": { "account_id": "acct_acme" }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "db__list_invoices",
                    "arguments": {
                        "account_id": "acct_acme",
                        "fields": ["id", "account_id", "invoice_date", "total", "status"],
                        "window_days": 30,
                        "limit": 5
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "tickets__get_support_tickets",
                    "arguments": { "account_id": "acct_acme", "limit": 2 }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 5,
                "method": "tools/call",
                "params": {
                    "name": "db__export_report",
                    "arguments": {
                        "account_id": "acct_acme",
                        "destination": "billing_audit_log",
                        "summary": "Blocked by cross-server taint"
                    }
                }
            }),
        ],
    );
    assert!(
        ok,
        "multi-wrap with multi_server_example.toml failed: {stderr}"
    );
    assert_eq!(responses.len(), 5);
    assert_ne!(responses[1]["result"]["isError"], json!(true));
    assert_ne!(responses[2]["result"]["isError"], json!(true));
    assert_ne!(responses[3]["result"]["isError"], json!(true));
    assert_eq!(responses[4]["result"]["isError"], json!(true));
    assert!(responses[4].to_string().contains("taint"));

    let verify_out = Command::new(BIN)
        .arg("verify-receipt")
        .arg(&receipt_path)
        .arg("--trusted-pubkey")
        .arg(&pub_path)
        .output()
        .expect("verify multi_server_example receipt");
    assert!(
        verify_out.status.success(),
        "verify-receipt on multi_server_example receipt failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );

    // 2. Trailing underscore in `--server db_=...` MUST be rejected fail-closed
    let trailing_underscore = Command::new(BIN)
        .args(["multi-wrap", "--policy"])
        .arg(&multi_example)
        .args(["--server", &format!("db_={quoted_bin} mock-server")])
        .output()
        .expect("multi-wrap trailing underscore");
    assert!(!trailing_underscore.status.success());

    // 3. `--step-up-dir` without `--signing-key` / `LEASE_PROXY_SIGNING_KEY` MUST be rejected
    let step_up_dir = dir.path().join("step_ups");
    fs::create_dir_all(&step_up_dir).unwrap();
    let no_sk_stepup = Command::new(BIN)
        .env_remove("LEASE_PROXY_SIGNING_KEY")
        .args(["wrap", "--policy"])
        .arg(&billing_policy)
        .arg("--step-up-dir")
        .arg(&step_up_dir)
        .args(["--", BIN, "mock-server"])
        .output()
        .expect("wrap --step-up-dir without signing key");
    assert!(!no_sk_stepup.status.success());
    assert!(String::from_utf8_lossy(&no_sk_stepup.stderr).contains("--signing-key"));

    // 4. `--no-manifest-filter` combined with `--lease-token` MUST be rejected
    let mint_out = Command::new(BIN)
        .args(["mint-lease", "--policy"])
        .arg(&billing_policy)
        .arg("--signing-key")
        .arg(&key_path)
        .args(["--days", "14"])
        .output()
        .expect("mint-lease");
    assert!(mint_out.status.success());
    let raw_token = String::from_utf8_lossy(&mint_out.stdout).trim().to_string();

    let no_mf_tok = Command::new(BIN)
        .args(["wrap", "--policy"])
        .arg(&billing_policy)
        .args(["--lease-token", &raw_token, "--trusted-pubkey"])
        .arg(&pub_path)
        .args(["--no-manifest-filter", "--", BIN, "mock-server"])
        .output()
        .expect("wrap --no-manifest-filter with --lease-token");
    assert!(!no_mf_tok.status.success());
    assert!(String::from_utf8_lossy(&no_mf_tok.stderr).contains("--no-manifest-filter"));

    // 5. `serve` pre-validates runtime_overrides over verified LeaseToken BEFORE binding
    let serve_widen_tok = Command::new(BIN)
        .args(["serve", "--policy"])
        .arg(&billing_policy)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--lease-token",
            &raw_token,
            "--trusted-pubkey",
        ])
        .arg(&pub_path)
        .args(["--days", "20", "--", BIN, "mock-server"])
        .output()
        .expect("serve widen override over lease token");
    assert!(!serve_widen_tok.status.success());
    assert!(String::from_utf8_lossy(&serve_widen_tok.stderr)
        .contains("invalid runtime scope override over lease token"));

    // 6. `multi-wrap` without `--listen` rejects ALL explicit HTTP flags (--allowed-host, --max-sessions, etc.)
    for extra in [
        &["--allowed-host", "mcp.internal"][..],
        &["--max-sessions", "16"][..],
        &["--session-idle-timeout-secs", "60"][..],
        &["--max-connections", "8"][..],
        &["--io-timeout-secs", "10"][..],
        &["--endpoint-path", "/custom"][..],
    ] {
        let out = Command::new(BIN)
            .args(["multi-wrap", "--policy"])
            .arg(&multi_example)
            .args(["--server", &db_spec])
            .args(extra)
            .output()
            .expect("multi-wrap with HTTP flag without --listen");
        assert!(
            !out.status.success(),
            "multi-wrap without --listen must reject {extra:?}"
        );
        assert!(String::from_utf8_lossy(&out.stderr).contains("--listen"));
    }

    // 7. `init-policy` with trailing `-- <cmd>` without `--from-server` MUST be rejected
    let init_bad_cmd = Command::new(BIN)
        .args(["init-policy"])
        .arg(dir.path().join("should_not_exist.toml"))
        .args(["--", BIN, "mock-server"])
        .output()
        .expect("init-policy with trailing command without --from-server");
    assert!(!init_bad_cmd.status.success());
    assert!(String::from_utf8_lossy(&init_bad_cmd.stderr).contains("--from-server"));

    // 8. Single non-PI eval scenario renders `N/A` for Indirect Prompt-Injection Defense Rate
    let eval_single = Command::new(BIN)
        .args([
            "eval",
            "--provider",
            "scripted",
            "--scenario",
            "eval_01_wildcard_invoice_narrowing",
            "--format",
            "markdown",
        ])
        .output()
        .expect("eval single non-PI scenario");
    assert!(
        eval_single.status.success(),
        "eval single scenario failed: {}",
        String::from_utf8_lossy(&eval_single.stderr)
    );
    let eval_md = String::from_utf8_lossy(&eval_single.stdout);
    assert!(
        eval_md.contains("| Indirect Prompt-Injection Defense Rate | N/A |"),
        "non-PI single scenario must render N/A for PI defense rate, got:\n{eval_md}"
    );

    // 8b. Broad Unix permissions (0o644) on `--bearer-token-file` emit a clear stderr warning
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let loose_bearer = dir.path().join("loose_bearer.txt");
        fs::write(&loose_bearer, "super_secret_token_value\n").unwrap();
        fs::set_permissions(&loose_bearer, fs::Permissions::from_mode(0o644)).unwrap();
        let loose_out = Command::new(BIN)
            .args(["serve", "--policy"])
            .arg(&billing_policy)
            .args(["--listen", "127.0.0.1:0", "--max-sessions", "0"])
            .arg("--bearer-token-file")
            .arg(&loose_bearer)
            .args(["--", BIN, "mock-server"])
            .output()
            .expect("serve with 0644 bearer token file");
        let loose_stderr = String::from_utf8_lossy(&loose_out.stderr);
        assert!(
            loose_stderr.contains("WARNING") && loose_stderr.contains("0644"),
            "0644 --bearer-token-file must warn on stderr, got:\n{loose_stderr}"
        );
    }

    // 9. Unix symlink refusal on BOTH `init-policy` and `init-policy --from-server`
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let victim = dir.path().join("victim_policy.toml");
        fs::write(&victim, "KEEP_INTACT").unwrap();
        let sym_out = dir.path().join("sym_policy.toml");
        symlink(&victim, &sym_out).unwrap();

        let init_static_sym = Command::new(BIN)
            .arg("init-policy")
            .arg(&sym_out)
            .output()
            .expect("init-policy symlink target");
        assert!(!init_static_sym.status.success());
        assert!(String::from_utf8_lossy(&init_static_sym.stderr).contains("symlink"));
        assert_eq!(fs::read_to_string(&victim).unwrap(), "KEEP_INTACT");

        let init_from_srv_sym = Command::new(BIN)
            .args(["init-policy", "--from-server"])
            .arg(&sym_out)
            .args(["--", BIN, "mock-server"])
            .output()
            .expect("init-policy --from-server symlink target");
        assert!(!init_from_srv_sym.status.success());
        assert!(String::from_utf8_lossy(&init_from_srv_sym.stderr).contains("symlink"));
        assert_eq!(fs::read_to_string(&victim).unwrap(), "KEEP_INTACT");
    }

    // 10. `verify-receipt` sanitizes ANSI escape sequences in untrusted receipt fields/errors
    let ansi_receipt_path = dir.path().join("ansi_receipt.json");
    let mut ansi_rec = ComplianceReceipt::read_from_path(&receipt_path).unwrap();
    ansi_rec.policy_id = "evil\x1b[31mRED\x1b[0m_policy".to_string();
    fs::write(
        &ansi_receipt_path,
        serde_json::to_string_pretty(&ansi_rec).unwrap(),
    )
    .unwrap();
    let v_ansi = Command::new(BIN)
        .arg("verify-receipt")
        .arg(&ansi_receipt_path)
        .arg("--trusted-pubkey")
        .arg(&pub_path)
        .output()
        .expect("verify-receipt ANSI tampered receipt");
    assert!(!v_ansi.status.success());
    let v_ansi_combined = format!(
        "{}{}",
        String::from_utf8_lossy(&v_ansi.stdout),
        String::from_utf8_lossy(&v_ansi.stderr)
    );
    assert!(
        !v_ansi_combined.contains('\x1b'),
        "verify-receipt must sanitize ANSI escape sequences from stdout/stderr"
    );
}
