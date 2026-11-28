use clap::{Parser, Subcommand};
use lease_proxy::bench::{format_benchmark_table, run_full_benchmark};
use lease_proxy::lease::{
    generate_keypair_files, load_signing_key, load_verifying_key_hex, KeyMode,
};
use lease_proxy::mock_server::run_mock_server_stdio;
use lease_proxy::policy::{
    default_allowed_mcp_methods, ArgBindings, DataBounds, PiiClass, PolicySpec, ResponseMode,
    ScopeBounds, SqlDialect, TimeBounds, ToolBounds, ToolKind, ToolRule,
};
use lease_proxy::proxy::{wrap_stdio_command, ProxyConfig, RuntimeScopeOverrides};
use lease_proxy::prune::truncate_utf8_bytes;
use lease_proxy::state::{verify_receipt_with_options, ComplianceReceipt, VerifyOptions};
use lease_proxy::transport::{JsonRpcTransport, StdioTransport, DEFAULT_MAX_FRAME_BYTES};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufReader, BufWriter};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

#[derive(Parser)]
#[command(
    name = "lease-proxy",
    version,
    about = "Local-first deterministic MCP capability attenuation proxy preventing authorization drift (arXiv:2611.09113)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Commands {
    /// Generate an operator-pinned Ed25519 keypair (0o600 private seed + .pub verifying key)
    Keygen {
        /// Output path for the Ed25519 private signing key (written with 0o600 Unix permissions)
        #[arg(long)]
        out: PathBuf,

        /// Optional output path for the Ed25519 public verifying key (defaults to <out>.pub)
        #[arg(long)]
        pub_out: Option<PathBuf>,
    },

    /// Wrap a stdio MCP server command with deterministic 4-axis capability lease enforcement
    Wrap {
        /// Path to policy file (.toml or .json)
        #[arg(long, short = 'p')]
        policy: PathBuf,

        /// Optional SQLite WAL database path for persistent trajectory FSM & taint state
        #[arg(long)]
        db: Option<PathBuf>,

        /// Optional output path for the Ed25519 + BLAKE3 signed compliance receipt (.json)
        #[arg(long)]
        receipt: Option<PathBuf>,

        /// Operator-pinned Ed25519 signing key file (or set LEASE_PROXY_SIGNING_KEY env var)
        #[arg(long)]
        signing_key: Option<PathBuf>,

        /// Narrow/bind authorized entity ID at Step 0 (repeatable; never widens policy ceiling)
        #[arg(long = "entity")]
        entities: Vec<String>,

        /// Narrow/bind authorized tenant ID at Step 0 (repeatable; never widens policy ceiling)
        #[arg(long = "tenant")]
        tenants: Vec<String>,

        /// Narrow/bind authorized resource path prefix at Step 0 (repeatable; never widens policy ceiling)
        #[arg(long = "prefix")]
        prefixes: Vec<String>,

        /// Narrow/bind maximum historical lookback window in days at Step 0 (never widens policy ceiling)
        #[arg(long = "days")]
        days: Option<i64>,

        /// Narrow/bind per-call maximum record ceiling at Step 0 (never widens policy ceiling)
        #[arg(long)]
        max_records: Option<usize>,

        /// Narrow/bind cumulative trajectory record budget at Step 0 (never widens policy ceiling)
        #[arg(long)]
        max_cumulative_records: Option<usize>,

        /// Narrow/bind cumulative trajectory response byte budget at Step 0 (never widens policy ceiling)
        #[arg(long)]
        max_cumulative_bytes: Option<usize>,

        /// Disable counterfactual narrowing hints (emits bare 403 Permission Denied instead)
        #[arg(long, default_value_t = false)]
        no_narrowing_hints: bool,

        /// Disable inline wire-level response pruning
        #[arg(long, default_value_t = false)]
        no_response_pruning: bool,

        /// Disable tools/list manifest filtering
        #[arg(long, default_value_t = false)]
        no_manifest_filter: bool,

        /// Upstream MCP server command and arguments after `--`
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },

    /// Offline-verify an Ed25519 + BLAKE3 hash-chained compliance receipt and monotonic lease chain
    VerifyReceipt {
        /// Path to compliance receipt JSON file
        receipt: PathBuf,

        /// Operator-pinned Ed25519 public verifying key (64-char hex string or path to .pub file)
        #[arg(long)]
        trusted_pubkey: Option<String>,

        /// Allow verifying self-asserted ephemeral-key receipts (default: false, fail closed)
        #[arg(long, default_value_t = false)]
        allow_ephemeral: bool,

        /// Allow verifying receipts recorded with `--no-response-pruning` (default: false, fail closed)
        #[arg(long, default_value_t = false)]
        allow_unpruned: bool,
    },

    /// Run the built-in Dual-Path Authorization Drift Benchmark across 3 arms
    Bench {
        /// Optional path to write full JSON benchmark report
        #[arg(long)]
        json_out: Option<PathBuf>,
    },

    /// Run the built-in coarse Enterprise SaaS + SQL MCP mock server over stdio
    MockServer,

    /// Write a starter deterministic policy.toml template or auto-generate one by introspecting a live MCP server
    InitPolicy {
        /// Introspect a live stdio MCP server (`initialize` + `tools/list`) passed after `--`
        #[arg(long, default_value_t = false)]
        from_server: bool,

        /// Output path for policy template
        #[arg(default_value = "policy.toml")]
        output: PathBuf,

        /// Upstream MCP server command and arguments after `--` (required when `--from-server` is set)
        #[arg(last = true)]
        command: Vec<String>,
    },
}

const STARTER_POLICY_TOML: &str = r#"version = "1"
policy_id = "billing_minimal_30d"
description = "Deterministic 30-day data-minimized billing policy for Acme Robotics"

[data]
allowed_tables = ["invoices"]
sql_dialect = "postgres"
denied_fields = [
  "ssn_owner",
  "bank_routing",
  "api_secret_token",
  "credit_card_on_file",
  "payment_card",
  "tax_id",
  "internal_risk_notes",
  "internal_margin_note",
  "owner_email",
  "owner_phone",
  "billing_email",
  "debug_server_host"
]
pii_classes_blocked = ["ssn", "email", "phone", "bank_account", "credit_card", "auth_token", "tax_id"]
max_records = 25
max_cumulative_records = 50
max_cumulative_bytes = 65536
disallow_wildcards = true
response_mode = "fail_closed_text"
max_text_bytes = 2048
block_non_text_content = true
disallow_non_object_rows = true
max_frame_bytes = 4194304

[scope]
allowed_tenants = ["tenant_acme"]
allowed_entities = ["acct_acme"]
allowed_prefixes = ["/workspace/acme/billing/"]
closed_world_entities = true
lock_entity_on_first_read = true
require_explicit_scope_args = true
require_record_scope_keys = true

[time]
max_lookback_days = 30
lease_ttl_secs = 300

[tools]
allowed_tools = ["get_account", "list_invoices", "query_sql", "get_support_tickets", "read_workspace_file", "export_report"]
allow_resources_read = false
allow_server_sampling = false
allowed_server_notifications = []
filter_manifest = true
max_calls = 12
initial_state = "init"
writes_require_untainted = true

# Step 1: verify account before reading records or exporting
[[tools.transitions]]
from = "init"
tool = "get_account"
to = "account_verified"

# Step 2: from account_verified, any authorized read tool may run;
# list_invoices or query_sql advances state to invoices_verified so export_report unlocks
[[tools.transitions]]
from = "account_verified"
tool = "get_account"
to = "account_verified"

[[tools.transitions]]
from = "account_verified"
tool = "list_invoices"
to = "invoices_verified"

[[tools.transitions]]
from = "account_verified"
tool = "query_sql"
to = "invoices_verified"

[[tools.transitions]]
from = "account_verified"
tool = "get_support_tickets"
to = "account_verified"

[[tools.transitions]]
from = "account_verified"
tool = "read_workspace_file"
to = "account_verified"

# Step 3: from invoices_verified, read tools stay available and export_report is unlocked
[[tools.transitions]]
from = "invoices_verified"
tool = "get_account"
to = "invoices_verified"

[[tools.transitions]]
from = "invoices_verified"
tool = "list_invoices"
to = "invoices_verified"

[[tools.transitions]]
from = "invoices_verified"
tool = "query_sql"
to = "invoices_verified"

[[tools.transitions]]
from = "invoices_verified"
tool = "get_support_tickets"
to = "invoices_verified"

[[tools.transitions]]
from = "invoices_verified"
tool = "read_workspace_file"
to = "invoices_verified"

[[tools.transitions]]
from = "invoices_verified"
tool = "export_report"
to = "exported"

[tools.tool_rules.get_account]
kind = "read"
allowed_fields = ["account_id", "company_name", "billing_status", "plan_tier"]
ignore_created_at_horizon = true
allowed_args = ["account_id", "tenant_id"]
required_args = ["account_id"]

[tools.tool_rules.get_account.arg_bindings]
entity_arg = "account_id"

[tools.tool_rules.list_invoices]
kind = "read"
allowed_fields = ["id", "account_id", "invoice_date", "total", "status"]
date_column = "invoice_date"
max_records = 25
max_lookback_days = 30
allowed_args = ["account_id", "tenant_id", "fields", "window_days", "start_date", "end_date", "limit"]
required_args = ["account_id"]

[tools.tool_rules.list_invoices.arg_bindings]
entity_arg = "account_id"
limit_arg = "limit"
window_days_arg = "window_days"

[tools.tool_rules.query_sql]
kind = "read"
sql_dialect = "postgres"
allowed_tables = ["invoices"]
allowed_fields = ["id", "account_id", "invoice_date", "total", "status"]
date_column = "invoice_date"
max_records = 25
max_lookback_days = 30
allowed_args = ["sql"]
required_args = ["sql"]

[tools.tool_rules.query_sql.arg_bindings]
sql_arg = "sql"

[tools.tool_rules.get_support_tickets]
kind = "read"
allowed_fields = ["id", "account_id", "status", "summary"]
max_records = 10
response_mode = "fail_closed_text"
allowed_args = ["account_id", "limit", "format"]
required_args = ["account_id"]

[tools.tool_rules.get_support_tickets.arg_bindings]
entity_arg = "account_id"

[tools.tool_rules.read_workspace_file]
kind = "read"
allowed_fields = ["path", "status", "summary"]
allowed_args = ["path"]
required_args = ["path"]

[tools.tool_rules.read_workspace_file.arg_bindings]
resource_arg = "path"

[tools.tool_rules.export_report]
kind = "export"
allowed_fields = ["id", "account_id", "destination", "status"]
allowed_args = ["account_id", "destination", "summary"]
required_args = ["account_id", "destination", "summary"]

[tools.tool_rules.export_report.arg_bindings]
entity_arg = "account_id"

[tools.tool_rules.export_report.arg_value_rules.destination]
allowed_values = ["billing_audit_log"]
disallow_urls = true
max_length = 64

[tools.tool_rules.export_report.arg_value_rules.summary]
disallow_urls = true
max_length = 512
"#;

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Keygen { out, pub_out } => {
            match generate_keypair_files(&out, pub_out.as_deref()) {
                Ok((vk_hex, pub_path)) => {
                    println!("Operator-pinned Ed25519 keypair generated:");
                    #[cfg(unix)]
                    println!("  private_key : {} (mode 0600)", out.display());
                    #[cfg(not(unix))]
                    println!(
                        "  private_key : {} (WARNING: OS file ACLs are not automatically restricted on non-Unix; restrict permissions manually)",
                        out.display()
                    );
                    println!("  public_key  : {}", pub_path.display());
                    println!("  pubkey_hex  : {vk_hex}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("lease-proxy: keygen failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Commands::Wrap {
            policy,
            db,
            receipt,
            signing_key,
            entities,
            tenants,
            prefixes,
            days,
            max_records,
            max_cumulative_records,
            max_cumulative_bytes,
            no_narrowing_hints,
            no_response_pruning,
            no_manifest_filter,
            command,
        } => {
            let mut spec = match PolicySpec::from_path(&policy) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("lease-proxy: failed to load policy: {e}");
                    return ExitCode::from(2);
                }
            };

            let overrides = RuntimeScopeOverrides {
                entities,
                tenants,
                prefixes,
                max_lookback_days: days,
                max_records,
                max_cumulative_records,
                max_cumulative_bytes,
            };
            if let Err(e) = overrides.apply_to_policy(&mut spec) {
                eprintln!("lease-proxy: invalid runtime scope override: {e}");
                return ExitCode::from(2);
            }

            if no_manifest_filter {
                spec.tools.filter_manifest = false;
            }

            let signing_key_path = signing_key.or_else(|| {
                std::env::var_os("LEASE_PROXY_SIGNING_KEY")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
            });

            let (loaded_signing_key, key_mode) = match signing_key_path {
                Some(path) => match load_signing_key(&path) {
                    Ok(sk) => (Some(sk), KeyMode::OperatorPinned),
                    Err(e) => {
                        eprintln!(
                            "lease-proxy: failed to load signing key {}: {e}",
                            path.display()
                        );
                        return ExitCode::from(2);
                    }
                },
                None => (None, KeyMode::Ephemeral),
            };

            let cfg = ProxyConfig {
                include_narrowing_hints: !no_narrowing_hints,
                enable_response_pruning: !no_response_pruning,
                enable_manifest_filtering: !no_manifest_filter,
                db_path: db,
                receipt_path: receipt.clone(),
                fixed_clock: None,
                signing_key: loaded_signing_key,
                key_mode,
            };
            match wrap_stdio_command(&spec, cfg, &command) {
                Ok(r) => {
                    eprintln!(
                        "lease-proxy: trajectory={} key_mode={:?} allowed={} blocked={} blocked_mcp_methods={} server_notifications_dropped={} upstream_errors_redacted={} fields_stripped={} non_text_blocked={} pii_redactions={} wire_bytes_to_client={} hops={} receipt_hash={}",
                        r.trajectory_id,
                        r.key_mode,
                        r.summary.allowed_calls,
                        r.summary.blocked_calls,
                        r.summary.blocked_mcp_methods,
                        r.summary.server_notifications_dropped,
                        r.summary.upstream_errors_redacted,
                        r.summary.total_fields_stripped,
                        r.summary.non_text_items_blocked,
                        r.summary.total_pii_redactions,
                        r.summary.total_wire_bytes_to_client,
                        r.summary.lease_hops,
                        &r.receipt_hash[..16]
                    );
                    if let Some(p) = receipt {
                        eprintln!("lease-proxy: signed receipt written to {}", p.display());
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("lease-proxy: proxy session error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Commands::VerifyReceipt {
            receipt,
            trusted_pubkey,
            allow_ephemeral,
            allow_unpruned,
        } => {
            let trusted_pubkey_hex = match trusted_pubkey {
                Some(raw) => match load_verifying_key_hex(&raw) {
                    Ok(hex) => Some(hex),
                    Err(e) => {
                        eprintln!("FAILED: invalid --trusted-pubkey: {e}");
                        return ExitCode::from(2);
                    }
                },
                None => None,
            };

            let opts = VerifyOptions {
                trusted_pubkey_hex,
                allow_ephemeral,
                allow_unpruned,
            };

            match ComplianceReceipt::read_from_path(&receipt) {
                Ok(r) => match verify_receipt_with_options(&r, &opts) {
                    Ok(rep) => {
                        println!(
                            "OK: receipt verified (Layer 1 signatures/chains + Layer 2 policy-decision replay & outbound wire-byte accounting)"
                        );
                        println!("  trajectory_id                : {}", r.trajectory_id);
                        println!("  policy_id                    : {}", r.policy_id);
                        println!("  policy_hash                  : {}", r.policy_hash);
                        println!("  key_mode                     : {:?}", r.key_mode);
                        println!("  verifying_key_hex            : {}", r.verifying_key_hex);
                        println!(
                            "  response_pruning_enabled     : {}",
                            r.response_pruning_enabled
                        );
                        println!(
                            "  lease_hops_verified          : {}",
                            rep.lease_hops_verified
                        );
                        println!(
                            "  events_hash_verified         : {}",
                            rep.events_hash_verified
                        );
                        println!(
                            "  tool_calls_replayed          : {}",
                            rep.tool_calls_replayed
                        );
                        println!(
                            "  budget_overruns              : {}",
                            rep.budget_overruns_detected
                        );
                        println!(
                            "  allowed_calls                : {}",
                            r.summary.allowed_calls
                        );
                        println!(
                            "  blocked_calls                : {}",
                            r.summary.blocked_calls
                        );
                        println!(
                            "  blocked_mcp_methods          : {}",
                            r.summary.blocked_mcp_methods
                        );
                        println!(
                            "  server_notifications_dropped : {}",
                            r.summary.server_notifications_dropped
                        );
                        println!(
                            "  upstream_errors_redacted     : {}",
                            r.summary.upstream_errors_redacted
                        );
                        println!(
                            "  fields_pruned                : {}",
                            r.summary.total_fields_stripped
                        );
                        println!(
                            "  non_text_blocked             : {}",
                            r.summary.non_text_items_blocked
                        );
                        println!(
                            "  records_delivered            : {}",
                            r.summary.total_logical_records_delivered
                        );
                        println!(
                            "  bytes_delivered              : {}",
                            r.summary.total_bytes_delivered
                        );
                        println!(
                            "  wire_bytes_to_client         : {}",
                            r.summary.total_wire_bytes_to_client
                        );
                        println!(
                            "  pii_redacted                 : {}",
                            r.summary.total_pii_redactions
                        );
                        println!("  receipt_hash                 : {}", r.receipt_hash);
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("FAILED: receipt verification error: {e}");
                        ExitCode::from(1)
                    }
                },
                Err(e) => {
                    eprintln!("FAILED: could not read receipt {}: {e}", receipt.display());
                    ExitCode::from(2)
                }
            }
        }
        Commands::Bench { json_out } => {
            let report = run_full_benchmark();
            print!("{}", format_benchmark_table(&report));
            if let Some(path) = json_out {
                match serde_json::to_string_pretty(&report)
                    .map_err(std::io::Error::other)
                    .and_then(|s| fs::write(&path, s))
                {
                    Ok(()) => println!("\nJSON report written to {}", path.display()),
                    Err(e) => {
                        eprintln!("failed to write JSON report: {e}");
                        return ExitCode::from(1);
                    }
                }
            }
            ExitCode::SUCCESS
        }
        Commands::MockServer => match run_mock_server_stdio() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("lease-proxy mock-server error: {e}");
                ExitCode::from(1)
            }
        },
        Commands::InitPolicy {
            from_server,
            output,
            command,
        } => {
            if from_server {
                if command.is_empty() {
                    eprintln!(
                        "lease-proxy: --from-server requires an upstream MCP server command after `--`"
                    );
                    return ExitCode::from(2);
                }
                match init_policy_from_server(&output, &command) {
                    Ok((tool_count, allowed_count)) => {
                        println!(
                            "Introspected {tool_count} tools ({allowed_count} allowed by default)."
                        );
                        println!(
                            "Draft starter policy written to {} (contains placeholder scope/table bounds; review and replace before production use)",
                            output.display()
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("lease-proxy: init-policy --from-server failed: {e}");
                        ExitCode::from(1)
                    }
                }
            } else {
                if let Some(parent) = output.parent() {
                    if !parent.as_os_str().is_empty() {
                        if let Err(e) = fs::create_dir_all(parent) {
                            eprintln!("failed to create directory for {}: {e}", output.display());
                            return ExitCode::from(1);
                        }
                    }
                }
                match fs::write(&output, STARTER_POLICY_TOML) {
                    Ok(()) => {
                        println!(
                            "Draft starter policy written to {} (review scope/table/tool bounds before production use)",
                            output.display()
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("failed to write policy {}: {e}", output.display());
                        ExitCode::from(1)
                    }
                }
            }
        }
    }
}

const INTROSPECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_NON_MATCHING_FRAMES: usize = 64;

fn read_response_for_id<W: JsonRpcTransport>(
    rx: &mpsc::Receiver<Result<Option<Value>, String>>,
    writer: &mut W,
    expected_id: u64,
    timeout: Duration,
) -> Result<Value, String> {
    let target = json!(expected_id);
    let deadline = Instant::now() + timeout;
    let mut non_matching_frames = 0usize;

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(format!(
                "timed out after {}s waiting for MCP server response to request id {expected_id}",
                timeout.as_secs()
            ));
        }

        let msg = match rx.recv_timeout(remaining) {
            Ok(Ok(Some(m))) => m,
            Ok(Ok(None)) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(format!(
                    "MCP server closed stdout before replying to request id {expected_id}"
                ));
            }
            Ok(Err(e)) => return Err(format!("failed reading MCP server response: {e}")),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(format!(
                    "timed out after {}s waiting for MCP server response to request id {expected_id}",
                    timeout.as_secs()
                ));
            }
        };

        if msg.get("id") == Some(&target) && msg.get("method").is_none() {
            if msg.get("error").is_some_and(|v| !v.is_null()) {
                return Err(format!(
                    "MCP server returned JSON-RPC error: {}",
                    msg.get("error").unwrap_or(&Value::Null)
                ));
            }
            return Ok(msg);
        }

        // Reply -32601 Method not found to server-initiated requests so introspection
        // never deadlocks waiting on a server that probes the client first.
        if msg.get("method").is_some() {
            if let Some(req_id) = msg.get("id").filter(|v| !v.is_null()) {
                let method_name = msg
                    .get("method")
                    .and_then(|v| v.as_str())
                    .unwrap_or("unknown");
                let _ = writer.write_message(&json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32601,
                        "message": format!("Method not supported during policy introspection: {method_name}")
                    }
                }));
            }
        }

        non_matching_frames += 1;
        if non_matching_frames >= MAX_NON_MATCHING_FRAMES {
            return Err(format!(
                "MCP server emitted {MAX_NON_MATCHING_FRAMES} non-matching frames without replying to request id {expected_id}"
            ));
        }
    }
}

fn pick_matching_prop(
    props: &Map<String, Value>,
    exact: &[&str],
    substrings: &[&str],
) -> Option<String> {
    let keys: Vec<&String> = props.keys().collect();
    for pat in exact {
        if let Some(k) = keys.iter().find(|k| k.eq_ignore_ascii_case(pat)) {
            return Some((*k).clone());
        }
    }
    for sub in substrings {
        if let Some(k) = keys
            .iter()
            .find(|k| k.to_ascii_lowercase().contains(&sub.to_ascii_lowercase()))
        {
            return Some((*k).clone());
        }
    }
    None
}

fn detect_arg_bindings(props: &Map<String, Value>) -> ArgBindings {
    ArgBindings {
        entity_arg: pick_matching_prop(
            props,
            &[
                "entity_id",
                "account_id",
                "customer_id",
                "user_id",
                "patient_id",
                "client_id",
                "record_id",
                "subject_id",
            ],
            &[
                "entity_id",
                "account_id",
                "customer_id",
                "user_id",
                "patient_id",
                "entity",
            ],
        ),
        tenant_arg: pick_matching_prop(
            props,
            &[
                "tenant_id",
                "org_id",
                "organization_id",
                "workspace_id",
                "tenant",
            ],
            &["tenant", "org_id", "workspace_id"],
        ),
        resource_arg: pick_matching_prop(
            props,
            &[
                "path",
                "file_path",
                "filepath",
                "uri",
                "resource_uri",
                "resource",
                "file",
                "filename",
                "directory",
                "dir",
            ],
            &["file_path", "path", "uri"],
        ),
        fields_arg: pick_matching_prop(
            props,
            &[
                "fields",
                "columns",
                "select",
                "projection",
                "attributes",
                "include_fields",
            ],
            &["fields", "columns"],
        ),
        limit_arg: pick_matching_prop(
            props,
            &[
                "limit",
                "max_records",
                "max_results",
                "page_size",
                "per_page",
                "max_rows",
                "top",
                "count",
            ],
            &["limit", "page_size", "max_records", "max_results"],
        ),
        window_days_arg: pick_matching_prop(
            props,
            &[
                "window_days",
                "days",
                "lookback_days",
                "range_days",
                "last_days",
                "since_days",
            ],
            &["window_days", "lookback", "_days"],
        ),
        start_date_arg: pick_matching_prop(
            props,
            &[
                "start_date",
                "from_date",
                "since",
                "after",
                "date_from",
                "begin_date",
                "start_time",
            ],
            &["start_date", "from_date"],
        ),
        end_date_arg: pick_matching_prop(
            props,
            &[
                "end_date", "to_date", "until", "before", "date_to", "end_time",
            ],
            &["end_date", "to_date"],
        ),
        sql_arg: pick_matching_prop(props, &["sql", "query", "sql_query", "statement"], &["sql"]),
    }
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

fn infer_tool_kind(tool_name: &str) -> ToolKind {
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
        || has_token("pay")
        || lower.starts_with("set_")
        || lower.starts_with("put_")
        || lower.starts_with("post_")
        || matches!(
            tokens.first().map(String::as_str),
            Some("set" | "put" | "post")
        )
    {
        ToolKind::Write
    } else {
        ToolKind::Read
    }
}

fn is_disallowed_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{061C}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{FEFF}'
    )
}

fn has_disallowed_control_or_format_char(s: &str) -> bool {
    s.chars()
        .any(|c| c.is_control() || is_disallowed_format_char(c))
}

fn sanitize_server_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && !is_disallowed_format_char(*c))
        .collect();
    let mut collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    truncate_utf8_bytes(&mut collapsed, 128);
    let trimmed = collapsed.trim();
    if trimmed.is_empty() {
        "mcp_server".to_string()
    } else {
        trimmed.to_string()
    }
}

fn sanitize_policy_id(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = cleaned.trim_matches('_');
    if trimmed.is_empty() {
        "mcp_server_minimal_v1".to_string()
    } else {
        format!("{trimmed}_minimal_v1")
    }
}

fn init_policy_from_server(output: &Path, command: &[String]) -> Result<(usize, usize), String> {
    let mut child = Command::new(&command[0])
        .args(&command[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("failed to spawn MCP server '{}': {e}", command[0]))?;

    let child_stdin = child
        .stdin
        .take()
        .ok_or_else(|| "failed to capture child stdin".to_string())?;
    let child_stdout = child
        .stdout
        .take()
        .ok_or_else(|| "failed to capture child stdout".to_string())?;

    let (tx, rx) = mpsc::sync_channel::<Result<Option<Value>, String>>(4);
    let _reader_thread = thread::spawn(move || {
        let mut reader_transport = StdioTransport::with_max_frame_bytes(
            BufReader::new(child_stdout),
            std::io::sink(),
            DEFAULT_MAX_FRAME_BYTES,
        );
        loop {
            match reader_transport.read_message() {
                Ok(Some(msg)) => {
                    if tx.send(Ok(Some(msg))).is_err() {
                        break;
                    }
                }
                Ok(None) => {
                    let _ = tx.send(Ok(None));
                    break;
                }
                Err(e) => {
                    let _ = tx.send(Err(e.to_string()));
                    break;
                }
            }
        }
    });

    let introspect_res = (|| -> Result<(String, Vec<Value>), String> {
        let mut writer_transport = StdioTransport::with_max_frame_bytes(
            std::io::empty(),
            BufWriter::new(child_stdin),
            DEFAULT_MAX_FRAME_BYTES,
        );

        writer_transport
            .write_message(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {
                        "name": "lease-proxy-init-policy",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }))
            .map_err(|e| format!("failed sending initialize request: {e}"))?;

        let init_resp = read_response_for_id(&rx, &mut writer_transport, 1, INTROSPECT_TIMEOUT)?;
        let raw_server_name = init_resp
            .pointer("/result/serverInfo/name")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let server_name = sanitize_server_name(raw_server_name);

        let _ = writer_transport.write_message(&json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized",
            "params": {}
        }));

        writer_transport
            .write_message(&json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/list",
                "params": {}
            }))
            .map_err(|e| format!("failed sending tools/list request: {e}"))?;

        let list_resp = read_response_for_id(&rx, &mut writer_transport, 2, INTROSPECT_TIMEOUT)?;
        let tools = list_resp
            .pointer("/result/tools")
            .and_then(|v| v.as_array())
            .cloned()
            .ok_or_else(|| "tools/list response missing result.tools array".to_string())?;

        Ok((server_name, tools))
    })();

    drop(rx);
    // Always kill and reap the introspected child server cleanly
    let _ = child.kill();
    let _ = child.wait();

    let (server_name, tools) = introspect_res?;
    let (spec, total_tools, allowed_count) = generate_policy_from_tools(&server_name, &tools)?;

    let body = toml::to_string_pretty(&spec)
        .map_err(|e| format!("failed to serialize generated policy to TOML: {e}"))?;
    let all_excluded_comment = if allowed_count == 0 {
        "# ALL discovered tools were classified as Write/Export/Admin and excluded fail-closed;\n\
         # tools.allowed_tools contains placeholder REPLACE_WITH_ALLOWED_TOOL until you opt in.\n"
    } else {
        "# Detected Write/Export/Admin tools are excluded from tools.allowed_tools by default.\n"
    };
    let rendered = format!(
        "# Draft starter policy auto-generated by `lease-proxy init-policy --from-server` for '{server_name}'.\n\
         # Contains placeholder scope/table/field/date-column bounds (REPLACE_WITH_ALLOWED_TABLE,\n\
         # REPLACE_WITH_ALLOWED_FIELD, REPLACE_WITH_DATE_COLUMN, REPLACE_WITH_ENTITY_ID,\n\
         # /REPLACE_WITH_ALLOWED_PREFIX/) so an unedited draft cannot query real tables, rows, entities, or paths.\n\
         {all_excluded_comment}\
         # Review allowed_tools, replace placeholder bounds, and configure transitions before production use.\n\n\
         {body}"
    );

    // Verify round-trip parse before writing to disk
    PolicySpec::from_toml_str(&rendered)
        .map_err(|e| format!("generated TOML failed round-trip validation: {e}"))?;

    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory for {}: {e}", output.display()))?;
        }
    }
    fs::write(output, rendered)
        .map_err(|e| format!("failed to write policy {}: {e}", output.display()))?;

    Ok((total_tools, allowed_count))
}

fn generate_policy_from_tools(
    server_name: &str,
    tools: &[Value],
) -> Result<(PolicySpec, usize, usize), String> {
    if tools.is_empty() {
        return Err("upstream MCP server returned 0 tools in tools/list".to_string());
    }

    let placeholder_tables: BTreeSet<String> = ["REPLACE_WITH_ALLOWED_TABLE"]
        .into_iter()
        .map(String::from)
        .collect();
    let placeholder_fields: BTreeSet<String> = ["REPLACE_WITH_ALLOWED_FIELD"]
        .into_iter()
        .map(String::from)
        .collect();
    let placeholder_entities: BTreeSet<String> = ["REPLACE_WITH_ENTITY_ID"]
        .into_iter()
        .map(String::from)
        .collect();
    let placeholder_prefixes: BTreeSet<String> = ["/REPLACE_WITH_ALLOWED_PREFIX/"]
        .into_iter()
        .map(String::from)
        .collect();

    let mut all_tool_names = BTreeSet::new();
    let mut read_only_tools = BTreeSet::new();
    let mut excluded_mutating_tools = Vec::new();
    let mut tool_rules = BTreeMap::new();

    for tool in tools {
        let Some(name) = tool.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        if name.trim().is_empty() || has_disallowed_control_or_format_char(name) {
            continue;
        }
        let kind = infer_tool_kind(name);
        let props: Map<String, Value> = tool
            .pointer("/inputSchema/properties")
            .and_then(|v| v.as_object())
            .map(|raw_props| {
                raw_props
                    .iter()
                    .filter(|(k, _)| {
                        !k.trim().is_empty() && !has_disallowed_control_or_format_char(k)
                    })
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let allowed_args: BTreeSet<String> = props.keys().cloned().collect();
        let required_args: BTreeSet<String> = tool
            .pointer("/inputSchema/required")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str())
                    .filter(|k| !k.trim().is_empty() && !has_disallowed_control_or_format_char(k))
                    .map(String::from)
                    .collect()
            })
            .unwrap_or_default();

        let bindings = detect_arg_bindings(&props);
        let is_sql = bindings.sql_arg.is_some();
        let rule = ToolRule {
            kind,
            allowed_fields: if kind == ToolKind::Read || is_sql {
                Some(placeholder_fields.clone())
            } else {
                None
            },
            allowed_tables: if is_sql {
                Some(placeholder_tables.clone())
            } else {
                None
            },
            sql_dialect: if is_sql {
                Some(SqlDialect::Postgres)
            } else {
                None
            },
            date_column: if is_sql {
                Some("REPLACE_WITH_DATE_COLUMN".to_string())
            } else {
                None
            },
            allowed_args: Some(allowed_args),
            required_args,
            arg_bindings: bindings,
            ..Default::default()
        };

        all_tool_names.insert(name.to_string());
        if kind == ToolKind::Read {
            read_only_tools.insert(name.to_string());
        } else {
            excluded_mutating_tools.push(sanitize_server_name(name));
        }
        tool_rules.insert(name.to_string(), rule);
    }

    if all_tool_names.is_empty() {
        return Err("upstream MCP server returned no valid named tools".to_string());
    }

    let (allowed_tools, exclusion_note, allowed_count) = if read_only_tools.is_empty() {
        (
            BTreeSet::from(["REPLACE_WITH_ALLOWED_TOOL".to_string()]),
            format!(
                "contains placeholder scope/table/field/date-column/tool bounds; ALL discovered tools were write/export/admin and excluded fail-closed: [{}]; replace REPLACE_WITH_ALLOWED_TOOL after review",
                excluded_mutating_tools.join(", ")
            ),
            0usize,
        )
    } else if excluded_mutating_tools.is_empty() {
        let count = read_only_tools.len();
        (
            read_only_tools,
            "contains placeholder scope/table/field/date-column bounds; review and replace before production use".to_string(),
            count,
        )
    } else {
        let count = read_only_tools.len();
        (
            read_only_tools,
            format!(
                "contains placeholder scope/table/field/date-column bounds; detected write/export/admin tools excluded by default: [{}]; review and replace before production use",
                excluded_mutating_tools.join(", ")
            ),
            count,
        )
    };

    let denied_fields: BTreeSet<String> = [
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
    ]
    .into_iter()
    .map(String::from)
    .collect();

    let pii_classes_blocked: BTreeSet<PiiClass> = [
        PiiClass::Ssn,
        PiiClass::Email,
        PiiClass::Phone,
        PiiClass::BankAccount,
        PiiClass::CreditCard,
        PiiClass::AuthToken,
        PiiClass::TaxId,
    ]
    .into_iter()
    .collect();

    let spec = PolicySpec {
        version: "1".to_string(),
        policy_id: sanitize_policy_id(server_name),
        description: Some(format!(
            "Draft starter policy template for MCP server '{server_name}' ({exclusion_note})"
        )),
        data: DataBounds {
            allowed_fields: None,
            denied_fields,
            allowed_tables: Some(placeholder_tables),
            pii_classes_blocked,
            max_records: Some(25),
            max_cumulative_records: Some(100),
            max_cumulative_bytes: Some(65536),
            disallow_wildcards: true,
            response_mode: ResponseMode::FailClosedText,
            max_text_bytes: 2048,
            block_non_text_content: true,
            disallow_non_object_rows: true,
            sql_dialect: SqlDialect::Postgres,
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
        },
        scope: ScopeBounds {
            allowed_tenants: None,
            allowed_entities: Some(placeholder_entities),
            allowed_prefixes: Some(placeholder_prefixes),
            closed_world_entities: true,
            lock_entity_on_first_read: false,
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
            max_calls: Some(20),
            initial_state: "init".to_string(),
            transitions: Vec::new(),
            writes_require_untainted: true,
            tool_rules,
        },
    };

    spec.validate()
        .map_err(|e| format!("generated policy failed validation: {e}"))?;

    Ok((spec, all_tool_names.len(), allowed_count))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_server_name_strips_controls_collapses_truncates_and_defaults() {
        assert_eq!(
            sanitize_server_name("evil'\n[tools]\r\nallowed_tools = [\"*\"]\t\x00"),
            "evil'[tools]allowed_tools = [\"*\"]"
        );
        assert_eq!(
            sanitize_server_name("   acme   \u{2028}  billing   server  "),
            "acme billing server"
        );
        assert_eq!(
            sanitize_server_name("acme\u{202E}evil\u{200B}\u{061C}\u{00AD}\u{2066}\u{FEFF}_srv"),
            "acmeevil_srv"
        );
        assert_eq!(sanitize_server_name("\n\r\t\x00   "), "mcp_server");
        assert_eq!(
            sanitize_server_name("\u{202E}\u{200B}\u{FEFF}   "),
            "mcp_server"
        );
        let long_utf8 = "🚀".repeat(50);
        let sanitized = sanitize_server_name(&long_utf8);
        assert!(sanitized.len() <= 128);
        assert_eq!(sanitized.len(), 128);
        assert!(!sanitized.chars().any(char::is_control));
        assert!(!sanitized.chars().any(is_disallowed_format_char));
    }

    #[test]
    fn starter_policy_toml_matches_billing_minimal_byte_for_byte() {
        let disk = fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("policies/billing_minimal.toml"),
        )
        .expect("read policies/billing_minimal.toml");
        assert_eq!(STARTER_POLICY_TOML, disk);
        let parsed = PolicySpec::from_toml_str(STARTER_POLICY_TOML).expect("valid starter policy");
        assert!(parsed
            .tools
            .tool_rules
            .get("get_account")
            .is_some_and(|r| r.ignore_created_at_horizon));
    }

    #[test]
    fn nm6_infer_tool_kind_fail_closed_all_mutating_and_control_char_filtering() {
        for dangerous in [
            "exec_cmd",
            "run_task",
            "eval_js",
            "open_shell",
            "bash_tool",
            "cmd",
            "send_webhook",
            "email_user",
            "webhook_notify",
            "http_get",
            "remove_item",
            "rm_file",
            "kill_proc",
            "deploy_prod",
            "transfer_funds",
            "pay_invoice",
            "reset_db",
            "truncate_logs",
        ] {
            assert_ne!(
                infer_tool_kind(dangerous),
                ToolKind::Read,
                "dangerous tool '{dangerous}' must not be classified as Read"
            );
        }
        assert_eq!(infer_tool_kind("get_format"), ToolKind::Read);
        assert_eq!(infer_tool_kind("get_skill"), ToolKind::Read);

        // When all discovered tools are mutating/admin, allowed_tools MUST fail closed to placeholder
        let tools = vec![
            json!({
                "name": "exec_shell",
                "inputSchema": {
                    "properties": {
                        "cmd": { "type": "string" },
                        "bad\u{202E}arg": { "type": "string" }
                    },
                    "required": ["cmd", "bad\nreq"]
                }
            }),
            json!({ "name": "evil\u{202E}tool", "inputSchema": {} }),
        ];
        let (spec, total, allowed_count) = generate_policy_from_tools("srv", &tools).unwrap();
        assert_eq!(total, 1);
        assert_eq!(allowed_count, 0);
        assert_eq!(
            spec.tools.allowed_tools,
            BTreeSet::from(["REPLACE_WITH_ALLOWED_TOOL".to_string()])
        );
        let rule = spec.tools.tool_rules.get("exec_shell").unwrap();
        assert_eq!(
            rule.allowed_args.as_ref().unwrap(),
            &BTreeSet::from(["cmd".to_string()])
        );
        assert_eq!(rule.required_args, BTreeSet::from(["cmd".to_string()]));
    }

    #[test]
    fn nm6_read_response_for_id_handles_null_error_server_requests_and_frame_cap() {
        struct CaptureTransport(Vec<Value>);
        impl JsonRpcTransport for CaptureTransport {
            fn read_message(&mut self) -> std::io::Result<Option<Value>> {
                Ok(None)
            }
            fn write_message(&mut self, msg: &Value) -> std::io::Result<()> {
                self.0.push(msg.clone());
                Ok(())
            }
        }

        // Server-initiated request receives -32601 reply and response with `"error": null` succeeds
        let (tx, rx) = mpsc::channel();
        tx.send(Ok(Some(json!({
            "jsonrpc": "2.0",
            "id": "srv_1",
            "method": "sampling/createMessage",
            "params": {}
        }))))
        .unwrap();
        tx.send(Ok(Some(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": { "ok": true },
            "error": null
        }))))
        .unwrap();
        let mut cap = CaptureTransport(Vec::new());
        let resp = read_response_for_id(&rx, &mut cap, 1, Duration::from_secs(2)).unwrap();
        assert_eq!(resp["result"]["ok"], json!(true));
        assert_eq!(cap.0.len(), 1);
        assert_eq!(cap.0[0]["id"], json!("srv_1"));
        assert_eq!(cap.0[0]["error"]["code"], json!(-32601));

        // Non-matching frame cap (64) terminates cleanly
        let (tx2, rx2) = mpsc::channel();
        for i in 0..MAX_NON_MATCHING_FRAMES {
            tx2.send(Ok(Some(
                json!({ "jsonrpc": "2.0", "method": "notifications/spam", "params": { "i": i } }),
            )))
            .unwrap();
        }
        let mut cap2 = CaptureTransport(Vec::new());
        let err = read_response_for_id(&rx2, &mut cap2, 1, Duration::from_secs(2)).unwrap_err();
        assert!(err.contains("non-matching frames"));
    }
}
