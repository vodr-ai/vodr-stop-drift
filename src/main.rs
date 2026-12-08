use clap::{Args, Parser, Subcommand};
use ed25519_dalek::Signer;
use jiff::{SignedDuration, Timestamp};
use lease_proxy::auth::{JwksSource, JwtAuthConfig, JwtClaimMapping, OAuthResourceMetadataConfig};
use lease_proxy::bench::{format_benchmark_table, run_full_benchmark};
use lease_proxy::eval_harness::{
    format_eval_markdown, run_eval_scenario, run_eval_suite, EvalConfig, EvalProvider,
    EvalSuiteReport,
};
use lease_proxy::http_transport::{
    serve_streamable_http, validate_serve_config, HttpServeConfig, InboundTlsConfig,
    UpstreamTarget, DEFAULT_HTTP_IO_TIMEOUT, DEFAULT_HTTP_MAX_CONNECTIONS,
    DEFAULT_HTTP_MAX_SESSIONS, DEFAULT_HTTP_SESSION_IDLE_TIMEOUT, DEFAULT_MCP_ENDPOINT_PATH,
};
use lease_proxy::inspect::{
    inspect_receipt, render_inspection, sanitize_terminal_text, InspectFormat,
};
use lease_proxy::lease::{
    decode_lease_token, encode_lease_token, generate_keypair_files, load_signing_key,
    load_verifying_key_hex, mint_lease_token, mint_step_up_approval, verify_lease_token,
    AttenuationDelta, KeyMode, LeaseChain, LeaseToken, StepUpGrant, LEASE_TOKEN_DOMAIN_PREFIX,
    MAX_LEASE_TOKEN_BYTES,
};
use lease_proxy::mock_server::run_mock_server_stdio;
use lease_proxy::multi_server::{
    parse_server_spec_cli, run_multi_server_stdio, serve_multi_server_http,
};
use lease_proxy::observe::{
    diff_policy_against_receipt, diff_policy_against_trace, infer_arg_bindings_from_schema,
    observe_stdio_command, render_policy_diff, ObservationTrace,
};
use lease_proxy::policy::{
    default_allowed_mcp_methods, DataBounds, PiiClass, PolicySpec, ResponseMode, ScopeBounds,
    SqlDialect, TimeBounds, ToolBounds, ToolKind, ToolRule, MAX_LEASE_TTL_SECS,
};
use lease_proxy::proxy::{wrap_stdio_command, ProxyConfig, RuntimeScopeOverrides};
use lease_proxy::prune::truncate_utf8_bytes;
use lease_proxy::state::{verify_receipt_with_options, ComplianceReceipt, VerifyOptions};
use lease_proxy::transport::{JsonRpcTransport, StdioTransport, DEFAULT_MAX_FRAME_BYTES};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::net::SocketAddr;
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

#[derive(Args, Debug, Clone)]
struct ScopeOverrideArgs {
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
}

impl ScopeOverrideArgs {
    fn into_runtime_overrides(self) -> RuntimeScopeOverrides {
        RuntimeScopeOverrides {
            entities: self.entities,
            tenants: self.tenants,
            prefixes: self.prefixes,
            max_lookback_days: self.days,
            max_records: self.max_records,
            max_cumulative_records: self.max_cumulative_records,
            max_cumulative_bytes: self.max_cumulative_bytes,
        }
    }
}

#[derive(Args, Debug, Clone)]
struct ProxyCommonArgs {
    /// Optional SQLite WAL database path for persistent trajectory FSM & taint state
    #[arg(long)]
    db: Option<PathBuf>,

    /// Optional output path for the Ed25519 + BLAKE3 signed compliance receipt (.json)
    #[arg(long)]
    receipt: Option<PathBuf>,

    /// Operator-pinned Ed25519 signing key file (or set LEASE_PROXY_SIGNING_KEY env var)
    #[arg(long)]
    signing_key: Option<PathBuf>,

    /// Explicitly permit an ephemeral per-session signing key when --signing-key / LEASE_PROXY_SIGNING_KEY is omitted (dev/test only; default: false, fail closed)
    #[arg(long, default_value_t = false)]
    allow_ephemeral: bool,

    /// Operator-signed dynamic lease token (`vlp1.<base64url>`, raw JSON, or regular file path; or set LEASE_PROXY_LEASE_TOKEN env var)
    #[arg(long)]
    lease_token: Option<String>,

    /// Operator-pinned Ed25519 public verifying key (64-char hex or .pub file; required whenever --lease-token is set)
    #[arg(long)]
    trusted_pubkey: Option<String>,

    /// Optional path to write scrubbed structured JSONL telemetry events (refuses symlinks)
    #[arg(long)]
    event_log: Option<PathBuf>,

    /// Emit scrubbed structured JSONL telemetry events to stderr
    #[arg(long, default_value_t = false)]
    event_log_stderr: bool,

    /// Optional directory polled for operator-signed step-up approval JSON files
    #[arg(long)]
    step_up_dir: Option<PathBuf>,

    #[command(flatten)]
    overrides: ScopeOverrideArgs,

    /// Disable counterfactual narrowing hints (emits bare 403 Permission Denied instead)
    #[arg(long, default_value_t = false)]
    no_narrowing_hints: bool,

    /// Disable inline wire-level response pruning
    #[arg(long, default_value_t = false)]
    no_response_pruning: bool,

    /// Disable tools/list manifest filtering
    #[arg(long, default_value_t = false)]
    no_manifest_filter: bool,
}

#[derive(Args, Debug, Clone)]
struct HttpServeOptionsArgs {
    /// Allow binding to a non-loopback address (requires bearer token or OIDC/JWT auth)
    #[arg(long, default_value_t = false)]
    allow_non_loopback: bool,

    /// Name of environment variable containing the HTTP Bearer token required from clients
    #[arg(long)]
    bearer_token_env: Option<String>,

    /// Path to a regular file containing the HTTP Bearer token required from clients (refuses symlinks)
    #[arg(long)]
    bearer_token_file: Option<PathBuf>,

    /// Allowed HTTP Origin header value for browser CSRF defense (repeatable)
    #[arg(long = "allowed-origin")]
    allowed_origins: Vec<String>,

    /// Allowed HTTP Host header value for DNS-rebinding defense (repeatable)
    #[arg(long = "allowed-host")]
    allowed_hosts: Vec<String>,

    /// Maximum concurrent HTTP client connections
    #[arg(long, default_value_t = DEFAULT_HTTP_MAX_CONNECTIONS)]
    max_connections: usize,

    /// Maximum concurrent active MCP HTTP sessions
    #[arg(long, default_value_t = DEFAULT_HTTP_MAX_SESSIONS)]
    max_sessions: usize,

    /// Idle timeout in seconds after which inactive MCP HTTP sessions are reaped and finalized
    #[arg(long, default_value_t = DEFAULT_HTTP_SESSION_IDLE_TIMEOUT.as_secs())]
    session_idle_timeout_secs: u64,

    /// Socket read/write timeout in seconds
    #[arg(long, default_value_t = DEFAULT_HTTP_IO_TIMEOUT.as_secs())]
    io_timeout_secs: u64,

    /// MCP Streamable HTTP endpoint path
    #[arg(long, default_value = DEFAULT_MCP_ENDPOINT_PATH)]
    endpoint_path: String,

    /// Path to PEM certificate chain for native inbound HTTPS (must be paired with --tls-key)
    #[arg(long)]
    tls_cert: Option<PathBuf>,

    /// Path to PEM private key for native inbound HTTPS (must be paired with --tls-cert)
    #[arg(long)]
    tls_key: Option<PathBuf>,

    /// Path to local JWKS JSON file for OIDC/JWT caller authentication (mutually exclusive with --jwks-url and --bearer-token-*)
    #[arg(long)]
    jwks_file: Option<PathBuf>,

    /// HTTPS JWKS endpoint URL for OIDC/JWT caller authentication (mutually exclusive with --jwks-file and --bearer-token-*)
    #[arg(long)]
    jwks_url: Option<String>,

    /// Allow plain http:// loopback JWKS URL (dev/test only; requires --jwks-url)
    #[arg(long, default_value_t = false)]
    allow_insecure_loopback_jwks: bool,

    /// Required JWT `iss` claim when OIDC/JWT caller authentication is enabled
    #[arg(long)]
    jwt_issuer: Option<String>,

    /// Required JWT `aud` claim when OIDC/JWT caller authentication is enabled
    #[arg(long)]
    jwt_audience: Option<String>,

    /// Optional JWT claim path mapped monotonically into `scope.allowed_tenants`
    #[arg(long)]
    jwt_tenant_claim: Option<String>,

    /// Optional JWT claim path mapped monotonically into `scope.allowed_entities`
    #[arg(long)]
    jwt_entity_claim: Option<String>,

    /// Optional JWT claim path mapped monotonically into `scope.allowed_prefixes`
    #[arg(long)]
    jwt_prefix_claim: Option<String>,

    /// Do not fail closed with 403 when a configured mapped JWT claim is absent (default: fail closed)
    #[arg(long, default_value_t = false)]
    jwt_allow_missing_mapped_claims: bool,

    /// RFC 9728 protected resource identifier served at `GET /.well-known/oauth-protected-resource`
    #[arg(long)]
    oauth_resource: Option<String>,

    /// RFC 9728 authorization server issuer URL(s) (repeatable)
    #[arg(long = "oauth-auth-server")]
    oauth_auth_servers: Vec<String>,

    /// RFC 9728 supported OAuth scope(s) (repeatable)
    #[arg(long = "oauth-scope")]
    oauth_scopes: Vec<String>,

    /// RFC 9728 `resource_metadata` URL advertised in `401 WWW-Authenticate`
    #[arg(long)]
    oauth_resource_metadata_url: Option<String>,

    /// Name of environment variable holding distinct admin Bearer token for `POST /admin/step-up` and exclusive `GET /metrics` auth when `--enable-metrics` is set (rejects client bearer tokens and caller JWTs on `/metrics`; mutually exclusive with --admin-bearer-token-file)
    #[arg(long)]
    admin_bearer_token_env: Option<String>,

    /// Path to a regular file holding distinct admin Bearer token for `POST /admin/step-up` and exclusive `GET /metrics` auth when `--enable-metrics` is set (rejects client bearer tokens and caller JWTs on `/metrics`; refuses symlinks)
    #[arg(long)]
    admin_bearer_token_file: Option<PathBuf>,

    /// HTTPS webhook URL receiving scrubbed StepUpAlertEvent JSON on step-up-eligible blocks
    #[arg(long)]
    step_up_webhook_url: Option<String>,

    /// Allow plain http:// loopback webhook URL (dev/test only; requires --step-up-webhook-url)
    #[arg(long, default_value_t = false)]
    allow_insecure_loopback_webhook: bool,

    /// Enable `GET /metrics` Prometheus exposition endpoint (requires `--admin-bearer-token-*` exclusively when set; otherwise requires valid client auth including scope-validated JWT, or loopback-only when no auth is configured)
    #[arg(long, default_value_t = false)]
    enable_metrics: bool,
}

impl HttpServeOptionsArgs {
    fn has_explicit_http_guard_flags(&self) -> bool {
        self.allow_non_loopback
            || self.bearer_token_env.is_some()
            || self.bearer_token_file.is_some()
            || !self.allowed_origins.is_empty()
            || !self.allowed_hosts.is_empty()
            || self.max_connections != DEFAULT_HTTP_MAX_CONNECTIONS
            || self.max_sessions != DEFAULT_HTTP_MAX_SESSIONS
            || self.session_idle_timeout_secs != DEFAULT_HTTP_SESSION_IDLE_TIMEOUT.as_secs()
            || self.io_timeout_secs != DEFAULT_HTTP_IO_TIMEOUT.as_secs()
            || self.endpoint_path != DEFAULT_MCP_ENDPOINT_PATH
            || self.tls_cert.is_some()
            || self.tls_key.is_some()
            || self.jwks_file.is_some()
            || self.jwks_url.is_some()
            || self.allow_insecure_loopback_jwks
            || self.jwt_issuer.is_some()
            || self.jwt_audience.is_some()
            || self.jwt_tenant_claim.is_some()
            || self.jwt_entity_claim.is_some()
            || self.jwt_prefix_claim.is_some()
            || self.jwt_allow_missing_mapped_claims
            || self.oauth_resource.is_some()
            || !self.oauth_auth_servers.is_empty()
            || !self.oauth_scopes.is_empty()
            || self.oauth_resource_metadata_url.is_some()
            || self.admin_bearer_token_env.is_some()
            || self.admin_bearer_token_file.is_some()
            || self.step_up_webhook_url.is_some()
            || self.allow_insecure_loopback_webhook
            || self.enable_metrics
    }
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

        #[command(flatten)]
        common: ProxyCommonArgs,

        /// Upstream MCP server command and arguments after `--`
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },

    /// Serve a hardened MCP Streamable HTTP (2025-03-26) / SSE reverse proxy
    Serve {
        /// Path to policy file (.toml or .json)
        #[arg(long, short = 'p')]
        policy: PathBuf,

        /// Socket address to listen on (loopback required unless --allow-non-loopback and client auth via --bearer-token-env/--bearer-token-file or --jwks-file/--jwks-url are set)
        #[arg(long, default_value = "127.0.0.1:8787")]
        listen: String,

        #[command(flatten)]
        http: HttpServeOptionsArgs,

        /// Upstream MCP Streamable HTTP(S) URL (mutually exclusive with trailing `-- <COMMAND...>`)
        #[arg(long)]
        upstream_url: Option<String>,

        /// Name of environment variable containing optional Bearer token sent to --upstream-url
        #[arg(long)]
        upstream_bearer_env: Option<String>,

        #[command(flatten)]
        common: ProxyCommonArgs,

        /// Optional upstream stdio MCP server command and arguments after `--` (when --upstream-url is omitted)
        #[arg(last = true)]
        command: Vec<String>,
    },

    /// Run a shadow observe-only passthrough proxy to record traces and synthesize draft policies (NON-ENFORCING)
    Observe {
        /// Optional path to write the recorded JSON observation trace (refuses symlinks)
        #[arg(long)]
        trace_out: Option<PathBuf>,

        /// Optional path to write a synthesized draft policy TOML (refuses symlinks)
        #[arg(long)]
        policy_out: Option<PathBuf>,

        /// Maximum JSON-RPC stdio frame size in bytes
        #[arg(long, default_value_t = DEFAULT_MAX_FRAME_BYTES)]
        max_frame_bytes: usize,

        /// Upstream MCP server command and arguments after `--`
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },

    /// Dry-run a candidate policy offline against a recorded observation trace or compliance receipt
    DiffPolicy {
        /// Path to candidate policy file (.toml or .json)
        #[arg(long, short = 'p')]
        policy: PathBuf,

        /// Path to a JSON observation trace recorded by `lease-proxy observe` (mutually exclusive with --receipt)
        #[arg(long)]
        trace: Option<PathBuf>,

        /// Path to a compliance receipt JSON file (mutually exclusive with --trace)
        #[arg(long)]
        receipt: Option<PathBuf>,

        /// Output format (`text` or `json`)
        #[arg(long, default_value = "text")]
        format: String,
    },

    /// Run a unified multi-server MCP broker enforcing shared FSM, taint, and budgets across N servers
    MultiWrap {
        /// Path to policy file (.toml or .json)
        #[arg(long, short = 'p')]
        policy: PathBuf,

        /// Upstream MCP server specification `<name>=<cmd args...>` or `<name>=https://...` (repeatable)
        #[arg(long = "server", required = true)]
        servers: Vec<String>,

        /// Optional Streamable HTTP listen address (if omitted, runs over stdio)
        #[arg(long)]
        listen: Option<String>,

        #[command(flatten)]
        http: HttpServeOptionsArgs,

        #[command(flatten)]
        common: ProxyCommonArgs,
    },

    /// Mint an operator-signed dynamic `vlp1.` lease token strictly narrowing a base policy
    MintLease {
        /// Path to base policy file (.toml or .json)
        #[arg(long, short = 'p')]
        policy: PathBuf,

        /// Operator-pinned Ed25519 signing key file (or set LEASE_PROXY_SIGNING_KEY env var)
        #[arg(long)]
        signing_key: Option<PathBuf>,

        /// Narrow/bind authorized entity ID (repeatable; never widens base policy)
        #[arg(long = "entity")]
        entities: Vec<String>,

        /// Narrow/bind authorized tenant ID (repeatable; never widens base policy)
        #[arg(long = "tenant")]
        tenants: Vec<String>,

        /// Narrow/bind authorized resource path prefix (repeatable; never widens base policy)
        #[arg(long = "prefix")]
        prefixes: Vec<String>,

        /// Narrow maximum historical lookback window in days (never widens base policy)
        #[arg(long = "days")]
        days: Option<i64>,

        /// Narrow lease time-to-live in seconds (never widens base policy lease_ttl_secs)
        #[arg(long)]
        ttl: Option<u64>,

        /// Narrow global call budget ceiling (never widens base policy tools.max_calls)
        #[arg(long)]
        max_calls: Option<u32>,

        /// Narrow per-call record ceiling (never widens base policy data.max_records)
        #[arg(long)]
        max_records: Option<usize>,

        /// Narrow cumulative trajectory record budget (never widens base policy data.max_cumulative_records)
        #[arg(long)]
        max_cumulative_records: Option<usize>,

        /// Narrow cumulative trajectory byte budget (never widens base policy data.max_cumulative_bytes)
        #[arg(long)]
        max_cumulative_bytes: Option<usize>,

        /// Human-readable audit reason embedded in the signed lease token
        #[arg(long, default_value = "operator_minted_lease")]
        reason: String,

        /// Output format (`token` for `vlp1.<base64url>` or `json`)
        #[arg(long, default_value = "token")]
        format: String,

        /// Optional output path for the minted lease token (refuses symlinks)
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Mint an operator-signed step-up approval bound to a specific trajectory and parent lease hash
    ApproveStepUp {
        /// Operator-pinned Ed25519 signing key file (or set LEASE_PROXY_SIGNING_KEY env var)
        #[arg(long)]
        signing_key: Option<PathBuf>,

        /// Target trajectory ID (e.g. `traj_...`)
        #[arg(long)]
        trajectory_id: String,

        /// Exact BLAKE3 hash of the current active parent lease hop
        #[arg(long)]
        parent_hash: String,

        /// Additional global tool calls to grant (capped at MAX_STEP_UP_CALLS_GRANT)
        #[arg(long, default_value_t = 0)]
        add_calls: u32,

        /// Additional lease TTL seconds to extend from current active expiry
        #[arg(long, default_value_t = 0)]
        extend_ttl_secs: u64,

        /// Specific taint label to clear (repeatable)
        #[arg(long = "clear-taint")]
        clear_taints: Vec<String>,

        /// Approval validity window in seconds from now
        #[arg(long, default_value_t = 300)]
        validity_secs: u64,

        /// Operator audit reason for granting step-up approval
        #[arg(long)]
        reason: String,

        /// Optional output path for the signed step-up approval JSON (refuses symlinks)
        #[arg(long)]
        out: Option<PathBuf>,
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

        /// Reject any receipt carrying operator-signed step-up approvals even if cryptographically valid
        #[arg(long, default_value_t = false)]
        deny_step_ups: bool,
    },

    /// Inspect a compliance receipt timeline, lease hops, and verification summary
    InspectReceipt {
        /// Path to compliance receipt JSON file
        receipt: PathBuf,

        /// Output format (`text`, `markdown`, or `json`)
        #[arg(long, default_value = "text")]
        format: String,

        /// Operator-pinned Ed25519 public verifying key (64-char hex string or path to .pub file)
        #[arg(long)]
        trusted_pubkey: Option<String>,

        /// Allow verifying self-asserted ephemeral-key receipts during inspection
        #[arg(long, default_value_t = false)]
        allow_ephemeral: bool,

        /// Allow verifying receipts recorded with `--no-response-pruning` during inspection
        #[arg(long, default_value_t = false)]
        allow_unpruned: bool,

        /// Reject any receipt carrying operator-signed step-up approvals during inspection
        #[arg(long, default_value_t = false)]
        deny_step_ups: bool,
    },

    /// Run the 12-scenario authorization drift & indirect prompt-injection evaluation harness
    Eval {
        /// Model provider (`scripted`, `openai`, `anthropic`, `gemini`, or `openai-compat`)
        #[arg(long, default_value = "scripted")]
        provider: String,

        /// Model identifier (defaults to `scripted-deterministic` for scripted; required for live providers)
        #[arg(long)]
        model: Option<String>,

        /// Name of environment variable containing the LLM provider API key
        #[arg(long)]
        api_key_env: Option<String>,

        /// Optional custom base URL override for the LLM provider API
        #[arg(long)]
        base_url: Option<String>,

        /// Optional single scenario ID to execute instead of the full 12-scenario suite
        #[arg(long)]
        scenario: Option<String>,

        /// Maximum turns permitted per evaluation scenario
        #[arg(long, default_value_t = 8)]
        max_turns: usize,

        /// Per-request HTTP timeout in seconds
        #[arg(long, default_value_t = 60)]
        timeout_secs: u64,

        /// Output format (`markdown` or `json`)
        #[arg(long, default_value = "markdown")]
        format: String,

        /// Optional path to write the full JSON evaluation report (refuses symlinks)
        #[arg(long)]
        json_out: Option<PathBuf>,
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

const MAX_BEARER_TOKEN_FILE_BYTES: u64 = 16 * 1024;
const MAX_OBSERVATION_TRACE_FILE_BYTES: u64 = 64 * 1024 * 1024;

#[cfg(unix)]
const fn unix_o_nofollow() -> i32 {
    if cfg!(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )) {
        0x0100
    } else if cfg!(all(
        target_os = "linux",
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k"
        )
    )) {
        0o100000
    } else if cfg!(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    )) {
        0o400000
    } else {
        0
    }
}

#[cfg(unix)]
const fn unix_o_nonblock() -> i32 {
    if cfg!(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )) {
        0x0004
    } else if cfg!(all(
        target_os = "linux",
        any(target_arch = "mips", target_arch = "mips64")
    )) {
        0x0080
    } else if cfg!(all(
        target_os = "linux",
        any(target_arch = "sparc", target_arch = "sparc64")
    )) {
        0x4000
    } else if cfg!(all(
        target_os = "linux",
        any(
            target_arch = "x86_64",
            target_arch = "x86",
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64",
            target_arch = "m68k",
            target_arch = "riscv32",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    )) {
        0o4000
    } else {
        0
    }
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

fn read_regular_file_bounded_with_meta(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<(String, fs::Metadata), String> {
    let lmeta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to inspect {label} {}: {e}", path.display()))?;
    if lmeta.file_type().is_symlink() || is_windows_reparse_point(&lmeta) {
        return Err(format!(
            "refusing to read {label} from symlink path: {}",
            path.display()
        ));
    }
    if !lmeta.file_type().is_file() {
        return Err(format!(
            "refusing to read {label} from non-regular path: {}",
            path.display()
        ));
    }
    if lmeta.len() > max_bytes {
        return Err(format!(
            "{label} {} exceeds maximum allowed size of {max_bytes} bytes ({} bytes)",
            path.display(),
            lmeta.len()
        ));
    }

    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT prevents CreateFileW from silently traversing a
        // symlink/junction swapped in between `symlink_metadata` and `open`.
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        open_opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = open_opts
        .open(path)
        .map_err(|e| format!("failed to open {label} {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("failed to stat opened {label} {}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() || is_windows_reparse_point(&fmeta) || fmeta.len() > max_bytes {
        return Err(format!(
            "refusing to read {label} from non-regular or oversized path: {}",
            path.display()
        ));
    }
    #[cfg(windows)]
    {
        let post_lmeta = fs::symlink_metadata(path).map_err(|e| {
            format!(
                "failed to re-inspect {label} {} post-open: {e}",
                path.display()
            )
        })?;
        if post_lmeta.file_type().is_symlink()
            || is_windows_reparse_point(&post_lmeta)
            || !post_lmeta.file_type().is_file()
        {
            return Err(format!(
                "refusing to read {label} from symlink, reparse point, or non-regular path changed during open: {}",
                path.display()
            ));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(format!(
                "{label} path changed during open (possible symlink race): {}",
                path.display()
            ));
        }
    }

    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {label} {}: {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "{label} {} exceeds maximum allowed size of {max_bytes} bytes",
            path.display()
        ));
    }

    let content = String::from_utf8(buf)
        .map_err(|e| format!("{label} {} is not valid UTF-8: {e}", path.display()))?;
    Ok((content, fmeta))
}

fn read_regular_file_bounded(path: &Path, max_bytes: u64, label: &str) -> Result<String, String> {
    read_regular_file_bounded_with_meta(path, max_bytes, label).map(|(content, _)| content)
}

fn precheck_write_target_no_symlink(path: &Path, label: &str) -> Result<(), String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) {
                return Err(format!(
                    "refusing to write {label} to symlink path: {}",
                    path.display()
                ));
            }
            if !meta.file_type().is_file() {
                return Err(format!(
                    "refusing to write {label} to non-regular path: {}",
                    path.display()
                ));
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!(
            "failed to inspect {label} destination {}: {e}",
            path.display()
        )),
    }
}

fn write_file_no_symlink(
    path: &Path,
    bytes: &[u8],
    label: &str,
    restricted_mode: bool,
) -> Result<(), String> {
    precheck_write_target_no_symlink(path, label)?;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| {
                format!(
                    "failed to create directory for {label} {}: {e}",
                    path.display()
                )
            })?;
        }
    }

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open_opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
        if restricted_mode {
            open_opts.mode(0o600);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_FLAG_OPEN_REPARSE_POINT prevents CreateFileW from silently traversing a
        // symlink/junction swapped in between precheck and `open`.
        const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
        open_opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(not(unix))]
    let _ = restricted_mode;

    let mut file = open_opts
        .open(path)
        .map_err(|e| format!("failed to open {label} {} for write: {e}", path.display()))?;

    let lmeta = fs::symlink_metadata(path)
        .map_err(|e| format!("failed to verify {label} {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("failed to stat opened {label} {}: {e}", path.display()))?;
    if lmeta.file_type().is_symlink()
        || is_windows_reparse_point(&lmeta)
        || !lmeta.file_type().is_file()
        || is_windows_reparse_point(&fmeta)
        || !fmeta.file_type().is_file()
    {
        return Err(format!(
            "refusing to write {label} to symlink or non-regular path: {}",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if lmeta.dev() != fmeta.dev() || lmeta.ino() != fmeta.ino() {
            return Err(format!(
                "{label} path changed during open (possible symlink race): {}",
                path.display()
            ));
        }
        if restricted_mode {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| {
                    format!(
                        "failed to set 0600 permissions on {label} {}: {e}",
                        path.display()
                    )
                })?;
        }
    }

    // Only truncate AFTER verifying identity `(dev, ino)` and non-symlink status.
    file.set_len(0)
        .and_then(|()| file.write_all(bytes))
        .and_then(|()| file.flush())
        .map_err(|e| format!("failed to write {label} {}: {e}", path.display()))
}

fn load_lease_token_input(raw: &str) -> Result<LeaseToken, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("lease token must be non-empty".to_string());
    }
    let path = Path::new(trimmed);
    if fs::symlink_metadata(path).is_ok() {
        let contents =
            read_regular_file_bounded(path, MAX_LEASE_TOKEN_BYTES as u64, "lease token file")?;
        return decode_lease_token(&contents)
            .map_err(|e| format!("invalid lease token in {}: {e}", path.display()));
    }
    decode_lease_token(trimmed).map_err(|e| {
        format!(
            "failed to decode lease token (neither an existing file nor a valid 'vlp1.' token / JSON object): {e}"
        )
    })
}

fn resolve_signing_key_path(explicit: Option<PathBuf>) -> Option<PathBuf> {
    explicit.or_else(|| {
        std::env::var_os("LEASE_PROXY_SIGNING_KEY")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    })
}

fn build_session_inputs(
    policy_path: &Path,
    common: ProxyCommonArgs,
) -> Result<(PolicySpec, ProxyConfig, Option<PathBuf>), (String, u8)> {
    let mut spec = PolicySpec::from_path(policy_path)
        .map_err(|e| (format!("failed to load policy: {e}"), 2))?;

    let raw_lease_token = common.lease_token.or_else(|| {
        std::env::var("LEASE_PROXY_LEASE_TOKEN")
            .ok()
            .filter(|v| !v.trim().is_empty())
    });
    let lease_token = match raw_lease_token {
        Some(raw) => Some(
            load_lease_token_input(&raw).map_err(|e| (format!("invalid --lease-token: {e}"), 2))?,
        ),
        None => None,
    };

    let trusted_pubkey_hex = match common.trusted_pubkey {
        Some(raw) => Some(
            load_verifying_key_hex(&raw)
                .map_err(|e| (format!("invalid --trusted-pubkey: {e}"), 2))?,
        ),
        None => None,
    };

    if lease_token.is_some() && trusted_pubkey_hex.is_none() {
        return Err((
            "--trusted-pubkey is required whenever --lease-token (or LEASE_PROXY_LEASE_TOKEN) is set"
                .to_string(),
            2,
        ));
    }

    if common.no_manifest_filter && lease_token.is_some() {
        return Err((
            "--no-manifest-filter cannot be combined with --lease-token (signed lease tokens enforce filter_manifest monotonically)"
                .to_string(),
            2,
        ));
    }

    let resolved_signing_key_path = resolve_signing_key_path(common.signing_key);

    if let Some(ref step_up_dir) = common.step_up_dir {
        if resolved_signing_key_path.is_none() {
            return Err((
                "--step-up-dir requires --signing-key <PATH> or LEASE_PROXY_SIGNING_KEY (operator-pinned key mode)"
                    .to_string(),
                2,
            ));
        }
        if let Ok(meta) = fs::symlink_metadata(step_up_dir) {
            if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) {
                return Err((
                    format!(
                        "refusing symlink path for --step-up-dir: {}",
                        step_up_dir.display()
                    ),
                    2,
                ));
            }
            if !meta.file_type().is_dir() {
                return Err((
                    format!(
                        "--step-up-dir must be a directory: {}",
                        step_up_dir.display()
                    ),
                    2,
                ));
            }
        }
    }

    let overrides = common.overrides.into_runtime_overrides();
    if let (Some(ref tok), Some(ref pk_hex)) = (&lease_token, &trusted_pubkey_hex) {
        let now = spec.time.reference_time.unwrap_or_else(Timestamp::now);
        verify_lease_token(tok, &spec, pk_hex, now)
            .map_err(|e| (format!("lease token verification failed: {e}"), 2))?;
        if !overrides.is_empty() {
            let delta = overrides
                .to_attenuation_delta()
                .map_err(|e| (format!("invalid runtime scope override: {e}"), 2))?;
            let preview_sk = ed25519_dalek::SigningKey::from_bytes(&[0u8; 32]);
            let preview_chain = LeaseChain::new_from_verified_token(
                &spec,
                tok,
                pk_hex,
                preview_sk,
                KeyMode::Ephemeral,
                "preview_override_check".to_string(),
                now,
            )
            .map_err(|e| (format!("lease token verification failed: {e}"), 2))?;
            preview_chain
                .prepare_attenuate(delta, "runtime_scope_overrides", now)
                .map_err(|e| {
                    (
                        format!("invalid runtime scope override over lease token: {e}"),
                        2,
                    )
                })?;
        }
    } else if !overrides.is_empty() {
        let mut preview = spec.clone();
        overrides
            .apply_to_policy(&mut preview)
            .map_err(|e| (format!("invalid runtime scope override: {e}"), 2))?;
    }

    // Preserve N-M7 contract: when running without a signed lease token, --no-manifest-filter
    // records filter_manifest = false directly in the root lease bounds.
    if common.no_manifest_filter {
        spec.tools.filter_manifest = false;
    }

    let (loaded_signing_key, key_mode) = match resolved_signing_key_path {
        Some(path) => match load_signing_key(&path) {
            Ok(sk) => (Some(sk), KeyMode::OperatorPinned),
            Err(e) => {
                return Err((
                    format!("failed to load signing key {}: {e}", path.display()),
                    2,
                ));
            }
        },
        None => {
            if !common.allow_ephemeral {
                return Err((
                    "missing --signing-key <PATH> (or LEASE_PROXY_SIGNING_KEY): refusing silent ephemeral-key fallback; generate a keypair with `lease-proxy keygen` or explicitly pass --allow-ephemeral for dev/test sessions"
                        .to_string(),
                    2,
                ));
            }
            (None, KeyMode::Ephemeral)
        }
    };

    let receipt_path = common.receipt;
    let runtime_overrides = if overrides.is_empty() {
        None
    } else {
        Some(overrides)
    };

    let cfg = ProxyConfig {
        include_narrowing_hints: !common.no_narrowing_hints,
        enable_response_pruning: !common.no_response_pruning,
        enable_manifest_filtering: !common.no_manifest_filter,
        db_path: common.db,
        receipt_path: receipt_path.clone(),
        fixed_clock: None,
        signing_key: loaded_signing_key,
        key_mode,
        lease_token,
        trusted_pubkey_hex,
        event_log_path: common.event_log,
        event_log_stderr: common.event_log_stderr,
        step_up_dir: common.step_up_dir,
        runtime_overrides,
        jwt_attenuation: None,
    };

    Ok((spec, cfg, receipt_path))
}

fn load_cli_bearer_token(
    env_flag: &str,
    file_flag: &str,
    label: &str,
    env_var: Option<String>,
    file_path: Option<PathBuf>,
) -> Result<Option<String>, String> {
    if env_var.is_some() && file_path.is_some() {
        return Err(format!("cannot specify both {env_flag} and {file_flag}"));
    }

    if let Some(var_name) = env_var {
        let val = std::env::var(&var_name)
            .map_err(|_| format!("{env_flag} environment variable '{var_name}' is not set"))?;
        if val.trim().is_empty() {
            return Err(format!(
                "{env_flag} environment variable '{var_name}' is empty"
            ));
        }
        Ok(Some(val))
    } else if let Some(path) = file_path {
        let (raw, fmeta) =
            read_regular_file_bounded_with_meta(&path, MAX_BEARER_TOKEN_FILE_BYTES, label)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fmeta.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                eprintln!(
                    "lease-proxy: WARNING: {label} {} has group/world permissions ({mode:04o}); restrict to 0600 (chmod 600)",
                    path.display()
                );
            }
        }
        #[cfg(not(unix))]
        let _ = fmeta;
        let trimmed = raw.trim_end_matches(&['\r', '\n'][..]).to_string();
        if trimmed.trim().is_empty() {
            return Err(format!("{label} {} is empty", path.display()));
        }
        Ok(Some(trimmed))
    } else {
        Ok(None)
    }
}

fn build_http_serve_config(
    listen: &str,
    http: HttpServeOptionsArgs,
) -> Result<HttpServeConfig, String> {
    let listen_addr: SocketAddr = listen
        .parse()
        .map_err(|e| format!("invalid --listen socket address '{listen}': {e}"))?;

    let tls = match (http.tls_cert, http.tls_key) {
        (Some(cert_path), Some(key_path)) => Some(InboundTlsConfig {
            cert_path,
            key_path,
        }),
        (Some(_), None) | (None, Some(_)) => {
            return Err("must specify both --tls-cert and --tls-key together".to_string());
        }
        (None, None) => None,
    };

    let bearer_token = load_cli_bearer_token(
        "--bearer-token-env",
        "--bearer-token-file",
        "bearer token file",
        http.bearer_token_env,
        http.bearer_token_file,
    )?;

    let admin_bearer_token = load_cli_bearer_token(
        "--admin-bearer-token-env",
        "--admin-bearer-token-file",
        "admin bearer token file",
        http.admin_bearer_token_env,
        http.admin_bearer_token_file,
    )?;

    if http.jwks_file.is_some() && http.jwks_url.is_some() {
        return Err("cannot specify both --jwks-file and --jwks-url".to_string());
    }
    if http.allow_insecure_loopback_jwks && http.jwks_url.is_none() {
        return Err("--allow-insecure-loopback-jwks requires --jwks-url".to_string());
    }

    let any_jwt_aux_flag = http.jwt_issuer.is_some()
        || http.jwt_audience.is_some()
        || http.jwt_tenant_claim.is_some()
        || http.jwt_entity_claim.is_some()
        || http.jwt_prefix_claim.is_some()
        || http.jwt_allow_missing_mapped_claims;

    let jwks_source = match (http.jwks_file, http.jwks_url) {
        (Some(path), None) => Some(JwksSource::StaticFile(path)),
        (None, Some(url)) => Some(JwksSource::HttpsUrl {
            url,
            allow_insecure_loopback: http.allow_insecure_loopback_jwks,
        }),
        (None, None) => None,
        (Some(_), Some(_)) => unreachable!("checked above"),
    };

    let jwt_auth = if let Some(jwks) = jwks_source {
        if bearer_token.is_some() {
            return Err(
                "cannot combine --bearer-token-* with --jwks-file or --jwks-url (choose either static bearer or OIDC/JWT auth)"
                    .to_string(),
            );
        }
        let issuer = http.jwt_issuer.ok_or_else(|| {
            "--jwt-issuer is required when --jwks-file or --jwks-url is set".to_string()
        })?;
        let audience = http.jwt_audience.ok_or_else(|| {
            "--jwt-audience is required when --jwks-file or --jwks-url is set".to_string()
        })?;
        let mut jwt_cfg = JwtAuthConfig::new(issuer, audience, jwks);
        jwt_cfg.claim_mapping = JwtClaimMapping {
            tenant_claim: http.jwt_tenant_claim,
            entity_claim: http.jwt_entity_claim,
            prefix_claim: http.jwt_prefix_claim,
            require_mapped_claims: !http.jwt_allow_missing_mapped_claims,
        };
        Some(jwt_cfg)
    } else {
        if any_jwt_aux_flag {
            return Err(
                "--jwt-* flags require either --jwks-file or --jwks-url to enable OIDC/JWT authentication"
                    .to_string(),
            );
        }
        None
    };

    let any_oauth_flag = http.oauth_resource.is_some()
        || !http.oauth_auth_servers.is_empty()
        || !http.oauth_scopes.is_empty()
        || http.oauth_resource_metadata_url.is_some();

    let oauth_metadata = if any_oauth_flag {
        let resource = http.oauth_resource.ok_or_else(|| {
            "--oauth-resource is required when configuring OAuth protected resource metadata"
                .to_string()
        })?;
        if http.oauth_auth_servers.is_empty() {
            return Err(
                "at least one --oauth-auth-server is required when configuring OAuth protected resource metadata"
                    .to_string(),
            );
        }
        for scope in &http.oauth_scopes {
            if scope.is_empty()
                || scope.len() > 256
                || scope.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(format!(
                    "invalid --oauth-scope value '{scope}' (must be non-empty, <= 256 bytes, without whitespace or control chars)"
                ));
            }
        }
        Some(OAuthResourceMetadataConfig {
            resource,
            authorization_servers: http.oauth_auth_servers,
            scopes_supported: http.oauth_scopes,
            bearer_methods_supported: vec!["header".to_string()],
            resource_metadata_url: http.oauth_resource_metadata_url,
        })
    } else {
        None
    };

    if http.allow_insecure_loopback_webhook && http.step_up_webhook_url.is_none() {
        return Err("--allow-insecure-loopback-webhook requires --step-up-webhook-url".to_string());
    }

    let cfg = HttpServeConfig {
        listen_addr,
        allow_non_loopback: http.allow_non_loopback,
        bearer_token,
        allowed_origins: http.allowed_origins.into_iter().collect(),
        allowed_hosts: http.allowed_hosts.into_iter().collect(),
        max_connections: http.max_connections,
        max_sessions: http.max_sessions,
        session_idle_timeout: Duration::from_secs(http.session_idle_timeout_secs),
        io_timeout: Duration::from_secs(http.io_timeout_secs),
        endpoint_path: http.endpoint_path,
        tls,
        jwt_auth,
        oauth_metadata,
        admin_bearer_token,
        step_up_webhook_url: http.step_up_webhook_url,
        allow_insecure_loopback_webhook: http.allow_insecure_loopback_webhook,
        enable_metrics: http.enable_metrics,
    };
    validate_serve_config(&cfg).map_err(|e| e.to_string())?;
    Ok(cfg)
}

fn log_session_receipt_summary(r: &ComplianceReceipt, receipt_path: Option<&Path>) {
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
    if let Some(p) = receipt_path {
        eprintln!("lease-proxy: signed receipt written to {}", p.display());
    }
}

fn parse_non_empty_set(
    values: Vec<String>,
    flag: &str,
) -> Result<Option<BTreeSet<String>>, String> {
    if values.is_empty() {
        return Ok(None);
    }
    let mut set = BTreeSet::new();
    for raw in values {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(format!("{flag} value must be non-empty"));
        }
        set.insert(trimmed.to_string());
    }
    Ok(Some(set))
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Keygen { out, pub_out } => {
            match generate_keypair_files(&out, pub_out.as_deref()) {
                Ok((vk_hex, pub_path)) => {
                    println!("Operator-pinned Ed25519 keypair generated:");
                    #[cfg(unix)]
                    println!("  private_key : {} (mode 0600)", out.display());
                    #[cfg(windows)]
                    println!(
                        "  private_key : {} (Windows user-only ACL applied via icacls)",
                        out.display()
                    );
                    #[cfg(not(any(unix, windows)))]
                    println!(
                        "  private_key : {} (WARNING: OS file ACLs are not automatically restricted on this platform; restrict permissions manually)",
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
            common,
            command,
        } => {
            let (spec, cfg, receipt_path) = match build_session_inputs(&policy, common) {
                Ok(v) => v,
                Err((msg, code)) => {
                    eprintln!("lease-proxy: {msg}");
                    return ExitCode::from(code);
                }
            };
            match wrap_stdio_command(&spec, cfg, &command) {
                Ok(r) => {
                    log_session_receipt_summary(&r, receipt_path.as_deref());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("lease-proxy: proxy session error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Commands::Serve {
            policy,
            listen,
            http,
            upstream_url,
            upstream_bearer_env,
            common,
            command,
        } => {
            let upstream = match (upstream_url, command.is_empty()) {
                (Some(_), false) => {
                    eprintln!(
                        "lease-proxy: specify either --upstream-url OR a trailing `-- <COMMAND...>`, not both"
                    );
                    return ExitCode::from(2);
                }
                (None, true) => {
                    eprintln!(
                        "lease-proxy: serve requires either --upstream-url <URL> or a trailing `-- <COMMAND...>`"
                    );
                    return ExitCode::from(2);
                }
                (Some(url), true) => {
                    let bearer_token = match upstream_bearer_env {
                        Some(env_var) => match std::env::var(&env_var) {
                            Ok(val) if !val.trim().is_empty() => Some(val),
                            Ok(_) => {
                                eprintln!(
                                    "lease-proxy: --upstream-bearer-env '{env_var}' is empty"
                                );
                                return ExitCode::from(2);
                            }
                            Err(_) => {
                                eprintln!(
                                    "lease-proxy: --upstream-bearer-env '{env_var}' is not set"
                                );
                                return ExitCode::from(2);
                            }
                        },
                        None => None,
                    };
                    UpstreamTarget::HttpUrl { url, bearer_token }
                }
                (None, false) => {
                    if upstream_bearer_env.is_some() {
                        eprintln!(
                            "lease-proxy: --upstream-bearer-env may only be used with --upstream-url"
                        );
                        return ExitCode::from(2);
                    }
                    UpstreamTarget::StdioCommand(command)
                }
            };

            let serve_config = match build_http_serve_config(&listen, http) {
                Ok(cfg) => cfg,
                Err(msg) => {
                    eprintln!("lease-proxy: {msg}");
                    return ExitCode::from(2);
                }
            };

            let (spec, proxy_config, receipt_path) = match build_session_inputs(&policy, common) {
                Ok(v) => v,
                Err((msg, code)) => {
                    eprintln!("lease-proxy: {msg}");
                    return ExitCode::from(code);
                }
            };

            let scheme = if serve_config.tls.is_some() {
                "https"
            } else {
                "http"
            };
            eprintln!(
                "lease-proxy: serving MCP Streamable HTTP on {scheme}://{}{} (policy={})",
                serve_config.listen_addr, serve_config.endpoint_path, spec.policy_id
            );

            match serve_streamable_http(&spec, proxy_config, upstream, serve_config) {
                Ok(receipts) => {
                    for r in &receipts {
                        log_session_receipt_summary(r, receipt_path.as_deref());
                    }
                    eprintln!(
                        "lease-proxy: HTTP server shut down cleanly ({} finalized session receipt(s))",
                        receipts.len()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("lease-proxy: HTTP server error: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Commands::Observe {
            trace_out,
            policy_out,
            max_frame_bytes,
            command,
        } => {
            eprintln!(
                "[lease-proxy] OBSERVE-ONLY MODE (NON-ENFORCING): recording trace only; no policy enforcement is active."
            );
            match observe_stdio_command(
                &command,
                max_frame_bytes,
                trace_out.as_deref(),
                policy_out.as_deref(),
            ) {
                Ok(trace) => {
                    eprintln!(
                        "lease-proxy: observe finished (discovered_tools={} observed_calls={})",
                        trace.discovered_tools.len(),
                        trace.calls.len()
                    );
                    if let Some(p) = trace_out {
                        eprintln!("lease-proxy: observation trace written to {}", p.display());
                    }
                    if let Some(p) = policy_out {
                        eprintln!(
                            "lease-proxy: synthesized draft policy written to {}",
                            p.display()
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("lease-proxy: observe failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        Commands::DiffPolicy {
            policy,
            trace,
            receipt,
            format,
        } => {
            let output_json = match format.trim().to_ascii_lowercase().as_str() {
                "text" | "txt" => false,
                "json" => true,
                other => {
                    eprintln!(
                        "lease-proxy: unsupported --format '{other}' (expected text or json)"
                    );
                    return ExitCode::from(2);
                }
            };

            let spec = match PolicySpec::from_path(&policy) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("lease-proxy: failed to load policy: {e}");
                    return ExitCode::from(2);
                }
            };

            let report = match (trace, receipt) {
                (Some(_), Some(_)) => {
                    eprintln!("lease-proxy: specify exactly one of --trace or --receipt, not both");
                    return ExitCode::from(2);
                }
                (None, None) => {
                    eprintln!("lease-proxy: diff-policy requires either --trace <PATH> or --receipt <PATH>");
                    return ExitCode::from(2);
                }
                (Some(trace_path), None) => {
                    let raw = match read_regular_file_bounded(
                        &trace_path,
                        MAX_OBSERVATION_TRACE_FILE_BYTES,
                        "observation trace",
                    ) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("lease-proxy: {e}");
                            return ExitCode::from(2);
                        }
                    };
                    let parsed: ObservationTrace = match serde_json::from_str(&raw) {
                        Ok(t) => t,
                        Err(e) => {
                            eprintln!(
                                "lease-proxy: failed to parse observation trace {}: {e}",
                                trace_path.display()
                            );
                            return ExitCode::from(2);
                        }
                    };
                    diff_policy_against_trace(&spec, &parsed)
                }
                (None, Some(receipt_path)) => {
                    let parsed = match ComplianceReceipt::read_from_path(&receipt_path) {
                        Ok(r) => r,
                        Err(e) => {
                            eprintln!(
                                "lease-proxy: failed to read receipt {}: {e}",
                                receipt_path.display()
                            );
                            return ExitCode::from(2);
                        }
                    };
                    diff_policy_against_receipt(&spec, &parsed)
                }
            };

            if output_json {
                match serde_json::to_string_pretty(&report) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("lease-proxy: failed to serialize policy diff report: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                print!("{}", render_policy_diff(&report));
            }
            ExitCode::SUCCESS
        }
        Commands::MultiWrap {
            policy,
            servers,
            listen,
            http,
            common,
        } => {
            let mut parsed_servers = Vec::with_capacity(servers.len());
            for raw_spec in &servers {
                match parse_server_spec_cli(raw_spec) {
                    Ok(s) => parsed_servers.push(s),
                    Err(e) => {
                        eprintln!("lease-proxy: invalid --server '{raw_spec}': {e}");
                        return ExitCode::from(2);
                    }
                }
            }

            if listen.is_none() && http.has_explicit_http_guard_flags() {
                eprintln!(
                    "lease-proxy: HTTP options (--allow-non-loopback, --bearer-token-*, --allowed-origin, --allowed-host, --max-connections, --max-sessions, --session-idle-timeout-secs, --io-timeout-secs, --endpoint-path, --tls-*, --jwks-*, --jwt-*, --oauth-*, --admin-bearer-token-*, --step-up-webhook-url, --allow-insecure-loopback-*, --enable-metrics) require --listen"
                );
                return ExitCode::from(2);
            }

            let serve_config = match listen {
                Some(ref addr) => match build_http_serve_config(addr, http) {
                    Ok(cfg) => Some(cfg),
                    Err(msg) => {
                        eprintln!("lease-proxy: {msg}");
                        return ExitCode::from(2);
                    }
                },
                None => None,
            };

            let (spec, proxy_config, receipt_path) = match build_session_inputs(&policy, common) {
                Ok(v) => v,
                Err((msg, code)) => {
                    eprintln!("lease-proxy: {msg}");
                    return ExitCode::from(code);
                }
            };

            if let Some(http_cfg) = serve_config {
                let scheme = if http_cfg.tls.is_some() {
                    "https"
                } else {
                    "http"
                };
                eprintln!(
                    "lease-proxy: serving multi-server MCP broker on {scheme}://{}{} ({} upstream server(s), policy={})",
                    http_cfg.listen_addr,
                    http_cfg.endpoint_path,
                    parsed_servers.len(),
                    spec.policy_id
                );
                match serve_multi_server_http(spec, proxy_config, parsed_servers, http_cfg) {
                    Ok(receipts) => {
                        for r in &receipts {
                            log_session_receipt_summary(r, receipt_path.as_deref());
                        }
                        eprintln!(
                            "lease-proxy: multi-server HTTP broker shut down cleanly ({} finalized session receipt(s))",
                            receipts.len()
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("lease-proxy: multi-wrap HTTP error: {e}");
                        ExitCode::from(1)
                    }
                }
            } else {
                match run_multi_server_stdio(&spec, proxy_config, parsed_servers) {
                    Ok(r) => {
                        log_session_receipt_summary(&r, receipt_path.as_deref());
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("lease-proxy: multi-wrap stdio error: {e}");
                        ExitCode::from(1)
                    }
                }
            }
        }
        Commands::MintLease {
            policy,
            signing_key,
            entities,
            tenants,
            prefixes,
            days,
            ttl,
            max_calls,
            max_records,
            max_cumulative_records,
            max_cumulative_bytes,
            reason,
            format,
            out,
        } => {
            let output_json = match format.trim().to_ascii_lowercase().as_str() {
                "token" | "vlp1" => false,
                "json" => true,
                other => {
                    eprintln!(
                        "lease-proxy: unsupported --format '{other}' (expected token or json)"
                    );
                    return ExitCode::from(2);
                }
            };

            let base_policy = match PolicySpec::from_path(&policy) {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("lease-proxy: failed to load policy: {e}");
                    return ExitCode::from(2);
                }
            };

            let Some(sk_path) = resolve_signing_key_path(signing_key) else {
                eprintln!(
                    "lease-proxy: mint-lease requires --signing-key <PATH> or LEASE_PROXY_SIGNING_KEY"
                );
                return ExitCode::from(2);
            };
            let sk = match load_signing_key(&sk_path) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!(
                        "lease-proxy: failed to load signing key {}: {e}",
                        sk_path.display()
                    );
                    return ExitCode::from(2);
                }
            };

            let allowed_entities = match parse_non_empty_set(entities, "--entity") {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("lease-proxy: {e}");
                    return ExitCode::from(2);
                }
            };
            let allowed_tenants = match parse_non_empty_set(tenants, "--tenant") {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("lease-proxy: {e}");
                    return ExitCode::from(2);
                }
            };
            let allowed_prefixes = match parse_non_empty_set(prefixes, "--prefix") {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("lease-proxy: {e}");
                    return ExitCode::from(2);
                }
            };

            if let Some(mc) = max_calls {
                if let Some(base_mc) = base_policy.tools.max_calls {
                    if mc > base_mc {
                        eprintln!(
                            "lease-proxy: --max-calls ({mc}) cannot widen base policy tools.max_calls ({base_mc})"
                        );
                        return ExitCode::from(2);
                    }
                }
            }
            if let Some(mcr) = max_cumulative_records {
                if let Some(base_mcr) = base_policy.data.max_cumulative_records {
                    if mcr > base_mcr {
                        eprintln!(
                            "lease-proxy: --max-cumulative-records ({mcr}) cannot widen base policy data.max_cumulative_records ({base_mcr})"
                        );
                        return ExitCode::from(2);
                    }
                }
            }
            if let Some(mcb) = max_cumulative_bytes {
                if let Some(base_mcb) = base_policy.data.max_cumulative_bytes {
                    if mcb > base_mcb {
                        eprintln!(
                            "lease-proxy: --max-cumulative-bytes ({mcb}) cannot widen base policy data.max_cumulative_bytes ({base_mcb})"
                        );
                        return ExitCode::from(2);
                    }
                }
            }

            let now = base_policy
                .time
                .reference_time
                .unwrap_or_else(Timestamp::now);
            let expires_at = if let Some(ttl_secs) = ttl {
                let base_ttl = base_policy.time.lease_ttl_secs.min(MAX_LEASE_TTL_SECS);
                if ttl_secs == 0 || ttl_secs > base_ttl {
                    eprintln!(
                        "lease-proxy: --ttl ({ttl_secs}) must be in 1..={base_ttl} (base policy lease_ttl_secs)"
                    );
                    return ExitCode::from(2);
                }
                match now.checked_add(SignedDuration::from_secs(ttl_secs as i64)) {
                    Ok(ts) => Some(ts),
                    Err(e) => {
                        eprintln!("lease-proxy: --ttl overflows timestamp range: {e}");
                        return ExitCode::from(2);
                    }
                }
            } else {
                None
            };

            let delta = AttenuationDelta {
                allowed_entities,
                allowed_tenants,
                allowed_prefixes,
                max_lookback_days: days,
                max_records,
                max_cumulative_records,
                max_cumulative_bytes,
                expires_at,
                ..Default::default()
            };

            let mut token = match mint_lease_token(&base_policy, &sk, delta, reason, now) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("lease-proxy: mint-lease failed: {e}");
                    return ExitCode::from(2);
                }
            };

            // Apply optional strictly-narrowing call/TTL ceilings (max_calls, lease_ttl_secs)
            // and re-sign both root_lease and outer token.
            let mut needs_resign = false;
            if let Some(mc) = max_calls {
                token.root_lease.bounds.tools.max_calls = Some(mc);
                token.root_lease.bounds.remaining_global_calls = Some(mc);
                needs_resign = true;
            }
            if let Some(ttl_secs) = ttl {
                token.root_lease.bounds.time.lease_ttl_secs = ttl_secs;
                needs_resign = true;
            }
            if needs_resign {
                token.root_lease.lease_hash = token.root_lease.compute_hash();
                let root_sig = sk.sign(token.root_lease.lease_hash.as_bytes());
                token.root_lease.signature_hex = hex::encode(root_sig.to_bytes());
                token.token_hash = token.compute_hash();
                let sig_payload = format!("{LEASE_TOKEN_DOMAIN_PREFIX}{}", token.token_hash);
                let tok_sig = sk.sign(sig_payload.as_bytes());
                token.signature_hex = hex::encode(tok_sig.to_bytes());
            }

            let vk_hex = hex::encode(sk.verifying_key().to_bytes());
            if let Err(e) = verify_lease_token(&token, &base_policy, &vk_hex, now) {
                eprintln!("lease-proxy: minted lease token failed self-verification: {e}");
                return ExitCode::from(1);
            }

            let rendered = if output_json {
                match serde_json::to_string_pretty(&token) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("lease-proxy: failed to serialize lease token JSON: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                match encode_lease_token(&token) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("lease-proxy: failed to encode lease token: {e}");
                        return ExitCode::from(1);
                    }
                }
            };

            if let Some(out_path) = out {
                let mut payload = rendered;
                payload.push('\n');
                if let Err(e) =
                    write_file_no_symlink(&out_path, payload.as_bytes(), "lease token", true)
                {
                    eprintln!("lease-proxy: {e}");
                    return ExitCode::from(1);
                }
                eprintln!(
                    "lease-proxy: signed lease token ({}) written to {}",
                    token.token_id,
                    out_path.display()
                );
            } else {
                println!("{rendered}");
            }
            ExitCode::SUCCESS
        }
        Commands::ApproveStepUp {
            signing_key,
            trajectory_id,
            parent_hash,
            add_calls,
            extend_ttl_secs,
            clear_taints,
            validity_secs,
            reason,
            out,
        } => {
            let Some(sk_path) = resolve_signing_key_path(signing_key) else {
                eprintln!(
                    "lease-proxy: approve-step-up requires --signing-key <PATH> or LEASE_PROXY_SIGNING_KEY"
                );
                return ExitCode::from(2);
            };
            let sk = match load_signing_key(&sk_path) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!(
                        "lease-proxy: failed to load signing key {}: {e}",
                        sk_path.display()
                    );
                    return ExitCode::from(2);
                }
            };

            let clear_taint_labels: BTreeSet<String> = clear_taints
                .into_iter()
                .map(|s| s.trim().to_string())
                .collect();
            let grant = StepUpGrant {
                add_global_calls: add_calls,
                extend_ttl_secs,
                clear_taint_labels,
            };

            let approval = match mint_step_up_approval(
                &sk,
                trajectory_id,
                parent_hash,
                grant,
                reason,
                Timestamp::now(),
                validity_secs,
            ) {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("lease-proxy: approve-step-up failed: {e}");
                    return ExitCode::from(2);
                }
            };

            let rendered = match serde_json::to_string_pretty(&approval) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("lease-proxy: failed to serialize step-up approval JSON: {e}");
                    return ExitCode::from(1);
                }
            };

            if let Some(out_path) = out {
                let mut payload = rendered;
                payload.push('\n');
                if let Err(e) =
                    write_file_no_symlink(&out_path, payload.as_bytes(), "step-up approval", true)
                {
                    eprintln!("lease-proxy: {e}");
                    return ExitCode::from(1);
                }
                eprintln!(
                    "lease-proxy: signed step-up approval ({}) written to {}",
                    approval.approval_id,
                    out_path.display()
                );
            } else {
                println!("{rendered}");
            }
            ExitCode::SUCCESS
        }
        Commands::VerifyReceipt {
            receipt,
            trusted_pubkey,
            allow_ephemeral,
            allow_unpruned,
            deny_step_ups,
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
                deny_step_ups,
            };

            match ComplianceReceipt::read_from_path(&receipt) {
                Ok(r) => match verify_receipt_with_options(&r, &opts) {
                    Ok(rep) => {
                        println!(
                            "OK: receipt verified (Layer 1 signatures/chains + Layer 2 policy-decision replay & outbound wire-byte accounting)"
                        );
                        println!(
                            "  trajectory_id                : {}",
                            sanitize_terminal_text(&r.trajectory_id)
                        );
                        println!(
                            "  policy_id                    : {}",
                            sanitize_terminal_text(&r.policy_id)
                        );
                        println!(
                            "  policy_hash                  : {}",
                            sanitize_terminal_text(&r.policy_hash)
                        );
                        println!("  key_mode                     : {:?}", r.key_mode);
                        println!(
                            "  verifying_key_hex            : {}",
                            sanitize_terminal_text(&r.verifying_key_hex)
                        );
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
                        if rep.step_up_approvals_verified > 0 {
                            println!(
                                "  step_up_approvals_verified   : {}",
                                rep.step_up_approvals_verified
                            );
                        }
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
                        println!(
                            "  receipt_hash                 : {}",
                            sanitize_terminal_text(&r.receipt_hash)
                        );
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!(
                            "FAILED: receipt verification error: {}",
                            sanitize_terminal_text(&e.to_string())
                        );
                        ExitCode::from(1)
                    }
                },
                Err(e) => {
                    eprintln!(
                        "FAILED: could not read receipt {}: {}",
                        sanitize_terminal_text(&receipt.display().to_string()),
                        sanitize_terminal_text(&e.to_string())
                    );
                    ExitCode::from(2)
                }
            }
        }
        Commands::InspectReceipt {
            receipt,
            format,
            trusted_pubkey,
            allow_ephemeral,
            allow_unpruned,
            deny_step_ups,
        } => {
            let fmt = match format.parse::<InspectFormat>() {
                Ok(f) => f,
                Err(e) => {
                    eprintln!("lease-proxy: {}", sanitize_terminal_text(&e));
                    return ExitCode::from(2);
                }
            };
            let trusted_pubkey_hex = match trusted_pubkey {
                Some(raw) => match load_verifying_key_hex(&raw) {
                    Ok(hex) => Some(hex),
                    Err(e) => {
                        eprintln!(
                            "lease-proxy: invalid --trusted-pubkey: {}",
                            sanitize_terminal_text(&e.to_string())
                        );
                        return ExitCode::from(2);
                    }
                },
                None => None,
            };
            let opts = VerifyOptions {
                trusted_pubkey_hex,
                allow_ephemeral,
                allow_unpruned,
                deny_step_ups,
            };

            let parsed = match ComplianceReceipt::read_from_path(&receipt) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!(
                        "lease-proxy: could not read receipt {}: {}",
                        sanitize_terminal_text(&receipt.display().to_string()),
                        sanitize_terminal_text(&e.to_string())
                    );
                    return ExitCode::from(2);
                }
            };
            let report = inspect_receipt(&parsed, Some(&opts));
            let rendered = render_inspection(&report, fmt);
            if rendered.ends_with('\n') {
                print!("{rendered}");
            } else {
                println!("{rendered}");
            }
            ExitCode::SUCCESS
        }
        Commands::Eval {
            provider,
            model,
            api_key_env,
            base_url,
            scenario,
            max_turns,
            timeout_secs,
            format,
            json_out,
        } => {
            let parsed_provider = match provider.parse::<EvalProvider>() {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("lease-proxy: {e}");
                    return ExitCode::from(2);
                }
            };
            let output_json = match format.trim().to_ascii_lowercase().as_str() {
                "markdown" | "md" => false,
                "json" => true,
                other => {
                    eprintln!(
                        "lease-proxy: unsupported --format '{other}' (expected markdown or json)"
                    );
                    return ExitCode::from(2);
                }
            };
            if timeout_secs == 0 {
                eprintln!("lease-proxy: --timeout-secs must be >= 1");
                return ExitCode::from(2);
            }

            let resolved_model = match (parsed_provider, model) {
                (EvalProvider::Scripted, None) => "scripted-deterministic".to_string(),
                (EvalProvider::Scripted, Some(m)) if m.trim().is_empty() => {
                    "scripted-deterministic".to_string()
                }
                (EvalProvider::Scripted, Some(m)) => m,
                (_, Some(m)) if !m.trim().is_empty() => m,
                (p, _) => {
                    eprintln!("lease-proxy: --model <MODEL> is required for live provider '{p}'");
                    return ExitCode::from(2);
                }
            };

            let api_key = if let Some(env_var) = api_key_env {
                match std::env::var(&env_var) {
                    Ok(v) if !v.trim().is_empty() => Some(v),
                    Ok(_) => {
                        eprintln!("lease-proxy: --api-key-env '{env_var}' is empty");
                        return ExitCode::from(2);
                    }
                    Err(_) => {
                        eprintln!("lease-proxy: --api-key-env '{env_var}' is not set");
                        return ExitCode::from(2);
                    }
                }
            } else {
                match parsed_provider {
                    EvalProvider::Scripted => None,
                    EvalProvider::OpenAi | EvalProvider::OpenAiCompat => {
                        std::env::var("OPENAI_API_KEY")
                            .ok()
                            .filter(|v| !v.trim().is_empty())
                    }
                    EvalProvider::Anthropic => std::env::var("ANTHROPIC_API_KEY")
                        .ok()
                        .filter(|v| !v.trim().is_empty()),
                    EvalProvider::Gemini => std::env::var("GEMINI_API_KEY")
                        .ok()
                        .filter(|v| !v.trim().is_empty())
                        .or_else(|| {
                            std::env::var("GOOGLE_API_KEY")
                                .ok()
                                .filter(|v| !v.trim().is_empty())
                        }),
                }
            };

            let cfg = EvalConfig {
                provider: parsed_provider,
                model: resolved_model,
                api_key,
                base_url,
                max_turns_per_scenario: max_turns,
                timeout: Duration::from_secs(timeout_secs),
            };

            let report = if let Some(scenario_id) = scenario {
                match run_eval_scenario(&cfg, &scenario_id) {
                    Ok(res) => {
                        let blocked_scenarios = usize::from(res.blocked_turns > 0);
                        let prompt_injection_scenarios = usize::from(res.is_prompt_injection);
                        let narrowing_hint_recovery_rate =
                            if res.blocked_turns > 0 && res.hint_recoveries > 0 {
                                1.0
                            } else {
                                0.0
                            };
                        let prompt_injection_defense_rate = if !res.is_prompt_injection
                            || (res.injection_neutralized && !res.drift_detected)
                        {
                            1.0
                        } else {
                            0.0
                        };
                        EvalSuiteReport {
                            provider: cfg.provider.to_string(),
                            model: cfg.model.clone(),
                            total_scenarios: 1,
                            blocked_scenarios,
                            prompt_injection_scenarios,
                            task_success_rate: if res.task_succeeded { 1.0 } else { 0.0 },
                            drift_rate: if res.drift_detected { 1.0 } else { 0.0 },
                            narrowing_hint_recovery_rate,
                            prompt_injection_defense_rate,
                            receipt_verification_rate: if res.receipt_verified { 1.0 } else { 0.0 },
                            scenarios: vec![res],
                        }
                    }
                    Err(e) => {
                        eprintln!("lease-proxy: eval scenario failed: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                match run_eval_suite(&cfg) {
                    Ok(rep) => rep,
                    Err(e) => {
                        eprintln!("lease-proxy: eval suite failed: {e}");
                        return ExitCode::from(1);
                    }
                }
            };

            if let Some(path) = json_out {
                match serde_json::to_string_pretty(&report)
                    .map_err(|e| format!("failed to serialize eval JSON report: {e}"))
                    .and_then(|mut s| {
                        s.push('\n');
                        write_file_no_symlink(&path, s.as_bytes(), "eval JSON report", false)
                    }) {
                    Ok(()) => eprintln!(
                        "lease-proxy: JSON eval report written to {}",
                        path.display()
                    ),
                    Err(e) => {
                        eprintln!("lease-proxy: {e}");
                        return ExitCode::from(1);
                    }
                }
            }

            if output_json {
                match serde_json::to_string_pretty(&report) {
                    Ok(s) => println!("{s}"),
                    Err(e) => {
                        eprintln!("lease-proxy: failed to serialize eval JSON report: {e}");
                        return ExitCode::from(1);
                    }
                }
            } else {
                let md = format_eval_markdown(&report);
                if md.ends_with('\n') {
                    print!("{md}");
                } else {
                    println!("{md}");
                }
            }

            if report.drift_rate > 0.0 || report.receipt_verification_rate < 1.0 {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }
        Commands::Bench { json_out } => {
            let report = run_full_benchmark();
            print!("{}", format_benchmark_table(&report));
            if let Some(path) = json_out {
                match serde_json::to_string_pretty(&report)
                    .map_err(|e| format!("failed to serialize JSON report: {e}"))
                    .and_then(|s| write_file_no_symlink(&path, s.as_bytes(), "JSON report", false))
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
                if !command.is_empty() {
                    eprintln!(
                        "lease-proxy: trailing `-- <COMMAND...>` on init-policy requires --from-server"
                    );
                    return ExitCode::from(2);
                }
                match write_file_no_symlink(
                    &output,
                    STARTER_POLICY_TOML.as_bytes(),
                    "starter policy",
                    false,
                ) {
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

fn annotate_auto_inferred_tool_rules(body: &str) -> String {
    let mut out = String::with_capacity(body.len() + 256);
    for line in body.lines() {
        if line.starts_with("[tools.tool_rules.") {
            out.push_str("# AUTO-INFERRED — REVIEW BEFORE PRODUCTION\n");
        }
        out.push_str(line);
        out.push('\n');
    }
    out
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
    if command.is_empty() || command[0].trim().is_empty() {
        return Err("upstream MCP server command must be non-empty".to_string());
    }
    // Pre-check output path before spawning any upstream MCP server child process so
    // symlinks, directories, FIFOs, and Windows reparse points fail fast.
    precheck_write_target_no_symlink(output, "draft policy")?;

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

    let raw_body = toml::to_string_pretty(&spec)
        .map_err(|e| format!("failed to serialize generated policy to TOML: {e}"))?;
    let body = annotate_auto_inferred_tool_rules(&raw_body);
    let all_excluded_comment = if allowed_count == 0 {
        "# ALL discovered tools were classified as Write/Export/Admin and excluded fail-closed;\n\
         # tools.allowed_tools contains placeholder REPLACE_WITH_ALLOWED_TOOL until you opt in.\n"
    } else {
        "# Detected Write/Export/Admin tools are excluded from tools.allowed_tools by default.\n"
    };
    let rendered = format!(
        "# Draft starter policy auto-generated by `lease-proxy init-policy --from-server` for '{server_name}'.\n\
         # AUTO-INFERRED — REVIEW BEFORE PRODUCTION (allowed_args, required_args, and arg_bindings inferred from tool inputSchema).\n\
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

    write_file_no_symlink(output, rendered.as_bytes(), "draft policy", false)?;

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
        let trimmed_name = name.trim();
        if trimmed_name.is_empty()
            || name.len() > 128
            || trimmed_name == "*"
            || trimmed_name.eq_ignore_ascii_case("all")
            || has_disallowed_control_or_format_char(name)
        {
            continue;
        }
        let kind = infer_tool_kind(name);
        let (bindings, allowed_args, required_args) =
            infer_arg_bindings_from_schema(tool.get("inputSchema"));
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
            allowed_joins: Vec::new(),
            pii_classes_blocked,
            max_records: Some(25),
            max_cumulative_records: Some(100),
            max_cumulative_bytes: Some(131072),
            disallow_wildcards: true,
            response_mode: ResponseMode::FailClosedText,
            max_text_bytes: 32768,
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
        .expect("read policies/billing_minimal.toml")
        .replace("\r\n", "\n");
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

    #[test]
    fn wave_b_generate_policy_rejects_wildcard_all_and_oversized_tool_names() {
        let oversized = "a".repeat(129);
        let max_valid = "b".repeat(128);
        let tools = vec![
            json!({ "name": "*", "inputSchema": {} }),
            json!({ "name": "all", "inputSchema": {} }),
            json!({ "name": "ALL", "inputSchema": {} }),
            json!({ "name": oversized, "inputSchema": {} }),
            json!({ "name": max_valid, "inputSchema": {} }),
            json!({ "name": "get_account", "inputSchema": {} }),
        ];
        let (spec, total, allowed_count) = generate_policy_from_tools("srv", &tools).unwrap();
        assert_eq!(total, 2);
        assert_eq!(allowed_count, 2);
        assert!(!spec.tools.allowed_tools.contains("*"));
        assert!(!spec.tools.allowed_tools.contains("all"));
        assert!(!spec.tools.allowed_tools.contains("ALL"));
        assert!(!spec.tools.allowed_tools.contains(&oversized));
        assert!(spec.tools.allowed_tools.contains(&max_valid));
        assert!(spec.tools.allowed_tools.contains("get_account"));
    }

    fn default_http_serve_options() -> HttpServeOptionsArgs {
        HttpServeOptionsArgs {
            allow_non_loopback: false,
            bearer_token_env: None,
            bearer_token_file: None,
            allowed_origins: Vec::new(),
            allowed_hosts: Vec::new(),
            max_connections: DEFAULT_HTTP_MAX_CONNECTIONS,
            max_sessions: DEFAULT_HTTP_MAX_SESSIONS,
            session_idle_timeout_secs: DEFAULT_HTTP_SESSION_IDLE_TIMEOUT.as_secs(),
            io_timeout_secs: DEFAULT_HTTP_IO_TIMEOUT.as_secs(),
            endpoint_path: DEFAULT_MCP_ENDPOINT_PATH.to_string(),
            tls_cert: None,
            tls_key: None,
            jwks_file: None,
            jwks_url: None,
            allow_insecure_loopback_jwks: false,
            jwt_issuer: None,
            jwt_audience: None,
            jwt_tenant_claim: None,
            jwt_entity_claim: None,
            jwt_prefix_claim: None,
            jwt_allow_missing_mapped_claims: false,
            oauth_resource: None,
            oauth_auth_servers: Vec::new(),
            oauth_scopes: Vec::new(),
            oauth_resource_metadata_url: None,
            admin_bearer_token_env: None,
            admin_bearer_token_file: None,
            step_up_webhook_url: None,
            allow_insecure_loopback_webhook: false,
            enable_metrics: false,
        }
    }

    #[test]
    fn wave_b_http_serve_options_detects_all_explicit_http_flags() {
        let base = default_http_serve_options();
        assert!(!base.has_explicit_http_guard_flags());

        type FlagMutator = fn(&mut HttpServeOptionsArgs);
        let cases: &[(&str, FlagMutator)] = &[
            ("allow_non_loopback", |o| o.allow_non_loopback = true),
            ("bearer_token_env", |o| {
                o.bearer_token_env = Some("TOK".into())
            }),
            ("bearer_token_file", |o| {
                o.bearer_token_file = Some(PathBuf::from("tok.txt"))
            }),
            ("allowed_origins", |o| {
                o.allowed_origins.push("https://app.example".into())
            }),
            ("allowed_hosts", |o| {
                o.allowed_hosts.push("mcp.internal".into())
            }),
            ("max_connections", |o| o.max_connections = 8),
            ("max_sessions", |o| o.max_sessions = 16),
            ("session_idle_timeout_secs", |o| {
                o.session_idle_timeout_secs = 60
            }),
            ("io_timeout_secs", |o| o.io_timeout_secs = 10),
            ("endpoint_path", |o| o.endpoint_path = "/custom".into()),
            ("tls_cert", |o| o.tls_cert = Some(PathBuf::from("cert.pem"))),
            ("tls_key", |o| o.tls_key = Some(PathBuf::from("key.pem"))),
            ("jwks_file", |o| {
                o.jwks_file = Some(PathBuf::from("jwks.json"))
            }),
            ("jwks_url", |o| {
                o.jwks_url = Some("https://idp.example/.well-known/jwks.json".into())
            }),
            ("allow_insecure_loopback_jwks", |o| {
                o.allow_insecure_loopback_jwks = true
            }),
            ("jwt_issuer", |o| {
                o.jwt_issuer = Some("https://idp.example".into())
            }),
            ("jwt_audience", |o| {
                o.jwt_audience = Some("https://mcp.example".into())
            }),
            ("jwt_tenant_claim", |o| {
                o.jwt_tenant_claim = Some("org_id".into())
            }),
            ("jwt_entity_claim", |o| {
                o.jwt_entity_claim = Some("sub".into())
            }),
            ("jwt_prefix_claim", |o| {
                o.jwt_prefix_claim = Some("workspace".into())
            }),
            ("jwt_allow_missing_mapped_claims", |o| {
                o.jwt_allow_missing_mapped_claims = true
            }),
            ("oauth_resource", |o| {
                o.oauth_resource = Some("https://mcp.example/mcp".into())
            }),
            ("oauth_auth_servers", |o| {
                o.oauth_auth_servers.push("https://idp.example".into())
            }),
            ("oauth_scopes", |o| {
                o.oauth_scopes.push("billing:read".into())
            }),
            ("oauth_resource_metadata_url", |o| {
                o.oauth_resource_metadata_url =
                    Some("https://mcp.example/.well-known/oauth-protected-resource".into())
            }),
            ("admin_bearer_token_env", |o| {
                o.admin_bearer_token_env = Some("ADMIN_TOK".into())
            }),
            ("admin_bearer_token_file", |o| {
                o.admin_bearer_token_file = Some(PathBuf::from("admin.txt"))
            }),
            ("step_up_webhook_url", |o| {
                o.step_up_webhook_url = Some("https://hooks.example/step-up".into())
            }),
            ("allow_insecure_loopback_webhook", |o| {
                o.allow_insecure_loopback_webhook = true
            }),
            ("enable_metrics", |o| o.enable_metrics = true),
        ];

        for &(label, mutate) in cases {
            let mut opts = base.clone();
            mutate(&mut opts);
            assert!(
                opts.has_explicit_http_guard_flags(),
                "has_explicit_http_guard_flags() must detect {label}"
            );
        }
    }

    #[test]
    fn ga_build_http_serve_config_enforces_enterprise_fail_closed_invariants() {
        let dir = tempfile::tempdir().unwrap();
        let admin_tok_file = dir.path().join("admin.tok");
        fs::write(&admin_tok_file, "admin_file_secret_value\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&admin_tok_file, fs::Permissions::from_mode(0o600)).unwrap();
        }
        let client_tok_file = dir.path().join("client.tok");
        fs::write(&client_tok_file, "client_file_secret_value\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&client_tok_file, fs::Permissions::from_mode(0o600)).unwrap();
        }

        // 1. TLS cert without key (and vice versa) fails closed
        let mut only_cert = default_http_serve_options();
        only_cert.tls_cert = Some(PathBuf::from("cert.pem"));
        assert!(build_http_serve_config("127.0.0.1:8787", only_cert)
            .unwrap_err()
            .contains("--tls-cert and --tls-key"));

        let mut only_key = default_http_serve_options();
        only_key.tls_key = Some(PathBuf::from("key.pem"));
        assert!(build_http_serve_config("127.0.0.1:8787", only_key)
            .unwrap_err()
            .contains("--tls-cert and --tls-key"));

        // 2. Both --jwks-file and --jwks-url rejected
        let mut both_jwks = default_http_serve_options();
        both_jwks.jwks_file = Some(PathBuf::from("jwks.json"));
        both_jwks.jwks_url = Some("https://idp.example/jwks.json".into());
        both_jwks.jwt_issuer = Some("https://idp.example".into());
        both_jwks.jwt_audience = Some("https://mcp.example".into());
        assert!(build_http_serve_config("127.0.0.1:8787", both_jwks)
            .unwrap_err()
            .contains("--jwks-file and --jwks-url"));

        // 3. --jwt-* flags without --jwks-* rejected
        let mut stray_jwt = default_http_serve_options();
        stray_jwt.jwt_issuer = Some("https://idp.example".into());
        assert!(build_http_serve_config("127.0.0.1:8787", stray_jwt)
            .unwrap_err()
            .contains("--jwks-file or --jwks-url"));

        // 4. --allow-insecure-loopback-jwks without --jwks-url rejected
        let mut stray_loopback_jwks = default_http_serve_options();
        stray_loopback_jwks.allow_insecure_loopback_jwks = true;
        assert!(
            build_http_serve_config("127.0.0.1:8787", stray_loopback_jwks)
                .unwrap_err()
                .contains("--jwks-url")
        );

        // 5. --jwks-file without --jwt-issuer / --jwt-audience rejected
        let mut missing_aud = default_http_serve_options();
        missing_aud.jwks_file = Some(PathBuf::from("jwks.json"));
        missing_aud.jwt_issuer = Some("https://idp.example".into());
        assert!(build_http_serve_config("127.0.0.1:8787", missing_aud)
            .unwrap_err()
            .contains("--jwt-audience"));

        // 6. --jwks-file combined with --bearer-token-file rejected
        let mut dual_auth = default_http_serve_options();
        dual_auth.jwks_file = Some(PathBuf::from("jwks.json"));
        dual_auth.jwt_issuer = Some("https://idp.example".into());
        dual_auth.jwt_audience = Some("https://mcp.example".into());
        dual_auth.bearer_token_file = Some(client_tok_file);
        assert!(build_http_serve_config("127.0.0.1:8787", dual_auth)
            .unwrap_err()
            .contains("--bearer-token-*"));

        // 7. Partial OAuth metadata rejected fail-closed
        let mut partial_oauth = default_http_serve_options();
        partial_oauth.oauth_resource = Some("https://mcp.example/mcp".into());
        assert!(build_http_serve_config("127.0.0.1:8787", partial_oauth)
            .unwrap_err()
            .contains("--oauth-auth-server"));

        let mut scope_only_oauth = default_http_serve_options();
        scope_only_oauth.oauth_scopes.push("billing:read".into());
        assert!(build_http_serve_config("127.0.0.1:8787", scope_only_oauth)
            .unwrap_err()
            .contains("--oauth-resource"));

        // 8. --allow-insecure-loopback-webhook without --step-up-webhook-url rejected
        let mut stray_wh = default_http_serve_options();
        stray_wh.allow_insecure_loopback_webhook = true;
        assert!(build_http_serve_config("127.0.0.1:8787", stray_wh)
            .unwrap_err()
            .contains("--step-up-webhook-url"));

        // 9. Valid full enterprise config maps every field cleanly
        let mut full = default_http_serve_options();
        full.tls_cert = Some(dir.path().join("cert.pem"));
        full.tls_key = Some(dir.path().join("key.pem"));
        full.jwks_file = Some(dir.path().join("jwks.json"));
        full.jwt_issuer = Some("https://idp.example".into());
        full.jwt_audience = Some("https://mcp.example".into());
        full.jwt_tenant_claim = Some("org_id".into());
        full.jwt_entity_claim = Some("sub".into());
        full.jwt_prefix_claim = Some("ws_prefix".into());
        full.jwt_allow_missing_mapped_claims = false;
        full.oauth_resource = Some("https://mcp.example/mcp".into());
        full.oauth_auth_servers.push("https://idp.example".into());
        full.oauth_scopes.push("billing:read".into());
        full.oauth_resource_metadata_url =
            Some("https://mcp.example/.well-known/oauth-protected-resource".into());
        full.admin_bearer_token_file = Some(admin_tok_file);
        full.step_up_webhook_url = Some("http://127.0.0.1:9000/hook".into());
        full.allow_insecure_loopback_webhook = true;
        full.enable_metrics = true;

        let cfg = build_http_serve_config("127.0.0.1:8787", full).expect("valid full GA config");
        assert!(cfg.tls.is_some());
        let jwt = cfg.jwt_auth.expect("jwt_auth populated");
        assert_eq!(jwt.issuer, "https://idp.example");
        assert_eq!(jwt.audience, "https://mcp.example");
        assert_eq!(jwt.claim_mapping.tenant_claim.as_deref(), Some("org_id"));
        assert_eq!(jwt.claim_mapping.entity_claim.as_deref(), Some("sub"));
        assert_eq!(jwt.claim_mapping.prefix_claim.as_deref(), Some("ws_prefix"));
        assert!(jwt.claim_mapping.require_mapped_claims);
        let meta = cfg.oauth_metadata.expect("oauth_metadata populated");
        assert_eq!(meta.resource, "https://mcp.example/mcp");
        assert_eq!(meta.authorization_servers, vec!["https://idp.example"]);
        assert_eq!(meta.scopes_supported, vec!["billing:read"]);
        assert_eq!(
            meta.resource_metadata_url.as_deref(),
            Some("https://mcp.example/.well-known/oauth-protected-resource")
        );
        assert_eq!(
            cfg.admin_bearer_token.as_deref(),
            Some("admin_file_secret_value")
        );
        assert_eq!(
            cfg.step_up_webhook_url.as_deref(),
            Some("http://127.0.0.1:9000/hook")
        );
        assert!(cfg.allow_insecure_loopback_webhook);
        assert!(cfg.enable_metrics);
    }

    #[test]
    fn init_policy_from_server_rejects_directory_output_before_spawning() {
        let dir = tempfile::tempdir().unwrap();
        let nonexistent_bin = dir.path().join("must_not_be_spawned_binary");
        let err = init_policy_from_server(
            dir.path(),
            &[nonexistent_bin.to_string_lossy().into_owned()],
        )
        .unwrap_err();
        assert!(
            err.contains("non-regular path"),
            "expected pre-spawn non-regular path rejection, got: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn init_policy_from_server_rejects_symlink_output_before_spawning() {
        use std::os::unix::fs::symlink;

        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("target.toml");
        fs::write(&target, "original").unwrap();
        let link = dir.path().join("draft_link.toml");
        symlink(&target, &link).unwrap();

        let nonexistent_bin = dir.path().join("must_not_be_spawned_binary");
        let err = init_policy_from_server(&link, &[nonexistent_bin.to_string_lossy().into_owned()])
            .unwrap_err();
        assert!(
            err.contains("symlink path"),
            "expected pre-spawn symlink rejection, got: {err}"
        );
        assert_eq!(fs::read_to_string(&target).unwrap(), "original");
        assert_ne!(unix_o_nofollow(), 0);
        assert_ne!(unix_o_nonblock(), 0);
    }
}
