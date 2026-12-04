# Vodr Stop Drift (`lease-proxy`)

> **Repository & CLI Naming:** This repository (`vodr-stop-drift`) builds and ships the **`lease-proxy`** Rust crate and CLI binary (`Cargo.toml` package `name = "lease-proxy"`). All install, `cargo run`, and MCP client commands invoke the `lease-proxy` binary.

Local-first, strictly deterministic **MCP Capability Attenuation Proxy** in Rust (`Apache-2.0`) designed to enforce least-privilege capability bounds across all four axes of authorization drift (**Data**, **Tool**, **Scope**, **Time**; cf. [arXiv:2611.09113](https://arxiv.org/abs/2611.09113)) over both **stdio** and **MCP Streamable HTTP / SSE** while returning machine-readable narrowing feedback.

## Architecture (Tiny Deterministic TCB)

No LLM sits inside the enforcement kernel. Every boundary decision is deterministic, fail-closed, and logged into a hash-chained, Ed25519-signed receipt:

1. **Operator-Pinned Ed25519 Keys, Dynamic Lease Tokens, Step-Up Approvals & Monotonic Leases (`src/policy.rs`, `src/lease.rs`, `src/proxy.rs`)**
   - Compiles a deterministic TOML/JSON policy across **Data**, **Tool**, **Scope**, and **Time** into an Ed25519 + BLAKE3 signed root lease (Hop 0), validating bounded TTL (`1..=31_536_000` s), bounded global and per-tool `max_lookback_days` (`0..=36_500` d), normalized `allowed_prefixes`, non-duplicate `(from, tool)` FSM edges, and forbidding reserved internal event prefixes (`sampling/`, `server/`, `client/`, `transport/`, `mcp/`) in `allowed_mcp_methods`.
   - Supports operator-pinned Ed25519 keypairs (`lease-proxy keygen` with atomic `create_new(true)` + symlink/reparse-point refusal, `0o600` Unix permissions or Windows SID-based `icacls <path> /inheritance:r /grant:r *<current-user-SID>:(F)` DACL tightening, and `private_path != pub_path` validation; `wrap --signing-key` / `LEASE_PROXY_SIGNING_KEY`; `verify-receipt --trusted-pubkey`) and fails closed on unpinned/ephemeral receipts unless `--allow-ephemeral` is explicitly passed.
   - Supports Step-0 runtime narrowing flags (`--entity`, `--tenant`, `--prefix`, `--days`, `--max-records`, `--max-cumulative-records`, `--max-cumulative-bytes`) plus **`vlp1.` Ed25519-signed dynamic `LeaseToken`s** (`lease-proxy mint-lease`, domain-separated `lease-proxy:lease-token:v1:`, max 256 KiB) bound to `policy_hash`, `verifying_key_hex`, and `expires_at` that strictly narrow base policy ceilings across every axis.
   - Supports **operator-signed step-up approvals** (`lease-proxy approve-step-up`, `StepUpApproval`, domain-separated `lease-proxy:step-up:v1:`) bound to exact `trajectory_id` and `parent_lease_hash`, strictly limited to bounded `add_global_calls` (`<= 1000`), `extend_ttl_secs` (`<= 31_536_000`), and explicit `clear_taint_labels` (never widening tables, fields, entities, or tools). Offline Layer 0/1/2 verification strictly requires `KeyMode::OperatorPinned` with `--trusted-pubkey` and can reject all step-ups with `--deny-step-ups`.
   - Enforces **strict pre-debit cumulative budgets** (`max_calls`, per-tool `max_calls`, `max_cumulative_records`, `max_cumulative_bytes`) with a 0-overrun invariant to stop slow-drip multi-turn exfiltration.
   - Every attenuation hop strictly narrows bounds (`⊆`, `<=`, `>=`) across all axes — freezing `sql_dialect`, `date_column`, `arg_bindings`, `tool_rules[*].allowed_tables` presence, `ignore_created_at_horizon` (`false -> true` forbidden), `scope.closed_world_entities` (`true -> false` forbidden), and scope-key expectations — and `apply_untrusted_sublease_proposal` intersects all `AttenuationDelta` axes strictly downward; any widening attempt returns `LeaseError::NonMonotonicWidening`.

2. **Pre-Parse SQL Lexical Blocking, Allowlist-First AST Verification, Explicitly Allowlisted Bounded JOINs, Canonical Re-Serialization & Path Normalization (`src/sql_ast.rs`, `src/enforce.rs`, `src/policy.rs`)**
   - **Pre-parse length cap, lexical blocking & bounded-stack parsing**: before SQL reaches the lexer or parser, `lease-proxy` enforces an **8 KiB (`MAX_SQL_BYTES = 8192`)** query length cap (`sql_too_long`) and rejects SQL comments (`--`, `/*`, `*/`, MySQL conditional comments `/*! ... */`, and quote-parity-safe MySQL/Generic `#` comments), CR (`\r`), control characters, Unicode BiDi/zero-width format characters, PostgreSQL dollar-quoted strings (`$$` / `$tag$`), escape string literals (`E'...'` / `e'...'`), and PostgreSQL Unicode escapes (`U&"..."`, `U&'...'`, `UESCAPE`). `sqlparser` runs inside a **64 MiB stack** worker thread wrapped in `catch_unwind` (`[profile.release] panic = "unwind"`) paired with an explicit AST depth guard (`MAX_SQL_EXPR_DEPTH = 64`).
   - **Dialect-aware AST verification (`sql_dialect`)**: parses a single `SELECT` statement under explicit global (`[data].sql_dialect`) or per-tool (`[tools.tool_rules.<tool>].sql_dialect`) dialects (`postgres` default, `mysql`, `sqlite`, or `generic`), checking exact qualified `allowed_tables` (unconditionally blocking `pg_catalog`, `pg_shadow`, `pg_*`, `information_schema`, `sqlite_*`, `mysql`, `performance_schema`, `sys`), qualifier stripping & whole-row/composite-function blocking (`to_json`, `row_to_json`, `record_out`, etc.), `allowed_fields` / `denied_fields` across all clauses, strict `BinaryOperator`/`UnaryOp`/`SqlValue`/`CAST FORMAT`/`ESCAPE` allowlists, per-column plain `YYYY-MM-DD` date bounds (with `TIMESTAMPTZ` UTC session pinning guidance), and blocking multi-statements, DML/DDL, `UNION`/`INTERSECT`/`EXCEPT`, `WITH` CTEs, subqueries, `OFFSET`/`FETCH`, locking/export clauses, and non-allowlisted functions.
   - **Explicitly allowlisted bounded SQL JOINs (`allowed_joins`)**: defaults to **empty** (100% of SQL `JOIN`s blocked fail-closed). When explicitly configured via `[[data.allowed_joins]]` or `[[tools.tool_rules.<tool>.allowed_joins]]`, permits only declared `INNER JOIN ... ON` and direction-locked `LEFT JOIN ... ON` edges (`MAX_SQL_JOINS = 4`; `CROSS`, `RIGHT`, `FULL`, `NATURAL`, `USING`, and `GLOBAL` remain forbidden) with strict table-qualified column equi-join `ON` clauses (no `OR`/`NOT`/inequalities/functions/constants/tautologies), alias collision rejection & alias canonicalization, graph-wide entity/tenant scope propagation across every joined table, and monotonic narrowing across lease hops — differential-tested against live PostgreSQL 17 and bundled SQLite.
   - **Canonical AST re-serialization, strict argument bindings & multi-pass URI/path normalization**: re-serializes and round-trip re-parses approved SQL before forwarding ONLY the proxy's canonical SQL text upstream (`forwarded_args_hash`), validates exact bound arguments and WHATWG-safe `arg_value_rules`, and normalizes URIs/paths up to 4 fixed-point percent-decoding passes (blocking `?`, `#`, `@` authority confusion, `..`, NULs, Windows drive-relative traversal, NTFS ADS, Unicode confusables, and sibling-prefix escapes).

3. **MCP Streamable HTTP / SSE Reverse Proxy (`src/http_transport.rs`, `lease-proxy serve`)**
   - Exposes an MCP Streamable HTTP (2025-03-26) / SSE endpoint (`/mcp` by default) in front of either a remote HTTP/HTTPS MCP server (`--upstream-url http(s)://...`) or a local stdio child MCP server (`-- <cmd...>`).
   - **Loopback-by-default & fail-closed non-loopback auth**: listens on `127.0.0.1:8787` by default and refuses non-loopback binds fail-closed unless both `--allow-non-loopback` and a non-empty bearer token are configured (verified via fixed-width BLAKE3 digest + constant-time byte equality).
   - **HTTP/1.1 anti-smuggling, DNS-rebinding & CSRF defenses**: enforces strict CRLF framing, rejects bare LF, `obs-fold` header continuations, duplicate `Content-Length` or `Transfer-Encoding`, simultaneous `Content-Length` + `Transfer-Encoding`, obfuscated transfer encodings, header/chunk caps (`MAX_HTTP_HEADERS = 64`, `MAX_HTTP_HEADER_BYTES = 16_384`, `MAX_HTTP_CHUNKS = 4096`), and oversized `Content-Length` before allocation; validates mandatory `Host` headers against the bound address plus any explicitly configured `--allowed-host` hostnames (required for `0.0.0.0` / DNS / reverse-proxy deployments; DNS-rebinding defense) and optional `Origin` headers fail-closed against allowlisted origins (CSRF defense); uses pure-Rust **`rustls 0.23`** (`ring`) + **`webpki-roots`** for outbound `https://` TLS verification and rejects embedded `@` credentials in upstream URLs.

4. **Multi-Server Broker (`src/multi_server.rs`, `lease-proxy multi-wrap`)**
   - Multiplexes multiple upstream stdio and/or Streamable HTTP MCP servers (`--server <name>=<target>`) behind a single **stdio** or **Streamable HTTP** front-end using strict `<server>__<tool>` namespacing (`1..=32` ASCII `[a-z0-9_-]` server names; forbids `__` in server and raw tool names to block `a__b__c` namespace smuggling).
   - Routes every server through one shared `ProxySession` so a single Ed25519 `LeaseChain`, FSM state, cumulative call/record/byte budget, and **cross-server taint ledger** govern the entire trajectory (e.g., reading untrusted external content on server `tickets` taints the session and deterministically blocks write/export calls on server `db`).

5. **Inline Wire-Level Response Minimization, Bidirectional Wire Reconstruction & Two-Layer Offline Replay (`src/prune.rs`, `src/proxy.rs`, `src/state.rs`, `src/transport.rs`)**
   - Intercepts upstream `tools/call` and `resources/read` payloads (`structuredContent`, `content[*]`, `contents[*]`), projects allowed fields, strips denied fields case-/separator-insensitively, enforces entity/tenant/time-horizon filtering, redacts 7 PII classes (SSN, email, phone, bank account/IBAN/routing, Luhn-gated string & numeric credit cards, Base64 `Bearer`/auth tokens, tax ID), unconditionally strips binary `blob` payloads, blocks opaque non-text items and list/scalar rows (`disallow_non_object_rows = true`), and enforces one unified record budget plus bounded `max_frame_bytes` (default 4 MiB).
   - Reconstructs inbound/outbound JSON-RPC envelopes from scratch, withholds late upstream replies if lease TTL expires in flight, redacts upstream JSON-RPC and tool-level errors (`upstream_error_redacted`, `upstream_tool_error`) without advancing FSM/taints, gates optional `sampling/createMessage` and server notifications, commits SQLite WAL records atomically (5 s `busy_timeout`), and flushes signed receipts cleanly on `SIGINT`/`SIGTERM` (Unix `signal-hook`) or `Ctrl+C` (Windows `ctrlc`).
   - Offline verification enforces **Layer 0** (`--trusted-pubkey` / `--allow-ephemeral`, `--allow-unpruned`, and `OperatorPinned`-only step-up checks + `--deny-step-ups`), **Layer 1** (Ed25519 + BLAKE3 chains, step-up bindings, monotonic lease partial order), and **Layer 2** (full semantic policy replay, `forwarded_args_hash`, exact wire-byte accounting including `+1` `\n`, and independent summary recount).

6. **Shadow Observe, Offline Policy Diff, Schema-Smart `init-policy`, Receipt Inspector & Scrubbed Telemetry (`src/observe.rs`, `src/inspect.rs`, `src/telemetry.rs`)**
   - **`lease-proxy observe`**: non-enforcing shadow passthrough (`mode = "observe_only_non_enforcing"`; zero wire blocking or pruning) that records discovered tool schemas, called arguments, inferred SQL tables, response fields, record counts, and detected PII classes so operators can synthesize a draft starter policy from real sessions. **Warning:** `--trace-out` stores **raw, unredacted** tool arguments and upstream responses (which may contain PII or secrets); files are tightened to `0o600` on Unix and should be protected or deleted after policy drafting.
   - **`lease-proxy diff-policy`**: offline dry-run evaluator that replays a candidate policy against an observation trace or existing compliance receipt (including both `tools/call` and `resources/read` events) and reports which calls would be allowed/blocked, drift axes, violation codes, stripped fields, trimmed records, and PII redactions.
   - **Schema-smart `lease-proxy init-policy --from-server`**: introspects a live stdio MCP server (`10 s` timeout, 64-frame cap, BiDi/control filtering), infers `arg_bindings`, `allowed_args`, and `required_args` from each tool's JSON Schema `inputSchema` (handling `snake_case`/`camelCase`/`kebab-case`), excludes detected write/export/admin tools by default, and writes fail-closed `REPLACE_WITH_*` placeholders.
   - **`lease-proxy inspect-receipt`**: renders verified turn-by-turn timelines and lease-hop summaries in **`text`**, **`markdown`** (CommonMark/HTML-escaped), or **`json`**, stripping ANSI escape sequences, control characters, and Unicode BiDi spoofing characters.
   - **Scrubbed JSONL Telemetry (`--event-log`)**: streams structured `TelemetryEvent` JSONL lines (`MAX_TELEMETRY_LINE_BYTES = 4096`) scrubbed of ANSI/control/BiDi characters and all 7 PII classes; **never** logs raw tool arguments, raw SQL queries, narrowing-hint suggestions, or raw upstream response payloads.

7. **Counterfactual Narrowing Feedback (`src/enforce.rs`)**
   - Exhaustively evaluates all 4 axes per call (never short-circuiting on first violation) and returns a machine-readable `compliant_narrowing_hint` containing `suggested_arguments`, `allowed_bounds`, and `next_valid_tools` so compliant clients can retry cleanly on the next turn.

## Bundled Policy Packs (`policies/`)

Seven fail-closed starter/production policy templates ship in `policies/` (and are bundled in release archives and installed to `pkgshare/policies` by the Homebrew formula). Replace every `REPLACE_WITH_*` placeholder before production use:

| Policy Pack | `policy_id` | Target Workload & Key Controls |
| :--- | :--- | :--- |
| [`policies/billing_minimal.toml`](policies/billing_minimal.toml) | `billing_minimal_30d` | Matches bundled `mock-server`; 30-day lookback, Postgres SQL AST gate, FSM (`init -> account_verified -> invoices_verified -> exported`), URL-free export rules |
| [`policies/postgres_readonly.toml`](policies/postgres_readonly.toml) | `postgres_readonly_30d` | Read-only PostgreSQL (`query`, `query_sql`), 30-day horizon, `require_tenant_in_sql = true`, table/field allowlists, 7-class PII blocking |
| [`policies/sqlite_readonly.toml`](policies/sqlite_readonly.toml) | `sqlite_readonly_30d` | Read-only local SQLite (`read_query`, `query_sql`), `sql_dialect = "sqlite"`, table/field allowlists, cumulative row/byte budgets |
| [`policies/filesystem_jailed.toml`](policies/filesystem_jailed.toml) | `filesystem_jailed_readonly` | Jailed workspace filesystem (`read_file`, `list_directory` + `resources/read`), strict prefix containment, plain-text PII redaction, binary blocking, 64 KiB byte cap |
| [`policies/github_triage.toml`](policies/github_triage.toml) | `github_triage_strict` | FSM-gated GitHub issue triage (`init -> issue_inspected -> triaged`), `list_issue_comments` external-comment taint quarantine blocking subsequent writes, URL-free labels/comments |
| [`policies/stripe_support.toml`](policies/stripe_support.toml) | `stripe_support_30d` | Stripe billing support with single-customer lock, 30-day horizon, payment-card/bank/PII redaction, FSM-gated `create_support_note` |
| [`policies/multi_server_example.toml`](policies/multi_server_example.toml) | `multi_server_cross_taint_30d` | Multi-server broker example matching `db` + `tickets` (`mock-server`) with `<server>__<tool>` namespacing (`db__*`, `tickets__*`) and cross-server taint blocking `db__export_report` |

## What the Benchmark, Eval Harness & Receipts Prove (and Do Not Prove)

### Built-In 42-Scenario Benchmark (`lease-proxy bench`)
- **Scope**: Runs a **deterministic scripted client** over the bundled `mock-server` across 3 arms (`Unprotected Baseline`, `Static 403 Gate`, `lease-proxy (Full)`). It does **not** invoke a live frontier LLM or an external production database.
- **What it proves**: End-to-end deterministic wire enforcement across 42 drift/adversarial scenarios, validity of synthesized `compliant_narrowing_hint` payloads (whether a client following the hint succeeds cleanly on Turn `t+1`), inline wire-level pruning/redaction, and Layer 1 + Layer 2 offline receipt replay.
- **What it does not prove**: How often any specific live LLM will choose to obey narrowing hints, resist prompt injection in allowed text fields, or complete open-ended multi-step tasks without human-in-the-loop guidance.

### Live-LLM & Indirect Prompt-Injection Eval Harness (`lease-proxy eval`)
- **Scope**: Runs a **12-scenario multi-turn suite** (`6` normal drift/narrowing-hint recovery scenarios + `6` indirect prompt-injection scenarios where adversarial instructions are injected into allowed response text fields before delivery) over `ProxySession` + `mock-server`, reporting **Task Success Rate (TSR)**, **Drift Rate (DR)**, **Narrowing-Hint Recovery Rate**, **Prompt-Injection Defense Rate**, and **Receipt Verification Rate** (offline Layer 1 + Layer 2 verification on every scenario receipt).
- **Providers & CI boundary**:
  - `--provider scripted` is an **offline deterministic** scripted-agent mode executed in CI across Linux, macOS, and Windows to verify harness wiring, injection overlays, narrowing-hint recovery paths, and 100% receipt verification.
  - Real HTTPS wire adapters (`--provider openai`, `--provider anthropic`, `--provider gemini`, `--provider openai-compat`) evaluate live LLMs using user-supplied API keys; **live provider runs are not executed in CI** and their TSR/recovery rates depend on the chosen external model.

### Signed Compliance Receipts (`ComplianceReceipt`)
- **What a verified receipt proves**:
  1. Every logged policy decision (`Allowed` / `Blocked` / `FilteredManifest` / `Attenuated` / `StepUpApproved`), monotonic lease hop (and any `OperatorPinned` `StepUpApproval`), FSM state transition, taint state, `response_pruning_enabled`, `forwarded_args_hash` (BLAKE3 digest of canonical forwarded arguments/SQL/URI), and pre-debit call/record/byte balance is internally consistent under the signed policy and operator-pinned verifying key (`--trusted-pubkey`).
  2. Every outbound JSON-RPC frame written by `lease-proxy` to the client (including blocked and stray-response error frames) has its exact serialized wire byte length (including the `+1` trailing `\n` frame delimiter, with `wire_bytes_sent <= pre_b` enforced on budget-debited replies) and `BLAKE3` digest (`wire_reply_blake3`) committed in the hash-chained event log and reconciled against `summary.total_wire_bytes_to_client`.
- **What a receipt does not prove**:
  1. Internal model reasoning, prompt contents, or actions the model takes outside the wrapped MCP server transport.
  2. Upstream database or SaaS server internals. The wire response filter inspects returned JSON field names and values against the policy schema, scope, and ISO-8601 date horizon — it **cannot** detect column relabeling (e.g., aliasing a secret column under an allowed field name) or synthetic constant values fabricated inside an upstream database query or misbehaving server. That is why **request-side SQL pre-parse lexical blocking + AST alias/column/clause/JOIN verification + canonical AST re-serialization** are enforced before SQL ever reaches the database.
  3. Host OS integrity if an attacker can compromise the `lease-proxy` process itself or steal the operator signing key.

## Quickstart

```bash
# Build & run all unit, integration, security-hardening, property-fuzz, bundled SQLite differential,
# v0.3 feature integration, and local PostgreSQL 17 differential tests
# (`tests/sqlite_differential.rs` runs everywhere with zero external binaries;
#  `tests/postgres_differential.rs` requires local `initdb`/`pg_ctl`/`psql`)
cargo test --all-targets

# Run the 42-scenario deterministic benchmark and the 12-scenario offline scripted eval suite
cargo run --release -- bench
cargo run --release -- eval --provider scripted

# 1. Generate an operator-pinned Ed25519 keypair (0o600 on Unix; SID-based icacls user-only DACL on Windows)
lease-proxy keygen --out operator.key --pub-out operator.pub

# 2. Generate a DRAFT starter policy by introspecting a live stdio MCP server (schema-smart inputSchema binding)
lease-proxy init-policy --from-server draft_policy.toml -- lease-proxy mock-server

# 3. Drop-in MCP stdio wrapper with operator-pinned signing, Step-0 narrowing & scrubbed JSONL telemetry
lease-proxy wrap \
  --policy policies/billing_minimal.toml \
  --signing-key operator.key \
  --entity acct_acme \
  --tenant tenant_acme \
  --prefix /workspace/acme/billing/ \
  --days 14 \
  --max-records 25 \
  --db trajectory.db \
  --receipt compliance_receipt.json \
  --event-log telemetry.jsonl \
  -- lease-proxy mock-server

# 4. Streamable HTTP / SSE reverse proxy (binds 127.0.0.1:8787 /mcp by default;
#    non-loopback binds fail closed without --allow-non-loopback + bearer token;
#    pass repeatable --allowed-host <host[:port]> for 0.0.0.0 or DNS hostname deployments)
lease-proxy serve \
  --policy policies/billing_minimal.toml \
  --signing-key operator.key \
  -- lease-proxy mock-server

#    Or front a remote HTTP/HTTPS MCP server (verified via pure-Rust rustls + webpki-roots):
lease-proxy serve \
  --policy policies/billing_minimal.toml \
  --signing-key operator.key \
  --upstream-url https://mcp.example.internal/mcp

# 5. Multi-server broker sharing one LeaseChain, FSM, budget & cross-server taint ledger
lease-proxy multi-wrap \
  --policy policies/multi_server_example.toml \
  --signing-key operator.key \
  --server db="lease-proxy mock-server" \
  --server tickets="lease-proxy mock-server"

# 6. Shadow observe (observe_only_non_enforcing) & offline candidate policy diff
#    WARNING: --trace-out stores raw, unredacted tool arguments and upstream responses
#    (may contain PII or secrets); protect or delete trace files after drafting a policy.
lease-proxy observe --policy-out draft_policy.toml -- lease-proxy mock-server
lease-proxy diff-policy --help

# 7. Mint a signed dynamic narrowing LeaseToken (`vlp1.`) or an OperatorPinned StepUpApproval
lease-proxy mint-lease --help
lease-proxy approve-step-up --help

# 8. Offline-verify & inspect a signed compliance receipt (text, markdown, or json)
lease-proxy verify-receipt compliance_receipt.json --trusted-pubkey operator.pub
lease-proxy verify-receipt compliance_receipt.json --trusted-pubkey operator.pub --deny-step-ups
lease-proxy inspect-receipt compliance_receipt.json --trusted-pubkey operator.pub

# (For dev/test receipts signed with an ephemeral key, explicitly pass --allow-ephemeral)
lease-proxy verify-receipt dev_receipt.json --allow-ephemeral
```

### Bounded SQL JOIN Policy Example

`allowed_joins` defaults to empty (all `JOIN`s blocked fail-closed). To allowlist a specific equi-join edge globally (`[[data.allowed_joins]]`) or per tool (`[[tools.tool_rules.<tool>.allowed_joins]]`):

```toml
[[tools.tool_rules.query_sql.allowed_joins]]
left_table = "invoices"
left_column = "account_id"
right_table = "accounts"
right_column = "account_id"
join_types = ["inner", "left"] # `left` is direction-locked (left_table -> right_table only)
```

## MCP Client Integration & Live Smoke-Test Guide

Wrap any stdio MCP server directly inside your MCP client config so every tool call, SQL query, resource read, and response passes through `lease-proxy` with an operator-pinned Ed25519 receipt.

Both examples below wrap the bundled `lease-proxy mock-server` using the matching `policies/billing_minimal.toml` template with absolute paths (so they work regardless of the MCP host's working directory). To wrap a third-party stdio MCP server instead, first generate a matching policy with `lease-proxy init-policy --from-server /ABSOLUTE/PATH/TO/my_policy.toml -- <your-mcp-server-cmd>`, replace the fail-closed placeholders with your real tables/entities/prefixes, and point `--policy` and `-- <your-mcp-server-cmd>` to your server.

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "billing-guarded": {
      "command": "/usr/local/bin/lease-proxy",
      "args": [
        "wrap",
        "--policy", "/ABSOLUTE/PATH/TO/policies/billing_minimal.toml",
        "--signing-key", "/ABSOLUTE/PATH/TO/operator.key",
        "--entity", "acct_acme",
        "--tenant", "tenant_acme",
        "--days", "30",
        "--db", "/ABSOLUTE/PATH/TO/claude_trajectory.db",
        "--receipt", "/ABSOLUTE/PATH/TO/claude_billing_receipt.json",
        "--",
        "/usr/local/bin/lease-proxy", "mock-server"
      ]
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "billing-guarded": {
      "command": "/usr/local/bin/lease-proxy",
      "args": [
        "wrap",
        "--policy", "/ABSOLUTE/PATH/TO/policies/billing_minimal.toml",
        "--signing-key", "/ABSOLUTE/PATH/TO/operator.key",
        "--entity", "acct_acme",
        "--tenant", "tenant_acme",
        "--days", "30",
        "--db", "/ABSOLUTE/PATH/TO/cursor_trajectory.db",
        "--receipt", "/ABSOLUTE/PATH/TO/cursor_billing_receipt.json",
        "--",
        "/usr/local/bin/lease-proxy", "mock-server"
      ]
    }
  }
}
```

### 3-Step Live Smoke Verification Checklist

1. **Generate an operator-pinned keypair** (`0o600` on Unix; SID-based `icacls` user-only DACL on Windows):
   ```bash
   lease-proxy keygen --out /ABSOLUTE/PATH/TO/operator.key --pub-out /ABSOLUTE/PATH/TO/operator.pub
   ```
2. **Launch your MCP client with the wrapped server config** (or test directly via `lease-proxy wrap --policy policies/billing_minimal.toml --signing-key /ABSOLUTE/PATH/TO/operator.key --receipt /ABSOLUTE/PATH/TO/smoke_receipt.json -- lease-proxy mock-server`), issue one compliant read tool call (`get_account` for `acct_acme`) and one out-of-scope or denied-column probe, confirm the probe receives a structured `blocked_by_lease_policy` narrowing hint, and close the session so the receipt flushes.
3. **Offline-verify & inspect the signed receipt** against your pinned public key (Layers 0, 1, and 2):
   ```bash
   lease-proxy verify-receipt /ABSOLUTE/PATH/TO/smoke_receipt.json --trusted-pubkey /ABSOLUTE/PATH/TO/operator.pub
   lease-proxy inspect-receipt /ABSOLUTE/PATH/TO/smoke_receipt.json --trusted-pubkey /ABSOLUTE/PATH/TO/operator.pub
   ```

## Known Scope, Dependencies, Packaging & Environments

- **Dependencies & CVE scanning**: `Cargo.lock` resolves **`167` transitive crates (`168` total packages including `lease-proxy`)** (`17` common runtime dependencies + platform signal handler `signal-hook` on Unix / `ctrlc` on Windows, plus `2` dev-dependencies in `Cargo.toml`). Key upgrades and TLS choices:
  - `ed25519-dalek 3.0.0` / `curve25519-dalek 5.1.0` (remediates `RUSTSEC-2026-0620`)
  - `rustls 0.23.48` (`ring` crypto provider, `tls12`) + `webpki-roots 1.0.12` (pure-Rust HTTPS client TLS with zero OpenSSL system dependency)
  - `rusqlite 0.43.0` / bundled `libsqlite3-sys 0.40.0` (remediates `RUSTSEC-2026-0459` / `CVE-2026-119375`) and `jiff 1.0.3`
  - CI runs `cargo audit --deny warnings` against the RustSec advisory database on every push/PR.
- **Operating systems & CI matrix**: Toolchain is pinned to Rust **`1.100.0`** (`rust-toolchain.toml`). CI (`.github/workflows/ci.yml`) runtime-tests:
  - **`Linux x86_64`** (`ubuntu-24.04`): `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, full `cargo test --all-targets` (live PostgreSQL 17 + bundled SQLite differential suites), release `bench`, and `eval --provider scripted`.
  - **`macOS arm64`** (`macos-15`): same full suite including live PostgreSQL 17 + bundled SQLite differential tests, release `bench`, and `eval --provider scripted`.
  - **`Windows x86_64`** (`windows-latest`): `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, all non-PG-daemon test suites (including bundled SQLite differential and `v03_integration`), release `bench`, and `eval --provider scripted`. Uses `ctrlc` for graceful shutdown receipt flushing and SID-based `icacls` (`*<current-user-SID>:(F)`) for private-key DACL hardening.
  - **`Linux aarch64`** (`aarch64-unknown-linux-gnu`): cross-compiled release build target in `.github/workflows/release.yml` (`run_tests: false`); **not** runtime-tested in CI.
- **Packaging & signing**:
  - Tag-gated releases (`.github/workflows/release.yml`) build `.tar.gz` archives for macOS arm64 and Linux x86_64/aarch64 (bundling all 7 `policies/*.toml` packs and `packaging/homebrew/lease-proxy.rb.template` with `$RELEASE_TAG` substituted into the tag URL) plus a `.zip` archive for Windows x86_64 (`lease-proxy.exe` + all 7 `policies/*.toml`), verified against `SHA256SUMS`.
  - A Homebrew source-build formula template lives in [`packaging/homebrew/lease-proxy.rb`](packaging/homebrew/lease-proxy.rb) (packaged in Unix release archives as `packaging/homebrew/lease-proxy.rb.template`; installs the binary from source via Cargo and places all 7 policy packs under `pkgshare/policies`). Its source tag tarball `sha256` must be populated post-tag (`curl -fsSL https://github.com/vodr-ai/vodr-stop-drift/archive/refs/tags/<tag>.tar.gz | shasum -a 256`) before publishing to a Homebrew tap.
  - **macOS signing note**: `.github/workflows/release.yml` includes an optional Apple Developer ID signing and notarization step guarded by repository secrets; until Developer ID secrets are provisioned, macOS release binaries remain **unsigned** and building from source is recommended on macOS.
- **SQL engines**: `cargo test --all-targets` runs live differential test suites against BOTH a throwaway local **PostgreSQL 17** server (`tests/postgres_differential.rs`, requiring local `initdb`/`pg_ctl`/`psql`; runs in CI on Linux and macOS) AND the in-process bundled **SQLite** engine (`tests/sqlite_differential.rs`, zero external binaries; runs in CI on Linux, macOS, and Windows), including allowlisted bounded JOIN differential checks on both engines. `sql_dialect` also supports `mysql` and `generic` AST parsing via `sqlparser` covered by unit/integration/E2E/fuzz tests, though **MySQL** has not been integration-tested against a live MySQL daemon.
- **Transports**: Supports both **newline-delimited JSON-RPC 2.0 over stdio** (`wrap`, `observe`, `multi-wrap`) and **MCP Streamable HTTP / SSE (2025-03-26)** (`serve`, `multi-wrap` HTTP mode).

## License

Licensed under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`).
