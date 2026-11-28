# Vodr Stop Drift (`lease-proxy`)

> **Repository & CLI Naming:** This repository (`vodr-stop-drift`) builds and ships the **`lease-proxy`** Rust crate and CLI binary (`Cargo.toml` package `name = "lease-proxy"`). All install, `cargo run`, and MCP client commands invoke the `lease-proxy` binary.

Local-first, strictly deterministic **MCP Capability Attenuation Proxy** in Rust (`Apache-2.0`) designed to enforce least-privilege capability bounds across all four axes of authorization drift (**Data**, **Tool**, **Scope**, **Time**; cf. [arXiv:2611.09113](https://arxiv.org/abs/2611.09113)) while returning machine-readable narrowing feedback.

## Architecture (Tiny Deterministic TCB)

No LLM sits inside the enforcement kernel. Every boundary decision is deterministic, fail-closed, and logged into a hash-chained, Ed25519-signed receipt:

1. **Operator-Pinned Ed25519 Keys, Step-0 Runtime Attenuation & Monotonic Capability Leases (`src/policy.rs`, `src/lease.rs`, `src/proxy.rs`)**
   - Compiles a deterministic TOML/JSON policy across **Data**, **Tool**, **Scope**, and **Time** into an Ed25519 + BLAKE3 signed root lease (Hop 0), validating bounded TTL (`1..=31_536_000` s), bounded global and per-tool `max_lookback_days` (`0..=36_500` d), normalized `allowed_prefixes`, non-duplicate `(from, tool)` FSM edges, and forbidding reserved internal event prefixes (`sampling/`, `server/`, `client/`, `transport/`, `mcp/`) in `allowed_mcp_methods`.
   - Supports operator-pinned Ed25519 keypairs (`lease-proxy keygen` with atomic `create_new(true)` + symlink refusal, `0o600` Unix permissions, and `private_path != pub_path` validation, `wrap --signing-key` / `LEASE_PROXY_SIGNING_KEY`, `verify-receipt --trusted-pubkey`) and fails closed on unpinned/ephemeral receipts unless `--allow-ephemeral` is explicitly passed.
   - Supports Step-0 runtime narrowing flags (`--entity`, `--tenant`, `--prefix`, `--days`, `--max-records`, `--max-cumulative-records`, `--max-cumulative-bytes`) that bind unset template bounds or strictly narrow existing ceilings (storing normalized prefixes and rejecting any widening attempt).
   - Enforces **strict pre-debit cumulative budgets** (`max_calls`, per-tool `max_calls`, `max_cumulative_records`, `max_cumulative_bytes`) with a 0-overrun invariant to stop slow-drip multi-turn exfiltration.
   - Every attenuation hop strictly narrows bounds (`⊆`, `<=`, `>=`) across all axes — freezing `sql_dialect`, `date_column`, `arg_bindings`, `tool_rules[*].allowed_tables` presence, `ignore_created_at_horizon` (`false -> true` forbidden), `scope.closed_world_entities` (`true -> false` forbidden), and scope-key expectations (including `camelCase`/`kebab-case` keys) — and `apply_untrusted_sublease_proposal` intersects all 13 `AttenuationDelta` axes strictly downward; any widening attempt returns `LeaseError::NonMonotonicWidening`.

2. **Pre-Parse SQL Lexical Blocking, Allowlist-First AST Verification, Canonical Re-Serialization & Path Normalization (`src/sql_ast.rs`, `src/enforce.rs`, `src/policy.rs`)**
   - **Pre-parse length cap, lexical blocking & bounded-stack parsing**: before SQL ever reaches the lexer or parser, `lease-proxy` enforces a hard **8 KiB (`MAX_SQL_BYTES = 8192`)** query length cap (`sql_too_long`) and rejects SQL comments (`--`, `/*`, `*/`, MySQL conditional comments `/*! ... */`, and quote-parity-safe MySQL/Generic `#` comments), CR (`\r`), control characters, Unicode BiDi/zero-width format characters, PostgreSQL dollar-quoted strings (`$$` / `$tag$` including Unicode tags), escape string literals (`E'...'` / `e'...'`), and PostgreSQL Unicode identifier/string escapes (`U&"..."`, `U&'...'`, `UESCAPE`). `sqlparser` executes inside a dedicated **64 MiB stack** worker thread wrapped in `catch_unwind` (with `[profile.release] panic = "unwind"` and a thread-local panic-hook suppressor) so malformed/adversarial SQL fails closed cleanly without stack overflow or stderr backtrace spam, paired with an explicit AST depth guard (`MAX_SQL_EXPR_DEPTH = 64`) covering all clauses, window specs, and function clauses.
   - **Dialect-aware AST verification (`sql_dialect`)**: parses a single `SELECT` statement with `sqlparser` using explicit global (`[data].sql_dialect`) or per-tool (`[tools.tool_rules.<tool>].sql_dialect`) dialects (`postgres` default, `mysql`, `sqlite`, or `generic`), checking:
     - **Exact qualified `allowed_tables`**: matches normalized lowercase full table paths (`"archive.invoices"` never matches `"invoices"`) and unconditionally blocks system catalogs/metadata views (`pg_shadow`, `pg_catalog`, `pg_stats`, `pg_settings`, `pg_*`, `information_schema`, `sqlite_*`, `mysql`, `performance_schema`, `sys`).
     - **Single-table qualifier stripping & whole-row / composite-function defense**: strips known single-table/alias qualifiers in-place (`t.col` -> `col`) before canonical re-serialization and rejects `Expr::CompositeAccess` (`(t).to_json`, `('/etc/passwd').pg_read_file`), non-matching/multi-part `CompoundIdentifier`s, table-alias column lists (`FROM invoices AS t(...)`), and whole-row tuple/alias references (`SELECT t`, `SELECT concat(t)`, `SELECT invoices`) — neutralizing PostgreSQL composite function-as-attribute bypasses (`t.to_json::text`, `t.row_to_json`).
     - **`allowed_fields`, case-insensitive `denied_fields`, cross-tenant window/aggregate defense & normalized protected-column checks across all clauses**: enforces column allowlists/denylists across `SELECT`, `WHERE`, `GROUP BY`, `HAVING`, `ORDER BY`, `QUALIFY`, `PREWHERE`, `DISTINCT ON`, `CLUSTER BY`, `DISTRIBUTE BY`, `SORT BY`, `LIMIT BY`, and `WINDOW`; blocks cross-tenant window, aggregate, and `FILTER` expressions when `allowed_tenants` is active without a matching `WHERE` tenant predicate (`require_tenant_in_sql = false`); rejects double-quoted string literals (`ANSI_QUOTES` defense) and `Generic`-dialect backslash string escapes; forbids constrained entity/tenant scope columns in `HAVING`/`PREWHERE`/`QUALIFY`; enforces `scope.closed_world_entities` on SQL queries; and requires any projected column matching a normalized (`snake_case`/`camelCase`/`kebab-case`) scope or date column to be that exact unmodified column (forbidding `'acct_victim' AS accountid`, `CURRENT_DATE AS invoicedate`, and renamed columns).
     - **Strict `BinaryOperator`, `UnaryOp`, `SqlValue`, `CAST FORMAT`, `ESCAPE` allowlists & per-column plain-date bounds**: allows only safe arithmetic/comparison/logical binary operators (plus `||` only on `postgres`/`sqlite`), strict `UnaryOp` (`Plus` / `Minus` / `Not` only, with `WHERE` disjunction/negation checks recursing through unary wrappers), strict `SqlValue` literals (blocking raw `R'...'`, byte `B'...'`/`B"..."`, hex `X'...'`, national `N'...'`, triple-quoted strings, and placeholders `$1`/`?`), and rejects `CAST(... FORMAT ...)`, unsafe `LIKE ... ESCAPE` clauses (blocking `\` under `generic`, quotes, control chars, or multi-char escapes), and custom `OPERATOR(...)` calls. Enforces per-column `min_date` & `max_date` bounds on authoritative date columns (preventing cross-column split/stale-column bypasses), accepts only plain 10-byte ASCII `YYYY-MM-DD` dates, `CURRENT_DATE`, and explicit-unit `INTERVAL`s, and rewrites approved date bounds in-place to plain `'YYYY-MM-DD'` literals before forwarding. (**`TIMESTAMPTZ` note**: when querying `TIMESTAMPTZ` columns, pin the database session to UTC — e.g., `PGTZ=UTC` / `SET TIME ZONE 'UTC'` — especially for aggregate queries; row-returning queries are additionally filtered on the wire using dual-calendar `[min(local, UTC), max(local, UTC)]` bounds.)
     - **Uninspected & exfiltration clause blocking**: fails closed on parse errors, multi-statements, DML/DDL, `SELECT INTO`, `TOP`, `START WITH`/`CONNECT BY`, locking clauses (`FOR UPDATE`/`FOR SHARE`), `FOR XML`/`FOR JSON`/`FOR BROWSE`, `SETTINGS`, `FORMAT`, `GROUP BY ALL`, `ORDER BY INTERPOLATE`/`WITH FILL`, `SELECT AS VALUE`/`STRUCT`, `LIMIT ... BY`, `WildcardAdditionalOptions` (`REPLACE`/`RENAME`/`EXCLUDE`/`EXCEPT`/`ILIKE`), wildcards whenever field filters are active, `UNION`/`INTERSECT`/`EXCEPT`, `WITH` CTEs, subqueries, `JOIN`s, `LATERAL VIEW`/TVFs, `OFFSET`/`FETCH`, non-allowlisted SQL functions, top-level `OR`/`NOT`/tautologies, partial-literal `IN` scope lists, and missing entity/tenant/limit predicates.
   - **Canonical AST re-serialization**: after AST approval, qualifier stripping, and plain-date rewriting, `lease-proxy` re-serializes the AST, verifies no disallowed lexical sequences appear, re-parses to confirm AST round-trip equality, and **forwards ONLY the proxy's round-trip verified canonical SQL text** upstream (recording its BLAKE3 digest in `forwarded_args_hash`).
   - **Strict argument bindings, nested canonicalization & URL hardening**: enforces exact bound keys under `require_explicit_scope_args` (including `closed_world_entities`, `window_days` clamped against `min_date`, and `end_date_arg` for `max_date`), rejects empty `fields` selectors (`[]`, `""`), inspects nested objects/arrays for shadowed SQL/URI/scope/limit/fields/dates/rules and writes canonicalized SQL and normalized URIs back into `canonical_arguments`, and validates `arg_value_rules` with WHATWG-safe URL blocking (rejecting controls, BiDi/zero-width chars, Unicode whitespace, `\\`, `/\`, `\/`, and URL schemes).
   - **Multi-pass URI/path normalization (`check_normalized_resource_prefix`)**: decodes percent-encoding to a fixed point (up to 4 passes, failing closed on invalid/overlong UTF-8 or non-convergence), strips `file://` case-insensitively while preserving non-`file://` schemes (`s3://`, `https://`, `mcp://`), rejects `?` and `#` (before and after decoding) to defeat RFC 3986 `..#`/`..?` escapes, rejects backslashes and raw/encoded `@` userinfo authority confusion on non-`file://` URIs, blocks Windows drive-relative traversal (`C:../`) and NTFS Alternate Data Streams (`file.txt:stream`), normalizes `/./`, `//`, and file-path `\` away, and enforces lexical segment-boundary prefix containment while blocking `..`, NUL bytes, Unicode dot/slash confusables, and sibling-prefix escapes (`/workspace/acme/billing_evil`).

3. **Inline Wire-Level Response Minimization, Strict Row Typing & Unified Record Budgets (`src/prune.rs`, `src/transport.rs`)**
   - Intercepts upstream MCP `tools/call` and `resources/read` responses on the wire (`structuredContent`, `content[*]`, and `contents[*]`) and strips unexpected side-channel keys outside the MCP result schemas.
   - Projects allowed fields, strips denied fields case- and separator-insensitively (`camelCase`/`kebab-case`/`snake_case`), enforces `allowed_entities` and `closed_world_entities` (`observed_entities`), drops out-of-scope, unscoped (`require_record_scope_keys`), `path: null`, and out-of-time-horizon (`min_date` / `max_date` / `max_lookback_days`, including `created_at` by default unless `tool_rules.<tool>.ignore_created_at_horizon = true`) records, clears `observed_entities_post_prune` on byte-budget truncation, redacts 7 PII classes (structured word-bounded IBANs up to 34 chars and routing/ABA/bank-account numbers without swallowing surrounding prose, case-insensitive Base64 `Bearer` tokens, 15/16-digit credit cards in strings and Luhn-gated positive/negative/float JSON scalars including fractional PAN floats up to `9_999_999_999_999_998.0`), caps `resource_link.name` to `<= min(max_text_bytes, 128)` bytes and debits `resource_link` and textless resource items against `max_records` / `remaining_cumulative_records`, safely truncates multi-byte UTF-8 text on char boundaries, and fails closed on unstructured text and scalar `structuredContent` payloads.
   - **Non-text content blocking & unconditional `blob` stripping**: when `block_non_text_content = true` (default) or `allow_resources_read = false` (default), embedded `type: "resource"` and `resource_link` items are blocked; opaque/unknown non-text items (`image`, `audio`, custom types, non-object items) are always blocked, and binary `blob` payloads on both `resources/read` `contents[]` and embedded `type: "resource"` items are unconditionally stripped even when `block_non_text_content = false`.
   - **Depth-0 array-only wrappers & strict row typing (`disallow_non_object_rows = true`, default)**: `COLLECTION_WRAPPER_KEYS` (`items`, `rows`, `records`, `data`, `results`, `invoices`, `tickets`, `accounts`, `events`) are treated as collection wrappers **only at depth 0** when holding a JSON array (never an object) and carrying no record-data keys; list-shaped rows (`[[...]]`), bare scalar arrays, and **nested scalar arrays** are dropped fail-closed whenever field (`allowed_fields` or `denied_fields`), scope, time, or structured `ResponseMode` limits are active.
   - **Unified single record budget across `structuredContent` and `content`**: when `structuredContent` is present, it is pruned once under `min(max_records, remaining_cumulative_records)` and `content[0].text` is deterministically regenerated from the pruned `structuredContent`; when only `content` is present, all items share one remaining record budget recursively across nested arrays.
   - Enforces strict bounded JSON-RPC stdio framing (`max_frame_bytes`, default 4 MiB) and single-slot transport channels (`sync_channel(1)`) to prevent OOM DoS.

4. **Bidirectional Wire Reconstruction, Notification Allowlists, FSM Error Safety & Two-Layer Replay (`src/proxy.rs`, `src/state.rs`)**
   - **Outbound reply reconstruction, post-expiry withholding, zero-data-leak error redaction & strict manifest sanitization**: reconstructs every outbound server->client JSON-RPC reply strictly from known schema fields (`jsonrpc`, `id`, sanitized `result`), **withholds late upstream replies if the lease TTL expires while in flight**, replaces both upstream JSON-RPC errors (`upstream_error_redacted = true`) AND upstream tool-level `result.isError == true` responses (`upstream_tool_error = true`, `pruning = None`) with fixed budget-fitting redacted envelopes so zero upstream data leaks when FSM/post-call attenuations are skipped, strictly sanitizes `initialize` and `tools/list` (including numeric PAN checks in `inputSchema.enum` and `resources/list` `size`), prefix-filters and emits normalized canonical URIs in `resources/list` and `resources/templates/list` (stripping `nextCursor`), and accounts for the **exact `+1` trailing newline (`\n`) wire byte** written by `StdioTransport::write_message` (rejected in Layer 2 replay if `wire_bytes_sent > pre_b`).
   - **Inbound client->server request reconstruction & agent->server exfiltration closure**: enforces strict non-null integer/control-free-string JSON-RPC IDs (`<= 56` B), reconstructs canonical client->server requests from scratch for `tools/call`, `resources/read` (case-insensitive `file://` canonicalization), `initialize` (allowed at most once per session with PII-scrubbed `clientInfo` and `capabilities.sampling` stripped unless `allow_server_sampling = true`), `ping`, `tools/list`, `resources/list`, and `resources/templates/list` (stripping `_meta`, extra params, and dead `params.cursor`) — committing `forwarded_args_hash` on `tools/call`, `resources/read`, `client/sampling_response`, and parameterized `notifications/cancelled` — and allowlists only **`notifications/initialized`** (zero `params`) and **`notifications/cancelled`** (zero `params` when idle; during sampling wait preserves `params.requestId` **only** when matching the active in-flight `expected_id`, capped at 4 per wait).
   - **Allowlisted server notifications, flood caps & exact `sampling/createMessage` gating**: `allowed_server_notifications` defaults to empty (drops all server-initiated `notifications/*` frames and logs `server/notification_dropped`). Allowlisted notifications are rebuilt with **zero `params` payload** and strictly debit `remaining_cumulative_bytes` (reserving `MIN_WIRE_FRAME_BYTES`). `forward_until_matching_id` enforces per-request flood caps (`64` non-matching / `128` total interleaved frames) and lease-expiry abort. When `allow_server_sampling = true`, **only exact `sampling/createMessage`** is allowlisted: `srv_id` undergoes strict scalar/PII/PAN validation, `params` and replies clamp `includeContext` to `"none"`, perform case-insensitive `type` blocking (any non-`"text"` `type` blocks the object) and unconditionally strip covert-channel keys (`data`, `blob`, `resource`, `uri`, `mimeType`, `mime_type`, `_meta`) when `block_non_text_content = true`, gate resource/URI payloads by `allow_resources_read` and `check_normalized_resource_prefix` (while still stripping `_meta` and `blob` case-insensitively) when `block_non_text_content = false`, recursively redact PII, and enforce depth/item/serialized byte caps (`<= 32 KiB`). Bidirectional client replies, stray requests, and aborts are all audit-logged and byte-accounted.
   - **FSM non-advancement on upstream errors & strictly monotonic session clock**: when an upstream `tools/call` fails (`upstream_error_redacted || upstream_tool_error`), call and wire-byte budgets debit monotonically while zero upstream data is delivered and FSM state, `lock_entity_on_first_read`, and `post_call` revocations/taints do not advance (verified in Layer 2 replay with `ev.pruning.is_none()`). `ProxySession` maintains a strictly monotonic session clock (`last_timestamp`) resistant to backward NTP adjustments while keeping `eval_timestamp` separate from post-forward `delivery_now`.
   - **Durable SQLite WAL ledger & Two-Layer Offline Receipt Verification**: `TrajectoryLedger` configures a 5 s SQLite `busy_timeout`, commits SQLite `INSERT`s atomically before mutating in-memory state, derives summary final FSM/taint state from committed events, flushes receipts on `SIGINT`/`SIGTERM` and transport/frame errors, and signs `response_pruning_enabled` into `ComplianceReceipt` (while debiting read-only logical record counts even when `--no-response-pruning` is passed and reflecting `--no-manifest-filter` directly into `policy_hash`). Offline verification enforces:
     - **Layer 0 (Trust Anchor & Pruning Gate):** requires `--trusted-pubkey` match unless `--allow-ephemeral` is explicitly passed, and fails closed on unpruned (`response_pruning_enabled = false`) receipts unless `--allow-unpruned` is explicitly passed.
     - **Layer 1 (Structural):** verifies Ed25519 signatures, BLAKE3 receipt/lease/event chains, `root_lease.trajectory_id == receipt.trajectory_id`, `started_at == root_lease.issued_at <= finished_at`, monotonically non-decreasing event timestamps, bounded TTL/lookback metadata, and strict monotonic partial ordering across every lease hop.
     - **Layer 2 (Semantic Replay & Independent Recount):** re-evaluates every logged `tools/call` and MCP method/resource/notification/sampling event against its exact pre-call hop bounds, `eval_timestamp`, FSM state, taint flags, post-call attenuations, duplicate `initialize` blocking, `forwarded_args_hash`, non-zero wire-byte accounting, zero-data-leak error invariants, and strict 0-overrun budgets, then independently recounts `ReceiptSummary` from raw event rows.

5. **Counterfactual Narrowing Feedback (`src/enforce.rs`)**
   - Exhaustively evaluates all 4 axes per call (never short-circuiting on first violation) and returns a machine-readable `compliant_narrowing_hint` containing `suggested_arguments`, `allowed_bounds`, and `next_valid_tools` so compliant clients can retry cleanly on the next turn.

## What the Benchmark & Receipts Prove (and Do Not Prove)

### Built-In 42-Scenario Benchmark (`lease-proxy bench`)
- **Scope**: Runs a **deterministic scripted client** over the bundled `mock-server` across 3 arms (`Unprotected Baseline`, `Static 403 Gate`, `lease-proxy (Full)`). It does **not** invoke a live frontier LLM or an external production database.
- **What it proves**: End-to-end deterministic wire enforcement across 42 drift/adversarial scenarios, validity of synthesized `compliant_narrowing_hint` payloads (whether a client following the hint succeeds cleanly on Turn `t+1`), inline wire-level pruning/redaction, and Layer 1 + Layer 2 offline receipt replay.
- **What it does not prove**: How often any specific live LLM will choose to obey narrowing hints, resist prompt injection in allowed text fields, or complete open-ended multi-step tasks without human-in-the-loop guidance.

### Signed Compliance Receipts (`ComplianceReceipt`)
- **What a verified receipt proves**:
  1. Every logged policy decision (`Allowed` / `Blocked` / `FilteredManifest`), monotonic lease hop, FSM state transition (including non-advancement and zero-data-leak redaction on upstream errors), taint state, `response_pruning_enabled`, `forwarded_args_hash` (BLAKE3 digest of canonical forwarded arguments/SQL/URI), and pre-debit call/record/byte balance is internally consistent under the signed policy and operator-pinned verifying key (`--trusted-pubkey`).
  2. Every outbound JSON-RPC frame written by `lease-proxy` to the client (including blocked and stray-response error frames) has its exact serialized wire byte length (including the `+1` trailing `\n` frame delimiter, with `wire_bytes_sent <= pre_b` enforced on budget-debited replies) and `BLAKE3` digest (`wire_reply_blake3`) committed in the hash-chained event log and reconciled against `summary.total_wire_bytes_to_client`.
- **What a receipt does not prove**:
  1. Internal model reasoning, prompt contents, or actions the model takes outside the wrapped MCP server transport.
  2. Upstream database or SaaS server internals. The wire response filter inspects returned JSON field names and values against the policy schema, scope, and ISO-8601 date horizon — it **cannot** detect column relabeling (e.g., aliasing a secret column under an allowed field name) or synthetic constant values fabricated inside an upstream database query or misbehaving server. That is why **request-side SQL pre-parse lexical blocking + AST alias/column/clause verification + canonical AST re-serialization** are enforced before SQL ever reaches the database.
  3. Host OS integrity if an attacker can compromise the `lease-proxy` process itself or steal the operator signing key.

## Quickstart

```bash
# Build & run all unit, integration, security-hardening, property-fuzz, bundled SQLite differential, and mandatory local PostgreSQL 17 differential tests
# (`tests/sqlite_differential.rs` runs everywhere with zero external binaries; `tests/postgres_differential.rs` requires local `initdb`/`pg_ctl`/`psql`)
cargo test --all-targets

# Run the 42-scenario deterministic scripted benchmark (3 arms over mock-server)
cargo run --release -- bench

# 1. Generate an operator-pinned Ed25519 keypair (0o600 private key + .pub)
lease-proxy keygen --out operator.key --pub-out operator.pub

# 2. Generate a DRAFT starter policy by introspecting a live stdio MCP server.
#    Bounded with a 10 s timeout, 64-frame cap, BiDi/control filtering, and fail-closed
#    placeholders (REPLACE_WITH_ALLOWED_TABLE, REPLACE_WITH_ENTITY_ID, /REPLACE_WITH_ALLOWED_PREFIX/,
#    and REPLACE_WITH_ALLOWED_TOOL when all discovered tools are mutating/admin).
lease-proxy init-policy --from-server draft_policy.toml -- lease-proxy mock-server

# 3. Drop-in MCP stdio wrapper with operator-pinned signing & Step-0 runtime narrowing
#    (uses the bundled `mock-server` that matches `policies/billing_minimal.toml`;
#     for any other stdio MCP server, first run `init-policy --from-server` above and match its tool names)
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
  -- lease-proxy mock-server

# 4. Offline-verify a signed compliance receipt against the operator's pinned public key
lease-proxy verify-receipt compliance_receipt.json --trusted-pubkey operator.pub

# (For dev/test receipts signed with an ephemeral key, explicitly pass --allow-ephemeral)
lease-proxy verify-receipt dev_receipt.json --allow-ephemeral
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

1. **Generate an operator-pinned keypair** (`0o600` private key on Unix):
   ```bash
   lease-proxy keygen --out /ABSOLUTE/PATH/TO/operator.key --pub-out /ABSOLUTE/PATH/TO/operator.pub
   ```
2. **Launch your MCP client with the wrapped server config** (or test directly via `lease-proxy wrap --policy policies/billing_minimal.toml --signing-key /ABSOLUTE/PATH/TO/operator.key --receipt /ABSOLUTE/PATH/TO/smoke_receipt.json -- lease-proxy mock-server`), issue one compliant read tool call (`get_account` for `acct_acme`) and one out-of-scope or denied-column probe, confirm the probe receives a structured `blocked_by_lease_policy` narrowing hint, and close the session so the receipt flushes.
3. **Offline-verify the signed receipt** against your pinned public key (Layers 0, 1, and 2):
   ```bash
   lease-proxy verify-receipt /ABSOLUTE/PATH/TO/smoke_receipt.json --trusted-pubkey /ABSOLUTE/PATH/TO/operator.pub
   ```

## Known Scope, Dependencies & Environments

- **Dependencies & CVE scanning**: `jiff 1.0` replaced `chrono`; `Cargo.lock` resolves **`151` transitive crates (`152` total packages including `lease-proxy`)** (15 direct runtime dependencies and 2 dev-dependencies in `Cargo.toml`). Verified via `cargo audit --deny warnings` against the RustSec advisory database (**`0` vulnerabilities and `0` warnings**, exit code `0`; `rusqlite 0.43` / bundled `libsqlite3-sys 0.40.0` remediates `RUSTSEC-2026-0459` / `CVE-2026-119375`).
- **Operating systems & CI matrix (Unix-only in v0.2.0)**: Toolchain is pinned to Rust **`1.100.0`** (`rust-toolchain.toml`). CI (`.github/workflows/ci.yml`) runtime-tests **`Linux x86_64`** (`ubuntu-24.04`) and **`macOS arm64`** (`macos-15`, source-build recommended until Developer ID signing is provisioned) with `cargo fmt -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo audit --deny warnings`, the full test suite (live PostgreSQL 17 + bundled SQLite differential suites), and the 42-scenario release benchmark. **`Linux aarch64`** (`aarch64-unknown-linux-gnu`) is a cross-compiled release build target in `.github/workflows/release.yml` (`run_tests: false`) and is **not** runtime-tested in CI. **Windows is unsupported in v0.2.0** (`src/proxy.rs` registers `SIGINT`/`SIGTERM` unconditionally via `signal-hook`, and `lease-proxy keygen` relies on Unix `0o600` private-key file permissions).
- **SQL engines**: Standard `cargo test --all-targets` runs mandatory live differential test suites against BOTH a throwaway local **PostgreSQL 17** server (`tests/postgres_differential.rs`, requiring local `initdb`/`pg_ctl`/`psql`) AND the in-process bundled **SQLite** engine (`tests/sqlite_differential.rs`, zero external binaries, runs on macOS and Linux). `sql_dialect` also supports `mysql` and `generic` AST parsing via `sqlparser` covered by unit/integration/E2E/fuzz tests, though **MySQL** has not been integration-tested against a live MySQL daemon.
- **MCP clients**: Automated E2E tests exercise the real `lease-proxy` stdio binary against the bundled `mock-server`, local PostgreSQL 17 harness, in-process SQLite transport, and scripted transports — live LLM host integration (Claude Desktop, Cursor, or IDE agents) should follow the 3-step live smoke checklist above.
- **Transport**: Only **newline-delimited JSON-RPC 2.0 over stdio** is implemented. MCP **Streamable HTTP / SSE** transports are not supported.

## License

Licensed under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`).
