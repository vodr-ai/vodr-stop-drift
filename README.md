# Vodr Stop Drift (`lease-proxy`)

> **Repository, Crate & Release (`v0.3.0`):** This repository (`vodr-stop-drift`) builds and ships the **`lease-proxy`** `0.3.0` Rust crate and CLI binary (`Cargo.toml` package `name = "lease-proxy"`, `version = "0.3.0"`). All install, `cargo run`, container, and MCP client commands invoke the `lease-proxy` binary. See [CHANGELOG.md](CHANGELOG.md), [SECURITY.md](SECURITY.md), and [CONTRIBUTING.md](CONTRIBUTING.md).

Local-first, strictly deterministic **MCP Capability Attenuation Proxy** in Rust (`Apache-2.0`) designed to enforce least-privilege capability bounds across all four axes of authorization drift (**Data**, **Tool**, **Scope**, **Time**; cf. [arXiv:2611.09113](https://arxiv.org/abs/2611.09113)) over both **stdio** and **MCP Streamable HTTP / SSE (2025-03-26)** with native TLS, OIDC/JWT caller-to-lease narrowing, operational probes/metrics, live operator step-up approvals, and machine-readable narrowing feedback.

## Architecture (Deterministic Rust Enforcement Kernel)

No LLM sits inside the enforcement kernel. Every boundary decision is deterministic, fail-closed, and logged into a hash-chained, Ed25519-signed receipt. The binary is a standalone Rust service (`168` resolved Cargo packages including `sqlparser`, `rusqlite`, `rustls`, `ring`, and `ed25519-dalek` — a focused deterministic enforcement layer rather than a minimal-LOC microkernel). In `v0.3.0`, the core kernel is organized into focused modules (`src/sql_ast/`, `src/http_transport/`, `src/proxy/`, `src/lease/`, `src/auth.rs`, `src/policy.rs`, `src/enforce.rs`, `src/prune.rs`, `src/state.rs`, `src/multi_server.rs`, `src/observe.rs`, `src/inspect.rs`, `src/telemetry.rs`):

1. **Operator-Pinned Ed25519 Keys, Dynamic Lease Tokens, Step-Up Approvals & Monotonic Leases (`src/policy.rs`, `src/lease/`, `src/proxy/`)**
   - Compiles a deterministic TOML/JSON policy across **Data**, **Tool**, **Scope**, and **Time** into an Ed25519 + BLAKE3 signed root lease (Hop 0), validating bounded TTL (`1..=31_536_000` s), bounded global and per-tool `max_lookback_days` (`0..=36_500` d), normalized `allowed_prefixes`, non-duplicate `(from, tool)` FSM edges, and forbidding reserved internal event prefixes (`sampling/`, `server/`, `client/`, `transport/`, `mcp/`) in `allowed_mcp_methods`.
   - Enforces operator-pinned Ed25519 keypairs fail-closed by default: `lease-proxy keygen` writes keys with atomic `create_new(true)` + symlink/reparse-point refusal (`0o600` Unix permissions or Windows SID-based `icacls <path> /inheritance:r /grant:r *<current-user-SID>:(F)` DACL tightening, and `private_path != pub_path` validation); `wrap`, `serve`, and `multi-wrap` **refuse to start** when `--signing-key` / `LEASE_PROXY_SIGNING_KEY` is omitted unless `--allow-ephemeral` is explicitly passed for dev/test runs; and `verify-receipt --trusted-pubkey` likewise fails closed on ephemeral receipts unless `--allow-ephemeral` is explicitly passed.
   - Supports Step-0 runtime narrowing flags (`--entity`, `--tenant`, `--prefix`, `--days`, `--max-records`, `--max-cumulative-records`, `--max-cumulative-bytes`) plus **`vlp1.` Ed25519-signed dynamic `LeaseToken`s** (`src/lease/token.rs`, `lease-proxy mint-lease`, domain-separated `lease-proxy:lease-token:v1:`, max 256 KiB) bound to `policy_hash`, `verifying_key_hex`, and `expires_at` that strictly narrow base policy ceilings across every axis.
   - Supports **operator-signed step-up approvals** (`lease-proxy approve-step-up`, `StepUpApproval`, domain-separated `lease-proxy:step-up:v1:`) delivered either via `--step-up-dir` or live via `POST /admin/step-up`, bound to exact `trajectory_id` and `parent_lease_hash`, strictly limited to bounded `add_global_calls` (`<= 1000`), `extend_ttl_secs` (`<= 31_536_000` s), and explicit `clear_taint_labels` (never widening tables, fields, entities, or tools). Offline Layer 0/1/2 verification strictly requires `KeyMode::OperatorPinned` with `--trusted-pubkey` and can reject all step-ups with `--deny-step-ups`.
   - Enforces **strict pre-debit cumulative budgets** (`max_calls`, per-tool `max_calls`, `max_cumulative_records`, `max_cumulative_bytes`) with a 0-overrun invariant to stop slow-drip multi-turn exfiltration.
   - Every attenuation hop strictly narrows bounds (`⊆`, `<=`, `>=`) across all axes (`src/lease/verify.rs`) — freezing `sql_dialect`, `date_column`, `arg_bindings`, `tool_rules[*].allowed_tables` presence, `ignore_created_at_horizon` (`false -> true` forbidden), `scope.closed_world_entities` (`true -> false` forbidden), and scope-key expectations — and `apply_untrusted_sublease_proposal` intersects all `AttenuationDelta` axes strictly downward; any widening attempt returns `LeaseError::NonMonotonicWidening`.

2. **Pre-Parse SQL Lexical Blocking, Allowlist-First AST Verification, Explicitly Allowlisted Bounded JOINs, Canonical Re-Serialization & Path Normalization (`src/sql_ast/`, `src/enforce.rs`, `src/policy.rs`)**
   - **Pre-parse length cap, lexical blocking & bounded-stack parsing (`src/sql_ast/lexical.rs`)**: before SQL reaches the lexer or parser, `lease-proxy` enforces an **8 KiB (`MAX_SQL_BYTES = 8192`)** query length cap (`sql_too_long`) and rejects SQL comments (`--`, `/*`, `*/`, MySQL conditional comments `/*! ... */`, and quote-parity-safe MySQL/Generic `#` comments), CR (`\r`), control characters, Unicode BiDi/zero-width format characters, PostgreSQL dollar-quoted strings (`$$` / `$tag$`), escape string literals (`E'...'` / `e'...'`), and PostgreSQL Unicode escapes (`U&"..."`, `U&'...'`, `UESCAPE`). `sqlparser` runs inside a **64 MiB stack** worker thread wrapped in `catch_unwind` (`[profile.release] panic = "unwind"`) paired with an explicit AST depth guard (`MAX_SQL_EXPR_DEPTH = 64`).
   - **Dialect-aware AST verification (`src/sql_ast/mod.rs`, `src/sql_ast/where_eval.rs`)**: parses a single `SELECT` statement under explicit global (`[data].sql_dialect`) or per-tool (`[tools.tool_rules.<tool>].sql_dialect`) dialects (`postgres` default, `mysql`, `sqlite`, or `generic`), checking exact qualified `allowed_tables` (unconditionally blocking `pg_catalog`, `pg_shadow`, `pg_*`, `information_schema`, `sqlite_*`, `mysql`, `performance_schema`, `sys`), qualifier stripping & whole-row/composite-function blocking (`to_json`, `row_to_json`, `record_out`, etc.), `allowed_fields` / `denied_fields` across all clauses, strict `BinaryOperator`/`UnaryOp`/`SqlValue`/`CAST FORMAT`/`ESCAPE` allowlists, per-column plain `YYYY-MM-DD` date bounds (with `TIMESTAMPTZ` UTC session pinning guidance), and blocking multi-statements, DML/DDL, `UNION`/`INTERSECT`/`EXCEPT`, `WITH` CTEs, subqueries, `OFFSET`/`FETCH`, locking/export clauses, and non-allowlisted functions.
   - **Explicitly allowlisted bounded SQL JOINs (`src/sql_ast/joins.rs`)**: defaults to **empty** (100% of SQL `JOIN`s blocked fail-closed). When explicitly configured via `[[data.allowed_joins]]` or `[[tools.tool_rules.<tool>.allowed_joins]]`, permits only declared `INNER JOIN ... ON` and direction-locked `LEFT JOIN ... ON` edges (`MAX_SQL_JOINS = 4`; `CROSS`, `RIGHT`, `FULL`, `NATURAL`, `USING`, and `GLOBAL` remain forbidden) with strict table-qualified column equi-join `ON` clauses (no `OR`/`NOT`/inequalities/functions/constants/tautologies), alias collision rejection & alias canonicalization, graph-wide entity/tenant scope propagation across every joined table, and monotonic narrowing across lease hops — differential-tested against live PostgreSQL 17 and bundled SQLite.
   - **Canonical AST re-serialization, strict argument bindings & multi-pass URI/path normalization (`src/sql_ast/synth.rs`, `src/enforce.rs`, `src/policy.rs`)**: re-serializes and round-trip re-parses approved SQL before forwarding ONLY the proxy's canonical SQL text upstream (`forwarded_args_hash`), validates exact bound arguments and WHATWG-safe `arg_value_rules` (supporting both scalar strings and JSON string arrays such as `recipients`, `participants`, or `paths`, with array-preserving narrowing hints), and normalizes URIs/paths up to 4 fixed-point percent-decoding passes (blocking `?`, `#`, `@` authority confusion, `..`, NULs, Windows drive-relative traversal, NTFS ADS, Unicode confusables, and sibling-prefix escapes).

3. **Enterprise MCP Streamable HTTP / SSE Reverse Proxy, Native Inbound TLS & OIDC/JWT Auth (`src/http_transport/`, `src/auth.rs`, `lease-proxy serve` / `multi-wrap --listen`)**
   - **Modular transport stack (`src/http_transport/{mod,server,client,tls,wire}.rs`)**: exposes an MCP Streamable HTTP (2025-03-26) / SSE endpoint (`/mcp` by default; `--endpoint-path` rejects collisions with the 5 reserved built-in routes `/healthz`, `/readyz`, `/.well-known/oauth-protected-resource`, `/metrics`, and `/admin/step-up`) in front of a remote HTTP/HTTPS MCP server (`--upstream-url http(s)://...`), a local stdio child MCP server (`-- <cmd...>`), or a multi-server broker (`multi-wrap --listen`).
   - **Loopback-by-default & fail-closed non-loopback auth**: listens on `127.0.0.1:8787` by default and refuses non-loopback binds fail-closed unless both `--allow-non-loopback` and client authentication are configured — either a static Bearer token (`--bearer-token-env` / `--bearer-token-file`, verified via per-process random-keyed BLAKE3 MAC + constant-time equality, with Unix `O_NOFOLLOW | O_NONBLOCK` + `dev`/`ino` checks and Windows `FILE_FLAG_OPEN_REPARSE_POINT` + post-open `symlink_metadata` checks) or OIDC/JWT auth (`--jwks-file` / `--jwks-url` + `--jwt-issuer` + `--jwt-audience`, mutually exclusive with static client bearer auth).
   - **Native Inbound TLS (`src/http_transport/tls.rs`)**: `--tls-cert <cert.pem> --tls-key <key.pem>` terminates HTTPS directly via pure-Rust **`rustls 0.23`** (`ring` crypto provider, safe default TLS 1.2 + TLS 1.3, HTTP/1.1 ALPN, zero OpenSSL system dependency) using a zero-dep RFC 7468 PEM loader (`MAX_TLS_PEM_BYTES = 256 KiB`, max 64 blocks) with Unix `O_NOFOLLOW | O_NONBLOCK` + `dev`/`ino` TOCTOU checks, Windows `FILE_FLAG_OPEN_REPARSE_POINT` + post-open `symlink_metadata` checks, symlink/reparse-point/FIFO refusal, Unix `0o077` key-permission checks, and volatile PEM buffer zeroization.
   - **OIDC / JWT Caller Auth, Monotonic Narrowing & RFC 9728 Metadata (`src/auth.rs`)**: verifies asymmetric caller JWTs via `ring` (`RS256` 2048–8192-bit RSA, `ES256` P-256, `EdDSA` Ed25519; unconditionally rejecting `alg: "none"`, `HS*`, `"oct"` JWKs, `crit` headers, and duplicate JSON keys; `MAX_JWT_BYTES = 16 KiB`; mandatory `exp`, `iss`, `aud`, non-empty `sub`, and `nbf <= exp` — returning `401` on missing/empty `sub` or `nbf > exp`; bounded clock skew `<= 300s`; static `--jwks-file` eagerly prefetched at startup with Windows `FILE_FLAG_OPEN_REPARSE_POINT` + post-open `symlink_metadata` and Unix `O_NOFOLLOW | O_NONBLOCK` + `dev`/`ino` guards, or HTTPS-only cached `--jwks-url` with `>= 10s` unknown-`kid` refresh cooldown and failure backoff), applies per-caller narrowing (`allowed_tenants`, `allowed_entities`, canonical `allowed_prefixes`, and `lease_ttl_secs` capped to remaining JWT `exp`) as a cryptographic Hop-1/Hop-2 `oidc_jwt_caller_attenuation` hop (preserving base `policy_hash`, `unscoped_tenant_sql_locked`, and `--lease-token` compatibility), pins each MCP session to a domain-separated `v2` scope-bound owner hash (`vodr-stop-drift:http-session-owner:v2`) over `(iss, sub, narrowed mapped scope)` verified in constant time across `POST`, `GET`, and `DELETE` (allowing seamless `exp` refresh with identical scope while rejecting cross-principal or cross-scope reuse with `403`), and serves RFC 9728 `GET /.well-known/oauth-protected-resource` plus sanitized `401`/`403` `WWW-Authenticate` challenges.
   - **Standalone `GET /mcp` SSE Notification Streams**: full MCP 2025-03-26 server-push SSE support requiring `Mcp-Session-Id` and `Accept: text/event-stream` (`406` otherwise), enforcing 1 active SSE stream per session (`409` on duplicate), concurrency headroom (`max_connections / 2`, returning `503 sse_capacity_reached` so control-plane and `POST`/`DELETE` traffic stay responsive), a 64-event bounded queue, 15s `: keepalive` heartbeats, idle-timeout reaping, and prompt closure on peer disconnect, JWT `exp` expiry, `DELETE /mcp` (`<= 200ms`), or shutdown.
   - **Operational Probes & Prometheus Metrics**: built-in `GET /healthz` and `GET /readyz` (`200` / `503`), plus opt-in `--enable-metrics` serving Prometheus exposition format (`text/plain; version=0.0.4; charset=utf-8`) at `GET /metrics` (when `--admin-bearer-token-*` is configured, requires the admin bearer token exclusively — rejecting client bearer tokens and caller JWTs with `401`; otherwise requires valid client auth including JWT claim-scope validation with `403` on out-of-scope JWTs, or loopback-only with `403` when no auth is configured).
   - **Live Operator Step-Up HTTP API & Async Alert Webhook**: `--admin-bearer-token-env` / `--admin-bearer-token-file` enables `POST /admin/step-up` and exclusively gates `GET /metrics` when `--enable-metrics` is set (distinct constant-time admin Bearer token, never accepting client bearer tokens or caller JWTs; requires `KeyMode::OperatorPinned` for step-ups; `MAX_STEP_UP_HTTP_BODY_BYTES = 64 KiB`), and `--step-up-webhook-url` (`https://` by default) asynchronously posts scrubbed, secret-free `StepUpAlertEvent` JSON on step-up-eligible blocks (bounded 64-event queue, 5s timeout).
   - **HTTP/1.1 anti-smuggling, DNS-rebinding & CSRF defenses (`src/http_transport/wire.rs`, `src/http_transport/client.rs`)**: enforces strict CRLF framing, rejects bare LF, `obs-fold` continuations, duplicate `Content-Length` or `Transfer-Encoding`, simultaneous `Content-Length` + `Transfer-Encoding`, obfuscated transfer encodings, header/chunk caps (`MAX_HTTP_HEADERS = 64`, `MAX_HTTP_HEADER_BYTES = 16_384`, `MAX_HTTP_CHUNKS = 4096`), and oversized `Content-Length` before allocation; validates mandatory `Host` headers on **all** routes against the bound address plus `--allowed-host` (DNS-rebinding defense) and optional `Origin` headers fail-closed against `--allowed-origin` (CSRF defense); uses pure-Rust **`rustls 0.23`** (`ring`) + **`webpki-roots`** for outbound `https://` TLS verification and rejects embedded `@` credentials in upstream URLs.

4. **Multi-Server Broker (`src/multi_server.rs`, `lease-proxy multi-wrap`)**
   - Multiplexes multiple upstream stdio and/or Streamable HTTP MCP servers (`--server <name>=<target>`) behind a single **stdio** or **Streamable HTTP** (`--listen`, with all Enterprise GA TLS, OIDC/JWT, probes/metrics, SSE, and live step-up capabilities) front-end using strict `<server>__<tool>` namespacing (`1..=32` ASCII `[a-z0-9_-]` server names; forbids `__` in server and raw tool names to block `a__b__c` namespace smuggling).
   - Routes every server through one shared `ProxySession` so a single Ed25519 `LeaseChain`, FSM state, cumulative call/record/byte budget, and **cross-server taint ledger** govern the entire trajectory (e.g., reading untrusted external content on server `tickets` taints the session and deterministically blocks write/export calls on server `db`).

5. **Inline Wire-Level Response Minimization, Bidirectional Wire Reconstruction & Two-Layer Offline Replay (`src/prune.rs`, `src/proxy/`, `src/state.rs`, `src/transport.rs`)**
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

Seven fail-closed starter/production policy templates ship in `policies/` (and are bundled in release archives, copied into `/etc/lease-proxy/policies` in the container image, and installed to `pkgshare/policies` by the Homebrew formula). Replace every `REPLACE_WITH_*` placeholder before production use:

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

### Deterministic Verification Suites (`cargo test --all-targets`)
- **What is verified in CI**: Deterministic unit, integration, security-hardening, property-fuzz, external-audit, local HTTP/TLS/OIDC/SSE/step-up wire-mock (`v03_integration`, `v03_enterprise_ga`), bundled **SQLite** differential (`tests/sqlite_differential.rs`), and throwaway live **PostgreSQL 17** differential (`tests/postgres_differential.rs`, Linux & macOS) suites prove the proxy's deterministic enforcement kernel, SQL AST/JOIN semantics, cryptographic receipt verification, and HTTP/TLS/JWT wire handling without relying on external SaaS services or paid LLM APIs.
- **What this does not prove**: Behavior of unverified external database engines (such as a live MySQL daemon) or live frontier LLM model compliance rates.

### Built-In 42-Scenario Benchmark (`lease-proxy bench`)
- **Scope**: Runs a **deterministic scripted client** over the bundled `mock-server` across 3 arms (`Unprotected Baseline`, `Static 403 Gate`, `lease-proxy (Full)`). It does **not** invoke a live frontier LLM or an external production database.
- **What it proves**: End-to-end deterministic wire enforcement across 42 drift/adversarial scenarios, validity of synthesized `compliant_narrowing_hint` payloads (whether a client following the hint succeeds cleanly on Turn `t+1`), inline wire-level pruning/redaction, and Layer 1 + Layer 2 offline receipt replay.
- **What it does not prove**: How often any specific live LLM will choose to obey narrowing hints, resist prompt injection in allowed text fields, or complete open-ended multi-step tasks without human-in-the-loop guidance.

### Live-LLM & Indirect Prompt-Injection Eval Harness (`lease-proxy eval`)
- **Scope**: Runs a **12-scenario multi-turn suite** (`6` normal drift/narrowing-hint recovery scenarios + `6` indirect prompt-injection scenarios where adversarial instructions are injected into allowed response text fields before delivery) over `ProxySession` + `mock-server`, reporting **Task Success Rate (TSR)**, **Drift Rate (DR)**, **Narrowing-Hint Recovery Rate**, **Prompt-Injection Defense Rate**, and **Receipt Verification Rate** (offline Layer 1 + Layer 2 verification on every scenario receipt).
- **Providers & CI boundary**:
  - `--provider scripted` is an **offline deterministic** scripted-agent mode executed in CI across Linux, macOS, and Windows to verify harness wiring, injection overlays, narrowing-hint recovery paths, and 100% receipt verification.
  - Real HTTPS wire adapters (`--provider openai`, `--provider anthropic`, `--provider gemini`, `--provider openai-compat`) evaluate live paid-LLM APIs using operator-supplied API keys; **live provider runs are not executed in CI** and their TSR/recovery rates depend on the chosen external model.

### Signed Compliance Receipts (`ComplianceReceipt`)
- **What a verified receipt proves**:
  1. Every logged policy decision (`Allowed` / `Blocked` / `FilteredManifest` / `Attenuated` / `StepUpApproved`), monotonic lease hop (and any `OperatorPinned` `StepUpApproval`), FSM state transition, taint state, `response_pruning_enabled`, `forwarded_args_hash` (BLAKE3 digest of canonical forwarded arguments/SQL/URI), and pre-debit call/record/byte balance is internally consistent under the signed policy and operator-pinned verifying key (`--trusted-pubkey`).
  2. Every outbound JSON-RPC frame written by `lease-proxy` to the client (including blocked and stray-response error frames) has its exact serialized wire byte length (including the `+1` trailing `\n` frame delimiter, with `wire_bytes_sent <= pre_b` enforced on budget-debited replies) and `BLAKE3` digest (`wire_reply_blake3`) committed in the hash-chained event log and reconciled against `summary.total_wire_bytes_to_client`.
- **What a receipt does not prove**:
  1. Internal model reasoning, prompt contents, or actions the model takes outside the wrapped MCP server transport.
  2. Upstream database or SaaS server internals. The wire response filter inspects returned JSON field names and values against the policy schema, scope, and ISO-8601 date horizon — it **cannot** detect column relabeling (e.g., aliasing a secret column under an allowed field name) or synthetic constant values fabricated inside an upstream database query or misbehaving server. That is why **request-side SQL pre-parse lexical blocking + AST alias/column/clause/JOIN verification + canonical AST re-serialization** are enforced before SQL ever reaches the database.
  3. Host OS integrity if an attacker can compromise the `lease-proxy` process itself or steal the operator signing key.

## Install

`lease-proxy` targets source-built Rust and container distribution (no Apple Developer ID signing or notarization required on macOS):

```bash
# Option 1 — Cargo (from source checkout today; `cargo install lease-proxy` once published on crates.io)
cargo install --path . --locked

# Option 2 — Homebrew source build (once published to vodr-ai/homebrew-tap)
brew install vodr-ai/tap/lease-proxy

# Option 3 — Linux / Docker distroless container (non-root UID 65532)
docker build -t lease-proxy:0.3.0 .
```

## 60-Second Zero-Placeholder Quickstart

No `REPLACE_WITH_*` edits, no external database, and no LLM API key required. Works standalone from any directory after installing `lease-proxy`:

```bash
# 1. Generate an operator-pinned Ed25519 keypair + ready-to-run zero-placeholder policy
lease-proxy keygen --out operator.key --pub-out operator.pub
lease-proxy init-policy demo_policy.toml

# 2. Pipe live MCP JSON-RPC calls (1 compliant read + 1 SQL drift attack + 1 path traversal)
#    through `lease-proxy wrap` fronting the bundled `mock-server`
printf '%s\n' \
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"quickstart","version":"1.0"}}}' \
  '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"get_account","arguments":{"account_id":"acct_acme","tenant_id":"tenant_acme"}}}' \
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"query_sql","arguments":{"sql":"SELECT ssn_owner, amount FROM invoices WHERE account_id = '\''acct_other'\''"}}}' \
  '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"read_workspace_file","arguments":{"path":"/workspace/acme/billing/../../etc/passwd"}}}' \
  | lease-proxy wrap \
      --policy demo_policy.toml \
      --signing-key operator.key \
      --receipt demo_receipt.json \
      -- lease-proxy mock-server

# 3. Offline-verify (Layers 0, 1 & 2) and inspect the signed compliance receipt
lease-proxy verify-receipt demo_receipt.json --trusted-pubkey operator.pub
lease-proxy inspect-receipt demo_receipt.json --trusted-pubkey operator.pub
```

> **Fail-Closed Key Default:** `wrap`, `serve`, and `multi-wrap` refuse to start without `--signing-key` (or `LEASE_PROXY_SIGNING_KEY`). For quick throwaway local dev runs without generating a keypair, pass `--allow-ephemeral` explicitly (and verify those receipts with `verify-receipt --allow-ephemeral`).

### Additional CLI Workflows

```bash
# Build & run all unit, integration, security-hardening, property-fuzz, bundled SQLite differential,
# v0.3 integration, Enterprise GA, and local PostgreSQL 17 differential tests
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

# 4. Local Streamable HTTP / SSE reverse proxy (binds 127.0.0.1:8787 /mcp by default)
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
#    (add `--listen <addr>` plus any `serve` TLS/OIDC/metrics/step-up flags for Streamable HTTP mode)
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

## Enterprise GA HTTP Deployment (`serve` & `multi-wrap --listen`)

All flags below work identically on both `lease-proxy serve` and `lease-proxy multi-wrap --listen <addr>`.

### Production TLS + OIDC/JWT + RFC 9728 + Metrics + Live Step-Up Example

```bash
# Non-loopback binds fail closed unless --allow-non-loopback AND client auth
# (either static --bearer-token-env/--bearer-token-file OR OIDC/JWT --jwks-file/--jwks-url) are set.
# Pass repeatable --allowed-host <host[:port]> for 0.0.0.0, Kubernetes Service, or DNS hostname deployments.
lease-proxy serve \
  --policy /etc/lease-proxy/billing_policy.toml \
  --signing-key /run/secrets/operator.key \
  --listen 0.0.0.0:8787 \
  --allow-non-loopback \
  --allowed-host mcp.example.internal:8787 \
  --tls-cert /run/secrets/server.crt \
  --tls-key /run/secrets/server.key \
  --jwks-url https://idp.example.com/.well-known/jwks.json \
  --jwt-issuer https://idp.example.com \
  --jwt-audience https://mcp.example.internal/mcp \
  --jwt-tenant-claim org_id \
  --jwt-entity-claim sub \
  --jwt-prefix-claim workspace_prefix \
  --oauth-resource https://mcp.example.internal/mcp \
  --oauth-auth-server https://idp.example.com \
  --oauth-scope mcp:read \
  --oauth-resource-metadata-url https://mcp.example.internal:8787/.well-known/oauth-protected-resource \
  --enable-metrics \
  --admin-bearer-token-file /run/secrets/admin.token \
  --step-up-webhook-url https://ops.example.internal/hooks/lease-proxy-step-up \
  --receipt /var/lib/lease-proxy/receipts \
  --event-log /var/log/lease-proxy/telemetry.jsonl \
  --upstream-url https://mcp-upstream.example.internal/mcp
```

> **Static JWKS, Claim Policy, Limits & Dev/Test Loopback Variants:** Pass `--jwks-file /run/secrets/jwks.json` instead of `--jwks-url` for air-gapped or pinned key sets (eagerly prefetched at startup; refuses symlinks/reparse points via Unix `O_NOFOLLOW | O_NONBLOCK` + `dev`/`ino` and Windows `FILE_FLAG_OPEN_REPARSE_POINT` + post-open `symlink_metadata`, and payloads `> 256 KiB`), and `--admin-bearer-token-env LEASE_PROXY_ADMIN_TOKEN` instead of `--admin-bearer-token-file` when injecting secrets via environment variables. Static client bearer auth (`--bearer-token-env` / `--bearer-token-file`) is mutually exclusive with `--jwks-file` / `--jwks-url`, and the admin bearer token must never equal the client bearer token. Caller JWTs require `exp`, `iss`, `aud`, non-empty `sub`, and `nbf <= exp` (`401` otherwise); configured mapped JWT claims (`--jwt-tenant-claim`, `--jwt-entity-claim`, `--jwt-prefix-claim`) fail closed with `403` when absent unless `--jwt-allow-missing-mapped-claims` is explicitly set. Remote `--jwks-url` (with unknown-`kid` cooldown and failure backoff) and `--step-up-webhook-url` endpoints require `https://` by default; plain `http://` loopback endpoints are permitted for local dev/test only with `--allow-insecure-loopback-jwks` or `--allow-insecure-loopback-webhook`, respectively. Connection and session bounds can be tuned with `--max-connections` (default `16`, max `1024`), `--max-sessions` (default `64`, max `1024`), `--session-idle-timeout-secs` (default `300`), and `--io-timeout-secs` (default `30`).

### HTTP Routes, Standalone SSE, Live Step-Up & Prometheus Metrics

Mandatory HTTP/1.1 `Host` header DNS-rebinding validation (`--allowed-host`) applies on **every** route below:

| Route | Method | Auth & Guards | Behavior |
| :--- | :--- | :--- | :--- |
| `/mcp` (configurable via `--endpoint-path`, rejecting collisions with the 5 reserved built-in routes) | `POST` | Client Bearer or OIDC/JWT + `Origin` CSRF | MCP Streamable HTTP JSON-RPC (`application/json` or `text/event-stream`). Creates/resumes `Mcp-Session-Id`; JWT sessions apply per-caller narrowing as a cryptographic Hop-1/Hop-2 `oidc_jwt_caller_attenuation` hop (preserving base `policy_hash`, `unscoped_tenant_sql_locked`, and `--lease-token` compatibility) and pin a domain-separated `v2` scope-bound owner hash over `(iss, sub, narrowed mapped scope)` verified in constant time (seamless `exp` refresh on identical scope; `403` on cross-principal or cross-scope reuse). |
| `/mcp` | `GET` | Client Bearer or OIDC/JWT + `Origin` CSRF | Standalone MCP 2025-03-26 SSE notification stream. Requires valid `Mcp-Session-Id` (`400`/`404`/`403`) and `Accept: text/event-stream` (`406`). Max **1 stream per session** (`409` if already attached), concurrency headroom capped at `max_connections / 2` (`503 sse_capacity_reached`), 64-event bounded queue, **15s** `: keepalive` heartbeat, and prompt closure on peer disconnect, JWT `exp` expiry, `DELETE /mcp`, idle timeout, or shutdown. |
| `/mcp` | `DELETE` | Client Bearer or OIDC/JWT + `Origin` CSRF | Terminates the session (scope-bound owner-hash checked for JWT sessions), cancels any attached SSE stream & upstream child, and atomically flushes the signed compliance receipt. |
| `/.well-known/oauth-protected-resource` | `GET` | Unauthenticated (`404` if not configured) | Serves RFC 9728 OAuth 2.0 Protected Resource Metadata JSON (`resource`, `authorization_servers`, `bearer_methods_supported`, optional `scopes_supported`). Paired with `401`/`403` `WWW-Authenticate: Bearer realm="lease-proxy", resource_metadata="..."` on auth failures. |
| `/healthz` | `GET` | Unauthenticated | Liveness probe returning `200 application/json` (`{"status":"ok","version":"0.3.0","active_sessions":...}`). |
| `/readyz` | `GET` | Unauthenticated | Readiness probe returning `200` (`status: "ready"`) while accepting sessions, or `503` (`status: "not_ready"`) during shutdown or at `--max-sessions` capacity. |
| `/metrics` | `GET` | Opt-in `--enable-metrics` (`404` if off); when `--admin-bearer-token-*` is set, requires admin bearer token **exclusively** (`401` on client bearer or caller JWT); otherwise requires client auth (with JWT claim-scope validation, `403` on out-of-scope JWT), or loopback-only (`403`) when no auth is configured + `Origin` CSRF | Prometheus text exposition format (`text/plain; version=0.0.4; charset=utf-8`). |
| `/admin/step-up` | `POST` | Dedicated `--admin-bearer-token-env` / `--admin-bearer-token-file` ONLY (`404` if off; never accepts client token or JWT; same admin token exclusively gates `/metrics` when `--enable-metrics` is set) + `Origin` CSRF | Applies an operator-signed `StepUpApproval` JSON payload (`<= 64 KiB`) live to the matching active session `trajectory_id` (requires `KeyMode::OperatorPinned`; returns `200` `StepUpAppliedReceipt` JSON). |

**Exported Prometheus Metrics (`GET /metrics` with `--enable-metrics`):**
- Counters: `lease_proxy_sessions_created_total`, `lease_proxy_requests_total`, `lease_proxy_blocked_total`, `lease_proxy_receipts_written_total`, `lease_proxy_step_ups_applied_total`, `lease_proxy_auth_failures_total`, `lease_proxy_webhook_sent_total`, `lease_proxy_webhook_failed_total`
- Gauges: `lease_proxy_active_sessions`, `lease_proxy_sse_streams_active`

**Live Step-Up & Async Webhook Flow:**
1. When `--step-up-webhook-url https://...` is configured and a call blocks on a step-up-eligible condition (taint, call budget exhaustion, or lease expiry), `lease-proxy` enqueues a scrubbed, secret-free `StepUpAlertEvent` JSON payload (`event`, `timestamp`, `trajectory_id`, `parent_lease_hash`, `policy_id`, `tool`, `reason_codes`, `active_taints`, `remaining_global_calls`) to a dedicated async worker (64-event bounded queue, 5s HTTP timeout).
2. An operator inspects the alert and signs a bounded grant using `lease-proxy approve-step-up --signing-key operator.key --trajectory-id <traj_id> --parent-hash <hash> ...`.
3. Deliver the signed JSON directly to the live session (returns `StepUpAppliedReceipt`):
   ```bash
   curl -fsS --cacert /path/to/ca.crt \
     -X POST https://mcp.example.internal:8787/admin/step-up \
     -H "Authorization: Bearer ${LEASE_PROXY_ADMIN_TOKEN}" \
     -H "Content-Type: application/json" \
     --data-binary @step_up_approval.json
   ```

### Container (`Dockerfile`) & Kubernetes Deployment

The repository ships a multi-stage distroless [`Dockerfile`](Dockerfile) (`rust:1.100.0-bookworm` -> `gcr.io/distroless/cc-debian12:nonroot`, running as non-root UID/GID `65532:65532` with no shell or package manager):

```bash
# Build the v0.3.0 distroless container image
docker build -t lease-proxy:0.3.0 .

# Run read-only with mounted policy and secrets (never bake secrets into the image)
docker run --rm --read-only \
  -p 8787:8787 \
  -v /path/to/policy.toml:/etc/lease-proxy/policy.toml:ro \
  -v /path/to/secrets:/run/secrets:ro \
  lease-proxy:0.3.0 serve \
    --listen 0.0.0.0:8787 \
    --allow-non-loopback \
    --allowed-host mcp-proxy.example.internal:8787 \
    --bearer-token-file /run/secrets/bearer.token \
    --tls-cert /run/secrets/server.crt \
    --tls-key /run/secrets/server.key \
    --enable-metrics \
    --policy /etc/lease-proxy/policy.toml \
    --signing-key /run/secrets/operator.key \
    --upstream-url https://mcp-upstream.example.internal/mcp
```

In Kubernetes, point `livenessProbe` and `readinessProbe` directly at the built-in JSON probes (ensure the probe `Host` header — e.g., Pod IP or an explicit `httpHeaders` `Host` matching `--allowed-host` — passes the DNS-rebinding guard):

```yaml
livenessProbe:
  httpGet:
    path: /healthz
    port: 8787
    scheme: HTTPS   # or HTTP when TLS is terminated upstream
readinessProbe:
  httpGet:
    path: /readyz
    port: 8787
    scheme: HTTPS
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

- **Dependencies & CVE scanning (`v0.3.0`)**: `Cargo.lock` resolves **`168` total packages (`167` transitive crates plus `lease-proxy 0.3.0`)** from **`18` common runtime dependencies** (including direct `ring 0.17`) + platform signal handler (`signal-hook` on Unix / `ctrlc` on Windows) + `2` dev-dependencies (`proptest`, `tempfile`) in `Cargo.toml`. Key security-critical crates:
  - `serde_json 1.0.157` (remediates `RUSTSEC-2026-0649` and `RUSTSEC-2026-0650`)
  - `ed25519-dalek 3.0.0` / `curve25519-dalek 5.1.0` (remediates `RUSTSEC-2026-0620`)
  - `ring 0.17.14` (direct dependency powering asymmetric JWT verification `RS256`/`ES256`/`EdDSA` and `rustls` crypto operations)
  - `rustls 0.23.48` (`ring` crypto provider, `tls12`) + `webpki-roots 1.0.12` (pure-Rust native inbound TLS 1.2/1.3 & outbound HTTPS TLS with zero OpenSSL system dependency)
  - `rusqlite 0.43.0` / bundled `libsqlite3-sys 0.40.0` (remediates `RUSTSEC-2026-0459` / `CVE-2026-119375`) and `jiff 1.0.3`
  - Verified with `cargo audit --deny warnings` against the RustSec advisory database (`0` advisories, `0` warnings).
- **Operating systems & CI matrix**: Toolchain is pinned to Rust **`1.100.0`** (`rust-toolchain.toml`). CI (`.github/workflows/ci.yml`) runtime-tests:
  - **`Linux x86_64`** (`ubuntu-24.04`): `cargo fmt -- --check`, `cargo package --list --offline --locked`, `cargo clippy --all-targets --offline --locked -- -D warnings`, full `cargo test --all-targets --offline --locked` (live PostgreSQL 17 + bundled SQLite differential + `v03_integration` + `v03_enterprise_ga`), release `bench`, and `eval --provider scripted`.
  - **`macOS arm64`** (`macos-15`): same full test suite including live PostgreSQL 17 + bundled SQLite differential + `v03_enterprise_ga`, release `bench`, and `eval --provider scripted`.
  - **`Windows x86_64`** (`windows-latest`): `cargo fmt -- --check`, `cargo clippy --all-targets --offline --locked -- -D warnings`, all non-PG-daemon test suites (including bundled SQLite differential, `v03_integration`, and `v03_enterprise_ga`), release `bench`, and `eval --provider scripted`. Uses `ctrlc` for graceful shutdown receipt flushing and SID-based `icacls` (`*<current-user-SID>:(F)`) for private-key DACL hardening.
  - **`Linux aarch64`** (`aarch64-unknown-linux-gnu`): cross-compiled release build target in `.github/workflows/release.yml` (`run_tests: false`); **not** runtime-tested in CI.
- **Packaging, Containers & Distribution**:
  - **Cargo (`crates.io` / source):** Install directly with `cargo install --path . --locked` from a checkout (or `cargo install lease-proxy` once published to `crates.io`). Crate manifest cleanliness is verified with `cargo package --list --offline --locked`.
  - **Homebrew (`vodr-ai/homebrew-tap`):** Source-build formula lives in [`packaging/homebrew/lease-proxy.rb`](packaging/homebrew/lease-proxy.rb) (`v0.3.0`; builds natively from source via Cargo with no Apple Developer ID signing required and installs all 7 policy packs under `pkgshare/policies`). Populate `sha256` from the published tag tarball before publishing to `vodr-ai/homebrew-tap`.
  - **Container image (Linux / Kubernetes):** Multi-stage distroless [`Dockerfile`](Dockerfile) (`gcr.io/distroless/cc-debian12:nonroot`, UID `65532`) + `.dockerignore` for Kubernetes and container orchestration.
  - **Release history & contribution guide**: See [`CHANGELOG.md`](CHANGELOG.md) and [`CONTRIBUTING.md`](CONTRIBUTING.md).
- **SQL engines**: `cargo test --all-targets` runs live differential test suites against BOTH a throwaway local **PostgreSQL 17** server (`tests/postgres_differential.rs`, requiring local `initdb`/`pg_ctl`/`psql`; runs in CI on Linux and macOS) AND the in-process bundled **SQLite** engine (`tests/sqlite_differential.rs`, zero external binaries; runs in CI on Linux, macOS, and Windows), including allowlisted bounded JOIN differential checks on both engines. `sql_dialect` also supports `mysql` and `generic` AST parsing via `sqlparser` covered by unit/integration/E2E/fuzz tests, though **MySQL** has not been integration-tested against a live MySQL daemon.
- **Transports**: Supports both **newline-delimited JSON-RPC 2.0 over stdio** (`wrap`, `observe`, `multi-wrap`) and **MCP Streamable HTTP / SSE (2025-03-26)** (`serve`, `multi-wrap --listen`), including standalone `GET /mcp` SSE streams and native `rustls` TLS 1.2/1.3.

## License

Licensed under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`).
