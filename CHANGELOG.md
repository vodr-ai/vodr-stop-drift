# Changelog

All notable changes to `lease-proxy` (Vodr Stop Drift) are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-12-06

### Added

#### Enterprise GA HTTP, Auth, TLS & Operations
- **OIDC/JWT caller-to-lease narrowing & RFC 9728 metadata**: verify caller JWTs against configured JWKS/OIDC issuers to derive strict Step-0 lease narrowing bounds per authenticated principal, and expose `/.well-known/oauth-protected-resource` (RFC 9728) metadata for MCP OAuth discovery.
- **Native inbound TLS (`rustls`)**: terminate inbound HTTPS directly in `lease-proxy serve` via `--tls-cert` and `--tls-key` using pure-Rust `rustls` (`ring` provider, zero OpenSSL system dependency).
- **Operational endpoints (`/healthz`, `/readyz`, `/metrics`)**: built-in liveness, readiness, and Prometheus-compatible metrics endpoints designed for Kubernetes and container deployments.
- **Standalone `GET /mcp` SSE streams**: full MCP Streamable HTTP (2025-03-26) server-push SSE support alongside request/response POST streams.
- **Live HTTP step-up API & async webhook alerting**: accept operator-signed `StepUpApproval` payloads at `POST /admin/step-up` and emit asynchronous PII-scrubbed security/violation alerts to configured webhook endpoints.

#### Core v0.3 Architecture & Capabilities
- **MCP Streamable HTTP / SSE Reverse Proxy (`lease-proxy serve`)**: front remote HTTP/HTTPS MCP servers (`--upstream-url`) or local stdio child MCP servers behind `/mcp`, defaulting to `127.0.0.1:8787` with fail-closed non-loopback guards (`--allow-non-loopback` + constant-time BLAKE3-hashed bearer auth), strict HTTP/1.1 anti-smuggling parsing, mandatory `Host` DNS-rebinding checks (`--allowed-host`), optional `Origin` CSRF validation, and pure-Rust `rustls 0.23` + `webpki-roots` outbound HTTPS TLS.
- **Multi-Server Broker (`lease-proxy multi-wrap`)**: multiplex multiple stdio and/or Streamable HTTP MCP upstreams (`--server <name>=<target>`) under strict `<server>__<tool>` namespacing (blocking `__` namespace smuggling) governed by one shared Ed25519 `LeaseChain`, FSM, cumulative budget, and cross-server taint ledger.
- **Dynamic Narrowing Lease Tokens (`vlp1.`)**: mint and enforce Ed25519-signed `LeaseToken`s (`lease-proxy mint-lease`, domain-separated `lease-proxy:lease-token:v1:`, max 256 KiB) bound to `policy_hash`, `verifying_key_hex`, and `expires_at` that strictly narrow base policy ceilings across all four axes.
- **Operator-Signed Step-Up Approvals (`StepUpApproval`)**: issue time- and trajectory-bound approvals (`lease-proxy approve-step-up`, domain-separated `lease-proxy:step-up:v1:`) restricted to bounded `add_global_calls` (`<= 1000`), `extend_ttl_secs` (`<= 31_536_000` s), and explicit `clear_taint_labels` (never widening tables, fields, entities, or tools); offline verification enforces `KeyMode::OperatorPinned` (`--trusted-pubkey`) and supports `--deny-step-ups`.
- **Allowlisted Bounded SQL JOINs (`allowed_joins`)**: fail-closed by default (empty); when explicitly declared via `[[data.allowed_joins]]` or `[[tools.tool_rules.<tool>.allowed_joins]]`, permits only declared `INNER JOIN ... ON` and direction-locked `LEFT JOIN ... ON` edges (`MAX_SQL_JOINS = 4`) with strict table-qualified column equi-join clauses, alias collision rejection, graph-wide entity/tenant scope propagation, monotonic hop narrowing, and live PostgreSQL 17 + bundled SQLite differential tests.
- **12-Scenario Live-LLM & Indirect Prompt-Injection Eval Harness (`lease-proxy eval`)**: 6 drift/narrowing-hint recovery scenarios + 6 indirect prompt-injection scenarios over `ProxySession` + `mock-server`, supporting offline deterministic `--provider scripted` (run in CI) and live HTTPS adapters (`openai`, `anthropic`, `gemini`, `openai-compat`) with 100% offline Layer 1 + Layer 2 receipt verification.
- **Operator Ergonomics & Scrubbed Telemetry**:
  - `lease-proxy observe` (`observe_only_non_enforcing` shadow passthrough for drafting starter policies).
  - `lease-proxy diff-policy` (offline dry-run evaluation of candidate policies against traces or compliance receipts).
  - Schema-smart `lease-proxy init-policy --from-server` (JSON Schema `inputSchema` introspection with automatic write/export exclusion and fail-closed `REPLACE_WITH_*` placeholders).
  - `lease-proxy inspect-receipt` (`text`, CommonMark-escaped `markdown`, and `json` renderers with ANSI/control/BiDi stripping).
  - Scrubbed JSONL telemetry (`--event-log`, max 4096 bytes/line, stripped of ANSI/BiDi and all 7 PII classes; never logs raw arguments, SQL, narrowing hints, or upstream payloads).
- **Six New Bundled Policy Packs (`policies/`)**: `postgres_readonly.toml`, `sqlite_readonly.toml`, `filesystem_jailed.toml`, `github_triage.toml`, `stripe_support.toml`, and `multi_server_example.toml`.
- **Windows, Container & Packaging Support**:
  - Windows `x86_64` support with `ctrlc` graceful shutdown receipt flushing, SID-based `icacls` DACL hardening for `keygen`, Windows CI verification, and `.zip` release archives.
  - Multi-stage distroless `Dockerfile` (`rust:1.100.0-bookworm` -> `gcr.io/distroless/cc-debian12:nonroot`, UID `65532`) and `.dockerignore`.
  - Homebrew source-build formula template (`packaging/homebrew/lease-proxy.rb`).
  - Contribution guidelines (`CONTRIBUTING.md`) and GitHub issue/PR templates.

### Changed
- **Modularized Core Codebase**: split monolithic transport, lease, proxy, and SQL AST modules into focused submodule directories (`src/http_transport/`, `src/lease/`, `src/proxy/`, `src/sql_ast/`) to simplify security auditing and maintenance.
- **String-Array Support in `arg_value_rules`**: `arg_value_rules` (`src/enforce.rs`) now validates JSON string arrays (e.g., `recipients`, `participants`, `paths`) element-wise across top-level and nested arguments, failing closed on non-string elements and preserving JSON array shapes in `compliant_narrowing_hint` suggestions.
- **Fail-Closed Operator Key Default**: `lease-proxy wrap`, `serve`, and `multi-wrap` now refuse to start when `--signing-key` / `LEASE_PROXY_SIGNING_KEY` is omitted unless `--allow-ephemeral` is explicitly passed (stopping silent ephemeral-key fallback).
- **CI & Release Hardening**: upgraded GitHub Actions pins in `.github/workflows/ci.yml` and `.github/workflows/release.yml` to Node-24-native verified commit SHAs (`actions/checkout` v6.1.0, `actions/upload-artifact` v6.0.0, `actions/download-artifact` v6.0.0) and added `cargo package --list --offline --locked` manifest verification.

### Security
- Upgraded `serde_json` to `1.0.157`, resolving `RUSTSEC-2026-0649` and `RUSTSEC-2026-0650`.
- Upgraded `ed25519-dalek` to `3.0.0` (`curve25519-dalek 5.1.0`), resolving `RUSTSEC-2026-0620`.

## [0.2.0] - 2026-11-28

### Added
- **Deterministic 4-Axis MCP Lease Proxy (`lease-proxy wrap`)**: local-first stdio MCP capability attenuation proxy enforcing **Data**, **Tool**, **Scope**, and **Time** boundaries with monotonic Ed25519 + BLAKE3 lease chains, FSM tool transitions, taint propagation, and 0-overrun pre-debit call/record/byte budgets.
- **Layer 0 / 1 / 2 Offline Receipt Verification (`lease-proxy verify-receipt`)**: enforces operator-pinned verifying keys (`--trusted-pubkey` / explicit `--allow-ephemeral`), Ed25519 + BLAKE3 hash chains, monotonic lease partial order, full semantic policy replay, `forwarded_args_hash`, and exact wire-byte accounting (`+1` trailing `\n`).
- **Pre-Parse SQL Lexical Blocking & Allowlist-First AST Verification**: 8 KiB SQL length cap, comment/dollar-quote/`E'...'`/Unicode-escape/BiDi blocking, 64 MiB bounded-stack `sqlparser` execution with `catch_unwind` (`panic = "unwind"`), dialect-aware AST verification (`postgres`, `mysql`, `sqlite`, `generic`), canonical AST re-serialization, and multi-pass URI/path normalization.
- **Inline Wire-Level Response Pruner (`src/prune.rs`)**: field projection, case-/separator-insensitive denied-field stripping, entity/tenant/time-horizon filtering, 7-class PII redaction (SSN, email, phone, bank/IBAN/routing, Luhn-gated credit cards, Base64 `Bearer`/auth tokens, tax ID), unconditional binary `blob` stripping, non-object row blocking, and `max_frame_bytes` bounds.
- **SQLite WAL Trajectory Ledger (`src/state.rs`)**: atomic `BEGIN IMMEDIATE` WAL initialization, capped SQLite lock-wait budget (`busy_timeout` + transient `SQLITE_BUSY` retry), and atomic lease-expiry reply commits.
- **Verification & Benchmark Suites**: bundled `policies/billing_minimal.toml`, 42-scenario deterministic benchmark (`lease-proxy bench`), `jiff 1.0` time handling, bundled `rusqlite 0.43` (remediating `RUSTSEC-2026-0459`), `SECURITY.md`, and live PostgreSQL 17 + bundled SQLite differential test suites.

[0.3.0]: https://github.com/vodr-ai/vodr-stop-drift/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/vodr-ai/vodr-stop-drift/releases/tag/v0.2.0
