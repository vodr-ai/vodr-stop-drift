# Security Policy

## Supported Versions

| Version | Supported Platforms | Security Updates |
| :--- | :--- | :--- |
| `0.2.x` | macOS (`arm64`), Linux (`x86_64`, `aarch64` cross-built), Windows (`x86_64`) | Supported |
| `< 0.2.0` | — | Unsupported |

> **Notes:** On macOS, release binaries remain unsigned until Apple Developer ID signing secrets are provisioned; building from source is recommended on macOS. On Windows, bundled SQLite differential tests and all non-PG-daemon test suites run in CI; live PostgreSQL 17 differential tests run on Linux and macOS.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public issues, discussions, or pull requests.

Report vulnerabilities privately via email:

- **Primary security contact:** `security@vodr.ai`

### What to Include

To help us reproduce and remediate issues quickly, please include:

- A concise description of the vulnerability and which boundary it bypasses (SQL AST/canonicalizer/JOIN gate, argument enforcer, URI normalizer, wire pruner, Streamable HTTP/SSE parser or Host/Origin/auth guards, dynamic `LeaseToken` or `StepUpApproval` verification, multi-server namespace/taint isolation, MCP wire/sampling framing, or Layer 0/1/2 offline receipt verification).
- Minimal policy TOML and reproduction input (SQL query, HTTP or JSON-RPC frame, token/approval payload, or receipt JSON).
- Target OS, Rust toolchain version, and commit SHA or release tag.

### Response Process

- Reports sent to `security@vodr.ai` are reviewed on a best-effort basis; we aim to acknowledge receipt promptly and follow up with triage findings once reproduced.
- We coordinate disclosure with reporters and credit researchers who wish to be acknowledged once a fix is released.

## Scope & Threat Model

See [README.md](README.md#what-the-benchmark-eval-harness--receipts-prove-and-do-not-prove) for the explicit security boundaries enforced by `lease-proxy` (and what falls outside the proxy's trust boundary, such as host OS compromise or theft of an operator's Ed25519 signing key).

### Key Hardening Invariants

- **Streamable HTTP / SSE Reverse Proxy (`serve`)**: binds strictly to loopback (`127.0.0.1`) by default and refuses non-loopback binds fail-closed unless both `--allow-non-loopback` and a non-empty bearer token are configured (verified with fixed-width BLAKE3 digest + constant-time byte comparison). Enforces strict HTTP/1.1 anti-smuggling parsing (rejecting bare LF, `obs-fold` header continuations, duplicate `Content-Length` or `Transfer-Encoding`, simultaneous `Content-Length` and `Transfer-Encoding`, unsupported transfer encodings, header/chunk caps, and oversized `Content-Length` before allocation), mandatory `Host` DNS-rebinding validation against the bound address plus any explicitly configured `--allowed-host` hostnames (for `0.0.0.0` / hostname deployments), fail-closed `Origin` CSRF validation against configured `allowed_origins`, embedded-credential URL (`@`) rejection, and pure-Rust `rustls 0.23` (`ring`) + `webpki-roots` TLS verification for `https://` upstreams.
- **Dynamic Lease Tokens (`vlp1.` `LeaseToken`)**: Ed25519 + BLAKE3 domain-separated (`lease-proxy:lease-token:v1:`) signed tokens (max 256 KiB) bound to `policy_hash`, `verifying_key_hex`, and `expires_at`. Verification enforces strict monotonic narrowing (`⊆`, `<=`, `>=`) relative to the base policy across every axis; any widening attempt fails closed.
- **Operator-Signed Step-Up Approvals (`StepUpApproval`)**: Ed25519 + BLAKE3 domain-separated (`lease-proxy:step-up:v1:`) grants cryptographically bound to exact `trajectory_id`, `parent_lease_hash`, and validity window. Grants are strictly restricted to bounded call-budget additions (`<= 1000`), TTL extensions (`<= 31_536_000` s), and explicit `clear_taint_labels` (never widening tables, fields, entities, or tools). Offline Layer 0/1/2 verification strictly requires `KeyMode::OperatorPinned` with a `--trusted-pubkey` anchor, and passing `--deny-step-ups` rejects any receipt containing step-up approvals.
- **Cross-Server Taint Isolation (`multi-wrap`)**: validates server names (`1..=32` ASCII `[a-z0-9_-]`, no `__`) and `<server>__<tool>` identifiers (rejecting embedded `__` in raw tool names to defeat `a__b__c` namespace smuggling), routing all upstream servers through one shared `ProxySession` so taints acquired from one server deterministically block write/export tools on every other server alongside shared FSM, call, record, and wire-byte budgets.
- **Bounded SQL JOIN Fail-Closed Defaults (`allowed_joins`)**: `allowed_joins` defaults to empty, preserving unconditional rejection of all SQL `JOIN` clauses. Only explicitly declared `INNER JOIN ... ON` and direction-locked `LEFT JOIN ... ON` edges (up to 4 JOINs per query) with strict table-qualified column equi-join `ON` clauses are permitted, with alias collision blocking, composite-dump attribute blocking, graph-wide entity/tenant scope propagation across every joined table, and monotonic narrowing across lease hops.
- **Keygen File-Permission Hardening (`keygen`)**: writes private keys atomically with `create_new(true)`, refuses symlinks and distinct-path collisions (`private_path != pub_path`), enforces `0o600` permissions on Unix, and resolves the current user's exact Windows SID to apply `icacls <path> /inheritance:r /grant:r *<current-user-SID>:(F)` on Windows after rejecting symlinks/reparse points (deleting the key file fail-closed if ACL hardening fails).
- **Shadow Observation Trace Handling (`observe --trace-out`)**: `lease-proxy observe` is explicitly non-enforcing (`observe_only_non_enforcing`) and `--trace-out` persists raw, unredacted tool arguments and upstream responses for policy drafting (bounded by `MAX_OBSERVED_TOOLS`, `MAX_OBSERVED_CALLS`, `MAX_OBSERVED_TRACE_BYTES`, and tightened to `0o600` on Unix with `O_NOFOLLOW` / reparse-point refusal). Treat trace files as sensitive PII/secret artifacts and delete them once a policy has been drafted.
