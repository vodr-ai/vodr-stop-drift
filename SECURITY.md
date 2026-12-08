# Security Policy

## Supported Versions

| Version | Supported Platforms | Security Updates |
| :--- | :--- | :--- |
| `0.3.x` | macOS (`arm64`), Linux (`x86_64`, `aarch64` cross-built), Windows (`x86_64`) | Supported |
| `< 0.3.0` | — | Unsupported |

> **Notes:** Primary distribution is source-built via Cargo (`crates.io` / `cargo install`), Homebrew (`vodr-ai/homebrew-tap` source formula — no Apple Developer ID signing required on macOS), and Linux/Docker distroless containers. On Windows, bundled SQLite differential tests and all non-PG-daemon test suites (including `v03_integration` and `v03_enterprise_ga`) run locally/in CI; live PostgreSQL 17 differential tests run on Linux and macOS.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public issues, discussions, or pull requests.

Report vulnerabilities privately via email:

- **Primary security contact:** `security@vodr.ai` (or GitHub Private Vulnerability Reporting on `vodr-ai/vodr-stop-drift`)

### What to Include

To help us reproduce and remediate issues quickly, please include:

- A concise description of the vulnerability and which boundary it bypasses (SQL AST/canonicalizer/JOIN gate, argument enforcer, URI normalizer, wire pruner, OIDC/JWT verifier or JWKS loader, RFC 9728 metadata/`WWW-Authenticate` framing, native inbound TLS PEM loader, Streamable HTTP/SSE parser or Host/Origin/auth/metrics guards, `POST /admin/step-up` privilege separation or webhook scrubbing, dynamic `LeaseToken` or `StepUpApproval` verification, multi-server namespace/taint isolation, MCP wire/sampling framing, or Layer 0/1/2 offline receipt verification).
- Minimal policy TOML and reproduction input (SQL query, HTTP/TLS or JSON-RPC frame, JWT/JWKS, token/approval payload, or receipt JSON).
- Target OS, Rust toolchain version, and commit SHA or release tag.

### Response Process

- Reports sent to `security@vodr.ai` are reviewed on a best-effort basis; we aim to acknowledge receipt promptly and follow up with triage findings once reproduced.
- We coordinate disclosure with reporters and credit researchers who wish to be acknowledged once a fix is released.

## Scope & Threat Model

See [README.md](README.md#what-the-benchmark-eval-harness--receipts-prove-and-do-not-prove) for the explicit security boundaries enforced by `lease-proxy` (and what falls outside the proxy's trust boundary, such as host OS compromise or theft of an operator's Ed25519 signing key).

### Key Hardening Invariants

- **Asymmetric OIDC / JWT Caller Authentication, JWKS Hardening & Per-Caller Narrowing (`src/auth.rs`, `src/http_transport/server.rs`)**:
  - Enforces a hard **`MAX_JWT_BYTES = 16 KiB`** (`16_384` B) wire limit prior to Base64url decoding and verifies signatures exclusively through `ring` against a strict asymmetric algorithm allowlist: **`RS256`** (`2048..=8192`-bit odd RSA modulus, odd public exponent `3..=(2^33 - 1)`), **`ES256`** (NIST P-256, fixed 64-byte `r||s`), and **`EdDSA`** (Ed25519, 64-byte signature).
  - Unconditionally rejects `alg: "none"`, symmetric `HS256`/`HS384`/`HS512` key-confusion attacks, symmetric `"oct"` JWKs, JWS `crit` header extensions, duplicate JSON object keys in headers/payloads/JWKS, and mismatched JWK `kty`/`alg`/`use`/`key_ops` metadata.
  - Requires exact RFC 7519 integer `exp`, exact `iss`, `aud` match (string or bounded array), **non-empty `sub`** (`<= 256` chars, rejecting control and Unicode BiDi characters), and **`nbf <= exp`** (`401` on missing/empty `sub` or contradictory `nbf > exp`), with bounded `nbf`/`iat` validation (default `30s` clock skew, hard cap `MAX_CLOCK_SKEW_SECS = 300s`, future `iat` grace `<= 300s`) and sanitized optional `jti` (`<= 256` chars).
  - Bounds JWKS documents to `MAX_JWKS_BYTES = 256 KiB`, `MAX_JWKS_KEYS = 64`, and `MAX_KEY_VERIFY_ATTEMPTS = 8`. Static JWKS files (`--jwks-file`) are eagerly prefetched at startup and refuse symlinks, Windows reparse points, and non-regular files using Unix `O_NOFOLLOW | O_NONBLOCK` + `dev`/`ino` TOCTOU checks and Windows `FILE_FLAG_OPEN_REPARSE_POINT` + post-open `symlink_metadata` checks. Remote JWKS (`--jwks-url`) enforces `https://` by default (plain `http://` loopback requires explicit `--allow-insecure-loopback-jwks`; redirects are never followed), caches keys (`10..=3600s`, default `300s`), applies failure backoff on upstream fetch errors, and rate-limits unknown-`kid` refreshes (`>= 10s` cooldown) to prevent unauthenticated IdP cache-busting DoS.
  - Enforces strictly monotonic per-caller claim-to-lease narrowing (`--jwt-tenant-claim`, `--jwt-entity-claim`, `--jwt-prefix-claim`; dot-path depth `<= 4`, `<= 32` values each `<= 256` B, failing closed with `403` when required claims are missing unless `--jwt-allow-missing-mapped-claims` is set, or when claims fall outside policy bounds) applied as a cryptographic Hop-1/Hop-2 `oidc_jwt_caller_attenuation` hop (preserving base `policy_hash`, `unscoped_tenant_sql_locked`, and `--lease-token` compatibility) and caps `time.lease_ttl_secs` to the caller's remaining JWT `exp` lifetime.
  - Pins each JWT-authenticated MCP session to a domain-separated `v2` scope-bound owner hash (`vodr-stop-drift:http-session-owner:v2`) over `(iss, sub, narrowed mapped scope)` and verifies session ownership on every subsequent `POST`, `GET`, and `DELETE` via per-process random-keyed BLAKE3 MAC + constant-time byte comparison (allowing seamless `exp` token refresh when mapped scope is identical while rejecting cross-principal or cross-scope reuse with `403 session_forbidden`).
  - Sanitizes RFC 6750 / RFC 9728 `WWW-Authenticate` challenges (stripping quotes, backslashes, CR/LF, and controls to block header injection) and serves validated RFC 9728 metadata at `GET /.well-known/oauth-protected-resource`.
- **Native Inbound TLS & Zero-Dep RFC 7468 PEM Loader (`src/http_transport/tls.rs`)**:
  - Terminates inbound HTTPS directly via pure-Rust `rustls 0.23.48` (`ring` crypto provider) with safe default TLS 1.2 + TLS 1.3 protocol versions and HTTP/1.1 ALPN over deadline- and shutdown-enforced TCP streams (`DeadlineTcpStream`), bounding slowloris TLS handshakes with zero OpenSSL system dependency.
  - Loads certificate chains (`CERTIFICATE`) and exactly one unencrypted private key (`PRIVATE KEY` PKCS#8, `RSA PRIVATE KEY` PKCS#1, or `EC PRIVATE KEY` SEC1; rejecting `ENCRYPTED PRIVATE KEY`, bare CR, NUL bytes, and malformed/unclosed markers) using a zero-dependency RFC 7468 PEM parser capped at `MAX_TLS_PEM_BYTES = 256 KiB` and `64` PEM blocks.
  - Opens PEM files with Unix `O_NOFOLLOW | O_NONBLOCK` + `dev`/`ino` TOCTOU verification and Windows `FILE_FLAG_OPEN_REPARSE_POINT` + post-open `symlink_metadata` verification, refuses symlinks, Windows reparse points, directories, FIFOs, and device files, checks Unix `0o077` private-key permission bits (warning operators to restrict to `0600`), and explicitly zeroizes temporary PEM/base64 buffers in memory (`write_volatile` + `SeqCst` compiler fence) before drop.
- **Streamable HTTP / SSE Reverse Proxy, Operational Endpoints & Standalone SSE (`src/http_transport/`)**:
  - Binds strictly to loopback (`127.0.0.1`) by default and refuses non-loopback binds fail-closed unless both `--allow-non-loopback` and client authentication (either static bearer token or OIDC/JWT auth, mutually exclusive) are configured; rejects `--endpoint-path` collisions with the 5 reserved built-in routes (`/healthz`, `/readyz`, `/.well-known/oauth-protected-resource`, `/metrics`, `/admin/step-up`).
  - Enforces strict HTTP/1.1 anti-smuggling parsing (rejecting bare LF, `obs-fold` header continuations, duplicate `Content-Length` or `Transfer-Encoding`, simultaneous `Content-Length` and `Transfer-Encoding`, unsupported transfer encodings, header/chunk caps, and oversized `Content-Length` before allocation), mandatory `Host` DNS-rebinding validation across **all** routes (including `/healthz`, `/readyz`, `/metrics`, `/.well-known/oauth-protected-resource`, `/admin/step-up`, and `/mcp`) against the bound address plus `--allowed-host`, fail-closed `Origin` CSRF validation against `--allowed-origin`, embedded-credential URL (`@`) rejection, and pure-Rust `rustls 0.23.48` (`ring`) + `webpki-roots` TLS verification for `https://` upstreams.
  - Keeps `GET /metrics` disabled (`404`) unless `--enable-metrics` is passed; when `--admin-bearer-token-*` is configured, `GET /metrics` requires that admin bearer token **exclusively** (`401` on client bearer tokens or caller JWTs); otherwise requires valid client auth (including JWT claim-scope validation, returning `403` on out-of-scope JWTs), or restricts unauthenticated access strictly to loopback (`403` on non-loopback).
  - Enforces 1 active standalone `GET /mcp` SSE stream per session (`409` on duplicate), concurrency headroom capped at `max_connections / 2` (`503 sse_capacity_reached` so control-plane probes and `POST`/`DELETE` requests stay responsive), `v2` scope-bound owner pinning, explicit `Accept: text/event-stream` (`406`), bounded 64-event notification queue, 15s keepalive, and prompt closure on peer disconnect, JWT `exp` expiry, `DELETE /mcp`, idle timeout, or server shutdown.
- **Live Operator Step-Up HTTP API & Async Alert Webhook (`POST /admin/step-up`, `--step-up-webhook-url`)**:
  - Enforces strict privilege separation via a dedicated constant-time `--admin-bearer-token-env` / `--admin-bearer-token-file` (max `4096` visible ASCII bytes, symlink/reparse-point refusing via Unix `O_NOFOLLOW | O_NONBLOCK` + `dev`/`ino` and Windows `FILE_FLAG_OPEN_REPARSE_POINT` + post-open `symlink_metadata`, rejected fail-closed at startup if equal to the client bearer token). Both `POST /admin/step-up` and (when `--enable-metrics` is set) `GET /metrics` require this admin token exclusively and **never** accept client bearer tokens or caller JWTs.
  - Requires `KeyMode::OperatorPinned` (`403 step_up_disabled` on ephemeral keys), `Content-Type: application/json` (`415`), and `MAX_STEP_UP_HTTP_BODY_BYTES = 64 KiB` (`413`), verifying `StepUpApproval` cryptographic bindings before applying live grants.
  - Enforces `https://` by default on `--step-up-webhook-url` (plain `http://` is rejected fail-closed except for loopback hosts with explicit `--allow-insecure-loopback-webhook`) and dispatches only scrubbed, secret-free `StepUpAlertEvent` metadata asynchronously (64-event bounded queue, 5s timeout) — never raw tool arguments, SQL queries, narrowing hints, bearer tokens, or upstream response payloads.
- **Dynamic Lease Tokens (`vlp1.` `LeaseToken`)**: Ed25519 + BLAKE3 domain-separated (`lease-proxy:lease-token:v1:`) signed tokens (max 256 KiB) bound to `policy_hash`, `verifying_key_hex`, and `expires_at`. Verification enforces strict monotonic narrowing (`⊆`, `<=`, `>=`) relative to the base policy across every axis; any widening attempt fails closed.
- **Operator-Signed Step-Up Approvals (`StepUpApproval`)**: Ed25519 + BLAKE3 domain-separated (`lease-proxy:step-up:v1:`) grants cryptographically bound to exact `trajectory_id`, `parent_lease_hash`, and validity window. Grants are strictly restricted to bounded call-budget additions (`<= 1000`), TTL extensions (`<= 31_536_000` s), and explicit `clear_taint_labels` (never widening tables, fields, entities, or tools). Offline Layer 0/1/2 verification strictly requires `KeyMode::OperatorPinned` with a `--trusted-pubkey` anchor, and passing `--deny-step-ups` rejects any receipt containing step-up approvals.
- **Cross-Server Taint Isolation (`multi-wrap`)**: validates server names (`1..=32` ASCII `[a-z0-9_-]`, no `__`) and `<server>__<tool>` identifiers (rejecting embedded `__` in raw tool names to defeat `a__b__c` namespace smuggling), routing all upstream servers through one shared `ProxySession` so taints acquired from one server deterministically block write/export tools on every other server alongside shared FSM, call, record, and wire-byte budgets.
- **Bounded SQL JOIN Fail-Closed Defaults (`allowed_joins`)**: `allowed_joins` defaults to empty, preserving unconditional rejection of all SQL `JOIN` clauses. Only explicitly declared `INNER JOIN ... ON` and direction-locked `LEFT JOIN ... ON` edges (up to 4 JOINs per query) with strict table-qualified column equi-join `ON` clauses are permitted, with alias collision blocking, composite-dump attribute blocking, graph-wide entity/tenant scope propagation across every joined table, and monotonic narrowing across lease hops.
- **Keygen File-Permission Hardening (`keygen`)**: writes private keys atomically with `create_new(true)`, refuses symlinks and distinct-path collisions (`private_path != pub_path`), enforces `0o600` permissions on Unix, and resolves the current user's exact Windows SID to apply `icacls <path> /inheritance:r /grant:r *<current-user-SID>:(F)` on Windows after rejecting symlinks/reparse points (deleting the key file fail-closed if ACL hardening fails).
- **Shadow Observation Trace Handling (`observe --trace-out`)**: `lease-proxy observe` is explicitly non-enforcing (`observe_only_non_enforcing`) and `--trace-out` persists raw, unredacted tool arguments and upstream responses for policy drafting (bounded by `MAX_OBSERVED_TOOLS`, `MAX_OBSERVED_CALLS`, `MAX_OBSERVED_TRACE_BYTES`, and tightened to `0o600` on Unix with `O_NOFOLLOW` / reparse-point refusal). Treat trace files as sensitive PII/secret artifacts and delete them once a policy has been drafted.

### Crate & Runtime Security Posture (`v0.3.0`)

- **Supply-Chain & Cryptography (`Cargo.lock`, `168` total packages / `167` transitive crates, `0` RustSec advisories)**:
  - `serde_json 1.0.157` (resolves `RUSTSEC-2026-0649` and `RUSTSEC-2026-0650`)
  - `ed25519-dalek 3.0.0` / `curve25519-dalek 5.1.0` (resolves `RUSTSEC-2026-0620`)
  - `ring 0.17.14` (direct dependency for asymmetric JWT verification and `rustls` cryptography)
  - `rustls 0.23.48` + `webpki-roots 1.0.12` (pure-Rust inbound & outbound TLS 1.2/1.3, zero OpenSSL system dependency)
  - `rusqlite 0.43.0` / bundled `libsqlite3-sys 0.40.0` (resolves `RUSTSEC-2026-0459` / `CVE-2026-119375`)
  - Verified with `cargo audit --deny warnings` (Rust toolchain `1.100.0`).
- **Fail-Closed Operator Key Enforcement (`wrap` / `serve` / `multi-wrap`)**: all proxy entrypoints refuse to start without `--signing-key <PATH>` (or `LEASE_PROXY_SIGNING_KEY`) unless `--allow-ephemeral` is explicitly passed for dev/test sessions.
- **Container Hardening (`Dockerfile`)**: multi-stage distroless image (`gcr.io/distroless/cc-debian12:nonroot`, `USER 65532:65532`, no shell or package manager, compatible with `--read-only` root filesystems and mounted read-only secret volumes).
