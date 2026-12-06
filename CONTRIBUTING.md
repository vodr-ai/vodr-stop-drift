# Contributing to Vodr Stop Drift (`lease-proxy`)

Thank you for your interest in contributing to `lease-proxy`! Because this project is a deterministic security boundary (a tiny Trusted Computing Base with zero LLMs in the enforcement kernel), every change must preserve strict fail-closed invariants and pass the full verification gate.

> **Security vulnerabilities:** Do **not** open a public issue or pull request for security bugs. Follow [SECURITY.md](SECURITY.md) and report privately to `security@vodr.ai`.

## Toolchain & Prerequisites

- **Rust toolchain:** pinned to **`1.100.0`** via [`rust-toolchain.toml`](rust-toolchain.toml) (with `clippy` and `rustfmt` components). Install via `rustup`:
  ```bash
  rustup toolchain install 1.100.0 --profile minimal --component clippy --component rustfmt
  ```
- **Supply-chain audit tool:**
  ```bash
  cargo install --locked cargo-audit
  ```
- **PostgreSQL 17 (optional locally, required for `tests/postgres_differential.rs`):**
  - `tests/postgres_differential.rs` spins up a throwaway local PostgreSQL 17 cluster using `initdb`, `pg_ctl`, and `psql` on `PATH`.
  - **macOS:** `brew install postgresql@17` and add `$(brew --prefix postgresql@17)/bin` to `PATH`.
  - **Ubuntu / Debian:** install `postgresql-17` and `postgresql-client-17` from the PGDG repository and add `/usr/lib/postgresql/17/bin` to `PATH`.
  - **Without local PostgreSQL 17 (or on Windows):** the bundled SQLite differential suite (`tests/sqlite_differential.rs`) and all non-PG-daemon test suites run with zero external binaries (see below).

## Local Verification Gate

Run the full verification gate before opening a pull request:

```bash
# 1. Formatting
cargo fmt -- --check

# 2. Lint (zero warnings across all targets)
cargo clippy --all-targets --locked -- -D warnings

# 3. Full test suite (requires PostgreSQL 17 on PATH for tests/postgres_differential.rs)
RUSTFLAGS="-D warnings" cargo test --all-targets --locked

# 4. Dependency vulnerability & advisory audit (zero vulns, zero warnings)
cargo audit --deny warnings
```

If you do not have PostgreSQL 17 installed locally (e.g., on Windows), run all non-PG-daemon suites (including bundled SQLite differential and Enterprise GA tests):

```bash
RUSTFLAGS="-D warnings" cargo test --locked \
  --lib --bins \
  --test integration \
  --test security_hardening \
  --test property_fuzz \
  --test external_audit_probes \
  --test sqlite_differential \
  --test v03_integration \
  --test v03_enterprise_ga
```

Before releasing or changing packaging/CLI paths, also verify the release binary, benchmark, scripted eval harness, and crate manifest:

```bash
cargo package --list --locked
cargo build --release --locked
./target/release/lease-proxy bench
./target/release/lease-proxy eval --provider scripted
```

## Security-Boundary & Design Rules

Every pull request is reviewed against these non-negotiable TCB invariants:

1. **Never weaken fail-closed defaults:**
   - Unknown/unsupported SQL syntax, comments, dialects, HTTP framing ambiguities, missing `Host`/auth headers on non-loopback binds, unverified/ephemeral receipts without `--allow-ephemeral`, and undeclared SQL `JOIN`s (`allowed_joins = []`) must always reject fail-closed.
2. **Preserve monotonic lease attenuation:**
   - Every attenuation hop (`AttenuationDelta`, `LeaseToken`, Step-0 CLI/OIDC narrowing) must strictly narrow bounds (`⊆`, `<=`, `>=`) across all four axes (**Data**, **Tool**, **Scope**, **Time**). Any widening attempt must fail with `LeaseError::NonMonotonicWidening`.
   - Operator step-up approvals (`StepUpApproval`) must stay strictly restricted to bounded call additions, TTL extensions, and explicit `clear_taint_labels` under `KeyMode::OperatorPinned` — never widening tables, fields, entities, prefixes, or tools.
3. **Keep the enforcement kernel 100% deterministic:**
   - Never add LLM calls, nondeterministic heuristics, or network calls inside the policy enforcement or offline receipt verification paths.
   - Preserve `[profile.release] panic = "unwind"` in `Cargo.toml` so `std::panic::catch_unwind` in `src/sql_ast/` converts parser panics into fail-closed `sql_parse_error` rejections.
4. **Never log raw secrets or PII in telemetry/errors:**
   - Scrubbed telemetry (`--event-log`) and webhooks must never emit raw tool arguments, raw SQL queries, narrowing-hint suggestions, bearer tokens, or raw upstream payloads.
5. **Prove boundary changes with tests:**
   - Add targeted unit, integration, adversarial, or differential tests covering both the positive path and bypass/failure modes. Update `CHANGELOG.md` for user-visible changes.

## Pull Request Process

1. Keep PRs focused and well-scoped; avoid unrelated formatting churn.
2. Fill out `.github/PULL_REQUEST_TEMPLATE.md` completely, including the security and verification checklists.
3. Ensure all CI jobs (`Cargo Audit`, `Linux`, `macOS`, `Windows`) pass green.

## License & Contribution Terms

This project is licensed under the [Apache License, Version 2.0](LICENSE) (`Apache-2.0`).

In accordance with Section 5 ("Submission of Contributions") of the Apache License 2.0, any contribution intentionally submitted for inclusion in this repository is licensed under the terms and conditions of the Apache License 2.0, without any additional terms or conditions.
