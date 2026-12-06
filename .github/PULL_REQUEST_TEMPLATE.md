## Summary

Briefly describe what this PR changes and why.

Closes #(issue)

## Security & TCB Invariant Checklist

- [ ] Fail-closed defaults are preserved (no implicit widening of SQL, HTTP, auth, TLS, JOIN, or receipt verification rules)
- [ ] Monotonic lease attenuation invariants (`⊆`, `<=`, `>=`) are preserved across all axes
- [ ] Enforcement and offline receipt verification remain 100% deterministic (no LLM or nondeterministic heuristics in the TCB)
- [ ] No raw secrets, bearer tokens, private keys, or unredacted PII are logged to telemetry, webhooks, or tests

## Verification Checklist

- [ ] `cargo fmt -- --check`
- [ ] `cargo clippy --all-targets --locked -- -D warnings`
- [ ] `RUSTFLAGS="-D warnings" cargo test --all-targets --locked` (or documented non-PG subset if PostgreSQL 17 is unavailable locally)
- [ ] `cargo audit --deny warnings`
- [ ] Relevant regression/adversarial tests added
- [ ] Documentation and `CHANGELOG.md` updated (if user-facing)

## License

By submitting this pull request, I confirm my contribution is provided under the terms of the [Apache License, Version 2.0](LICENSE) (Section 5).
