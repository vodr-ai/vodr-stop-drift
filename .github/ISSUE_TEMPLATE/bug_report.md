---
name: Bug report
about: Report a reproducible defect in lease-proxy (NOT for security vulnerabilities)
title: "[bug]: "
labels: ["bug"]
assignees: []
---

> **Security notice:** Do **not** report security vulnerabilities, policy bypasses, or parser/transport exploits in public issues. Report them privately to `security@vodr.ai` per [SECURITY.md](../../SECURITY.md).

## Summary

A clear and concise description of the bug.

## Steps to Reproduce

1. Command invoked (e.g., `lease-proxy wrap ...`, `lease-proxy serve ...`, `lease-proxy verify-receipt ...`)
2. Minimal policy TOML (scrubbed of any secrets or private hostnames)
3. Minimal input frame / SQL query / HTTP request

```toml
# Minimal policy snippet (replace sensitive values)
```

```text
# Exact error message or observed output
```

## Expected Behavior

What you expected `lease-proxy` to do.

## Actual Behavior

What happened instead.

## Environment

- `lease-proxy --version`:
- OS & Architecture (e.g., macOS arm64, Ubuntu 24.04 x86_64, Windows x86_64, Docker):
- Rust toolchain (`rustc --version`, if built from source):
- Transport mode (`stdio` / `serve` HTTP+SSE / `multi-wrap`):
- SQL dialect (`postgres` / `sqlite` / `mysql` / `generic`, if applicable):
