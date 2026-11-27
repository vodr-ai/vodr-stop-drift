# Security Policy

## Supported Versions

| Version | Supported Platforms | Security Updates |
| :--- | :--- | :--- |
| `0.2.x` | macOS (`arm64`), Linux (`x86_64`, `aarch64`) | Supported |
| `< 0.2.0` | — | Unsupported |

> **Note:** Windows is unsupported in `v0.2.0`. On macOS, building from source is recommended until Developer ID code signing is provisioned.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues, discussions, or pull requests.

Use either of the following private channels:

1. **GitHub Private Vulnerability Reporting (preferred):**
   <https://github.com/vodr-ai/vodr-stop-drift/security/advisories/new>
2. **Email:**
   `security@vodr.ai`

### What to Include

To help us reproduce and remediate issues quickly, please include:

- A concise description of the vulnerability and which boundary it bypasses (SQL AST/canonicalizer, argument enforcer, URI normalizer, wire pruner, lease monotonicity, MCP wire/sampling framing, or Layer 0/1/2 offline receipt verification).
- Minimal policy TOML and reproduction input (SQL query, JSON-RPC frame, or receipt JSON).
- Target OS, Rust toolchain version, and commit SHA or release tag.

### Response Expectations

- We aim to acknowledge private reports within **2 business days** and provide an initial triage assessment and remediation timeline within **5 business days**.
- We coordinate disclosure with reporters and credit researchers who wish to be acknowledged once a fix is released.

## Scope & Threat Model

See [README.md](README.md#what-the-benchmark--receipts-prove-and-do-not-prove) for the explicit security boundaries enforced by `lease-proxy` (and what falls outside the proxy's trust boundary, such as host OS compromise or theft of an operator's Ed25519 signing key).
