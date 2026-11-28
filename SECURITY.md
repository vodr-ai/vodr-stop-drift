# Security Policy

## Supported Versions

| Version | Supported Platforms | Security Updates |
| :--- | :--- | :--- |
| `0.2.x` | macOS (`arm64`), Linux (`x86_64`, `aarch64` cross-built) | Supported |
| `< 0.2.0` | — | Unsupported |

> **Note:** Windows is unsupported in `v0.2.0`. On macOS, building from source is recommended until Developer ID code signing is provisioned.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public issues, discussions, or pull requests.

Report vulnerabilities privately via email:

- **Primary security contact:** `security@vodr.ai`

*(GitHub Private Vulnerability Reporting will be enabled and listed here once the repository is public.)*

### What to Include

To help us reproduce and remediate issues quickly, please include:

- A concise description of the vulnerability and which boundary it bypasses (SQL AST/canonicalizer, argument enforcer, URI normalizer, wire pruner, lease monotonicity, MCP wire/sampling framing, or Layer 0/1/2 offline receipt verification).
- Minimal policy TOML and reproduction input (SQL query, JSON-RPC frame, or receipt JSON).
- Target OS, Rust toolchain version, and commit SHA or release tag.

### Response Process

- Reports sent to `security@vodr.ai` are reviewed on a best-effort basis; we aim to acknowledge receipt promptly and follow up with triage findings once reproduced.
- We coordinate disclosure with reporters and credit researchers who wish to be acknowledged once a fix is released.

## Scope & Threat Model

See [README.md](README.md#what-the-benchmark--receipts-prove-and-do-not-prove) for the explicit security boundaries enforced by `lease-proxy` (and what falls outside the proxy's trust boundary, such as host OS compromise or theft of an operator's Ed25519 signing key).
