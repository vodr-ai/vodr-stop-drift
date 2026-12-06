# Production multi-stage Dockerfile for lease-proxy (Vodr Stop Drift).
#
# Build:
#   docker build -t lease-proxy:0.3.0 .
#
# Production HTTP/SSE server example (mount a customized policy with all
# REPLACE_WITH_* placeholders resolved, plus signing key, bearer token, and TLS
# certs as read-only secrets — never bake secrets into the container image):
#   docker run --rm --read-only \
#     -p 8787:8787 \
#     -v /path/to/policy.toml:/etc/lease-proxy/policy.toml:ro \
#     -v /path/to/secrets:/run/secrets:ro \
#     lease-proxy:0.3.0 serve \
#       --listen 0.0.0.0:8787 \
#       --allow-non-loopback \
#       --allowed-host mcp-proxy.example.internal:8787 \
#       --bearer-token-file /run/secrets/bearer.token \
#       --tls-cert /run/secrets/server.crt \
#       --tls-key /run/secrets/server.key \
#       --policy /etc/lease-proxy/policy.toml \
#       --signing-key /run/secrets/operator.key \
#       --upstream-url https://mcp-upstream.example.internal/mcp
#
# Health / readiness probes (Kubernetes):
#   The runtime image is gcr.io/distroless/cc-debian12:nonroot (no shell or
#   curl), so a shell-based Docker HEALTHCHECK is intentionally omitted.
#   Configure Kubernetes HTTP probes directly against the built-in endpoints:
#     livenessProbe:
#       httpGet:
#         path: /healthz
#         port: 8787
#         scheme: HTTPS   # or HTTP when TLS is terminated upstream
#     readinessProbe:
#       httpGet:
#         path: /readyz
#         port: 8787
#         scheme: HTTPS
#   Prometheus-compatible operational metrics are served at GET /metrics when opt-in --enable-metrics is passed
#   (gated exclusively by --admin-bearer-token-* when configured; otherwise client auth / scope-validated JWT, or loopback-only when unauthenticated).

FROM rust:1.100.0-bookworm AS builder

WORKDIR /app

COPY Cargo.toml Cargo.lock README.md LICENSE NOTICE ./
COPY src ./src
COPY policies ./policies

RUN cargo build --release --locked --bin lease-proxy

FROM gcr.io/distroless/cc-debian12:nonroot

LABEL org.opencontainers.image.title="lease-proxy" \
      org.opencontainers.image.description="Vodr Stop Drift — local-first deterministic MCP capability attenuation proxy preventing authorization drift" \
      org.opencontainers.image.source="https://github.com/vodr-ai/vodr-stop-drift" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="0.3.0"

COPY --from=builder /app/target/release/lease-proxy /usr/local/bin/lease-proxy
COPY --from=builder /app/policies /etc/lease-proxy/policies
COPY --from=builder /app/LICENSE /app/NOTICE /usr/share/doc/lease-proxy/

USER 65532:65532

EXPOSE 8787

ENTRYPOINT ["/usr/local/bin/lease-proxy"]
CMD ["--help"]
