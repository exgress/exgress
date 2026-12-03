# exgress Roadmap

`exgress` is a standalone, Apache 2.0 egress gateway for AI agent sandboxes.
It owns the **data plane** (identity verification, request mapping, argument
extraction, post-allow credential injection, upstream forwarding, and
tamper-evident receipts) and an **open policy hook**
([docs/hook-spec.md](docs/hook-spec.md)).

## Shipped — v0.1 (Increment 1: Vercel Sandbox)

- **Vercel Sandbox adapter (`internal/adapter/vercel`):** Per-request OIDC
  verification against Vercel JWKS (signature, `exp`, `aud == forward_url`,
  `team_id` allowlist), SNI-based mapping and upstream routing (anti-fronting by
  construction), dot-segment path rejection (raw and percent-encoded).
- **Fail-closed pipeline (`internal/core`, `internal/server`):** Declarative
  YAML `(host, path_prefix, method)` → tool mapping, JSON/query argument
  extraction, 256KB body cap, strict config parsing (unknown keys fail startup),
  and structured `403` denial responses with `corrective_action`.
- **Policy evaluation (`internal/policy`):**
  - Built-in static rules (`numeric_max`, `numeric_min`, `required`) for
    zero-dependency standalone deployments.
  - External hook client speaking [hook-spec v0.1](docs/hook-spec.md) in both
    `native` and `opa` (Open Policy Agent Data API) dialects, with a ready-to-run
    Rego template in [templates/opa/](templates/opa/).
- **Post-allow credential injection (`internal/credentials`):**
  `${exgress.secrets.NAME}` placeholders (configurable delimiters) resolved only
  after an `allow` verdict. Providers: static environment variables and AWS
  Secrets Manager (lazy, cached, single-flight). Secrets stay memory-only, never
  enter logs/receipts/hooks, and gateway-owned byte slices are zeroed on every
  exit path.
- **Hardened upstream forwarding (`internal/forwarder`):** Pooled HTTP/1.1 &
  HTTP/2 transport with `MaxEncoderHeaderTableSize: 1` (prevents HPACK from
  retaining injected credentials on pooled connections), pinned
  `upstream_scheme`/`upstream_port`, `3xx` redirects relayed rather than
  followed, client-forwarding headers stripped, unchanged response relay.
- **Tamper-evident receipts (`internal/receipts`, `cmd/exgress`):** Append-only
  JSONL with canonical SHA-256 hash chaining, Ed25519 batch checkpoint
  signatures, crash/restart chain recovery, graceful drain, `exgress keygen`,
  and offline `exgress verify`.
- **Shadow mode:** Config-toggleable monitor mode that evaluates policy,
  forwards traffic with credentials, and records would-have verdicts in receipts.
- **Developer experience, proof & packaging:** Zero-cloud Docker quickstart
  ([examples/local-demo/](examples/local-demo/)), copy-pasteable recipes
  ([docs/recipes.md](docs/recipes.md)), R-series Go benchmarks and replay
  determinism proofs ([docs/benchmarks.md](docs/benchmarks.md)), reproducible
  terminal demo ([docs/demo/](docs/demo/)), multi-arch static release binaries
  (GoReleaser), `go install` support, and multi-arch distroless GHCR images.

## Planned — v0.2 (Increment 2: Multi-Platform Adapters & Multi-Tenant Hardening)

Vendor-specific code is isolated in `internal/adapter/<vendor>/`; new adapters
plug into the existing core pipeline without changing mapping, policy,
credentials, forwarding, or receipts.

- **Sandbox platform adapters:**
  - **E2B:** Customer SOCKS5 proxy (`BYOP`) adapter.
  - **Daytona:** `outboundProxyUrl` adapter.
  - **Modal:** Egress sidecar adapter.
  - **Docker / Kubernetes:** Generic forward / MITM proxy adapter (evaluating Go
    stdlib TLS termination vs. an Envoy `ext_proc` distribution), including
    inner-`Host == SNI` anti-fronting verification (`host_mismatch`).
- **Hook protocol v0.x (additive extensions):**
  - Mutual TLS (mTLS) and per-gateway client certificates for multi-tenant
    evaluator deployments.
  - Opt-in full-body forwarding mode for evaluators that inspect raw payloads
    (the default remains request digest + extracted arguments only).
- **Additional secret providers (`credentials.Provider`):**
  - HashiCorp Vault, GCP Secret Manager, and Azure Key Vault.
- **Operational maturity:**
  - Automated receipt log rotation preserving `prev_hash` chain continuity
    across rotated segments.
  - Prometheus / OpenTelemetry metrics for verdict rates, latency histograms,
    evaluator outages, and upstream status codes.
  - Streaming receipt export (S3/GCS/SIEM) alongside local append-only JSONL.

## Explicit Non-Goals (Permanent Scope Boundaries)

These are deliberate architectural boundaries of this repository:

- **No policy semantics beyond basic static rules:** Stateful cross-action
  counters, behavioral baselines, ontologies, NLI/LLM judges, and human-in-the-loop
  approval workflows do not live in `exgress`. Plug any external evaluator that
  speaks [docs/hook-spec.md](docs/hook-spec.md) into `evaluator_url`.
- **No fail-open mode:** Every failure path fails closed with a receipt. Use
  `shadow: true` for monitor-only rollouts.
- **No in-sandbox enforcement:** `exgress` never runs inside the untrusted
  sandbox microVM; identity must cross the network boundary cryptographically.
- **No streaming request bodies, WebSockets, gRPC, or DLP** in v0.x.
