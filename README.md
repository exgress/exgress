# exgress

**Your sandbox allowlists domains and hides the API key. Nothing checks what
the agent is about to do with it.**

`exgress` is a fail-closed egress gateway for AI agent sandboxes. Egress is
where traffic goes out; `exgress` is the judgment call. It attaches to the
egress seam your sandbox platform already provides, inspects request payloads
against policy **before** injecting real credentials, and records a replayable
receipt for every decision.

![exgress terminal demo: unmapped 403, over-limit 403 with corrective_action, self-corrected 200 with secret injection, and offline exgress verify](docs/demo/demo.gif)

```mermaid
sequenceDiagram
    autonumber
    participant SB as Agent Sandbox<br/>(placeholder key only)
    participant FW as Sandbox Firewall<br/>(SNI + OIDC token)
    participant EX as exgress Gateway<br/>(policy + secrets)
    participant API as Upstream API<br/>(api.stripe.com)

    SB->>FW: POST /v1/refunds ($12,000, sk_test_placeholder)
    FW->>EX: Forwarded request + verified OIDC identity
    Note over EX: Verify OIDC → map tool → evaluate policy<br/>DENY: $12,000 > $5,000 cap (receipt written)
    EX-->>FW: 403 { rule, reason, corrective_action, receipt }
    FW-->>SB: 403 policy_violation

    SB->>FW: Retry POST /v1/refunds ($4,500, sk_test_placeholder)
    FW->>EX: Forwarded request + verified OIDC identity
    Note over EX: Verify OIDC → map tool → ALLOW<br/>Strip placeholder → inject real STRIPE_SECRET_KEY
    EX->>API: POST /v1/refunds ($4,500, Bearer sk_live_...)
    API-->>EX: 200 OK (refund created)
    Note over EX: Record receipt (no raw body, no secret)
    EX-->>FW: 200 OK (relayed unchanged)
    FW-->>SB: 200 OK
```

**Status: v0.1 / M4 ready (2026-12-03).** Deterministic verdicts, built-in
rules, native & OPA hook dialects, OIDC/JWKS verification, post-allow credential
injection (env & AWS Secrets Manager), upstream forwarding with response relay,
shadow mode, SHA-256 hash-chained receipts with Ed25519 batch signatures,
graceful drain, `exgress verify`, `exgress keygen`, `exgress version`, and
R-series Go benchmarks ([docs/benchmarks.md](docs/benchmarks.md)) are shipped
and tested (decision and action paths live-verified against Vercel Sandbox and
`api.stripe.com`); GoReleaser + GHCR multi-arch release workflows are configured
and validated locally pending the `v0.1.0` tag. See
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [ROADMAP.md](ROADMAP.md).

## Try it locally (zero cloud)

Run the full pipeline locally with Docker — no cloud account, no public tunnel,
and no live API keys required. The local demo includes an ephemeral EdDSA OIDC
issuer, an ephemeral Ed25519 receipt signing keypair, and a mock Stripe
upstream so `exgress` executes its exact production verification, injection,
signing, and offline `exgress verify` paths with zero bypass flags:

```sh
cd examples/local-demo
docker compose up --build --abort-on-container-exit --exit-code-from demo
```

You will see three requests hit `exgress` with a sandbox placeholder key
(`sk_test_placeholder_in_sandbox`), followed by the signed JSONL receipts and
offline cryptographic verification:

1. **Unmapped endpoint on an allowlisted host** (`POST /v1/payouts`) → **`403 unmapped`**
2. **Over-limit refund** (`POST /v1/refunds`, `$12,000`) → **`403 policy_violation`** with `corrective_action`
3. **Self-corrected retry** (`POST /v1/refunds`, `$4,500`) → **`200 OK`** from mock Stripe confirming the placeholder was stripped and the real key was injected
4. **Offline audit verification** → `exgress verify` validates the SHA-256 hash chain and Ed25519 batch signature using only the public key

See [examples/local-demo/README.md](examples/local-demo/README.md) to run custom
`curl` calls interactively, and `docker compose down -v` to clean up.

## Why exgress

- **Policy before credential injection.** Sandbox platforms already let you
  allowlist domains and keep raw keys out of the VM, but native brokering
  injects credentials unconditionally before checking the payload. `exgress`
  keeps the sandbox secretless *and* only resolves and injects the real
  credential after an `allow` verdict.
- **Fail-closed everywhere.** Unmapped hosts or endpoints, dot-segment path
  traversal, oversized bodies (> 256KB), failed OIDC verification, evaluator
  outages, unresolvable credentials — every failure denies with a receipt that
  says why. There is no fail-open toggle (use `shadow: true` for monitor-only
  rollouts).
- **The hook is the only contract.** Start standalone with built-in static
  rules, plug in an [OPA](https://www.openpolicyagent.org/) server running your
  own Rego (`evaluator_mode: opa`, [template](templates/opa/)), or point
  `evaluator_url` at any service implementing the open
  [hook protocol](docs/hook-spec.md).
- **Every decision leaves a verifiable receipt.** Append-only, SHA-256
  hash-chained JSONL with Ed25519 batch checkpoint signatures and offline
  `exgress verify` — recording identity, request digest, extracted arguments,
  verdict, fired rule, latency, and upstream status; never raw bodies, never
  secrets.

## Recipes

Copy-pasteable YAML and Rego recipes live in [docs/recipes.md](docs/recipes.md):

- **Spend guardrail with self-correction:** Block a `$12,000` Stripe refund
  with `corrective_action` so the agent retries within its `$5,000` limit.
- **Prompt-injection abuse on an allowlisted domain:** Deny unmapped endpoints
  (`POST /v1/payouts`) and path traversal (`/v1/refunds/../payouts`) on a host
  the sandbox is legitimately allowed to reach.
- **Bring-your-own OPA policy:** Enforce multi-argument or per-agent rules in
  Rego via `evaluator_mode: opa`.

## Install

**Prebuilt binaries (Linux & macOS, `amd64` / `arm64`):** download from
[GitHub Releases](https://github.com/exgress/exgress/releases) and verify
against `checksums.txt` (or SLSA provenance; see [SECURITY.md](SECURITY.md)).

**Go install:**

```sh
go install github.com/exgress/exgress/cmd/exgress@latest
```

**Container image (multi-arch `linux/amd64`, `linux/arm64`, distroless ~5 MB compressed):**

```sh
docker pull ghcr.io/exgress/exgress:latest
```

## Deploy with Vercel Sandbox

1. Configure and start the gateway on any public HTTPS host (or with Docker):

   ```sh
   cp exgress.example.yaml exgress.yaml   # edit: forward_url, allowed_teams, mappings, credentials
   exgress serve -config exgress.yaml
   ```

   Or with Docker:

   ```sh
   cp exgress.example.yaml config.yaml
   EXGRESS_STRIPE_SECRET_KEY=sk_... docker compose up
   ```

2. Point your Vercel Sandbox firewall at `forward_url` using the template in
   [templates/vercel/](templates/vercel/).

## Benchmarks

Gateway-leg latencies measured across `n = 10,000` sequential samples on
`darwin/arm64` (Apple M1 Pro, `go1.27.4`, loopback keep-alive, excluding
wide-area RTT, Vercel firewall hop, and real upstream API time):

| Leg | p50 | p99 |
|---|---|---|
| OIDC verify (RS256, JWKS cached) | 34.0µs | 72.8µs |
| Map + JSON argument extraction | 0.8µs | 3.7µs |
| Built-in rules evaluate | <0.1µs | <0.1µs |
| Credential resolve + upstream forward (loopback) | 56.2µs | 277.7µs |
| Full pipeline — allow (built-in + inject + forward + signed receipt) | 151.8µs | 2.79ms\* |
| Full pipeline — deny (built-in 403 + signed receipt) | 76.5µs | 3.04ms\* |
| Full pipeline — allow (native hook + inject + forward + signed receipt) | 239.0µs | 2.72ms\* |

\* With `receipts_sign_batch_size: 100` and `receipts_sync: batch`, every 100th
request triggers an Ed25519 batch signature + `fsync` to disk, which lands at
p99. See [docs/benchmarks.md](docs/benchmarks.md) for the full R1–R11 table,
allocations, replay determinism tests, and reproduction commands.

## Supported platforms

Vendor-specific identity verification and request normalization are isolated in
`internal/adapter/<vendor>/`; everything downstream (mapping, policy,
credentials, forwarding, receipts) is vendor-neutral. See
[ROADMAP.md](ROADMAP.md) for upcoming adapters and milestones.

| Platform | Seam | Status |
|---|---|---|
| **Vercel Sandbox** | Firewall `forwardURL` + per-request OIDC token | Shipped ([template](templates/vercel/)) |
| **E2B** | Customer SOCKS5 proxy (`BYOP`) | Planned (inc 2) |
| **Daytona** | `outboundProxyUrl` | Planned (inc 2) |
| **Modal** | Egress sidecar | Planned (inc 2) |
| **Docker / Kubernetes** | Generic forward / MITM proxy adapter | Planned (inc 2) |

## Security model

- The gateway **never runs inside the sandbox**; identity crosses the network
  hop cryptographically (per-request OIDC verification, audience-pinned to
  `forward_url` and checked against `allowed_teams`).
- Resolved secrets exist in memory only — never on disk, never in logs, never
  in receipts, never in hook requests. Byte slices the gateway controls are
  zeroed on every exit path, and HTTP/2 HPACK dynamic header indexing is
  disabled (`MaxEncoderHeaderTableSize: 1`) so pooled connections do not retain
  injected credentials.
- Requests are mapped and forwarded by the firewall-attested SNI — the exact
  allowlisted domain. The sandbox client's inner `Host` header never crosses
  the Vercel forwarding seam (the firewall rewrites it to the `forwardURL`
  host; live-verified 2026-11-29), so domain fronting cannot redirect traffic
  at the `exgress` layer.
- Upstream `scheme` (default `https`) and `port` are pinned per mapping,
  redirects (`3xx`) are relayed rather than followed, dot-segment paths are
  denied at the vendor boundary, and bodies over 256KB fail closed.

Report suspected vulnerabilities privately via GitHub Security Advisories — see
[SECURITY.md](SECURITY.md) for disclosure timelines, scope, and artifact
verification instructions.

## License

Apache 2.0. The hook protocol is open — any evaluator that implements
[docs/hook-spec.md](docs/hook-spec.md) can drive the gateway.
