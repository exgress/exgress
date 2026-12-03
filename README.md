# exgress

**Your sandbox allowlists domains and hides the API key. Nothing checks what
the agent is about to do with it.**

`exgress` is a fail-closed egress gateway for AI agent sandboxes. Egress is
where traffic goes out; `exgress` is the judgment call. It attaches to the
egress seam your sandbox platform already provides, inspects request payloads
against policy **before** injecting real credentials, and records a replayable
receipt for every decision.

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

**Status: M3 (evidence path) complete (2026-12-03).** Deterministic verdicts,
built-in rules, native & OPA hook dialects, OIDC/JWKS verification, credential
injection (env & AWS Secrets Manager), upstream forwarding with response relay,
shadow mode, SHA-256 hash-chained receipts with Ed25519 batch signatures,
graceful drain, `exgress verify`, and `exgress keygen` are shipped and tested
(M1/M2 action path live-verified against Vercel Sandbox and `api.stripe.com`).
Benchmarks and release packaging land in M4. See
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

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

## Deploy with Vercel Sandbox

1. Configure and start the gateway on any public HTTPS host (or with Docker):

   ```sh
   cp exgress.example.yaml exgress.yaml   # edit: forward_url, allowed_teams, mappings, credentials
   go build ./cmd/exgress
   ./exgress serve -config exgress.yaml
   ```

   Or with Docker:

   ```sh
   cp exgress.example.yaml config.yaml
   EXGRESS_STRIPE_SECRET_KEY=sk_... docker compose up
   ```

2. Point your Vercel Sandbox firewall at `forward_url` using the template in
   [templates/vercel/](templates/vercel/).

## Supported platforms

Vendor-specific identity verification and request normalization are isolated in
`internal/adapter/<vendor>/`; everything downstream (mapping, policy,
credentials, forwarding, receipts) is vendor-neutral.

| Platform | Seam | Status |
|---|---|---|
| **Vercel Sandbox** | Firewall `forwardURL` + per-request OIDC token | Shipped ([template](templates/vercel/)) |
| **E2B** | Customer SOCKS5 proxy (`BYOP`) | Planned (inc 2) |
| **Daytona** | `outboundProxyUrl` | Planned (inc 2) |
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

Report suspected vulnerabilities per `SECURITY.md` (added at public launch;
until then, email the maintainers).

## License

Apache 2.0. The hook protocol is open — any evaluator that implements
[docs/hook-spec.md](docs/hook-spec.md) can drive the gateway.
