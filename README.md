# exgress

**Policy-checked egress for AI agent sandboxes.** Egress is where traffic
goes out; exgress is the judgment call.

exgress attaches to the egress seam your sandbox platform already provides
(increment 1: the [Vercel Sandbox](https://vercel.com/docs/sandbox/concepts/firewall)
firewall's `forwardURL` forwarding) and turns it into a policy-enforced,
credential-injecting, fully-audited egress path:

- **Fail-closed everywhere.** Unmapped requests, oversized bodies, failed
  identity verification, evaluator outages, unresolvable credentials — every
  failure denies with a receipt that says why. Nothing passes without a
  verdict.
- **The hook is the only contract.** Verdicts come from built-in static rules
  (standalone), any evaluator implementing the
  [hook protocol](docs/hook-spec.md), or, with `evaluator_mode: opa`, a plain
  [OPA](https://www.openpolicyagent.org/) server running your Rego
  ([template](templates/opa/)).
- **Credentials after the verdict.** The sandbox holds only a placeholder.
  exgress injects the real credential into the upstream request *after* an
  allow — the secret never enters the sandbox and never appears in a log or
  receipt.
- **Every decision leaves a receipt.** Append-only, replayable. No raw
  bodies, no secrets.

```
$12,000 refund call
  → Vercel firewall forwards it (verified OIDC identity attached)
  → exgress: policy verdict before anything leaves
  ← 403 { rule, reason, corrective_action, receipt }
  → agent retries at $4,500 → forwarded with the real credential injected
```

**Status: M2 (action path).** Deterministic verdicts, built-in rules, the
hook client, OIDC verification, credential injection, upstream forwarding
with response relay, receipts sink. Hash-chained signed receipts and
`exgress verify` land in M3. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
and the roadmap notes there.

## Quick start

```sh
cp exgress.example.yaml exgress.yaml   # edit: forward_url, teams, mappings, credentials
go build ./cmd/exgress
./exgress serve -config exgress.yaml
```

Or with Docker: `cp exgress.example.yaml config.yaml && docker compose up`.

Point a Vercel sandbox at it with the template in
[templates/vercel/](templates/vercel/).

## Security model

- The gateway **never runs inside the sandbox**; identity crosses the network
  hop cryptographically (per-request OIDC verification, audience-pinned).
- Resolved secrets exist in memory only — never on disk, never in logs, never
  in receipts, never in hook requests.
- Requests are mapped and forwarded by the firewall-attested SNI — the exact
  allowlisted domain. The sandbox client's inner `Host` header never crosses
  the Vercel forwarding seam (the firewall rewrites it to the forwardURL
  host; live-verified 2026-11-29), so domain fronting cannot redirect
  traffic at the exgress layer. Oversized bodies (> 256KB) and vendor
  tokens from non-allowlisted teams are denied.

Report suspected vulnerabilities per [SECURITY.md](SECURITY.md) (created at
public launch; until then, email the maintainers).

## License

Apache 2.0. The hook protocol is open — any evaluator that implements
[docs/hook-spec.md](docs/hook-spec.md) can drive the gateway.
