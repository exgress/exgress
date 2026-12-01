# Vercel Sandbox template

The sandbox-side integration is one `networkPolicy` rule: forward matched
domains to the exgress gateway. Nothing changes inside the sandbox — no code,
no secrets, no sidecars.

## 1. Point the sandbox at your gateway

Replace `https://gateway.example.com` with your gateway's public URL. It must
match the `forward_url` in your `exgress.yaml` exactly — the OIDC token the
firewall attaches is audience-pinned to it.

```json
{
  "networkPolicy": {
    "allow": {
      "api.stripe.com": [
        { "forwardURL": "https://gateway.example.com/v1/vendors/vercel/forward" }
      ]
    }
  }
}
```

Or with the SDK:

```ts
import { Sandbox } from '@vercel/sandbox';

const sandbox = await Sandbox.create({
  networkPolicy: {
    allow: {
      'api.stripe.com': [
        { forwardURL: 'https://gateway.example.com/v1/vendors/vercel/forward' },
      ],
    },
  },
});
```

## 2. Configure the gateway

See `exgress.example.yaml`. The minimum: your public `forward_url`, Vercel's
JWKS URL, your Vercel team id in `allowed_teams`, and one mapping. To forward
allowed requests with a real credential, add a credential provider under
`credentials` and list the header (for example `Authorization`) under the
mapping's `inject_headers`.

## 3. What the agent sees

Denied calls get a structured 403 the agent's retry loop can act on:

```json
{
  "code": "policy_violation",
  "rule": "refund.per_call_limit.tier2",
  "reason": "Refund of 12000.00 exceeds the per-call limit of 5000.00 for this agent.",
  "corrective_action": "Retry with amount <= 5000.00, or route to tier-1 approval.",
  "policy_version": "…",
  "receipt": "rcpt_…"
}
```

Allowed calls are forwarded upstream with the configured headers replaced by
exgress's own values, and the upstream response is relayed to the sandbox
unchanged — the agent sees what the API returned. An upstream that cannot be
reached answers `502 upstream_unavailable` with a receipt id.

## Template guidance (from Vercel's own docs)

- Use a **restrictive allowlist without a catch-all (`*`)**: under a catch-all,
  domain-less traffic (e.g., TLS without SNI) passes through unforwarded.
- A `forwardURL` rule and Vercel's own credential `transform` are alternative
  actions for a request — a rule does one or the other. Domains routed to
  exgress get their credentials from exgress after the verdict; other domains
  can keep Vercel's native brokering.
- exgress maps and forwards requests by the firewall-attested SNI
  (`vercel-forwarded-host`) — the exact hostname you allowlisted. The
  sandbox client's inner `Host` header never reaches the gateway (the
  firewall rewrites it to the forwardURL host; live-verified 2026-11-29),
  and the upstream destination is reconstructed from the SNI alone, so
  allowlisting a broad hostname that serves other origins on the same
  infrastructure cannot be used to reach them through exgress.
- Domain rules and address-range rules apply independently in the Vercel
  firewall; prefer domain rules so exgress sees the traffic.
