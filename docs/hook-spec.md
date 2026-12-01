# exgress Policy Hook Specification — v0.1

[](#exgress-policy-hook-specification-v01)

The policy hook is the only contract between the exgress gateway and a policy
evaluator. exgress calls the evaluator with a verified identity, request
metadata, and locally-extracted arguments; the evaluator returns a verdict.
Any evaluator that implements this endpoint can drive the gateway — including
exgress's own built-in static rules (which are an in-process implementation of
the same semantics) and any external service that speaks it.

- **Status:** v0.1 (M1). Changes within v0.x are additive only: fields may be
  added, never removed, renamed, or repurposed. v1 freezes the schema.
- **Transport:** HTTPS, HTTP/1.1, `POST {EVALUATOR_URL}/v1/evaluate`
- **Auth:** `Authorization: Bearer {EVALUATOR_TOKEN}` when a token is
  configured. mTLS is a v0.x extension point for multi-gateway deployments.
- **Timeout:** caller-configured (default 250ms). See failure semantics.
- **Dialects:** `evaluator_mode` selects the wire format — `native`
  (this document, the default) or `opa` (OPA's Data API: the request is
  wrapped as `{"input": …}` and posted to `{EVALUATOR_URL}/v1/data/{evaluator_opa_path}`;
  the response's `{"result": …}` is unwrapped and validated against the
  verdict schema. A policy that returns `undefined` — no `result` — is a
  fail-closed denial, matching OPA's default-deny idiom. See
  `templates/opa/` for a working Rego policy).

## Request

[](#request)

```json
{
  "identity": {
    "vendor": "vercel",
    "account": "team_123",
    "agent": "payments-agent",
    "session": "proj_1/sbx_abc",
    "claims": { "team_id": "team_123", "project_id": "proj_1", "sandbox_id": "sbx_abc" }
  },
  "request": {
    "method": "POST",
    "host": "api.stripe.com",
    "path": "/v1/refunds",
    "query": "",
    "body_sha256": "…",
    "body_size": 58,
    "digest": "…",
    "tool": "stripe.create_refund"
  },
  "arguments": { "amount": 12000.0 }
}
```

| Field | Meaning |
|---|---|
| `identity.vendor` | The adapter that verified the request. The evaluator may scope policy by vendor. |
| `identity.account` | Tenant selector (Vercel: `team_id`). Verified by the gateway before the hook is called. |
| `identity.agent` | Agent identity (Vercel: `sandbox_name`). The session/chain key for stateful evaluators. |
| `identity.claims` | The verified vendor claims, as delivered by the identity token. |
| `request.*` | Request metadata. **The body never leaves the gateway** — only its SHA-256, size, and the composite digest. |
| `request.tool` | The configured tool name the request was mapped to. |
| `arguments` | Values extracted locally per the mapping config (JSON pointers into the body, query keys). Absent keys were never extracted; extraction failure fails closed before the hook is called. |

## Response

[](#response)

```json
{
  "verdict": "deny",
  "rule": "refund.per_call_limit.tier2",
  "reason": "Refund of 12000.00 exceeds the per-call limit of 5000.00 for this agent.",
  "corrective_action": "Retry with amount <= 5000.00, or route to tier-1 approval.",
  "policy_version": "refund-policy-v1@snap-7",
  "snapshot_id": "snap-7"
}
```

| Field | Required | Meaning |
|---|---|---|
| `verdict` | yes | `"allow"` or `"deny"`. Anything else is treated as an evaluator failure (fail-closed). |
| `rule` | on deny | Rule identifier, surfaced verbatim to the agent and the receipt. |
| `reason` | on deny | One sentence the agent can read. |
| `corrective_action` | on deny | What a compliant retry looks like. This is the field that makes a denial useful instead of fatal. |
| `policy_version` | allow & deny | Evaluator's policy label; stamped into receipts for replay. |
| `snapshot_id` | recommended | The pinned policy snapshot the verdict derives from — the replay anchor. |

The gateway renders denials to the sandbox with exactly these fields plus
`code` (`"policy_violation"`) and a `receipt` id:

```json
{
  "code": "policy_violation",
  "rule": "refund.per_call_limit.tier2",
  "reason": "…",
  "corrective_action": "…",
  "policy_version": "…",
  "receipt": "rcpt_…"
}
```

## Failure semantics

[](#failure-semantics)

The gateway is fail-closed. The following are all rendered as denials that say
what happened — never as allows, and never silently:

- Transport error or timeout: `evaluator_unavailable`.
- Non-200 status: `evaluator_unavailable` (the status code is logged, not
  surfaced to the agent).
- Unparseable body or unknown `verdict`: `evaluator_unavailable`.

Evaluators that are down therefore deny traffic rather than open it. Deployments
that cannot tolerate this use the documented per-environment fail-open toggle,
and the receipts produced while it is active record that they did.

## Contract tests

[](#contract-tests)

Both in-tree evaluators (the built-in rules and the hook client) are tested
against this schema in `internal/policy/policy_test.go` and
`internal/server/server_test.go`, including the end-to-end path where a live
hook endpoint's verdict is rendered through the gateway's 403 response. An
out-of-tree evaluator should verify itself against the same cases: happy
allow, happy deny with corrective action, non-200, garbage body, timeout,
unknown verdict.
