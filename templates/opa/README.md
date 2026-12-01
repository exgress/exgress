# OPA evaluator mode

exgress can use [OPA](https://www.openpolicyagent.org/) as its policy
evaluator — the gateway and OPA run as two servers, and exgress adapts the
[hook protocol](../../docs/hook-spec.md) to OPA's Data API for you. No shim
required.

## 1. Write the policy

Your Rego policy receives the full hook request as `input` — `input.identity`,
`input.request` (method/host/path/tool/digest), `input.arguments` — and must
**produce a verdict document** matching the hook schema. Save as
`exgress/policy/verdict.rego` (path = the OPA document path):

```rego
package exgress.policy

# The verdict document. Producing nothing (undefined) is also valid —
# exgress treats it as default-deny and fails closed.
verdict := {"verdict": "allow"} if {
	input.request.tool == "stripe.create_refund"
	input.arguments.amount <= 5000
}

verdict := {
	"verdict": "deny",
	"rule": "refund.per_call_limit.tier2",
	"reason": sprintf("refund of %v exceeds the per-call cap of 5000", [input.arguments.amount]),
	"corrective_action": "retry with amount <= 5000, or route to tier-1 approval",
	"policy_version": "opa-bundle-v1",
} if {
	input.request.tool == "stripe.create_refund"
	input.arguments.amount > 5000
}
```

The fields the gateway understands: `verdict` (`"allow"`/`"deny"`, required),
`rule`, `reason`, `corrective_action` (recommended on deny — it is what the
agent's retry loop reads), `policy_version`, `snapshot_id`.

## 2. Run OPA

```sh
opa run --server --addr https://0.0.0.0:8181 --tls-cert ... --tls-private-key ... exgress/
```

Enable authentication (`--authentication=token` with a bearer token or
`--tls-ca-cert-file` for mTLS) — the endpoint decides production traffic.

## 3. Point exgress at it

```yaml
evaluator_url: https://opa.internal.example.com:8181
evaluator_token: your-opa-bearer-token
evaluator_mode: opa
evaluator_opa_path: exgress/policy/verdict
evaluator_timeout_ms: 250
```

exgress wraps each hook request as `{"input": …}`, POSTs to
`/v1/data/exgress/policy/verdict`, unwraps `{"result": …}`, and validates the
verdict. OPA's `undefined` (no `result`) is a fail-closed deny — matching
OPA's own default-deny idiom. Transport errors and timeouts deny fail-closed
with `evaluator_unavailable`, exactly as in native mode.
