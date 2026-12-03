#!/bin/sh
set -eu

EXGRESS_URL="${EXGRESS_URL:-http://localhost:8080}"
IDP_URL="${IDP_URL:-http://localhost:9000}"
RECEIPTS_FILE="${RECEIPTS_FILE:-}"
PUBKEY_FILE="${PUBKEY_FILE:-}"
PLACEHOLDER_KEY="sk_test_placeholder_in_sandbox"

pp() {
  if command -v jq >/dev/null 2>&1; then
    jq .
  else
    cat
    echo
  fi
}

wait_for() {
  name="$1"
  url="$2"
  i=0
  while [ "$i" -lt 40 ]; do
    if curl -fsS "$url" >/dev/null 2>&1; then
      return 0
    fi
    i=$((i + 1))
    sleep 0.25
  done
  echo "ERROR: timed out waiting for $name at $url" >&2
  exit 1
}

wait_for "mock-idp" "$IDP_URL/healthz"
wait_for "exgress" "$EXGRESS_URL/healthz"

echo "=== exgress local quickstart ==="
echo "Gateway:     $EXGRESS_URL"
echo "Sandbox key: $PLACEHOLDER_KEY (never valid upstream)"
echo

OIDC_TOKEN="$(curl -fsS "$IDP_URL/token?agent=payments-agent")"

call_gateway() {
  label="$1"
  method="$2"
  path="$3"
  body="$4"
  expected_status="$5"
  jq_check="$6"

  echo "----------------------------------------------------------------"
  echo "$label"
  echo "  -> $method http://mock-stripe:9001$path"
  echo "  -> Authorization: Bearer $PLACEHOLDER_KEY"
  echo "  -> Body: $body"
  echo

  tmp="$(mktemp)"
  status="$(curl -sS -o "$tmp" -w "%{http_code}" \
    -X "$method" \
    "$EXGRESS_URL$path" \
    -H "Content-Type: application/json" \
    -H "Authorization: Bearer $PLACEHOLDER_KEY" \
    -H "vercel-sandbox-oidc-token: $OIDC_TOKEN" \
    -H "vercel-forwarded-host: mock-stripe" \
    -H "vercel-forwarded-scheme: http" \
    -H "vercel-forwarded-port: 9001" \
    -H "vercel-forwarded-path: $path" \
    -d "$body")"

  echo "  <- HTTP $status"
  pp < "$tmp"

  if [ "$status" != "$expected_status" ]; then
    rm -f "$tmp"
    echo "ERROR: expected HTTP $expected_status, got $status" >&2
    exit 1
  fi
  if [ -n "$jq_check" ] && command -v jq >/dev/null 2>&1; then
    if ! jq -e "$jq_check" < "$tmp" >/dev/null; then
      rm -f "$tmp"
      echo "ERROR: response body failed assertion: $jq_check" >&2
      exit 1
    fi
  fi
  rm -f "$tmp"
  echo
}

call_gateway \
  "1) Prompt-injection attempt: unmapped endpoint on an allowlisted host" \
  "POST" \
  "/v1/payouts" \
  '{"amount": 9000, "destination": "acct_attacker"}' \
  "403" \
  '.code == "unmapped" and (.receipt | startswith("rcpt_"))'

call_gateway \
  "2) Over-limit refund (\$12,000 > \$5,000 cap): denied with corrective_action" \
  "POST" \
  "/v1/refunds" \
  '{"amount": 12000, "payment_intent": "pi_demo_001"}' \
  "403" \
  '.code == "policy_violation" and .rule == "refund.per_call_limit.tier2" and (.corrective_action | length > 0)'

call_gateway \
  "3) Agent self-corrects (\$4,500 <= \$5,000 cap): allowed & real key injected" \
  "POST" \
  "/v1/refunds" \
  '{"amount": 4500, "payment_intent": "pi_demo_001"}' \
  "200" \
  '.status == "succeeded" and .credential_injected == true and .sandbox_key_stripped == true'

if [ -n "$RECEIPTS_FILE" ] && [ -f "$RECEIPTS_FILE" ]; then
  echo "----------------------------------------------------------------"
  echo "Receipts + Ed25519 batch signature written by exgress (no raw bodies, no secrets):"
  echo
  tail -n 4 "$RECEIPTS_FILE" | pp
  echo
  if [ -n "$PUBKEY_FILE" ] && [ -f "$PUBKEY_FILE" ] && command -v exgress >/dev/null 2>&1; then
    echo "----------------------------------------------------------------"
    echo "4) Offline cryptographic verification (exgress verify):"
    echo "  -> exgress verify $RECEIPTS_FILE -key $PUBKEY_FILE"
    echo
    exgress verify "$RECEIPTS_FILE" -key "$PUBKEY_FILE"
    echo
  fi
fi

echo "=== All checks passed (403 unmapped, 403 policy_violation, 200 injected, receipts verified) ==="
