#!/usr/bin/env bash
set -euo pipefail

DEMO_DIR="/tmp/exgress-demo"
BIN_DIR="${EXGRESS_DEMO_BIN:-/workspace/.demo-bin}"
CONFIG_PATH="${EXGRESS_DEMO_CONFIG:-/workspace/docs/demo/exgress.yaml}"

if [ -d "$DEMO_DIR" ]; then
  for pidfile in "$DEMO_DIR"/*.pid; do
    [ -f "$pidfile" ] && kill "$(cat "$pidfile")" 2>/dev/null || true
  done
fi

rm -rf "$DEMO_DIR"
mkdir -p "$DEMO_DIR"

wait_health() {
  local name="$1"
  local url="$2"
  for _ in $(seq 1 40); do
    if "$BIN_DIR/mock-services" --mode=check --url="$url" 2>/dev/null; then
      return 0
    fi
    sleep 0.1
  done
  echo "ERROR: $name failed health check at $url" >&2
  return 1
}

"$BIN_DIR/mock-services" \
  --mode=idp \
  --addr=127.0.0.1:19000 \
  --aud=http://127.0.0.1:18080/v1/vendors/vercel/forward \
  --team=team_demo \
  --receipt-key-dir="$DEMO_DIR" \
  >"$DEMO_DIR/idp.log" 2>&1 &
echo $! >"$DEMO_DIR/idp.pid"

EXPECTED_API_KEY="sk_live_demo_real_key_never_in_sandbox" \
"$BIN_DIR/mock-services" \
  --mode=upstream \
  --addr=127.0.0.1:19001 \
  >"$DEMO_DIR/upstream.log" 2>&1 &
echo $! >"$DEMO_DIR/upstream.pid"

wait_health "mock-idp" "http://127.0.0.1:19000/healthz"

EXGRESS_STRIPE_SECRET_KEY="sk_live_demo_real_key_never_in_sandbox" \
"$BIN_DIR/exgress" serve -config "$CONFIG_PATH" \
  >"$DEMO_DIR/exgress.log" 2>&1 &
echo $! >"$DEMO_DIR/exgress.pid"

wait_health "exgress" "http://127.0.0.1:18080/healthz"

python3 -c 'import urllib.request; print(urllib.request.urlopen("http://127.0.0.1:19000/token?agent=payments-agent").read().decode(), end="")' >"$DEMO_DIR/oidc.token"
