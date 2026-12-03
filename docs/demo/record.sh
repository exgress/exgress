#!/usr/bin/env bash
# Re-render docs/demo/demo.gif using local `vhs` if installed, or via Docker
# (ghcr.io/charmbracelet/vhs) otherwise.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/../.." && pwd)"
BIN_DIR="$ROOT_DIR/.demo-bin"

cleanup() {
  rm -rf "$BIN_DIR"
}
trap cleanup EXIT

mkdir -p "$BIN_DIR"
chmod +x "$ROOT_DIR/docs/demo/demo-call" "$ROOT_DIR/docs/demo/setup.sh"

if command -v vhs >/dev/null 2>&1; then
  echo "Building native exgress and mock-services binaries..."
  (cd "$ROOT_DIR" && go build -o "$BIN_DIR/exgress" ./cmd/exgress)
  (cd "$ROOT_DIR" && go build -o "$BIN_DIR/mock-services" ./examples/local-demo/mock-services)
  echo "Recording docs/demo/demo.gif with local vhs..."
  (cd "$ROOT_DIR" && EXGRESS_DEMO_BIN="$BIN_DIR" EXGRESS_DEMO_CONFIG="$ROOT_DIR/docs/demo/exgress.yaml" vhs docs/demo/demo.tape)
else
  HOST_ARCH="$(uname -m)"
  case "$HOST_ARCH" in
    arm64|aarch64) TARGET_ARCH="arm64" ;;
    x86_64|amd64)  TARGET_ARCH="amd64" ;;
    *) echo "Unsupported arch: $HOST_ARCH" >&2; exit 1 ;;
  esac
  echo "Building static linux/$TARGET_ARCH binaries for VHS container..."
  (cd "$ROOT_DIR" && CGO_ENABLED=0 GOOS=linux GOARCH="$TARGET_ARCH" go build -o "$BIN_DIR/exgress" ./cmd/exgress)
  (cd "$ROOT_DIR" && CGO_ENABLED=0 GOOS=linux GOARCH="$TARGET_ARCH" go build -o "$BIN_DIR/mock-services" ./examples/local-demo/mock-services)
  echo "Recording docs/demo/demo.gif via ghcr.io/charmbracelet/vhs..."
  docker run --rm \
    -v "$ROOT_DIR:/workspace" \
    -w /workspace \
    -e EXGRESS_DEMO_BIN=/workspace/.demo-bin \
    -e EXGRESS_DEMO_CONFIG=/workspace/docs/demo/exgress.yaml \
    ghcr.io/charmbracelet/vhs docs/demo/demo.tape
fi

ls -lh "$ROOT_DIR/docs/demo/demo.gif"
