package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/exgress/exgress/internal/core"
	"github.com/exgress/exgress/internal/receipts"
)

func TestKeygenAndVerifyCLI(t *testing.T) {
	dir := t.TempDir()
	privPath := filepath.Join(dir, "signing.pem")
	pubPath := filepath.Join(dir, "signing.pub.pem")
	receiptsPath := filepath.Join(dir, "receipts.jsonl")

	// 1. keygen writes PKCS#8 private (0600) and PKIX public (0644).
	var out bytes.Buffer
	if err := runKeygen([]string{"-private", privPath, "-public", pubPath}, &out); err != nil {
		t.Fatalf("keygen failed: %v", err)
	}
	if !strings.Contains(out.String(), "ed25519_") {
		t.Fatalf("expected key fingerprint in keygen output, got %q", out.String())
	}
	info, err := os.Stat(privPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode = %o, want 0600", info.Mode().Perm())
	}
	// Second keygen without -force must refuse to overwrite.
	if err := runKeygen([]string{"-private", privPath, "-public", pubPath}, &out); err == nil {
		t.Fatal("keygen without -force must not overwrite existing key")
	}
	// -if-missing keeps existing valid pair intact.
	out.Reset()
	if err := runKeygen([]string{"-if-missing", "-private", privPath, "-public", pubPath}, &out); err != nil {
		t.Fatalf("keygen -if-missing failed when both exist: %v", err)
	}
	if !strings.Contains(out.String(), "keeping existing Ed25519 keypair") {
		t.Fatalf("expected keep message, got %q", out.String())
	}
	// -if-missing fails closed if only one half exists.
	halfPriv := filepath.Join(dir, "half.pem")
	halfPub := filepath.Join(dir, "half.pub.pem")
	if err := os.WriteFile(halfPriv, []byte("orphan"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := runKeygen([]string{"-if-missing", "-private", halfPriv, "-public", halfPub}, &out); err == nil {
		t.Fatal("keygen -if-missing must fail when only one key file exists")
	}
	// -if-missing fails closed if existing private and public keys do not match.
	otherPrivPath := filepath.Join(dir, "other.pem")
	otherPubPath := filepath.Join(dir, "other.pub.pem")
	if err := runKeygen([]string{"-private", otherPrivPath, "-public", otherPubPath}, &out); err != nil {
		t.Fatal(err)
	}
	if err := runKeygen([]string{"-if-missing", "-private", privPath, "-public", otherPubPath}, &out); err == nil {
		t.Fatal("keygen -if-missing must fail when private and public keys do not form a pair")
	}
	// Identical -private and -public paths must be rejected.
	if err := runKeygen([]string{"-private", privPath, "-public", privPath, "-force"}, &out); err == nil {
		t.Fatal("keygen must reject identical -private and -public paths")
	}
	// -force must tighten permissions on an existing looser-mode private key file.
	loosePriv := filepath.Join(dir, "loose.pem")
	loosePub := filepath.Join(dir, "loose.pub.pem")
	if err := os.WriteFile(loosePriv, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := runKeygen([]string{"-private", loosePriv, "-public", loosePub, "-force"}, &out); err != nil {
		t.Fatalf("keygen -force failed: %v", err)
	}
	if st, err := os.Stat(loosePriv); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("keygen -force must chmod private key to 0600, got mode=%o err=%v", st.Mode().Perm(), err)
	}

	// 2. Write signed receipts with the generated private key.
	priv, err := receipts.LoadPrivateKeyFile(privPath)
	if err != nil {
		t.Fatal(err)
	}
	w, err := receipts.OpenWithOptions(receiptsPath, receipts.Options{
		SigningKey:    priv,
		SignBatchSize: 2,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, amt := range []float64{12000, 4500, 100} {
		if err := w.Append(receipts.Record{
			Identity:  core.Identity{Vendor: "vercel", Account: "team_1", Session: "p/s"},
			Method:    "POST",
			Host:      "api.stripe.com",
			Path:      "/v1/refunds",
			Tool:      "stripe.create_refund",
			Arguments: map[string]any{"amount": amt},
			Verdict:   core.Allow,
			Code:      core.CodeOK,
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	// 3. `exgress verify <file> -key <pub>` (file BEFORE flag — matches usage).
	out.Reset()
	if err := runVerify([]string{receiptsPath, "-key", pubPath}, &out); err != nil {
		t.Fatalf("verify (file before -key) failed: %v", err)
	}
	if !strings.Contains(out.String(), "OK: verified 3 receipt(s) in 2 signed batch(es)") {
		t.Fatalf("unexpected verify output: %q", out.String())
	}

	// 4. `exgress verify -key <pub> -json <file>` (flags BEFORE file).
	out.Reset()
	if err := runVerify([]string{"-key", pubPath, "-json", receiptsPath}, &out); err != nil {
		t.Fatalf("verify (-json) failed: %v", err)
	}
	var res receipts.VerifyResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("verify -json output not valid JSON: %v", err)
	}
	if res.ReceiptCount != 3 || res.BatchCount != 2 || res.UnsignedTail != 0 {
		t.Fatalf("unexpected JSON verify result: %+v", res)
	}

	// 5. `--` preserves positional paths starting with `-`.
	dashName := "-dash-receipts.jsonl"
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	rawCopy, err := os.ReadFile(receiptsPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dashName, rawCopy, 0o640); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := runVerify([]string{"-key", pubPath, "--", dashName}, &out); err != nil {
		t.Fatalf("verify with `--` and leading-dash filename failed: %v", err)
	}

	// 6. Missing -key without -chain-only must fail closed.
	if err := runVerify([]string{receiptsPath}, &out); err == nil {
		t.Fatal("verify without -key must fail closed")
	}

	// 6. Tamper the file -> verify must fail.
	raw, err := os.ReadFile(receiptsPath)
	if err != nil {
		t.Fatal(err)
	}
	tampered := bytes.Replace(raw, []byte(`"amount":12000`), []byte(`"amount":4500`), 1)
	if err := os.WriteFile(receiptsPath, tampered, 0o640); err != nil {
		t.Fatal(err)
	}
	if err := runVerify([]string{receiptsPath, "-key", pubPath}, &out); err == nil {
		t.Fatal("tampered receipts file must fail verify")
	}
}

func TestVersionCLI(t *testing.T) {
	var out bytes.Buffer
	if err := runVersion(nil, &out); err != nil {
		t.Fatalf("version failed: %v", err)
	}
	if !strings.HasPrefix(out.String(), "exgress ") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	out.Reset()
	if err := runVersion([]string{"-json"}, &out); err != nil {
		t.Fatalf("version -json failed: %v", err)
	}
	var meta buildMetadata
	if err := json.Unmarshal(out.Bytes(), &meta); err != nil {
		t.Fatalf("version -json not valid JSON: %v", err)
	}
	if meta.Version == "" || meta.GoVersion == "" || meta.OS == "" || meta.Arch == "" {
		t.Fatalf("incomplete build metadata: %+v", meta)
	}

	if err := runVersion([]string{"extra"}, &out); err == nil {
		t.Fatal("version with positional args must fail")
	}
}
