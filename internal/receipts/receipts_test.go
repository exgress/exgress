package receipts

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/exgress/exgress/internal/core"
)

func sampleRecord(amount float64, verdict core.Verdict, code, session string) Record {
	return Record{
		Time: time.Date(2026, 12, 3, 5, 0, 0, 0, time.UTC),
		Identity: core.Identity{
			Vendor:  "vercel",
			Account: "team_allowed",
			Agent:   "payments-agent",
			Session: session,
			Claims:  map[string]any{"team_id": "team_allowed", "exp": 1796272763},
		},
		RequestDigest: "deadbeef",
		Method:        "POST",
		Host:          "api.stripe.com",
		Path:          "/v1/refunds",
		Tool:          "stripe.create_refund",
		Arguments:     map[string]any{"amount": amount, "payment_intent": "pi_1"},
		Verdict:       verdict,
		Code:          code,
		PolicyVersion: "policy-v1",
	}
}

func TestHashChainAndAttempts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	w, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Append(sampleRecord(12000, core.Deny, core.CodePolicyViolation, "prj_1/sbx_1")); err != nil {
		t.Fatal(err)
	}
	if err := w.Append(sampleRecord(4500, core.Allow, core.CodeOK, "prj_1/sbx_1")); err != nil {
		t.Fatal(err)
	}
	if err := w.Append(sampleRecord(100, core.Allow, core.CodeOK, "prj_1/sbx_2")); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	// Verify chain-only succeeds.
	res, err := VerifyFile(path, VerifyOptions{ChainOnly: true})
	if err != nil {
		t.Fatalf("chain-only verify failed: %v", err)
	}
	if res.ReceiptCount != 3 || res.LastSeq != 3 || res.ChainID == "" {
		t.Fatalf("unexpected result: %+v", res)
	}

	// Default verify (without key and without ChainOnly) must fail closed.
	if _, err := VerifyFile(path, VerifyOptions{}); err == nil {
		t.Fatal("verify without key and without ChainOnly must fail closed")
	}

	// Inspect lines: GenesisHash, prev_hash linking, attempt counters per session.
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := bytes.Split(bytes.TrimSpace(raw), []byte("\n"))
	if len(lines) != 3 {
		t.Fatalf("expected 3 lines, got %d", len(lines))
	}
	var recs [3]Record
	for i, l := range lines {
		if err := json.Unmarshal(l, &recs[i]); err != nil {
			t.Fatalf("line %d: %v", i+1, err)
		}
	}
	if recs[0].PrevHash != GenesisHash || recs[0].Seq != 1 || recs[0].Attempt != 1 {
		t.Fatalf("rec 0: %+v", recs[0])
	}
	if recs[1].PrevHash != recs[0].Hash || recs[1].Seq != 2 || recs[1].Attempt != 2 {
		t.Fatalf("rec 1: %+v", recs[1])
	}
	if recs[2].PrevHash != recs[1].Hash || recs[2].Seq != 3 || recs[2].Attempt != 1 {
		t.Fatalf("rec 2 (different session must reset attempt to 1): %+v", recs[2])
	}
}

func TestBatchSigningAndOfflineVerify(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	w, err := OpenWithOptions(path, Options{
		SigningKey:    priv,
		SignBatchSize: 3,
		SyncPolicy:    SyncBatch,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Write 7 records: batches [1..3] and [4..6] sign automatically, leaving [7]
	// as an unsigned tail until Close().
	for i := 1; i <= 7; i++ {
		if err := w.Append(sampleRecord(float64(i*100), core.Allow, core.CodeOK, "prj_1/sbx_1")); err != nil {
			t.Fatal(err)
		}
	}

	// Mid-run (before Close): default verify rejects the 1 unsigned trailing record.
	if _, err := VerifyFile(path, VerifyOptions{PublicKey: pub}); err == nil {
		t.Fatal("expected failure on unsigned trailing receipt before Close")
	}
	// With AllowUnsignedTail, live inspection passes and reports exact tail count.
	liveRes, err := VerifyFile(path, VerifyOptions{PublicKey: pub, AllowUnsignedTail: true})
	if err != nil {
		t.Fatalf("live verify with AllowUnsignedTail failed: %v", err)
	}
	if liveRes.BatchCount != 2 || liveRes.SignedReceipts != 6 || liveRes.UnsignedTail != 1 {
		t.Fatalf("unexpected live result: %+v", liveRes)
	}

	// Close flushes final batch [7..7] and zeroes writer's private key copy.
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	for i, b := range w.privKey {
		if b != 0 {
			t.Fatalf("writer private key byte %d not zeroed on Close", i)
		}
	}

	// Strict offline verification now passes completely.
	res, err := VerifyFile(path, VerifyOptions{PublicKey: pub})
	if err != nil {
		t.Fatalf("strict offline verify failed: %v", err)
	}
	if res.ReceiptCount != 7 || res.BatchCount != 3 || res.SignedReceipts != 7 || res.UnsignedTail != 0 {
		t.Fatalf("unexpected final result: %+v", res)
	}
	if res.KeyID != KeyID(pub) {
		t.Fatalf("key_id = %q, want %q", res.KeyID, KeyID(pub))
	}

	// Wrong public key must fail.
	otherPub, _, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyFile(path, VerifyOptions{PublicKey: otherPub}); err == nil {
		t.Fatal("verification with wrong public key must fail")
	}
}

func TestRestartContinuationAndCrashRecovery(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")

	// First run writes 4 records (batchSize=3 -> batch [1..3] signed, seq 4 unsigned)
	// and simulates an ungraceful crash by closing only the underlying fd without Close().
	w1, err := OpenWithOptions(path, Options{SigningKey: priv, SignBatchSize: 3})
	if err != nil {
		t.Fatal(err)
	}
	chainID := w1.ChainID()
	for i := 0; i < 4; i++ {
		if err := w1.Append(sampleRecord(float64(i+1)*10, core.Allow, core.CodeOK, "prj_1/sbx_1")); err != nil {
			t.Fatal(err)
		}
	}
	// Simulate crash (no final batch signature written).
	_ = w1.f.Close()

	// Second run reopens the same file: must recover chainID, seq=4, attempt=4,
	// and pending unsigned record [4].
	w2, err := OpenWithOptions(path, Options{SigningKey: priv, SignBatchSize: 3})
	if err != nil {
		t.Fatalf("restart open failed: %v", err)
	}
	if w2.ChainID() != chainID {
		t.Fatalf("restart changed chain_id: got %q, want %q", w2.ChainID(), chainID)
	}
	// Append 2 more records -> pending reaches 3 ([4..6]) and triggers batch 2.
	for i := 0; i < 2; i++ {
		if err := w2.Append(sampleRecord(float64(i+5)*10, core.Allow, core.CodeOK, "prj_1/sbx_1")); err != nil {
			t.Fatal(err)
		}
	}
	if err := w2.Close(); err != nil {
		t.Fatal(err)
	}

	res, err := VerifyFile(path, VerifyOptions{PublicKey: pub})
	if err != nil {
		t.Fatalf("combined post-restart file failed verify: %v", err)
	}
	if res.ReceiptCount != 6 || res.BatchCount != 2 || res.SignedReceipts != 6 || res.UnsignedTail != 0 {
		t.Fatalf("unexpected combined result: %+v", res)
	}

	// Reopening with a DIFFERENT signing key must fail closed rather than mixing keys.
	_, otherPriv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWithOptions(path, Options{SigningKey: otherPriv}); err == nil {
		t.Fatal("reopening a signed chain with a different key must fail closed")
	}

	// Reopening a corrupted file must fail startup.
	corruptPath := filepath.Join(t.TempDir(), "corrupt.jsonl")
	if err := os.WriteFile(corruptPath, []byte(`{"type":"receipt","seq":1}`+"\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenWithOptions(corruptPath, Options{SigningKey: priv}); err == nil {
		t.Fatal("opening corrupted receipts file must fail closed")
	}
}

func TestTamperDetection(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	makeSignedFile := func(t *testing.T) []byte {
		t.Helper()
		p := filepath.Join(t.TempDir(), "receipts.jsonl")
		w, err := OpenWithOptions(p, Options{SigningKey: priv, SignBatchSize: 2, SyncPolicy: SyncAlways})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Append(sampleRecord(12000, core.Deny, core.CodePolicyViolation, "prj_1/sbx_1")); err != nil {
			t.Fatal(err)
		}
		if err := w.Append(sampleRecord(4500, core.Allow, core.CodeOK, "prj_1/sbx_1")); err != nil {
			t.Fatal(err)
		}
		if err := w.Append(sampleRecord(1000, core.Allow, core.CodeOK, "prj_1/sbx_1")); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}

	base := makeSignedFile(t)
	if _, err := Verify(bytes.NewReader(base), VerifyOptions{PublicKey: pub}); err != nil {
		t.Fatalf("baseline signed stream must verify: %v", err)
	}

	tests := []struct {
		name   string
		tamper func([]byte) []byte
	}{
		{
			name: "edit amount in receipt body",
			tamper: func(b []byte) []byte {
				return bytes.Replace(b, []byte(`"amount":12000`), []byte(`"amount":4500`), 1)
			},
		},
		{
			name: "flip verdict deny to allow",
			tamper: func(b []byte) []byte {
				return bytes.Replace(b, []byte(`"verdict":"deny"`), []byte(`"verdict":"allow"`), 1)
			},
		},
		{
			name: "flip shadow false to true",
			tamper: func(b []byte) []byte {
				return bytes.Replace(b, []byte(`"shadow":false`), []byte(`"shadow":true`), 1)
			},
		},
		{
			name: "inject additive field into receipt",
			tamper: func(b []byte) []byte {
				return bytes.Replace(b, []byte(`"shadow":false`), []byte(`"shadow":false,"extra":"tampered"`), 1)
			},
		},
		{
			name: "inject duplicate JSON key",
			tamper: func(b []byte) []byte {
				return bytes.Replace(b, []byte(`"amount":12000`), []byte(`"amount":4500,"amount":12000`), 1)
			},
		},
		{
			name: "delete first receipt (gap)",
			tamper: func(b []byte) []byte {
				lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
				return append(bytes.Join(lines[1:], []byte("\n")), '\n')
			},
		},
		{
			name: "swap first two receipts (reorder)",
			tamper: func(b []byte) []byte {
				lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
				lines[0], lines[1] = lines[1], lines[0]
				return append(bytes.Join(lines, []byte("\n")), '\n')
			},
		},
		{
			name: "truncate final batch signature",
			tamper: func(b []byte) []byte {
				lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
				return append(bytes.Join(lines[:len(lines)-1], []byte("\n")), '\n')
			},
		},
		{
			name: "corrupt Ed25519 signature bytes",
			tamper: func(b []byte) []byte {
				lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
				var sig BatchSignature
				_ = json.Unmarshal(lines[len(lines)-1], &sig)
				raw, _ := base64.StdEncoding.DecodeString(sig.Signature)
				raw[0] ^= 0xff
				sig.Signature = base64.StdEncoding.EncodeToString(raw)
				lines[len(lines)-1], _ = json.Marshal(sig)
				return append(bytes.Join(lines, []byte("\n")), '\n')
			},
		},
		{
			name: "tamper batch signed_at timestamp",
			tamper: func(b []byte) []byte {
				lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
				var sig BatchSignature
				_ = json.Unmarshal(lines[len(lines)-1], &sig)
				sig.SignedAt = sig.SignedAt.Add(time.Second)
				lines[len(lines)-1], _ = json.Marshal(sig)
				return append(bytes.Join(lines, []byte("\n")), '\n')
			},
		},
		{
			name: "strip key_id on signature",
			tamper: func(b []byte) []byte {
				lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
				var sig BatchSignature
				_ = json.Unmarshal(lines[len(lines)-1], &sig)
				sig.KeyID = ""
				lines[len(lines)-1], _ = json.Marshal(sig)
				return append(bytes.Join(lines, []byte("\n")), '\n')
			},
		},
		{
			name: "inject unknown field into signature line",
			tamper: func(b []byte) []byte {
				lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
				last := lines[len(lines)-1]
				lines[len(lines)-1] = bytes.Replace(last, []byte(`"algorithm":"ed25519"`), []byte(`"algorithm":"ed25519","unsigned_note":"injected"`), 1)
				return append(bytes.Join(lines, []byte("\n")), '\n')
			},
		},
		{
			name: "re-hash modified chain without valid signature",
			tamper: func(b []byte) []byte {
				lines := bytes.Split(bytes.TrimSpace(b), []byte("\n"))
				// Modify line 0, recompute its hash, and fix line 1's prev_hash+hash,
				// leaving batch 1 signature untouched: signature must catch it!
				var r0, r1 Record
				_ = json.Unmarshal(lines[0], &r0)
				_ = json.Unmarshal(lines[1], &r1)
				r0.Arguments["amount"] = 1.0
				r0.Hash = ""
				raw0, _ := json.Marshal(r0)
				r0.Hash, _ = hashRecordJSON(raw0)
				lines[0], _ = json.Marshal(r0)

				r1.PrevHash = r0.Hash
				r1.Hash = ""
				raw1, _ := json.Marshal(r1)
				r1.Hash, _ = hashRecordJSON(raw1)
				lines[1], _ = json.Marshal(r1)
				return append(bytes.Join(lines, []byte("\n")), '\n')
			},
		},
		{
			name:   "empty stream",
			tamper: func([]byte) []byte { return nil },
		},
		{
			name: "unknown record type",
			tamper: func(b []byte) []byte {
				return append(b, []byte(`{"type":"bogus"}`+"\n")...)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tampered := tt.tamper(append([]byte(nil), base...))
			if _, err := Verify(bytes.NewReader(tampered), VerifyOptions{PublicKey: pub}); err == nil {
				t.Fatalf("tampered stream (%s) unexpectedly passed verification", tt.name)
			}
		})
	}
}

func TestKeyPEMAndEnvRoundTrip(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	privPEM, err := EncodePrivateKeyPEM(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM, err := EncodePublicKeyPEM(pub)
	if err != nil {
		t.Fatal(err)
	}

	gotPriv, err := ParsePrivateKeyPEM(privPEM)
	if err != nil || !bytes.Equal(gotPriv, priv) {
		t.Fatalf("ParsePrivateKeyPEM mismatch: %v", err)
	}
	gotPub, err := ParsePublicKeyPEM(pubPEM)
	if err != nil || !bytes.Equal(gotPub, pub) {
		t.Fatalf("ParsePublicKeyPEM mismatch: %v", err)
	}

	// LoadPrivateKeyEnv accepts raw PEM, escaped \n PEM, and base64-encoded PEM.
	t.Setenv("TEST_EXG_KEY_RAW", string(privPEM))
	if k, err := LoadPrivateKeyEnv("TEST_EXG_KEY_RAW"); err != nil || !bytes.Equal(k, priv) {
		t.Fatalf("raw env key failed: %v", err)
	}
	t.Setenv("TEST_EXG_KEY_ESC", strings.ReplaceAll(string(privPEM), "\n", `\n`))
	if k, err := LoadPrivateKeyEnv("TEST_EXG_KEY_ESC"); err != nil || !bytes.Equal(k, priv) {
		t.Fatalf("escaped env key failed: %v", err)
	}
	t.Setenv("TEST_EXG_KEY_B64", base64.StdEncoding.EncodeToString(privPEM))
	if k, err := LoadPrivateKeyEnv("TEST_EXG_KEY_B64"); err != nil || !bytes.Equal(k, priv) {
		t.Fatalf("base64 env key failed: %v", err)
	}
	if _, err := LoadPrivateKeyEnv("TEST_EXG_KEY_MISSING"); err == nil {
		t.Fatal("missing env var must error")
	}

	// ZeroPrivateKey wipes all bytes.
	ZeroPrivateKey(gotPriv)
	for i, b := range gotPriv {
		if b != 0 {
			t.Fatalf("byte %d not zeroed", i)
		}
	}
}

func TestConcurrentAppendAndSigning(t *testing.T) {
	pub, priv, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "receipts.jsonl")
	w, err := OpenWithOptions(path, Options{
		SigningKey:    priv,
		SignBatchSize: 17,
	})
	if err != nil {
		t.Fatal(err)
	}

	const goroutines = 16
	const perGoroutine = 20
	var wg sync.WaitGroup
	errCh := make(chan error, goroutines*perGoroutine)
	for g := 0; g < goroutines; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < perGoroutine; i++ {
				if err := w.Append(sampleRecord(float64(id*100+i), core.Allow, core.CodeOK, "prj_1/sbx_concurrent")); err != nil {
					errCh <- err
				}
			}
		}(g)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent append failed: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	res, err := VerifyFile(path, VerifyOptions{PublicKey: pub})
	if err != nil {
		t.Fatalf("concurrent signed file failed verify: %v", err)
	}
	if res.ReceiptCount != goroutines*perGoroutine || res.SignedReceipts != goroutines*perGoroutine || res.UnsignedTail != 0 {
		t.Fatalf("unexpected concurrent result: %+v", res)
	}
	if res.KeyID != KeyID(pub) {
		t.Fatalf("key_id mismatch: %+v", res)
	}
	_ = ed25519.PublicKeySize
}
