package receipts

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"
)

// Golden vectors pinning the receipt canonical-hash implementation
// byte-for-byte: the `exgress.receipt.v1` domain prefix, sorted-key canonical
// JSON, json.Number token preservation, `hash`-field exclusion, and the strict
// decoder's rejections (duplicate keys, trailing bytes, non-objects). The
// receipts contract is shared across repos — principia-agent-kit's copied
// canonical.go (its docs/cli-design.md §7, decision D3) must satisfy the
// identical file, so any schema or canonicalization change regenerates
// vectors HERE first and both suites move together.
//
// Verification never re-derives the construction: each positive vector must
// satisfy sha256(stored canonical bytes) == stored digest (the canonical bytes
// ARE the hashed bytes) and hashRecordJSON(raw writer bytes) == stored digest
// (the real decode-and-hash pipeline). Regenerate with:
//
//	go test ./internal/receipts -run TestGoldenHashVectors -update

var updateGoldenVectors = flag.Bool("update", false, "rewrite testdata/hash_vectors.json from the current implementation")

type hashVector struct {
	Name       string `json:"name"`
	RecordJSON string `json:"record_json"` // raw writer bytes; number tokens preserved verbatim
	Canonical  string `json:"canonical"`   // domain-prefixed canonical bytes, exactly (empty when Rejects)
	Hash       string `json:"hash"`        // hashRecordJSON hex digest, hash field excluded (empty when Rejects)
	Rejects    bool   `json:"rejects"`     // the strict decoder must reject this input
}

type vectorInput struct {
	Name    string
	Record  string
	Rejects bool
}

// goldenVectorInputs holds raw receipt JSON exactly as the writer emits it:
// field set, JSON tags, and omitempty semantics per Record; identifier and
// digest values in generator shape (`chn_<16hex>`, `rcpt_<16hex>`, 64-hex
// request digests). Number tokens are written literally so preservation of
// e.g. 12000.50 is pinned, not re-derived. Allow receipts carry code "ok"
// (core.CodeOK); policy_violation is deny-only. The reject vectors pin the
// strict decoder's fail-closed refusals, which agent-kit's copy must match.
func goldenVectorInputs() []vectorInput {
	return []vectorInput{
		{
			Name: "minimal_shadow_allow",
			Record: `{"type":"receipt","chain_id":"chn_0123456789abcdef","seq":1,` +
				`"prev_hash":"0000000000000000000000000000000000000000000000000000000000000000",` +
				`"receipt_id":"rcpt_0123456789abcdef","time":"2026-12-03T05:00:00Z",` +
				`"identity":{"vendor":"vercel","account":"team_allowed","agent":"payments-agent","session":"sbx_1"},` +
				`"request_digest":"1f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a79881f2e3d4c5b6a7988",` +
				`"method":"POST","host":"api.stripe.com","path":"/v1/refunds",` +
				`"verdict":"allow","code":"ok","shadow":true,"latency_ms":0.4}`,
		},
		{
			Name: "full_deny_stamp",
			Record: `{"type":"receipt","chain_id":"chn_0123456789abcdef","seq":2,"attempt":1,` +
				`"prev_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",` +
				`"hash":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",` +
				`"receipt_id":"rcpt_fedcba9876543210","time":"2026-12-03T05:00:01.5Z",` +
				`"identity":{"vendor":"vercel","account":"team_allowed","agent":"payments-agent","session":"sbx_1",` +
				`"claims":{"team_id":"team_allowed","exp":1796272763}},` +
				`"request_digest":"9a8b7c6d5e4f02139a8b7c6d5e4f02139a8b7c6d5e4f02139a8b7c6d5e4f0213",` +
				`"method":"POST","host":"api.stripe.com","path":"/v1/refunds",` +
				`"tool":"stripe.create_refund","arguments":{"amount":12000.50,"payment_intent":"pi_1"},` +
				`"verdict":"deny","code":"policy_violation","rule":"refund.per_call_limit",` +
				`"reason":"retry with \"amount<=5000\"","corrective_action":"Retry with amount <= 5000.00",` +
				`"policy_version":"refund-policy-v1","snapshot_id":"snap-7","shadow":false,"latency_ms":12.5}`,
		},
		{
			// Identical to full_deny_stamp except the hash value itself: the
			// canonical bytes and digest must be unchanged — the hash field is
			// excluded from its own computation.
			Name: "hash_field_exclusion",
			Record: `{"type":"receipt","chain_id":"chn_0123456789abcdef","seq":2,"attempt":1,` +
				`"prev_hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",` +
				`"hash":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",` +
				`"receipt_id":"rcpt_fedcba9876543210","time":"2026-12-03T05:00:01.5Z",` +
				`"identity":{"vendor":"vercel","account":"team_allowed","agent":"payments-agent","session":"sbx_1",` +
				`"claims":{"team_id":"team_allowed","exp":1796272763}},` +
				`"request_digest":"9a8b7c6d5e4f02139a8b7c6d5e4f02139a8b7c6d5e4f02139a8b7c6d5e4f0213",` +
				`"method":"POST","host":"api.stripe.com","path":"/v1/refunds",` +
				`"tool":"stripe.create_refund","arguments":{"amount":12000.50,"payment_intent":"pi_1"},` +
				`"verdict":"deny","code":"policy_violation","rule":"refund.per_call_limit",` +
				`"reason":"retry with \"amount<=5000\"","corrective_action":"Retry with amount <= 5000.00",` +
				`"policy_version":"refund-policy-v1","snapshot_id":"snap-7","shadow":false,"latency_ms":12.5}`,
		},
		{
			Name: "float_token_preservation",
			Record: `{"type":"receipt","chain_id":"chn_0123456789abcdef","seq":3,` +
				`"prev_hash":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",` +
				`"receipt_id":"rcpt_1111222233334444","time":"2026-12-03T05:00:02Z",` +
				`"identity":{"vendor":"vercel","account":"team_allowed","agent":"payments-agent","session":"sbx_1"},` +
				`"request_digest":"0f1e2d3c4b5a69780f1e2d3c4b5a69780f1e2d3c4b5a69780f1e2d3c4b5a6978",` +
				`"method":"POST","host":"api.stripe.com","path":"/v1/charges",` +
				`"tool":"stripe.create_charge","arguments":{"amount":12000.50,"rate":0.100,"qty":3},` +
				`"verdict":"allow","code":"ok","policy_version":"refund-policy-v1",` +
				`"snapshot_id":"snap-7","shadow":false,"latency_ms":1.25,"upstream_status":402}`,
		},
		{
			Name: "big_integer_token",
			Record: `{"type":"receipt","chain_id":"chn_0123456789abcdef","seq":4,` +
				`"prev_hash":"dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",` +
				`"receipt_id":"rcpt_5555666677778888","time":"2026-12-03T05:00:03Z",` +
				`"identity":{"vendor":"vercel","account":"team_allowed","agent":"payments-agent","session":"sbx_1",` +
				`"claims":{"big":123456789012345678901234567890}},` +
				`"request_digest":"a1b2c3d4e5f60718a1b2c3d4e5f60718a1b2c3d4e5f60718a1b2c3d4e5f60718",` +
				`"method":"POST","host":"api.stripe.com","path":"/v1/refunds",` +
				`"verdict":"allow","code":"ok","shadow":false,"latency_ms":2}`,
		},
		{
			Name: "unicode_keys_and_values",
			Record: `{"type":"receipt","chain_id":"chn_0123456789abcdef","seq":5,` +
				`"prev_hash":"eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",` +
				`"receipt_id":"rcpt_9999aaaabbbbcccc","time":"2026-12-03T05:00:04Z",` +
				`"identity":{"vendor":"vercel","account":"team_allowed","agent":"payments-agent","session":"sbx_1"},` +
				`"request_digest":"778899aabbccddee778899aabbccddee778899aabbccddee778899aabbccddee",` +
				`"method":"POST","host":"api.stripe.com","path":"/v1/refunds",` +
				`"tool":"stripe.create_refund","arguments":{"café":"naïve—🚀","日本語":"値"},` +
				`"verdict":"allow","code":"ok","shadow":false,"latency_ms":3.5}`,
		},
		{
			Name: "nested_containers_sorted",
			Record: `{"type":"receipt","chain_id":"chn_0123456789abcdef","seq":6,` +
				`"prev_hash":"6666666666666666666666666666666666666666666666666666666666666666",` +
				`"receipt_id":"rcpt_ddddeeeeffff0000","time":"2026-12-03T05:00:05Z",` +
				`"identity":{"vendor":"vercel","account":"team_allowed","agent":"payments-agent","session":"sbx_1",` +
				`"claims":{"z":"last","a":2,"nested":{"m":["x",2,true,null],"b":1}}},` +
				`"request_digest":"5a4b3c2d1e0f9a8b5a4b3c2d1e0f9a8b5a4b3c2d1e0f9a8b5a4b3c2d1e0f9a8b",` +
				`"method":"POST","host":"api.stripe.com","path":"/v1/refunds",` +
				`"verdict":"allow","code":"ok","shadow":false,"latency_ms":4}`,
		},
		{
			// The writer omits an empty Arguments map (omitempty), but a
			// verifier must still canonicalize an explicit empty map: supplied
			// lines are decoded strictly, not re-marshaled.
			Name: "empty_arguments_canonicalization",
			Record: `{"type":"receipt","chain_id":"chn_0123456789abcdef","seq":7,` +
				`"prev_hash":"7777777777777777777777777777777777777777777777777777777777777777",` +
				`"receipt_id":"rcpt_1234cdef5678ab90","time":"2026-12-03T05:00:06Z",` +
				`"identity":{"vendor":"vercel","account":"team_allowed","agent":"payments-agent","session":"sbx_1"},` +
				`"request_digest":"0987654321fedcba0987654321fedcba0987654321fedcba0987654321fedcba",` +
				`"method":"POST","host":"api.stripe.com","path":"/v1/refunds",` +
				`"arguments":{},"verdict":"allow","code":"ok","shadow":false,"latency_ms":0.8}`,
		},
		{
			Name:    "reject_duplicate_key",
			Record:  `{"type":"receipt","chain_id":"chn_x","type":"signature"}`,
			Rejects: true,
		},
		{
			Name:    "reject_trailing_bytes",
			Record:  `{"type":"receipt"} trailing`,
			Rejects: true,
		},
		{
			Name:    "reject_non_object",
			Record:  `[1,2,3]`,
			Rejects: true,
		},
	}
}

// generateVector derives a vector from the current implementation (update
// mode only). Verification never calls this: the stored canonical bytes are
// checked against sha256 and the real hashRecordJSON pipeline, never against
// a re-derived construction.
func generateVector(t *testing.T, in vectorInput) hashVector {
	t.Helper()
	if in.Rejects {
		if _, err := hashRecordJSON([]byte(in.Record)); err == nil {
			t.Fatalf("input %q is marked Rejects but the decoder accepted it", in.Name)
		}
		return hashVector{Name: in.Name, RecordJSON: in.Record, Rejects: true}
	}
	obj, err := decodeStrictObject([]byte(in.Record))
	if err != nil {
		t.Fatalf("decodeStrictObject: %v", err)
	}
	withoutHash := make(map[string]any, len(obj))
	for k, v := range obj {
		if k == "hash" {
			continue
		}
		withoutHash[k] = v
	}
	var buf bytes.Buffer
	buf.WriteString(recordHashDomain)
	if err := writeCanonicalValue(&buf, withoutHash); err != nil {
		t.Fatalf("writeCanonicalValue: %v", err)
	}
	hash, err := hashCanonicalObject(obj)
	if err != nil {
		t.Fatalf("hashCanonicalObject: %v", err)
	}
	return hashVector{
		Name:       in.Name,
		RecordJSON: in.Record,
		Canonical:  buf.String(),
		Hash:       hash,
	}
}

func TestGoldenHashVectors(t *testing.T) {
	path := filepath.Join("testdata", "hash_vectors.json")

	if *updateGoldenVectors {
		var vectors []hashVector
		for _, in := range goldenVectorInputs() {
			vectors = append(vectors, generateVector(t, in))
		}
		data, err := json.MarshalIndent(vectors, "", "  ")
		if err != nil {
			t.Fatalf("marshal vectors: %v", err)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("create testdata: %v", err)
		}
		if err := os.WriteFile(path, append(data, '\n'), 0o644); err != nil {
			t.Fatalf("write vectors: %v", err)
		}
		t.Logf("wrote %d vectors to %s", len(vectors), path)
		return
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read vectors (generate with -update): %v", err)
	}
	var vectors []hashVector
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatalf("parse vectors: %v", err)
	}
	if len(vectors) != len(goldenVectorInputs()) {
		t.Fatalf("vector count %d != input count %d — the input set changed; regenerate with -update",
			len(vectors), len(goldenVectorInputs()))
	}
	for i, in := range goldenVectorInputs() {
		if vectors[i].Name != in.Name {
			t.Errorf("vector %d is %q, want %q (input order changed; regenerate with -update)", i, vectors[i].Name, in.Name)
		}
	}
	for _, v := range vectors {
		v := v
		t.Run(v.Name, func(t *testing.T) {
			got, err := hashRecordJSON([]byte(v.RecordJSON))
			if v.Rejects {
				if err == nil {
					t.Errorf("expected the strict decoder to reject this input, got digest %s", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("hashRecordJSON: %v", err)
			}
			// The stored canonical bytes are the hashed bytes: their digest
			// must equal the stored digest (independent of this package).
			sum := sha256.Sum256([]byte(v.Canonical))
			if hex.EncodeToString(sum[:]) != v.Hash {
				t.Errorf("stored canonical bytes do not hash to the stored digest")
			}
			// The real decode-and-hash pipeline must reproduce the digest.
			if got != v.Hash {
				t.Errorf("hashRecordJSON drifted\nwant: %s\n got: %s", v.Hash, got)
			}
		})
	}
}
