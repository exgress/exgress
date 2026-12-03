package receipts

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"time"
)

const (
	// Domain separation prefixes prevent cross-type hash/signature confusion.
	recordHashDomain = "exgress.receipt.v1\n"
	batchSigDomain   = "exgress.batch.v1\n"
)

// GenesisHash is the prev_hash sentinel for seq 1 of a receipt chain.
const GenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// hashRecordJSON computes the canonical SHA-256 hex digest of a receipt JSON
// object, excluding the "hash" field itself. It parses strictly (rejecting
// duplicate object keys and trailing bytes) and preserves numeric tokens via
// json.Number so writer and verifier always hash identical canonical bytes,
// including any future additive fields.
func hashRecordJSON(raw []byte) (string, error) {
	obj, err := decodeStrictObject(raw)
	if err != nil {
		return "", err
	}
	return hashCanonicalObject(obj)
}

func hashCanonicalObject(obj map[string]any) (string, error) {
	// Copy top-level map without "hash" so callers' map stays intact.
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
		return "", err
	}
	sum := sha256.Sum256(buf.Bytes())
	return hex.EncodeToString(sum[:]), nil
}

// decodeStrictObject parses a single JSON object, rejecting duplicate keys at
// any nesting depth and rejecting trailing non-whitespace tokens.
func decodeStrictObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	val, err := decodeStrictValue(dec)
	if err != nil {
		return nil, err
	}
	// Reject any trailing token after the top-level object.
	if tok, err := dec.Token(); err != io.EOF {
		if err != nil {
			return nil, fmt.Errorf("trailing bytes after JSON object: %w", err)
		}
		return nil, fmt.Errorf("unexpected trailing JSON token %v", tok)
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("expected JSON object")
	}
	return obj, nil
}

func decodeStrictValue(dec *json.Decoder) (any, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return tok, nil
	}
	switch delim {
	case '{':
		m := make(map[string]any)
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := kTok.(string)
			if !ok {
				return nil, fmt.Errorf("expected object key string, got %T", kTok)
			}
			if _, exists := m[key]; exists {
				return nil, fmt.Errorf("duplicate JSON key %q", key)
			}
			v, err := decodeStrictValue(dec)
			if err != nil {
				return nil, err
			}
			m[key] = v
		}
		end, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if end != json.Delim('}') {
			return nil, fmt.Errorf("expected '}', got %v", end)
		}
		return m, nil
	case '[':
		var arr []any
		for dec.More() {
			v, err := decodeStrictValue(dec)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		end, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if end != json.Delim(']') {
			return nil, fmt.Errorf("expected ']', got %v", end)
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

func writeCanonicalValue(buf *bytes.Buffer, v any) error {
	switch x := v.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if x {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case string:
		b, err := json.Marshal(x)
		if err != nil {
			return err
		}
		buf.Write(b)
	case json.Number:
		s := x.String()
		if !json.Valid([]byte(s)) {
			return fmt.Errorf("invalid JSON number %q", s)
		}
		buf.WriteString(s)
	case []any:
		buf.WriteByte('[')
		for i, item := range x {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			kb, err := json.Marshal(k)
			if err != nil {
				return err
			}
			buf.Write(kb)
			buf.WriteByte(':')
			if err := writeCanonicalValue(buf, x[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("unsupported canonical JSON value type %T", v)
	}
	return nil
}

// batchSigningPayload constructs the exact domain-separated byte string signed
// by Ed25519 for a batch checkpoint. Every structural field of the batch is
// bound explicitly without JSON formatting ambiguity.
func batchSigningPayload(sig BatchSignature) []byte {
	var buf bytes.Buffer
	buf.WriteString(batchSigDomain)
	buf.WriteString(sig.ChainID)
	buf.WriteByte('\n')
	buf.WriteString(strconv.FormatUint(sig.BatchSeq, 10))
	buf.WriteByte('\n')
	buf.WriteString(strconv.FormatUint(sig.FromSeq, 10))
	buf.WriteByte('\n')
	buf.WriteString(strconv.FormatUint(sig.ToSeq, 10))
	buf.WriteByte('\n')
	buf.WriteString(strconv.FormatUint(sig.RecordCount, 10))
	buf.WriteByte('\n')
	buf.WriteString(sig.FirstHash)
	buf.WriteByte('\n')
	buf.WriteString(sig.LastHash)
	buf.WriteByte('\n')
	buf.WriteString(sig.SignedAt.UTC().Format(time.RFC3339Nano))
	buf.WriteByte('\n')
	buf.WriteString(sig.KeyID)
	buf.WriteByte('\n')
	buf.WriteString(sig.Algorithm)
	buf.WriteByte('\n')
	return buf.Bytes()
}
