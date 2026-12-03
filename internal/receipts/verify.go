package receipts

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// VerifyOptions controls offline verification of a receipts JSONL stream.
type VerifyOptions struct {
	// PublicKey verifies Ed25519 batch signatures. Required unless ChainOnly
	// is true (fail-closed default: callers cannot skip signature verification
	// accidentally).
	PublicKey ed25519.PublicKey
	// ChainOnly verifies the SHA-256 hash chain and sequence continuity without
	// requiring Ed25519 batch signatures. If PublicKey is also provided, any
	// signatures present are still cryptographically verified.
	ChainOnly bool
	// AllowUnsignedTail permits trailing receipts after the last valid batch
	// signature (useful when inspecting a live gateway's file mid-batch).
	AllowUnsignedTail bool
}

// VerifyResult summarizes a verified receipts stream.
type VerifyResult struct {
	ChainID        string `json:"chain_id"`
	ReceiptCount   uint64 `json:"receipt_count"`
	BatchCount     uint64 `json:"batch_count"`
	SignedReceipts uint64 `json:"signed_receipts"`
	UnsignedTail   uint64 `json:"unsigned_tail"`
	FirstSeq       uint64 `json:"first_seq"`
	LastSeq        uint64 `json:"last_seq"`
	LastHash       string `json:"last_hash"`
	KeyID          string `json:"key_id,omitempty"`
}

type scanState struct {
	chainID        string
	receiptCount   uint64
	batchCount     uint64
	lastSeq        uint64
	lastHash       string
	lastSignedSeq  uint64
	unsignedHashes map[uint64]string
	attempts       map[attemptKey]uint64
	keyID          string
}

// VerifyFile verifies a receipts JSONL file offline.
func VerifyFile(path string, opts VerifyOptions) (VerifyResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return VerifyResult{}, fmt.Errorf("open receipts file: %w", err)
	}
	defer f.Close()
	return Verify(f, opts)
}

// Verify checks every record's canonical SHA-256 hash, chain continuity,
// sequence numbering, and Ed25519 batch checkpoint signatures.
func Verify(r io.Reader, opts VerifyOptions) (VerifyResult, error) {
	if !opts.ChainOnly && len(opts.PublicKey) == 0 {
		return VerifyResult{}, fmt.Errorf("public key is required (pass -key <pubkey.pem>, or -chain-only to verify the hash chain without signatures)")
	}
	if len(opts.PublicKey) > 0 && len(opts.PublicKey) != ed25519.PublicKeySize {
		return VerifyResult{}, fmt.Errorf("invalid Ed25519 public key length %d", len(opts.PublicKey))
	}

	st, err := scanStream(r, opts)
	if err != nil {
		return VerifyResult{}, err
	}

	unsignedTail := st.lastSeq - st.lastSignedSeq
	if !opts.ChainOnly {
		if st.batchCount == 0 {
			return VerifyResult{}, fmt.Errorf("no batch signatures found covering %d receipt(s)", st.receiptCount)
		}
		if unsignedTail > 0 && !opts.AllowUnsignedTail {
			return VerifyResult{}, fmt.Errorf("receipts %d..%d (%d trailing receipt(s)) are not covered by a signature (pass -allow-unsigned-tail for a live file)",
				st.lastSignedSeq+1, st.lastSeq, unsignedTail)
		}
	}

	return VerifyResult{
		ChainID:        st.chainID,
		ReceiptCount:   st.receiptCount,
		BatchCount:     st.batchCount,
		SignedReceipts: st.lastSignedSeq,
		UnsignedTail:   unsignedTail,
		FirstSeq:       1,
		LastSeq:        st.lastSeq,
		LastHash:       st.lastHash,
		KeyID:          st.keyID,
	}, nil
}

func scanStream(r io.Reader, opts VerifyOptions) (*scanState, error) {
	st := &scanState{
		lastHash:       GenesisHash,
		unsignedHashes: make(map[uint64]string),
		attempts:       make(map[attemptKey]uint64),
	}
	var expectedKeyID string
	if len(opts.PublicKey) > 0 {
		expectedKeyID = KeyID(opts.PublicKey)
	}

	sc := bufio.NewScanner(r)
	// Support large receipt lines (up to 4 MiB) without silent truncation.
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)

	lineNum := 0
	for sc.Scan() {
		lineNum++
		raw := bytes.TrimSpace(sc.Bytes())
		if len(raw) == 0 {
			continue
		}

		obj, err := decodeStrictObject(raw)
		if err != nil {
			return nil, fmt.Errorf("line %d: malformed JSON: %w", lineNum, err)
		}
		recType, _ := obj["type"].(string)

		switch recType {
		case TypeReceipt:
			if err := verifyReceiptLine(lineNum, raw, obj, st); err != nil {
				return nil, err
			}
		case TypeSignature:
			if err := verifySignatureLine(lineNum, raw, opts, expectedKeyID, st); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("line %d: unknown or missing record type %q", lineNum, recType)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read receipts stream: %w", err)
	}
	if st.receiptCount == 0 {
		return nil, fmt.Errorf("receipts stream contains no decision receipts")
	}
	return st, nil
}

func verifyReceiptLine(lineNum int, raw []byte, obj map[string]any, st *scanState) error {
	var rec Record
	if err := json.Unmarshal(raw, &rec); err != nil {
		return fmt.Errorf("line %d: decode receipt: %w", lineNum, err)
	}
	if rec.ChainID == "" {
		return fmt.Errorf("line %d: receipt missing chain_id", lineNum)
	}
	if st.chainID == "" {
		st.chainID = rec.ChainID
	} else if rec.ChainID != st.chainID {
		return fmt.Errorf("line %d: chain_id mismatch: got %q, expected %q", lineNum, rec.ChainID, st.chainID)
	}

	wantSeq := st.lastSeq + 1
	if rec.Seq != wantSeq {
		return fmt.Errorf("line %d: sequence gap or reorder: got seq %d, expected %d", lineNum, rec.Seq, wantSeq)
	}
	if rec.PrevHash != st.lastHash {
		return fmt.Errorf("line %d (seq %d): broken hash chain: prev_hash %q does not match prior hash %q",
			lineNum, rec.Seq, rec.PrevHash, st.lastHash)
	}
	if rec.Hash == "" {
		return fmt.Errorf("line %d (seq %d): receipt missing hash", lineNum, rec.Seq)
	}

	// Recompute canonical SHA-256 over the exact object fields (minus "hash").
	// Using hashCanonicalObject guarantees any tamper to any field — including
	// additive fields outside Record — invalidates the hash.
	computed, err := hashCanonicalObject(obj)
	if err != nil {
		return fmt.Errorf("line %d (seq %d): compute canonical hash: %w", lineNum, rec.Seq, err)
	}
	if computed != rec.Hash {
		return fmt.Errorf("line %d (seq %d): receipt tampered: hash %q does not match recomputed %q",
			lineNum, rec.Seq, rec.Hash, computed)
	}

	st.receiptCount++
	st.lastSeq = rec.Seq
	st.lastHash = rec.Hash
	st.unsignedHashes[rec.Seq] = rec.Hash

	if rec.Tool != "" && rec.Identity.Session != "" {
		ak := attemptKey{session: rec.Identity.Session, tool: rec.Tool}
		if rec.Attempt > st.attempts[ak] {
			st.attempts[ak] = rec.Attempt
		} else if rec.Attempt == 0 {
			st.attempts[ak]++
		}
	}
	return nil
}

func verifySignatureLine(lineNum int, raw []byte, opts VerifyOptions, expectedKeyID string, st *scanState) error {
	var sig BatchSignature
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&sig); err != nil {
		return fmt.Errorf("line %d: decode batch signature: %w", lineNum, err)
	}
	if st.chainID == "" {
		return fmt.Errorf("line %d: batch signature appeared before any receipt", lineNum)
	}
	if sig.ChainID != st.chainID {
		return fmt.Errorf("line %d: batch signature chain_id %q does not match %q", lineNum, sig.ChainID, st.chainID)
	}

	wantBatch := st.batchCount + 1
	if sig.BatchSeq != wantBatch {
		return fmt.Errorf("line %d: batch_seq gap or reorder: got %d, expected %d", lineNum, sig.BatchSeq, wantBatch)
	}

	wantFrom := st.lastSignedSeq + 1
	if sig.FromSeq != wantFrom {
		return fmt.Errorf("line %d (batch %d): non-contiguous batch start: got from_seq %d, expected %d",
			lineNum, sig.BatchSeq, sig.FromSeq, wantFrom)
	}
	if sig.ToSeq < sig.FromSeq || sig.ToSeq > st.lastSeq {
		return fmt.Errorf("line %d (batch %d): invalid batch range [%d..%d] (latest seq is %d)",
			lineNum, sig.BatchSeq, sig.FromSeq, sig.ToSeq, st.lastSeq)
	}
	wantCount := sig.ToSeq - sig.FromSeq + 1
	if sig.RecordCount != wantCount {
		return fmt.Errorf("line %d (batch %d): record_count %d does not match range [%d..%d] (%d)",
			lineNum, sig.BatchSeq, sig.RecordCount, sig.FromSeq, sig.ToSeq, wantCount)
	}

	firstHash, okFirst := st.unsignedHashes[sig.FromSeq]
	lastHash, okLast := st.unsignedHashes[sig.ToSeq]
	if !okFirst || sig.FirstHash != firstHash {
		return fmt.Errorf("line %d (batch %d): first_hash %q does not match seq %d hash %q",
			lineNum, sig.BatchSeq, sig.FirstHash, sig.FromSeq, firstHash)
	}
	if !okLast || sig.LastHash != lastHash {
		return fmt.Errorf("line %d (batch %d): last_hash %q does not match seq %d hash %q",
			lineNum, sig.BatchSeq, sig.LastHash, sig.ToSeq, lastHash)
	}
	if sig.Algorithm != "ed25519" {
		return fmt.Errorf("line %d (batch %d): unsupported signature algorithm %q", lineNum, sig.BatchSeq, sig.Algorithm)
	}
	if sig.SignedAt.IsZero() {
		return fmt.Errorf("line %d (batch %d): missing signed_at timestamp", lineNum, sig.BatchSeq)
	}

	if len(opts.PublicKey) > 0 {
		if sig.KeyID != expectedKeyID {
			return fmt.Errorf("line %d (batch %d): key_id %q does not match provided public key %q",
				lineNum, sig.BatchSeq, sig.KeyID, expectedKeyID)
		}
		rawSig, err := base64.StdEncoding.DecodeString(sig.Signature)
		if err != nil || len(rawSig) != ed25519.SignatureSize {
			return fmt.Errorf("line %d (batch %d): malformed Ed25519 signature", lineNum, sig.BatchSeq)
		}
		if !ed25519.Verify(opts.PublicKey, batchSigningPayload(sig), rawSig) {
			return fmt.Errorf("line %d (batch %d): invalid Ed25519 signature over receipts [%d..%d]",
				lineNum, sig.BatchSeq, sig.FromSeq, sig.ToSeq)
		}
		st.keyID = expectedKeyID
	} else if st.keyID == "" {
		st.keyID = sig.KeyID
	}

	// Clear verified hashes from memory so verification memory stays O(batch_size).
	for seq := sig.FromSeq; seq <= sig.ToSeq; seq++ {
		delete(st.unsignedHashes, seq)
	}
	st.batchCount = sig.BatchSeq
	st.lastSignedSeq = sig.ToSeq
	return nil
}
