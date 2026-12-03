// Package receipts records every decision the gateway makes as an append-only,
// SHA-256 hash-chained JSONL log with optional Ed25519 batch checkpoint
// signatures and offline verification (`exgress verify`).
//
// The record schema is strictly additive: no raw bodies and no secrets ever
// enter a receipt, by construction.
package receipts

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/exgress/exgress/internal/core"
)

const (
	// TypeReceipt marks a decision receipt line in the JSONL stream.
	TypeReceipt = "receipt"
	// TypeSignature marks an Ed25519 batch checkpoint signature line.
	TypeSignature = "signature"

	// DefaultSignBatchSize is the default number of decision receipts signed
	// together per Ed25519 checkpoint batch.
	DefaultSignBatchSize = 100

	// SyncBatch fsyncs the receipts file when each batch signature is written
	// and on Flush/Close (the default).
	SyncBatch = "batch"
	// SyncAlways fsyncs the receipts file after every single receipt append.
	SyncAlways = "always"
)

// Options configures a receipts Writer.
type Options struct {
	// SigningKey enables Ed25519 batch checkpoint signatures when non-nil.
	// Writer copies the key bytes and zeroes its copy on Close.
	SigningKey ed25519.PrivateKey
	// SignBatchSize controls how many receipts trigger an automatic batch
	// signature. Zero or negative defaults to DefaultSignBatchSize (100).
	SignBatchSize int
	// SyncPolicy selects durability vs latency: SyncBatch (default) or
	// SyncAlways.
	SyncPolicy string
}

// Record is one decision receipt. Fields must never be removed or repurposed;
// additive changes only (receipts are evidence).
type Record struct {
	RecordType       string         `json:"type"`
	ChainID          string         `json:"chain_id"`
	Seq              uint64         `json:"seq"`
	Attempt          uint64         `json:"attempt,omitempty"`
	PrevHash         string         `json:"prev_hash"`
	Hash             string         `json:"hash,omitempty"`
	ReceiptID        string         `json:"receipt_id"`
	Time             time.Time      `json:"time"`
	Identity         core.Identity  `json:"identity"`
	RequestDigest    string         `json:"request_digest"`
	Method           string         `json:"method"`
	Host             string         `json:"host"`
	Path             string         `json:"path"`
	Tool             string         `json:"tool,omitempty"`
	Arguments        map[string]any `json:"arguments,omitempty"`
	Verdict          core.Verdict   `json:"verdict"`
	Code             string         `json:"code"`
	Rule             string         `json:"rule,omitempty"`
	Reason           string         `json:"reason,omitempty"`
	CorrectiveAction string         `json:"corrective_action,omitempty"`
	PolicyVersion    string         `json:"policy_version,omitempty"`
	SnapshotID       string         `json:"snapshot_id,omitempty"`
	Shadow           bool           `json:"shadow"`
	LatencyMS        float64        `json:"latency_ms"`
	// UpstreamStatus is the upstream API's HTTP status when the request was
	// forwarded, zero otherwise. Alongside Verdict it distinguishes "allowed
	// and the API answered 402" from "denied by policy".
	UpstreamStatus int `json:"upstream_status,omitempty"`
}

// BatchSignature is an Ed25519 checkpoint covering a contiguous range
// [FromSeq..ToSeq] of hash-chained decision receipts.
type BatchSignature struct {
	RecordType  string    `json:"type"`
	ChainID     string    `json:"chain_id"`
	BatchSeq    uint64    `json:"batch_seq"`
	FromSeq     uint64    `json:"from_seq"`
	ToSeq       uint64    `json:"to_seq"`
	RecordCount uint64    `json:"record_count"`
	FirstHash   string    `json:"first_hash"`
	LastHash    string    `json:"last_hash"`
	SignedAt    time.Time `json:"signed_at"`
	KeyID       string    `json:"key_id"`
	Algorithm   string    `json:"algorithm"`
	Signature   string    `json:"signature"`
}

type attemptKey struct {
	session string
	tool    string
}

// Writer appends hash-chained receipts and periodic Ed25519 batch signatures.
// Safe for concurrent use.
type Writer struct {
	mu     sync.Mutex
	f      *os.File
	path   string
	closed bool

	chainID  string
	seq      uint64
	lastHash string

	attempts map[attemptKey]uint64

	privKey          ed25519.PrivateKey
	keyID            string
	batchSize        int
	syncPolicy       string
	batchSeq         uint64
	lastSignedSeq    uint64
	pendingFirstSeq  uint64
	pendingFirstHash string
	pendingCount     int
}

// Open opens (creating if needed) the receipts file for appending with default
// options (hash-chained, unsigned).
func Open(path string) (*Writer, error) {
	return OpenWithOptions(path, Options{})
}

// OpenWithOptions opens the receipts file for appending. If the file already
// exists and is non-empty, OpenWithOptions verifies the existing hash chain
// and resumes sequence numbering, chain_id, attempt counters, and pending
// unsigned state cleanly — failing closed if the existing file is corrupted.
func OpenWithOptions(path string, opts Options) (*Writer, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("create receipts dir: %w", err)
		}
	}

	batchSize := opts.SignBatchSize
	if batchSize <= 0 {
		batchSize = DefaultSignBatchSize
	}
	syncPolicy := opts.SyncPolicy
	if syncPolicy == "" {
		syncPolicy = SyncBatch
	}
	if syncPolicy != SyncBatch && syncPolicy != SyncAlways {
		return nil, fmt.Errorf("invalid receipts sync policy %q (expected %q or %q)", syncPolicy, SyncBatch, SyncAlways)
	}

	var privCopy ed25519.PrivateKey
	var kid string
	if len(opts.SigningKey) > 0 {
		if len(opts.SigningKey) != ed25519.PrivateKeySize {
			return nil, fmt.Errorf("invalid Ed25519 private key length %d", len(opts.SigningKey))
		}
		privCopy = make(ed25519.PrivateKey, ed25519.PrivateKeySize)
		copy(privCopy, opts.SigningKey)
		pub, _ := privCopy.Public().(ed25519.PublicKey)
		kid = KeyID(pub)
	}

	w := &Writer{
		path:       path,
		chainID:    NewChainID(),
		lastHash:   GenesisHash,
		attempts:   make(map[attemptKey]uint64),
		privKey:    privCopy,
		keyID:      kid,
		batchSize:  batchSize,
		syncPolicy: syncPolicy,
	}

	if info, err := os.Stat(path); err == nil && info.Size() > 0 {
		if err := w.recoverExisting(path); err != nil {
			ZeroPrivateKey(w.privKey)
			return nil, fmt.Errorf("existing receipts file %s failed chain check (rotate or archive before restarting): %w", path, err)
		}
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		ZeroPrivateKey(w.privKey)
		return nil, fmt.Errorf("stat receipts file: %w", err)
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		ZeroPrivateKey(w.privKey)
		return nil, fmt.Errorf("open receipts file: %w", err)
	}
	w.f = f
	return w, nil
}

// recoverExisting verifies an existing non-empty receipts file and restores
// chain continuation state so restarts never reset seq/prev_hash or fork the
// chain.
func (w *Writer) recoverExisting(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	var pub ed25519.PublicKey
	if len(w.privKey) > 0 {
		pub, _ = w.privKey.Public().(ed25519.PublicKey)
	}
	state, err := scanStream(f, VerifyOptions{
		PublicKey:         pub,
		ChainOnly:         true,
		AllowUnsignedTail: true,
	})
	if err != nil {
		return err
	}
	w.chainID = state.chainID
	w.seq = state.lastSeq
	w.lastHash = state.lastHash
	w.batchSeq = state.batchCount
	w.lastSignedSeq = state.lastSignedSeq
	w.attempts = state.attempts
	if state.lastSignedSeq < state.lastSeq {
		w.pendingFirstSeq = state.lastSignedSeq + 1
		w.pendingFirstHash = state.unsignedHashes[w.pendingFirstSeq]
		w.pendingCount = int(state.lastSeq - state.lastSignedSeq)
	}
	return nil
}

// Append writes one hash-chained decision receipt. When a signing key is
// configured and the pending unsigned count reaches SignBatchSize, Append also
// writes an Ed25519 batch signature checkpoint and fsyncs the file.
//
// If the underlying file write fails, in-memory chain state is NOT advanced so
// subsequent writes cannot produce a dangling prev_hash.
func (w *Writer) Append(r Record) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return fmt.Errorf("append receipt: writer is closed")
	}

	r.RecordType = TypeReceipt
	r.ChainID = w.chainID
	if r.ReceiptID == "" {
		r.ReceiptID = NewID()
	}
	if r.Time.IsZero() {
		r.Time = time.Now().UTC()
	} else {
		r.Time = r.Time.UTC()
	}

	nextSeq := w.seq + 1
	r.Seq = nextSeq
	r.PrevHash = w.lastHash
	r.Hash = ""

	var ak attemptKey
	var nextAttempt uint64
	trackAttempt := r.Attempt == 0 && r.Tool != "" && r.Identity.Session != ""
	if trackAttempt {
		ak = attemptKey{session: r.Identity.Session, tool: r.Tool}
		nextAttempt = w.attempts[ak] + 1
		r.Attempt = nextAttempt
	}

	noHash, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("encode receipt for hashing: %w", err)
	}
	digest, err := hashRecordJSON(noHash)
	if err != nil {
		return fmt.Errorf("hash receipt: %w", err)
	}
	r.Hash = digest

	line, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("encode receipt: %w", err)
	}
	if _, err := w.f.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("append receipt: %w", err)
	}

	// Commit chain state only after the record bytes are written.
	w.seq = nextSeq
	w.lastHash = digest
	if trackAttempt {
		w.attempts[ak] = nextAttempt
	}
	if w.pendingCount == 0 {
		w.pendingFirstSeq = nextSeq
		w.pendingFirstHash = digest
	}
	w.pendingCount++

	if w.privKey != nil && w.pendingCount >= w.batchSize {
		if err := w.writeBatchSignatureLocked(); err != nil {
			return err
		}
		if err := w.f.Sync(); err != nil {
			return fmt.Errorf("sync receipts after batch signature: %w", err)
		}
		return nil
	}
	if w.syncPolicy == SyncAlways {
		if err := w.f.Sync(); err != nil {
			return fmt.Errorf("sync receipts: %w", err)
		}
	}
	return nil
}

// Flush signs any pending unsigned receipts (when a signing key is configured)
// and fsyncs the receipts file.
func (w *Writer) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	if w.privKey != nil && w.pendingCount > 0 {
		if err := w.writeBatchSignatureLocked(); err != nil {
			return err
		}
	}
	if err := w.f.Sync(); err != nil {
		return fmt.Errorf("sync receipts: %w", err)
	}
	return nil
}

func (w *Writer) writeBatchSignatureLocked() error {
	if w.privKey == nil || w.pendingCount == 0 {
		return nil
	}
	nextBatch := w.batchSeq + 1
	sig := BatchSignature{
		RecordType:  TypeSignature,
		ChainID:     w.chainID,
		BatchSeq:    nextBatch,
		FromSeq:     w.pendingFirstSeq,
		ToSeq:       w.seq,
		RecordCount: w.seq - w.pendingFirstSeq + 1,
		FirstHash:   w.pendingFirstHash,
		LastHash:    w.lastHash,
		SignedAt:    time.Now().UTC(),
		KeyID:       w.keyID,
		Algorithm:   "ed25519",
	}
	rawSig := ed25519.Sign(w.privKey, batchSigningPayload(sig))
	sig.Signature = base64.StdEncoding.EncodeToString(rawSig)

	line, err := json.Marshal(sig)
	if err != nil {
		return fmt.Errorf("encode batch signature: %w", err)
	}
	if _, err := w.f.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("append batch signature: %w", err)
	}

	w.batchSeq = nextBatch
	w.lastSignedSeq = w.seq
	w.pendingCount = 0
	w.pendingFirstSeq = 0
	w.pendingFirstHash = ""
	return nil
}

// Close flushes any remaining unsigned receipts with a final Ed25519 batch
// signature, fsyncs the file, zeroes the signing private key in memory, and
// closes the sink. Safe to call more than once.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	defer ZeroPrivateKey(w.privKey)

	var firstErr error
	if w.privKey != nil && w.pendingCount > 0 {
		if err := w.writeBatchSignatureLocked(); err != nil {
			firstErr = err
		}
	}
	if err := w.f.Sync(); err != nil && firstErr == nil {
		firstErr = fmt.Errorf("sync receipts on close: %w", err)
	}
	if err := w.f.Close(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// Path returns the receipts file location.
func (w *Writer) Path() string { return w.path }

// ChainID returns the chain identifier for this receipts stream.
func (w *Writer) ChainID() string { return w.chainID }

// KeyID returns the signing public key fingerprint, or "" if unsigned.
func (w *Writer) KeyID() string { return w.keyID }

// NewID mints a receipt id: rcpt_<16 hex chars>.
func NewID() string {
	return "rcpt_" + randomHex8()
}

// NewChainID mints a chain id: chn_<16 hex chars>.
func NewChainID() string {
	return "chn_" + randomHex8()
}

func randomHex8() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failure is effectively unrecoverable; ids must stay
		// unique, so panic loudly rather than mint duplicates.
		panic(fmt.Errorf("receipt id entropy: %w", err))
	}
	return hex.EncodeToString(b[:])
}
