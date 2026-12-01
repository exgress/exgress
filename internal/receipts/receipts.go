// Package receipts records every decision the gateway makes. M1 ships the
// append-only JSONL sink with receipt IDs; M3 upgrades the same records to a
// record-to-record hash chain with Ed25519 batch signatures and the
// `exgress verify` command. The record schema is the stable part: no raw
// bodies and no secrets ever enter a receipt, by construction.
package receipts

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/exgress/exgress/internal/core"
)

// Record is one decision receipt. Fields must never be removed or repurposed;
// additive changes only (receipts are evidence).
type Record struct {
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

// Writer appends receipts. Safe for concurrent use.
type Writer struct {
	mu   sync.Mutex
	f    *os.File
	path string
}

// Open opens (creating if needed) the receipts file for appending.
func Open(path string) (*Writer, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("create receipts dir: %w", err)
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return nil, fmt.Errorf("open receipts file: %w", err)
	}
	return &Writer{f: f, path: path}, nil
}

// Append writes one record. A receipts write failure is logged to stderr and
// the decision still stands — but the gateway keeps running; M3 makes the
// sink resilient (chain + signing + fsync policy).
func (w *Writer) Append(r Record) error {
	if r.ReceiptID == "" {
		r.ReceiptID = NewID()
	}
	line, err := json.Marshal(r)
	if err != nil {
		return fmt.Errorf("encode receipt: %w", err)
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, err := w.f.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("append receipt: %w", err)
	}
	return nil
}

// Close flushes and closes the sink.
func (w *Writer) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.f.Close()
}

// Path returns the receipts file location.
func (w *Writer) Path() string { return w.path }

// NewID mints a receipt id: rcpt_<16 hex chars>.
func NewID() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		// crypto/rand failure is effectively unrecoverable; ids must stay
		// unique, so panic loudly rather than mint duplicates.
		panic(fmt.Errorf("receipt id entropy: %w", err))
	}
	return "rcpt_" + hex.EncodeToString(b[:])
}
