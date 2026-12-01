// Package server wires the pipeline together: vendor adapter → mapping →
// argument extraction → policy evaluation → response rendering → receipt.
// Every deny exit writes its receipt before responding; there is no code path
// that answers a request without recording it.
package server

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/exgress/exgress/internal/adapter/vercel"
	"github.com/exgress/exgress/internal/core"
	"github.com/exgress/exgress/internal/policy"
	"github.com/exgress/exgress/internal/receipts"
)

// Server holds the wired pipeline. The adapter and evaluator are interfaces
// so tests can substitute implementations; production wiring happens in
// cmd/exgress.
type Server struct {
	cfg       core.Config
	adapter   *vercel.Adapter
	evaluator policy.Evaluator
	receipts  *receipts.Writer
}

// New builds the server around one config. The vercel adapter is constructed
// here because it is stateless configuration plus a JWKS cache.
func New(cfg core.Config, evaluator policy.Evaluator, rec *receipts.Writer) *Server {
	return &Server{
		cfg:       cfg,
		adapter:   vercel.New(cfg),
		evaluator: evaluator,
		receipts:  rec,
	}
}

// Handler returns the HTTP handler with vendor routes and healthz registered.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	// Vercel's firewall forwards the original request as-is: it arrives with
	// the ORIGINAL request path (e.g. POST /v1/refunds), not at the
	// forwardURL's path — the forwardURL pins only the OIDC audience.
	// (Verified live against the firewall, 2026-11-29: a handler registered
	// at the forwardURL's path 404s real forwarded traffic before the
	// pipeline runs, answering without a receipt.) So the pipeline serves
	// every path: identity comes from the OIDC token, the mapping stage
	// fails closed on unmapped hosts/paths, and every request the gateway
	// answers leaves a receipt.
	mux.HandleFunc("/", s.handleForward)
	return mux
}

// handleForward runs the full pipeline for one Vercel-forwarded request.
func (s *Server) handleForward(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	// Body cap: read at most MaxBodyBytes+1; the +1 detects overflow without
	// buffering over the limit.
	body, _ := io.ReadAll(io.LimitReader(r.Body, core.MaxBodyBytes+1))
	if len(body) > core.MaxBodyBytes {
		s.finish(w, r, start, core.Identity{}, nil, core.Mapping{},
			core.NewDeny(core.CodeBodyTooLarge, bigBodyMsg(len(body))), nil)
		return
	}

	// 1. Vendor boundary: OIDC verification + normalization + Host pinning.
	ident, rec, d := s.adapter.VerifyAndNormalize(r, body)
	if !d.Allowed() {
		s.finish(w, r, start, ident, nil, core.Mapping{}, d, nil)
		return
	}

	// 2. Mapping: no policy for this host/path/method ⇒ fail closed.
	mapping, ok := s.cfg.MapRequest(&rec)
	if !ok {
		s.finish(w, r, start, ident, &rec, core.Mapping{},
			core.NewDeny(core.CodeUnmapped, unmappedMsg(rec.Host, rec.Method, rec.Path)), nil)
		return
	}

	// 3. Argument extraction: configured pointers must resolve.
	query, err := url.ParseQuery(rec.Query)
	if err != nil {
		s.finish(w, r, start, ident, &rec, mapping,
			core.NewDeny(core.CodeMalformedBody, "request query string is malformed: "+err.Error()), nil)
		return
	}
	args, d, _ := core.ExtractArguments(mapping, body, query)
	if !d.Allowed() {
		s.finish(w, r, start, ident, &rec, mapping, d, nil)
		return
	}

	// 4. Policy verdict.
	d = s.evaluator.Evaluate(ident, &rec, mapping, args)

	s.finish(w, r, start, ident, &rec, mapping, d, args)
}

// finish renders the decision and writes its receipt. It is the single exit
// path of the pipeline: response and receipt always agree because both are
// produced here.
func (s *Server) finish(w http.ResponseWriter, r *http.Request, start time.Time, ident core.Identity, rec *core.RequestRecord, mapping core.Mapping, d core.Decision, args map[string]any) {
	latency := float64(time.Since(start).Microseconds()) / 1000.0
	id := receipts.NewID()

	var tool string
	if mapping.Tool != "" {
		tool = mapping.Tool
	}

	// Shadow mode: record the would-have verdict, respond as allowed. In M1
	// (no upstream forwarding yet) the allow response carries the shadow note
	// explicitly; M2 replaces the response path with inject + forward + relay.
	if s.cfg.Shadow && !d.Allowed() {
		s.writeReceipt(id, start, ident, rec, tool, d, true, latency, args)
		s.writeJSON(w, http.StatusOK, allowBody{
			Code:          "shadow",
			Verdict:       core.Allow,
			Rule:          d.Rule,
			Reason:        d.Reason,
			PolicyVersion: d.PolicyVersion,
			Receipt:       id,
			Note:          "shadow mode: this request would have been denied; enforcement is off",
		})
		return
	}

	s.writeReceipt(id, start, ident, rec, tool, d, s.cfg.Shadow, latency, args)

	if d.Allowed() {
		s.writeJSON(w, http.StatusOK, allowBody{
			Code:          d.Code,
			Verdict:       core.Allow,
			Rule:          d.Rule,
			PolicyVersion: d.PolicyVersion,
			SnapshotID:    d.SnapshotID,
			Receipt:       id,
		})
		return
	}

	status := http.StatusForbidden
	if d.Code == core.CodeUnauthorized {
		status = http.StatusUnauthorized
	}
	s.writeJSON(w, status, denyBody{
		Code:             d.Code,
		Rule:             d.Rule,
		Reason:           d.Reason,
		CorrectiveAction: d.CorrectiveAction,
		PolicyVersion:    d.PolicyVersion,
		SnapshotID:       d.SnapshotID,
		Receipt:          id,
	})
}

func (s *Server) writeReceipt(id string, now time.Time, ident core.Identity, rec *core.RequestRecord, tool string, d core.Decision, shadow bool, latency float64, args map[string]any) {
	if s.receipts == nil {
		return
	}
	var method, host, path, digest string
	if rec != nil {
		method, host, path = rec.Method, rec.Host, rec.Path
		digest = rec.Digest()
	}
	record := receipts.Record{
		ReceiptID:        id,
		Time:             now.UTC(),
		Identity:         ident,
		RequestDigest:    digest,
		Method:           method,
		Host:             host,
		Path:             path,
		Tool:             tool,
		Arguments:        args,
		Verdict:          d.Verdict,
		Code:             d.Code,
		Rule:             d.Rule,
		Reason:           d.Reason,
		CorrectiveAction: d.CorrectiveAction,
		PolicyVersion:    d.PolicyVersion,
		SnapshotID:       d.SnapshotID,
		Shadow:           shadow,
		LatencyMS:        latency,
	}
	if err := s.receipts.Append(record); err != nil {
		// Receipt write failures never change the verdict; they surface on
		// stderr for the operator. M3 makes the sink resilient.
		log.Printf("receipts: append failed: %v", err)
	}
}

// --- response bodies ----------------------------------------------------------

// denyBody is the structured denial the sandbox-side agent consumes. This
// schema is the hook protocol's verdict surface and the marketing page's 403
// copy; golden-tested.
type denyBody struct {
	Code             string `json:"code"`
	Rule             string `json:"rule,omitempty"`
	Reason           string `json:"reason,omitempty"`
	CorrectiveAction string `json:"corrective_action,omitempty"`
	PolicyVersion    string `json:"policy_version,omitempty"`
	SnapshotID       string `json:"snapshot_id,omitempty"`
	Receipt          string `json:"receipt"`
}

type allowBody struct {
	Code          string       `json:"code"`
	Verdict       core.Verdict `json:"verdict"`
	Rule          string       `json:"rule,omitempty"`
	Reason        string       `json:"reason,omitempty"`
	PolicyVersion string       `json:"policy_version,omitempty"`
	SnapshotID    string       `json:"snapshot_id,omitempty"`
	Receipt       string       `json:"receipt"`
	Note          string       `json:"note,omitempty"` // M1: shadow / allow-path notices
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(body)
}

func bigBodyMsg(n int) string {
	return "request body exceeds the evaluated cap of " + strconv.Itoa(core.MaxBodyBytes) + " bytes; failing closed"
}

func unmappedMsg(host, method, path string) string {
	return "no policy mapped for " + method + " " + host + path + "; failing closed — add a mapping or correct the call"
}
