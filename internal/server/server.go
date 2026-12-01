// Package server wires the pipeline together: vendor adapter → mapping →
// argument extraction → policy evaluation → credential injection → upstream
// forwarding → response rendering → receipt.
//
// Every exit writes its receipt; there is no code path that answers a request
// without recording it.
package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/exgress/exgress/internal/adapter/vercel"
	"github.com/exgress/exgress/internal/core"
	"github.com/exgress/exgress/internal/credentials"
	"github.com/exgress/exgress/internal/forwarder"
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
	resolver  *credentials.Resolver
	fwd       *forwarder.Forwarder
}

// New builds the server around one config. The vercel adapter is constructed
// here because it is stateless configuration plus a JWKS cache. A nil
// resolver means no credential provider is configured: static injected
// header values still work, placeholders deny.
func New(cfg core.Config, evaluator policy.Evaluator, rec *receipts.Writer, resolver *credentials.Resolver) *Server {
	if resolver == nil {
		resolver = credentials.NewResolver(cfg.PlaceholderPrefix())
	}
	return &Server{
		cfg:       cfg,
		adapter:   vercel.New(cfg),
		evaluator: evaluator,
		receipts:  rec,
		resolver:  resolver,
		fwd:       forwarder.New(forwarder.Options{}),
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
		s.deny(w, start, core.Identity{}, nil, core.Mapping{},
			core.NewDeny(core.CodeBodyTooLarge, bigBodyMsg(len(body))), nil)
		return
	}

	// 1. Vendor boundary: OIDC verification + normalization.
	ident, rec, d := s.adapter.VerifyAndNormalize(r, body)
	if !d.Allowed() {
		s.deny(w, start, ident, nil, core.Mapping{}, d, nil)
		return
	}

	// 2. Mapping: no policy for this host/path/method ⇒ fail closed.
	mapping, ok := s.cfg.MapRequest(&rec)
	if !ok {
		s.deny(w, start, ident, &rec, core.Mapping{},
			core.NewDeny(core.CodeUnmapped, unmappedMsg(rec.Host, rec.Method, rec.Path)), nil)
		return
	}

	// 2b. The mapping pins the upstream's scheme and port. A forwarded
	// scheme or port that disagrees is denied: the sandbox must not be able
	// to downgrade an upstream to cleartext (exposing the credential) or
	// move it to another port on the same host. The record is rewritten to
	// the mapping's values, so the forwarder never trusts the headers.
	if d := pinUpstream(&rec, mapping); !d.Allowed() {
		s.deny(w, start, ident, &rec, mapping, d, nil)
		return
	}

	// 3. Argument extraction: configured pointers must resolve.
	query, err := url.ParseQuery(rec.Query)
	if err != nil {
		s.deny(w, start, ident, &rec, mapping,
			core.NewDeny(core.CodeMalformedBody, "request query string is malformed: "+err.Error()), nil)
		return
	}
	args, d, _ := core.ExtractArguments(mapping, body, query)
	if !d.Allowed() {
		s.deny(w, start, ident, &rec, mapping, d, nil)
		return
	}

	// 4. Policy verdict.
	d = s.evaluator.Evaluate(ident, &rec, mapping, args)

	// 5. Shadow mode: record the would-have verdict, then forward as if
	// allowed. Enforce mode denies here.
	if !d.Allowed() {
		if !s.cfg.Shadow {
			s.deny(w, start, ident, &rec, mapping, d, args)
			return
		}
		s.forward(w, r, start, ident, &rec, mapping, d, args, true)
		return
	}

	s.forward(w, r, start, ident, &rec, mapping, d, args, false)
}

// deny writes the receipt and renders a structured denial. The receipt is
// written before the response so a crash between the two can only under-
// report a response, never produce an unrecorded one.
func (s *Server) deny(w http.ResponseWriter, start time.Time, ident core.Identity, rec *core.RequestRecord, mapping core.Mapping, d core.Decision, args map[string]any) {
	latency := time.Since(start)
	id := receipts.NewID()
	s.writeReceipt(id, start, latency, ident, rec, mapping.Tool, d, s.cfg.Shadow, args, 0)
	s.renderDeny(w, d, id)
}

func (s *Server) renderDeny(w http.ResponseWriter, d core.Decision, id string) {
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

// forward is the action path: resolve credentials, relay upstream, record.
// It is reached only with an allow verdict, or in shadow mode with a
// would-have denial.
func (s *Server) forward(w http.ResponseWriter, r *http.Request, start time.Time, ident core.Identity, rec *core.RequestRecord, mapping core.Mapping, d core.Decision, args map[string]any, shadow bool) {
	// 6. Credentials: resolved only now, after the verdict. Values stay
	// byte slices end to end and are zeroed on every exit from this
	// function, panics included. The forwarder zeroes them itself once the
	// request is written; zeroing an already-zeroed slice is harmless, so
	// the deferred pass is a backstop for paths that never reach it.
	injected := make(map[string][]byte, len(mapping.InjectHeaders))
	defer releaseAll(injected)
	for name, tmpl := range mapping.InjectHeaders {
		value, deny, denied := s.resolver.Resolve(tmpl)
		if denied {
			value.Release()
			s.deny(w, start, ident, rec, mapping, deny, args)
			return
		}
		injected[http.CanonicalHeaderKey(name)] = value.Bytes()
	}

	// 7. Upstream.
	decisionLatency := time.Since(start)
	res, err := s.fwd.Forward(r.Context(), w, rec, rec.Body, injected)
	id := receipts.NewID()
	if err == nil {
		// 8. Success: the upstream's answer is on its way to the sandbox.
		// The receipt records the policy verdict and the upstream status
		// together.
		s.writeReceipt(id, start, decisionLatency, ident, rec, mapping.Tool, d, shadow, args, res.StatusCode)
		return
	}

	if !errors.Is(err, forwarder.ErrUnavailable) {
		// Defensive: the forwarder classifies every failure as
		// ErrUnavailable; anything else is a bug, and still fails closed.
		err = forwarder.ErrUnavailable
	}

	if res.StatusCode != 0 {
		// An upstream response arrived and the relay broke while streaming
		// it. Distinguish who went away: the sandbox hanging up is not an
		// upstream failure, and recording one for a call that the upstream
		// completed (possibly a non-idempotent one) would be false evidence.
		if r.Context().Err() != nil {
			s.writeReceipt(id, start, time.Since(start), ident, rec, mapping.Tool, d, shadow, args, res.StatusCode)
			log.Printf("sandbox disconnected mid-response (receipt %s, upstream status %d)", id, res.StatusCode)
			return
		}
		log.Printf("upstream relay interrupted (receipt %s, upstream status %d): %v", id, res.StatusCode, err)
		up := core.NewDeny(core.CodeUpstreamUnavailable, "the upstream response was interrupted before it completed")
		s.writeReceipt(id, start, time.Since(start), ident, rec, mapping.Tool, up, shadow, args, res.StatusCode)
		return
	}

	// No upstream response reached us, so nothing has been written: render
	// the 502 ourselves. The cause goes to the operator's log — the
	// forwarder's description carries the upstream host and error class but
	// never a URL, a query, or a header value — and the receipt id ties the
	// log line to the decision.
	log.Printf("upstream unavailable (receipt %s): %v", id, err)
	up := core.NewDeny(core.CodeUpstreamUnavailable, "the upstream could not be reached; the request was not completed")
	s.writeReceipt(id, start, time.Since(start), ident, rec, mapping.Tool, up, shadow, args, 0)
	s.writeJSON(w, http.StatusBadGateway, denyBody{
		Code:    up.Code,
		Reason:  up.Reason,
		Receipt: id,
	})
}

// pinUpstream rewrites the record's scheme and port to the mapping's
// pinned values, denying when the forwarded headers disagree. A mapping
// defaults to https and the scheme's default port.
func pinUpstream(rec *core.RequestRecord, mapping core.Mapping) core.Decision {
	wantScheme := mapping.UpstreamScheme
	if wantScheme == "" {
		wantScheme = "https"
	}
	wantPort := mapping.UpstreamPort
	if wantPort == "" {
		wantPort = map[string]string{"https": "443", "http": "80"}[wantScheme]
	}

	forwardedScheme := rec.Scheme
	if forwardedScheme == "" {
		forwardedScheme = "https"
	}
	forwardedPort := rec.Port
	if forwardedPort == "" {
		forwardedPort = map[string]string{"https": "443", "http": "80"}[forwardedScheme]
	}

	if !strings.EqualFold(forwardedScheme, wantScheme) {
		return core.NewDeny(core.CodeUpstreamMismatch,
			fmt.Sprintf("forwarded scheme %q does not match the mapped upstream scheme %q; failing closed", forwardedScheme, wantScheme))
	}
	if forwardedPort != wantPort {
		return core.NewDeny(core.CodeUpstreamMismatch,
			fmt.Sprintf("forwarded port %q does not match the mapped upstream port %q; failing closed", forwardedPort, wantPort))
	}
	rec.Scheme = wantScheme
	rec.Port = wantPort
	return core.Decision{Verdict: core.Allow, Code: core.CodeOK}
}

func releaseAll(injected map[string][]byte) {
	for _, v := range injected {
		for i := range v {
			v[i] = 0
		}
	}
}

// SetForwarder replaces the upstream relay. Tests use it to point every
// upstream at a local server; production keeps the pooled default.
func (s *Server) SetForwarder(f *forwarder.Forwarder) {
	if f != nil {
		s.fwd = f
	}
}

func (s *Server) writeReceipt(id string, now time.Time, latency time.Duration, ident core.Identity, rec *core.RequestRecord, tool string, d core.Decision, shadow bool, args map[string]any, upstreamStatus int) {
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
		LatencyMS:        float64(latency.Microseconds()) / 1000.0,
		UpstreamStatus:   upstreamStatus,
	}
	if err := s.receipts.Append(record); err != nil {
		// Receipt write failures never change the verdict; they surface on
		// stderr for the operator. M3 makes the sink resilient.
		log.Printf("receipts: append failed: %v", err)
	}
}

// --- response bodies ----------------------------------------------------------

// denyBody is the structured denial the sandbox-side agent consumes. This
// schema is the hook protocol's verdict surface; golden-tested.
type denyBody struct {
	Code             string `json:"code"`
	Rule             string `json:"rule,omitempty"`
	Reason           string `json:"reason,omitempty"`
	CorrectiveAction string `json:"corrective_action,omitempty"`
	PolicyVersion    string `json:"policy_version,omitempty"`
	SnapshotID       string `json:"snapshot_id,omitempty"`
	Receipt          string `json:"receipt"`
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
