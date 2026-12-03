// Package bench implements the R-series gateway-leg benchmarks and replay
// determinism verification (see docs/benchmarks.md).
//
// Standard Go benchmarks:
//
//	go test -bench=. -benchmem ./internal/bench
//
// Full R-series percentile report (n >= 10,000 per leg):
//
//	EXGRESS_BENCH_REPORT=1 go test -v -run TestRSeriesPercentiles ./internal/bench
package bench

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/exgress/exgress/internal/adapter/vercel"
	"github.com/exgress/exgress/internal/core"
	"github.com/exgress/exgress/internal/credentials"
	"github.com/exgress/exgress/internal/forwarder"
	"github.com/exgress/exgress/internal/policy"
	"github.com/exgress/exgress/internal/receipts"
	"github.com/exgress/exgress/internal/server"
	"github.com/exgress/exgress/internal/testutil"
)

const (
	benchAud       = "https://gw.example.com/v1/vendors/vercel/forward"
	benchAllowBody = `{"amount":4500,"payment_intent":"pi_bench_001"}`
	benchDenyBody  = `{"amount":12000,"payment_intent":"pi_bench_001"}`
)

const benchConfigYAML = `
forward_url: https://gw.example.com/v1/vendors/vercel/forward
allowed_teams: [team_bench]
policy_version: bench-v1
receipts_sign_batch_size: 100
receipts_sync: batch
credentials:
  static:
    env:
      STRIPE_KEY: EXG_BENCH_STRIPE_KEY
mappings:
  - host: api.stripe.com
    path_prefix: /v1/refunds
    method: POST
    tool: stripe.create_refund
    arguments:
      - name: amount
        from_body: amount
      - name: payment_intent
        from_body: payment_intent
    inject_headers:
      Authorization: Bearer ${exgress.secrets.STRIPE_KEY}
    upstream_scheme: http
    rules:
      - name: refund.per_call_limit.tier2
        type: numeric_max
        argument: amount
        max: 5000
        reason: "Refund exceeds the per-call limit for this agent."
        corrective_action: "Retry with amount <= 5000.00, or route to tier-1 approval."
`

type memProvider struct {
	values map[string]string
}

func (m memProvider) Get(name string) ([]byte, error) {
	v, ok := m.values[name]
	if !ok {
		return nil, credentials.ErrNotFound
	}
	return []byte(v), nil
}

type benchEnv struct {
	cfg        core.Config
	oidc       *testutil.OIDCFixture
	token      string
	adapter    *vercel.Adapter
	resolver   *credentials.Resolver
	upstream   *httptest.Server
	fwd        *forwarder.Forwarder
	nativeHook *httptest.Server
	opaHook    *httptest.Server
	pubKey     ed25519.PublicKey
	privKey    ed25519.PrivateKey
}

func newBenchEnv(tb testing.TB) *benchEnv {
	tb.Helper()

	oidc := testutil.NewOIDC(benchAud)
	tb.Cleanup(oidc.JWKSSrv.Close)

	cfg, err := core.ParseConfig([]byte(benchConfigYAML))
	if err != nil {
		tb.Fatalf("parse bench config: %v", err)
	}
	cfg.JWKSURL = oidc.JWKSURL()

	token := oidc.Mint("team_bench", "proj_bench", "sbx_bench", "payments-agent", time.Now().Add(time.Hour))

	adapter := vercel.New(cfg)
	// Warm the JWKS cache once so R1 measures steady-state cached OIDC verification.
	warmReq := makeForwardedRequest(token, benchAllowBody)
	if _, _, d := adapter.VerifyAndNormalize(warmReq, []byte(benchAllowBody)); !d.Allowed() {
		tb.Fatalf("OIDC warmup failed: %+v", d)
	}

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"re_bench","status":"succeeded"}`))
	}))
	tb.Cleanup(upstream.Close)

	upAddr := strings.TrimPrefix(upstream.URL, "http://")
	fwd := forwarder.New(forwarder.Options{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, upAddr)
		},
	})

	nativeHook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in policy.HookRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		amt, _ := in.Arguments["amount"].(float64)
		if amt > 5000 {
			_ = json.NewEncoder(w).Encode(policy.HookResponse{
				Verdict:          core.Deny,
				Rule:             "refund.per_call_limit.tier2",
				Reason:           "Refund exceeds the per-call limit for this agent.",
				CorrectiveAction: "Retry with amount <= 5000.00, or route to tier-1 approval.",
				PolicyVersion:    "hook-native-v1",
				SnapshotID:       "snap-bench-1",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(policy.HookResponse{
			Verdict:       core.Allow,
			Rule:          "refund.allow",
			PolicyVersion: "hook-native-v1",
			SnapshotID:    "snap-bench-1",
		})
	}))
	tb.Cleanup(nativeHook.Close)

	opaHook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var env struct {
			Input policy.HookRequest `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&env); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		amt, _ := env.Input.Arguments["amount"].(float64)
		if amt > 5000 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": policy.HookResponse{
					Verdict:          core.Deny,
					Rule:             "refund.per_call_limit.tier2",
					Reason:           "Refund exceeds the per-call limit for this agent.",
					CorrectiveAction: "Retry with amount <= 5000.00, or route to tier-1 approval.",
					PolicyVersion:    "hook-opa-v1",
					SnapshotID:       "snap-bench-1",
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": policy.HookResponse{
				Verdict:       core.Allow,
				Rule:          "refund.allow",
				PolicyVersion: "hook-opa-v1",
				SnapshotID:    "snap-bench-1",
			},
		})
	}))
	tb.Cleanup(opaHook.Close)

	pub, priv, err := receipts.GenerateKeyPair()
	if err != nil {
		tb.Fatalf("keygen: %v", err)
	}
	tb.Cleanup(func() { receipts.ZeroPrivateKey(priv) })

	resolver := credentials.NewResolver(cfg.PlaceholderSyntax(), memProvider{
		values: map[string]string{"STRIPE_KEY": "sk_live_bench_secret_never_in_sandbox"},
	})

	return &benchEnv{
		cfg:        cfg,
		oidc:       oidc,
		token:      token,
		adapter:    adapter,
		resolver:   resolver,
		upstream:   upstream,
		fwd:        fwd,
		nativeHook: nativeHook,
		opaHook:    opaHook,
		pubKey:     pub,
		privKey:    priv,
	}
}

func makeForwardedRequest(token, body string) *http.Request {
	req := httptest.NewRequest(http.MethodPost, "http://gw.example.com/v1/refunds", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer sk_test_placeholder_in_sandbox")
	req.Header.Set(vercel.HdrOIDCToken, token)
	req.Header.Set(vercel.HdrForwardedHost, "api.stripe.com")
	req.Header.Set(vercel.HdrForwardedScheme, "http")
	req.Header.Set(vercel.HdrForwardedPath, "/v1/refunds")
	return req
}

func (e *benchEnv) newServer(tb testing.TB, shadow bool, eval policy.Evaluator) (*server.Server, *receipts.Writer, string) {
	tb.Helper()
	cfg := e.cfg
	cfg.Shadow = shadow
	dir := tb.TempDir()
	recPath := filepath.Join(dir, "receipts.jsonl")
	w, err := receipts.OpenWithOptions(recPath, receipts.Options{
		SigningKey:    e.privKey,
		SignBatchSize: 100,
		SyncPolicy:    receipts.SyncBatch,
	})
	if err != nil {
		tb.Fatalf("open receipts: %v", err)
	}
	tb.Cleanup(func() { _ = w.Close() })
	srv := server.New(cfg, eval, w, e.resolver)
	srv.SetForwarder(e.fwd)
	return srv, w, recPath
}

// --- Standard Go testing.B benchmarks (R1–R11) -------------------------------

func BenchmarkR1_OIDCVerify(b *testing.B) {
	e := newBenchEnv(b)
	body := []byte(benchAllowBody)
	req := makeForwardedRequest(e.token, benchAllowBody)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _, d := e.adapter.VerifyAndNormalize(req, body)
		if !d.Allowed() {
			b.Fatalf("unexpected deny: %+v", d)
		}
	}
}

func BenchmarkR2_MapAndExtract(b *testing.B) {
	e := newBenchEnv(b)
	body := []byte(benchAllowBody)
	rec := &core.RequestRecord{
		Method: "POST", Host: "api.stripe.com", Path: "/v1/refunds",
		Scheme: "http", Body: body, BodySize: len(body),
	}
	query := url.Values{}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m, ok := e.cfg.MapRequest(rec)
		if !ok {
			b.Fatal("mapping miss")
		}
		_, d, _ := core.ExtractArguments(m, body, query)
		if !d.Allowed() {
			b.Fatalf("extract failed: %+v", d)
		}
	}
}

func BenchmarkR3_BuiltinEval(b *testing.B) {
	e := newBenchEnv(b)
	eval := policy.Builtin{PolicyVersion: "bench-v1"}
	m := e.cfg.Mappings[0]
	args := map[string]any{"amount": 4500.0, "payment_intent": "pi_bench_001"}
	ident := core.Identity{Vendor: "vercel", Account: "team_bench", Agent: "payments-agent", Session: "proj_bench/sbx_bench"}
	rec := &core.RequestRecord{Method: "POST", Host: "api.stripe.com", Path: "/v1/refunds"}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if d := eval.Evaluate(ident, rec, m, args); !d.Allowed() {
			b.Fatalf("unexpected deny: %+v", d)
		}
	}
}

func BenchmarkR4_HookNativeRTT(b *testing.B) {
	e := newBenchEnv(b)
	eval := policy.NewHook(e.nativeHook.URL, "bench-token", 250)
	m := e.cfg.Mappings[0]
	args := map[string]any{"amount": 4500.0, "payment_intent": "pi_bench_001"}
	ident := core.Identity{Vendor: "vercel", Account: "team_bench", Agent: "payments-agent", Session: "proj_bench/sbx_bench"}
	rec := &core.RequestRecord{Method: "POST", Host: "api.stripe.com", Path: "/v1/refunds", BodySize: len(benchAllowBody)}
	// Warm keep-alive connection.
	if d := eval.Evaluate(ident, rec, m, args); !d.Allowed() {
		b.Fatalf("warmup failed: %+v", d)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if d := eval.Evaluate(ident, rec, m, args); !d.Allowed() {
			b.Fatalf("unexpected deny: %+v", d)
		}
	}
}

func BenchmarkR5_HookOPARTT(b *testing.B) {
	e := newBenchEnv(b)
	eval := policy.NewHookOPA(e.opaHook.URL, "bench-token", "exgress/policy/verdict", 250)
	m := e.cfg.Mappings[0]
	args := map[string]any{"amount": 4500.0, "payment_intent": "pi_bench_001"}
	ident := core.Identity{Vendor: "vercel", Account: "team_bench", Agent: "payments-agent", Session: "proj_bench/sbx_bench"}
	rec := &core.RequestRecord{Method: "POST", Host: "api.stripe.com", Path: "/v1/refunds", BodySize: len(benchAllowBody)}
	if d := eval.Evaluate(ident, rec, m, args); !d.Allowed() {
		b.Fatalf("warmup failed: %+v", d)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if d := eval.Evaluate(ident, rec, m, args); !d.Allowed() {
			b.Fatalf("unexpected deny: %+v", d)
		}
	}
}

func BenchmarkR6_InjectAndForward(b *testing.B) {
	e := newBenchEnv(b)
	body := []byte(benchAllowBody)
	rec := &core.RequestRecord{
		Method: "POST", Host: "api.stripe.com", Path: "/v1/refunds",
		Scheme: "http", Port: "80",
		Headers: map[string]string{
			"Content-Type":  "application/json",
			"Authorization": "Bearer sk_test_placeholder_in_sandbox",
		},
		Body: body, BodySize: len(body),
	}
	tmpl := e.cfg.Mappings[0].InjectHeaders["Authorization"]
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		sec, _, denied := e.resolver.Resolve(tmpl)
		if denied {
			b.Fatal("credential resolve denied")
		}
		rw := httptest.NewRecorder()
		res, err := e.fwd.Forward(ctx, rw, rec, body, map[string][]byte{"Authorization": sec.Bytes()})
		sec.Release()
		if err != nil || res.StatusCode != http.StatusOK {
			b.Fatalf("forward failed: status=%d err=%v", res.StatusCode, err)
		}
	}
}

func BenchmarkR7_ReceiptAppendSigned(b *testing.B) {
	e := newBenchEnv(b)
	recPath := filepath.Join(b.TempDir(), "receipts.jsonl")
	w, err := receipts.OpenWithOptions(recPath, receipts.Options{
		SigningKey:    e.privKey,
		SignBatchSize: 100,
		SyncPolicy:    receipts.SyncBatch,
	})
	if err != nil {
		b.Fatalf("open receipts: %v", err)
	}
	b.Cleanup(func() { _ = w.Close() })
	sample := receipts.Record{
		Identity:       core.Identity{Vendor: "vercel", Account: "team_bench", Agent: "payments-agent", Session: "proj_bench/sbx_bench"},
		RequestDigest:  "bench-digest-0001",
		Method:         "POST",
		Host:           "api.stripe.com",
		Path:           "/v1/refunds",
		Tool:           "stripe.create_refund",
		Arguments:      map[string]any{"amount": 4500.0, "payment_intent": "pi_bench_001"},
		Verdict:        core.Allow,
		Code:           core.CodeOK,
		PolicyVersion:  "bench-v1",
		LatencyMS:      0.25,
		UpstreamStatus: 200,
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := w.Append(sample); err != nil {
			b.Fatalf("append failed: %v", err)
		}
	}
}

func BenchmarkR8_PipelineAllow(b *testing.B) {
	e := newBenchEnv(b)
	srv, _, _ := e.newServer(b, false, policy.Builtin{PolicyVersion: "bench-v1"})
	h := srv.Handler()
	// Warm JWKS and upstream pool.
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, makeForwardedRequest(e.token, benchAllowBody))
	if rw.Code != http.StatusOK {
		b.Fatalf("warmup status = %d", rw.Code)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, makeForwardedRequest(e.token, benchAllowBody))
		if rw.Code != http.StatusOK {
			b.Fatalf("status = %d", rw.Code)
		}
	}
}

func BenchmarkR9_PipelineDeny(b *testing.B) {
	e := newBenchEnv(b)
	srv, _, _ := e.newServer(b, false, policy.Builtin{PolicyVersion: "bench-v1"})
	h := srv.Handler()
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, makeForwardedRequest(e.token, benchDenyBody))
	if rw.Code != http.StatusForbidden {
		b.Fatalf("warmup status = %d", rw.Code)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, makeForwardedRequest(e.token, benchDenyBody))
		if rw.Code != http.StatusForbidden {
			b.Fatalf("status = %d", rw.Code)
		}
	}
}

func BenchmarkR10_PipelineShadow(b *testing.B) {
	e := newBenchEnv(b)
	srv, _, _ := e.newServer(b, true, policy.Builtin{PolicyVersion: "bench-v1"})
	h := srv.Handler()
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, makeForwardedRequest(e.token, benchDenyBody))
	if rw.Code != http.StatusOK {
		b.Fatalf("warmup status = %d", rw.Code)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, makeForwardedRequest(e.token, benchDenyBody))
		if rw.Code != http.StatusOK {
			b.Fatalf("status = %d", rw.Code)
		}
	}
}

func BenchmarkR11_PipelineHookAllow(b *testing.B) {
	e := newBenchEnv(b)
	hook := policy.NewHook(e.nativeHook.URL, "bench-token", 250)
	srv, _, _ := e.newServer(b, false, hook)
	h := srv.Handler()
	rw := httptest.NewRecorder()
	h.ServeHTTP(rw, makeForwardedRequest(e.token, benchAllowBody))
	if rw.Code != http.StatusOK {
		b.Fatalf("warmup status = %d", rw.Code)
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rw := httptest.NewRecorder()
		h.ServeHTTP(rw, makeForwardedRequest(e.token, benchAllowBody))
		if rw.Code != http.StatusOK {
			b.Fatalf("status = %d", rw.Code)
		}
	}
}

// --- Percentile report harness (n >= 10,000 in report mode) ------------------

type legStats struct {
	ID   string
	Name string
	N    int
	P50  time.Duration
	P95  time.Duration
	P99  time.Duration
	P999 time.Duration
	Max  time.Duration
	Mean time.Duration
}

func measureLeg(id, name string, warmup, n int, fn func()) legStats {
	for i := 0; i < warmup; i++ {
		fn()
	}
	samples := make([]time.Duration, n)
	var total time.Duration
	for i := 0; i < n; i++ {
		t0 := time.Now()
		fn()
		d := time.Since(t0)
		samples[i] = d
		total += d
	}
	slices.Sort(samples)
	pct := func(p float64) time.Duration {
		idx := int(float64(len(samples)-1) * p)
		return samples[idx]
	}
	return legStats{
		ID:   id,
		Name: name,
		N:    n,
		P50:  pct(0.50),
		P95:  pct(0.95),
		P99:  pct(0.99),
		P999: pct(0.999),
		Max:  samples[len(samples)-1],
		Mean: total / time.Duration(n),
	}
}

func fmtDur(d time.Duration) string {
	us := float64(d.Nanoseconds()) / 1000.0
	if us < 1000.0 {
		return fmt.Sprintf("%.1fµs", us)
	}
	return fmt.Sprintf("%.3fms", us/1000.0)
}

func benchmarkSampleCount(t *testing.T) (n, warmup int) {
	t.Helper()
	if raw := os.Getenv("EXGRESS_BENCH_N"); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil || v < 10 {
			t.Fatalf("invalid EXGRESS_BENCH_N=%q (must be integer >= 10)", raw)
		}
		w := min(200, max(10, v/20))
		return v, w
	}
	if os.Getenv("EXGRESS_BENCH_REPORT") == "1" {
		return 10000, 200
	}
	// Fast smoke run under default `go test ./...`.
	return 250, 25
}

func TestRSeriesPercentiles(t *testing.T) {
	n, warmup := benchmarkSampleCount(t)
	e := newBenchEnv(t)

	bodyAllow := []byte(benchAllowBody)
	reqStatic := makeForwardedRequest(e.token, benchAllowBody)
	recStatic := &core.RequestRecord{
		Method: "POST", Host: "api.stripe.com", Path: "/v1/refunds",
		Scheme: "http", Port: "80",
		Headers: map[string]string{
			"Content-Type":  "application/json",
			"Authorization": "Bearer sk_test_placeholder_in_sandbox",
		},
		Body: bodyAllow, BodySize: len(bodyAllow),
	}
	query := url.Values{}
	mapping := e.cfg.Mappings[0]
	ident := core.Identity{Vendor: "vercel", Account: "team_bench", Agent: "payments-agent", Session: "proj_bench/sbx_bench"}
	args := map[string]any{"amount": 4500.0, "payment_intent": "pi_bench_001"}
	builtin := policy.Builtin{PolicyVersion: "bench-v1"}
	nativeHook := policy.NewHook(e.nativeHook.URL, "bench-token", 250)
	opaHook := policy.NewHookOPA(e.opaHook.URL, "bench-token", "exgress/policy/verdict", 250)
	tmpl := mapping.InjectHeaders["Authorization"]
	ctx := context.Background()

	// Receipts writer for R7.
	r7Path := filepath.Join(t.TempDir(), "r7.jsonl")
	r7Writer, err := receipts.OpenWithOptions(r7Path, receipts.Options{
		SigningKey:    e.privKey,
		SignBatchSize: 100,
		SyncPolicy:    receipts.SyncBatch,
	})
	if err != nil {
		t.Fatal(err)
	}
	sampleRec := receipts.Record{
		Identity:       ident,
		RequestDigest:  recStatic.Digest(),
		Method:         "POST",
		Host:           "api.stripe.com",
		Path:           "/v1/refunds",
		Tool:           "stripe.create_refund",
		Arguments:      args,
		Verdict:        core.Allow,
		Code:           core.CodeOK,
		PolicyVersion:  "bench-v1",
		LatencyMS:      0.25,
		UpstreamStatus: 200,
	}

	// Servers for full-pipeline R8–R11.
	srvAllow, wAllow, pathAllow := e.newServer(t, false, builtin)
	srvDeny, _, _ := e.newServer(t, false, builtin)
	srvShadow, _, _ := e.newServer(t, true, builtin)
	srvHook, _, _ := e.newServer(t, false, nativeHook)

	hAllow := srvAllow.Handler()
	hDeny := srvDeny.Handler()
	hShadow := srvShadow.Handler()
	hHook := srvHook.Handler()

	results := []legStats{
		measureLeg("R1", "OIDC verify (RS256, JWKS cached)", warmup, n, func() {
			_, _, d := e.adapter.VerifyAndNormalize(reqStatic, bodyAllow)
			if !d.Allowed() {
				t.Fatalf("R1 deny: %+v", d)
			}
		}),
		measureLeg("R2", "Map + JSON argument extraction", warmup, n, func() {
			m, ok := e.cfg.MapRequest(recStatic)
			if !ok {
				t.Fatal("R2 unmapped")
			}
			_, d, _ := core.ExtractArguments(m, bodyAllow, query)
			if !d.Allowed() {
				t.Fatalf("R2 extract deny: %+v", d)
			}
		}),
		measureLeg("R3", "Built-in rules evaluate", warmup, n, func() {
			if d := builtin.Evaluate(ident, recStatic, mapping, args); !d.Allowed() {
				t.Fatalf("R3 deny: %+v", d)
			}
		}),
		measureLeg("R4", "Hook round-trip (native, loopback keep-alive)", warmup, n, func() {
			if d := nativeHook.Evaluate(ident, recStatic, mapping, args); !d.Allowed() {
				t.Fatalf("R4 deny: %+v", d)
			}
		}),
		measureLeg("R5", "Hook round-trip (OPA Data API, loopback keep-alive)", warmup, n, func() {
			if d := opaHook.Evaluate(ident, recStatic, mapping, args); !d.Allowed() {
				t.Fatalf("R5 deny: %+v", d)
			}
		}),
		measureLeg("R6", "Credential resolve + upstream forward (loopback)", warmup, n, func() {
			sec, _, denied := e.resolver.Resolve(tmpl)
			if denied {
				t.Fatal("R6 resolve denied")
			}
			rw := httptest.NewRecorder()
			res, err := e.fwd.Forward(ctx, rw, recStatic, bodyAllow, map[string][]byte{"Authorization": sec.Bytes()})
			sec.Release()
			if err != nil || res.StatusCode != http.StatusOK {
				t.Fatalf("R6 forward: status=%d err=%v", res.StatusCode, err)
			}
		}),
		measureLeg("R7", "Receipt append (SHA-256 chain + Ed25519 batch=100)", warmup, n, func() {
			if err := r7Writer.Append(sampleRec); err != nil {
				t.Fatalf("R7 append: %v", err)
			}
		}),
		measureLeg("R8", "Full pipeline — allow (built-in + inject + forward + receipt)", warmup, n, func() {
			rw := httptest.NewRecorder()
			hAllow.ServeHTTP(rw, makeForwardedRequest(e.token, benchAllowBody))
			if rw.Code != http.StatusOK {
				t.Fatalf("R8 status = %d", rw.Code)
			}
		}),
		measureLeg("R9", "Full pipeline — deny (built-in 403 + receipt)", warmup, n, func() {
			rw := httptest.NewRecorder()
			hDeny.ServeHTTP(rw, makeForwardedRequest(e.token, benchDenyBody))
			if rw.Code != http.StatusForbidden {
				t.Fatalf("R9 status = %d", rw.Code)
			}
		}),
		measureLeg("R10", "Full pipeline — shadow (would-deny forwarded + receipt)", warmup, n, func() {
			rw := httptest.NewRecorder()
			hShadow.ServeHTTP(rw, makeForwardedRequest(e.token, benchDenyBody))
			if rw.Code != http.StatusOK {
				t.Fatalf("R10 status = %d", rw.Code)
			}
		}),
		measureLeg("R11", "Full pipeline — allow (native hook + inject + forward + receipt)", warmup, n, func() {
			rw := httptest.NewRecorder()
			hHook.ServeHTTP(rw, makeForwardedRequest(e.token, benchAllowBody))
			if rw.Code != http.StatusOK {
				t.Fatalf("R11 status = %d", rw.Code)
			}
		}),
	}

	// Close writers and verify the generated signed hash chains offline.
	if err := r7Writer.Close(); err != nil {
		t.Fatalf("close r7 writer: %v", err)
	}
	if _, err := receipts.VerifyFile(r7Path, receipts.VerifyOptions{PublicKey: e.pubKey}); err != nil {
		t.Fatalf("r7 receipt chain failed verification: %v", err)
	}
	if err := wAllow.Close(); err != nil {
		t.Fatalf("close allow writer: %v", err)
	}
	if _, err := receipts.VerifyFile(pathAllow, receipts.VerifyOptions{PublicKey: e.pubKey}); err != nil {
		t.Fatalf("R8 receipt chain failed verification: %v", err)
	}

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "\nR-series percentiles (n=%d, warmup=%d, %s %s/%s, CPUs=%d)\n",
		n, warmup, runtime.Version(), runtime.GOOS, runtime.GOARCH, runtime.NumCPU())
	fmt.Fprintln(&buf, "| ID | Leg | p50 | p95 | p99 | p99.9 | max | mean |")
	fmt.Fprintln(&buf, "|---|---|---|---|---|---|---|---|")
	for _, r := range results {
		fmt.Fprintf(&buf, "| %s | %s | %s | %s | %s | %s | %s | %s |\n",
			r.ID, r.Name, fmtDur(r.P50), fmtDur(r.P95), fmtDur(r.P99), fmtDur(r.P999), fmtDur(r.Max), fmtDur(r.Mean))
	}
	t.Log(buf.String())
}

// TestReceiptReplayDeterminism verifies the full acceptance replay property:
// over-limit refund denied with corrective action -> retry within bounds allowed
// -> signed receipts pass offline `exgress verify` -> replaying every recorded
// receipt against its pinned evaluator reproduces the verdict byte-identically
// across built-in, native hook, and OPA hook evaluators.
func TestReceiptReplayDeterminism(t *testing.T) {
	e := newBenchEnv(t)

	evaluators := []struct {
		name string
		eval policy.Evaluator
	}{
		{name: "builtin", eval: policy.Builtin{PolicyVersion: "bench-v1"}},
		{name: "hook_native", eval: policy.NewHook(e.nativeHook.URL, "bench-token", 250)},
		{name: "hook_opa", eval: policy.NewHookOPA(e.opaHook.URL, "bench-token", "exgress/policy/verdict", 250)},
	}

	for _, tc := range evaluators {
		t.Run(tc.name, func(t *testing.T) {
			srv, writer, recPath := e.newServer(t, false, tc.eval)
			h := srv.Handler()

			// 1. Over-limit refund ($12,000) -> 403 policy_violation.
			rwDeny := httptest.NewRecorder()
			h.ServeHTTP(rwDeny, makeForwardedRequest(e.token, benchDenyBody))
			if rwDeny.Code != http.StatusForbidden {
				t.Fatalf("deny status = %d, want 403 (body=%s)", rwDeny.Code, rwDeny.Body.String())
			}

			// 2. Self-corrected retry ($4,500) -> 200 OK.
			rwAllow := httptest.NewRecorder()
			h.ServeHTTP(rwAllow, makeForwardedRequest(e.token, benchAllowBody))
			if rwAllow.Code != http.StatusOK {
				t.Fatalf("allow status = %d, want 200 (body=%s)", rwAllow.Code, rwAllow.Body.String())
			}

			// Flush final Ed25519 batch signature and verify offline.
			if err := writer.Close(); err != nil {
				t.Fatalf("close writer: %v", err)
			}
			vr, err := receipts.VerifyFile(recPath, receipts.VerifyOptions{PublicKey: e.pubKey})
			if err != nil {
				t.Fatalf("offline verify failed: %v", err)
			}
			if vr.ReceiptCount != 2 || vr.SignedReceipts != 2 || vr.UnsignedTail != 0 {
				t.Fatalf("unexpected verify result: %+v", vr)
			}

			// Parse receipts and replay each against the pinned evaluator.
			raw, err := os.ReadFile(recPath)
			if err != nil {
				t.Fatal(err)
			}
			var records []receipts.Record
			for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
				var peek struct {
					Type string `json:"type"`
				}
				if err := json.Unmarshal([]byte(line), &peek); err != nil {
					t.Fatal(err)
				}
				if peek.Type != receipts.TypeReceipt {
					continue
				}
				var rec receipts.Record
				if err := json.Unmarshal([]byte(line), &rec); err != nil {
					t.Fatal(err)
				}
				records = append(records, rec)
			}
			if len(records) != 2 {
				t.Fatalf("expected 2 receipts, got %d", len(records))
			}

			origBodies := []string{benchDenyBody, benchAllowBody}
			for i, r := range records {
				sum := sha256.Sum256([]byte(origBodies[i]))
				reqRec := &core.RequestRecord{
					Method:     r.Method,
					Host:       r.Host,
					Path:       r.Path,
					BodySHA256: hex.EncodeToString(sum[:]),
					BodySize:   len(origBodies[i]),
				}
				if gotDigest := reqRec.Digest(); gotDigest != r.RequestDigest {
					t.Fatalf("receipt %d request_digest mismatch: recorded=%s recomputed=%s", i+1, r.RequestDigest, gotDigest)
				}
				m, ok := e.cfg.MapRequest(reqRec)
				if !ok {
					t.Fatalf("receipt %d failed to remap: %s %s%s", i+1, r.Method, r.Host, r.Path)
				}
				replayed := tc.eval.Evaluate(r.Identity, reqRec, m, r.Arguments)

				wantJSON, _ := json.Marshal(struct {
					Verdict          core.Verdict `json:"verdict"`
					Code             string       `json:"code"`
					Rule             string       `json:"rule,omitempty"`
					Reason           string       `json:"reason,omitempty"`
					CorrectiveAction string       `json:"corrective_action,omitempty"`
					PolicyVersion    string       `json:"policy_version,omitempty"`
					SnapshotID       string       `json:"snapshot_id,omitempty"`
				}{
					Verdict:          r.Verdict,
					Code:             r.Code,
					Rule:             r.Rule,
					Reason:           r.Reason,
					CorrectiveAction: r.CorrectiveAction,
					PolicyVersion:    r.PolicyVersion,
					SnapshotID:       r.SnapshotID,
				})
				gotJSON, _ := json.Marshal(replayed)
				if !bytes.Equal(wantJSON, gotJSON) {
					t.Fatalf("receipt %d replay mismatch:\n  recorded: %s\n  replayed: %s", i+1, wantJSON, gotJSON)
				}
			}
		})
	}
}
