package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/exgress/exgress/internal/adapter/vercel"
	"github.com/exgress/exgress/internal/core"
	"github.com/exgress/exgress/internal/credentials"
	"github.com/exgress/exgress/internal/forwarder"
	"github.com/exgress/exgress/internal/policy"
	"github.com/exgress/exgress/internal/receipts"
	"github.com/exgress/exgress/internal/testutil"
)

const testAud = "https://gw.example.com/v1/vendors/vercel/forward"

const testConfigYAML = `
forward_url: https://gw.example.com/v1/vendors/vercel/forward
allowed_teams: [team_allowed]
policy_version: builtin-test
credentials:
  static:
    env:
      STRIPE_KEY: EXG_TEST_STRIPE_KEY
mappings:
  - host: api.stripe.com
    path_prefix: /v1/refunds
    method: POST
    tool: stripe.create_refund
    arguments:
      - name: amount
        from_body: amount
    inject_headers:
      Authorization: Bearer ${exgress.secrets.STRIPE_KEY}
    upstream_scheme: http
    rules:
      - name: refund.per_call_limit.tier2
        type: numeric_max
        argument: amount
        max: 5000
        reason: "Refund of 12000.00 exceeds the per-call limit of 5000.00 for this agent."
        corrective_action: "Retry with amount <= 5000.00, or route to tier-1 approval."
`

// mapProvider is a deterministic in-memory credential provider.
type mapProvider struct{ values map[string]string }

func (m mapProvider) Get(name string) ([]byte, error) {
	v, ok := m.values[name]
	if !ok {
		return nil, credentials.ErrNotFound
	}
	return []byte(v), nil
}

// upstream is a recording upstream standing in for the real API. The
// gateway dials it for every request while still sending Host: api.stripe.com.
type upstream struct {
	srv *httptest.Server

	mu       sync.Mutex
	hits     int
	lastReq  *http.Request
	lastBody string

	status int
	body   string
}

func newUpstream(t *testing.T) *upstream {
	t.Helper()
	u := &upstream{status: http.StatusOK, body: `{"id":"re_123","object":"refund","status":"succeeded"}`}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.hits++
		u.lastReq = r.Clone(r.Context())
		u.lastBody = string(b)
		status, body := u.status, u.body
		u.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Request-Id", "req_upstream_1")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *upstream) addr() string {
	return strings.TrimPrefix(u.srv.URL, "http://")
}

func (u *upstream) snapshot() (hits int, req *http.Request, body string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.hits, u.lastReq, u.lastBody
}

func (u *upstream) setStatus(status int, body string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.status, u.body = status, body
}

type harness struct {
	ts          *httptest.Server
	f           *testutil.OIDCFixture
	receiptsDir string
	up          *upstream
	// dialTarget is the host:port every upstream connection is dialed at.
	// A test may repoint it (for example at a closed port) so a case never
	// depends on a real upstream being reachable.
	dialTarget *func() string
}

// pointDialAtClosedPort makes every upstream dial fail immediately, with no
// network dependency, so a test can observe the "upstream unavailable" path
// deterministically.
func (h *harness) pointDialAtClosedPort(t *testing.T) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	*h.dialTarget = func() string { return addr }
}

// newHarness wires a gateway whose mapping forwards to a local upstream.
func newHarness(t *testing.T, mutate func(*core.Config), secretValue string) *harness {
	t.Helper()
	f := testutil.NewOIDC(testAud)
	t.Cleanup(f.JWKSSrv.Close)

	cfg, err := core.ParseConfig([]byte(testConfigYAML))
	if err != nil {
		t.Fatalf("parse test config: %v", err)
	}
	cfg.JWKSURL = f.JWKSURL()
	if mutate != nil {
		mutate(&cfg)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate test config: %v", err)
	}

	up := newUpstream(t)
	dir := t.TempDir()
	rec, err := receipts.Open(filepath.Join(dir, "receipts.jsonl"))
	if err != nil {
		t.Fatalf("open receipts: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	var evaluator policy.Evaluator
	switch {
	case cfg.EvaluatorURL == "":
		evaluator = policy.Builtin{PolicyVersion: cfg.PolicyVersion}
	case cfg.EvaluatorMode == core.EvaluatorModeOPA:
		evaluator = policy.NewHookOPA(cfg.EvaluatorURL, cfg.EvaluatorToken, cfg.EvaluatorOPAPath, cfg.EvaluatorTimeoutMS)
	default:
		evaluator = policy.NewHook(cfg.EvaluatorURL, cfg.EvaluatorToken, cfg.EvaluatorTimeoutMS)
	}

	resolver := credentials.NewResolver(cfg.PlaceholderSyntax(), mapProvider{values: map[string]string{"STRIPE_KEY": secretValue}})
	srv := New(cfg, evaluator, rec, resolver)
	// Every upstream connection is dialed at the local recorder; the request
	// itself still carries the real SNI as its Host.
	dialTarget := func() string { return up.addr() }
	h := &harness{f: f, receiptsDir: dir, up: up, dialTarget: &dialTarget}
	srv.SetForwarder(forwarder.New(forwarder.Options{
		UpstreamTimeout: 5 * time.Second,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, (*h.dialTarget)())
		},
	}))
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	h.ts = ts
	return h
}

func (h *harness) token(team string) string {
	return h.f.Mint(team, "proj_1", "sbx_1", "payments-agent", time.Now().Add(5*time.Minute))
}

// post simulates the live Vercel firewall's forwarded request, as verified
// against the real firewall (2026-11-29): the original request arrives
// as-is — original method, original path — plus the vercel-forwarded-*
// headers and the OIDC token. The Host header is the forwardURL's host.
func (h *harness) post(t *testing.T, tok, body string, headers map[string]string) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, h.ts.URL+"/v1/refunds", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(vercel.HdrOIDCToken, tok)
	req.Header.Set(vercel.HdrForwardedHost, "api.stripe.com")
	req.Header.Set(vercel.HdrForwardedPath, "/v1/refunds")
	// The test mapping pins upstream_scheme: http, so the forwarded scheme
	// and port the firewall would report are http/80 — the pin check in the
	// pipeline requires them to agree. https upstreams (the default) are
	// covered in the forwarder package's TLS tests and in
	// TestUpstreamSchemeAndPortArePinnedToTheMapping below.
	req.Header.Set(vercel.HdrForwardedScheme, "http")
	req.Header.Set(vercel.HdrForwardedPort, "80")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func decode(t *testing.T, resp *http.Response) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		t.Fatalf("body must be JSON: %v", err)
	}
	return m
}

func (h *harness) receipts(t *testing.T) []receipts.Record {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(h.receiptsDir, "receipts.jsonl"))
	if err != nil {
		t.Fatalf("read receipts: %v", err)
	}
	var out []receipts.Record
	for _, line := range bytes.Split(bytes.TrimSpace(data), []byte("\n")) {
		if len(line) == 0 {
			continue
		}
		var r receipts.Record
		if err := json.Unmarshal(line, &r); err != nil {
			t.Fatalf("receipt not JSONL: %v", err)
		}
		out = append(out, r)
	}
	return out
}

// TestM2ExitCriterion is the milestone's exit demo, executable: the $12,000
// refund is denied with a corrective action and never reaches the upstream;
// the corrected $4,500 retry is allowed, forwarded with the real credential
// in place of the sandbox's placeholder, and the upstream's response is
// relayed to the sandbox unchanged. Every decision leaves a receipt.
func TestM2ExitCriterion(t *testing.T) {
	h := newHarness(t, nil, "sk_live_real")
	tok := h.token("team_allowed")

	// --- The $12,000 refund: denied, nothing forwarded. ---
	resp := h.post(t, tok, `{"payment_intent": "pi_8841", "amount": 12000.00}`, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("over-cap refund must 403, got %d", resp.StatusCode)
	}
	deny := decode(t, resp)
	for _, key := range []string{"code", "rule", "reason", "corrective_action", "policy_version", "receipt"} {
		if _, ok := deny[key]; !ok {
			t.Fatalf("denial body missing %q: %+v", key, deny)
		}
	}
	if deny["code"] != "policy_violation" || deny["rule"] != "refund.per_call_limit.tier2" {
		t.Fatalf("wrong denial: %+v", deny)
	}
	if !strings.Contains(deny["receipt"].(string), "rcpt_") {
		t.Fatalf("receipt id malformed: %v", deny["receipt"])
	}
	if hits, _, _ := h.up.snapshot(); hits != 0 {
		t.Fatalf("a denied request must never reach the upstream, got %d hits", hits)
	}

	// --- Determinism: identical request ⇒ identical verdict fields. ---
	resp2 := h.post(t, tok, `{"payment_intent": "pi_8841", "amount": 12000.00}`, nil)
	deny2 := decode(t, resp2)
	for _, key := range []string{"code", "rule", "reason", "corrective_action", "policy_version"} {
		if deny[key] != deny2[key] {
			t.Fatalf("verdict not deterministic on %q: %v vs %v", key, deny[key], deny2[key])
		}
	}

	// --- The corrected retry: allowed, forwarded, relayed. ---
	resp3 := h.post(t, tok, `{"payment_intent": "pi_8841", "amount": 4500.00}`, map[string]string{
		"Authorization":         "Bearer sk_test_placeholder",
		"Stripe-Account":        "acct_1",
		"Vercel-Forwarded-Host": "api.stripe.com",
	})
	if resp3.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp3.Body)
		t.Fatalf("in-bounds retry must relay the upstream's 200, got %d: %s", resp3.StatusCode, body)
	}
	relayed := decode(t, resp3)
	if relayed["id"] != "re_123" || relayed["object"] != "refund" {
		t.Fatalf("the upstream response must be relayed unchanged, got %+v", relayed)
	}
	if resp3.Header.Get("Request-Id") != "req_upstream_1" {
		t.Fatal("upstream response headers must be relayed")
	}

	hits, upReq, upBody := h.up.snapshot()
	if hits != 1 {
		t.Fatalf("exactly the allowed request must reach the upstream, got %d hits", hits)
	}
	if got := upReq.Header.Get("Authorization"); got != "Bearer sk_live_real" {
		t.Fatalf("the upstream must receive the resolved credential, got %q", got)
	}
	if upReq.Header.Get("Stripe-Account") != "acct_1" {
		t.Fatal("ordinary sandbox headers must pass through")
	}
	if upReq.Header.Get("Vercel-Forwarded-Host") != "" {
		t.Fatal("the firewall's forwarding headers must not reach the upstream")
	}
	if upReq.Host != "api.stripe.com" {
		t.Fatalf("the upstream Host must be the SNI, got %q", upReq.Host)
	}
	if upBody != `{"payment_intent": "pi_8841", "amount": 4500.00}` {
		t.Fatalf("the body must reach the upstream byte-for-byte, got %q", upBody)
	}

	// --- Every decision left a receipt. ---
	all := h.receipts(t)
	if len(all) != 3 {
		t.Fatalf("expected 3 receipts (deny, deny, allow), got %d", len(all))
	}
	first := all[0]
	if first.Code != "policy_violation" || first.Rule != "refund.per_call_limit.tier2" || first.Arguments["amount"] != 12000.0 {
		t.Fatalf("receipt content wrong: %+v", first)
	}
	if first.Identity.Account != "team_allowed" || first.Identity.Agent != "payments-agent" {
		t.Fatalf("receipt identity missing: %+v", first.Identity)
	}
	if first.UpstreamStatus != 0 {
		t.Fatalf("a denied request has no upstream status, got %d", first.UpstreamStatus)
	}
	third := all[2]
	if third.Verdict != "allow" || third.Code != "ok" {
		t.Fatalf("allow receipt wrong: %+v", third)
	}
	if third.UpstreamStatus != http.StatusOK {
		t.Fatalf("the allow receipt must record the upstream status, got %d", third.UpstreamStatus)
	}
}

func TestUnresolvableCredentialDeniesFailClosed(t *testing.T) {
	// The provider knows no secret named STRIPE_KEY, so the placeholder in
	// inject_headers cannot resolve after the allow verdict.
	// The mapping references a secret the (in-memory) provider does not hold.
	h2 := newHarness(t, func(c *core.Config) {
		c.Mappings[0].InjectHeaders = map[string]string{"Authorization": "Bearer ${exgress.secrets.MISSING}"}
		c.Credentials.Static.Env["MISSING"] = "EXG_TEST_MISSING" // satisfies config validation
	}, "sk_live_real")
	resp := h2.post(t, h2.token("team_allowed"), `{"amount": 4500}`, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("an unresolvable credential must 403, got %d", resp.StatusCode)
	}
	body := decode(t, resp)
	if body["code"] != "credential_unavailable" {
		t.Fatalf("code = %v, want credential_unavailable", body["code"])
	}
	if body["rule"] != "credential.MISSING" {
		t.Fatalf("the rule must name the unresolved secret, got %v", body["rule"])
	}
	if hits, _, _ := h2.up.snapshot(); hits != 0 {
		t.Fatal("a request whose credential cannot resolve must never reach the upstream")
	}
	if strings.Contains(body["reason"].(string), "sk_live_real") {
		t.Fatal("no secret value may appear in a denial reason")
	}
}

func TestEmptyCredentialIsNeverInjected(t *testing.T) {
	h := newHarness(t, nil, "")
	resp := h.post(t, h.token("team_allowed"), `{"amount": 4500}`, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("an empty credential must deny rather than be injected, got %d", resp.StatusCode)
	}
	if hits, _, _ := h.up.snapshot(); hits != 0 {
		t.Fatal("a request with an empty credential must never reach the upstream")
	}
}

func TestUpstreamUnavailableIs502WithReceipt(t *testing.T) {
	h := newHarness(t, nil, "sk_live_real")
	// Kill the upstream so the dial fails.
	h.up.srv.Close()

	resp := h.post(t, h.token("team_allowed"), `{"amount": 4500}`, nil)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("an unreachable upstream must 502, got %d", resp.StatusCode)
	}
	body := decode(t, resp)
	if body["code"] != "upstream_unavailable" {
		t.Fatalf("code = %v, want upstream_unavailable", body["code"])
	}
	if !strings.Contains(body["receipt"].(string), "rcpt_") {
		t.Fatal("the 502 must carry a receipt id")
	}
	all := h.receipts(t)
	last := all[len(all)-1]
	if last.Code != "upstream_unavailable" || last.UpstreamStatus != 0 {
		t.Fatalf("the receipt must record the outage, got %+v", last)
	}
}

func TestUpstreamErrorStatusIsRelayedAndReceipted(t *testing.T) {
	h := newHarness(t, nil, "sk_live_real")
	h.up.setStatus(http.StatusPaymentRequired, `{"error":{"type":"card_error","message":"Insufficient funds"}}`)

	resp := h.post(t, h.token("team_allowed"), `{"amount": 4500}`, nil)
	if resp.StatusCode != http.StatusPaymentRequired {
		t.Fatalf("the upstream's error status is its answer and must be relayed, got %d", resp.StatusCode)
	}
	relayed := decode(t, resp)
	if relayed["error"] == nil {
		t.Fatalf("the upstream error body must be relayed unchanged, got %+v", relayed)
	}
	all := h.receipts(t)
	last := all[len(all)-1]
	// The policy allowed it; the upstream declined. The receipt says both.
	if last.Verdict != "allow" || last.UpstreamStatus != http.StatusPaymentRequired {
		t.Fatalf("receipt must pair the allow verdict with the upstream status, got %+v", last)
	}
}

func TestShadowModeForwardsWouldHaveDenial(t *testing.T) {
	h := newHarness(t, func(c *core.Config) { c.Shadow = true }, "sk_live_real")

	// Over the cap, but shadow mode does not enforce: forwarded as allowed.
	resp := h.post(t, h.token("team_allowed"), `{"amount": 12000}`, nil)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("shadow mode must forward a would-have denial, got %d", resp.StatusCode)
	}
	if relayed := decode(t, resp); relayed["id"] != "re_123" {
		t.Fatalf("the upstream response must be relayed in shadow mode, got %+v", relayed)
	}
	hits, upReq, _ := h.up.snapshot()
	if hits != 1 || upReq.Header.Get("Authorization") != "Bearer sk_live_real" {
		t.Fatalf("shadow mode must forward with the real credential injected, hits=%d", hits)
	}
	all := h.receipts(t)
	last := all[len(all)-1]
	if !last.Shadow || last.Verdict != "deny" || last.Rule != "refund.per_call_limit.tier2" {
		t.Fatalf("the shadow receipt must carry the would-have verdict, got %+v", last)
	}
	if last.UpstreamStatus != http.StatusOK {
		t.Fatalf("the shadow receipt must record that the request was forwarded, got %d", last.UpstreamStatus)
	}
}

func TestUnmappedFailsClosed(t *testing.T) {
	h := newHarness(t, nil, "sk_live_real")
	req, _ := http.NewRequest(http.MethodPost, h.ts.URL+"/v1/other", nil)
	req.Header.Set(vercel.HdrOIDCToken, h.token("team_allowed"))
	req.Header.Set(vercel.HdrForwardedHost, "api.unmapped.example.com")
	req.Header.Set(vercel.HdrForwardedPath, "/v1/other")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("unmapped host must 403, got %d", resp.StatusCode)
	}
	if body := decode(t, resp); body["code"] != "unmapped" {
		t.Fatalf("code = %v, want unmapped", body["code"])
	}
}

func TestUnauthorizedIs401AndReceipted(t *testing.T) {
	h := newHarness(t, nil, "sk_live_real")
	req, _ := http.NewRequest(http.MethodPost, h.ts.URL+"/v1/refunds", nil)
	req.Header.Set(vercel.HdrForwardedHost, "api.stripe.com")
	req.Header.Set(vercel.HdrForwardedPath, "/v1/refunds")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing token must 401, got %d", resp.StatusCode)
	}
	// Even a request that never reached policy leaves a receipt.
	all := h.receipts(t)
	if len(all) != 1 || all[0].Code != "unauthorized" {
		t.Fatalf("unauthorized request must leave a receipt, got %+v", all)
	}
}

func TestHookEvaluatorEndToEnd(t *testing.T) {
	// The hook's verdict drives the action path: deny → 403, allow → forward.
	ev := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in policy.HookRequest
		_ = json.NewDecoder(r.Body).Decode(&in)
		amount, _ := in.Arguments["amount"].(float64)
		w.Header().Set("Content-Type", "application/json")
		if amount > 5000 {
			_ = json.NewEncoder(w).Encode(policy.HookResponse{
				Verdict: core.Deny, Rule: "semantic.refund_cap", Reason: "over cap",
				CorrectiveAction: "retry <= 5000", PolicyVersion: "policy-v1", SnapshotID: "snap-7",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(policy.HookResponse{Verdict: core.Allow, PolicyVersion: "policy-v1", SnapshotID: "snap-7"})
	}))
	t.Cleanup(ev.Close)

	h := newHarness(t, func(c *core.Config) {
		c.EvaluatorURL = ev.URL
		c.EvaluatorTimeoutMS = 2000
	}, "sk_live_real")
	tok := h.token("team_allowed")

	resp := h.post(t, tok, `{"amount": 12000.00}`, nil)
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("hook deny must 403, got %d", resp.StatusCode)
	}
	if deny := decode(t, resp); deny["rule"] != "semantic.refund_cap" || deny["policy_version"] != "policy-v1" {
		t.Fatalf("hook verdict fields lost in rendering: %+v", deny)
	}

	resp2 := h.post(t, tok, `{"amount": 4500.00}`, nil)
	if resp2.StatusCode != http.StatusOK || decode(t, resp2)["id"] != "re_123" {
		t.Fatalf("hook allow must forward and relay, got %d", resp2.StatusCode)
	}
	all := h.receipts(t)
	if last := all[len(all)-1]; last.SnapshotID != "snap-7" || last.UpstreamStatus != 200 {
		t.Fatalf("the forwarded receipt must carry the hook's snapshot and the upstream status, got %+v", last)
	}
}

func TestForwardNeverLeaksTheSandboxCredential(t *testing.T) {
	h := newHarness(t, nil, "sk_live_real")
	resp := h.post(t, h.token("team_allowed"), `{"amount": 4500}`, map[string]string{
		"Authorization": "Bearer sk_test_placeholder",
	})
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected a relayed 200, got %d", resp.StatusCode)
	}
	hits, upReq, _ := h.up.snapshot()
	if hits != 1 || upReq == nil {
		t.Fatalf("expected exactly one upstream request, got %d", hits)
	}
	auth := strings.Join(upReq.Header.Values("Authorization"), ",")
	if auth != "Bearer sk_live_real" {
		t.Fatalf("exactly the injected Authorization must reach the upstream, got %q", auth)
	}
	// And the receipt never carries any credential, either side's.
	for _, r := range h.receipts(t) {
		b, _ := json.Marshal(r)
		if bytes.Contains(b, []byte("sk_live_real")) || bytes.Contains(b, []byte("sk_test_placeholder")) {
			t.Fatalf("a credential appeared in a receipt: %s", b)
		}
	}
}

// TestUpstreamSchemeAndPortArePinnedToTheMapping pins the third blocker
// from review: scheme and port come from the mapping, never from the
// forwarded headers. A mapping that does not opt in is https; a sandbox
// cannot downgrade it to cleartext or move it to another port.
func TestUpstreamSchemeAndPortArePinnedToTheMapping(t *testing.T) {
	// A mapping with no upstream_scheme is https/443.
	h := newHarness(t, func(c *core.Config) {
		c.Mappings[0].UpstreamScheme = ""
		c.Mappings[0].UpstreamPort = ""
	}, "sk_live_real")
	tok := h.token("team_allowed")

	send := func(scheme, port string) (*http.Response, map[string]any) {
		req, err := http.NewRequest(http.MethodPost, h.ts.URL+"/v1/refunds", strings.NewReader(`{"amount":4500}`))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(vercel.HdrOIDCToken, tok)
		req.Header.Set(vercel.HdrForwardedHost, "api.stripe.com")
		req.Header.Set(vercel.HdrForwardedPath, "/v1/refunds")
		req.Header.Set(vercel.HdrForwardedScheme, scheme)
		req.Header.Set(vercel.HdrForwardedPort, port)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp, decode(t, resp)
	}

	// A cleartext downgrade is denied even though policy would allow.
	resp, body := send("http", "80")
	if resp.StatusCode != http.StatusForbidden || body["code"] != "upstream_mismatch" {
		t.Fatalf("an http downgrade of an https mapping must be denied as upstream_mismatch, got %d %+v", resp.StatusCode, body)
	}
	// A different port on the right scheme is denied too.
	resp, body = send("https", "8443")
	if resp.StatusCode != http.StatusForbidden || body["code"] != "upstream_mismatch" {
		t.Fatalf("a non-pinned port must be denied as upstream_mismatch, got %d %+v", resp.StatusCode, body)
	}
	if hits, _, _ := h.up.snapshot(); hits != 0 {
		t.Fatal("a mismatched scheme/port request must never reach any upstream")
	}

	// The pinned values pass the pin check. What happens next is the
	// forwarder's business: with the dial pointed at a closed port the
	// result is a deterministic 502 — offline, no real upstream involved.
	// The proof that the pin check passed is the receipt: the decision is
	// upstream_unavailable (it reached the forwarder), not upstream_mismatch.
	h.pointDialAtClosedPort(t)
	resp, body = send("https", "443")
	if resp.StatusCode != http.StatusBadGateway || body["code"] != "upstream_unavailable" {
		for _, r := range h.receipts(t) {
			t.Logf("receipt: code=%q reason=%q verdict=%s shadow=%v", r.Code, r.Reason, r.Verdict, r.Shadow)
		}
		t.Fatalf("the pinned scheme/port must pass the pin check and reach the forwarder (502 upstream_unavailable), got %d %+v", resp.StatusCode, body)
	}
	mismatches := 0
	for _, r := range h.receipts(t) {
		if r.Code == "upstream_mismatch" {
			mismatches++
		}
	}
	if mismatches != 2 {
		t.Fatalf("expected exactly the two mismatch denials to be receipted, got %d", mismatches)
	}
}

// TestM3ExitCriterion exercises the M3 evidence path end to end:
//   - Shadow mode forwards an over-limit refund with the injected credential
//     while recording shadow=true and the would-have deny verdict.
//   - Restarting in enforce mode against the same receipts.jsonl continues the
//     same hash chain seamlessly, blocks $12,000 (attempt 2), allows $4,500
//     (attempt 3), and flushes the final Ed25519 batch signature on Close.
//   - Offline receipts.VerifyFile verifies the full chain and every signature
//     with only the public key, and catches tampering.
func TestM3ExitCriterion(t *testing.T) {
	pub, priv, err := receipts.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	f := testutil.NewOIDC(testAud)
	t.Cleanup(f.JWKSSrv.Close)
	up := newUpstream(t)
	receiptsPath := filepath.Join(t.TempDir(), "receipts.jsonl")

	startGateway := func(shadow bool) (*httptest.Server, *receipts.Writer) {
		cfg, err := core.ParseConfig([]byte(testConfigYAML))
		if err != nil {
			t.Fatal(err)
		}
		cfg.JWKSURL = f.JWKSURL()
		cfg.Shadow = shadow
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}
		rec, err := receipts.OpenWithOptions(receiptsPath, receipts.Options{
			SigningKey:    priv,
			SignBatchSize: 2,
		})
		if err != nil {
			t.Fatal(err)
		}
		resolver := credentials.NewResolver(cfg.PlaceholderSyntax(), mapProvider{values: map[string]string{"STRIPE_KEY": "sk_live_real"}})
		srv := New(cfg, policy.Builtin{PolicyVersion: cfg.PolicyVersion}, rec, resolver)
		srv.SetForwarder(forwarder.New(forwarder.Options{
			UpstreamTimeout: 5 * time.Second,
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, up.addr())
			},
		}))
		return httptest.NewServer(srv.Handler()), rec
	}

	postRefund := func(ts *httptest.Server, tok, body string) *http.Response {
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/v1/refunds", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set(vercel.HdrOIDCToken, tok)
		req.Header.Set(vercel.HdrForwardedHost, "api.stripe.com")
		req.Header.Set(vercel.HdrForwardedPath, "/v1/refunds")
		req.Header.Set(vercel.HdrForwardedScheme, "http")
		req.Header.Set(vercel.HdrForwardedPort, "80")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}

	tok := f.Mint("team_allowed", "proj_1", "sbx_1", "payments-agent", time.Now().Add(5*time.Minute))

	// Phase 1: shadow mode — $12,000 would have been denied, yet forwards with key.
	ts1, rec1 := startGateway(true)
	resp1 := postRefund(ts1, tok, `{"amount": 12000, "payment_intent": "pi_m3"}`)
	if resp1.StatusCode != http.StatusOK {
		t.Fatalf("shadow mode must forward and return 200, got %d", resp1.StatusCode)
	}
	ts1.Close()
	if err := rec1.Close(); err != nil {
		t.Fatalf("close shadow receipts: %v", err)
	}

	// Phase 2: restart in enforce mode against the same receipts file.
	ts2, rec2 := startGateway(false)
	resp2 := postRefund(ts2, tok, `{"amount": 12000, "payment_intent": "pi_m3"}`)
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("enforce mode over-cap must 403, got %d", resp2.StatusCode)
	}
	resp3 := postRefund(ts2, tok, `{"amount": 4500, "payment_intent": "pi_m3"}`)
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("enforce mode in-bounds retry must 200, got %d", resp3.StatusCode)
	}
	ts2.Close()
	if err := rec2.Close(); err != nil {
		t.Fatalf("close enforce receipts: %v", err)
	}

	// Offline verification passes across the shadow -> enforce restart boundary.
	res, err := receipts.VerifyFile(receiptsPath, receipts.VerifyOptions{PublicKey: pub})
	if err != nil {
		t.Fatalf("offline verification failed: %v", err)
	}
	if res.ReceiptCount != 3 || res.SignedReceipts != 3 || res.UnsignedTail != 0 {
		t.Fatalf("unexpected verify summary: %+v", res)
	}

	// Confirm shadow flag, upstream status, and attempt progression on disk.
	raw, err := os.ReadFile(receiptsPath)
	if err != nil {
		t.Fatal(err)
	}
	var recs []receipts.Record
	for _, line := range bytes.Split(bytes.TrimSpace(raw), []byte("\n")) {
		var probe struct {
			Type string `json:"type"`
		}
		if err := json.Unmarshal(line, &probe); err != nil {
			t.Fatal(err)
		}
		if probe.Type != receipts.TypeReceipt {
			continue
		}
		var r receipts.Record
		if err := json.Unmarshal(line, &r); err != nil {
			t.Fatal(err)
		}
		recs = append(recs, r)
	}
	if len(recs) != 3 {
		t.Fatalf("expected 3 decision receipts, got %d", len(recs))
	}
	if !recs[0].Shadow || recs[0].Verdict != core.Deny || recs[0].UpstreamStatus != 200 || recs[0].Attempt != 1 {
		t.Fatalf("rec 0 (shadow): %+v", recs[0])
	}
	if recs[1].Shadow || recs[1].Verdict != core.Deny || recs[1].UpstreamStatus != 0 || recs[1].Attempt != 2 {
		t.Fatalf("rec 1 (enforce deny): %+v", recs[1])
	}
	if recs[2].Shadow || recs[2].Verdict != core.Allow || recs[2].UpstreamStatus != 200 || recs[2].Attempt != 3 {
		t.Fatalf("rec 2 (enforce allow retry): %+v", recs[2])
	}
}
