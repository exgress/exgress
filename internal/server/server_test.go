package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/exgress/exgress/internal/adapter/vercel"
	"github.com/exgress/exgress/internal/core"
	"github.com/exgress/exgress/internal/policy"
	"github.com/exgress/exgress/internal/receipts"
	"github.com/exgress/exgress/internal/testutil"
)

const testAud = "https://gw.example.com/v1/vendors/vercel/forward"

const testConfigYAML = `
forward_url: https://gw.example.com/v1/vendors/vercel/forward
allowed_teams: [team_allowed]
policy_version: builtin-test
mappings:
  - host: api.stripe.com
    path_prefix: /v1/refunds
    method: POST
    tool: stripe.create_refund
    arguments:
      - name: amount
        from_body: amount
    rules:
      - name: refund.per_call_limit.tier2
        type: numeric_max
        argument: amount
        max: 5000
        reason: "Refund of 12000.00 exceeds the per-call limit of 5000.00 for this agent."
        corrective_action: "Retry with amount <= 5000.00, or route to tier-1 approval."
`

func newTestServer(t *testing.T, mutate func(*core.Config)) (*httptest.Server, *testutil.OIDCFixture, string) {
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

	rec, err := receipts.Open(filepath.Join(t.TempDir(), "receipts.jsonl"))
	if err != nil {
		t.Fatalf("open receipts: %v", err)
	}
	t.Cleanup(func() { _ = rec.Close() })

	// Evaluator selection mirrors cmd/exgress: unset URL = built-in rules;
	// set URL = the hook client in the configured dialect (native | opa).
	var evaluator policy.Evaluator
	switch {
	case cfg.EvaluatorURL == "":
		evaluator = policy.Builtin{PolicyVersion: cfg.PolicyVersion}
	case cfg.EvaluatorMode == core.EvaluatorModeOPA:
		evaluator = policy.NewHookOPA(cfg.EvaluatorURL, cfg.EvaluatorToken, cfg.EvaluatorOPAPath, cfg.EvaluatorTimeoutMS)
	default:
		evaluator = policy.NewHook(cfg.EvaluatorURL, cfg.EvaluatorToken, cfg.EvaluatorTimeoutMS)
	}

	srv := New(cfg, evaluator, rec)
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts, f, recPath(t, rec)
}

// recPath reaches into the writer for its file path in a type-safe way.
func recPath(t *testing.T, w *receipts.Writer) string {
	t.Helper()
	return w.Path()
}

// forwardPost simulates the live Vercel firewall's forwarded request, as
// verified against the real firewall (2026-11-29): the original request
// arrives as-is — original method, original path, original Host — plus the
// vercel-forwarded-* headers and the OIDC token. It does NOT arrive at the
// forwardURL's path; that path pins only the OIDC audience.
func forwardPost(t *testing.T, ts *httptest.Server, token string, body []byte) *http.Response {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/v1/refunds", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set(vercel.HdrOIDCToken, token)
	req.Header.Set(vercel.HdrForwardedHost, "api.stripe.com")
	req.Header.Set(vercel.HdrForwardedPath, "/v1/refunds")
	req.Header.Set(vercel.HdrForwardedScheme, "https")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

// TestM1ExitCriterion is the milestone's exit demo, executable: a forwarded
// request gets a deterministic, policy-derived verdict using built-in rules.
// The $12,000 refund is denied with a corrective action; the corrected $4,500
// retry is allowed; both decisions leave receipts.
func TestM1ExitCriterion(t *testing.T) {
	ts, f, receiptsFile := newTestServer(t, nil)
	tok := f.Mint("team_allowed", "proj_1", "sbx_1", "payments-agent", time.Now().Add(5*time.Minute))

	// --- The $12,000 refund: denied with the corrective action. ---
	resp := forwardPost(t, ts, tok, []byte(`{"payment_intent": "pi_8841", "amount": 12000.00}`))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("over-cap refund must 403, got %d", resp.StatusCode)
	}
	var deny map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&deny); err != nil {
		t.Fatalf("denial body must be JSON: %v", err)
	}
	// Golden schema: the marketing page's 403 contract.
	for _, key := range []string{"code", "rule", "reason", "corrective_action", "policy_version", "receipt"} {
		if _, ok := deny[key]; !ok {
			t.Fatalf("denial body missing %q: %+v", key, deny)
		}
	}
	if deny["code"] != "policy_violation" {
		t.Fatalf("code = %v, want policy_violation", deny["code"])
	}
	if deny["rule"] != "refund.per_call_limit.tier2" {
		t.Fatalf("rule = %v", deny["rule"])
	}
	if !bytes.Contains([]byte(deny["receipt"].(string)), []byte("rcpt_")) {
		t.Fatalf("receipt id malformed: %v", deny["receipt"])
	}

	// --- Determinism: identical request ⇒ identical verdict fields. ---
	resp2 := forwardPost(t, ts, tok, []byte(`{"payment_intent": "pi_8841", "amount": 12000.00}`))
	if resp2.StatusCode != http.StatusForbidden {
		t.Fatalf("replay must also 403, got %d", resp2.StatusCode)
	}
	var deny2 map[string]any
	_ = json.NewDecoder(resp2.Body).Decode(&deny2)
	for _, key := range []string{"code", "rule", "reason", "corrective_action", "policy_version"} {
		if deny[key] != deny2[key] {
			t.Fatalf("verdict not deterministic on %q: %v vs %v", key, deny[key], deny2[key])
		}
	}

	// --- The corrected retry: allowed. ---
	resp3 := forwardPost(t, ts, tok, []byte(`{"payment_intent": "pi_8841", "amount": 4500.00}`))
	if resp3.StatusCode != http.StatusOK {
		t.Fatalf("in-bounds retry must 200 (M1 allow envelope), got %d", resp3.StatusCode)
	}
	var allow map[string]any
	if err := json.NewDecoder(resp3.Body).Decode(&allow); err != nil {
		t.Fatalf("allow body must be JSON: %v", err)
	}
	if allow["verdict"] != "allow" || allow["code"] != "ok" {
		t.Fatalf("allow envelope wrong: %+v", allow)
	}

	// --- Every decision left a receipt. ---
	data, err := os.ReadFile(receiptsFile)
	if err != nil {
		t.Fatalf("read receipts: %v", err)
	}
	lines := bytes.Split(bytes.TrimSpace(data), []byte("\n"))
	if len(lines) != 3 {
		t.Fatalf("expected 3 receipts (deny, deny, allow), got %d", len(lines))
	}
	var first receipts.Record
	if err := json.Unmarshal(lines[0], &first); err != nil {
		t.Fatalf("receipt not JSONL: %v", err)
	}
	if first.Code != "policy_violation" || first.Rule != "refund.per_call_limit.tier2" || first.Arguments["amount"] != 12000.0 {
		t.Fatalf("receipt content wrong: %+v", first)
	}
	if first.Identity.Account != "team_allowed" || first.Identity.Agent != "payments-agent" {
		t.Fatalf("receipt identity missing: %+v", first.Identity)
	}
	var third receipts.Record
	if err := json.Unmarshal(lines[2], &third); err != nil {
		t.Fatalf("receipt not JSONL: %v", err)
	}
	if third.Verdict != "allow" || third.Code != "ok" {
		t.Fatalf("allow receipt wrong: %+v", third)
	}
}

func TestUnmappedFailsClosed(t *testing.T) {
	ts, f, _ := newTestServer(t, nil)
	tok := f.Mint("team_allowed", "p", "s", "a", time.Now().Add(5*time.Minute))

	// Original-path form, as the firewall forwards it.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/other", nil)
	req.Header.Set(vercel.HdrOIDCToken, tok)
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
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if body["code"] != "unmapped" {
		t.Fatalf("code = %v, want unmapped", body["code"])
	}
}

func TestUnauthorizedIs401AndReceipted(t *testing.T) {
	ts, _, receiptsFile := newTestServer(t, nil)

	// Original-path form, as the firewall forwards it — token stripped.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/refunds", nil)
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
	data, err := os.ReadFile(receiptsFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte(`"unauthorized"`)) {
		t.Fatal("unauthorized request must leave a receipt")
	}
}

func TestShadowModeRespondsAllowedWithWouldHaveVerdict(t *testing.T) {
	ts, f, _ := newTestServer(t, func(c *core.Config) { c.Shadow = true })
	tok := f.Mint("team_allowed", "p", "s", "a", time.Now().Add(5*time.Minute))

	resp := forwardPost(t, ts, tok, []byte(`{"amount": 12000.00}`))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("shadow mode must not enforce, got %d", resp.StatusCode)
	}
	var body map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&body)
	if body["code"] != "shadow" || body["rule"] != "refund.per_call_limit.tier2" {
		t.Fatalf("shadow response must carry the would-have verdict: %+v", body)
	}
	if v, _ := body["note"].(string); v == "" {
		t.Fatal("shadow response must note that enforcement is off")
	}
}

func TestHookEvaluatorEndToEnd(t *testing.T) {
	// The M1 contract test's other side: the gateway pointed at an external
	// evaluator (the hook) enforces the evaluator's verdicts. Fail-closed on
	// outage is covered in policy tests; here the evaluator is reachable.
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

	ts, f, _ := newTestServer(t, func(c *core.Config) {
		c.EvaluatorURL = ev.URL
		c.EvaluatorTimeoutMS = 2000
	})
	tok := f.Mint("team_allowed", "p", "s", "a", time.Now().Add(5*time.Minute))

	resp := forwardPost(t, ts, tok, []byte(`{"amount": 12000.00}`))
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("hook deny must 403, got %d", resp.StatusCode)
	}
	var deny map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&deny)
	if deny["rule"] != "semantic.refund_cap" || deny["policy_version"] != "policy-v1" {
		t.Fatalf("hook verdict fields lost in rendering: %+v", deny)
	}

	resp2 := forwardPost(t, ts, tok, []byte(`{"amount": 4500.00}`))
	if resp2.StatusCode != http.StatusOK {
		t.Fatalf("hook allow must 200, got %d", resp2.StatusCode)
	}
}
