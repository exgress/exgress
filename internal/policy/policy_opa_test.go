package policy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/exgress/exgress/internal/core"
)

// opaDataAPIMock stands in for OPA's Data API: requests arrive as
// {"input": …} at /v1/data/<path>, responses are wrapped in {"result": …}.
func opaDataAPIMock(t *testing.T, path string, policy func(input HookRequest) map[string]any) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/v1/data/"+path) {
			t.Errorf("OPA endpoint path = %q, want /v1/data/%s", r.URL.Path, path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		var envelope struct {
			Input HookRequest `json:"input"`
		}
		if err := json.NewDecoder(r.Body).Decode(&envelope); err != nil {
			t.Errorf("OPA request not input-wrapped: %v", err)
		}
		doc := policy(envelope.Input)
		w.Header().Set("Content-Type", "application/json")
		if doc == nil {
			// OPA's undefined: no result at all.
			_, _ = w.Write([]byte(`{}`))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": doc})
	}))
}

func TestOPAModeHappyPaths(t *testing.T) {
	srv := opaDataAPIMock(t, "exgress/policy/verdict", func(in HookRequest) map[string]any {
		amount, _ := in.Arguments["amount"].(float64)
		if amount > 5000 {
			return map[string]any{
				"verdict":           "deny",
				"rule":              "refund.per_call_limit.tier2",
				"reason":            "over cap",
				"corrective_action": "retry <= 5000",
				"policy_version":    "opa-bundle-v1",
			}
		}
		return map[string]any{"verdict": "allow", "policy_version": "opa-bundle-v1"}
	})
	t.Cleanup(srv.Close)

	h := NewHookOPA(srv.URL, "tok", "exgress/policy/verdict", 2000)
	rec := &core.RequestRecord{Method: "POST", Host: "api.stripe.com", Path: "/v1/refunds", BodySize: 42}

	allow := h.Evaluate(core.Identity{}, rec, refundMapping, map[string]any{"amount": 4500.0})
	if !allow.Allowed() || allow.PolicyVersion != "opa-bundle-v1" {
		t.Fatalf("OPA allow path broken: %+v", allow)
	}

	deny := h.Evaluate(core.Identity{}, rec, refundMapping, map[string]any{"amount": 12000.0})
	if deny.Allowed() || deny.Code != core.CodePolicyViolation || deny.Rule != "refund.per_call_limit.tier2" || deny.CorrectiveAction != "retry <= 5000" {
		t.Fatalf("OPA deny path broken: %+v", deny)
	}
}

func TestOPAModeUndefinedIsDefaultDeny(t *testing.T) {
	srv := opaDataAPIMock(t, "exgress/policy/verdict", func(HookRequest) map[string]any {
		return nil // policy undefined for this input
	})
	t.Cleanup(srv.Close)

	h := NewHookOPA(srv.URL, "", "exgress/policy/verdict", 2000)
	d := h.Evaluate(core.Identity{}, &core.RequestRecord{}, refundMapping, map[string]any{"amount": 1.0})
	if d.Allowed() || d.Code != core.CodePolicyViolation {
		t.Fatalf("OPA undefined must be a deny (default-deny), got %+v", d)
	}
	if !strings.Contains(d.Reason, "undefined") {
		t.Fatalf("deny reason should name the undefined policy, got %q", d.Reason)
	}
}

func TestOPAModeGarbageResultFailsClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"result": {"verdict": "maybe"}}`))
	}))
	t.Cleanup(srv.Close)

	h := NewHookOPA(srv.URL, "", "exgress/policy/verdict", 2000)
	d := h.Evaluate(core.Identity{}, &core.RequestRecord{}, refundMapping, nil)
	if d.Allowed() || d.Code != core.CodeEvaluatorUnavailable {
		t.Fatalf("OPA unknown verdict must fail closed, got %+v", d)
	}
}

func TestOPAModeOutageFailsClosed(t *testing.T) {
	h := NewHookOPA("http://127.0.0.1:1", "", "exgress/policy/verdict", 100)
	d := h.Evaluate(core.Identity{}, &core.RequestRecord{}, refundMapping, nil)
	if d.Allowed() || d.Code != core.CodeEvaluatorUnavailable {
		t.Fatalf("OPA outage must fail closed, got %+v", d)
	}
}

func TestOPAModeSendsInputEnvelopeAndAuth(t *testing.T) {
	var sawAuth, sawInput bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = r.Header.Get("Authorization") == "Bearer tok"
		var raw map[string]any
		_ = json.NewDecoder(r.Body).Decode(&raw)
		if in, ok := raw["input"].(map[string]any); ok {
			sawInput = ok
			if _, ok := in["arguments"]; !ok {
				t.Error("input envelope missing arguments")
			}
			if _, ok := in["request"]; !ok {
				t.Error("input envelope missing request")
			}
		}
		_, _ = w.Write([]byte(`{"result": {"verdict": "allow"}}`))
	}))
	t.Cleanup(srv.Close)

	h := NewHookOPA(srv.URL, "tok", "exgress/policy/verdict", 2000)
	d := h.Evaluate(core.Identity{}, &core.RequestRecord{}, refundMapping, map[string]any{"amount": 1.0})
	if !d.Allowed() {
		t.Fatalf("expected allow, got %+v", d)
	}
	if !sawAuth || !sawInput {
		t.Fatalf("OPA request envelope/auth wrong (auth=%v input=%v)", sawAuth, sawInput)
	}
}
