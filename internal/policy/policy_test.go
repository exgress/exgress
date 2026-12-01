package policy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/exgress/exgress/internal/core"
)

var refundMapping = core.Mapping{
	Host: "api.stripe.com", PathPrefix: "/v1/refunds", Method: "POST", Tool: "stripe.create_refund",
	Rules: []core.Rule{{
		Name: "refund.per_call_limit.tier2", Type: core.RuleNumericMax, Argument: "amount", Max: 5000,
		Reason:           "Refund of 12000.00 exceeds the per-call limit of 5000.00 for this agent.",
		CorrectiveAction: "Retry with amount <= 5000.00, or route to tier-1 approval.",
	}},
}

func TestBuiltinAllowsWithinCap(t *testing.T) {
	b := Builtin{PolicyVersion: "builtin-test"}
	d := b.Evaluate(core.Identity{}, nil, refundMapping, map[string]any{"amount": 4500.0})
	if !d.Allowed() {
		t.Fatalf("expected allow, got %+v", d)
	}
	if d.PolicyVersion != "builtin-test" {
		t.Fatalf("policy version must be stamped: %+v", d)
	}
}

func TestBuiltinDeniesOverCap(t *testing.T) {
	b := Builtin{PolicyVersion: "builtin-test"}
	d := b.Evaluate(core.Identity{}, nil, refundMapping, map[string]any{"amount": 12000.0})
	if d.Allowed() || d.Code != core.CodePolicyViolation {
		t.Fatalf("expected policy_violation deny, got %+v", d)
	}
	if d.Rule != "refund.per_call_limit.tier2" {
		t.Fatalf("rule must be named: %+v", d)
	}
	if d.CorrectiveAction == "" {
		t.Fatal("corrective action must be present for rule denials")
	}
}

func TestBuiltinDeterministic(t *testing.T) {
	b := Builtin{PolicyVersion: "builtin-test"}
	args := map[string]any{"amount": 12000.0}
	first := b.Evaluate(core.Identity{}, nil, refundMapping, args)
	second := b.Evaluate(core.Identity{}, nil, refundMapping, args)
	if first != second {
		t.Fatalf("builtin evaluation must be deterministic: %+v vs %+v", first, second)
	}
}

func TestBuiltinMissingRuleArgumentFailsClosed(t *testing.T) {
	b := Builtin{}
	d := b.Evaluate(core.Identity{}, nil, refundMapping, map[string]any{})
	if d.Allowed() || d.Code != core.CodeArgumentMissing {
		t.Fatalf("expected argument_missing deny, got %+v", d)
	}
}

func TestBuiltinNonNumericFailsClosed(t *testing.T) {
	b := Builtin{}
	d := b.Evaluate(core.Identity{}, nil, refundMapping, map[string]any{"amount": "twelve-thousand"})
	if d.Allowed() || d.Code != core.CodePolicyViolation {
		t.Fatalf("expected policy_violation deny for non-numeric cap argument, got %+v", d)
	}
}

func TestHookHappyPaths(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in HookRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			t.Errorf("bad hook request: %v", err)
		}
		if r.Header.Get("Authorization") != "Bearer tok" {
			t.Errorf("hook auth header missing")
		}
		// Bodies never leave the gateway: assert only arguments and digest
		// arrived, and that the tool is the mapped one.
		if in.Request.Tool != "stripe.create_refund" {
			t.Errorf("tool not mapped: %q", in.Request.Tool)
		}
		if in.Request.BodySize != 42 {
			t.Errorf("body size must be metadata only, got %d", in.Request.BodySize)
		}
		amount, _ := in.Arguments["amount"].(float64)
		w.Header().Set("Content-Type", "application/json")
		if amount > 5000 {
			_ = json.NewEncoder(w).Encode(HookResponse{
				Verdict: core.Deny, Rule: "refund.per_call_limit.tier2",
				Reason: "over cap", CorrectiveAction: "retry <= 5000",
				PolicyVersion: "policy-v1", SnapshotID: "snap-1",
			})
			return
		}
		_ = json.NewEncoder(w).Encode(HookResponse{
			Verdict: core.Allow, Rule: "refund.allow", PolicyVersion: "policy-v1", SnapshotID: "snap-1",
		})
	}))
	defer srv.Close()

	h := NewHook(srv.URL, "tok", 2000)
	rec := &core.RequestRecord{Method: "POST", Host: "api.stripe.com", Path: "/v1/refunds", BodySize: 42}

	allow := h.Evaluate(core.Identity{}, rec, refundMapping, map[string]any{"amount": 4500.0})
	if !allow.Allowed() || allow.SnapshotID != "snap-1" {
		t.Fatalf("hook allow path broken: %+v", allow)
	}

	deny := h.Evaluate(core.Identity{}, rec, refundMapping, map[string]any{"amount": 12000.0})
	if deny.Allowed() || deny.Code != core.CodePolicyViolation || deny.Rule != "refund.per_call_limit.tier2" || deny.CorrectiveAction != "retry <= 5000" {
		t.Fatalf("hook deny path broken: %+v", deny)
	}
}

func TestHookFailClosedOnOutage(t *testing.T) {
	h := NewHook("http://127.0.0.1:1", "tok", 100) // nothing listens
	d := h.Evaluate(core.Identity{}, &core.RequestRecord{}, refundMapping, map[string]any{"amount": 1.0})
	if d.Allowed() || d.Code != core.CodeEvaluatorUnavailable {
		t.Fatalf("hook outage must deny fail-closed, got %+v", d)
	}
}

func TestHookFailClosedOnBadStatusAndBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	h := NewHook(srv.URL, "", 2000)
	d := h.Evaluate(core.Identity{}, &core.RequestRecord{}, refundMapping, nil)
	if d.Allowed() || d.Code != core.CodeEvaluatorUnavailable {
		t.Fatalf("hook 500 must deny fail-closed, got %+v", d)
	}

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("this is not json"))
	}))
	defer srv2.Close()
	h2 := NewHook(srv2.URL, "", 2000)
	d2 := h2.Evaluate(core.Identity{}, &core.RequestRecord{}, refundMapping, nil)
	if d2.Allowed() || d2.Code != core.CodeEvaluatorUnavailable {
		t.Fatalf("hook garbage must deny fail-closed, got %+v", d2)
	}
}

func TestHookTimeoutFailsClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		time.Sleep(300 * time.Millisecond)
		_, _ = w.Write([]byte(`{"verdict":"allow"}`))
	}))
	defer srv.Close()
	h := NewHook(srv.URL, "", 50)
	d := h.Evaluate(core.Identity{}, &core.RequestRecord{}, refundMapping, nil)
	if d.Allowed() || d.Code != core.CodeEvaluatorUnavailable {
		t.Fatalf("hook timeout must deny fail-closed, got %+v", d)
	}
}

func TestHookUnknownVerdictFailsClosed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"verdict":"maybe"}`))
	}))
	defer srv.Close()
	h := NewHook(srv.URL, "", 2000)
	d := h.Evaluate(core.Identity{}, &core.RequestRecord{}, refundMapping, nil)
	if d.Allowed() || d.Code != core.CodeEvaluatorUnavailable {
		t.Fatalf("unknown verdict must deny fail-closed, got %+v", d)
	}
}
