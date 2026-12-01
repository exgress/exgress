package core

import (
	"net/url"
	"strings"
	"testing"
)

func TestExtractArgumentsFromBody(t *testing.T) {
	m := Mapping{
		Arguments: []Argument{
			{Name: "amount", FromBody: "amount"},
			{Name: "pi", FromBody: "payment_intent"},
		},
	}
	args, d, _ := ExtractArguments(m, []byte(`{"amount": 12000.00, "payment_intent": "pi_8841"}`), url.Values{})
	if !d.Allowed() {
		t.Fatalf("expected allow, got %+v", d)
	}
	if args["amount"] != 12000.00 || args["pi"] != "pi_8841" {
		t.Fatalf("bad args: %+v", args)
	}
}

func TestExtractArgumentsNested(t *testing.T) {
	m := Mapping{Arguments: []Argument{{Name: "amount", FromBody: "data.amount"}}}
	args, d, _ := ExtractArguments(m, []byte(`{"data": {"amount": 5}}`), url.Values{})
	if !d.Allowed() {
		t.Fatalf("expected allow, got %+v", d)
	}
	if args["amount"] != float64(5) {
		t.Fatalf("bad nested arg: %+v", args)
	}
}

func TestExtractArgumentsFailClosed(t *testing.T) {
	tests := []struct {
		name string
		m    Mapping
		body string
		want string
	}{
		{"missing pointer", Mapping{Arguments: []Argument{{Name: "amount", FromBody: "amount"}}}, `{}`, CodeArgumentMissing},
		{"null pointer", Mapping{Arguments: []Argument{{Name: "amount", FromBody: "amount"}}}, `{"amount": null}`, CodeArgumentMissing},
		{"nested missing", Mapping{Arguments: []Argument{{Name: "a", FromBody: "data.amount"}}}, `{"data": {}}`, CodeArgumentMissing},
		{"malformed json", Mapping{Arguments: []Argument{{Name: "a", FromBody: "a"}}}, `{"a": `, CodeMalformedBody},
		{"no source", Mapping{Arguments: []Argument{{Name: "a"}}}, `{}`, CodeInternal},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, d, _ := ExtractArguments(tt.m, []byte(tt.body), url.Values{})
			if d.Allowed() {
				t.Fatalf("expected fail-closed deny")
			}
			if d.Code != tt.want {
				t.Fatalf("code = %q, want %q", d.Code, tt.want)
			}
		})
	}
}

func TestExtractArgumentsFromQuery(t *testing.T) {
	m := Mapping{Arguments: []Argument{{Name: "limit", FromQuery: "limit"}}}
	args, d, _ := ExtractArguments(m, nil, url.Values{"limit": {"25"}})
	if !d.Allowed() {
		t.Fatalf("expected allow, got %+v", d)
	}
	if args["limit"] != "25" {
		t.Fatalf("bad arg: %+v", args)
	}
	_, d, _ = ExtractArguments(m, nil, url.Values{})
	if d.Allowed() || d.Code != CodeArgumentMissing {
		t.Fatalf("expected argument_missing deny, got %+v", d)
	}
}

func TestDigestDeterministic(t *testing.T) {
	a := &RequestRecord{Method: "POST", Host: "h", Path: "/p", Query: "q=1", BodySHA256: "abc"}
	b := &RequestRecord{Method: "POST", Host: "h", Path: "/p", Query: "q=1", BodySHA256: "abc"}
	if a.Digest() != b.Digest() {
		t.Fatal("digest must be deterministic for identical requests")
	}
	b.Host = "other"
	if a.Digest() == b.Digest() {
		t.Fatal("digest must change with the host")
	}
}

func TestParseConfigRejectsUnknownKeys(t *testing.T) {
	_, err := ParseConfig([]byte(`
forward_url: https://gw.example.com/f
jwks_url: https://v/jwks
allowed_teams: [team_1]
mappings: []
totally_unknown_key: 1
`))
	if err == nil || !strings.Contains(err.Error(), "totally_unknown_key") {
		t.Fatalf("strict parsing must reject unknown keys, got %v", err)
	}
}

func TestValidateEnforcesInvariants(t *testing.T) {
	base := func() Config {
		return Config{
			ForwardURL:   "https://gw.example.com/f",
			JWKSURL:      "https://v/jwks",
			AllowedTeams: []string{"team_1"},
			Mappings: []Mapping{{
				Host: "api.stripe.com", PathPrefix: "/v1/refunds", Method: "POST", Tool: "stripe.create_refund",
			}},
			EvaluatorTimeoutMS: 250,
		}
	}
	tests := []struct {
		name  string
		mut   func(*Config)
		fails bool
	}{
		{"valid base", func(*Config) {}, false},
		{"no forward_url", func(c *Config) { c.ForwardURL = "" }, true},
		{"no jwks", func(c *Config) { c.JWKSURL = "" }, true},
		{"no teams", func(c *Config) { c.AllowedTeams = nil }, true},
		{"no mappings", func(c *Config) { c.Mappings = nil }, true},
		{"numeric_max without max", func(c *Config) {
			c.Mappings[0].Rules = []Rule{{Name: "r", Type: RuleNumericMax, Argument: "amount"}}
		}, true},
		{"unknown rule type", func(c *Config) {
			c.Mappings[0].Rules = []Rule{{Name: "r", Type: "weird", Argument: "amount", Max: 1}}
		}, true},
		{"duplicate tool", func(c *Config) {
			c.Mappings = append(c.Mappings, c.Mappings[0])
		}, true},
		{"valid rule", func(c *Config) {
			c.Mappings[0].Rules = []Rule{{Name: "r", Type: RuleNumericMax, Argument: "amount", Max: 5000}}
		}, false},
		{"opa mode valid", func(c *Config) {
			c.EvaluatorURL = "https://opa.internal:8181"
			c.EvaluatorMode = EvaluatorModeOPA
			c.EvaluatorOPAPath = "exgress/policy/verdict"
		}, false},
		{"opa mode without url", func(c *Config) {
			c.EvaluatorMode = EvaluatorModeOPA
			c.EvaluatorOPAPath = "exgress/policy/verdict"
		}, true},
		{"opa mode without path", func(c *Config) {
			c.EvaluatorURL = "https://opa.internal:8181"
			c.EvaluatorMode = EvaluatorModeOPA
		}, true},
		{"opa path looks like url", func(c *Config) {
			c.EvaluatorURL = "https://opa.internal:8181"
			c.EvaluatorMode = EvaluatorModeOPA
			c.EvaluatorOPAPath = "https://opa/v1/data/x"
		}, true},
		{"unknown evaluator mode", func(c *Config) {
			c.EvaluatorURL = "https://eval.example.com"
			c.EvaluatorMode = "cedis"
		}, true},
		{"native mode valid", func(c *Config) {
			c.EvaluatorURL = "https://eval.example.com"
			c.EvaluatorMode = EvaluatorModeNative
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := base()
			tt.mut(&c)
			err := c.Validate()
			if tt.fails && err == nil {
				t.Fatal("expected validation error")
			}
			if !tt.fails && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestMapRequest(t *testing.T) {
	c := Config{Mappings: []Mapping{
		{Host: "api.stripe.com", PathPrefix: "/v1/refunds", Method: "POST", Tool: "stripe.create_refund"},
	}}
	if m, ok := c.MapRequest(&RequestRecord{Method: "POST", Host: "api.stripe.com", Path: "/v1/refunds"}); !ok || m.Tool != "stripe.create_refund" {
		t.Fatal("expected stripe mapping to match")
	}
	if _, ok := c.MapRequest(&RequestRecord{Method: "GET", Host: "api.stripe.com", Path: "/v1/refunds"}); ok {
		t.Fatal("method mismatch must not match")
	}
	if _, ok := c.MapRequest(&RequestRecord{Method: "POST", Host: "evil.example.com", Path: "/v1/refunds"}); ok {
		t.Fatal("host mismatch must not match")
	}
	if _, ok := c.MapRequest(&RequestRecord{Method: "POST", Host: "api.stripe.com", Path: "/v1/charges"}); ok {
		t.Fatal("path prefix mismatch must not match")
	}
}

func TestNumericArg(t *testing.T) {
	for in, want := range map[any]float64{
		float64(12): 12, "12": 12, "12.5": 12.5,
	} {
		got, err := NumericArg(in)
		if err != nil || got != want {
			t.Fatalf("NumericArg(%v) = %v, %v", in, got, err)
		}
	}
	if _, err := NumericArg("nope"); err == nil {
		t.Fatal("non-numeric string must error")
	}
	if _, err := NumericArg(true); err == nil {
		t.Fatal("bool must error")
	}
}
