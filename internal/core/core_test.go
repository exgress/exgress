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

// credBase is a valid configuration with one static credential and one
// injected header that uses it.
func credBase() Config {
	c := Config{
		ForwardURL:   "https://gw.example.com/f",
		JWKSURL:      "https://v/jwks",
		AllowedTeams: []string{"team_1"},
		Credentials: &Credentials{
			Static: &StaticCredentials{Env: map[string]string{"STRIPE_KEY": "EXG_STRIPE_KEY"}},
		},
		Mappings: []Mapping{{
			Host: "api.stripe.com", PathPrefix: "/v1/refunds", Method: "POST", Tool: "stripe.create_refund",
			InjectHeaders: map[string]string{"Authorization": "Bearer EXGRESS_VAULT_STRIPE_KEY"},
		}},
		EvaluatorTimeoutMS: 250,
	}
	return c
}

func TestValidateCredentials(t *testing.T) {
	tests := []struct {
		name  string
		mut   func(*Config)
		fails bool
	}{
		{"valid static", func(*Config) {}, false},
		{"no credentials block, no injection", func(c *Config) {
			c.Credentials = nil
			c.Mappings[0].InjectHeaders = nil
		}, false},
		{"no credentials block, static header value", func(c *Config) {
			c.Credentials = nil
			c.Mappings[0].InjectHeaders = map[string]string{"X-Env": "prod"}
		}, false},
		{"placeholder with no credentials block", func(c *Config) { c.Credentials = nil }, true},
		{"placeholder no provider maps", func(c *Config) {
			c.Mappings[0].InjectHeaders = map[string]string{"Authorization": "Bearer EXGRESS_VAULT_OTHER"}
		}, true},
		{"placeholder with aws provider", func(c *Config) {
			c.Credentials.Static = nil
			c.Credentials.AWSSecretsManager = &AWSSecretsManagerCredentials{
				Region:  "us-east-1",
				Secrets: map[string]string{"STRIPE_KEY": "arn:aws:secretsmanager:us-east-1:1:secret:k"},
			}
		}, false},
		{"aws without region", func(c *Config) {
			c.Credentials.AWSSecretsManager = &AWSSecretsManagerCredentials{
				Secrets: map[string]string{"X": "arn"},
			}
		}, true},
		{"aws without secrets", func(c *Config) {
			c.Credentials.AWSSecretsManager = &AWSSecretsManagerCredentials{Region: "us-east-1"}
		}, true},
		{"aws negative ttl", func(c *Config) {
			c.Credentials.AWSSecretsManager = &AWSSecretsManagerCredentials{
				Region: "us-east-1", Secrets: map[string]string{"X": "arn"}, CacheTTLSeconds: -1,
			}
		}, true},
		{"static block without env", func(c *Config) {
			c.Credentials.Static = &StaticCredentials{}
		}, true},
		{"two placeholders in one header", func(c *Config) {
			c.Credentials.Static.Env["OTHER"] = "EXG_OTHER"
			c.Mappings[0].InjectHeaders = map[string]string{
				"Authorization": "EXGRESS_VAULT_STRIPE_KEY EXGRESS_VAULT_OTHER",
			}
		}, true},
		{"empty header value", func(c *Config) {
			c.Mappings[0].InjectHeaders = map[string]string{"Authorization": ""}
		}, true},
		{"header value with line break", func(c *Config) {
			c.Mappings[0].InjectHeaders = map[string]string{"Authorization": "Bearer x\r\nX-Injected: 1"}
		}, true},
		{"invalid header name", func(c *Config) {
			c.Mappings[0].InjectHeaders = map[string]string{"Bad Header: Name": "v"}
		}, true},
		{"empty header name", func(c *Config) {
			c.Mappings[0].InjectHeaders = map[string]string{"": "v"}
		}, true},
		{"custom prefix valid", func(c *Config) {
			c.Credentials.PlaceholderPrefix = "SECRET__"
			c.Mappings[0].InjectHeaders = map[string]string{"Authorization": "Bearer SECRET__STRIPE_KEY"}
		}, false},
		{"custom prefix ending in a name byte is valid", func(c *Config) {
			c.Credentials.PlaceholderPrefix = "SECRET_"
			c.Mappings[0].InjectHeaders = map[string]string{"Authorization": "Bearer SECRET_STRIPE_KEY"}
		}, false},
		{"custom prefix too short", func(c *Config) {
			c.Credentials.PlaceholderPrefix = "X_"
		}, true},
		{"custom prefix with whitespace", func(c *Config) {
			c.Credentials.PlaceholderPrefix = "MY VAULT "
		}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := credBase()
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

func TestPlaceholderPrefixDefault(t *testing.T) {
	if c := (Config{}); c.PlaceholderPrefix() != DefaultPlaceholderPrefix {
		t.Fatalf("default prefix must be %q, got %q", DefaultPlaceholderPrefix, c.PlaceholderPrefix())
	}
	c := Config{Credentials: &Credentials{PlaceholderPrefix: "SECRET__"}}
	if c.PlaceholderPrefix() != "SECRET__" {
		t.Fatalf("configured prefix must win, got %q", c.PlaceholderPrefix())
	}
}

func TestPlaceholderParser(t *testing.T) {
	tests := []struct {
		value    string
		name     string
		ok       bool
		replaced string // what the value becomes when name is spliced out at start..end
	}{
		{"EXGRESS_VAULT_K", "K", true, ""},
		{"Bearer EXGRESS_VAULT_K", "K", true, "Bearer "},
		{"EXGRESS_VAULT_K, v1", "K", true, ", v1"},
		{"EXGRESS_VAULT_A.B-c_d9", "A.B-c_d9", true, ""},
		{"EXGRESS_VAULT_K!", "K", true, "!"},
		{"no placeholder", "", false, "no placeholder"},
		{"EXGRESS_VAULT_", "", false, "EXGRESS_VAULT_"},
		{"text EXGRESS_VAULT_ text", "", false, "text EXGRESS_VAULT_ text"},
	}
	for _, tt := range tests {
		name, start, end, ok := Placeholder(tt.value, DefaultPlaceholderPrefix)
		if ok != tt.ok || name != tt.name {
			t.Fatalf("Placeholder(%q) = (%q, %v), want (%q, %v)", tt.value, name, ok, tt.name, tt.ok)
		}
		if ok && tt.value[:start]+tt.value[end:] != tt.replaced {
			t.Fatalf("Placeholder(%q) range %d..%d leaves %q, want %q", tt.value, start, end, tt.value[:start]+tt.value[end:], tt.replaced)
		}
	}
}

func TestParseConfigCredentials(t *testing.T) {
	cfg, err := ParseConfig([]byte(`
forward_url: https://gw.example.com/f
jwks_url: https://v/jwks
allowed_teams: [team_1]
credentials:
  placeholder_prefix: EXGRESS_VAULT_
  static:
    env:
      STRIPE_KEY: EXG_STRIPE_KEY
  aws_secrets_manager:
    region: us-east-1
    secrets:
      CRM_TOKEN: arn:aws:secretsmanager:us-east-1:1:secret:crm
    cache_ttl_seconds: 60
mappings:
  - host: api.stripe.com
    path_prefix: /v1/refunds
    method: POST
    tool: stripe.create_refund
    inject_headers:
      Authorization: Bearer EXGRESS_VAULT_STRIPE_KEY
      X-Static-Env: production
`))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if cfg.Credentials == nil || cfg.Credentials.Static.Env["STRIPE_KEY"] != "EXG_STRIPE_KEY" {
		t.Fatalf("credentials block not parsed: %+v", cfg.Credentials)
	}
	if cfg.Credentials.AWSSecretsManager.Region != "us-east-1" || cfg.Credentials.AWSSecretsManager.CacheTTLSeconds != 60 {
		t.Fatalf("aws block not parsed: %+v", cfg.Credentials.AWSSecretsManager)
	}
	if cfg.Mappings[0].InjectHeaders["Authorization"] != "Bearer EXGRESS_VAULT_STRIPE_KEY" {
		t.Fatalf("inject_headers not parsed: %+v", cfg.Mappings[0].InjectHeaders)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
	// An unknown key inside the credentials block is a hard error, like
	// everywhere else.
	if _, err := ParseConfig([]byte("credentials:\n  provder: {}\n")); err == nil {
		t.Fatal("strict parsing must reject unknown keys inside credentials")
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
