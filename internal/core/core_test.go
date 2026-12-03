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
		{"signing key path and env mutually exclusive", func(c *Config) {
			c.ReceiptsSigningKeyPath = "/etc/exgress/signing.pem"
			c.ReceiptsSigningKeyEnv = "EXGRESS_SIGNING_KEY"
		}, true},
		{"negative receipts_sign_batch_size", func(c *Config) {
			c.ReceiptsSignBatchSize = -1
		}, true},
		{"unknown receipts_sync", func(c *Config) {
			c.ReceiptsSync = "never"
		}, true},
		{"valid receipts_sync always", func(c *Config) {
			c.ReceiptsSync = "always"
			c.ReceiptsSignBatchSize = 50
			c.ShutdownTimeoutSeconds = 10
		}, false},
		{"negative shutdown_timeout_seconds", func(c *Config) {
			c.ShutdownTimeoutSeconds = -5
		}, true},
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
	return Config{
		ForwardURL:   "https://gw.example.com/f",
		JWKSURL:      "https://v/jwks",
		AllowedTeams: []string{"team_1"},
		Credentials: &Credentials{
			Static: &StaticCredentials{Env: map[string]string{"STRIPE_KEY": "EXG_STRIPE_KEY"}},
		},
		Mappings: []Mapping{{
			Host: "api.stripe.com", PathPrefix: "/v1/refunds", Method: "POST", Tool: "stripe.create_refund",
			InjectHeaders: map[string]string{"Authorization": "Bearer ${exgress.secrets.STRIPE_KEY}"},
		}},
		EvaluatorTimeoutMS: 250,
	}
}

func TestValidateCredentials(t *testing.T) {
	tests := []struct {
		name  string
		mut   func(*Config)
		fails bool
	}{
		{"valid static", func(*Config) {}, false},
		{"bare placeholder", func(c *Config) {
			c.Mappings[0].InjectHeaders = map[string]string{"Authorization": "${exgress.secrets.STRIPE_KEY}"}
		}, false},
		{"placeholder at the start", func(c *Config) {
			c.Mappings[0].InjectHeaders = map[string]string{"Authorization": "${exgress.secrets.STRIPE_KEY}, v1"}
		}, false},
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
			c.Mappings[0].InjectHeaders = map[string]string{"Authorization": "Bearer ${exgress.secrets.OTHER}"}
		}, true},
		{"placeholder with aws provider", func(c *Config) {
			c.Credentials.Static = nil
			c.Credentials.AWSSecretsManager = &AWSSecretsManagerCredentials{
				Region:  "us-east-1",
				Secrets: map[string]string{"STRIPE_KEY": "arn:aws:secretsmanager:us-east-1:1:secret:k"},
			}
		}, false},
		{"malformed: opening with no close", func(c *Config) {
			c.Mappings[0].InjectHeaders = map[string]string{"Authorization": "Bearer ${exgress.secrets.STRIPE_KEY"}
		}, true},
		{"malformed: empty name", func(c *Config) {
			c.Mappings[0].InjectHeaders = map[string]string{"Authorization": "Bearer ${exgress.secrets.}"}
		}, true},
		{"stray closing delimiter next to a placeholder", func(c *Config) {
			c.Mappings[0].InjectHeaders = map[string]string{"Authorization": "Bearer ${exgress.secrets.STRIPE_KEY} }"}
		}, true},
		{"stray closing delimiter in a static value", func(c *Config) {
			c.Mappings[0].InjectHeaders = map[string]string{"X-Env": "a } b"}
		}, true},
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
				"Authorization": "${exgress.secrets.STRIPE_KEY} ${exgress.secrets.OTHER}",
			}
		}, true},
		{"empty header value", func(c *Config) {
			c.Mappings[0].InjectHeaders = map[string]string{"Authorization": ""}
		}, true},
		{"header value with line break", func(c *Config) {
			c.Mappings[0].InjectHeaders = map[string]string{"Authorization": "Bearer x\r\nX-Injected: 1"}
		}, true},
		{"invalid header name: parenthesis", func(c *Config) {
			c.Mappings[0].InjectHeaders = map[string]string{"X-Key(": "v"}
		}, true},
		{"invalid header name: at-sign", func(c *Config) {
			c.Mappings[0].InjectHeaders = map[string]string{"X-Key@host": "v"}
		}, true},
		{"invalid header name: space", func(c *Config) {
			c.Mappings[0].InjectHeaders = map[string]string{"Bad Header": "v"}
		}, true},
		{"invalid header name: non-ascii", func(c *Config) {
			c.Mappings[0].InjectHeaders = map[string]string{"X-K\u00e9y": "v"}
		}, true},
		{"valid header name with digits and hyphen", func(c *Config) {
			c.Mappings[0].InjectHeaders = map[string]string{"X-Api-Key-2": "${exgress.secrets.STRIPE_KEY}"}
		}, false},
		{"empty header name", func(c *Config) {
			c.Mappings[0].InjectHeaders = map[string]string{"": "v"}
		}, true},
		{"case-duplicate header names", func(c *Config) {
			c.Credentials.Static.Env["OTHER"] = "EXG_OTHER"
			c.Mappings[0].InjectHeaders = map[string]string{
				"Authorization": "${exgress.secrets.STRIPE_KEY}",
				"authorization": "${exgress.secrets.OTHER}",
			}
		}, true},
		{"custom delimiters valid", func(c *Config) {
			c.Credentials.PlaceholderOpen, c.Credentials.PlaceholderClose = "<<", ">>"
			c.Mappings[0].InjectHeaders = map[string]string{"Authorization": "Bearer <<STRIPE_KEY>>"}
		}, false},
		{"custom open without close", func(c *Config) {
			c.Credentials.PlaceholderOpen = "<<"
		}, true},
		{"custom close without open", func(c *Config) {
			c.Credentials.PlaceholderClose = ">>"
		}, true},
		{"custom delimiters with whitespace", func(c *Config) {
			c.Credentials.PlaceholderOpen, c.Credentials.PlaceholderClose = "<< ", ">>"
		}, true},
		{"custom delimiters containing each other", func(c *Config) {
			c.Credentials.PlaceholderOpen, c.Credentials.PlaceholderClose = "<<", "<<"
		}, true},
		{"single-character delimiters are valid — the operator picks them", func(c *Config) {
			c.Credentials.PlaceholderOpen, c.Credentials.PlaceholderClose = "<", ">"
			c.Mappings[0].InjectHeaders = map[string]string{"Authorization": "Bearer <STRIPE_KEY>"}
		}, false},
		{"upstream_scheme http is a valid opt-in", func(c *Config) { c.Mappings[0].UpstreamScheme = "http" }, false},
		{"upstream_scheme invalid", func(c *Config) { c.Mappings[0].UpstreamScheme = "ftp" }, true},
		{"upstream_port valid", func(c *Config) { c.Mappings[0].UpstreamPort = "8443" }, false},
		{"upstream_port out of range", func(c *Config) { c.Mappings[0].UpstreamPort = "70000" }, true},
		{"upstream_port not numeric", func(c *Config) { c.Mappings[0].UpstreamPort = "https" }, true},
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

func TestPlaceholderSyntaxDefault(t *testing.T) {
	if c := (Config{}); c.PlaceholderSyntax() != DefaultPlaceholderSyntax {
		t.Fatalf("default syntax must be %+v, got %+v", DefaultPlaceholderSyntax, c.PlaceholderSyntax())
	}
	c := Config{Credentials: &Credentials{PlaceholderOpen: "<<", PlaceholderClose: ">>"}}
	if c.PlaceholderSyntax() != (PlaceholderSyntax{Open: "<<", Close: ">>"}) {
		t.Fatalf("configured delimiters must win, got %+v", c.PlaceholderSyntax())
	}
}

func TestFindPlaceholder(t *testing.T) {
	syn := DefaultPlaceholderSyntax
	tests := []struct {
		value string
		name  string
		state PlaceholderState
		// what remains when the placeholder's byte range is removed
		rest string
	}{
		{"${exgress.secrets.K}", "K", PlaceholderFound, ""},
		{"Bearer ${exgress.secrets.K}", "K", PlaceholderFound, "Bearer "},
		{"${exgress.secrets.K}, v1", "K", PlaceholderFound, ", v1"},
		{"a ${exgress.secrets.a.b-c_d9} b", "a.b-c_d9", PlaceholderFound, "a  b"},
		{"${exgress.secrets.my key}", "my key", PlaceholderFound, ""},
		{"${exgress.secrets.}", "", PlaceholderFound, ""},
		{"no placeholder", "", PlaceholderNone, "no placeholder"},
		{"text ${exgress.other.K}", "", PlaceholderNone, "text ${exgress.other.K}"},
		{"Bearer ${exgress.secrets.K", "", PlaceholderMalformed, ""},
		{"${exgress.secrets.K", "", PlaceholderMalformed, ""},
	}
	for _, tt := range tests {
		ph, _, state := FindPlaceholder(tt.value, syn)
		if state != tt.state {
			t.Fatalf("FindPlaceholder(%q) state = %v, want %v", tt.value, state, tt.state)
		}
		if state != PlaceholderFound {
			continue
		}
		if ph.Name != tt.name {
			t.Fatalf("FindPlaceholder(%q) name = %q, want %q", tt.value, ph.Name, tt.name)
		}
		// The byte range must cover exactly the placeholder: removing it
		// leaves rest.
		if got := tt.value[:ph.Start] + tt.value[ph.End:]; got != tt.rest {
			t.Fatalf("FindPlaceholder(%q) range %d..%d leaves %q, want %q", tt.value, ph.Start, ph.End, got, tt.rest)
		}
	}
}

func TestParseConfigCredentials(t *testing.T) {
	cfg, err := ParseConfig([]byte(`
forward_url: https://gw.example.com/f
jwks_url: https://v/jwks
allowed_teams: [team_1]
credentials:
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
      Authorization: Bearer ${exgress.secrets.STRIPE_KEY}
      X-Crm-Token: ${exgress.secrets.CRM_TOKEN}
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
	if cfg.Mappings[0].InjectHeaders["Authorization"] != "Bearer ${exgress.secrets.STRIPE_KEY}" {
		t.Fatalf("inject_headers not parsed: %+v", cfg.Mappings[0].InjectHeaders)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("unexpected validation error: %v", err)
	}
	// Unknown keys inside the credentials block are hard errors, like
	// everywhere else. The old prefix key is one of them now.
	if _, err := ParseConfig([]byte("credentials:\n  provder: {}\n")); err == nil {
		t.Fatal("strict parsing must reject unknown keys inside credentials")
	}
	if _, err := ParseConfig([]byte("credentials:\n  placeholder_prefix: X_\n")); err == nil {
		t.Fatal("strict parsing must reject the retired placeholder_prefix key")
	}
}
