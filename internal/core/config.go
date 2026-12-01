package core

import (
	"fmt"
	"net/http"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

// Config is the full gateway configuration: the policy mapping file plus the
// environment-resolved runtime settings. Loading is strict — unknown keys are
// hard errors, because silently accepted configuration is a fail-open bug.
type Config struct {
	ListenAddr   string   `yaml:"listen_addr"`
	ForwardURL   string   `yaml:"forward_url"` // public URL the vendor OIDC aud pins to
	JWKSURL      string   `yaml:"jwks_url"`
	AllowedTeams []string `yaml:"allowed_teams"`

	EvaluatorURL       string `yaml:"evaluator_url"` // empty = built-in rules only
	EvaluatorToken     string `yaml:"evaluator_token"`
	EvaluatorTimeoutMS int    `yaml:"evaluator_timeout_ms"`
	// EvaluatorMode selects the wire dialect of the evaluator: "native"
	// (hook-spec v0.1 verbatim, the default) or "opa" (OPA Data API:
	// {"input": …} / {"result": …} envelope adaptation, FR-5a).
	EvaluatorMode string `yaml:"evaluator_mode"`
	// EvaluatorOPAPath is the policy document path for OPA mode, e.g.
	// "exgress/policy/verdict" for POST /v1/data/exgress/policy/verdict.
	EvaluatorOPAPath string `yaml:"evaluator_opa_path"`

	ReceiptsPath  string `yaml:"receipts_path"`
	PolicyVersion string `yaml:"policy_version"` // label stamped into decisions
	Shadow        bool   `yaml:"shadow"`

	// Credentials configures placeholder resolution for inject_headers. A
	// nil block with no injected placeholders is valid: the gateway then
	// forwards with static header values only.
	Credentials *Credentials `yaml:"credentials"`

	Mappings []Mapping `yaml:"mappings"`
}

// DefaultConfig is the starting point a config file overrides.
func DefaultConfig() Config {
	return Config{
		ListenAddr:         ":8080",
		EvaluatorTimeoutMS: 250,
		ReceiptsPath:       "receipts.jsonl",
		PolicyVersion:      "builtin",
	}
}

// LoadConfig reads and validates a configuration file. Unknown keys, missing
// required fields, and unusable rule definitions are all hard errors.
func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return cfg, fmt.Errorf("read config: %w", err)
		}
		parsed, err := ParseConfig(data)
		if err != nil {
			return cfg, fmt.Errorf("config %s: %w", path, err)
		}
		cfg = parsed
	}
	if err := cfg.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// ParseConfig decodes configuration bytes strictly (unknown keys are errors).
// Validate is the caller's job; LoadConfig composes the two.
func ParseConfig(data []byte) (Config, error) {
	cfg := DefaultConfig()
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("parse config: %w", err)
	}
	return cfg, nil
}

// Validate enforces structural invariants of the configuration.
func (c Config) Validate() error {
	if c.ForwardURL == "" {
		return fmt.Errorf("forward_url is required: the vendor OIDC aud claim pins to it")
	}
	if c.JWKSURL == "" {
		return fmt.Errorf("jwks_url is required: the gateway refuses traffic it cannot verify")
	}
	if len(c.AllowedTeams) == 0 {
		return fmt.Errorf("allowed_teams is required: an empty team allowlist would admit no one, but an unset one must never mean everyone")
	}
	if len(c.Mappings) == 0 {
		return fmt.Errorf("at least one mapping is required: a gateway with no policy denies everything, which should be an explicit choice, not a default")
	}
	seenTool := map[string]bool{}
	for i, m := range c.Mappings {
		if m.Host == "" || m.Method == "" || m.Tool == "" {
			return fmt.Errorf("mapping %d: host, method, and tool are required", i)
		}
		if seenTool[m.Tool] {
			return fmt.Errorf("mapping %d: duplicate tool %q", i, m.Tool)
		}
		seenTool[m.Tool] = true
		switch m.UpstreamScheme {
		case "", "https", "http":
		default:
			return fmt.Errorf("mapping %d: upstream_scheme must be \"https\" or \"http\", got %q", i, m.UpstreamScheme)
		}
		if m.UpstreamPort != "" && !isPort(m.UpstreamPort) {
			return fmt.Errorf("mapping %d: upstream_port must be 1-65535, got %q", i, m.UpstreamPort)
		}
		for j, r := range m.Rules {
			if r.Name == "" || r.Argument == "" {
				return fmt.Errorf("mapping %d rule %d: name and argument are required", i, j)
			}
			switch r.Type {
			case RuleNumericMax:
				if r.Max == 0 {
					return fmt.Errorf("mapping %d rule %d (%s): numeric_max requires max > 0", i, j, r.Name)
				}
			case RuleNumericMin:
				if r.Min == 0 {
					return fmt.Errorf("mapping %d rule %d (%s): numeric_min requires min > 0", i, j, r.Name)
				}
			case RuleRequired:
			default:
				return fmt.Errorf("mapping %d rule %d: unknown rule type %q", i, j, r.Type)
			}
		}
	}
	if c.EvaluatorTimeoutMS <= 0 {
		return fmt.Errorf("evaluator_timeout_ms must be positive")
	}
	switch c.EvaluatorMode {
	case "":
		// Default: native hook-spec dialect.
	case EvaluatorModeNative:
	case EvaluatorModeOPA:
		if c.EvaluatorURL == "" {
			return fmt.Errorf("evaluator_mode %q requires evaluator_url", c.EvaluatorMode)
		}
		if c.EvaluatorOPAPath == "" {
			return fmt.Errorf("evaluator_mode %q requires evaluator_opa_path (e.g. \"exgress/policy/verdict\")", c.EvaluatorMode)
		}
		if strings.HasPrefix(c.EvaluatorOPAPath, "/") || strings.Contains(c.EvaluatorOPAPath, "//") {
			return fmt.Errorf("evaluator_opa_path must be a policy path like \"exgress/policy/verdict\", not a URL")
		}
	default:
		return fmt.Errorf("evaluator_mode must be %q or %q, got %q", EvaluatorModeNative, EvaluatorModeOPA, c.EvaluatorMode)
	}
	return c.validateCredentials()
}

// PlaceholderPrefix returns the configured credential placeholder prefix,
// or the default when none is set.
func (c Config) PlaceholderPrefix() string {
	if c.Credentials != nil && c.Credentials.PlaceholderPrefix != "" {
		return c.Credentials.PlaceholderPrefix
	}
	return DefaultPlaceholderPrefix
}

// validateCredentials checks the credential block and every injected header
// value against it. Configuration errors are startup errors: a placeholder
// that no provider could ever resolve would otherwise deny, at request
// time, traffic the configuration promised to serve.
func (c Config) validateCredentials() error {
	if c.Credentials != nil {
		cred := c.Credentials
		if cred.PlaceholderPrefix != "" {
			if len(cred.PlaceholderPrefix) < 3 || strings.ContainsAny(cred.PlaceholderPrefix, " \t\r\n\"'") {
				return fmt.Errorf("credentials.placeholder_prefix must be at least 3 characters and contain no whitespace or quotes")
			}
		}
		if cred.AWSSecretsManager != nil {
			aws := cred.AWSSecretsManager
			if aws.Region == "" {
				return fmt.Errorf("credentials.aws_secrets_manager: region is required")
			}
			if len(aws.Secrets) == 0 {
				return fmt.Errorf("credentials.aws_secrets_manager: at least one secret mapping is required")
			}
			if aws.CacheTTLSeconds < 0 {
				return fmt.Errorf("credentials.aws_secrets_manager: cache_ttl_seconds must not be negative")
			}
		}
		if cred.Static != nil && cred.Static.Env == nil {
			return fmt.Errorf("credentials.static: env is required when a static block is present")
		}
	}

	known := c.knownSecretNames()
	prefix := c.PlaceholderPrefix()
	seen := map[string]bool{}
	for i, m := range c.Mappings {
		for name, value := range m.InjectHeaders {
			if name == "" {
				return fmt.Errorf("mapping %d: inject_headers key must be a header name", i)
			}
			if strings.ContainsAny(name, " \t\r\n:") {
				return fmt.Errorf("mapping %d: inject_headers key %q is not a valid header name", i, name)
			}
			if value == "" {
				return fmt.Errorf("mapping %d: inject_headers[%s] must not be empty; to strip a header, configure the mapping without it", i, name)
			}
			if strings.ContainsAny(value, "\r\n") {
				return fmt.Errorf("mapping %d: inject_headers[%s] must not contain line breaks", i, name)
			}
			if n := strings.Count(value, prefix); n > 1 {
				return fmt.Errorf("mapping %d: inject_headers[%s] contains %d placeholders; at most one is allowed", i, name, n)
			}
			if secretName, _, _, ok := Placeholder(value, prefix); ok && !known[secretName] {
				return fmt.Errorf("mapping %d: inject_headers[%s] references secret %q, which no credential provider maps", i, name, secretName)
			}
			// Two configured names that canonicalise to the same header
			// would make which value wins depend on map iteration order,
			// and would leave one resolved secret un-zeroed.
			if seen[http.CanonicalHeaderKey(name)] {
				return fmt.Errorf("mapping %d: inject_headers lists %q more than once (names are case-insensitive)", i, name)
			}
			seen[http.CanonicalHeaderKey(name)] = true
		}
	}
	return nil
}

// knownSecretNames is the union of secret names every provider maps.
func (c Config) knownSecretNames() map[string]bool {
	known := map[string]bool{}
	if c.Credentials == nil {
		return known
	}
	if c.Credentials.Static != nil {
		for name := range c.Credentials.Static.Env {
			known[name] = true
		}
	}
	if c.Credentials.AWSSecretsManager != nil {
		for name := range c.Credentials.AWSSecretsManager.Secrets {
			known[name] = true
		}
	}
	return known
}

// Placeholder locates the first credential placeholder in a configured
// header value. It returns the secret name and the placeholder's byte range
// in value. A secret name is a run of [A-Za-z0-9_.-]; a bare prefix with no
// name after it is not a placeholder. Validation and resolution both use
// this one parser so they cannot disagree.
func Placeholder(value, prefix string) (name string, start, end int, ok bool) {
	i := strings.Index(value, prefix)
	if i < 0 {
		return "", 0, 0, false
	}
	start = i + len(prefix)
	end = start
	for end < len(value) && isNameByte(value[end]) {
		end++
	}
	if end == start {
		return "", 0, 0, false
	}
	return value[start:end], i, end, true
}

func isPort(p string) bool {
	if len(p) == 0 || len(p) > 5 {
		return false
	}
	n := 0
	for i := 0; i < len(p); i++ {
		if p[i] < '0' || p[i] > '9' {
			return false
		}
		n = n*10 + int(p[i]-'0')
	}
	return n >= 1 && n <= 65535
}

func isNameByte(c byte) bool {
	return c == '_' || c == '-' || c == '.' ||
		(c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

// MapRequest finds the mapping for a request record, or reports a fail-closed
// unmapped denial. Method and host must match exactly; path must have the
// mapping's prefix.
func (c Config) MapRequest(r *RequestRecord) (Mapping, bool) {
	for _, m := range c.Mappings {
		if strings.EqualFold(m.Host, r.Host) &&
			strings.EqualFold(m.Method, r.Method) &&
			strings.HasPrefix(r.Path, m.PathPrefix) {
			return m, true
		}
	}
	return Mapping{}, false
}

// AllowedTeam reports whether a team may use this gateway.
func (c Config) AllowedTeam(team string) bool {
	for _, t := range c.AllowedTeams {
		if t == team {
			return true
		}
	}
	return false
}
