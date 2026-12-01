package core

import (
	"fmt"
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
	return nil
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
