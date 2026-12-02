// Package core holds the vendor-neutral pipeline: request records, identity,
// mapping configuration, argument extraction, and verdict types. Adapters
// normalize vendor traffic into these types; everything downstream of an
// adapter is shared across vendors.
//
// Fail-closed is the default everywhere in this package: unmapped requests,
// oversized bodies, and extraction misses are denials with reasons, never
// passes.
package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
)

// MaxBodyBytes is the evaluated body cap. Larger requests are denied
// fail-closed. Aligned with the engine's MAX_ARGUMENT_BYTES (262_144).
const MaxBodyBytes = 262_144

// Identity is the vendor-attested context for a request. Only adapters
// produce these, and only after cryptographic verification of the vendor's
// identity token.
type Identity struct {
	Vendor  string         `json:"vendor"`
	Account string         `json:"account"` // tenant selector; team_id on Vercel
	Agent   string         `json:"agent"`   // agent identity; sandbox_name on Vercel
	Session string         `json:"session"` // sandbox/project scoping
	Claims  map[string]any `json:"claims,omitempty"`
}

// RequestRecord is the vendor-neutral canonical form of one egress attempt.
type RequestRecord struct {
	Method       string            `json:"method"`
	Host         string            `json:"host"`          // the forwarded SNI; the upstream destination
	OriginalHost string            `json:"original_host"` // Host header as received (the forwardURL host at this seam)
	Path         string            `json:"path"`
	Query        string            `json:"query,omitempty"`
	Scheme       string            `json:"scheme"`            // upstream scheme, from the vendor's forwarded-scheme header
	Port         string            `json:"port,omitempty"`    // upstream port, from the vendor's forwarded-port header ("" = scheme default)
	Headers      map[string]string `json:"headers,omitempty"` // the client's request headers, vendor forwarding headers excluded
	Body         []byte            `json:"-"`
	BodySHA256   string            `json:"body_sha256"`
	BodySize     int               `json:"body_size"`
}

// Digest returns the request digest used in receipts and hook requests.
// Digests cover method, host, path, query, and body hash — never the body
// itself.
func (r *RequestRecord) Digest() string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s\x00%s", r.Method, r.Host, r.Path, r.Query, r.BodySHA256)
	return hex.EncodeToString(h.Sum(nil))
}

// Verdict is the outcome of policy evaluation.
type Verdict string

const (
	Allow Verdict = "allow"
	Deny  Verdict = "deny"
)

// Evaluator dialects for the hook client (config: evaluator_mode).
const (
	EvaluatorModeNative = "native" // hook-spec v0.1 verbatim (default)
	EvaluatorModeOPA    = "opa"    // OPA Data API envelope ({"input": …} / {"result": …})
)

// Code enumerates every reason a request can be refused. Codes are part of
// the machine-readable contract the sandbox-side agent consumes.
const (
	CodeOK                    = "ok"
	CodeUnauthorized          = "unauthorized"           // OIDC verification failed
	CodeHostMismatch          = "host_mismatch"          // domain fronting: client Host != SNI (adapters that observe the client's inner Host, e.g. the inc-2 MITM adapter; the Vercel forwardURL seam never sees it)
	CodeUnmapped              = "unmapped"               // no policy for host/path/method
	CodeBodyTooLarge          = "body_too_large"         // over MaxBodyBytes
	CodeMalformedBody         = "malformed_body"         // body is not valid JSON where required
	CodeArgumentMissing       = "argument_missing"       // configured pointer resolved nothing
	CodePolicyViolation       = "policy_violation"       // a rule denied the action
	CodeEvaluatorUnavailable  = "evaluator_unavailable"  // hook timeout/error: fail-closed
	CodeCredentialUnavailable = "credential_unavailable" // a credential placeholder could not be resolved after an allow: fail-closed
	CodeUpstreamUnavailable   = "upstream_unavailable"   // allowed and injected, but the upstream could not be reached: 502, never an allow-shaped response
	CodeUpstreamMismatch      = "upstream_mismatch"      // the forwarded scheme/port disagrees with the mapping's pinned upstream
	CodeInternal              = "internal"               // unexpected; still fail-closed
)

// Decision is the result of the pipeline for one request: the verdict, the
// rule that produced it, and the remediation the agent can act on.
type Decision struct {
	Verdict          Verdict `json:"verdict"`
	Code             string  `json:"code"`
	Rule             string  `json:"rule,omitempty"`
	Reason           string  `json:"reason,omitempty"`
	CorrectiveAction string  `json:"corrective_action,omitempty"`
	PolicyVersion    string  `json:"policy_version,omitempty"`
	SnapshotID       string  `json:"snapshot_id,omitempty"`
}

// Allowed reports whether the request passed policy.
func (d Decision) Allowed() bool { return d.Verdict == Allow }

// Deny builds a deny decision with a code and reason.
func NewDeny(code, reason string) Decision {
	return Decision{Verdict: Deny, Code: code, Reason: reason}
}

// MapResult is what the mapping stage produces for a matched request.
type MapResult struct {
	Tool      string
	Arguments map[string]any
	Mapping   Mapping
}

// Mapping is one configured (host, path, method) route to a tool plus its
// extraction pointers, built-in rules, and the upstream headers exgress
// rewrites on an allowed request.
type Mapping struct {
	Host       string     `yaml:"host"        json:"host"`
	PathPrefix string     `yaml:"path_prefix" json:"path_prefix"`
	Method     string     `yaml:"method"      json:"method"`
	Tool       string     `yaml:"tool"        json:"tool"`
	Arguments  []Argument `yaml:"arguments"   json:"arguments"`
	// InjectHeaders are upstream header values exgress sets on an allowed
	// request, replacing whatever the sandbox sent for those header names.
	// Values may embed one credential placeholder, written
	// ${exgress.secrets.NAME} by default. The sandbox's value for a listed
	// header is removed even when the configured value is static.
	InjectHeaders map[string]string `yaml:"inject_headers" json:"inject_headers,omitempty"`
	// UpstreamScheme is the scheme the forwarder uses for this mapping's
	// upstream: "https" (the default) or "http". A mapping, not the
	// forwarded request, decides — a forwarded scheme header is only
	// accepted when it agrees, so the sandbox can never downgrade an
	// upstream to cleartext and expose the credential.
	UpstreamScheme string `yaml:"upstream_scheme" json:"upstream_scheme,omitempty"`
	// UpstreamPort optionally pins the upstream port. Unset means the
	// scheme's default; set, a forwarded port is accepted only when it is
	// this one.
	UpstreamPort string `yaml:"upstream_port" json:"upstream_port,omitempty"`
	Rules        []Rule `yaml:"rules"       json:"rules,omitempty"`
}

// Credentials configures how credential placeholders are resolved. The
// delimiters default to DefaultPlaceholderSyntax.
type Credentials struct {
	// PlaceholderOpen and PlaceholderClose mark a placeholder in an injected
	// header value: Open + secret name + Close. Both must be set to override
	// the default.
	PlaceholderOpen  string `yaml:"placeholder_open"`
	PlaceholderClose string `yaml:"placeholder_close"`
	// Static maps a secret name to the environment variable holding it.
	Static *StaticCredentials `yaml:"static"`
	// AWSSecretsManager maps a secret name to a secret ARN or id.
	AWSSecretsManager *AWSSecretsManagerCredentials `yaml:"aws_secrets_manager"`
}

type StaticCredentials struct {
	Env map[string]string `yaml:"env"`
}

type AWSSecretsManagerCredentials struct {
	Region          string            `yaml:"region"`
	Secrets         map[string]string `yaml:"secrets"`
	CacheTTLSeconds int               `yaml:"cache_ttl_seconds"`
}

// Argument is one extracted policy argument.
type Argument struct {
	Name      string `yaml:"name"       json:"name"`
	FromBody  string `yaml:"from_body"  json:"from_body,omitempty"`  // dotted JSON pointer, e.g. "amount"
	FromQuery string `yaml:"from_query" json:"from_query,omitempty"` // query key
}

// RuleType enumerates built-in static rule kinds. Deliberately small: the
// built-in evaluator is the standalone wedge, not the moat.
type RuleType string

const (
	RuleNumericMax RuleType = "numeric_max"
	RuleNumericMin RuleType = "numeric_min"
	RuleRequired   RuleType = "required" // argument must be present and non-null
)

// Rule is one built-in static rule over an extracted argument.
type Rule struct {
	Name             string   `yaml:"name"              json:"name"`
	Type             RuleType `yaml:"type"             json:"type"`
	Argument         string   `yaml:"argument"         json:"argument"`
	Max              float64  `yaml:"max,omitempty"     json:"max,omitempty"`
	Min              float64  `yaml:"min,omitempty"     json:"min,omitempty"`
	Reason           string   `yaml:"reason,omitempty" json:"reason,omitempty"`
	CorrectiveAction string   `yaml:"corrective_action,omitempty" json:"corrective_action,omitempty"`
}

// ExtractArguments resolves a mapping's argument pointers against a parsed
// JSON body and query. Any configured pointer that resolves to nothing is a
// fail-closed denial: policy cannot evaluate what it cannot see.
func ExtractArguments(m Mapping, body []byte, query url.Values) (map[string]any, Decision, error) {
	args := map[string]any{}
	var parsed map[string]any
	needBody := false
	for _, a := range m.Arguments {
		if a.FromBody != "" {
			needBody = true
		}
	}
	if needBody && len(body) > 0 {
		if err := json.Unmarshal(body, &parsed); err != nil {
			return nil, NewDeny(CodeMalformedBody, "request body is not valid JSON and the mapping requires argument extraction"), err
		}
	}
	for _, a := range m.Arguments {
		var val any
		switch {
		case a.FromBody != "":
			raw, ok := pointer(parsed, a.FromBody)
			if !ok || raw == nil {
				return nil, NewDeny(CodeArgumentMissing, fmt.Sprintf("argument %q (%s) resolved to nothing; cannot evaluate policy", a.Name, a.FromBody)), nil
			}
			val = raw
		case a.FromQuery != "":
			q := query.Get(a.FromQuery)
			if q == "" {
				return nil, NewDeny(CodeArgumentMissing, fmt.Sprintf("argument %q (query key %s) resolved to nothing; cannot evaluate policy", a.Name, a.FromQuery)), nil
			}
			val = q
		default:
			return nil, NewDeny(CodeInternal, fmt.Sprintf("argument %q has no source", a.Name)), nil
		}
		args[a.Name] = val
	}
	return args, Decision{Verdict: Allow, Code: CodeOK}, nil
}

// pointer resolves a dotted path like "amount" or "data.amount" against a
// parsed object.
func pointer(doc map[string]any, path string) (any, bool) {
	cur := any(doc)
	for _, seg := range splitPath(path) {
		obj, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		cur, ok = obj[seg]
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

func splitPath(p string) []string {
	var out []string
	start := -1
	for i := 0; i <= len(p); i++ {
		if i == len(p) || p[i] == '.' {
			if start >= 0 {
				out = append(out, p[start:i])
				start = -1
			}
		} else if start < 0 {
			start = i
		}
	}
	return out
}

// NumericArg coerces an extracted argument to float64. Strings are attempted;
// failure is an error the caller turns into a fail-closed denial.
func NumericArg(v any) (float64, error) {
	switch t := v.(type) {
	case float64:
		return t, nil
	case int:
		return float64(t), nil
	case int64:
		return float64(t), nil
	case json.Number:
		return strconv.ParseFloat(t.String(), 64)
	case string:
		return strconv.ParseFloat(t, 64)
	default:
		return 0, fmt.Errorf("argument is not numeric: %T", v)
	}
}
