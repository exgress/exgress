// Package policy evaluates mapped requests against policy. Two evaluators
// implement the same contract: the built-in static-rules evaluator (standalone
// mode — deliberately basic) and the hook client (external evaluators over
// the versioned hook protocol, docs/hook-spec.md). Both produce the same
// verdict schema, so the sandbox-side agent experience does not depend on
// which one is configured.
//
// Evaluator failure is a fail-closed denial that says so — an outage is
// never silently treated as an allow.
package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/exgress/exgress/internal/core"
)

// Evaluator turns a mapped request into a decision.
type Evaluator interface {
	Evaluate(ident core.Identity, rec *core.RequestRecord, mapped core.Mapping, args map[string]any) core.Decision
}

// Builtin is the standalone static-rules evaluator: numeric caps and required
// arguments over extracted values. Deterministic: same request + same config
// always produce the same decision.
type Builtin struct {
	PolicyVersion string
}

// Evaluate applies a mapping's rules in order; the first failing rule denies.
// A mapping with no rules allows (the mapping itself is the policy: if you
// configured a route, its traffic is permitted; caps narrow it).
func (b Builtin) Evaluate(_ core.Identity, _ *core.RequestRecord, mapped core.Mapping, args map[string]any) core.Decision {
	for _, r := range mapped.Rules {
		val, ok := args[r.Argument]
		if !ok || val == nil {
			d := core.NewDeny(core.CodeArgumentMissing, fmt.Sprintf("rule %q requires argument %q, which was not extracted", r.Name, r.Argument))
			d.Rule = r.Name
			return d
		}
		switch r.Type {
		case core.RuleRequired:
			continue
		case core.RuleNumericMax, core.RuleNumericMin:
			n, err := core.NumericArg(val)
			if err != nil {
				d := core.NewDeny(core.CodePolicyViolation, fmt.Sprintf("rule %q requires a numeric %q argument: %v", r.Name, r.Argument, err))
				d.Rule = r.Name
				return d
			}
			if r.Type == core.RuleNumericMax && n > r.Max {
				d := core.NewDeny(core.CodePolicyViolation, reasonOr(r.Reason, fmt.Sprintf("%s of %v exceeds the configured maximum of %v.", label(r.Argument), trimNum(n), trimNum(r.Max))))
				d.Rule = r.Name
				d.CorrectiveAction = r.CorrectiveAction
				d.PolicyVersion = b.PolicyVersion
				return d
			}
			if r.Type == core.RuleNumericMin && n < r.Min {
				d := core.NewDeny(core.CodePolicyViolation, reasonOr(r.Reason, fmt.Sprintf("%s of %v is below the configured minimum of %v.", label(r.Argument), trimNum(n), trimNum(r.Min))))
				d.Rule = r.Name
				d.CorrectiveAction = r.CorrectiveAction
				d.PolicyVersion = b.PolicyVersion
				return d
			}
		default:
			d := core.NewDeny(core.CodeInternal, fmt.Sprintf("rule %q has unknown type %q", r.Name, r.Type))
			d.Rule = r.Name
			return d
		}
	}
	return core.Decision{Verdict: core.Allow, Code: core.CodeOK, PolicyVersion: b.PolicyVersion}
}

func reasonOr(configured, generated string) string {
	if configured != "" {
		return configured
	}
	return generated
}

func label(arg string) string { return strings.ReplaceAll(arg, "_", " ") }

// trimNum renders floats without trailing zeros.
func trimNum(n float64) string {
	s := fmt.Sprintf("%.2f", n)
	s = strings.TrimRight(s, "0")
	return strings.TrimRight(s, ".")
}

// --- Hook client -------------------------------------------------------------

// HookRequest is the v0.1 evaluator request (docs/hook-spec.md). Bodies never
// leave the gateway: the evaluator sees the digest and the extracted
// arguments.
type HookRequest struct {
	Identity  core.Identity   `json:"identity"`
	Request   HookRequestInfo `json:"request"`
	Arguments map[string]any  `json:"arguments"`
}

// HookRequestInfo describes the request without its body.
type HookRequestInfo struct {
	Method     string `json:"method"`
	Host       string `json:"host"`
	Path       string `json:"path"`
	Query      string `json:"query,omitempty"`
	BodySHA256 string `json:"body_sha256"`
	BodySize   int    `json:"body_size"`
	Digest     string `json:"digest"`
	Tool       string `json:"tool"`
}

// HookResponse is the v0.1 evaluator response.
type HookResponse struct {
	Verdict          core.Verdict `json:"verdict"`
	Rule             string       `json:"rule,omitempty"`
	Reason           string       `json:"reason,omitempty"`
	CorrectiveAction string       `json:"corrective_action,omitempty"`
	PolicyVersion    string       `json:"policy_version,omitempty"`
	SnapshotID       string       `json:"snapshot_id,omitempty"`
}

// Hook is the external evaluator client.
type Hook struct {
	BaseURL string
	Token   string
	Client  *http.Client
	// Mode selects the wire dialect: native (hook-spec v0.1 verbatim) or opa
	// (OPA Data API envelope). See core.EvaluatorMode*.
	Mode string
	// OPAPath is the policy document path in OPA mode, e.g.
	// "exgress/policy/verdict".
	OPAPath string
}

// NewHook builds a native-dialect hook client. timeoutMS must be positive;
// the caller (config validation) guarantees it.
func NewHook(baseURL, token string, timeoutMS int) *Hook {
	return &Hook{
		BaseURL: strings.TrimSuffix(baseURL, "/"),
		Token:   token,
		Client:  &http.Client{Timeout: time.Duration(timeoutMS) * time.Millisecond},
		Mode:    core.EvaluatorModeNative,
	}
}

// NewHookOPA builds an OPA-dialect hook client posting to
// {baseURL}/v1/data/{opaPath}.
func NewHookOPA(baseURL, token, opaPath string, timeoutMS int) *Hook {
	return &Hook{
		BaseURL: strings.TrimSuffix(baseURL, "/"),
		Token:   token,
		Client:  &http.Client{Timeout: time.Duration(timeoutMS) * time.Millisecond},
		Mode:    core.EvaluatorModeOPA,
		OPAPath: opaPath,
	}
}

// Evaluate calls the external evaluator. Transport errors and timeouts are
// fail-closed denials that name the outage.
func (h *Hook) Evaluate(ident core.Identity, rec *core.RequestRecord, mapped core.Mapping, args map[string]any) core.Decision {
	hr := HookRequest{
		Identity: ident,
		Request: HookRequestInfo{
			Method:     rec.Method,
			Host:       rec.Host,
			Path:       rec.Path,
			Query:      rec.Query,
			BodySHA256: rec.BodySHA256,
			BodySize:   rec.BodySize,
			Digest:     rec.Digest(),
			Tool:       mapped.Tool,
		},
		Arguments: args,
	}

	var endpoint string
	var payload any
	if h.Mode == core.EvaluatorModeOPA {
		// OPA Data API: the hook request rides under "input"; the answer
		// arrives under "result".
		endpoint = h.BaseURL + "/v1/data/" + strings.TrimPrefix(h.OPAPath, "/")
		payload = map[string]any{"input": hr}
	} else {
		endpoint = h.BaseURL + "/v1/evaluate"
		payload = hr
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return core.NewDeny(core.CodeInternal, "encode hook request: "+err.Error())
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return core.NewDeny(core.CodeInternal, "build hook request: "+err.Error())
	}
	req.Header.Set("Content-Type", "application/json")
	if h.Token != "" {
		req.Header.Set("Authorization", "Bearer "+h.Token)
	}
	resp, err := h.Client.Do(req)
	if err != nil {
		return core.NewDeny(core.CodeEvaluatorUnavailable, "policy evaluator unreachable; failing closed: "+err.Error())
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return core.NewDeny(core.CodeEvaluatorUnavailable, fmt.Sprintf("policy evaluator returned HTTP %d; failing closed", resp.StatusCode))
	}

	var out HookResponse
	if h.Mode == core.EvaluatorModeOPA {
		var envelope struct {
			Result *HookResponse `json:"result"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&envelope); err != nil {
			return core.NewDeny(core.CodeEvaluatorUnavailable, "policy evaluator response unparseable; failing closed: "+err.Error())
		}
		// An undefined policy document (no "result") is OPA's default-deny
		// idiom: the policy chose not to answer, so the request is denied.
		if envelope.Result == nil {
			return core.NewDeny(core.CodePolicyViolation, "policy returned undefined (default-deny); no verdict was produced for this request")
		}
		out = *envelope.Result
	} else {
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			return core.NewDeny(core.CodeEvaluatorUnavailable, "policy evaluator response unparseable; failing closed: "+err.Error())
		}
	}
	switch out.Verdict {
	case core.Allow:
		return core.Decision{Verdict: core.Allow, Code: core.CodeOK, Rule: out.Rule, PolicyVersion: out.PolicyVersion, SnapshotID: out.SnapshotID}
	case core.Deny:
		return core.Decision{
			Verdict:          core.Deny,
			Code:             core.CodePolicyViolation,
			Rule:             out.Rule,
			Reason:           out.Reason,
			CorrectiveAction: out.CorrectiveAction,
			PolicyVersion:    out.PolicyVersion,
			SnapshotID:       out.SnapshotID,
		}
	default:
		return core.NewDeny(core.CodeEvaluatorUnavailable, fmt.Sprintf("policy evaluator returned unknown verdict %q; failing closed", out.Verdict))
	}
}
