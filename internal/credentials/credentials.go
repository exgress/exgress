// Package credentials resolves credential placeholders in configured
// upstream header values. Resolution happens only after an allow verdict;
// the package never decides anything, it only answers "what is the secret
// named X".
//
// Secrets are held in memory only and are never logged, receipted, or sent
// to an evaluator. A Secret zeroes its bytes when the caller releases it.
package credentials

import (
	"errors"
	"fmt"

	"github.com/exgress/exgress/internal/core"
)

// Provider answers lookups for secret names. Implementations must be safe
// for concurrent use. An unknown name returns an error wrapping ErrNotFound
// so the resolver can tell "not configured" apart from a backend outage —
// both deny, but the receipt says which.
type Provider interface {
	Get(secretName string) ([]byte, error)
}

// ErrNotFound marks a secret name no provider knows.
var ErrNotFound = errors.New("secret not found in any configured provider")

// Secret holds resolved secret bytes in memory. Release zeroes them. A
// Secret must not be copied after it is created.
type Secret struct {
	b []byte
}

// NewSecret takes ownership of b.
func NewSecret(b []byte) Secret { return Secret{b: b} }

// Bytes returns the secret. The slice is only valid until Release.
func (s Secret) Bytes() []byte { return s.b }

// Release zeroes the secret's memory.
func (s Secret) Release() {
	for i := range s.b {
		s.b[i] = 0
	}
}

// Resolver turns configured header values into concrete upstream values.
type Resolver struct {
	syn       core.PlaceholderSyntax
	providers []Provider
}

// NewResolver builds a resolver over the configured providers.
func NewResolver(syn core.PlaceholderSyntax, providers ...Provider) *Resolver {
	if syn.Open == "" || syn.Close == "" {
		syn = core.DefaultPlaceholderSyntax
	}
	return &Resolver{syn: syn, providers: providers}
}

// Resolve produces the upstream value for one configured header value. The
// value may be a bare placeholder (the whole value is the secret), embed
// exactly one placeholder (e.g. "Bearer ${exgress.secrets.STRIPE_KEY}"), or
// contain none (a static upstream value).
//
// It returns the value, a deny decision, and denied. Exactly one outcome
// holds: denied is false and value is set, or denied is true and deny
// carries the fail-closed decision. The flag exists so a caller cannot
// mistake an absent denial for a present one — a zero-value Decision is not
// "allow" under Decision.Allowed(), and reading it that way denies
// everything, while reading a real denial's fields as empty lets everything
// through. Test the flag.
func (r *Resolver) Resolve(configured string) (value Secret, deny core.Decision, denied bool) {
	ph, _, state := core.FindPlaceholder(configured, r.syn)
	switch state {
	case core.PlaceholderNone:
		// Static value: nothing to resolve. Returned as a Secret anyway so
		// callers handle one type.
		return NewSecret([]byte(configured)), core.Decision{}, false
	case core.PlaceholderMalformed:
		// Validation rejects this at startup, so reaching here means the
		// running configuration diverged from what was validated. Splicing
		// nothing would send the literal placeholder text upstream as the
		// credential; deny instead.
		return Secret{}, core.NewDeny(core.CodeCredentialUnavailable,
			"an injected header value has a malformed credential placeholder; failing closed"), true
	}

	secret, err := r.lookup(ph.Name)
	if err != nil {
		d := core.NewDeny(core.CodeCredentialUnavailable,
			fmt.Sprintf("credential %q could not be resolved; failing closed: %v", ph.Name, truncate(err.Error(), 200)))
		// A rule the operator can find in the receipts, naming the secret
		// (never its value).
		d.Rule = "credential." + ph.Name
		return Secret{}, d, true
	}
	defer secret.Release()

	// ph.Start..ph.End spans the whole placeholder, delimiters included;
	// splice the secret in its place.
	out := make([]byte, 0, ph.Start+len(secret.b)+(len(configured)-ph.End))
	out = append(out, configured[:ph.Start]...)
	out = append(out, secret.b...)
	out = append(out, configured[ph.End:]...)
	return NewSecret(out), core.Decision{}, false
}

// lookup asks each provider in order. A backend error is returned at once
// so the deny names an outage rather than a missing configuration; only
// when every provider reports "unknown name" is the name not found.
func (r *Resolver) lookup(name string) (Secret, error) {
	missing := false
	for _, p := range r.providers {
		b, err := p.Get(name)
		switch {
		case err == nil && len(b) > 0:
			return NewSecret(b), nil
		case err == nil:
			// A provider that returns nothing for a known name is broken;
			// an empty credential must never be injected.
			zero(b)
			return Secret{}, fmt.Errorf("a credential provider returned an empty secret for %q", name)
		case errors.Is(err, ErrNotFound):
			missing = true
		default:
			return Secret{}, err
		}
	}
	if missing {
		return Secret{}, fmt.Errorf("secret %q: %w", name, ErrNotFound)
	}
	return Secret{}, ErrNotFound
}

func zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
