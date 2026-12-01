package credentials

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

// Static is the static-environment provider: each secret name maps to an
// environment variable, read once when the provider is built. The gateway
// refuses to start when a listed variable is unset or empty, because a
// missing credential discovered at request time would deny traffic that
// the configuration promised to serve.
type Static struct {
	secrets map[string]Secret
}

// NewStatic reads every listed environment variable and returns the
// provider. The map is secret name → environment variable name.
func NewStatic(env map[string]string) (*Static, error) {
	if len(env) == 0 {
		return &Static{}, nil
	}
	s := &Static{secrets: make(map[string]Secret, len(env))}
	// Deterministic error ordering when several variables are missing.
	names := make([]string, 0, len(env))
	for name := range env {
		names = append(names, name)
	}
	sort.Strings(names)

	var missing []string
	for _, name := range names {
		varName := env[name]
		val, ok := os.LookupEnv(varName)
		if !ok || val == "" {
			missing = append(missing, varName)
			continue
		}
		s.secrets[name] = NewSecret([]byte(val))
	}
	if len(missing) > 0 {
		// Do not leave the secrets that did load lingering in a provider
		// that is being discarded.
		s.releaseAll()
		return nil, fmt.Errorf("credentials: static provider: environment variable(s) unset or empty: %s", strings.Join(missing, ", "))
	}
	return s, nil
}

// Get returns a copy of the named secret. A copy, because callers release
// what they are given, and the provider must keep its own copy for the
// next request.
func (s *Static) Get(secretName string) ([]byte, error) {
	sec, ok := s.secrets[secretName]
	if !ok {
		return nil, fmt.Errorf("secret %q: %w", secretName, ErrNotFound)
	}
	out := make([]byte, len(sec.b))
	copy(out, sec.b)
	return out, nil
}

// Release zeroes every secret the provider holds. The gateway calls it on
// shutdown.
func (s *Static) Release() { s.releaseAll() }

func (s *Static) releaseAll() {
	for _, sec := range s.secrets {
		sec.Release()
	}
}
