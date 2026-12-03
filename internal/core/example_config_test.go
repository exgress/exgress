package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestExampleConfigLoads guards the shipped example: it must parse and
// validate as-is, so a user's first `cp exgress.example.yaml exgress.yaml`
// never fails on the example itself. The example is a contract.
func TestExampleConfigLoads(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "exgress.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfig(b)
	if err != nil {
		t.Fatalf("example config does not parse: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("example config does not validate: %v", err)
	}
	if cfg.PlaceholderSyntax() != DefaultPlaceholderSyntax {
		t.Fatalf("default syntax: %+v", cfg.PlaceholderSyntax())
	}
	m := cfg.Mappings[0]
	if m.InjectHeaders["Authorization"] != "Bearer ${exgress.secrets.STRIPE_SECRET_KEY}" {
		t.Fatalf("inject_headers: %v", m.InjectHeaders)
	}
	if cfg.Credentials.Static.Env["STRIPE_SECRET_KEY"] != "EXGRESS_STRIPE_SECRET_KEY" {
		t.Fatalf("static env: %v", cfg.Credentials.Static.Env)
	}
	// The retired open-form prefix must not come back: a name that runs to
	// the next non-name byte was ambiguous (a trailing "_" belonged to both
	// the prefix and the name) and easy to mis-splice.
	if strings.Contains(string(b), "EXGRESS_VAULT_") || strings.Contains(string(b), "placeholder_prefix") {
		t.Fatal("example still uses the retired open-form placeholder syntax")
	}
}

// TestLocalDemoConfigLoads guards the zero-cloud quickstart config so it never
// drifts from the strict config schema.
func TestLocalDemoConfigLoads(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "examples", "local-demo", "exgress.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := ParseConfig(b)
	if err != nil {
		t.Fatalf("local-demo config does not parse: %v", err)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("local-demo config does not validate: %v", err)
	}
}
