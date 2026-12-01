package core

import (
	"os"
	"path/filepath"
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
	if cfg.PlaceholderPrefix() != "EXGRESS_VAULT_" {
		t.Fatalf("default prefix: %q", cfg.PlaceholderPrefix())
	}
	m := cfg.Mappings[0]
	if m.InjectHeaders["Authorization"] != "Bearer EXGRESS_VAULT_STRIPE_SECRET_KEY" {
		t.Fatalf("inject_headers: %v", m.InjectHeaders)
	}
	if cfg.Credentials.Static.Env["STRIPE_SECRET_KEY"] != "EXGRESS_STRIPE_SECRET_KEY" {
		t.Fatalf("static env: %v", cfg.Credentials.Static.Env)
	}
}
