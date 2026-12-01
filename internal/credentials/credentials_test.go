package credentials

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/exgress/exgress/internal/core"
)

// fakeProvider is a scriptable Provider.
type fakeProvider struct {
	mu     sync.Mutex
	values map[string][]byte
	errs   map[string]error
	calls  int
}

func (f *fakeProvider) Get(name string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if err, ok := f.errs[name]; ok {
		return nil, err
	}
	v, ok := f.values[name]
	if !ok {
		return nil, fmt.Errorf("secret %q: %w", name, ErrNotFound)
	}
	return append([]byte(nil), v...), nil
}

func (f *fakeProvider) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func newResolver(providers ...Provider) *Resolver {
	return NewResolver(core.DefaultPlaceholderPrefix, providers...)
}

// mustResolve asserts that a configured value resolves to want.
func mustResolve(t *testing.T, r *Resolver, configured, want string) {
	t.Helper()
	value, deny, denied := r.Resolve(configured)
	if denied {
		t.Fatalf("Resolve(%q): unexpected deny %+v", configured, deny)
	}
	defer value.Release()
	if got := string(value.Bytes()); got != want {
		t.Fatalf("Resolve(%q) = %q, want %q", configured, got, want)
	}
}

func TestResolveBareAndEmbeddedPlaceholders(t *testing.T) {
	p := &fakeProvider{values: map[string][]byte{"STRIPE_KEY": []byte("sk_live_real")}}
	r := newResolver(p)

	mustResolve(t, r, "EXGRESS_VAULT_STRIPE_KEY", "sk_live_real")
	mustResolve(t, r, "Bearer EXGRESS_VAULT_STRIPE_KEY", "Bearer sk_live_real")
	mustResolve(t, r, "EXGRESS_VAULT_STRIPE_KEY,extra", "sk_live_real,extra")
	mustResolve(t, r, "a EXGRESS_VAULT_STRIPE_KEY b", "a sk_live_real b")
}

func TestResolveNameEndsAtFirstNonNameByte(t *testing.T) {
	p := &fakeProvider{values: map[string][]byte{"SHORT": []byte("s"), "SHORT_LONG": []byte("sl")}}
	r := newResolver(p)
	// "SHORT_LONG" is one name: the underscore is a name byte.
	mustResolve(t, r, "EXGRESS_VAULT_SHORT_LONG", "sl")
	// "SHORT" followed by "!" is the short name.
	mustResolve(t, r, "EXGRESS_VAULT_SHORT!", "s!")
}

func TestResolveStaticValueNeverConsultsAProvider(t *testing.T) {
	p := &fakeProvider{}
	r := newResolver(p)
	mustResolve(t, r, "application/json", "application/json")
	mustResolve(t, r, "x-api-version: 2024-06-20", "x-api-version: 2024-06-20")
	if p.callCount() != 0 {
		t.Fatalf("a value with no placeholder consulted a provider %d times", p.callCount())
	}
}

func TestResolveBarePrefixIsNotAPlaceholder(t *testing.T) {
	r := newResolver(&fakeProvider{})
	mustResolve(t, r, "EXGRESS_VAULT_", "EXGRESS_VAULT_")
}

func TestResolveUnknownSecretDeniesFailClosed(t *testing.T) {
	r := newResolver(&fakeProvider{})
	value, deny, denied := r.Resolve("Bearer EXGRESS_VAULT_NOPE")
	if !denied {
		t.Fatal("an unknown secret must deny")
	}
	if deny.Code != core.CodeCredentialUnavailable {
		t.Fatalf("code = %q, want %q", deny.Code, core.CodeCredentialUnavailable)
	}
	// The rule names the secret, never its value, so an operator can find
	// it in the receipts.
	if deny.Rule != "credential.NOPE" {
		t.Fatalf("rule = %q, want credential.NOPE", deny.Rule)
	}
	if value.Bytes() != nil {
		t.Fatal("a deny must not carry a value")
	}
}

func TestResolveFallsThroughToNextProviderOnNotFound(t *testing.T) {
	first := &fakeProvider{values: map[string][]byte{"A": []byte("a")}}
	second := &fakeProvider{values: map[string][]byte{"B": []byte("b")}}
	r := newResolver(first, second)
	mustResolve(t, r, "EXGRESS_VAULT_A", "a")
	mustResolve(t, r, "EXGRESS_VAULT_B", "b")
}

func TestResolveProviderOutageDeniesAndDoesNotFallThrough(t *testing.T) {
	// A provider that errors (rather than reporting an unknown name) ends
	// the walk: a later provider must not silently serve a different value
	// for a name an earlier provider owns but cannot currently reach.
	first := &fakeProvider{errs: map[string]error{"K": errors.New("vault sealed")}}
	second := &fakeProvider{values: map[string][]byte{"K": []byte("fallback")}}
	r := newResolver(first, second)

	_, deny, denied := r.Resolve("EXGRESS_VAULT_K")
	if !denied || deny.Code != core.CodeCredentialUnavailable {
		t.Fatalf("an outage must deny: denied=%v %+v", denied, deny)
	}
	if !strings.Contains(deny.Reason, "vault sealed") {
		t.Fatalf("the reason must carry the backend error so it reads as an outage, not a missing config: %q", deny.Reason)
	}
	if second.callCount() != 0 {
		t.Fatal("the walk must stop at the first provider that errors")
	}
}

func TestResolveRefusesEmptySecret(t *testing.T) {
	r := newResolver(&fakeProvider{values: map[string][]byte{"K": nil}})
	value, deny, denied := r.Resolve("EXGRESS_VAULT_K")
	if !denied || deny.Code != core.CodeCredentialUnavailable || value.Bytes() != nil {
		t.Fatalf("an empty secret must never be injected: denied=%v %+v", denied, deny)
	}
}

func TestReleaseZeroesMemory(t *testing.T) {
	p := &fakeProvider{values: map[string][]byte{"K": []byte("supersecret")}}
	r := newResolver(p)
	value, _, denied := r.Resolve("Bearer EXGRESS_VAULT_K")
	if denied {
		t.Fatal("unexpected deny")
	}
	buf := value.Bytes()
	if !bytes.Contains(buf, []byte("supersecret")) {
		t.Fatal("expected the secret in the resolved value")
	}
	value.Release()
	if !bytes.Equal(buf, make([]byte, len(buf))) {
		t.Fatalf("Release must zero the resolved bytes, got %q", buf)
	}
}

func TestResolveDoesNotMutateTheProvidersCopy(t *testing.T) {
	p := &fakeProvider{values: map[string][]byte{"K": []byte("supersecret")}}
	r := newResolver(p)
	value, _, _ := r.Resolve("EXGRESS_VAULT_K")
	value.Release()
	// The provider's stored value is untouched: a second resolve still works.
	value2, _, denied := r.Resolve("EXGRESS_VAULT_K")
	if denied {
		t.Fatal("unexpected deny")
	}
	defer value2.Release()
	if string(value2.Bytes()) != "supersecret" {
		t.Fatalf("releasing one resolution must not zero the provider's copy, got %q", value2.Bytes())
	}
}

func TestCustomPrefix(t *testing.T) {
	p := &fakeProvider{values: map[string][]byte{"K": []byte("v")}}
	r := NewResolver("SECRET__", p)
	mustResolve(t, r, "Bearer SECRET__K", "Bearer v")
	// Under a custom prefix the default prefix is ordinary text.
	mustResolve(t, r, "EXGRESS_VAULT_K", "EXGRESS_VAULT_K")
}

func TestTruncateKeepsReasonsBounded(t *testing.T) {
	if got := truncate("short", 200); got != "short" {
		t.Fatalf("short strings must pass through, got %q", got)
	}
	long := strings.Repeat("x", 300)
	// The ellipsis is three bytes; the body is capped at the limit.
	if got := truncate(long, 200); len(got) != 203 || !strings.HasSuffix(got, "…") {
		t.Fatalf("long strings must be truncated, got %d bytes", len(got))
	}
}

// --- static provider -------------------------------------------------------

func TestStaticReadsEnvironmentOnceAtStartup(t *testing.T) {
	t.Setenv("EXG_TEST_KEY", "value-at-startup")
	s, err := NewStatic(map[string]string{"K": "EXG_TEST_KEY"})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer s.Release()

	// Changing the environment afterwards must have no effect: secrets are
	// read once, so a later env change cannot swap the credential under a
	// running gateway.
	t.Setenv("EXG_TEST_KEY", "changed-later")
	b, err := s.Get("K")
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "value-at-startup" {
		t.Fatalf("static provider must read once at startup, got %q", b)
	}
}

func TestStaticUnknownNameIsNotFound(t *testing.T) {
	t.Setenv("EXG_TEST_KEY", "v")
	s, err := NewStatic(map[string]string{"K": "EXG_TEST_KEY"})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Release()
	if _, err := s.Get("MISSING"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unknown name must be ErrNotFound, got %v", err)
	}
}

func TestStaticFailsStartupOnUnsetVariable(t *testing.T) {
	os.Unsetenv("EXG_TEST_UNSET_VAR")
	_, err := NewStatic(map[string]string{"K": "EXG_TEST_UNSET_VAR", "J": "EXG_TEST_UNSET_VAR2"})
	if err == nil {
		t.Fatal("an unset environment variable must fail startup")
	}
	// Every missing variable is named, so one restart fixes them all.
	if !strings.Contains(err.Error(), "EXG_TEST_UNSET_VAR2,") || !strings.Contains(err.Error(), "EXG_TEST_UNSET_VAR") {
		t.Fatalf("the error must name every missing variable: %v", err)
	}
}

func TestStaticFailsStartupOnEmptyVariable(t *testing.T) {
	t.Setenv("EXG_TEST_EMPTY_VAR", "")
	_, err := NewStatic(map[string]string{"K": "EXG_TEST_EMPTY_VAR"})
	if err == nil {
		t.Fatal("an empty environment variable must fail startup: an empty credential must never be injected")
	}
}

func TestStaticEmptyBlockIsValid(t *testing.T) {
	s, err := NewStatic(nil)
	if err != nil {
		t.Fatalf("an empty static block must be valid: %v", err)
	}
	if _, err := s.Get("ANY"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestStaticReleaseZeroesAndCopiesAreIndependent(t *testing.T) {
	t.Setenv("EXG_TEST_COPY", "secret-value")
	s, err := NewStatic(map[string]string{"K": "EXG_TEST_COPY"})
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := s.Get("K")
	b2, _ := s.Get("K")
	if &b1[0] == &b2[0] {
		t.Fatal("Get must return independent copies")
	}
	zero(b1)
	if string(b2) != "secret-value" {
		t.Fatal("zeroing one copy must not affect another")
	}
	s.Release()
	after, err := s.Get("K")
	if err != nil || string(after) == "secret-value" {
		t.Fatalf("after Release the provider must hold zeroed bytes, got %q %v", after, err)
	}
}

// --- AWS Secrets Manager provider ------------------------------------------

// newAWSForTest builds the provider with a scripted fetch, so the caching
// contract is tested through the real Get without any network.
func newAWSForTest(t *testing.T, ttl time.Duration, fetch func(arn string) ([]byte, error)) *AWSSecretsManager {
	t.Helper()
	return &AWSSecretsManager{
		arns:  map[string]string{"K": "arn:aws:secretsmanager:us-east-1:1:secret:K"},
		ttl:   ttl,
		cache: make(map[string]cacheEntry),
		fetch: func(_ context.Context, arn string) ([]byte, error) { return fetch(arn) },
	}
}

func TestAWSCachesWithinTTLAndRefetchesAfter(t *testing.T) {
	value := "v1"
	calls := 0
	a := newAWSForTest(t, 40*time.Millisecond, func(string) ([]byte, error) {
		calls++
		return []byte(value), nil
	})

	b, err := a.Get("K")
	if err != nil || string(b) != "v1" || calls != 1 {
		t.Fatalf("first Get must fetch: %q %v calls=%d", b, err, calls)
	}
	b, err = a.Get("K")
	if err != nil || string(b) != "v1" || calls != 1 {
		t.Fatalf("a Get within the TTL must be served from cache: %q %v calls=%d", b, err, calls)
	}

	value = "v2"
	time.Sleep(60 * time.Millisecond)
	b, err = a.Get("K")
	if err != nil || string(b) != "v2" || calls != 2 {
		t.Fatalf("an expired entry must refetch: %q %v calls=%d", b, err, calls)
	}
}

func TestAWSCachesErrorsWithinTTL(t *testing.T) {
	calls := 0
	a := newAWSForTest(t, time.Hour, func(string) ([]byte, error) {
		calls++
		return nil, fmt.Errorf("aws secrets manager: %w", ErrNotFound)
	})

	if _, err := a.Get("K"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a secret missing in AWS must be ErrNotFound, got %v", err)
	}
	if _, err := a.Get("K"); !errors.Is(err, ErrNotFound) || calls != 1 {
		t.Fatalf("an error must be cached for the TTL so denials do not hammer AWS: calls=%d err=%v", calls, err)
	}
}

func TestAWSUnknownNameIsNotFoundWithoutFetching(t *testing.T) {
	a := newAWSForTest(t, time.Hour, func(string) ([]byte, error) {
		t.Fatal("an unmapped name must never call AWS")
		return nil, nil
	})
	if _, err := a.Get("NOT_CONFIGURED"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an unmapped name must be ErrNotFound, got %v", err)
	}
}

func TestAWSOutageIsNotNotFound(t *testing.T) {
	a := newAWSForTest(t, time.Hour, func(string) ([]byte, error) {
		return nil, errors.New("aws secrets manager: access denied")
	})
	_, err := a.Get("K")
	if err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("an AWS outage must be an error that is not ErrNotFound, got %v", err)
	}
}

func TestAWSGetReturnsIndependentCopies(t *testing.T) {
	a := newAWSForTest(t, time.Hour, func(string) ([]byte, error) { return []byte("v"), nil })
	b1, _ := a.Get("K")
	b2, _ := a.Get("K")
	zero(b1)
	if string(b2) != "v" {
		t.Fatal("zeroing one returned copy must not affect the cache")
	}
}

func TestAWSConcurrentGetIsSafe(t *testing.T) {
	a := newAWSForTest(t, time.Hour, func(string) ([]byte, error) { return []byte("v"), nil })
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if b, err := a.Get("K"); err != nil || string(b) != "v" {
				t.Errorf("concurrent Get: %q %v", b, err)
			}
		}()
	}
	wg.Wait()
	a.Release()
}

func TestAWSValidatesConfiguration(t *testing.T) {
	if _, err := NewAWSSecretsManager(context.Background(), "", map[string]string{"K": "arn"}, 0); err == nil {
		t.Fatal("an empty region must be rejected")
	}
	// A non-empty region with no secrets is rejected before any AWS config
	// is loaded, so this test makes no network call.
	if _, err := NewAWSSecretsManager(context.Background(), "us-east-1", nil, 0); err == nil {
		t.Fatal("an empty secret map must be rejected")
	}
}

// TestResolveOutcomesAreUnambiguous pins the API shape: a caller must be able
// to tell "resolved" from "denied" from the returned flag alone, without
// inspecting a Decision's fields. An earlier signature returned a struct
// whose zero-value Decision read as "not allowed" under Decision.Allowed(),
// so a successful resolution was mistaken for a denial and every allow was
// answered with an empty 403.
func TestResolveOutcomesAreUnambiguous(t *testing.T) {
	r := newResolver(&fakeProvider{values: map[string][]byte{"K": []byte("v")}})

	value, deny, denied := r.Resolve("EXGRESS_VAULT_K")
	if denied || deny.Code != "" || len(value.Bytes()) == 0 {
		t.Fatalf("a successful resolution must return denied=false, an empty deny, and a value: denied=%v deny=%+v", denied, deny)
	}
	value.Release()

	_, deny, denied = r.Resolve("EXGRESS_VAULT_MISSING")
	if !denied || deny.Code == "" {
		t.Fatalf("a failed resolution must return denied=true with a populated deny: denied=%v deny=%+v", denied, deny)
	}
}
