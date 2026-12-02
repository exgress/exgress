package credentials

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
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
	return NewResolver(core.DefaultPlaceholderSyntax, providers...)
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

	mustResolve(t, r, "${exgress.secrets.STRIPE_KEY}", "sk_live_real")
	mustResolve(t, r, "Bearer ${exgress.secrets.STRIPE_KEY}", "Bearer sk_live_real")
	mustResolve(t, r, "${exgress.secrets.STRIPE_KEY},extra", "sk_live_real,extra")
	mustResolve(t, r, "a ${exgress.secrets.STRIPE_KEY} b", "a sk_live_real b")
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

func TestResolveUnknownSecretDeniesFailClosed(t *testing.T) {
	r := newResolver(&fakeProvider{})
	value, deny, denied := r.Resolve("Bearer ${exgress.secrets.NOPE}")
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
	mustResolve(t, r, "${exgress.secrets.A}", "a")
	mustResolve(t, r, "${exgress.secrets.B}", "b")
}

func TestResolveProviderOutageDeniesAndDoesNotFallThrough(t *testing.T) {
	// A provider that errors (rather than reporting an unknown name) ends
	// the walk: a later provider must not silently serve a different value
	// for a name an earlier provider owns but cannot currently reach.
	first := &fakeProvider{errs: map[string]error{"K": errors.New("vault sealed")}}
	second := &fakeProvider{values: map[string][]byte{"K": []byte("fallback")}}
	r := newResolver(first, second)

	_, deny, denied := r.Resolve("${exgress.secrets.K}")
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
	value, deny, denied := r.Resolve("${exgress.secrets.K}")
	if !denied || deny.Code != core.CodeCredentialUnavailable || value.Bytes() != nil {
		t.Fatalf("an empty secret must never be injected: denied=%v %+v", denied, deny)
	}
}

func TestReleaseZeroesMemory(t *testing.T) {
	p := &fakeProvider{values: map[string][]byte{"K": []byte("supersecret")}}
	r := newResolver(p)
	value, _, denied := r.Resolve("Bearer ${exgress.secrets.K}")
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
	value, _, _ := r.Resolve("${exgress.secrets.K}")
	value.Release()
	// The provider's stored value is untouched: a second resolve still works.
	value2, _, denied := r.Resolve("${exgress.secrets.K}")
	if denied {
		t.Fatal("unexpected deny")
	}
	defer value2.Release()
	if string(value2.Bytes()) != "supersecret" {
		t.Fatalf("releasing one resolution must not zero the provider's copy, got %q", value2.Bytes())
	}
}

func TestCustomDelimiters(t *testing.T) {
	p := &fakeProvider{values: map[string][]byte{"K": []byte("v")}}
	r := NewResolver(core.PlaceholderSyntax{Open: "<<secret:", Close: ">>"}, p)
	mustResolve(t, r, "Bearer <<secret:K>>", "Bearer v")
	// Under custom delimiters the default syntax is ordinary text.
	mustResolve(t, r, "${exgress.secrets.K}", "${exgress.secrets.K}")
}

func TestMalformedPlaceholderDenies(t *testing.T) {
	// An opening delimiter with no closing one must never be sent upstream:
	// spliced literally, the placeholder text would go out as the credential.
	p := &fakeProvider{values: map[string][]byte{"K": []byte("v")}}
	r := newResolver(p)
	value, deny, denied := r.Resolve("Bearer ${exgress.secrets.K")
	if !denied || value.Bytes() != nil {
		t.Fatalf("a malformed placeholder must deny with no value: denied=%v value=%q", denied, value.Bytes())
	}
	if deny.Code != core.CodeCredentialUnavailable {
		t.Fatalf("code = %q, want %q", deny.Code, core.CodeCredentialUnavailable)
	}
	if p.callCount() != 0 {
		t.Fatal("a malformed placeholder must not consult a provider")
	}
}

func TestNameIsEverythingBetweenDelimiters(t *testing.T) {
	// With a closing delimiter the name no longer needs a character-class
	// terminator: spaces, dots, slashes and unicode are all part of it.
	p := &fakeProvider{values: map[string][]byte{
		"my key":     []byte("a"),
		"a/b":        []byte("b"),
		"x.y-z_9":    []byte("c"),
		"\u00e9tape": []byte("d"),
	}}
	r := newResolver(p)
	mustResolve(t, r, "Bearer ${exgress.secrets.my key}", "Bearer a")
	mustResolve(t, r, "Bearer ${exgress.secrets.a/b}", "Bearer b")
	mustResolve(t, r, "Bearer ${exgress.secrets.x.y-z_9}", "Bearer c")
	mustResolve(t, r, "Bearer ${exgress.secrets.\u00e9tape}", "Bearer d")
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
		arns:     map[string]string{"K": "arn:aws:secretsmanager:us-east-1:1:secret:K"},
		ttl:      ttl,
		errorTTL: 5 * time.Second,
		cache:    make(map[string]cacheEntry),
		pending:  make(map[string]chan struct{}),
		fetch:    func(_ context.Context, arn string) ([]byte, error) { return fetch(arn) },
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

func TestAWSConcurrentColdGetFetchesOnce(t *testing.T) {
	var calls atomic.Int32
	a := newAWSForTest(t, time.Hour, func(string) ([]byte, error) {
		calls.Add(1)
		return []byte("v"), nil
	})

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
	// A herd of cold fetches is exactly what trips AWS throttling, and a
	// throttled straggler must not become the cached result.
	if n := calls.Load(); n != 1 {
		t.Fatalf("50 concurrent cold Gets must share one fetch, saw %d", n)
	}
}

func TestAWSTransientErrorExpiresQuickly(t *testing.T) {
	// A throttle or timeout must not pin the credential as unavailable for
	// the full value TTL; one bad AWS response costs a few seconds, not
	// five minutes.
	calls := 0
	errTTL := 30 * time.Millisecond
	a := newAWSForTest(t, time.Hour, func(string) ([]byte, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("aws secrets manager: throttled")
		}
		return []byte("recovered"), nil
	})
	a.errorTTL = errTTL

	if _, err := a.Get("K"); err == nil {
		t.Fatal("the first Get must see the throttle")
	}
	if _, err := a.Get("K"); err == nil || calls != 1 {
		t.Fatalf("within the error TTL the error is served from cache: calls=%d err=%v", calls, err)
	}
	time.Sleep(errTTL + 20*time.Millisecond)
	b, err := a.Get("K")
	if err != nil || string(b) != "recovered" {
		t.Fatalf("after the error TTL the fetch must retry and succeed: %q %v (calls=%d)", b, err, calls)
	}
}

func TestAWSOverwrittenEntryIsZeroed(t *testing.T) {
	value := "v1"
	a := newAWSForTest(t, 40*time.Millisecond, func(string) ([]byte, error) {
		return []byte(value), nil
	})

	b1, _ := a.Get("K")
	if string(b1) != "v1" {
		t.Fatalf("first fetch: %q", b1)
	}
	a.mu.Lock()
	stale := a.cache["K"].secret.b // the bytes that must be zeroed on overwrite
	a.mu.Unlock()

	value = "v2"
	time.Sleep(60 * time.Millisecond)
	b2, _ := a.Get("K")
	if string(b2) != "v2" {
		t.Fatalf("second fetch: %q", b2)
	}
	if !bytes.Equal(stale, make([]byte, len(stale))) {
		t.Fatalf("the replaced cache entry's bytes must be zeroed, got %q", stale)
	}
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

	value, deny, denied := r.Resolve("${exgress.secrets.K}")
	if denied || deny.Code != "" || len(value.Bytes()) == 0 {
		t.Fatalf("a successful resolution must return denied=false, an empty deny, and a value: denied=%v deny=%+v", denied, deny)
	}
	value.Release()

	_, deny, denied = r.Resolve("${exgress.secrets.MISSING}")
	if !denied || deny.Code == "" {
		t.Fatalf("a failed resolution must return denied=true with a populated deny: denied=%v deny=%+v", denied, deny)
	}
}
