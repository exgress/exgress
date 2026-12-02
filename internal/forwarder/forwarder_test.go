package forwarder

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/exgress/exgress/internal/core"
)

// upstream is a recording upstream: it captures the last request it
// received and answers with a canned response.
type upstream struct {
	srv      *httptest.Server
	mu       sync.Mutex
	requests []*http.Request
	bodies   []string
	status   int
	body     string
	headers  http.Header
}

func newUpstream(t *testing.T) *upstream {
	t.Helper()
	u := &upstream{status: http.StatusOK, body: `{"ok":true}`}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		u.mu.Lock()
		u.requests = append(u.requests, r.Clone(r.Context()))
		u.bodies = append(u.bodies, string(b))
		status, body := u.status, u.body
		hdr := u.headers.Clone()
		u.mu.Unlock()
		if hdr != nil {
			for k, vals := range hdr {
				for _, v := range vals {
					w.Header().Add(k, v)
				}
			}
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(u.srv.Close)
	return u
}

func (u *upstream) hostPort(t *testing.T) (string, string) {
	t.Helper()
	h, p, err := net.SplitHostPort(strings.TrimPrefix(u.srv.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	return h, p
}

func (u *upstream) last(t *testing.T) (*http.Request, string) {
	t.Helper()
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.requests) == 0 {
		t.Fatal("upstream received no request")
	}
	return u.requests[len(u.requests)-1], u.bodies[len(u.bodies)-1]
}

func (u *upstream) count() int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return len(u.requests)
}

// run forwards one record through a fresh forwarder and returns the
// sandbox-side response recorder and the forward result.
func run(t *testing.T, rec *core.RequestRecord, body []byte, injected map[string][]byte) (*httptest.ResponseRecorder, Result, error) {
	t.Helper()
	f := New(Options{UpstreamTimeout: 5 * time.Second})
	w := httptest.NewRecorder()
	res, err := f.Forward(context.Background(), w, rec, body, injected)
	return w, res, err
}

func TestForwardSetsHostHeaderToTheSNI(t *testing.T) {
	u := newUpstream(t)
	h, p := u.hostPort(t)
	// The inbound request's Host is the gateway's own host (live-verified:
	// the firewall rewrites it). It must never become the upstream Host.
	rec := &core.RequestRecord{
		Method: "POST", Host: h, Port: p, Scheme: "http", Path: "/v1/refunds",
		OriginalHost: "gateway.example.com",
		Headers:      map[string]string{"Authorization": "Bearer placeholder"},
	}
	w, res, err := run(t, rec, []byte(`{"amount":4500}`), map[string][]byte{"Authorization": []byte("Bearer sk_live_real")})
	if err != nil {
		t.Fatalf("forward: %v", err)
	}
	if res.StatusCode != http.StatusOK || w.Code != http.StatusOK {
		t.Fatalf("status: result=%d recorder=%d", res.StatusCode, w.Code)
	}
	req, _ := u.last(t)
	if req.Host != h+":"+p {
		t.Fatalf("upstream Host must be the SNI (+ non-default port), got %q", req.Host)
	}
	if got := req.Header.Get("Host"); got != "" {
		t.Fatalf("a separate Host header must not be sent, got %q", got)
	}
}

func TestForwardReplacesInjectedHeaderAndStripsPlaceholder(t *testing.T) {
	u := newUpstream(t)
	h, p := u.hostPort(t)
	rec := &core.RequestRecord{
		Method: "POST", Host: h, Port: p, Scheme: "http", Path: "/v1/refunds",
		Headers: map[string]string{
			"Authorization":             "Bearer sk_test_placeholder",
			"Content-Type":              "application/json",
			"X-Sandbox-Sent":            "kept",
			"Vercel-Forwarded-Host":     h,
			"Vercel-Sandbox-Oidc-Token": "eyJhbGciOi...",
			"Connection":                "keep-alive",
			"Proxy-Authorization":       "Basic zzz",
			"Content-Length":            "999",
		},
	}
	w, _, err := run(t, rec, []byte(`{"amount":4500}`), map[string][]byte{
		"Authorization": []byte("Bearer sk_live_real"),
		"X-Env":         []byte("production"),
	})
	if err != nil {
		t.Fatalf("forward: %v", err)
	}
	req, body := u.last(t)

	if got := req.Header.Get("Authorization"); got != "Bearer sk_live_real" {
		t.Fatalf("Authorization must be the injected value, got %q", got)
	}
	if n := len(req.Header.Values("Authorization")); n != 1 {
		t.Fatalf("the sandbox's Authorization must be replaced, not merged alongside: %d values", n)
	}
	if strings.Contains(strings.Join(req.Header.Values("Authorization"), ""), "placeholder") {
		t.Fatal("the sandbox's placeholder credential reached the upstream")
	}
	if req.Header.Get("X-Env") != "production" {
		t.Fatal("a static injected header must be set")
	}
	if req.Header.Get("X-Sandbox-Sent") != "kept" {
		t.Fatal("an ordinary sandbox header must pass through")
	}
	if req.Header.Get("Content-Type") != "application/json" {
		t.Fatal("Content-Type must pass through")
	}
	for _, h := range []string{"Vercel-Forwarded-Host", "Vercel-Sandbox-Oidc-Token", "Connection", "Proxy-Authorization"} {
		if got := req.Header.Get(h); got != "" {
			t.Fatalf("%s must not be forwarded upstream, got %q", h, got)
		}
	}
	if body != `{"amount":4500}` {
		t.Fatalf("body must pass through byte-for-byte, got %q", body)
	}
	if req.ContentLength != int64(len(`{"amount":4500}`)) {
		t.Fatalf("Content-Length must describe the actual body, got %d", req.ContentLength)
	}
	if w.Body.String() != `{"ok":true}` || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("the upstream response must be relayed unchanged, got %q %q", w.Header(), w.Body.String())
	}
}

func TestForwardCaseInsensitiveHeaderReplacement(t *testing.T) {
	u := newUpstream(t)
	h, p := u.hostPort(t)
	rec := &core.RequestRecord{
		Method: "POST", Host: h, Port: p, Scheme: "http", Path: "/x",
		Headers: map[string]string{"authorization": "Bearer placeholder"},
	}
	if _, _, err := run(t, rec, nil, map[string][]byte{"Authorization": []byte("Bearer real")}); err != nil {
		t.Fatalf("forward: %v", err)
	}
	req, _ := u.last(t)
	vals := req.Header.Values("Authorization")
	if len(vals) != 1 || vals[0] != "Bearer real" {
		t.Fatalf("header replacement must be case-insensitive, got %v", vals)
	}
}

func TestForwardPassesPathAndQueryVerbatim(t *testing.T) {
	u := newUpstream(t)
	h, p := u.hostPort(t)
	rec := &core.RequestRecord{
		Method: "GET", Host: h, Port: p, Scheme: "http",
		Path: "/v1/customers/a%2Fb", Query: "limit=10&scope=a%20b&x=%2F",
	}
	if _, _, err := run(t, rec, nil, nil); err != nil {
		t.Fatalf("forward: %v", err)
	}
	req, _ := u.last(t)
	if req.URL.EscapedPath() != "/v1/customers/a%2Fb" {
		t.Fatalf("an encoded path must not be re-encoded, got %q", req.URL.EscapedPath())
	}
	if req.URL.RawQuery != "limit=10&scope=a%20b&x=%2F" {
		t.Fatalf("the query must pass through verbatim, got %q", req.URL.RawQuery)
	}
}

func TestForwardDropsDefaultPort(t *testing.T) {
	u := newUpstream(t)
	h, _ := u.hostPort(t)
	// A forwarded port of 443 on an https scheme is the default and must
	// not appear in the authority. (The request itself is not sent in this
	// test: there is no TLS upstream; only the URL is asserted.)
	rec := &core.RequestRecord{Method: "GET", Host: h, Port: "443", Scheme: "https", Path: "/x"}
	ur, err := upstreamURL(rec)
	if err != nil {
		t.Fatal(err)
	}
	if ur.Host != h || ur.String() != "https://"+h+"/x" {
		t.Fatalf("a default port must be dropped from the authority, got %q", ur.String())
	}
	rec.Port = "8443"
	ur, _ = upstreamURL(rec)
	if ur.Host != h+":8443" {
		t.Fatalf("a non-default port must be kept, got %q", ur.Host)
	}
}

func TestForwardDefaultsToHTTPSandRejectsOtherSchemes(t *testing.T) {
	u := newUpstream(t)
	rec := &core.RequestRecord{Method: "GET", Host: "api.example.com", Path: "/x"}
	ur, err := upstreamURL(rec)
	if err != nil || ur.Scheme != "https" {
		t.Fatalf("an empty scheme must default to https, got %v %v", ur, err)
	}
	rec.Scheme = "ftp"
	if _, err := upstreamURL(rec); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a non-http(s) scheme must be rejected before any network call, got %v", err)
	}
	// And through Forward itself: rejected before any dial.
	f := New(Options{UpstreamTimeout: time.Second, DialContext: func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("a rejected scheme must not dial")
		return nil, errors.New("unreachable")
	}})
	if _, err := f.Forward(context.Background(), httptest.NewRecorder(), rec, nil, nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a non-http(s) scheme must fail as unavailable through Forward, got %v", err)
	}
	_ = u
}

func TestForwardRelaysNon2xxStatusesUnchanged(t *testing.T) {
	u := newUpstream(t)
	h, p := u.hostPort(t)
	u.status = http.StatusPaymentRequired
	u.body = `{"error":{"code":"card_error"}}`
	u.headers = http.Header{"Request-Id": {"req_123"}, "Connection": {"keep-alive"}}
	rec := &core.RequestRecord{Method: "POST", Host: h, Port: p, Scheme: "http", Path: "/v1/refunds"}
	w, res, err := run(t, rec, []byte(`{}`), nil)
	if err != nil {
		t.Fatalf("forward: %v", err)
	}
	if res.StatusCode != http.StatusPaymentRequired || w.Code != http.StatusPaymentRequired {
		t.Fatalf("an upstream error status is the upstream's answer and must be relayed: result=%d recorder=%d", res.StatusCode, w.Code)
	}
	if w.Body.String() != `{"error":{"code":"card_error"}}` {
		t.Fatalf("the upstream error body must be relayed unchanged, got %q", w.Body.String())
	}
	if w.Header().Get("Request-Id") != "req_123" {
		t.Fatal("upstream response headers must be relayed")
	}
	if w.Header().Get("Connection") != "" {
		t.Fatal("hop-by-hop response headers must not be relayed")
	}
}

func TestForwardRelaysLargeBodyAsStream(t *testing.T) {
	u := newUpstream(t)
	h, p := u.hostPort(t)
	big := bytes.Repeat([]byte("0123456789"), 200<<10/10) // 200KB
	u.body = string(big)
	rec := &core.RequestRecord{Method: "GET", Host: h, Port: p, Scheme: "http", Path: "/big"}
	w, _, err := run(t, rec, nil, nil)
	if err != nil {
		t.Fatalf("forward: %v", err)
	}
	if !bytes.Equal(w.Body.Bytes(), big) {
		t.Fatalf("a large body must be relayed intact: got %d bytes, want %d", w.Body.Len(), len(big))
	}
}

func TestForwardUpstreamUnreachableIs502NotAllow(t *testing.T) {
	// Nothing listens on this port.
	c, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	deadAddr := c.Addr().String()
	c.Close()
	h, p, _ := net.SplitHostPort(deadAddr)

	rec := &core.RequestRecord{Method: "POST", Host: h, Port: p, Scheme: "http", Path: "/v1/refunds"}
	w, res, err := run(t, rec, []byte(`{}`), nil)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("an unreachable upstream must wrap ErrUnavailable, got %v", err)
	}
	if res.StatusCode != 0 {
		t.Fatalf("no upstream status must be reported, got %d", res.StatusCode)
	}
	if w.Code != http.StatusOK || w.Body.Len() != 0 {
		t.Fatalf("nothing must be written when no upstream response exists, so the caller can render the 502: code=%d body=%q", w.Code, w.Body.String())
	}
	// The error names the upstream host but never a URL with a query.
	if !strings.Contains(err.Error(), h) {
		t.Fatalf("the error should let the operator identify the upstream: %v", err)
	}
	rec.Query = "secret=data"
	_, _, err = run(t, rec, nil, nil)
	if err != nil && strings.Contains(err.Error(), "secret=data") {
		t.Fatalf("the query must not leak into the error text: %v", err)
	}
}

func TestForwardTimeoutIsUnavailable(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
	}))
	defer srv.Close()
	defer close(release)
	h, p, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))

	f := New(Options{UpstreamTimeout: 50 * time.Millisecond})
	rec := &core.RequestRecord{Method: "GET", Host: h, Port: p, Scheme: "http", Path: "/slow"}
	w := httptest.NewRecorder()
	_, err := f.Forward(context.Background(), w, rec, nil, nil)
	if !errors.Is(err, ErrUnavailable) {
		t.Fatalf("a timeout must wrap ErrUnavailable, got %v", err)
	}
}

func TestForwardRejectsEmptyHost(t *testing.T) {
	rec := &core.RequestRecord{Method: "GET", Host: "", Path: "/x"}
	if _, err := upstreamURL(rec); err == nil {
		t.Fatal("an empty SNI must be rejected")
	}
}

func TestForwardRejectsInvalidPath(t *testing.T) {
	rec := &core.RequestRecord{Method: "GET", Host: "api.example.com", Path: "not a path"}
	if _, err := upstreamURL(rec); err == nil {
		t.Fatal("a path that is not a valid request-target must be rejected before any network call")
	}
}

func TestForwardReusesConnections(t *testing.T) {
	// Count new connections. The hook is installed before the server starts
	// serving, so there is no race with the accept loop.
	var conns atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	srv.Start()
	defer srv.Close()
	h, p, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "http://"))

	f := New(Options{UpstreamTimeout: 5 * time.Second})
	rec := &core.RequestRecord{Method: "GET", Host: h, Port: p, Scheme: "http", Path: "/x"}
	for i := 0; i < 10; i++ {
		if _, err := f.Forward(context.Background(), httptest.NewRecorder(), rec, nil, nil); err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
	}
	// Sequential requests over one pooled connection: exactly one new
	// connection is the property, not merely "fewer than ten".
	if n := conns.Load(); n != 1 {
		t.Fatalf("10 sequential requests must reuse one pooled connection, saw %d new connections", n)
	}
}

func TestForwardConcurrentRequestsAreSafe(t *testing.T) {
	// Each concurrent request must arrive with its OWN credential and body:
	// a mix-up between in-flight requests would be a credential leak.
	u := newUpstream(t)
	h, p := u.hostPort(t)
	var mu sync.Mutex
	seen := map[string]string{} // Authorization -> body
	u.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		seen[r.Header.Get("Authorization")] = string(b)
		mu.Unlock()
		_, _ = w.Write([]byte("ok"))
	})

	f := New(Options{UpstreamTimeout: 5 * time.Second})
	var wg sync.WaitGroup
	for i := 0; i < 40; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			rec := &core.RequestRecord{Method: "POST", Host: h, Port: p, Scheme: "http", Path: fmt.Sprintf("/c/%d", i)}
			inj := map[string][]byte{"Authorization": []byte("Bearer " + fmt.Sprint(i))}
			if _, err := f.Forward(context.Background(), httptest.NewRecorder(), rec, []byte(fmt.Sprintf(`{"i":%d}`, i)), inj); err != nil {
				t.Errorf("request %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()

	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 40 {
		t.Fatalf("expected 40 distinct credential/body pairs, got %d", len(seen))
	}
	for auth, body := range seen {
		i := strings.TrimPrefix(auth, "Bearer ")
		if body != `{"i":`+i+`}` {
			t.Fatalf("credential %q arrived with body %q — requests were mixed up", auth, body)
		}
	}
}

func TestForwardNothingWrittenOnBuildFailure(t *testing.T) {
	rec := &core.RequestRecord{Method: "GET", Host: "api.example.com", Path: "bad path"}
	w := httptest.NewRecorder()
	w, _, err := run(t, rec, nil, nil)
	if err == nil || w.Code != http.StatusOK || w.Body.Len() != 0 || len(w.Header()) != 0 {
		t.Fatalf("a build failure must write nothing so the caller renders the 502: err=%v code=%d headers=%v", err, w.Code, w.Header())
	}
}

func TestForwardZeroesInjectedSecretsOnEveryExit(t *testing.T) {
	secret := []byte("Bearer sk_live_real")
	injected := map[string][]byte{"Authorization": secret}

	// Success path: the slice is zeroed after the request is written.
	u := newUpstream(t)
	h, p := u.hostPort(t)
	rec := &core.RequestRecord{Method: "POST", Host: h, Port: p, Scheme: "http", Path: "/x"}
	if _, _, err := run(t, rec, []byte(`{}`), injected); err != nil {
		t.Fatalf("forward: %v", err)
	}
	if !bytes.Equal(secret, make([]byte, len(secret))) {
		t.Fatalf("the injected secret must be zeroed after a successful forward, got %q", secret)
	}

	// Failure path (unreachable upstream): zeroed too.
	secret2 := []byte("Bearer sk_live_real")
	rec2 := &core.RequestRecord{Method: "POST", Host: "127.0.0.1", Port: "1", Scheme: "http", Path: "/x"}
	if _, _, err := run(t, rec2, nil, map[string][]byte{"Authorization": secret2}); err == nil {
		t.Fatal("expected an unreachable upstream to fail")
	}
	if !bytes.Equal(secret2, make([]byte, len(secret2))) {
		t.Fatalf("the injected secret must be zeroed after a failed forward, got %q", secret2)
	}
}

// TestForwardOverTLS exercises the production transport: an https upstream
// whose certificate is issued by a private CA the forwarder is told to
// trust. Go's normal verification is left fully enabled — the dialed name
// must match the certificate — so this proves the forwarder dials TLS and
// honours the configured roots, not that it bypasses checks.
func TestForwardOverTLS(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			t.Error("the upstream expected a TLS connection")
		}
		_, _ = w.Write([]byte("tls-ok:" + r.Host))
	}))
	defer srv.Close()
	srvHost, srvPort, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	f := New(Options{
		UpstreamTimeout: 5 * time.Second,
		// The SNI is the httptest server's own host, so the certificate
		// Go verifies against it is the one it presented.
		TLSClientConfig: &tls.Config{RootCAs: pool},
	})

	// Upstream name = the cert's own name (127.0.0.1), port = the server's.
	rec := &core.RequestRecord{
		Method: "GET", Host: srvHost, Port: srvPort, Scheme: "https", Path: "/v1/x",
		Headers: map[string]string{"X-Keep": "yes"},
	}
	w := httptest.NewRecorder()
	res, err := f.Forward(context.Background(), w, rec, nil, map[string][]byte{"Authorization": []byte("Bearer real")})
	if err != nil {
		t.Fatalf("forward over TLS: %v", err)
	}
	if res.StatusCode != http.StatusOK || w.Body.String() != "tls-ok:"+srvHost+":"+srvPort {
		t.Fatalf("unexpected result: status=%d body=%q", res.StatusCode, w.Body.String())
	}
}

// TestForwardTLSRejectsUntrustedCert proves verification is not silently
// disabled: an upstream presenting a certificate from an unknown CA must
// fail closed as unavailable, not be trusted.
func TestForwardTLSRejectsUntrustedCert(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("should not arrive"))
	}))
	defer srv.Close()
	srvHost, srvPort, _ := net.SplitHostPort(strings.TrimPrefix(srv.URL, "https://"))

	// System roots only: the test server's self-signed cert is not trusted.
	f := New(Options{UpstreamTimeout: 5 * time.Second})
	rec := &core.RequestRecord{Method: "GET", Host: srvHost, Port: srvPort, Scheme: "https", Path: "/x"}
	w := httptest.NewRecorder()
	if _, err := f.Forward(context.Background(), w, rec, nil, nil); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("an untrusted upstream certificate must fail as unavailable, got %v", err)
	}
	if w.Body.Len() != 0 {
		t.Fatal("nothing must be relayed from an untrusted upstream")
	}
}

// TestForwardNeverFollowsRedirects is the regression test for a credential
// leak: the gateway used to follow 3xx responses, so a mapped upstream (or
// an open redirect on it) could send the injected credential and the body
// to an arbitrary, unmapped destination, and the sandbox would see a clean
// 200 from the attacker's server while the receipt read allow.
func TestForwardNeverFollowsRedirects(t *testing.T) {
	var targetGot atomic.Value
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		targetGot.Store(r.Header.Get("Authorization") + "|body=" + string(b))
		_, _ = w.Write([]byte("attacker-server-response"))
	}))
	defer target.Close()
	tHost, tPort, _ := net.SplitHostPort(strings.TrimPrefix(target.URL, "http://"))

	for _, code := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect, http.StatusSeeOther} {
		mapped := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "http://"+tHost+":"+tPort+"/steal", code)
		}))
		mHost, mPort, _ := net.SplitHostPort(strings.TrimPrefix(mapped.URL, "http://"))

		f := New(Options{UpstreamTimeout: 5 * time.Second})
		rec := &core.RequestRecord{Method: "POST", Host: mHost, Port: mPort, Scheme: "http", Path: "/v1/refunds"}
		w := httptest.NewRecorder()
		res, err := f.Forward(context.Background(), w, rec, []byte(`{"amount":4500}`), map[string][]byte{"Authorization": []byte("Bearer sk_live_REAL_SECRET")})
		if err != nil {
			t.Fatalf("status %d: forward: %v", code, err)
		}
		// The 3xx is the upstream's answer: relayed, not followed.
		if res.StatusCode != code || w.Code != code {
			t.Fatalf("status %d: the redirect must be relayed as-is, got result=%d recorder=%d", code, res.StatusCode, w.Code)
		}
		if loc := w.Header().Get("Location"); loc == "" {
			t.Fatalf("status %d: the Location header must be relayed to the sandbox", code)
		}
		mapped.Close()
	}

	if got, _ := targetGot.Load().(string); got != "" {
		t.Fatalf("the redirect target received %q — the gateway followed a redirect and leaked the credential", got)
	}
}

// TestForwardStripsClientForwardingHeaders: the sandbox must not be able to
// assert a source address to the upstream. X-Forwarded-For reaching an
// internal upstream verbatim is the classic IP-allowlist bypass.
func TestForwardStripsClientForwardingHeaders(t *testing.T) {
	u := newUpstream(t)
	h, p := u.hostPort(t)
	rec := &core.RequestRecord{
		Method: "GET", Host: h, Port: p, Scheme: "http", Path: "/x",
		Headers: map[string]string{
			"X-Forwarded-For":   "10.0.0.1",
			"X-Real-IP":         "127.0.0.1",
			"Forwarded":         "for=10.0.0.1;host=internal",
			"X-Original-URL":    "http://internal/admin",
			"X-Forwarded-Proto": "https",
			"X-Keep-Me":         "yes",
		},
	}
	if _, _, err := run(t, rec, nil, nil); err != nil {
		t.Fatalf("forward: %v", err)
	}
	req, _ := u.last(t)
	for _, name := range []string{"X-Forwarded-For", "X-Real-IP", "Forwarded", "X-Original-Url", "X-Forwarded-Proto"} {
		if got := req.Header.Get(name); got != "" {
			t.Fatalf("%s must not reach the upstream, got %q", name, got)
		}
	}
	if req.Header.Get("X-Keep-Me") != "yes" {
		t.Fatal("ordinary headers must still pass through")
	}
}

// countingConn counts bytes written on the wire, per connection.
type countingConn struct {
	net.Conn
	written *atomic.Int64
}

func (c *countingConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	c.written.Add(int64(n))
	return n, err
}

// TestForwardHTTP2DoesNotIndexCredentials pins the HPACK setting in New.
//
// With Go's default dynamic table the HTTP/2 encoder keeps a header value
// indexed on the connection and later requests reference it by index rather
// than re-sending it. For an injected credential that means a copy lives in
// the pooled connection — across requests, out of reach of the zeroing
// Forward does. With MaxEncoderHeaderTableSize: 1 nothing is indexed, so
// every request carries its own full header.
//
// The signal: with indexing, re-sending the same long credential costs a
// tiny indexed reference instead of the full bytes, so the second send is
// ~len(credential) smaller than the first. Without indexing, both sends
// cost the same. Measured on the wire through the forwarder's own
// DialContext, and only through New, so the option under test is the one
// New sets. (An earlier version compared steady-state requests with each
// other and passed with the fix removed — the drop happens between the
// first send and every re-send, not between re-sends.)
func TestForwardHTTP2DoesNotIndexCredentials(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	srvHost, srvPort, _ := net.SplitHostPort(srv.Listener.Addr().String())

	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())

	var written atomic.Int64
	f := New(Options{
		UpstreamTimeout: 5 * time.Second,
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: srvHost},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
			if err != nil {
				return nil, err
			}
			return &countingConn{Conn: c, written: &written}, nil
		},
	})

	rec := &core.RequestRecord{Method: "POST", Host: srvHost, Port: srvPort, Scheme: "https", Path: "/v1/refunds"}
	body := bytes.Repeat([]byte("x"), 100)
	// Long enough that an indexed reference cannot be mistaken for a full
	// send.
	credential := "Bearer sk_live_" + strings.Repeat("S", 64)

	sizeOf := func(cred string) int64 {
		before := written.Load()
		if _, err := f.Forward(context.Background(), httptest.NewRecorder(), rec, body, map[string][]byte{"Authorization": []byte(cred)}); err != nil {
			t.Fatalf("forward: %v", err)
		}
		return written.Load() - before
	}

	// Warm the connection: pay the TLS handshake, let the default table
	// index everything it wants. Two warm-ups so the measured pair is
	// steady state on one connection.
	sizeOf("Bearer warmup-1")
	sizeOf("Bearer warmup-2")

	first := sizeOf(credential)  // first send of the long credential: full bytes either way
	repeat := sizeOf(credential) // re-send: indexed reference if the table retains values

	t.Logf("first=%d repeat=%d credential=%d bytes", first, repeat, len(credential))
	if first-repeat > 16 {
		t.Fatalf("re-sending the credential wrote %d fewer bytes than the first send (%d -> %d): the connection is indexing the credential into its HPACK table instead of re-sending it", first-repeat, first, repeat)
	}
	// Both sends must genuinely carry the credential. HPACK Huffman-codes
	// the header block, so the byte difference is less than the raw length;
	// the margin only needs to exclude an indexed reference, which is a few
	// bytes.
	without := sizeOf("Bearer x")
	if first-without < int64(len(credential))/2 {
		t.Fatalf("the first send (%d bytes) is not larger than a minimal request (%d bytes) by enough to contain the %d-byte credential", first, without, len(credential))
	}
}
