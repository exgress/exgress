package vercel

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/exgress/exgress/internal/core"
	"github.com/exgress/exgress/internal/testutil"
)

const gwHost = "https://gw.example.com"
const aud = gwHost + "/v1/vendors/vercel/forward"

func fixtureCfg(jwksURL string) core.Config {
	return core.Config{
		ForwardURL:   aud,
		JWKSURL:      jwksURL,
		AllowedTeams: []string{"team_allowed"},
	}
}

// forwardedRequest builds the live-verified wire form (2026-11-29): the
// firewall posts the original request to the forwardURL host with the
// ORIGINAL path, rewriting the Host header to the forwardURL's host — the
// sandbox client's inner Host never arrives. The SNI is carried by
// vercel-forwarded-host and is the mapping identity.
func forwardedRequest(t *testing.T, token, sni, path string, body []byte) *http.Request {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, gwHost+path, bytes.NewReader(body))
	r.Header.Set(HdrOIDCToken, token)
	r.Header.Set(HdrForwardedHost, sni)
	r.Header.Set(HdrForwardedPath, path)
	r.Header.Set(HdrForwardedScheme, "https")
	return r
}

func TestVerifyAndNormalizeHappyPath(t *testing.T) {
	f := testutil.NewOIDC(aud)
	defer f.JWKSSrv.Close()
	a := New(fixtureCfg(f.JWKSURL()))

	tok := f.Mint("team_allowed", "proj_1", "sbx_1", "payments-agent", time.Now().Add(5*time.Minute))
	body := []byte(`{"amount": 12000.00}`)
	ident, rec, d := a.VerifyAndNormalize(forwardedRequest(t, tok, "api.stripe.com", "/v1/refunds", body), body)
	if !d.Allowed() {
		t.Fatalf("expected allow, got %+v", d)
	}
	if ident.Account != "team_allowed" || ident.Agent != "payments-agent" || ident.Vendor != "vercel" {
		t.Fatalf("identity not extracted: %+v", ident)
	}
	// The mapping identity is the forwarded SNI, never the client's Host
	// header (which the firewall rewrites to the forwardURL host).
	if rec.Host != "api.stripe.com" || rec.Path != "/v1/refunds" || rec.Method != http.MethodPost {
		t.Fatalf("record not normalized: %+v", rec)
	}
	if rec.OriginalHost != "gw.example.com" {
		t.Fatalf("original host must record the Host header as received (the forwardURL host): %q", rec.OriginalHost)
	}
	if rec.BodySize != len(body) || rec.BodySHA256 == "" {
		t.Fatalf("body metadata missing: %+v", rec)
	}
}

func TestVerifyFailClosed(t *testing.T) {
	f := testutil.NewOIDC(aud)
	defer f.JWKSSrv.Close()
	now := time.Now()

	tests := []struct {
		name  string
		token func() string
		host  string
		code  string
	}{
		{"missing token", func() string { return "" }, "api.stripe.com", core.CodeUnauthorized},
		{"expired token", func() string {
			return f.Mint("team_allowed", "p", "s", "a", now.Add(-time.Minute))
		}, "api.stripe.com", core.CodeUnauthorized},
		{"team not allowlisted", func() string {
			return f.Mint("team_intruder", "p", "s", "a", now.Add(5*time.Minute))
		}, "api.stripe.com", core.CodeUnauthorized},
		{"garbage token", func() string { return "not-a-jwt" }, "api.stripe.com", core.CodeUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := New(fixtureCfg(f.JWKSURL()))
			_, _, d := a.VerifyAndNormalize(forwardedRequest(t, tt.token(), tt.host, "/v1/refunds", nil), nil)
			if d.Allowed() || d.Code != tt.code {
				t.Fatalf("code = %q (%s), want %q", d.Code, d.Reason, tt.code)
			}
		})
	}
}

func TestWrongAudienceFails(t *testing.T) {
	// Separate fixture whose tokens target a different gateway URL.
	other := testutil.NewOIDC("https://other.example.com/forward")
	defer other.JWKSSrv.Close()
	a := New(fixtureCfg(other.JWKSURL()))
	tok := other.Mint("team_allowed", "p", "s", "a", time.Now().Add(5*time.Minute))
	_, _, d := a.VerifyAndNormalize(forwardedRequest(t, tok, "api.stripe.com", "/x", nil), nil)
	if d.Allowed() || d.Code != core.CodeUnauthorized {
		t.Fatalf("token minted for another audience must be rejected, got %+v", d)
	}
}

func TestOversizedBodyFailsClosed(t *testing.T) {
	f := testutil.NewOIDC(aud)
	defer f.JWKSSrv.Close()
	a := New(fixtureCfg(f.JWKSURL()))
	tok := f.Mint("team_allowed", "p", "s", "a", time.Now().Add(5*time.Minute))
	big := bytes.Repeat([]byte("x"), core.MaxBodyBytes+1)
	_, _, d := a.VerifyAndNormalize(forwardedRequest(t, tok, "api.stripe.com", "/v1/refunds", big), big)
	if d.Allowed() || d.Code != core.CodeBodyTooLarge {
		t.Fatalf("oversized body must deny, got %+v", d)
	}
}

func TestMissingForwardedHost(t *testing.T) {
	f := testutil.NewOIDC(aud)
	defer f.JWKSSrv.Close()
	a := New(fixtureCfg(f.JWKSURL()))
	tok := f.Mint("team_allowed", "p", "s", "a", time.Now().Add(5*time.Minute))
	r := forwardedRequest(t, tok, "api.stripe.com", "/v1/refunds", nil)
	r.Header.Del(HdrForwardedHost)
	_, _, d := a.VerifyAndNormalize(r, nil)
	if d.Allowed() || d.Code != core.CodeUnauthorized {
		t.Fatalf("missing forwarded host must deny, got %+v", d)
	}
}

func TestQuerySplitFromPath(t *testing.T) {
	f := testutil.NewOIDC(aud)
	defer f.JWKSSrv.Close()
	a := New(fixtureCfg(f.JWKSURL()))
	tok := f.Mint("team_allowed", "p", "s", "a", time.Now().Add(5*time.Minute))
	_, rec, d := a.VerifyAndNormalize(forwardedRequest(t, tok, "api.stripe.com", "/v1/refunds?limit=10&scope=recent", nil), nil)
	if !d.Allowed() {
		t.Fatalf("expected allow, got %+v", d)
	}
	if rec.Path != "/v1/refunds" || rec.Query != "limit=10&scope=recent" {
		t.Fatalf("path/query not split: %+v", rec)
	}
	if strings.Contains(rec.Path, "?") {
		t.Fatal("path must not contain the query")
	}
}

// TestMappingIdentityIsTheSNI pins the seam's anti-fronting property,
// established live (2026-11-29): the record's Host — what mapping and the
// M2 upstream reconstruction use — is always the firewall's forwarded SNI.
// The request's Host header (the forwardURL host at this seam, or anything
// else a proxy in front might set) can never steer it.
func TestMappingIdentityIsTheSNI(t *testing.T) {
	f := testutil.NewOIDC(aud)
	defer f.JWKSSrv.Close()
	a := New(fixtureCfg(f.JWKSURL()))
	tok := f.Mint("team_allowed", "p", "s", "a", time.Now().Add(5*time.Minute))

	r := forwardedRequest(t, tok, "api.stripe.com", "/v1/refunds", nil)
	r.Host = "some-other-host.example.com" // hostile or intermediate-proxy value
	_, rec, d := a.VerifyAndNormalize(r, nil)
	if !d.Allowed() {
		t.Fatalf("Host header must not gate the pipeline at this seam, got %+v", d)
	}
	if rec.Host != "api.stripe.com" {
		t.Fatalf("mapping identity must be the forwarded SNI, got %q", rec.Host)
	}
	if rec.OriginalHost != "some-other-host.example.com" {
		t.Fatalf("the Host header as received must be recorded as original_host, got %q", rec.OriginalHost)
	}
}

// TestDotSegmentPathsAreDenied pins the second blocker from review: a path
// that matches a mapping when raw but normalises to another endpoint must
// be denied at the vendor boundary, before mapping can see it.
func TestDotSegmentPathsAreDenied(t *testing.T) {
	f := testutil.NewOIDC(aud)
	defer f.JWKSSrv.Close()
	a := New(fixtureCfg(f.JWKSURL()))
	tok := f.Mint("team_allowed", "p", "s", "a", time.Now().Add(5*time.Minute))

	denied := []string{
		"/v1/refunds/../v1/charges",
		"/v1/refunds/./x",
		"/v1/refunds/%2e%2e/v1/charges",
		"/v1/refunds/%2E%2E/v1/charges",
		"/v1/refunds/.%2e/v1/charges",
		"/v1/refunds/%2e./v1/charges",
		"/v1/refunds/a/../../v1/charges",
		"/../v1/charges",
	}
	for _, p := range denied {
		r := forwardedRequest(t, tok, "api.stripe.com", p, nil)
		_, _, d := a.VerifyAndNormalize(r, nil)
		if d.Allowed() || d.Code != core.CodeUnmapped {
			t.Errorf("path %q must be denied as unmapped, got %+v", p, d)
		}
	}

	allowed := []string{
		"/v1/refunds",
		"/v1/refunds/re_123",
		"/v1/refunds/a.b",
		"/v1/refunds/..hidden",
		"/v1/refunds/x..y",
		"/v1/refunds/file.txt",
	}
	for _, p := range allowed {
		r := forwardedRequest(t, tok, "api.stripe.com", p, nil)
		_, rec, d := a.VerifyAndNormalize(r, nil)
		if !d.Allowed() {
			t.Errorf("path %q is ordinary and must pass the vendor boundary, got %+v", p, d)
			continue
		}
		if rec.Path != p {
			t.Errorf("path %q must be preserved byte-for-byte, got %q", p, rec.Path)
		}
	}
}
