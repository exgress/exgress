// Package vercel adapts the Vercel Sandbox firewall's forwardURL forwarding
// to the vendor-neutral core pipeline: it verifies the per-request OIDC token
// (JWKS signature, expiry, aud pinning, team allowlist) and normalizes the
// forwarded request into a core.RequestRecord, mapping by the firewall's
// forwarded SNI — the allowlisted domain — which closes the domain-fronting
// gap by construction: the client's inner Host header never crosses this
// seam (the firewall rewrites it to the forwardURL host; live-verified
// 2026-11-29), so it can never influence mapping or the upstream
// destination.
//
// This is the only package that knows Vercel exists. Everything downstream
// of VerifyAndNormalize is shared with future adapters.
package vercel

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/exgress/exgress/internal/core"
)

// Header names added by the Vercel firewall to forwarded requests.
const (
	HdrOIDCToken       = "vercel-sandbox-oidc-token"
	HdrForwardedHost   = "vercel-forwarded-host" // the SNI
	HdrForwardedPath   = "vercel-forwarded-path" // original path (may carry query)
	HdrForwardedScheme = "vercel-forwarded-scheme"
	HdrForwardedPort   = "vercel-forwarded-port"
)

// Adapter verifies and normalizes Vercel-forwarded requests.
type Adapter struct {
	cfg     core.Config
	jwksURL string

	mu       sync.RWMutex
	keys     map[string]cryptoKey // kid -> key
	fetched  time.Time
	fetching bool
}

// New builds an Adapter for the given gateway configuration.
func New(cfg core.Config) *Adapter {
	return &Adapter{cfg: cfg, jwksURL: cfg.JWKSURL}
}

// VerifyAndNormalize runs the vendor boundary: OIDC verification and request
// normalization. Any failure is a fail-closed core.Decision.
func (a *Adapter) VerifyAndNormalize(r *http.Request, body []byte) (core.Identity, core.RequestRecord, core.Decision) {
	// --- OIDC verification. No unauthenticated forwarding path exists. ---
	raw := r.Header.Get(HdrOIDCToken)
	if raw == "" {
		return core.Identity{}, core.RequestRecord{}, core.NewDeny(core.CodeUnauthorized, "missing "+HdrOIDCToken)
	}
	claims, d := a.verifyToken(raw)
	if !d.Allowed() {
		return core.Identity{}, core.RequestRecord{}, d
	}
	team, _ := claims["team_id"].(string)
	project, _ := claims["project_id"].(string)
	sandbox, _ := claims["sandbox_id"].(string)
	name, _ := claims["sandbox_name"].(string)
	if team == "" {
		return core.Identity{}, core.RequestRecord{}, core.NewDeny(core.CodeUnauthorized, "OIDC token has no team_id claim")
	}
	if !a.cfg.AllowedTeam(team) {
		return core.Identity{}, core.RequestRecord{}, core.NewDeny(core.CodeUnauthorized, fmt.Sprintf("team %q is not on this gateway's allowlist", team))
	}

	// --- Normalization: the forwarded request is the original as-is. ---
	host := r.Header.Get(HdrForwardedHost)
	if host == "" {
		return core.Identity{}, core.RequestRecord{}, core.NewDeny(core.CodeUnauthorized, "missing "+HdrForwardedHost)
	}
	originalHost := r.Host
	if originalHost == "" {
		originalHost = r.Header.Get("Host")
	}
	// Live-verified against the real firewall (2026-11-29): the forwarded
	// request's Host header is the forwardURL's host — the sandbox client's
	// inner Host never crosses the seam. Mapping identity is therefore the
	// forwarded SNI (vercel-forwarded-host): the exact domain the firewall
	// allowlisted and forwarded. Domain fronting is closed by construction —
	// the client's Host never influences mapping, and the M2 forwarder
	// reconstructs the upstream destination from the SNI alone. The inner
	// Host stays observable for adapters that terminate TLS themselves
	// (the inc-2 MITM adapter), which is where the host_mismatch check
	// belongs.

	path := r.Header.Get(HdrForwardedPath)
	query := ""
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path, query = path[:i], path[i+1:]
	}
	// Mapping matches on the raw path, and the forwarder relays it
	// byte-for-byte — so a path that *reads* as the mapped one but
	// *normalises* to another endpoint must never get that far.
	// "/v1/refunds/../v1/charges" and "/v1/refunds/%2e%2e/v1/charges" both
	// match a refunds mapping, yet most edges (nginx, Go's ServeMux, CDNs)
	// collapse the dot-segments and serve /v1/charges under the refunds
	// policy and credential. Deny any path with a "." or ".." segment, raw
	// or percent-encoded, before it can be mapped.
	if hasDotSegment(path) {
		return core.Identity{}, core.RequestRecord{}, core.NewDeny(core.CodeUnmapped,
			`path contains a "." or ".." segment, which could normalise to an unmapped endpoint; failing closed`)
	}

	// Body cap: fail-closed, never buffered past the limit (the server
	// enforces the read; this is the authoritative check on what was read).
	if len(body) > core.MaxBodyBytes {
		return core.Identity{}, core.RequestRecord{}, core.NewDeny(core.CodeBodyTooLarge,
			fmt.Sprintf("body of %d bytes exceeds the %d byte evaluated cap", len(body), core.MaxBodyBytes))
	}
	sum := sha256Sum(body)
	rec := core.RequestRecord{
		Method:       r.Method,
		Host:         host,
		OriginalHost: originalHost,
		Path:         path,
		Query:        query,
		Scheme:       r.Header.Get(HdrForwardedScheme),
		Port:         r.Header.Get(HdrForwardedPort),
		Headers:      clientHeaders(r.Header),
		Body:         body,
		BodySHA256:   sum,
		BodySize:     len(body),
	}

	ident := core.Identity{
		Vendor:  "vercel",
		Account: team,
		Agent:   name,
		Session: fmt.Sprintf("%s/%s", project, sandbox),
		Claims:  claims,
	}
	return ident, rec, core.Decision{Verdict: core.Allow, Code: core.CodeOK}
}

// hasDotSegment reports whether a raw path contains a "." or ".." segment.
// It decodes each percent-encoded unreserved character first, so "%2e",
// "%2E", and mixed forms such as ".%2e" are caught too. A decoded segment is
// then compared exactly, so only whole segments count: "/v1/a.b" and
// "/v1/..hidden" are fine, "/v1/../charges" and "/v1/./x" are not.
func hasDotSegment(rawPath string) bool {
	for _, seg := range strings.Split(rawPath, "/") {
		if isDotSegment(seg) {
			return true
		}
		if dec, err := url.PathUnescape(seg); err == nil && isDotSegment(dec) {
			return true
		}
	}
	return false
}

func isDotSegment(seg string) bool {
	return seg == "." || seg == ".."
}

// clientHeaders copies the sandbox client's request headers, dropping the
// firewall's own vercel-* headers (and the OIDC token, which is one of
// them): they describe the sandbox-to-gateway hop and must not be forwarded
// upstream. Values are preserved as received; for a multi-valued header the
// first value is kept, which is what the forwarder sends.
func clientHeaders(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vals := range h {
		if strings.HasPrefix(strings.ToLower(k), "vercel-") || len(vals) == 0 {
			continue
		}
		out[k] = vals[0]
	}
	return out
}

// verifyToken parses and verifies the OIDC JWT. Allowed algorithms are
// pinned; unknown kids trigger a JWKS refresh once; expiry and aud are
// enforced against the configured forward URL.
func (a *Adapter) verifyToken(raw string) (jwt.MapClaims, core.Decision) {
	parsed := jwt.NewParser(
		jwt.WithValidMethods([]string{"RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "EdDSA"}),
		jwt.WithExpirationRequired(),
		jwt.WithAudience(a.cfg.ForwardURL), // the aud claim pins to this gateway's public URL
	)
	token, err := parsed.Parse(raw, func(t *jwt.Token) (any, error) {
		kid, ok := t.Header["kid"].(string)
		if !ok || kid == "" {
			return nil, fmt.Errorf("token header has no kid")
		}
		key, err := a.keyFor(kid)
		if err != nil {
			return nil, err
		}
		return key.pub, nil
	})
	if err != nil || !token.Valid {
		return nil, core.NewDeny(core.CodeUnauthorized, "OIDC token failed verification: "+errOr(err, "invalid token"))
	}
	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		return nil, core.NewDeny(core.CodeUnauthorized, "OIDC token claims are not a map")
	}
	return claims, core.Decision{Verdict: core.Allow, Code: core.CodeOK}
}

func errOr(err error, fallback string) string {
	if err != nil {
		return err.Error()
	}
	return fallback
}

// --- JWKS cache -------------------------------------------------------------

type cryptoKey struct {
	pub any
}

type jwksDoc struct {
	Keys []jwk `json:"keys"`
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`

	// RSA
	N string `json:"n,omitempty"`
	E string `json:"e,omitempty"`

	// EC / OKP
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

// keyFor returns the cached key for kid, refreshing the JWKS once if the kid is
// unknown or the cache is stale.
func (a *Adapter) keyFor(kid string) (cryptoKey, error) {
	a.mu.RLock()
	key, ok := a.keys[kid]
	stale := time.Since(a.fetched) > 5*time.Minute
	a.mu.RUnlock()
	if ok && !stale {
		return key, nil
	}
	if err := a.refresh(); err != nil {
		if ok {
			return key, nil // serve the cached key; refresh failures must not deny traffic a cached key can verify
		}
		return cryptoKey{}, fmt.Errorf("jwks refresh: %w", err)
	}
	a.mu.RLock()
	defer a.mu.RUnlock()
	if key, ok := a.keys[kid]; ok {
		return key, nil
	}
	return cryptoKey{}, fmt.Errorf("no signing key for kid %q", kid)
}

var jwksClient = &http.Client{Timeout: 5 * time.Second}

func (a *Adapter) refresh() error {
	a.mu.Lock()
	if a.fetching {
		a.mu.Unlock()
		// Another refresh is in flight; wait for it by polling briefly.
		deadline := time.Now().Add(4 * time.Second)
		for time.Now().Before(deadline) {
			time.Sleep(25 * time.Millisecond)
			a.mu.RLock()
			done := !a.fetching
			a.mu.RUnlock()
			if done {
				return nil
			}
		}
		return fmt.Errorf("jwks refresh timed out waiting for concurrent fetch")
	}
	a.fetching = true
	a.mu.Unlock()
	defer func() {
		a.mu.Lock()
		a.fetching = false
		a.mu.Unlock()
	}()

	resp, err := jwksClient.Get(a.jwksURL)
	if err != nil {
		return fmt.Errorf("fetch jwks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks endpoint returned %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return fmt.Errorf("read jwks: %w", err)
	}
	var doc jwksDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return fmt.Errorf("parse jwks: %w", err)
	}
	keys := map[string]cryptoKey{}
	for _, k := range doc.Keys {
		pub, err := k.publicKey()
		if err != nil {
			continue // skip unusable keys rather than failing the whole set
		}
		if k.Kid == "" {
			continue
		}
		keys[k.Kid] = cryptoKey{pub: pub}
	}
	if len(keys) == 0 {
		return fmt.Errorf("jwks contains no usable keys")
	}
	a.mu.Lock()
	a.keys = keys
	a.fetched = time.Now()
	a.mu.Unlock()
	return nil
}

// publicKey converts a JWK to a crypto public key. Only the algorithms the
// parser allowlists are handled.
func (k jwk) publicKey() (any, error) {
	switch k.Kty {
	case "RSA":
		n, err := b64Big(k.N)
		if err != nil {
			return nil, err
		}
		e, err := b64Big(k.E)
		if err != nil {
			return nil, err
		}
		if !e.IsInt64() || e.Int64() < 3 || e.Int64()%2 == 0 {
			return nil, fmt.Errorf("bad rsa exponent")
		}
		return &rsa.PublicKey{N: n, E: int(e.Int64())}, nil
	case "EC":
		crv := k.Crv
		size := 32
		var curve elliptic.Curve
		switch crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve, size = elliptic.P384(), 48
		default:
			return nil, fmt.Errorf("unsupported ec curve %q", crv)
		}
		x, err := b64Big(k.X)
		if err != nil {
			return nil, err
		}
		y, err := b64Big(k.Y)
		if err != nil {
			return nil, err
		}
		if x.BitLen() > size*8 || y.BitLen() > size*8 {
			return nil, fmt.Errorf("ec coordinate out of range")
		}
		return &ecdsa.PublicKey{Curve: curve, X: x, Y: y}, nil
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported okp curve %q", k.Crv)
		}
		raw, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(raw) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("bad ed25519 key")
		}
		return ed25519.PublicKey(raw), nil
	default:
		return nil, fmt.Errorf("unsupported kty %q", k.Kty)
	}
}

func b64Big(s string) (*big.Int, error) {
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(raw), nil
}

func sha256Sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
