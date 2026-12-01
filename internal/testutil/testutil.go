// Package testutil shared helpers for tests: minting OIDC JWTs against a
// local JWKS server. It is test-only infrastructure and is never imported by
// production code paths.
package testutil

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// OIDCFixture is a self-contained Vercel-shaped OIDC environment: one RSA
// key, one JWKS server, and a token minter.
type OIDCFixture struct {
	Key      *rsa.PrivateKey
	Kid      string
	JWKSSrv  *httptest.Server
	Audience string
}

// NewOIDC starts a JWKS server and returns the fixture. Callers must Close
// the server.
func NewOIDC(audience string) *OIDCFixture {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	f := &OIDCFixture{Key: key, Kid: "test-kid-1", Audience: audience}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jwksFor(f.Key, f.Kid))
	})
	f.JWKSSrv = httptest.NewServer(mux)
	return f
}

// JWKSURL is the URL to configure as jwks_url.
func (f *OIDCFixture) JWKSURL() string { return f.JWKSSrv.URL + "/.well-known/jwks.json" }

// Mint produces a signed OIDC token with Vercel-shaped claims.
func (f *OIDCFixture) Mint(team, project, sandbox, name string, exp time.Time) string {
	tok := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{
		"aud":          f.Audience,
		"exp":          exp.Unix(),
		"iss":          "https://vercel.com/sandbox-oidc",
		"team_id":      team,
		"project_id":   project,
		"sandbox_id":   sandbox,
		"sandbox_name": name,
	})
	tok.Header["kid"] = f.Kid
	s, err := tok.SignedString(f.Key)
	if err != nil {
		panic(err)
	}
	return s
}

func jwksFor(key *rsa.PrivateKey, kid string) map[string]any {
	return map[string]any{
		"keys": []map[string]any{{
			"kty": "RSA",
			"kid": kid,
			"alg": "RS256",
			"use": "sig",
			"n":   base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e":   base64.RawURLEncoding.EncodeToString(bigIntExp(key.E)),
		}},
	}
}

func bigIntExp(e int) []byte {
	// RSA exponents are small (65537); encode as the minimal big-endian
	// bytes the same way encoding/big would.
	if e == 0 {
		return []byte{0}
	}
	var out []byte
	for e > 0 {
		out = append([]byte{byte(e & 0xff)}, out...)
		e >>= 8
	}
	return out
}
