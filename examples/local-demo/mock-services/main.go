// Command mock-services provides lightweight, zero-dependency helpers for the
// local quickstart demo:
//
//   - --mode idp: generates an ephemeral Ed25519 keypair at startup, serves
//     GET /.well-known/jwks.json, and mints real signed EdDSA OIDC tokens on
//     GET /token so exgress exercises its real cryptographic verification path
//     with no demo bypass flags. When --receipt-key-dir is set, it also writes
//     an ephemeral Ed25519 signing keypair (if missing) for exgress's receipt
//     batch signatures before listening.
//   - --mode upstream: acts as a mock Stripe API that verifies whether exgress
//     stripped the sandbox's placeholder Authorization header and injected the
//     real credential before forwarding.
//   - --mode check: probes --url and exits 0 on HTTP 200 (distroless healthcheck).
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func main() {
	mode := flag.String("mode", "", "server mode: idp | upstream | check")
	addr := flag.String("addr", ":9000", "listen address")
	aud := flag.String("aud", "http://exgress:8080/v1/vendors/vercel/forward", "OIDC audience claim (idp mode)")
	team := flag.String("team", "team_local_demo", "OIDC team_id claim (idp mode)")
	receiptKeyDir := flag.String("receipt-key-dir", "", "optional directory to write ephemeral demo-signing.{pem,pub.pem} if missing (idp mode)")
	expectedKey := flag.String("expected-key", "", "expected injected API key (upstream mode; falls back to EXPECTED_API_KEY env)")
	checkURL := flag.String("url", "", "URL to probe (check mode)")
	flag.Parse()

	switch *mode {
	case "idp":
		if *receiptKeyDir != "" {
			if err := ensureReceiptKeyPair(*receiptKeyDir); err != nil {
				log.Fatalf("ensure demo signing keypair: %v", err)
			}
		}
		serveIDP(*addr, *aud, *team)
	case "upstream":
		key := *expectedKey
		if key == "" {
			key = os.Getenv("EXPECTED_API_KEY")
		}
		serveUpstream(*addr, key)
	case "check":
		runCheck(*checkURL)
	default:
		log.Fatalf("unknown --mode %q (expected \"idp\", \"upstream\", or \"check\")", *mode)
	}
}

func runCheck(target string) {
	c := &http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get(target)
	if err != nil {
		os.Exit(1)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		os.Exit(1)
	}
}

func ensureReceiptKeyPair(dir string) error {
	privPath := filepath.Join(dir, "demo-signing.pem")
	pubPath := filepath.Join(dir, "demo-signing.pub.pem")
	_, privErr := os.Stat(privPath)
	_, pubErr := os.Stat(pubPath)
	if privErr == nil && pubErr == nil {
		log.Printf("keeping existing demo signing keypair in %s", dir)
		return nil
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return err
	}
	pubDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER})
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER})
	if err := os.WriteFile(privPath, privPEM, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(pubPath, pubPEM, 0o644); err != nil {
		return err
	}
	log.Printf("generated ephemeral demo signing keypair in %s", dir)
	return nil
}

func serveIDP(addr, aud, team string) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		log.Fatalf("generate ed25519 key: %v", err)
	}
	const kid = "local-demo-ed25519-1"

	jwksPayload, err := json.Marshal(map[string]any{
		"keys": []map[string]string{
			{
				"kty": "OKP",
				"crv": "Ed25519",
				"alg": "EdDSA",
				"use": "sig",
				"kid": kid,
				"x":   base64.RawURLEncoding.EncodeToString(pub),
			},
		},
	})
	if err != nil {
		log.Fatalf("marshal jwks: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwksPayload)
	})
	mux.HandleFunc("GET /token", func(w http.ResponseWriter, r *http.Request) {
		sandboxName := r.URL.Query().Get("agent")
		if sandboxName == "" {
			sandboxName = "payments-agent"
		}
		now := time.Now().UTC()
		tok, err := signEdDSA(priv, kid, map[string]any{
			"iss":          "http://mock-idp:9000",
			"aud":          aud,
			"iat":          now.Unix(),
			"exp":          now.Add(5 * time.Minute).Unix(),
			"team_id":      team,
			"project_id":   "prj_local_demo",
			"sandbox_id":   "sbx_local_demo_01",
			"sandbox_name": sandboxName,
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(tok))
	})

	log.Printf("mock-idp listening on %s (aud=%s team=%s)", addr, aud, team)
	log.Fatal(http.ListenAndServe(addr, mux))
}

func signEdDSA(priv ed25519.PrivateKey, kid string, claims map[string]any) (string, error) {
	hdrBytes, err := json.Marshal(map[string]string{
		"alg": "EdDSA",
		"typ": "JWT",
		"kid": kid,
	})
	if err != nil {
		return "", err
	}
	clmBytes, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	signingInput := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(clmBytes)
	sig := ed25519.Sign(priv, []byte(signingInput))
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

func serveUpstream(addr, expectedKey string) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("POST /v1/refunds", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var req struct {
			Amount        float64 `json:"amount"`
			PaymentIntent string  `json:"payment_intent"`
		}
		_ = json.Unmarshal(body, &req)

		auth := r.Header.Get("Authorization")
		gotKey := strings.TrimPrefix(auth, "Bearer ")
		verified := expectedKey != "" && gotKey == expectedKey

		w.Header().Set("Content-Type", "application/json")
		if !verified {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error": map[string]any{
					"type":    "invalid_request_error",
					"message": "Invalid API Key provided",
				},
			})
			return
		}

		w.WriteHeader(http.StatusOK)
		// Demo-only diagnostic echo for the fake local key; real upstreams must
		// never reflect secret material (even redacted) back into responses.
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":                   "re_demo_01JEXGRESS",
			"object":               "refund",
			"status":               "succeeded",
			"amount":               req.Amount,
			"payment_intent":       req.PaymentIntent,
			"upstream_host_seen":   r.Host,
			"credential_injected":  true,
			"credential_preview":   redactKey(gotKey),
			"sandbox_key_stripped": true,
		})
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"error": fmt.Sprintf("mock upstream does not serve %s %s", r.Method, r.URL.Path),
		})
	})

	log.Printf("mock-stripe listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

func redactKey(k string) string {
	if len(k) <= 12 {
		return "***"
	}
	return k[:8] + "..." + k[len(k)-4:]
}
