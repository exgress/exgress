package receipts

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
)

// GenerateKeyPair generates a fresh Ed25519 signing keypair.
func GenerateKeyPair() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	return ed25519.GenerateKey(rand.Reader)
}

// EncodePrivateKeyPEM encodes an Ed25519 private key in standard PKCS#8 PEM
// format (compatible with `openssl genpkey -algorithm ED25519`).
func EncodePrivateKeyPEM(priv ed25519.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("marshal pkcs8 private key: %w", err)
	}
	defer zeroBytes(der)
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: der,
	}), nil
}

// EncodePublicKeyPEM encodes an Ed25519 public key in standard PKIX PEM format
// (compatible with `openssl pkey -pubout`).
func EncodePublicKeyPEM(pub ed25519.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("marshal pkix public key: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: der,
	}), nil
}

// ParsePrivateKeyPEM parses an Ed25519 PKCS#8 PEM private key.
func ParsePrivateKeyPEM(data []byte) (ed25519.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in private key")
	}
	defer zeroBytes(block.Bytes)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse pkcs8 private key: %w", err)
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("expected Ed25519 private key, got %T", parsed)
	}
	return priv, nil
}

// ParsePublicKeyPEM parses an Ed25519 PKIX PEM public key.
func ParsePublicKeyPEM(data []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, fmt.Errorf("no PEM block found in public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse pkix public key: %w", err)
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("expected Ed25519 public key, got %T", parsed)
	}
	return pub, nil
}

// LoadPrivateKeyFile reads and parses an Ed25519 PKCS#8 PEM file.
func LoadPrivateKeyFile(path string) (ed25519.PrivateKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read signing key %s: %w", path, err)
	}
	defer zeroBytes(data)
	return ParsePrivateKeyPEM(data)
}

// LoadPrivateKeyEnv reads an Ed25519 PKCS#8 PEM key from an environment
// variable. Accepts either raw PEM text (including literal `\n` escapes) or
// base64-encoded PEM so single-line container secret stores work cleanly.
//
// Byte slices created here are zeroed on return, but Go strings are immutable:
// the environment value returned by os.LookupEnv (and any normalized string
// copy) persists in heap memory until garbage collected.
func LoadPrivateKeyEnv(envName string) (ed25519.PrivateKey, error) {
	raw, ok := os.LookupEnv(envName)
	if !ok || strings.TrimSpace(raw) == "" {
		return nil, fmt.Errorf("signing key environment variable %s is unset or empty", envName)
	}
	trimmed := strings.TrimSpace(raw)
	if strings.Contains(trimmed, "-----BEGIN") {
		normalized := strings.ReplaceAll(trimmed, `\n`, "\n")
		b := []byte(normalized)
		defer zeroBytes(b)
		return ParsePrivateKeyPEM(b)
	}
	decoded, err := base64.StdEncoding.DecodeString(trimmed)
	if err != nil {
		return nil, fmt.Errorf("decode signing key from env %s (expected PEM or base64-encoded PEM): %w", envName, err)
	}
	defer zeroBytes(decoded)
	return ParsePrivateKeyPEM(decoded)
}

// LoadPublicKeyFile reads and parses an Ed25519 PKIX PEM public key file.
func LoadPublicKeyFile(path string) (ed25519.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read public key %s: %w", path, err)
	}
	return ParsePublicKeyPEM(data)
}

// KeyID returns the stable short fingerprint for an Ed25519 public key:
// "ed25519_" followed by the first 16 hex chars of SHA-256(pub).
func KeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "ed25519_" + hex.EncodeToString(sum[:8])
}

// ZeroPrivateKey overwrites an Ed25519 private key's backing bytes.
func ZeroPrivateKey(priv ed25519.PrivateKey) {
	zeroBytes(priv)
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
