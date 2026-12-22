package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"
)

func TestJWSSignatureVerifies(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{AccountKey: key, nonce: "test-nonce", accountURL: "https://acme.example/acct/1"}
	body, err := client.signJWS("https://acme.example/order", []byte(`{"identifiers":[]}`), false)
	if err != nil {
		t.Fatal(err)
	}
	var jws map[string]string
	if err := json.Unmarshal(body, &jws); err != nil {
		t.Fatal(err)
	}
	protectedJSON, err := base64.RawURLEncoding.DecodeString(jws["protected"])
	if err != nil {
		t.Fatal(err)
	}
	var protected map[string]any
	if err := json.Unmarshal(protectedJSON, &protected); err != nil {
		t.Fatal(err)
	}
	if protected["alg"] != "ES256" || protected["nonce"] != "test-nonce" ||
		protected["url"] != "https://acme.example/order" || protected["kid"] != "https://acme.example/acct/1" {
		t.Fatalf("protected header wrong: %v", protected)
	}
	signature, err := base64.RawURLEncoding.DecodeString(jws["signature"])
	if err != nil {
		t.Fatal(err)
	}
	if len(signature) != 64 {
		t.Fatalf("signature length %d, want 64", len(signature))
	}
	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:])
	digest := sha256.Sum256([]byte(jws["protected"] + "." + jws["payload"]))
	if !ecdsa.Verify(&key.PublicKey, digest[:], r, s) {
		t.Fatal("JWS signature does not verify")
	}
	// POST-as-GET has an empty payload member.
	body, err = client.signJWS("https://acme.example/order/1", nil, false)
	if err != nil {
		t.Fatal(err)
	}
	json.Unmarshal(body, &jws)
	if jws["payload"] != "" {
		t.Fatalf("POST-as-GET payload = %q, want empty", jws["payload"])
	}
}

func TestKeyAuthorizationAndTXTValue(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	client := &Client{AccountKey: key}
	keyAuth := client.KeyAuthorization("token123")
	if !strings.HasPrefix(keyAuth, "token123.") {
		t.Fatalf("key authorization malformed: %s", keyAuth)
	}
	thumb := strings.TrimPrefix(keyAuth, "token123.")
	decoded, err := base64.RawURLEncoding.DecodeString(thumb)
	if err != nil || len(decoded) != 32 {
		t.Fatalf("thumbprint not a SHA-256 digest: %v", err)
	}
	// TXT value is base64url(SHA-256(keyAuthorization)) per RFC 8555.
	sum := sha256.Sum256([]byte(keyAuth))
	want := base64.RawURLEncoding.EncodeToString(sum[:])
	if got := DNSTXTValue(keyAuth); got != want {
		t.Fatalf("DNSTXTValue = %s, want %s", got, want)
	}
}

func TestAccountKeyRoundTrip(t *testing.T) {
	path := t.TempDir() + "/account.key"
	key1, err := LoadOrCreateAccountKey(path)
	if err != nil {
		t.Fatal(err)
	}
	key2, err := LoadOrCreateAccountKey(path)
	if err != nil {
		t.Fatal(err)
	}
	if !key1.PublicKey.Equal(&key2.PublicKey) {
		t.Fatal("account key changed between loads")
	}
}

func TestAccountKeyPermissionsTightened(t *testing.T) {
	path := t.TempDir() + "/account.key"
	if _, err := LoadOrCreateAccountKey(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadOrCreateAccountKey(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("account key mode = %o, want 600", info.Mode().Perm())
	}
}
