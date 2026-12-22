// Package auth provides the panel's password hashing and signed
// sessions using only the standard library, so Dargah stays a single
// static binary with no third-party dependencies.
//
// Passwords are stored as PBKDF2-HMAC-SHA256 hashes. Sessions are
// HMAC-signed tokens carrying an expiry and a CSRF token; there is no
// server-side session store to leak or desynchronise.
package auth

import (
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

const (
	// Iterations is deliberately expensive: the panel password guards a
	// config that can reroute a server's public ports.
	Iterations = 600_000
	saltBytes  = 16
	keyBytes   = 32
)

// HashPassword returns a storable PBKDF2 hash:
// "pbkdf2_sha256$<iterations>$<salt b64>$<digest b64>".
func HashPassword(password string) (string, error) {
	if password == "" {
		return "", fmt.Errorf("password must not be empty")
	}
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	digest, err := pbkdf2.Key(sha256.New, password, salt, Iterations, keyBytes)
	if err != nil {
		return "", err
	}
	return strings.Join([]string{
		"pbkdf2_sha256",
		strconv.Itoa(Iterations),
		base64.RawURLEncoding.EncodeToString(salt),
		base64.RawURLEncoding.EncodeToString(digest),
	}, "$"), nil
}

// VerifyPassword checks a password against a stored hash in constant
// time. Malformed hashes simply fail.
func VerifyPassword(password, stored string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2_sha256" {
		return false
	}
	iterations, err := strconv.Atoi(parts[1])
	if err != nil || iterations < 1 || iterations > 10_000_000 {
		return false
	}
	salt, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	expected, err := base64.RawURLEncoding.DecodeString(parts[3])
	if err != nil || len(expected) == 0 {
		return false
	}
	actual, err := pbkdf2.Key(sha256.New, password, salt, iterations, len(expected))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(actual, expected) == 1
}

// NewSessionSecret returns a fresh random HMAC key for session signing.
func NewSessionSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Session is the verified content of a session token.
type Session struct {
	User    string `json:"u"`
	Expires int64  `json:"exp"`
	CSRF    string `json:"csrf"`
}

// Sessions signs and verifies session tokens with a shared secret.
type Sessions struct {
	Secret []byte
	TTL    time.Duration
}

// NewSessions builds a signer. The secret must be at least 16 bytes.
func NewSessions(secret string, ttl time.Duration) (*Sessions, error) {
	if len(secret) < 16 {
		return nil, fmt.Errorf("session secret is too short")
	}
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	return &Sessions{Secret: []byte(secret), TTL: ttl}, nil
}

// Create issues a token for user and returns it with its CSRF token.
func (s *Sessions) Create(user string, now time.Time) (token, csrf string, err error) {
	csrfBytes := make([]byte, 24)
	if _, err := rand.Read(csrfBytes); err != nil {
		return "", "", err
	}
	csrf = base64.RawURLEncoding.EncodeToString(csrfBytes)
	payload, err := json.Marshal(Session{
		User:    user,
		Expires: now.Add(s.TTL).Unix(),
		CSRF:    csrf,
	})
	if err != nil {
		return "", "", err
	}
	body := base64.RawURLEncoding.EncodeToString(payload)
	return body + "." + s.sign(body), csrf, nil
}

// Verify parses a token, checking the signature and expiry.
func (s *Sessions) Verify(token string, now time.Time) (*Session, bool) {
	body, signature, ok := strings.Cut(token, ".")
	if !ok || body == "" || signature == "" {
		return nil, false
	}
	if !hmac.Equal([]byte(signature), []byte(s.sign(body))) {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil {
		return nil, false
	}
	var session Session
	if err := json.Unmarshal(raw, &session); err != nil {
		return nil, false
	}
	if session.Expires < now.Unix() || session.CSRF == "" {
		return nil, false
	}
	return &session, true
}

func (s *Sessions) sign(body string) string {
	mac := hmac.New(sha256.New, s.Secret)
	mac.Write([]byte(body))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
