package auth

import (
	"strings"
	"testing"
	"time"
)

func TestPasswordHashRoundTrip(t *testing.T) {
	hash, err := HashPassword("correct horse battery")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(hash, "correct horse") {
		t.Fatal("hash leaks the password")
	}
	if !VerifyPassword("correct horse battery", hash) {
		t.Fatal("correct password rejected")
	}
	if VerifyPassword("wrong", hash) {
		t.Fatal("wrong password accepted")
	}
	if VerifyPassword("correct horse battery", "not-a-hash") {
		t.Fatal("malformed hash accepted")
	}
	if _, err := HashPassword(""); err == nil {
		t.Fatal("empty password accepted")
	}
}

func TestSessionExpiryAndTampering(t *testing.T) {
	sessions, err := NewSessions("a-secret-that-is-long-enough", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	token, csrf, err := sessions.Create("admin", now)
	if err != nil {
		t.Fatal(err)
	}
	session, ok := sessions.Verify(token, now.Add(30*time.Second))
	if !ok || session.CSRF != csrf || session.User != "admin" {
		t.Fatalf("valid session rejected: %+v %v", session, ok)
	}
	if _, ok := sessions.Verify(token, now.Add(2*time.Minute)); ok {
		t.Fatal("expired session accepted")
	}
	if _, ok := sessions.Verify(token+"x", now); ok {
		t.Fatal("tampered session accepted")
	}
	other, _ := NewSessions("another-secret-that-is-long", time.Minute)
	if _, ok := other.Verify(token, now); ok {
		t.Fatal("session verified under the wrong secret")
	}
}
