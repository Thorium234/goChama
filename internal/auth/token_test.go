package auth

import (
	"strings"
	"testing"
	"time"
)

func TestAccessTokenValidationAndAlgorithmRestriction(t *testing.T) {
	secret := []byte(strings.Repeat("x", 32))
	sessionID := "e7d9c2d2-e7de-4cf5-95e7-a3b6fac574e8"
	token, err := newAccessToken("c41a5c7a-2872-4c79-8f25-d1a5d095bb2c", sessionID, secret, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	subject, parsedSessionID, err := parseAccessToken(token, secret)
	if err != nil || subject == "" || parsedSessionID != sessionID {
		t.Fatalf("valid token rejected: subject=%q session=%q error=%v", subject, parsedSessionID, err)
	}
	if _, _, err := parseAccessToken(token, []byte(strings.Repeat("y", 32))); err == nil {
		t.Fatal("token signed by another key was accepted")
	}
}

func TestRefreshTokenStoresDigestOnly(t *testing.T) {
	token, digest, err := newRefreshToken()
	if err != nil {
		t.Fatal(err)
	}
	if token == digest || len(token) != 96 || digest != refreshDigest(token) {
		t.Fatal("refresh token digest is not a stable one-way SHA-256 representation")
	}
}
