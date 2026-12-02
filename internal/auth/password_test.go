package auth

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestArgon2PasswordRoundTrip(t *testing.T) {
	hash, err := HashPassword("Correct horse!42")
	if err != nil {
		t.Fatal(err)
	}
	if !verifyPassword("Correct horse!42", hash) {
		t.Fatal("expected matching password to verify")
	}
	if verifyPassword("wrong password", hash) {
		t.Fatal("unexpected password match")
	}
}

func TestPasswordPolicy(t *testing.T) {
	if err := ValidatePassword("1234567"); err == nil {
		t.Fatal("expected a seven-character password to be rejected")
	}
	for _, password := range []string{
		"12345678",
		strings.Repeat("x", 128),
		"密碼密碼密碼密碼",
	} {
		if err := ValidatePassword(password); err != nil {
			t.Errorf("expected %d-character password to be valid, got %v", utf8.RuneCountInString(password), err)
		}
	}
	if err := ValidatePassword(strings.Repeat("x", 129)); err == nil {
		t.Fatal("expected a 129-character password to be rejected")
	}
}
