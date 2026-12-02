package paymentconnection

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"github.com/Thorium234/goChama/internal/config"
)

func TestCredentialCipherRoundTripAndKeyRotation(t *testing.T) {
	oldKey := bytes.Repeat([]byte{1}, 32)
	old := newCredentialCipher(config.Config{
		CredentialEncryptionKey:        oldKey,
		CredentialEncryptionKeyEncoded: base64.StdEncoding.EncodeToString(oldKey),
		CredentialEncryptionKeyVersion: 1,
	})
	connectionID, chamaID := uuid.New(), uuid.New()
	payload := map[string]string{
		"consumer_key":    "client-secret-id",
		"consumer_secret": "very-private-value",
		"short_code":      "123456",
		"passkey":         "another-secret",
	}
	blob, err := old.seal(payload, connectionID, chamaID, "DARAJA", "SANDBOX", 1)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains([]byte(blob), []byte("very-private-value")) {
		t.Fatal("encrypted credentials contain plaintext")
	}
	var envelope map[string]any
	if err := json.Unmarshal([]byte(blob), &envelope); err != nil {
		t.Fatal(err)
	}
	if len(envelope) != 4 || envelope["cv"] != float64(1) || envelope["kv"] != float64(1) {
		t.Fatalf("unexpected envelope: %#v", envelope)
	}
	newKey := bytes.Repeat([]byte{2}, 32)
	rotated := newCredentialCipher(config.Config{
		CredentialEncryptionKey:        newKey,
		CredentialEncryptionKeyEncoded: base64.StdEncoding.EncodeToString(newKey),
		CredentialEncryptionKeyVersion: 2,
		CredentialEncryptionKeys:       map[int][]byte{1: oldKey},
	})
	opened, err := rotated.open(blob, connectionID, chamaID, "DARAJA", "SANDBOX", 1)
	if err != nil {
		t.Fatal(err)
	}
	if opened["consumer_secret"] != payload["consumer_secret"] {
		t.Fatal("rotated-key decryption returned incorrect credentials")
	}
	if _, err := rotated.open(blob, connectionID, uuid.New(), "DARAJA", "SANDBOX", 1); err == nil {
		t.Fatal("cipher accepted a credential blob bound to a different Chama")
	}
}
