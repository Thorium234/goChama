package paymentconnection

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDarajaValidationAndC2BRegistrationUseBoundProviderRequests(t *testing.T) {
	const consumerKey = "test-consumer-key"
	const consumerSecret = "test-consumer-secret"
	var c2bBody map[string]string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/oauth/v1/generate":
			if r.URL.Query().Get("grant_type") != "client_credentials" {
				t.Errorf("unexpected OAuth query: %s", r.URL.RawQuery)
			}
			key, secret, ok := r.BasicAuth()
			if !ok || key != consumerKey || secret != consumerSecret {
				t.Error("Daraja OAuth request did not use configured Basic authentication")
			}
			_, _ = w.Write([]byte(`{"access_token":"test-access-token"}`))
		case r.Method == http.MethodPost && r.URL.Path == "/mpesa/c2b/v1/registerurl":
			if r.Header.Get("Authorization") != "Bearer test-access-token" {
				t.Error("C2B registration did not use the OAuth bearer token")
			}
			if err := json.NewDecoder(r.Body).Decode(&c2bBody); err != nil {
				t.Error(err)
			}
			_, _ = w.Write([]byte(`{"ResponseCode":"0","ResponseDescription":"Accepted"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()
	provider := newDarajaProviderForTest(server.URL, server.Client())
	credentials := map[string]string{
		"consumer_key": consumerKey, "consumer_secret": consumerSecret,
		"short_code": "123456", "passkey": "test-passkey",
	}
	validated := provider.ValidateCredentials(context.Background(), credentials)
	if !validated.Valid || validated.MaskedAccountIdentifier != "****3456" {
		t.Fatalf("unexpected validation result: %#v", validated)
	}
	result, err := provider.RegisterC2BURLs(context.Background(), credentials, c2bRegisterRequest{
		ShortCode: "123456", ValidationURL: "https://example.test/validate",
		ConfirmationURL: "https://example.test/confirm", ResponseType: "Completed",
	})
	if err != nil || !result.Accepted || result.ResponseCode != "0" {
		t.Fatalf("unexpected C2B result: %#v, %v", result, err)
	}
	if c2bBody["CommandID"] != "RegisterURL" || c2bBody["ShortCode"] != "123456" ||
		c2bBody["ResponseType"] != "Completed" || c2bBody["ValidationURL"] != "https://example.test/validate" ||
		c2bBody["ConfirmationURL"] != "https://example.test/confirm" {
		t.Fatalf("unexpected C2B request body: %#v", c2bBody)
	}
}

func TestDarajaValidationFailsClosedAndDoesNotExposeSecrets(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "provider response must not be surfaced", http.StatusUnauthorized)
	}))
	defer server.Close()
	provider := newDarajaProviderForTest(server.URL, server.Client())
	credentials := map[string]string{
		"consumer_key": "test-consumer-key", "consumer_secret": "test-consumer-secret",
		"short_code": "123456", "passkey": "test-passkey",
	}
	result := provider.ValidateCredentials(context.Background(), credentials)
	if result.Valid || result.ErrorCode != "AUTH_FAILED" {
		t.Fatalf("unexpected failed validation result: %#v", result)
	}
	if strings.Contains(result.ErrorCode, credentials["consumer_secret"]) {
		t.Fatal("provider error exposed credential material")
	}
}

func TestCredentialValidationRejectsUnexpectedFields(t *testing.T) {
	err := validateCredentials("DARAJA", map[string]string{
		"consumer_key": "key", "consumer_secret": "secret", "short_code": "1234",
		"passkey": "pass", "unexpected": "value",
	})
	if err == nil {
		t.Fatal("unexpected credential field was accepted")
	}
}
