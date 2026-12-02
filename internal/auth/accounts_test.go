package auth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Thorium234/goChama/internal/config"
	"github.com/gin-gonic/gin"
)

func TestNormalizeEmailAndKenyanPhone(t *testing.T) {
	email, err := NormalizeEmail(" Ada@example.com ")
	if err != nil || email != "ada@example.com" {
		t.Fatalf("NormalizeEmail returned %q, %v", email, err)
	}
	if _, err := NormalizeEmail("not-an-email"); err == nil {
		t.Fatal("invalid email was accepted")
	}

	for input, expected := range map[string]string{
		"0712 345 678":     "254712345678",
		"+254 712 345 678": "254712345678",
		"0112345678":       "254112345678",
	} {
		if got := normalizeKenyanPhone(input); got != expected {
			t.Errorf("normalizeKenyanPhone(%q) = %q, want %q", input, got, expected)
		}
	}
}

func TestValidateAdminAccountDeletion(t *testing.T) {
	if err := validateAdminAccountDeletion(true, 1); err == nil {
		t.Fatal("the last active platform administrator was allowed to delete their account")
	}
	if err := validateAdminAccountDeletion(true, 2); err != nil {
		t.Fatalf("administrator with a peer was blocked: %v", err)
	}
	if err := validateAdminAccountDeletion(false, 0); err != nil {
		t.Fatalf("non-admin account deletion was blocked: %v", err)
	}
}

func TestRegisterRequiresMemberObject(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler := NewHandler(nil, config.Config{})
	request := httptest.NewRequest(http.MethodPost, "/register",
		strings.NewReader(`{"email":"ada@example.com","password":"password123"}`))
	request.Header.Set("Content-Type", "application/json")
	response := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(response)
	context.Request = request

	handler.Register(context)

	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("register status = %d, want 422: %s", response.Code, response.Body)
	}
	if !strings.Contains(response.Body.String(), "member is required") {
		t.Fatalf("register response = %s, want missing-member detail", response.Body)
	}
}

func TestDeleteAccountRequiresPasswordField(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler := NewHandler(nil, config.Config{})
	for _, body := range []string{
		`{}`,
		`{"current_password":"password123"}`,
	} {
		response := httptest.NewRecorder()
		context, _ := gin.CreateTestContext(response)
		context.Request = httptest.NewRequest(http.MethodPost, "/delete-account", strings.NewReader(body))
		context.Request.Header.Set("Content-Type", "application/json")
		context.Set("user", Account{ID: "user-id"})

		handler.DeleteAccount(context)

		if response.Code != http.StatusUnprocessableEntity {
			t.Errorf("delete account with body %s returned %d, want 422", body, response.Code)
		}
	}
}
