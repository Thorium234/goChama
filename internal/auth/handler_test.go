package auth

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"

	"github.com/Thorium234/goChama/internal/config"
)

func TestProtectedRouteRejectsMissingOrInvalidBearerToken(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler := NewHandler(nil, config.Config{JWTSecret: []byte(strings.Repeat("x", 32))})
	router := gin.New()
	router.GET("/protected", handler.RequireUser(false), handler.Me)

	for _, authorization := range []string{"", "Bearer invalid"} {
		request := httptest.NewRequest(http.MethodGet, "/protected", nil)
		if authorization != "" {
			request.Header.Set("Authorization", authorization)
		}
		response := httptest.NewRecorder()
		router.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Errorf("authorization %q: status=%d, want 401", authorization, response.Code)
		}
	}
}

func TestRevokedRefreshSessionRejectsAccessToken(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte(strings.Repeat("x", 32))
	userID := "c41a5c7a-2872-4c79-8f25-d1a5d095bb2c"
	sessionID := "e7d9c2d2-e7de-4cf5-95e7-a3b6fac574e8"
	accessToken, err := newAccessToken(userID, sessionID, secret, time.Minute)
	if err != nil {
		t.Fatal(err)
	}

	handler := NewHandler(nil, config.Config{JWTSecret: secret})
	var checkedUserID, checkedSessionID string
	sessionActive := true
	handler.sessionAccountLoader = func(_ context.Context, gotUserID, gotSessionID string) (Account, error) {
		checkedUserID, checkedSessionID = gotUserID, gotSessionID
		if !sessionActive {
			return Account{}, pgx.ErrNoRows
		}
		return Account{ID: userID, Email: "member@example.test", IsActive: true}, nil
	}
	router := gin.New()
	router.GET("/protected", handler.RequireUser(false), func(c *gin.Context) {
		c.Status(http.StatusNoContent)
	})

	request := httptest.NewRequest(http.MethodGet, "/protected", nil)
	request.Header.Set("Authorization", "Bearer "+accessToken)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)
	if response.Code != http.StatusNoContent {
		t.Fatalf("active session status=%d, want 204", response.Code)
	}

	sessionActive = false
	request = httptest.NewRequest(http.MethodGet, "/protected", nil)
	request.Header.Set("Authorization", "Bearer "+accessToken)
	response = httptest.NewRecorder()
	router.ServeHTTP(response, request)

	if response.Code != http.StatusUnauthorized {
		t.Fatalf("revoked session status=%d, want 401", response.Code)
	}
	if checkedUserID != userID || checkedSessionID != sessionID {
		t.Fatalf("session lookup used user=%q session=%q", checkedUserID, checkedSessionID)
	}
}

func TestRefreshSessionLookupErrorsFailClosed(t *testing.T) {
	gin.SetMode(gin.TestMode)
	secret := []byte(strings.Repeat("x", 32))
	accessToken, err := newAccessToken(
		"c41a5c7a-2872-4c79-8f25-d1a5d095bb2c",
		"e7d9c2d2-e7de-4cf5-95e7-a3b6fac574e8",
		secret,
		time.Minute,
	)
	if err != nil {
		t.Fatal(err)
	}

	handler := NewHandler(nil, config.Config{JWTSecret: secret})
	handler.sessionAccountLoader = func(context.Context, string, string) (Account, error) {
		return Account{}, errors.New("database unavailable")
	}
	router := gin.New()
	router.GET("/protected", handler.RequireUser(false), handler.Me)

	request := httptest.NewRequest(http.MethodGet, "/protected", nil)
	request.Header.Set("Authorization", "Bearer "+accessToken)
	response := httptest.NewRecorder()
	router.ServeHTTP(response, request)

	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("session lookup failure status=%d, want 503", response.Code)
	}
}
