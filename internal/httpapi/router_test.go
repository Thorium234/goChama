package httpapi

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/Thorium234/goChama/internal/config"
)

func TestRootAndHealthRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := New(config.Config{Debug: false}, nil, logger)
	for _, path := range []string{"/", "/health"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusOK {
			t.Errorf("%s returned %d", path, response.Code)
		}

		if response.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s missing security header", path)
		}
	}
}

func TestConfiguredAPIV1PrefixIsAppliedToRoutes(t *testing.T) {
	gin.SetMode(gin.TestMode)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := New(config.Config{Debug: false, APIV1Prefix: "/custom/api"}, nil, logger).(*gin.Engine)
	want := map[string]bool{
		"POST /custom/api/auth/register":                         false,
		"GET /custom/api/chamas/:chama_id/analytics/collections": false,
	}
	for _, route := range handler.Routes() {
		key := route.Method + " " + route.Path
		if _, ok := want[key]; ok {
			want[key] = true
		}
	}
	for route, registered := range want {
		if !registered {
			t.Errorf("missing configured route %s", route)
		}
	}
}

func TestAuthAndOrganizationParityRoutesAreRegistered(t *testing.T) {
	gin.SetMode(gin.TestMode)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := New(config.Config{Debug: false}, nil, logger).(*gin.Engine)
	want := map[string]string{
		"POST /api/v1/auth/register":                                                  "",
		"POST /api/v1/auth/me/member-link":                                            "",
		"POST /api/v1/auth/delete-account":                                            "",
		"POST /api/v1/chamas":                                                         "",
		"PATCH /api/v1/chamas/:chama_id":                                              "",
		"POST /api/v1/chamas/:chama_id/memberships":                                   "",
		"GET /api/v1/chamas/:chama_id/memberships":                                    "",
		"PATCH /api/v1/chamas/:chama_id/memberships/:membership_id/status":            "",
		"GET /api/v1/chamas/:chama_id/roles":                                          "",
		"POST /api/v1/chamas/:chama_id/memberships/:membership_id/roles":              "",
		"DELETE /api/v1/chamas/:chama_id/memberships/:membership_id/roles/:role_name": "",
	}
	for _, route := range handler.Routes() {
		key := route.Method + " " + route.Path
		if _, ok := want[key]; ok {
			want[key] = "registered"
		}
	}
	for route, status := range want {
		if status == "" {
			t.Errorf("missing route %s", route)
		}
	}
}

func TestLoanAndPayoutLifecycleRoutesAreRegistered(t *testing.T) {
	gin.SetMode(gin.TestMode)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := New(config.Config{Debug: false}, nil, logger).(*gin.Engine)
	want := map[string]string{
		"POST /api/v1/chamas/:chama_id/loans":                                           "",
		"GET /api/v1/chamas/:chama_id/loans":                                            "",
		"GET /api/v1/chamas/:chama_id/memberships/:membership_id/loans":                 "",
		"POST /api/v1/chamas/:chama_id/loans/:loan_id/submit":                           "",
		"POST /api/v1/chamas/:chama_id/loans/:loan_id/approve":                          "",
		"POST /api/v1/chamas/:chama_id/loans/:loan_id/reject":                           "",
		"POST /api/v1/chamas/:chama_id/loans/:loan_id/cancel":                           "",
		"POST /api/v1/chamas/:chama_id/loans/:loan_id/disburse":                         "",
		"POST /api/v1/chamas/:chama_id/loans/:loan_id/repayments":                       "",
		"GET /api/v1/chamas/:chama_id/loans/:loan_id/repayments":                        "",
		"POST /api/v1/chamas/:chama_id/loans/:loan_id/repayments/:repayment_id/reverse": "",
		"POST /api/v1/chamas/:chama_id/payouts":                                         "",
		"GET /api/v1/chamas/:chama_id/payouts":                                          "",
		"POST /api/v1/chamas/:chama_id/payouts/:payout_id/approve":                      "",
		"POST /api/v1/chamas/:chama_id/payouts/:payout_id/reject":                       "",
		"POST /api/v1/chamas/:chama_id/payouts/:payout_id/process":                      "",
		"POST /api/v1/chamas/:chama_id/payouts/:payout_id/complete":                     "",
		"POST /api/v1/chamas/:chama_id/payouts/:payout_id/fail":                         "",
		"POST /api/v1/chamas/:chama_id/payouts/:payout_id/reverse":                      "",
		"GET /api/v1/chamas/:chama_id/audit-events":                                     "",
		"GET /api/v1/chamas/:chama_id/analytics/collections":                            "",
	}
	for _, route := range handler.Routes() {
		key := route.Method + " " + route.Path
		if _, ok := want[key]; ok {
			want[key] = "registered"
		}
	}
	for route, status := range want {
		if status == "" {
			t.Errorf("missing route %s", route)
		}
	}
}

func TestPlatformAdministrationRoutesAreRegistered(t *testing.T) {
	gin.SetMode(gin.TestMode)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := New(config.Config{Debug: false}, nil, logger).(*gin.Engine)
	want := map[string]string{
		"GET /api/v1/platform/stats":                                   "",
		"GET /api/v1/platform/chamas":                                  "",
		"GET /api/v1/platform/chamas/:chama_id":                        "",
		"PATCH /api/v1/platform/chamas/:chama_id/status":               "",
		"GET /api/v1/platform/users":                                   "",
		"POST /api/v1/platform/users/:user_id/require-password-change": "",
		"POST /api/v1/platform/users/:user_id/deactivate":              "",
		"POST /api/v1/platform/users/:user_id/reactivate":              "",
		"GET /api/v1/platform/admins":                                  "",
		"POST /api/v1/platform/admins":                                 "",
		"DELETE /api/v1/platform/admins/:user_id":                      "",
	}
	for _, route := range handler.Routes() {
		key := route.Method + " " + route.Path
		if _, ok := want[key]; ok {
			want[key] = "registered"
		}
	}
	for route, status := range want {
		if status == "" {
			t.Errorf("missing route %s", route)
		}
	}
}

func TestPaymentConnectionLifecycleRoutesAreRegistered(t *testing.T) {
	gin.SetMode(gin.TestMode)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := New(config.Config{Debug: false}, nil, logger).(*gin.Engine)
	want := map[string]string{
		"POST /api/v1/chamas/:chama_id/payment-connections":                                  "",
		"GET /api/v1/chamas/:chama_id/payment-connections":                                   "",
		"GET /api/v1/chamas/:chama_id/payment-connections/:connection_id":                    "",
		"POST /api/v1/chamas/:chama_id/payment-connections/:connection_id/validate":          "",
		"PATCH /api/v1/chamas/:chama_id/payment-connections/:connection_id":                  "",
		"POST /api/v1/chamas/:chama_id/payment-connections/:connection_id/disable":           "",
		"POST /api/v1/chamas/:chama_id/payment-connections/:connection_id/register-c2b-urls": "",
		"DELETE /api/v1/chamas/:chama_id/payment-connections/:connection_id":                 "",
	}
	for _, route := range handler.Routes() {
		key := route.Method + " " + route.Path
		if _, ok := want[key]; ok {
			want[key] = "registered"
		}
	}
	for route, status := range want {
		if status == "" {
			t.Errorf("missing route %s", route)
		}
	}
}

func TestPlatformRoutesRequireAuthentication(t *testing.T) {
	gin.SetMode(gin.TestMode)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := New(config.Config{Debug: false}, nil, logger)
	request := httptest.NewRequest(http.MethodGet, "/api/v1/platform/stats", nil)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated platform request status = %d, want 401", response.Code)
	}
}

func TestConfiguredAPIPrefixIsMounted(t *testing.T) {
	gin.SetMode(gin.TestMode)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := New(config.Config{Debug: false, APIV1Prefix: "/custom/api"}, nil, logger).(*gin.Engine)
	routes := map[string]bool{}
	for _, route := range handler.Routes() {
		routes[route.Method+" "+route.Path] = true
	}
	if !routes["POST /custom/api/auth/token"] {
		t.Fatal("configured API prefix was not used for auth routes")
	}
	if routes["POST /api/v1/auth/token"] {
		t.Fatal("default API prefix was mounted alongside the configured prefix")
	}
}

func TestEveryNonPublicRouteRequiresAuthentication(t *testing.T) {
	gin.SetMode(gin.TestMode)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := New(config.Config{Debug: false}, nil, logger).(*gin.Engine)
	publicRoutes := map[string]bool{
		"GET /":                      true,
		"GET /health":                true,
		"GET /ready":                 true,
		"POST /api/v1/auth/token":    true,
		"POST /api/v1/auth/refresh":  true,
		"POST /api/v1/auth/logout":   true,
		"POST /api/v1/auth/register": true,
	}
	param := regexp.MustCompile(`:[^/]+`)
	for _, route := range handler.Routes() {
		if publicRoutes[route.Method+" "+route.Path] {
			continue
		}
		path := param.ReplaceAllString(route.Path, "11111111-1111-4111-8111-111111111111")
		request := httptest.NewRequest(route.Method, path, strings.NewReader(""))
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Errorf("%s %s returned %d without a bearer token, want 401",
				route.Method, route.Path, response.Code)
		}
	}
}
