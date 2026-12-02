package platform

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/jackc/pgx/v5"

	"github.com/Thorium234/goChama/internal/auth"
)

func TestChamaStatusTransitions(t *testing.T) {
	tests := []struct {
		from string
		to   string
		want bool
	}{
		{from: "PENDING", to: "ACTIVE", want: true},
		{from: "PENDING", to: "DISSOLVED", want: true},
		{from: "ACTIVE", to: "SUSPENDED", want: true},
		{from: "ACTIVE", to: "DISSOLVED", want: true},
		{from: "SUSPENDED", to: "ACTIVE", want: true},
		{from: "SUSPENDED", to: "DISSOLVED", want: true},
		{from: "DISSOLVED", to: "ACTIVE", want: false},
		{from: "DISSOLVED", to: "SUSPENDED", want: false},
		{from: "ACTIVE", to: "PENDING", want: false},
	}
	for _, tt := range tests {
		if got := allowedTransition(canonicalStatus(tt.from), canonicalStatus(tt.to)); got != tt.want {
			t.Errorf("allowedTransition(%s, %s) = %t, want %t", tt.from, tt.to, got, tt.want)
		}
	}
	if got := canonicalStatus("INACTIVE"); got != "SUSPENDED" {
		t.Fatalf("canonical legacy status = %s, want SUSPENDED", got)
	}
}

func TestLastActivePlatformAdminGuards(t *testing.T) {
	if err := canDeactivateAdmin(2); err != nil {
		t.Fatalf("deactivation with another active admin failed: %v", err)
	}
	for _, count := range []int64{0, 1} {
		if err := canDeactivateAdmin(count); err == nil {
			t.Errorf("deactivation with %d active admins should fail", count)
		}
	}
	if err := canRevokeAdmin(1); err != nil {
		t.Fatalf("revocation with another active admin failed: %v", err)
	}
	if err := canRevokeAdmin(0); err == nil {
		t.Fatal("revocation of the last active admin should fail")
	}
}

func TestPlatformPaginationDefaultsAndBounds(t *testing.T) {
	if limit, err := optionalLimit("", false, 500); err != nil || limit != nil {
		t.Fatalf("omitted Chama limit = %v, %v; want nil, nil", limit, err)
	}
	if limit, err := boundedLimit("", false, 50, 500); err != nil || limit != 50 {
		t.Fatalf("omitted user limit = %d, %v; want 50, nil", limit, err)
	}
	if offset, err := queryOffset("", false); err != nil || offset != 0 {
		t.Fatalf("omitted offset = %d, %v; want 0, nil", offset, err)
	}
	if _, err := optionalLimit("", true, 500); err == nil {
		t.Fatal("empty explicit limit unexpectedly succeeded")
	}
	if _, err := boundedLimit("501", true, 50, 500); err == nil {
		t.Fatal("user limit above maximum unexpectedly succeeded")
	}
	if _, err := queryOffset("-1", true); err == nil {
		t.Fatal("negative offset unexpectedly succeeded")
	}
	if limit, err := boundedLimit("500", true, 50, 500); err != nil || limit != 500 {
		t.Fatalf("maximum user limit = %d, %v; want 500, nil", limit, err)
	}
}

func TestPlatformUserOutputDoesNotExposeSensitiveFields(t *testing.T) {
	raw, err := json.Marshal(userOutput{
		ID: "user-id", Email: "member@example.test", IsActive: true,
		MemberName: stringPointer("Member Name"), MemberPhone: stringPointer("+254700000000"),
		PlatformRoles: []string{"PLATFORM_ADMIN"}, CreatedAt: time.Unix(1, 0).UTC(),
	})
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"id", "email", "is_active", "must_change_password", "member_id",
		"member_name", "member_phone", "platform_roles", "created_at",
	} {
		if _, ok := fields[expected]; !ok {
			t.Errorf("missing platform user field %q", expected)
		}
	}
	for _, forbidden := range []string{"government_id", "password_hash", "secret", "credentials"} {
		if _, ok := fields[forbidden]; ok {
			t.Errorf("platform user output exposed %q", forbidden)
		}
	}
}

func TestPlatformAdminMiddlewareUsesOnlyGlobalGrant(t *testing.T) {
	gin.SetMode(gin.TestMode)
	for _, tt := range []struct {
		name     string
		isAdmin  bool
		wantCode int
	}{
		{name: "member", isAdmin: false, wantCode: http.StatusForbidden},
		{name: "platform admin", isAdmin: true, wantCode: http.StatusNoContent},
	} {
		t.Run(tt.name, func(t *testing.T) {
			router := gin.New()
			handler := NewHandler(&testDatabase{isAdmin: tt.isAdmin})
			router.GET("/", func(c *gin.Context) {
				c.Set("user", auth.Account{ID: "a0b1c2d3-e4f5-4678-9012-abcdefabcdef"})
			}, handler.RequireAdmin(), func(c *gin.Context) {
				c.Status(http.StatusNoContent)
			})
			response := httptest.NewRecorder()
			router.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/", nil))
			if response.Code != tt.wantCode {
				t.Fatalf("status = %d, want %d", response.Code, tt.wantCode)
			}
		})
	}
}

type testDatabase struct {
	isAdmin bool
}

func (db *testDatabase) Begin(context.Context) (pgx.Tx, error) {
	return nil, errors.New("unexpected transaction")
}

func (db *testDatabase) QueryRow(context.Context, string, ...any) pgx.Row {
	return testBoolRow{value: db.isAdmin}
}

func (*testDatabase) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, errors.New("unexpected query")
}

type testBoolRow struct {
	value bool
}

func (row testBoolRow) Scan(dest ...any) error {
	if len(dest) != 1 {
		return errors.New("unexpected scan destination count")
	}
	target, ok := dest[0].(*bool)
	if !ok {
		return errors.New("unexpected scan destination type")
	}
	*target = row.value
	return nil
}

func stringPointer(value string) *string { return &value }
