package organization

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	"github.com/Thorium234/goChama/internal/auth"
)

func TestNormalizePhoneVariants(t *testing.T) {
	for input, expected := range map[string]string{
		"0712 345 678":     "254712345678",
		"+254 712 345 678": "254712345678",
		"0112345678":       "254112345678",
	} {
		if got := normalizePhone(input); got != expected {
			t.Errorf("normalizePhone(%q) = %q, want %q", input, got, expected)
		}
	}
}

func TestParseMoneyJSONValidatesDecimalScaleAndNull(t *testing.T) {
	for _, raw := range []json.RawMessage{json.RawMessage(`10.001`), json.RawMessage(`null`), json.RawMessage(`true`)} {
		if _, err := parseMoneyJSON(raw, "0.00"); err == nil {
			t.Errorf("parseMoneyJSON(%s) unexpectedly succeeded", raw)
		}
	}
	amount, err := parseMoneyJSON(json.RawMessage(`  "10.25"`), "0.00")
	if err != nil || amount.String() != "10.25" {
		t.Fatalf("valid money input rejected: %s %v", amount, err)
	}
}

func TestValidateRoleAssignmentEnforcesLeadershipUniqueness(t *testing.T) {
	tests := []struct {
		name             string
		role             string
		hasLeadership    bool
		otherChairperson bool
		wantStatus       int
	}{
		{name: "one leadership role allowed", role: "TREASURER"},
		{name: "second leadership role rejected", role: "SECRETARY", hasLeadership: true, wantStatus: http.StatusBadRequest},
		{name: "second chairperson rejected", role: "CHAIRPERSON", otherChairperson: true, wantStatus: http.StatusBadRequest},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := validateRoleAssignment(test.role, test.hasLeadership, test.otherChairperson)
			if test.wantStatus == 0 && err != nil {
				t.Fatalf("unexpected validation error: %v", err)
			}
			if test.wantStatus != 0 {
				apiErr, ok := err.(*apiError)
				if !ok || apiErr.status != test.wantStatus {
					t.Fatalf("got %v, want API error status %d", err, test.wantStatus)
				}
			}
		})
	}
}

func TestChamaCreatedOutputIncludesChamaAndMembershipFields(t *testing.T) {
	raw, err := json.Marshal(chamaCreatedOutput{
		chamaOutput:  chamaOutput{ID: "chama-id", Name: "Test"},
		MembershipID: "membership-id",
		Roles:        []string{"CHAIRPERSON", "MEMBER"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{`"id":"chama-id"`, `"membership_id":"membership-id"`, `"roles":`} {
		if !strings.Contains(string(raw), field) {
			t.Errorf("Chama create response missing %s: %s", field, raw)
		}
	}
}

func TestCreateChamaRequiresRegistrationFeeAmount(t *testing.T) {
	gin.SetMode(gin.TestMode)
	handler := NewHandler(nil)
	memberID := "member-id"
	response := httptest.NewRecorder()
	context, _ := gin.CreateTestContext(response)
	context.Request = httptest.NewRequest(http.MethodPost, "/chamas",
		strings.NewReader(`{"name":"Test Chama"}`))
	context.Request.Header.Set("Content-Type", "application/json")
	context.Set("user", auth.Account{ID: "user-id", MemberID: &memberID})

	handler.CreateChama(context)

	if response.Code != http.StatusUnprocessableEntity {
		t.Fatalf("create Chama status = %d, want 422: %s", response.Code, response.Body)
	}
	if !strings.Contains(response.Body.String(), "registration_fee_amount is required") {
		t.Fatalf("create Chama response = %s, want missing fee detail", response.Body)
	}
}

func TestParseDescriptionFieldSupportsExplicitNullClear(t *testing.T) {
	description, present, err := parseDescriptionField(map[string]json.RawMessage{
		"description": json.RawMessage(`null`),
	})
	if err != nil || !present || description != nil {
		t.Fatalf("explicit null parsed as (%v, %v, %v), want (nil, true, nil)", description, present, err)
	}

	description, present, err = parseDescriptionField(map[string]json.RawMessage{
		"description": json.RawMessage(`"Retained text"`),
	})
	if err != nil || !present || description == nil || *description != "Retained text" {
		t.Fatalf("string parsed as (%v, %v, %v), want Retained text", description, present, err)
	}

	if _, present, err := parseDescriptionField(map[string]json.RawMessage{}); err != nil || present {
		t.Fatalf("omitted field returned present=%v, err=%v; want absent", present, err)
	}
}
