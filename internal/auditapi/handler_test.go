package auditapi

import (
	"encoding/json"
	"testing"
)

func TestAuditPaginationDefaultsAndBounds(t *testing.T) {
	if got, err := parseLimit("", false); err != nil || got != 200 {
		t.Fatalf("default limit = %d, %v; want 200, nil", got, err)
	}
	for _, raw := range []string{"1", "200", "500"} {
		if _, err := parseLimit(raw, true); err != nil {
			t.Errorf("parseLimit(%q) failed: %v", raw, err)
		}
	}
	for _, raw := range []string{"", "0", "501", "invalid"} {
		if _, err := parseLimit(raw, true); err == nil {
			t.Errorf("parseLimit(%q) unexpectedly succeeded", raw)
		}
	}
	if got, err := parseOffset("", false); err != nil || got != 0 {
		t.Fatalf("default offset = %d, %v; want 0, nil", got, err)
	}
	if got, err := parseOffset("12", true); err != nil || got != 12 {
		t.Fatalf("offset = %d, %v; want 12, nil", got, err)
	}
	if _, err := parseOffset("-1", true); err == nil {
		t.Fatal("negative offset unexpectedly succeeded")
	}
	if _, err := parseOffset("", true); err == nil {
		t.Fatal("empty explicit offset unexpectedly succeeded")
	}
}

func TestAuditLeadershipRolesAreExplicit(t *testing.T) {
	for _, role := range []string{"CHAIRPERSON", "TREASURER", "SECRETARY"} {
		if !isLeadership([]string{role}) {
			t.Errorf("%s should have leadership access", role)
		}
	}
	for _, roles := range [][]string{nil, {}, {"MEMBER"}, {"PLATFORM_ADMIN"}} {
		if isLeadership(roles) {
			t.Errorf("roles %v unexpectedly have leadership access", roles)
		}
	}
}

func TestAuditEventMarshalsPayloadAndNullableFieldsWithContractNames(t *testing.T) {
	payload := json.RawMessage(`{"amount":"10.00"}`)
	raw, err := json.Marshal(event{
		ID: "event-id", Action: "contribution.confirm", Resource: "contribution",
		Payload: payload,
	})
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if string(decoded["payload"]) != `{"amount":"10.00"}` {
		t.Fatalf("payload = %s, want the stored JSON object", decoded["payload"])
	}
	if _, ok := decoded["metadata"]; ok {
		t.Fatal("audit response must expose payload, not metadata")
	}
	for _, field := range []string{
		"id", "chama_id", "actor_user_id", "action", "resource_type", "resource_id",
		"request_id", "payload", "success", "ip_address", "user_agent", "created_at",
	} {
		if _, ok := decoded[field]; !ok {
			t.Errorf("missing AuditEventOut field %q", field)
		}
	}
	if string(decoded["chama_id"]) != "null" || string(decoded["actor_user_id"]) != "null" {
		t.Fatalf("omitted nullable IDs should marshal as null: %s", raw)
	}
}
