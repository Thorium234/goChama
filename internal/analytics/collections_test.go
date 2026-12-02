package analytics

import (
	"encoding/json"
	"math/big"
	"testing"
	"time"
)

func TestMinorUnitArithmeticIsExactForLargeAndNegativeValues(t *testing.T) {
	first, err := parseMinorUnits("9999999999999999.99")
	if err != nil {
		t.Fatal(err)
	}
	second, err := parseMinorUnits("-0.01")
	if err != nil {
		t.Fatal(err)
	}
	total := new(big.Int).Add(first, second)
	if got, want := formatMinorUnits(total), "9999999999999999.98"; got != want {
		t.Fatalf("exact sum = %s, want %s", got, want)
	}
	if got, want := formatMinorUnits(second), "-0.01"; got != want {
		t.Fatalf("negative amount = %s, want %s", got, want)
	}
	for _, invalid := range []string{"", "1.001", "1e3", "--1.00", "1."} {
		if _, err := parseMinorUnits(invalid); err == nil {
			t.Errorf("parseMinorUnits(%q) unexpectedly succeeded", invalid)
		}
	}
}

func TestCollectionMonthsIncludeEmptyBucketsAndNumericJSON(t *testing.T) {
	current := time.Date(2026, time.December, 1, 0, 0, 0, 0, time.UTC)
	contributions, err := parseMinorUnits("9999999999999999.99")
	if err != nil {
		t.Fatal(err)
	}
	fees, err := parseMinorUnits("-0.01")
	if err != nil {
		t.Fatal(err)
	}
	totals := map[string]*categoryAmounts{
		"2026-12": {contributions: contributions, fees: fees},
	}
	months := buildMonths(current, totals)
	if len(months) != 12 {
		t.Fatalf("got %d months, want 12", len(months))
	}
	if months[0].Month != "2026-01" || months[11].Month != "2026-12" {
		t.Fatalf("month range = %s..%s, want 2026-01..2026-12", months[0].Month, months[11].Month)
	}
	if got := months[11].TotalCollected; got != number("9999999999999999.98") {
		t.Fatalf("total = %s, want exact sum", got)
	}
	if got := months[0].TotalCollected; got != number("0.00") {
		t.Fatalf("empty month total = %s, want 0.00", got)
	}
	encoded, err := json.Marshal(response{Currency: "KES", Scope: "group", Months: months})
	if err != nil {
		t.Fatal(err)
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(encoded, &decoded); err != nil {
		t.Fatal(err)
	}
	var decodedMonths []map[string]json.RawMessage
	if err := json.Unmarshal(decoded["months"], &decodedMonths); err != nil {
		t.Fatal(err)
	}
	if string(decodedMonths[11]["total_collected"]) != "9999999999999999.98" {
		t.Fatalf("JSON amount was rounded or quoted: %s", decodedMonths[11]["total_collected"])
	}
	if string(decodedMonths[0]["total_collected"]) != "0.00" {
		t.Fatalf("zero amount JSON = %s, want numeric 0.00", decodedMonths[0]["total_collected"])
	}
}

func TestAnalyticsScopeUsesOnlyChamaLeadership(t *testing.T) {
	for _, role := range []string{"CHAIRPERSON", "TREASURER", "SECRETARY"} {
		if !isLeadership([]string{role}) {
			t.Errorf("%s should receive group scope", role)
		}
	}
	for _, roles := range [][]string{nil, {}, {"MEMBER"}, {"PLATFORM_ADMIN"}} {
		if isLeadership(roles) {
			t.Errorf("roles %v should not receive group scope", roles)
		}
	}
}
