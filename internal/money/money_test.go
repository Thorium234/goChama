package money

import "testing"

func TestParseRoundsHalfUpWithoutFloat(t *testing.T) {
	tests := map[string]string{
		"100": "100.00", "100.005": "100.01", "0.0049": "0.00",
		"-1.005": "-1.01", "+12.5": "12.50", ".5": "0.50",
		"9999999999999999.99": "9999999999999999.99",
	}
	for input, expected := range tests {
		amount, err := Parse(input)
		if err != nil {
			t.Fatalf("Parse(%q): %v", input, err)
		}
		if got := amount.String(); got != expected {
			t.Errorf("Parse(%q) = %s, want %s", input, got, expected)
		}
	}
}

func TestParseRejectsInvalidAndOutOfRangeAmounts(t *testing.T) {
	for _, input := range []string{"", ".", "1.2.3", "1.x", "999999999999999999999.00", "10000000000000000.00"} {
		if _, err := Parse(input); err == nil {
			t.Errorf("Parse(%q) unexpectedly succeeded", input)
		}
	}
}

func TestParseInputRejectsSubcentAmounts(t *testing.T) {
	if _, err := ParseInput("10.001"); err == nil {
		t.Fatal("API money input with fractional cents was accepted")
	}
	if amount, err := ParseInput("10.01"); err != nil || amount.String() != "10.01" {
		t.Fatalf("valid two-decimal amount rejected: %s %v", amount, err)
	}
}
