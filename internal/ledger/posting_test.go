package ledger

import (
	"testing"

	"github.com/Thorium234/goChama/internal/money"
)

func validPosting() Posting {
	return Posting{
		ChamaID: "chama-a", SourceType: "CONTRIBUTION_CONFIRMATION", SourceID: "contribution-a",
		Description: "Contribution confirmation",
		Lines: []Line{
			{AccountID: "cash", Debit: money.Amount(15000)},
			{AccountID: "share-capital", Credit: money.Amount(15000)},
		},
	}
}

func TestPostingRequiresBalancedDoubleEntry(t *testing.T) {
	if err := Validate(validPosting()); err != nil {
		t.Fatalf("valid balanced transaction rejected: %v", err)
	}
	bad := validPosting()
	bad.Lines[1].Credit = money.Amount(14999)
	if err := Validate(bad); err == nil {
		t.Fatal("unbalanced transaction accepted")
	}
}

func TestPostingRejectsNegativeAndAmbiguousLines(t *testing.T) {
	tests := []Posting{validPosting(), validPosting()}
	tests[0].Lines[0].Debit = -money.Amount(15000)
	tests[1].Lines[0].Credit = money.Amount(1)
	for i, posting := range tests {
		if err := Validate(posting); err == nil {
			t.Errorf("invalid posting %d accepted", i)
		}
	}
}

func TestIdempotentRetryRequiresMatchingPayload(t *testing.T) {
	original := validPosting()
	retry := validPosting()
	matches, err := MatchesRetry(original, retry)
	if err != nil || !matches {
		t.Fatalf("identical retry mismatch: %v", err)
	}
	retry.Description = "different payload"
	matches, err = MatchesRetry(original, retry)
	if err != nil || matches {
		t.Fatalf("conflicting retry was accepted: %v", err)
	}
}
