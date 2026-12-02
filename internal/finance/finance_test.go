package finance

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Thorium234/goChama/internal/money"
)

func TestShareUnitsRoundsHalfUpToFourDecimalPlaces(t *testing.T) {
	tests := []struct {
		name   string
		amount string
		price  string
		want   string
	}{
		{name: "one full unit", amount: "100.00", price: "100.00", want: "1.0000"},
		{name: "fractional unit", amount: "50.00", price: "100.00", want: "0.5000"},
		{name: "half of the smallest unit rounds up", amount: "0.01", price: "200.00", want: "0.0001"},
		{name: "ordinary rounding down", amount: "0.01", price: "300.00", want: "0.0000"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			amount, err := money.Parse(tt.amount)
			if err != nil {
				t.Fatal(err)
			}
			price, err := money.Parse(tt.price)
			if err != nil {
				t.Fatal(err)
			}
			got, err := shareUnits(amount, price)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("shareUnits(%s, %s) = %s, want %s", tt.amount, tt.price, got, tt.want)
			}
		})
	}
}

func TestShareUnitsRejectsNonPositiveAmounts(t *testing.T) {
	zero := money.Amount(0)
	positive, err := money.Parse("1.00")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := shareUnits(zero, positive); err == nil {
		t.Fatal("expected zero contribution amount to be rejected")
	}
	if _, err := shareUnits(positive, zero); err == nil {
		t.Fatal("expected zero share-unit price to be rejected")
	}
}

func TestLedgerCursorRoundTripAndValidation(t *testing.T) {
	id := "b80c452a-9243-4f69-8cac-f95232130599"
	createdAt := time.Date(2026, 9, 16, 9, 37, 34, 123456000, time.FixedZone("EAT", 3*60*60))
	encoded := encodeCursor(createdAt, id)
	decoded, err := decodeCursor(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.ID != id || !decoded.CreatedAt.Equal(createdAt) {
		t.Fatalf("round-trip cursor = (%s, %s), want (%s, %s)",
			decoded.CreatedAt, decoded.ID, createdAt, id)
	}

	for _, raw := range []string{
		"not-base64",
		base64.URLEncoding.EncodeToString([]byte(`{"t":"not-a-time","i":"` + id + `"}`)),
		base64.URLEncoding.EncodeToString([]byte(`{"t":"2026-09-16T09:37:34Z","i":"invalid"}`)),
	} {
		if _, err := decodeCursor(raw); err == nil {
			t.Errorf("decodeCursor(%q) unexpectedly succeeded", raw)
		}
	}
}

func TestMatchExistingPostingIsOrderIndependentAndDetectsConflict(t *testing.T) {
	amount, err := money.Parse("25.00")
	if err != nil {
		t.Fatal(err)
	}
	existing := existingPosting{
		chamaID: "chama",
		lines: []storedLine{
			{accountID: "cash", debit: amount},
			{accountID: "revenue", credit: amount},
		},
	}
	if err := matchExistingPosting(existing, "chama", nil, nil, []postingLine{
		{AccountID: "revenue", Credit: amount},
		{AccountID: "cash", Debit: amount},
	}); err != nil {
		t.Fatalf("same posting with reordered lines did not match: %v", err)
	}

	otherAmount, err := money.Parse("24.99")
	if err != nil {
		t.Fatal(err)
	}
	err = matchExistingPosting(existing, "chama", nil, nil, []postingLine{
		{AccountID: "cash", Debit: otherAmount},
		{AccountID: "revenue", Credit: otherAmount},
	})
	var apiErr *apiError
	if !errors.As(err, &apiErr) || apiErr.status != http.StatusConflict {
		t.Fatalf("different posting error = %v, want HTTP 409 apiError", err)
	}
}

func TestUniqueViolationDetection(t *testing.T) {
	if !isUniqueViolation(&pgconn.PgError{Code: "23505"}) {
		t.Fatal("expected PostgreSQL unique violation to be recognized")
	}
	if isUniqueViolation(&pgconn.PgError{Code: "23503"}) {
		t.Fatal("foreign-key violation must not be treated as a unique violation")
	}
	if isUniqueViolation(errors.New("unique violation")) {
		t.Fatal("arbitrary errors must not be treated as a unique violation")
	}
}

func TestFlatInterestUsesHalfUpCentRounding(t *testing.T) {
	tests := []struct {
		principal string
		want      string
	}{
		{principal: "0.10", want: "0.01"},
		{principal: "0.30", want: "0.02"},
		{principal: "100.00", want: "5.00"},
		{principal: "100.10", want: "5.01"},
	}
	for _, tt := range tests {
		t.Run(tt.principal, func(t *testing.T) {
			principal, err := money.Parse(tt.principal)
			if err != nil {
				t.Fatal(err)
			}
			got, err := flatInterest(principal)
			if err != nil {
				t.Fatal(err)
			}
			if got.String() != tt.want {
				t.Fatalf("flatInterest(%s) = %s, want %s", tt.principal, got, tt.want)
			}
		})
	}
}

func TestLoanRepaymentAllocationIsInterestFirst(t *testing.T) {
	principal, err := money.Parse("100.00")
	if err != nil {
		t.Fatal(err)
	}
	interest, err := flatInterest(principal)
	if err != nil {
		t.Fatal(err)
	}
	amount, err := money.Parse("7.50")
	if err != nil {
		t.Fatal(err)
	}
	interestPortion := amount
	if interestPortion > interest {
		interestPortion = interest
	}
	principalPortion, err := amount.Add(-interestPortion)
	if err != nil {
		t.Fatal(err)
	}
	if interestPortion.String() != "5.00" || principalPortion.String() != "2.50" {
		t.Fatalf("repayment allocation = interest %s, principal %s; want 5.00, 2.50",
			interestPortion, principalPortion)
	}
}

func TestLoanStatusTracksOutstandingAndReversedRepayments(t *testing.T) {
	principal, _ := money.Parse("100.00")
	interest, _ := money.Parse("5.00")
	if got := loanStatusFromOutstanding(principal, interest, principal, interest); got != "DISBURSED" {
		t.Fatalf("fully outstanding loan status = %s, want DISBURSED", got)
	}
	remainingPrincipal, _ := money.Parse("50.00")
	if got := loanStatusFromOutstanding(principal, interest, remainingPrincipal, 0); got != "PARTIALLY_REPAID" {
		t.Fatalf("partially outstanding loan status = %s, want PARTIALLY_REPAID", got)
	}
	if got := loanStatusFromOutstanding(principal, interest, 0, 0); got != "REPAID" {
		t.Fatalf("settled loan status = %s, want REPAID", got)
	}

	record := loanRecord{
		Principal: "100.00", PaidPrincipal: "0.00", PaidInterest: "0.00", Status: "REPAID",
	}
	if got := loanStatusFromPaidAmounts(record); got != "DISBURSED" {
		t.Fatalf("status after reversing all repayments = %s, want DISBURSED", got)
	}
}

func TestMaturityDateClampsToLastDayOfTargetMonth(t *testing.T) {
	start := time.Date(2024, time.January, 31, 12, 30, 0, 0, time.UTC)
	want := time.Date(2024, time.February, 29, 12, 30, 0, 0, time.UTC)
	if got := addCalendarMonths(start, 1); !got.Equal(want) {
		t.Fatalf("addCalendarMonths() = %s, want %s", got, want)
	}
}

func TestCashAccountLockUsesRowLock(t *testing.T) {
	query := &recordingQueryer{row: testRow{values: []any{"cash-account"}}}
	id, err := lockCashAccount(context.Background(), query, "chama")
	if err != nil {
		t.Fatal(err)
	}
	if id != "cash-account" {
		t.Fatalf("cash account ID = %q, want cash-account", id)
	}
	if len(query.queries) != 1 || !strings.Contains(query.queries[0], "FOR UPDATE") {
		t.Fatalf("cash account query = %v, want a single FOR UPDATE query", query.queries)
	}
}

type recordingQueryer struct {
	queries []string
	row     pgx.Row
}

func (q *recordingQueryer) QueryRow(_ context.Context, sql string, _ ...any) pgx.Row {
	q.queries = append(q.queries, sql)
	return q.row
}

func (*recordingQueryer) Query(context.Context, string, ...any) (pgx.Rows, error) {
	return nil, errors.New("unexpected query")
}

type testRow struct {
	values []any
	err    error
}

func (r testRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	if len(dest) != len(r.values) {
		return errors.New("unexpected scan destination count")
	}
	for i := range dest {
		switch target := dest[i].(type) {
		case *string:
			value, ok := r.values[i].(string)
			if !ok {
				return errors.New("unexpected scan value type")
			}
			*target = value
		default:
			return errors.New("unsupported scan destination")
		}
	}
	return nil
}
