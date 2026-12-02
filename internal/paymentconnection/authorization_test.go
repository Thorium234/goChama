package paymentconnection

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/Thorium234/goChama/internal/auth"
)

type authorizationQueryer struct {
	rows []pgx.Row
	next int
}

func (q *authorizationQueryer) QueryRow(context.Context, string, ...any) pgx.Row {
	row := q.rows[q.next]
	q.next++
	return row
}

type authorizationRow struct {
	value any
	err   error
}

func (r authorizationRow) Scan(dest ...any) error {
	if r.err != nil {
		return r.err
	}
	switch target := dest[0].(type) {
	case *string:
		*target = r.value.(string)
	case *[]string:
		*target = r.value.([]string)
	default:
		return errors.New("unexpected scan target")
	}
	return nil
}

func TestActiveMemberCanUseMemberScopedValidationAuthorization(t *testing.T) {
	queryer := &authorizationQueryer{rows: []pgx.Row{
		authorizationRow{value: "ACTIVE"},
		authorizationRow{value: []string{"MEMBER"}},
	}}
	memberID := "member-id"
	roles, err := authorizeChama(context.Background(), queryer, auth.Account{
		ID: "user-id", MemberID: &memberID,
	}, "chama-id", false, false)
	if err != nil {
		t.Fatal(err)
	}
	if !hasRole(roles, "MEMBER") {
		t.Fatalf("member role missing from authorized result: %v", roles)
	}
}

func TestConnectionLifecycleRequiresChairpersonRole(t *testing.T) {
	queryer := &authorizationQueryer{rows: []pgx.Row{
		authorizationRow{value: "ACTIVE"},
		authorizationRow{value: []string{"MEMBER"}},
	}}
	memberID := "member-id"
	_, err := authorizeChama(context.Background(), queryer, auth.Account{
		ID: "user-id", MemberID: &memberID,
	}, "chama-id", true, true)
	var apiErr *apiError
	if !errors.As(err, &apiErr) || apiErr.status != http.StatusForbidden {
		t.Fatalf("non-chairperson lifecycle authorization = %v, want 403", err)
	}
}

func TestPlatformGrantWithoutChamaMembershipDoesNotAuthorize(t *testing.T) {
	queryer := &authorizationQueryer{rows: []pgx.Row{
		authorizationRow{value: "ACTIVE"},
	}}
	_, err := authorizeChama(context.Background(), queryer, auth.Account{ID: "global-admin"}, "chama-id", false, false)
	var apiErr *apiError
	if !errors.As(err, &apiErr) || apiErr.status != http.StatusForbidden {
		t.Fatalf("platform-only access = %v, want 403", err)
	}
}

func TestMissingActiveMembershipIsForbidden(t *testing.T) {
	queryer := &authorizationQueryer{rows: []pgx.Row{
		authorizationRow{value: "ACTIVE"},
		authorizationRow{err: pgx.ErrNoRows},
	}}
	memberID := "inactive-member"
	_, err := authorizeChama(context.Background(), queryer, auth.Account{
		ID: "user-id", MemberID: &memberID,
	}, "chama-id", false, false)
	var apiErr *apiError
	if !errors.As(err, &apiErr) || apiErr.status != http.StatusForbidden {
		t.Fatalf("inactive membership access = %v, want 403", err)
	}
}
