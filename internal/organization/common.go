package organization

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	auditlog "github.com/Thorium234/goChama/internal/audit"
	"github.com/Thorium234/goChama/internal/auth"
	"github.com/Thorium234/goChama/internal/money"
)

type rowQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

type apiError struct {
	status int
	detail string
}

func (e *apiError) Error() string { return e.detail }

type chamaAccess struct {
	Status       string
	MembershipID string
	Roles        []string
	FeeAmount    string
}

func authorizedChama(ctx context.Context, q rowQueryer, actor auth.Account, chamaID string, write bool) (chamaAccess, error) {
	var access chamaAccess
	query := `SELECT status::text, registration_fee_amount::text FROM chamas WHERE id = $1`
	if write {
		query += ` FOR UPDATE`
	}
	err := q.QueryRow(ctx, query, chamaID).Scan(&access.Status, &access.FeeAmount)
	if errors.Is(err, pgx.ErrNoRows) {
		return access, &apiError{status: http.StatusNotFound, detail: "Chama not found"}
	}
	if err != nil {
		return access, err
	}
	if actor.MemberID == nil {
		return access, &apiError{status: http.StatusForbidden, detail: "You are not an active member of this Chama"}
	}
	err = q.QueryRow(ctx, `SELECT m.id::text,
		COALESCE(array_agg(r.name ORDER BY r.name) FILTER (WHERE r.name IS NOT NULL), ARRAY[]::text[])
		FROM memberships m
		LEFT JOIN membership_roles mr ON mr.membership_id = m.id
		LEFT JOIN roles r ON r.id = mr.role_id
		WHERE m.chama_id = $1 AND m.member_id = $2 AND m.status = 'ACTIVE'
		GROUP BY m.id`, chamaID, *actor.MemberID).Scan(&access.MembershipID, &access.Roles)
	if errors.Is(err, pgx.ErrNoRows) {
		return access, &apiError{status: http.StatusForbidden, detail: "You are not an active member of this Chama"}
	}
	if err != nil {
		return access, err
	}
	if write && access.Status != "ACTIVE" {
		return access, &apiError{status: http.StatusBadRequest, detail: "This Chama is read-only until a platform administrator activates it"}
	}
	return access, nil
}

func requireRole(access chamaAccess, allowed ...string) error {
	for _, role := range allowed {
		if slices.Contains(access.Roles, role) {
			return nil
		}
	}
	detail := "This action requires one of the roles: "
	for i, role := range allowed {
		if i > 0 {
			detail += ", "
		}
		detail += role
	}
	return &apiError{status: http.StatusForbidden, detail: detail}
}

func targetMembership(ctx context.Context, q rowQueryer, chamaID, membershipID string) error {
	var exists bool
	err := q.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM memberships WHERE id = $1 AND chama_id = $2)`,
		membershipID, chamaID).Scan(&exists)
	if err != nil {
		return err
	}
	if !exists {
		return &apiError{status: http.StatusNotFound, detail: "Membership not found in this Chama"}
	}
	return nil
}

func respondError(c *gin.Context, err error) {
	var apiErr *apiError
	if errors.As(err, &apiErr) {
		c.JSON(apiErr.status, gin.H{"detail": apiErr.detail})
		return
	}
	c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not complete request"})
}

func pathUUID(c *gin.Context, name string) (string, bool) {
	value := c.Param(name)
	if _, err := uuid.Parse(value); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid " + name})
		return "", false
	}
	return value, true
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func currentAccount(c *gin.Context) (auth.Account, bool) {
	account, ok := auth.UserFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"detail": "Not authenticated"})
	}
	return account, ok
}

func validateMember(member memberDetails, requireEmail bool) error {
	if n := utf8.RuneCountInString(member.FirstName); n < 1 || n > 100 {
		return errors.New("first_name must contain 1 to 100 characters")
	}
	if n := utf8.RuneCountInString(member.LastName); n < 1 || n > 100 {
		return errors.New("last_name must contain 1 to 100 characters")
	}
	if n := utf8.RuneCountInString(member.PhoneNumber); n < 3 || n > 20 {
		return errors.New("phone_number must contain 3 to 20 characters")
	}
	if n := utf8.RuneCountInString(member.GovernmentID); n < 1 || n > 50 {
		return errors.New("government_id must contain 1 to 50 characters")
	}
	if requireEmail && member.Email == nil {
		return errors.New("email is required when creating a membership")
	}
	if member.Email != nil {
		if _, err := auth.NormalizeEmail(*member.Email); err != nil {
			return errors.New("member.email must be a valid email address")
		}
	}
	return nil
}

type memberDetails struct {
	FirstName    string  `json:"first_name"`
	LastName     string  `json:"last_name"`
	PhoneNumber  string  `json:"phone_number"`
	GovernmentID string  `json:"government_id"`
	Email        *string `json:"email"`
}

func normalizePhone(raw string) string {
	digits := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, raw)
	if strings.HasPrefix(digits, "0") {
		return "254" + digits[1:]
	}
	if strings.HasPrefix(digits, "7") || strings.HasPrefix(digits, "1") {
		return "254" + digits
	}
	return digits
}

func parseMoneyJSON(raw json.RawMessage, defaultValue string) (money.Amount, error) {
	if len(raw) == 0 {
		return money.ParseInput(defaultValue)
	}
	if string(raw) == "null" {
		return 0, errors.New("amount cannot be null")
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.UseNumber()
	var input any
	if err := decoder.Decode(&input); err != nil {
		return 0, err
	}
	var value string
	switch decimal := input.(type) {
	case string:
		value = decimal
	case json.Number:
		value = decimal.String()
	default:
		return 0, errors.New("amount must be a decimal number or string")
	}
	return money.ParseInput(value)
}

func recordAudit(ctx context.Context, q auditlog.Execer, c *gin.Context, actorID, chamaID *string,
	action, resource string, resourceID *string, payload any, success bool,
) error {
	requestID := c.GetString("request_id")
	if requestID == "" {
		requestID = "unknown"
	}
	return auditlog.Record(ctx, q, auditlog.Event{
		ActorID: actorID, ChamaID: chamaID, Action: action, Resource: resource,
		ResourceID: resourceID, RequestID: requestID, Payload: payload, Success: success,
		IPAddress: c.ClientIP(), UserAgent: c.Request.UserAgent(),
	})
}
