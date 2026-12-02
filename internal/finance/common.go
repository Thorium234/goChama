package finance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Thorium234/goChama/internal/audit"
	"github.com/Thorium234/goChama/internal/auth"
	"github.com/Thorium234/goChama/internal/money"
)

type pool interface {
	Begin(context.Context) (pgx.Tx, error)
	QueryRow(context.Context, string, ...any) pgx.Row
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

type queryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

type access struct {
	Status       string
	MembershipID string
	Roles        []string
	FeeAmount    string
}

type apiError struct {
	status int
	detail string
}

func (e *apiError) Error() string { return e.detail }

type Handler struct {
	pool           pool
	shareUnitPrice money.Amount
}

func NewHandler(db pool, shareUnitPrice money.Amount) *Handler {
	return &Handler{pool: db, shareUnitPrice: shareUnitPrice}
}

func authorizedChama(ctx context.Context, q queryer, actor auth.Account, chamaID string, write bool) (access, error) {
	var result access
	query := `SELECT status::text, registration_fee_amount::text FROM chamas WHERE id = $1`
	err := q.QueryRow(ctx, query, chamaID).Scan(&result.Status, &result.FeeAmount)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, &apiError{status: http.StatusNotFound, detail: "Chama not found"}
	}
	if err != nil {
		return result, err
	}
	if actor.MemberID == nil {
		return result, &apiError{status: http.StatusForbidden, detail: "You are not an active member of this Chama"}
	}
	err = q.QueryRow(ctx, `SELECT m.id::text,
		COALESCE(array_agg(r.name ORDER BY r.name) FILTER (WHERE r.name IS NOT NULL), ARRAY[]::text[])
		FROM memberships m
		LEFT JOIN membership_roles mr ON mr.membership_id = m.id
		LEFT JOIN roles r ON r.id = mr.role_id
		WHERE m.chama_id = $1 AND m.member_id = $2 AND m.status = 'ACTIVE'
		GROUP BY m.id`, chamaID, *actor.MemberID).Scan(&result.MembershipID, &result.Roles)
	if errors.Is(err, pgx.ErrNoRows) {
		return result, &apiError{status: http.StatusForbidden, detail: "You are not an active member of this Chama"}
	}
	if err != nil {
		return result, err
	}
	if write && result.Status != "ACTIVE" {
		return result, &apiError{status: http.StatusBadRequest, detail: "This Chama is read-only until a platform administrator activates it"}
	}
	return result, nil
}

func requireRole(access access, allowed ...string) error {
	for _, role := range allowed {
		for _, actual := range access.Roles {
			if actual == role {
				return nil
			}
		}
	}
	return &apiError{status: http.StatusForbidden, detail: "This action requires one of the roles: " + strings.Join(allowed, ", ")}
}

func targetMembership(ctx context.Context, q queryer, chamaID, membershipID string) error {
	var exists bool
	if err := q.QueryRow(ctx, `SELECT EXISTS(
		SELECT 1 FROM memberships WHERE id = $1 AND chama_id = $2)`,
		membershipID, chamaID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return &apiError{status: http.StatusNotFound, detail: "Membership not found in this Chama"}
	}
	return nil
}

func authorizeOwnOrLeadership(caller access, targetID, resource string) error {
	if caller.MembershipID == targetID || hasAnyRole(caller.Roles, "CHAIRPERSON", "TREASURER", "SECRETARY") {
		return nil
	}
	return &apiError{status: http.StatusForbidden, detail: "You may only view your own " + resource}
}

func respondError(c *gin.Context, err error) {
	var apiErr *apiError
	if errors.As(err, &apiErr) {
		c.JSON(apiErr.status, gin.H{"detail": apiErr.detail})
		return
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		c.JSON(http.StatusConflict, gin.H{"detail": "A conflicting record already exists"})
		return
	}
	c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not complete request"})
}

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func bindOptionalJSON(c *gin.Context, target any) error {
	raw, err := io.ReadAll(c.Request.Body)
	if err != nil {
		return err
	}
	if strings.TrimSpace(string(raw)) == "" {
		return nil
	}
	return json.Unmarshal(raw, target)
}

func currentAccount(c *gin.Context) (auth.Account, bool) {
	account, ok := auth.UserFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"detail": "Not authenticated"})
	}
	return account, ok
}

func pathUUID(c *gin.Context, name string) (string, bool) {
	value := c.Param(name)
	if _, err := uuid.Parse(value); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid " + name})
		return "", false
	}
	return value, true
}

func dbContext(c *gin.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(c.Request.Context(), 5*time.Second)
}

func recordAudit(ctx context.Context, q audit.Execer, c *gin.Context, actorID, chamaID *string,
	action, resource string, resourceID *string, payload any,
) error {
	requestID := c.GetString("request_id")
	if requestID == "" {
		requestID = "unknown"
	}
	return audit.Record(ctx, q, audit.Event{
		ActorID: actorID, ChamaID: chamaID, Action: action, Resource: resource,
		ResourceID: resourceID, RequestID: requestID, Payload: payload, Success: true,
		IPAddress: c.ClientIP(), UserAgent: c.Request.UserAgent(),
	})
}

func parseMoneyJSON(raw json.RawMessage) (money.Amount, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return 0, errors.New("amount is required")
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

func optionalPositiveInt(raw string, max int) (*int, error) {
	if raw == "" {
		return nil, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 || value > max {
		return nil, fmt.Errorf("value must be between 1 and %d", max)
	}
	return &value, nil
}

func parseOffset(raw string) (int, error) {
	if raw == "" {
		return 0, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 0 {
		return 0, errors.New("offset must be greater than or equal to 0")
	}
	return value, nil
}

func hasAnyRole(roles []string, allowed ...string) bool {
	for _, role := range roles {
		for _, candidate := range allowed {
			if role == candidate {
				return true
			}
		}
	}
	return false
}

func parseDBMoney(raw string) (money.Amount, error) {
	amount, err := money.Parse(raw)
	if err != nil {
		return 0, err
	}
	return amount, nil
}

func amountText(amount money.Amount) string { return amount.String() }
