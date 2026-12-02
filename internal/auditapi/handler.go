package auditapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Thorium234/goChama/internal/auth"
)

type queryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

type Handler struct {
	db queryer
}

func NewHandler(db queryer) *Handler {
	return &Handler{db: db}
}

type event struct {
	ID          string          `json:"id"`
	ChamaID     *string         `json:"chama_id"`
	ActorUserID *string         `json:"actor_user_id"`
	Action      string          `json:"action"`
	Resource    string          `json:"resource_type"`
	ResourceID  *string         `json:"resource_id"`
	RequestID   *string         `json:"request_id"`
	Payload     json.RawMessage `json:"payload"`
	Success     bool            `json:"success"`
	IPAddress   *string         `json:"ip_address"`
	UserAgent   *string         `json:"user_agent"`
	CreatedAt   time.Time       `json:"created_at"`
}

func (h *Handler) ListForChama(c *gin.Context) {
	actor, ok := auth.UserFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"detail": "Not authenticated"})
		return
	}
	chamaID := c.Param("chama_id")
	if !validUUID(chamaID) {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid chama_id"})
		return
	}
	limitRaw, hasLimit := c.GetQuery("limit")
	limit, err := parseLimit(limitRaw, hasLimit)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "limit must be between 1 and 500"})
		return
	}
	offsetRaw, hasOffset := c.GetQuery("offset")
	offset, err := parseOffset(offsetRaw, hasOffset)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "offset must be greater than or equal to 0"})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	if err := authorizeLeadership(ctx, h.db, actor, chamaID); err != nil {
		var apiErr *apiError
		if errors.As(err, &apiErr) {
			c.JSON(apiErr.status, gin.H{"detail": apiErr.detail})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not complete request"})
		}
		return
	}

	rows, err := h.db.Query(ctx, `SELECT id::text, chama_id::text, actor_user_id::text,
		action, resource_type, resource_id::text, request_id, payload::text,
		success, ip_address, user_agent, created_at
		FROM audit_events
		WHERE chama_id = $1
		ORDER BY created_at DESC, id DESC
		LIMIT $2 OFFSET $3`, chamaID, limit, offset)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not complete request"})
		return
	}
	defer rows.Close()
	results := make([]event, 0)
	for rows.Next() {
		var item event
		var chamaID, actorID, resourceID, requestID, payload, ipAddress, userAgent pgtype.Text
		if err := rows.Scan(
			&item.ID, &chamaID, &actorID, &item.Action, &item.Resource, &resourceID,
			&requestID, &payload, &item.Success, &ipAddress, &userAgent, &item.CreatedAt,
		); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not complete request"})
			return
		}
		item.ChamaID = nullableText(chamaID)
		item.ActorUserID = nullableText(actorID)
		item.ResourceID = nullableText(resourceID)
		item.RequestID = nullableText(requestID)
		item.IPAddress = nullableText(ipAddress)
		item.UserAgent = nullableText(userAgent)
		if payload.Valid {
			item.Payload = json.RawMessage(payload.String)
		}
		results = append(results, item)
	}
	if err := rows.Err(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not complete request"})
		return
	}
	c.JSON(http.StatusOK, results)
}

func authorizeLeadership(ctx context.Context, db queryer, actor auth.Account, chamaID string) error {
	var exists bool
	if err := db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM chamas WHERE id = $1)`, chamaID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return &apiError{status: http.StatusNotFound, detail: "Chama not found"}
	}
	if actor.MemberID == nil {
		return &apiError{status: http.StatusForbidden, detail: "You are not an active member of this Chama"}
	}
	var roles []string
	err := db.QueryRow(ctx, `SELECT COALESCE(array_agg(r.name ORDER BY r.name)
		FILTER (WHERE r.name IS NOT NULL), ARRAY[]::text[])
		FROM memberships m
		LEFT JOIN membership_roles mr ON mr.membership_id = m.id
		LEFT JOIN roles r ON r.id = mr.role_id
		WHERE m.chama_id = $1 AND m.member_id = $2 AND m.status = 'ACTIVE'
		GROUP BY m.id`, chamaID, *actor.MemberID).Scan(&roles)
	if errors.Is(err, pgx.ErrNoRows) {
		return &apiError{status: http.StatusForbidden, detail: "You are not an active member of this Chama"}
	}
	if err != nil {
		return err
	}
	if !isLeadership(roles) {
		return &apiError{status: http.StatusForbidden, detail: "This action requires one of the roles: CHAIRPERSON, TREASURER, SECRETARY"}
	}
	return nil
}

func isLeadership(roles []string) bool {
	for _, role := range roles {
		switch role {
		case "CHAIRPERSON", "TREASURER", "SECRETARY":
			return true
		}
	}
	return false
}

func parseLimit(raw string, provided bool) (int, error) {
	if !provided {
		return 200, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 || value > 500 {
		return 0, errors.New("invalid limit")
	}
	return value, nil
}

func parseOffset(raw string, provided bool) (int, error) {
	if !provided {
		return 0, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 0 {
		return 0, errors.New("invalid offset")
	}
	return value, nil
}

func nullableText(value pgtype.Text) *string {
	if !value.Valid {
		return nil
	}
	text := value.String
	return &text
}

func validUUID(value string) bool {
	_, err := uuid.Parse(value)
	return err == nil
}

type apiError struct {
	status int
	detail string
}

func (e *apiError) Error() string { return e.detail }
