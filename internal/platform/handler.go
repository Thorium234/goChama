package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/mail"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/Thorium234/goChama/internal/audit"
	"github.com/Thorium234/goChama/internal/auth"
)

type database interface {
	Begin(context.Context) (pgx.Tx, error)
	QueryRow(context.Context, string, ...any) pgx.Row
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

type Handler struct {
	db database
}

func NewHandler(db database) *Handler {
	return &Handler{db: db}
}

type chamaOutput struct {
	ID                string    `json:"id"`
	Name              string    `json:"name"`
	Description       *string   `json:"description"`
	Status            string    `json:"status"`
	CreatedByUserID   string    `json:"created_by_user_id"`
	OwnerName         *string   `json:"owner_name"`
	OwnerEmail        string    `json:"owner_email"`
	OwnerPhone        *string   `json:"owner_phone"`
	MembershipCount   int64     `json:"membership_count"`
	ActiveMemberCount int64     `json:"active_member_count"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

type userOutput struct {
	ID                 string    `json:"id"`
	Email              string    `json:"email"`
	IsActive           bool      `json:"is_active"`
	MustChangePassword bool      `json:"must_change_password"`
	MemberID           *string   `json:"member_id"`
	MemberName         *string   `json:"member_name"`
	MemberPhone        *string   `json:"member_phone"`
	PlatformRoles      []string  `json:"platform_roles"`
	CreatedAt          time.Time `json:"created_at"`
}

type statsOutput struct {
	TotalChamas     int64 `json:"total_chamas"`
	ActiveChamas    int64 `json:"active_chamas"`
	PendingChamas   int64 `json:"pending_chamas"`
	SuspendedChamas int64 `json:"suspended_chamas"`
	DissolvedChamas int64 `json:"dissolved_chamas"`
	TotalUsers      int64 `json:"total_users"`
	TotalMembers    int64 `json:"total_members"`
	PlatformAdmins  int64 `json:"platform_admins"`
}

type statusInput struct {
	Status string  `json:"status"`
	Reason *string `json:"reason"`
}

type grantInput struct {
	Email string `json:"email"`
}

type userRecord struct {
	ID                 string
	Email              string
	IsActive           bool
	MustChangePassword bool
}

func (h *Handler) RequireAdmin() gin.HandlerFunc {
	return func(c *gin.Context) {
		account, ok := auth.UserFromContext(c)
		if !ok {
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"detail": "Not authenticated"})
			return
		}
		ctx, cancel := dbContext(c)
		defer cancel()
		var isAdmin bool
		if err := h.db.QueryRow(ctx, `SELECT EXISTS(
			SELECT 1 FROM user_platform_roles
			WHERE user_id = $1 AND role = 'PLATFORM_ADMIN')`, account.ID).Scan(&isAdmin); err != nil {
			c.AbortWithStatusJSON(http.StatusInternalServerError, gin.H{"detail": "Could not verify platform access"})
			return
		}
		if !isAdmin {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"detail": "This action requires the PLATFORM_ADMIN role"})
			return
		}
		c.Next()
	}
}

func (h *Handler) Stats(c *gin.Context) {
	ctx, cancel := dbContext(c)
	defer cancel()
	var result statsOutput
	err := h.db.QueryRow(ctx, `SELECT
		(SELECT count(*) FROM chamas),
		(SELECT count(*) FROM chamas WHERE status = 'ACTIVE'),
		(SELECT count(*) FROM chamas WHERE status = 'PENDING'),
		(SELECT count(*) FROM chamas WHERE status IN ('SUSPENDED', 'INACTIVE')),
		(SELECT count(*) FROM chamas WHERE status = 'DISSOLVED'),
		(SELECT count(*) FROM users),
		(SELECT count(*) FROM members),
		(SELECT count(*) FROM user_platform_roles WHERE role = 'PLATFORM_ADMIN')`,
	).Scan(&result.TotalChamas, &result.ActiveChamas, &result.PendingChamas,
		&result.SuspendedChamas, &result.DissolvedChamas, &result.TotalUsers,
		&result.TotalMembers, &result.PlatformAdmins)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, result)
}

func (h *Handler) ListChamas(c *gin.Context) {
	status, hasStatus := c.GetQuery("status")
	if hasStatus && !validChamaStatus(status) {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid Chama status"})
		return
	}
	search := c.Query("search")
	if utf8.RuneCountInString(search) > 255 {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "search must be at most 255 characters"})
		return
	}
	limitRaw, hasLimit := c.GetQuery("limit")
	limit, err := optionalLimit(limitRaw, hasLimit, 500)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "limit must be between 1 and 500"})
		return
	}
	offsetRaw, hasOffset := c.GetQuery("offset")
	offset, err := queryOffset(offsetRaw, hasOffset)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "offset must be greater than or equal to 0"})
		return
	}
	ctx, cancel := dbContext(c)
	defer cancel()

	query := chamaSelect + ` WHERE true`
	args := make([]any, 0, 4)
	if status != "" {
		args = append(args, status)
		query += fmt.Sprintf(" AND c.status = $%d", len(args))
	}
	if search != "" {
		args = append(args, "%"+strings.TrimSpace(search)+"%")
		query += fmt.Sprintf(" AND c.name ILIKE $%d", len(args))
	}
	query += ` ORDER BY c.created_at DESC, c.id`
	if limit != nil {
		args = append(args, *limit)
		query += fmt.Sprintf(" LIMIT $%d", len(args))
		args = append(args, offset)
		query += fmt.Sprintf(" OFFSET $%d", len(args))
	}
	results, err := readChamas(ctx, h.db, query, args...)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, results)
}

func (h *Handler) GetChama(c *gin.Context) {
	chamaID, ok := parsePathUUID(c, "chama_id")
	if !ok {
		return
	}
	ctx, cancel := dbContext(c)
	defer cancel()
	result, err := readChama(ctx, h.db, chamaID)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, result)
}

func (h *Handler) UpdateChamaStatus(c *gin.Context) {
	chamaID, ok := parsePathUUID(c, "chama_id")
	if !ok {
		return
	}
	var body statusInput
	if err := c.ShouldBindJSON(&body); err != nil || !validChamaStatus(body.Status) {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid Chama status update"})
		return
	}
	if body.Reason != nil && utf8.RuneCountInString(*body.Reason) > 500 {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "reason must contain at most 500 characters"})
		return
	}
	account, ok := currentAccount(c)
	if !ok {
		return
	}
	ctx, cancel := dbContext(c)
	defer cancel()
	tx, err := h.db.Begin(ctx)
	if err != nil {
		respondError(c, err)
		return
	}
	defer tx.Rollback(ctx)

	current, err := readChamaForUpdate(ctx, tx, chamaID)
	if err != nil {
		respondError(c, err)
		return
	}
	from, target := canonicalStatus(current.Status), canonicalStatus(body.Status)
	if from == target {
		result, err := readChama(ctx, tx, chamaID)
		if err != nil {
			respondError(c, err)
			return
		}
		if err := tx.Commit(ctx); err != nil {
			respondError(c, err)
			return
		}
		c.JSON(http.StatusOK, result)
		return
	}
	if !allowedTransition(from, target) {
		c.JSON(http.StatusBadRequest, gin.H{"detail": transitionError(from, target)})
		return
	}
	if _, err := tx.Exec(ctx, `UPDATE chamas SET status = $2, updated_at = now() WHERE id = $1`,
		chamaID, body.Status); err != nil {
		respondError(c, err)
		return
	}
	if err := writeAudit(ctx, tx, c, account.ID, &chamaID, "platform.chama_status_change",
		"chama", &chamaID, map[string]any{
			"from": current.Status, "to": body.Status, "reason": body.Reason,
		}); err != nil {
		respondError(c, err)
		return
	}
	result, err := readChama(ctx, tx, chamaID)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, result)
}

func (h *Handler) SearchUsers(c *gin.Context) {
	search, hasSearch := c.GetQuery("search")
	if !hasSearch || utf8.RuneCountInString(search) < 1 || utf8.RuneCountInString(search) > 255 {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "search must contain 1 to 255 characters"})
		return
	}
	limitRaw, hasLimit := c.GetQuery("limit")
	limit, err := boundedLimit(limitRaw, hasLimit, 50, 500)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "limit must be between 1 and 500"})
		return
	}
	offsetRaw, hasOffset := c.GetQuery("offset")
	offset, err := queryOffset(offsetRaw, hasOffset)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "offset must be greater than or equal to 0"})
		return
	}
	ctx, cancel := dbContext(c)
	defer cancel()
	pattern := "%" + strings.TrimSpace(search) + "%"
	results, err := readUsers(ctx, h.db, userSelect+` WHERE
		u.email ILIKE $1 OR m.phone_number ILIKE $1 OR m.government_id ILIKE $1
		ORDER BY u.created_at DESC, u.id
		LIMIT $2 OFFSET $3`, pattern, limit, offset)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, results)
}

func (h *Handler) ListAdmins(c *gin.Context) {
	ctx, cancel := dbContext(c)
	defer cancel()
	results, err := readUsers(ctx, h.db, userSelect+` WHERE EXISTS (
		SELECT 1 FROM user_platform_roles r
		WHERE r.user_id = u.id AND r.role = 'PLATFORM_ADMIN')
		ORDER BY u.created_at DESC, u.id`)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, results)
}

func (h *Handler) RequirePasswordChange(c *gin.Context) {
	h.updateUser(c, "password_change_required")
}

func (h *Handler) DeactivateUser(c *gin.Context) {
	h.updateUser(c, "deactivate")
}

func (h *Handler) ReactivateUser(c *gin.Context) {
	h.updateUser(c, "reactivate")
}

func (h *Handler) updateUser(c *gin.Context, action string) {
	userID, ok := parsePathUUID(c, "user_id")
	if !ok {
		return
	}
	account, ok := currentAccount(c)
	if !ok {
		return
	}
	ctx, cancel := dbContext(c)
	defer cancel()
	tx, err := h.db.Begin(ctx)
	if err != nil {
		respondError(c, err)
		return
	}
	defer tx.Rollback(ctx)
	target, err := lockUser(ctx, tx, userID)
	if err != nil {
		respondError(c, err)
		return
	}
	var actionName string
	var payload any
	switch action {
	case "password_change_required":
		if _, err := tx.Exec(ctx, `UPDATE users SET must_change_password = true, updated_at = now()
			WHERE id = $1`, userID); err != nil {
			respondError(c, err)
			return
		}
		actionName = "platform.user_password_change_required"
	case "deactivate", "reactivate":
		isActive := action == "reactivate"
		if !isActive && target.ID == account.ID {
			c.JSON(http.StatusBadRequest, gin.H{"detail": "You cannot deactivate your own account"})
			return
		}
		if target.IsActive == isActive {
			result, err := readUser(ctx, tx, userID)
			if err != nil {
				respondError(c, err)
				return
			}
			if err := tx.Commit(ctx); err != nil {
				respondError(c, err)
				return
			}
			c.JSON(http.StatusOK, result)
			return
		}
		if !isActive {
			if err := lockPlatformRoles(ctx, tx); err != nil {
				respondError(c, err)
				return
			}
			isAdmin, err := userHasAdminRole(ctx, tx, userID)
			if err != nil {
				respondError(c, err)
				return
			}
			if isAdmin {
				activeAdmins, err := countActiveAdmins(ctx, tx)
				if err != nil {
					respondError(c, err)
					return
				}
				if err := canDeactivateAdmin(activeAdmins); err != nil {
					respondError(c, err)
					return
				}
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET is_active = $2, updated_at = now() WHERE id = $1`,
			userID, isActive); err != nil {
			respondError(c, err)
			return
		}
		if !isActive {
			if _, err := tx.Exec(ctx, `UPDATE refresh_tokens SET
				revoked_at = COALESCE(revoked_at, now()), updated_at = now()
				WHERE user_id = $1`, userID); err != nil {
				respondError(c, err)
				return
			}
		}
		if isActive {
			actionName = "platform.user_reactivated"
		} else {
			actionName = "platform.user_deactivated"
		}
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not complete request"})
		return
	}
	if err := writeAudit(ctx, tx, c, account.ID, nil, actionName, "user", &userID, payload); err != nil {
		respondError(c, err)
		return
	}
	result, err := readUser(ctx, tx, userID)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, result)
}

func (h *Handler) GrantAdmin(c *gin.Context) {
	var body grantInput
	decoder := json.NewDecoder(c.Request.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&body); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid platform-admin grant request"})
		return
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid platform-admin grant request"})
		return
	}
	email, err := normalizeEmail(body.Email)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "email must be a valid email address"})
		return
	}
	account, ok := currentAccount(c)
	if !ok {
		return
	}
	ctx, cancel := dbContext(c)
	defer cancel()
	tx, err := h.db.Begin(ctx)
	if err != nil {
		respondError(c, err)
		return
	}
	defer tx.Rollback(ctx)
	targetID, err := findAndLockUserByEmail(ctx, tx, email)
	if errors.Is(err, pgx.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"detail": "No account exists with this email"})
		return
	}
	if err != nil {
		respondError(c, err)
		return
	}
	if err := lockPlatformRoles(ctx, tx); err != nil {
		respondError(c, err)
		return
	}
	hasRole, err := userHasAdminRole(ctx, tx, targetID)
	if err != nil {
		respondError(c, err)
		return
	}
	if hasRole {
		c.JSON(http.StatusConflict, gin.H{"detail": "This user already holds PLATFORM_ADMIN"})
		return
	}
	if _, err := tx.Exec(ctx, `INSERT INTO user_platform_roles
		(id, user_id, role, granted_by_user_id, granted_at)
		VALUES ($1, $2, 'PLATFORM_ADMIN', $3, now())`,
		uuid.NewString(), targetID, account.ID); err != nil {
		respondError(c, err)
		return
	}
	if err := writeAudit(ctx, tx, c, account.ID, nil, "platform.admin_granted",
		"user", &targetID, map[string]string{"role": "PLATFORM_ADMIN"}); err != nil {
		respondError(c, err)
		return
	}
	result, err := readUser(ctx, tx, targetID)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusCreated, result)
}

func (h *Handler) RevokeAdmin(c *gin.Context) {
	userID, ok := parsePathUUID(c, "user_id")
	if !ok {
		return
	}
	account, ok := currentAccount(c)
	if !ok {
		return
	}
	ctx, cancel := dbContext(c)
	defer cancel()
	tx, err := h.db.Begin(ctx)
	if err != nil {
		respondError(c, err)
		return
	}
	defer tx.Rollback(ctx)
	_, err = lockUser(ctx, tx, userID)
	if err != nil {
		respondError(c, err)
		return
	}
	if userID == account.ID {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "You cannot revoke your own PLATFORM_ADMIN grant"})
		return
	}
	if err := lockPlatformRoles(ctx, tx); err != nil {
		respondError(c, err)
		return
	}
	hasRole, err := userHasAdminRole(ctx, tx, userID)
	if err != nil {
		respondError(c, err)
		return
	}
	if !hasRole {
		c.JSON(http.StatusNotFound, gin.H{"detail": "This user does not hold PLATFORM_ADMIN"})
		return
	}
	otherActiveAdmins, err := countOtherActiveAdmins(ctx, tx, userID)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := canRevokeAdmin(otherActiveAdmins); err != nil {
		respondError(c, err)
		return
	}
	if _, err := tx.Exec(ctx, `DELETE FROM user_platform_roles
		WHERE user_id = $1 AND role = 'PLATFORM_ADMIN'`, userID); err != nil {
		respondError(c, err)
		return
	}
	if err := writeAudit(ctx, tx, c, account.ID, nil, "platform.admin_revoked",
		"user", &userID, map[string]string{"role": "PLATFORM_ADMIN"}); err != nil {
		respondError(c, err)
		return
	}
	result, err := readUser(ctx, tx, userID)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, result)
}

const chamaSelect = `SELECT c.id::text, c.name, c.description, c.status::text,
	c.created_by_user_id::text,
	CASE WHEN m.id IS NULL THEN NULL ELSE trim(m.first_name || ' ' || m.last_name) END,
	u.email, m.phone_number,
	(SELECT count(*) FROM memberships all_members WHERE all_members.chama_id = c.id),
	(SELECT count(*) FROM memberships active_members
		WHERE active_members.chama_id = c.id AND active_members.status = 'ACTIVE'),
	c.created_at, c.updated_at
	FROM chamas c
	JOIN users u ON u.id = c.created_by_user_id
	LEFT JOIN members m ON m.id = u.member_id`

func readChamas(ctx context.Context, q queryer, query string, args ...any) ([]chamaOutput, error) {
	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	results := make([]chamaOutput, 0)
	for rows.Next() {
		item, err := scanChama(rows)
		if err != nil {
			return nil, err
		}
		results = append(results, item)
	}
	return results, rows.Err()
}

func readChama(ctx context.Context, q queryer, chamaID string) (chamaOutput, error) {
	item, err := scanChama(q.QueryRow(ctx, chamaSelect+` WHERE c.id = $1`, chamaID))
	if errors.Is(err, pgx.ErrNoRows) {
		return item, &apiError{status: http.StatusNotFound, detail: "Chama not found"}
	}
	return item, err
}

func readChamaForUpdate(ctx context.Context, q queryer, chamaID string) (chamaOutput, error) {
	item, err := scanChama(q.QueryRow(ctx, chamaSelect+` WHERE c.id = $1 FOR UPDATE OF c`, chamaID))
	if errors.Is(err, pgx.ErrNoRows) {
		return item, &apiError{status: http.StatusNotFound, detail: "Chama not found"}
	}
	return item, err
}

func scanChama(row interface{ Scan(...any) error }) (chamaOutput, error) {
	var item chamaOutput
	var description, ownerName, ownerPhone pgtype.Text
	err := row.Scan(
		&item.ID, &item.Name, &description, &item.Status, &item.CreatedByUserID,
		&ownerName, &item.OwnerEmail, &ownerPhone, &item.MembershipCount,
		&item.ActiveMemberCount, &item.CreatedAt, &item.UpdatedAt,
	)
	if description.Valid {
		item.Description = &description.String
	}
	if ownerName.Valid {
		item.OwnerName = &ownerName.String
	}
	if ownerPhone.Valid {
		item.OwnerPhone = &ownerPhone.String
	}
	return item, err
}

const userSelect = `SELECT u.id::text, u.email, u.is_active, u.must_change_password,
	u.member_id::text,
	CASE WHEN m.id IS NULL THEN NULL ELSE trim(m.first_name || ' ' || m.last_name) END,
	m.phone_number,
	COALESCE((SELECT array_agg(r.role::text ORDER BY r.role::text)
		FROM user_platform_roles r WHERE r.user_id = u.id), ARRAY[]::text[]),
	u.created_at
	FROM users u
	LEFT JOIN members m ON m.id = u.member_id`

func readUsers(ctx context.Context, q queryer, query string, args ...any) ([]userOutput, error) {
	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	results := make([]userOutput, 0)
	for rows.Next() {
		item, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		results = append(results, item)
	}
	return results, rows.Err()
}

func readUser(ctx context.Context, q queryer, userID string) (userOutput, error) {
	item, err := scanUser(q.QueryRow(ctx, userSelect+` WHERE u.id = $1`, userID))
	if errors.Is(err, pgx.ErrNoRows) {
		return item, &apiError{status: http.StatusNotFound, detail: "User not found"}
	}
	return item, err
}

func scanUser(row interface{ Scan(...any) error }) (userOutput, error) {
	var item userOutput
	var memberID, memberName, memberPhone pgtype.Text
	err := row.Scan(
		&item.ID, &item.Email, &item.IsActive, &item.MustChangePassword,
		&memberID, &memberName, &memberPhone, &item.PlatformRoles, &item.CreatedAt,
	)
	if err != nil {
		return item, err
	}
	item.MemberID = nullableText(memberID)
	item.MemberName = nullableText(memberName)
	item.MemberPhone = nullableText(memberPhone)
	if item.PlatformRoles == nil {
		item.PlatformRoles = []string{}
	}
	return item, nil
}

func lockUser(ctx context.Context, tx pgx.Tx, userID string) (userRecord, error) {
	var target userRecord
	err := tx.QueryRow(ctx, `SELECT id::text, email, is_active, must_change_password
		FROM users WHERE id = $1 FOR UPDATE`, userID).Scan(
		&target.ID, &target.Email, &target.IsActive, &target.MustChangePassword,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return target, &apiError{status: http.StatusNotFound, detail: "User not found"}
	}
	return target, err
}

func findAndLockUserByEmail(ctx context.Context, tx pgx.Tx, email string) (string, error) {
	var userID string
	err := tx.QueryRow(ctx, `SELECT id::text FROM users WHERE lower(email) = $1 FOR UPDATE`, email).Scan(&userID)
	return userID, err
}

func lockPlatformRoles(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `LOCK TABLE user_platform_roles IN SHARE ROW EXCLUSIVE MODE`)
	return err
}

func userHasAdminRole(ctx context.Context, q queryer, userID string) (bool, error) {
	var exists bool
	err := q.QueryRow(ctx, `SELECT EXISTS(
		SELECT 1 FROM user_platform_roles WHERE user_id = $1 AND role = 'PLATFORM_ADMIN')`,
		userID).Scan(&exists)
	return exists, err
}

func countActiveAdmins(ctx context.Context, q queryer) (int64, error) {
	var count int64
	err := q.QueryRow(ctx, `SELECT count(*) FROM user_platform_roles r
		JOIN users u ON u.id = r.user_id
		WHERE r.role = 'PLATFORM_ADMIN' AND u.is_active = true`).Scan(&count)
	return count, err
}

func countOtherActiveAdmins(ctx context.Context, q queryer, userID string) (int64, error) {
	var count int64
	err := q.QueryRow(ctx, `SELECT count(*) FROM user_platform_roles r
		JOIN users u ON u.id = r.user_id
		WHERE r.role = 'PLATFORM_ADMIN' AND u.is_active = true AND r.user_id <> $1`,
		userID).Scan(&count)
	return count, err
}

func canDeactivateAdmin(activeAdmins int64) error {
	if activeAdmins <= 1 {
		return &apiError{status: http.StatusBadRequest, detail: "The last active PLATFORM_ADMIN cannot be deactivated"}
	}
	return nil
}

func canRevokeAdmin(otherActiveAdmins int64) error {
	if otherActiveAdmins == 0 {
		return &apiError{status: http.StatusBadRequest, detail: "The last active PLATFORM_ADMIN cannot be revoked"}
	}
	return nil
}

func writeAudit(ctx context.Context, tx pgx.Tx, c *gin.Context, actorID string,
	chamaID *string, action, resource string, resourceID *string, payload any,
) error {
	requestID := c.GetString("request_id")
	if requestID == "" {
		requestID = "unknown"
	}
	return audit.Record(ctx, tx, audit.Event{
		ActorID: &actorID, ChamaID: chamaID, Action: action, Resource: resource,
		ResourceID: resourceID, RequestID: requestID, Payload: payload, Success: true,
		IPAddress: c.ClientIP(), UserAgent: c.Request.UserAgent(),
	})
}

func currentAccount(c *gin.Context) (auth.Account, bool) {
	account, ok := auth.UserFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"detail": "Not authenticated"})
	}
	return account, ok
}

func dbContext(c *gin.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(c.Request.Context(), 5*time.Second)
}

func parsePathUUID(c *gin.Context, name string) (string, bool) {
	value := c.Param(name)
	if _, err := uuid.Parse(value); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid " + name})
		return "", false
	}
	return value, true
}

func validChamaStatus(value string) bool {
	switch value {
	case "PENDING", "ACTIVE", "SUSPENDED", "DISSOLVED", "INACTIVE":
		return true
	default:
		return false
	}
}

func canonicalStatus(value string) string {
	if value == "INACTIVE" {
		return "SUSPENDED"
	}
	return value
}

func allowedTransition(from, to string) bool {
	switch from {
	case "PENDING":
		return to == "ACTIVE" || to == "SUSPENDED" || to == "DISSOLVED"
	case "ACTIVE":
		return to == "SUSPENDED" || to == "DISSOLVED"
	case "SUSPENDED":
		return to == "ACTIVE" || to == "DISSOLVED"
	default:
		return false
	}
}

func transitionError(from, to string) string {
	if from == "DISSOLVED" {
		return "A dissolved Chama cannot change status"
	}
	return fmt.Sprintf("A Chama cannot move from %s to %s", from, to)
}

func optionalLimit(raw string, provided bool, max int) (*int, error) {
	if !provided {
		return nil, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 || value > max {
		return nil, errors.New("invalid limit")
	}
	return &value, nil
}

func boundedLimit(raw string, provided bool, defaultValue, max int) (int, error) {
	if !provided {
		return defaultValue, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 || value > max {
		return 0, errors.New("invalid limit")
	}
	return value, nil
}

func queryOffset(raw string, provided bool) (int, error) {
	if !provided {
		return 0, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 0 {
		return 0, errors.New("invalid offset")
	}
	return value, nil
}

func normalizeEmail(value string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(value))
	if len(email) < 3 || len(email) > 255 {
		return "", errors.New("invalid email")
	}
	parsed, err := mail.ParseAddress(email)
	if err != nil || parsed.Address != email || !strings.Contains(email, ".") {
		return "", errors.New("invalid email")
	}
	return email, nil
}

func nullableText(value pgtype.Text) *string {
	if !value.Valid {
		return nil
	}
	text := value.String
	return &text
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

type queryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

type apiError struct {
	status int
	detail string
}

func (e *apiError) Error() string { return e.detail }
