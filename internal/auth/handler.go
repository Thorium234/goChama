package auth

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	auditlog "github.com/Thorium234/goChama/internal/audit"
	"github.com/Thorium234/goChama/internal/authz"
	"github.com/Thorium234/goChama/internal/config"
)

type Handler struct {
	pool                 *pgxpool.Pool
	cfg                  config.Config
	sessionAccountLoader func(context.Context, string, string) (Account, error)
}

type Account struct {
	ID                 string    `json:"id"`
	Email              string    `json:"email"`
	IsActive           bool      `json:"is_active"`
	MustChangePassword bool      `json:"must_change_password"`
	MemberID           *string   `json:"member_id"`
	CreatedAt          time.Time `json:"created_at"`
	PasswordHash       string    `json:"-"`
}

func UserFromContext(c *gin.Context) (Account, bool) {
	raw, exists := c.Get("user")
	if !exists {
		return Account{}, false
	}
	account, ok := raw.(Account)
	return account, ok
}

type tokenResponse struct {
	AccessToken        string `json:"access_token"`
	RefreshToken       string `json:"refresh_token"`
	TokenType          string `json:"token_type"`
	ExpiresIn          int    `json:"expires_in"`
	MustChangePassword bool   `json:"must_change_password"`
}

func NewHandler(pool *pgxpool.Pool, cfg config.Config) *Handler {
	return &Handler{
		pool: pool,
		cfg:  cfg,
		sessionAccountLoader: func(ctx context.Context, userID, sessionID string) (Account, error) {
			return loadActiveSessionUser(ctx, pool, userID, sessionID)
		},
	}
}

func (h *Handler) Login(c *gin.Context) {
	username, password := c.PostForm("username"), c.PostForm("password")
	if username == "" || password == "" {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "username and password are required"})
		return
	}
	ctx, cancel := dbContext(c)
	defer cancel()

	var account Account
	err := h.pool.QueryRow(ctx, `
		SELECT u.id::text, u.email, u.is_active, u.must_change_password,
		       u.member_id::text, u.created_at, u.password_hash
		FROM users u
		LEFT JOIN members m ON m.id = u.member_id
		WHERE u.email = $1
		   OR m.phone_number = $2
		   OR m.government_id = $1
		ORDER BY CASE
			WHEN u.email = $1 THEN 0
			WHEN m.phone_number = $2 THEN 1
			ELSE 2
		END, u.created_at, u.id
		LIMIT 1`, strings.TrimSpace(username), normalizePhone(username)).Scan(
		&account.ID, &account.Email, &account.IsActive, &account.MustChangePassword,
		&account.MemberID, &account.CreatedAt, &account.PasswordHash,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		if auditErr := h.audit(c, nil, "auth.login_failed", "user", nil, false); auditErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not record authentication"})
			return
		}
		c.Header("WWW-Authenticate", "Bearer")
		c.JSON(http.StatusUnauthorized, gin.H{"detail": "Incorrect email or password"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not authenticate"})
		return
	}
	if !account.IsActive || strings.EqualFold(account.Email, "system@chamacore.invalid") || !verifyPassword(password, account.PasswordHash) {
		if auditErr := h.audit(c, nil, "auth.login_failed", "user", nil, false); auditErr != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not record authentication"})
			return
		}
		c.Header("WWW-Authenticate", "Bearer")
		c.JSON(http.StatusUnauthorized, gin.H{"detail": "Incorrect email or password"})
		return
	}
	out, err := h.issueSession(c, account)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not create session"})
		return
	}
	c.JSON(http.StatusOK, out)
}

func (h *Handler) Refresh(c *gin.Context) {
	var body struct {
		RefreshToken string `json:"refresh_token" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.RefreshToken == "" || len(body.RefreshToken) > 512 {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid refresh token"})
		return
	}
	ctx, cancel := dbContext(c)
	defer cancel()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not create session"})
		return
	}
	defer tx.Rollback(ctx)

	var tokenID, userID string
	var expiresAt time.Time
	var revokedAt *time.Time
	err = tx.QueryRow(ctx, `
		SELECT id::text, user_id::text, expires_at, revoked_at
		FROM refresh_tokens WHERE token_hash = $1 FOR UPDATE`, refreshDigest(body.RefreshToken)).
		Scan(&tokenID, &userID, &expiresAt, &revokedAt)
	if errors.Is(err, pgx.ErrNoRows) || revokedAt != nil || err == nil && !expiresAt.After(time.Now()) {
		if err == nil && revokedAt == nil {
			_, _ = tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at = now(), updated_at = now() WHERE id = $1`, tokenID)
			_ = tx.Commit(ctx)
		}
		c.Header("WWW-Authenticate", "Bearer")
		c.JSON(http.StatusUnauthorized, gin.H{"detail": "This refresh token is invalid or has already been used"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not validate refresh token"})
		return
	}
	account, err := loadUser(ctx, tx, userID)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !account.IsActive {
		c.Header("WWW-Authenticate", "Bearer")
		c.JSON(http.StatusUnauthorized, gin.H{"detail": "This refresh token is no longer valid"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not validate refresh token"})
		return
	}
	now := time.Now().UTC()
	newToken, digest, err := newRefreshToken()
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not create session"})
		return
	}
	newSessionID := uuid.NewString()
	_, err = tx.Exec(ctx, `
		UPDATE refresh_tokens SET revoked_at = $2, updated_at = $2 WHERE id = $1 AND revoked_at IS NULL`,
		tokenID, now)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not rotate session"})
		return
	}
	_, err = tx.Exec(ctx, `
		INSERT INTO refresh_tokens (id, user_id, token_hash, expires_at, revoked_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, NULL, now(), now())`,
		newSessionID, userID, digest, now.Add(time.Duration(h.cfg.RefreshExpiresDays)*24*time.Hour))
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not rotate session"})
		return
	}
	access, err := newAccessToken(userID, newSessionID, h.cfg.JWTSecret, time.Duration(h.cfg.JWTExpiresMinutes)*time.Minute)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not create access token"})
		return
	}
	if err := insertAudit(ctx, tx, c, &userID, "auth.refresh", "user", &userID, true); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not record session"})
		return
	}
	if err := tx.Commit(ctx); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not rotate session"})
		return
	}
	c.JSON(http.StatusOK, tokenResponse{
		AccessToken: access, RefreshToken: newToken, TokenType: "bearer",
		ExpiresIn: h.cfg.JWTExpiresMinutes * 60, MustChangePassword: account.MustChangePassword,
	})
}

func (h *Handler) Logout(c *gin.Context) {
	var body struct {
		RefreshToken string `json:"refresh_token" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.RefreshToken == "" || len(body.RefreshToken) > 512 {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid refresh token"})
		return
	}
	ctx, cancel := dbContext(c)
	defer cancel()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not revoke session"})
		return
	}
	defer tx.Rollback(ctx)
	var userID string
	err = tx.QueryRow(ctx, `UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, now()), updated_at = now()
		WHERE token_hash = $1 RETURNING user_id::text`, refreshDigest(body.RefreshToken)).Scan(&userID)
	if errors.Is(err, pgx.ErrNoRows) {
		userID = ""
	} else if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not revoke session"})
		return
	}
	var actor *string
	if userID != "" {
		actor = &userID
	}
	if err := insertAudit(ctx, tx, c, actor, "auth.logout", "refresh_token", nil, true); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not record logout"})
		return
	}
	if err := tx.Commit(ctx); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not revoke session"})
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *Handler) RequireUser(allowPasswordChange bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		header := strings.TrimSpace(c.GetHeader("Authorization"))
		parts := strings.SplitN(header, " ", 2)
		if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
			c.Header("WWW-Authenticate", "Bearer")
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"detail": "Not authenticated"})
			return
		}
		userID, sessionID, err := parseAccessToken(parts[1], h.cfg.JWTSecret)
		if err != nil || !validUUID(userID) || !validUUID(sessionID) {
			c.Header("WWW-Authenticate", "Bearer")
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"detail": "Could not validate credentials"})
			return
		}
		ctx, cancel := dbContext(c)
		defer cancel()
		account, err := h.sessionAccountLoader(ctx, userID, sessionID)
		if errors.Is(err, pgx.ErrNoRows) || err == nil && !account.IsActive {
			c.Header("WWW-Authenticate", "Bearer")
			c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"detail": "Could not validate credentials"})
			return
		}
		if err != nil {
			c.AbortWithStatusJSON(http.StatusServiceUnavailable, gin.H{"detail": "Authentication service unavailable"})
			return
		}
		if account.MustChangePassword && !allowPasswordChange {
			c.AbortWithStatusJSON(http.StatusForbidden, gin.H{"detail": gin.H{
				"code": "PASSWORD_CHANGE_REQUIRED", "message": "Password change is required",
			}})
			return
		}
		c.Set("user", account)
		c.Next()
	}
}

func (h *Handler) Me(c *gin.Context) {
	account, _ := c.Get("user")
	c.JSON(http.StatusOK, account)
}

func (h *Handler) ChangePassword(c *gin.Context) {
	account := c.MustGet("user").(Account)
	var body struct {
		CurrentPassword string `json:"current_password" binding:"required"`
		NewPassword     string `json:"new_password" binding:"required"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid password request"})
		return
	}
	if !verifyPassword(body.CurrentPassword, account.PasswordHash) {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "The current password is incorrect"})
		return
	}
	if verifyPassword(body.NewPassword, account.PasswordHash) {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "The new password must be different from the current password"})
		return
	}
	if err := ValidatePassword(body.NewPassword); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{"detail": err.Error()})
		return
	}
	passwordHash, err := HashPassword(body.NewPassword)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not update password"})
		return
	}
	ctx, cancel := dbContext(c)
	defer cancel()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not update password"})
		return
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `UPDATE users SET password_hash = $2, must_change_password = false, updated_at = now() WHERE id = $1`, account.ID, passwordHash)
	if err == nil {
		_, err = tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, now()), updated_at = now() WHERE user_id = $1`, account.ID)
	}
	if err == nil {
		err = insertAudit(ctx, tx, c, &account.ID, "auth.password_change", "user", &account.ID, true)
	}
	if err != nil || tx.Commit(ctx) != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not update password"})
		return
	}
	account.PasswordHash = passwordHash
	account.MustChangePassword = false
	c.JSON(http.StatusOK, account)
}

func (h *Handler) ListChamas(c *gin.Context) {
	account := c.MustGet("user").(Account)
	if account.MemberID == nil {
		c.JSON(http.StatusOK, []any{})
		return
	}
	ctx, cancel := dbContext(c)
	defer cancel()
	rows, err := h.pool.Query(ctx, `
		SELECT c.id::text, c.name, c.description, c.registration_fee_amount::text,
		       c.status::text, c.created_by_user_id::text, c.created_at, c.updated_at
		FROM chamas c
		JOIN memberships m ON m.chama_id = c.id
		WHERE m.member_id = $1 AND m.status = 'ACTIVE'
		ORDER BY c.created_at DESC, c.id DESC`, *account.MemberID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not load Chamas"})
		return
	}
	defer rows.Close()
	results := make([]chamaResponse, 0)
	for rows.Next() {
		var item chamaResponse
		if err := rows.Scan(&item.ID, &item.Name, &item.Description, &item.RegistrationFeeAmount,
			&item.Status, &item.CreatedByUserID, &item.CreatedAt, &item.UpdatedAt); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not load Chamas"})
			return
		}
		results = append(results, item)
	}
	if rows.Err() != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not load Chamas"})
		return
	}
	c.JSON(http.StatusOK, results)
}

func (h *Handler) GetChama(c *gin.Context) {
	id := c.Param("chama_id")
	if !validUUID(id) {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid Chama id"})
		return
	}
	account := c.MustGet("user").(Account)
	ctx, cancel := dbContext(c)
	defer cancel()
	var item chamaResponse
	var membershipStatus string
	err := h.pool.QueryRow(ctx, `
		SELECT c.id::text, c.name, c.description, c.registration_fee_amount::text,
		       c.status::text, c.created_by_user_id::text, c.created_at, c.updated_at,
		       COALESCE((SELECT m.status::text FROM memberships m
		                 WHERE m.chama_id = c.id AND m.member_id = $2 LIMIT 1), '')
		FROM chamas c
		WHERE c.id = $1`,
		id, account.MemberID).Scan(&item.ID, &item.Name, &item.Description, &item.RegistrationFeeAmount,
		&item.Status, &item.CreatedByUserID, &item.CreatedAt, &item.UpdatedAt, &membershipStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"detail": "Chama not found"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not load Chama"})
		return
	}
	if !authz.CanReadChama(account.MemberID, membershipStatus) {
		c.JSON(http.StatusForbidden, gin.H{"detail": "Not authorized to access this Chama"})
		return
	}
	c.JSON(http.StatusOK, item)
}

type chamaResponse struct {
	ID                    string    `json:"id"`
	Name                  string    `json:"name"`
	Description           *string   `json:"description"`
	RegistrationFeeAmount string    `json:"registration_fee_amount"`
	Status                string    `json:"status"`
	CreatedByUserID       string    `json:"created_by_user_id"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt             time.Time `json:"updated_at"`
}

func (h *Handler) issueSession(c *gin.Context, account Account) (tokenResponse, error) {
	refresh, digest, err := newRefreshToken()
	if err != nil {
		return tokenResponse{}, err
	}
	sessionID := uuid.NewString()
	access, err := newAccessToken(account.ID, sessionID, h.cfg.JWTSecret, time.Duration(h.cfg.JWTExpiresMinutes)*time.Minute)
	if err != nil {
		return tokenResponse{}, err
	}
	ctx, cancel := dbContext(c)
	defer cancel()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		return tokenResponse{}, err
	}
	defer tx.Rollback(ctx)
	_, err = tx.Exec(ctx, `INSERT INTO refresh_tokens
		(id, user_id, token_hash, expires_at, revoked_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, NULL, now(), now())`,
		sessionID, account.ID, digest, time.Now().UTC().Add(time.Duration(h.cfg.RefreshExpiresDays)*24*time.Hour))
	if err == nil {
		err = insertAudit(ctx, tx, c, &account.ID, "auth.login", "user", &account.ID, true)
	}
	if err != nil {
		return tokenResponse{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return tokenResponse{}, err
	}
	return tokenResponse{
		AccessToken: access, RefreshToken: refresh, TokenType: "bearer",
		ExpiresIn: h.cfg.JWTExpiresMinutes * 60, MustChangePassword: account.MustChangePassword,
	}, nil
}

func loadUser(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, id string) (Account, error) {
	var account Account
	err := q.QueryRow(ctx, `
		SELECT u.id::text, u.email, u.is_active, u.must_change_password,
		       u.member_id::text, u.created_at, u.password_hash
		FROM users u WHERE u.id = $1`,
		id).Scan(&account.ID, &account.Email, &account.IsActive, &account.MustChangePassword,
		&account.MemberID, &account.CreatedAt, &account.PasswordHash)
	return account, err
}

func loadActiveSessionUser(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, userID, sessionID string) (Account, error) {
	var account Account
	err := q.QueryRow(ctx, `
		SELECT u.id::text, u.email, u.is_active, u.must_change_password,
		       u.member_id::text, u.created_at, u.password_hash
		FROM users u
		JOIN refresh_tokens s ON s.user_id = u.id
		WHERE u.id = $1 AND s.id = $2
		  AND s.revoked_at IS NULL AND s.expires_at > now()`,
		userID, sessionID).Scan(&account.ID, &account.Email, &account.IsActive,
		&account.MustChangePassword, &account.MemberID, &account.CreatedAt, &account.PasswordHash)
	return account, err
}

func (h *Handler) audit(c *gin.Context, actor *string, action, resource string, resourceID *string, success bool) error {
	ctx, cancel := dbContext(c)
	defer cancel()
	return insertAudit(ctx, h.pool, c, actor, action, resource, resourceID, success)
}

func insertAudit(ctx context.Context, q auditlog.Execer, c *gin.Context, actor *string, action, resource string, resourceID *string, success bool) error {
	requestID := c.GetString("request_id")
	if requestID == "" {
		requestID = "unknown"
	}
	return auditlog.Record(ctx, q, auditlog.Event{
		ActorID: actor, Action: action, Resource: resource, ResourceID: resourceID,
		RequestID: requestID, Success: success, IPAddress: c.ClientIP(), UserAgent: c.Request.UserAgent(),
	})
}

func validUUID(value string) bool {
	_, err := uuid.Parse(value)
	return err == nil
}

func normalizePhone(value string) string {
	raw := strings.TrimSpace(value)
	digits := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, raw)
	switch {
	case strings.HasPrefix(digits, "254") && len(digits) == 12:
		return digits
	case strings.HasPrefix(digits, "0") && len(digits) == 10:
		return "254" + digits[1:]
	case strings.HasPrefix(digits, "7") && len(digits) == 9:
		return "254" + digits
	default:
		return raw
	}
}

func dbContext(c *gin.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(c.Request.Context(), 3*time.Second)
}
