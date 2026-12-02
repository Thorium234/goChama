package auth

import (
	"context"
	"errors"
	"net/http"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	auditlog "github.com/Thorium234/goChama/internal/audit"
)

type memberInput struct {
	FirstName    string  `json:"first_name"`
	LastName     string  `json:"last_name"`
	PhoneNumber  string  `json:"phone_number"`
	GovernmentID string  `json:"government_id"`
	Email        *string `json:"email"`
}

type registerInput struct {
	Email    string       `json:"email"`
	Password string       `json:"password"`
	Member   *memberInput `json:"member"`
}

func (h *Handler) Register(c *gin.Context) {
	var body registerInput
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid registration request"})
		return
	}
	email, err := NormalizeEmail(body.Email)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": err.Error()})
		return
	}
	if err := ValidatePassword(body.Password); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": err.Error()})
		return
	}
	if body.Member == nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "member is required"})
		return
	}
	if err := validateMemberInput(*body.Member, false); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": err.Error()})
		return
	}
	body.Member.PhoneNumber = normalizeKenyanPhone(body.Member.PhoneNumber)
	passwordHash, err := HashPassword(body.Password)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not create account"})
		return
	}

	ctx, cancel := dbContext(c)
	defer cancel()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not create account"})
		return
	}
	defer tx.Rollback(ctx)

	var duplicate bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE email = $1)`, email).Scan(&duplicate); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not create account"})
		return
	}
	if duplicate {
		c.JSON(http.StatusConflict, gin.H{"detail": "An account with this email already exists"})
		return
	}

	var memberID *string
	memberID, err = resolveMemberForRegistration(ctx, tx, body.Member)
	if err != nil {
		if errors.Is(err, errIdentityConflict) {
			c.JSON(http.StatusConflict, gin.H{"detail": err.Error()})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not create account"})
		}
		return
	}
	if memberID != nil {
		var linked bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE member_id = $1)`, *memberID).Scan(&linked); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not create account"})
			return
		}
		if linked {
			c.JSON(http.StatusConflict, gin.H{"detail": "This member identity is already linked to another account"})
			return
		}
	}

	now := time.Now().UTC()
	userID := uuid.NewString()
	_, err = tx.Exec(ctx, `INSERT INTO users
		(id, email, password_hash, is_active, must_change_password, member_id, created_at, updated_at)
		VALUES ($1, $2, $3, true, false, $4, $5, $5)`, userID, email, passwordHash, memberID, now)
	if err != nil {
		if isUniqueViolation(err) {
			c.JSON(http.StatusConflict, gin.H{"detail": "An account with this email or member identity already exists"})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not create account"})
		}
		return
	}
	if err := recordAudit(ctx, tx, c, &userID, nil, "auth.register", "user", &userID, nil, true); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not record account registration"})
		return
	}
	if err := tx.Commit(ctx); err != nil {
		if isUniqueViolation(err) {
			c.JSON(http.StatusConflict, gin.H{"detail": "An account with this email or member identity already exists"})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not create account"})
		}
		return
	}
	c.JSON(http.StatusCreated, Account{
		ID: userID, Email: email, IsActive: true, MustChangePassword: false,
		MemberID: memberID, CreatedAt: now,
	})
}

func (h *Handler) LinkMember(c *gin.Context) {
	account, ok := UserFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"detail": "Not authenticated"})
		return
	}
	var body struct {
		PhoneNumber  string `json:"phone_number"`
		GovernmentID string `json:"government_id"`
	}
	if err := c.ShouldBindJSON(&body); err != nil ||
		utf8.RuneCountInString(body.PhoneNumber) < 3 || utf8.RuneCountInString(body.PhoneNumber) > 20 ||
		utf8.RuneCountInString(body.GovernmentID) < 1 || utf8.RuneCountInString(body.GovernmentID) > 50 {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid member identity details"})
		return
	}
	canonical := normalizeKenyanPhone(body.PhoneNumber)
	ctx, cancel := dbContext(c)
	defer cancel()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not link member identity"})
		return
	}
	defer tx.Rollback(ctx)

	var currentMemberID *string
	err = tx.QueryRow(ctx, `SELECT member_id::text FROM users WHERE id = $1 FOR UPDATE`, account.ID).Scan(&currentMemberID)
	if errors.Is(err, pgx.ErrNoRows) {
		c.JSON(http.StatusUnauthorized, gin.H{"detail": "Could not validate credentials"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not link member identity"})
		return
	}
	if currentMemberID != nil {
		c.JSON(http.StatusConflict, gin.H{"detail": "This account is already linked to a member"})
		return
	}
	var memberID string
	err = tx.QueryRow(ctx, `SELECT id::text FROM members
		WHERE phone_number IN ($1, $2) AND government_id = $3 LIMIT 1`,
		canonical, strings.TrimSpace(body.PhoneNumber), body.GovernmentID).Scan(&memberID)
	if errors.Is(err, pgx.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"detail": "No member matches these identity details"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not link member identity"})
		return
	}
	var linked bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE member_id = $1 AND id <> $2)`,
		memberID, account.ID).Scan(&linked); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not link member identity"})
		return
	}
	if linked {
		c.JSON(http.StatusConflict, gin.H{"detail": "This member identity is already linked to another account"})
		return
	}
	if _, err := tx.Exec(ctx, `UPDATE users SET member_id = $2, updated_at = now() WHERE id = $1 AND member_id IS NULL`,
		account.ID, memberID); err != nil {
		if isUniqueViolation(err) {
			c.JSON(http.StatusConflict, gin.H{"detail": "This member identity is already linked to another account"})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not link member identity"})
		}
		return
	}
	if err := recordAudit(ctx, tx, c, &account.ID, nil, "auth.member_link", "user", &account.ID, nil, true); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not record member link"})
		return
	}
	linkedAccount, err := loadUser(ctx, tx, account.ID)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not load account"})
		return
	}
	if err := tx.Commit(ctx); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not link member identity"})
		return
	}
	c.JSON(http.StatusOK, linkedAccount)
}

func (h *Handler) DeleteAccount(c *gin.Context) {
	account, ok := UserFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"detail": "Not authenticated"})
		return
	}
	var body struct {
		Password string `json:"password"`
	}
	if err := c.ShouldBindJSON(&body); err != nil ||
		utf8.RuneCountInString(body.Password) < 1 || utf8.RuneCountInString(body.Password) > 128 {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Password must be between 1 and 128 characters"})
		return
	}
	ctx, cancel := dbContext(c)
	defer cancel()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not delete account"})
		return
	}
	defer tx.Rollback(ctx)

	var current Account
	err = tx.QueryRow(ctx, `SELECT id::text, email, is_active, must_change_password,
		member_id::text, created_at, password_hash FROM users WHERE id = $1 FOR UPDATE`,
		account.ID).Scan(&current.ID, &current.Email, &current.IsActive, &current.MustChangePassword,
		&current.MemberID, &current.CreatedAt, &current.PasswordHash)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && !current.IsActive {
		c.Header("WWW-Authenticate", "Bearer")
		c.JSON(http.StatusUnauthorized, gin.H{"detail": "Could not validate credentials"})
		return
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not delete account"})
		return
	}
	if !verifyPassword(body.Password, current.PasswordHash) {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "The password provided is incorrect"})
		return
	}
	var isAdmin bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(
		SELECT 1 FROM user_platform_roles WHERE user_id = $1 AND role = 'PLATFORM_ADMIN')`,
		current.ID).Scan(&isAdmin); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not delete account"})
		return
	}
	if isAdmin {
		if _, err := tx.Exec(ctx, `LOCK TABLE user_platform_roles IN SHARE ROW EXCLUSIVE MODE`); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not delete account"})
			return
		}
		var activeAdmins int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM user_platform_roles r
			JOIN users u ON u.id = r.user_id
			WHERE r.role = 'PLATFORM_ADMIN' AND u.is_active = true`).Scan(&activeAdmins); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not delete account"})
			return
		}
		if err := validateAdminAccountDeletion(isAdmin, activeAdmins); err != nil {
			c.JSON(http.StatusBadRequest, gin.H{"detail": err.Error()})
			return
		}
	}
	_, err = tx.Exec(ctx, `UPDATE users SET is_active = false, updated_at = now() WHERE id = $1`, current.ID)
	if err == nil {
		_, err = tx.Exec(ctx, `UPDATE refresh_tokens SET revoked_at = COALESCE(revoked_at, now()), updated_at = now()
			WHERE user_id = $1`, current.ID)
	}
	if err == nil {
		err = recordAudit(ctx, tx, c, &current.ID, nil, "auth.account_delete", "user", &current.ID, nil, true)
	}
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not delete account"})
		return
	}
	if err := tx.Commit(ctx); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not delete account"})
		return
	}
	c.Status(http.StatusNoContent)
}

func validateAdminAccountDeletion(isAdmin bool, activeAdmins int) error {
	if isAdmin && activeAdmins <= 1 {
		return errors.New("The last active PLATFORM_ADMIN cannot delete their account")
	}
	return nil
}

var errIdentityConflict = errors.New("member identity conflicts with an existing person")

func resolveMemberForRegistration(ctx context.Context, tx pgx.Tx, details *memberInput) (*string, error) {
	phone := details.PhoneNumber
	var existing string
	err := tx.QueryRow(ctx, `SELECT id::text FROM members
		WHERE phone_number IN ($1, $2) AND government_id = $3 LIMIT 1`,
		phone, strings.TrimSpace(phone), details.GovernmentID).Scan(&existing)
	if err == nil {
		return &existing, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	var phoneExists, governmentIDExists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM members WHERE phone_number IN ($1, $2))`,
		phone, strings.TrimSpace(phone)).Scan(&phoneExists); err != nil {
		return nil, err
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM members WHERE government_id = $1)`,
		details.GovernmentID).Scan(&governmentIDExists); err != nil {
		return nil, err
	}
	if phoneExists || governmentIDExists {
		return nil, errIdentityConflict
	}
	memberID := uuid.NewString()
	_, err = tx.Exec(ctx, `INSERT INTO members
		(id, first_name, last_name, phone_number, government_id, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, now(), now())`,
		memberID, details.FirstName, details.LastName, phone, details.GovernmentID)
	if err != nil {
		if isUniqueViolation(err) {
			return nil, errIdentityConflict
		}
		return nil, err
	}
	return &memberID, nil
}

func validateMemberInput(member memberInput, requireEmail bool) error {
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
		if _, err := NormalizeEmail(*member.Email); err != nil {
			return errors.New("member.email must be a valid email address")
		}
	}
	return nil
}

func NormalizeEmail(value string) (string, error) {
	email := strings.ToLower(strings.TrimSpace(value))
	if utf8.RuneCountInString(email) < 3 || len(email) > 255 {
		return "", errors.New("email must be a valid email address")
	}
	parsed, err := mail.ParseAddress(email)
	if err != nil || parsed.Address != email || !strings.Contains(email, ".") {
		return "", errors.New("email must be a valid email address")
	}
	return email, nil
}

func normalizeKenyanPhone(raw string) string {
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

func isUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

func recordAudit(ctx context.Context, tx pgx.Tx, c *gin.Context, actorID, chamaID *string, action, resource string, resourceID *string, payload any, success bool) error {
	requestID := c.GetString("request_id")
	if requestID == "" {
		requestID = "unknown"
	}
	return auditlog.Record(ctx, tx, auditlog.Event{
		ActorID: actorID, ChamaID: chamaID, Action: action, Resource: resource,
		ResourceID: resourceID, RequestID: requestID, Payload: payload, Success: success,
		IPAddress: c.ClientIP(), UserAgent: c.Request.UserAgent(),
	})
}
