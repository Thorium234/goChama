package organization

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Thorium234/goChama/internal/auth"
)

type memberPublicOutput struct {
	ID          string    `json:"id"`
	FirstName   string    `json:"first_name"`
	LastName    string    `json:"last_name"`
	PhoneNumber string    `json:"phone_number"`
	CreatedAt   time.Time `json:"created_at"`
}

type registrationFeeOutput struct {
	ID           string    `json:"id"`
	MembershipID string    `json:"membership_id"`
	Amount       string    `json:"amount"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type membershipOutput struct {
	ID               string                 `json:"id"`
	ChamaID          string                 `json:"chama_id"`
	MemberID         string                 `json:"member_id"`
	MembershipNumber int                    `json:"membership_number"`
	Status           string                 `json:"status"`
	JoinedAt         time.Time              `json:"joined_at"`
	Member           *memberPublicOutput    `json:"member"`
	Roles            []string               `json:"roles"`
	RegistrationFee  *registrationFeeOutput `json:"registration_fee"`
}

func (h *Handler) CreateMembership(c *gin.Context) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
	if !ok {
		return
	}
	var body struct {
		MemberID *string        `json:"member_id"`
		Member   *memberDetails `json:"member"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid membership request"})
		return
	}
	if (body.MemberID == nil) == (body.Member == nil) {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "provide exactly one of member_id or member details"})
		return
	}
	if body.MemberID != nil {
		if _, err := uuid.Parse(*body.MemberID); err != nil {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "member_id must be a valid UUID"})
			return
		}
	}
	if body.Member != nil {
		if err := validateMember(*body.Member, true); err != nil {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": err.Error()})
			return
		}
		body.Member.PhoneNumber = normalizePhone(body.Member.PhoneNumber)
		email, err := auth.NormalizeEmail(*body.Member.Email)
		if err != nil {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "member.email must be a valid email address"})
			return
		}
		body.Member.Email = &email
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		respondError(c, err)
		return
	}
	defer tx.Rollback(ctx)
	access, err := authorizedChama(ctx, tx, actor, chamaID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := requireRole(access, "CHAIRPERSON", "TREASURER", "SECRETARY"); err != nil {
		respondError(c, err)
		return
	}
	memberID, err := resolveMemberForMembership(ctx, tx, body.MemberID, body.Member)
	if err != nil {
		respondError(c, err)
		return
	}
	var duplicate bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(
		SELECT 1 FROM memberships WHERE chama_id = $1 AND member_id = $2)`,
		chamaID, memberID).Scan(&duplicate); err != nil {
		respondError(c, err)
		return
	}
	if duplicate {
		c.JSON(http.StatusConflict, gin.H{"detail": "This member already belongs to the Chama"})
		return
	}
	now := time.Now().UTC()
	membershipID := uuid.NewString()
	number, err := allocateMembershipNumber(ctx, tx, chamaID)
	if err != nil {
		respondError(c, err)
		return
	}
	_, err = tx.Exec(ctx, `INSERT INTO memberships
		(id, chama_id, member_id, membership_number, status, joined_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, 'ACTIVE', $5, $5, $5)`,
		membershipID, chamaID, memberID, number, now)
	if err != nil {
		if isUniqueViolation(err) {
			c.JSON(http.StatusConflict, gin.H{"detail": "Duplicate member or membership record"})
		} else {
			respondError(c, err)
		}
		return
	}
	if err := addRole(ctx, tx, membershipID, "MEMBER"); err != nil {
		respondError(c, err)
		return
	}
	feeID := uuid.NewString()
	_, err = tx.Exec(ctx, `INSERT INTO registration_fees
		(id, membership_id, amount, status, created_at, updated_at)
		VALUES ($1, $2, $3, 'OWED', $4, $4)`, feeID, membershipID, access.FeeAmount, now)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := recordAudit(ctx, tx, c, &actor.ID, &chamaID, "membership.create", "membership",
		&membershipID, map[string]string{"member_id": memberID}, true); err != nil {
		respondError(c, err)
		return
	}
	result, err := loadMembership(ctx, tx, chamaID, membershipID)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		if isUniqueViolation(err) {
			c.JSON(http.StatusConflict, gin.H{"detail": "Duplicate member or membership record"})
		} else {
			respondError(c, err)
		}
		return
	}
	c.JSON(http.StatusCreated, result)
}

func (h *Handler) ListMemberships(c *gin.Context) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
	if !ok {
		return
	}
	limit, err := optionalPositiveInt(c.Query("limit"), 500)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "limit must be between 1 and 500"})
		return
	}
	offset := 0
	if raw := c.Query("offset"); raw != "" {
		offset, err = strconv.Atoi(raw)
		if err != nil || offset < 0 {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "offset must be greater than or equal to 0"})
			return
		}
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	access, err := authorizedChama(ctx, h.pool, actor, chamaID, false)
	if err != nil {
		respondError(c, err)
		return
	}
	leadership := hasAnyRole(access.Roles, "CHAIRPERSON", "TREASURER", "SECRETARY")
	query := membershipSelect + ` WHERE m.chama_id = $1`
	args := []any{chamaID}
	if !leadership {
		query += ` AND m.id = $2`
		args = append(args, access.MembershipID)
	}
	query += ` GROUP BY m.id, mem.id, rf.id ORDER BY m.membership_number`
	if limit != nil {
		query += ` LIMIT $` + strconv.Itoa(len(args)+1)
		args = append(args, *limit)
	}
	if offset > 0 {
		query += ` OFFSET $` + strconv.Itoa(len(args)+1)
		args = append(args, offset)
	}
	rows, err := h.pool.Query(ctx, query, args...)
	if err != nil {
		respondError(c, err)
		return
	}
	defer rows.Close()
	results := make([]membershipOutput, 0)
	for rows.Next() {
		result, err := scanMembership(rows)
		if err != nil {
			respondError(c, err)
			return
		}
		results = append(results, result)
	}
	if err := rows.Err(); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, results)
}

func (h *Handler) UpdateMembershipStatus(c *gin.Context) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
	if !ok {
		return
	}
	membershipID, ok := pathUUID(c, "membership_id")
	if !ok {
		return
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := c.ShouldBindJSON(&body); err != nil || body.Status != "ACTIVE" && body.Status != "INACTIVE" {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "status must be ACTIVE or INACTIVE"})
		return
	}
	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		respondError(c, err)
		return
	}
	defer tx.Rollback(ctx)
	access, err := authorizedChama(ctx, tx, actor, chamaID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := requireRole(access, "CHAIRPERSON"); err != nil {
		respondError(c, err)
		return
	}
	var previous, targetMemberID string
	err = tx.QueryRow(ctx, `SELECT status::text, member_id::text FROM memberships
		WHERE id = $1 AND chama_id = $2 FOR UPDATE`, membershipID, chamaID).Scan(&previous, &targetMemberID)
	if errors.Is(err, pgx.ErrNoRows) {
		c.JSON(http.StatusNotFound, gin.H{"detail": "Membership not found in this Chama"})
		return
	}
	if err != nil {
		respondError(c, err)
		return
	}
	if _, err := tx.Exec(ctx, `UPDATE memberships SET status = $2, updated_at = now() WHERE id = $1`,
		membershipID, body.Status); err != nil {
		respondError(c, err)
		return
	}
	if err := recordAudit(ctx, tx, c, &actor.ID, &chamaID, "membership.status_change", "membership",
		&membershipID, map[string]string{
			"from": previous, "to": body.Status, "member_id": targetMemberID,
		}, true); err != nil {
		respondError(c, err)
		return
	}
	result, err := loadMembership(ctx, tx, chamaID, membershipID)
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

const membershipSelect = `SELECT
	m.id::text, m.chama_id::text, m.member_id::text, m.membership_number, m.status::text, m.joined_at,
	mem.id::text, mem.first_name, mem.last_name, mem.phone_number, mem.created_at,
	COALESCE(array_agg(DISTINCT r.name ORDER BY r.name) FILTER (WHERE r.name IS NOT NULL), ARRAY[]::text[]),
	rf.id::text, rf.amount::text, rf.status::text, rf.created_at, rf.updated_at
	FROM memberships m
	JOIN members mem ON mem.id = m.member_id
	LEFT JOIN membership_roles mr ON mr.membership_id = m.id
	LEFT JOIN roles r ON r.id = mr.role_id
	LEFT JOIN registration_fees rf ON rf.membership_id = m.id`

type membershipScanner interface {
	Scan(...any) error
}

func scanMembership(row membershipScanner) (membershipOutput, error) {
	var out membershipOutput
	var member memberPublicOutput
	var roles []string
	var feeID, feeAmount, feeStatus *string
	var feeCreatedAt, feeUpdatedAt *time.Time
	err := row.Scan(
		&out.ID, &out.ChamaID, &out.MemberID, &out.MembershipNumber, &out.Status, &out.JoinedAt,
		&member.ID, &member.FirstName, &member.LastName, &member.PhoneNumber, &member.CreatedAt,
		&roles, &feeID, &feeAmount, &feeStatus, &feeCreatedAt, &feeUpdatedAt,
	)
	if err != nil {
		return out, err
	}
	out.Member = &member
	out.Roles = roles
	if feeID != nil {
		out.RegistrationFee = &registrationFeeOutput{
			ID: *feeID, MembershipID: out.ID, Amount: derefString(feeAmount),
			Status: derefString(feeStatus), CreatedAt: derefTime(feeCreatedAt),
			UpdatedAt: derefTime(feeUpdatedAt),
		}
	}
	return out, nil
}

func loadMembership(ctx context.Context, tx pgx.Tx, chamaID, membershipID string) (membershipOutput, error) {
	query := membershipSelect + ` WHERE m.chama_id = $1 AND m.id = $2 GROUP BY m.id, mem.id, rf.id`
	return scanMembership(tx.QueryRow(ctx, query, chamaID, membershipID))
}

func resolveMemberForMembership(ctx context.Context, tx pgx.Tx, memberID *string, details *memberDetails) (string, error) {
	if memberID != nil {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM members WHERE id = $1)`, *memberID).Scan(&exists); err != nil {
			return "", err
		}
		if !exists {
			return "", &apiError{status: http.StatusNotFound, detail: "Member not found"}
		}
		return *memberID, nil
	}
	phone := normalizePhone(details.PhoneNumber)
	var existing string
	err := tx.QueryRow(ctx, `SELECT id::text FROM members
		WHERE phone_number = $1 AND government_id = $2 LIMIT 1`, phone, details.GovernmentID).Scan(&existing)
	if err == nil {
		return existing, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return "", err
	}
	var phoneExists, governmentExists, emailExists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM members WHERE phone_number = $1)`, phone).Scan(&phoneExists); err != nil {
		return "", err
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM members WHERE government_id = $1)`, details.GovernmentID).Scan(&governmentExists); err != nil {
		return "", err
	}
	if phoneExists || governmentExists {
		return "", &apiError{status: http.StatusConflict, detail: "Duplicate member or membership record"}
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM users WHERE email = $1)`, *details.Email).Scan(&emailExists); err != nil {
		return "", err
	}
	if emailExists {
		return "", &apiError{status: http.StatusConflict, detail: "email is already registered to another account"}
	}
	memberID = new(string)
	*memberID = uuid.NewString()
	passwordHash, err := auth.HashPassword(details.GovernmentID)
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	if _, err := tx.Exec(ctx, `INSERT INTO members
		(id, first_name, last_name, phone_number, government_id, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $6)`,
		*memberID, details.FirstName, details.LastName, phone, details.GovernmentID, now); err != nil {
		if isUniqueViolation(err) {
			return "", &apiError{status: http.StatusConflict, detail: "Duplicate member or membership record"}
		}
		return "", err
	}
	userID := uuid.NewString()
	if _, err := tx.Exec(ctx, `INSERT INTO users
		(id, email, password_hash, is_active, must_change_password, member_id, created_at, updated_at)
		VALUES ($1, $2, $3, true, true, $4, $5, $5)`,
		userID, *details.Email, passwordHash, *memberID, now); err != nil {
		if isUniqueViolation(err) {
			return "", &apiError{status: http.StatusConflict, detail: "email is already registered to another account"}
		}
		return "", err
	}
	return *memberID, nil
}

func optionalPositiveInt(raw string, max int) (*int, error) {
	if raw == "" {
		return nil, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil || value < 1 || value > max {
		return nil, errors.New("value is outside the permitted range")
	}
	return &value, nil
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

func derefString(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}

func derefTime(value *time.Time) time.Time {
	if value == nil {
		return time.Time{}
	}
	return *value
}
