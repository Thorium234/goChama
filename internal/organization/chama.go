package organization

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Thorium234/goChama/internal/auth"
	"github.com/Thorium234/goChama/internal/money"
)

type Handler struct {
	pool interface {
		Begin(context.Context) (pgx.Tx, error)
		QueryRow(context.Context, string, ...any) pgx.Row
		Query(context.Context, string, ...any) (pgx.Rows, error)
	}
}

func NewHandler(pool interface {
	Begin(context.Context) (pgx.Tx, error)
	QueryRow(context.Context, string, ...any) pgx.Row
	Query(context.Context, string, ...any) (pgx.Rows, error)
}) *Handler {
	return &Handler{pool: pool}
}

type chamaOutput struct {
	ID                    string    `json:"id"`
	Name                  string    `json:"name"`
	Description           *string   `json:"description"`
	RegistrationFeeAmount string    `json:"registration_fee_amount"`
	Status                string    `json:"status"`
	CreatedByUserID       string    `json:"created_by_user_id"`
	CreatedAt             time.Time `json:"created_at"`
	UpdatedAt             time.Time `json:"updated_at"`
}

type chamaCreatedOutput struct {
	chamaOutput
	MembershipID string   `json:"membership_id"`
	Roles        []string `json:"roles"`
}

func (h *Handler) CreateChama(c *gin.Context) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	var body struct {
		Name                  string          `json:"name"`
		Description           *string         `json:"description"`
		RegistrationFeeAmount json.RawMessage `json:"registration_fee_amount"`
		Member                *memberDetails  `json:"member"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid Chama request"})
		return
	}
	if n := utf8.RuneCountInString(body.Name); n < 1 || n > 255 {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "name must contain 1 to 255 characters"})
		return
	}
	if len(body.RegistrationFeeAmount) == 0 {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "registration_fee_amount is required"})
		return
	}
	feeAmount, err := parseMoneyJSON(body.RegistrationFeeAmount, "0.00")
	if err != nil || feeAmount.IsNegative() {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "registration_fee_amount must be a non-negative amount with at most two decimal places"})
		return
	}
	if actor.MemberID == nil {
		if body.Member == nil {
			c.JSON(http.StatusBadRequest, gin.H{"detail": "Member details are required to create a Chama"})
			return
		}
		if err := validateMember(*body.Member, false); err != nil {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": err.Error()})
			return
		}
		if body.Member.Email != nil {
			if _, err := auth.NormalizeEmail(*body.Member.Email); err != nil {
				c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "member.email must be a valid email address"})
				return
			}
		}
		body.Member.PhoneNumber = normalizePhone(body.Member.PhoneNumber)
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		respondError(c, err)
		return
	}
	defer tx.Rollback(ctx)

	var linkedMemberID *string
	err = tx.QueryRow(ctx, `SELECT member_id::text FROM users WHERE id = $1 FOR UPDATE`, actor.ID).Scan(&linkedMemberID)
	if err != nil {
		respondError(c, err)
		return
	}
	if linkedMemberID != nil {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM members WHERE id = $1)`, *linkedMemberID).Scan(&exists); err != nil {
			respondError(c, err)
			return
		}
		if !exists {
			c.JSON(http.StatusBadRequest, gin.H{"detail": "The account's linked member record could not be found"})
			return
		}
	} else {
		if body.Member == nil {
			c.JSON(http.StatusBadRequest, gin.H{"detail": "Member details are required to create a Chama"})
			return
		}
		memberID, err := createFounderMember(ctx, tx, *body.Member)
		if err != nil {
			if isUniqueViolation(err) {
				c.JSON(http.StatusConflict, gin.H{"detail": "phone_number or government_id is already registered to another member"})
			} else {
				respondError(c, err)
			}
			return
		}
		linkedMemberID = &memberID
		if _, err := tx.Exec(ctx, `UPDATE users SET member_id = $2, updated_at = now() WHERE id = $1 AND member_id IS NULL`,
			actor.ID, memberID); err != nil {
			if isUniqueViolation(err) {
				c.JSON(http.StatusConflict, gin.H{"detail": "This member identity is already linked to another account"})
			} else {
				respondError(c, err)
			}
			return
		}
	}

	now := time.Now().UTC()
	chamaID := uuid.NewString()
	_, err = tx.Exec(ctx, `INSERT INTO chamas
		(id, name, description, registration_fee_amount, status, created_by_user_id, created_at, updated_at)
		VALUES ($1, $2, $3, $4, 'PENDING', $5, $6, $6)`,
		chamaID, body.Name, body.Description, feeAmount.String(), actor.ID, now)
	if err != nil {
		respondError(c, err)
		return
	}
	membershipID := uuid.NewString()
	number, err := allocateMembershipNumber(ctx, tx, chamaID)
	if err != nil {
		respondError(c, err)
		return
	}
	_, err = tx.Exec(ctx, `INSERT INTO memberships
		(id, chama_id, member_id, membership_number, status, joined_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, 'ACTIVE', $5, $5, $5)`,
		membershipID, chamaID, *linkedMemberID, number, now)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := addRole(ctx, tx, membershipID, "CHAIRPERSON"); err != nil {
		respondError(c, err)
		return
	}
	if err := addRole(ctx, tx, membershipID, "MEMBER"); err != nil {
		respondError(c, err)
		return
	}
	if _, err := tx.Exec(ctx, `INSERT INTO registration_fees
		(id, membership_id, amount, status, created_at, updated_at)
		VALUES ($1, $2, $3, 'OWED', $4, $4)`, uuid.NewString(), membershipID, feeAmount.String(), now); err != nil {
		respondError(c, err)
		return
	}
	if err := seedChartOfAccounts(ctx, tx, chamaID); err != nil {
		respondError(c, err)
		return
	}
	if err := recordAudit(ctx, tx, c, &actor.ID, &chamaID, "chama.create", "chama", &chamaID,
		map[string]any{"name": body.Name}, true); err != nil {
		respondError(c, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusCreated, chamaCreatedOutput{
		chamaOutput: chamaOutput{
			ID: chamaID, Name: body.Name, Description: body.Description,
			RegistrationFeeAmount: feeAmount.String(), Status: "PENDING",
			CreatedByUserID: actor.ID, CreatedAt: now, UpdatedAt: now,
		},
		MembershipID: membershipID, Roles: []string{"CHAIRPERSON", "MEMBER"},
	})
}

func (h *Handler) UpdateChama(c *gin.Context) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
	if !ok {
		return
	}
	var body map[string]json.RawMessage
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid Chama update"})
		return
	}
	if body == nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid Chama update"})
		return
	}
	var name *string
	if raw, exists := body["name"]; exists && string(raw) != "null" {
		var value string
		if err := json.Unmarshal(raw, &value); err != nil || utf8.RuneCountInString(value) < 1 || utf8.RuneCountInString(value) > 255 {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "name must contain 1 to 255 characters"})
			return
		}
		name = &value
	}
	description, descriptionPresent, err := parseDescriptionField(body)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "description must be a string or null"})
		return
	}
	var feeAmount *money.Amount
	if raw, exists := body["registration_fee_amount"]; exists && string(raw) != "null" {
		value, err := parseMoneyJSON(raw, "0.00")
		if err != nil || value.IsNegative() {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "registration_fee_amount must be a non-negative amount with at most two decimal places"})
			return
		}
		feeAmount = &value
	}
	if raw, exists := body["status"]; exists && string(raw) != "null" {
		var status string
		if err := json.Unmarshal(raw, &status); err != nil || !validChamaStatus(status) {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "status must be a valid Chama status"})
			return
		}
		c.JSON(http.StatusBadRequest, gin.H{"detail": "Only a platform administrator can change a Chama's lifecycle status"})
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
	if name != nil || descriptionPresent || feeAmount != nil {
		_, err = tx.Exec(ctx, `UPDATE chamas SET
			name = CASE WHEN $2 THEN $3 ELSE name END,
			description = CASE WHEN $4 THEN $5 ELSE description END,
			registration_fee_amount = CASE WHEN $6 THEN $7 ELSE registration_fee_amount END,
			updated_at = now()
			WHERE id = $1`,
			chamaID,
			name != nil, name,
			descriptionPresent, description,
			feeAmount != nil, moneyString(feeAmount))
		if err != nil {
			respondError(c, err)
			return
		}
	}
	var payload struct {
		Name                  *string `json:"name"`
		Description           *string `json:"description"`
		RegistrationFeeAmount *string `json:"registration_fee_amount"`
	}
	payload.Name = name
	payload.Description = description
	if feeAmount != nil {
		value := feeAmount.String()
		payload.RegistrationFeeAmount = &value
	}
	if err := recordAudit(ctx, tx, c, &actor.ID, &chamaID, "chama.update", "chama", &chamaID, payload, true); err != nil {
		respondError(c, err)
		return
	}
	var result chamaOutput
	err = tx.QueryRow(ctx, `SELECT id::text, name, description, registration_fee_amount::text,
		status::text, created_by_user_id::text, created_at, updated_at FROM chamas WHERE id = $1`,
		chamaID).Scan(&result.ID, &result.Name, &result.Description, &result.RegistrationFeeAmount,
		&result.Status, &result.CreatedByUserID, &result.CreatedAt, &result.UpdatedAt)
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

func parseDescriptionField(body map[string]json.RawMessage) (*string, bool, error) {
	raw, exists := body["description"]
	if !exists {
		return nil, false, nil
	}
	if string(raw) == "null" {
		return nil, true, nil
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil {
		return nil, true, err
	}
	return &value, true, nil
}

func createFounderMember(ctx context.Context, tx pgx.Tx, details memberDetails) (string, error) {
	var phoneExists, governmentIDExists bool
	phone := normalizePhone(details.PhoneNumber)
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM members WHERE phone_number = $1)`, phone).Scan(&phoneExists); err != nil {
		return "", err
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM members WHERE government_id = $1)`, details.GovernmentID).Scan(&governmentIDExists); err != nil {
		return "", err
	}
	if phoneExists || governmentIDExists {
		return "", errors.New("identity exists")
	}
	memberID := uuid.NewString()
	_, err := tx.Exec(ctx, `INSERT INTO members
		(id, first_name, last_name, phone_number, government_id, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, now(), now())`,
		memberID, details.FirstName, details.LastName, phone, details.GovernmentID)
	return memberID, err
}

func allocateMembershipNumber(ctx context.Context, tx pgx.Tx, chamaID string) (int, error) {
	var number int
	err := tx.QueryRow(ctx, `INSERT INTO membership_sequences
		(id, chama_id, next_number, created_at, updated_at)
		VALUES ($1, $2, 2, now(), now())
		ON CONFLICT (chama_id) DO UPDATE SET
			next_number = membership_sequences.next_number + 1,
			updated_at = now()
		RETURNING next_number - 1`,
		uuid.NewString(), chamaID).Scan(&number)
	return number, err
}

func addRole(ctx context.Context, tx pgx.Tx, membershipID, name string) error {
	var roleID string
	if err := tx.QueryRow(ctx, `SELECT id::text FROM roles WHERE name = $1`, name).Scan(&roleID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `INSERT INTO membership_roles
		(id, membership_id, role_id, created_at, updated_at)
		VALUES ($1, $2, $3, now(), now())`, uuid.NewString(), membershipID, roleID)
	return err
}

func seedChartOfAccounts(ctx context.Context, tx pgx.Tx, chamaID string) error {
	accounts := []struct {
		code, name, accountType, description string
	}{
		{"1000", "Cash", "ASSET", "Money held for the Chama"},
		{"1100", "Loans Receivable", "ASSET", "Outstanding loan principal owed by members (ADR-020)"},
		{"3000", "Share Capital", "EQUITY", "Member contributions recorded as share capital"},
		{"4000", "Registration Fees", "REVENUE", "Income from member registration fees"},
		{"5000", "Interest Income", "REVENUE", "Service interest earned on member loans (ADR-020)"},
	}
	for _, account := range accounts {
		if _, err := tx.Exec(ctx, `INSERT INTO ledger_accounts
			(id, chama_id, code, name, account_type, description, created_at, updated_at)
			VALUES ($1, $2, $3, $4, $5, $6, now(), now())
			ON CONFLICT (chama_id, code) DO NOTHING`,
			uuid.NewString(), chamaID, account.code, account.name, account.accountType, account.description); err != nil {
			return err
		}
	}
	return nil
}

func moneyString(amount *money.Amount) any {
	if amount == nil {
		return nil
	}
	return amount.String()
}

func validChamaStatus(status string) bool {
	switch status {
	case "PENDING", "ACTIVE", "SUSPENDED", "DISSOLVED", "INACTIVE":
		return true
	default:
		return false
	}
}
