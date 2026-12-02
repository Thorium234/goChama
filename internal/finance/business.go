package finance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"regexp"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Thorium234/goChama/internal/auth"
	"github.com/Thorium234/goChama/internal/money"
)

type registrationFeeOutput struct {
	ID           string    `json:"id"`
	MembershipID string    `json:"membership_id"`
	Amount       string    `json:"amount"`
	Status       string    `json:"status"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type registrationFeePaymentOutput struct {
	ID           string    `json:"id"`
	FeeID        string    `json:"fee_id"`
	Amount       string    `json:"amount"`
	Status       string    `json:"status"`
	RecordedByID string    `json:"recorded_by_user_id"`
	PaidAt       time.Time `json:"paid_at"`
	Note         *string   `json:"note"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

type contributionOutput struct {
	ID           string     `json:"id"`
	MembershipID string     `json:"membership_id"`
	Amount       string     `json:"amount"`
	Period       string     `json:"period"`
	Status       string     `json:"status"`
	RecordedByID string     `json:"recorded_by_user_id"`
	PaymentDate  *time.Time `json:"payment_date"`
	Note         *string    `json:"note"`
	ConfirmedAt  *time.Time `json:"confirmed_at"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

type shareOutput struct {
	ID             string    `json:"id"`
	MembershipID   string    `json:"membership_id"`
	ContributionID string    `json:"contribution_id"`
	Units          string    `json:"units"`
	Status         string    `json:"status"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

func (h *Handler) GetRegistrationFee(c *gin.Context) {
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
	ctx, cancel := dbContext(c)
	defer cancel()
	caller, err := authorizedChama(ctx, h.pool, actor, chamaID, false)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := targetMembership(ctx, h.pool, chamaID, membershipID); err != nil {
		respondError(c, err)
		return
	}
	if err := authorizeOwnOrLeadership(caller, membershipID, "registration fees"); err != nil {
		respondError(c, err)
		return
	}
	fee, err := loadFee(ctx, h.pool, membershipID, false)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, fee)
}

func (h *Handler) WaiveRegistrationFee(c *gin.Context) {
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
	ctx, cancel := dbContext(c)
	defer cancel()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		respondError(c, err)
		return
	}
	defer tx.Rollback(ctx)
	if err := authorizeWrite(ctx, tx, actor, chamaID, membershipID, "CHAIRPERSON"); err != nil {
		respondError(c, err)
		return
	}
	fee, err := loadFee(ctx, tx, membershipID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	if fee.Status != "OWED" {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "Only an OWED registration fee can be waived"})
		return
	}
	if _, err := tx.Exec(ctx, `UPDATE registration_fees SET status = 'WAIVED', updated_at = now() WHERE id = $1`, fee.ID); err != nil {
		respondError(c, err)
		return
	}
	fee.Status = "WAIVED"
	fee.UpdatedAt = time.Now().UTC()
	feeID, chama := fee.ID, chamaID
	if err := recordAudit(ctx, tx, c, &actor.ID, &chama, "registration_fee.waive",
		"registration_fee", &feeID, map[string]string{"amount": fee.Amount}); err != nil {
		respondError(c, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, fee)
}

func (h *Handler) PayRegistrationFee(c *gin.Context) {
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
	ctx, cancel := dbContext(c)
	defer cancel()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		respondError(c, err)
		return
	}
	defer tx.Rollback(ctx)
	if err := authorizeWrite(ctx, tx, actor, chamaID, membershipID, "CHAIRPERSON", "TREASURER"); err != nil {
		respondError(c, err)
		return
	}
	fee, err := loadFee(ctx, tx, membershipID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	if fee.Status == "PAID" {
		if err := tx.Commit(ctx); err != nil {
			respondError(c, err)
			return
		}
		c.JSON(http.StatusOK, fee)
		return
	}
	if fee.Status != "OWED" {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "Only an OWED registration fee can be paid"})
		return
	}
	amount, err := parseDBMoney(fee.Amount)
	if err != nil {
		respondError(c, err)
		return
	}
	if !amount.IsPositive() {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "A zero-value registration fee cannot be paid"})
		return
	}
	paymentID := uuid.NewString()
	now := time.Now().UTC()
	_, err = tx.Exec(ctx, `INSERT INTO registration_fee_payments
		(id, chama_id, fee_id, membership_id, amount, status, recorded_by_user_id, paid_at, note, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5::numeric, 'CONFIRMED', $6, $7, NULL, $7, $7)`,
		paymentID, chamaID, fee.ID, membershipID, amount.String(), actor.ID, now)
	if err != nil {
		if isUniqueViolation(err) {
			c.JSON(http.StatusConflict, gin.H{"detail": "A confirmed payment already exists for this registration fee"})
		} else {
			respondError(c, err)
		}
		return
	}
	cashID, err := accountID(ctx, tx, chamaID, "1000")
	if err != nil {
		respondError(c, err)
		return
	}
	revenueID, err := accountID(ctx, tx, chamaID, "4000")
	if err != nil {
		respondError(c, err)
		return
	}
	description := fmt.Sprintf("Registration fee %s payment", fee.ID)
	if _, err := postLedger(ctx, tx, actor.ID, chamaID, "REGISTRATION_FEE_PAYMENT", paymentID,
		&description, nil, []postingLine{
			{AccountID: cashID, Debit: amount},
			{AccountID: revenueID, Credit: amount},
		}); err != nil {
		respondError(c, err)
		return
	}
	if _, err := tx.Exec(ctx, `UPDATE registration_fees SET status = 'PAID', updated_at = $2 WHERE id = $1`,
		fee.ID, now); err != nil {
		respondError(c, err)
		return
	}
	fee.Status, fee.UpdatedAt = "PAID", now
	chama, paymentRef := chamaID, paymentID
	if err := recordAudit(ctx, tx, c, &actor.ID, &chama, "registration_fee.pay",
		"registration_fee_payment", &paymentRef,
		map[string]string{"fee_id": fee.ID, "amount": amount.String()}); err != nil {
		respondError(c, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		if isUniqueViolation(err) {
			c.JSON(http.StatusConflict, gin.H{"detail": "A confirmed payment already exists for this registration fee"})
		} else {
			respondError(c, err)
		}
		return
	}
	c.JSON(http.StatusOK, fee)
}

func (h *Handler) ReverseRegistrationFeePayment(c *gin.Context) {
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
	ctx, cancel := dbContext(c)
	defer cancel()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		respondError(c, err)
		return
	}
	defer tx.Rollback(ctx)
	if err := authorizeWrite(ctx, tx, actor, chamaID, membershipID, "CHAIRPERSON"); err != nil {
		respondError(c, err)
		return
	}
	fee, err := loadFee(ctx, tx, membershipID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	if fee.Status != "PAID" {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "Only a PAID registration fee can have its payment reversed"})
		return
	}
	var paymentID, paymentStatus string
	err = tx.QueryRow(ctx, `SELECT id::text, status::text FROM registration_fee_payments
		WHERE fee_id = $1 AND status = 'CONFIRMED' FOR UPDATE`, fee.ID).Scan(&paymentID, &paymentStatus)
	if errors.Is(err, pgx.ErrNoRows) {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "This fee has no confirmed payment to reverse"})
		return
	}
	if err != nil {
		respondError(c, err)
		return
	}
	if paymentStatus != "CONFIRMED" {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "This fee has no confirmed payment to reverse"})
		return
	}
	var transactionID string
	err = tx.QueryRow(ctx, `SELECT id::text FROM ledger_transactions
		WHERE source_type = 'REGISTRATION_FEE_PAYMENT' AND source_id = $1`, paymentID).Scan(&transactionID)
	if errors.Is(err, pgx.ErrNoRows) {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "This fee payment has no ledger posting to reverse"})
		return
	}
	if err != nil {
		respondError(c, err)
		return
	}
	description := fmt.Sprintf("Registration fee %s payment reversal", fee.ID)
	if _, err := reverseLedger(ctx, tx, actor.ID, chamaID, transactionID, description); err != nil {
		respondError(c, err)
		return
	}
	now := time.Now().UTC()
	if _, err := tx.Exec(ctx, `UPDATE registration_fee_payments
		SET status = 'REVERSED', updated_at = $2 WHERE id = $1`, paymentID, now); err != nil {
		respondError(c, err)
		return
	}
	if _, err := tx.Exec(ctx, `UPDATE registration_fees
		SET status = 'OWED', updated_at = $2 WHERE id = $1`, fee.ID, now); err != nil {
		respondError(c, err)
		return
	}
	fee.Status, fee.UpdatedAt = "OWED", now
	chama := chamaID
	if err := recordAudit(ctx, tx, c, &actor.ID, &chama, "registration_fee.pay_reversal",
		"registration_fee_payment", &paymentID, map[string]string{"fee_id": fee.ID}); err != nil {
		respondError(c, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, fee)
}

func (h *Handler) ListRegistrationFeePayments(c *gin.Context) {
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
	ctx, cancel := dbContext(c)
	defer cancel()
	caller, err := authorizedChama(ctx, h.pool, actor, chamaID, false)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := targetMembership(ctx, h.pool, chamaID, membershipID); err != nil {
		respondError(c, err)
		return
	}
	if err := authorizeOwnOrLeadership(caller, membershipID, "registration fee payments"); err != nil {
		respondError(c, err)
		return
	}
	fee, err := loadFee(ctx, h.pool, membershipID, false)
	if err != nil {
		respondError(c, err)
		return
	}
	rows, err := h.pool.Query(ctx, `SELECT id::text, fee_id::text, amount::text, status::text,
		recorded_by_user_id::text, paid_at, note, created_at, updated_at
		FROM registration_fee_payments WHERE fee_id = $1 ORDER BY paid_at, id`, fee.ID)
	if err != nil {
		respondError(c, err)
		return
	}
	defer rows.Close()
	results := make([]registrationFeePaymentOutput, 0)
	for rows.Next() {
		var item registrationFeePaymentOutput
		if err := rows.Scan(&item.ID, &item.FeeID, &item.Amount, &item.Status, &item.RecordedByID,
			&item.PaidAt, &item.Note, &item.CreatedAt, &item.UpdatedAt); err != nil {
			respondError(c, err)
			return
		}
		results = append(results, item)
	}
	if err := rows.Err(); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, results)
}

func (h *Handler) CreateContribution(c *gin.Context) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
	if !ok {
		return
	}
	var body struct {
		MembershipID string          `json:"membership_id"`
		Amount       json.RawMessage `json:"amount"`
		Period       string          `json:"period"`
		PaymentDate  *string         `json:"payment_date"`
		Note         *string         `json:"note"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid contribution request"})
		return
	}
	if _, err := uuid.Parse(body.MembershipID); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "membership_id must be a valid UUID"})
		return
	}
	amount, err := parseMoneyJSON(body.Amount)
	if err != nil || !amount.IsPositive() {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "amount must be greater than zero with at most two decimal places"})
		return
	}
	if !validPeriod(body.Period) {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "period must be a valid calendar month in YYYY-MM format"})
		return
	}
	var paymentDate *time.Time
	if body.PaymentDate != nil {
		value, err := time.Parse("2006-01-02", *body.PaymentDate)
		if err != nil {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "payment_date must be a valid date"})
			return
		}
		paymentDate = &value
	}
	if body.Note != nil && utf8.RuneCountInString(*body.Note) > 1000 {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "note must contain at most 1000 characters"})
		return
	}
	ctx, cancel := dbContext(c)
	defer cancel()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		respondError(c, err)
		return
	}
	defer tx.Rollback(ctx)
	caller, err := authorizedChama(ctx, tx, actor, chamaID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := requireRole(caller, "CHAIRPERSON", "TREASURER"); err != nil {
		respondError(c, err)
		return
	}
	if err := targetMembership(ctx, tx, chamaID, body.MembershipID); err != nil {
		respondError(c, err)
		return
	}
	var open bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(
		SELECT 1 FROM contributions WHERE membership_id = $1 AND period = $2 AND status <> 'REVERSED')`,
		body.MembershipID, body.Period).Scan(&open); err != nil {
		respondError(c, err)
		return
	}
	if open {
		c.JSON(http.StatusConflict, gin.H{"detail": "This membership already has a contribution for this period that has not been reversed"})
		return
	}
	id := uuid.NewString()
	now := time.Now().UTC()
	_, err = tx.Exec(ctx, `INSERT INTO contributions
		(id, membership_id, amount, period, status, recorded_by_user_id, payment_date,
		 note, confirmed_at, created_at, updated_at)
		VALUES ($1, $2, $3::numeric, $4, 'PENDING', $5, $6, $7, NULL, $8, $8)`,
		id, body.MembershipID, amount.String(), body.Period, actor.ID, paymentDate, body.Note, now)
	if err != nil {
		if isUniqueViolation(err) {
			c.JSON(http.StatusConflict, gin.H{"detail": "Duplicate contribution for this membership and period"})
		} else {
			respondError(c, err)
		}
		return
	}
	chama := chamaID
	if err := recordAudit(ctx, tx, c, &actor.ID, &chama, "contribution.create", "contribution", &id,
		map[string]string{"amount": amount.String(), "period": body.Period}); err != nil {
		respondError(c, err)
		return
	}
	output := contributionOutput{
		ID: id, MembershipID: body.MembershipID, Amount: amount.String(), Period: body.Period,
		Status: "PENDING", RecordedByID: actor.ID, PaymentDate: paymentDate, Note: body.Note,
		CreatedAt: now, UpdatedAt: now,
	}
	if err := tx.Commit(ctx); err != nil {
		if isUniqueViolation(err) {
			c.JSON(http.StatusConflict, gin.H{"detail": "Duplicate contribution for this membership and period"})
		} else {
			respondError(c, err)
		}
		return
	}
	c.JSON(http.StatusCreated, output)
}

func (h *Handler) ListContributions(c *gin.Context) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
	if !ok {
		return
	}
	membershipID := c.Query("membership_id")
	if membershipID != "" {
		if _, err := uuid.Parse(membershipID); err != nil {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "membership_id must be a valid UUID"})
			return
		}
	}
	period := c.Query("period")
	if period != "" && !validPeriod(period) {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "period must be a valid calendar month in YYYY-MM format"})
		return
	}
	status := c.Query("status")
	if status != "" && status != "PENDING" && status != "CONFIRMED" && status != "REVERSED" {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "status must be PENDING, CONFIRMED, or REVERSED"})
		return
	}
	limit, err := optionalPositiveInt(c.Query("limit"), 500)
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "limit must be between 1 and 500"})
		return
	}
	offset, err := parseOffset(c.Query("offset"))
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": err.Error()})
		return
	}
	ctx, cancel := dbContext(c)
	defer cancel()
	caller, err := authorizedChama(ctx, h.pool, actor, chamaID, false)
	if err != nil {
		respondError(c, err)
		return
	}
	if membershipID != "" {
		if err := authorizeOwnOrLeadership(caller, membershipID, "contributions"); err != nil {
			respondError(c, err)
			return
		}
	} else if !hasAnyRole(caller.Roles, "CHAIRPERSON", "TREASURER", "SECRETARY") {
		membershipID = caller.MembershipID
	}
	if membershipID != "" {
		if err := targetMembership(ctx, h.pool, chamaID, membershipID); err != nil {
			respondError(c, err)
			return
		}
	}
	query := `SELECT c.id::text, c.membership_id::text, c.amount::text, c.period, c.status::text,
		c.recorded_by_user_id::text, c.payment_date, c.note, c.confirmed_at, c.created_at, c.updated_at
		FROM contributions c JOIN memberships m ON m.id = c.membership_id WHERE m.chama_id = $1`
	args := []any{chamaID}
	if membershipID != "" {
		args = append(args, membershipID)
		query += ` AND c.membership_id = $` + strconv.Itoa(len(args))
	}
	if period != "" {
		args = append(args, period)
		query += ` AND c.period = $` + strconv.Itoa(len(args))
	}
	if status != "" {
		args = append(args, status)
		query += ` AND c.status = $` + strconv.Itoa(len(args))
	}
	query += ` ORDER BY c.period, c.created_at, c.id`
	if limit != nil {
		args = append(args, *limit)
		query += ` LIMIT $` + strconv.Itoa(len(args))
	}
	if offset > 0 {
		args = append(args, offset)
		query += ` OFFSET $` + strconv.Itoa(len(args))
	}
	rows, err := h.pool.Query(ctx, query, args...)
	if err != nil {
		respondError(c, err)
		return
	}
	defer rows.Close()
	results := make([]contributionOutput, 0)
	for rows.Next() {
		item, err := scanContribution(rows)
		if err != nil {
			respondError(c, err)
			return
		}
		results = append(results, item)
	}
	if err := rows.Err(); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, results)
}

func (h *Handler) ConfirmContribution(c *gin.Context) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
	if !ok {
		return
	}
	contributionID, ok := pathUUID(c, "contribution_id")
	if !ok {
		return
	}
	ctx, cancel := dbContext(c)
	defer cancel()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		respondError(c, err)
		return
	}
	defer tx.Rollback(ctx)
	caller, err := authorizedChama(ctx, tx, actor, chamaID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := requireRole(caller, "CHAIRPERSON"); err != nil {
		respondError(c, err)
		return
	}
	contribution, err := loadContribution(ctx, tx, chamaID, contributionID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	if contribution.Status != "PENDING" {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "Only a PENDING contribution can be confirmed"})
		return
	}
	amount, err := money.Parse(contribution.Amount)
	if err != nil {
		respondError(c, err)
		return
	}
	units, err := shareUnits(amount, h.shareUnitPrice)
	if err != nil {
		respondError(c, err)
		return
	}
	now := time.Now().UTC()
	_, err = tx.Exec(ctx, `INSERT INTO shares
		(id, membership_id, contribution_id, units, status, created_at, updated_at)
		VALUES ($1, $2, $3, $4::numeric, 'ACTIVE', $5, $5)`,
		uuid.NewString(), contribution.MembershipID, contribution.ID, units, now)
	if err != nil {
		if isUniqueViolation(err) {
			c.JSON(http.StatusConflict, gin.H{"detail": "A share record already exists for this contribution"})
		} else {
			respondError(c, err)
		}
		return
	}
	cashID, err := accountID(ctx, tx, chamaID, "1000")
	if err != nil {
		respondError(c, err)
		return
	}
	capitalID, err := accountID(ctx, tx, chamaID, "3000")
	if err != nil {
		respondError(c, err)
		return
	}
	description := fmt.Sprintf("Contribution %s confirmation", contribution.Period)
	if _, err := postLedger(ctx, tx, actor.ID, chamaID, "CONTRIBUTION_CONFIRMATION",
		contribution.ID, &description, nil, []postingLine{
			{AccountID: cashID, Debit: amount},
			{AccountID: capitalID, Credit: amount},
		}); err != nil {
		respondError(c, err)
		return
	}
	if _, err := tx.Exec(ctx, `UPDATE contributions SET status = 'CONFIRMED',
		confirmed_at = $2, updated_at = $2 WHERE id = $1`, contribution.ID, now); err != nil {
		respondError(c, err)
		return
	}
	contribution.Status, contribution.ConfirmedAt, contribution.UpdatedAt = "CONFIRMED", &now, now
	chama := chamaID
	if err := recordAudit(ctx, tx, c, &actor.ID, &chama, "contribution.confirm",
		"contribution", &contribution.ID,
		map[string]string{"amount": contribution.Amount, "period": contribution.Period}); err != nil {
		respondError(c, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		if isUniqueViolation(err) {
			c.JSON(http.StatusConflict, gin.H{"detail": "A share or ledger record already exists for this contribution"})
		} else {
			respondError(c, err)
		}
		return
	}
	c.JSON(http.StatusOK, contribution)
}

func (h *Handler) ReverseContribution(c *gin.Context) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
	if !ok {
		return
	}
	contributionID, ok := pathUUID(c, "contribution_id")
	if !ok {
		return
	}
	var body struct {
		Note *string `json:"note"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid contribution reversal request"})
		return
	}
	if body.Note != nil && utf8.RuneCountInString(*body.Note) > 1000 {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "note must contain at most 1000 characters"})
		return
	}
	ctx, cancel := dbContext(c)
	defer cancel()
	tx, err := h.pool.Begin(ctx)
	if err != nil {
		respondError(c, err)
		return
	}
	defer tx.Rollback(ctx)
	caller, err := authorizedChama(ctx, tx, actor, chamaID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := requireRole(caller, "CHAIRPERSON"); err != nil {
		respondError(c, err)
		return
	}
	contribution, err := loadContribution(ctx, tx, chamaID, contributionID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	if contribution.Status != "CONFIRMED" {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "Only a CONFIRMED contribution can be reversed"})
		return
	}
	var transactionID string
	err = tx.QueryRow(ctx, `SELECT id::text FROM ledger_transactions
		WHERE source_type = 'CONTRIBUTION_CONFIRMATION' AND source_id = $1`,
		contribution.ID).Scan(&transactionID)
	if errors.Is(err, pgx.ErrNoRows) {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "This contribution has no ledger posting to reverse"})
		return
	}
	if err != nil {
		respondError(c, err)
		return
	}
	description := fmt.Sprintf("Contribution %s reversal", contribution.Period)
	if _, err := reverseLedger(ctx, tx, actor.ID, chamaID, transactionID, description); err != nil {
		respondError(c, err)
		return
	}
	now := time.Now().UTC()
	if body.Note == nil {
		_, err = tx.Exec(ctx, `UPDATE contributions SET status = 'REVERSED', updated_at = $2 WHERE id = $1`,
			contribution.ID, now)
	} else {
		_, err = tx.Exec(ctx, `UPDATE contributions SET status = 'REVERSED', note = $3, updated_at = $2 WHERE id = $1`,
			contribution.ID, now, body.Note)
	}
	if err != nil {
		respondError(c, err)
		return
	}
	if _, err := tx.Exec(ctx, `UPDATE shares SET status = 'REVERSED', updated_at = $2 WHERE contribution_id = $1`,
		contribution.ID, now); err != nil {
		respondError(c, err)
		return
	}
	if body.Note != nil {
		contribution.Note = body.Note
	}
	contribution.Status, contribution.UpdatedAt = "REVERSED", now
	chama := chamaID
	if err := recordAudit(ctx, tx, c, &actor.ID, &chama, "contribution.reverse",
		"contribution", &contribution.ID,
		map[string]string{"amount": contribution.Amount, "period": contribution.Period}); err != nil {
		respondError(c, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, contribution)
}

func (h *Handler) ListChamaShares(c *gin.Context) {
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
	offset, err := parseOffset(c.Query("offset"))
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": err.Error()})
		return
	}
	ctx, cancel := dbContext(c)
	defer cancel()
	caller, err := authorizedChama(ctx, h.pool, actor, chamaID, false)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := requireRole(caller, "CHAIRPERSON", "TREASURER", "SECRETARY"); err != nil {
		respondError(c, err)
		return
	}
	query := `SELECT s.id::text, s.membership_id::text, s.contribution_id::text,
		s.units::text, s.status::text, s.created_at, s.updated_at
		FROM shares s JOIN memberships m ON m.id = s.membership_id
		WHERE m.chama_id = $1 ORDER BY s.created_at, s.id`
	args := []any{chamaID}
	if limit != nil {
		query += ` LIMIT $2`
		args = append(args, *limit)
	}
	if offset > 0 {
		query += ` OFFSET $` + strconv.Itoa(len(args)+1)
		args = append(args, offset)
	}
	results, err := queryShares(ctx, h.pool, query, args...)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, results)
}

func (h *Handler) ListMembershipShares(c *gin.Context) {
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
	ctx, cancel := dbContext(c)
	defer cancel()
	caller, err := authorizedChama(ctx, h.pool, actor, chamaID, false)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := targetMembership(ctx, h.pool, chamaID, membershipID); err != nil {
		respondError(c, err)
		return
	}
	if err := authorizeOwnOrLeadership(caller, membershipID, "shares"); err != nil {
		respondError(c, err)
		return
	}
	results, err := queryShares(ctx, h.pool, `SELECT id::text, membership_id::text,
		contribution_id::text, units::text, status::text, created_at, updated_at
		FROM shares WHERE membership_id = $1 ORDER BY created_at`, membershipID)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, results)
}

func authorizeWrite(ctx context.Context, tx pgx.Tx, actor auth.Account, chamaID, membershipID string, roles ...string) error {
	caller, err := authorizedChama(ctx, tx, actor, chamaID, true)
	if err != nil {
		return err
	}
	if err := requireRole(caller, roles...); err != nil {
		return err
	}
	return targetMembership(ctx, tx, chamaID, membershipID)
}

func loadFee(ctx context.Context, q queryer, membershipID string, lock bool) (registrationFeeOutput, error) {
	query := `SELECT id::text, membership_id::text, amount::text, status::text, created_at, updated_at
		FROM registration_fees WHERE membership_id = $1`
	if lock {
		query += ` FOR UPDATE`
	}
	var fee registrationFeeOutput
	err := q.QueryRow(ctx, query, membershipID).Scan(
		&fee.ID, &fee.MembershipID, &fee.Amount, &fee.Status, &fee.CreatedAt, &fee.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return fee, &apiError{status: http.StatusBadRequest, detail: "This membership has no registration fee record"}
	}
	return fee, err
}

func loadContribution(ctx context.Context, tx pgx.Tx, chamaID, contributionID string, lock bool) (contributionOutput, error) {
	query := `SELECT c.id::text, c.membership_id::text, c.amount::text, c.period, c.status::text,
		c.recorded_by_user_id::text, c.payment_date, c.note, c.confirmed_at, c.created_at, c.updated_at
		FROM contributions c JOIN memberships m ON m.id = c.membership_id
		WHERE m.chama_id = $1 AND c.id = $2`
	if lock {
		query += ` FOR UPDATE OF c`
	}
	return scanContribution(tx.QueryRow(ctx, query, chamaID, contributionID))
}

func scanContribution(row interface{ Scan(...any) error }) (contributionOutput, error) {
	var out contributionOutput
	var amount string
	err := row.Scan(&out.ID, &out.MembershipID, &amount, &out.Period, &out.Status, &out.RecordedByID,
		&out.PaymentDate, &out.Note, &out.ConfirmedAt, &out.CreatedAt, &out.UpdatedAt)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return out, &apiError{status: http.StatusNotFound, detail: "Contribution not found in this Chama"}
		}
		return out, err
	}
	out.Amount = amount
	return out, nil
}

var contributionPeriodPattern = regexp.MustCompile(`^\d{4}-(0[1-9]|1[0-2])$`)

func validPeriod(period string) bool {
	return contributionPeriodPattern.MatchString(period)
}

func shareUnits(amount, price money.Amount) (string, error) {
	if !amount.IsPositive() || !price.IsPositive() {
		return "", errors.New("share amount and unit price must be positive")
	}
	numerator := new(big.Int).Mul(big.NewInt(int64(amount)), big.NewInt(10000))
	denominator := big.NewInt(int64(price))
	rounded := new(big.Int).Add(numerator, new(big.Int).Quo(new(big.Int).Set(denominator), big.NewInt(2)))
	rounded.Quo(rounded, denominator)
	if rounded.Sign() < 0 || rounded.Cmp(new(big.Int).Sub(new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil), big.NewInt(1))) > 0 {
		return "", errors.New("share units are out of range")
	}
	whole, fraction := new(big.Int), new(big.Int)
	whole.QuoRem(rounded, big.NewInt(10000), fraction)
	return fmt.Sprintf("%s.%04d", whole.String(), fraction.Int64()), nil
}

func queryShares(ctx context.Context, q queryer, query string, args ...any) ([]shareOutput, error) {
	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	results := make([]shareOutput, 0)
	for rows.Next() {
		var item shareOutput
		if err := rows.Scan(&item.ID, &item.MembershipID, &item.ContributionID,
			&item.Units, &item.Status, &item.CreatedAt, &item.UpdatedAt); err != nil {
			return nil, err
		}
		results = append(results, item)
	}
	return results, rows.Err()
}
