package finance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Thorium234/goChama/internal/money"
)

type payoutDTO struct {
	ID            string     `json:"id"`
	ChamaID       string     `json:"chama_id"`
	MembershipID  string     `json:"membership_id"`
	Amount        string     `json:"amount"`
	Status        string     `json:"status"`
	RequestedByID string     `json:"requested_by_user_id"`
	ApprovedByID  *string    `json:"approved_by_user_id"`
	ProcessedByID *string    `json:"processed_by_user_id"`
	CompletedByID *string    `json:"completed_by_user_id"`
	FailureReason *string    `json:"failure_reason"`
	RequestedAt   time.Time  `json:"requested_at"`
	ApprovedAt    *time.Time `json:"approved_at"`
	ProcessedAt   *time.Time `json:"processed_at"`
	CompletedAt   *time.Time `json:"completed_at"`
	Note          *string    `json:"note"`
	CreatedAt     time.Time  `json:"created_at"`
	UpdatedAt     time.Time  `json:"updated_at"`
}

func (h *Handler) RequestPayout(c *gin.Context) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
	if !ok {
		return
	}
	var body struct {
		Amount json.RawMessage `json:"amount"`
		Note   *string         `json:"note"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid payout request"})
		return
	}
	amount, err := parseMoneyJSON(body.Amount)
	if err != nil || !amount.IsPositive() {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "amount must be greater than zero with at most two decimal places"})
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
	shareValue, err := memberShareValue(ctx, tx, caller.MembershipID, h.shareUnitPrice)
	if err != nil {
		respondError(c, err)
		return
	}
	completedPayouts, err := completedPayoutTotal(ctx, tx, caller.MembershipID)
	if err != nil {
		respondError(c, err)
		return
	}
	availableShareValue, err := shareValue.Add(-completedPayouts)
	if err != nil {
		respondError(c, err)
		return
	}
	if amount > availableShareValue {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "Payout amount cannot exceed the member's outstanding share value"})
		return
	}
	cash, err := availableChamaCash(ctx, tx, chamaID)
	if err != nil {
		respondError(c, err)
		return
	}
	if amount > cash {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "Payout amount cannot exceed the Chama's available cash"})
		return
	}
	now := time.Now().UTC()
	payoutID := uuid.NewString()
	_, err = tx.Exec(ctx, `INSERT INTO payouts
		(id, chama_id, membership_id, amount, status, requested_by_user_id,
		 approved_by_user_id, processed_by_user_id, completed_by_user_id,
		 failure_reason, note, requested_at, approved_at, processed_at, completed_at,
		 created_at, updated_at)
		VALUES ($1, $2, $3, $4::numeric, 'REQUESTED', $5,
		 NULL, NULL, NULL, NULL, $6, $7, NULL, NULL, NULL, $7, $7)`,
		payoutID, chamaID, caller.MembershipID, amount.String(), actor.ID, body.Note, now)
	if err != nil {
		respondError(c, err)
		return
	}
	chama := chamaID
	if err := recordAudit(ctx, tx, c, &actor.ID, &chama, "payout.request", "payout", &payoutID,
		map[string]string{"amount": amount.String()}); err != nil {
		respondError(c, err)
		return
	}
	payout, err := loadPayout(ctx, tx, chamaID, payoutID, false)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusCreated, payout)
}

func (h *Handler) ListPayouts(c *gin.Context) {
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
	membershipID := ""
	if !hasAnyRole(caller.Roles, "CHAIRPERSON", "TREASURER", "SECRETARY") {
		membershipID = caller.MembershipID
	}
	results, err := listPayouts(ctx, h.pool, chamaID, membershipID, limit, offset)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, results)
}

func (h *Handler) ApprovePayout(c *gin.Context) {
	h.transitionPayout(c, "approve")
}

func (h *Handler) RejectPayout(c *gin.Context) {
	h.transitionPayout(c, "reject")
}

func (h *Handler) ProcessPayout(c *gin.Context) {
	h.transitionPayout(c, "process")
}

func (h *Handler) FailPayout(c *gin.Context) {
	h.transitionPayout(c, "fail")
}

func (h *Handler) transitionPayout(c *gin.Context, action string) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
	if !ok {
		return
	}
	payoutID, ok := pathUUID(c, "payout_id")
	if !ok {
		return
	}
	var body struct {
		FailureReason string `json:"failure_reason"`
	}
	if action == "fail" {
		if err := c.ShouldBindJSON(&body); err != nil ||
			utf8.RuneCountInString(body.FailureReason) < 1 ||
			utf8.RuneCountInString(body.FailureReason) > 500 {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "failure_reason must contain 1 to 500 characters"})
			return
		}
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
	var from, to, auditAction string
	switch action {
	case "approve":
		if err := requireRole(caller, "CHAIRPERSON"); err != nil {
			respondError(c, err)
			return
		}
		from, to, auditAction = "REQUESTED", "APPROVED", "payout.approve"
	case "reject":
		if err := requireRole(caller, "CHAIRPERSON"); err != nil {
			respondError(c, err)
			return
		}
		from, to, auditAction = "REQUESTED", "REJECTED", "payout.reject"
	case "process":
		if err := requireRole(caller, "CHAIRPERSON", "TREASURER"); err != nil {
			respondError(c, err)
			return
		}
		from, to, auditAction = "APPROVED", "PROCESSING", "payout.process"
	case "fail":
		if err := requireRole(caller, "CHAIRPERSON", "TREASURER"); err != nil {
			respondError(c, err)
			return
		}
		from, to, auditAction = "PROCESSING", "FAILED", "payout.fail"
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not complete request"})
		return
	}
	payout, err := loadPayout(ctx, tx, chamaID, payoutID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	if (action == "approve" || action == "reject") && payout.MembershipID == caller.MembershipID {
		c.JSON(http.StatusBadRequest, gin.H{"detail": fmt.Sprintf("A member cannot %s their own payout request", action)})
		return
	}
	if payout.Status != from {
		c.JSON(http.StatusBadRequest, gin.H{"detail": fmt.Sprintf("A payout in status %s cannot transition to %s", payout.Status, to)})
		return
	}
	now := time.Now().UTC()
	var errExec error
	switch action {
	case "approve":
		_, errExec = tx.Exec(ctx, `UPDATE payouts SET status = $2, approved_by_user_id = $3,
			approved_at = $4, updated_at = $4 WHERE id = $1`, payoutID, to, actor.ID, now)
	case "process":
		_, errExec = tx.Exec(ctx, `UPDATE payouts SET status = $2, processed_by_user_id = $3,
			processed_at = $4, updated_at = $4 WHERE id = $1`, payoutID, to, actor.ID, now)
	case "fail":
		_, errExec = tx.Exec(ctx, `UPDATE payouts SET status = $2, failure_reason = $3,
			updated_at = $4 WHERE id = $1`, payoutID, to, body.FailureReason, now)
	default:
		_, errExec = tx.Exec(ctx, `UPDATE payouts SET status = $2, updated_at = $3 WHERE id = $1`,
			payoutID, to, now)
	}
	if errExec != nil {
		respondError(c, errExec)
		return
	}
	chama := chamaID
	var payload any
	switch action {
	case "approve":
		payload = map[string]string{"amount": payout.Amount}
	case "fail":
		payload = map[string]string{"failure_reason": body.FailureReason}
	}
	if err := recordAudit(ctx, tx, c, &actor.ID, &chama, auditAction, "payout", &payoutID, payload); err != nil {
		respondError(c, err)
		return
	}
	payout, err = loadPayout(ctx, tx, chamaID, payoutID, false)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, payout)
}

func (h *Handler) CompletePayout(c *gin.Context) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
	if !ok {
		return
	}
	payoutID, ok := pathUUID(c, "payout_id")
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
	if err := requireRole(caller, "CHAIRPERSON", "TREASURER"); err != nil {
		respondError(c, err)
		return
	}
	cashAccountID, err := lockCashAccount(ctx, tx, chamaID)
	if err != nil {
		respondError(c, err)
		return
	}
	payout, err := loadPayout(ctx, tx, chamaID, payoutID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	postingID, err := ledgerTransactionBySource(ctx, tx, "PAYOUT_COMPLETION", payoutID)
	if err != nil {
		respondError(c, err)
		return
	}
	if payout.Status == "COMPLETED" {
		if postingID == "" {
			c.JSON(http.StatusBadRequest, gin.H{"detail": "Completed payout is missing its ledger transaction"})
			return
		}
		if err := tx.Commit(ctx); err != nil {
			respondError(c, err)
			return
		}
		c.JSON(http.StatusOK, payout)
		return
	}
	if payout.Status != "PROCESSING" {
		c.JSON(http.StatusBadRequest, gin.H{"detail": fmt.Sprintf("A payout in status %s cannot transition to COMPLETED", payout.Status)})
		return
	}
	cash, err := availableCashByAccount(ctx, tx, chamaID, cashAccountID)
	if err != nil {
		respondError(c, err)
		return
	}
	amount, err := money.Parse(payout.Amount)
	if err != nil {
		respondError(c, err)
		return
	}
	if amount > cash {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "Insufficient available Chama cash to complete this payout"})
		return
	}
	now := time.Now().UTC()
	if _, err := tx.Exec(ctx, `UPDATE payouts SET status = 'COMPLETED',
		completed_by_user_id = $2, completed_at = $3, updated_at = $3 WHERE id = $1`,
		payoutID, actor.ID, now); err != nil {
		respondError(c, err)
		return
	}
	shareCapitalID, err := accountID(ctx, tx, chamaID, "3000")
	if err != nil {
		respondError(c, err)
		return
	}
	description := fmt.Sprintf("Payout %s completion", payoutID)
	if _, err := postLedger(ctx, tx, actor.ID, chamaID, "PAYOUT_COMPLETION", payoutID,
		&description, nil, []postingLine{
			{AccountID: shareCapitalID, Debit: amount},
			{AccountID: cashAccountID, Credit: amount},
		}); err != nil {
		respondError(c, err)
		return
	}
	chama := chamaID
	if err := recordAudit(ctx, tx, c, &actor.ID, &chama, "payout.complete", "payout", &payoutID,
		map[string]string{"amount": amount.String()}); err != nil {
		respondError(c, err)
		return
	}
	payout, err = loadPayout(ctx, tx, chamaID, payoutID, false)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, payout)
}

func (h *Handler) ReversePayout(c *gin.Context) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
	if !ok {
		return
	}
	payoutID, ok := pathUUID(c, "payout_id")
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
	payout, err := loadPayout(ctx, tx, chamaID, payoutID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	if payout.Status != "COMPLETED" {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "Only a COMPLETED payout can be reversed"})
		return
	}
	postingID, err := ledgerTransactionBySource(ctx, tx, "PAYOUT_COMPLETION", payoutID)
	if err != nil {
		respondError(c, err)
		return
	}
	if postingID != "" {
		description := fmt.Sprintf("Payout %s reversal", payoutID)
		if _, err := reverseLedger(ctx, tx, actor.ID, chamaID, postingID, description); err != nil {
			respondError(c, err)
			return
		}
	}
	now := time.Now().UTC()
	if _, err := tx.Exec(ctx, `UPDATE payouts SET status = 'REVERSED', updated_at = $2 WHERE id = $1`,
		payoutID, now); err != nil {
		respondError(c, err)
		return
	}
	chama := chamaID
	if err := recordAudit(ctx, tx, c, &actor.ID, &chama, "payout.reversal", "payout", &payoutID,
		map[string]string{"amount": payout.Amount}); err != nil {
		respondError(c, err)
		return
	}
	payout, err = loadPayout(ctx, tx, chamaID, payoutID, false)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, payout)
}

const payoutSelect = `SELECT id::text, chama_id::text, membership_id::text, amount::text,
	status::text, requested_by_user_id::text, approved_by_user_id::text,
	processed_by_user_id::text, completed_by_user_id::text, failure_reason,
	requested_at, approved_at, processed_at, completed_at, note, created_at, updated_at
	FROM payouts`

func loadPayout(ctx context.Context, q queryer, chamaID, payoutID string, lock bool) (payoutDTO, error) {
	query := payoutSelect + ` WHERE chama_id = $1 AND id = $2`
	if lock {
		query += ` FOR UPDATE`
	}
	var payout payoutDTO
	err := q.QueryRow(ctx, query, chamaID, payoutID).Scan(
		&payout.ID, &payout.ChamaID, &payout.MembershipID, &payout.Amount, &payout.Status,
		&payout.RequestedByID, &payout.ApprovedByID, &payout.ProcessedByID, &payout.CompletedByID,
		&payout.FailureReason, &payout.RequestedAt, &payout.ApprovedAt, &payout.ProcessedAt,
		&payout.CompletedAt, &payout.Note, &payout.CreatedAt, &payout.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return payout, &apiError{status: http.StatusNotFound, detail: "Payout not found in this Chama"}
	}
	return payout, err
}

func listPayouts(ctx context.Context, q queryer, chamaID, membershipID string, limit *int, offset int) ([]payoutDTO, error) {
	query := payoutSelect + ` WHERE chama_id = $1`
	args := []any{chamaID}
	if membershipID != "" {
		args = append(args, membershipID)
		query += ` AND membership_id = $` + strconv.Itoa(len(args))
	}
	query += ` ORDER BY requested_at, id`
	if limit != nil {
		args = append(args, *limit)
		query += ` LIMIT $` + strconv.Itoa(len(args))
	}
	if offset > 0 {
		args = append(args, offset)
		query += ` OFFSET $` + strconv.Itoa(len(args))
	}
	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	results := make([]payoutDTO, 0)
	for rows.Next() {
		var payout payoutDTO
		if err := rows.Scan(
			&payout.ID, &payout.ChamaID, &payout.MembershipID, &payout.Amount, &payout.Status,
			&payout.RequestedByID, &payout.ApprovedByID, &payout.ProcessedByID, &payout.CompletedByID,
			&payout.FailureReason, &payout.RequestedAt, &payout.ApprovedAt, &payout.ProcessedAt,
			&payout.CompletedAt, &payout.Note, &payout.CreatedAt, &payout.UpdatedAt,
		); err != nil {
			return nil, err
		}
		results = append(results, payout)
	}
	return results, rows.Err()
}

func completedPayoutTotal(ctx context.Context, q queryer, membershipID string) (money.Amount, error) {
	var totalText string
	err := q.QueryRow(ctx, `SELECT COALESCE(SUM(amount), 0)::text
		FROM payouts WHERE membership_id = $1 AND status = 'COMPLETED'`, membershipID).Scan(&totalText)
	if err != nil {
		return 0, err
	}
	return money.Parse(totalText)
}
