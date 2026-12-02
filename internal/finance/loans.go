package finance

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Thorium234/goChama/internal/money"
)

const (
	loanInterestRate      = "0.0500"
	loanInterestPercent   = int64(5)
	loanMinimumTenureDays = 30
)

type loanRequest struct {
	Principal  json.RawMessage `json:"principal"`
	TermMonths *int            `json:"term_months"`
	Note       *string         `json:"note"`
}

type loanDTO struct {
	ID                     string     `json:"id"`
	ChamaID                string     `json:"chama_id"`
	MembershipID           string     `json:"membership_id"`
	Principal              string     `json:"principal"`
	InterestRate           string     `json:"interest_rate"`
	TermMonths             int        `json:"term_months"`
	TotalInterest          string     `json:"total_interest"`
	TotalExpectedRepayment string     `json:"total_expected_repayment"`
	OutstandingPrincipal   string     `json:"outstanding_principal"`
	OutstandingInterest    string     `json:"outstanding_interest"`
	Status                 string     `json:"status"`
	IsOverdue              bool       `json:"is_overdue"`
	ApplicationDate        time.Time  `json:"application_date"`
	ApprovalDate           *time.Time `json:"approval_date"`
	DisbursementDate       *time.Time `json:"disbursement_date"`
	MaturityDate           *time.Time `json:"maturity_date"`
	ApprovedByUserID       *string    `json:"approved_by_user_id"`
	DisbursedByUserID      *string    `json:"disbursed_by_user_id"`
	RecordedByUserID       string     `json:"recorded_by_user_id"`
	Note                   *string    `json:"note"`
	CreatedAt              time.Time  `json:"created_at"`
	UpdatedAt              time.Time  `json:"updated_at"`
}

type loanRecord struct {
	ID                string
	ChamaID           string
	MembershipID      string
	Principal         string
	InterestRate      string
	TermMonths        int
	Status            string
	ApplicationDate   time.Time
	ApprovalDate      *time.Time
	DisbursementDate  *time.Time
	MaturityDate      *time.Time
	ApprovedByUserID  *string
	DisbursedByUserID *string
	RecordedByUserID  string
	Note              *string
	CreatedAt         time.Time
	UpdatedAt         time.Time
	PaidPrincipal     string
	PaidInterest      string
}

type loanRepaymentDTO struct {
	ID               string    `json:"id"`
	LoanID           string    `json:"loan_id"`
	Amount           string    `json:"amount"`
	PrincipalPortion string    `json:"principal_portion"`
	InterestPortion  string    `json:"interest_portion"`
	Status           string    `json:"status"`
	RecordedByUserID string    `json:"recorded_by_user_id"`
	RecordedAt       time.Time `json:"recorded_at"`
	Note             *string   `json:"note"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

func (h *Handler) ApplyForLoan(c *gin.Context) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
	if !ok {
		return
	}
	var body loanRequest
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid loan application"})
		return
	}
	principal, err := parseMoneyJSON(body.Principal)
	if err != nil || !principal.IsPositive() {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "principal must be greater than zero with at most two decimal places"})
		return
	}
	if body.TermMonths == nil || *body.TermMonths < 3 || *body.TermMonths > 12 {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "term_months must be between 3 and 12"})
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
	var tenureValid bool
	if err := tx.QueryRow(ctx, `SELECT joined_at <= now() - ($2 * interval '1 day')
		FROM memberships WHERE id = $1 AND chama_id = $3 AND status = 'ACTIVE'`,
		caller.MembershipID, loanMinimumTenureDays, chamaID).Scan(&tenureValid); err != nil {
		respondError(c, err)
		return
	}
	if !tenureValid {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "A member must have been an active member for at least one month to apply"})
		return
	}
	shareValue, err := memberShareValue(ctx, tx, caller.MembershipID, h.shareUnitPrice)
	if err != nil {
		respondError(c, err)
		return
	}
	if exceedsMultiple(principal, shareValue, 3) {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "Loan principal cannot exceed three times the member's share value"})
		return
	}
	cash, err := availableChamaCash(ctx, tx, chamaID)
	if err != nil {
		respondError(c, err)
		return
	}
	if principal > cash {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "Loan principal cannot exceed the Chama's available cash"})
		return
	}

	now := time.Now().UTC()
	loanID := uuid.NewString()
	_, err = tx.Exec(ctx, `INSERT INTO loans
		(id, chama_id, membership_id, principal, interest_rate, term_months, status,
		 application_date, approval_date, disbursement_date, maturity_date,
		 approved_by_user_id, disbursed_by_user_id, recorded_by_user_id, note, created_at, updated_at)
		VALUES ($1, $2, $3, $4::numeric, $5::numeric, $6, 'DRAFT',
		 $7, NULL, NULL, NULL, NULL, NULL, $8, $9, $7, $7)`,
		loanID, chamaID, caller.MembershipID, principal.String(), loanInterestRate,
		*body.TermMonths, now, actor.ID, body.Note)
	if err != nil {
		respondError(c, err)
		return
	}
	chama := chamaID
	if err := recordAudit(ctx, tx, c, &actor.ID, &chama, "loan.apply", "loan", &loanID,
		map[string]any{"principal": principal.String(), "term_months": *body.TermMonths}); err != nil {
		respondError(c, err)
		return
	}
	loan, err := loadLoan(ctx, tx, chamaID, loanID, false)
	if err != nil {
		respondError(c, err)
		return
	}
	output, err := loanOutput(loan)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusCreated, output)
}

func (h *Handler) ListLoans(c *gin.Context) {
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
	items, err := listLoans(ctx, h.pool, chamaID, membershipID, limit, offset)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, items)
}

func (h *Handler) ListMembershipLoans(c *gin.Context) {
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
	if err := targetMembership(ctx, h.pool, chamaID, membershipID); err != nil {
		respondError(c, err)
		return
	}
	if err := authorizeOwnOrLeadership(caller, membershipID, "loans"); err != nil {
		respondError(c, err)
		return
	}
	items, err := listLoans(ctx, h.pool, chamaID, membershipID, limit, offset)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, items)
}

func (h *Handler) SubmitLoan(c *gin.Context) {
	h.transitionLoan(c, "submit")
}

func (h *Handler) ApproveLoan(c *gin.Context) {
	h.transitionLoan(c, "approve")
}

func (h *Handler) RejectLoan(c *gin.Context) {
	h.transitionLoan(c, "reject")
}

func (h *Handler) CancelLoan(c *gin.Context) {
	h.transitionLoan(c, "cancel")
}

func (h *Handler) transitionLoan(c *gin.Context, action string) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
	if !ok {
		return
	}
	loanID, ok := pathUUID(c, "loan_id")
	if !ok {
		return
	}
	var note *string
	if action == "reject" {
		var body struct {
			Note *string `json:"note"`
		}
		if err := bindOptionalJSON(c, &body); err != nil {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid loan rejection request"})
			return
		}
		if body.Note != nil && utf8.RuneCountInString(*body.Note) > 1000 {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "note must contain at most 1000 characters"})
			return
		}
		note = body.Note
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
	var allowedFrom, to, auditAction string
	switch action {
	case "submit":
		allowedFrom, to, auditAction = "DRAFT", "SUBMITTED", "loan.submit"
	case "approve":
		if err := requireRole(caller, "CHAIRPERSON"); err != nil {
			respondError(c, err)
			return
		}
		allowedFrom, to, auditAction = "SUBMITTED", "APPROVED", "loan.approve"
	case "reject":
		if err := requireRole(caller, "CHAIRPERSON"); err != nil {
			respondError(c, err)
			return
		}
		allowedFrom, to, auditAction = "SUBMITTED", "REJECTED", "loan.reject"
	case "cancel":
		if err := requireRole(caller, "CHAIRPERSON"); err != nil {
			respondError(c, err)
			return
		}
		allowedFrom, to, auditAction = "APPROVED", "CANCELLED", "loan.cancel"
	default:
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not complete request"})
		return
	}
	loan, err := loadLoan(ctx, tx, chamaID, loanID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	if action == "submit" && loan.MembershipID != caller.MembershipID {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "Only the applicant can submit their loan application"})
		return
	}
	if (action == "approve" || action == "reject") && loan.MembershipID == caller.MembershipID {
		c.JSON(http.StatusBadRequest, gin.H{"detail": fmt.Sprintf("A member cannot %s their own loan application", action)})
		return
	}
	if loan.Status != allowedFrom {
		c.JSON(http.StatusBadRequest, gin.H{"detail": fmt.Sprintf("A loan in status %s cannot transition to %s", loan.Status, to)})
		return
	}
	now := time.Now().UTC()
	var errExec error
	if action == "approve" {
		_, errExec = tx.Exec(ctx, `UPDATE loans SET status = $2, approval_date = $3,
			approved_by_user_id = $4, updated_at = $3 WHERE id = $1`,
			loanID, to, now, actor.ID)
	} else {
		_, errExec = tx.Exec(ctx, `UPDATE loans SET status = $2, updated_at = $3 WHERE id = $1`,
			loanID, to, now)
	}
	if errExec != nil {
		respondError(c, errExec)
		return
	}
	chama := chamaID
	var payload any
	if action == "reject" {
		payload = map[string]any{"note": note}
	}
	if err := recordAudit(ctx, tx, c, &actor.ID, &chama, auditAction, "loan", &loanID, payload); err != nil {
		respondError(c, err)
		return
	}
	loan, err = loadLoan(ctx, tx, chamaID, loanID, false)
	if err != nil {
		respondError(c, err)
		return
	}
	output, err := loanOutput(loan)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, output)
}

func (h *Handler) DisburseLoan(c *gin.Context) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
	if !ok {
		return
	}
	loanID, ok := pathUUID(c, "loan_id")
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
	cashAccountID, err := lockCashAccount(ctx, tx, chamaID)
	if err != nil {
		respondError(c, err)
		return
	}
	loan, err := loadLoan(ctx, tx, chamaID, loanID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	postingID, err := ledgerTransactionBySource(ctx, tx, "LOAN_DISBURSEMENT", loanID)
	if err != nil {
		respondError(c, err)
		return
	}
	if loan.Status == "DISBURSED" {
		if postingID == "" {
			c.JSON(http.StatusBadRequest, gin.H{"detail": "Disbursed loan is missing its ledger transaction"})
			return
		}
		output, err := loanOutput(loan)
		if err != nil {
			respondError(c, err)
			return
		}
		if err := tx.Commit(ctx); err != nil {
			respondError(c, err)
			return
		}
		c.JSON(http.StatusOK, output)
		return
	}
	if loan.Status != "APPROVED" {
		c.JSON(http.StatusBadRequest, gin.H{"detail": fmt.Sprintf("A loan in status %s cannot transition to DISBURSED", loan.Status)})
		return
	}
	cash, err := availableCashByAccount(ctx, tx, chamaID, cashAccountID)
	if err != nil {
		respondError(c, err)
		return
	}
	principal, err := money.Parse(loan.Principal)
	if err != nil {
		respondError(c, err)
		return
	}
	if principal > cash {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "Insufficient available Chama cash to disburse this loan"})
		return
	}
	now := time.Now().UTC()
	maturity := addCalendarMonths(now, loan.TermMonths)
	if _, err := tx.Exec(ctx, `UPDATE loans SET status = 'DISBURSED',
		disbursement_date = $2, maturity_date = $3, disbursed_by_user_id = $4, updated_at = $2
		WHERE id = $1`, loanID, now, maturity, actor.ID); err != nil {
		respondError(c, err)
		return
	}
	loansAccountID, err := accountID(ctx, tx, chamaID, "1100")
	if err != nil {
		respondError(c, err)
		return
	}
	description := fmt.Sprintf("Loan %s disbursement", loanID)
	if _, err := postLedger(ctx, tx, actor.ID, chamaID, "LOAN_DISBURSEMENT", loanID,
		&description, nil, []postingLine{
			{AccountID: loansAccountID, Debit: principal},
			{AccountID: cashAccountID, Credit: principal},
		}); err != nil {
		respondError(c, err)
		return
	}
	chama := chamaID
	if err := recordAudit(ctx, tx, c, &actor.ID, &chama, "loan.disburse", "loan", &loanID,
		map[string]string{"principal": principal.String()}); err != nil {
		respondError(c, err)
		return
	}
	loan, err = loadLoan(ctx, tx, chamaID, loanID, false)
	if err != nil {
		respondError(c, err)
		return
	}
	output, err := loanOutput(loan)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, output)
}

func (h *Handler) RecordLoanRepayment(c *gin.Context) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
	if !ok {
		return
	}
	loanID, ok := pathUUID(c, "loan_id")
	if !ok {
		return
	}
	var body struct {
		Amount json.RawMessage `json:"amount"`
		Note   *string         `json:"note"`
	}
	if err := c.ShouldBindJSON(&body); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid loan repayment"})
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
	if err := requireRole(caller, "CHAIRPERSON", "TREASURER"); err != nil {
		respondError(c, err)
		return
	}
	loan, err := loadLoan(ctx, tx, chamaID, loanID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	if loan.Status != "DISBURSED" && loan.Status != "PARTIALLY_REPAID" {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "Only a disbursed loan can receive repayments"})
		return
	}
	principal, err := money.Parse(loan.Principal)
	if err != nil {
		respondError(c, err)
		return
	}
	paidPrincipal, err := money.Parse(loan.PaidPrincipal)
	if err != nil {
		respondError(c, err)
		return
	}
	paidInterest, err := money.Parse(loan.PaidInterest)
	if err != nil {
		respondError(c, err)
		return
	}
	totalInterest, err := flatInterest(principal)
	if err != nil {
		respondError(c, err)
		return
	}
	outstandingPrincipal, err := principal.Add(-paidPrincipal)
	if err != nil {
		respondError(c, err)
		return
	}
	outstandingInterest, err := totalInterest.Add(-paidInterest)
	if err != nil {
		respondError(c, err)
		return
	}
	owed, err := outstandingPrincipal.Add(outstandingInterest)
	if err != nil {
		respondError(c, err)
		return
	}
	if amount > owed {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "Repayment exceeds the loan's outstanding balance"})
		return
	}
	interestPortion := amount
	if interestPortion > outstandingInterest {
		interestPortion = outstandingInterest
	}
	principalPortion, err := amount.Add(-interestPortion)
	if err != nil {
		respondError(c, err)
		return
	}
	nextPrincipal, _ := outstandingPrincipal.Add(-principalPortion)
	nextInterest, _ := outstandingInterest.Add(-interestPortion)
	nextStatus := loanStatusFromOutstanding(principal, totalInterest, nextPrincipal, nextInterest)
	now := time.Now().UTC()
	repaymentID := uuid.NewString()
	_, err = tx.Exec(ctx, `INSERT INTO loan_repayments
		(id, chama_id, loan_id, amount, principal_portion, interest_portion, status,
		 recorded_by_user_id, recorded_at, note, created_at, updated_at)
		VALUES ($1, $2, $3, $4::numeric, $5::numeric, $6::numeric, 'CONFIRMED',
		 $7, $8, $9, $8, $8)`,
		repaymentID, chamaID, loanID, amount.String(), principalPortion.String(),
		interestPortion.String(), actor.ID, now, body.Note)
	if err != nil {
		respondError(c, err)
		return
	}
	if _, err := tx.Exec(ctx, `UPDATE loans SET status = $2, updated_at = $3 WHERE id = $1`,
		loanID, nextStatus, now); err != nil {
		respondError(c, err)
		return
	}
	cashAccountID, err := accountID(ctx, tx, chamaID, "1000")
	if err != nil {
		respondError(c, err)
		return
	}
	lines := []postingLine{{AccountID: cashAccountID, Debit: amount}}
	if principalPortion.IsPositive() {
		account, err := accountID(ctx, tx, chamaID, "1100")
		if err != nil {
			respondError(c, err)
			return
		}
		lines = append(lines, postingLine{AccountID: account, Credit: principalPortion})
	}
	if interestPortion.IsPositive() {
		account, err := accountID(ctx, tx, chamaID, "5000")
		if err != nil {
			respondError(c, err)
			return
		}
		lines = append(lines, postingLine{AccountID: account, Credit: interestPortion})
	}
	description := fmt.Sprintf("Loan %s repayment", loanID)
	if _, err := postLedger(ctx, tx, actor.ID, chamaID, "LOAN_REPAYMENT", repaymentID,
		&description, nil, lines); err != nil {
		respondError(c, err)
		return
	}
	chama := chamaID
	if err := recordAudit(ctx, tx, c, &actor.ID, &chama, "loan.repayment", "loan_repayment", &repaymentID,
		map[string]string{
			"loan_id": loanID, "principal_portion": principalPortion.String(),
			"interest_portion": interestPortion.String(),
		}); err != nil {
		respondError(c, err)
		return
	}
	loan, err = loadLoan(ctx, tx, chamaID, loanID, false)
	if err != nil {
		respondError(c, err)
		return
	}
	output, err := loanOutput(loan)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusCreated, output)
}

func (h *Handler) ListLoanRepayments(c *gin.Context) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
	if !ok {
		return
	}
	loanID, ok := pathUUID(c, "loan_id")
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
	loan, err := loadLoan(ctx, h.pool, chamaID, loanID, false)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := authorizeOwnOrLeadership(caller, loan.MembershipID, "loan repayments"); err != nil {
		respondError(c, err)
		return
	}
	query := `SELECT id::text, loan_id::text, amount::text, principal_portion::text,
		interest_portion::text, status::text, recorded_by_user_id::text,
		recorded_at, note, created_at, updated_at
		FROM loan_repayments WHERE chama_id = $1 AND loan_id = $2
		ORDER BY recorded_at, id`
	args := []any{chamaID, loanID}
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
	results := make([]loanRepaymentDTO, 0)
	for rows.Next() {
		var item loanRepaymentDTO
		if err := rows.Scan(&item.ID, &item.LoanID, &item.Amount, &item.PrincipalPortion,
			&item.InterestPortion, &item.Status, &item.RecordedByUserID, &item.RecordedAt,
			&item.Note, &item.CreatedAt, &item.UpdatedAt); err != nil {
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

func (h *Handler) ReverseLoanRepayment(c *gin.Context) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
	if !ok {
		return
	}
	loanID, ok := pathUUID(c, "loan_id")
	if !ok {
		return
	}
	repaymentID, ok := pathUUID(c, "repayment_id")
	if !ok {
		return
	}
	var body struct {
		Note *string `json:"note"`
	}
	if err := bindOptionalJSON(c, &body); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid repayment reversal request"})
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
	loan, err := loadLoan(ctx, tx, chamaID, loanID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	repayment, err := loadLoanRepayment(ctx, tx, chamaID, loanID, repaymentID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	if repayment.Status != "CONFIRMED" {
		c.JSON(http.StatusBadRequest, gin.H{"detail": "Only a confirmed repayment can be reversed"})
		return
	}
	postingID, err := ledgerTransactionBySource(ctx, tx, "LOAN_REPAYMENT", repaymentID)
	if err != nil {
		respondError(c, err)
		return
	}
	if postingID != "" {
		description := fmt.Sprintf("Loan %s repayment reversal", loanID)
		if _, err := reverseLedger(ctx, tx, actor.ID, chamaID, postingID, description); err != nil {
			respondError(c, err)
			return
		}
	}
	now := time.Now().UTC()
	if _, err := tx.Exec(ctx, `UPDATE loan_repayments SET status = 'REVERSED',
		updated_at = $2 WHERE id = $1`, repaymentID, now); err != nil {
		respondError(c, err)
		return
	}
	loan, err = loadLoan(ctx, tx, chamaID, loanID, false)
	if err != nil {
		respondError(c, err)
		return
	}
	loanStatus := loanStatusFromPaidAmounts(loan)
	if _, err := tx.Exec(ctx, `UPDATE loans SET status = $2, updated_at = $3 WHERE id = $1`,
		loanID, loanStatus, now); err != nil {
		respondError(c, err)
		return
	}
	chama := chamaID
	if err := recordAudit(ctx, tx, c, &actor.ID, &chama, "loan.repayment_reversal",
		"loan_repayment", &repaymentID, map[string]any{"loan_id": loanID, "note": body.Note}); err != nil {
		respondError(c, err)
		return
	}
	loan, err = loadLoan(ctx, tx, chamaID, loanID, false)
	if err != nil {
		respondError(c, err)
		return
	}
	output, err := loanOutput(loan)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, output)
}

func listLoans(ctx context.Context, q queryer, chamaID, membershipID string, limit *int, offset int) ([]loanDTO, error) {
	query := loanSelect + ` WHERE l.chama_id = $1`
	args := []any{chamaID}
	if membershipID != "" {
		args = append(args, membershipID)
		query += ` AND l.membership_id = $` + strconv.Itoa(len(args))
	}
	query += ` ORDER BY l.created_at, l.id`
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
	results := make([]loanDTO, 0)
	for rows.Next() {
		record, err := scanLoan(rows)
		if err != nil {
			return nil, err
		}
		item, err := loanOutput(record)
		if err != nil {
			return nil, err
		}
		results = append(results, item)
	}
	return results, rows.Err()
}

const loanSelect = `SELECT l.id::text, l.chama_id::text, l.membership_id::text,
	l.principal::text, l.interest_rate::text, l.term_months, l.status::text,
	l.application_date, l.approval_date, l.disbursement_date, l.maturity_date,
	l.approved_by_user_id::text, l.disbursed_by_user_id::text,
	l.recorded_by_user_id::text, l.note, l.created_at, l.updated_at,
	COALESCE((SELECT SUM(r.principal_portion) FROM loan_repayments r
		WHERE r.loan_id = l.id AND r.status = 'CONFIRMED'), 0)::text,
	COALESCE((SELECT SUM(r.interest_portion) FROM loan_repayments r
		WHERE r.loan_id = l.id AND r.status = 'CONFIRMED'), 0)::text
	FROM loans l`

func loadLoan(ctx context.Context, q queryer, chamaID, loanID string, lock bool) (loanRecord, error) {
	query := loanSelect + ` WHERE l.chama_id = $1 AND l.id = $2`
	if lock {
		query += ` FOR UPDATE OF l`
	}
	record, err := scanLoan(q.QueryRow(ctx, query, chamaID, loanID))
	if err != nil && errors.Is(err, pgx.ErrNoRows) {
		return record, &apiError{status: http.StatusNotFound, detail: "Loan not found in this Chama"}
	}
	return record, err
}

func scanLoan(row interface{ Scan(...any) error }) (loanRecord, error) {
	var record loanRecord
	err := row.Scan(
		&record.ID, &record.ChamaID, &record.MembershipID, &record.Principal,
		&record.InterestRate, &record.TermMonths, &record.Status, &record.ApplicationDate,
		&record.ApprovalDate, &record.DisbursementDate, &record.MaturityDate,
		&record.ApprovedByUserID, &record.DisbursedByUserID, &record.RecordedByUserID,
		&record.Note, &record.CreatedAt, &record.UpdatedAt, &record.PaidPrincipal,
		&record.PaidInterest,
	)
	return record, err
}

func loanOutput(record loanRecord) (loanDTO, error) {
	principal, err := money.Parse(record.Principal)
	if err != nil {
		return loanDTO{}, err
	}
	paidPrincipal, err := money.Parse(record.PaidPrincipal)
	if err != nil {
		return loanDTO{}, err
	}
	paidInterest, err := money.Parse(record.PaidInterest)
	if err != nil {
		return loanDTO{}, err
	}
	totalInterest, err := flatInterest(principal)
	if err != nil {
		return loanDTO{}, err
	}
	outstandingPrincipal, err := principal.Add(-paidPrincipal)
	if err != nil {
		return loanDTO{}, err
	}
	outstandingInterest, err := totalInterest.Add(-paidInterest)
	if err != nil {
		return loanDTO{}, err
	}
	totalExpected, err := principal.Add(totalInterest)
	if err != nil {
		return loanDTO{}, err
	}
	isOverdue := (record.Status == "DISBURSED" || record.Status == "PARTIALLY_REPAID") &&
		record.MaturityDate != nil && record.MaturityDate.Before(time.Now())
	return loanDTO{
		ID: record.ID, ChamaID: record.ChamaID, MembershipID: record.MembershipID,
		Principal: principal.String(), InterestRate: record.InterestRate,
		TermMonths: record.TermMonths, TotalInterest: totalInterest.String(),
		TotalExpectedRepayment: totalExpected.String(),
		OutstandingPrincipal:   outstandingPrincipal.String(),
		OutstandingInterest:    outstandingInterest.String(), Status: record.Status,
		IsOverdue: isOverdue, ApplicationDate: record.ApplicationDate,
		ApprovalDate: record.ApprovalDate, DisbursementDate: record.DisbursementDate,
		MaturityDate: record.MaturityDate, ApprovedByUserID: record.ApprovedByUserID,
		DisbursedByUserID: record.DisbursedByUserID, RecordedByUserID: record.RecordedByUserID,
		Note: record.Note, CreatedAt: record.CreatedAt, UpdatedAt: record.UpdatedAt,
	}, nil
}

func flatInterest(principal money.Amount) (money.Amount, error) {
	numerator := new(big.Int).Mul(big.NewInt(int64(principal)), big.NewInt(loanInterestPercent))
	numerator.Add(numerator, big.NewInt(50))
	numerator.Quo(numerator, big.NewInt(100))
	if !numerator.IsInt64() {
		return 0, errors.New("loan interest is out of range")
	}
	return money.Amount(numerator.Int64()), nil
}

func loanStatusFromOutstanding(principal, interest, outstandingPrincipal, outstandingInterest money.Amount) string {
	if outstandingPrincipal <= 0 && outstandingInterest <= 0 {
		return "REPAID"
	}
	if outstandingPrincipal == principal && outstandingInterest == interest {
		return "DISBURSED"
	}
	return "PARTIALLY_REPAID"
}

func loanStatusFromPaidAmounts(record loanRecord) string {
	principal, err := money.Parse(record.Principal)
	if err != nil {
		return record.Status
	}
	paidPrincipal, err := money.Parse(record.PaidPrincipal)
	if err != nil {
		return record.Status
	}
	paidInterest, err := money.Parse(record.PaidInterest)
	if err != nil {
		return record.Status
	}
	totalInterest, err := flatInterest(principal)
	if err != nil {
		return record.Status
	}
	outstandingPrincipal, _ := principal.Add(-paidPrincipal)
	outstandingInterest, _ := totalInterest.Add(-paidInterest)
	return loanStatusFromOutstanding(principal, totalInterest, outstandingPrincipal, outstandingInterest)
}

func addCalendarMonths(value time.Time, months int) time.Time {
	monthIndex := int(value.Month()) - 1 + months
	year := value.Year() + monthIndex/12
	month := time.Month(monthIndex%12 + 1)
	day := value.Day()
	lastDay := time.Date(year, month+1, 0, 0, 0, 0, 0, value.Location()).Day()
	if day > lastDay {
		day = lastDay
	}
	return time.Date(year, month, day, value.Hour(), value.Minute(), value.Second(),
		value.Nanosecond(), value.Location())
}

func memberShareValue(ctx context.Context, q queryer, membershipID string, unitPrice money.Amount) (money.Amount, error) {
	var valueText string
	err := q.QueryRow(ctx, `SELECT ROUND(
		COALESCE(SUM(units), 0) * $2::numeric, 2)::text
		FROM shares WHERE membership_id = $1 AND status = 'ACTIVE'`,
		membershipID, unitPrice.String()).Scan(&valueText)
	if err != nil {
		return 0, err
	}
	return money.Parse(valueText)
}

func availableChamaCash(ctx context.Context, q queryer, chamaID string) (money.Amount, error) {
	id, err := accountID(ctx, q, chamaID, "1000")
	if err != nil {
		return 0, err
	}
	return availableCashByAccount(ctx, q, chamaID, id)
}

func availableCashByAccount(ctx context.Context, q queryer, chamaID, accountID string) (money.Amount, error) {
	var balanceText string
	err := q.QueryRow(ctx, `SELECT COALESCE(SUM(debit) - SUM(credit), 0)::text
		FROM ledger_entries WHERE chama_id = $1 AND account_id = $2`,
		chamaID, accountID).Scan(&balanceText)
	if err != nil {
		return 0, err
	}
	return money.Parse(balanceText)
}

func lockCashAccount(ctx context.Context, q queryer, chamaID string) (string, error) {
	var id string
	err := q.QueryRow(ctx, `SELECT id::text FROM ledger_accounts
		WHERE chama_id = $1 AND code = '1000' FOR UPDATE`, chamaID).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", &apiError{status: http.StatusBadRequest, detail: "The default ledger account 1000 is missing for this Chama"}
	}
	return id, err
}

func exceedsMultiple(amount, base money.Amount, multiplier int64) bool {
	left := big.NewInt(int64(amount))
	right := new(big.Int).Mul(big.NewInt(int64(base)), big.NewInt(multiplier))
	return left.Cmp(right) > 0
}

func ledgerTransactionBySource(ctx context.Context, q queryer, sourceType, sourceID string) (string, error) {
	var transactionID string
	err := q.QueryRow(ctx, `SELECT id::text FROM ledger_transactions
		WHERE source_type = $1 AND source_id = $2`, sourceType, sourceID).Scan(&transactionID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	return transactionID, err
}

func loadLoanRepayment(ctx context.Context, q queryer, chamaID, loanID, repaymentID string, lock bool) (loanRepaymentDTO, error) {
	query := `SELECT id::text, loan_id::text, amount::text, principal_portion::text,
		interest_portion::text, status::text, recorded_by_user_id::text, recorded_at,
		note, created_at, updated_at FROM loan_repayments
		WHERE chama_id = $1 AND loan_id = $2 AND id = $3`
	if lock {
		query += ` FOR UPDATE`
	}
	var repayment loanRepaymentDTO
	err := q.QueryRow(ctx, query, chamaID, loanID, repaymentID).Scan(
		&repayment.ID, &repayment.LoanID, &repayment.Amount, &repayment.PrincipalPortion,
		&repayment.InterestPortion, &repayment.Status, &repayment.RecordedByUserID,
		&repayment.RecordedAt, &repayment.Note, &repayment.CreatedAt, &repayment.UpdatedAt,
	)
	if errors.Is(err, pgx.ErrNoRows) {
		return repayment, &apiError{status: http.StatusNotFound, detail: "Repayment not found for this loan in this Chama"}
	}
	return repayment, err
}
