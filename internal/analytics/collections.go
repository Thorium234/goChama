package analytics

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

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

type month struct {
	Month            string `json:"month"`
	Contributions    number `json:"contributions"`
	RegistrationFees number `json:"registration_fees"`
	TotalCollected   number `json:"total_collected"`
}

type response struct {
	Currency string  `json:"currency"`
	Scope    string  `json:"scope"`
	Months   []month `json:"months"`
}

type number string

func (n number) MarshalJSON() ([]byte, error) {
	if !validDecimal(string(n)) {
		return nil, errors.New("invalid decimal JSON number")
	}
	return []byte(n), nil
}

type categoryAmounts struct {
	contributions *big.Int
	fees          *big.Int
}

func (h *Handler) Collections(c *gin.Context) {
	actor, ok := auth.UserFromContext(c)
	if !ok {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"detail": "Not authenticated"})
		return
	}
	chamaID := c.Param("chama_id")
	if _, err := uuid.Parse(chamaID); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid chama_id"})
		return
	}

	ctx, cancel := context.WithTimeout(c.Request.Context(), 5*time.Second)
	defer cancel()
	membershipID, scope, err := authorize(ctx, h.db, actor, chamaID)
	if err != nil {
		var apiErr *apiError
		if errors.As(err, &apiErr) {
			c.JSON(apiErr.status, gin.H{"detail": apiErr.detail})
		} else {
			c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not complete request"})
		}
		return
	}

	end := time.Now().UTC()
	end = time.Date(end.Year(), end.Month(), 1, 0, 0, 0, 0, time.UTC)
	start := end.AddDate(0, -11, 0)
	exclusiveEnd := end.AddDate(0, 1, 0)
	var memberFilter any
	if scope == "member" {
		memberFilter = membershipID
	}
	rows, err := h.db.Query(ctx, `WITH source_transactions AS (
		SELECT tx.id, tx.chama_id, tx.created_at,
			CASE WHEN tx.source_type = 'LEDGER_REVERSAL' THEN original.source_type ELSE tx.source_type END AS effective_source_type,
			CASE WHEN tx.source_type = 'LEDGER_REVERSAL' THEN original.source_id ELSE tx.source_id END AS effective_source_id
		FROM ledger_transactions tx
		LEFT JOIN ledger_transactions original
			ON original.id = tx.reverses_transaction_id AND original.chama_id = tx.chama_id
		WHERE tx.chama_id = $1
			AND tx.created_at >= $2 AND tx.created_at < $3
			AND (
				tx.source_type IN ('CONTRIBUTION_CONFIRMATION', 'REGISTRATION_FEE_PAYMENT')
				OR (tx.source_type = 'LEDGER_REVERSAL'
					AND original.source_type IN ('CONTRIBUTION_CONFIRMATION', 'REGISTRATION_FEE_PAYMENT'))
			)
	)
	SELECT to_char(st.created_at AT TIME ZONE 'UTC', 'YYYY-MM') AS month,
		st.effective_source_type,
		SUM(le.debit - le.credit)::text AS net_cash
	FROM source_transactions st
	JOIN ledger_entries le ON le.transaction_id = st.id AND le.chama_id = st.chama_id
	JOIN ledger_accounts la ON la.id = le.account_id AND la.chama_id = le.chama_id
	LEFT JOIN contributions contribution
		ON st.effective_source_type = 'CONTRIBUTION_CONFIRMATION'
		AND contribution.id = st.effective_source_id
	LEFT JOIN registration_fee_payments fee_payment
		ON st.effective_source_type = 'REGISTRATION_FEE_PAYMENT'
		AND fee_payment.id = st.effective_source_id
	WHERE la.code = '1000'
		AND ($4::uuid IS NULL
			OR contribution.membership_id = $4::uuid
			OR fee_payment.membership_id = $4::uuid)
	GROUP BY month, st.effective_source_type
	ORDER BY month, st.effective_source_type`,
		chamaID, start, exclusiveEnd, memberFilter)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not complete request"})
		return
	}
	defer rows.Close()
	totals := make(map[string]*categoryAmounts, 12)
	for rows.Next() {
		var monthKey, sourceType, rawAmount string
		if err := rows.Scan(&monthKey, &sourceType, &rawAmount); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not complete request"})
			return
		}
		minorUnits, err := parseMinorUnits(rawAmount)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not complete request"})
			return
		}
		entry := totals[monthKey]
		if entry == nil {
			entry = &categoryAmounts{contributions: new(big.Int), fees: new(big.Int)}
			totals[monthKey] = entry
		}
		switch sourceType {
		case "CONTRIBUTION_CONFIRMATION":
			entry.contributions.Add(entry.contributions, minorUnits)
		case "REGISTRATION_FEE_PAYMENT":
			entry.fees.Add(entry.fees, minorUnits)
		default:
			c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not complete request"})
			return
		}
	}
	if err := rows.Err(); err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"detail": "Could not complete request"})
		return
	}
	months := buildMonths(end, totals)
	c.JSON(http.StatusOK, response{Currency: "KES", Scope: scope, Months: months})
}

func authorize(ctx context.Context, db queryer, actor auth.Account, chamaID string) (string, string, error) {
	var exists bool
	if err := db.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM chamas WHERE id = $1)`, chamaID).Scan(&exists); err != nil {
		return "", "", err
	}
	if !exists {
		return "", "", &apiError{status: http.StatusNotFound, detail: "Chama not found"}
	}
	if actor.MemberID == nil {
		return "", "", &apiError{status: http.StatusForbidden, detail: "You are not an active member of this Chama"}
	}
	var membershipID string
	var roles []string
	err := db.QueryRow(ctx, `SELECT m.id::text,
		COALESCE(array_agg(r.name ORDER BY r.name)
			FILTER (WHERE r.name IS NOT NULL), ARRAY[]::text[])
		FROM memberships m
		LEFT JOIN membership_roles mr ON mr.membership_id = m.id
		LEFT JOIN roles r ON r.id = mr.role_id
		WHERE m.chama_id = $1 AND m.member_id = $2 AND m.status = 'ACTIVE'
		GROUP BY m.id`, chamaID, *actor.MemberID).Scan(&membershipID, &roles)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", &apiError{status: http.StatusForbidden, detail: "You are not an active member of this Chama"}
	}
	if err != nil {
		return "", "", err
	}
	if isLeadership(roles) {
		return membershipID, "group", nil
	}
	return membershipID, "member", nil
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

func buildMonths(currentMonth time.Time, totals map[string]*categoryAmounts) []month {
	result := make([]month, 0, 12)
	for offset := -11; offset <= 0; offset++ {
		monthStart := currentMonth.AddDate(0, offset, 0)
		key := monthStart.Format("2006-01")
		values := totals[key]
		contributions := new(big.Int)
		fees := new(big.Int)
		if values != nil {
			contributions.Set(values.contributions)
			fees.Set(values.fees)
		}
		total := new(big.Int).Add(new(big.Int).Set(contributions), fees)
		result = append(result, month{
			Month:            key,
			Contributions:    number(formatMinorUnits(contributions)),
			RegistrationFees: number(formatMinorUnits(fees)),
			TotalCollected:   number(formatMinorUnits(total)),
		})
	}
	return result
}

func parseMinorUnits(raw string) (*big.Int, error) {
	value := strings.TrimSpace(raw)
	if value == "" {
		return nil, errors.New("empty numeric amount")
	}
	negative := false
	if value[0] == '-' || value[0] == '+' {
		negative = value[0] == '-'
		value = value[1:]
	}
	parts := strings.Split(value, ".")
	if len(parts) > 2 {
		return nil, errors.New("invalid numeric amount")
	}
	whole := parts[0]
	fraction := ""
	if len(parts) == 2 {
		fraction = parts[1]
	}
	if whole == "" {
		whole = "0"
	}
	if fraction == "" && len(parts) == 2 || len(fraction) > 2 || !digits(whole) || !digitsOrEmpty(fraction) {
		return nil, errors.New("invalid numeric amount")
	}
	units, ok := new(big.Int).SetString(whole, 10)
	if !ok {
		return nil, errors.New("invalid numeric amount")
	}
	units.Mul(units, big.NewInt(100))
	if len(fraction) == 1 {
		fraction += "0"
	}
	if fraction != "" {
		cents, ok := new(big.Int).SetString(fraction, 10)
		if !ok {
			return nil, errors.New("invalid numeric amount")
		}
		units.Add(units, cents)
	}
	if negative {
		units.Neg(units)
	}
	return units, nil
}

func formatMinorUnits(value *big.Int) string {
	absolute := new(big.Int).Abs(new(big.Int).Set(value))
	whole, cents := new(big.Int), new(big.Int)
	whole.QuoRem(absolute, big.NewInt(100), cents)
	sign := ""
	if value.Sign() < 0 {
		sign = "-"
	}
	return fmt.Sprintf("%s%s.%02d", sign, whole.String(), cents.Int64())
}

func validDecimal(value string) bool {
	_, err := parseMinorUnits(value)
	return err == nil
}

func digits(value string) bool {
	if value == "" {
		return false
	}
	return digitsOrEmpty(value)
}

func digitsOrEmpty(value string) bool {
	for _, char := range value {
		if char < '0' || char > '9' {
			return false
		}
	}
	return true
}

type apiError struct {
	status int
	detail string
}

func (e *apiError) Error() string { return e.detail }
