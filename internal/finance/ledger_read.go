package finance

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Thorium234/goChama/internal/money"
)

type cursor struct {
	CreatedAt time.Time
	ID        string
}

type ledgerHistoryOutput struct {
	Items      []ledgerTransactionOutput `json:"items"`
	NextCursor *string                   `json:"next_cursor"`
	HasMore    bool                      `json:"has_more"`
}

type ledgerTransactionOutput struct {
	ID                    string              `json:"id"`
	ChamaID               string              `json:"chama_id"`
	SourceType            string              `json:"source_type"`
	SourceID              string              `json:"source_id"`
	Description           *string             `json:"description"`
	PostedByUserID        string              `json:"posted_by_user_id"`
	ReversesTransactionID *string             `json:"reverses_transaction_id"`
	CreatedAt             time.Time           `json:"created_at"`
	Entries               []ledgerEntryOutput `json:"entries"`
}

type ledgerEntryOutput struct {
	AccountID   string `json:"account_id"`
	AccountCode string `json:"account_code"`
	AccountName string `json:"account_name"`
	Debit       string `json:"debit"`
	Credit      string `json:"credit"`
}

type ledgerAccountOutput struct {
	ID          string  `json:"id"`
	Code        string  `json:"code"`
	Name        string  `json:"name"`
	AccountType string  `json:"account_type"`
	Description *string `json:"description"`
	Balance     string  `json:"balance"`
}

type ledgerAccountsOutput struct {
	Items []ledgerAccountOutput `json:"items"`
}

type ledgerAccountEntryOutput struct {
	ID            string    `json:"id"`
	TransactionID string    `json:"transaction_id"`
	SourceType    string    `json:"source_type"`
	SourceID      string    `json:"source_id"`
	Description   *string   `json:"description"`
	Debit         string    `json:"debit"`
	Credit        string    `json:"credit"`
	CreatedAt     time.Time `json:"created_at"`
}

type ledgerAccountEntriesOutput struct {
	Account    ledgerAccountOutput        `json:"account"`
	Items      []ledgerAccountEntryOutput `json:"items"`
	NextCursor *string                    `json:"next_cursor"`
	HasMore    bool                       `json:"has_more"`
}

func (h *Handler) ListLedgerHistory(c *gin.Context) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
	if !ok {
		return
	}
	limit := 25
	if raw := c.Query("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 100 {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "limit must be between 1 and 100"})
			return
		}
		limit = value
	}
	pageCursor, err := decodeCursor(c.Query("cursor"))
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid ledger cursor"})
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
	transactions, err := readLedgerTransactions(ctx, h.pool, chamaID, pageCursor, limit+1)
	if err != nil {
		respondError(c, err)
		return
	}
	hasMore := len(transactions) > limit
	if hasMore {
		transactions = transactions[:limit]
	}
	for i := range transactions {
		entries, err := readTransactionEntries(ctx, h.pool, chamaID, transactions[i].ID)
		if err != nil {
			respondError(c, err)
			return
		}
		transactions[i].Entries = entries
	}
	var next *string
	if hasMore && len(transactions) > 0 {
		last := transactions[len(transactions)-1]
		encoded := encodeCursor(last.CreatedAt, last.ID)
		next = &encoded
	}
	c.JSON(http.StatusOK, ledgerHistoryOutput{Items: transactions, NextCursor: next, HasMore: hasMore})
}

func (h *Handler) ListLedgerAccounts(c *gin.Context) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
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
	if err := requireRole(caller, "CHAIRPERSON", "TREASURER", "SECRETARY"); err != nil {
		respondError(c, err)
		return
	}
	accounts, err := readLedgerAccounts(ctx, h.pool, chamaID)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, ledgerAccountsOutput{Items: accounts})
}

func (h *Handler) ListLedgerAccountEntries(c *gin.Context) {
	actor, ok := currentAccount(c)
	if !ok {
		return
	}
	chamaID, ok := pathUUID(c, "chama_id")
	if !ok {
		return
	}
	accountID, ok := pathUUID(c, "account_id")
	if !ok {
		return
	}
	limit := 25
	if raw := c.Query("limit"); raw != "" {
		value, err := strconv.Atoi(raw)
		if err != nil || value < 1 || value > 100 {
			c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "limit must be between 1 and 100"})
			return
		}
		limit = value
	}
	pageCursor, err := decodeCursor(c.Query("cursor"))
	if err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid ledger cursor"})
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
	account, err := readLedgerAccount(ctx, h.pool, chamaID, accountID)
	if err != nil {
		respondError(c, err)
		return
	}
	items, err := readAccountEntries(ctx, h.pool, chamaID, accountID, pageCursor, limit+1)
	if err != nil {
		respondError(c, err)
		return
	}
	hasMore := len(items) > limit
	if hasMore {
		items = items[:limit]
	}
	var next *string
	if hasMore && len(items) > 0 {
		last := items[len(items)-1]
		encoded := encodeCursor(last.CreatedAt, last.ID)
		next = &encoded
	}
	c.JSON(http.StatusOK, ledgerAccountEntriesOutput{
		Account: account, Items: items, NextCursor: next, HasMore: hasMore,
	})
}

func readLedgerTransactions(ctx context.Context, q queryer, chamaID string, after *cursor, limit int) ([]ledgerTransactionOutput, error) {
	query := `SELECT id::text, chama_id::text, source_type, source_id::text, description,
		posted_by_user_id::text, reverses_transaction_id::text, created_at
		FROM ledger_transactions WHERE chama_id = $1`
	args := []any{chamaID}
	if after != nil {
		args = append(args, after.CreatedAt, after.ID)
		query += ` AND (created_at, id) < ($2, $3)`
	}
	args = append(args, limit)
	query += ` ORDER BY created_at DESC, id DESC LIMIT $` + strconv.Itoa(len(args))
	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	results := make([]ledgerTransactionOutput, 0)
	for rows.Next() {
		var item ledgerTransactionOutput
		if err := rows.Scan(&item.ID, &item.ChamaID, &item.SourceType, &item.SourceID,
			&item.Description, &item.PostedByUserID, &item.ReversesTransactionID, &item.CreatedAt); err != nil {
			return nil, err
		}
		item.Entries = make([]ledgerEntryOutput, 0)
		results = append(results, item)
	}
	return results, rows.Err()
}

func readTransactionEntries(ctx context.Context, q queryer, chamaID, transactionID string) ([]ledgerEntryOutput, error) {
	rows, err := q.Query(ctx, `SELECT e.account_id::text, a.code, a.name, e.debit::text, e.credit::text
		FROM ledger_entries e JOIN ledger_accounts a ON a.id = e.account_id AND a.chama_id = e.chama_id
		WHERE e.chama_id = $1 AND e.transaction_id = $2 ORDER BY a.code, e.id`,
		chamaID, transactionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	results := make([]ledgerEntryOutput, 0)
	for rows.Next() {
		var entry ledgerEntryOutput
		if err := rows.Scan(&entry.AccountID, &entry.AccountCode, &entry.AccountName, &entry.Debit, &entry.Credit); err != nil {
			return nil, err
		}
		results = append(results, entry)
	}
	return results, rows.Err()
}

func readLedgerAccounts(ctx context.Context, q queryer, chamaID string) ([]ledgerAccountOutput, error) {
	rows, err := q.Query(ctx, `SELECT a.id::text, a.code, a.name, a.account_type::text, a.description,
		COALESCE(SUM(e.debit) - SUM(e.credit), 0)::text AS balance
		FROM ledger_accounts a
		LEFT JOIN ledger_entries e ON e.chama_id = a.chama_id AND e.account_id = a.id
		WHERE a.chama_id = $1
		GROUP BY a.id ORDER BY a.code, a.id`, chamaID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	results := make([]ledgerAccountOutput, 0)
	for rows.Next() {
		var item ledgerAccountOutput
		var balanceText string
		if err := rows.Scan(&item.ID, &item.Code, &item.Name, &item.AccountType, &item.Description, &balanceText); err != nil {
			return nil, err
		}
		balance, err := money.Parse(balanceText)
		if err != nil {
			return nil, err
		}
		item.Balance = balance.String()
		results = append(results, item)
	}
	return results, rows.Err()
}

func readLedgerAccount(ctx context.Context, q queryer, chamaID, accountID string) (ledgerAccountOutput, error) {
	var out ledgerAccountOutput
	err := q.QueryRow(ctx, `SELECT a.id::text, a.code, a.name, a.account_type::text, a.description,
		COALESCE((SELECT SUM(e.debit) - SUM(e.credit) FROM ledger_entries e
			WHERE e.chama_id = a.chama_id AND e.account_id = a.id), 0)::text AS balance
		FROM ledger_accounts a WHERE a.chama_id = $1 AND a.id = $2`,
		chamaID, accountID).Scan(&out.ID, &out.Code, &out.Name, &out.AccountType, &out.Description, &out.Balance)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, &apiError{status: http.StatusNotFound, detail: "Ledger account not found in this Chama"}
	}
	if err != nil {
		return out, err
	}
	balance, err := money.Parse(out.Balance)
	if err != nil {
		return out, err
	}
	out.Balance = balance.String()
	return out, nil
}

func readAccountEntries(ctx context.Context, q queryer, chamaID, accountID string, after *cursor, limit int) ([]ledgerAccountEntryOutput, error) {
	query := `SELECT e.id::text, e.transaction_id::text, t.source_type, t.source_id::text,
		t.description, e.debit::text, e.credit::text, e.created_at
		FROM ledger_entries e JOIN ledger_transactions t ON t.id = e.transaction_id AND t.chama_id = e.chama_id
		WHERE e.chama_id = $1 AND e.account_id = $2`
	args := []any{chamaID, accountID}
	if after != nil {
		args = append(args, after.CreatedAt, after.ID)
		query += ` AND (e.created_at, e.id) > ($3, $4)`
	}
	args = append(args, limit)
	query += ` ORDER BY e.created_at ASC, e.id ASC LIMIT $` + strconv.Itoa(len(args))
	rows, err := q.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	results := make([]ledgerAccountEntryOutput, 0)
	for rows.Next() {
		var item ledgerAccountEntryOutput
		if err := rows.Scan(&item.ID, &item.TransactionID, &item.SourceType, &item.SourceID,
			&item.Description, &item.Debit, &item.Credit, &item.CreatedAt); err != nil {
			return nil, err
		}
		results = append(results, item)
	}
	return results, rows.Err()
}

func decodeCursor(value string) (*cursor, error) {
	if value == "" {
		return nil, nil
	}
	raw, err := base64.URLEncoding.DecodeString(value)
	if err != nil {
		raw, err = base64.RawURLEncoding.DecodeString(value)
	}
	if err != nil {
		return nil, err
	}
	var payload struct {
		Time string `json:"t"`
		ID   string `json:"i"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, err
	}
	createdAt, err := time.Parse(time.RFC3339Nano, payload.Time)
	if err != nil {
		return nil, err
	}
	if _, err := uuid.Parse(payload.ID); err != nil {
		return nil, err
	}
	return &cursor{CreatedAt: createdAt, ID: payload.ID}, nil
}

func encodeCursor(createdAt time.Time, id string) string {
	raw, _ := json.Marshal(struct {
		Time string `json:"t"`
		ID   string `json:"i"`
	}{Time: createdAt.Format(time.RFC3339Nano), ID: id})
	return base64.URLEncoding.EncodeToString(raw)
}
