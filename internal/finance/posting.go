package finance

import (
	"context"
	"errors"
	"fmt"
	"sort"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"github.com/Thorium234/goChama/internal/ledger"
	"github.com/Thorium234/goChama/internal/money"
)

type postingLine struct {
	AccountID string
	Debit     money.Amount
	Credit    money.Amount
}

type storedLine struct {
	accountID string
	debit     money.Amount
	credit    money.Amount
}

func postLedger(
	ctx context.Context,
	tx pgx.Tx,
	actorID, chamaID, sourceType, sourceID string,
	description *string,
	reversesID *string,
	lines []postingLine,
) (string, error) {
	posting := ledger.Posting{
		ChamaID: chamaID, SourceType: sourceType, SourceID: sourceID,
		Lines: make([]ledger.Line, 0, len(lines)),
	}
	if description != nil {
		posting.Description = *description
	}
	for _, line := range lines {
		posting.Lines = append(posting.Lines, ledger.Line{
			AccountID: line.AccountID, Debit: line.Debit, Credit: line.Credit,
		})
	}
	if err := ledger.Validate(posting); err != nil {
		return "", &apiError{status: 400, detail: err.Error()}
	}
	if _, err := uuid.Parse(sourceID); err != nil {
		return "", &apiError{status: 400, detail: "Ledger source ID must be a UUID"}
	}
	if _, err := uuid.Parse(chamaID); err != nil {
		return "", &apiError{status: 400, detail: "Invalid Chama ID"}
	}
	for _, line := range lines {
		var exists bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(
			SELECT 1 FROM ledger_accounts WHERE id = $1 AND chama_id = $2)`,
			line.AccountID, chamaID).Scan(&exists); err != nil {
			return "", err
		}
		if !exists {
			return "", &apiError{status: 400, detail: "Ledger entry references an account that does not exist in this Chama"}
		}
	}
	if reversesID == nil && sourceType == "LEDGER_REVERSAL" {
		return "", &apiError{status: 400, detail: "A ledger reversal must reference the transaction it reverses"}
	}
	if reversesID != nil {
		if sourceType != "LEDGER_REVERSAL" {
			return "", &apiError{status: 400, detail: "A reversal reference requires the approved reversal source type"}
		}
		var targetSource string
		var targetReverses *string
		err := tx.QueryRow(ctx, `SELECT source_type, reverses_transaction_id::text
			FROM ledger_transactions WHERE chama_id = $1 AND id = $2 FOR UPDATE`,
			chamaID, *reversesID).Scan(&targetSource, &targetReverses)
		if errors.Is(err, pgx.ErrNoRows) {
			return "", &apiError{status: 400, detail: "Ledger transaction to reverse does not exist in this Chama"}
		}
		if err != nil {
			return "", err
		}
		if targetReverses != nil {
			return "", &apiError{status: 400, detail: "A reversal transaction cannot be reversed"}
		}
		var reversed bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS(
			SELECT 1 FROM ledger_transactions WHERE reverses_transaction_id = $1)`, *reversesID).Scan(&reversed); err != nil {
			return "", err
		}
		if reversed {
			return "", &apiError{status: 409, detail: "This ledger transaction has already been reversed"}
		}
	}
	existingID, existing, err := findLedgerBySource(ctx, tx, sourceType, sourceID)
	if err != nil {
		return "", err
	}
	if existingID != "" {
		if err := matchExistingPosting(existing, chamaID, description, reversesID, lines); err != nil {
			return "", err
		}
		return existingID, nil
	}

	transactionID := uuid.NewString()
	var returnedID string
	err = tx.QueryRow(ctx, `INSERT INTO ledger_transactions
		(id, chama_id, source_type, source_id, description, posted_by_user_id,
		 reverses_transaction_id, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, now())
		ON CONFLICT (source_type, source_id) DO NOTHING
		RETURNING id::text`,
		transactionID, chamaID, sourceType, sourceID, description, actorID, reversesID).Scan(&returnedID)
	if errors.Is(err, pgx.ErrNoRows) {
		existingID, existing, err = findLedgerBySource(ctx, tx, sourceType, sourceID)
		if err != nil {
			return "", err
		}
		if existingID == "" {
			return "", &apiError{status: 409, detail: "Ledger transaction conflicts with an existing source reference"}
		}
		if err := matchExistingPosting(existing, chamaID, description, reversesID, lines); err != nil {
			return "", err
		}
		return existingID, nil
	}
	if err != nil {
		return "", err
	}
	for _, line := range lines {
		if _, err := tx.Exec(ctx, `INSERT INTO ledger_entries
			(id, chama_id, transaction_id, account_id, debit, credit, created_at)
			VALUES ($1, $2, $3, $4, $5::numeric, $6::numeric, now())`,
			uuid.NewString(), chamaID, returnedID, line.AccountID,
			line.Debit.String(), line.Credit.String()); err != nil {
			return "", err
		}
	}
	return returnedID, nil
}

type existingPosting struct {
	chamaID     string
	description *string
	reversesID  *string
	lines       []storedLine
}

func findLedgerBySource(ctx context.Context, tx pgx.Tx, sourceType, sourceID string) (string, existingPosting, error) {
	var id string
	var existing existingPosting
	err := tx.QueryRow(ctx, `SELECT id::text, chama_id::text, description, reverses_transaction_id::text
		FROM ledger_transactions WHERE source_type = $1 AND source_id = $2`,
		sourceType, sourceID).Scan(&id, &existing.chamaID, &existing.description, &existing.reversesID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", existing, nil
	}
	if err != nil {
		return "", existing, err
	}
	rows, err := tx.Query(ctx, `SELECT account_id::text, debit::text, credit::text
		FROM ledger_entries WHERE transaction_id = $1 ORDER BY account_id, id`, id)
	if err != nil {
		return "", existing, err
	}
	defer rows.Close()
	for rows.Next() {
		var line storedLine
		var debit, credit string
		if err := rows.Scan(&line.accountID, &debit, &credit); err != nil {
			return "", existing, err
		}
		line.debit, err = money.Parse(debit)
		if err != nil {
			return "", existing, err
		}
		line.credit, err = money.Parse(credit)
		if err != nil {
			return "", existing, err
		}
		existing.lines = append(existing.lines, line)
	}
	if err := rows.Err(); err != nil {
		return "", existing, err
	}
	return id, existing, nil
}

func matchExistingPosting(existing existingPosting, chamaID string, description *string, reversesID *string, lines []postingLine) error {
	if existing.chamaID != chamaID {
		return &apiError{status: 409, detail: "This source reference was already posted to another Chama"}
	}
	if !equalNullableString(existing.description, description) {
		return &apiError{status: 409, detail: "This source reference was already posted with a different description"}
	}
	if !equalNullableString(existing.reversesID, reversesID) {
		return &apiError{status: 409, detail: "This source reference was already posted with a different reversal reference"}
	}
	requested := make([]storedLine, len(lines))
	for i, line := range lines {
		requested[i] = storedLine{accountID: line.AccountID, debit: line.Debit, credit: line.Credit}
	}
	sortLines(existing.lines)
	sortLines(requested)
	if len(existing.lines) != len(requested) {
		return &apiError{status: 409, detail: "This source reference was already posted with different ledger entries"}
	}
	for i := range requested {
		if existing.lines[i] != requested[i] {
			return &apiError{status: 409, detail: "This source reference was already posted with different ledger entries"}
		}
	}
	return nil
}

func sortLines(lines []storedLine) {
	sort.Slice(lines, func(i, j int) bool {
		if lines[i].accountID != lines[j].accountID {
			return lines[i].accountID < lines[j].accountID
		}
		if lines[i].debit != lines[j].debit {
			return lines[i].debit < lines[j].debit
		}
		return lines[i].credit < lines[j].credit
	})
}

func equalNullableString(left, right *string) bool {
	if left == nil || right == nil {
		return left == nil && right == nil
	}
	return *left == *right
}

func reverseLedger(ctx context.Context, tx pgx.Tx, actorID, chamaID, transactionID, description string) (string, error) {
	var sourceType string
	var reversesID *string
	err := tx.QueryRow(ctx, `SELECT source_type, reverses_transaction_id::text
		FROM ledger_transactions WHERE id = $1 AND chama_id = $2 FOR UPDATE`,
		transactionID, chamaID).Scan(&sourceType, &reversesID)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", &apiError{status: 400, detail: "Ledger transaction not found in this Chama"}
	}
	if err != nil {
		return "", err
	}
	if reversesID != nil {
		return "", &apiError{status: 400, detail: "A reversal transaction cannot be reversed"}
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS(
		SELECT 1 FROM ledger_transactions WHERE reverses_transaction_id = $1)`,
		transactionID).Scan(&exists); err != nil {
		return "", err
	}
	if exists {
		return "", &apiError{status: 409, detail: "This ledger transaction has already been reversed"}
	}
	rows, err := tx.Query(ctx, `SELECT account_id::text, debit::text, credit::text
		FROM ledger_entries WHERE transaction_id = $1 ORDER BY account_id, id`, transactionID)
	if err != nil {
		return "", err
	}
	var lines []postingLine
	for rows.Next() {
		var accountID, debitText, creditText string
		if err := rows.Scan(&accountID, &debitText, &creditText); err != nil {
			rows.Close()
			return "", err
		}
		debit, err := money.Parse(debitText)
		if err != nil {
			rows.Close()
			return "", err
		}
		credit, err := money.Parse(creditText)
		if err != nil {
			rows.Close()
			return "", err
		}
		lines = append(lines, postingLine{AccountID: accountID, Debit: credit, Credit: debit})
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return "", err
	}
	rows.Close()
	reversalDescription := description
	targetID := transactionID
	return postLedger(ctx, tx, actorID, chamaID, "LEDGER_REVERSAL", transactionID,
		&reversalDescription, &targetID, lines)
}

func accountID(ctx context.Context, q queryer, chamaID, code string) (string, error) {
	var id string
	err := q.QueryRow(ctx, `SELECT id::text FROM ledger_accounts WHERE chama_id = $1 AND code = $2`,
		chamaID, code).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", &apiError{status: 400, detail: fmt.Sprintf("The default ledger account %s is missing for this Chama", code)}
	}
	return id, err
}
