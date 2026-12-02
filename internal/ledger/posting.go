package ledger

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/Thorium234/goChama/internal/money"
)

type Line struct {
	AccountID string       `json:"account_id"`
	Debit     money.Amount `json:"debit"`
	Credit    money.Amount `json:"credit"`
}

type Posting struct {
	ChamaID     string `json:"chama_id"`
	SourceType  string `json:"source_type"`
	SourceID    string `json:"source_id"`
	Description string `json:"description"`
	Lines       []Line `json:"lines"`
}

func Validate(posting Posting) error {
	if posting.ChamaID == "" || posting.SourceType == "" || posting.SourceID == "" {
		return errors.New("Chama and source identity are required")
	}
	if len(posting.Lines) < 2 {
		return errors.New("a ledger posting requires at least two lines")
	}
	var debits, credits money.Amount
	hasDebit, hasCredit := false, false
	for i, line := range posting.Lines {
		if line.AccountID == "" {
			return fmt.Errorf("line %d has no account", i)
		}
		if line.Debit.IsNegative() || line.Credit.IsNegative() {
			return fmt.Errorf("line %d contains a negative amount", i)
		}
		if (line.Debit.IsPositive() && line.Credit.IsPositive()) || (!line.Debit.IsPositive() && !line.Credit.IsPositive()) {
			return fmt.Errorf("line %d must have exactly one positive side", i)
		}
		var err error
		debits, err = debits.Add(line.Debit)
		if err != nil {
			return err
		}
		credits, err = credits.Add(line.Credit)
		if err != nil {
			return err
		}
		hasDebit = hasDebit || line.Debit.IsPositive()
		hasCredit = hasCredit || line.Credit.IsPositive()
	}
	if !hasDebit || !hasCredit || debits != credits {
		return errors.New("ledger posting must contain both sides and balance exactly")
	}
	return nil
}

// Fingerprint normalizes monetary values to cents, then hashes the complete
// event identity and payload for durable idempotency conflict detection.
func Fingerprint(posting Posting) (string, error) {
	if err := Validate(posting); err != nil {
		return "", err
	}
	encoded, err := json.Marshal(posting)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:]), nil
}

func MatchesRetry(existing, retry Posting) (bool, error) {
	existingHash, err := Fingerprint(existing)
	if err != nil {
		return false, err
	}
	retryHash, err := Fingerprint(retry)
	if err != nil {
		return false, err
	}
	return existingHash == retryHash, nil
}
