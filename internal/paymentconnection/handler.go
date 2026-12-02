package paymentconnection

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/Thorium234/goChama/internal/audit"
	"github.com/Thorium234/goChama/internal/auth"
	"github.com/Thorium234/goChama/internal/config"
)

type database interface {
	Begin(context.Context) (pgx.Tx, error)
	QueryRow(context.Context, string, ...any) pgx.Row
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

type Handler struct {
	db         database
	cfg        config.Config
	cipher     *credentialCipher
	providers  map[string]providerAdapter
	validLimit *connectionLimiter
	c2bLimit   *connectionLimiter
}

type apiError struct {
	status int
	detail string
}

func (e *apiError) Error() string { return e.detail }

type connectionOutput struct {
	ID                      string     `json:"id"`
	ChamaID                 string     `json:"chama_id"`
	ProviderCode            string     `json:"provider_code"`
	Environment             string     `json:"environment"`
	Status                  string     `json:"status"`
	MaskedAccountIdentifier string     `json:"masked_account_identifier"`
	EncryptionKeyVersion    int        `json:"encryption_key_version"`
	CredentialVersion       int        `json:"credential_version"`
	LastValidatedAt         *time.Time `json:"last_validated_at"`
	LastValidationErrorCode *string    `json:"last_validation_error_code"`
	CreatedByUserID         string     `json:"created_by_user_id"`
	UpdatedByUserID         string     `json:"updated_by_user_id"`
	CreatedAt               time.Time  `json:"created_at"`
	UpdatedAt               time.Time  `json:"updated_at"`
}

type storedConnection struct {
	connectionOutput
	EncryptedCredentials string
}

type createInput struct {
	ProviderCode string            `json:"provider_code"`
	Environment  string            `json:"environment"`
	Credentials  map[string]string `json:"credentials"`
}

type replaceInput struct {
	Credentials map[string]string `json:"credentials"`
}

type registerC2BInput struct {
	ResponseType string `json:"response_type"`
}

func NewHandler(db database, cfg config.Config) *Handler {
	timeout := cfg.ProviderHTTPTimeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	return &Handler{
		db:     db,
		cfg:    cfg,
		cipher: newCredentialCipher(cfg),
		providers: map[string]providerAdapter{
			"DARAJA:SANDBOX":    newDarajaProvider("SANDBOX", timeout),
			"DARAJA:PRODUCTION": newDarajaProvider("PRODUCTION", timeout),
		},
		validLimit: newConnectionLimiter(cfg.PaymentValidatePerMinuteLimit, time.Minute),
		c2bLimit:   newConnectionLimiter(cfg.PaymentValidatePerMinuteLimit, time.Minute),
	}
}

func (h *Handler) Create(c *gin.Context) {
	var input createInput
	if err := c.ShouldBindJSON(&input); err != nil || input.Credentials == nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid payment connection request"})
		return
	}
	if !validProviderEnvironment(input.ProviderCode, input.Environment) || validateCredentials(input.ProviderCode, input.Credentials) != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid payment provider credentials"})
		return
	}
	actor, ok := auth.UserFromContext(c)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{"detail": "Not authenticated"})
		return
	}
	chamaID, err := parseUUID(c.Param("chama_id"), "Chama ID")
	if err != nil {
		respondError(c, err)
		return
	}
	ctx, cancel := dbContext(c)
	defer cancel()
	if _, err := authorizeChama(ctx, h.db, actor, chamaID.String(), true, true); err != nil {
		respondError(c, err)
		return
	}
	provider, supported := h.providers[providerKey(input.ProviderCode, input.Environment)]
	if !supported {
		respondError(c, &apiError{status: http.StatusBadRequest, detail: "This payment provider is not supported"})
		return
	}
	connectionID := uuid.New()
	masked := provider.MaskedAccountIdentifier(input.Credentials)
	encrypted, err := h.cipher.seal(input.Credentials, connectionID, chamaID, input.ProviderCode, input.Environment, 1)
	if err != nil {
		respondError(c, &apiError{status: http.StatusInternalServerError, detail: "Credential encryption is unavailable"})
		return
	}
	tx, err := h.db.Begin(ctx)
	if err != nil {
		respondError(c, err)
		return
	}
	defer tx.Rollback(ctx)
	now := time.Now().UTC()
	_, err = tx.Exec(ctx, `INSERT INTO payment_connections
		(id, chama_id, provider_code, environment, status, encrypted_credentials,
		 encryption_key_version, credential_version, masked_account_identifier,
		 created_by_user_id, updated_by_user_id, created_at, updated_at)
		VALUES ($1, $2, $3, $4, 'PENDING_VALIDATION', $5, $6, 1, $7, $8, $8, $9, $9)`,
		connectionID, chamaID, input.ProviderCode, input.Environment, encrypted,
		h.cfg.CredentialEncryptionKeyVersion, masked, actor.ID, now)
	if err != nil {
		respondError(c, err)
		return
	}
	if err = h.recordLifecycleAudit(ctx, tx, connectionID, actor.ID, "CREATED", nil, stringPtr("PENDING_VALIDATION"), 1); err != nil {
		respondError(c, err)
		return
	}
	if err = h.recordBusinessAudit(ctx, tx, c, actor, chamaID, "payment_connection.created", connectionID.String(), map[string]string{
		"provider": input.ProviderCode, "environment": input.Environment,
	}); err != nil {
		respondError(c, err)
		return
	}
	if err = tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	out, err := h.getOutput(ctx, h.db, chamaID, connectionID)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusCreated, out)
}

func (h *Handler) List(c *gin.Context) {
	_, chamaID, ctx, cancel, err := h.authorizedRequest(c, false, false)
	if err != nil {
		respondError(c, err)
		return
	}
	defer cancel()
	limit, hasLimit, err := parseOptionalIntQuery(c, "limit")
	if err != nil || (hasLimit && (limit < 1 || limit > 500)) {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "limit must be between 1 and 500"})
		return
	}
	offset, err := parseIntQuery(c, "offset", 0)
	if err != nil || offset < 0 {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "offset must be greater than or equal to zero"})
		return
	}
	query := `SELECT ` + outputColumns + ` FROM payment_connections
		WHERE chama_id = $1 ORDER BY created_at DESC, id DESC`
	args := []any{chamaID}
	if hasLimit {
		query += ` LIMIT $2 OFFSET $3`
		args = append(args, limit, offset)
	} else if offset > 0 {
		query += ` OFFSET $2`
		args = append(args, offset)
	}
	rows, err := h.db.Query(ctx, query, args...)
	if err != nil {
		respondError(c, err)
		return
	}
	defer rows.Close()
	output := make([]connectionOutput, 0)
	for rows.Next() {
		row, err := scanOutput(rows)
		if err != nil {
			respondError(c, err)
			return
		}
		output = append(output, row)
	}
	if err := rows.Err(); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, output)
}

func (h *Handler) Get(c *gin.Context) {
	_, chamaID, ctx, cancel, err := h.authorizedRequest(c, false, false)
	if err != nil {
		respondError(c, err)
		return
	}
	defer cancel()
	connectionID, err := parseUUID(c.Param("connection_id"), "connection ID")
	if err != nil {
		respondError(c, err)
		return
	}
	out, err := h.getOutput(ctx, h.db, chamaID, connectionID)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

func (h *Handler) Replace(c *gin.Context) {
	var input replaceInput
	if err := c.ShouldBindJSON(&input); err != nil || input.Credentials == nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid payment connection credentials"})
		return
	}
	actor, chamaID, ctx, cancel, err := h.authorizedRequest(c, true, true)
	if err != nil {
		respondError(c, err)
		return
	}
	defer cancel()
	connectionID, err := parseUUID(c.Param("connection_id"), "connection ID")
	if err != nil {
		respondError(c, err)
		return
	}
	tx, err := h.db.Begin(ctx)
	if err != nil {
		respondError(c, err)
		return
	}
	defer tx.Rollback(ctx)
	record, err := h.getStored(ctx, tx, chamaID, connectionID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	if err := validateCredentials(record.ProviderCode, input.Credentials); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid payment provider credentials"})
		return
	}
	provider, supported := h.providers[providerKey(record.ProviderCode, record.Environment)]
	if !supported {
		respondError(c, &apiError{status: http.StatusBadRequest, detail: "This payment provider is not supported"})
		return
	}
	nextVersion := record.CredentialVersion + 1
	encrypted, err := h.cipher.seal(input.Credentials, connectionID, chamaID, record.ProviderCode, record.Environment, nextVersion)
	if err != nil {
		respondError(c, &apiError{status: http.StatusInternalServerError, detail: "Credential encryption is unavailable"})
		return
	}
	now := time.Now().UTC()
	previousStatus := record.Status
	_, err = tx.Exec(ctx, `UPDATE payment_connections SET
		encrypted_credentials = $3, encryption_key_version = $4, credential_version = $5,
		masked_account_identifier = $6, last_validation_error_code = NULL,
		status = 'PENDING_VALIDATION', updated_by_user_id = $7, updated_at = $8
		WHERE id = $1 AND chama_id = $2`,
		connectionID, chamaID, encrypted, h.cfg.CredentialEncryptionKeyVersion,
		nextVersion, provider.MaskedAccountIdentifier(input.Credentials), actor.ID, now)
	if err != nil {
		respondError(c, err)
		return
	}
	if err = h.recordLifecycleAudit(ctx, tx, connectionID, actor.ID, "CREDENTIALS_REPLACED", stringPtr(previousStatus), stringPtr("PENDING_VALIDATION"), nextVersion); err != nil {
		respondError(c, err)
		return
	}
	if err = h.recordBusinessAudit(ctx, tx, c, actor, chamaID, "payment_connection.credentials_replaced", connectionID.String(), map[string]int{"credential_version": nextVersion}); err != nil {
		respondError(c, err)
		return
	}
	if err = tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	out, err := h.getOutput(ctx, h.db, chamaID, connectionID)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

func (h *Handler) Validate(c *gin.Context) {
	actor, chamaID, ctx, cancel, err := h.authorizedRequest(c, false, false)
	if err != nil {
		respondError(c, err)
		return
	}
	defer cancel()
	connectionID, err := parseUUID(c.Param("connection_id"), "connection ID")
	if err != nil {
		respondError(c, err)
		return
	}
	record, err := h.getStored(ctx, h.db, chamaID, connectionID, false)
	if err != nil {
		respondError(c, err)
		return
	}
	if record.Status == "ACTIVE" {
		respondError(c, &apiError{status: http.StatusBadRequest, detail: "Payment connection is already active"})
		return
	}
	if !h.validLimit.allow(connectionID.String()) {
		respondError(c, &apiError{status: http.StatusTooManyRequests, detail: "Too many validation attempts for this connection; try again shortly"})
		return
	}
	cancel()
	providerCtx, providerCancel := context.WithTimeout(c.Request.Context(), h.providerTimeout())
	provider, supported := h.providers[providerKey(record.ProviderCode, record.Environment)]
	result := validationResult{Valid: false, ErrorCode: "PROVIDER_UNSUPPORTED"}
	if supported {
		payload, decryptErr := h.cipher.open(record.EncryptedCredentials, connectionID, chamaID, record.ProviderCode, record.Environment, record.CredentialVersion)
		if decryptErr != nil {
			result.ErrorCode = "DECRYPT_FAILED"
		} else {
			result = provider.ValidateCredentials(providerCtx, payload)
		}
	}
	providerCancel()
	ctx, cancel = dbContext(c)
	defer cancel()
	tx, err := h.db.Begin(ctx)
	if err != nil {
		respondError(c, err)
		return
	}
	defer tx.Rollback(ctx)
	locked, err := h.getStored(ctx, tx, chamaID, connectionID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	if locked.CredentialVersion != record.CredentialVersion || locked.Status != record.Status {
		respondError(c, &apiError{status: http.StatusConflict, detail: "Payment connection changed while validation was in progress"})
		return
	}
	wasDisabled := locked.Status == "DISABLED"
	newStatus := locked.Status
	if !wasDisabled {
		if result.Valid {
			newStatus = "ACTIVE"
		} else {
			newStatus = "INVALID"
		}
	}
	errorCode := result.ErrorCode
	if result.Valid {
		errorCode = ""
	} else if errorCode == "" {
		errorCode = "VALIDATION_FAILED"
	}
	now := time.Now().UTC()
	masked := locked.MaskedAccountIdentifier
	if result.Valid && result.MaskedAccountIdentifier != "" {
		masked = result.MaskedAccountIdentifier
	}
	_, err = tx.Exec(ctx, `UPDATE payment_connections SET status = $3,
		last_validated_at = $4, last_validation_error_code = NULLIF($5, ''),
		masked_account_identifier = $6, updated_by_user_id = $7, updated_at = $4
		WHERE id = $1 AND chama_id = $2`,
		connectionID, chamaID, newStatus, now, errorCode, masked, actor.ID)
	if err != nil {
		respondError(c, err)
		return
	}
	action := "VALIDATED"
	if wasDisabled {
		action = "TESTED"
	}
	if err = h.recordLifecycleAudit(ctx, tx, connectionID, actor.ID, action, stringPtr(locked.Status), stringPtr(newStatus), locked.CredentialVersion); err != nil {
		respondError(c, err)
		return
	}
	if err = h.recordBusinessAudit(ctx, tx, c, actor, chamaID, "payment_connection.validated", connectionID.String(), map[string]string{"status": newStatus}); err != nil {
		respondError(c, err)
		return
	}
	if newStatus == "ACTIVE" && !wasDisabled {
		if err = h.recordBusinessAudit(ctx, tx, c, actor, chamaID, "payment_connection.enabled", connectionID.String(), nil); err != nil {
			respondError(c, err)
			return
		}
	}
	if err = tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	out, err := h.getOutput(ctx, h.db, chamaID, connectionID)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

func (h *Handler) Disable(c *gin.Context) {
	actor, chamaID, ctx, cancel, err := h.authorizedRequest(c, true, true)
	if err != nil {
		respondError(c, err)
		return
	}
	defer cancel()
	connectionID, err := parseUUID(c.Param("connection_id"), "connection ID")
	if err != nil {
		respondError(c, err)
		return
	}
	tx, err := h.db.Begin(ctx)
	if err != nil {
		respondError(c, err)
		return
	}
	defer tx.Rollback(ctx)
	record, err := h.getStored(ctx, tx, chamaID, connectionID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	if record.Status == "DISABLED" {
		if err := tx.Commit(ctx); err != nil {
			respondError(c, err)
			return
		}
		c.JSON(http.StatusOK, record.connectionOutput)
		return
	}
	now := time.Now().UTC()
	_, err = tx.Exec(ctx, `UPDATE payment_connections SET status = 'DISABLED',
		updated_by_user_id = $3, updated_at = $4 WHERE id = $1 AND chama_id = $2`,
		connectionID, chamaID, actor.ID, now)
	if err != nil {
		respondError(c, err)
		return
	}
	if err = h.recordLifecycleAudit(ctx, tx, connectionID, actor.ID, "DISABLED", stringPtr(record.Status), stringPtr("DISABLED"), record.CredentialVersion); err != nil {
		respondError(c, err)
		return
	}
	if err = h.recordBusinessAudit(ctx, tx, c, actor, chamaID, "payment_connection.disabled", connectionID.String(), map[string]string{"previous_status": record.Status}); err != nil {
		respondError(c, err)
		return
	}
	if err = tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	out, err := h.getOutput(ctx, h.db, chamaID, connectionID)
	if err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, out)
}

func (h *Handler) Delete(c *gin.Context) {
	actor, chamaID, ctx, cancel, err := h.authorizedRequest(c, true, true)
	if err != nil {
		respondError(c, err)
		return
	}
	defer cancel()
	connectionID, err := parseUUID(c.Param("connection_id"), "connection ID")
	if err != nil {
		respondError(c, err)
		return
	}
	tx, err := h.db.Begin(ctx)
	if err != nil {
		respondError(c, err)
		return
	}
	defer tx.Rollback(ctx)
	record, err := h.getStored(ctx, tx, chamaID, connectionID, true)
	if err != nil {
		respondError(c, err)
		return
	}
	var hasHistory bool
	err = tx.QueryRow(ctx, `SELECT
		EXISTS(SELECT 1 FROM payment_attempts WHERE connection_id = $1)
		OR EXISTS(SELECT 1 FROM payment_events WHERE connection_id = $1)`, connectionID).Scan(&hasHistory)
	if err != nil {
		respondError(c, err)
		return
	}
	if hasHistory {
		respondError(c, &apiError{status: http.StatusConflict, detail: "This connection has payment history and cannot be deleted; disable it instead"})
		return
	}
	if err = h.recordLifecycleAudit(ctx, tx, connectionID, actor.ID, "DELETED", stringPtr(record.Status), nil, record.CredentialVersion); err != nil {
		respondError(c, err)
		return
	}
	if err = h.recordBusinessAudit(ctx, tx, c, actor, chamaID, "payment_connection.deleted", connectionID.String(), map[string]string{"status": record.Status}); err != nil {
		respondError(c, err)
		return
	}
	if _, err = tx.Exec(ctx, `DELETE FROM payment_connections WHERE id = $1 AND chama_id = $2`, connectionID, chamaID); err != nil {
		respondError(c, err)
		return
	}
	if err = tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	c.Status(http.StatusNoContent)
}

func (h *Handler) RegisterC2BURLs(c *gin.Context) {
	var input registerC2BInput
	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "Invalid C2B Register-URL request"})
		return
	}
	if input.ResponseType == "" {
		input.ResponseType = "Completed"
	}
	if input.ResponseType != "Completed" && input.ResponseType != "Cancelled" {
		c.JSON(http.StatusUnprocessableEntity, gin.H{"detail": "response_type must be Completed or Cancelled"})
		return
	}
	actor, chamaID, ctx, cancel, err := h.authorizedRequest(c, true, true)
	if err != nil {
		respondError(c, err)
		return
	}
	defer cancel()
	connectionID, err := parseUUID(c.Param("connection_id"), "connection ID")
	if err != nil {
		respondError(c, err)
		return
	}
	record, err := h.getStored(ctx, h.db, chamaID, connectionID, false)
	if err != nil {
		respondError(c, err)
		return
	}
	if record.ProviderCode != "DARAJA" {
		respondError(c, &apiError{status: http.StatusBadRequest, detail: "C2B Register-URL activation is only supported for Daraja"})
		return
	}
	if !h.c2bLimit.allow(connectionID.String()) {
		respondError(c, &apiError{status: http.StatusTooManyRequests, detail: "Too many register-url attempts for this connection; try again shortly"})
		return
	}
	provider := h.providers[providerKey(record.ProviderCode, record.Environment)]
	payload, err := h.cipher.open(record.EncryptedCredentials, connectionID, chamaID, record.ProviderCode, record.Environment, record.CredentialVersion)
	if err != nil {
		respondError(c, &apiError{status: http.StatusBadRequest, detail: "Connection credentials could not be decrypted"})
		return
	}
	token := callbackToken(h.cfg.CredentialEncryptionKeyEncoded, connectionID, record.ProviderCode, record.Environment)
	base := strings.TrimRight(h.cfg.PublicBaseURL, "/")
	prefix := "/" + strings.Trim(h.cfg.APIV1Prefix, "/")
	validationURL := fmt.Sprintf("%s%s/payments/c2b/validate/%s?token=%s", base, prefix, connectionID, token)
	confirmationURL := fmt.Sprintf("%s%s/payments/c2b/confirm/%s?token=%s", base, prefix, connectionID, token)
	cancel()
	providerCtx, providerCancel := context.WithTimeout(c.Request.Context(), h.providerTimeout())
	result, err := provider.RegisterC2BURLs(providerCtx, payload, c2bRegisterRequest{
		ShortCode: payload["short_code"], ValidationURL: validationURL,
		ConfirmationURL: confirmationURL, ResponseType: input.ResponseType,
	})
	providerCancel()
	if err != nil {
		var providerErr *providerError
		code := "C2B_REGISTER_FAILED"
		if errors.As(err, &providerErr) {
			code = providerErr.code
		}
		respondError(c, &apiError{status: http.StatusBadRequest, detail: fmt.Sprintf("C2B Register-URL was rejected by the provider (%s); the shortcode still answers the old URLs", code)})
		return
	}
	ctx, cancel = dbContext(c)
	defer cancel()
	tx, err := h.db.Begin(ctx)
	if err != nil {
		respondError(c, err)
		return
	}
	defer tx.Rollback(ctx)
	if err = h.recordBusinessAudit(ctx, tx, c, actor, chamaID, "c2b.registration", connectionID.String(), map[string]bool{"accepted": result.Accepted}); err != nil {
		respondError(c, err)
		return
	}
	if err = tx.Commit(ctx); err != nil {
		respondError(c, err)
		return
	}
	c.JSON(http.StatusOK, gin.H{
		"accepted": result.Accepted, "response_code": result.ResponseCode,
		"response_description": result.ResponseDescription,
		"validation_url":       validationURL, "confirmation_url": confirmationURL,
	})
}

func (h *Handler) authorizedRequest(c *gin.Context, write, chair bool) (auth.Account, uuid.UUID, context.Context, context.CancelFunc, error) {
	actor, ok := auth.UserFromContext(c)
	if !ok {
		return auth.Account{}, uuid.Nil, nil, nil, &apiError{status: http.StatusUnauthorized, detail: "Not authenticated"}
	}
	chamaID, err := parseUUID(c.Param("chama_id"), "Chama ID")
	if err != nil {
		return auth.Account{}, uuid.Nil, nil, nil, err
	}
	ctx, cancel := dbContext(c)
	_, err = authorizeChama(ctx, h.db, actor, chamaID.String(), write, chair)
	if err != nil {
		cancel()
		return auth.Account{}, uuid.Nil, nil, nil, err
	}
	return actor, chamaID, ctx, cancel, nil
}

func authorizeChama(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, actor auth.Account, chamaID string, write, chair bool) ([]string, error) {
	var status string
	err := q.QueryRow(ctx, `SELECT status::text FROM chamas WHERE id = $1`, chamaID).Scan(&status)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &apiError{status: http.StatusNotFound, detail: "Chama not found"}
	}
	if err != nil {
		return nil, err
	}
	if actor.MemberID == nil {
		return nil, &apiError{status: http.StatusForbidden, detail: "You are not an active member of this Chama"}
	}
	var roles []string
	err = q.QueryRow(ctx, `SELECT COALESCE(array_agg(r.name ORDER BY r.name)
		FILTER (WHERE r.name IS NOT NULL), ARRAY[]::text[])
		FROM memberships m
		LEFT JOIN membership_roles mr ON mr.membership_id = m.id
		LEFT JOIN roles r ON r.id = mr.role_id
		WHERE m.chama_id = $1 AND m.member_id = $2 AND m.status = 'ACTIVE'
		GROUP BY m.id`, chamaID, *actor.MemberID).Scan(&roles)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, &apiError{status: http.StatusForbidden, detail: "You are not an active member of this Chama"}
	}
	if err != nil {
		return nil, err
	}
	if write && status != "ACTIVE" {
		return nil, &apiError{status: http.StatusBadRequest, detail: "This Chama is read-only until a platform administrator activates it"}
	}
	if chair && !hasRole(roles, "CHAIRPERSON") {
		return nil, &apiError{status: http.StatusForbidden, detail: "This action requires the CHAIRPERSON role"}
	}
	return roles, nil
}

const outputColumns = `id::text, chama_id::text, provider_code::text, environment::text,
	status::text, masked_account_identifier, encryption_key_version, credential_version,
	last_validated_at, last_validation_error_code, created_by_user_id::text,
	updated_by_user_id::text, created_at, updated_at`

func (h *Handler) getOutput(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, chamaID, connectionID uuid.UUID) (connectionOutput, error) {
	var out connectionOutput
	err := q.QueryRow(ctx, `SELECT `+outputColumns+` FROM payment_connections
		WHERE chama_id = $1 AND id = $2`, chamaID, connectionID).Scan(
		&out.ID, &out.ChamaID, &out.ProviderCode, &out.Environment, &out.Status,
		&out.MaskedAccountIdentifier, &out.EncryptionKeyVersion, &out.CredentialVersion,
		&out.LastValidatedAt, &out.LastValidationErrorCode, &out.CreatedByUserID,
		&out.UpdatedByUserID, &out.CreatedAt, &out.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, &apiError{status: http.StatusBadRequest, detail: "Payment connection not found in this Chama"}
	}
	return out, err
}

func (h *Handler) getStored(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, chamaID, connectionID uuid.UUID, lock bool) (storedConnection, error) {
	query := `SELECT ` + outputColumns + `, encrypted_credentials FROM payment_connections
		WHERE chama_id = $1 AND id = $2`
	if lock {
		query += ` FOR UPDATE`
	}
	var out storedConnection
	err := q.QueryRow(ctx, query, chamaID, connectionID).Scan(
		&out.ID, &out.ChamaID, &out.ProviderCode, &out.Environment, &out.Status,
		&out.MaskedAccountIdentifier, &out.EncryptionKeyVersion, &out.CredentialVersion,
		&out.LastValidatedAt, &out.LastValidationErrorCode, &out.CreatedByUserID,
		&out.UpdatedByUserID, &out.CreatedAt, &out.UpdatedAt, &out.EncryptedCredentials)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, &apiError{status: http.StatusBadRequest, detail: "Payment connection not found in this Chama"}
	}
	return out, err
}

func (h *Handler) recordLifecycleAudit(ctx context.Context, tx pgx.Tx, connectionID uuid.UUID, actorID, action string, previousStatus, newStatus *string, credentialVersion int) error {
	_, err := tx.Exec(ctx, `INSERT INTO payment_connection_audit
		(id, connection_id, actor_user_id, action, previous_status, new_status, credential_version)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`,
		uuid.New(), connectionID, actorID, action, previousStatus, newStatus, credentialVersion)
	return err
}

func (h *Handler) recordBusinessAudit(ctx context.Context, tx pgx.Tx, c *gin.Context, actor auth.Account, chamaID uuid.UUID, action, resourceID string, payload any) error {
	actorID := actor.ID
	chama := chamaID.String()
	resource := "payment_connection"
	return audit.Record(ctx, tx, audit.Event{
		ActorID: &actorID, ChamaID: &chama, Action: action, Resource: resource,
		ResourceID: &resourceID, RequestID: c.GetString("request_id"), Payload: payload,
		Success: true, IPAddress: c.ClientIP(), UserAgent: c.Request.UserAgent(),
	})
}

func scanOutput(row pgx.Rows) (connectionOutput, error) {
	var out connectionOutput
	err := row.Scan(
		&out.ID, &out.ChamaID, &out.ProviderCode, &out.Environment, &out.Status,
		&out.MaskedAccountIdentifier, &out.EncryptionKeyVersion, &out.CredentialVersion,
		&out.LastValidatedAt, &out.LastValidationErrorCode, &out.CreatedByUserID,
		&out.UpdatedByUserID, &out.CreatedAt, &out.UpdatedAt)
	return out, err
}

func dbContext(c *gin.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(c.Request.Context(), 5*time.Second)
}

func (h *Handler) providerTimeout() time.Duration {
	if h.cfg.ProviderHTTPTimeout > 0 {
		return h.cfg.ProviderHTTPTimeout
	}
	return 15 * time.Second
}

func parseUUID(raw, label string) (uuid.UUID, error) {
	id, err := uuid.Parse(raw)
	if err != nil {
		return uuid.Nil, &apiError{status: http.StatusUnprocessableEntity, detail: "Invalid " + label}
	}
	return id, nil
}

func parseOptionalIntQuery(c *gin.Context, key string) (int, bool, error) {
	raw := c.Query(key)
	if raw == "" {
		return 0, false, nil
	}
	value, err := strconv.Atoi(raw)
	return value, true, err
}

func parseIntQuery(c *gin.Context, key string, fallback int) (int, error) {
	raw := c.Query(key)
	if raw == "" {
		return fallback, nil
	}
	return strconv.Atoi(raw)
}

func validProviderEnvironment(provider, environment string) bool {
	return (provider == "DARAJA" || provider == "JENGA") && (environment == "SANDBOX" || environment == "PRODUCTION")
}

func providerKey(provider, environment string) string { return provider + ":" + environment }

func hasRole(roles []string, name string) bool {
	for _, role := range roles {
		if role == name {
			return true
		}
	}
	return false
}

func stringPtr(value string) *string { return &value }

func callbackToken(encodedKey string, connectionID uuid.UUID, provider, environment string) string {
	message := []byte(strings.Join([]string{"chamacore-v1", connectionID.String(), provider, environment}, "|"))
	mac := hmac.New(sha256.New, []byte(encodedKey))
	_, _ = mac.Write(append([]byte("chamacore-callback-token-v1"), message...))
	return hex.EncodeToString(mac.Sum(nil))[:32]
}

func respondError(c *gin.Context, err error) {
	var apiErr *apiError
	if errors.As(err, &apiErr) {
		c.JSON(apiErr.status, gin.H{"detail": apiErr.detail})
		return
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		c.JSON(http.StatusConflict, gin.H{"detail": "This Chama already has a connection for this provider and environment"})
		return
	}
	c.JSON(http.StatusInternalServerError, gin.H{"detail": "Internal server error"})
}
