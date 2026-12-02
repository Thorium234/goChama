package paymentconnection

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	darajaSandboxURL    = "https://sandbox.safaricom.co.ke"
	darajaProductionURL = "https://api.safaricom.co.ke"
)

type validationResult struct {
	Valid                   bool
	ErrorCode               string
	MaskedAccountIdentifier string
}

type c2bRegisterRequest struct {
	ShortCode       string
	ValidationURL   string
	ConfirmationURL string
	ResponseType    string
}

type c2bRegisterResult struct {
	Accepted            bool
	ResponseCode        string
	ResponseDescription string
}

type providerAdapter interface {
	MaskedAccountIdentifier(map[string]string) string
	ValidateCredentials(context.Context, map[string]string) validationResult
	RegisterC2BURLs(context.Context, map[string]string, c2bRegisterRequest) (c2bRegisterResult, error)
}

type providerError struct {
	code string
}

func (e *providerError) Error() string { return e.code }

type darajaProvider struct {
	baseURL string
	client  *http.Client
}

func newDarajaProvider(environment string, timeout time.Duration) *darajaProvider {
	baseURL := darajaSandboxURL
	if environment == "PRODUCTION" {
		baseURL = darajaProductionURL
	}
	return &darajaProvider{
		baseURL: baseURL,
		client:  &http.Client{Timeout: timeout},
	}
}

func newDarajaProviderForTest(baseURL string, client *http.Client) *darajaProvider {
	return &darajaProvider{baseURL: baseURL, client: client}
}

func (p *darajaProvider) MaskedAccountIdentifier(credentials map[string]string) string {
	shortCode := credentials["short_code"]
	if len(shortCode) > 4 {
		shortCode = shortCode[len(shortCode)-4:]
	}
	return "****" + shortCode
}

func (p *darajaProvider) ValidateCredentials(ctx context.Context, credentials map[string]string) validationResult {
	if err := validateCredentials("DARAJA", credentials); err != nil {
		return validationResult{Valid: false, ErrorCode: "CREDENTIALS_INCOMPLETE"}
	}
	if _, err := p.accessToken(ctx, credentials); err != nil {
		return validationResult{Valid: false, ErrorCode: "AUTH_FAILED"}
	}
	return validationResult{Valid: true, MaskedAccountIdentifier: p.MaskedAccountIdentifier(credentials)}
}

func (p *darajaProvider) RegisterC2BURLs(ctx context.Context, credentials map[string]string, request c2bRegisterRequest) (c2bRegisterResult, error) {
	if err := validateCredentials("DARAJA", credentials); err != nil {
		return c2bRegisterResult{}, &providerError{code: "CREDENTIALS_INCOMPLETE"}
	}
	token, err := p.accessToken(ctx, credentials)
	if err != nil {
		return c2bRegisterResult{}, &providerError{code: "AUTH_FAILED"}
	}
	body, err := json.Marshal(map[string]string{
		"ShortCode":       request.ShortCode,
		"ResponseType":    request.ResponseType,
		"ConfirmationURL": request.ConfirmationURL,
		"ValidationURL":   request.ValidationURL,
		"CommandID":       "RegisterURL",
	})
	if err != nil {
		return c2bRegisterResult{}, &providerError{code: "C2B_REGISTER_FAILED"}
	}
	httpRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, p.endpoint("/mpesa/c2b/v1/registerurl"), bytes.NewReader(body))
	if err != nil {
		return c2bRegisterResult{}, &providerError{code: "C2B_REGISTER_FAILED"}
	}
	httpRequest.Header.Set("Authorization", "Bearer "+token)
	httpRequest.Header.Set("Content-Type", "application/json")
	response, err := p.client.Do(httpRequest)
	if err != nil {
		return c2bRegisterResult{}, &providerError{code: "C2B_REGISTER_FAILED"}
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return c2bRegisterResult{}, &providerError{code: "C2B_REGISTER_HTTP_ERROR"}
	}
	var payload struct {
		ResponseCode        json.RawMessage `json:"ResponseCode"`
		ResponseDescription string          `json:"ResponseDescription"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&payload); err != nil {
		return c2bRegisterResult{}, &providerError{code: "C2B_REGISTER_MALFORMED"}
	}
	responseCode := strings.TrimSpace(string(payload.ResponseCode))
	responseCode = strings.Trim(responseCode, `"`)
	if responseCode != "0" {
		responseCode = safeProviderCode(responseCode)
		return c2bRegisterResult{}, &providerError{code: "C2B_REGISTER_FAILED_" + responseCode}
	}
	return c2bRegisterResult{
		Accepted:            true,
		ResponseCode:        responseCode,
		ResponseDescription: safeDescription(payload.ResponseDescription),
	}, nil
}

func (p *darajaProvider) accessToken(ctx context.Context, credentials map[string]string) (string, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, p.endpoint("/oauth/v1/generate"), nil)
	if err != nil {
		return "", errors.New("provider request failed")
	}
	query := url.Values{"grant_type": []string{"client_credentials"}}
	request.URL.RawQuery = query.Encode()
	request.SetBasicAuth(credentials["consumer_key"], credentials["consumer_secret"])
	request.Header.Set("Cache-Control", "no-cache")
	response, err := p.client.Do(request)
	if err != nil {
		return "", errors.New("provider request failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return "", errors.New("provider authentication failed")
	}
	var payload struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&payload); err != nil || payload.AccessToken == "" {
		return "", errors.New("provider authentication failed")
	}
	return payload.AccessToken, nil
}

func (p *darajaProvider) endpoint(path string) string {
	return strings.TrimRight(p.baseURL, "/") + path
}

func safeDescription(value string) string {
	value = strings.Join(strings.Fields(value), " ")
	if len(value) > 400 {
		return value[:400]
	}
	return value
}

func safeProviderCode(value string) string {
	if value == "" || len(value) > 32 {
		return "UNKNOWN"
	}
	for _, char := range value {
		if !(char >= 'a' && char <= 'z') &&
			!(char >= 'A' && char <= 'Z') &&
			!(char >= '0' && char <= '9') &&
			char != '_' && char != '-' {
			return "UNKNOWN"
		}
	}
	return value
}

func validateCredentials(provider string, credentials map[string]string) error {
	var required []string
	var allowed map[string]bool
	switch provider {
	case "DARAJA":
		required = []string{"consumer_key", "consumer_secret", "short_code", "passkey"}
		allowed = map[string]bool{"consumer_key": true, "consumer_secret": true, "short_code": true, "passkey": true}
	case "JENGA":
		required = []string{"api_key", "merchant_code", "consumer_secret"}
		allowed = map[string]bool{"api_key": true, "merchant_code": true, "consumer_secret": true, "signing_private_key": true}
	default:
		return fmt.Errorf("unsupported provider")
	}
	for key := range credentials {
		if !allowed[key] {
			return fmt.Errorf("unsupported credential field")
		}
	}
	for _, key := range required {
		if credentials[key] == "" {
			return fmt.Errorf("required credential field is blank")
		}
	}
	if value, ok := credentials["signing_private_key"]; ok && value == "" {
		return fmt.Errorf("optional credential field is blank")
	}
	return nil
}
