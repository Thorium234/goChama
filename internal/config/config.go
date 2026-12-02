package config

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Thorium234/goChama/internal/money"
)

const developmentJWTSecret = "local-development-only-secret-change-me-in-prod"

type Config struct {
	Debug                          bool
	DatabaseURL                    string
	JWTSecret                      []byte
	JWTExpiresMinutes              int
	RefreshExpiresDays             int
	ListenAddress                  string
	DBMaxConns                     int32
	DBMinConns                     int32
	LogLevel                       slog.Level
	ShareUnitPrice                 money.Amount
	CredentialEncryptionKey        []byte
	CredentialEncryptionKeyEncoded string
	CredentialEncryptionKeyVersion int
	CredentialEncryptionKeys       map[int][]byte
	ProviderHTTPTimeout            time.Duration
	PaymentValidatePerMinuteLimit  int
	PublicBaseURL                  string
	APIV1Prefix                    string
}

func Load() (Config, error) {
	debug := true
	if raw := strings.TrimSpace(os.Getenv("CHAMACORE_DEBUG")); raw != "" {
		parsed, err := strconv.ParseBool(raw)
		if err != nil {
			return Config{}, errors.New("CHAMACORE_DEBUG must be true or false")
		}
		debug = parsed
	}
	jwtMinutes, err := parseIntEnv("CHAMACORE_JWT_EXPIRES_MINUTES", 120)
	if err != nil {
		return Config{}, err
	}
	refreshDays, err := parseIntEnv("CHAMACORE_REFRESH_TOKEN_EXPIRES_DAYS", 30)
	if err != nil {
		return Config{}, err
	}
	maxConns, err := parseIntEnv("CHAMACORE_DB_MAX_CONNS", 32)
	if err != nil {
		return Config{}, err
	}
	minConns, err := parseIntEnv("CHAMACORE_DB_MIN_CONNS", 2)
	if err != nil {
		return Config{}, err
	}
	shareUnitPriceText := env("CHAMACORE_SHARE_UNIT_PRICE", "100.00")
	shareUnitPrice, err := money.ParseInput(shareUnitPriceText)
	if err != nil || !shareUnitPrice.IsPositive() {
		return Config{}, errors.New("CHAMACORE_SHARE_UNIT_PRICE must be a positive amount with at most two decimal places")
	}
	credentialKeyEncoded := strings.TrimSpace(os.Getenv("CHAMACORE_CREDENTIAL_ENCRYPTION_KEY"))
	if credentialKeyEncoded == "" {
		return Config{}, errors.New("CHAMACORE_CREDENTIAL_ENCRYPTION_KEY is required")
	}
	credentialKey, err := decodeCredentialKey(credentialKeyEncoded)
	if err != nil {
		return Config{}, err
	}
	credentialKeyVersion, err := parseIntEnv("CHAMACORE_CREDENTIAL_ENCRYPTION_KEY_VERSION", 1)
	if err != nil || credentialKeyVersion < 1 {
		return Config{}, errors.New("CHAMACORE_CREDENTIAL_ENCRYPTION_KEY_VERSION must be a positive integer")
	}
	previousKeys, err := parseCredentialKeys(strings.TrimSpace(os.Getenv("CHAMACORE_CREDENTIAL_ENCRYPTION_KEYS")))
	if err != nil {
		return Config{}, err
	}
	providerTimeoutSeconds, err := parseIntEnv("CHAMACORE_PROVIDER_HTTP_TIMEOUT_SECONDS", 15)
	if err != nil || providerTimeoutSeconds < 1 || providerTimeoutSeconds > 120 {
		return Config{}, errors.New("CHAMACORE_PROVIDER_HTTP_TIMEOUT_SECONDS must be between 1 and 120")
	}
	validationLimit, err := parseIntEnv("CHAMACORE_PAYMENT_VALIDATE_PER_MINUTE_LIMIT", 5)
	if err != nil || validationLimit < 1 || validationLimit > 100 {
		return Config{}, errors.New("CHAMACORE_PAYMENT_VALIDATE_PER_MINUTE_LIMIT must be between 1 and 100")
	}
	publicBaseURL := strings.TrimRight(env("CHAMACORE_PUBLIC_BASE_URL", "http://localhost:8000"), "/")
	parsedBaseURL, err := url.Parse(publicBaseURL)
	if err != nil || parsedBaseURL.Host == "" || (parsedBaseURL.Scheme != "https" && parsedBaseURL.Scheme != "http") ||
		parsedBaseURL.User != nil || parsedBaseURL.RawQuery != "" || parsedBaseURL.Fragment != "" {
		return Config{}, errors.New("CHAMACORE_PUBLIC_BASE_URL must be an absolute HTTP(S) URL without credentials, query, or fragment")
	}
	if !debug && parsedBaseURL.Scheme != "https" {
		return Config{}, errors.New("CHAMACORE_PUBLIC_BASE_URL must use HTTPS when CHAMACORE_DEBUG=false")
	}
	apiV1Prefix := strings.TrimSpace(env("CHAMACORE_API_V1_PREFIX", "/api/v1"))
	normalizedAPIPrefix := strings.Trim(apiV1Prefix, "/")
	if normalizedAPIPrefix == "" || strings.Contains(apiV1Prefix, "..") ||
		strings.Contains(apiV1Prefix, "//") || strings.ContainsAny(apiV1Prefix, "?#") {
		return Config{}, errors.New("CHAMACORE_API_V1_PREFIX must be a non-empty URL path")
	}
	databaseURL := strings.TrimSpace(os.Getenv("CHAMACORE_DATABASE_URL"))
	if parsedDatabaseURL, parseErr := url.Parse(databaseURL); parseErr == nil && parsedDatabaseURL.Scheme == "postgresql+psycopg" {
		parsedDatabaseURL.Scheme = "postgresql"
		databaseURL = parsedDatabaseURL.String()
	}
	cfg := Config{
		Debug:                          debug,
		DatabaseURL:                    databaseURL,
		JWTSecret:                      []byte(env("CHAMACORE_JWT_SECRET_KEY", developmentJWTSecret)),
		JWTExpiresMinutes:              jwtMinutes,
		RefreshExpiresDays:             refreshDays,
		ListenAddress:                  env("CHAMACORE_LISTEN_ADDRESS", ":8000"),
		DBMaxConns:                     int32(maxConns),
		DBMinConns:                     int32(minConns),
		LogLevel:                       slog.LevelInfo,
		ShareUnitPrice:                 shareUnitPrice,
		CredentialEncryptionKey:        credentialKey,
		CredentialEncryptionKeyEncoded: credentialKeyEncoded,
		CredentialEncryptionKeyVersion: credentialKeyVersion,
		CredentialEncryptionKeys:       previousKeys,
		ProviderHTTPTimeout:            time.Duration(providerTimeoutSeconds) * time.Second,
		PaymentValidatePerMinuteLimit:  validationLimit,
		PublicBaseURL:                  publicBaseURL,
		APIV1Prefix:                    "/" + normalizedAPIPrefix,
	}
	if strings.EqualFold(os.Getenv("CHAMACORE_LOG_LEVEL"), "debug") {
		cfg.LogLevel = slog.LevelDebug
	}
	if !cfg.Debug && string(cfg.JWTSecret) == developmentJWTSecret {
		return Config{}, errors.New("CHAMACORE_JWT_SECRET_KEY must be set to a non-default value when CHAMACORE_DEBUG=false")
	}
	if cfg.DatabaseURL == "" {
		return Config{}, errors.New("CHAMACORE_DATABASE_URL is required")
	}
	if !strings.HasPrefix(cfg.DatabaseURL, "postgres://") && !strings.HasPrefix(cfg.DatabaseURL, "postgresql://") {
		return Config{}, errors.New("CHAMACORE_DATABASE_URL must be a PostgreSQL connection URL")
	}
	if len(cfg.JWTSecret) < 32 {
		return Config{}, errors.New("CHAMACORE_JWT_SECRET_KEY must be at least 32 bytes")
	}
	if cfg.JWTExpiresMinutes < 1 || cfg.JWTExpiresMinutes > 24*60 {
		return Config{}, fmt.Errorf("CHAMACORE_JWT_EXPIRES_MINUTES must be between 1 and 1440")
	}
	if cfg.RefreshExpiresDays < 1 || cfg.RefreshExpiresDays > 365 {
		return Config{}, errors.New("CHAMACORE_REFRESH_TOKEN_EXPIRES_DAYS must be between 1 and 365")
	}
	if maxConns > int(^uint32(0)>>1) || minConns > int(^uint32(0)>>1) {
		return Config{}, errors.New("database pool sizes exceed the supported maximum")
	}
	if cfg.DBMaxConns < 1 || cfg.DBMinConns < 0 || cfg.DBMinConns > cfg.DBMaxConns {
		return Config{}, errors.New("database pool requires 0 <= CHAMACORE_DB_MIN_CONNS <= CHAMACORE_DB_MAX_CONNS")
	}
	return cfg, nil
}

func decodeCredentialKey(encoded string) ([]byte, error) {
	key, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(key) != 32 {
		return nil, errors.New("CHAMACORE_CREDENTIAL_ENCRYPTION_KEY must be Base64 for exactly 32 bytes")
	}
	return key, nil
}

func parseCredentialKeys(raw string) (map[int][]byte, error) {
	keys := make(map[int][]byte)
	if raw == "" {
		return keys, nil
	}
	var encodedKeys map[string]string
	if err := json.Unmarshal([]byte(raw), &encodedKeys); err != nil || encodedKeys == nil {
		return nil, errors.New("CHAMACORE_CREDENTIAL_ENCRYPTION_KEYS must be a JSON object of version to Base64 key")
	}
	for versionText, encoded := range encodedKeys {
		version, err := strconv.Atoi(versionText)
		if err != nil || version < 1 {
			return nil, errors.New("credential encryption key versions must be positive integers")
		}
		key, err := decodeCredentialKey(encoded)
		if err != nil {
			return nil, fmt.Errorf("credential encryption key version %d must be Base64 for exactly 32 bytes", version)
		}
		keys[version] = key
	}
	return keys, nil
}

func env(key, fallback string) string {
	if value := strings.TrimSpace(os.Getenv(key)); value != "" {
		return value
	}
	return fallback
}

func parseIntEnv(key string, fallback int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback, nil
	}
	value, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer", key)
	}
	return value, nil
}
