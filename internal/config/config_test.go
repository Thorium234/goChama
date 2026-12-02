package config

import (
	"encoding/base64"
	"strings"
	"testing"
)

func setRequiredConfig(t *testing.T) {
	t.Helper()
	t.Setenv("CHAMACORE_DATABASE_URL", "postgres://localhost/chamacore")
	t.Setenv("CHAMACORE_CREDENTIAL_ENCRYPTION_KEY", base64.StdEncoding.EncodeToString(make([]byte, 32)))
}

func TestProductionRejectsDefaultJWTSecret(t *testing.T) {
	setRequiredConfig(t)
	t.Setenv("CHAMACORE_DEBUG", "false")
	t.Setenv("CHAMACORE_JWT_SECRET_KEY", developmentJWTSecret)
	if _, err := Load(); err == nil {
		t.Fatal("production config accepted the development signing key")
	}
}

func TestConfigNormalizesPsycopgDatabaseURL(t *testing.T) {
	setRequiredConfig(t)
	t.Setenv("CHAMACORE_DATABASE_URL", "postgresql+psycopg://user:password@localhost/chamacore?sslmode=disable")
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.DatabaseURL != "postgresql://user:password@localhost/chamacore?sslmode=disable" {
		t.Fatalf("unexpected normalized database URL: %q", cfg.DatabaseURL)
	}
}

func TestConfigRejectsInvalidAPIPrefix(t *testing.T) {
	setRequiredConfig(t)
	t.Setenv("CHAMACORE_API_V1_PREFIX", "/")
	if _, err := Load(); err == nil {
		t.Fatal("root-only API prefix was accepted")
	}
}

func TestConfigRejectsMalformedProductionModeAndPoolBounds(t *testing.T) {
	setRequiredConfig(t)
	t.Setenv("CHAMACORE_DEBUG", "flase")
	if _, err := Load(); err == nil {
		t.Fatal("malformed debug flag was accepted")
	}
	t.Setenv("CHAMACORE_DEBUG", "false")
	t.Setenv("CHAMACORE_JWT_SECRET_KEY", strings.Repeat("x", 40))
	t.Setenv("CHAMACORE_DB_MAX_CONNS", "2")
	t.Setenv("CHAMACORE_DB_MIN_CONNS", "3")
	if _, err := Load(); err == nil {
		t.Fatal("invalid database pool bounds were accepted")
	}
}

func TestCredentialKeyConfigurationAndRotation(t *testing.T) {
	setRequiredConfig(t)
	t.Setenv("CHAMACORE_CREDENTIAL_ENCRYPTION_KEY_VERSION", "3")
	t.Setenv("CHAMACORE_CREDENTIAL_ENCRYPTION_KEYS", `{"2":"`+base64.StdEncoding.EncodeToString(make([]byte, 32))+`"}`)
	cfg, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.CredentialEncryptionKeyVersion != 3 || len(cfg.CredentialEncryptionKey) != 32 || len(cfg.CredentialEncryptionKeys[2]) != 32 {
		t.Fatalf("unexpected credential key configuration: %#v", cfg)
	}
}

func TestCredentialKeyConfigurationRejectsInvalidKeys(t *testing.T) {
	setRequiredConfig(t)
	t.Setenv("CHAMACORE_CREDENTIAL_ENCRYPTION_KEY", "not-base64")
	if _, err := Load(); err == nil {
		t.Fatal("invalid credential key was accepted")
	}
	setRequiredConfig(t)
	t.Setenv("CHAMACORE_CREDENTIAL_ENCRYPTION_KEYS", `{"0":"`+base64.StdEncoding.EncodeToString(make([]byte, 32))+`"}`)
	if _, err := Load(); err == nil {
		t.Fatal("zero-valued previous key version was accepted")
	}
}

func TestCredentialEncryptionKeyIsRequired(t *testing.T) {
	t.Setenv("CHAMACORE_DATABASE_URL", "postgres://localhost/chamacore")
	t.Setenv("CHAMACORE_CREDENTIAL_ENCRYPTION_KEY", "")
	if _, err := Load(); err == nil {
		t.Fatal("configuration without a persistent credential key was accepted")
	}
}
