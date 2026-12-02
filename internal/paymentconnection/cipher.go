package paymentconnection

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/google/uuid"

	"github.com/Thorium234/goChama/internal/config"
)

const (
	cipherVersion = 1
	nonceSize     = 12
)

type credentialEnvelope struct {
	Ciphertext string `json:"c"`
	Version    int    `json:"cv"`
	KeyVersion int    `json:"kv"`
	Nonce      string `json:"n"`
}

type credentialCipher struct {
	cfg    config.Config
	random io.Reader
}

func newCredentialCipher(cfg config.Config) *credentialCipher {
	return &credentialCipher{cfg: cfg, random: rand.Reader}
}

func (c *credentialCipher) seal(payload map[string]string, connectionID, chamaID uuid.UUID, provider, environment string, version int) (string, error) {
	key := c.cfg.CredentialEncryptionKey
	if len(key) != 32 || c.cfg.CredentialEncryptionKeyVersion < 1 {
		return "", errors.New("credential encryption is not configured")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", errors.New("credential encryption is not configured")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", errors.New("credential encryption is not configured")
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(c.random, nonce); err != nil {
		return "", errors.New("credential encryption failed")
	}
	plaintext, err := json.Marshal(payload)
	if err != nil {
		return "", errors.New("credential encryption failed")
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, credentialAAD(connectionID, chamaID, provider, environment, version))
	envelope, err := json.Marshal(credentialEnvelope{
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
		Version:    cipherVersion,
		KeyVersion: c.cfg.CredentialEncryptionKeyVersion,
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
	})
	if err != nil {
		return "", errors.New("credential encryption failed")
	}
	return string(envelope), nil
}

func (c *credentialCipher) open(blob string, connectionID, chamaID uuid.UUID, provider, environment string, version int) (map[string]string, error) {
	var envelope credentialEnvelope
	if err := json.Unmarshal([]byte(blob), &envelope); err != nil || envelope.Version != cipherVersion || envelope.KeyVersion < 1 {
		return nil, errors.New("credential envelope is malformed")
	}
	key := c.cfg.CredentialEncryptionKey
	if envelope.KeyVersion != c.cfg.CredentialEncryptionKeyVersion {
		key = c.cfg.CredentialEncryptionKeys[envelope.KeyVersion]
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("credential key version %d is unavailable", envelope.KeyVersion)
	}
	nonce, err := base64.StdEncoding.Strict().DecodeString(envelope.Nonce)
	if err != nil || len(nonce) != nonceSize {
		return nil, errors.New("credential envelope has an invalid nonce")
	}
	ciphertext, err := base64.StdEncoding.Strict().DecodeString(envelope.Ciphertext)
	if err != nil {
		return nil, errors.New("credential envelope is malformed")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, errors.New("credential decryption failed")
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, errors.New("credential decryption failed")
	}
	plaintext, err := gcm.Open(nil, nonce, ciphertext, credentialAAD(connectionID, chamaID, provider, environment, version))
	if err != nil {
		return nil, errors.New("credential envelope failed authentication")
	}
	var payload map[string]string
	if err := json.Unmarshal(plaintext, &payload); err != nil || payload == nil {
		return nil, errors.New("credential payload is malformed")
	}
	return payload, nil
}

func credentialAAD(connectionID, chamaID uuid.UUID, provider, environment string, version int) []byte {
	return []byte(strings.Join([]string{
		"chamacore-v1",
		connectionID.String(),
		chamaID.String(),
		provider,
		environment,
		fmt.Sprint(version),
	}, "|"))
}
