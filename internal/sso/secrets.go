package sso

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

// Secrets seals provider secrets and PKCE verifiers at rest
// (docs/SPEC-ENTERPRISE.md §9.8): AES-256-GCM, a random 96-bit nonce, and
// associated data "lumi-secret-v1|<table>|<row id>|<column>", so a sealed
// value copied to another row or column does not open. The stored form is
// nonce || ciphertext; the key id is the first 8 bytes of SHA-256(key).
// The key never lives in the database.
type Secrets struct {
	cur  []byte
	prev []byte
}

// ErrSecretKeyMissing means LUMI_SECRET_KEY is not configured.
var ErrSecretKeyMissing = errors.New("sso: secret key missing")

// ErrSecretOpen means a sealed value did not open with any known key (or
// was moved to another row or column).
var ErrSecretOpen = errors.New("sso: secret does not open")

// NewSecrets builds a keyring from raw 32-byte keys; prev may be nil.
func NewSecrets(cur, prev []byte) (*Secrets, error) {
	if cur != nil && len(cur) != 32 {
		return nil, fmt.Errorf("sso: LUMI_SECRET_KEY must be 32 bytes")
	}
	if prev != nil && len(prev) != 32 {
		return nil, fmt.Errorf("sso: LUMI_SECRET_KEY_PREVIOUS must be 32 bytes")
	}
	return &Secrets{cur: cur, prev: prev}, nil
}

// SecretsFromEnv reads LUMI_SECRET_KEY (base64 of 32 bytes) or
// LUMI_SECRET_KEY_FILE, and LUMI_SECRET_KEY_PREVIOUS. A missing key is
// not an error: the keyring then refuses to seal (Available is false).
func SecretsFromEnv() (*Secrets, error) {
	raw := strings.TrimSpace(os.Getenv("LUMI_SECRET_KEY"))
	if raw == "" {
		if f := os.Getenv("LUMI_SECRET_KEY_FILE"); f != "" {
			b, err := os.ReadFile(f)
			if err != nil {
				return nil, fmt.Errorf("sso: LUMI_SECRET_KEY_FILE: %w", err)
			}
			raw = strings.TrimSpace(string(b))
		}
	}
	cur, err := decodeKey(raw, "LUMI_SECRET_KEY")
	if err != nil {
		return nil, err
	}
	prev, err := decodeKey(strings.TrimSpace(os.Getenv("LUMI_SECRET_KEY_PREVIOUS")), "LUMI_SECRET_KEY_PREVIOUS")
	if err != nil {
		return nil, err
	}
	return NewSecrets(cur, prev)
}

func decodeKey(raw, name string) ([]byte, error) {
	if raw == "" {
		return nil, nil
	}
	b, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		b, err = base64.RawURLEncoding.DecodeString(raw)
	}
	if err != nil || len(b) != 32 {
		return nil, fmt.Errorf("sso: %s must be base64 of 32 bytes", name)
	}
	return b, nil
}

// Available reports whether a current key is configured.
func (s *Secrets) Available() bool { return s != nil && s.cur != nil }

// KeyID is the stored secret_key_id of the current key.
func (s *Secrets) KeyID() string {
	if !s.Available() {
		return ""
	}
	return keyID(s.cur)
}

func keyID(k []byte) string {
	sum := sha256.Sum256(k)
	return hex.EncodeToString(sum[:8])
}

func aad(table, row, column string) []byte {
	return []byte("lumi-secret-v1|" + table + "|" + row + "|" + column)
}

func gcm(key []byte) (cipher.AEAD, error) {
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// Seal encrypts plaintext for (table, row, column) with the current key.
func (s *Secrets) Seal(table, row, column string, plaintext []byte) ([]byte, string, error) {
	if !s.Available() {
		return nil, "", ErrSecretKeyMissing
	}
	g, err := gcm(s.cur)
	if err != nil {
		return nil, "", err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, "", err
	}
	return g.Seal(nonce, nonce, plaintext, aad(table, row, column)), keyID(s.cur), nil
}

// Open decrypts a sealed value of (table, row, column) with the current
// key, then the previous one.
func (s *Secrets) Open(table, row, column string, sealed []byte) ([]byte, error) {
	if s == nil || (s.cur == nil && s.prev == nil) {
		return nil, ErrSecretKeyMissing
	}
	for _, k := range [][]byte{s.cur, s.prev} {
		if k == nil {
			continue
		}
		g, err := gcm(k)
		if err != nil {
			return nil, err
		}
		if len(sealed) < g.NonceSize() {
			return nil, ErrSecretOpen
		}
		pt, err := g.Open(nil, sealed[:g.NonceSize()], sealed[g.NonceSize():], aad(table, row, column))
		if err == nil {
			return pt, nil
		}
	}
	return nil, ErrSecretOpen
}

// Reseal opens a value and seals it again with the current key (rotation,
// `lumi-server secrets rotate`).
func (s *Secrets) Reseal(table, row, column string, sealed []byte) ([]byte, string, error) {
	pt, err := s.Open(table, row, column, sealed)
	if err != nil {
		return nil, "", err
	}
	return s.Seal(table, row, column, pt)
}
