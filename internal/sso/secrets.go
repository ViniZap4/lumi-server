package sso

import (
	"encoding/hex"
	"os"

	"github.com/ViniZap4/lumi-server/internal/secretbox"
)

// Secrets seals provider secrets and PKCE verifiers at rest
// (docs/SPEC-ENTERPRISE.md §9.8) through the shared internal/secretbox
// keyring: AES-256-GCM, a random 96-bit nonce, and associated data
// "lumi-secret-v1|<table>|<row id>|<column>", so a sealed value copied to
// another row or column does not open. The stored form is
// nonce || ciphertext; secret_key_id is the hex of the first 8 bytes of
// SHA-256(key). The key never lives in the database.
type Secrets struct {
	box *secretbox.Box
}

// ErrSecretKeyMissing means LUMI_SECRET_KEY is not configured.
var ErrSecretKeyMissing = secretbox.ErrNoKey

// ErrSecretOpen means a sealed value did not open with any known key (or
// was moved to another row or column).
var ErrSecretOpen = secretbox.ErrOpen

// NewSecrets builds a keyring from raw 32-byte keys; prev may be nil.
func NewSecrets(cur, prev []byte) (*Secrets, error) {
	b, err := secretbox.New(cur, prev)
	if err != nil {
		return nil, err
	}
	return &Secrets{box: b}, nil
}

// SecretsFromBox shares an already-loaded keyring (the one MFA uses).
func SecretsFromBox(b *secretbox.Box) *Secrets { return &Secrets{box: b} }

// SecretsFromEnv reads LUMI_SECRET_KEY (base64 of 32 bytes) or
// LUMI_SECRET_KEY_FILE, and LUMI_SECRET_KEY_PREVIOUS (secretbox.FromEnv).
// A missing key is not an error: the keyring then refuses to seal
// (Available is false).
func SecretsFromEnv() (*Secrets, error) {
	b, err := secretbox.FromEnv(os.Getenv)
	if err != nil {
		return nil, err
	}
	return &Secrets{box: b}, nil
}

// Available reports whether a current key is configured.
func (s *Secrets) Available() bool { return s != nil && s.box.Enabled() }

// KeyID is the stored secret_key_id of the current key.
func (s *Secrets) KeyID() string {
	if !s.Available() {
		return ""
	}
	return hex.EncodeToString(s.box.KeyID())
}

func where(table, row, column string) secretbox.AAD {
	return secretbox.AAD{Table: table, Row: row, Column: column}
}

// Seal encrypts plaintext for (table, row, column) with the current key.
func (s *Secrets) Seal(table, row, column string, plaintext []byte) ([]byte, string, error) {
	if !s.Available() {
		return nil, "", ErrSecretKeyMissing
	}
	sealed, kid, err := s.box.Seal(where(table, row, column), plaintext)
	if err != nil {
		return nil, "", err
	}
	return sealed, hex.EncodeToString(kid), nil
}

// Open decrypts a sealed value of (table, row, column) with the current
// key, then the previous one.
func (s *Secrets) Open(table, row, column string, sealed []byte) ([]byte, error) {
	if s == nil {
		return nil, ErrSecretKeyMissing
	}
	return s.box.Open(where(table, row, column), sealed, nil)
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
