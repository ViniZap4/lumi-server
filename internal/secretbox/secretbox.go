// Package secretbox seals small server-side secrets (TOTP seeds; later
// IdP client secrets) with LUMI_SECRET_KEY: AES-256-GCM, a random 96-bit
// nonce, and associated data that binds each ciphertext to its table,
// row and column (docs/SPEC-ENTERPRISE.md §9.8, T20). A ciphertext copied
// to another row or column does not open.
//
// Stored form: nonce || ciphertext, plus key_id = the first 8 bytes of
// SHA-256 of the key that sealed it, so rotation (LUMI_SECRET_KEY_PREVIOUS)
// knows which key opens a row.
package secretbox

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
)

// ErrNoKey means LUMI_SECRET_KEY is not configured: callers refuse to
// store a new secret (409 secret_key_missing) and fail closed on reads.
var ErrNoKey = errors.New("secretbox: LUMI_SECRET_KEY is not set")

// ErrOpen is any failure to open a sealed value (wrong key, wrong row,
// tampered bytes). It never says which.
var ErrOpen = errors.New("secretbox: cannot open secret")

const (
	keyLen   = 32
	nonceLen = 12
	aadV1    = "lumi-secret-v1"
)

// AAD names where a secret lives.
type AAD struct {
	Table, Row, Column string
}

func (a AAD) bytes() []byte {
	return []byte(aadV1 + "|" + a.Table + "|" + a.Row + "|" + a.Column)
}

type key struct {
	id   []byte
	aead cipher.AEAD
	raw  []byte
}

// Box holds the current key and, during rotation, the previous one. A
// nil *Box (or one without a current key) refuses everything with ErrNoKey.
type Box struct {
	cur  *key
	prev *key
}

// New builds a Box from raw 32-byte keys; prev may be nil.
func New(cur, prev []byte) (*Box, error) {
	b := &Box{}
	var err error
	if cur != nil {
		if b.cur, err = newKey(cur); err != nil {
			return nil, err
		}
	}
	if prev != nil {
		if b.prev, err = newKey(prev); err != nil {
			return nil, err
		}
	}
	return b, nil
}

func newKey(raw []byte) (*key, error) {
	if len(raw) != keyLen {
		return nil, fmt.Errorf("secretbox: key must be %d bytes, got %d", keyLen, len(raw))
	}
	blk, err := aes.NewCipher(raw)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(raw)
	return &key{id: append([]byte(nil), sum[:8]...), aead: aead, raw: append([]byte(nil), raw...)}, nil
}

// FromEnv reads LUMI_SECRET_KEY (base64 of 32 bytes) or
// LUMI_SECRET_KEY_FILE, and LUMI_SECRET_KEY_PREVIOUS. Neither set → a Box
// without a key (Enabled false); a malformed value is an error, so a typo
// never silently disables encryption.
func FromEnv(getenv func(string) string) (*Box, error) {
	cur, err := readKey(getenv("LUMI_SECRET_KEY"), getenv("LUMI_SECRET_KEY_FILE"), "LUMI_SECRET_KEY")
	if err != nil {
		return nil, err
	}
	prev, err := readKey(getenv("LUMI_SECRET_KEY_PREVIOUS"), "", "LUMI_SECRET_KEY_PREVIOUS")
	if err != nil {
		return nil, err
	}
	if cur == nil && prev != nil {
		return nil, errors.New("secretbox: LUMI_SECRET_KEY_PREVIOUS needs LUMI_SECRET_KEY")
	}
	return New(cur, prev)
}

func readKey(val, file, name string) ([]byte, error) {
	if val != "" && file != "" {
		return nil, fmt.Errorf("secretbox: set %s or %s_FILE, not both", name, name)
	}
	if file != "" {
		b, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("secretbox: read %s_FILE: %w", name, err)
		}
		val = string(b)
	}
	val = strings.TrimSpace(val)
	if val == "" {
		return nil, nil
	}
	raw, err := base64.StdEncoding.DecodeString(val)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(val)
	}
	if err != nil || len(raw) != keyLen {
		return nil, fmt.Errorf("secretbox: %s must be base64 of %d bytes", name, keyLen)
	}
	return raw, nil
}

// Enabled reports whether a current key is configured.
func (b *Box) Enabled() bool { return b != nil && b.cur != nil }

// Seal encrypts plaintext for where. It returns nonce||ciphertext and the
// sealing key's id.
func (b *Box) Seal(where AAD, plaintext []byte) (sealed, keyID []byte, err error) {
	if !b.Enabled() {
		return nil, nil, ErrNoKey
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	out := b.cur.aead.Seal(nonce, nonce, plaintext, where.bytes())
	return out, append([]byte(nil), b.cur.id...), nil
}

// Open decrypts a value sealed for where. keyID picks the key; an empty
// keyID tries both.
func (b *Box) Open(where AAD, sealed, keyID []byte) ([]byte, error) {
	if !b.Enabled() {
		return nil, ErrNoKey
	}
	if len(sealed) < nonceLen+16 {
		return nil, ErrOpen
	}
	for _, k := range []*key{b.cur, b.prev} {
		if k == nil || (len(keyID) > 0 && !bytes.Equal(keyID, k.id)) {
			continue
		}
		pt, err := k.aead.Open(nil, sealed[:nonceLen], sealed[nonceLen:], where.bytes())
		if err == nil {
			return pt, nil
		}
	}
	return nil, ErrOpen
}

// NeedsRotation reports whether a row sealed with keyID should be
// re-sealed with the current key.
func (b *Box) NeedsRotation(keyID []byte) bool {
	return b.Enabled() && !bytes.Equal(keyID, b.cur.id)
}

// KeyID is the id of the current key (nil without one).
func (b *Box) KeyID() []byte {
	if !b.Enabled() {
		return nil
	}
	return append([]byte(nil), b.cur.id...)
}

// Derive is a 32-byte subkey of the current key for one purpose
// (HMAC-SHA256(key, "lumi-derive-v1|" + label)), such as the webhook
// file_ref key; nil without a key. A key rotation changes it.
func (b *Box) Derive(label string) []byte {
	if !b.Enabled() {
		return nil
	}
	m := hmac.New(sha256.New, b.cur.raw)
	m.Write([]byte("lumi-derive-v1|" + label))
	return m.Sum(nil)
}
