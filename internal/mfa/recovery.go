package mfa

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"github.com/google/uuid"
)

// Recovery codes (§13.1): 10 codes of 10 characters [a-z0-9], shown as
// xxxxx-xxxxx, stored as SHA-256, single use; regenerating voids the set.
const (
	RecoveryCount = 10
	recoveryLen   = 10
	recoveryAlpha = "abcdefghijklmnopqrstuvwxyz0123456789"
)

// NewRecoveryCodes returns RecoveryCount display codes.
func NewRecoveryCodes() ([]string, error) {
	out := make([]string, 0, RecoveryCount)
	buf := make([]byte, 1)
	for len(out) < RecoveryCount {
		var b strings.Builder
		for b.Len() < recoveryLen {
			if _, err := rand.Read(buf); err != nil {
				return nil, err
			}
			// Rejection sampling: 252 = 7*36 keeps the draw uniform.
			if buf[0] >= 252 {
				continue
			}
			b.WriteByte(recoveryAlpha[int(buf[0])%len(recoveryAlpha)])
		}
		s := b.String()
		out = append(out, s[:5]+"-"+s[5:])
	}
	return out, nil
}

// NormaliseRecovery lower-cases and drops separators; ok=false when the
// result is not 10 characters of the alphabet.
func NormaliseRecovery(code string) (string, bool) {
	code = strings.ToLower(strings.Map(func(r rune) rune {
		if r == '-' || r == ' ' {
			return -1
		}
		return r
	}, code))
	if len(code) != recoveryLen {
		return "", false
	}
	for i := 0; i < len(code); i++ {
		if !strings.ContainsRune(recoveryAlpha, rune(code[i])) {
			return "", false
		}
	}
	return code, true
}

// HashRecovery is the stored form: hex SHA-256 over the user id and the
// normalised code, so equal codes of two users never share a hash.
func HashRecovery(user uuid.UUID, normalised string) string {
	sum := sha256.Sum256([]byte("lumi-recovery-v1|" + user.String() + "|" + normalised))
	return hex.EncodeToString(sum[:])
}
