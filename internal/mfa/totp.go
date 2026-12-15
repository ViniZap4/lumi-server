// Package mfa is lumi's second factor (docs/SPEC-ENTERPRISE.md §13):
// TOTP (RFC 6238), recovery codes, the login challenge, the policy and
// the factor-aware step-up. Everything is inert for a user with no factor
// while the policy does not require one (§2).
package mfa

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // RFC 6238 TOTP is HMAC-SHA-1 by spec (§13.1)
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"net/url"
	"strings"
	"time"
)

// TOTP parameters, fixed by §13.1.
const (
	TOTPStep   = 30 // seconds
	TOTPDigits = 6
	TOTPWindow = 1 // ± steps accepted
	SeedBytes  = 20
)

// NewSeed returns 20 random bytes.
func NewSeed() ([]byte, error) {
	b := make([]byte, SeedBytes)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// SeedBase32 is the seed as authenticator apps take it (no padding).
func SeedBase32(seed []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(seed)
}

// OTPAuthURI is the otpauth:// URI for a QR code.
func OTPAuthURI(issuer, account string, seed []byte) string {
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{}
	q.Set("secret", SeedBase32(seed))
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", fmt.Sprint(TOTPDigits))
	q.Set("period", fmt.Sprint(TOTPStep))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

// StepAt is the RFC 6238 time step counter for t.
func StepAt(t time.Time) int64 { return t.Unix() / TOTPStep }

// hotp is RFC 4226 HOTP truncated to digits.
func hotp(seed []byte, counter int64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(counter))
	m := hmac.New(sha1.New, seed)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := (uint32(sum[off])&0x7f)<<24 | uint32(sum[off+1])<<16 | uint32(sum[off+2])<<8 | uint32(sum[off+3])
	mod := uint32(1)
	for i := 0; i < digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, bin%mod)
}

// CodeAt is the 6-digit TOTP code for step.
func CodeAt(seed []byte, step int64) string { return hotp(seed, step, TOTPDigits) }

// normaliseTOTP keeps the digits of a typed code ("123 456" → "123456").
func normaliseTOTP(code string) (string, bool) {
	code = strings.Map(func(r rune) rune {
		if r == ' ' || r == '-' {
			return -1
		}
		return r
	}, code)
	if len(code) != TOTPDigits {
		return "", false
	}
	for _, r := range code {
		if r < '0' || r > '9' {
			return "", false
		}
	}
	return code, true
}

// MatchTOTP returns the step that code matches within ±TOTPWindow of now
// and strictly after lastStep (a step ≤ lastStep is a replay, §13.1).
// Every candidate is computed and compared in constant time, so the
// answer time does not depend on which step matched.
func MatchTOTP(seed []byte, code string, now time.Time, lastStep int64) (int64, bool) {
	c, ok := normaliseTOTP(code)
	if !ok {
		return 0, false
	}
	cur := StepAt(now)
	var found int64
	match := 0
	for d := -TOTPWindow; d <= TOTPWindow; d++ {
		s := cur + int64(d)
		eq := subtle.ConstantTimeCompare([]byte(CodeAt(seed, s)), []byte(c))
		fresh := 0
		if s > lastStep {
			fresh = 1
		}
		hit := eq & fresh
		if hit == 1 && match == 0 {
			found = s
		}
		match |= hit
	}
	return found, match == 1
}
