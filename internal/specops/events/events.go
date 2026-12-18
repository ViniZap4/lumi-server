// Package events is the reference for outbound webhook signatures
// (docs/SPEC-EVENTS.md §4): the Standard Webhooks scheme, HMAC-SHA256 over
// `id.timestamp.body`, `whsec_` secrets, rotation with two signatures and
// the receiver's ±5 minute replay window plus `webhook-id` dedupe. The
// server signs with it, the TUI's `lumi webhooks listen` verifies with it,
// and vectors/events/signature.json holds both to the same bytes.
package events

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
)

// Tolerance is the replay window in seconds: a delivery whose
// webhook-timestamp is more than this away from the receiver's clock is
// refused (exactly Tolerance is accepted).
const Tolerance = 300

// SecretPrefix marks a webhook secret: `whsec_` + standard base64 of the
// key bytes (lumi mints 32 random bytes).
const SecretPrefix = "whsec_"

// Verification results (the vector `expect.result` values).
const (
	ResultOK          = "ok"
	ResultMalformed   = "malformed"     // a header or the secret does not parse
	ResultOutOfWindow = "out_of_window" // |now − timestamp| > Tolerance
	ResultBadSig      = "bad_signature" // no v1 signature matches any secret
	ResultDuplicate   = "duplicate"     // the webhook-id was already accepted
)

// DecodeSecret returns the key bytes of a `whsec_` secret (the prefix is
// optional on input, as receiver libraries accept).
func DecodeSecret(s string) ([]byte, error) {
	k, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(s, SecretPrefix))
	if err != nil || len(k) == 0 {
		return nil, errors.New("secret is not base64")
	}
	return k, nil
}

// Sign is one `v1,<base64 HMAC-SHA256(key, id + "." + ts + "." + body)>`.
func Sign(key []byte, id string, ts int64, body []byte) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(id + "." + strconv.FormatInt(ts, 10) + "."))
	m.Write(body)
	return "v1," + base64.StdEncoding.EncodeToString(m.Sum(nil))
}

// SignatureHeader is the webhook-signature value for the active secrets,
// newest first, separated by one space (two during a rotation overlap).
func SignatureHeader(keys [][]byte, id string, ts int64, body []byte) string {
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = Sign(k, id, ts, body)
	}
	return strings.Join(parts, " ")
}

// Verify checks one delivery as a receiver does: the timestamp parses and
// is within Tolerance of now, then any `v1,` signature in the header
// matches any of the receiver's keys (constant-time compare; other
// versions are ignored), then the id was not seen. seen may be nil.
func Verify(keys [][]byte, id, timestamp, signature string, body []byte, now int64, seen func(id string) bool) string {
	if id == "" || timestamp == "" || signature == "" || len(keys) == 0 {
		return ResultMalformed
	}
	ts, err := strconv.ParseInt(timestamp, 10, 64)
	if err != nil || ts < 0 {
		return ResultMalformed
	}
	if d := now - ts; d > Tolerance || d < -Tolerance {
		return ResultOutOfWindow
	}
	sigs := strings.Fields(signature)
	found := false
	for _, k := range keys {
		want := Sign(k, id, ts, body)
		for _, s := range sigs {
			if !strings.HasPrefix(s, "v1,") {
				continue
			}
			if hmac.Equal([]byte(s), []byte(want)) {
				found = true
			}
		}
	}
	if !found {
		return ResultBadSig
	}
	if seen != nil && seen(id) {
		return ResultDuplicate
	}
	return ResultOK
}
