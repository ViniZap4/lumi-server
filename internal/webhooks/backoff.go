package webhooks

import (
	"net/http"
	"strconv"
	"strings"
	"time"
)

// backoffBase is base(n) of §7.2: the wait after the n-th failed attempt
// (1-based), before the jitter.
var backoffBase = []time.Duration{
	30 * time.Second, 2 * time.Minute, 10 * time.Minute, 30 * time.Minute,
	time.Hour, 2 * time.Hour, 4 * time.Hour, 8 * time.Hour,
	12 * time.Hour, 12 * time.Hour, 12 * time.Hour, 12 * time.Hour,
}

// MaxAttempts: the 12th failure makes the delivery dead (§7.2).
const MaxAttempts = 12

// RetryAfterCap bounds a receiver's Retry-After (§7.1).
const RetryAfterCap = time.Hour

// FailingDisableAfter: every delivery failing this long disables the
// subscription (§7.3).
const FailingDisableAfter = 5 * 24 * time.Hour

// DeadDisableCount: more dead rows than this disables it too (§7.3).
const DeadDisableCount = 1000

// Backoff is the wait after the attempt-th failure: base(n) × U(0.5,
// 1.0), with u in [0, 1) (equal jitter). ok=false: no attempt is left
// (the delivery is dead).
func Backoff(attempt int, u float64) (time.Duration, bool) {
	if attempt < 1 || attempt >= MaxAttempts {
		return 0, false
	}
	b := backoffBase[attempt-1]
	return time.Duration(float64(b) * (0.5 + 0.5*u)), true
}

// RetryAfter reads a 429/503 Retry-After header (seconds or an HTTP
// date), capped at RetryAfterCap. ok=false when absent or unreadable.
func RetryAfter(h string, now time.Time) (time.Duration, bool) {
	h = strings.TrimSpace(h)
	if h == "" {
		return 0, false
	}
	if n, err := strconv.ParseInt(h, 10, 64); err == nil {
		if n < 0 {
			return 0, false
		}
		d := time.Duration(n) * time.Second
		if n > int64(RetryAfterCap/time.Second) {
			d = RetryAfterCap
		}
		return d, true
	}
	t, err := http.ParseTime(h)
	if err != nil {
		return 0, false
	}
	d := t.Sub(now)
	if d < 0 {
		d = 0
	}
	return min(d, RetryAfterCap), true
}

// Outcome classifies a send (§7.1).
type Outcome int

const (
	OutcomeOK Outcome = iota
	OutcomeGone
	OutcomeRetry
)

// Classify maps a status to the outcome; 3xx is a failure (redirects are
// never followed).
func Classify(status int) Outcome {
	switch {
	case status >= 200 && status < 300:
		return OutcomeOK
	case status == http.StatusGone:
		return OutcomeGone
	}
	return OutcomeRetry
}
