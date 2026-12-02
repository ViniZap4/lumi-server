package notes

import (
	"math"
	"sync"
	"time"
)

// Executor rate limits (docs/SPEC-OPS.md §10.6), counted in ops, not
// requests. The `lpk_` per-token write limit (60/min) applies once agent
// tokens exist (WP 3.1); sessions never carry one.
const (
	opsPerUserPerMinute  = 120
	opsPerVaultPerMinute = 600
)

// opsLimiter is an in-memory token bucket keyed by string that consumes
// n tokens at once. Per process, like the auth limiters (Pillar 4: sticky
// sessions; horizontal scale needs a shared store).
type opsLimiter struct {
	capacity float64
	perSec   float64
	clock    func() time.Time

	mu      sync.Mutex
	buckets map[string]*opsBucket
	sweep   time.Time
}

type opsBucket struct {
	tokens float64
	at     time.Time
}

func newOpsLimiter(perMinute int, clock func() time.Time) *opsLimiter {
	return &opsLimiter{
		capacity: float64(perMinute),
		perSec:   float64(perMinute) / 60,
		clock:    clock,
		buckets:  map[string]*opsBucket{},
	}
}

// take consumes n tokens for key. When the bucket holds fewer it consumes
// nothing and returns how long until n tokens are available (n above the
// capacity can never pass; it reports a full window).
func (l *opsLimiter) take(key string, n int) (bool, time.Duration) {
	if l == nil || n <= 0 {
		return true, 0
	}
	now := l.clock()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.sweep) > 10*time.Minute {
		for k, b := range l.buckets {
			if now.Sub(b.at) > 2*time.Minute {
				delete(l.buckets, k)
			}
		}
		l.sweep = now
	}
	b := l.buckets[key]
	if b == nil {
		b = &opsBucket{tokens: l.capacity, at: now}
		l.buckets[key] = b
	}
	if el := now.Sub(b.at).Seconds(); el > 0 {
		b.tokens = math.Min(l.capacity, b.tokens+el*l.perSec)
	}
	b.at = now
	need := float64(n)
	if need > l.capacity {
		return false, time.Minute
	}
	if b.tokens < need {
		wait := time.Duration(math.Ceil((need-b.tokens)/l.perSec)) * time.Second
		return false, wait
	}
	b.tokens -= need
	return true, 0
}

// refund returns n tokens to key (a request refused after it was charged,
// e.g. by the vault limit).
func (l *opsLimiter) refund(key string, n int) {
	if l == nil || n <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if b := l.buckets[key]; b != nil {
		b.tokens = math.Min(l.capacity, b.tokens+float64(n))
	}
}
