package mfa

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

// RFC 6238 Appendix B, SHA-1 rows: the seed is the ASCII
// "12345678901234567890"; the RFC prints 8 digits, a 6-digit code is the
// last 6 (the truncation is mod 10^digits).
func TestMFA_TOTPRFC6238Vectors(t *testing.T) {
	seed := []byte("12345678901234567890")
	for _, v := range []struct {
		unix int64
		want string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	} {
		step := StepAt(time.Unix(v.unix, 0))
		if got := hotp(seed, step, 8); got != v.want {
			t.Fatalf("T=%d: 8 digits %s, want %s", v.unix, got, v.want)
		}
		if got := CodeAt(seed, step); got != v.want[2:] {
			t.Fatalf("T=%d: 6 digits %s, want %s", v.unix, got, v.want[2:])
		}
		if s, ok := MatchTOTP(seed, v.want[2:], time.Unix(v.unix, 0), 0); !ok || s != step {
			t.Fatalf("T=%d: MatchTOTP %d %v", v.unix, s, ok)
		}
	}
}

func TestMFA_TOTPWindowAndReplayPure(t *testing.T) {
	seed := []byte("12345678901234567890")
	now := time.Unix(1234567890, 0)
	cur := StepAt(now)
	for _, d := range []int64{-1, 0, 1} {
		if s, ok := MatchTOTP(seed, CodeAt(seed, cur+d), now, 0); !ok || s != cur+d {
			t.Fatalf("d=%d refused", d)
		}
	}
	for _, d := range []int64{-2, 2} {
		if _, ok := MatchTOTP(seed, CodeAt(seed, cur+d), now, 0); ok {
			t.Fatalf("d=%d accepted outside the window", d)
		}
	}
	// A step at or below last_step is a replay.
	if _, ok := MatchTOTP(seed, CodeAt(seed, cur), now, cur); ok {
		t.Fatal("replayed step accepted")
	}
	if _, ok := MatchTOTP(seed, CodeAt(seed, cur+1), now, cur); !ok {
		t.Fatal("next step refused")
	}
	for _, bad := range []string{"", "12345", "1234567", "abcdef"} {
		if _, ok := MatchTOTP(seed, bad, now, 0); ok {
			t.Fatalf("%q accepted", bad)
		}
	}
	if _, ok := MatchTOTP(seed, CodeAt(seed, cur)[:3]+" "+CodeAt(seed, cur)[3:], now, 0); !ok {
		t.Fatal("spaced code refused")
	}
}

func TestMFA_RecoveryCodesShape(t *testing.T) {
	codes, err := NewRecoveryCodes()
	if err != nil || len(codes) != RecoveryCount {
		t.Fatalf("%v %v", codes, err)
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if len(c) != 11 || c[5] != '-' {
			t.Fatalf("shape %q", c)
		}
		n, ok := NormaliseRecovery(c)
		if !ok || len(n) != 10 {
			t.Fatalf("normalise %q", c)
		}
		if seen[n] {
			t.Fatal("duplicate")
		}
		seen[n] = true
		if n2, ok := NormaliseRecovery(" " + toUpper(c)); !ok || n2 != n {
			t.Fatalf("upper-case %q not normalised", c)
		}
	}
	u1, u2 := uuid.New(), uuid.New()
	if HashRecovery(u1, "abcdeabcde") == HashRecovery(u2, "abcdeabcde") {
		t.Fatal("hash not bound to the user")
	}
	if _, ok := NormaliseRecovery("abcde-abcd!"); ok {
		t.Fatal("bad alphabet accepted")
	}
}

func toUpper(s string) string { return strings.ToUpper(s) }
