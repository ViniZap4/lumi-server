// Package deviceflow is lumi's device authorization flow for the TUI and
// the CLI (docs/SPEC-ENTERPRISE.md §11): a terminal asks for a device
// code, a person approves its user code from a signed-in browser, and the
// terminal's poll then yields a session derived from the approver's.
//
// machine.go is a port of the lumi-spec reference (go/deviceflow, vectors
// spec/vectors/device-flow): the state machine of one code, the verify
// rate limiter of an approving session and user-code normalisation. Times
// are seconds since the code was created.
package deviceflow

import "strings"

const (
	// ExpiresIn is the lifetime of a device code, in seconds.
	ExpiresIn = 600
	// Interval is the initial polling interval, in seconds.
	Interval = 5
	// SlowDownStep is added to the interval on every slow_down.
	SlowDownStep = 5
	// VerifyWindow and VerifyMaxFailures bound wrong user codes per session.
	VerifyWindow      = 600
	VerifyMaxFailures = 5
)

// Alphabet is the user-code alphabet (RFC 8628 §6.1: no vowels, no digits).
const Alphabet = "BCDFGHJKLMNPQRSTVWXZ"

// States of a code.
const (
	StatePending  = "pending"
	StateApproved = "approved"
	StateDenied   = "denied"
	StateConsumed = "consumed"
	StateExpired  = "expired"
)

// Code is the state of one device code.
type Code struct {
	State    string `json:"state"`
	Interval int    `json:"interval"`
	LastPoll *int   `json:"last_poll"`
	User     string `json:"user,omitempty"`
}

// New returns a fresh pending code.
func New() *Code { return &Code{State: StatePending, Interval: Interval} }

// Event is one thing that happens to a code.
type Event struct {
	T    int    `json:"t"`
	Op   string `json:"op"`             // poll | poll_unknown | approve | deny
	User string `json:"user,omitempty"` // approve
}

// Answer is what the server answers to an event.
type Answer struct {
	Result string `json:"result"`
	User   string `json:"user,omitempty"`
}

// Step applies one event and returns the answer (§11.3).
func (c *Code) Step(e Event) Answer {
	if e.Op == "poll_unknown" {
		return Answer{Result: "invalid_grant"}
	}
	if e.T >= ExpiresIn && (c.State == StatePending || c.State == StateApproved || c.State == StateDenied) {
		c.State = StateExpired
	}
	switch e.Op {
	case "approve", "deny":
		if c.State != StatePending {
			return Answer{Result: "invalid_user_code"}
		}
		if e.Op == "approve" {
			c.State, c.User = StateApproved, e.User
		} else {
			c.State = StateDenied
		}
		return Answer{Result: "ok"}
	case "poll":
		switch c.State {
		case StateExpired:
			return Answer{Result: "expired_token"}
		case StateConsumed:
			return Answer{Result: "invalid_grant"}
		case StateDenied:
			c.State = StateConsumed
			return Answer{Result: "access_denied"}
		}
		early := c.LastPoll != nil && e.T < *c.LastPoll+c.Interval
		t := e.T
		c.LastPoll = &t
		if early {
			c.Interval += SlowDownStep
			return Answer{Result: "slow_down"}
		}
		if c.State == StateApproved {
			c.State = StateConsumed
			return Answer{Result: "token", User: c.User}
		}
		return Answer{Result: "authorization_pending"}
	}
	return Answer{Result: "invalid_op"}
}

// Limiter counts wrong user codes of one approving session.
type Limiter struct {
	failures []int
}

// Verify records a verify attempt at time t with the given outcome and
// returns ok, invalid_user_code or rate_limited. While the window holds
// VerifyMaxFailures failures every attempt is rate_limited and not counted.
func (l *Limiter) Verify(t int, valid bool) string {
	l.prune(t)
	if len(l.failures) >= VerifyMaxFailures {
		return "rate_limited"
	}
	if valid {
		return "ok"
	}
	l.failures = append(l.failures, t)
	return "invalid_user_code"
}

func (l *Limiter) prune(t int) {
	kept := l.failures[:0]
	for _, f := range l.failures {
		if f > t-VerifyWindow {
			kept = append(kept, f)
		}
	}
	l.failures = kept
}

// retryAfter is how many seconds until the oldest failure leaves the
// window (only meaningful while limited).
func (l *Limiter) retryAfter(t int) int {
	if len(l.failures) == 0 {
		return 1
	}
	r := l.failures[0] + VerifyWindow - t
	if r < 1 {
		r = 1
	}
	return r
}

// NormalizeUserCode upper-cases the input, drops "-" and spaces, and
// returns the 8-character code, or "" when it is not one.
func NormalizeUserCode(in string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(in) {
		switch {
		case r == '-' || r == ' ':
			continue
		case strings.ContainsRune(Alphabet, r):
			b.WriteRune(r)
		default:
			return ""
		}
	}
	if b.Len() != 8 {
		return ""
	}
	return b.String()
}

// FormatUserCode shows a normalised code as XXXX-XXXX.
func FormatUserCode(code string) string {
	if len(code) != 8 {
		return code
	}
	return code[:4] + "-" + code[4:]
}
