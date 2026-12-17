package deviceflow

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Audit actions (docs/SPEC-ENTERPRISE.md §16.1). Payloads never hold a
// device or user code.
const (
	ActionCode    = "auth.device.code"
	ActionApprove = "auth.device.approve"
	ActionDeny    = "auth.device.deny"
	ActionToken   = "auth.device.token"
)

// Limits of §11.2.
const (
	MaxLivePerIP        = 5
	CodePerIPPerMinute  = 10
	CodeGlobalPerMinute = 300
	UserFailures        = 10
	UserFailureWindow   = 10 * time.Minute
	GlobalFailures      = 1000
	GlobalFailureWindow = 10 * time.Minute
	GlobalBlock         = time.Minute
	// ApproveFreshness is how recent the approving session's
	// authentication (or step-up) must be (§11.3).
	ApproveFreshness = 5 * time.Minute
	maxLabel         = 80
)

// Row is the persisted state of one device code (table device_codes).
type Row struct {
	DeviceCodeHash string
	UserCodeHash   string
	Client         string
	Label          string
	RequesterIP    string
	State          string
	Interval       int
	LastPollAt     *time.Time
	UserID         *uuid.UUID
	ApproverRef    string
	RootAuthMethod string
	RootExpiresAt  *time.Time
	// RootAuthenticatedAt is the approver's, inherited by the session.
	RootAuthenticatedAt *time.Time
	CreatedAt           time.Time
	ExpiresAt           time.Time
}

// Store persists device codes. Only hashes of the codes are stored.
type Store interface {
	// Create inserts a row; domain.ErrConflict when the user code
	// collides with a live one.
	Create(ctx context.Context, r Row) error
	// CountLive counts codes of ip that are live at now.
	CountLive(ctx context.Context, ip string, now time.Time) (int, error)
	// GetByDevice returns the row of a device code hash
	// (domain.ErrNotFound when absent).
	GetByDevice(ctx context.Context, deviceCodeHash string) (Row, error)
	// GetLiveByUserCode returns the live row of a user code hash
	// (domain.ErrNotFound when absent or no longer live).
	GetLiveByUserCode(ctx context.Context, userCodeHash string) (Row, error)
	// Transition replaces old's mutable fields with next's when the row
	// still holds old's state, interval and last poll (compare and swap).
	// false means another request moved it first.
	Transition(ctx context.Context, old, next Row) (bool, error)
}

// SessionIssuer is *auth.Service.
type SessionIssuer interface {
	IssueSessionWithLineage(ctx context.Context, userID uuid.UUID, client string, lin auth.Lineage) (domain.Session, error)
}

// UserLookup reads accounts (the approved user must still be enabled).
type UserLookup interface {
	GetByID(ctx context.Context, id uuid.UUID) (domain.User, error)
}

// Error is a refusal with its wire code.
type Error struct {
	Status     int
	Code       string
	RetryAfter int // seconds, for 429
}

func (e *Error) Error() string { return "deviceflow: " + e.Code }

func refuse(status int, code string) *Error { return &Error{Status: status, Code: code} }

// Config wires a Service.
type Config struct {
	Store    Store
	Sessions SessionIssuer
	Users    UserLookup
	Audit    auth.AuditRecorder // may be nil
	Logger   zerolog.Logger
	// VerificationURI is the web app's approval page, e.g.
	// https://lumi.example/#/dispositivo (§11.1).
	VerificationURI string
	// StepUpFresh reports a step-up within the last 5 minutes for a
	// session token (nil: only a fresh sign-in counts).
	StepUpFresh func(token string) bool
	// Now is the clock (nil: time.Now).
	Now func() time.Time
}

// Service runs the flow.
type Service struct {
	cfg Config
	now func() time.Time

	mu           sync.Mutex
	codeIP       *window
	codeGlobal   *window
	userFails    *window
	globalFails  *window
	globalBlock  time.Time
	sessionFails map[string]*Limiter
}

// NewService builds a Service.
func NewService(cfg Config) *Service {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Service{
		cfg:          cfg,
		now:          now,
		codeIP:       newWindow(CodePerIPPerMinute, time.Minute),
		codeGlobal:   newWindow(CodeGlobalPerMinute, time.Minute),
		userFails:    newWindow(UserFailures, UserFailureWindow),
		globalFails:  newWindow(GlobalFailures, GlobalFailureWindow),
		sessionFails: map[string]*Limiter{},
	}
}

// Grant is the answer to POST /api/auth/device/code.
type Grant struct {
	DeviceCode              string `json:"device_code"`
	UserCode                string `json:"user_code"`
	VerificationURI         string `json:"verification_uri"`
	VerificationURIComplete string `json:"verification_uri_complete"`
	ExpiresIn               int    `json:"expires_in"`
	Interval                int    `json:"interval"`
}

// Request is what the approval page shows (POST /api/auth/device/verify).
type Request struct {
	Client    string    `json:"client"`
	Label     string    `json:"label"`
	CreatedAt time.Time `json:"created_at"`
	// Requester is the truncated client IP, "" when unknown (the page
	// then says "origem desconhecida").
	Requester string `json:"requester"`
}

// HashCode is the at-rest form of a device or (normalised) user code.
func HashCode(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

func newDeviceCode() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// newUserCode draws 8 characters from Alphabet without modulo bias.
func newUserCode() (string, error) {
	var b strings.Builder
	max := big.NewInt(int64(len(Alphabet)))
	for i := 0; i < 8; i++ {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		b.WriteByte(Alphabet[n.Int64()])
	}
	return b.String(), nil
}

func cleanLabel(l string) string {
	l = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, strings.TrimSpace(l))
	if r := []rune(l); len(r) > maxLabel {
		l = string(r[:maxLabel])
	}
	return l
}

// Code starts a flow for a terminal (POST /api/auth/device/code).
func (s *Service) Code(ctx context.Context, client, label, ip string) (Grant, error) {
	client = strings.ToLower(strings.TrimSpace(client))
	if client != domain.ClientTUI && client != domain.ClientCLI {
		return Grant{}, refuse(400, "invalid_request")
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	s.mu.Lock()
	ok := s.codeGlobal.allow("", now)
	if ok && ip != "" {
		ok = s.codeIP.allow(ip, now)
	}
	s.mu.Unlock()
	if !ok {
		return Grant{}, &Error{Status: 429, Code: "rate_limited", RetryAfter: 60}
	}
	if ip != "" {
		n, err := s.cfg.Store.CountLive(ctx, ip, now)
		if err != nil {
			return Grant{}, err
		}
		if n >= MaxLivePerIP {
			return Grant{}, &Error{Status: 429, Code: "rate_limited", RetryAfter: 60}
		}
	}
	dc, err := newDeviceCode()
	if err != nil {
		return Grant{}, err
	}
	label = cleanLabel(label)
	for attempt := 0; ; attempt++ {
		uc, err := newUserCode()
		if err != nil {
			return Grant{}, err
		}
		row := Row{
			DeviceCodeHash: HashCode(dc),
			UserCodeHash:   HashCode(uc),
			Client:         client,
			Label:          label,
			RequesterIP:    ip,
			State:          StatePending,
			Interval:       Interval,
			CreatedAt:      now,
			ExpiresAt:      now.Add(ExpiresIn * time.Second),
		}
		err = s.cfg.Store.Create(ctx, row)
		if errors.Is(err, domain.ErrConflict) && attempt < 5 {
			continue
		}
		if err != nil {
			return Grant{}, fmt.Errorf("deviceflow: create: %w", err)
		}
		s.audit(ctx, nil, ActionCode, map[string]any{"client": client, "label": label}, ip)
		shown := FormatUserCode(uc)
		return Grant{
			DeviceCode:              dc,
			UserCode:                shown,
			VerificationURI:         s.cfg.VerificationURI,
			VerificationURIComplete: CompleteURI(s.cfg.VerificationURI, shown),
			ExpiresIn:               ExpiresIn,
			Interval:                Interval,
		}, nil
	}
}

// machine turns a row into the reference state machine at its clock.
func (r Row) machine() *Code {
	c := &Code{State: r.State, Interval: r.Interval}
	if r.LastPollAt != nil {
		t := secs(r.CreatedAt, *r.LastPollAt)
		c.LastPoll = &t
	}
	if r.UserID != nil {
		c.User = r.UserID.String()
	}
	return c
}

func secs(from, to time.Time) int {
	d := to.Sub(from)
	if d < 0 {
		return 0
	}
	return int(d / time.Second)
}

func (r Row) apply(c *Code) Row {
	n := r
	n.State, n.Interval = c.State, c.Interval
	if c.LastPoll != nil {
		t := r.CreatedAt.Add(time.Duration(*c.LastPoll) * time.Second)
		n.LastPollAt = &t
	}
	return n
}

// Token answers a terminal's poll (POST /api/auth/device/token). The
// refusals are *Error with the RFC 8628 codes and status 400.
func (s *Service) Token(ctx context.Context, deviceCode, ip string) (domain.Session, error) {
	deviceCode = strings.TrimSpace(deviceCode)
	if deviceCode == "" || len(deviceCode) > 128 {
		return domain.Session{}, refuse(400, "invalid_grant")
	}
	h := HashCode(deviceCode)
	for attempt := 0; attempt < 4; attempt++ {
		row, err := s.cfg.Store.GetByDevice(ctx, h)
		if errors.Is(err, domain.ErrNotFound) {
			return domain.Session{}, refuse(400, "invalid_grant")
		}
		if err != nil {
			return domain.Session{}, err
		}
		code := row.machine()
		ans := code.Step(Event{T: secs(row.CreatedAt, s.now()), Op: "poll"})
		next := row.apply(code)
		if next.State != row.State || next.Interval != row.Interval || !sameTime(next.LastPollAt, row.LastPollAt) {
			moved, err := s.cfg.Store.Transition(ctx, row, next)
			if err != nil {
				return domain.Session{}, err
			}
			if !moved {
				continue // a concurrent poll won; answer from the new state
			}
		}
		switch ans.Result {
		case "token":
			return s.issue(ctx, row, ip)
		case "access_denied":
			s.audit(ctx, row.UserID, ActionToken, map[string]any{"client": row.Client, "result": "access_denied"}, ip)
		}
		return domain.Session{}, refuse(400, ans.Result)
	}
	return domain.Session{}, refuse(400, "slow_down")
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return a.Equal(*b)
}

func (s *Service) issue(ctx context.Context, row Row, ip string) (domain.Session, error) {
	if row.UserID == nil {
		return domain.Session{}, refuse(400, "invalid_grant")
	}
	u, err := s.cfg.Users.GetByID(ctx, *row.UserID)
	if err != nil || u.DisabledAt != nil {
		s.audit(ctx, row.UserID, ActionToken, map[string]any{"client": row.Client, "result": "user_unavailable"}, ip)
		return domain.Session{}, refuse(400, "access_denied")
	}
	sess, err := s.cfg.Sessions.IssueSessionWithLineage(ctx, *row.UserID, row.Client, auth.Lineage{
		AuthMethod:     "device",
		RootAuthMethod: row.RootAuthMethod,
		ParentRef:      row.ApproverRef,
		RootExpiresAt:  row.RootExpiresAt,

		RootAuthenticatedAt: row.RootAuthenticatedAt,
	})
	if errors.Is(err, domain.ErrTokenExpired) {
		return domain.Session{}, refuse(400, "expired_token")
	}
	if err != nil {
		return domain.Session{}, fmt.Errorf("deviceflow: issue session: %w", err)
	}
	s.audit(ctx, row.UserID, ActionToken, map[string]any{"client": row.Client, "label": row.Label, "result": "token"}, ip)
	return sess, nil
}

// checkVerify applies the verify limits (§11.2, §11.3) for one attempt
// whose validity is known, and records a failure. It returns nil, or an
// *Error with invalid_user_code or rate_limited.
func (s *Service) checkVerify(sess domain.Session, valid bool) error {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if now.Before(s.globalBlock) {
		return &Error{Status: 429, Code: "rate_limited", RetryAfter: int(s.globalBlock.Sub(now)/time.Second) + 1}
	}
	user := sess.UserID.String()
	if s.userFails.count(user, now) >= UserFailures {
		return &Error{Status: 429, Code: "rate_limited", RetryAfter: s.userFails.retryAfter(user, now)}
	}
	ref := auth.SessionRef(sess.Token)
	l := s.sessionFails[ref]
	if l == nil {
		if len(s.sessionFails) > 4096 {
			t := int(now.Unix())
			for k, v := range s.sessionFails {
				if v.prune(t); len(v.failures) == 0 {
					delete(s.sessionFails, k)
				}
			}
		}
		l = &Limiter{}
		s.sessionFails[ref] = l
	}
	t := int(now.Unix())
	switch l.Verify(t, valid) {
	case "ok":
		return nil
	case "rate_limited":
		return &Error{Status: 429, Code: "rate_limited", RetryAfter: l.retryAfter(t)}
	}
	s.userFails.add(user, now)
	s.globalFails.add("", now)
	if s.globalFails.count("", now) >= GlobalFailures {
		s.globalBlock = now.Add(GlobalBlock)
	}
	return refuse(404, "invalid_user_code")
}

// lookup normalises and finds a live code; ok=false when none.
func (s *Service) lookup(ctx context.Context, userCode string) (Row, bool, error) {
	n := NormalizeUserCode(userCode)
	if n == "" {
		return Row{}, false, nil
	}
	row, err := s.cfg.Store.GetLiveByUserCode(ctx, HashCode(n))
	if errors.Is(err, domain.ErrNotFound) {
		return Row{}, false, nil
	}
	if err != nil {
		return Row{}, false, err
	}
	if !row.ExpiresAt.After(s.now()) {
		return Row{}, false, nil
	}
	return row, true, nil
}

// Verify shows what is asking to sign in (POST /api/auth/device/verify).
func (s *Service) Verify(ctx context.Context, sess domain.Session, userCode string) (Request, error) {
	row, ok, err := s.lookup(ctx, userCode)
	if err != nil {
		return Request{}, err
	}
	if ok && row.State != StatePending {
		ok = false
	}
	if err := s.checkVerify(sess, ok); err != nil {
		return Request{}, err
	}
	return Request{Client: row.Client, Label: row.Label, CreatedAt: row.CreatedAt.UTC(), Requester: TruncateIP(row.RequesterIP)}, nil
}

// Approve binds a pending code to the session's user. The session must
// have been authenticated, or stepped up, within ApproveFreshness.
func (s *Service) Approve(ctx context.Context, sess domain.Session, userCode, ip string) error {
	return s.decide(ctx, sess, userCode, ip, "approve")
}

// Deny refuses a pending code.
func (s *Service) Deny(ctx context.Context, sess domain.Session, userCode, ip string) error {
	return s.decide(ctx, sess, userCode, ip, "deny")
}

func (s *Service) decide(ctx context.Context, sess domain.Session, userCode, ip, op string) error {
	// Approval and denial happen in the browser or the Apple app only
	// (§11.1): a TUI or CLI session cannot approve another device.
	if c := sess.ClientOf(); c != domain.ClientWeb && c != domain.ClientApple {
		return refuse(403, "client_not_allowed")
	}
	if op == "approve" {
		// Fresh means a password/SSO login (inherited by derived
		// sessions) or a step-up; never the session's own CreatedAt.
		fresh := auth.FreshlyAuthenticated(sess, s.now())
		if !fresh && s.cfg.StepUpFresh != nil {
			fresh = s.cfg.StepUpFresh(sess.Token)
		}
		if !fresh {
			return refuse(403, "reauth_required")
		}
	}
	for attempt := 0; attempt < 3; attempt++ {
		row, ok, err := s.lookup(ctx, userCode)
		if err != nil {
			return err
		}
		if ok && row.State != StatePending {
			ok = false
		}
		// Wrong codes count like verify's, so approve and deny are not a
		// side door around the limiter.
		if err := s.checkVerify(sess, ok); err != nil {
			return err
		}
		code := row.machine()
		ans := code.Step(Event{T: secs(row.CreatedAt, s.now()), Op: op, User: sess.UserID.String()})
		if ans.Result != "ok" {
			return refuse(404, "invalid_user_code")
		}
		next := row.apply(code)
		action := ActionDeny
		if op == "approve" {
			uid := sess.UserID
			next.UserID = &uid
			next.ApproverRef = auth.SessionRef(sess.Token)
			next.RootAuthMethod = sess.RootAuthMethodOf()
			next.RootExpiresAt = sess.RootExpiresAt
			next.RootAuthenticatedAt = sess.RootAuthenticatedAt
			action = ActionApprove
		}
		moved, err := s.cfg.Store.Transition(ctx, row, next)
		if err != nil {
			return err
		}
		if !moved {
			continue
		}
		uid := sess.UserID
		s.audit(ctx, &uid, action, map[string]any{"client": row.Client, "label": row.Label}, ip)
		return nil
	}
	return refuse(404, "invalid_user_code")
}

func (s *Service) audit(ctx context.Context, uid *uuid.UUID, action string, payload map[string]any, ip string) {
	if s.cfg.Audit == nil {
		return
	}
	b, _ := json.Marshal(payload)
	e := domain.AuditEntry{UserID: uid, Action: action, Payload: b}
	if ip != "" {
		e.IP = &ip
	}
	if err := s.cfg.Audit.Record(ctx, e); err != nil {
		s.cfg.Logger.Error().Err(err).Str("action", action).Msg("deviceflow: audit record failed")
	}
}

// TruncateIP shows an address to an approver: IPv4 as a.b.c.x, IPv6 as
// its /48; "" when unknown or unparseable.
func TruncateIP(ip string) string {
	a, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return ""
	}
	a = a.Unmap()
	if a.Is4() {
		b := a.As4()
		return fmt.Sprintf("%d.%d.%d.x", b[0], b[1], b[2])
	}
	p, err := a.Prefix(48)
	if err != nil {
		return ""
	}
	return p.String()
}

// window is a sliding-window event counter per key. Callers hold s.mu.
type window struct {
	limit int
	span  time.Duration
	hits  map[string][]time.Time
}

func newWindow(limit int, span time.Duration) *window {
	return &window{limit: limit, span: span, hits: map[string][]time.Time{}}
}

func (w *window) prune(key string, now time.Time) []time.Time {
	h := w.hits[key]
	i := 0
	for i < len(h) && now.Sub(h[i]) >= w.span {
		i++
	}
	h = h[i:]
	if len(h) == 0 {
		delete(w.hits, key)
		return nil
	}
	w.hits[key] = h
	return h
}

func (w *window) count(key string, now time.Time) int { return len(w.prune(key, now)) }

func (w *window) add(key string, now time.Time) {
	if len(w.hits) > 8192 {
		for k := range w.hits {
			w.prune(k, now)
		}
	}
	w.hits[key] = append(w.prune(key, now), now)
}

// allow counts one event when under the limit.
func (w *window) allow(key string, now time.Time) bool {
	if w.count(key, now) >= w.limit {
		return false
	}
	w.add(key, now)
	return true
}

func (w *window) retryAfter(key string, now time.Time) int {
	h := w.prune(key, now)
	if len(h) == 0 {
		return 1
	}
	return int(w.span-now.Sub(h[0]))/int(time.Second) + 1
}
