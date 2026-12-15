package deviceflow

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// ---- fakes -----------------------------------------------------------------

type memStore struct {
	mu   sync.Mutex
	rows map[string]Row
}

func newMemStore() *memStore { return &memStore{rows: map[string]Row{}} }

func (m *memStore) Create(_ context.Context, r Row) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range m.rows {
		if x.UserCodeHash == r.UserCodeHash && live(x.State) {
			return domain.ErrConflict
		}
	}
	m.rows[r.DeviceCodeHash] = r
	return nil
}

func live(s string) bool { return s == StatePending || s == StateApproved || s == StateDenied }

func (m *memStore) CountLive(_ context.Context, ip string, now time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, x := range m.rows {
		if x.RequesterIP == ip && live(x.State) && x.ExpiresAt.After(now) {
			n++
		}
	}
	return n, nil
}

func (m *memStore) GetByDevice(_ context.Context, h string) (Row, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.rows[h]
	if !ok {
		return Row{}, domain.ErrNotFound
	}
	return r, nil
}

func (m *memStore) GetLiveByUserCode(_ context.Context, h string) (Row, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, x := range m.rows {
		if x.UserCodeHash == h && live(x.State) {
			return x, nil
		}
	}
	return Row{}, domain.ErrNotFound
}

func (m *memStore) Transition(_ context.Context, old, next Row) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.rows[old.DeviceCodeHash]
	if !ok || cur.State != old.State || cur.Interval != old.Interval || !sameTime(cur.LastPollAt, old.LastPollAt) {
		return false, nil
	}
	m.rows[old.DeviceCodeHash] = next
	return true, nil
}

type fakeIssuer struct {
	mu   sync.Mutex
	last auth.Lineage
}

func (f *fakeIssuer) IssueSessionWithLineage(_ context.Context, uid uuid.UUID, client string, lin auth.Lineage) (domain.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.last = lin
	return domain.Session{Token: "sess-" + uid.String(), UserID: uid, Client: client, AuthMethod: lin.AuthMethod, RootAuthMethod: lin.RootAuthMethod}, nil
}

type fakeUsers struct{ disabled map[uuid.UUID]bool }

func (f fakeUsers) GetByID(_ context.Context, id uuid.UUID) (domain.User, error) {
	u := domain.User{ID: id, Username: "u"}
	if f.disabled[id] {
		t := time.Now()
		u.DisabledAt = &t
	}
	return u, nil
}

type recAudit struct {
	mu      sync.Mutex
	entries []domain.AuditEntry
}

func (r *recAudit) Record(_ context.Context, e domain.AuditEntry) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries = append(r.entries, e)
	return nil
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

type harness struct {
	svc   *Service
	store *memStore
	clock *clock
	iss   *fakeIssuer
	audit *recAudit
	log   *bytes.Buffer
	users fakeUsers
}

func newHarness() *harness {
	h := &harness{store: newMemStore(), clock: &clock{t: time.Date(2026, 12, 14, 12, 0, 0, 0, time.UTC)},
		iss: &fakeIssuer{}, audit: &recAudit{}, log: &bytes.Buffer{}, users: fakeUsers{disabled: map[uuid.UUID]bool{}}}
	h.svc = NewService(Config{Store: h.store, Sessions: h.iss, Users: h.users, Audit: h.audit,
		Logger: zerolog.New(h.log), VerificationURI: "https://lumi.example/#/dispositivo", Now: h.clock.now})
	return h
}

// session is a freshly authenticated approving session of user.
func (h *harness) session(user uuid.UUID) domain.Session {
	at := h.clock.t
	return domain.Session{Token: "tok-" + uuid.NewString(), UserID: user, CreatedAt: h.clock.t, AuthMethod: "password", RootAuthMethod: "password",
		Client: domain.ClientWeb, RootAuthenticatedAt: &at}
}

func code(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Code
	}
	if err == nil {
		return ""
	}
	return "error:" + err.Error()
}

// ---- vectors ---------------------------------------------------------------

func vectorDir(t *testing.T) string {
	t.Helper()
	if d := os.Getenv("LUMI_SPEC_DIR"); d != "" {
		return filepath.Join(d, "vectors", "device-flow")
	}
	d := filepath.Join("..", "..", "..", "spec", "vectors", "device-flow")
	if _, err := os.Stat(filepath.Join(d, "flow.json")); err != nil {
		t.Skip("spec/vectors/device-flow not found (server checked out without the umbrella repo)")
	}
	return d
}

func loadVector(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(vectorDir(t), name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, v); err != nil {
		t.Fatal(err)
	}
}

// TestDeviceFlow_Vectors runs every case of spec/vectors/device-flow
// against the state machine and, for flow.json, against the Service over
// a store (the path production takes).
func TestDeviceFlow_Vectors(t *testing.T) {
	var flow struct {
		Cases []struct {
			Name   string `json:"name"`
			Events []struct {
				Event
				Expect struct {
					Result   string `json:"result"`
					User     string `json:"user"`
					State    string `json:"state"`
					Interval int    `json:"interval"`
				} `json:"expect"`
			} `json:"events"`
		} `json:"cases"`
	}
	loadVector(t, "flow.json", &flow)
	if len(flow.Cases) < 10 {
		t.Fatalf("only %d flow cases", len(flow.Cases))
	}
	for _, c := range flow.Cases {
		// Reference machine.
		m := New()
		for i, e := range c.Events {
			a := m.Step(e.Event)
			if a.Result != e.Expect.Result || a.User != e.Expect.User || m.State != e.Expect.State || m.Interval != e.Expect.Interval {
				t.Errorf("machine %s #%d: got %s/%s %s %d", c.Name, i, a.Result, a.User, m.State, m.Interval)
			}
		}
		// Service over the store.
		h := newHarness()
		start := h.clock.t
		users := map[string]uuid.UUID{}
		uid := func(n string) uuid.UUID {
			if _, ok := users[n]; !ok {
				users[n] = uuid.New()
			}
			return users[n]
		}
		g, err := h.svc.Code(context.Background(), "tui", "lab", "203.0.113.9")
		if err != nil {
			t.Fatal(err)
		}
		for i, e := range c.Events {
			h.clock.t = start.Add(time.Duration(e.T) * time.Second)
			var result, user string
			switch e.Op {
			case "poll", "poll_unknown":
				dc := g.DeviceCode
				if e.Op == "poll_unknown" {
					dc = "unknown-" + dc
				}
				sess, err := h.svc.Token(context.Background(), dc, "")
				if err == nil {
					result = "token"
					for n, id := range users {
						if id == sess.UserID {
							user = n
						}
					}
				} else {
					result = code(err)
				}
			case "approve":
				result = code(h.svc.Approve(context.Background(), h.session(uid(e.User)), g.UserCode, ""))
			case "deny":
				result = code(h.svc.Deny(context.Background(), h.session(uuid.New()), g.UserCode, ""))
			}
			if result == "" {
				result = "ok"
			}
			row, _ := h.store.GetByDevice(context.Background(), HashCode(g.DeviceCode))
			if result != e.Expect.Result || user != e.Expect.User || row.State != e.Expect.State || row.Interval != e.Expect.Interval {
				// A code past its expiry that nobody touched keeps its
				// stored state; the machine's "expired" is computed.
				if !(e.Expect.State == StateExpired && result == e.Expect.Result && row.ExpiresAt.Compare(h.clock.t) <= 0) {
					t.Errorf("service %s #%d (t=%d %s): got %s/%s %s %d, want %s/%s %s %d", c.Name, i, e.T, e.Op,
						result, user, row.State, row.Interval, e.Expect.Result, e.Expect.User, e.Expect.State, e.Expect.Interval)
				}
			}
		}
	}

	var rl struct {
		Cases []struct {
			Name   string `json:"name"`
			Events []struct {
				T      int    `json:"t"`
				Valid  bool   `json:"valid"`
				Expect string `json:"expect"`
			} `json:"events"`
		} `json:"cases"`
	}
	loadVector(t, "ratelimit.json", &rl)
	if len(rl.Cases) == 0 {
		t.Fatal("no ratelimit cases")
	}
	for _, c := range rl.Cases {
		var l Limiter
		for i, e := range c.Events {
			if got := l.Verify(e.T, e.Valid); got != e.Expect {
				t.Errorf("ratelimit %s #%d: got %s, want %s", c.Name, i, got, e.Expect)
			}
		}
		// Same events through Service.Verify with one approving session.
		h := newHarness()
		start := h.clock.t
		sess := h.session(uuid.New())
		for i, e := range c.Events {
			h.clock.t = start.Add(time.Duration(e.T) * time.Second)
			uc := "BBBB-BBBB"
			if e.Valid {
				g, err := h.svc.Code(context.Background(), "cli", "", "")
				if err != nil {
					t.Fatal(err)
				}
				uc = g.UserCode
			}
			got := code(func() error { _, err := h.svc.Verify(context.Background(), sess, uc); return err }())
			if got == "" {
				got = "ok"
			}
			if got != e.Expect {
				t.Errorf("service ratelimit %s #%d: got %s, want %s", c.Name, i, got, e.Expect)
			}
		}
	}

	var uc struct {
		Cases []struct {
			Input  string  `json:"input"`
			Expect *string `json:"expect"`
		} `json:"cases"`
	}
	loadVector(t, "usercode.json", &uc)
	for _, c := range uc.Cases {
		want := ""
		if c.Expect != nil {
			want = *c.Expect
		}
		if got := NormalizeUserCode(c.Input); got != want {
			t.Errorf("usercode %q: got %q, want %q", c.Input, got, want)
		}
	}
	if FormatUserCode("BCDFGHJK") != "BCDF-GHJK" {
		t.Error("format")
	}
}

// ---- threats ---------------------------------------------------------------

// TestDeviceFlow_UserCodeBruteForce: 5 wrong codes per session lock it
// (even the right code is then refused), approve counts like verify, a
// user's sessions share a 10-failure budget, and 1000 failures overall
// block every verify for a minute.
func TestDeviceFlow_UserCodeBruteForce(t *testing.T) {
	ctx := context.Background()
	h := newHarness()
	g, err := h.svc.Code(ctx, "tui", "x", "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	u := uuid.New()
	s1 := h.session(u)
	for i := 0; i < 3; i++ {
		if got := code(func() error { _, err := h.svc.Verify(ctx, s1, "BBBB-BBBB"); return err }()); got != "invalid_user_code" {
			t.Fatalf("verify #%d: %s", i, got)
		}
	}
	for i := 0; i < 2; i++ {
		if got := code(h.svc.Approve(ctx, s1, "CCCC-CCCC", "")); got != "invalid_user_code" {
			t.Fatalf("approve #%d: %s", i, got)
		}
	}
	if got := code(func() error { _, err := h.svc.Verify(ctx, s1, g.UserCode); return err }()); got != "rate_limited" {
		t.Fatalf("right code after 5 failures: %s", got)
	}
	if got := code(h.svc.Approve(ctx, s1, g.UserCode, "")); got != "rate_limited" {
		t.Fatalf("approve after 5 failures: %s", got)
	}
	// A second session of the same user: 5 more failures reach the
	// per-user budget of 10.
	s2 := h.session(u)
	for i := 0; i < 5; i++ {
		_, _ = h.svc.Verify(ctx, s2, "DDDD-DDDD")
	}
	s3 := h.session(u)
	if got := code(func() error { _, err := h.svc.Verify(ctx, s3, g.UserCode); return err }()); got != "rate_limited" {
		t.Fatalf("per-user budget: %s", got)
	}
	// Global: 1000 failures from many users.
	for i := 0; i < GlobalFailures/5; i++ {
		s := h.session(uuid.New())
		for j := 0; j < 5; j++ {
			_, _ = h.svc.Verify(ctx, s, "FFFF-FFFF")
		}
	}
	fresh := h.session(uuid.New())
	if got := code(func() error { _, err := h.svc.Verify(ctx, fresh, g.UserCode); return err }()); got != "rate_limited" {
		t.Fatalf("global block: %s", got)
	}
	h.clock.t = h.clock.t.Add(GlobalBlock + time.Second)
	// The window still holds 1000 failures: the next failure re-blocks,
	// but a right code from a fresh session passes once the block ends.
	if _, err := h.svc.Verify(ctx, h.session(uuid.New()), g.UserCode); err != nil {
		t.Fatalf("after the block: %v", err)
	}
	// Code issuance per IP: 5 live codes at most.
	h2 := newHarness()
	for i := 0; i < MaxLivePerIP; i++ {
		if _, err := h2.svc.Code(ctx, "tui", "", "192.0.2.1"); err != nil {
			t.Fatal(err)
		}
	}
	if got := code(func() error { _, err := h2.svc.Code(ctx, "tui", "", "192.0.2.1"); return err }()); got != "rate_limited" {
		t.Fatalf("sixth live code: %s", got)
	}
}

// TestDeviceFlow_ConsumedCodeIsInvalidGrant: a code yields one session;
// every later poll is invalid_grant, and so is an unknown code.
func TestDeviceFlow_ConsumedCodeIsInvalidGrant(t *testing.T) {
	ctx := context.Background()
	h := newHarness()
	g, _ := h.svc.Code(ctx, "tui", "lab", "")
	u := uuid.New()
	if err := h.svc.Approve(ctx, h.session(u), strings.ToLower(g.UserCode), ""); err != nil {
		t.Fatal(err)
	}
	sess, err := h.svc.Token(ctx, g.DeviceCode, "")
	if err != nil || sess.UserID != u {
		t.Fatalf("token: %v", err)
	}
	if h.iss.last.AuthMethod != "device" || h.iss.last.RootAuthMethod != "password" || h.iss.last.ParentRef == "" {
		t.Fatalf("lineage: %+v", h.iss.last)
	}
	for i := 0; i < 3; i++ {
		h.clock.t = h.clock.t.Add(10 * time.Second)
		if got := code(func() error { _, err := h.svc.Token(ctx, g.DeviceCode, ""); return err }()); got != "invalid_grant" {
			t.Fatalf("poll after consume: %s", got)
		}
	}
	if got := code(func() error { _, err := h.svc.Token(ctx, "nope", ""); return err }()); got != "invalid_grant" {
		t.Fatalf("unknown: %s", got)
	}
	// A disabled approver gets no session.
	g2, _ := h.svc.Code(ctx, "cli", "", "")
	u2 := uuid.New()
	_ = h.svc.Approve(ctx, h.session(u2), g2.UserCode, "")
	h.users.disabled[u2] = true
	h.clock.t = h.clock.t.Add(10 * time.Second)
	if got := code(func() error { _, err := h.svc.Token(ctx, g2.DeviceCode, ""); return err }()); got != "access_denied" {
		t.Fatalf("disabled approver: %s", got)
	}
}

// TestDeviceFlow_ApproveNeedsRecentAuth: a session older than 5 minutes
// approves only with a fresh step-up.
func TestDeviceFlow_ApproveNeedsRecentAuth(t *testing.T) {
	ctx := context.Background()
	h := newHarness()
	g, _ := h.svc.Code(ctx, "tui", "", "")
	old := h.session(uuid.New())
	stale := h.clock.t.Add(-6 * time.Minute)
	old.CreatedAt, old.RootAuthenticatedAt = stale, &stale
	if got := code(h.svc.Approve(ctx, old, g.UserCode, "")); got != "reauth_required" {
		t.Fatalf("stale session: %s", got)
	}
	h.svc.cfg.StepUpFresh = func(tok string) bool { return tok == old.Token }
	if err := h.svc.Approve(ctx, old, g.UserCode, ""); err != nil {
		t.Fatalf("after step-up: %v", err)
	}
}

// TestDeviceFlow_CodesNotLogged (T13): no device or user code reaches the
// logs or the audit trail.
func TestDeviceFlow_CodesNotLogged(t *testing.T) {
	ctx := context.Background()
	h := newHarness()
	h.svc.cfg.Logger = zerolog.New(h.log).Level(zerolog.TraceLevel)
	g, err := h.svc.Code(ctx, "tui", "my laptop", "203.0.113.5")
	if err != nil {
		t.Fatal(err)
	}
	s := h.session(uuid.New())
	_, _ = h.svc.Verify(ctx, s, g.UserCode)
	_, _ = h.svc.Verify(ctx, s, "BBBB-BBBB")
	_ = h.svc.Approve(ctx, s, g.UserCode, "203.0.113.6")
	_, _ = h.svc.Token(ctx, g.DeviceCode, "203.0.113.5")
	g2, _ := h.svc.Code(ctx, "cli", "", "")
	_ = h.svc.Deny(ctx, s, g2.UserCode, "")
	_, _ = h.svc.Token(ctx, g2.DeviceCode, "")
	var all bytes.Buffer
	all.Write(h.log.Bytes())
	actions := map[string]bool{}
	for _, e := range h.audit.entries {
		actions[e.Action] = true
		all.Write(e.Payload)
	}
	for _, a := range []string{ActionCode, ActionApprove, ActionDeny, ActionToken} {
		if !actions[a] {
			t.Errorf("audit action %s missing", a)
		}
	}
	for _, secret := range []string{g.DeviceCode, g.UserCode, NormalizeUserCode(g.UserCode), g2.DeviceCode, g2.UserCode,
		HashCode(g.DeviceCode), HashCode(NormalizeUserCode(g.UserCode))} {
		if bytes.Contains(all.Bytes(), []byte(secret)) {
			t.Fatalf("a code leaked into logs or audit")
		}
	}
}

func TestTruncateIP(t *testing.T) {
	for in, want := range map[string]string{"203.0.113.77": "203.0.113.x", "::ffff:10.1.2.3": "10.1.2.x",
		"2001:db8:abcd:12::1": "2001:db8:abcd::/48", "": "", "nope": ""} {
		if got := TruncateIP(in); got != want {
			t.Errorf("%q: %q want %q", in, got, want)
		}
	}
}

// TestDeviceFlow_ApproveIgnoresDerivedCreatedAt: a session minted just
// now by a device link from an old sign-in is not fresh (it inherits
// root_authenticated_at); CreatedAt never counts.
func TestDeviceFlow_ApproveIgnoresDerivedCreatedAt(t *testing.T) {
	ctx := context.Background()
	h := newHarness()
	g, _ := h.svc.Code(ctx, "tui", "", "")
	s := h.session(uuid.New())
	old := h.clock.t.Add(-2 * time.Hour)
	s.AuthMethod, s.ParentRef, s.RootAuthenticatedAt = "device_link", "parent", &old
	if got := code(h.svc.Approve(ctx, s, g.UserCode, "")); got != "reauth_required" {
		t.Fatalf("derived session: %s", got)
	}
	s.RootAuthenticatedAt = nil
	if got := code(h.svc.Approve(ctx, s, g.UserCode, "")); got != "reauth_required" {
		t.Fatalf("unknown auth time: %s", got)
	}
}

// TestDeviceFlow_DecideOnlyFromWebOrApple (§11.1): a TUI or CLI session
// can neither approve nor deny a code.
func TestDeviceFlow_DecideOnlyFromWebOrApple(t *testing.T) {
	ctx := context.Background()
	h := newHarness()
	g, _ := h.svc.Code(ctx, "tui", "", "")
	for _, c := range []string{domain.ClientTUI, domain.ClientCLI, ""} {
		s := h.session(uuid.New())
		s.Client = c
		if got := code(h.svc.Approve(ctx, s, g.UserCode, "")); got != "client_not_allowed" {
			t.Fatalf("approve from %q: %s", c, got)
		}
		if got := code(h.svc.Deny(ctx, s, g.UserCode, "")); got != "client_not_allowed" {
			t.Fatalf("deny from %q: %s", c, got)
		}
	}
	s := h.session(uuid.New())
	s.Client = domain.ClientApple
	if err := h.svc.Approve(ctx, s, g.UserCode, ""); err != nil {
		t.Fatalf("apple approve: %v", err)
	}
}
