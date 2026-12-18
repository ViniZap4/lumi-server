package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base32"
	"encoding/base64"
	"io"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/admin"
	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/mfa"
	"github.com/ViniZap4/lumi-server/internal/secretbox"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
)

// End-to-end tests of wave E4 (docs/SPEC-ENTERPRISE.md §13, T6, T19,
// T22) on Postgres, through the real app.

var testSecretKey = base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))

// newMFAEnt is newEnt with LUMI_SECRET_KEY set and the given policy.
func newMFAEnt(t *testing.T, policy string) *entEnv {
	t.Setenv("LUMI_SECRET_KEY", testSecretKey)
	t.Setenv("LUMI_MFA_POLICY", policy)
	return newEnt(t)
}

// enrolTOTP enrols a TOTP factor for user through the API and returns
// its seed and the recovery codes shown once.
func (e *entEnv) enrolTOTP(user string) ([]byte, []string) {
	e.t.Helper()
	r := e.do(user, "POST", "/api/auth/mfa/totp", map[string]string{"name": "phone"})
	if r.status != 201 {
		e.t.Fatalf("begin totp %s: %d %v", user, r.status, r.body)
	}
	if !strings.HasPrefix(r.str("otpauth_uri"), "otpauth://totp/") {
		e.t.Fatalf("otpauth uri: %v", r.body)
	}
	seed, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(r.str("secret"))
	if err != nil || len(seed) != mfa.SeedBytes {
		e.t.Fatalf("seed: %v %d", err, len(seed))
	}
	id := r.str("id")
	// A wrong first code does not confirm.
	if w := e.do(user, "POST", "/api/auth/mfa/totp/"+id+"/confirm", map[string]string{"code": wrongCode(seed)}); w.status != 401 || w.str("error") != "invalid_code" {
		e.t.Fatalf("wrong confirm: %d %v", w.status, w.body)
	}
	c := e.do(user, "POST", "/api/auth/mfa/totp/"+id+"/confirm", map[string]string{"code": mfa.CodeAt(seed, mfa.StepAt(time.Now()))})
	if c.status != 200 {
		e.t.Fatalf("confirm %s: %d %v", user, c.status, c.body)
	}
	var codes []string
	for _, x := range c.body["recovery_codes"].([]any) {
		codes = append(codes, x.(string))
	}
	if len(codes) != mfa.RecoveryCount {
		e.t.Fatalf("recovery codes: %v", codes)
	}
	return seed, codes
}

// wrongCode is a 6-digit code that matches no step in the window.
func wrongCode(seed []byte) string {
	cur := mfa.StepAt(time.Now())
	for _, c := range []string{"000000", "111111", "222222", "333333"} {
		hit := false
		for d := int64(-2); d <= 2; d++ {
			if mfa.CodeAt(seed, cur+d) == c {
				hit = true
			}
		}
		if !hit {
			return c
		}
	}
	return "999999"
}

func (e *entEnv) login(user string) entResp {
	e.t.Helper()
	return e.call(e.app, "", "POST", "/api/auth/login", map[string]string{"username": user, "password": entPassword})
}

func (e *entEnv) verify(token, method, code string) entResp {
	e.t.Helper()
	return e.call(e.app, "", "POST", "/api/auth/mfa/verify", map[string]string{"mfa_token": token, "method": method, "code": code})
}

func (e *entEnv) failedLogins(user string) int {
	e.t.Helper()
	var n int
	if err := e.pool.QueryRow(e.ctx, `SELECT failed_logins FROM users WHERE id = $1`, e.id(user)).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// TestMFA_TOTPReplay: a code is accepted once; the same code (same step)
// is refused afterwards, also when it is still inside the window.
func TestMFA_TOTPReplay(t *testing.T) {
	e := newMFAEnt(t, "")
	seed, _ := e.enrolTOTP("alice")

	r := e.login("alice")
	if r.status != 401 || r.str("error") != "mfa_required" || !strings.HasPrefix(r.str("mfa_token"), "lmf_") {
		t.Fatalf("login with a factor: %d %v", r.status, r.body)
	}
	if r.str("token") != "" {
		t.Fatal("a session token before the factor")
	}
	// The confirm spent the current step: its code is a replay already.
	cur := mfa.StepAt(time.Now())
	if v := e.verify(r.str("mfa_token"), "totp", mfa.CodeAt(seed, cur)); v.status != 401 || v.str("error") != "invalid_code" {
		t.Fatalf("replayed enrolment code: %d %v", v.status, v.body)
	}
	next := mfa.CodeAt(seed, cur+1)
	v := e.verify(r.str("mfa_token"), "totp", next)
	if v.status != 200 || v.str("token") == "" {
		t.Fatalf("next step: %d %v", v.status, v.body)
	}
	// The token is single use.
	if again := e.verify(r.str("mfa_token"), "totp", next); again.status != 401 || again.str("error") != "invalid_mfa_token" {
		t.Fatalf("token reuse: %d %v", again.status, again.body)
	}
	// A new challenge with the same code: replay refused.
	r2 := e.login("alice")
	if v := e.verify(r2.str("mfa_token"), "totp", next); v.status != 401 || v.str("error") != "invalid_code" {
		t.Fatalf("replayed code: %d %v", v.status, v.body)
	}
	// The session from the factor works; the challenge never did.
	e.tokens["alice"] = v.str("token")
	if me := e.do("alice", "GET", "/api/users/me", nil); me.status != 200 {
		t.Fatalf("me: %d", me.status)
	}
	// The seed is sealed at rest: not in the row, not openable as another row.
	var enc, kid []byte
	var fid string
	if err := e.pool.QueryRow(e.ctx, `SELECT id::text, secret_enc, secret_key_id FROM mfa_factors WHERE user_id = $1`, e.id("alice")).Scan(&fid, &enc, &kid); err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(enc, seed) {
		t.Fatal("seed stored in clear")
	}
	box, _ := secretbox.FromEnv(func(k string) string {
		if k == "LUMI_SECRET_KEY" {
			return testSecretKey
		}
		return ""
	})
	if pt, err := box.Open(secretbox.AAD{Table: "mfa_factors", Row: fid, Column: "secret_enc"}, enc, kid); err != nil || !bytes.Equal(pt, seed) {
		t.Fatalf("open own row: %v", err)
	}
	if _, err := box.Open(secretbox.AAD{Table: "mfa_factors", Row: e.id("bob").String(), Column: "secret_enc"}, enc, kid); err == nil {
		t.Fatal("seed opened under another row")
	}
	// Recovery codes are stored hashed.
	var hashes int
	_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM recovery_codes WHERE user_id = $1 AND code_hash ~ '^[0-9a-f]{64}$'`, e.id("alice")).Scan(&hashes)
	if hashes != mfa.RecoveryCount {
		t.Fatalf("recovery hashes: %d", hashes)
	}
}

// TestMFA_RecoveryCodeSingleUse: each recovery code signs in once;
// regenerating (step-up) voids the old set.
func TestMFA_RecoveryCodeSingleUse(t *testing.T) {
	e := newMFAEnt(t, "")
	_, codes := e.enrolTOTP("alice")
	r := e.login("alice")
	if v := e.verify(r.str("mfa_token"), "recovery", "aaaaa-aaaaa"); v.status != 401 {
		t.Fatalf("wrong recovery code: %d %v", v.status, v.body)
	}
	if n := e.failedLogins("alice"); n != 1 {
		t.Fatalf("failed_logins after a wrong code: %d", n)
	}
	if v := e.verify(r.str("mfa_token"), "recovery", strings.ToUpper(codes[0])); v.status != 200 {
		t.Fatalf("recovery code: %d %v", v.status, v.body)
	}
	if n := e.failedLogins("alice"); n != 0 {
		t.Fatalf("a full login did not reset the counter: %d", n)
	}
	r = e.login("alice")
	if v := e.verify(r.str("mfa_token"), "recovery", codes[0]); v.status != 401 || v.str("error") != "invalid_code" {
		t.Fatalf("spent recovery code: %d %v", v.status, v.body)
	}
	st := e.do("alice", "GET", "/api/auth/mfa", nil)
	if st.body["recovery_remaining"].(float64) != 9 {
		t.Fatalf("remaining: %v", st.body)
	}
	// Regenerate needs a fresh step-up with the factor.
	if g := e.do("alice", "POST", "/api/auth/mfa/recovery-codes", nil); g.status != 428 {
		t.Fatalf("regenerate without step-up: %d %v", g.status, g.body)
	}
	if s := e.do("alice", "POST", "/api/auth/step-up", map[string]string{"password": entPassword, "method": "recovery", "code": codes[1]}); s.status != 200 {
		t.Fatalf("step-up with recovery: %d %v", s.status, s.body)
	}
	g := e.do("alice", "POST", "/api/auth/mfa/recovery-codes", nil)
	if g.status != 200 || len(g.body["recovery_codes"].([]any)) != mfa.RecoveryCount {
		t.Fatalf("regenerate: %d %v", g.status, g.body)
	}
	r = e.login("alice")
	if v := e.verify(r.str("mfa_token"), "recovery", codes[2]); v.status != 401 {
		t.Fatalf("voided code accepted: %d %v", v.status, v.body)
	}
	fresh := g.body["recovery_codes"].([]any)[0].(string)
	r = e.login("alice")
	if v := e.verify(r.str("mfa_token"), "recovery", fresh); v.status != 200 {
		t.Fatalf("new code: %d %v", v.status, v.body)
	}
}

// TestMFA_ChallengeBruteForce: 5 wrong codes kill the mfa_token, every
// wrong code counts toward the account lockout, and a locked account has
// no code checked.
func TestMFA_ChallengeBruteForce(t *testing.T) {
	e := newMFAEnt(t, "")
	seed, _ := e.enrolTOTP("alice")
	bad := wrongCode(seed)
	r := e.login("alice")
	for i := 0; i < mfa.ChallengeAttempts; i++ {
		if v := e.verify(r.str("mfa_token"), "totp", bad); v.status != 401 || v.str("error") != "invalid_code" {
			t.Fatalf("attempt %d: %d %v", i, v.status, v.body)
		}
	}
	good := mfa.CodeAt(seed, mfa.StepAt(time.Now())+1)
	if v := e.verify(r.str("mfa_token"), "totp", good); v.status != 401 || v.str("error") != "invalid_mfa_token" {
		t.Fatalf("token after 5 failures: %d %v", v.status, v.body)
	}
	if n := e.failedLogins("alice"); n != 5 {
		t.Fatalf("failed_logins after 5 wrong codes: %d", n)
	}
	// A right password does not wipe the count (only a full login does).
	r = e.login("alice")
	if n := e.failedLogins("alice"); n != 5 {
		t.Fatalf("password reset the counter: %d", n)
	}
	for i := 0; i < 5; i++ {
		e.verify(r.str("mfa_token"), "totp", bad)
	}
	// 10 failures: the account is locked; the right password says so and
	// a right code is not even checked.
	r = e.login("alice")
	if r.status != 423 {
		t.Fatalf("locked login: %d %v", r.status, r.body)
	}
	// While locked, a right code is not even checked (and spends nothing).
	e.exec(`UPDATE users SET locked_until = NULL WHERE id = $1`, e.id("alice"))
	r = e.login("alice")
	e.exec(`UPDATE users SET locked_until = NOW() + interval '1 minute' WHERE id = $1`, e.id("alice"))
	if v := e.verify(r.str("mfa_token"), "totp", good); v.status != 423 {
		t.Fatalf("verify while locked: %d %v", v.status, v.body)
	}
	// Parallel tokens do not multiply guesses: the account has spent its
	// 10 codes per 15 minutes, so even a right code now answers 429.
	e.exec(`UPDATE users SET locked_until = NULL WHERE id = $1`, e.id("alice"))
	if v := e.verify(r.str("mfa_token"), "totp", good); v.status != 429 {
		t.Fatalf("per-account attempt budget: %d %v", v.status, v.body)
	}
	// Garbage tokens and a token of another purpose.
	for _, tok := range []string{"", "lmf_x", "nope"} {
		if v := e.verify(tok, "totp", good); v.status != 401 || v.str("error") != "invalid_mfa_token" {
			t.Fatalf("token %q: %d %v", tok, v.status, v.body)
		}
	}
}

// TestPolicy_MFARequiredEnrolmentOnly (T19): a required policy never
// refuses a login; an account without a factor gets an enrolment-only
// session until it enrols.
func TestPolicy_MFARequiredEnrolmentOnly(t *testing.T) {
	e := newMFAEnt(t, "required")
	r := e.login("carol")
	if r.status != 200 || r.str("restricted") != "mfa_enrolment" || r.str("token") == "" {
		t.Fatalf("login under required policy: %d %v", r.status, r.body)
	}
	e.tokens["carol"] = r.str("token")
	for _, c := range []struct{ method, path string }{
		{"GET", "/api/vaults"},
		{"GET", "/api/org"},
		{"POST", "/api/auth/step-up"},
		{"POST", "/api/auth/device-links"},
		{"GET", "/api/users/me/../../api/vaults"},
		{"PATCH", "/api/users/me"},
		{"DELETE", "/api/auth/mfa/factors/00000000-0000-0000-0000-000000000000"},
	} {
		if x := e.do("carol", c.method, c.path, map[string]string{}); x.status != 403 || x.str("error") != "mfa_enrolment_required" {
			t.Fatalf("%s %s on an enrolment-only session: %d %v", c.method, c.path, x.status, x.body)
		}
	}
	if me := e.do("carol", "GET", "/api/users/me", nil); me.status != 200 {
		t.Fatalf("me: %d %v", me.status, me.body)
	}
	st := e.do("carol", "GET", "/api/auth/mfa", nil)
	if st.status != 200 || st.body["required"] != true || st.body["restricted"] != "mfa_enrolment" {
		t.Fatalf("status: %d %v", st.status, st.body)
	}
	// Enrolling lifts the restriction on this session.
	e.enrolTOTP("carol")
	if v := e.do("carol", "GET", "/api/vaults", nil); v.status != 200 {
		t.Fatalf("after enrolment: %d %v", v.status, v.body)
	}
	// The last factor cannot go while the policy requires one.
	st = e.do("carol", "GET", "/api/auth/mfa", nil)
	fid := st.body["factors"].([]any)[0].(map[string]any)["id"].(string)
	if d := e.do("carol", "DELETE", "/api/auth/mfa/factors/"+fid, nil); d.status != 428 {
		t.Fatalf("remove without step-up: %d %v", d.status, d.body)
	}
	// Logout stays possible for a restricted session.
	r = e.login("bob")
	e.tokens["bob"] = r.str("token")
	if lo := e.do("bob", "POST", "/api/auth/logout", nil); lo.status != 204 {
		t.Fatalf("logout: %d %v", lo.status, lo.body)
	}
}

// TestPolicy_RequiredForAdminsMatrix: required_for_admins restricts
// server admins and org owners/admins only; without LUMI_SECRET_KEY no
// policy restricts anyone (nobody could enrol).
func TestPolicy_RequiredForAdminsMatrix(t *testing.T) {
	e := newMFAEnt(t, "required_for_admins")
	e.exec(`UPDATE users SET server_admin = TRUE WHERE id = $1`, e.id("carol"))
	for user, want := range map[string]string{"owner": "mfa_enrolment", "boss": "mfa_enrolment", "carol": "mfa_enrolment", "alice": "", "gina": ""} {
		r := e.login(user)
		if r.status != 200 || r.str("restricted") != want {
			t.Fatalf("%s: %d %v (want restricted %q)", user, r.status, r.body, want)
		}
	}

	t.Setenv("LUMI_SECRET_KEY", "")
	t.Setenv("LUMI_MFA_POLICY", "required")
	e2 := newEnt(t)
	r := e2.login("alice")
	if r.status != 200 || r.str("restricted") != "" {
		t.Fatalf("required without a key: %d %v", r.status, r.body)
	}
	e2.tokens["alice"] = r.str("token")
	if b := e2.do("alice", "POST", "/api/auth/mfa/totp", nil); b.status != 409 || b.str("error") != "secret_key_missing" {
		t.Fatalf("enrol without a key: %d %v", b.status, b.body)
	}
}

// TestMFA_StepUpAsksFactorWhenEnrolled: with a factor the public step-up
// needs password and factor; the mark lives on the session row.
func TestMFA_StepUpAsksFactorWhenEnrolled(t *testing.T) {
	e := newMFAEnt(t, "")
	seed, _ := e.enrolTOTP("boss")
	// The session that enrolled stays valid (it was a full session).
	if r := e.do("boss", "POST", "/api/auth/step-up", map[string]string{"password": entPassword}); r.status != 401 || r.str("error") != "mfa_required" {
		t.Fatalf("password only: %d %v", r.status, r.body)
	}
	if r := e.do("boss", "POST", "/api/auth/step-up", map[string]string{"password": entPassword, "method": "totp", "code": wrongCode(seed)}); r.status != 401 || r.str("error") != "invalid_code" {
		t.Fatalf("wrong code: %d %v", r.status, r.body)
	}
	if r := e.do("boss", "POST", "/api/auth/step-up", map[string]string{"password": "wrong-password-1", "method": "totp", "code": mfa.CodeAt(seed, mfa.StepAt(time.Now())+1)}); r.status != 401 || r.str("error") != "invalid_credentials" {
		t.Fatalf("wrong password: %d %v", r.status, r.body)
	}
	var marked *time.Time
	_ = e.pool.QueryRow(e.ctx, `SELECT step_up_at FROM sessions WHERE user_id = $1 AND step_up_at IS NOT NULL LIMIT 1`, e.id("boss")).Scan(&marked)
	if marked != nil {
		t.Fatal("a failed step-up left a mark")
	}
	if r := e.do("boss", "POST", "/api/auth/step-up", map[string]string{"password": entPassword, "method": "totp", "code": mfa.CodeAt(seed, mfa.StepAt(time.Now())+1)}); r.status != 200 {
		t.Fatalf("password + factor: %d %v", r.status, r.body)
	}
	if err := e.pool.QueryRow(e.ctx, `SELECT step_up_at FROM sessions WHERE user_id = $1 AND step_up_at IS NOT NULL LIMIT 1`, e.id("boss")).Scan(&marked); err != nil || marked == nil {
		t.Fatalf("step-up mark not persisted: %v", err)
	}
	// The mark serves a privilege action (§7.3 self-add).
	vault := e.book("owner", map[string]any{"kind": "org"})
	if r := e.do("boss", "POST", "/api/org/books/"+vault+"/self-add", map[string]string{"role": "Viewer"}); r.status/100 != 2 {
		t.Fatalf("self-add after step-up: %d %v", r.status, r.body)
	}
	// A stale mark (older than 5 min) is not a step-up.
	e.exec(`UPDATE sessions SET step_up_at = NOW() - interval '6 minutes' WHERE user_id = $1`, e.id("boss"))
	vault2 := e.book("owner", map[string]any{"kind": "org"})
	if r := e.do("boss", "POST", "/api/org/books/"+vault2+"/self-add", map[string]string{"role": "Viewer"}); r.status != 428 {
		t.Fatalf("stale step-up: %d %v", r.status, r.body)
	}
	// A user without a factor keeps the E1 password-only contract.
	if r := e.do("alice", "POST", "/api/auth/step-up", map[string]string{"password": entPassword}); r.status != 200 {
		t.Fatalf("no-factor step-up: %d %v", r.status, r.body)
	}
	// Removing the factor with a fresh step-up; then login is password-only.
	e.exec(`UPDATE sessions SET step_up_at = NOW() WHERE user_id = $1`, e.id("boss"))
	st := e.do("boss", "GET", "/api/auth/mfa", nil)
	fid := st.body["factors"].([]any)[0].(map[string]any)["id"].(string)
	if d := e.do("boss", "DELETE", "/api/auth/mfa/factors/"+fid, nil); d.status != 204 {
		t.Fatalf("remove factor: %d %v", d.status, d.body)
	}
	if r := e.login("boss"); r.status != 200 || r.str("token") == "" {
		t.Fatalf("login after removal: %d %v", r.status, r.body)
	}
	var left int
	_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM recovery_codes WHERE user_id = $1`, e.id("boss")).Scan(&left)
	if left != 0 {
		t.Fatalf("recovery codes outlived the last factor: %d", left)
	}
}

// adminWithMFA builds the admin API with the panel password login and
// second factors wired like startAdmin.
func (e *entEnv) adminWithMFA() (*fiber.App, string) {
	e.t.Helper()
	h, secret := e.adminHTTPWithMFA()
	return h.App(), secret
}

// adminHTTPWithMFA is adminWithMFA before App(), for tests that mount
// more route groups.
func (e *entEnv) adminHTTPWithMFA() (*admin.HTTP, string) {
	e.t.Helper()
	cfg := config{publicBaseURL: "https://e1.test"}
	svc, err := buildCLIAdmin(e.ctx, cfg, zerolog.Nop(), e.pool, e.fsMgr)
	if err != nil {
		e.t.Fatal(err)
	}
	authSvc, err := auth.NewService(authUserRepoAdapter{pg.NewUserStore(e.pool)}, pg.NewSessionStore(e.pool),
		pg.NewConsentStore(e.pool), pg.NewAuditStore(e.pool), auth.Config{BcryptCost: 4})
	if err != nil {
		e.t.Fatal(err)
	}
	box, err := secretbox.FromEnv(os.Getenv)
	if err != nil {
		e.t.Fatal(err)
	}
	m, err := buildMFA(cfg, zerolog.Nop(), e.pool, authSvc, pg.NewAuditStore(e.pool), box)
	if err != nil {
		e.t.Fatal(err)
	}
	svc.Login, svc.Passwords, svc.MFA = authSvc, authSvc, m
	secret, _, err := svc.CreateToken(e.ctx, admin.Actor{}, "e4", time.Hour)
	if err != nil {
		e.t.Fatal(err)
	}
	return &admin.HTTP{Service: svc, StartedAt: time.Now()}, secret
}

// TestAdmin_StepUpAsksFactorWhenEnrolled (T6): the panel login and the
// panel step-up of a server admin with a factor both need the factor.
func TestAdmin_StepUpAsksFactorWhenEnrolled(t *testing.T) {
	e := newMFAEnt(t, "")
	e.exec(`UPDATE users SET server_admin = TRUE WHERE id = $1`, e.id("owner"))
	seed, ownerCodes := e.enrolTOTP("owner")
	app, _ := e.adminWithMFA()

	r := e.call(app, "", "POST", "/admin/v1/session", map[string]string{"username": "owner", "password": entPassword})
	if r.status != 401 || r.str("error") != "mfa_required" || r.str("token") != "" {
		t.Fatalf("panel login with a factor: %d %v", r.status, r.body)
	}
	if v := e.call(app, "", "POST", "/admin/v1/session/mfa", map[string]string{"mfa_token": r.str("mfa_token"), "method": "totp", "code": wrongCode(seed)}); v.status != 401 || v.str("error") != "invalid_code" {
		t.Fatalf("panel wrong code: %d %v", v.status, v.body)
	}
	// A public-login token never finishes a panel login.
	pub := e.login("owner")
	if v := e.call(app, "", "POST", "/admin/v1/session/mfa", map[string]string{"mfa_token": pub.str("mfa_token"), "method": "totp", "code": mfa.CodeAt(seed, mfa.StepAt(time.Now())+1)}); v.status != 401 || v.str("error") != "invalid_mfa_token" {
		t.Fatalf("cross-purpose token: %d %v", v.status, v.body)
	}
	v := e.call(app, "", "POST", "/admin/v1/session/mfa", map[string]string{"mfa_token": r.str("mfa_token"), "method": "totp", "code": mfa.CodeAt(seed, mfa.StepAt(time.Now())+1)})
	if v.status != 201 || !strings.HasPrefix(v.str("token"), "lps_") {
		t.Fatalf("panel login with factor: %d %v", v.status, v.body)
	}
	lps := "Bearer " + v.str("token")
	if s := e.call(app, lps, "POST", "/admin/v1/step-up", map[string]string{"password": entPassword}); s.status != 401 || s.str("error") != "mfa_required" {
		t.Fatalf("panel step-up, password only: %d %v", s.status, s.body)
	}
	// MFA reset from the panel needs the step-up.
	if x := e.call(app, lps, "POST", "/admin/v1/users/"+e.id("alice").String()+"/mfa/reset", map[string]string{"username": "alice"}); x.status != 428 {
		t.Fatalf("reset without step-up: %d %v", x.status, x.body)
	}
	_, codes := e.enrolTOTP("bob") // a recovery code of someone else never passes
	if s := e.call(app, lps, "POST", "/admin/v1/step-up", map[string]string{"password": entPassword, "method": "recovery", "code": codes[0]}); s.status != 401 || s.str("error") != "invalid_code" {
		t.Fatalf("someone else's recovery code: %d %v", s.status, s.body)
	}
	// An older step than the last accepted one is a replay.
	if s := e.call(app, lps, "POST", "/admin/v1/step-up", map[string]string{"password": entPassword, "method": "totp", "code": mfa.CodeAt(seed, mfa.StepAt(time.Now())-1)}); s.status != 401 || s.str("error") != "invalid_code" {
		t.Fatalf("older step: %d %v", s.status, s.body)
	}
	if s := e.call(app, lps, "POST", "/admin/v1/step-up", map[string]string{"password": entPassword, "method": "recovery", "code": ownerCodes[0]}); s.status != 200 || s.str("expires_at") == "" {
		t.Fatalf("panel step-up with factor: %d %v", s.status, s.body)
	}
	if x := e.call(app, lps, "POST", "/admin/v1/users/"+e.id("alice").String()+"/mfa/reset", map[string]string{"username": "alice"}); x.status != 200 {
		t.Fatalf("reset after step-up: %d %v", x.status, x.body)
	}
	// An lpa_ token cannot step up (it has no person behind it).
	_, lpa := e.adminWithMFA()
	if s := e.call(app, "Bearer "+lpa, "POST", "/admin/v1/step-up", map[string]string{"password": entPassword}); s.status != 409 {
		t.Fatalf("lpa_ step-up: %d %v", s.status, s.body)
	}
}

// TestAdmin_CredentialResetNotifiesUser (T4, §7.4): an admin MFA reset
// removes the factors, ends every session and leaves a notice.
func TestAdmin_CredentialResetNotifiesUser(t *testing.T) {
	e := newMFAEnt(t, "")
	e.enrolTOTP("alice")
	app, lpa := e.adminWithMFA()
	old := e.tokens["alice"]
	path := "/admin/v1/users/" + e.id("alice").String() + "/mfa/reset"
	if x := e.call(app, "Bearer "+lpa, "POST", path, map[string]string{"username": "bob"}); x.status != 400 {
		t.Fatalf("wrong re-typed name: %d %v", x.status, x.body)
	}
	x := e.call(app, "Bearer "+lpa, "POST", path, map[string]string{"username": "alice"})
	if x.status != 200 || x.body["factors"].(float64) != 1 {
		t.Fatalf("reset: %d %v", x.status, x.body)
	}
	if me := e.call(e.app, "Bearer "+old, "GET", "/api/users/me", nil); me.status != 401 {
		t.Fatalf("old session after reset: %d", me.status)
	}
	r := e.login("alice")
	if r.status != 200 || r.str("token") == "" {
		t.Fatalf("login after reset is password-only: %d %v", r.status, r.body)
	}
	e.tokens["alice"] = r.str("token")
	n := e.do("alice", "GET", "/api/users/me/notices", nil)
	list := n.body["notices"].([]any)
	if len(list) != 1 || list[0].(map[string]any)["kind"] != "mfa_reset" {
		t.Fatalf("notices: %v", n.body)
	}
	id := list[0].(map[string]any)["id"].(string)
	if a := e.do("bob", "POST", "/api/users/me/notices/"+id+"/seen", nil); a.status != 404 {
		t.Fatalf("someone else's notice: %d", a.status)
	}
	if a := e.do("alice", "POST", "/api/users/me/notices/"+id+"/seen", nil); a.status != 204 {
		t.Fatalf("ack: %d %v", a.status, a.body)
	}
	if n := e.do("alice", "GET", "/api/users/me/notices", nil); len(n.body["notices"].([]any)) != 0 {
		t.Fatalf("acked notice still listed: %v", n.body)
	}
	var audits int
	_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM audit_log WHERE action = 'auth.mfa.reset' AND user_id = $1`, e.id("alice")).Scan(&audits)
	if audits != 1 {
		t.Fatalf("auth.mfa.reset audit rows: %d", audits)
	}
}

// TestCLI_MFAResetBreakGlass: `lumi-server user mfa-reset` on the host.
func TestCLI_MFAResetBreakGlass(t *testing.T) {
	e := newMFAEnt(t, "")
	e.enrolTOTP("owner")
	svc, err := buildCLIAdmin(e.ctx, config{publicBaseURL: "https://e1.test"}, zerolog.Nop(), e.pool, e.fsMgr)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	env := &cliEnv{out: &out, err: &out}
	if err := env.userMFAReset(context.Background(), svc, []string{"owner"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "removed 1 second factor") {
		t.Fatalf("output: %q", out.String())
	}
	if r := e.login("owner"); r.status != 200 {
		t.Fatalf("login after break-glass: %d %v", r.status, r.body)
	}
}

func TestMFA_RestrictedAllowList(t *testing.T) {
	ok := [][2]string{
		{"GET", "/api/users/me"}, {"GET", "/API/Users/Me"}, {"POST", "/api/auth/logout"},
		{"GET", "/api/auth/mfa"}, {"POST", "/api/auth/mfa/totp"},
		{"POST", "/api/auth/mfa/totp/0b6a1a4e-2f1c-4c55-9a39-3f0d7e2b1c11/confirm"},
		{"GET", "/api/users/me/notices"},
	}
	for _, c := range ok {
		if !auth.RestrictedAllowed(c[0], c[1]) {
			t.Fatalf("%v refused", c)
		}
	}
	bad := [][2]string{
		{"POST", "/api/users/me"}, {"PATCH", "/api/users/me"}, {"GET", "/api/users/me/"},
		{"GET", "/api/users/me/../../vaults"}, {"GET", "/api/auth/mfa/%2e%2e/step-up"},
		{"POST", "/api/auth/step-up"}, {"DELETE", "/api/auth/mfa/factors/0b6a1a4e-2f1c-4c55-9a39-3f0d7e2b1c11"},
		{"POST", "/api/auth/mfa/recovery-codes"}, {"GET", "/api/events"}, {"POST", "/api/auth/device-links"},
		{"GET", "//api/users/me"},
	}
	for _, c := range bad {
		if auth.RestrictedAllowed(c[0], c[1]) {
			t.Fatalf("%v allowed", c)
		}
	}
}

// TestPolicy_InviteSignupEnrolmentOnly: a signup through an invite gets
// an enrolment-only first session when the policy requires a factor.
func TestPolicy_InviteSignupEnrolmentOnly(t *testing.T) {
	e := newMFAEnt(t, "required")
	e.tokens["alice"] = e.login("alice").str("token")
	e.enrolTOTP("alice")
	vault := e.book("alice", map[string]any{})
	inv := e.do("alice", "POST", "/api/vaults/"+vault+"/invites", map[string]any{"role_id": e.roleID("alice", vault, "Viewer"), "max_uses": 1,
		"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
	if inv.status != 201 {
		t.Fatalf("invite: %d %v", inv.status, inv.body)
	}
	s := e.call(e.app, "", "POST", "/api/invites/"+inv.str("token")+"/accept", map[string]any{"username": "newbie", "password": "newbie-pass-123",
		"consent": map[string]any{"tos_version": "1", "privacy_version": "1", "accepted_at": time.Now().UTC().Format(time.RFC3339)}})
	if s.status != 201 || s.str("restricted") != "mfa_enrolment" {
		t.Fatalf("signup: %d %v", s.status, s.body)
	}
	if v := e.call(e.app, "Bearer "+s.str("token"), "GET", "/api/vaults", nil); v.status != 403 || v.str("error") != "mfa_enrolment_required" {
		t.Fatalf("restricted signup session: %d %v", v.status, v.body)
	}
}

// TestMFA_ExportHasNoSecrets: mfa.json in the account export carries
// factor metadata only (§16.3).
func TestMFA_ExportHasNoSecrets(t *testing.T) {
	e := newMFAEnt(t, "")
	seed, codes := e.enrolTOTP("alice")
	r := e.do("alice", "GET", "/api/users/me/export", nil)
	if r.status != 200 {
		t.Fatalf("export: %d", r.status)
	}
	zr, err := zip.NewReader(strings.NewReader(r.raw), int64(len(r.raw)))
	if err != nil {
		t.Fatal(err)
	}
	var all, mfaJSON string
	for _, f := range zr.File {
		rc, _ := f.Open()
		b, _ := io.ReadAll(rc)
		_ = rc.Close()
		all += string(b)
		if f.Name == "mfa.json" {
			mfaJSON = string(b)
		}
	}
	if !strings.Contains(mfaJSON, `"totp"`) || !strings.Contains(mfaJSON, `"recovery_codes_remaining": 10`) {
		t.Fatalf("mfa.json: %s", mfaJSON)
	}
	for _, secret := range append([]string{mfa.SeedBase32(seed), string(seed)}, codes...) {
		if strings.Contains(all, secret) {
			t.Fatal("a secret in the export")
		}
	}
}

// TestMFA_TOTPReplayConcurrent: the same code raced on several
// challenges at once signs in exactly once (last_step compare-and-set).
func TestMFA_TOTPReplayConcurrent(t *testing.T) {
	e := newMFAEnt(t, "")
	seed, _ := e.enrolTOTP("alice")
	code := mfa.CodeAt(seed, mfa.StepAt(time.Now())+1)
	const n = 6
	tokens := make([]string, n)
	for i := range tokens {
		tokens[i] = e.login("alice").str("mfa_token")
	}
	results := make(chan int, n)
	for _, tok := range tokens {
		go func(tok string) {
			results <- e.verifyRaw(tok, code)
		}(tok)
	}
	ok := 0
	for i := 0; i < n; i++ {
		if <-results == 200 {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("%d of %d parallel uses of one code succeeded", ok, n)
	}
}

// verifyRaw is verify without t.Helper/Fatal (safe off the test goroutine).
func (e *entEnv) verifyRaw(token, code string) int {
	body := strings.NewReader(`{"mfa_token":"` + token + `","method":"totp","code":"` + code + `"}`)
	req := httptest.NewRequest("POST", "/api/auth/mfa/verify", body)
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.app.Test(req, -1)
	if err != nil {
		return 0
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

// TestStepUp_PasswordOnlyWithoutKeyOrFactor: without LUMI_SECRET_KEY and
// without a factor the public and panel step-ups keep the E1 contract
// (428 on the action, then password alone).
func TestStepUp_PasswordOnlyWithoutKeyOrFactor(t *testing.T) {
	t.Setenv("LUMI_SECRET_KEY", "")
	t.Setenv("LUMI_MFA_POLICY", "")
	e := newEnt(t)
	vault := e.book("owner", map[string]any{"kind": "org"})
	if r := e.do("boss", "POST", "/api/org/books/"+vault+"/self-add", map[string]string{"role": "Viewer"}); r.status != 428 {
		t.Fatalf("self-add before step-up: %d %v", r.status, r.body)
	}
	if r := e.do("boss", "POST", "/api/auth/step-up", map[string]string{"password": "wrong-password-1"}); r.status != 401 || r.str("error") != "invalid_credentials" {
		t.Fatalf("wrong password: %d %v", r.status, r.body)
	}
	e.stepUp("boss")
	if r := e.do("boss", "POST", "/api/org/books/"+vault+"/self-add", map[string]string{"role": "Viewer"}); r.status/100 != 2 {
		t.Fatalf("self-add after step-up: %d %v", r.status, r.body)
	}
	e.exec(`UPDATE users SET server_admin = TRUE WHERE id = $1`, e.id("owner"))
	app, _ := e.adminWithMFA()
	l := e.call(app, "", "POST", "/admin/v1/session", map[string]string{"username": "owner", "password": entPassword})
	if l.status != 201 {
		t.Fatalf("panel login: %d %v", l.status, l.body)
	}
	lps := "Bearer " + l.str("token")
	if s := e.call(app, lps, "POST", "/admin/v1/step-up", map[string]string{"password": "wrong-password-1"}); s.status != 401 || s.str("error") != "invalid_credentials" {
		t.Fatalf("panel wrong password: %d %v", s.status, s.body)
	}
	if s := e.call(app, lps, "POST", "/admin/v1/step-up", map[string]string{"password": entPassword}); s.status != 200 || s.str("expires_at") == "" {
		t.Fatalf("panel password-only step-up: %d %v", s.status, s.body)
	}
}

// TestMFA_SecondFactorNeedsStepUp: with a factor enrolled, adding another
// needs a fresh step-up with the existing factor; an enrolment-only
// session left over from before the first factor ends when it is confirmed.
func TestMFA_SecondFactorNeedsStepUp(t *testing.T) {
	e := newMFAEnt(t, "required")
	other := e.login("alice").str("token") // a second enrolment-only session
	e.tokens["alice"] = e.login("alice").str("token")
	seed, codes := e.enrolTOTP("alice")
	if me := e.call(e.app, "Bearer "+other, "GET", "/api/users/me", nil); me.status != 401 {
		t.Fatalf("other enrolment-only session after the first factor: %d", me.status)
	}
	if b := e.do("alice", "POST", "/api/auth/mfa/totp", nil); b.status != 428 {
		t.Fatalf("second factor without step-up: %d %v", b.status, b.body)
	}
	if s := e.do("alice", "POST", "/api/auth/step-up", map[string]string{"password": entPassword, "method": "recovery", "code": codes[0]}); s.status != 200 {
		t.Fatalf("step-up: %d %v", s.status, s.body)
	}
	b := e.do("alice", "POST", "/api/auth/mfa/totp", nil)
	if b.status != 201 {
		t.Fatalf("second factor after step-up: %d %v", b.status, b.body)
	}
	_ = seed
}
