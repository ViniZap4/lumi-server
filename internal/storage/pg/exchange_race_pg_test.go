package pg

// Revocation races (docs/SPEC-ENTERPRISE.md §9.12.9): a request already
// past client authentication when an admin disables the client, removes
// its key or disables the provider must not end with a live session.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"io"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/sso"
	"github.com/ViniZap4/lumi-server/internal/sso/ssotest"
)

// racyStore runs hook (an admin act) once, between client
// authentication and session issue.
type racyStore struct {
	*SSOStore
	hook func()
	once sync.Once
}

func (r *racyStore) FindIdentityByStableSubject(ctx context.Context, p uuid.UUID, s string) (sso.IdentityRow, error) {
	r.once.Do(r.hook)
	return r.SSOStore.FindIdentityByStableSubject(ctx, p, s)
}

func raceRevocation(t *testing.T, act func(x *exEnv)) {
	t.Helper()
	x := newExEnv(t, nil)
	rs := &racyStore{SSOStore: x.store}
	x.svc.EnableExchange(rs, x.rec)
	rs.hook = func() { act(x) }
	out, e := x.do(nil)
	if e == nil {
		if _, _, err := x.auth.Validate(x.ctx, out.Token); err == nil {
			t.Fatal("a session issued across the revocation is live")
		}
		t.Fatal("a session was issued across the revocation")
	}
	wantEx(t, e, "invalid_client", "")
	if e.Audit != "client_revoked" {
		t.Fatalf("audit %s", e.Audit)
	}
}

func TestExchange_DisableRaceLeavesNoSession(t *testing.T) {
	raceRevocation(t, func(x *exEnv) {
		if _, err := x.svc.UpdateExchangeClient(context.Background(), sso.Actor{}, x.prov.ID, x.client.ID, sso.ExchangeClientInput{Enabled: ptrB(false)}); err != nil {
			t.Error(err)
		}
	})
}

func TestExchange_KeyRemovalRaceLeavesNoSession(t *testing.T) {
	raceRevocation(t, func(x *exEnv) {
		k2, _ := rsa.GenerateKey(rand.Reader, 2048)
		jwk, _ := json.Marshal(ssotest.PublicJWK("ck2", &k2.PublicKey))
		if _, err := x.svc.AddExchangeKey(context.Background(), sso.Actor{}, x.prov.ID, x.client.ID, jwk); err != nil {
			t.Error(err)
		}
		if _, err := x.svc.RemoveExchangeKey(context.Background(), sso.Actor{}, x.prov.ID, x.client.ID, "ck1"); err != nil {
			t.Error(err)
		}
	})
}

func TestExchange_ProviderDisableRaceLeavesNoSession(t *testing.T) {
	raceRevocation(t, func(x *exEnv) {
		if _, err := x.svc.UpdateProvider(context.Background(), sso.Actor{}, x.prov.ID, sso.ProviderInput{Enabled: ptrB(false)}); err != nil {
			t.Error(err)
		}
	})
}

// TestExchange_GarbageFromManyIPsDoesNotLockOutClients: pre-auth
// failures without a valid client signature count per IP only, whether
// they name no client or a real enabled one (its client_id is no
// secret): a backend still exchanges after 40 IPs sent 20 failures each
// of every kind, 2400 in all (T36).
func TestExchange_GarbageFromManyIPsDoesNotLockOutClients(t *testing.T) {
	x := newExEnv(t, nil)
	forger, _ := rsa.GenerateKey(rand.Reader, 2048)
	unknown := x.form("x.y.z")
	unknown.ClientID = "nobody"
	junk := x.form("x.y.z")
	junk.ClientAssertion = "a.b.c"
	forged := x.form("x.y.z")
	forged.ClientAssertion = x.assertion(x.client.Slug, forger, nil)
	for n, f := range []sso.ExchangeForm{unknown, junk, forged} {
		for ip := 0; ip < 40; ip++ {
			for i := 0; i < 20; i++ { // the per-IP ceiling: every try is counted
				_, e := x.svc.Exchange(x.ctx, sso.ExchangeInput{Form: f, IP: "198.51." + itoa(100+n) + "." + itoa(ip)})
				if e == nil || e.Code == "rate_limited" && e.Audit == "client_auth_rate" {
					t.Fatalf("forged traffic reached the client budget: %+v", e)
				}
			}
		}
	}
	out, e := x.do(nil)
	wantOK(t, out, e)
}

// TestExchange_DeleteProviderNotifiesStreams: deleting a provider ends
// its exchange sessions in the delete's transaction and tells the
// streams about every one of them (§9.12.9).
func TestExchange_DeleteProviderNotifiesStreams(t *testing.T) {
	x := newExEnv(t, nil)
	out, e := x.do(nil)
	wantOK(t, out, e)
	if err := x.svc.DeleteProvider(x.ctx, sso.Actor{}, x.prov.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.auth.Validate(x.ctx, out.Token); err == nil {
		t.Fatal("session survived the provider delete")
	}
	x.rec.mu.Lock()
	defer x.rec.mu.Unlock()
	if len(x.rec.keys) != 1 || x.rec.keys[0] != hashSessionToken(out.Token) || len(x.rec.users) != 1 {
		t.Fatalf("streams not told: %v %v", x.rec.keys, x.rec.users)
	}
}

// TestExchange_HTTPDuplicateJSONKeyRefused: over HTTP, a repeated JSON
// key is 400 invalid_request.
func TestExchange_HTTPDuplicateJSONKeyRefused(t *testing.T) {
	x := newExEnv(t, nil)
	app := fiber.New()
	sso.NewHandlers(x.svc, nil, nil).Register(app, func(c *fiber.Ctx) error { return c.Next() })
	good := x.form(x.idp.AccessToken(x.claims(nil)))
	q := func(s string) string { b, _ := json.Marshal(s); return string(b) }
	body := `{"grant_type":` + q(good.GrantType) + `,"subject_token":` + q(good.SubjectToken) + `,"subject_token_type":` + q(good.SubjectTokenType) +
		`,"client_id":` + q(good.ClientID) + `,"client_assertion_type":` + q(good.ClientAssertionType) +
		`,"client_assertion":"garbage","client_assertion":` + q(good.ClientAssertion) + `}`
	req := httptest.NewRequest("POST", "/api/auth/exchange", bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	resp, err := app.Test(req, 10000)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 400 || !bytes.Contains(b, []byte(`"invalid_request"`)) || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%d %s", resp.StatusCode, b)
	}
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }
