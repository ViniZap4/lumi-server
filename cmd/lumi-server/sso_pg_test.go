package main

import (
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/admin"
	"github.com/ViniZap4/lumi-server/internal/sso"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
)

// TestSSO_AdminProvidersAndInertness drives the real app: with no
// provider the SSO surface is inert (no /api/info fields, device flow
// 404, empty provider list); a provider created through /admin/v1 never
// returns its secret, and then /api/info and the public list show it.
func TestSSO_AdminProvidersAndInertness(t *testing.T) {
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	t.Setenv("LUMI_SECRET_KEY", base64.StdEncoding.EncodeToString(k))
	e := newEnt(t)
	info := e.call(e.app, "", "GET", "/api/info", nil)
	if _, ok := info.body["password_login"]; ok || strings.Contains(info.raw, "providers") {
		t.Fatalf("unconfigured /api/info: %s", info.raw)
	}
	if r := e.call(e.app, "", "POST", "/api/auth/device/code", map[string]string{"client": "tui", "label": "x"}); r.status != 404 {
		t.Fatalf("device flow without provider: %d %s", r.status, r.raw)
	}
	if r := e.call(e.app, "", "GET", "/api/auth/sso/providers", nil); r.raw != "[]" {
		t.Fatalf("providers: %s", r.raw)
	}

	ctx := e.ctx
	cfg := config{publicBaseURL: "https://e1.test"}
	svc, err := buildCLIAdmin(ctx, cfg, zerolog.Nop(), e.pool, e.fsMgr)
	if err != nil {
		t.Fatal(err)
	}
	secret, _, err := svc.CreateToken(ctx, admin.Actor{}, "e2", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	secrets, _ := sso.NewSecrets(k, nil)
	prov := sso.NewService(pg.NewSSOStore(e.pool), nil, pg.NewAuditStore(e.pool), sso.Options{PublicBaseURL: "https://e1.test", Secrets: secrets})
	app := (&admin.HTTP{Service: svc, StartedAt: time.Now(), Providers: prov}).App()
	authz := "Bearer " + secret
	r := e.call(app, authz, "POST", "/admin/v1/providers", map[string]any{
		"slug": "acme", "display_name": "Acme", "kind": "oidc", "issuer": "https://idp.acme.example",
		"client_id": "lumi", "client_secret": "super-secret-value", "enabled": true,
		"config": map[string]any{"jit": true},
	})
	if r.status != 422 || r.str("error") != "jit_needs_restriction" {
		t.Fatalf("unrestricted JIT: %d %s", r.status, r.raw)
	}
	r = e.call(app, authz, "POST", "/admin/v1/providers", map[string]any{
		"slug": "acme", "display_name": "Acme", "kind": "oidc", "issuer": "https://idp.acme.example",
		"client_id": "lumi", "client_secret": "super-secret-value", "enabled": true,
		"config": map[string]any{"jit": true, "allowed_email_domains": []string{"acme.example"}},
	})
	if r.status != 201 || strings.Contains(r.raw, "super-secret-value") || r.body["client_secret_set"] != true ||
		r.str("callback_url") != "https://e1.test/api/auth/sso/"+r.str("id")+"/callback" {
		t.Fatalf("create: %d %s", r.status, r.raw)
	}
	id := r.str("id")
	for _, path := range []string{"/admin/v1/providers", "/admin/v1/providers/" + id} {
		if g := e.call(app, authz, "GET", path, nil); g.status != 200 || strings.Contains(g.raw, "super-secret-value") {
			t.Fatalf("%s: %d %s", path, g.status, g.raw)
		}
	}
	// A plain admin token cannot move password_login away from enabled.
	if p := e.call(app, authz, "PUT", "/admin/v1/policies/password_login", map[string]string{"value": "disabled"}); p.status != 409 || p.str("error") != "sso_admin_required" {
		t.Fatalf("policy: %d %s", p.status, p.raw)
	}
	info = e.call(e.app, "", "GET", "/api/info", nil)
	if info.str("password_login") != "enabled" || !strings.Contains(info.raw, `"slug":"acme"`) {
		t.Fatalf("configured /api/info: %s", info.raw)
	}
	if r := e.call(e.app, "", "POST", "/api/auth/device/code", map[string]string{"client": "tui", "label": "x"}); r.status != 200 || r.str("user_code") == "" {
		t.Fatalf("device flow with provider: %d %s", r.status, r.raw)
	}
	var actions []string
	rows, _ := e.pool.Query(ctx, `SELECT action FROM audit_log WHERE action LIKE 'idp.%'`)
	for rows.Next() {
		var a string
		_ = rows.Scan(&a)
		actions = append(actions, a)
	}
	rows.Close()
	if !contains(actions, "idp.create") {
		t.Fatalf("audit: %v", actions)
	}
	if d := e.call(app, authz, "DELETE", "/admin/v1/providers/"+id, nil); d.status != 204 {
		t.Fatalf("delete: %d %s", d.status, d.raw)
	}
}
