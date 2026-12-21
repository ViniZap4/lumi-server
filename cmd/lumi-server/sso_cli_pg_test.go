package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"testing"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"golang.org/x/crypto/bcrypt"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/sso"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
)

// TestCLI_BreakGlassRestoresPassword (T19, §12): with password login
// disabled, the host CLI turns it back on and the admin signs in again;
// `policy set` refuses unknown values.
func TestCLI_BreakGlassRestoresPassword(t *testing.T) {
	dsn := os.Getenv("LUMI_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LUMI_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	if err := pg.Migrate(ctx, dsn, "../../migrations"); err != nil {
		t.Fatal(err)
	}
	pool, err := pg.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	defer func() { _, _ = pool.Exec(context.Background(), `DELETE FROM server_settings`) }()
	users := pg.NewUserStore(pool)
	authSvc, err := auth.NewService(authUserRepoAdapter{users}, pg.NewSessionStore(pool), pg.NewConsentStore(pool), pg.NewAuditStore(pool), auth.Config{Logger: zerolog.Nop()})
	if err != nil {
		t.Fatal(err)
	}
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	secrets, _ := sso.NewSecrets(k, nil)
	authSvc.SetPasswordPolicy(sso.NewService(pg.NewSSOStore(pool), authSvc, nil, sso.Options{Secrets: secrets}).PasswordLogin)
	hash, _ := bcrypt.GenerateFromPassword([]byte("correct horse 9"), bcrypt.MinCost)
	name := "bg" + uuid.NewString()[:8]
	u, err := users.CreateUser(ctx, pg.CreateUserInput{Username: name, PasswordHash: string(hash)})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = pool.Exec(context.Background(), `DELETE FROM users WHERE id = $1`, u.ID) }()
	_, _ = pool.Exec(ctx, `UPDATE users SET server_admin = TRUE WHERE id = $1`, u.ID)

	run := func(args ...string) (string, int) {
		var out, errw bytes.Buffer
		code := runSSOCLI(ctx, pool, secrets, auth.PolicyInviteOnly, args, &out, &errw)
		return out.String() + errw.String(), code
	}
	if out, code := run("policy", "set", "password_login", "disabled"); code != 0 {
		t.Fatalf("set disabled: %s", out)
	}
	login := func() error {
		_, err := authSvc.Login(ctx, auth.LoginInput{Username: name, Password: "correct horse 9"})
		return err
	}
	if err := login(); !errors.Is(err, domain.ErrInvalidCredentials) {
		t.Fatalf("login while disabled: %v", err)
	}
	if out, code := run("policy", "set", "password_login", "admin_only"); code != 0 {
		t.Fatalf("admin_only: %s", out)
	}
	if err := login(); err != nil {
		t.Fatalf("server admin under admin_only: %v", err)
	}
	if _, code := run("policy", "set", "password_login", "nope"); code == 0 {
		t.Fatal("bad value accepted")
	}
	if out, code := run("policy", "set", "password_login", "enabled"); code != 0 {
		t.Fatalf("set enabled: %s", out)
	}
	if err := login(); err != nil {
		t.Fatalf("after break-glass: %v", err)
	}
	var n int
	_ = pool.QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action = 'cli.policy_set' AND created_at > NOW() - interval '1 minute'`).Scan(&n)
	if n < 3 {
		t.Fatalf("cli.policy_set audited %d times", n)
	}
}
