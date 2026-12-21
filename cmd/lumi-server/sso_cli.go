package main

// Host-only break-glass for single sign-on (docs/SPEC-ENTERPRISE.md §12,
// §9.8). These never go through HTTP and are audited as cli.*:
//
//	lumi-server policy set password_login enabled|admin_only|disabled
//	lumi-server policy set sso_session_ttl <duration>
//	lumi-server policy set registration open|invite-only
//	lumi-server policy show
//	lumi-server secrets rotate      re-encrypt provider secrets with LUMI_SECRET_KEY
//	                                (LUMI_SECRET_KEY_PREVIOUS holds the old key)
//
// `lumi-server user password <user>` and `lumi-server admin grant <user>`
// (admin_cli.go) complete the break-glass set.

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/joho/godotenv"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/sso"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
)

const ssoUsage = `Single sign-on (host only):
  lumi-server policy show
  lumi-server policy set password_login enabled|admin_only|disabled
  lumi-server policy set sso_session_ttl <duration, 1h..720h>
  lumi-server policy set registration open|invite-only
  lumi-server secrets rotate`

func isSSOCommand(cmd string) bool { return cmd == "policy" || cmd == "secrets" }

func ssoCLI(args []string) int {
	_ = godotenv.Load()
	cfg, err := loadConfig()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: config:", err)
		return 1
	}
	ctx := context.Background()
	pool, err := pg.New(ctx, cfg.databaseURL)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: postgres:", err)
		return 1
	}
	defer pool.Close()
	secrets, err := sso.SecretsFromEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	return runSSOCLI(ctx, pool, secrets, auth.RegistrationPolicy(cfg.registration), args, os.Stdout, os.Stderr)
}

// runSSOCLI runs one command; registration is the LUMI_REGISTRATION
// default `policy show` falls back to.
func runSSOCLI(ctx context.Context, pool *pgxpool.Pool, secrets *sso.Secrets, registration auth.RegistrationPolicy, args []string, out, errw io.Writer) int {
	store := pg.NewSSOStore(pool)
	svc := sso.NewService(store, nil, pg.NewAuditStore(pool), sso.Options{Secrets: secrets, Registration: registration, Logger: zerolog.Nop()})
	usage := func() int { fmt.Fprintln(errw, ssoUsage); return exitUsage }
	switch {
	case len(args) == 2 && args[0] == "policy" && args[1] == "show":
		p, err := svc.GetPolicies(ctx)
		if err != nil {
			fmt.Fprintln(errw, "error: cannot read the policies:", err)
			return 1
		}
		fmt.Fprintf(out, "password_login\t%s\nsso_session_ttl\t%s\nregistration\t%s (%s)\n", p.PasswordLogin, p.SSOSessionTTL, p.Registration, p.RegistrationSource)
		return exitOK
	case len(args) == 4 && args[0] == "policy" && args[1] == "set":
		if err := svc.SetPolicyCLI(ctx, args[2], args[3]); err != nil {
			fmt.Fprintln(errw, "error:", err)
			return 1
		}
		fmt.Fprintf(out, "%s = %s\n", args[2], args[3])
		return exitOK
	case len(args) == 2 && args[0] == "secrets" && args[1] == "rotate":
		n, err := svc.RotateSecrets(ctx)
		if err != nil {
			fmt.Fprintln(errw, "error:", err)
			return 1
		}
		fmt.Fprintf(out, "re-encrypted %d provider secret(s)\n", n)
		return exitOK
	}
	return usage()
}
