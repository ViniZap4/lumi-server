// Command lumi-server is the v2 multi-tenant collaborative note server.
//
// Subcommands:
//
//	lumi-server                    start the HTTP server
//	lumi-server migrate up         run all pending migrations
//	lumi-server migrate down N     roll back N migrations
//	lumi-server migrate status     print current migration version
//	lumi-server version            print version
//	lumi-server token|user|...     administration (see admin_cli.go)
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/recover"
	"github.com/gofiber/fiber/v2/middleware/requestid"
	"github.com/golang-migrate/migrate/v4"
	_ "github.com/golang-migrate/migrate/v4/database/postgres"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/joho/godotenv"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/access"
	"github.com/ViniZap4/lumi-server/internal/admin"
	"github.com/ViniZap4/lumi-server/internal/agent"
	"github.com/ViniZap4/lumi-server/internal/audit"
	"github.com/ViniZap4/lumi-server/internal/auth"
	"github.com/ViniZap4/lumi-server/internal/calendar"
	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/deviceflow"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/favicons"
	"github.com/ViniZap4/lumi-server/internal/federation"
	"github.com/ViniZap4/lumi-server/internal/feed"
	"github.com/ViniZap4/lumi-server/internal/files"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/fswatch"
	"github.com/ViniZap4/lumi-server/internal/groups"
	"github.com/ViniZap4/lumi-server/internal/invites"
	"github.com/ViniZap4/lumi-server/internal/members"
	"github.com/ViniZap4/lumi-server/internal/metrics"
	"github.com/ViniZap4/lumi-server/internal/mfa"
	"github.com/ViniZap4/lumi-server/internal/notes"
	"github.com/ViniZap4/lumi-server/internal/orgs"
	"github.com/ViniZap4/lumi-server/internal/publish"
	"github.com/ViniZap4/lumi-server/internal/roles"
	"github.com/ViniZap4/lumi-server/internal/secretbox"
	"github.com/ViniZap4/lumi-server/internal/storage/fs"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
	"github.com/ViniZap4/lumi-server/internal/users"
	"github.com/ViniZap4/lumi-server/internal/vaults"
	"github.com/ViniZap4/lumi-server/internal/webhooks"
	"github.com/ViniZap4/lumi-server/internal/wsync"

	"github.com/google/uuid"
)

// authUserRepoAdapter bridges pg.UserStore to auth.UserRepo. The two
// CreateUser signatures take structurally identical inputs but live in
// different packages; one cheap adapter avoids polluting either package
// with a cross-import.
type authUserRepoAdapter struct{ *pg.UserStore }

func (a authUserRepoAdapter) CreateUser(ctx context.Context, in auth.CreateUserInput) (domain.User, error) {
	return a.UserStore.CreateUser(ctx, pg.CreateUserInput(in))
}

// crdtRepoAdapter bridges pg.NoteYjsStore to crdt.SnapshotRepo. The pg
// store returns its own DTO shapes; the crdt registry takes a smaller
// row type. Conversion is trivial; this adapter keeps the storage and
// crdt packages from cross-importing each other's types.
type crdtRepoAdapter struct{ *pg.NoteYjsStore }

func (a crdtRepoAdapter) GetSnapshot(ctx context.Context, vaultID uuid.UUID, noteID string) (crdt.SnapshotRow, error) {
	row, err := a.NoteYjsStore.GetSnapshot(ctx, vaultID, noteID)
	if err != nil {
		return crdt.SnapshotRow{}, err
	}
	return crdt.SnapshotRow{State: row.State}, nil
}

func (a crdtRepoAdapter) ListUpdatesSince(ctx context.Context, vaultID uuid.UUID, noteID string, sinceID int64, limit int) ([]crdt.UpdateRow, error) {
	rows, err := a.NoteYjsStore.ListUpdatesSince(ctx, vaultID, noteID, sinceID, limit)
	if err != nil {
		return nil, err
	}
	out := make([]crdt.UpdateRow, 0, len(rows))
	for _, r := range rows {
		out = append(out, crdt.UpdateRow{ID: r.ID, Update: r.Update, OriginKind: r.OriginKind})
	}
	return out, nil
}

var _ crdt.BatchAppender = crdtRepoAdapter{}

// AppendUpdates makes the adapter a crdt.BatchAppender (group commit).
func (a crdtRepoAdapter) AppendUpdates(ctx context.Context, rows []crdt.PendingUpdate) error {
	out := make([]pg.NoteYjsAppend, len(rows))
	for i, r := range rows {
		out[i] = pg.NoteYjsAppend(r)
	}
	return a.NoteYjsStore.AppendUpdates(ctx, out)
}

// fedMemberAdapter bridges pg.FederatedMemberStore to
// federation.FederatedMemberRepo (DTO type conversion only).
type fedMemberAdapter struct{ *pg.FederatedMemberStore }

func (a fedMemberAdapter) ListForVault(ctx context.Context, vaultID uuid.UUID) ([]federation.FederatedMember, error) {
	rows, err := a.FederatedMemberStore.ListForVault(ctx, vaultID)
	if err != nil {
		return nil, err
	}
	out := make([]federation.FederatedMember, 0, len(rows))
	for _, r := range rows {
		out = append(out, federation.FederatedMember{
			MemberKey: r.MemberKey,
			RoleID:    r.RoleID,
			RoleName:  r.RoleName,
			JoinedAt:  r.JoinedAt,
		})
	}
	return out, nil
}

// relayNoteAdapter is the relay's note-metadata surface: reads go to the
// store, creations of peer-announced notes go through notes.Service so
// they bump the local vault seq and reach the account feed.
type relayNoteAdapter struct {
	*pg.NoteStore
	svc *notes.Service
}

func (a relayNoteAdapter) Upsert(ctx context.Context, n domain.Note) error {
	return a.svc.CreateFromFederation(ctx, n)
}

// memberRepoAdapter bridges pg.MemberStore to members.Repo. Same reason.
type memberRepoAdapter struct{ *pg.MemberStore }

func (a memberRepoAdapter) ListForVault(ctx context.Context, vaultID uuid.UUID) ([]members.MemberJoined, error) {
	pgRows, err := a.MemberStore.ListForVault(ctx, vaultID)
	if err != nil {
		return nil, err
	}
	out := make([]members.MemberJoined, 0, len(pgRows))
	for _, r := range pgRows {
		out = append(out, members.MemberJoined(r))
	}
	return out, nil
}

// Version is overridden at link time via -ldflags="-X main.Version=...".
var Version = "0.0.0-phase1"

const (
	exitOK         = 0
	exitUsage      = 64
	exitConfig     = 78
	exitTLSGate    = 80
	exitMigrate    = 81
	exitDB         = 82
	exitListenFail = 83
)

func main() {
	os.Exit(realMain(os.Args[1:]))
}

func realMain(args []string) int {
	if len(args) > 0 {
		switch args[0] {
		case "version", "-v", "--version":
			fmt.Fprintf(os.Stdout, "lumi-server %s\n", Version)
			return exitOK
		case "migrate":
			return migrateCmd(args[1:])
		case "help", "-h", "--help":
			printUsage()
			return exitOK
		default:
			if isAdminCommand(args[0]) {
				return adminCLI(args) // docs/ADMIN.md
			}
			if args[0] == "crdt" {
				return crdtCLI(args) // crdt_cli.go
			}
			if isSSOCommand(args[0]) {
				return ssoCLI(args) // sso_cli.go
			}
			fmt.Fprintf(os.Stderr, "unknown command %q\n", args[0])
			printUsage()
			return exitUsage
		}
	}
	return runServer()
}

func printUsage() {
	fmt.Fprintln(os.Stderr, `lumi-server — multi-tenant collaborative note server

Usage:
  lumi-server                    start the HTTP server
  lumi-server migrate up         run all pending migrations
  lumi-server migrate down N     roll back N migrations
  lumi-server migrate status     print current migration version
  lumi-server version            print version

Configuration is via environment variables. See .env.example.`)
	fmt.Fprintln(os.Stderr, "\n"+adminUsage)
	fmt.Fprintln(os.Stderr, "\n"+ssoUsage)
	fmt.Fprintln(os.Stderr, "\n"+crdtUsage)
}

// ---------------------------------------------------------------- config ----

type config struct {
	databaseURL    string
	root           string
	port           int
	bindAddr       string
	requireTLS     bool
	allowedOrigins []string
	// tokenExchange is LUMI_TOKEN_EXCHANGE=on (docs/SPEC-ENTERPRISE.md
	// §9.12.1): the host operator's half of the exchange opt-in.
	tokenExchange string
	// deviceVerificationURI is LUMI_DEVICE_VERIFICATION_URI (§11.6),
	// env-only, validated at boot.
	deviceVerificationURI string
	registration          string
	auditRetentionDays    int
	wsMaxUserConns        int
	adminUsername         string
	adminPassword         string
	tosVersion            string
	privacyVersion        string
	publicBaseURL         string
	serverName            string
	logFormat             string
	logLevel              string
	autoMigrate           bool

	// Federation outbound policy + who may join remote vaults.
	federationNet       federation.NetPolicy
	federationOperators []string

	admin adminConfig // LUMI_ADMIN_ADDR, LUMI_ADMIN_TRUSTED_PROXIES (admin.go)

	// Mirrors M2/M3 (docs/SPEC-ESPELHO-SELADO.md §A8, §A14, §A15).
	erasureSLA         time.Duration // LUMI_MIRROR_ERASURE_SLA (default 24h)
	metricsAddr        string        // LUMI_METRICS_ADDR (off when empty)
	metricsVaultLabels bool          // LUMI_METRICS_VAULT_LABELS
	publishEnabled     bool          // LUMI_PUBLISH_ENABLED
	maxFileMB          int           // LUMI_MAX_FILE_MB (attachments, default 25)
	faviconCacheDir    string        // LUMI_FAVICON_CACHE_DIR (default <LUMI_ROOT>/.cache/favicons)

	// Attachments in federation (docs/SPEC-ENTERPRISE.md §14.8.8).
	fedFileMBps    int    // LUMI_FEDERATION_FILE_MBPS (sender, default 32 MiB/s)
	fedFileQuotaMB int    // LUMI_FEDERATION_FILE_QUOTA_MB (receiver per link, default 10 GiB)
	fileScanCmd    string // LUMI_FILE_SCAN_CMD (absolute executable; empty: no scan)
}

func loadConfig() (config, error) {
	c := config{
		databaseURL:   os.Getenv("LUMI_DATABASE_URL"),
		tokenExchange: strings.TrimSpace(os.Getenv("LUMI_TOKEN_EXCHANGE")),

		deviceVerificationURI: strings.TrimSpace(os.Getenv("LUMI_DEVICE_VERIFICATION_URI")),
		root:                  os.Getenv("LUMI_ROOT"),
		bindAddr:              envDefault("LUMI_BIND_ADDR", "0.0.0.0"),
		registration:          envDefault("LUMI_REGISTRATION", "invite-only"),
		adminUsername:         os.Getenv("LUMI_ADMIN_USERNAME"),
		adminPassword:         os.Getenv("LUMI_ADMIN_PASSWORD"),
		tosVersion:            os.Getenv("LUMI_TOS_VERSION"),
		privacyVersion:        os.Getenv("LUMI_PRIVACY_VERSION"),
		publicBaseURL:         os.Getenv("LUMI_PUBLIC_BASE_URL"),
		serverName:            os.Getenv("LUMI_SERVER_NAME"),
		logFormat:             envDefault("LUMI_LOG_FORMAT", "json"),
		logLevel:              envDefault("LUMI_LOG_LEVEL", "info"),
	}
	port, err := envInt("LUMI_PORT", 8080)
	if err != nil {
		return config{}, err
	}
	c.port = port
	retention, err := envInt("LUMI_AUDIT_RETENTION_DAYS", 90)
	if err != nil {
		return config{}, err
	}
	c.auditRetentionDays = retention
	wsMax, err := envInt("LUMI_WS_MAX_USER_CONNECTIONS", wsync.DefaultMaxUserConnections)
	if err != nil {
		return config{}, err
	}
	if wsMax < 1 {
		return config{}, fmt.Errorf("%w: LUMI_WS_MAX_USER_CONNECTIONS must be >= 1", domain.ErrValidation)
	}
	c.wsMaxUserConns = wsMax
	c.requireTLS = envBool("LUMI_REQUIRE_TLS", true)
	c.autoMigrate = envBool("LUMI_AUTO_MIGRATE", false)
	if origins := os.Getenv("LUMI_ALLOWED_ORIGINS"); origins != "" {
		for _, o := range strings.Split(origins, ",") {
			if o = strings.TrimSpace(o); o != "" {
				c.allowedOrigins = append(c.allowedOrigins, o)
			}
		}
	}
	// LUMI_FEDERATION_OPERATORS: comma-separated local usernames allowed to
	// join remote vaults. Defaults to the bootstrap admin.
	ops := os.Getenv("LUMI_FEDERATION_OPERATORS")
	if ops == "" {
		ops = c.adminUsername
	}
	for _, o := range strings.Split(ops, ",") {
		if o = strings.TrimSpace(o); o != "" {
			c.federationOperators = append(c.federationOperators, o)
		}
	}
	// Dev/test escape hatches for the federation SSRF guard. Production
	// leaves both unset: https only, public addresses only.
	c.federationNet.AllowInsecureHTTP = envBool("LUMI_FEDERATION_ALLOW_HTTP", false)
	cidrs, err := federation.ParseCIDRList(os.Getenv("LUMI_FEDERATION_ALLOWED_CIDRS"))
	if err != nil {
		return config{}, fmt.Errorf("LUMI_FEDERATION_ALLOWED_CIDRS: %w", err)
	}
	c.federationNet.AllowedCIDRs = cidrs
	c.erasureSLA = federation.DefaultErasureSLA
	if v := os.Getenv("LUMI_MIRROR_ERASURE_SLA"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return config{}, fmt.Errorf("LUMI_MIRROR_ERASURE_SLA: want a positive duration like 24h, got %q", v)
		}
		c.erasureSLA = d
	}
	c.metricsAddr = strings.TrimSpace(os.Getenv("LUMI_METRICS_ADDR"))
	c.metricsVaultLabels = envBool("LUMI_METRICS_VAULT_LABELS", false)
	c.publishEnabled = envBool("LUMI_PUBLISH_ENABLED", false)
	if c.maxFileMB, err = envInt("LUMI_MAX_FILE_MB", files.DefaultMaxMB); err != nil {
		return config{}, err
	}
	if c.fedFileMBps, err = envInt("LUMI_FEDERATION_FILE_MBPS", federation.DefaultFileMBps); err != nil {
		return config{}, err
	}
	if c.fedFileQuotaMB, err = envInt("LUMI_FEDERATION_FILE_QUOTA_MB", federation.DefaultFileQuotaMB); err != nil {
		return config{}, err
	}
	c.fileScanCmd = strings.TrimSpace(os.Getenv("LUMI_FILE_SCAN_CMD"))
	c.faviconCacheDir = strings.TrimSpace(os.Getenv("LUMI_FAVICON_CACHE_DIR"))
	if c.faviconCacheDir == "" && c.root != "" {
		// Hidden: fswatch and the vault scan skip dot directories, and no
		// vault slug can start with a dot.
		c.faviconCacheDir = filepath.Join(c.root, ".cache", "favicons")
	}
	if c.admin, err = loadAdminConfig(c); err != nil {
		return config{}, err
	}
	if err := c.validate(); err != nil {
		return config{}, err
	}
	return c, nil
}

func (c config) validate() error {
	var problems []string
	if c.databaseURL == "" {
		problems = append(problems, "LUMI_DATABASE_URL is required")
	}
	if c.root == "" {
		problems = append(problems, "LUMI_ROOT is required")
	}
	if c.port < 1 || c.port > 65535 {
		problems = append(problems, fmt.Sprintf("LUMI_PORT %d out of range", c.port))
	}
	if c.maxFileMB < 1 || c.maxFileMB > 1024 {
		problems = append(problems, "LUMI_MAX_FILE_MB must be between 1 and 1024")
	}
	if c.fedFileMBps < 1 || c.fedFileMBps > 10240 {
		problems = append(problems, "LUMI_FEDERATION_FILE_MBPS must be between 1 and 10240")
	}
	if c.fedFileQuotaMB < 0 {
		problems = append(problems, "LUMI_FEDERATION_FILE_QUOTA_MB must be >= 0")
	}
	// The scan hook fails closed: a bad value refuses to boot (§14.8.7).
	if err := federation.CheckScanCmd(c.fileScanCmd); err != nil {
		problems = append(problems, err.Error())
	}
	if c.auditRetentionDays < 1 {
		problems = append(problems, "LUMI_AUDIT_RETENTION_DAYS must be >= 1")
	}
	if c.registration != "open" && c.registration != "invite-only" {
		problems = append(problems, fmt.Sprintf("LUMI_REGISTRATION must be 'open' or 'invite-only', got %q", c.registration))
	}
	if (c.adminUsername == "") != (c.adminPassword == "") {
		problems = append(problems, "LUMI_ADMIN_USERNAME and LUMI_ADMIN_PASSWORD must be set together")
	}
	switch c.tokenExchange {
	case "", "off", "on":
	default:
		problems = append(problems, fmt.Sprintf("LUMI_TOKEN_EXCHANGE must be 'on' or 'off', got %q", c.tokenExchange))
	}
	if c.tokenExchange == "on" && c.publicBaseURL == "" {
		problems = append(problems, "LUMI_TOKEN_EXCHANGE=on needs LUMI_PUBLIC_BASE_URL (the client assertion audience)")
	}
	if c.deviceVerificationURI != "" {
		if err := deviceflow.CheckVerificationURI(c.deviceVerificationURI, c.allowedOrigins); err != nil {
			problems = append(problems, "LUMI_DEVICE_VERIFICATION_URI "+err.Error())
		}
	}
	if c.publicBaseURL != "" {
		if _, err := url.ParseRequestURI(c.publicBaseURL); err != nil {
			problems = append(problems, fmt.Sprintf("LUMI_PUBLIC_BASE_URL invalid: %v", err))
		}
	}
	if len(problems) > 0 {
		return fmt.Errorf("%w: %s", domain.ErrValidation, strings.Join(problems, "; "))
	}
	return nil
}

func (c config) isLoopback() bool {
	return c.bindAddr == "127.0.0.1" || c.bindAddr == "::1" || c.bindAddr == "localhost"
}

func envDefault(key, def string) string {
	if v, ok := os.LookupEnv(key); ok && v != "" {
		return v
	}
	return def
}

// orDefault returns def for an unset (zero) config value, so a config
// built without loadConfig (tests) never disables a cap by accident.
func orDefault(v, def int) int {
	if v <= 0 {
		return def
	}
	return v
}

func envInt(key string, def int) (int, error) {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return def, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%w: %s must be integer", domain.ErrValidation, key)
	}
	return n, nil
}

func envBool(key string, def bool) bool {
	v, ok := os.LookupEnv(key)
	if !ok || v == "" {
		return def
	}
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "t", "true", "yes", "on":
		return true
	case "0", "f", "false", "no", "off":
		return false
	}
	return def
}

// ---------------------------------------------------------------- logger ----

func newLogger(cfg config) zerolog.Logger {
	zerolog.TimeFieldFormat = time.RFC3339Nano
	var w = os.Stdout
	level, err := zerolog.ParseLevel(cfg.logLevel)
	if err != nil {
		level = zerolog.InfoLevel
	}
	if cfg.logFormat == "console" {
		return zerolog.New(zerolog.ConsoleWriter{Out: w, TimeFormat: time.RFC3339}).
			Level(level).With().Timestamp().Str("service", "lumi-server").Logger()
	}
	return zerolog.New(w).Level(level).With().Timestamp().Str("service", "lumi-server").Logger()
}

// ---------------------------------------------------------------- server ----

func runServer() int {
	_ = godotenv.Load()

	cfg, err := loadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "config: %v\n", err)
		return exitConfig
	}
	zlog := newLogger(cfg)
	zlog.Info().
		Str("version", Version).
		Str("registration_env_default", cfg.registration). // the panel may override it (server_settings)
		Bool("require_tls", cfg.requireTLS).
		Int("audit_retention_days", cfg.auditRetentionDays).
		Msg("lumi-server starting")

	if cfg.requireTLS && !cfg.isLoopback() {
		zlog.Error().
			Str("bind", cfg.bindAddr).
			Msg("LUMI_REQUIRE_TLS is true but bind is non-loopback; expecting upstream TLS termination. Set LUMI_REQUIRE_TLS=false to override.")
		return exitTLSGate
	}

	rootCtx, rootCancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer rootCancel()

	pool, err := pg.New(rootCtx, cfg.databaseURL)
	if err != nil {
		zlog.Error().Err(err).Msg("postgres connect")
		return exitDB
	}
	defer pool.Close()

	if err := pg.CheckSchemaFloor(rootCtx, pool, migrationsDir()); err != nil {
		zlog.Error().Err(err).Msg("this server cannot run on this database")
		return exitMigrate
	}
	if cfg.autoMigrate {
		zlog.Info().Msg("LUMI_AUTO_MIGRATE=true: applying migrations")
		if err := pg.Migrate(rootCtx, cfg.databaseURL, migrationsDir()); err != nil {
			zlog.Error().Err(err).Msg("auto-migrate")
			return exitMigrate
		}
	}

	fsMgr, err := fs.NewManager(cfg.root)
	if err != nil {
		zlog.Error().Err(err).Msg("fs manager")
		return exitConfig
	}
	if err := fsMgr.EnsureRootDir(); err != nil {
		zlog.Error().Err(err).Msg("fs root dir")
		return exitConfig
	}

	app, drain, shutdown, err := buildApp(rootCtx, cfg, zlog, pool, fsMgr)
	if err != nil {
		zlog.Error().Err(err).Msg("build app")
		return exitDB
	}

	listenErrCh := make(chan error, 1)
	go func() {
		addr := fmt.Sprintf("%s:%d", cfg.bindAddr, cfg.port)
		zlog.Info().Str("addr", addr).Msg("http server listening")
		listenErrCh <- app.Listen(addr)
	}()

	select {
	case <-rootCtx.Done():
		zlog.Info().Msg("signal received; shutting down")
	case err := <-listenErrCh:
		if err != nil {
			zlog.Error().Err(err).Msg("listener exited unexpectedly")
			drain()
			_ = shutdown(context.Background())
			return exitListenFail
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// End long-lived streams first (feed sends `reconnect`), or they hold
	// graceful shutdown for the whole timeout.
	drain()
	if err := app.ShutdownWithContext(shutdownCtx); err != nil {
		zlog.Warn().Err(err).Msg("fiber shutdown error")
	}
	if err := shutdown(shutdownCtx); err != nil {
		zlog.Warn().Err(err).Msg("dependency shutdown error")
	}

	zlog.Info().Msg("lumi-server stopped")
	return exitOK
}

// shutdownFn closes whatever buildApp constructed.
type shutdownFn func(context.Context) error

// testAdminLive, when set by a test, receives the live admin dependencies
// buildApp wires (the admin listener is off in tests).
var testAdminLive func(adminLive)

func buildApp(ctx context.Context, cfg config, zlog zerolog.Logger, pool *pgxpool.Pool, fsMgr *fs.Manager) (*fiber.App, func(), shutdownFn, error) {
	// Stores.
	userStore := pg.NewUserStore(pool)
	sessionStore := pg.NewSessionStore(pool)
	consentStore := pg.NewConsentStore(pool)
	auditStore := pg.NewAuditStore(pool)
	vaultStore := pg.NewVaultStore(pool)
	roleStore := pg.NewRoleStore(pool)
	memberStore := pg.NewMemberStore(pool)
	inviteStore := pg.NewInviteStore(pool)
	noteStore := pg.NewNoteStore(pool)
	noteYjsStore := pg.NewNoteYjsStore(pool)
	crdtRegistry := crdt.NewRegistry(crdtRepoAdapter{noteYjsStore})
	crdtRegistry.SetOnRefused(func(vaultID uuid.UUID, noteID, reason string) {
		zlog.Error().Str("vault", vaultID.String()).Str("note", noteID).Str("reason", reason).
			Msg("crdt: stored note refused, it does not open")
	})

	// Auth service.
	authCfg := auth.Config{
		BcryptCost:         12,
		SessionTTL:         30 * 24 * time.Hour,
		RegistrationPolicy: auth.RegistrationPolicy(cfg.registration),
		RequireConsent:     cfg.tosVersion != "" && cfg.privacyVersion != "",
		TosVersion:         cfg.tosVersion,
		PrivacyVersion:     cfg.privacyVersion,
		Logger:             zlog,
	}
	authSvc, err := auth.NewService(authUserRepoAdapter{userStore}, sessionStore, consentStore, auditStore, authCfg)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("auth service: %w", err)
	}
	// Device links (SPEC-LIVROS §8.4): app ↔ TUI sign-in on the same machine.
	authSvc.SetDeviceLinkStore(pg.NewDeviceLinkStore(pool))
	// Second factors (SPEC-ENTERPRISE §13, mfa_routes.go).
	// One AES-256-GCM keyring (LUMI_SECRET_KEY[_FILE], _PREVIOUS) seals
	// both TOTP seeds and IdP secrets (§9.8).
	secretBox, err := secretbox.FromEnv(os.Getenv)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("secret key: %w", err)
	}
	mfaSvc, err := buildMFA(cfg, zlog, pool, authSvc, auditStore, secretBox)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("mfa: %w", err)
	}

	// Bootstrap admin if env supplies credentials and DB is empty.
	if err := auth.Bootstrap(ctx, authSvc, userStore, auth.BootstrapConfig{
		Username: cfg.adminUsername,
		Password: cfg.adminPassword,
	}); err != nil {
		return nil, nil, nil, fmt.Errorf("auth bootstrap: %w", err)
	}

	// Domain services.
	rolesSvc := roles.NewService(roleStore, auditStore)
	membersSvc := members.NewService(memberRepoAdapter{memberStore}, auditStore)
	membersSvc.SetVaultLookup(vaultStore)
	membersSvc.SetRoleLookup(roleStore)
	// F3: capability checks route through the federation-aware resolver —
	// for vaults this server follows, authorization comes from home's
	// replicated control state. Bound to the federation service below;
	// until then it transparently delegates to membersSvc.
	//
	// Enterprise (docs/SPEC-ENTERPRISE.md, wave E1): the base under the
	// federation resolver is the effective-access resolver (direct
	// membership, owner, group and org grants, ceilings), cached and
	// invalidated by the lumi_access notifications (§6.7).
	entStore := pg.NewEnterpriseStore(pool)
	accessResolver := access.NewResolver(entStore)
	// Restricted folders (docs/SPEC-ENTERPRISE.md §8): one filter, read
	// by every surface (folder_routes.go wires the rest).
	folderStore := pg.NewFolderStore(pool)
	folderSvc := folders.NewService(folderStore, accessResolver)
	fedResolver := federation.NewControlResolver(accessResolver, userStore)
	membersSvc.SetGrantResolver(fedResolver)
	// No-escalation for roles.manage: role capabilities must be covered
	// by the actor's own role (owner exempt).
	rolesSvc.SetGrantDeps(fedResolver, vaultStore)
	vaultsSvc := vaults.NewService(vaultStore, roleStore, memberStore, fsMgr, auditStore, fedResolver)
	usersSvc := users.NewService(userStore, consentStore, auditStore, auditStore, vaultStore)
	usersSvc.SetVaultDirRemover(fsMgr)
	stepUps := orgs.NewStepUps().WithStore(sessionStore)
	orgsSvc := orgs.NewService(entStore, vaultStore, accessResolver, stepUps)
	groupsSvc := groups.NewService(entStore, orgsSvc)
	orgsSvc.SetRoleResolver(fedResolver)
	vaultsSvc.SetEnterprise(orgsSvc)
	usersSvc.SetBeforeErase(orgsSvc.BeforeErase)

	// Account feed (SPEC-LIVROS §3): one SSE stream per account, fed by
	// every service that changes vaults, notes, memberships or sessions.
	broker := feed.NewBroker(feed.DefaultConfig(), feed.VaultsDirectory{Source: vaultsSvc}, authSvc.Check, zlog)
	authSvc.SetSessionListener(broker)
	broker.SetInvalidator(accessResolver)
	orgsSvc.SetNotifier(broker)
	groupsSvc.SetNotifier(broker)
	vaultsSvc.SetFeedDeps(noteStore, pg.NewFederationStore(pool), cfg.publicBaseURL, broker)
	membersSvc.SetFeed(broker)
	rolesSvc.SetFeed(broker)
	usersSvc.SetFeed(broker)
	// FS watcher. Handler is set below once the WS hub exists; the
	// silencer side (SkipNext) is what notes.Service needs at this
	// point, and that surface is available immediately.
	fsWatcher, err := fswatch.New(fsMgr.Root, fsMgr, nil, zlog)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("fswatch: %w", err)
	}

	notesSvc := notes.NewService(noteStore, vaultStore, fsMgr, auditStore, fedResolver, crdtRegistry, fsWatcher)
	notesSvc.SetLogger(zlog)
	notesSvc.SetHeadPublisher(broker)
	// Operations executor (docs/SPEC-OPS.md §10): idempotency records and
	// changesets live in Postgres; expired ones are purged hourly.
	opsStore := pg.NewOpsStore(pool)
	notesSvc.SetOps(opsStore)
	// Dates layer (docs/SPEC-DATES.md): book settings (timezone, daily
	// notes), lpc_ calendar tokens and the ICS feed over the agenda index.
	calendarSvc := calendar.NewService(pg.NewCalendarStore(pool), fedResolver, notesSvc, auditStore, broker, cfg.publicBaseURL)
	notesSvc.SetBookSettings(calendarSvc)
	// Projects v2 (docs/SPEC-PROJECTS-V2.md): the settings ask the issue
	// index whether a registry id is in use or v1 projects remain.
	calendarSvc.SetProjectsUsage(notesSvc)
	calendarSvc.SetOverviewEnsurer(notesSvc)
	notesSvc.SetFolderStyles(calendarSvc)
	// the persisted issue index (migration 0018): boot reads only what changed
	notesSvc.SetIssueIndexStore(pg.NewIssueIndexStore(pool))
	// comment ledger + comment.added; erasure pseudonymises comment authors
	// (docs/SPEC-QUADRO-VIVO.md §10)
	notesSvc.SetComments(pg.NewCommentStore(pool), broker)
	notesSvc.SetUsernameLookup(func(ctx context.Context, id uuid.UUID) (string, error) {
		u, err := userStore.GetByID(ctx, id)
		return u.Username, err
	})
	usersSvc.SetCommentEraser(notesSvc.PseudonymiseComments)
	calendarHandlers := calendar.NewHandlers(calendarSvc, fedResolver)
	go pruneOps(ctx, zlog, opsStore)
	// AI layer (docs/SPEC-AI.md): `lpk_` agent tokens on the public API,
	// book ai_policy, consents, runs/taint and human-only confirmations.
	var isMirrorLate func(ctx context.Context, vaultID uuid.UUID) bool // bound with the federation service below
	agentStore := pg.NewAgentStore(pool)
	agentSvc := agent.NewService(agentStore, fedResolver, auditStore, broker, func(ctx context.Context, v uuid.UUID) bool {
		return isMirrorLate != nil && isMirrorLate(ctx, v)
	})
	agentSvc.SetBookLister(func(ctx context.Context, userID uuid.UUID) ([]uuid.UUID, error) {
		vs, err := orgsSvc.Accessible(ctx, userID)
		ids := make([]uuid.UUID, 0, len(vs))
		for _, v := range vs {
			ids = append(ids, v.ID)
		}
		return ids, err
	})
	authSvc.SetAgentGate(agentSvc)
	notesSvc.SetAgentLayer(agentLayer{agentSvc}, broker)
	usersSvc.SetAIExport(agentSvc.ExportAI)
	wireRetention(ctx, cfg, zlog, pool, usersSvc)
	go pruneAgent(ctx, zlog, agentSvc)
	// Mirror vaults (docs/SPEC-ESPELHO-SELADO.md part A) accept CRDT
	// writes only from their home link. Bound to the federation service
	// once it exists.
	var isMirror func(ctx context.Context, vaultID uuid.UUID) bool
	wsHub := wsync.NewHub(crdtRegistry,
		wsync.WithWriteGuard(mirrorWriteGuard(zlog, auditStore, func(ctx context.Context, v uuid.UUID) bool {
			return isMirror != nil && isMirror(ctx, v)
		})),
		wsync.WithFSMirror(notesSvc.WriteBodyFromCRDT),
		wsync.WithMaxUserConnections(orDefault(cfg.wsMaxUserConns, wsync.DefaultMaxUserConnections)),
		// Feed seq: committed content changes bump the vault head at most
		// once per second per note (SPEC-LIVROS §3.4).
		wsync.WithContentChanged(notesSvc.BumpContent, wsync.DefaultContentBumpInterval))
	go pruneTombstones(ctx, zlog, noteStore)
	// Every CRDT mutation (REST, fs-watcher, federation, live WS) goes
	// through the hub's single in-memory doc per note.
	notesSvc.SetLiveDocs(wsHub)
	// Lazily seed never-initialised notes (legacy / failed create) from disk.
	crdtRegistry.SetInitSource(notesSvc.CRDTInitBody)
	// A seed that rotates a note's CRDT epoch (lazy init) bumps the vault
	// seq; tell the account feed (protocol §12).
	crdtRegistry.SetOnEpochChange(notesSvc.EpochRotated)

	fsWatcher.SetHandler(buildFSHandler(zlog, vaultStore, noteStore, fsMgr, wsHub, notesSvc, func(ctx context.Context, v uuid.UUID) bool {
		return isMirror != nil && isMirror(ctx, v)
	}))
	vaultsSvc.SetWatcher(fsWatcher)
	vaultsSvc.SetOwnershipDeps(memberStore, userStore, notesSvc)
	if err := fsWatcher.WatchExistingVaults(); err != nil {
		zlog.Warn().Err(err).Msg("fswatch: WatchExistingVaults")
	}
	go fsWatcher.Run(ctx)
	federationSvc, err := federation.NewService(ctx, federation.Deps{
		Keys:        pg.NewServerKeyStore(pool),
		Federations: pg.NewFederationStore(pool),
		Invites:     pg.NewFederationInviteStore(pool),
		Vaults:      vaultStore,
		Creator:     vaultsSvc,
		Audit:       auditStore,
		BaseURL:     cfg.publicBaseURL,
		Net:         cfg.federationNet,
		Operators:   federation.NewUsernameOperators(userStore, cfg.federationOperators),
		Inviters:    federation.NewInviters(fedResolver, userStore),
	})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("federation service: %w", err)
	}
	// F2 content relay: live sessions registry + follower dial loops. The
	// registry persist hook is the fan-out point for every write path;
	// note creations get their own nudge (InitFromText bypasses the hook).
	parkedStore := pg.NewParkedNoteStore(pool)
	federationSvc.SetParkStore(parkedStore)
	filesSvc := files.NewService(fsMgr, vaultStore, noteStore, broker, auditStore, fedResolver, int64(cfg.maxFileMB)<<20)
	relayLinks := federation.NewLinks(ctx, federation.RelayDeps{
		Registry: crdtRegistry,
		Rooms:    wsHub,
		Notes:    relayNoteAdapter{noteStore, notesSvc},
		Mirror:   notesSvc.WriteBodyFromCRDT,
		Delete:   notesSvc.DeleteFromFederation,
		Hide:     notesSvc.HideFromFederation,
		Move:     notesSvc.MoveFromFederation,
		Log:      zlog,
		// E6 §14.5: folders that left home's document stay enforced
		// until the link settles them; hidden notes keep their history.
		HeldFolders: federationSvc.HeldFolders,
		ReleaseHeld: federationSvc.ReleaseHeld,
		Park:        parkedStore.Park,
		Unpark:      parkedStore.Unpark,
		DropParked:  parkedStore.DropParked,

		ControlCurrent: federationSvc.CurrentControlState,
		ControlApply:   federationSvc.ApplyControlState,
		ControlAcked:   federationSvc.RecordControlAck,
		// G3: home authorizes every write a follower relays against
		// what its control state grants that server's users.
		PeerCaps: federationSvc.PeerCapabilities,
		Audit:    federationSvc.RecordRelayAudit,
		// G2: tombstone-aware manifest reconciliation.
		Tombstone:        noteStore.LastTombstone,
		TombstoneReason:  noteStore.LastTombstoneReason,
		TombstonePath:    noteStore.LastTombstonePath,
		TombstoneRekeyed: noteStore.LastTombstoneRekeyed,
		NotesByEpoch:     noteStore.NotesByEpoch,
		// Until E6 restricted notes cross no link (§14.5).
		FolderRules: folderSvc.Rules,
		// G1: frontmatter (tags, created_at, …) over frameNoteMeta2.
		Frontmatter:      notesSvc.FrontmatterForFederation,
		ApplyFrontmatter: notesSvc.ApplyFrontmatterFromFederation,
		// One-way mirrors.
		MirrorViolation: federationSvc.MirrorViolation,
		MirrorAcked:     federationSvc.RecordMirrorAck,
		HomeSeqApplied:  federationSvc.RecordHomeSeq,
		Head:            federationSvc.VaultHead,
		LocalWriteBlocked: func(vaultID uuid.UUID, noteID, origin string) {
			zlog.Error().Str("vault", vaultID.String()).Str("note", noteID).Str("origin", origin).
				Msg("mirror.local_write_blocked: persisted update on a mirror did not come from home")
		},
		// M2: incremental resume, divergence rebuild, integrity pass.
		Changes: noteStore.Changes,
		ResetDoc: func(ctx context.Context, vaultID uuid.UUID, noteID string) error {
			// Readers reconnect (1012) and rejoin the rebuilt history.
			wsHub.DropNote(vaultID, noteID, 1012, "mirror_rebuild")
			return noteYjsStore.ResetNote(ctx, vaultID, noteID)
		},
		ReadBody: notesSvc.ReadBodyForFederation,
	})
	relayLinks.SetDeps(func(d *federation.RelayDeps) {
		d.Divergent = federationSvc.MirrorDivergent
		d.IntegrityDone = federationSvc.RecordIntegrity
		// M3: a publish mirror gets a minimised, re-signed control state.
		d.ControlFor = federationSvc.ControlStateFor
		// E6: replica and mirror links get their peer's groups and
		// folders only (§14.3, §14.5).
		d.ControlLink = func(ctx context.Context, vaultID uuid.UUID, peerURL string, proto int) ([]byte, []byte, bool) {
			return federationSvc.ControlStateForPeer(ctx, vaultID, peerURL, false, proto)
		}
	})
	// E10a attachments in federation (docs/SPEC-ENTERPRISE.md §14.8):
	// referenced files travel on the same link, frames 13–19.
	relayLinks.SetDeps(func(d *federation.RelayDeps) {
		d.Files = &federation.FileDeps{
			Store: pg.NewFederationFileStore(pool),
			Book:  filesSvc,
			ReadNote: func(ctx context.Context, vaultID uuid.UUID, noteID string) (string, map[string]any, error) {
				v, err := vaultStore.GetByID(ctx, vaultID)
				if err != nil {
					return "", nil, err
				}
				n, err := noteStore.Get(ctx, vaultID, noteID)
				if err != nil {
					return "", nil, err
				}
				front, body, err := fsMgr.ReadNote(v.Slug, n.Path)
				return string(body), front, err
			},
			Locate: func(ctx context.Context, slug, rel string) (uuid.UUID, string, error) {
				v, err := vaultStore.GetBySlug(ctx, slug)
				if err != nil {
					return uuid.Nil, "", err
				}
				n, err := noteStore.GetByPath(ctx, v.ID, rel)
				if err != nil {
					return uuid.Nil, "", err
				}
				return v.ID, n.ID, nil
			},
			// Hidden: fswatch and the vault scan skip dot directories.
			PartialDir:     filepath.Join(cfg.root, ".fed-partial"),
			MaxFileBytes:   int64(cfg.maxFileMB) << 20,
			QuotaBytes:     federationSvc.QuotaFor(int64(cfg.fedFileQuotaMB) << 20),
			Scan:           federation.NewScanHook(cfg.fileScanCmd),
			BytesPerSecond: int64(cfg.fedFileMBps) << 20,
		}
	})
	filesSvc.SetNotifier(relayLinks)
	fsMgr.SetOnNoteWrite(relayLinks.NoteFileWritten)
	go relayLinks.RunFileReconcile(ctx, 0)
	federationSvc.SetLinks(relayLinks)
	crdtRegistry.SetOnPersist(relayLinks.OnPersist)
	notesSvc.SetFederationNotifier(relayLinks)
	relayManager := federation.NewManager(federationSvc, relayLinks, nil, zlog)
	federationSvc.SetLinkController(relayManager)

	// F3 control plane.
	fedStore := pg.NewFederationStore(pool)
	// One-way mirrors: acks/lag, pause/resume/resync, purge on revoke,
	// read-only clamp (resolver), no lazy init, no fswatch, hub guard.
	federationSvc.SetMirrorStore(fedStore)
	federationSvc.SetVaultDeleter(vaultsSvc)
	notesSvc.SetMirrorCheck(federationSvc.IsMirrorVault)
	notesSvc.SetFollowerCheck(federationSvc.IsFollowerVault)
	isMirror = federationSvc.IsMirrorVault
	isMirrorLate = federationSvc.IsMirrorVault
	orgsSvc.SetMirrorCheck(federationSvc.IsMirrorVault)
	federationSvc.SetControlPlane(federation.ControlPlaneDeps{
		States:     pg.NewControlStateStore(pool),
		Replicated: pg.NewReplicatedControlStore(pool),
		FedMembers: fedMemberAdapter{pg.NewFederatedMemberStore(pool)},
		Members:    membersSvc,
		Roles:      roleStore,
		Acks:       fedStore,
		Pusher:     relayLinks,
		RemoteGrants: func(ctx context.Context, vaultID uuid.UUID) ([]federation.RemoteGrant, error) {
			rows, err := entStore.RemoteGrants(ctx, vaultID)
			if err != nil {
				return nil, err
			}
			out := make([]federation.RemoteGrant, 0, len(rows))
			for _, g := range rows {
				out = append(out, federation.RemoteGrant{Ref: g.SubjectRef, RoleName: g.RoleName, NoInherit: g.NoInherit})
			}
			return out, nil
		},
		Folders: folderStore.LoadRules,
	})
	// E6 federation v2 (docs/SPEC-ENTERPRISE.md §14): org trust in peer
	// servers, remote group grants, folders across links.
	federationSvc.SetTrust(pg.NewTrustStore(pool), fedStore)
	federationSvc.SetTrustJoiner(func(ctx context.Context, userID uuid.UUID) (bool, error) {
		snap, err := accessResolver.Snapshot(ctx)
		if err != nil {
			return false, err
		}
		switch snap.OrgRole(userID) {
		case access.OrgOwner, access.OrgAdmin, access.OrgMember:
			return true, nil
		}
		return false, nil
	})
	federationSvc.SetUsers(userStore)
	federationSvc.SetFolderChanged(func(vaultID uuid.UUID) { folderSvc.Invalidate(&vaultID) })
	folderSvc.SetFederated(federationSvc)
	fedResolver.SetGroupReach(func(ctx context.Context, userID uuid.UUID) (federation.GroupReach, error) {
		snap, err := accessResolver.Snapshot(ctx)
		if err != nil {
			return federation.GroupReach{}, err
		}
		reach := snap.ReachOf(userID)
		out := federation.GroupReach{Direct: map[string]bool{}, Inherited: map[string]bool{}}
		for g := range reach.Direct {
			if gr := snap.Groups[g]; gr != nil {
				out.Direct[gr.Slug] = true
			}
		}
		for g := range reach.Inherited {
			if gr := snap.Groups[g]; gr != nil {
				out.Inherited[gr.Slug] = true
			}
		}
		return out, nil
	})
	orgsSvc.SetRemoteSubjects(federationSvc.CheckRemoteSubject, federationSvc.ControlChanged)
	go federationSvc.RunTrustMonitor(ctx, time.Minute)
	federationSvc.SetVaultRenamer(vaultsSvc)
	federationSvc.SetFeed(broker)
	fedResolver.Bind(federationSvc)
	membersSvc.SetControlNotifier(federationSvc)
	rolesSvc.SetControlNotifier(federationSvc)
	vaultsSvc.SetControlNotifier(federationSvc)
	vaultsSvc.SetBeforeDelete(federationSvc.BeforeVaultDelete)
	usersSvc.SetControlNotifier(federationSvc)
	usersSvc.SetFederationLister(fedStore)

	if n, err := notes.RepairCanvasIDs(ctx, folderStore); err != nil {
		zlog.Error().Err(err).Int("repaired", n).Msg("some canvases keep an id that cannot be opened; tried again at the next start")
	} else if n > 0 {
		zlog.Info().Int("canvases", n).Msg("canvases imported into a folder got ids that can be opened")
	}
	if err := relayManager.Start(ctx); err != nil {
		zlog.Warn().Err(err).Msg("federation: relay manager start")
	}
	// M2: erasure SLA alert (home side), metrics (opt-in).
	federationSvc.SetErasureSLA(cfg.erasureSLA)
	go federationSvc.RunErasureMonitor(ctx, time.Hour)
	if cfg.metricsAddr != "" {
		metrics.Register(mirrorGauges(fedStore, federationSvc, relayLinks, cfg.metricsVaultLabels))
		go func() {
			zlog.Info().Str("addr", cfg.metricsAddr).Msg("metrics listening")
			if err := metrics.Serve(ctx, cfg.metricsAddr); err != nil {
				zlog.Error().Err(err).Msg("metrics listener")
			}
		}()
	}
	// M3: anonymous publish endpoints (off unless LUMI_PUBLISH_ENABLED).
	publishHandlers := publish.NewHandlers(&publish.Service{
		Enabled:  cfg.publishEnabled,
		Settings: pg.NewPublishStore(pool),
		Links:    fedStore,
		Vaults:   vaultStore,
		Notes:    notesSvc,
	})
	invitesSvc := invites.NewService(invites.Deps{
		Repo:          inviteStore,
		Users:         userStore,
		Members:       memberStore,
		Vaults:        vaultStore,
		Roles:         roleStore,
		Consents:      consentStore,
		Sessions:      sessionStore,
		Hasher:        authSvc,
		Tokens:        authSvc,
		Audit:         auditStore,
		Resolver:      fedResolver,
		PublicBaseURL: cfg.publicBaseURL,
		Feed:          broker,
	})
	invitesSvc.SetNotifier(broker)
	invitesSvc.SetPendingLister(inviteStore)
	wireMFA(mfaSvc, usersSvc, invitesSvc)

	faviconSvc, err := favicons.NewService(cfg.faviconCacheDir, zlog)
	if err != nil {
		return nil, nil, nil, err
	}
	go faviconSvc.RunJanitor(ctx, 6*time.Hour)

	// Link ops (note.move, links.convert) resolve attachments too.
	notesSvc.SetAttachmentLister(func(ctx context.Context, vaultID uuid.UUID) ([]string, error) {
		infos, _, err := filesSvc.List(ctx, vaultID, "")
		if err != nil {
			return nil, err
		}
		out := make([]string, len(infos))
		for i, f := range infos {
			out[i] = f.Path
		}
		return out, nil
	})

	// Fiber app. BodyLimit is set to 4 MiB to accommodate note bodies;
	// auth/admin payloads are < 1 KiB so the larger cap costs nothing.
	// Bodies above it arrive as a stream (StreamRequestBody) and
	// requestBodyGuard refuses them everywhere except the attachment
	// upload, which streams to disk after auth under LUMI_MAX_FILE_MB.
	app := fiber.New(fiber.Config{
		AppName:                      "lumi-server " + Version,
		BodyLimit:                    apiBodyLimit,
		StreamRequestBody:            true,
		DisablePreParseMultipartForm: true,
		ReadTimeout:                  30 * time.Second,
		WriteTimeout:                 60 * time.Second,
		IdleTimeout:                  120 * time.Second,
		DisableStartupMessage:        true,
		Prefork:                      false,
		// Immutable: c.Params/Query/Get return copies instead of views into
		// fasthttp's reusable request buffer. A ticket once got bound to the
		// wrong note because a retained Params string was overwritten by a
		// later request; this closes that class of bug for every handler.
		Immutable: true,
	})

	app.Use(requestBodyGuard(apiBodyLimit, func(method, path string) bool {
		return files.IsUploadRoute(method, path) || notes.IsImportRoute(method, path)
	}))
	app.Use(requestid.New())
	app.Use(recover.New())
	app.Use(securityHeaders())
	app.Use(corsMiddleware(cfg.allowedOrigins, "/api/auth/exchange"))
	app.Use(accessLog(zlog))

	// Health.
	app.Get("/healthz", func(c *fiber.Ctx) error {
		return c.JSON(fiber.Map{"status": "ok"})
	})
	app.Get("/readyz", func(c *fiber.Ctx) error {
		pingCtx, cancel := context.WithTimeout(c.UserContext(), 2*time.Second)
		defer cancel()
		if err := pool.Ping(pingCtx); err != nil {
			return c.Status(fiber.StatusServiceUnavailable).JSON(fiber.Map{"status": "unavailable"})
		}
		return c.JSON(fiber.Map{"status": "ok"})
	})

	// WS note sync authenticates itself so auth/permission/not-found
	// failures complete the upgrade and close with 4401/4403/4404
	// (browsers only see 1006 for a rejected HTTP upgrade). Its ws-ticket
	// mint route lives in the authed group.
	wsHandler := wsync.NewHandler(wsHub, fedResolver, cfg.allowedOrigins,
		func(ctx context.Context, token string) (uuid.UUID, error) {
			_, u, err := authSvc.Validate(ctx, token)
			return u.ID, err
		},
		func(ctx context.Context, vaultID uuid.UUID, noteID string) error {
			_, err := noteStore.Get(ctx, vaultID, noteID)
			return err
		},
	)
	wsHandler.SetLogger(zlog)
	// Access changes (grants, groups, org roles, memberships) reach the
	// cache, the account feeds and live sockets within the 5 s budget of
	// docs/SPEC-ENTERPRISE.md §6.7. The cache stays off until LISTEN is up.
	accessProp := access.NewPropagator(accessResolver, broker, wsHandler)
	go pg.ListenAccess(ctx, pool, accessProp, zlog)
	// ws-ticket carries crdt_epoch; a ticket outliving its note's lineage
	// is refused at redeem (protocol §12).
	wsHandler.SetEpochLookup(func(ctx context.Context, vaultID uuid.UUID, noteID string) (string, error) {
		n, err := noteStore.Get(ctx, vaultID, noteID)
		return n.CRDTEpoch, err
	})

	folderW := wireFolders(folderSvc, folderStore, accessResolver, fedResolver, notesSvc, wsHandler, broker, zlog, filesSvc, federationSvc)
	folderW.handlers.ManagerNotice = managerNotice(broker, orgsSvc.NoticeBookAdmins)
	agentSvc.SetNoteFilter(folderW.noteFilter)

	// Durable book events and outbound webhooks (docs/SPEC-EVENTS.md).
	webhooksSvc, err := wireWebhooks(ctx, zlog, pool, secretBox, fedResolver, folderSvc, auditStore, broker,
		orgsSvc.NoticeBookAdmins, accessResolver)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("webhooks: %w", err)
	}

	ssoW, err := registerSSO(cfg, zlog, pool, authSvc, auditStore, userStore, broker, stepUps, secretBox,
		exchangeListener{broker: broker, ws: wsHandler})
	if err != nil {
		return nil, nil, nil, fmt.Errorf("sso: %w", err)
	}
	go ssoW.svc.SweepExchangeReplay(ctx)
	go ssoW.svc.SweepAccessRequests(ctx)

	registerRoutes(app, auth.Required(authSvc),
		// Public (or self-guarding) /api routes. Auth handlers mix public
		// login/register with per-route Required guards.
		[]func(fiber.Router){
			auth.NewHandlers(authSvc).Register,
			ssoW.register,
			func(r fiber.Router) {
				r.Get("/api/info", infoHandlerLive(authSvc.Registration, ssoW.info, serverInfo{
					Name:      serverDisplayName(cfg),
					Version:   Version,
					Protocol:  feed.Protocol,
					PublicKey: federationSvc.PublicKeyHex(),
					MaxFileMB: cfg.maxFileMB,
				}))
			},
			invites.NewHandlers(invitesSvc).WithOptionalAuth(auth.Optional(authSvc)).RegisterPublic,
			federation.NewHandlers(federationSvc, fedResolver).RegisterPublic,
			federation.NewRelayHandlers(federationSvc, relayLinks, zlog).Register,
			publishHandlers.Register,
			calendarHandlers.RegisterPublic,
			func(r fiber.Router) { wsHandler.Register(r.Group("/api")) },
		},
		[]func(fiber.Router){
			users.NewHandlers(usersSvc, authSvc).Register,
			vaults.NewHandlers(vaultsSvc).Register,
			orgs.NewHandlers(orgsSvc, authSvc, entStore).WithFactors(mfaSvc).Register,
			mfa.NewHandlers(mfaSvc, authSvc).Register,
			groups.NewHandlers(groupsSvc, stepUps).Register,
			roles.NewHandlers(rolesSvc, fedResolver).Register,
			members.NewHandlers(membersSvc, fedResolver).Register,
			folderW.auditHandlers(auditStore, fedResolver).Register,
			notes.NewHandlers(notesSvc).Register,
			notes.NewHandlers(notesSvc).RegisterOps,
			notes.NewHandlers(notesSvc).RegisterImport,
			files.NewHandlers(filesSvc).Register,
			favicons.NewHandlers(faviconSvc).Register,
			agent.NewHandlers(agentSvc, fedResolver).Register,
			calendarHandlers.Register,
			feed.NewHandler(broker).Register,
			func(r fiber.Router) { invites.NewHandlers(invitesSvc).RegisterAuthed(r, fedResolver) },
			federation.NewHandlers(federationSvc, fedResolver).RegisterAuthed,
			wsHandler.RegisterTicket,
			folderW.handlers.Register,
			webhooks.NewHandlers(webhooksSvc, fedResolver, stepUps).Register,
		},
	)

	// ---- admin listener (docs/ADMIN.md; off unless LUMI_ADMIN_ADDR) ----
	live := adminLive{
		auth: authSvc, users: usersSvc, vaults: vaultsSvc, federation: federationSvc,
		links: relayLinks, broker: broker, hub: wsHub,
		enterprise:  &admin.Enterprise{Orgs: orgsSvc, Groups: groupsSvc, Store: entStore},
		providers:   ssoW.svc,
		mfa:         mfaSvc,
		folders:     folderStore,
		folderRules: folderW.handlers,
		trust:       trustAdmin{Service: federationSvc, orgs: orgsSvc},
		webhooks:    webhooksSvc,
		ownerCheck:  webhooksSvc.RequestOwnerCheck,
	}
	if testAdminLive != nil {
		testAdminLive(live)
	}
	adminShutdown, err := startAdmin(ctx, cfg, zlog, pool, live)
	if err != nil {
		return nil, nil, nil, err
	}
	// ---- end admin listener ----

	shutdown := func(ctx context.Context) error {
		_ = adminShutdown(ctx)
		_ = fsWatcher.Close()
		wsHub.Close()
		return nil
	}
	return app, broker.Close, shutdown, nil
}

// serverInfo is the public GET /api/info payload (SPEC-LIVROS §3.5):
// clients use it when adding a server and to detect two URLs that are the
// same server (same public_key).
type serverInfo struct {
	Name         string `json:"name"`
	Version      string `json:"version"`
	Protocol     int    `json:"protocol"`
	PublicKey    string `json:"public_key"` // hex Ed25519, as /api/federation/identity
	Registration string `json:"registration"`
	// MaxFileMB is LUMI_MAX_FILE_MB: clients size attachment uploads (and
	// the link job's manifest) against it (SPEC-LIVROS-SERVIDORES §2.2).
	MaxFileMB int `json:"max_file_mb"`
	// PasswordLogin and Providers appear only once single sign-on is
	// configured (docs/SPEC-ENTERPRISE.md §12, §2).
	PasswordLogin string `json:"password_login,omitempty"`
	Providers     any    `json:"providers,omitempty"`
}

// serverDisplayName: LUMI_SERVER_NAME, else the public base URL's host,
// else "lumi".
func serverDisplayName(cfg config) string {
	if cfg.serverName != "" {
		return cfg.serverName
	}
	if u, err := url.Parse(cfg.publicBaseURL); err == nil && u.Host != "" {
		return u.Hostname()
	}
	return "lumi"
}

// Tombstone retention (SPEC-LIVROS §3.4): pruned after 30 days; the prune
// raises each vault's tombstone_floor.
const (
	tombstoneRetention = 30 * 24 * time.Hour
	tombstonePruneTick = 6 * time.Hour
)

// The service looks for these by type: without them a retired id would be
// given out again and nothing would say so.
var _ notes.RetiredIDs = (*pg.NoteStore)(nil)

func pruneTombstones(ctx context.Context, zlog zerolog.Logger, store *pg.NoteStore) {
	t := time.NewTicker(tombstonePruneTick)
	defer t.Stop()
	for {
		n, err := store.PruneTombstones(ctx, time.Now().Add(-tombstoneRetention))
		if err != nil && ctx.Err() == nil {
			zlog.Warn().Err(err).Msg("prune note tombstones")
		} else if n > 0 {
			zlog.Info().Int64("pruned", n).Msg("pruned note tombstones")
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// pruneAgent applies the AI layer's retention hourly (docs/SPEC-AI.md
// §10): idle runs, old confirmations, long-dead tokens, expired "once"
// consents.
func pruneAgent(ctx context.Context, zlog zerolog.Logger, svc *agent.Service) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if n, err := svc.Purge(ctx); err != nil && ctx.Err() == nil {
			zlog.Warn().Err(err).Msg("prune agent runs / confirmations / tokens")
		} else if n > 0 {
			zlog.Info().Int64("pruned", n).Msg("pruned agent runs, confirmations and tokens")
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// agentLayer adapts agent.Service to notes.AgentLayer.
type agentLayer struct{ s *agent.Service }

func (l agentLayer) GateVault(ctx context.Context, a *domain.AgentContext, vaultID uuid.UUID) (*domain.AgentContext, *domain.AgentDenied) {
	return l.s.GateVault(ctx, a, vaultID)
}

func (l agentLayer) RequestConfirm(ctx context.Context, a *domain.AgentContext, vaultID uuid.UUID, requestSHA string, reasons, ops, notesIDs []string, addsURLs bool) (notes.AgentConfirmTicket, error) {
	t, err := l.s.RequestConfirmation(ctx, a, vaultID, requestSHA, reasons, agent.ConfirmSummary{Ops: ops, Notes: notesIDs, AddsRemoteURLs: addsURLs})
	return notes.AgentConfirmTicket{ID: t.ID, Token: t.Token, ExpiresAt: t.ExpiresAt}, err
}

func (l agentLayer) RedeemConfirm(ctx context.Context, a *domain.AgentContext, secret, requestSHA string) (string, error) {
	return l.s.RedeemConfirmation(ctx, a, secret, requestSHA)
}

// pruneOps deletes expired changesets (30 days) and idempotency records
// (24 h), docs/SPEC-OPS.md §10.4 and §12.
func pruneOps(ctx context.Context, zlog zerolog.Logger, store *pg.OpsStore) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		n, err := store.PurgeExpiredOps(ctx, time.Now())
		if err != nil && ctx.Err() == nil {
			zlog.Warn().Err(err).Msg("prune changesets / op requests")
		} else if n > 0 {
			zlog.Info().Int64("pruned", n).Msg("pruned expired changesets and op requests")
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// buildFSHandler stitches an fswatch.Handler that routes external markdown
// edits into the CRDT layer. Pipeline:
//
//  1. Look up the vault by on-disk slug (skip if unknown — could be a
//     stale dir left behind by a deleted vault).
//  2. Look up the note row by path (skip if no row — Phase 2.4 does NOT
//     auto-create on drop-in files; that's a 2.4.b call).
//  3. Read frontmatter + body from disk.
//  4. Apply it as a text diff through the hub's authoritative doc (the
//     live room's when open), so subscribers see the broadcast and the
//     write is serialised with live/REST/federation traffic.
//  5. The hub's content coalescer bumps the note's change_seq and
//     updated_at (at most once per second per note), so list/search and
//     the account feed reflect the external edit.
//
// Errors are logged but never propagated — the watcher is a best-effort
// background process; one bad file should not stall others.
func buildFSHandler(
	zlog zerolog.Logger,
	vaultStore *pg.VaultStore,
	noteStore *pg.NoteStore,
	fsMgr *fs.Manager,
	hub *wsync.Hub,
	notesSvc *notes.Service,
	isMirror func(ctx context.Context, vaultID uuid.UUID) bool,
) fswatch.Handler {
	log := zlog.With().Str("component", "fswatch.handler").Logger()
	return fswatch.HandlerFunc(func(ctx context.Context, ev fswatch.Event) {
		v, err := vaultStore.GetBySlug(ctx, ev.VaultSlug)
		if err != nil {
			log.Debug().Err(err).Str("slug", ev.VaultSlug).Msg("vault lookup failed")
			return
		}
		// A mirror's files are a projection of home's CRDT: external
		// edits are never merged (the next mirror write overwrites them).
		if isMirror != nil && isMirror(ctx, v.ID) {
			log.Debug().Str("slug", ev.VaultSlug).Msg("external edit on a mirror ignored")
			return
		}
		n, err := noteStore.GetByPath(ctx, v.ID, ev.RelativePath)
		if err != nil {
			log.Debug().Err(err).Str("path", ev.RelativePath).Msg("note lookup failed (no auto-create in 2.4)")
			return
		}
		_, body, err := fsMgr.ReadNote(v.Slug, n.Path)
		if err != nil {
			log.Warn().Err(err).Str("path", n.Path).Msg("read note failed")
			return
		}
		// Same limits as the API: a binary or oversized file must not
		// enter the CRDT (a canvas is raw JSON text, never parsed here).
		if len(body) > domain.MaxNoteBodyBytes || !utf8.Valid(body) {
			log.Warn().Str("path", n.Path).Int("bytes", len(body)).Msg("external edit skipped: not UTF-8 or too large")
			return
		}

		// Route through the hub's authoritative doc (the live room's
		// when one is open) so connected clients receive the change and
		// it is serialised with every other writer. No disk mirror: the
		// file is the source of this change.
		if _, err := hub.ApplyText(ctx, v.ID, n.ID, string(body), nil, wsync.ApplyOptions{
			Origin: wsync.OriginFSWatcher, Mirror: wsync.MirrorNone,
		}); err != nil {
			log.Warn().Err(err).Str("path", n.Path).Msg("apply external edit failed")
		}
		// The edit may have touched the frontmatter (tags…): replicate it.
		if notesSvc != nil {
			notesSvc.NotifyMetaChanged(v.ID, n.ID)
		}
	})
}

// mirrorWriteGuard refuses any CRDT write to a mirror vault that did not
// come over the home link (defence in depth behind the resolver clamp).
func mirrorWriteGuard(zlog zerolog.Logger, rec audit.Recorder, isMirror func(context.Context, uuid.UUID) bool) wsync.WriteGuard {
	return func(vaultID uuid.UUID, origin string) error {
		if strings.HasPrefix(origin, federation.OriginFederationPrefix) {
			return nil
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if !isMirror(ctx, vaultID) {
			return nil
		}
		zlog.Warn().Str("vault", vaultID.String()).Str("origin", origin).Msg("mirror.local_write_blocked")
		payload, _ := json.Marshal(map[string]any{"origin": origin})
		vid := vaultID
		_ = rec.Record(ctx, domain.AuditEntry{Action: domain.ActionMirrorLocalWriteBlocked, VaultID: &vid, Payload: payload, CreatedAt: time.Now()})
		return domain.ErrMirrorReadOnly
	}
}

// registerRoutes mounts the public /api routes and then the authenticated
// /api group. Order is load-bearing: Fiber implements Group(prefix,
// handlers...) as a prefix-scoped app.Use, so every route registered on the
// app AFTER the group is created — including ones registered directly on
// app — still runs the auth middleware first. Public routes therefore go
// in strictly before the group; their handlers terminate the chain, so the
// group middleware never runs for them.
func registerRoutes(app *fiber.App, requireAuth fiber.Handler, public, protected []func(fiber.Router)) {
	for _, register := range public {
		register(app)
	}
	authed := app.Group("/api", requireAuth)
	for _, register := range protected {
		register(authed)
	}
}

// ---------------------------------------------------------- middleware ------

// apiBodyLimit is the buffered request body limit of the public API
// (note bodies are at most domain.MaxNoteBodyBytes).
const apiBodyLimit = 4 << 20

// requestBodyGuard keeps the 4 MiB limit with StreamRequestBody on: a
// body above limit (or chunked, length unknown) arrives as a stream, and
// only the routes for which stream(method, path) is true may read it.
// Every other route gets 413 for a declared oversize body, and a chunked
// body is read here up to limit and buffered, or refused.
func requestBodyGuard(limit int, stream func(method, path string) bool) fiber.Handler {
	tooLarge := func(c *fiber.Ctx) error {
		c.Set(fiber.HeaderConnection, "close")
		return c.Status(fiber.StatusRequestEntityTooLarge).JSON(fiber.Map{"error": "body_too_large"})
	}
	return func(c *fiber.Ctx) error {
		req := c.Request()
		if !req.IsBodyStream() || stream(c.Method(), c.Path()) {
			return c.Next()
		}
		cl := req.Header.ContentLength()
		switch {
		case cl > limit:
			return tooLarge(c)
		case cl == -1: // chunked: length unknown until read
			buf, err := io.ReadAll(io.LimitReader(req.BodyStream(), int64(limit)+1))
			if err != nil {
				return c.Status(fiber.StatusBadRequest).JSON(fiber.Map{"error": "bad_body"})
			}
			if len(buf) > limit {
				return tooLarge(c)
			}
			req.SetBody(buf)
		}
		return c.Next()
	}
}

func securityHeaders() fiber.Handler {
	return func(c *fiber.Ctx) error {
		c.Set("X-Content-Type-Options", "nosniff")
		c.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		c.Set("X-Frame-Options", "DENY")
		c.Set("Permissions-Policy", "geolocation=(), microphone=(), camera=(), payment=()")
		return c.Next()
	}
}

// corsMiddleware answers CORS for allowed origins; the noCORS paths
// (server-to-server only, e.g. the token exchange) never get CORS
// headers or a preflight answer.
func corsMiddleware(allowed []string, noCORS ...string) fiber.Handler {
	allowSet := make(map[string]struct{}, len(allowed))
	for _, o := range allowed {
		allowSet[o] = struct{}{}
	}
	return func(c *fiber.Ctx) error {
		for _, p := range noCORS {
			if strings.EqualFold(strings.TrimRight(c.Path(), "/"), p) {
				return c.Next()
			}
		}
		origin := c.Get("Origin")
		if origin != "" {
			if _, ok := allowSet[origin]; ok {
				c.Set("Access-Control-Allow-Origin", origin)
				c.Set("Vary", "Origin")
				c.Set("Access-Control-Allow-Credentials", "true")
				c.Set("Access-Control-Expose-Headers", "X-Request-ID, Retry-After, ETag, Content-Range, Accept-Ranges, X-Lumi-Truncated")
			}
		}
		if c.Method() == fiber.MethodOptions {
			c.Set("Access-Control-Allow-Methods", "GET, POST, PUT, PATCH, DELETE, OPTIONS")
			c.Set("Access-Control-Allow-Headers", "X-Lumi-Token, Authorization, Content-Type, X-Request-ID, If-None-Match, If-Range, Range")
			c.Set("Access-Control-Max-Age", "600")
			return c.SendStatus(fiber.StatusNoContent)
		}
		return c.Next()
	}
}

// logPath keeps secrets out of the access log: a calendar feed URL
// carries its lpc_ token in the path.
func logPath(p string) string {
	if strings.HasPrefix(p, "/api/calendars/"+domain.CalendarTokenPrefix) {
		return "/api/calendars/" + domain.CalendarTokenPrefix + "…"
	}
	return p
}

func accessLog(zlog zerolog.Logger) fiber.Handler {
	return func(c *fiber.Ctx) error {
		start := time.Now()
		err := c.Next()
		evt := zlog.Info()
		if err != nil {
			evt = zlog.Warn().Err(err)
		}
		// Response.Body() drains a body stream (SSE): only count bytes
		// of buffered responses.
		bytes := -1
		if !c.Response().IsBodyStream() {
			bytes = len(c.Response().Body())
		}
		evt.
			Str("method", c.Method()).
			Str("path", logPath(c.Path())).
			Int("status", c.Response().StatusCode()).
			Int("bytes", bytes).
			Dur("duration", time.Since(start)).
			Str("ip", c.IP()).
			Str("request_id", c.Get("X-Request-ID")).
			Msg("http_request")
		return err
	}
}

// --------------------------------------------------------- migrate cmd ------

func migrateCmd(args []string) int {
	_ = godotenv.Load()
	cfg, err := loadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "config: %v\n", err)
		return exitConfig
	}
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "migrate: subcommand required (up|down|status)")
		return exitUsage
	}
	src := "file://" + migrationsDir()
	m, err := migrate.New(src, cfg.databaseURL)
	if err != nil {
		fmt.Fprintf(os.Stderr, "migrate init: %v\n", err)
		return exitMigrate
	}
	defer func() {
		_, _ = m.Close()
	}()

	switch args[0] {
	case "up":
		if err := checkFloor(cfg.databaseURL); err != nil {
			fmt.Fprintf(os.Stderr, "migrate up: %v\n", err)
			return exitMigrate
		}
		ahead, err := pg.MigrateUp(m, migrationsDir())
		if err != nil {
			fmt.Fprintf(os.Stderr, "migrate up: %v\n", err)
			return exitMigrate
		}
		if ahead > 0 {
			fmt.Printf("migrate up: the database is at version %d, newer than this server's files; left as it is\n", ahead)
			return exitOK
		}
		fmt.Println("migrate up: ok")
		return exitOK
	case "down":
		if len(args) < 2 {
			fmt.Fprintln(os.Stderr, "migrate down: N required")
			return exitUsage
		}
		n, err := strconv.Atoi(args[1])
		if err != nil || n < 1 {
			fmt.Fprintln(os.Stderr, "migrate down: N must be a positive integer")
			return exitUsage
		}
		if err := m.Steps(-n); err != nil {
			fmt.Fprintf(os.Stderr, "migrate down: %v\n", err)
			return exitMigrate
		}
		fmt.Printf("migrate down %d: ok\n", n)
		return exitOK
	case "status":
		v, dirty, err := m.Version()
		if err != nil && !errors.Is(err, migrate.ErrNilVersion) {
			fmt.Fprintf(os.Stderr, "migrate status: %v\n", err)
			return exitMigrate
		}
		if errors.Is(err, migrate.ErrNilVersion) {
			fmt.Println("version=0 dirty=false")
			return exitOK
		}
		fmt.Printf("version=%d dirty=%v\n", v, dirty)
		return exitOK
	default:
		fmt.Fprintf(os.Stderr, "migrate: unknown subcommand %q\n", args[0])
		return exitUsage
	}
}

// checkFloor is pg.CheckSchemaFloor for a command without a pool.
func checkFloor(databaseURL string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	pool, err := pg.New(ctx, databaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	return pg.CheckSchemaFloor(ctx, pool, migrationsDir())
}

func migrationsDir() string {
	if d := os.Getenv("LUMI_MIGRATIONS_DIR"); d != "" {
		return d
	}
	return "migrations"
}
