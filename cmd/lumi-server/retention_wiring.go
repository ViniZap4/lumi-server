package main

import (
	"context"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/admin"
	"github.com/ViniZap4/lumi-server/internal/retention"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
	"github.com/ViniZap4/lumi-server/internal/users"
)

// Enterprise wave E7 (docs/SPEC-ENTERPRISE.md §16.2, §16.3): the nightly
// audit and access-history prune, the admin export/policy/history routes
// and the enterprise part of the account export.

const (
	retentionFirstRun = time.Hour
	retentionInterval = 24 * time.Hour
)

// wireRetention adds enterprise.json to the LGPD account export and
// starts the prune only when LUMI_AUDIT_PRUNE=on.
func wireRetention(ctx context.Context, cfg config, zlog zerolog.Logger, pool *pgxpool.Pool, usersSvc *users.Service) {
	store := pg.NewRetentionStore(pool)
	usersSvc.AddExportPart("enterprise.json", store.ExportEnterprise)
	startRetentionPrune(ctx, cfg, zlog, store, os.Getenv)
}

// pruneEnabled: the prune is opt-in. Only LUMI_AUDIT_PRUNE=on enables
// it, whatever the retention source (env or organization policy), so no
// deploy deletes audit rows until the owner decides.
func pruneEnabled(getenv func(string) string) bool {
	return strings.EqualFold(strings.TrimSpace(getenv("LUMI_AUDIT_PRUNE")), "on")
}

// startRetentionPrune starts the nightly prune when enabled and reports
// whether it did.
func startRetentionPrune(ctx context.Context, cfg config, zlog zerolog.Logger, store retention.Store, getenv func(string) string) bool {
	if !pruneEnabled(getenv) {
		zlog.Info().Msg("audit retention prune disabled (set LUMI_AUDIT_PRUNE=on to enable)")
		return false
	}
	go retention.Run(ctx, zlog.With().Str("component", "retention").Logger(), store,
		cfg.auditRetentionDays, retentionFirstRun, retentionInterval)
	return true
}

// retentionAdmin is the admin API's E7 wiring.
func retentionAdmin(cfg config, pool *pgxpool.Pool) *admin.Retention {
	return &admin.Retention{Store: pg.NewRetentionStore(pool), EnvDays: cfg.auditRetentionDays}
}
