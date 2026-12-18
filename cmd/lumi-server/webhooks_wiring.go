package main

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/access"
	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/feed"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/secretbox"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
	"github.com/ViniZap4/lumi-server/internal/webhooks"
)

// webhookConfig is the env of docs/SPEC-EVENTS.md (server/docs/ADMIN.md
// "Webhooks"): LUMI_WEBHOOKS_ENABLED (default false), LUMI_WEBHOOK_WORKERS
// (4), LUMI_WEBHOOK_ALLOW (operator allow-list, env only),
// LUMI_EVENTS_RETENTION (30d, 7–90 d) and LUMI_EVENTS_CONTENT_COALESCE
// (30s, 10 s – 5 min).
func webhookConfig(getenv func(string) string) (webhooks.Config, time.Duration, error) {
	cfg := webhooks.Config{Enabled: strings.EqualFold(strings.TrimSpace(getenv("LUMI_WEBHOOKS_ENABLED")), "true"), Workers: 4,
		Retention: 30 * 24 * time.Hour}
	if v := strings.TrimSpace(getenv("LUMI_WEBHOOK_WORKERS")); v != "" {
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err != nil || n < 1 || n > 64 {
			return cfg, 0, fmt.Errorf("LUMI_WEBHOOK_WORKERS: want 1 to 64, got %q", v)
		}
		cfg.Workers = n
	}
	suffixes, cidrs, err := webhooks.ParseAllow(getenv("LUMI_WEBHOOK_ALLOW"))
	if err != nil {
		return cfg, 0, err
	}
	cfg.Policy = webhooks.Policy{AllowSuffixes: suffixes, AllowCIDRs: cidrs}
	if v := strings.TrimSpace(getenv("LUMI_EVENTS_RETENTION")); v != "" {
		d, err := parseDays(v)
		if err != nil || d < 7*24*time.Hour || d > 90*24*time.Hour {
			return cfg, 0, fmt.Errorf("LUMI_EVENTS_RETENTION: want 7d to 90d, got %q", v)
		}
		cfg.Retention = d
	}
	coalesce := 30 * time.Second
	if v := strings.TrimSpace(getenv("LUMI_EVENTS_CONTENT_COALESCE")); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 10*time.Second || d > 5*time.Minute {
			return cfg, 0, fmt.Errorf("LUMI_EVENTS_CONTENT_COALESCE: want 10s to 5m, got %q", v)
		}
		coalesce = d
	}
	return cfg, coalesce, nil
}

// parseDays reads "30d" or a Go duration.
func parseDays(v string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(v, "d"); ok {
		var d int
		if _, err := fmt.Sscanf(n, "%d", &d); err != nil {
			return 0, err
		}
		return time.Duration(d) * 24 * time.Hour, nil
	}
	return time.ParseDuration(v)
}

// webhookNotifier sends the feed notices: to named users through the
// broker, to the book Admins through the org service's matrix.
type webhookNotifier struct {
	broker     *feed.Broker
	bookAdmins func(ctx context.Context, vaultID, actor uuid.UUID, reason string)
}

func (n webhookNotifier) Notice(vaultID uuid.UUID, users []uuid.UUID, reason string, actor uuid.UUID) {
	n.broker.Notice(vaultID, users, reason, actor)
}

func (n webhookNotifier) NoticeBookAdmins(ctx context.Context, vaultID, actor uuid.UUID, reason string) {
	n.bookAdmins(ctx, vaultID, actor, reason)
}

// wireWebhooks builds the webhook service and starts the dispatcher (and
// the event log's content flush and retention, which run even with
// webhooks off).
func wireWebhooks(ctx context.Context, zlog zerolog.Logger, pool *pgxpool.Pool, box *secretbox.Box, resolver capguard.Resolver,
	folderSvc *folders.Service, auditStore *pg.AuditStore, broker *feed.Broker,
	bookAdmins func(ctx context.Context, vaultID, actor uuid.UUID, reason string), accessResolver *access.Resolver,
) (*webhooks.Service, error) {
	cfg, coalesce, err := webhookConfig(os.Getenv)
	if err != nil {
		return nil, err
	}
	pg.SetContentCoalesce(coalesce)
	cfg.RefKey = box.Derive("webhook-file-ref")
	if cfg.RefKey == nil {
		// without LUMI_SECRET_KEY no webhook can exist; the pull API's
		// readers have note.read, so a fixed key only keeps refs stable
		cfg.RefKey = []byte("lumi-file-ref-without-secret-key")
	}
	if cfg.Enabled && !box.Enabled() {
		zlog.Warn().Msg("webhooks: LUMI_WEBHOOKS_ENABLED without LUMI_SECRET_KEY; creation answers 409 secret_key_missing")
	}
	svc := webhooks.NewService(pg.NewWebhookStore(pool), box, resolver, folderSvc, auditStore, cfg, zlog)
	svc.SetNotifier(webhookNotifier{broker: broker, bookAdmins: bookAdmins})
	// An access change re-checks every subscription owner at once (§9).
	accessResolver.OnInvalidate(func(vaultID *uuid.UUID) {
		go func() {
			if err := svc.CheckOwners(ctx, vaultID); err != nil && ctx.Err() == nil {
				zlog.Warn().Err(err).Msg("webhooks: owner check")
			}
		}()
	})
	if cfg.Enabled {
		if err := svc.RecheckPolicy(ctx); err != nil {
			zlog.Warn().Err(err).Msg("webhooks: destination policy re-check")
		}
		go pg.ListenEvents(ctx, pool, svc.Wake, zlog)
	}
	log := pg.NewEventLog(pool)
	go svc.Run(ctx, log.FlushContent)
	return svc, nil
}
