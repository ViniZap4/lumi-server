package retention

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Audit actions of this package (docs/SPEC-ENTERPRISE.md §16).
const (
	ActionAuditPrune         = "audit.prune"
	ActionAccessHistoryPrune = "access_history.prune"
	ActionPolicySet          = "policy.set"
	ActionAuditExport        = "admin.audit.export"
	ActionAccessHistoryRead  = "admin.access.history"

	// PolicyAuditRetention is the policy key (§15.1).
	PolicyAuditRetention = "audit_retention_days"
	MinDays              = 30
	MaxDays              = 3650
)

// Store is the persistence the prune needs (*pg.RetentionStore). Each
// prune deletes and writes its summary row in one transaction, so a prune
// never leaves a silent gap (T25).
type Store interface {
	// OrgRetentionDays reports the organization's retention; ok is false
	// when no organization exists.
	OrgRetentionDays(ctx context.Context) (days int, ok bool, err error)
	PruneAudit(ctx context.Context, before time.Time, entry func(rows int64) domain.AuditEntry) (int64, error)
	PruneAccessHistory(ctx context.Context, before time.Time, entry func(rows int64) domain.AuditEntry) (int64, error)
}

// Policy is the retention in force and where it comes from.
type Policy struct {
	Days   int    `json:"value"`
	Source string `json:"source"` // "org" or "env"
}

// Current answers the retention in force: without an organization
// LUMI_AUDIT_RETENTION_DAYS (envDays) stays authoritative; with one, the
// organization's value applies (§16.2).
func Current(ctx context.Context, s Store, envDays int) (Policy, error) {
	days, ok, err := s.OrgRetentionDays(ctx)
	if err != nil {
		return Policy{}, err
	}
	if ok {
		return Policy{Days: days, Source: "org"}, nil
	}
	return Policy{Days: envDays, Source: "env"}, nil
}

// Result is one prune pass.
type Result struct {
	Policy      Policy
	Before      time.Time
	AuditRows   int64
	HistoryRows int64
}

func summary(action string, p Policy, before time.Time) func(int64) domain.AuditEntry {
	return func(rows int64) domain.AuditEntry {
		body, _ := json.Marshal(map[string]any{
			"actor": "system", "before": before.UTC().Format(time.RFC3339),
			"rows": rows, "retention_days": p.Days, "source": p.Source,
		})
		return domain.AuditEntry{Action: action, Payload: body}
	}
}

// PruneOnce deletes audit and access-history rows older than the
// retention, writing audit.prune and access_history.prune.
func PruneOnce(ctx context.Context, s Store, envDays int, now time.Time) (Result, error) {
	p, err := Current(ctx, s, envDays)
	if err != nil {
		return Result{}, err
	}
	if p.Days < 1 {
		return Result{}, fmt.Errorf("retention: %w: days must be >= 1", domain.ErrValidation)
	}
	before := now.UTC().Add(-time.Duration(p.Days) * 24 * time.Hour).Truncate(time.Second)
	res := Result{Policy: p, Before: before}
	// History first: its summary row lands in audit_log after the cutoff.
	if res.HistoryRows, err = s.PruneAccessHistory(ctx, before, summary(ActionAccessHistoryPrune, p, before)); err != nil {
		return res, fmt.Errorf("prune access history: %w", err)
	}
	if res.AuditRows, err = s.PruneAudit(ctx, before, summary(ActionAuditPrune, p, before)); err != nil {
		return res, fmt.Errorf("prune audit: %w", err)
	}
	return res, nil
}

// Run prunes once after firstDelay and then every interval until ctx ends.
func Run(ctx context.Context, log zerolog.Logger, s Store, envDays int, firstDelay, interval time.Duration) {
	timer := time.NewTimer(firstDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		res, err := PruneOnce(ctx, s, envDays, time.Now())
		if err != nil {
			log.Warn().Err(err).Msg("audit retention prune")
		} else {
			log.Info().Int("retention_days", res.Policy.Days).Str("source", res.Policy.Source).
				Int64("audit_rows", res.AuditRows).Int64("history_rows", res.HistoryRows).
				Msg("audit retention prune")
		}
		timer.Reset(interval)
	}
}
