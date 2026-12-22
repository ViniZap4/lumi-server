package admin

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/retention"
	"github.com/ViniZap4/lumi-server/internal/sso"
)

// Retention wires wave E7 of docs/SPEC-ENTERPRISE.md (§16.2): the audit
// export (SPEC-ADMIN §2.6, CSV and NDJSON), the audit retention policy
// and the access-history report.
type Retention struct {
	Store RetentionStore
	// EnvDays is LUMI_AUDIT_RETENTION_DAYS, authoritative while no
	// organization exists.
	EnvDays int

	mu         sync.Mutex
	lastExport map[string]time.Time
	now        func() time.Time
}

// RetentionStore is *pg.RetentionStore.
type RetentionStore interface {
	OrgRetentionDays(ctx context.Context) (int, bool, error)
	SetOrgRetention(ctx context.Context, days int, entry func(old int) domain.AuditEntry) (int, error)
	BookKind(ctx context.Context, vault uuid.UUID) (string, bool, error)
	HistoryRows(ctx context.Context, vault uuid.UUID, to time.Time) ([]retention.Row, *time.Time, error)
	Usernames(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]string, error)
}

const (
	// ExportCap is the hard row cap of one export call (SPEC-ADMIN §2.6).
	ExportCap      = 100_000
	exportPage     = 1000
	exportInterval = time.Minute // 1 export per actor per minute (SPEC-ADMIN §7.4)
	exportTimeout  = 2 * time.Minute
)

func (h *HTTP) registerRetention(v1 fiber.Router) {
	if h.Retention == nil {
		return
	}
	if h.Retention.now == nil {
		h.Retention.now = time.Now
	}
	v1.Get("/audit/export", h.auditExport)
	v1.Get("/policies/"+retention.PolicyAuditRetention, h.getRetentionPolicy)
	v1.Put("/policies/"+retention.PolicyAuditRetention, h.putRetentionPolicy)
	v1.Get("/access/history", h.accessHistory)
}

func actorKey(a Actor) string {
	if a.TokenID != nil {
		return a.TokenID.String()
	}
	return "name:" + a.TokenName
}

// allowExport spends the actor's export budget.
func (r *Retention) allowExport(a Actor) (time.Duration, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.lastExport == nil {
		r.lastExport = map[string]time.Time{}
	}
	now := r.now()
	k := actorKey(a)
	if last, ok := r.lastExport[k]; ok && now.Sub(last) < exportInterval {
		return exportInterval - now.Sub(last), false
	}
	for key, t := range r.lastExport {
		if now.Sub(t) >= exportInterval {
			delete(r.lastExport, key)
		}
	}
	r.lastExport[k] = now
	return 0, true
}

// ---- audit export ----------------------------------------------------------------------

// ExportLine is one NDJSON line: the admin audit view (note references
// stripped, §7.1) with the IP replaced by a per-export salted hash, so the
// export never widens what the audit holds (SPEC-ADMIN §2.6).
type ExportLine struct {
	ID        int64           `json:"id"`
	CreatedAt string          `json:"created_at"`
	Action    string          `json:"action"`
	UserID    *uuid.UUID      `json:"user_id"`
	VaultID   *uuid.UUID      `json:"vault_id"`
	IPHash    *string         `json:"ip_hash"`
	UserAgent *string         `json:"user_agent"`
	Payload   json.RawMessage `json:"payload"`
}

func ipHash(salt []byte, ip *string) *string {
	if ip == nil || *ip == "" {
		return nil
	}
	sum := sha256.Sum256(append(append([]byte{}, salt...), *ip...))
	s := hex.EncodeToString(sum[:8])
	return &s
}

// csvSafe defuses spreadsheet formulas (CSV injection).
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

var targetKeys = []string{"target", "target_id", "target_user_id", "user_id", "member_id", "group_id", "grant_id", "federation_id", "org_id"}

func payloadMap(p json.RawMessage) map[string]any {
	var m map[string]any
	_ = json.Unmarshal(p, &m)
	return m
}

func payloadStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		switch v := m[k].(type) {
		case string:
			if v != "" {
				return v
			}
		case float64:
			return strconv.FormatFloat(v, 'f', -1, 64)
		}
	}
	return ""
}

func (h *HTTP) auditExport(c *fiber.Ctx) error {
	format := c.Query("format", "csv")
	if format != "csv" && format != "ndjson" {
		return badRequest(c, "format", "must be csv or ndjson")
	}
	q, err := auditFilters(c)
	if err != nil {
		return err
	}
	a := actorOf(c)
	if wait, ok := h.Retention.allowExport(a); !ok {
		secs := int(wait.Seconds()) + 1
		c.Set(fiber.HeaderRetryAfter, strconv.Itoa(secs))
		return c.Status(fiber.StatusTooManyRequests).JSON(fiber.Map{"error": "rate_limited", "retry_after_s": secs})
	}
	filters := map[string]any{"format": format, "cap": ExportCap, "scope": map[bool]string{true: "admin", false: "all"}[q.AdminOn]}
	if q.UserID != nil {
		filters["user"] = q.UserID.String()
	}
	if q.VaultID != nil {
		filters["vault"] = q.VaultID.String()
	}
	if q.Action != "" {
		act := q.Action
		if q.ActionPrefix {
			act += "*"
		}
		filters["action"] = act
	}
	if q.Since != nil {
		filters["since"] = q.Since.UTC().Format(time.RFC3339)
	}
	if q.Until != nil {
		filters["until"] = q.Until.UTC().Format(time.RFC3339)
	}
	if q.Before > 0 {
		filters["before"] = q.Before
	}
	// Audited before the first byte: no row, no export (T25).
	if err := h.Service.Store.RecordAudit(c.UserContext(),
		h.Service.entry(a, retention.ActionAuditExport, nil, nil, filters)); err != nil {
		return h.internal(c, err)
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return h.internal(c, err)
	}
	stamp := h.Retention.now().UTC().Format("20060102T150405Z")
	if format == "csv" {
		c.Set(fiber.HeaderContentType, "text/csv; charset=utf-8")
	} else {
		c.Set(fiber.HeaderContentType, "application/x-ndjson")
	}
	c.Set(fiber.HeaderContentDisposition, fmt.Sprintf(`attachment; filename="lumi-audit-%s.%s"`, stamp, format))
	svc, log := h.Service, h.Log
	c.Context().SetBodyStreamWriter(func(w *bufio.Writer) {
		ctx, cancel := context.WithTimeout(context.Background(), exportTimeout)
		defer cancel()
		if err := writeExport(ctx, w, svc, q, format, salt); err != nil {
			log.Error().Err(err).Str("component", "admin").Msg("admin: audit export")
		}
		_ = w.Flush()
	})
	return nil
}

func writeExport(ctx context.Context, w *bufio.Writer, svc *Service, q AuditQuery, format string, salt []byte) error {
	var cw *csv.Writer
	if format == "csv" {
		cw = csv.NewWriter(w)
		if err := cw.Write([]string{"id", "at", "actor", "vault", "action", "target", "origin", "ip_hash"}); err != nil {
			return err
		}
	}
	enc := json.NewEncoder(w)
	sent := 0
	for sent < ExportCap {
		q.Limit = min(exportPage, ExportCap-sent)
		list, more, err := svc.ListAudit(ctx, q)
		if err != nil {
			return err
		}
		for _, e := range list {
			j := ToAuditJSON(e)
			hash := ipHash(salt, e.IP)
			if cw != nil {
				m := payloadMap(j.Payload)
				actor := payloadStr(m, "actor")
				if e.UserID != nil {
					actor = e.UserID.String()
				}
				vault := ""
				if e.VaultID != nil {
					vault = e.VaultID.String()
				}
				origin := payloadStr(m, "origin", "actor")
				if origin == "" {
					origin = "user"
				}
				hs := ""
				if hash != nil {
					hs = *hash
				}
				if err := cw.Write([]string{strconv.FormatInt(e.ID, 10), j.CreatedAt, csvSafe(actor), vault,
					csvSafe(e.Action), csvSafe(payloadStr(m, targetKeys...)), csvSafe(origin), hs}); err != nil {
					return err
				}
			} else if err := enc.Encode(ExportLine{ID: j.ID, CreatedAt: j.CreatedAt, Action: j.Action, UserID: j.UserID,
				VaultID: j.VaultID, IPHash: hash, UserAgent: j.UserAgent, Payload: j.Payload}); err != nil {
				return err
			}
		}
		sent += len(list)
		if !more || len(list) == 0 {
			break
		}
		q.Before = list[len(list)-1].ID
	}
	if cw != nil {
		cw.Flush()
		return cw.Error()
	}
	return nil
}

// ---- retention policy ----------------------------------------------------------------------

func (h *HTTP) policyJSON(ctx context.Context) (fiber.Map, error) {
	days, ok, err := h.Retention.Store.OrgRetentionDays(ctx)
	if err != nil {
		return nil, err
	}
	out := fiber.Map{"key": retention.PolicyAuditRetention, "min": retention.MinDays, "max": retention.MaxDays}
	if ok {
		out["value"], out["source"], out["editable"] = days, "org", true
	} else {
		// Without an organization the env value stays authoritative (§16.2).
		out["value"], out["source"], out["editable"] = h.Retention.EnvDays, "env", false
	}
	return out, nil
}

func (h *HTTP) getRetentionPolicy(c *fiber.Ctx) error {
	out, err := h.policyJSON(c.UserContext())
	if err != nil {
		return h.internal(c, err)
	}
	return c.JSON(out)
}

func (h *HTTP) putRetentionPolicy(c *fiber.Ctx) error {
	var req struct {
		Value *int `json:"value"`
	}
	if err := decode(c, &req); err != nil {
		return err
	}
	if req.Value == nil || *req.Value < retention.MinDays || *req.Value > retention.MaxDays {
		return badRequest(c, "value", fmt.Sprintf("must be between %d and %d", retention.MinDays, retention.MaxDays))
	}
	a := actorOf(c)
	ctx, cancel := context.WithTimeout(c.UserContext(), sso.PolicyWriteTimeout)
	defer cancel()
	_, err := h.Retention.Store.SetOrgRetention(ctx, *req.Value, func(old int) domain.AuditEntry {
		return h.Service.entry(a, retention.ActionPolicySet, nil, nil, map[string]any{
			"key": retention.PolicyAuditRetention, "old": old, "new": *req.Value})
	})
	if errors.Is(err, domain.ErrNotFound) {
		return errorJSON(c, fiber.StatusConflict, "org_required",
			"without an organization LUMI_AUDIT_RETENTION_DAYS applies")
	}
	if err != nil {
		return h.fail(c, err)
	}
	return h.getRetentionPolicy(c)
}

// ---- access history -------------------------------------------------------------------------

// HolderJSON is one row of GET /access/history.
type HolderJSON struct {
	UserID   uuid.UUID       `json:"user_id"`
	Username *string         `json:"username"`
	Roles    []string        `json:"roles"`
	Via      []retention.Via `json:"via"`
}

// historyWindow reads ?at=: an RFC 3339 instant, or a YYYY-MM-DD day
// (UTC; the whole day counts). Future bounds clamp to now.
// clockStore is a RetentionStore that can read the database clock.
type clockStore interface {
	Now(ctx context.Context) (time.Time, error)
}

// historyNow is "now" for an access-history window. History rows are
// stamped by the database clock, so when the store can read it that
// clock wins: a server clock behind the database's would otherwise clamp
// an instant to before rows already written.
func (h *HTTP) historyNow(ctx context.Context) time.Time {
	now := h.Retention.now().UTC()
	if cs, ok := h.Retention.Store.(clockStore); ok {
		if db, err := cs.Now(ctx); err == nil && db.After(now) {
			return db.UTC()
		}
	}
	return now
}

func historyWindow(c *fiber.Ctx, now time.Time) (time.Time, time.Time, error) {
	raw := c.Query("at")
	if raw == "" {
		return now, now, nil
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		if t.After(now) {
			t = now
		}
		return t, t, nil
	}
	d, err := time.Parse("2006-01-02", raw)
	if err != nil {
		return time.Time{}, time.Time{}, badRequest(c, "at", "must be an RFC 3339 timestamp or a YYYY-MM-DD date")
	}
	from, to := d.UTC(), d.UTC().Add(24*time.Hour-time.Microsecond)
	if from.After(now) {
		from = now
	}
	if to.After(now) {
		to = now
	}
	return from, to, nil
}

func (h *HTTP) accessHistory(c *fiber.Ctx) error {
	vault, err := queryUUID(c, "vault")
	if err != nil {
		return err
	}
	if vault == nil {
		return badRequest(c, "vault", "required")
	}
	from, to, err := historyWindow(c, h.historyNow(c.UserContext()))
	if err != nil {
		return err
	}
	ctx := c.UserContext()
	kind, exists, err := h.Retention.Store.BookKind(ctx, *vault)
	if err != nil {
		return h.internal(c, err)
	}
	// A deleted book has no admin surface left: 404, whatever its kind
	// was (a deleted personal book must not show its members).
	if !exists {
		return notFound(c)
	}
	// Personal books: metadata only, never their member list (§7.1).
	if kind == domain.KindPersonal {
		return errorJSON(c, fiber.StatusConflict, "book_kind", "personal books show metadata only")
	}
	rows, first, err := h.Retention.Store.HistoryRows(ctx, *vault, to)
	if err != nil {
		return h.internal(c, err)
	}
	// ...nor while it was personal at any time in the window.
	if retention.WasPersonal(*vault, rows, from, to) {
		return errorJSON(c, fiber.StatusConflict, "book_kind", "the book was personal in this window")
	}
	// Before the history starts (or before the retention cutoff) the
	// answer is unknown, not empty. A day that straddles the start is
	// answered from the start on.
	if first == nil || to.Before(*first) {
		var starts *string
		if first != nil {
			s := ts(*first)
			starts = &s
		}
		return c.Status(fiber.StatusConflict).JSON(fiber.Map{"error": "history_unavailable",
			"detail": "the access history starts later", "history_starts_at": starts})
	}
	if from.Before(*first) {
		from = *first
	}
	a := actorOf(c)
	if err := h.Service.Store.RecordAudit(ctx, h.Service.entry(a, retention.ActionAccessHistoryRead, nil, vault, map[string]any{
		"from": from.Format(time.RFC3339Nano), "to": to.Format(time.RFC3339Nano)})); err != nil {
		return h.internal(c, err)
	}
	holders := retention.Replay(*vault, rows, from, to)
	ids := make([]uuid.UUID, 0, len(holders))
	for _, x := range holders {
		ids = append(ids, x.UserID)
	}
	names, err := h.Retention.Store.Usernames(ctx, ids)
	if err != nil {
		return h.internal(c, err)
	}
	out := make([]HolderJSON, 0, len(holders))
	for _, x := range holders {
		hj := HolderJSON{UserID: x.UserID, Roles: x.Roles, Via: x.Via}
		if n, ok := names[x.UserID]; ok {
			hj.Username = &n
		}
		out = append(out, hj)
	}
	return c.JSON(fiber.Map{"vault_id": vault, "from": ts(from), "to": ts(to), "history_starts_at": ts(*first), "holders": out})
}
