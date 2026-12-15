// Audit log read API. Writes happen across the codebase via the Recorder
// interface; this file exposes the inverse — a paginated read endpoint for
// vault-scoped audit entries, guarded by the audit.read capability.
//
// SPEC.md lists `GET /api/vaults/:vault/audit` under the v2 surface; this
// handler completes that surface for Phase 1. Phase 2 (notes/CRDT) will add
// more audit actions but doesn't change this endpoint's shape.

package audit

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// Lister reads vault-scoped audit entries. pg.AuditStore satisfies this; tests
// can drop in a fake without dragging in the whole storage layer.
type Lister interface {
	ListForVault(ctx context.Context, vaultID uuid.UUID, limit, offset int) ([]domain.AuditEntry, error)
}

// Filter narrows the book audit (LUMI-22). Zero values mean "any".
type Filter struct {
	Actor  *uuid.UUID
	Action string // exact action, or a prefix ending in "." / ".*" ("group.*")
	Since  *time.Time
	Until  *time.Time
	Before int64 // id cursor: entries with a smaller id
}

// Empty reports no filter set.
func (f Filter) Empty() bool {
	return f.Actor == nil && f.Action == "" && f.Since == nil && f.Until == nil && f.Before == 0
}

// FilteredLister is a Lister that also filters (pg.AuditStore).
type FilteredLister interface {
	ListForVaultFiltered(ctx context.Context, vaultID uuid.UUID, f Filter, limit, offset int) ([]domain.AuditEntry, error)
}

// Handlers serves the audit read endpoints.
type Handlers struct {
	store    Lister
	resolver capguard.Resolver
	// notePaths resolves note ids to the paths that decide who may read
	// about them (restricted folders), in batches; nil: ids are kept.
	notePaths NotePaths
}

// NotePaths resolves a batch of note ids to paths; an id missing from the
// answer resolves to nothing.
type NotePaths func(ctx context.Context, vaultID uuid.UUID, ids []string) (map[string]string, error)

// SetNotePaths wires the note id resolver of the folder filter (§8.5):
// rows naming a hidden note by id are omitted, and an id that resolves
// to nothing omits its row (fail closed). It runs only for readers with a
// restricted view, once per batch of rows.
func (h *Handlers) SetNotePaths(fn NotePaths) {
	h.notePaths = fn
}

// NewHandlers wires a Handlers around a Lister + capability resolver.
func NewHandlers(store Lister, resolver capguard.Resolver) *Handlers {
	return &Handlers{store: store, resolver: resolver}
}

// Register attaches GET /api/vaults/:vault/audit to the authed group.
func (h *Handlers) Register(r fiber.Router) {
	r.Get("/vaults/:vault/audit",
		capguard.RequireCapability(h.resolver, domain.CapAuditRead),
		h.list,
	)
}

// Pagination defaults / caps. Mirror the practical sizes other paginated
// surfaces use; large pages are wasteful for an audit feed that's typically
// browsed top-down.
const (
	defaultLimit = 50
	maxLimit     = 200
)

type auditDTO struct {
	ID        int64           `json:"id"`
	UserID    *string         `json:"user_id"`
	VaultID   *string         `json:"vault_id"`
	Action    string          `json:"action"`
	Payload   json.RawMessage `json:"payload,omitempty"`
	IP        *string         `json:"ip,omitempty"`
	UserAgent *string         `json:"user_agent,omitempty"`
	CreatedAt string          `json:"created_at"`
}

func (h *Handlers) list(c *fiber.Ctx) error {
	vaultID, err := capguard.WithVaultID(c)
	if err != nil {
		return nil
	}
	limit, offset := parsePagination(c)
	f, bad := parseFilter(c)
	if bad != "" {
		return c.Status(http.StatusBadRequest).JSON(fiber.Map{"error": "validation", "detail": bad})
	}

	fetch := func(limit, offset int) ([]domain.AuditEntry, error) {
		if fl, ok := h.store.(FilteredLister); ok && !f.Empty() {
			return fl.ListForVaultFiltered(c.UserContext(), vaultID, f, limit, offset)
		}
		return h.store.ListForVault(c.UserContext(), vaultID, limit, offset)
	}
	var entries []domain.AuditEntry
	if v := folders.ForVault(c.UserContext(), vaultID); v.Restricted() {
		// Rows naming a path the reader cannot see are omitted; pages
		// are cut after filtering (docs/SPEC-ENTERPRISE.md §8.5, §8.6).
		var resolve func([]string) (map[string]string, error)
		if h.notePaths != nil {
			ctx := c.UserContext()
			resolve = func(ids []string) (map[string]string, error) { return h.notePaths(ctx, vaultID, ids) }
		}
		entries, err = filteredPage(fetch, v, resolve, limit, offset)
	} else {
		entries, err = fetch(limit, offset)
	}
	if err != nil {
		return c.Status(http.StatusInternalServerError).JSON(fiber.Map{"error": "internal"})
	}

	out := make([]auditDTO, 0, len(entries))
	for _, e := range entries {
		out = append(out, toDTO(e))
	}
	return c.JSON(fiber.Map{
		"entries": out,
		"limit":   limit,
		"offset":  offset,
	})
}

// parseFilter reads ?actor=&action=&since=&until=&before= (LUMI-22).
func parseFilter(c *fiber.Ctx) (Filter, string) {
	var f Filter
	if raw := c.Query("actor"); raw != "" {
		id, err := uuid.Parse(raw)
		if err != nil {
			return f, "actor must be a user id"
		}
		f.Actor = &id
	}
	if raw := c.Query("action"); raw != "" {
		if len(raw) > 64 {
			return f, "action too long"
		}
		f.Action = raw
	}
	for _, p := range []struct {
		key string
		dst **time.Time
	}{{"since", &f.Since}, {"until", &f.Until}} {
		if raw := c.Query(p.key); raw != "" {
			t, err := time.Parse(time.RFC3339, raw)
			if err != nil {
				return f, p.key + " must be RFC 3339"
			}
			*p.dst = &t
		}
	}
	if raw := c.Query("before"); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n <= 0 {
			return f, "before must be a positive entry id"
		}
		f.Before = n
	}
	return f, ""
}

func parsePagination(c *fiber.Ctx) (limit, offset int) {
	limit = defaultLimit
	if raw := c.Query("limit"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n > 0 {
			limit = n
		}
	}
	if limit > maxLimit {
		limit = maxLimit
	}
	if raw := c.Query("offset"); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 {
			offset = n
		}
	}
	return
}

func toDTO(e domain.AuditEntry) auditDTO {
	d := auditDTO{
		ID:        e.ID,
		Action:    e.Action,
		IP:        e.IP,
		UserAgent: e.UserAgent,
		CreatedAt: e.CreatedAt.UTC().Format(time.RFC3339Nano),
	}
	if e.UserID != nil {
		s := e.UserID.String()
		d.UserID = &s
	}
	if e.VaultID != nil {
		s := e.VaultID.String()
		d.VaultID = &s
	}
	if len(e.Payload) > 0 && json.Valid(e.Payload) {
		d.Payload = append(d.Payload, e.Payload...)
	}
	return d
}

// maxFilteredAuditScan bounds the rows one filtered page reads.
const maxFilteredAuditScan = 20_000

// filteredPage reads rows in batches, drops those naming a hidden path
// or note, and cuts [offset, offset+limit) of what is left. resolve maps
// the note ids of a whole batch at once (one call per batch, ids already
// resolved are not asked again); nil leaves ids unchecked.
func filteredPage(fetch func(limit, offset int) ([]domain.AuditEntry, error), v *folders.View, resolve func([]string) (map[string]string, error), limit, offset int) ([]domain.AuditEntry, error) {
	const batch = 500
	out := []domain.AuditEntry{}
	skipped := 0
	known := map[string]string{} // id → path
	asked := map[string]bool{}   // ids already sent to resolve
	for raw := 0; raw < maxFilteredAuditScan; raw += batch {
		rows, err := fetch(batch, raw)
		if err != nil {
			return nil, err
		}
		var ids func(string) (string, bool)
		if resolve != nil {
			var want []string
			for _, e := range rows {
				collectIDs(e.Payload, func(id string) {
					if !asked[id] {
						asked[id] = true
						want = append(want, id)
					}
				})
			}
			if len(want) > 0 {
				got, err := resolve(want)
				if err != nil {
					return nil, err
				}
				for id, p := range got {
					known[id] = p
				}
			}
			ids = func(id string) (string, bool) { p, ok := known[id]; return p, ok }
		}
		for _, e := range rows {
			if !auditVisible(v, e.Payload, ids) {
				continue
			}
			if skipped < offset {
				skipped++
				continue
			}
			out = append(out, e)
			if len(out) == limit {
				return out, nil
			}
		}
		if len(rows) < batch {
			break
		}
	}
	return out, nil
}

// collectIDs calls fn for every note id a payload names (auditIDKeys).
func collectIDs(payload []byte, fn func(string)) {
	if len(payload) == 0 {
		return
	}
	var p any
	if json.Unmarshal(payload, &p) != nil {
		return
	}
	var walk func(x any, key string)
	walk = func(x any, key string) {
		switch t := x.(type) {
		case map[string]any:
			for k, val := range t {
				walk(val, k)
			}
		case []any:
			for _, val := range t {
				walk(val, key)
			}
		case string:
			if t != "" && auditIDKeys[key] {
				fn(t)
			}
		}
	}
	walk(p, "")
}

// Payload keys that carry book paths, and keys that carry note ids, at
// any depth (note.op "notes", note.meta "note_id", folder.rename
// "from"/"to", changesets, comments, re-keys).
var (
	auditPathKeys = map[string]bool{"path": true, "old_path": true, "new_path": true, "prefix": true, "from": true, "to": true, "paths": true, "failed_path": true}
	auditIDKeys   = map[string]bool{"note_id": true, "note_ids": true, "notes": true, "note": true, "new_id": true, "old_id": true, "failed_note": true}
)

// auditVisible reports whether every path and every note a row names is
// visible. ids resolves a note id to its path (nil: ids are not checked);
// an unreadable payload or an id that resolves to nothing hides the row.
func auditVisible(v *folders.View, payload []byte, ids func(string) (string, bool)) bool {
	if len(payload) == 0 {
		return true
	}
	var p any
	if json.Unmarshal(payload, &p) != nil {
		return false // unreadable: fail closed
	}
	return walkVisible(v, p, "", ids)
}

func walkVisible(v *folders.View, x any, key string, ids func(string) (string, bool)) bool {
	switch t := x.(type) {
	case map[string]any:
		for k, val := range t {
			if !walkVisible(v, val, k, ids) {
				return false
			}
		}
	case []any:
		for _, val := range t {
			if !walkVisible(v, val, key, ids) {
				return false
			}
		}
	case string:
		if t == "" {
			return true
		}
		if auditPathKeys[key] && !v.Visible(t) {
			return false
		}
		if auditIDKeys[key] && ids != nil {
			path, ok := ids(t)
			if !ok || !v.Visible(path) {
				return false
			}
		}
	}
	return true
}
