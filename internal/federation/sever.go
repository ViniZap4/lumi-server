package federation

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// hideSevered runs when this server's follower link to a book ends and
// the replica is kept (unlink, revoked by home, trust revoked, mirror
// promoted). Every note under a folder home restricted is dropped with a
// "hidden" tombstone (§14.5): home granted it to named subjects through a
// link that no longer exists, and a kept replica's local admins are not
// on those allow-lists. The last signed folders also stay enforced on
// the replica (loadEntry: kept).
//
// It runs once per ended link (severHide marks the row): notes written on
// the replica afterwards are this server's own and are never swept. No
// timestamp decides that: created_at travels in home's frontmatter.
//
// A failed hide (or document read) is retried; what still fails is
// logged and left to SweepSevered (boot and every monitor tick).
func (s *Service) hideSevered(ctx context.Context, vaultID uuid.UUID) (hidden, failed int) {
	if s.control == nil || s.links == nil {
		return 0, 0
	}
	log := s.links.deps.Log
	_, stateJSON, err := s.control.Replicated.Get(ctx, vaultID)
	if errors.Is(err, domain.ErrNotFound) {
		return 0, 0 // home never sent a document: nothing restricted here
	}
	if err != nil {
		log.Error().Err(err).Str("vault", vaultID.String()).
			Msg("federation: severed replica: cannot read home's document; restricted notes NOT hidden yet, will retry")
		return 0, 1
	}
	// Held folders (held.go) too: no link will settle them any more. Without
	// both lists nothing is hidden yet: "none" would leave restricted notes,
	// and "all" would erase the whole copy.
	rules, err := s.lastRules(ctx, vaultID, stateJSON)
	if err != nil {
		log.Error().Err(err).Str("vault", vaultID.String()).
			Msg("federation: severed replica: home's document or the held folders are damaged or not readable; restricted notes NOT hidden yet, will retry")
		return 0, 1
	}
	if len(rules) == 0 {
		return 0, 0
	}
	deps := s.links.deps
	hide := deps.Hide
	if hide == nil {
		hide = deps.Delete
	}
	if hide == nil || deps.Notes == nil {
		return 0, 0
	}
	var ids []string
	notes, err := deps.Notes.ListForVault(ctx, vaultID, 0, 0) // whole: see listNotes
	if err != nil {
		log.Error().Err(err).Str("vault", vaultID.String()).
			Msg("federation: severed replica: cannot list notes; restricted notes NOT hidden yet, will retry")
		return 0, 1
	}
	for _, n := range notes {
		if folders.UnderAny(rules, n.Path) {
			ids = append(ids, n.ID)
		}
	}
	for _, id := range ids {
		var err error
		for attempt := 0; attempt < 3; attempt++ {
			// Never parked: no link will restore it, so keeping any of it
			// would be retention of home's restricted content.
			if err = hide(ctx, vaultID, id); err == nil || errors.Is(err, domain.ErrNotFound) {
				err = nil
				break
			}
		}
		if err != nil {
			failed++
			log.Error().Err(err).Str("vault", vaultID.String()).Str("note", id).
				Msg("federation: severed replica: restricted note NOT hidden; will retry")
			continue
		}
		hidden++
	}
	// Edits parked from earlier hides cannot come back either.
	if s.parked != nil {
		if err := s.parked.DropParkedVault(ctx, vaultID); err != nil {
			failed++
			log.Error().Err(err).Str("vault", vaultID.String()).Msg("federation: severed replica: parked histories NOT erased; will retry")
		}
	}
	if hidden > 0 {
		s.invalidateVault(vaultID)
	}
	return hidden, failed
}

// sweptVaults remembers, in this process, the ended links already handled
// (stores without the persistent mark, and between mark writes).
type sweptVaults struct {
	mu   sync.Mutex
	done map[uuid.UUID]bool
}

func (w *sweptVaults) has(id uuid.UUID) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.done[id]
}

func (w *sweptVaults) add(id uuid.UUID) {
	w.mu.Lock()
	if w.done == nil {
		w.done = map[uuid.UUID]bool{}
	}
	w.done[id] = true
	w.mu.Unlock()
}

// severHide hides and, on success, marks every ended follower row of the
// vault so the sweep leaves it alone. Returns how many notes it hid.
func (s *Service) severHide(ctx context.Context, vaultID uuid.UUID) int {
	hidden, failed := s.hideSevered(ctx, vaultID)
	// Attachments received on the ended links (§14.8.6): restricted ones
	// purged, open ones kept. The row is marked only when both are done,
	// so the sweep retries a failed purge.
	_, fileFailed := s.purgeSeveredFiles(ctx, vaultID)
	if failed > 0 || fileFailed > 0 {
		return hidden
	}
	rows, err := s.federations.ListForVault(ctx, vaultID)
	if err != nil {
		return hidden
	}
	for _, r := range rows {
		if r.Role == "follower" && r.Status != "active" && r.SeverHiddenAt == nil {
			s.markSeverHidden(ctx, r.ID)
		}
	}
	return hidden
}

func (s *Service) markSeverHidden(ctx context.Context, fedID uuid.UUID) {
	s.swept.add(fedID)
	if m, ok := s.federations.(interface {
		MarkSeverHidden(ctx context.Context, id uuid.UUID, at time.Time) error
	}); ok {
		if err := m.MarkSeverHidden(ctx, fedID, s.now().UTC()); err != nil && s.links != nil {
			s.links.deps.Log.Error().Err(err).Str("federation", fedID.String()).
				Msg("federation: severed replica: hide done but not marked; the sweep will redo it")
		}
	}
}

// SweepSevered hides restricted notes on every kept replica whose
// follower link ended and was not handled yet: a crash between the
// status change and the hide, a failed hide, a mirror promoted from the
// CLI. Runs at boot and on each monitor tick.
func (s *Service) SweepSevered(ctx context.Context) {
	lister, ok := s.federations.(allLinkLister)
	if !ok {
		return
	}
	rows, err := lister.ListAll(ctx)
	if err != nil {
		return
	}
	active := map[uuid.UUID]bool{}
	pending := map[uuid.UUID]bool{}
	for _, r := range rows {
		if r.Role != "follower" {
			continue
		}
		if r.Status == "active" {
			active[r.VaultID] = true
			continue
		}
		if r.SeverHiddenAt == nil && !s.swept.has(r.ID) {
			pending[r.VaultID] = true
		}
	}
	for vaultID := range pending {
		if active[vaultID] {
			continue // re-joined: the live link decides
		}
		s.severHide(ctx, vaultID)
	}
}
