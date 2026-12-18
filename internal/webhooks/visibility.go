package webhooks

import (
	"strings"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// View is what the visibility filter knows about the book at decision
// time (§9): its folder rules and the current path of a note.
type View struct {
	Rules []*folders.Rule
	// CurrentPath returns a note's path now (ok=false when it is gone).
	CurrentPath func(noteID string) (string, bool)
	// KindOf returns a note's `lumi:` kind now ("" when unknown).
	KindOf func(noteID string) string
}

func (v View) under(p string) bool {
	return p != "" && folders.UnderAny(v.Rules, p)
}

func (v View) current(id string) (string, bool) {
	if v.CurrentPath == nil || id == "" {
		return "", false
	}
	return v.CurrentPath(id)
}

// Decide is the delivery rule of §9 for one event, the same function at
// fan-out, at send and in the pull API: restricted folders are never
// delivered (the event's path, its old path or the note's current path
// under any rule), a move into a rule reads as note.deleted {hidden}, a
// move out as note.created, a re-key as note.deleted {rekeyed} without
// its (opaque) new id, and a changeset keeps only the note ids outside
// every rule. ok=false: no delivery and no sub_seq.
func Decide(ev domain.BookEvent, v View) (domain.BookEvent, bool) {
	switch ev.Type {
	case domain.EventNoteMoved:
		cur, has := v.current(ev.NoteID)
		oldR := v.under(ev.OldPathAt)
		newR := v.under(ev.PathAt) || (has && v.under(cur))
		switch {
		case !oldR && !newR:
			return ev, true
		case !oldR && newR:
			// it leaves the deliverable set, exactly as /changes treats an
			// outsider (§9)
			return domain.BookEvent{VaultID: ev.VaultID, Seq: ev.Seq, ID: ev.ID, Type: domain.EventNoteDeleted,
				NoteID: ev.NoteID, Reason: "hidden", ActorID: ev.ActorID, Origin: ev.Origin, CreatedAt: ev.CreatedAt}, true
		case oldR && !newR:
			kind := ""
			if v.KindOf != nil {
				kind = v.KindOf(ev.NoteID)
			}
			return domain.BookEvent{VaultID: ev.VaultID, Seq: ev.Seq, ID: ev.ID, Type: domain.EventNoteCreated,
				NoteID: ev.NoteID, Kind: kindOrNote(kind), PathAt: ev.PathAt, ActorID: ev.ActorID, Origin: ev.Origin,
				CreatedAt: ev.CreatedAt}, true
		}
		return ev, false
	case domain.EventNoteDeleted:
		if ev.Reason == "rekeyed" {
			// The old id was title-derived, so it was visible outside every
			// rule; the new one is opaque and inside the rule: never sent.
			ev.NewNoteID = ""
			return ev, true
		}
		if v.under(ev.PathAt) || v.under(ev.OldPathAt) {
			return ev, false
		}
		ev.NewNoteID = ""
		return ev, true
	case domain.EventChangesetApplied, domain.EventChangesetReverted:
		var ids, paths []string
		for i, id := range ev.NoteIDs {
			p := ""
			if i < len(ev.NotePaths) {
				p = ev.NotePaths[i]
			}
			if p == "" || v.under(p) {
				continue
			}
			if cur, has := v.current(id); has && v.under(cur) {
				continue
			}
			ids = append(ids, id)
			paths = append(paths, p)
		}
		if len(ids) == 0 {
			return ev, false
		}
		ev.NoteIDs, ev.NotePaths = ids, paths
		return ev, true
	case domain.EventActorErased, domain.EventVaultUpdated, domain.EventVaultDeleted, domain.EventWebhookPing:
		return ev, true
	}
	// note.created, note.updated, file.*, comment.added, issue.changed:
	// a path is required (an event that cannot be placed is not sent)
	if ev.PathAt == "" || v.under(ev.PathAt) || v.under(ev.OldPathAt) {
		return ev, false
	}
	if cur, has := v.current(ev.NoteID); has && v.under(cur) {
		return ev, false
	}
	return ev, true
}

// FilterMatches applies a subscription's prefix and kinds filters (§3).
// Events with no path (vault.*, actor.erased) pass a prefix filter only
// when they are book-wide by nature.
func FilterMatches(f Filter, ev domain.BookEvent, v View) bool {
	if f.Prefix != "" {
		switch ev.Type {
		case domain.EventActorErased, domain.EventVaultUpdated, domain.EventVaultDeleted:
		case domain.EventChangesetApplied, domain.EventChangesetReverted:
			hit := false
			for _, p := range ev.NotePaths {
				if hasPrefixFold(p, f.Prefix) {
					hit = true
					break
				}
			}
			if !hit {
				return false
			}
		default:
			if !hasPrefixFold(ev.PathAt, f.Prefix) && !hasPrefixFold(ev.OldPathAt, f.Prefix) {
				return false
			}
		}
	}
	if len(f.Kinds) > 0 && ev.NoteID != "" {
		k := ev.Kind
		if k == "" && v.KindOf != nil {
			k = v.KindOf(ev.NoteID)
		}
		k = kindOrNote(k)
		hit := false
		for _, want := range f.Kinds {
			if strings.EqualFold(want, k) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

func hasPrefixFold(p, prefix string) bool {
	return p != "" && strings.HasPrefix(folders.Fold(p), folders.Fold(prefix))
}

func kindOrNote(k string) string {
	if k == "" || strings.HasPrefix(k, "~") {
		return "note"
	}
	return k
}
