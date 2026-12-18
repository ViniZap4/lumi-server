package domain

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// Durable book events (docs/SPEC-EVENTS.md §2): the per-book outbox
// `book_events`, written in the transaction of the change while the book
// has logging on. A row holds ids, key names and paths for filtering
// only; no title, frontmatter value or body is ever stored or sent.

// Event types of the v1 log (§2.3).
const (
	EventNoteCreated       = "note.created"
	EventNoteUpdated       = "note.updated"
	EventNoteMoved         = "note.moved"
	EventNoteDeleted       = "note.deleted"
	EventFilePut           = "file.put"
	EventFileDeleted       = "file.deleted"
	EventChangesetApplied  = "changeset.applied"
	EventChangesetReverted = "changeset.reverted"
	EventCommentAdded      = "comment.added"
	EventIssueChanged      = "issue.changed"
	EventVaultUpdated      = "vault.updated"
	EventVaultDeleted      = "vault.deleted"
	EventActorErased       = "actor.erased"
	EventWebhookPing       = "webhook.ping"
)

// BookEvent is one logged event (a book_events row).
type BookEvent struct {
	VaultID     uuid.UUID
	Seq         int64
	ID          string // evt_<ULID>
	Type        string
	NoteID      string
	NewNoteID   string
	PathAt      string // filtering only, never sent
	OldPathAt   string // moves: the path before; filtering only
	Kind        string
	Reason      string // note.deleted: deleted, hidden, rekeyed
	ChangeSeq   int64  // note.updated
	ActorID     *uuid.UUID
	SubjectID   *uuid.UUID // actor.erased: the erased actor
	Origin      string
	ChangesetID string
	Fields      []string // key names, never values
	Ops         []string // changeset op names
	NoteIDs     []string // changeset notes
	NotePaths   []string // their paths at event time; filtering only
	Size        *int64   // file.put
	CreatedAt   time.Time
}

type eventActorKey struct{}

type eventActor struct {
	user   uuid.UUID
	origin string
}

// WithEventActor records who acts in ctx, for the event log: the user and
// the origin (`user`, `op:*`, `ai:*`). capguard sets it once a vault
// check passes.
func WithEventActor(ctx context.Context, user uuid.UUID, origin string) context.Context {
	return context.WithValue(ctx, eventActorKey{}, eventActor{user: user, origin: origin})
}

// EventActorFrom returns the actor recorded in ctx (nil and "user" when
// none: a background write, such as the CRDT coalescer).
func EventActorFrom(ctx context.Context) (*uuid.UUID, string) {
	a, ok := ctx.Value(eventActorKey{}).(eventActor)
	if !ok || a.user == uuid.Nil {
		return nil, "user"
	}
	u := a.user
	origin := a.origin
	if origin == "" {
		origin = "user"
	}
	return &u, origin
}

// Event-log reasons of note.deleted that the visibility filter acts on
// (docs/SPEC-EVENTS.md §9). ReasonRekeyedHidden marks a re-key of an id
// no outsider ever saw: it stays in the log for the record and is never
// delivered. ReasonHidden is a visible note that went under a new rule
// without a re-key.
const (
	ReasonRekeyed       = "rekeyed"
	ReasonRekeyedHidden = "rekeyed_hidden"
	ReasonHidden        = "hidden"
)
