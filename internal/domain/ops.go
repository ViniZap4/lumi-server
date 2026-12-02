package domain

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// Operations layer audit actions (docs/SPEC-OPS.md §10.6, §12).
const (
	ActionNoteOp          = "note.op"          // an executor request applied ops (names and ids only)
	ActionNoteMeta        = "note.meta"        // an op changed frontmatter keys (key names only)
	ActionChangesetRevert = "changeset.revert" // a changeset was reverted
)

// Retention of the executor's tables (SPEC-OPS §10.4, §12).
const (
	OpRequestTTL = 24 * time.Hour
	ChangesetTTL = 30 * 24 * time.Hour
)

// OpRequest is one idempotency record (op_requests, migration 0013).
// Status 0 means the request is still running.
type OpRequest struct {
	UserID         uuid.UUID
	IdempotencyKey string
	VaultID        uuid.UUID
	RequestSHA256  string
	Status         int
	Response       json.RawMessage
	NoteIDs        []string
	CreatedAt      time.Time
	ExpiresAt      time.Time
}

// Changeset is one headless write with its stored inverse (changesets,
// migration 0013; SPEC-OPS §12).
type Changeset struct {
	ID         string
	UserID     uuid.UUID
	VaultID    uuid.UUID
	Origin     string
	NoteIDs    []string
	Ops        json.RawMessage
	Inverse    json.RawMessage
	Reverts    string
	RevertedBy string
	CreatedAt  time.Time
	ExpiresAt  time.Time
	// AgentTokenID and RunID are set on an agent (`lpk_`) changeset
	// (migration 0014, docs/SPEC-AI.md §6.5).
	AgentTokenID *uuid.UUID
	RunID        string
}
