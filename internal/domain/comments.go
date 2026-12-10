package domain

import (
	"time"

	"github.com/google/uuid"
)

// Comments (docs/SPEC-QUADRO-VIVO.md §10): the verification ledger of
// comments written through the comment.* ops (note_comments, migration
// 0019). A row says which account wrote a comment; the header hash lets a
// view mark a comment whose header text no longer matches as unverified.
// The ledger never holds comment text.

// Audit action: account erasure rewrote comment authors (counts only).
const ActionCommentPseudonymise = "comment.pseudonymise"

// CommentLedgerRow is one note_comments row.
type CommentLedgerRow struct {
	VaultID   uuid.UUID
	NoteID    string
	CommentID string
	// UserID is nil after the author's account was erased.
	UserID       *uuid.UUID
	Origin       string
	CreatedAt    time.Time
	EditedAt     *time.Time
	HeaderSHA256 string
	// Pseudonym is the erased author's `ex-membro-<hex>` in this book.
	Pseudonym string
}
