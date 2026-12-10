package feed

import "github.com/google/uuid"

// EventCommentAdded: a comment was written through comment.add /
// comment.reply (docs/SPEC-QUADRO-VIVO.md §10.3); sent to every stream
// that can read the book. Ids only, never text: clients read the note.
const EventCommentAdded = "comment.added"

// CommentAdded announces a new comment to every stream that can read the
// vault. data is {vault_id, note_id, comment_id, re?, author_id, origin,
// mentions, created_at}.
func (b *Broker) CommentAdded(vaultID uuid.UUID, data any) {
	f := frame{EventCommentAdded, mustJSON(data)}
	for _, subs := range b.allSubs() {
		for _, s := range subs {
			s.sendIfReadable(vaultID, f)
		}
	}
}
