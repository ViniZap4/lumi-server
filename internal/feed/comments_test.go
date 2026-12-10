package feed

import (
	"testing"
	"time"

	"github.com/google/uuid"
)

// comment.added reaches the streams that can read the book, and only them.
func TestCommentAdded_ReadersOnly(t *testing.T) {
	dir := newMemDir()
	a, b := uuid.New(), uuid.New()
	v := uuid.New()
	dir.grant(a, v, "Commenter", false)
	br := newTestBroker(t, dir, nil, testConfig())
	sa, sb := open(t, br, a, "ta"), open(t, br, b, "tb")
	hello(t, sa)
	hello(t, sb)
	br.CommentAdded(v, map[string]any{"vault_id": v, "note_id": "n", "comment_id": "c1"})
	f := sa.w.next(t, time.Second)
	if f.name != EventCommentAdded {
		t.Fatalf("got %s", f.name)
	}
	sb.w.quiet(t, 100*time.Millisecond)
}
