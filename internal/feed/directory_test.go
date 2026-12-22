package feed

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/vaults"
)

type failingViews struct{ err error }

func (f failingViews) ListViews(context.Context, uuid.UUID) ([]vaults.View, error) {
	return nil, f.err
}

func (f failingViews) GetView(context.Context, uuid.UUID, uuid.UUID) (vaults.View, error) {
	return vaults.View{}, f.err
}

// Access that cannot be read is not access that was lost: vault.revoked makes
// clients drop their copy of the book.
func TestFeed_UnreadableAccessNeverRevokes(t *testing.T) {
	dir := VaultsDirectory{Source: failingViews{errors.New("db down")}}
	user, book := uuid.New(), uuid.New()
	br := NewBroker(DefaultConfig(), dir, nil, zerolog.Nop())
	defer br.Close()
	s, err := br.Open(user, "t")
	if err != nil {
		t.Fatal(err)
	}
	s.becomeReady([]VaultAccess{{VaultID: book, Role: "Editor"}})
	br.resolveFor(context.Background(), user, book, br.subsOf(user))
	br.recheck(context.Background(), s)
	if _, ok := s.readableIDs()[book]; !ok || len(s.queue) != 0 {
		t.Fatalf("still readable %v, events %d", ok, len(s.queue))
	}
	br.dir = VaultsDirectory{Source: failingViews{domain.ErrNotFound}}
	br.resolveFor(context.Background(), user, book, br.subsOf(user))
	if len(s.queue) != 1 {
		t.Fatalf("%d events for access that was lost", len(s.queue))
	}
	if f := <-s.queue; f.name != EventVaultRevoked {
		t.Fatalf("event %q for access that was lost", f.name)
	}
}
