package federation

import (
	"context"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/crdt/crdttest"
)

// The probe of an update from a peer runs it on a copy of the note, in this process.
func TestWireGuard_NoPeerUpdateEndsTheServer(t *testing.T) {
	for i, h := range crdttest.HostileUpdates() {
		t.Run(string(rune('a'+i)), func(t *testing.T) {
			if !crdttest.InChild(t) {
				return
			}
			t.Log(h.Name)
			s := &Session{
				ctx: context.Background(), vaultID: uuid.New(),
				deps: RelayDeps{Registry: crdt.NewRegistry(newMemSnapRepo())},
			}
			for _, u := range h.Updates {
				if s.isNoop("n", u) {
					t.Error("taken for an update that changes nothing")
				}
			}
			if _, err := s.withDoc("n", func(d *crdt.Doc) ([]byte, error) { return d.EncodeDiffSince(crdttest.HugeStateVector) }); err == nil {
				t.Error("a state vector that claims 2^26 entries was accepted")
			}
		})
	}
}
