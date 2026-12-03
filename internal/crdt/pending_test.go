package crdt

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
	"unicode/utf16"
)

// yjsCase is one update sequence recorded from Yjs and the text a
// receiving Yjs peer holds after applying it in order
// (testdata/gen-yjs-pending.cjs).
type yjsCase struct {
	Name     string   `json:"name"`
	Sequence []string `json:"sequence"`
	Text     string   `json:"text"`
}

func loadYjsCases(t *testing.T) []yjsCase {
	t.Helper()
	raw, err := os.ReadFile("testdata/yjs-pending.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Cases []yjsCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Cases) == 0 {
		t.Fatal("no cases")
	}
	return f.Cases
}

// TestYjsReplay_ConvergesWithYjs replays every recorded sequence into a
// yrs doc, one update per apply as the WS hub does, and requires Yjs'
// text. It pins the yrs bugs the server's yrs is patched for
// (patches/yrs, CRDT protocol §15.2, §15.3); a failure here usually means
// internal/crdt/lib/libyrs.a was built without them (run make libyrs):
//
//   - pending-delete-*: a delete range straddling the local state was
//     stashed from its start instead of from the state, so the wrong
//     clocks were deleted once the items arrived.
//   - pending-structs-*: stashed structs must survive an update that
//     integrates fully in between (yrs 0.18 dropped them; 0.26 keeps them,
//     pinned here).
//   - surrogate-*: a remote cut inside a surrogate pair. Yjs turns both
//     halves into U+FFFD; yrs split past the pair, leaving a block whose
//     length disagreed with its content (wrong text, or a panic).
//
// After the last update the state must round-trip: a doc loaded from it
// holds the same text and the same state.
func TestYjsReplay_ConvergesWithYjs(t *testing.T) {
	for _, c := range loadYjsCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			d := NewDoc()
			defer d.Close()
			for i, h := range c.Sequence {
				u, err := hex.DecodeString(h)
				if err != nil {
					t.Fatal(err)
				}
				if err := d.ApplyUpdate(u); err != nil {
					t.Fatalf("update %d: %v", i, err)
				}
			}
			got := mustText(t, d)
			if got != c.Text {
				t.Fatalf("diverged from Yjs\n got: %q\nwant: %q", got, c.Text)
			}
			if pending, err := d.HasPending(); err != nil || pending {
				t.Fatalf("pending after the full sequence: %v %v", pending, err)
			}
			state := mustState(t, d)
			re, err := LoadDoc(state)
			if err != nil {
				t.Fatal(err)
			}
			defer re.Close()
			if rt := mustText(t, re); rt != got {
				t.Fatalf("state does not round-trip\n got: %q\nwant: %q", rt, got)
			}
			if n := len(utf16.Encode([]rune(got))); n != utf16Len(got) {
				t.Fatalf("utf16 length %d != %d", n, utf16Len(got))
			}
		})
	}
}

// TestYjsReplay_ApplyUpdateChanged replays the same sequences through
// ApplyUpdateChanged, the entry point the WS hub uses.
func TestYjsReplay_ApplyUpdateChanged(t *testing.T) {
	for _, c := range loadYjsCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			d := NewDoc()
			defer d.Close()
			for i, h := range c.Sequence {
				u, _ := hex.DecodeString(h)
				if _, err := d.ApplyUpdateChanged(u); err != nil {
					t.Fatalf("update %d: %v", i, err)
				}
			}
			if got := mustText(t, d); got != c.Text {
				t.Fatalf("diverged from Yjs\n got: %q\nwant: %q", got, c.Text)
			}
		})
	}
}

// TestYjsReplay_PendingStatePersists checks the stash survives the
// server's persistence path: after every update the doc is reloaded from
// its encoded state, as a compaction followed by a reload would. The state
// must carry the pending structs and delete ranges like Yjs'
// encodeStateAsUpdate (patches/yrs/0003); unpatched yffi dropped them.
func TestYjsReplay_PendingStatePersists(t *testing.T) {
	for _, c := range loadYjsCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			d := NewDoc()
			for i, h := range c.Sequence {
				u, _ := hex.DecodeString(h)
				if err := d.ApplyUpdate(u); err != nil {
					t.Fatalf("update %d: %v", i, err)
				}
				st := mustState(t, d)
				d.Close()
				var err error
				if d, err = LoadDoc(st); err != nil {
					t.Fatalf("reload after %d: %v", i, err)
				}
			}
			defer d.Close()
			if got := mustText(t, d); got != c.Text {
				t.Fatalf("diverged from Yjs\n got: %q\nwant: %q", got, c.Text)
			}
		})
	}
}

// TestApplyUpdateChanged_PendingDeleteGrows: a delete-only update for
// clocks the doc does not hold yet joins the pending delete set. A second
// one for other clocks changes that stash, so it must report changed and
// be persisted, not be skipped as a re-delivery.
func TestApplyUpdateChanged_PendingDeleteGrows(t *testing.T) {
	d := NewDoc()
	defer d.Close()
	// lib0 v1: no struct groups; delete set {client 11: [20, 23)}, then [30, 32).
	for i, u := range [][]byte{{0, 1, 11, 1, 20, 3}, {0, 1, 11, 1, 30, 2}} {
		changed, err := d.ApplyUpdateChanged(u)
		if err != nil {
			t.Fatal(err)
		}
		if !changed {
			t.Fatalf("pending delete %d reported unchanged", i)
		}
	}
	changed, err := d.ApplyUpdateChanged([]byte{0, 1, 11, 1, 30, 2})
	if err != nil || changed {
		t.Fatalf("re-delivery: changed=%v err=%v", changed, err)
	}
	// The snapshot carries the stash (patches/yrs/0003): a doc loaded from
	// it still holds both ranges pending.
	re, err := LoadDoc(mustState(t, d))
	if err != nil {
		t.Fatal(err)
	}
	defer re.Close()
	if pending, _ := re.HasPending(); !pending {
		t.Fatal("snapshot lost the pending delete set")
	}
}
