package wsync

import (
	"bytes"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/crdt/crdttest"
)

// Frames that ended the whole server inside yrs, through both doors of a socket: an
// editor's, and the probe a reader's frame goes through.
func TestWireGuard_NoFrameEndsTheServer(t *testing.T) {
	for i, h := range crdttest.HostileUpdates() {
		t.Run(string(rune('a'+i)), func(t *testing.T) {
			if !crdttest.InChild(t) {
				return
			}
			t.Log(h.Name)
			_, room, subs := echoRoom(t, uuid.New(), uuid.New(), uuid.New())
			editor, reader, other := subs[0], subs[1], subs[2]
			reader.ReadOnly = true
			var logged bytes.Buffer
			handler := &Handler{log: zerolog.New(&logged)}
			send := func(s *Subscriber, body []byte) {
				handler.handleMessage(room, s, s.UserID, ParsedMessage{Type: MessageSync, SyncSub: SyncUpdate, Body: body})
			}
			for _, u := range h.Updates {
				send(editor, u)
				send(reader, u)
			}
			for s, why := range map[*Subscriber]string{editor: "update_refused", reader: "read_only"} {
				select {
				case <-s.Done:
				default:
					t.Fatalf("the socket stayed open (%s)", why)
				}
				if code, reason := s.CloseCode(); code != CloseForbidden || reason != why {
					t.Errorf("closed %d %q, want %q", code, reason, why)
				}
			}
			if !strings.Contains(logged.String(), `"reason":"`+h.Reason+`"`) {
				t.Errorf("log: %s", logged.String())
			}
			// The room goes on for the others.
			send(other, docState(t, "olá"))
			if text, err := room.Doc().Text(); err != nil || !strings.Contains(text, "olá") {
				t.Errorf("text %q %v", text, err)
			}
			select {
			case <-other.Done:
				t.Error("another person's socket was closed")
			default:
			}
		})
	}
}

func docState(t *testing.T, text string) []byte {
	t.Helper()
	d := crdt.NewDoc()
	defer d.Close()
	if _, err := d.ApplyTextDiff(text, ""); err != nil {
		t.Fatal(err)
	}
	state, err := d.EncodeStateAsUpdate()
	if err != nil {
		t.Fatal(err)
	}
	return state
}

func TestWireGuard_MalformedStep1GetsNoAnswer(t *testing.T) {
	_, room, subs := echoRoom(t, uuid.New())
	s := subs[0]
	step1 := func(sv []byte) int {
		for len(s.Out) > 0 {
			<-s.Out
		}
		(&Handler{}).handleMessage(room, s, s.UserID, ParsedMessage{Type: MessageSync, SyncSub: SyncStep1, Body: sv})
		return len(s.Out)
	}
	if n := step1(crdttest.HugeStateVector); n != 0 {
		t.Errorf("%d answers to a malformed state vector", n)
	}
	if n := step1([]byte{0}); n != 1 {
		t.Errorf("%d answers to an empty one", n)
	}
}
