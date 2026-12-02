package wsync

import (
	"bytes"
	"testing"
	"time"

	fws "github.com/fasthttp/websocket"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// A client alone in a room receives a data frame every KeepaliveInterval
// (y-websocket drops a socket after 30 s without one) and a ping it can
// answer to keep a send-nothing read socket past pongTimeout.
func TestKeepaliveReachesQuietSocket(t *testing.T) {
	old := KeepaliveInterval
	KeepaliveInterval = 60 * time.Millisecond
	t.Cleanup(func() { KeepaliveInterval = old })

	editor := uuid.New()
	base := startSyncServer(t, map[string]uuid.UUID{"ed": editor},
		stubResolver{editor: {domain.CapNoteEdit}}, map[string]bool{"n1": true})
	conn, _, err := (&fws.Dialer{}).Dial(base+"/api/vaults/"+uuid.NewString()+"/notes/n1/sync?token=ed", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	pings := make(chan struct{}, 16)
	conn.SetPingHandler(func(string) error {
		select {
		case pings <- struct{}{}:
		default:
		}
		return conn.WriteControl(fws.PongMessage, nil, time.Now().Add(time.Second))
	})
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, _, err := conn.ReadMessage(); err != nil { // SyncStep1
		t.Fatal(err)
	}
	_, msg, err := conn.ReadMessage()
	if err != nil {
		t.Fatalf("no keepalive frame: %v", err)
	}
	if !bytes.Equal(msg, []byte{MessageAwareness, 1, 0}) {
		t.Fatalf("keepalive = %v, want empty awareness [1 1 0]", msg)
	}
	entries, err := DecodeAwarenessUpdate(msg[2:])
	if err != nil || len(entries) != 0 {
		t.Fatalf("keepalive decodes to %v (%v), want zero entries", entries, err)
	}
	select {
	case <-pings:
	case <-time.After(time.Second):
		t.Fatal("no ping")
	}
}
