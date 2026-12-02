package wsync

import (
	"encoding/hex"
	"errors"
	"net/http"
	"testing"
	"time"

	fws "github.com/fasthttp/websocket"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Incident 2026-12-02: a note authored under a 53-bit client (yrs 0.26
// default) is opened by the Apple client (yswift 0.2.1 = yrs 0.18), which
// answers the server's SyncStep1 with the whole text under the aliased
// 32-bit client. The server must refuse it (4403 client_id_alias) and the
// text must stay single. Fixture: lumi-spec vectors/crdt/clientid.cases.json.
func TestWS_RefusesAliasedResend(t *testing.T) {
	alice := uuid.New()
	env := startTicketServer(t,
		map[string]uuid.UUID{"alice": alice},
		stubResolver{alice: {domain.CapNoteEdit, domain.CapNoteRead}},
		map[string]bool{"n1": true})

	state, _ := hex.DecodeString("0101ca8ac6ffd697fa0f00040107636f6e74656e740e2320436f6d65636520617175690a00")
	step2, _ := hex.DecodeString("0101fadbffff0600040107636f6e74656e740e2320436f6d65636520617175690a00")
	if _, err := env.hub.ApplyUpdate(t.Context(), env.vault, "n1", state, ApplyOptions{Origin: OriginLive}); err != nil {
		t.Fatal(err)
	}
	// The REST/hub path refuses it too.
	if _, err := env.hub.ApplyUpdate(t.Context(), env.vault, "n1", step2, ApplyOptions{Origin: OriginLive}); !errors.Is(err, crdt.ErrClientIDAlias) {
		t.Fatalf("hub.ApplyUpdate = %v, want ErrClientIDAlias", err)
	}

	st, tr := env.mintMode(t, "alice", "n1", ``)
	if st != http.StatusCreated {
		t.Fatalf("ticket: %d", st)
	}
	conn := env.open(t, "n1", tr.Ticket)
	if err := conn.WriteMessage(fws.BinaryMessage, EncodeSyncStep2(step2)); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var ce *fws.CloseError
	for {
		_, _, err := conn.ReadMessage()
		if err == nil {
			continue
		}
		if !errors.As(err, &ce) {
			t.Fatalf("read: %v", err)
		}
		break
	}
	if ce.Code != CloseForbidden || ce.Text != "client_id_alias" {
		t.Fatalf("close %d %q, want %d client_id_alias", ce.Code, ce.Text, CloseForbidden)
	}
	var text string
	_ = env.hub.View(t.Context(), env.vault, "n1", func(d *crdt.Doc) error {
		var err error
		text, err = d.Text()
		return err
	})
	if text != "# Comece aqui\n" {
		t.Fatalf("doc after aliased resend = %q", text)
	}
}
