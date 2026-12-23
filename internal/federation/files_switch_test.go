package federation

import (
	"context"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

func (f *fakeFedRepo) SetFiles(_ context.Context, id uuid.UUID, on bool) error {
	fed, ok := f.rows[id]
	if !ok {
		return domain.ErrNotFound
	}
	fed.Files = on
	f.rows[id] = fed
	return nil
}

// §14.8.9: the per-link switch needs vault.federate and a person's
// session (never an lpk_ agent), takes only {"files": bool}, answers 404
// for a link of another book, and is audited.
func TestFederation_AttachmentSwitchNeedsSessionAndFederate(t *testing.T) {
	fx := newFedFixture(t, "https://home.example")
	link := domain.Federation{ID: uuid.New(), VaultID: fx.vault.ID, PeerURL: peerA, Role: "home", Status: "active", Files: true}
	other := domain.Federation{ID: uuid.New(), VaultID: uuid.New(), PeerURL: peerB, Role: "home", Status: "active", Files: true}
	fx.feds.rows[link.ID], fx.feds.rows[other.ID] = link, other
	patch := func(caps domain.CapabilitySet, agent bool, id uuid.UUID, body string) int {
		app := fiber.New(fiber.Config{Immutable: true})
		app.Use(func(c *fiber.Ctx) error {
			capguard.SetUserID(c, fx.vault.OwnerUserID)
			if agent {
				capguard.SetAgent(c, &domain.AgentContext{RunID: "r"})
			}
			return c.Next()
		})
		NewHandlers(fx.svc, capsResolver(caps)).RegisterAuthed(app.Group("/api"))
		req := httptest.NewRequest("PATCH", "/api/vaults/"+fx.vault.ID.String()+"/federations/"+id.String(), strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode
	}
	fed := domain.CapabilitySet{domain.CapVaultFederate}
	for _, c := range []struct {
		name  string
		caps  domain.CapabilitySet
		agent bool
		id    uuid.UUID
		body  string
		want  int
	}{
		{"no vault.federate", domain.CapabilitySet{domain.CapVaultManage}, false, link.ID, `{"files":false}`, 403},
		{"agent token", fed, true, link.ID, `{"files":false}`, 403},
		{"not a bool", fed, false, link.ID, `{"files":"no"}`, 400},
		{"missing", fed, false, link.ID, `{}`, 400},
		{"unknown field", fed, false, link.ID, `{"files":false,"mode":"mirror"}`, 400},
		{"other book's link", fed, false, other.ID, `{"files":false}`, 404},
		{"unknown link", fed, false, uuid.New(), `{"files":false}`, 404},
	} {
		if got := patch(c.caps, c.agent, c.id, c.body); got != c.want {
			t.Errorf("%s: %d, want %d", c.name, got, c.want)
		}
	}
	if !fx.feds.rows[link.ID].Files || !fx.feds.rows[other.ID].Files {
		t.Fatal("a refused request changed a switch")
	}
	if got := patch(fed, false, link.ID, `{"files":false}`); got != 200 {
		t.Fatalf("switch off: %d", got)
	}
	if fx.feds.rows[link.ID].Files {
		t.Fatal("switch not stored")
	}
	n := 0
	for _, e := range fx.audit.entries {
		if e.Action == domain.ActionFederationFilesSet {
			n++
			if !strings.Contains(string(e.Payload), link.ID.String()) || !strings.Contains(string(e.Payload), `"files":false`) {
				t.Fatalf("payload %s", e.Payload)
			}
		}
	}
	if n != 1 {
		t.Fatalf("files_set audits = %d", n)
	}
}

// §14.8.6: deleting a book at home erases its attachments on every live
// peer first; the revoke notices go only once the delete succeeded.
func TestFederation_AttachmentBookDeleteErasesOnPeers(t *testing.T) {
	e := newErasureFixture(t)
	data := pngBytes(500, 1)
	e.side.put("attachments/foto.png", data)
	e.side.note("n1", "a.md", "![[foto.png]]\n")
	p := peerFollower(t, e.side, linkOpts{peer: peerA, homeFed: e.fedID})
	m := p.manifest()["attachments/foto.png"]
	p.send(FileFrame{Type: frameFileAck, Path: m.Path, Hash: m.Hash, State: ackPresent})
	notified := make(chan RevokeNotice, 4)
	e.svc.client = &fakeHome{notified: notified}
	after := e.svc.BeforeVaultDelete(context.Background(), e.fx.vault.ID)
	rm := p.waitFile("fileRemove", func(f FileFrame) bool { return f.Type == frameFileRemove && f.Path == m.Path })
	if rm.Reason != removeDeleted {
		t.Fatalf("reason %d", rm.Reason)
	}
	select {
	case <-notified:
		t.Fatal("revoke notice before the delete succeeded")
	case <-time.After(50 * time.Millisecond):
	}
	after(true)
	select {
	case n := <-notified:
		if n.FollowerURL != peerA {
			t.Fatalf("notice %+v", n)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no revoke notice after the delete")
	}
}
