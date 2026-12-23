package notes

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http/httptest"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/crdt/crdttest"
)

// A refused update is the sender's fault (422, final); a stored note that is refused is
// not (500), and its file and rows stay.
func TestWireGuard_RESTAnswers(t *testing.T) {
	f := newCRDTFixture(t)
	n, err := f.svc.Create(context.Background(), f.vault.ID, CreateInput{Title: "Note", Body: "one"})
	if err != nil {
		t.Fatal(err)
	}
	refusals := 0
	f.reg.SetOnRefused(func(vault uuid.UUID, note, reason string) {
		refusals++
		if vault != f.vault.ID || note != n.ID || reason == "" {
			t.Errorf("told of %s %s %q", vault, note, reason)
		}
	})
	user := uuid.New()
	f.svc.resolver = fakeCopyResolver{} // every capability
	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		capguard.SetUserID(c, user)
		return c.Next()
	})
	NewHandlers(f.svc).Register(app.Group("/api"))
	url := "/api/vaults/" + f.vault.ID.String() + "/notes/" + n.ID
	bad := crdttest.HostileUpdates()[0].Updates[0]
	send := func(body map[string]string) (int, any) {
		t.Helper()
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest("POST", url+"/diff", bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		res, err := app.Test(req, -1)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(res.Body).Decode(&out)
		return res.StatusCode, out["error"]
	}
	b64 := base64.StdEncoding.EncodeToString
	_, snap := getJSON(t, app, user, url+"/snapshot")
	base, _ := snap["state"].(string)
	hostile := map[string]string{"update": b64(bad)}
	text := map[string]string{"text": "one two", "base_state": base}

	if st, code := send(hostile); st != 422 || code != "update_refused" {
		t.Errorf("hostile update: %d %v", st, code)
	}
	if st, _ := send(text); st != 200 || refusals != 0 {
		t.Errorf("the note after it: %d, %d refusals", st, refusals)
	}

	key := yk(f.vault.ID, n.ID)
	f.yjs.mu.Lock()
	good := f.yjs.snaps[key]
	f.yjs.snaps[key] = bad
	rows := len(f.yjs.updates[key])
	f.yjs.mu.Unlock()
	disk := f.diskBody(t, n)
	for name, body := range map[string]map[string]string{"update": {"update": b64(good)}, "text": text} {
		if st, code := send(body); st != 500 || code != "internal" {
			t.Errorf("%s to a stored note that is refused: %d %v", name, st, code)
		}
	}
	if st, got := getJSON(t, app, user, url+"/snapshot"); st != 500 || got["error"] != "internal" {
		t.Errorf("snapshot of it: %d %v", st, got)
	}
	if refusals != 1 {
		t.Errorf("told %d times", refusals)
	}
	f.yjs.mu.Lock()
	defer f.yjs.mu.Unlock()
	if !bytes.Equal(f.yjs.snaps[key], bad) || len(f.yjs.updates[key]) != rows || f.diskBody(t, n) != disk {
		t.Error("the stored note or its file changed")
	}
}

// A file with U+0000 and no history cannot be seeded: not the reader's fault.
func TestWireGuard_UnseedableFile(t *testing.T) {
	f := newCRDTFixture(t)
	n, err := f.svc.Create(context.Background(), f.vault.ID, CreateInput{Title: "Note", Body: "one"})
	if err != nil {
		t.Fatal(err)
	}
	f.reg.SetInitSource(func(context.Context, uuid.UUID, string) (string, error) { return "a\x00b", nil })
	f.yjs.mu.Lock()
	delete(f.yjs.snaps, yk(f.vault.ID, n.ID))
	f.yjs.mu.Unlock()
	user := uuid.New()
	app := epochApp(f, user)
	for _, route := range []string{"/snapshot", "/state-vector"} {
		st, got := getJSON(t, app, user, "/api/vaults/"+f.vault.ID.String()+"/notes/"+n.ID+route)
		if st != 500 || got["error"] != "internal" {
			t.Errorf("%s: %d %v", route, st, got)
		}
	}
}
