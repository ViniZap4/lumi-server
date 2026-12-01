package notes

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

const kanbanBody = "## A fazer\n\n\n\n## Fazendo\n\n\n\n## Feito\n\n**Complete**\n\n\n\n%% kanban:settings\n```\n{\"kanban-plugin\":\"board\"}\n```\n%%"

// A board is created with `kanban-plugin: board` in the file's real
// frontmatter (never a second block in the body), so Obsidian and every
// client see the note as a board.
func TestKanban_CreateSetsFrontmatter(t *testing.T) {
	f := newCRDTFixture(t)
	ctx := context.Background()
	n, err := f.svc.Create(ctx, f.vault.ID, CreateInput{
		Title: "Sprint", Body: kanbanBody,
		Frontmatter: map[string]any{"kanban-plugin": "board"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if n.ID != "sprint" || n.Path != "sprint.md" {
		t.Fatalf("note = %+v", n)
	}
	raw := f.rawFile(t, n.Path)
	if !strings.HasPrefix(raw, "---\n") || strings.Count(raw, "\n---\n") != 1 || !strings.Contains(raw, "\nkanban-plugin: board\n") {
		t.Fatalf("file = %q", raw)
	}
	if !strings.HasSuffix(raw, "---\n\n"+kanbanBody) {
		t.Fatalf("body not written after the one frontmatter block: %q", raw)
	}
	_, front, body, err := f.svc.GetContent(ctx, f.vault.ID, n.ID)
	if err != nil || front["kanban-plugin"] != "board" || string(body) != kanbanBody {
		t.Fatalf("content front=%v body=%q err=%v", front, body, err)
	}
	if front["id"] != "sprint" || front["title"] != "Sprint" {
		t.Fatalf("server keys lost: %v", front)
	}
	snap, err := f.svc.GetSnapshot(ctx, f.vault.ID, n.ID)
	if err != nil || snap.Text != kanbanBody {
		t.Fatalf("crdt text = %q err=%v", snap.Text, err)
	}
}

func TestKanban_CreateFrontmatterAllowList(t *testing.T) {
	f := newCRDTFixture(t)
	ctx := context.Background()
	cases := []CreateInput{
		{Title: "value", Frontmatter: map[string]any{"kanban-plugin": "table"}},
		{Title: "type", Frontmatter: map[string]any{"kanban-plugin": true}},
		{Title: "id", Frontmatter: map[string]any{"id": "other"}},
		{Title: "title", Frontmatter: map[string]any{"title": "x"}},
		{Title: "publish", Frontmatter: map[string]any{"publish": true}},
		{Title: "canvas", Kind: domain.NoteKindCanvas, Frontmatter: map[string]any{"kanban-plugin": "board"}},
	}
	for _, in := range cases {
		if _, err := f.svc.Create(ctx, f.vault.ID, in); !errors.Is(err, domain.ErrValidation) {
			t.Errorf("%s: got %v, want ErrValidation", in.Title, err)
		}
	}
	if _, err := f.svc.Create(ctx, f.vault.ID, CreateInput{Title: "basic", Frontmatter: map[string]any{"kanban-plugin": "basic"}}); err != nil {
		t.Fatalf("basic: %v", err)
	}
}

func TestKanban_HTTPCreateWithFrontmatter(t *testing.T) {
	f := newSeqFixture(t)
	user := uuid.New()
	f.svc.resolver = fakeCopyResolver{}
	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		capguard.SetUserID(c, user)
		return c.Next()
	})
	NewHandlers(f.svc).Register(app.Group("/api"))
	post := func(body string) int {
		req := httptest.NewRequest(http.MethodPost, "/api/vaults/"+f.vault.ID.String()+"/notes", bytes.NewBufferString(body))
		req.Header.Set("Content-Type", "application/json")
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	b, _ := json.Marshal(map[string]any{"title": "Quadro", "body": kanbanBody, "frontmatter": map[string]any{"kanban-plugin": "board"}})
	if code := post(string(b)); code != http.StatusCreated {
		t.Fatalf("create board: %d", code)
	}
	_, front, _, err := f.svc.GetContent(context.Background(), f.vault.ID, "quadro")
	if err != nil || front["kanban-plugin"] != "board" {
		t.Fatalf("front = %v err=%v", front, err)
	}
	if code := post(`{"title":"Evil","frontmatter":{"id":"x"}}`); code != http.StatusBadRequest {
		t.Fatalf("non-allow-listed key: %d", code)
	}
}
