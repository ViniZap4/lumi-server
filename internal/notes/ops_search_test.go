package notes

import (
	"encoding/json"
	"testing"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

type searchOut struct {
	Hits      []SearchHit `json:"hits"`
	Truncated bool        `json:"truncated"`
}

func (f *opsFixture) search(args map[string]any) (httpResp, searchOut) {
	f.t.Helper()
	r := f.ops(map[string]any{"ops": []any{op("search", "", args)}})
	var out searchOut
	if r.status == 200 && len(r.body.Results) == 1 {
		b, _ := json.Marshal(r.body.Results[0].Result)
		_ = json.Unmarshal(b, &out)
	}
	return r, out
}

// `search` runs through /ops (scope vault, executor server) with the CLI's
// local matching rules.
func TestOps_Search(t *testing.T) {
	f := newOpsFixture(t)
	a := f.note("Alfa", "markdown", "# Compras\n\n- [ ] comprar pão #mercado\n- [ ] ver [[Beta]]\n")
	b := f.note("Beta", "board", "## A fazer\n\n- [ ] Comprar café\n")
	g := f.note("Gama", "markdown", "nada aqui\n")
	front, body := f.disk(g)
	front["tags"] = []any{"Mercado"}
	if err := f.fsm.WriteNote(f.vault.Slug, g.Path, front, []byte(body)); err != nil {
		t.Fatal(err)
	}

	r, out := f.search(map[string]any{"query": "COMPRAR"})
	if r.status != 200 || len(out.Hits) != 2 || out.Truncated {
		t.Fatalf("text: %d %s", r.status, r.raw)
	}
	if out.Hits[0].Note != a.ID || out.Hits[0].Line != 3 || out.Hits[0].Text != "- [ ] comprar pão #mercado" || out.Hits[1].Note != b.ID {
		t.Fatalf("text hits: %+v", out.Hits)
	}
	if r.body.Results[0].Op != "search" || r.body.ChangesetID != "" {
		t.Fatalf("a read made a changeset: %s", r.raw)
	}

	if _, out := f.search(map[string]any{"query": "bet", "mode": "title"}); len(out.Hits) != 1 || out.Hits[0].Note != b.ID || out.Hits[0].Line != 0 {
		t.Fatalf("title: %+v", out.Hits)
	}
	if _, out := f.search(map[string]any{"query": "#mercado", "mode": "tag"}); len(out.Hits) != 2 {
		t.Fatalf("tag (body #tag + frontmatter tags): %+v", out.Hits)
	}
	if _, out := f.search(map[string]any{"query": "beta", "mode": "link"}); len(out.Hits) != 1 || out.Hits[0].Note != a.ID {
		t.Fatalf("link: %+v", out.Hits)
	}
	if _, out := f.search(map[string]any{"query": "comprar", "limit": 1}); len(out.Hits) != 1 || !out.Truncated {
		t.Fatalf("limit: %+v", out)
	}
	if _, out := f.search(map[string]any{"query": "nadinha"}); len(out.Hits) != 0 || out.Hits == nil {
		t.Fatalf("no match must be an empty list: %+v", out)
	}

	// A search may share a request with note ops and never takes a note.
	r = f.ops(map[string]any{"ops": []any{op("note.read", a.ID, map[string]any{}), op("search", "", map[string]any{"query": "café"})}})
	if r.status != 200 || len(r.body.Results) != 2 || !r.body.Results[1].OK {
		t.Fatalf("mixed: %d %s", r.status, r.raw)
	}

	// note.read is required.
	stranger := uuid.New()
	f.res.set(stranger, domain.Role{Name: "Nada", Capabilities: domain.CapabilitySet{}})
	r = f.do("POST", "/api/vaults/"+f.vault.ID.String()+"/ops", map[string]any{"ops": []any{op("search", "", map[string]any{"query": "a"})}}, map[string]string{"X-Test-User": stranger.String()})
	if r.status != 403 { // the route's capability guard answers first
		t.Fatalf("no note.read: %d %s", r.status, r.raw)
	}
}
