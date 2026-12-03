package notes

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

type agendaOut struct {
	Items []struct {
		Kind     string `json:"kind"`
		Note     string `json:"note"`
		NoteID   string `json:"note_id"`
		Title    string `json:"title"`
		Date     string `json:"date"`
		Due      string `json:"due"`
		Time     string `json:"time"`
		Lane     string `json:"lane"`
		Done     bool   `json:"done"`
		Linked   string `json:"linked_note"`
		LinkedID string `json:"linked_note_id"`
	} `json:"items"`
	Today string `json:"today"`
}

func (f *opsFixture) agenda(args map[string]any) (httpResp, agendaOut) {
	f.t.Helper()
	r := f.ops(map[string]any{"ops": []any{op("agenda.read", "", args)}})
	var out agendaOut
	if r.status == 200 && len(r.body.Results) == 1 {
		b, _ := json.Marshal(r.body.Results[0].Result)
		_ = json.Unmarshal(b, &out)
	}
	return r, out
}

type staticSettings map[uuid.UUID]domain.BookSettings

func (s staticSettings) BookSettings(_ context.Context, id uuid.UUID) (domain.BookSettings, error) {
	return s[id], nil
}

func titles(out agendaOut) string {
	var ts []string
	for _, it := range out.Items {
		ts = append(ts, it.Date+" "+it.Title)
	}
	return strings.Join(ts, " | ")
}

// agenda.read runs from the index: items of every kind, refreshed when a
// note changes (change_seq), dropped when it is deleted, filed by the
// book's timezone.
func TestOps_AgendaIndex(t *testing.T) {
	f := newOpsFixture(t)
	f.svc.now = func() time.Time { return time.Date(2026, 12, 3, 1, 30, 0, 0, time.UTC) } // 2 Dec 22:30 in São Paulo
	f.svc.SetBookSettings(staticSettings{})
	a := f.note("Semana", "markdown", "- [ ] Pagar 📅 2026-12-04\n- [x] Feita 📅 2026-12-03\n- [ ] Ligar (@2026-12-02 09:00)\n")
	b := f.note("Quadro", "board", "## A fazer\n\n- [ ] Revisar @{2026-12-03} @@{14:00}\n")
	f.note("Mapa", "canvas", `{"nodes":[{"id":"n1","type":"text","text":"Beta 📅 2026-12-05","x":0,"y":0,"width":250,"height":60}],"edges":[]}`)

	r, out := f.agenda(map[string]any{"from": "2026-12-02", "to": "2026-12-08"})
	if r.status != 200 || r.body.ChangesetID != "" {
		t.Fatalf("agenda: %d %s", r.status, r.raw)
	}
	if out.Today != "2026-12-02" {
		t.Fatalf("today in the book zone: %q", out.Today)
	}
	if got := titles(out); got != "2026-12-02 Ligar | 2026-12-03 Revisar | 2026-12-04 Pagar | 2026-12-05 Beta" {
		t.Fatalf("items: %s", got)
	}
	if out.Items[0].NoteID != a.ID || out.Items[1].NoteID != b.ID || out.Items[1].Time != "14:00" || out.Items[1].Lane != "A fazer" {
		t.Fatalf("item fields: %+v", out.Items)
	}

	// A content edit refreshes that note only.
	f.setText(a.ID, "- [ ] Pagar 📅 2026-12-06\n")
	f.svc.BumpContent(context.Background(), f.vault.ID, a.ID)
	if _, out = f.agenda(map[string]any{"from": "2026-12-02", "to": "2026-12-08"}); titles(out) != "2026-12-03 Revisar | 2026-12-05 Beta | 2026-12-06 Pagar" {
		t.Fatalf("after edit: %s", titles(out))
	}
	// date.set through the executor, then the agenda sees it.
	r = f.ops(map[string]any{"ops": []any{op("date.set", b.ID, map[string]any{
		"target": map[string]any{"lane": "A fazer", "h": ops.Hash("- [ ] Revisar @{2026-12-03} @@{14:00}"), "i": 0},
		"field":  "due", "value": "2026-12-07"})}})
	if r.status != 200 {
		t.Fatalf("date.set: %d %s", r.status, r.raw)
	}
	if got := f.text(b.ID); got != "## A fazer\n\n- [ ] Revisar @{2026-12-07} @@{14:00}\n" {
		t.Fatalf("board after date.set: %q", got)
	}
	f.svc.BumpContent(context.Background(), f.vault.ID, b.ID)
	if _, out = f.agenda(map[string]any{"from": "2026-12-02", "to": "2026-12-08", "include": []string{"cards"}}); titles(out) != "2026-12-07 Revisar" {
		t.Fatalf("after date.set: %s", titles(out))
	}
	// A deleted note drops out.
	if err := f.svc.Delete(context.Background(), f.vault.ID, a.ID, f.user, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, out = f.agenda(map[string]any{"from": "2026-12-02", "to": "2026-12-08"}); strings.Contains(titles(out), "Pagar") {
		t.Fatalf("deleted note still listed: %s", titles(out))
	}
	// Bad args are refused before running.
	if r := f.ops(map[string]any{"ops": []any{op("agenda.read", "", map[string]any{"from": "2026-12-09", "to": "2026-12-02"})}}); r.status != 422 {
		t.Fatalf("bad window: %d %s", r.status, r.raw)
	}
	// A stranger cannot read.
	stranger := uuid.New()
	if r := f.do("POST", "/api/vaults/"+f.vault.ID.String()+"/ops", map[string]any{"ops": []any{op("agenda.read", "", map[string]any{"from": "2026-12-02", "to": "2026-12-08"})}}, map[string]string{"X-Test-User": stranger.String()}); r.status != 403 {
		t.Fatalf("stranger: %d", r.status)
	}
}

// A promoted task keeps its date tokens and the new note gets the same
// dates in its frontmatter: the index answers ONE item, the task, with
// linked_note (SPEC-DATES §3.2). Once the dates differ both are listed.
func TestOps_AgendaDedupesPromoted(t *testing.T) {
	f := newOpsFixture(t)
	f.svc.now = func() time.Time { return time.Date(2026, 12, 3, 15, 0, 0, 0, time.UTC) }
	f.svc.SetBookSettings(staticSettings{})
	week := map[string]any{"from": "2026-12-02", "to": "2026-12-08"}
	s := f.note("Semana", "markdown", "- [ ] Ligar 📅 2026-12-04\n")
	if _, out := f.agenda(week); titles(out) != "2026-12-04 Ligar" {
		t.Fatalf("before promote: %s", titles(out))
	}
	r := f.ops(map[string]any{"ops": []any{op("task.promote", "", map[string]any{
		"note": s.Path, "task": map[string]any{"h": ops.Hash("- [ ] Ligar 📅 2026-12-04"), "n": 0},
	})}})
	if r.status != 200 || !r.body.Results[0].OK {
		t.Fatalf("promote: %d %s", r.status, r.raw)
	}
	np := r.body.Results[0].Result.(map[string]any)["note"].(string)
	n, err := f.svc.notes.GetByPath(context.Background(), f.vault.ID, np)
	if err != nil {
		t.Fatal(err)
	}
	f.svc.BumpContent(context.Background(), f.vault.ID, s.ID)
	_, out := f.agenda(week)
	if len(out.Items) != 1 || out.Items[0].Kind != "task" || out.Items[0].Linked != np || out.Items[0].LinkedID != n.ID || out.Items[0].NoteID != s.ID {
		t.Fatalf("after promote want one task linking %s: %+v", np, out.Items)
	}
	// Only notes asked for: no task stands for the note, so it is listed.
	if _, out := f.agenda(map[string]any{"from": "2026-12-02", "to": "2026-12-08", "include": []string{"notes"}}); len(out.Items) != 1 || out.Items[0].Kind != "note" {
		t.Fatalf("notes only: %+v", out.Items)
	}
	// The user moves the note's due: both items come back.
	r = f.ops(map[string]any{"ops": []any{op("date.set", n.ID, map[string]any{"target": map[string]any{"note": true}, "field": "due", "value": "2026-12-06"})}})
	if r.status != 200 || !r.body.Results[0].OK {
		t.Fatalf("date.set: %d %s", r.status, r.raw)
	}
	_, out = f.agenda(week)
	if len(out.Items) != 2 || out.Items[0].Linked != "" || out.Items[1].Kind != "note" || out.Items[1].Date != "2026-12-06" {
		t.Fatalf("dates differ, want both: %+v", out.Items)
	}
}

// daily.open creates the day's note from the book's template, once.
func TestOps_DailyOpen(t *testing.T) {
	f := newOpsFixture(t)
	f.svc.now = func() time.Time { return time.Date(2026, 12, 2, 15, 0, 0, 0, time.UTC) }
	f.svc.SetBookSettings(staticSettings{f.vault.ID: {Daily: &domain.DailySettings{Folder: "Diário", Format: "YYYY-MM-DD", Template: "Modelos/Dia"}}})
	if r := f.ops(map[string]any{"ops": []any{op("note.create", "", map[string]any{"path": "Modelos/Dia.md", "text": "# {{title}}\n\n- [ ] \n"})}}); r.status != 200 {
		t.Fatalf("template: %d %s", r.status, r.raw)
	}
	open := func(args map[string]any) map[string]any {
		r := f.ops(map[string]any{"ops": []any{op("daily.open", "", args)}})
		if r.status != 200 {
			t.Fatalf("daily.open: %d %s", r.status, r.raw)
		}
		return r.body.Results[0].Result.(map[string]any)
	}
	res := open(map[string]any{})
	if res["path"] != "Diário/2026-12-02.md" || res["created"] != true {
		t.Fatalf("first open: %v", res)
	}
	n, err := f.svc.notes.GetByPath(context.Background(), f.vault.ID, "Diário/2026-12-02.md")
	if err != nil {
		t.Fatal(err)
	}
	if got := f.text(n.ID); got != "# 2026-12-02\n\n- [ ] \n" {
		t.Fatalf("daily body: %q", got)
	}
	if res = open(map[string]any{}); res["created"] != false {
		t.Fatalf("second open created again: %v", res)
	}
	f.svc.BumpContent(context.Background(), f.vault.ID, n.ID)
	if _, out := f.agenda(map[string]any{"from": "2026-12-01", "to": "2026-12-03", "include": []string{"daily"}}); titles(out) != "2026-12-02 2026-12-02" {
		t.Fatalf("daily in agenda: %s", titles(out))
	}
	if r := f.ops(map[string]any{"ops": []any{op("daily.open", "", map[string]any{"date": "2026-12-05", "template": "Nada.md"})}}); r.status == 200 {
		t.Fatalf("missing template: %d %s", r.status, r.raw)
	}
}

// A note's frontmatter status closes it in the agenda when it is a closing
// word (case and accents ignored) or its project's last workflow lane
// (SPEC-DATES §3.2, SPEC-PROJECTS §1); the lane is re-read on every query,
// so editing project.md alone re-closes the notes under it.
func TestOps_AgendaClosingStatuses(t *testing.T) {
	f := newOpsFixture(t)
	f.svc.now = func() time.Time { return time.Date(2026, 12, 3, 15, 0, 0, 0, time.UTC) }
	f.svc.SetBookSettings(staticSettings{})
	create := func(key string, p string, meta map[string]any) {
		t.Helper()
		r := f.ops(map[string]any{"idempotency_key": key, "ops": []any{op("note.create", "", map[string]any{"path": p, "text": "# x\n", "meta": meta})}})
		if r.status != 200 || !r.body.Results[0].OK {
			t.Fatalf("%s: %d %s", p, r.status, r.raw)
		}
	}
	r := f.ops(map[string]any{"idempotency_key": "c-0", "ops": []any{op("project.create", "", map[string]any{
		"path": "proj/app", "key": "APP", "name": "App", "workflow": []any{"A fazer", "Fazendo", "Entregue"}})}})
	if r.status != 200 || !r.body.Results[0].OK {
		t.Fatalf("project.create: %d %s", r.status, r.raw)
	}
	create("c-1", "Feito.md", map[string]any{"due": "2026-11-30", "status": "Feito"})
	create("c-2", "Concluida.md", map[string]any{"due": "2026-11-30", "status": "CONCLUÍDA"})
	create("c-3", "Aberta.md", map[string]any{"due": "2026-11-30", "status": "Em andamento"})
	create("c-4", "proj/app/milestones/Beta.md", map[string]any{"lumi": "milestone", "due": "2026-12-01", "status": "entregue"})
	create("c-5", "Fora.md", map[string]any{"due": "2026-12-04", "status": "Entregue"})
	week := map[string]any{"from": "2026-12-03", "to": "2026-12-09"}
	_, out := f.agenda(week)
	if got := titles(out); got != "2026-11-30 Aberta | 2026-12-04 Fora" {
		t.Fatalf("open items: %s", got)
	}
}
