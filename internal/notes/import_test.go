package notes

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

type auditRec struct {
	mu   sync.Mutex
	rows []domain.AuditEntry
}

func (a *auditRec) Record(_ context.Context, e domain.AuditEntry) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.rows = append(a.rows, e)
	return nil
}

func (a *auditRec) actions(action string) []domain.AuditEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []domain.AuditEntry
	for _, r := range a.rows {
		if r.Action == action {
			out = append(out, r)
		}
	}
	return out
}

type importFixture struct {
	*opsFixture
	app   *fiber.App
	heads *headRec
	audit *auditRec
}

func newImportFixture(t *testing.T) *importFixture {
	t.Helper()
	of := newOpsFixture(t)
	f := &importFixture{opsFixture: of, heads: &headRec{}, audit: &auditRec{}}
	of.svc.audit = f.audit
	of.svc.heads = f.heads
	fixed := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)
	of.svc.now = func() time.Time { return fixed }

	app := fiber.New(fiber.Config{BodyLimit: 16 << 20})
	app.Use(func(c *fiber.Ctx) error {
		uid := of.user
		if h := c.Get("X-Test-User"); h != "" {
			uid = uuid.MustParse(h)
		}
		capguard.SetUserID(c, uid)
		if c.Get("X-Test-Agent") != "" {
			capguard.SetAgent(c, &domain.AgentContext{VaultID: of.vault.ID, Ceiling: domain.AICeiling{}})
		}
		c.Locals("auth.session", &domain.Session{UserID: uid, Client: "tui"})
		return c.Next()
	})
	NewHandlers(of.svc).RegisterImport(app.Group("/api"))
	f.app = app
	return f
}

type importHTTP struct {
	status int
	resp   ImportResponse
	raw    []byte
	header http.Header
}

func (f *importFixture) post(req any, hdr map[string]string, query string) importHTTP {
	f.t.Helper()
	raw, _ := json.Marshal(req)
	hr := httptest.NewRequest("POST", "/api/vaults/"+f.vault.ID.String()+"/import"+query, bytes.NewReader(raw))
	hr.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		hr.Header.Set(k, v)
	}
	resp, err := f.app.Test(hr, -1)
	if err != nil {
		f.t.Fatal(err)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	out := importHTTP{status: resp.StatusCode, raw: buf.Bytes(), header: resp.Header}
	_ = json.Unmarshal(out.raw, &out.resp)
	return out
}

func (f *importFixture) importOK(req ImportRequest) ImportResponse {
	f.t.Helper()
	r := f.post(req, nil, "")
	if r.status != 200 {
		f.t.Fatalf("import: status %d: %s", r.status, r.raw)
	}
	return r.resp
}

func ent(key, path, content string) ImportEntry {
	return ImportEntry{Key: key, Path: path, Content: content}
}

func TestImport_CapabilityMatrix(t *testing.T) {
	f := newImportFixture(t)
	mk := func(role domain.Role) string {
		u := uuid.New()
		f.res.set(u, role)
		return u.String()
	}
	seed := domain.SeedRoles()
	viewer := mk(domain.Role{Name: "Viewer", Capabilities: seed["Viewer"]})
	commenter := mk(domain.Role{Name: "Commenter", Capabilities: seed["Commenter"]})
	editor := mk(domain.Role{Name: "Editor", Capabilities: seed["Editor"]})
	admin := mk(domain.Role{Name: "Admin", Capabilities: seed["Admin"]})
	mirror := mk(domain.Role{Name: "Viewer", Capabilities: seed["Viewer"], MirrorReadOnly: true})
	outsider := uuid.NewString()

	cases := []struct {
		name string
		hdr  map[string]string
		want int
		err  string
	}{
		{"viewer", map[string]string{"X-Test-User": viewer}, 403, "capability_missing"},
		{"commenter", map[string]string{"X-Test-User": commenter}, 403, "capability_missing"},
		{"non-member", map[string]string{"X-Test-User": outsider}, 403, "capability_missing"},
		{"mirror role", map[string]string{"X-Test-User": mirror}, 403, "mirror_read_only"},
		{"agent token", map[string]string{"X-Test-User": admin, "X-Test-Agent": "1"}, 403, "agent_forbidden"},
		{"editor", map[string]string{"X-Test-User": editor}, 200, ""},
		{"admin", map[string]string{"X-Test-User": admin}, 200, ""},
	}
	for i, c := range cases {
		r := f.post(ImportRequest{Notes: []ImportEntry{ent("k", "n"+string(rune('a'+i))+".md", "x")}}, c.hdr, "")
		if r.status != c.want {
			t.Errorf("%s: status %d, want %d (%s)", c.name, r.status, c.want, r.raw)
			continue
		}
		if c.err != "" && !strings.Contains(string(r.raw), c.err) {
			t.Errorf("%s: body %s lacks %q", c.name, r.raw, c.err)
		}
	}
	// A dry run is refused the same way: it reads the book.
	if r := f.post(ImportRequest{DryRun: true, Notes: []ImportEntry{ent("k", "x.md", "x")}}, map[string]string{"X-Test-User": viewer}, ""); r.status != 403 {
		t.Errorf("viewer dry run: %d", r.status)
	}
}

func TestImport_MirrorBookRefused(t *testing.T) {
	f := newImportFixture(t)
	f.svc.SetMirrorCheck(func(context.Context, uuid.UUID) bool { return true })
	r := f.post(ImportRequest{Notes: []ImportEntry{ent("k", "a.md", "x")}}, nil, "")
	if r.status != 403 || !strings.Contains(string(r.raw), "mirror_read_only") {
		t.Fatalf("mirror: %d %s", r.status, r.raw)
	}
}

func TestImport_OverwriteNeedsNoteEdit(t *testing.T) {
	f := newImportFixture(t)
	f.importOK(ImportRequest{Notes: []ImportEntry{ent("s", "a.md", "server\n")}})
	// A role that can create but not edit.
	u := uuid.New()
	f.res.set(u, domain.Role{Name: "Creator", Capabilities: domain.CapabilitySet{domain.CapNoteRead, domain.CapNoteCreate}})
	r := f.post(ImportRequest{OnConflict: ImportOverwrite, Notes: []ImportEntry{ent("k", "a.md", "local\n")}}, map[string]string{"X-Test-User": u.String()}, "")
	if r.status != 200 || r.resp.Results[0].Status != ImportSkipped || r.resp.Results[0].Error != "forbidden" {
		t.Fatalf("overwrite without note.edit: %d %s", r.status, r.raw)
	}
	raw, _ := f.fsm.ReadNoteRaw(f.vault.Slug, "a.md")
	if string(raw) != "server\n" {
		t.Fatalf("server note changed: %q", raw)
	}
}

func TestImport_EpochStampingAndSeed(t *testing.T) {
	f := newImportFixture(t)
	resp := f.importOK(ImportRequest{Notes: []ImportEntry{
		ent("k1", "a.md", "---\nid: aa\n---\n\ntexto A\n"),
		ent("k2", "b.md", "texto B\n"),
		ent("k3", "c.canvas", `{"nodes":[],"edges":[]}`),
	}})
	epochs := map[string]bool{}
	for _, r := range resp.Results {
		if r.Status != ImportCreated || r.Epoch == nil || *r.Epoch == "" {
			t.Fatalf("result %+v", r)
		}
		epochs[*r.Epoch] = true
		row, err := f.yjs.notes.Get(context.Background(), f.vault.ID, r.NoteID)
		if err != nil {
			t.Fatal(err)
		}
		if row.CRDTEpoch != *r.Epoch {
			t.Errorf("%s: row epoch %q, response %q", r.NoteID, row.CRDTEpoch, *r.Epoch)
		}
	}
	if len(epochs) != 3 {
		t.Errorf("each note starts its own history, got %d distinct epochs", len(epochs))
	}
	// The CRDT holds the body (frontmatter stays in the file).
	if got := f.text("aa"); got != "\ntexto A\n" && got != "texto A\n" {
		t.Errorf("CRDT text of aa = %q", got)
	}
	// A re-run never changes epochs.
	again := f.importOK(ImportRequest{Notes: []ImportEntry{ent("k1", "a.md", "---\nid: aa\n---\n\ntexto A\n")}})
	if again.Results[0].Status != ImportExists || *again.Results[0].Epoch != *resp.Results[0].Epoch {
		t.Errorf("re-run: %+v", again.Results[0])
	}
	// A new job (new keys) over the same text: exists, same epoch.
	again = f.importOK(ImportRequest{Notes: []ImportEntry{ent("zz", "a.md", "---\nid: aa\n---\n\ntexto A\n")}})
	if again.Results[0].Status != ImportExists || *again.Results[0].Epoch != *resp.Results[0].Epoch {
		t.Errorf("new job: %+v", again.Results[0])
	}
}

func TestImport_OverwriteKeepsEpochAndIsAnEdit(t *testing.T) {
	f := newImportFixture(t)
	first := f.importOK(ImportRequest{Notes: []ImportEntry{ent("k1", "a.md", "---\nid: aa\n---\n\num dois tres\n")}})
	epoch := *first.Results[0].Epoch
	r := f.importOK(ImportRequest{OnConflict: ImportOverwrite, Notes: []ImportEntry{ent("k2", "a.md", "---\nid: aa\n---\n\num DOIS tres\n")}})
	if r.Results[0].Status != ImportUpdated || *r.Results[0].Epoch != epoch {
		t.Fatalf("overwrite: %+v", r.Results[0])
	}
	row, _ := f.yjs.notes.Get(context.Background(), f.vault.ID, "aa")
	if row.CRDTEpoch != epoch {
		t.Errorf("epoch changed: %q -> %q", epoch, row.CRDTEpoch)
	}
	if got := f.text("aa"); !strings.Contains(got, "um DOIS tres") {
		t.Errorf("CRDT text %q", got)
	}
}

func TestImport_OneHeadAndOneAuditRowPerBatch(t *testing.T) {
	f := newImportFixture(t)
	entries := []ImportEntry{}
	for _, n := range []string{"a", "b", "c", "d"} {
		entries = append(entries, ent("k-"+n, n+".md", n+"\n"))
	}
	resp := f.importOK(ImportRequest{Job: "job1", Notes: entries})
	heads := f.heads.of(f.vault.ID)
	if len(heads) != 1 || heads[0] != resp.VaultHead {
		t.Fatalf("heads %v, vault_head %d", heads, resp.VaultHead)
	}
	rows := f.audit.actions(domain.ActionImportBatch)
	if len(rows) != 1 {
		t.Fatalf("audit rows: %d", len(rows))
	}
	if strings.Contains(string(rows[0].Payload), "a.md") || strings.Contains(string(rows[0].Payload), "\"content\"") {
		t.Errorf("audit payload names paths or content: %s", rows[0].Payload)
	}
	var p map[string]any
	_ = json.Unmarshal(rows[0].Payload, &p)
	if p["created"] != float64(4) || p["job"] != "job1" {
		t.Errorf("payload %v", p)
	}
	// A dry run emits neither.
	f.importOK(ImportRequest{DryRun: true, Notes: []ImportEntry{ent("x", "z.md", "z")}})
	if len(f.heads.of(f.vault.ID)) != 1 || len(f.audit.actions(domain.ActionImportBatch)) != 1 {
		t.Error("a dry run published a head or an audit row")
	}
	// An all-exists replay still audits once more and moves no head.
	f.importOK(ImportRequest{Job: "job1", Notes: entries})
	if len(f.heads.of(f.vault.ID)) != 1 || len(f.audit.actions(domain.ActionImportBatch)) != 2 {
		t.Errorf("replay: heads %v, audit %d", f.heads.of(f.vault.ID), len(f.audit.actions(domain.ActionImportBatch)))
	}
}

func TestImport_DryRunQueryParam(t *testing.T) {
	f := newImportFixture(t)
	r := f.post(ImportRequest{Notes: []ImportEntry{ent("k", "a.md", "x")}}, nil, "?dry_run=1")
	if r.status != 200 || !r.resp.DryRun || r.resp.Results[0].Status != ImportCreated {
		t.Fatalf("%d %s", r.status, r.raw)
	}
	if _, err := f.fsm.ReadNoteRaw(f.vault.Slug, "a.md"); err == nil {
		t.Error("a dry run wrote a file")
	}
}

func TestImport_BatchLimitsAndBadRequests(t *testing.T) {
	f := newImportFixture(t)
	many := make([]ImportEntry, MaxImportNotes+1)
	for i := range many {
		many[i] = ent("k", "a.md", "x")
	}
	if r := f.post(ImportRequest{Notes: many}, nil, ""); r.status != 413 {
		t.Errorf("101 notes: %d", r.status)
	}
	big := strings.Repeat("a", 3<<20)
	if r := f.post(ImportRequest{Notes: []ImportEntry{ent("a", "a.md", big), ent("b", "b.md", big), ent("c", "c.md", big)}}, nil, ""); r.status != 413 {
		t.Errorf("9 MiB: %d", r.status)
	}
	if r := f.post(ImportRequest{}, nil, ""); r.status != 400 {
		t.Errorf("empty: %d", r.status)
	}
	if r := f.post(ImportRequest{OnConflict: "merge", Notes: []ImportEntry{ent("a", "a.md", "x")}}, nil, ""); r.status != 400 {
		t.Errorf("bad on_conflict: %d", r.status)
	}
	if r := f.post(map[string]any{"notes": []any{}, "bogus": 1}, nil, ""); r.status != 400 {
		t.Errorf("unknown field: %d", r.status)
	}
}

func TestImport_ConcurrentIdenticalJobs(t *testing.T) {
	f := newImportFixture(t)
	req := ImportRequest{Notes: []ImportEntry{ent("k1", "a.md", "um\n"), ent("k2", "b.md", "dois\n")}}
	var wg sync.WaitGroup
	statuses := make([][]string, 4)
	for i := range statuses {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := f.svc
			resp, ierr := r.Import(context.Background(), f.vault.ID, ImportCaller{UserID: f.user, CanEdit: true}, req)
			if ierr != nil {
				t.Error(ierr)
				return
			}
			for _, x := range resp.Results {
				statuses[i] = append(statuses[i], x.Status)
			}
		}()
	}
	wg.Wait()
	created := 0
	for _, s := range statuses {
		for _, st := range s {
			switch st {
			case ImportCreated:
				created++
			case ImportExists:
			default:
				t.Errorf("unexpected status %q", st)
			}
		}
	}
	if created != 2 {
		t.Errorf("each note is created exactly once, got %d creations", created)
	}
}

// The real import and the dry run each stop at the limit, and neither uses up
// the other's.
func TestImport_RateLimit(t *testing.T) {
	for _, order := range [][]string{{"?dry_run=0", "?dry_run=1"}, {"?dry_run=1", "?dry_run=0"}} {
		f := newImportFixture(t)
		at := time.Now()
		f.svc.now = func() time.Time { return at } // no refill while it counts
		req := ImportRequest{Notes: []ImportEntry{ent("k", "a.md", "x")}}
		for _, q := range order {
			for i := range importPerUserPerMinute {
				if r := f.post(req, nil, q); r.status != 200 {
					t.Fatalf("%v, %s: request %d answered %d", order, q, i, r.status)
				}
			}
			r := f.post(req, nil, q)
			if r.status != 429 || r.header.Get("Retry-After") == "" {
				t.Errorf("%v, %s: over the limit answered %d, Retry-After %q", order, q, r.status, r.header.Get("Retry-After"))
			}
		}
	}
}

func TestImport_NotOnAgentAllowlistRoute(t *testing.T) {
	if !IsImportRoute("POST", "/api/vaults/abc/import") || IsImportRoute("GET", "/api/vaults/abc/import") ||
		IsImportRoute("POST", "/api/vaults/abc/notes") || IsImportRoute("POST", "/api/vaults//x/import") {
		t.Error("IsImportRoute")
	}
}

func TestRewriteFrontID(t *testing.T) {
	got, ok := rewriteFrontID("---\r\ntitle: x\r\nid: old\r\n---\r\nbody\r\n", "new-id")
	if !ok || got != "---\r\ntitle: x\r\nid: new-id\r\n---\r\nbody\r\n" {
		t.Errorf("%q %v", got, ok)
	}
	got, _ = rewriteFrontID("---\nid: a\n---\n", "2026")
	if got != "---\nid: \"2026\"\n---\n" {
		t.Errorf("numeric id must stay a string: %q", got)
	}
	if _, ok := rewriteFrontID("sem frontmatter\nid: x\n", "n"); ok {
		t.Error("rewrote outside the frontmatter")
	}
}
