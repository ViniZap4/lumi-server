package main

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/admin"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
)

// Wave E5 (docs/SPEC-ENTERPRISE.md §8): restricted folders end to end on
// Postgres. alice owns a standard book; bob and carol are Editors; boss
// is an Admin member. RH/ is restricted to carol (write); the owner is on
// every allow-list of a standard book (§8.3). bob and boss see nothing
// under RH/.

type folderBook struct {
	e      *entEnv
	vault  string
	pub    string // a visible note at the root
	hidden string // the opaque id of RH/Secret.md
	rule   string
}

const tinyPNG = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="

func newFolderBook(t *testing.T) *folderBook {
	t.Helper()
	e := newEnt(t)
	vault := e.book("alice", map[string]any{})
	e.addMember(vault, "bob", e.roleID("alice", vault, "Editor"))
	e.addMember(vault, "carol", e.roleID("alice", vault, "Editor"))
	e.addMember(vault, "boss", e.roleID("alice", vault, "Admin"))
	fb := &folderBook{e: e, vault: vault}
	r := e.do("alice", "POST", "/api/vaults/"+vault+"/notes", map[string]any{"title": "Pub", "body": "public text\n"})
	if r.status != 201 {
		t.Fatalf("create pub: %d %v", r.status, r.body)
	}
	fb.pub = r.str("id")
	r = e.do("alice", "POST", "/api/vaults/"+vault+"/notes", map[string]any{"title": "Secret", "body": "salario zebra 9999\n"})
	if r.status != 201 || r.str("id") != "secret" {
		t.Fatalf("create secret: %d %v", r.status, r.body)
	}
	if r := e.do("alice", "PATCH", "/api/vaults/"+vault+"/notes/secret", map[string]any{"path": "RH/Secret.md"}); r.status != 200 {
		t.Fatalf("move secret: %d %v", r.status, r.body)
	}
	if r := e.raw("alice", "PUT", "/api/vaults/"+vault+"/files/RH/doc.png", mustB64(tinyPNG)); r.status/100 != 2 {
		t.Fatalf("put file: %d %s", r.status, r.raw)
	}
	r = e.do("alice", "PUT", "/api/vaults/"+vault+"/folders", map[string]any{
		"prefix": "RH/", "acl": []any{map[string]any{"subject_kind": "user", "subject_id": e.id("carol").String(), "level": "write"}},
	})
	if r.status != 201 {
		t.Fatalf("create rule: %d %v", r.status, r.body)
	}
	fb.rule = r.str("id")
	if n, _ := r.body["rekeyed"].(float64); n != 1 {
		t.Fatalf("rule create re-keys the note under it: %v", r.body)
	}
	fb.hidden = fb.idOf("carol", "RH/Secret.md")
	if !folders.IsOpaqueID(fb.hidden) {
		t.Fatalf("note under a rule keeps a title id: %q", fb.hidden)
	}
	return fb
}

func mustB64(s string) []byte {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// raw sends bytes (file uploads).
func (e *entEnv) raw(user, method, path string, body []byte) entResp {
	e.t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Authorization", "Bearer "+e.tokens[user])
	resp, err := e.app.Test(req, -1)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return entResp{status: resp.StatusCode, raw: string(b)}
}

func (fb *folderBook) idOf(user, path string) string {
	fb.e.t.Helper()
	r := fb.e.do(user, "GET", "/api/vaults/"+fb.vault+"/notes?limit=200", nil)
	list, _ := r.body["notes"].([]any)
	for _, x := range list {
		m, _ := x.(map[string]any)
		if m["path"] == path {
			return m["id"].(string)
		}
	}
	fb.e.t.Fatalf("%s does not see %s: %s", user, path, r.raw)
	return ""
}

func (fb *folderBook) url(rest string) string { return "/api/vaults/" + fb.vault + rest }

// sameAsMissing asserts that a request on the hidden note answers
// byte-for-byte like the same request on a note that does not exist.
func (fb *folderBook) sameAsMissing(t *testing.T, user, method, tmpl string, body any) {
	t.Helper()
	hid := fb.e.do(user, method, fb.url(fmt.Sprintf(tmpl, fb.hidden)), body)
	miss := fb.e.do(user, method, fb.url(fmt.Sprintf(tmpl, folders.OpaqueID())), body)
	if hid.status != miss.status || hid.raw != miss.raw {
		t.Errorf("%s %s: hidden %d %s ≠ missing %d %s", method, tmpl, hid.status, hid.raw, miss.status, miss.raw)
	}
	if hid.status/100 == 2 {
		t.Errorf("%s %s: hidden note answered %d", method, tmpl, hid.status)
	}
	if strings.Contains(hid.raw, "RH/") || strings.Contains(hid.raw, "zebra") {
		t.Errorf("%s %s leaks: %s", method, tmpl, hid.raw)
	}
}

func noLeak(t *testing.T, row string, r entResp, fb *folderBook) {
	t.Helper()
	for _, s := range []string{"RH/", "Secret", "zebra", fb.hidden, "doc.png"} {
		if strings.Contains(r.raw, s) {
			t.Errorf("%s leaks %q: %d %s", row, s, r.status, r.raw)
		}
	}
}

// TestFolderACL_LeakMatrix: one row per §8.5 surface, for a member who is
// not on the allow-list.
func TestFolderACL_LeakMatrix(t *testing.T) {
	fb := newFolderBook(t)
	e := fb.e
	ops := func(user string, calls ...map[string]any) entResp {
		list := make([]any, len(calls))
		for i, c := range calls {
			list[i] = c
		}
		return e.do(user, "POST", fb.url("/ops"), map[string]any{"ops": list})
	}

	t.Run("list", func(t *testing.T) { noLeak(t, "list", e.do("bob", "GET", fb.url("/notes?limit=200"), nil), fb) })
	t.Run("get", func(t *testing.T) { fb.sameAsMissing(t, "bob", "GET", "/notes/%s", nil) })
	t.Run("content", func(t *testing.T) { fb.sameAsMissing(t, "bob", "GET", "/notes/%s/content", nil) })
	t.Run("snapshot", func(t *testing.T) { fb.sameAsMissing(t, "bob", "GET", "/notes/%s/snapshot", nil) })
	t.Run("state-vector", func(t *testing.T) { fb.sameAsMissing(t, "bob", "GET", "/notes/%s/state-vector", nil) })
	t.Run("outline", func(t *testing.T) { fb.sameAsMissing(t, "bob", "GET", "/notes/%s/outline", nil) })
	t.Run("structure", func(t *testing.T) { fb.sameAsMissing(t, "bob", "GET", "/notes/%s/structure", nil) })
	t.Run("diff", func(t *testing.T) {
		fb.sameAsMissing(t, "bob", "POST", "/notes/%s/diff", map[string]any{"text": "x", "base_state": "AAA="})
	})
	t.Run("patch", func(t *testing.T) { fb.sameAsMissing(t, "bob", "PATCH", "/notes/%s", map[string]any{"title": "x"}) })
	t.Run("delete", func(t *testing.T) { fb.sameAsMissing(t, "bob", "DELETE", "/notes/%s", nil) })
	t.Run("ws-ticket", func(t *testing.T) {
		fb.sameAsMissing(t, "bob", "POST", "/notes/%s/ws-ticket", map[string]string{"mode": "read"})
	})
	t.Run("move-into", func(t *testing.T) {
		for _, p := range []string{"RH/Pub.md", "RH/Secret.md", "rh/novo.md"} {
			r := e.do("bob", "PATCH", fb.url("/notes/"+fb.pub), map[string]any{"path": p})
			if r.status != 403 || r.str("error") != "folder_denied" {
				t.Errorf("move into %s: %d %s", p, r.status, r.raw)
			}
		}
	})
	t.Run("changes", func(t *testing.T) { noLeak(t, "changes", e.do("bob", "GET", fb.url("/changes?after=0"), nil), fb) })
	t.Run("files", func(t *testing.T) {
		hid := e.raw("bob", "GET", fb.url("/files/RH/doc.png"), nil)
		miss := e.raw("bob", "GET", fb.url("/files/RH/none.png"), nil)
		if hid.status != 404 || hid.raw != miss.raw {
			t.Errorf("file get: hidden %d %s, missing %d %s", hid.status, hid.raw, miss.status, miss.raw)
		}
		noLeak(t, "files list", e.do("bob", "GET", fb.url("/files"), nil), fb)
		if r := e.raw("bob", "PUT", fb.url("/files/RH/x.png"), mustB64(tinyPNG)); r.status != 403 || !strings.Contains(r.raw, "folder_denied") {
			t.Errorf("file put into RH/: %d %s", r.status, r.raw)
		}
		if r := e.raw("bob", "DELETE", fb.url("/files/RH/doc.png"), nil); r.status != 403 && r.status != 404 {
			t.Errorf("file delete in RH/: %d %s", r.status, r.raw)
		}
		if r := e.raw("carol", "GET", fb.url("/files/RH/doc.png"), nil); r.status != 200 {
			t.Errorf("carol reads the file: %d", r.status)
		}
	})
	t.Run("search", func(t *testing.T) {
		r := ops("bob", map[string]any{"op": "search", "args": map[string]any{"query": "zebra"}})
		noLeak(t, "search", r, fb)
		r = ops("bob", map[string]any{"op": "search", "args": map[string]any{"query": "Secret", "mode": "title"}})
		noLeak(t, "search title", r, fb)
		if r := ops("carol", map[string]any{"op": "search", "args": map[string]any{"query": "zebra"}}); !strings.Contains(r.raw, fb.hidden) {
			t.Errorf("carol's search misses the note: %s", r.raw)
		}
	})
	t.Run("ops-single", func(t *testing.T) {
		// The answer echoes the id the caller sent; past that it must
		// match a missing note byte for byte.
		other := folders.OpaqueID()
		hid := ops("bob", map[string]any{"op": "note.outline", "note": fb.hidden})
		miss := ops("bob", map[string]any{"op": "note.outline", "note": other})
		if hid.status != miss.status || hid.status == 200 || strings.ReplaceAll(hid.raw, fb.hidden, other) != miss.raw {
			t.Errorf("ops on hidden note: %d %s vs %d %s", hid.status, hid.raw, miss.status, miss.raw)
		}
		w := ops("bob", map[string]any{"op": "task.add", "note": "RH/Secret.md", "args": map[string]any{"text": "x"}})
		wm := ops("bob", map[string]any{"op": "task.add", "note": "RH/Nada.md", "args": map[string]any{"text": "x"}})
		if w.status != wm.status || strings.ReplaceAll(w.raw, "RH/Secret.md", "RH/Nada.md") != wm.raw {
			t.Errorf("ops write by path: %d %s vs %d %s", w.status, w.raw, wm.status, wm.raw)
		}
	})
	t.Run("ops-create-into", func(t *testing.T) {
		r := ops("bob", map[string]any{"op": "note.create", "args": map[string]any{"path": "RH/Novo.md"}})
		if r.status == 200 {
			t.Errorf("op created under RH/: %s", r.raw)
		}
	})
	t.Run("audit", func(t *testing.T) {
		r := e.do("boss", "GET", fb.url("/audit?limit=200"), nil)
		if r.status != 200 {
			t.Fatalf("audit: %d %s", r.status, r.raw)
		}
		for _, s := range []string{"RH/", "zebra"} {
			if strings.Contains(r.raw, s) {
				t.Errorf("audit leaks %q: %s", s, r.raw)
			}
		}
		if a := e.do("alice", "GET", fb.url("/audit?limit=200"), nil); !strings.Contains(a.raw, "RH/") {
			t.Errorf("owner's audit lost the rows: %s", a.raw)
		}
	})
	t.Run("folders", func(t *testing.T) {
		r := e.do("bob", "GET", fb.url("/folders"), nil)
		if r.status != 200 || strings.Contains(r.raw, "RH/") {
			t.Errorf("rule list: %d %s", r.status, r.raw)
		}
		if r := e.do("carol", "GET", fb.url("/folders"), nil); !strings.Contains(r.raw, "RH/") {
			t.Errorf("carol cannot see the rule: %s", r.raw)
		}
	})
	t.Run("copies", func(t *testing.T) {
		r := e.do("alice", "POST", fb.url("/copies"), map[string]any{"recipient_username": "bob"})
		if r.status != 201 {
			t.Fatalf("copy: %d %s", r.status, r.raw)
		}
		cp := e.do("bob", "GET", "/api/vaults/"+r.str("id")+"/notes?limit=200", nil)
		if cp.status != 200 || !strings.Contains(cp.raw, "Pub") {
			t.Fatalf("copy list: %d %s", cp.status, cp.raw)
		}
		noLeak(t, "copy", cp, fb)
		if f := e.do("bob", "GET", "/api/vaults/"+r.str("id")+"/folders", nil); strings.Contains(f.raw, "RH/") {
			t.Errorf("rules were copied: %s", f.raw)
		}
	})
	t.Run("import", func(t *testing.T) {
		r := e.do("bob", "POST", fb.url("/import"), map[string]any{"notes": []any{
			map[string]any{"key": "k1", "path": "RH/Imported.md", "content": "hi\n"},
		}})
		if strings.Contains(r.raw, `"created"`) {
			t.Errorf("import wrote under RH/: %d %s", r.status, r.raw)
		}
	})
	t.Run("owner-and-writer-see-it", func(t *testing.T) {
		for _, u := range []string{"alice", "carol"} {
			if r := e.do(u, "GET", fb.url("/notes/"+fb.hidden+"/content"), nil); r.status != 200 || r.str("body") == "" {
				t.Errorf("%s reads the note: %d %s", u, r.status, r.raw)
			}
		}
	})
}

// TestFolderACL_RouteLint fails when a route that reads or writes notes
// or attachments appears without being reviewed here: every entry names
// how the §8.4 filter reaches it. A new route must be added to the table
// (and to TestFolderACL_LeakMatrix) before the test passes.
func TestFolderACL_RouteLint(t *testing.T) {
	fb := newFolderBook(t)
	reviewed := map[string]string{
		"GET /api/vaults/:vault/notes":                  "viewRepo.ListForVault (capguard view)",
		"POST /api/vaults/:vault/notes":                 "viewRepo.Upsert write check",
		"GET /api/vaults/:vault/notes/:id":              "viewRepo.Get",
		"GET /api/vaults/:vault/notes/:id/content":      "viewRepo.Get",
		"PATCH /api/vaults/:vault/notes/:id":            "requireWrite source+target, viewRepo",
		"DELETE /api/vaults/:vault/notes/:id":           "viewRepo.Delete",
		"GET /api/vaults/:vault/notes/:id/snapshot":     "viewRepo.Get (viewWithEpoch)",
		"GET /api/vaults/:vault/notes/:id/state-vector": "viewRepo.Get (viewWithEpoch)",
		"POST /api/vaults/:vault/notes/:id/diff":        "viewRepo.Get + requireWrite",
		"GET /api/vaults/:vault/changes":                "viewRepo.Changes",
		"POST /api/vaults/:vault/ops":                   "viewRepo, issueView filter, requireWrite",
		"GET /api/vaults/:vault/notes/:id/outline":      "viewRepo.Get",
		"GET /api/vaults/:vault/notes/:id/structure":    "viewRepo.Get",
		"POST /api/changesets/:id/revert":               "RevertChangeset attaches the view",
		"POST /api/vaults/:vault/import":                "requireWrite per entry",
		"GET /api/vaults/:vault/files":                  "files.List view",
		"GET /api/vaults/:vault/files/*":                "files.Open view",
		"PUT /api/vaults/:vault/files/*":                "requireWrite before Exists",
		"DELETE /api/vaults/:vault/files/*":             "files.Delete view",
		"POST /api/vaults/:vault/notes/:id/ws-ticket":   "wsync FolderCheck",
		"GET /api/vaults/:vault/notes/:id/sync":         "wsync FolderCheck at join and revalidation",
		"GET /api/vaults/:vault/audit":                  "audit filteredPage",
		"GET /api/vaults/:vault/settings":               "calendar filterSettings",
		"PATCH /api/vaults/:vault/settings":             "calendar guardPatch",
		"POST /api/vaults/:vault/copies":                "CopyVaultNotes skips every rule",
		"GET /api/vaults/:vault/folders":                "rule routes",
		"PUT /api/vaults/:vault/folders":                "rule routes",
		"DELETE /api/vaults/:vault/folders/:id":         "rule routes",
		"POST /api/vaults/:vault/folders/rename":        "notes.RenameFolder (view, manage, declassify)",
		"GET /api/calendars/:file":                      "calendar Feed attaches the owner's view",
		"GET /api/public/books/:slug":                   "publish mirror never carries rules (federation)",
		"GET /api/public/books/:slug/notes/:id":         "publish mirror never carries rules (federation)",
	}
	noteish := func(p string) bool {
		for _, s := range []string{"/notes", "/files", "/changes", "/ops", "/import", "/audit", "/settings", "/copies", "/folders", "/changesets", "/calendars/:file", "/public/books"} {
			if strings.Contains(p, s) {
				return true
			}
		}
		return false
	}
	var missing []string
	for _, r := range fb.e.app.GetRoutes(true) {
		if r.Method == "HEAD" || !noteish(r.Path) {
			continue
		}
		key := r.Method + " " + r.Path
		if _, ok := reviewed[key]; !ok {
			missing = append(missing, key)
		}
	}
	sort.Strings(missing)
	if len(missing) > 0 {
		t.Fatalf("routes that read notes without a reviewed folder filter (§8.4):\n  %s", strings.Join(missing, "\n  "))
	}
}

func TestFolderACL_HiddenEqualsMissing(t *testing.T) {
	fb := newFolderBook(t)
	for _, tmpl := range []string{"/notes/%s", "/notes/%s/content", "/notes/%s/snapshot", "/notes/%s/state-vector"} {
		fb.sameAsMissing(t, "bob", "GET", tmpl, nil)
		fb.sameAsMissing(t, "boss", "GET", tmpl, nil)
	}
	// No ETag or other header tells them apart either.
	get := func(id string) map[string]string {
		req := httptest.NewRequest("GET", fb.url("/notes/"+id+"/content"), nil)
		req.Header.Set("Authorization", "Bearer "+fb.e.tokens["bob"])
		resp, err := fb.e.app.Test(req, -1)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		h := map[string]string{}
		for k := range resp.Header {
			if k != "Date" && k != "X-Request-Id" {
				h[k] = resp.Header.Get(k)
			}
		}
		return h
	}
	if a, b := get(fb.hidden), get(folders.OpaqueID()); fmt.Sprint(a) != fmt.Sprint(b) {
		t.Fatalf("headers differ: %v vs %v", a, b)
	}
}

// The hidden note took an opaque id, so a title-derived id is free for
// everyone: bob's "Secret" is "secret", never "secret-2".
func TestFolderACL_NoIDCollisionOracle(t *testing.T) {
	fb := newFolderBook(t)
	r := fb.e.do("bob", "POST", fb.url("/notes"), map[string]any{"title": "Secret", "body": "mine\n"})
	if r.status != 201 || r.str("id") != "secret" {
		t.Fatalf("bob's Secret: %d %v", r.status, r.body)
	}
	// A note created inside the folder gets an opaque id at once.
	cr := fb.e.do("carol", "POST", fb.url("/ops"), map[string]any{"ops": []any{
		map[string]any{"op": "note.create", "args": map[string]any{"path": "RH/Plano.md"}}}})
	if cr.status != 200 {
		t.Fatalf("carol creates under RH/: %d %s", cr.status, cr.raw)
	}
	if id := fb.idOf("carol", "RH/Plano.md"); !folders.IsOpaqueID(id) {
		t.Fatalf("created under a rule with id %q", id)
	}
	// A move into the folder re-keys; bob's /changes says hidden, carol's
	// says rekeyed with the new id.
	r = fb.e.do("carol", "POST", fb.url("/notes"), map[string]any{"title": "Movable", "body": "m\n"})
	old := r.str("id")
	before := fb.e.do("bob", "GET", fb.url("/changes?after=0"), nil)
	head, _ := before.body["head"].(float64)
	if m := fb.e.do("carol", "PATCH", fb.url("/notes/"+old), map[string]any{"path": "RH/Movable.md"}); m.status != 200 || !folders.IsOpaqueID(m.str("id")) {
		t.Fatalf("move in: %d %s", m.status, m.raw)
	}
	nid := fb.idOf("carol", "RH/Movable.md")
	bc := fb.e.do("bob", "GET", fb.url(fmt.Sprintf("/changes?after=%d", int64(head))), nil)
	if !strings.Contains(bc.raw, `"id":"`+old+`"`) || !strings.Contains(bc.raw, `"reason":"hidden"`) || strings.Contains(bc.raw, nid) {
		t.Fatalf("bob's changes after the move: %s", bc.raw)
	}
	cc := fb.e.do("carol", "GET", fb.url(fmt.Sprintf("/changes?after=%d", int64(head))), nil)
	if !strings.Contains(cc.raw, `"reason":"rekeyed"`) || !strings.Contains(cc.raw, `"new_id":"`+nid+`"`) {
		t.Fatalf("carol's changes after the move: %s", cc.raw)
	}
}

func TestFolderACL_CountsAfterFilter(t *testing.T) {
	fb := newFolderBook(t)
	for i := 0; i < 3; i++ {
		fb.e.do("carol", "POST", fb.url("/ops"), map[string]any{"ops": []any{
			map[string]any{"op": "note.create", "args": map[string]any{"path": fmt.Sprintf("RH/N%d.md", i)}}}})
	}
	page := func(user string, limit, offset int) int {
		r := fb.e.do(user, "GET", fb.url(fmt.Sprintf("/notes?limit=%d&offset=%d", limit, offset)), nil)
		l, _ := r.body["notes"].([]any)
		noLeakIf(t, user == "bob", r, fb)
		return len(l)
	}
	if n := page("bob", 200, 0); n != 1 {
		t.Fatalf("bob sees %d notes, want 1 (Pub)", n)
	}
	if n := page("bob", 1, 0); n != 1 {
		t.Fatalf("first page of 1: %d", n)
	}
	if n := page("bob", 1, 1); n != 0 {
		t.Fatalf("second page leaks a hidden note: %d", n)
	}
	if n := page("carol", 200, 0); n != 5 {
		t.Fatalf("carol sees %d notes, want 5", n)
	}
	// /changes pages: a tiny limit still advances (never an empty page
	// with more=true).
	cur := 0.0
	for i := 0; i < 50; i++ {
		r := fb.e.do("bob", "GET", fb.url(fmt.Sprintf("/changes?after=%d&limit=1", int64(cur))), nil)
		noLeak(t, "changes page", r, fb)
		more, _ := r.body["more"].(bool)
		if !more {
			return
		}
		next := cur
		for _, k := range []string{"notes", "deleted", "files"} {
			l, _ := r.body[k].([]any)
			for _, x := range l {
				m, _ := x.(map[string]any)
				for _, f := range []string{"change_seq", "seq"} {
					if v, ok := m[f].(float64); ok && v > next {
						next = v
					}
				}
			}
		}
		if next == cur {
			t.Fatalf("empty page with more=true at %v: %s", cur, r.raw)
		}
		cur = next
	}
	t.Fatal("changes never ended")
}

func noLeakIf(t *testing.T, on bool, r entResp, fb *folderBook) {
	t.Helper()
	if on {
		noLeak(t, "page", r, fb)
	}
}

// TestFolderACL_TimingParity logs the mean latency of a hidden versus a
// missing note (CI machines are noisy; the check fails only on a gross
// gap and never under -race).
func TestFolderACL_TimingParity(t *testing.T) {
	fb := newFolderBook(t)
	measure := func(id string) time.Duration {
		const n = 60
		start := time.Now()
		for i := 0; i < n; i++ {
			fb.e.do("bob", "GET", fb.url("/notes/"+id+"/content"), nil)
		}
		return time.Since(start) / n
	}
	miss := folders.OpaqueID()
	measure(miss) // warm
	h, m := measure(fb.hidden), measure(miss)
	t.Logf("hidden %s, missing %s", h, m)
	if !raceEnabled && (h > 4*m+2*time.Millisecond || m > 4*h+2*time.Millisecond) {
		t.Fatalf("timing gap: hidden %s vs missing %s", h, m)
	}
}

// §8.9: a book Admin who is not on the allow-list cannot see, change or
// delete the rule: it answers like a missing one.
func TestFolderACL_AdminCannotDeleteHiddenRule(t *testing.T) {
	fb := newFolderBook(t)
	e := fb.e
	del := e.do("boss", "DELETE", fb.url("/folders/"+fb.rule), nil)
	miss := e.do("boss", "DELETE", fb.url("/folders/"+fmt.Sprint(e.id("gina"))), nil)
	if del.status != 404 || del.raw != miss.raw {
		t.Fatalf("admin deletes a hidden rule: %d %s (missing: %d %s)", del.status, del.raw, miss.status, miss.raw)
	}
	up := e.do("boss", "PUT", fb.url("/folders"), map[string]any{"id": fb.rule, "prefix": "RH/",
		"acl": []any{map[string]any{"subject_kind": "user", "subject_id": e.id("boss").String(), "level": "write"}}})
	if up.status != 404 {
		t.Fatalf("admin rewrites a hidden rule: %d %s", up.status, up.raw)
	}
	// Creating a second rule over the hidden folder is a write there.
	sub := e.do("boss", "PUT", fb.url("/folders"), map[string]any{"prefix": "RH/Sub/",
		"acl": []any{map[string]any{"subject_kind": "user", "subject_id": e.id("boss").String(), "level": "write"}}})
	if sub.status != 403 {
		t.Fatalf("admin nests a rule under a hidden one: %d %s", sub.status, sub.raw)
	}
	// Anti lock-out: a rule nobody active can write is refused.
	lock := e.do("alice", "PUT", fb.url("/folders"), map[string]any{"prefix": "Fin/",
		"acl": []any{map[string]any{"subject_kind": "user", "subject_id": e.id("bob").String(), "level": "read"}}})
	if lock.status != 409 || lock.str("error") != "rule_lockout" {
		t.Fatalf("lock-out: %d %s", lock.status, lock.raw)
	}
	// carol (on the list, without folder.manage) cannot either; alice can.
	if r := e.do("carol", "DELETE", fb.url("/folders/"+fb.rule), nil); r.status != 403 {
		t.Fatalf("carol without folder.manage: %d %s", r.status, r.raw)
	}
	if r := e.do("alice", "DELETE", fb.url("/folders/"+fb.rule), nil); r.status != 204 {
		t.Fatalf("owner deletes: %d %s", r.status, r.raw)
	}
	acts := e.auditActions(fb.vault)
	for _, a := range []string{folders.ActionRuleCreate, folders.ActionRuleDelete} {
		if !contains(acts, a) {
			t.Fatalf("audit lacks %s: %v", a, acts)
		}
	}
	eventually(t, 5*time.Second, "the note is visible again", func() bool {
		return e.do("bob", "GET", fb.url("/notes/"+fb.hidden), nil).status == 200
	})
}

// §8.8: a parent folder renamed by someone who cannot see a restricted
// sub-folder moves only visible notes; the hidden sub-tree and its rule
// stay.
func TestFolderACL_ParentRenameLeavesHiddenSubtree(t *testing.T) {
	fb := newFolderBook(t)
	e := fb.e
	r := e.do("carol", "POST", fb.url("/notes"), map[string]any{"title": "Ata", "body": "a\n"})
	ata := r.str("id")
	e.do("carol", "PATCH", fb.url("/notes/"+ata), map[string]any{"path": "Docs/Ata.md"})
	r = e.do("carol", "POST", fb.url("/notes"), map[string]any{"title": "Folha", "body": "f\n"})
	e.do("carol", "PATCH", fb.url("/notes/"+r.str("id")), map[string]any{"path": "Docs/Pessoal/Folha.md"})
	if c := e.do("alice", "PUT", fb.url("/folders"), map[string]any{"prefix": "Docs/Pessoal/",
		"acl": []any{map[string]any{"subject_kind": "user", "subject_id": e.id("carol").String(), "level": "write"}}}); c.status != 201 {
		t.Fatalf("rule: %d %s", c.status, c.raw)
	}
	folha := fb.idOf("carol", "Docs/Pessoal/Folha.md")
	// bob "renames" Docs/ → Arquivo/: the client moves what bob sees.
	list := e.do("bob", "GET", fb.url("/notes?limit=200"), nil)
	if strings.Contains(list.raw, "Pessoal") {
		t.Fatalf("bob sees the sub-folder: %s", list.raw)
	}
	for _, x := range list.body["notes"].([]any) {
		m := x.(map[string]any)
		if p := m["path"].(string); strings.HasPrefix(p, "Docs/") {
			if mv := e.do("bob", "PATCH", fb.url("/notes/"+m["id"].(string)), map[string]any{"path": "Arquivo/" + strings.TrimPrefix(p, "Docs/")}); mv.status != 200 {
				t.Fatalf("move %s: %d %s", p, mv.status, mv.raw)
			}
		}
	}
	if fb.idOf("carol", "Arquivo/Ata.md") == "" || fb.idOf("carol", "Docs/Pessoal/Folha.md") != folha {
		t.Fatal("hidden sub-tree moved")
	}
	if f := e.do("carol", "GET", fb.url("/folders"), nil); !strings.Contains(f.raw, "Docs/Pessoal/") {
		t.Fatalf("rule prefix changed: %s", f.raw)
	}
}

// §6.7/§8.8: a rule change closes sockets of users who lose the note
// within 5 s; a narrowed allow-list closes 4410 (access lost).
func TestRevocation_FolderRuleClosesWS(t *testing.T) {
	e := newEnt(t)
	vault := e.book("alice", map[string]any{})
	e.addMember(vault, "bob", e.roleID("alice", vault, "Editor"))
	e.addMember(vault, "carol", e.roleID("alice", vault, "Editor"))
	r := e.do("alice", "POST", "/api/vaults/"+vault+"/notes", map[string]any{"title": "Folha", "body": "x\n"})
	e.do("alice", "PATCH", "/api/vaults/"+vault+"/notes/"+r.str("id"), map[string]any{"path": "Fin/Folha.md"})
	conn := e.wsOpen("bob", vault, r.str("id"), "read")
	defer conn.Close()
	rule := e.do("alice", "PUT", "/api/vaults/"+vault+"/folders", map[string]any{"prefix": "Fin/", "acl": []any{
		map[string]any{"subject_kind": "user", "subject_id": e.id("bob").String(), "level": "read"},
		map[string]any{"subject_kind": "user", "subject_id": e.id("carol").String(), "level": "write"},
	}})
	if rule.status != 201 {
		t.Fatalf("rule: %d %s", rule.status, rule.raw)
	}
	// The re-key ends the old id's sockets (4404 "rekeyed").
	if code, took := wsClose(conn, 5*time.Second); code != 4404 && code != 4410 {
		t.Fatalf("socket after rule create: %d after %s", code, took)
	}
	var nid string
	eventually(t, 5*time.Second, "bob sees the re-keyed note", func() bool {
		l := e.do("bob", "GET", "/api/vaults/"+vault+"/notes", nil)
		for _, x := range l.body["notes"].([]any) {
			if m := x.(map[string]any); m["path"] == "Fin/Folha.md" {
				nid = m["id"].(string)
			}
		}
		return nid != ""
	})
	conn2 := e.wsOpen("bob", vault, nid, "read")
	defer conn2.Close()
	if r := e.do("bob", "POST", "/api/vaults/"+vault+"/notes/"+nid+"/ws-ticket", map[string]string{"mode": "edit"}); r.status != 403 || r.str("error") != "folder_denied" {
		t.Fatalf("edit ticket at read level: %d %s", r.status, r.raw)
	}
	start := time.Now()
	up := e.do("alice", "PUT", "/api/vaults/"+vault+"/folders", map[string]any{"id": rule.str("id"), "prefix": "Fin/", "acl": []any{
		map[string]any{"subject_kind": "user", "subject_id": e.id("carol").String(), "level": "write"},
	}})
	if up.status != 200 {
		t.Fatalf("narrow: %d %s", up.status, up.raw)
	}
	if code, took := wsClose(conn2, 5*time.Second); code != 4410 {
		t.Fatalf("socket after losing the folder: %d after %s (want 4410 within 5s)", code, took)
	}
	t.Logf("closed 4410 after %s", time.Since(start))
}

// §6.5/T7: an agent sees exactly its owner's view.
func TestAgent_FolderACLApplies(t *testing.T) {
	fb := newFolderBook(t)
	e := fb.e
	e.exec(`UPDATE vaults SET ai_policy = 'allowed' WHERE id = $1`, fb.vault)
	bobAgent := e.agentToken("bob", []string{"write"})
	carolAgent := e.agentToken("carol", []string{"write"})
	eventually(t, 5*time.Second, "carol's agent reads the note", func() bool {
		return e.agentCall(carolAgent, "GET", fb.url("/notes/"+fb.hidden+"/content"), nil).status == 200
	})
	hid := e.agentCall(bobAgent, "GET", fb.url("/notes/"+fb.hidden+"/content"), nil)
	miss := e.agentCall(bobAgent, "GET", fb.url("/notes/"+folders.OpaqueID()+"/content"), nil)
	if hid.status != 404 || hid.raw != miss.raw {
		t.Fatalf("bob's agent: %d %s vs %d %s", hid.status, hid.raw, miss.status, miss.raw)
	}
	s := e.agentCall(bobAgent, "POST", fb.url("/ops"), map[string]any{"ops": []any{
		map[string]any{"op": "search", "args": map[string]any{"query": "zebra"}}}})
	noLeak(t, "agent search", s, fb)
	l := e.agentCall(bobAgent, "GET", fb.url("/notes"), nil)
	noLeak(t, "agent list", l, fb)
	w := e.agentCall(bobAgent, "POST", fb.url("/ops"), map[string]any{"ops": []any{
		map[string]any{"op": "task.add", "note": fb.hidden, "args": map[string]any{"text": "x"}}}})
	if w.status == 200 {
		t.Fatalf("bob's agent wrote the hidden note: %s", w.raw)
	}
}

// §8.9: the admin API lists a book's rules with subjects and counts,
// never a note path below the prefix; personal books are metadata only.
func TestAdmin_FolderRulesNoPaths(t *testing.T) {
	fb := newFolderBook(t)
	e := fb.e
	svc, err := buildCLIAdmin(e.ctx, config{publicBaseURL: "https://e1.test"}, zerolog.Nop(), e.pool, e.fsMgr)
	if err != nil {
		t.Fatal(err)
	}
	secret, _, err := svc.CreateToken(e.ctx, admin.Actor{}, "e5", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	app := (&admin.HTTP{Service: svc, StartedAt: time.Now(), Folders: pg.NewFolderStore(e.pool)}).App()
	r := e.call(app, "Bearer "+secret, "GET", "/admin/v1/vaults/"+fb.vault+"/folders", nil)
	if r.status != 200 || !strings.Contains(r.raw, `"prefix":"RH/"`) || !strings.Contains(r.raw, `"notes":1`) ||
		!strings.Contains(r.raw, e.id("carol").String()) {
		t.Fatalf("admin folders: %d %s", r.status, r.raw)
	}
	for _, s := range []string{"Secret", fb.hidden, "zebra"} {
		if strings.Contains(r.raw, s) {
			t.Fatalf("admin folders leak %q: %s", s, r.raw)
		}
	}
	personal := e.book("alice", map[string]any{"kind": "personal", "name": "Diário"})
	if r := e.call(app, "Bearer "+secret, "GET", "/admin/v1/vaults/"+personal+"/folders", nil); r.status != 404 {
		t.Fatalf("personal book rules: %d %s", r.status, r.raw)
	}
}

// §8.8 amendment: a move that takes a note out of a rule needs
// folder.manage and write level on that rule, on every path that moves
// notes (REST, /ops note.move, the folder rename route). Moving into a
// rule, or within one, needs only write level.
func TestFolderACL_MoveOutNeedsManage(t *testing.T) {
	fb := newFolderBook(t)
	e := fb.e
	ops := func(user string, calls ...any) entResp {
		return e.do(user, "POST", fb.url("/ops"), map[string]any{"ops": calls})
	}
	// carol writes RH/ but has no folder.manage (Editor).
	if r := e.do("carol", "PATCH", fb.url("/notes/"+fb.hidden), map[string]any{"path": "Fora.md"}); r.status != 403 || r.str("error") != "folder_declassify" {
		t.Fatalf("REST move out: %d %s", r.status, r.raw)
	}
	r := ops("carol", map[string]any{"op": "note.move", "args": map[string]any{"path": "RH/Secret.md", "to": "Fora.md"}})
	if r.status != 403 || !strings.Contains(r.raw, "folder_declassify") {
		t.Fatalf("ops move out: %d %s", r.status, r.raw)
	}
	r = ops("carol", map[string]any{"op": "note.move", "args": map[string]any{"path": "RH/Secret.md", "to": "Fora/"}})
	if r.status != 403 || !strings.Contains(r.raw, "folder_declassify") {
		t.Fatalf("ops move out into a folder: %d %s", r.status, r.raw)
	}
	if r := e.do("carol", "POST", fb.url("/folders/rename"), map[string]any{"from": "RH/", "to": "Fora/"}); r.status != 403 || r.str("error") != "folder_declassify" {
		t.Fatalf("folder rename without folder.manage: %d %s", r.status, r.raw)
	}
	if fb.idOf("carol", "RH/Secret.md") != fb.hidden {
		t.Fatal("a refused move moved the note")
	}
	// Within a rule and into a rule: allowed.
	if r := e.do("carol", "PATCH", fb.url("/notes/"+fb.hidden), map[string]any{"path": "RH/Sub/Secret.md"}); r.status != 200 || r.str("id") != fb.hidden {
		t.Fatalf("move within: %d %s", r.status, r.raw)
	}
	in := e.do("carol", "PATCH", fb.url("/notes/"+fb.pub), map[string]any{"path": "RH/Pub.md"})
	if in.status != 200 || !folders.IsOpaqueID(in.str("id")) {
		t.Fatalf("move in: %d %s", in.status, in.raw)
	}
	// ...and back out is a declassification again.
	if r := e.do("carol", "PATCH", fb.url("/notes/"+in.str("id")), map[string]any{"path": "Pub.md"}); r.status != 403 || r.str("error") != "folder_declassify" {
		t.Fatalf("move back out: %d %s", r.status, r.raw)
	}
	// The owner (folder.manage, on every allow-list) may.
	if r := e.do("alice", "PATCH", fb.url("/notes/"+in.str("id")), map[string]any{"path": "Pub.md"}); r.status != 200 {
		t.Fatalf("owner moves out: %d %s", r.status, r.raw)
	}
	r = ops("alice", map[string]any{"op": "note.move", "args": map[string]any{"path": "RH/Sub/Secret.md", "to": "Fora.md"}})
	if r.status != 200 {
		t.Fatalf("owner ops move out: %d %s", r.status, r.raw)
	}
	if fb.idOf("bob", "Fora.md") != fb.hidden {
		t.Fatal("declassified note keeps its opaque id and becomes visible")
	}
}

// §8.8: an atomic folder rename moves the rule with the notes; the note
// keeps its id (it never left the rule) and stays hidden.
func TestFolderACL_FolderRenameKeepsRule(t *testing.T) {
	fb := newFolderBook(t)
	e := fb.e
	rename := func(user, from, to string) entResp {
		return e.do(user, "POST", fb.url("/folders/rename"), map[string]any{"from": from, "to": to})
	}
	// Attachments do not move yet: a rule never leaves them behind.
	if r := rename("alice", "RH/", "Pessoas/"); r.status != 409 || r.str("error") != "folder_has_files" {
		t.Fatalf("rename with attachments: %d %s", r.status, r.raw)
	}
	if r := e.raw("alice", "DELETE", fb.url("/files/RH/doc.png"), nil); r.status/100 != 2 {
		t.Fatalf("delete file: %d %s", r.status, r.raw)
	}
	// bob cannot see the folder: refused like any write there.
	if r := rename("bob", "RH/", "Pessoas/"); r.status != 403 || r.str("error") != "folder_denied" {
		t.Fatalf("bob renames: %d %s", r.status, r.raw)
	}
	r := rename("alice", "RH/", "Pessoas/")
	if r.status != 200 || r.raw != `{"notes":1,"rules":1,"rekeyed":0}` {
		t.Fatalf("rename: %d %s", r.status, r.raw)
	}
	if fb.idOf("carol", "Pessoas/Secret.md") != fb.hidden {
		t.Fatal("renamed note changed id")
	}
	f := e.do("carol", "GET", fb.url("/folders"), nil)
	if !strings.Contains(f.raw, `"Pessoas/"`) || strings.Contains(f.raw, `"RH/"`) {
		t.Fatalf("rule prefix after rename: %s", f.raw)
	}
	for _, u := range []string{"bob", "boss"} {
		l := e.do(u, "GET", fb.url("/notes?limit=200"), nil)
		if strings.Contains(l.raw, "Pessoas") || strings.Contains(l.raw, "Secret") {
			t.Fatalf("%s sees the renamed folder: %s", u, l.raw)
		}
		if g := e.do(u, "GET", fb.url("/notes/"+fb.hidden), nil); g.status != 404 {
			t.Fatalf("%s reads the renamed note: %d", u, g.status)
		}
	}
	if !contains(e.auditActions(fb.vault), "folder.rename") {
		t.Fatal("no folder.rename audit")
	}
	// A plain folder (no rule) renames for any writer; a note entering a
	// rule on the way is re-keyed.
	p := e.do("bob", "POST", fb.url("/notes"), map[string]any{"title": "Plano", "body": "p\n"})
	e.do("bob", "PATCH", fb.url("/notes/"+p.str("id")), map[string]any{"path": "Docs/Plano.md"})
	if r := rename("bob", "Docs/", "Arquivo/"); r.status != 200 || fb.idOf("bob", "Arquivo/Plano.md") != p.str("id") {
		t.Fatalf("plain rename: %d %s", r.status, r.raw)
	}
	if r := rename("carol", "Arquivo/", "Pessoas/Arquivo/"); r.status != 200 || !strings.Contains(r.raw, `"rekeyed":1`) {
		t.Fatalf("rename into a rule: %d %s", r.status, r.raw)
	}
	if !folders.IsOpaqueID(fb.idOf("carol", "Pessoas/Arquivo/Plano.md")) {
		t.Fatal("note entering a rule kept its title id")
	}
}

// §8.6/§8.7: an import whose file names the opaque id of a note the
// caller cannot see gets a fresh opaque id, never a 500 or an overwrite.
func TestFolderACL_ImportOpaqueIDCollision(t *testing.T) {
	fb := newFolderBook(t)
	e := fb.e
	content := "---\nid: " + fb.hidden + "\ntitle: Colide\n---\n\ncorpo\n"
	r := e.do("bob", "POST", fb.url("/import"), map[string]any{"notes": []any{
		map[string]any{"key": "k1", "path": "Colide.md", "content": content}}})
	if r.status != 200 || !strings.Contains(r.raw, `"created"`) || strings.Contains(r.raw, fb.hidden) {
		t.Fatalf("import with a hidden id: %d %s", r.status, r.raw)
	}
	id := fb.idOf("bob", "Colide.md")
	if id == fb.hidden || !folders.IsOpaqueID(id) {
		t.Fatalf("imported id %q", id)
	}
	if fb.idOf("carol", "RH/Secret.md") != fb.hidden {
		t.Fatal("the hidden note moved")
	}
	if c := e.do("carol", "GET", fb.url("/notes/"+fb.hidden+"/content"), nil); !strings.Contains(c.raw, "zebra") {
		t.Fatalf("hidden note overwritten: %s", c.raw)
	}
}

// hiddenSub gives carol a restricted Docs/Pessoal/ (bob cannot see it)
// holding Folha.md.
func (fb *folderBook) hiddenSub(t *testing.T) {
	t.Helper()
	e := fb.e
	r := e.do("carol", "POST", fb.url("/notes"), map[string]any{"title": "Folha", "body": "f\n"})
	e.do("carol", "PATCH", fb.url("/notes/"+r.str("id")), map[string]any{"path": "Docs/Pessoal/Folha.md"})
	if c := e.do("alice", "PUT", fb.url("/folders"), map[string]any{"prefix": "Docs/Pessoal/",
		"acl": []any{map[string]any{"subject_kind": "user", "subject_id": e.id("carol").String(), "level": "write"}}}); c.status != 201 {
		t.Fatalf("rule: %d %s", c.status, c.raw)
	}
}

// §8.6/§8.9: a rename never plants a note in a folder the caller cannot
// write (every destination needs write level).
func TestFolderACL_RenameIntoHiddenDenied(t *testing.T) {
	fb := newFolderBook(t)
	e := fb.e
	fb.hiddenSub(t)
	q := e.do("bob", "POST", fb.url("/notes"), map[string]any{"title": "Plant", "body": "planted by bob\n"})
	e.do("bob", "PATCH", fb.url("/notes/"+q.str("id")), map[string]any{"path": "Tmp2/Pessoal/Plant.md"})
	r := e.do("bob", "POST", fb.url("/folders/rename"), map[string]any{"from": "Tmp2/", "to": "Docs/"})
	if r.status != 403 || r.str("error") != "folder_denied" {
		t.Fatalf("rename into a hidden folder: %d %s", r.status, r.raw)
	}
	if l := e.do("carol", "GET", fb.url("/notes?limit=200"), nil); strings.Contains(l.raw, "Plant") && strings.Contains(l.raw, "Docs/Pessoal/Plant.md") {
		t.Fatalf("bob planted a note: %s", l.raw)
	}
	if fb.idOf("bob", "Tmp2/Pessoal/Plant.md") != q.str("id") {
		t.Fatal("refused rename moved the note")
	}
	// The same refusal on every other move path.
	if p := e.do("bob", "PATCH", fb.url("/notes/"+q.str("id")), map[string]any{"path": "Docs/Pessoal/Plant.md"}); p.status != 403 || p.str("error") != "folder_denied" {
		t.Fatalf("REST move into hidden: %d %s", p.status, p.raw)
	}
	o := e.do("bob", "POST", fb.url("/ops"), map[string]any{"ops": []any{map[string]any{"op": "note.move",
		"args": map[string]any{"path": "Tmp2/Pessoal/Plant.md", "to": "Docs/Pessoal/"}}}})
	if o.status != 403 || !strings.Contains(o.raw, "folder_denied") {
		t.Fatalf("ops move into hidden: %d %s", o.status, o.raw)
	}
	im := e.do("bob", "POST", fb.url("/import"), map[string]any{"notes": []any{
		map[string]any{"key": "k", "path": "Docs/Pessoal/Imp.md", "content": "x\n"}}})
	if !strings.Contains(im.raw, "folder_denied") {
		t.Fatalf("import into hidden: %d %s", im.status, im.raw)
	}
}

// §8.6: a rename answers the same whether or not a hidden note sits at a
// destination path (no collision oracle).
func TestFolderACL_RenameNoCollisionOracle(t *testing.T) {
	fb := newFolderBook(t)
	e := fb.e
	fb.hiddenSub(t)
	mk := func(path string) {
		p := e.do("bob", "POST", fb.url("/notes"), map[string]any{"title": "P" + path[:4], "body": "x\n"})
		e.do("bob", "PATCH", fb.url("/notes/"+p.str("id")), map[string]any{"path": path})
	}
	mk("Tmp1/Pessoal/Folha.md") // the hidden name
	mk("Tmp2/Pessoal/Livre.md") // a free name
	r1 := e.do("bob", "POST", fb.url("/folders/rename"), map[string]any{"from": "Tmp1/", "to": "Docs/"})
	r2 := e.do("bob", "POST", fb.url("/folders/rename"), map[string]any{"from": "Tmp2/", "to": "Docs/"})
	if r1.status != r2.status || r1.raw != r2.raw {
		t.Fatalf("oracle: hidden name %d %s vs free name %d %s", r1.status, r1.raw, r2.status, r2.raw)
	}
	// carol (who writes Docs/Pessoal/) gets the real collision; a rename
	// she makes never counts re-keys into rules she cannot see.
	m := e.do("carol", "POST", fb.url("/notes"), map[string]any{"title": "Mv", "body": "x\n"})
	e.do("carol", "PATCH", fb.url("/notes/"+m.str("id")), map[string]any{"path": "Tmp3/Mv.md"})
	if r := e.do("carol", "POST", fb.url("/folders/rename"), map[string]any{"from": "Tmp3/", "to": "Docs/"}); r.status != 200 || !strings.Contains(r.raw, `"rekeyed":0`) {
		t.Fatalf("plain rename: %d %s", r.status, r.raw)
	}
}

// §8.5: book audit rows that name a hidden note only by id are omitted
// for readers who cannot see it.
func TestFolderACL_AuditHidesIdOnlyRows(t *testing.T) {
	fb := newFolderBook(t)
	e := fb.e
	r := e.do("carol", "POST", fb.url("/ops"), map[string]any{"ops": []any{map[string]any{"op": "task.add", "note": fb.hidden, "args": map[string]any{"text": "more"}}}})
	if r.status != 200 {
		t.Fatalf("ops: %d %s", r.status, r.raw)
	}
	a := e.do("boss", "GET", fb.url("/audit?limit=200"), nil)
	if a.status != 200 || strings.Contains(a.raw, fb.hidden) || strings.Contains(a.raw, "RH/") {
		t.Fatalf("audit names the hidden note: %s", a.raw)
	}
	if !strings.Contains(a.raw, "note.create") {
		t.Fatalf("visible rows lost: %s", a.raw)
	}
	if o := e.do("alice", "GET", fb.url("/audit?limit=200"), nil); !strings.Contains(o.raw, fb.hidden) {
		t.Fatalf("owner lost the row: %s", o.raw)
	}
}

// §8.7: a move into a restricted folder closes the old id's sockets 4410
// for users who lose the note and 4404 "rekeyed" for those who keep it.
func TestRevocation_MoveInCloseCodes(t *testing.T) {
	fb := newFolderBook(t)
	e := fb.e
	bobConn := e.wsOpen("bob", fb.vault, fb.pub, "read")
	defer bobConn.Close()
	carolConn := e.wsOpen("carol", fb.vault, fb.pub, "read")
	defer carolConn.Close()
	if r := e.do("carol", "PATCH", fb.url("/notes/"+fb.pub), map[string]any{"path": "RH/Pub.md"}); r.status != 200 {
		t.Fatalf("move in: %d %s", r.status, r.raw)
	}
	if code, _ := wsClose(bobConn, 5*time.Second); code != 4410 {
		t.Fatalf("bob (lost it): %d", code)
	}
	if code, _ := wsClose(carolConn, 5*time.Second); code != 4404 {
		t.Fatalf("carol (keeps it): %d", code)
	}
}
