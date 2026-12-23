//go:build integration

package integration

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// exec runs a statement on a server's database.
func (s *server) exec(t *testing.T, q string, args ...any) {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), s.db)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	if _, err := conn.Exec(context.Background(), q, args...); err != nil {
		t.Fatal(err)
	}
}

// scan reads one value on a connection of its own, closed at once.
func (s *server) scan(dst any, q string, args ...any) error {
	conn, err := pgx.Connect(context.Background(), s.db)
	if err != nil {
		return err
	}
	defer conn.Close(context.Background())
	return conn.QueryRow(context.Background(), q, args...).Scan(dst)
}

// TestRestrictedFolderIsTakenBack: a folder restricted at home leaves every
// connected server that is not on its list: a replica, a mirror and a public
// mirror. With the link up, by a new rule, a widened and a moved one; with
// the link down; and from a mirror that is already past the change. Notes
// that get a new id, that keep an opaque one and canvases alike. A replica
// and a mirror on the list keep the notes, under their new ids.
func TestRestrictedFolderIsTakenBack(t *testing.T) { takenBack(t, "") }

// TestRestrictedFolderIsTakenBack_HomeUpdatedAlone: every server ran an
// earlier build when a folder was restricted, and only home is updated.
// LUMI_IT_OLD_BINARY is that build: from before the fix (d411631) it leaves the
// notes on the peers and the update takes them back, and a later one has taken
// them back itself, which the update must not undo.
func TestRestrictedFolderIsTakenBack_HomeUpdatedAlone(t *testing.T) {
	old := os.Getenv("LUMI_IT_OLD_BINARY")
	if old == "" {
		t.Skip("LUMI_IT_OLD_BINARY not set")
	}
	takenBack(t, old)
}

func takenBack(t *testing.T, old string) {
	firstBinary = old
	defer func() { firstBinary = "" }()
	adminURL := postgresAdminURL(t)
	a := startServer(t, "a", createDatabase(t, adminURL, "lumi_it_take_a"))
	replica := startServer(t, "r", createDatabase(t, adminURL, "lumi_it_take_r"))
	mirror := startServer(t, "m", createDatabase(t, adminURL, "lumi_it_take_m"))
	pub := startServer(t, "p", createDatabase(t, adminURL, "lumi_it_take_p"), "LUMI_PUBLISH_ENABLED=true", "LUMI_PUBLISH_TRUSTED_PROXIES=127.0.0.0/8")
	listed := startServer(t, "l", createDatabase(t, adminURL, "lumi_it_take_l"))
	listedMirror := startServer(t, "n", createDatabase(t, adminURL, "lumi_it_take_n"))
	outside, inside := []*server{replica, mirror, pub}, []*server{listed, listedMirror}
	const wait = 40 * time.Second

	home := a.login(t, a.admin, a.pass)
	var me string
	if err := a.scan(&me, `SELECT id::text FROM users WHERE username = $1`, a.admin); err != nil {
		t.Fatal(err)
	}
	var vault struct {
		ID string `json:"id"`
	}
	home.mustDo(http.MethodPost, "/api/vaults", map[string]string{"name": "Shared Book"}, http.StatusCreated, &vault)
	V := vault.ID

	// The listed servers: trusted, their admins members who may read.
	var viewer string
	if err := a.scan(&viewer, `SELECT id::text FROM vault_roles WHERE vault_id = $1 AND name = 'Viewer'`, V); err != nil {
		t.Fatal(err)
	}
	acl := []any{map[string]any{"subject_kind": "user", "subject_id": me, "level": "write"}}
	for _, s := range inside {
		var key []byte
		if err := s.scan(&key, `SELECT public_key FROM server_keys`); err != nil {
			t.Fatal(err)
		}
		a.exec(t, `INSERT INTO trusted_servers (id, url, public_key, trust_level) VALUES (gen_random_uuid(), $1, $2, 'link_groups')`, s.base, key)
		reader := s.admin + "@" + s.base
		home.mustDo(http.MethodPost, "/api/vaults/"+V+"/federated-members", map[string]string{"member_key": reader, "role_id": viewer}, http.StatusCreated, nil)
		acl = append(acl, map[string]any{"subject_kind": "remote_user", "subject_ref": reader, "level": "read"})
	}
	put := func(id, prefix string) string {
		body, want := map[string]any{"prefix": prefix, "acl": acl}, http.StatusCreated
		if id != "" {
			body["id"], want = id, http.StatusOK
		}
		var r struct {
			ID string `json:"id"`
		}
		home.mustDo(http.MethodPut, "/api/vaults/"+V+"/folders", body, want, &r)
		return r.ID
	}

	type page struct {
		id, path, text string
		rekeyed        bool // its id changes under a rule
	}
	add := func(folder, title, kind string) page {
		p := page{path: folder + "/" + title + ".md", text: "words of " + title, rekeyed: kind == "plain"}
		req := map[string]any{"title": title, "body": p.text + "\n"}
		if kind == "canvas" {
			p.path = folder + "/" + title + ".canvas"
			req = map[string]any{"title": title, "kind": "canvas",
				"body": `{"nodes":[{"id":"n","type":"text","text":"` + p.text + `","x":0,"y":0,"width":10,"height":10}],"edges":[]}`}
		}
		var n struct {
			ID string `json:"id"`
		}
		home.mustDo(http.MethodPost, "/api/vaults/"+V+"/notes", req, http.StatusCreated, &n)
		home.mustDo(http.MethodPatch, "/api/vaults/"+V+"/notes/"+n.ID, map[string]any{"path": p.path}, http.StatusOK, nil)
		if kind == "opaque" { // an earlier rule, gone since, gave it its id
			home.mustDo(http.MethodDelete, "/api/vaults/"+V+"/folders/"+put("", folder), nil, http.StatusNoContent, nil)
		}
		if err := a.scan(&p.id, `SELECT id FROM notes WHERE vault_id = $1 AND path = $2`, V, p.path); err != nil || (p.id != n.ID) != (kind == "opaque") {
			t.Fatalf("%s: id %q was %q, %v", p.path, p.id, n.ID, err)
		}
		return p
	}
	folder := func(name string) []page {
		var out []page
		for _, kind := range []string{"canvas", "opaque", "plain"} {
			out = append(out, add(name, kind+" "+strings.ReplaceAll(name, "/", " "), kind))
		}
		return out
	}
	before, up, wide, moved, down, past := folder("before"), folder("up"), folder("wide"), folder("moved"), folder("down"), folder("past")
	open := []page{add("open", "Open", "plain")}

	join := func(s *server, invite map[string]any, mode string) {
		invite["server_url_hint"] = s.base
		var inv struct {
			Token string `json:"token"`
		}
		home.mustDo(http.MethodPost, "/api/vaults/"+V+"/federation-invites", invite, http.StatusCreated, &inv)
		s.login(t, s.admin, s.pass).mustDo(http.MethodPost, "/api/federation/join",
			map[string]string{"home_url": a.base, "token": inv.Token, "mode": mode}, http.StatusCreated, nil)
	}
	join(replica, map[string]any{}, "replica")
	join(listed, map[string]any{}, "replica")
	join(mirror, map[string]any{"mode": "mirror"}, "mirror")
	join(listedMirror, map[string]any{"mode": "mirror"}, "mirror")
	join(pub, map[string]any{"mode": "mirror", "publish": map[string]any{"allowed": true, "scope": "all"}}, "mirror")
	pub.cli(t, "publish", "enable", V, "--slug", "blog")

	// Many anonymous readers: polling must not meet the per-address limit.
	reads := 0
	get := func(path string) (int, string, http.Header) {
		reads++
		req, err := http.NewRequest(http.MethodGet, pub.base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Forwarded-For", fmt.Sprintf("203.0.113.%d", reads%250+1))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body), resp.Header
	}
	onDisk := func(s *server, text string) string {
		found := ""
		_ = filepath.WalkDir(s.root, func(path string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				if raw, err := os.ReadFile(path); err == nil && strings.Contains(string(raw), text) {
					found = path
				}
			}
			return nil
		})
		return found
	}
	rows := func(s *server, p page) (n int) {
		if err := s.scan(&n, `SELECT (SELECT count(*) FROM notes WHERE vault_id = $1 AND id = $2)
		  + (SELECT count(*) FROM note_yjs_snapshots WHERE vault_id = $1 AND note_id = $2)
		  + (SELECT count(*) FROM note_yjs_updates WHERE vault_id = $1 AND note_id = $2)`, V, p.id); err != nil {
			t.Fatal(err)
		}
		return n
	}
	there := func(when string, on []*server, sets ...[]page) {
		t.Helper()
		for _, s := range on {
			for _, set := range sets {
				for _, p := range set {
					eventually(t, wait, when+": "+p.path+" on "+s.name, func() string {
						if rows(s, p) == 0 || onDisk(s, p.text) == "" {
							return "missing"
						}
						if s == pub {
							if st, body, _ := get("/api/public/books/blog/notes/" + p.id); st != http.StatusOK || !strings.Contains(body, p.text) {
								return fmt.Sprintf("page: %d", st)
							}
						}
						return ""
					})
				}
			}
		}
	}
	// gone: the row, the CRDT state and the file; on the public mirror also
	// the page and the list. The listed servers have them all.
	gone := func(when string, set []page) {
		t.Helper()
		for _, p := range set {
			for _, s := range outside {
				eventually(t, wait, when+": "+p.path+" gone from "+s.name, func() string {
					if n := rows(s, p); n != 0 {
						return fmt.Sprintf("%d rows", n)
					}
					if f := onDisk(s, p.text); f != "" {
						return "on disk: " + f
					}
					return ""
				})
			}
			st, body, hdr := get("/api/public/books/blog/notes/" + p.id)
			if st != http.StatusNotFound || strings.Contains(body, p.text) || hdr.Get("Cache-Control") != "no-store" {
				t.Fatalf("%s: page of %s: %d %v", when, p.path, st, hdr)
			}
			if _, list, _ := get("/api/public/books/blog"); strings.Contains(list, p.id) || strings.Contains(list, p.path) {
				t.Fatalf("%s: %s still listed", when, p.path)
			}
			now := p
			if err := a.scan(&now.id, `SELECT id FROM notes WHERE vault_id = $1 AND path = $2`, V, p.path); err != nil || (now.id != p.id) != p.rekeyed {
				t.Fatalf("%s: %s at home: %q was %q, %v", when, p.path, now.id, p.id, err)
			}
			there(when, inside, []page{now})
			if p.rekeyed {
				for _, s := range inside {
					eventually(t, wait, when+": the old id of "+p.path+" gone from "+s.name, func() string {
						if n := rows(s, p); n != 0 {
							return fmt.Sprintf("%d rows", n)
						}
						return ""
					})
				}
			}
			// Nobody outside learns the new id.
			for _, s := range outside {
				var n int
				if err := s.scan(&n, `SELECT (SELECT count(*) FROM notes WHERE vault_id = $1 AND id = $2)
				  + (SELECT count(*) FROM note_tombstones WHERE vault_id = $1 AND note_id = $2)`, V, now.id); err != nil || p.rekeyed && n != 0 {
					t.Fatalf("%s: %s knows the new id of %s (%d, %v)", when, s.name, p.path, n, err)
				}
			}
		}
	}
	all := append(append([]*server{}, outside...), inside...)
	there("at first", all, open, up, wide, moved, down, past)

	if old != "" {
		there("before the rule", all, before)
		put("", "before")
		time.Sleep(10 * time.Second)
		if rows(replica, before[2]) == 0 {
			gone("the old build took them back", before)
		} else {
			there("before the update", outside, before[2:])
		}
		a.stop()
		a.bin = ""
		a.start(t)
		for _, s := range all { // on the first link after the update
			eventually(t, wait, "home updated: the old id gone from "+s.name, func() string {
				if n := rows(s, before[2]); n != 0 {
					return fmt.Sprintf("%d rows", n)
				}
				return ""
			})
		}
		// A mirror of the old build on the list deletes the old id after it
		// tried the new one at the same path: it has it from the next link.
		a.stop()
		a.start(t)
		gone("home updated", before)
	}
	put("", "up")
	gone("rule created", up)
	if old != "" {
		return
	}
	// The rule moves with its folder: nobody outside is told of the notes,
	// not for a moment (it would leave a tombstone).
	home.mustDo(http.MethodPost, "/api/vaults/"+V+"/folders/rename", map[string]string{"from": "up/", "to": "renamed/"}, http.StatusOK, nil)
	for i := range up {
		up[i].path = "renamed" + strings.TrimPrefix(up[i].path, "up")
	}
	time.Sleep(3 * time.Second)
	gone("folder renamed", up)
	for _, s := range outside {
		var n int
		if err := s.scan(&n, `SELECT count(*) FROM note_tombstones WHERE vault_id = $1 AND old_path LIKE 'renamed/%'`, V); err != nil || n != 0 {
			t.Fatalf("%s was sent %d notes of the renamed folder (%v)", s.name, n, err)
		}
	}
	widened := put("", "wide/deep")
	put(widened, "wide")
	gone("rule widened", wide)
	elsewhere := put("", "elsewhere")
	put(elsewhere, "moved")
	gone("rule moved", moved)
	there("the rest stays", outside, open, down, past)

	for _, s := range all {
		s.stop()
	}
	put("", "down")
	for _, s := range all {
		s.start(t)
	}
	gone("link down", down)

	// What a server from before this fix is left with: the copy, and on a
	// mirror a position after the change that restricted it.
	for _, s := range all {
		s.stop()
	}
	put("", "past")
	var head int64
	if err := a.scan(&head, `SELECT seq FROM vault_heads WHERE vault_id = $1`, V); err != nil {
		t.Fatal(err)
	}
	for _, s := range []*server{mirror, listedMirror, pub} {
		s.exec(t, `UPDATE vault_federations SET home_seq = $2 WHERE vault_id = $1 AND role = 'follower'`, V, head)
	}
	for _, s := range all {
		s.start(t)
	}
	gone("already past the change", past)
	there("at the end", all, open)
}
