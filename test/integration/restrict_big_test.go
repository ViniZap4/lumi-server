//go:build integration

package integration

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// bigBook is a home with a replica and a mirror of a book of many notes.
type bigBook struct {
	t       *testing.T
	a, r, m *server
	home    *client
	vault   string
}

func newBigBook(t *testing.T, prefix string) *bigBook {
	adminURL := postgresAdminURL(t)
	b := &bigBook{t: t}
	for _, s := range []struct {
		name string
		to   **server
	}{{"a", &b.a}, {"r", &b.r}, {"m", &b.m}} {
		*s.to = startServer(t, s.name, createDatabase(t, adminURL, "lumi_it_"+prefix+"_"+s.name))
	}
	b.home = b.a.login(t, b.a.admin, b.a.pass)
	var v struct {
		ID string `json:"id"`
	}
	b.home.mustDo(http.MethodPost, "/api/vaults", map[string]string{"name": "Big Book"}, http.StatusCreated, &v)
	b.vault = v.ID
	return b
}

func (b *bigBook) join() {
	for s, mode := range map[*server]string{b.r: "replica", b.m: "mirror"} {
		invite := map[string]any{"server_url_hint": s.base}
		if mode == "mirror" {
			invite["mode"] = mode
		} else {
			// A replica whose people may delete: the way back to home.
			var editor string
			if err := b.a.scan(&editor, `SELECT id::text FROM vault_roles WHERE vault_id = $1 AND name = 'Editor'`, b.vault); err != nil {
				b.t.Fatal(err)
			}
			defer func(member string) {
				b.home.mustDo(http.MethodPost, "/api/vaults/"+b.vault+"/federated-members", map[string]string{"member_key": member, "role_id": editor}, http.StatusCreated, nil)
			}(s.admin + "@" + s.base)
		}
		var inv struct {
			Token string `json:"token"`
		}
		b.home.mustDo(http.MethodPost, "/api/vaults/"+b.vault+"/federation-invites", invite, http.StatusCreated, &inv)
		s.login(b.t, s.admin, s.pass).mustDo(http.MethodPost, "/api/federation/join",
			map[string]string{"home_url": b.a.base, "token": inv.Token, "mode": mode}, http.StatusCreated, nil)
	}
}

// create makes notes "<title> <i>" under folder, eight at a time.
func (b *bigBook) create(folder, title string, n int) {
	var wg sync.WaitGroup
	next := make(chan int)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				name := fmt.Sprintf("%s %d", title, i)
				var made struct {
					ID string `json:"id"`
				}
				st, raw := b.home.do(http.MethodPost, "/api/vaults/"+b.vault+"/notes",
					map[string]any{"title": name, "body": "old words of " + name + "\n"}, &made)
				if st == http.StatusCreated && folder != "" {
					st, raw = b.home.do(http.MethodPatch, "/api/vaults/"+b.vault+"/notes/"+made.ID, map[string]any{"path": folder + "/" + name + ".md"}, nil)
				}
				if st >= 300 {
					b.t.Errorf("create %d: %d %s", i, st, raw)
				}
			}
		}()
	}
	for i := range n {
		next <- i
	}
	close(next)
	wg.Wait()
}

func (b *bigBook) restrict(prefix string) {
	var me string
	if err := b.a.scan(&me, `SELECT id::text FROM users WHERE username = $1`, b.a.admin); err != nil {
		b.t.Fatal(err)
	}
	b.home.mustDo(http.MethodPut, "/api/vaults/"+b.vault+"/folders", map[string]any{"prefix": prefix,
		"acl": []any{map[string]any{"subject_kind": "user", "subject_id": me, "level": "write"}}}, http.StatusCreated, nil)
}

func (b *bigBook) count(s *server, like string) (n int) {
	if err := s.scan(&n, `SELECT count(*) FROM notes WHERE vault_id = $1 AND path LIKE $2`, b.vault, like); err != nil {
		b.t.Fatal(err)
	}
	return n
}

// synced counts the notes that have content.
func (b *bigBook) synced(s *server, like string) (n int) {
	if err := s.scan(&n, `SELECT count(*) FROM notes n WHERE vault_id = $1 AND path LIKE $2 AND (
	    EXISTS (SELECT 1 FROM note_yjs_updates u WHERE u.vault_id = n.vault_id AND u.note_id = n.id)
	 OR EXISTS (SELECT 1 FROM note_yjs_snapshots y WHERE y.vault_id = n.vault_id AND y.note_id = n.id))`, b.vault, like); err != nil {
		b.t.Fatal(err)
	}
	return n
}

// stalled is how long a count may go without getting closer before it counts
// as stuck. How long the whole takes depends on the machine.
const stalled = 40 * time.Second

// joined waits for a peer's whole copy. It writes every row first, then every
// header, then the content: the book's head moves with each of them.
func (b *bigBook) joined(s *server, n int) {
	b.t.Helper()
	b.wait("joined", s, b.synced, "%", n, func() (head int) {
		if err := s.scan(&head, `SELECT COALESCE(max(seq), 0) FROM vault_heads WHERE vault_id = $1`, b.vault); err != nil {
			b.t.Fatal(err)
		}
		return head
	})
}

// want waits while the count gets closer to n, and fails when it stops.
func (b *bigBook) want(what string, s *server, got func(*server, string) int, like string, n int) {
	b.t.Helper()
	b.wait(what, s, got, like, n, func() int { return 0 })
}

// wait is want where a head that moves counts too.
func (b *bigBook) wait(what string, s *server, got func(*server, string) int, like string, n int, head func() int) {
	b.t.Helper()
	start := time.Now()
	left := func() int { d := got(s, like) - n; return max(d, -d) }
	best, at, moved := left(), head(), start
	for now := best; now != 0; now = left() {
		if h := head(); now < best || h > at {
			best, at, moved = min(best, now), h, time.Now()
		} else if time.Since(moved) > stalled {
			b.t.Fatalf("%s on %s: stuck %d short of %d after %s", what, s.name, now, n, time.Since(start).Round(time.Second))
		}
		time.Sleep(250 * time.Millisecond)
	}
	b.t.Logf("%s on %s: %s", what, s.name, time.Since(start).Round(100*time.Millisecond))
}

// opened is how many times the peers connected to home.
func (b *bigBook) opened() int {
	raw, _ := os.ReadFile(b.a.logPath)
	return strings.Count(string(raw), "federation: follower connected")
}

// dropped counts the links the servers dropped over a full queue.
func (b *bigBook) dropped() (n int) {
	for _, s := range []*server{b.a, b.r, b.m} {
		raw, _ := os.ReadFile(s.logPath)
		c := strings.Count(string(raw), "send buffer full")
		if c > 0 {
			b.t.Logf("%s dropped %d links", s.name, c)
		}
		n += c
	}
	return n
}

func bigNotes() int {
	if n, err := strconv.Atoi(os.Getenv("LUMI_IT_NOTES")); err == nil {
		return n
	}
	return 3000
}

// TestBigBook_OldNotesAreGivenBack: the peers hold thousands of notes of a
// folder that was restricted while home ran a build from before the fix. They
// name them all when the link reopens, and lose them in one opening.
func TestBigBook_OldNotesAreGivenBack(t *testing.T) {
	n := bigNotes()
	b := newBigBook(t, "big")
	b.create("RH", "Pay", n)
	b.create("", "Open", 50)
	peers := []*server{b.r, b.m}
	b.join()
	for _, s := range peers {
		b.joined(s, n+50)
	}
	before := b.dropped()
	b.a.stop()
	// The rule as the old build left it: re-keyed, and nobody told.
	for _, s := range peers {
		s.stop()
	}
	b.a.start(t)
	b.restrict("RH")
	opened := b.opened()
	if old := os.Getenv("LUMI_IT_OLD_BINARY"); old != "" {
		b.r.bin, b.m.bin = old, old
	}
	for _, s := range peers {
		s.start(t)
	}
	stop, edits := make(chan struct{}), make(chan int)
	go func() { // people go on writing at home
		k := 0
		for {
			select {
			case <-stop:
				edits <- k
				return
			case <-time.After(20 * time.Millisecond):
				b.home.editREST(b.vault, fmt.Sprintf("open-%d", k%50), func(s string) string { return s + fmt.Sprintf("edit %d\n", k) })
				k++
			}
		}
	}()
	for _, s := range peers {
		b.want("old notes gone", s, b.count, "RH/%", 0)
	}
	close(stop)
	t.Logf("%d edits meanwhile", <-edits)
	if d := b.dropped(); d != before {
		t.Errorf("%d links dropped over a full queue", d-before)
	}
	if n := b.opened() - opened; n != len(peers) {
		t.Errorf("%d openings for %d peers", n, len(peers))
	}
	for i := range 50 {
		id := fmt.Sprintf("open-%d", i)
		text := b.home.snapshot(b.vault, id).Text
		for _, s := range peers {
			eventually(t, 30*time.Second, id+" on "+s.name, func() string {
				raw, _ := os.ReadFile(b.file(s, id))
				if !strings.HasSuffix(string(raw), text) {
					return "differs"
				}
				return ""
			})
		}
	}
	if got := b.count(b.a, "RH/%"); got != n {
		t.Errorf("home has %d of %d restricted notes", got, n)
	}
}

func (b *bigBook) file(s *server, id string) string {
	var path string
	if err := s.scan(&path, `SELECT path FROM notes WHERE vault_id = $1 AND id = $2`, b.vault, id); err != nil {
		return ""
	}
	found, _ := filepath.Glob(filepath.Join(s.root, "*", path))
	if len(found) == 0 {
		found, _ = filepath.Glob(filepath.Join(s.root, "*", "*", path))
	}
	if len(found) == 0 {
		return ""
	}
	return found[0]
}

// TestReusedIDDuringARekey: while the old ids of a new rule are being taken
// back, new open notes with the same titles are made. They take ids of their
// own, reach the peers with their own text only, and stay, at home too after
// the links reopen.
func TestReusedIDDuringARekey(t *testing.T) {
	const n = 400
	b := newBigBook(t, "reuse")
	b.create("RH", "Pay", n)
	if old := os.Getenv("LUMI_IT_OLD_BINARY"); old != "" {
		for _, s := range []*server{b.r, b.m} {
			s.stop()
			s.bin = old
			s.start(t)
		}
	}
	b.join()
	for _, s := range []*server{b.r, b.m} {
		b.joined(s, n)
	}
	done := make(chan struct{})
	go func() { defer close(done); b.restrict("RH") }()
	for deadline := time.Now().Add(time.Minute); ; time.Sleep(time.Millisecond) {
		var left int
		if err := b.a.scan(&left, `SELECT count(*) FROM notes WHERE vault_id = $1 AND id = 'pay-0'`, b.vault); err != nil {
			t.Fatal(err)
		}
		if left == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the rule never came")
		}
	}
	early := 0
	var ids []string
	for i := n - 1; i >= n-60; i-- {
		var made struct {
			ID string `json:"id"`
		}
		b.home.mustDo(http.MethodPost, "/api/vaults/"+b.vault+"/notes", map[string]any{
			"title": fmt.Sprintf("Pay %d", i), "body": "new words\n"}, http.StatusCreated, &made)
		if made.ID != fmt.Sprintf("pay-%d-2", i) {
			t.Fatalf("note %d: %s", i, made.ID)
		}
		ids = append(ids, made.ID)
		select {
		case <-done:
		default:
			early++
		}
	}
	<-done
	t.Logf("%d of %d made while the old ids were taken back", early, len(ids))
	if early == 0 {
		t.Error("the race did not happen")
	}
	check := func(when string) {
		t.Helper()
		for _, id := range ids {
			if text := b.home.snapshot(b.vault, id).Text; !strings.Contains(text, "new words") || strings.Contains(text, "old words") {
				t.Fatalf("%s: %s at home: %q", when, id, text)
			}
			for _, s := range []*server{b.r, b.m} {
				eventually(t, 40*time.Second, when+": "+id+" on "+s.name, func() string {
					raw, _ := os.ReadFile(b.file(s, id))
					if !strings.Contains(string(raw), "new words") || strings.Contains(string(raw), "old words") {
						return fmt.Sprintf("%q", raw)
					}
					return ""
				})
			}
		}
	}
	// Until the old note of an id is taken back at a peer, the new one is
	// added to it there: a state on the way, and a fault once all are gone.
	for _, s := range []*server{b.r, b.m} {
		b.want("old notes gone", s, b.count, "RH/%", 0)
	}
	check("made")
	for range 2 {
		for _, s := range []*server{b.r, b.m} {
			s.stop()
			s.start(t)
		}
		time.Sleep(3 * time.Second)
		check("reopened")
	}
}
