package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/rs/zerolog"
	"golang.org/x/crypto/bcrypt"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/storage/fs"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
)

var updateCompat = flag.Bool("update-compat", false, "rewrite testdata/compat_noorg.golden")

// compatAdditive lists response keys added outside the enterprise model
// that may appear on a server without an organization, with the reason.
// The golden comparison drops them; anything else must match byte for
// byte (docs/SPEC-ENTERPRISE.md §2).
var compatAdditive = map[string]string{
	// LUMI-21 (SPEC-LIVROS-SERVIDORES §4 gap 1): members joined through an
	// invite after E1 carry who invited them; older rows never do.
	"invited_by": "LUMI-21",
}

var (
	reUUID   = regexp.MustCompile(`[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	reTime   = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})`)
	reToken  = regexp.MustCompile(`"(token|ticket|crdt_epoch|etag|hash|content_hash|state_vector|update)":"[^"]*"`)
	reHex    = regexp.MustCompile(`\b[0-9a-f]{32,}\b`)
	reSerial = regexp.MustCompile(`"id":\d+`)
)

// TestCompat_NoOrgGolden pins §2: with no organization every route a
// client uses today answers exactly as before E1. It drives the real
// application on Postgres through a fixed script and compares the
// normalised transcript (ids, times and tokens replaced by placeholders
// in order of appearance) with testdata/compat_noorg.golden, which was
// recorded from the server before the enterprise changes.
// Needs LUMI_TEST_DATABASE_URL.
func TestCompat_NoOrgGolden(t *testing.T) {
	dsn := os.Getenv("LUMI_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LUMI_TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := pg.Migrate(ctx, dsn, "../../migrations"); err != nil {
		t.Fatal(err)
	}
	pool, err := pg.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	var orgs int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.tables WHERE table_name = 'organizations'`).Scan(&orgs); err == nil && orgs > 0 {
		var n int
		_ = pool.QueryRow(ctx, `SELECT count(*) FROM organizations`).Scan(&n)
		if n > 0 {
			t.Skip("the test database holds an organization; the golden needs a server without one")
		}
	}
	fsMgr, err := fs.NewManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := config{publicBaseURL: "https://compat.test", registration: "invite-only", auditRetentionDays: 30, faviconCacheDir: t.TempDir()}
	app, drain, shutdown, err := buildApp(ctx, cfg, zerolog.Nop(), pool, fsMgr)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { drain(); _ = shutdown(context.Background()) }()

	sfx := strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	usersStore := pg.NewUserStore(pool)
	hash, _ := bcrypt.GenerateFromPassword([]byte("compat-pass-1"), 4)
	mkUser := func(name string) domain.User {
		u := domain.User{ID: uuid.New(), Username: name + sfx, DisplayName: strings.ToUpper(name[:1]) + name[1:], PasswordHash: string(hash), CreatedAt: time.Now()}
		if err := usersStore.Create(ctx, u); err != nil {
			t.Fatal(err)
		}
		return u
	}
	alice, bob := mkUser("alice"), mkUser("bob")

	var transcript bytes.Buffer
	ids := map[string]string{}
	norm := func(s string) string {
		s = strings.ReplaceAll(s, sfx, "<sfx>")
		s = reToken.ReplaceAllStringFunc(s, func(m string) string {
			k := m[:strings.Index(m, ":")]
			return k + `:"<` + strings.Trim(k, `"`) + `>"`
		})
		s = reUUID.ReplaceAllStringFunc(s, func(m string) string {
			if v, ok := ids[m]; ok {
				return v
			}
			v := fmt.Sprintf("<id%d>", len(ids)+1)
			ids[m] = v
			return v
		})
		s = reTime.ReplaceAllString(s, "<ts>")
		s = reSerial.ReplaceAllString(s, `"id":<n>`)
		return reHex.ReplaceAllString(s, "<hex>")
	}
	// strip drops the additive keys in place, keeping the server's own
	// key order (string or null values only).
	strip := func(raw []byte) []byte {
		for k := range compatAdditive {
			re := regexp.MustCompile(`,?"` + regexp.QuoteMeta(k) + `":("[^"]*"|null)`)
			raw = re.ReplaceAll(raw, nil)
		}
		return raw
	}
	call := func(label, method, path, token string, body any) map[string]any {
		t.Helper()
		var rdr io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Content-Type", "application/json")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := app.Test(req, -1)
		if err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		if label == "audit" {
			raw = sortEntries(raw)
		}
		fmt.Fprintf(&transcript, "## %s\n%s %s\n%d %s\n\n", label, method, norm(path), resp.StatusCode, norm(string(strip(raw))))
		var out map[string]any
		_ = json.Unmarshal(raw, &out)
		return out
	}
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }

	la := call("login alice", "POST", "/api/auth/login", "", map[string]string{"username": alice.Username, "password": "compat-pass-1"})
	ta := str(la, "token")
	lb := call("login bob", "POST", "/api/auth/login", "", map[string]string{"username": bob.Username, "password": "compat-pass-1"})
	tb := str(lb, "token")
	call("me", "GET", "/api/users/me", ta, nil)
	v := call("create book", "POST", "/api/vaults", ta, map[string]string{"name": "Compat " + sfx, "slug": "compat-" + sfx})
	vid := str(v, "id")
	call("list books", "GET", "/api/vaults", ta, nil)
	call("get book", "GET", "/api/vaults/"+vid, ta, nil)
	call("rename", "PATCH", "/api/vaults/"+vid, ta, map[string]string{"name": "Renamed " + sfx})
	roles := call("roles", "GET", "/api/vaults/"+vid+"/roles", ta, nil)
	var viewer, editor string
	if list, ok := roles["roles"].([]any); ok {
		for _, r := range list {
			m, _ := r.(map[string]any)
			switch m["name"] {
			case "Viewer":
				viewer = str(m, "id")
			case "Editor":
				editor = str(m, "id")
			}
		}
	}
	call("members", "GET", "/api/vaults/"+vid+"/members", ta, nil)
	inv := call("invite link", "POST", "/api/vaults/"+vid+"/invites", ta, map[string]any{
		"role_id": viewer, "max_uses": 1, "expires_at": time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)})
	call("invites", "GET", "/api/vaults/"+vid+"/invites", ta, nil)
	call("invite info", "GET", "/api/invites/"+str(inv, "token"), "", nil)
	call("stranger reads book", "GET", "/api/vaults/"+vid, tb, nil)
	call("accept", "POST", "/api/invites/"+str(inv, "token")+"/accept", tb, nil)
	call("members after join", "GET", "/api/vaults/"+vid+"/members", ta, nil)
	call("bob lists books", "GET", "/api/vaults", tb, nil)
	call("bob reads book", "GET", "/api/vaults/"+vid, tb, nil)
	call("bob renames (viewer)", "PATCH", "/api/vaults/"+vid, tb, map[string]string{"name": "nope"})
	call("promote bob", "PATCH", "/api/vaults/"+vid+"/members/"+bob.ID.String(), ta, map[string]string{"role_id": editor})
	n := call("create note", "POST", "/api/vaults/"+vid+"/notes", tb, map[string]any{"title": "Hello", "body": "first line\n"})
	nid := str(n, "id")
	call("list notes", "GET", "/api/vaults/"+vid+"/notes", ta, nil)
	call("note content", "GET", "/api/vaults/"+vid+"/notes/"+nid+"/content", ta, nil)
	call("ws ticket edit", "POST", "/api/vaults/"+vid+"/notes/"+nid+"/ws-ticket", tb, map[string]string{"mode": "edit"})
	call("demote bob", "PATCH", "/api/vaults/"+vid+"/members/"+bob.ID.String(), ta, map[string]string{"role_id": viewer})
	call("ws ticket edit as viewer", "POST", "/api/vaults/"+vid+"/notes/"+nid+"/ws-ticket", tb, map[string]string{"mode": "edit"})
	call("ws ticket read as viewer", "POST", "/api/vaults/"+vid+"/notes/"+nid+"/ws-ticket", tb, map[string]string{"mode": "read"})
	call("audit", "GET", "/api/vaults/"+vid+"/audit?limit=50", ta, nil)
	call("audit as viewer", "GET", "/api/vaults/"+vid+"/audit", tb, nil)
	call("transfer to non-member", "POST", "/api/vaults/"+vid+"/transfer-ownership", ta, map[string]string{"user_id": uuid.NewString()})
	call("remove bob", "DELETE", "/api/vaults/"+vid+"/members/"+bob.ID.String(), ta, nil)
	call("bob after removal", "GET", "/api/vaults/"+vid, tb, nil)
	call("delete book", "DELETE", "/api/vaults/"+vid, ta, nil)
	call("list after delete", "GET", "/api/vaults", ta, nil)

	golden := filepath.Join("testdata", "compat_noorg.golden")
	if *updateCompat {
		if err := os.MkdirAll("testdata", 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(golden, transcript.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read golden (record it with -update-compat on the pre-E1 server): %v", err)
	}
	if !bytes.Equal(want, transcript.Bytes()) {
		gotPath := filepath.Join(t.TempDir(), "got.golden")
		_ = os.WriteFile(gotPath, transcript.Bytes(), 0o644)
		wl, gl := strings.Split(string(want), "\n"), strings.Split(transcript.String(), "\n")
		for i := 0; i < len(wl) || i < len(gl); i++ {
			var w, g string
			if i < len(wl) {
				w = wl[i]
			}
			if i < len(gl) {
				g = gl[i]
			}
			if w != g {
				t.Fatalf("transcript differs at line %d:\nwant: %s\n got: %s\n(full transcript in %s)", i+1, w, g, gotPath)
			}
		}
	}
}

// sortEntries orders an audit page by action, then by row id as a number:
// rows written within the same clock tick have no defined order on the
// pre-E1 server, and the id as text would sort 100 before 99.
func sortEntries(raw []byte) []byte {
	var page struct {
		Entries []json.RawMessage `json:"entries"`
	}
	if json.Unmarshal(raw, &page) != nil {
		return raw
	}
	key := func(m json.RawMessage) (string, int64) {
		var e struct {
			ID     int64  `json:"id"`
			Action string `json:"action"`
		}
		_ = json.Unmarshal(m, &e)
		return e.Action, e.ID
	}
	sort.SliceStable(page.Entries, func(i, j int) bool {
		ai, ni := key(page.Entries[i])
		aj, nj := key(page.Entries[j])
		if ai != aj {
			return ai < aj
		}
		return ni < nj
	})
	var b bytes.Buffer
	b.WriteString(`{"entries":[`)
	for i, m := range page.Entries {
		if i > 0 {
			b.WriteByte(',')
		}
		b.Write(m)
	}
	b.WriteString(`]}`)
	return b.Bytes()
}

// TestCompat_SortEntriesByNumericID: the order does not flip when the
// serial id gains a digit.
func TestCompat_SortEntriesByNumericID(t *testing.T) {
	got := string(sortEntries([]byte(`{"entries":[{"id":100,"action":"b"},{"id":101,"action":"a"},{"id":99,"action":"b"}]}`)))
	if got != `{"entries":[{"id":101,"action":"a"},{"id":99,"action":"b"},{"id":100,"action":"b"}]}` {
		t.Fatal(got)
	}
}
