package files

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
	lfs "github.com/ViniZap4/lumi-server/internal/storage/fs"
)

// ---- fixtures -------------------------------------------------------------

var pngBytes = append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{7}, 100)...)

type fakeVaults struct{ v domain.Vault }

func (f fakeVaults) GetByID(_ context.Context, id uuid.UUID) (domain.Vault, error) {
	if id != f.v.ID {
		return domain.Vault{}, domain.ErrNotFound
	}
	return f.v, nil
}

type fakeLog struct {
	mu   sync.Mutex
	seq  int64
	logs []domain.FileChange
}

func (f *fakeLog) RecordFile(_ context.Context, _ uuid.UUID, ch domain.FileChange) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.seq++
	ch.Seq = f.seq
	f.logs = append(f.logs, ch)
	return f.seq, nil
}

type fakeHeads struct {
	mu    sync.Mutex
	heads []int64
}

func (f *fakeHeads) VaultHead(_ uuid.UUID, seq int64) {
	f.mu.Lock()
	f.heads = append(f.heads, seq)
	f.mu.Unlock()
}

type fakeAudit struct {
	mu      sync.Mutex
	actions []string
}

func (f *fakeAudit) Record(_ context.Context, e domain.AuditEntry) error {
	f.mu.Lock()
	f.actions = append(f.actions, e.Action)
	f.mu.Unlock()
	return nil
}

// roles: user id → role; absent = not a member.
type fakeResolver map[uuid.UUID]domain.Role

func (r fakeResolver) RoleForUser(_ context.Context, _ uuid.UUID, uid uuid.UUID) (domain.Role, error) {
	role, ok := r[uid]
	if !ok {
		return domain.Role{}, domain.ErrNotFound
	}
	return role, nil
}

type env struct {
	app     *fiber.App
	svc     *Service
	root    string // book dir
	vault   uuid.UUID
	log     *fakeLog
	heads   *fakeHeads
	audit   *fakeAudit
	admin   uuid.UUID
	viewer  uuid.UUID
	creator uuid.UUID // note.create only
	mirror  uuid.UUID
	agent   uuid.UUID
}

func newEnv(t *testing.T, maxBytes int64) *env {
	t.Helper()
	base := t.TempDir()
	mgr, err := lfs.NewManager(base)
	if err != nil {
		t.Fatal(err)
	}
	v := domain.Vault{ID: uuid.New(), Slug: "book"}
	dir, err := mgr.EnsureVaultDir(v.Slug)
	if err != nil {
		t.Fatal(err)
	}
	e := &env{root: dir, vault: v.ID, log: &fakeLog{}, heads: &fakeHeads{}, audit: &fakeAudit{},
		admin: uuid.New(), viewer: uuid.New(), creator: uuid.New(), mirror: uuid.New(), agent: uuid.New()}
	seeds := domain.SeedRoles()
	res := fakeResolver{
		e.admin:   {Name: "Admin", Capabilities: seeds["Admin"]},
		e.viewer:  {Name: "Viewer", Capabilities: seeds["Viewer"]},
		e.creator: {Name: "Uploader", Capabilities: domain.CapabilitySet{domain.CapNoteRead, domain.CapNoteCreate}},
		e.mirror:  {Name: "Admin", Capabilities: domain.MirrorCapabilities, MirrorReadOnly: true},
		e.agent:   {Name: "Admin", Capabilities: seeds["Admin"]},
	}
	e.svc = NewService(mgr, fakeVaults{v}, e.log, e.heads, e.audit, res, maxBytes)
	e.app = fiber.New(fiber.Config{BodyLimit: 4 << 20, StreamRequestBody: true, DisablePreParseMultipartForm: true})
	api := e.app.Group("/api", func(c *fiber.Ctx) error {
		uid, err := uuid.Parse(c.Get("X-Test-User"))
		if err != nil {
			return c.SendStatus(http.StatusUnauthorized)
		}
		capguard.SetUserID(c, uid)
		if uid == e.agent {
			capguard.SetAgent(c, &domain.AgentContext{VaultID: v.ID})
		}
		return c.Next()
	})
	NewHandlers(e.svc).Register(api)
	return e
}

func (e *env) do(t *testing.T, user uuid.UUID, method, p string, body []byte, hdr ...string) *http.Response {
	t.Helper()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req := httptest.NewRequest(method, "/api/vaults/"+e.vault.String()+"/files"+p, r)
	req.Header.Set("X-Test-User", user.String())
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := e.app.Test(req, -1)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func readAll(t *testing.T, r *http.Response) []byte {
	t.Helper()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func wantStatus(t *testing.T, r *http.Response, code int) []byte {
	t.Helper()
	b := readAll(t, r)
	if r.StatusCode != code {
		t.Fatalf("status %d, want %d: %s", r.StatusCode, code, b)
	}
	return b
}

// ---- unit -----------------------------------------------------------------

func TestValidatePath(t *testing.T) {
	good := []string{"a.png", "attachments/colado 2.png", "Mídia/ç.JPG", "a/b/c.pdf"}
	for _, p := range good {
		if err := ValidatePath(p); err != nil {
			t.Errorf("%q: %v", p, err)
		}
	}
	bad := []string{"", "/a.png", "../a.png", "a/../b.png", "./a.png", "a//b.png", ".lumi/vault.yaml",
		"x/.lumi/a.png", ".hidden.png", "a\\b.png", "a\x00.png", "a\nb.png", "a/ b.png", "dir/", strings.Repeat("a", 1100) + ".png"}
	for _, p := range bad {
		if err := ValidatePath(p); err == nil {
			t.Errorf("%q accepted", p)
		}
	}
}

func TestAllowlist(t *testing.T) {
	for _, p := range []string{"a.png", "A.PNG", "a.jpeg", "a.jpg", "a.gif", "a.webp", "a.avif", "a.mp4", "a.webm", "a.mov", "a.mp3", "a.m4a", "a.ogg", "a.wav", "a.pdf"} {
		if !Allowed(p) {
			t.Errorf("%s refused", p)
		}
	}
	for _, p := range []string{"a.md", "a.canvas", "a.svg", "a.html", "a.htm", "a.js", "a.txt", "a", "a.png.html", "a.svgz", "a.xml"} {
		if Allowed(p) {
			t.Errorf("%s allowed", p)
		}
	}
	if m, _ := TypeOf("x.MOV"); m != "video/quicktime" {
		t.Errorf("mov mime %q", m)
	}
}

func ftypHead(major string, compat ...string) []byte {
	b := []byte{0, 0, 0, byte(16 + 4*len(compat))}
	b = append(b, "ftyp"+major+"\x00\x00\x00\x00"...)
	for _, c := range compat {
		b = append(b, c...)
	}
	return append(b, make([]byte, 16)...)
}

func TestSniffMatches(t *testing.T) {
	riffOf := func(form string) []byte { return []byte("RIFF\x10\x00\x00\x00" + form + "VP8 ") }
	cases := []struct {
		path string
		head []byte
		want bool
	}{
		{"a.png", pngBytes, true},
		{"a.png", []byte("<svg xmlns='http://www.w3.org/2000/svg'>"), false},
		{"a.png", []byte("\xFF\xD8\xFF\xE0"), false},
		{"a.jpg", []byte("\xFF\xD8\xFF\xE0xx"), true},
		{"a.gif", []byte("GIF89a..."), true},
		{"a.webp", riffOf("WEBP"), true},
		{"a.webp", riffOf("WAVE"), false},
		{"a.wav", riffOf("WAVE"), true},
		{"a.avif", ftypHead("avif", "mif1"), true},
		{"a.avif", ftypHead("mif1", "avif"), true},
		{"a.avif", ftypHead("isom"), false},
		{"a.mp4", ftypHead("isom", "mp41"), true},
		{"a.mp4", ftypHead("avif"), false},
		{"a.m4a", ftypHead("M4A ", "isom"), true},
		{"a.mov", ftypHead("qt  "), true},
		{"a.mov", []byte("\x00\x00\x00\x08wide...."), true},
		{"a.webm", []byte("\x1A\x45\xDF\xA3..."), true},
		{"a.mp3", []byte("ID3\x04"), true},
		{"a.mp3", []byte{0xFF, 0xFB, 0x90}, true},
		{"a.mp3", []byte("<html>"), false},
		{"a.ogg", []byte("OggS\x00"), true},
		{"a.pdf", []byte("%PDF-1.7\n"), true},
		{"a.pdf", []byte("<html><script>"), false},
		{"a.png", nil, false},
		{"a.md", []byte("# hi"), false},
	}
	for _, tc := range cases {
		if got := SniffMatches(tc.path, tc.head); got != tc.want {
			t.Errorf("%s %q: got %v", tc.path, tc.head, got)
		}
	}
}

func TestParseRange(t *testing.T) {
	cases := []struct {
		h            string
		s, e         int64
		ok, satisfiy bool
	}{
		{"bytes=0-9", 0, 9, true, true},
		{"bytes=90-", 90, 99, true, true},
		{"bytes=-10", 90, 99, true, true},
		{"bytes=-500", 0, 99, true, true},
		{"bytes=50-1000", 50, 99, true, true},
		{"bytes=100-", 0, 0, false, false},
		{"bytes=-0", 0, 0, false, false},
		{"bytes=0-1,5-6", 0, 0, false, true},
		{"items=0-1", 0, 0, false, true},
		{"bytes=9-3", 0, 0, false, true},
		{"bytes=x-", 0, 0, false, true},
	}
	for _, tc := range cases {
		s, e, ok, sat := parseRange(tc.h, 100)
		if ok != tc.ok || sat != tc.satisfiy || (ok && (s != tc.s || e != tc.e)) {
			t.Errorf("%s: got %d-%d ok=%v sat=%v", tc.h, s, e, ok, sat)
		}
	}
}

func TestIsUploadRoute(t *testing.T) {
	if !IsUploadRoute("PUT", "/api/vaults/abc/files/a.png") {
		t.Error("upload route not recognised")
	}
	for _, c := range [][2]string{
		{"POST", "/api/vaults/abc/files/a.png"},
		{"PUT", "/api/vaults/abc/notes/x"},
		{"PUT", "/api/vaults/abc/x/files/a.png"},
		{"PUT", "/api/vaults//files/a.png"},
		{"PUT", "/api/auth/login"},
	} {
		if IsUploadRoute(c[0], c[1]) {
			t.Errorf("%v recognised as upload", c)
		}
	}
}

// ---- handlers -------------------------------------------------------------

func TestPutGetRoundTrip(t *testing.T) {
	e := newEnv(t, 0)
	r := e.do(t, e.admin, "PUT", "/attachments/colado%202.png", pngBytes, "Content-Type", "image/png")
	b := wantStatus(t, r, http.StatusCreated)
	var info fileDTO
	if err := json.Unmarshal(b, &info); err != nil {
		t.Fatal(err)
	}
	if info.Path != "attachments/colado 2.png" || info.Size != int64(len(pngBytes)) || info.MIME != "image/png" || info.SHA256 != sum(pngBytes) || info.UpdatedAt == "" {
		t.Fatalf("info %+v", info)
	}
	if got, err := os.ReadFile(filepath.Join(e.root, "attachments", "colado 2.png")); err != nil || !bytes.Equal(got, pngBytes) {
		t.Fatalf("disk: %v", err)
	}
	// No temp file left behind.
	ents, _ := os.ReadDir(filepath.Join(e.root, "attachments"))
	if len(ents) != 1 {
		t.Fatalf("leftovers: %v", ents)
	}
	if len(e.log.logs) != 1 || e.log.logs[0].Op != domain.FileOpPut || e.log.logs[0].SHA256 != info.SHA256 || len(e.heads.heads) != 1 {
		t.Fatalf("log %+v heads %v", e.log.logs, e.heads.heads)
	}
	if len(e.audit.actions) != 1 || e.audit.actions[0] != domain.ActionFilePut {
		t.Fatalf("audit %v", e.audit.actions)
	}

	r = e.do(t, e.viewer, "GET", "/attachments/colado%202.png", nil)
	got := wantStatus(t, r, http.StatusOK)
	if !bytes.Equal(got, pngBytes) {
		t.Fatal("body mismatch")
	}
	want := map[string]string{
		"Content-Type":            "image/png",
		"X-Content-Type-Options":  "nosniff",
		"Content-Security-Policy": "default-src 'none'; sandbox",
		"Content-Disposition":     "inline",
		"Cache-Control":           "private, no-cache",
		"Etag":                    `"` + sum(pngBytes) + `"`,
		"Accept-Ranges":           "bytes",
	}
	for k, v := range want {
		if g := r.Header.Get(k); g != v {
			t.Errorf("%s = %q, want %q", k, g, v)
		}
	}

	// Overwrite → 200, new sha.
	png2 := append(append([]byte{}, pngBytes...), 1, 2, 3)
	r = e.do(t, e.admin, "PUT", "/attachments/colado%202.png", png2)
	b = wantStatus(t, r, http.StatusOK)
	_ = json.Unmarshal(b, &info)
	if info.SHA256 != sum(png2) {
		t.Fatal("sha not updated")
	}
	r = e.do(t, e.viewer, "GET", "/attachments/colado%202.png", nil)
	if got := wantStatus(t, r, http.StatusOK); !bytes.Equal(got, png2) {
		t.Fatal("stale bytes after overwrite")
	}
}

func TestGetConditionalAndRange(t *testing.T) {
	e := newEnv(t, 0)
	wantStatus(t, e.do(t, e.admin, "PUT", "/a.png", pngBytes), http.StatusCreated)
	tag := `"` + sum(pngBytes) + `"`

	r := e.do(t, e.viewer, "GET", "/a.png", nil, "If-None-Match", tag)
	if b := wantStatus(t, r, http.StatusNotModified); len(b) != 0 {
		t.Fatal("304 with a body")
	}
	r = e.do(t, e.viewer, "GET", "/a.png", nil, "If-None-Match", `"other", W/`+tag)
	wantStatus(t, r, http.StatusNotModified)
	r = e.do(t, e.viewer, "GET", "/a.png", nil, "If-None-Match", `"other"`)
	wantStatus(t, r, http.StatusOK)

	r = e.do(t, e.viewer, "GET", "/a.png", nil, "Range", "bytes=2-5")
	b := wantStatus(t, r, http.StatusPartialContent)
	if !bytes.Equal(b, pngBytes[2:6]) || r.Header.Get("Content-Range") != fmt.Sprintf("bytes 2-5/%d", len(pngBytes)) {
		t.Fatalf("range body %q, content-range %q", b, r.Header.Get("Content-Range"))
	}
	r = e.do(t, e.viewer, "GET", "/a.png", nil, "Range", "bytes=-4")
	if b := wantStatus(t, r, http.StatusPartialContent); !bytes.Equal(b, pngBytes[len(pngBytes)-4:]) {
		t.Fatal("suffix range")
	}
	r = e.do(t, e.viewer, "GET", "/a.png", nil, "Range", "bytes=9999-")
	wantStatus(t, r, http.StatusRequestedRangeNotSatisfiable)
	if r.Header.Get("Content-Range") != fmt.Sprintf("bytes */%d", len(pngBytes)) {
		t.Fatal("416 without Content-Range")
	}
	// Stale If-Range: whole file.
	r = e.do(t, e.viewer, "GET", "/a.png", nil, "Range", "bytes=0-1", "If-Range", `"stale"`)
	if b := wantStatus(t, r, http.StatusOK); !bytes.Equal(b, pngBytes) {
		t.Fatal("stale If-Range must send the whole file")
	}
	r = e.do(t, e.viewer, "GET", "/a.png", nil, "Range", "bytes=0-1", "If-Range", tag)
	wantStatus(t, r, http.StatusPartialContent)
}

func TestIfNoneMatchStarCreateOnly(t *testing.T) {
	e := newEnv(t, 0)
	wantStatus(t, e.do(t, e.admin, "PUT", "/a.png", pngBytes, "If-None-Match", "*"), http.StatusCreated)
	b := wantStatus(t, e.do(t, e.admin, "PUT", "/a.png", pngBytes, "If-None-Match", "*"), http.StatusPreconditionFailed)
	if !strings.Contains(string(b), `"exists"`) {
		t.Fatalf("body %s", b)
	}
}

func TestPutRefusals(t *testing.T) {
	e := newEnv(t, 1024)
	cases := []struct {
		name string
		path string
		body []byte
		code int
	}{
		{"traversal encoded", "/..%2F..%2Fetc%2Fpasswd.png", pngBytes, http.StatusBadRequest},
		{"dot segment", "/a/%2E%2E/b.png", pngBytes, http.StatusBadRequest},
		{"lumi dir", "/.lumi/x.png", pngBytes, http.StatusBadRequest},
		{"hidden", "/.x.png", pngBytes, http.StatusBadRequest},
		{"backslash", "/a%5Cb.png", pngBytes, http.StatusBadRequest},
		{"empty", "/", pngBytes, http.StatusBadRequest},
		{"note via files", "/nota.md", []byte("# x"), http.StatusUnsupportedMediaType},
		{"canvas via files", "/b.canvas", []byte("{}"), http.StatusUnsupportedMediaType},
		{"svg", "/x.svg", []byte("<svg onload=alert(1)>"), http.StatusUnsupportedMediaType},
		{"html", "/x.html", []byte("<script>"), http.StatusUnsupportedMediaType},
		{"wrong sniff", "/x.png", []byte("<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>"), http.StatusUnsupportedMediaType},
		{"pdf as png", "/x.png", []byte("%PDF-1.4 ..."), http.StatusUnsupportedMediaType},
		{"empty body", "/x.png", []byte{}, http.StatusUnsupportedMediaType},
		{"oversize", "/big.png", append(append([]byte{}, pngBytes...), make([]byte, 2000)...), http.StatusRequestEntityTooLarge},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wantStatus(t, e.do(t, e.admin, "PUT", tc.path, tc.body), tc.code)
		})
	}
	// Nothing landed, no temp files, nothing logged.
	var found []string
	_ = filepath.WalkDir(e.root, func(p string, d os.DirEntry, _ error) error {
		if !d.IsDir() && !strings.Contains(p, string(filepath.Separator)+".lumi") {
			found = append(found, p)
		}
		return nil
	})
	if len(found) != 0 || len(e.log.logs) != 0 {
		t.Fatalf("leftovers %v log %v", found, e.log.logs)
	}
}

func TestOversizeChunkedBody(t *testing.T) {
	e := newEnv(t, 1024)
	// No Content-Length (chunked): the limit is enforced while streaming.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = e.app.Listener(ln) }()
	defer func() { _ = e.app.Shutdown() }()
	body := io.MultiReader(bytes.NewReader(pngBytes), bytes.NewReader(make([]byte, 5000)))
	req, _ := http.NewRequest("PUT", "http://"+ln.Addr().String()+"/api/vaults/"+e.vault.String()+"/files/c.png", io.NopCloser(body))
	req.Header.Set("X-Test-User", e.admin.String())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	wantStatus(t, resp, http.StatusRequestEntityTooLarge)
	if _, err := os.Stat(filepath.Join(e.root, "c.png")); !os.IsNotExist(err) {
		t.Fatal("oversize file landed")
	}
}

func TestLargeUploadStreams(t *testing.T) {
	// Above the 4 MiB buffered limit: arrives as a stream and lands.
	e := newEnv(t, 8<<20)
	big := append(append([]byte{}, pngBytes...), bytes.Repeat([]byte{9}, 5<<20)...)
	b := wantStatus(t, e.do(t, e.admin, "PUT", "/big.png", big), http.StatusCreated)
	var info fileDTO
	_ = json.Unmarshal(b, &info)
	if info.Size != int64(len(big)) || info.SHA256 != sum(big) {
		t.Fatalf("info %+v", info)
	}
}

func TestSymlinks(t *testing.T) {
	e := newEnv(t, 0)
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.png"), pngBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	// Leaf symlink pointing outside, and one pointing into .lumi.
	if err := os.Symlink(filepath.Join(outside, "secret.png"), filepath.Join(e.root, "out.png")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.root, ".lumi", "meta.png"), pngBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(e.root, ".lumi", "meta.png"), filepath.Join(e.root, "in.png")); err != nil {
		t.Fatal(err)
	}
	// Directory symlinks: outside the book, and onto .lumi.
	if err := os.Symlink(outside, filepath.Join(e.root, "ext")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(e.root, ".lumi"), filepath.Join(e.root, "meta")); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/out.png", "/in.png", "/ext/secret.png", "/meta/meta.png"} {
		r := e.do(t, e.admin, "GET", p, nil)
		if r.StatusCode == http.StatusOK {
			t.Errorf("GET %s served through a symlink", p)
		}
		readAll(t, r)
		r = e.do(t, e.admin, "PUT", p, pngBytes)
		if r.StatusCode < 400 {
			t.Errorf("PUT %s wrote through a symlink", p)
		}
		readAll(t, r)
	}
	r := e.do(t, e.admin, "PUT", "/meta/new.png", pngBytes)
	if r.StatusCode < 400 {
		t.Error("PUT into a symlinked .lumi dir")
	}
	if _, err := os.Stat(filepath.Join(e.root, ".lumi", "new.png")); err == nil {
		t.Fatal("wrote into .lumi")
	}
	// List skips every symlink.
	r = e.do(t, e.admin, "GET", "", nil)
	if b := wantStatus(t, r, http.StatusOK); string(b) != "[]" {
		t.Fatalf("list = %s", b)
	}
}

func TestCapabilities(t *testing.T) {
	e := newEnv(t, 0)
	stranger := uuid.New()

	// Viewer: read only.
	b := wantStatus(t, e.do(t, e.viewer, "PUT", "/v.png", pngBytes), http.StatusForbidden)
	if !strings.Contains(string(b), "note.create") {
		t.Fatalf("viewer put body %s", b)
	}
	// Stranger: nothing, not even existence.
	wantStatus(t, e.do(t, stranger, "PUT", "/v.png", pngBytes), http.StatusForbidden)
	wantStatus(t, e.do(t, stranger, "GET", "", nil), http.StatusForbidden)

	wantStatus(t, e.do(t, e.admin, "PUT", "/a.png", pngBytes), http.StatusCreated)
	wantStatus(t, e.do(t, stranger, "GET", "/a.png", nil), http.StatusForbidden)
	wantStatus(t, e.do(t, e.viewer, "DELETE", "/a.png", nil), http.StatusForbidden)

	// note.create without note.edit: may create, may not overwrite.
	wantStatus(t, e.do(t, e.creator, "PUT", "/c.png", pngBytes), http.StatusCreated)
	b = wantStatus(t, e.do(t, e.creator, "PUT", "/a.png", pngBytes), http.StatusForbidden)
	if !strings.Contains(string(b), "note.edit") {
		t.Fatalf("creator overwrite body %s", b)
	}

	// Mirror book: read works, writes say mirror_read_only.
	wantStatus(t, e.do(t, e.mirror, "GET", "/a.png", nil), http.StatusOK)
	b = wantStatus(t, e.do(t, e.mirror, "PUT", "/m.png", pngBytes), http.StatusForbidden)
	if !strings.Contains(string(b), "mirror_read_only") {
		t.Fatalf("mirror put body %s", b)
	}
	b = wantStatus(t, e.do(t, e.mirror, "DELETE", "/a.png", nil), http.StatusForbidden)
	if !strings.Contains(string(b), "mirror_read_only") {
		t.Fatalf("mirror delete body %s", b)
	}

	// Agent tokens are refused on every files route (v1).
	for _, m := range []string{"GET", "PUT", "DELETE"} {
		b = wantStatus(t, e.do(t, e.agent, m, "/a.png", pngBytes), http.StatusForbidden)
		if !strings.Contains(string(b), "agent_forbidden") {
			t.Fatalf("agent %s body %s", m, b)
		}
	}
}

func TestListAndDelete(t *testing.T) {
	e := newEnv(t, 0)
	for _, p := range []string{"/attachments/a.png", "/attachments/sub/b.pdf", "/c.png"} {
		body := pngBytes
		if strings.HasSuffix(p, ".pdf") {
			body = []byte("%PDF-1.7\n...")
		}
		wantStatus(t, e.do(t, e.admin, "PUT", p, body), http.StatusCreated)
	}
	// Non-file things in the book: a note, an unlisted type, a hidden file.
	_ = os.WriteFile(filepath.Join(e.root, "nota.md"), []byte("# n"), 0o644)
	_ = os.WriteFile(filepath.Join(e.root, "x.txt"), []byte("t"), 0o644)
	_ = os.WriteFile(filepath.Join(e.root, "attachments", ".lumi-upload-zz"), pngBytes, 0o644)
	// A file dropped on disk directly is listed too.
	_ = os.WriteFile(filepath.Join(e.root, "dropped.png"), pngBytes, 0o644)

	var list []fileDTO
	_ = json.Unmarshal(wantStatus(t, e.do(t, e.viewer, "GET", "", nil), http.StatusOK), &list)
	var paths []string
	for _, f := range list {
		paths = append(paths, f.Path)
		if f.SHA256 == "" || f.MIME == "" || f.Size == 0 || f.UpdatedAt == "" {
			t.Errorf("incomplete entry %+v", f)
		}
	}
	if got := strings.Join(paths, ","); got != "attachments/a.png,attachments/sub/b.pdf,c.png,dropped.png" {
		t.Fatalf("list = %s", got)
	}
	r := e.do(t, e.viewer, "GET", "?prefix=attachments/", nil)
	list = nil
	_ = json.Unmarshal(wantStatus(t, r, http.StatusOK), &list)
	if len(list) != 2 {
		t.Fatalf("prefix list = %+v", list)
	}
	wantStatus(t, e.do(t, e.viewer, "GET", "?prefix=../", nil), http.StatusBadRequest)
	wantStatus(t, e.do(t, e.viewer, "GET", "?prefix=nope/", nil), http.StatusOK)

	wantStatus(t, e.do(t, e.admin, "DELETE", "/c.png", nil), http.StatusNoContent)
	wantStatus(t, e.do(t, e.admin, "DELETE", "/c.png", nil), http.StatusNotFound)
	wantStatus(t, e.do(t, e.viewer, "GET", "/c.png", nil), http.StatusNotFound)
	last := e.log.logs[len(e.log.logs)-1]
	if last.Op != domain.FileOpDelete || last.Path != "c.png" {
		t.Fatalf("delete not logged: %+v", last)
	}
	if e.audit.actions[len(e.audit.actions)-1] != domain.ActionFileDelete {
		t.Fatal("delete not audited")
	}
	// Notes are never deletable through this API.
	wantStatus(t, e.do(t, e.admin, "DELETE", "/nota.md", nil), http.StatusUnsupportedMediaType)
	if _, err := os.Stat(filepath.Join(e.root, "nota.md")); err != nil {
		t.Fatal("note deleted")
	}
}

// shakyResolver fails the calls numbered from..to.
type shakyResolver struct {
	capguard.Resolver
	n, from, to int
}

func (r *shakyResolver) RoleForUser(ctx context.Context, v, u uuid.UUID) (domain.Role, error) {
	r.n++
	if r.n >= r.from && r.n <= r.to {
		return domain.Role{}, errors.New("the database did not answer")
	}
	return r.Resolver.RoleForUser(ctx, v, u)
}

// An upload never answers success for a file it did not store, whichever of
// its role reads fail.
func TestPut_FailedRoleReadIsNoSilentSuccess(t *testing.T) {
	for from := 1; from <= 7; from++ {
		for to := from; to <= from+2; to++ {
			e := newEnv(t, 1<<20)
			e.svc.resolver = &shakyResolver{Resolver: e.svc.resolver, from: from, to: to}
			resp := e.do(t, e.admin, http.MethodPut, "/pic.png", pngBytes)
			got, _ := io.ReadAll(resp.Body)
			stored, err := os.ReadFile(filepath.Join(e.root, "pic.png"))
			if ok := resp.StatusCode < 300; ok != (err == nil && bytes.Equal(stored, pngBytes)) || len(got) == 0 {
				t.Errorf("reads %d-%d fail: %d %q, stored %d bytes", from, to, resp.StatusCode, got, len(stored))
			}
			// The two silent probes fail, the checks do not.
			if from == 2 && to == 3 && resp.StatusCode != http.StatusCreated {
				t.Errorf("probes fail: %d %q", resp.StatusCode, got)
			}
		}
	}
}
