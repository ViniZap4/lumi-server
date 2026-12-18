package notes

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/storage/fs"
	"github.com/ViniZap4/lumi-server/internal/wsync"
)

// opsYjs is memYjs plus the batch append path, keeping each row's origin
// and changeset id (what note_yjs_updates records).
type opsYjs struct {
	*memYjs
	mu   sync.Mutex
	rows []crdt.PendingUpdate
}

func (y *opsYjs) AppendUpdates(ctx context.Context, rows []crdt.PendingUpdate) error {
	for _, u := range rows {
		if _, err := y.memYjs.AppendUpdate(ctx, u.VaultID, u.NoteID, u.Update, u.OriginUserID, u.OriginKind); err != nil {
			return err
		}
	}
	y.mu.Lock()
	y.rows = append(y.rows, rows...)
	y.mu.Unlock()
	return nil
}

func (y *opsYjs) opRows(note string) []crdt.PendingUpdate {
	y.mu.Lock()
	defer y.mu.Unlock()
	var out []crdt.PendingUpdate
	for _, r := range y.rows {
		if note == "" || r.NoteID == note {
			out = append(out, r)
		}
	}
	return out
}

// memOpsStore is an in-memory OpsStore with pg.OpsStore's semantics.
type memOpsStore struct {
	mu   sync.Mutex
	reqs map[string]domain.OpRequest
	css  map[string]domain.Changeset
}

func newMemOpsStore() *memOpsStore {
	return &memOpsStore{reqs: map[string]domain.OpRequest{}, css: map[string]domain.Changeset{}}
}

func (m *memOpsStore) ReserveOpRequest(_ context.Context, r domain.OpRequest, staleAfter time.Duration) (domain.OpRequest, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := r.UserID.String() + "/" + r.IdempotencyKey
	if cur, ok := m.reqs[k]; ok && cur.ExpiresAt.After(r.CreatedAt) && !(cur.Status == 0 && !cur.CreatedAt.After(r.CreatedAt.Add(-staleAfter))) {
		return cur, false, nil
	}
	m.reqs[k] = r
	return r, true, nil
}

func (m *memOpsStore) FinishOpRequest(_ context.Context, userID uuid.UUID, key string, status int, response json.RawMessage, noteIDs []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := userID.String() + "/" + key
	r := m.reqs[k]
	r.Status, r.Response, r.NoteIDs = status, append(json.RawMessage(nil), response...), noteIDs
	m.reqs[k] = r
	return nil
}

func (m *memOpsStore) ReleaseOpRequest(_ context.Context, userID uuid.UUID, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := userID.String() + "/" + key
	if m.reqs[k].Status == 0 {
		delete(m.reqs, k)
	}
	return nil
}

func (m *memOpsStore) InsertChangeset(_ context.Context, c domain.Changeset) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, dup := m.css[c.ID]; dup {
		return domain.ErrConflict
	}
	m.css[c.ID] = c
	return nil
}

func (m *memOpsStore) GetChangeset(_ context.Context, id string) (domain.Changeset, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.css[id]
	if !ok || !c.ExpiresAt.After(time.Now()) {
		return domain.Changeset{}, domain.ErrNotFound
	}
	return c, nil
}

func (m *memOpsStore) ClaimRevert(_ context.Context, id, by string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.css[id]
	if !ok {
		return false, nil
	}
	if by == "" {
		c.RevertedBy = ""
	} else if c.RevertedBy != "" {
		return false, nil
	} else {
		c.RevertedBy = by
	}
	m.css[id] = c
	return true, nil
}

// RunNoteIDs is the optional store method of the agent bulk rule.
func (m *memOpsStore) RunNoteIDs(_ context.Context, tokenID uuid.UUID, runID string) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	seen := map[string]bool{}
	var out []string
	for _, c := range m.css {
		if c.AgentTokenID != nil && *c.AgentTokenID == tokenID && c.RunID == runID {
			for _, id := range c.NoteIDs {
				if !seen[id] {
					seen[id] = true
					out = append(out, id)
				}
			}
		}
	}
	return out, nil
}

func (m *memOpsStore) PurgeExpiredOps(_ context.Context, now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for k, c := range m.css {
		if !c.ExpiresAt.After(now) {
			delete(m.css, k)
			n++
		}
	}
	for k, r := range m.reqs {
		if !r.ExpiresAt.After(now) {
			delete(m.reqs, k)
			n++
		}
	}
	return n, nil
}

// eraseNote plays NoteStore.Delete's erasure of changesets (LGPD).
func (m *memOpsStore) eraseNote(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for k, c := range m.css {
		for _, n := range c.NoteIDs {
			if n == id {
				delete(m.css, k)
				break
			}
		}
	}
}

// opsResolver gives each user a role.
type opsResolver struct {
	mu    sync.Mutex
	roles map[uuid.UUID]domain.Role
}

func (r *opsResolver) RoleForUser(_ context.Context, _ uuid.UUID, u uuid.UUID) (domain.Role, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	role, ok := r.roles[u]
	if !ok {
		return domain.Role{}, domain.ErrNotFound
	}
	return role, nil
}

func (r *opsResolver) set(u uuid.UUID, role domain.Role) {
	r.mu.Lock()
	r.roles[u] = role
	r.mu.Unlock()
}

type opsFixture struct {
	t      testing.TB
	svc    *Service
	hub    *wsync.Hub
	yjs    *opsYjs
	store  *memOpsStore
	res    *opsResolver
	fsm    *fs.Manager
	vault  domain.Vault
	user   uuid.UUID
	client string // session client kind for requests
	// username is the signed-in user's name (ctx.me)
	username string
	sealed   bool
	// views are per-user restricted-folder views attached to requests
	// (what capguard.ViewHook does in production); nil = unrestricted
	views   map[uuid.UUID]*folders.View
	app     *fiber.App
	nowFunc func() time.Time
}

func newOpsFixture(t testing.TB) *opsFixture {
	t.Helper()
	mgr, err := fs.NewManager(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	vault := domain.Vault{ID: uuid.New(), Slug: "v", Name: "Livro"}
	if _, err := mgr.EnsureVaultDir(vault.Slug); err != nil {
		t.Fatal(err)
	}
	yjs := &opsYjs{memYjs: newMemYjs()}
	repo := &fakeNoteRepo{byVault: map[uuid.UUID][]domain.Note{}}
	yjs.notes = repo
	store := newMemOpsStore()
	repo.onDelete = func(v uuid.UUID, id string) {
		yjs.mu.Lock()
		delete(yjs.snaps, yk(v, id))
		delete(yjs.updates, yk(v, id))
		yjs.mu.Unlock()
		store.eraseNote(id)
	}
	res := &opsResolver{roles: map[uuid.UUID]domain.Role{}}
	user := uuid.New()
	res.set(user, domain.Role{Name: "Editor", Capabilities: domain.SeedRoles()["Editor"]})
	reg := crdt.NewRegistry(yjs)
	svc := NewService(repo, &fakeVaultLookup{byID: map[uuid.UUID]domain.Vault{vault.ID: vault}}, mgr, nil, res, reg, nil)
	hub := wsync.NewHub(reg, wsync.WithFSMirror(svc.WriteBodyFromCRDT), wsync.WithMirrorDebounce(10*time.Millisecond))
	t.Cleanup(hub.Close)
	svc.SetLiveDocs(hub)
	reg.SetInitSource(svc.CRDTInitBody)
	f := &opsFixture{t: t, svc: svc, hub: hub, yjs: yjs, store: store, res: res, fsm: mgr, vault: vault, user: user, client: "tui", username: "vinizap"}
	svc.SetOps(store, WithSealedCheck(func(context.Context, uuid.UUID) bool { return f.sealed }))

	app := fiber.New()
	app.Use(func(c *fiber.Ctx) error {
		uid := f.user
		if h := c.Get("X-Test-User"); h != "" {
			uid = uuid.MustParse(h)
		}
		capguard.SetUserID(c, uid)
		// What auth.Required binds (auth's ctxKeySession).
		c.Locals("auth.session", &domain.Session{UserID: uid, Client: f.client})
		name := f.username
		if h := c.Get("X-Test-Username"); h != "" {
			name = h
		}
		c.Locals("auth.user", &domain.User{ID: uid, Username: name})
		if v := f.views[uid]; v != nil {
			c.SetUserContext(folders.WithView(c.UserContext(), v))
		}
		return c.Next()
	})
	NewHandlers(svc).RegisterOps(app.Group("/api"))
	f.app = app
	return f
}

// note creates a note with body (board: kanban frontmatter; canvas by
// kind) and returns it.
func (f *opsFixture) note(title, kind, body string) domain.Note {
	f.t.Helper()
	in := CreateInput{Title: title, Body: body}
	switch kind {
	case "board":
		in.Frontmatter = map[string]any{"kanban-plugin": "board"}
	case "canvas":
		in.Kind = domain.NoteKindCanvas
	}
	n, err := f.svc.Create(context.Background(), f.vault.ID, in)
	if err != nil {
		f.t.Fatal(err)
	}
	return n
}

// setText replaces a note's CRDT text exactly (fixtures, live edits).
func (f *opsFixture) setText(id, text string) {
	f.t.Helper()
	if _, err := f.hub.ApplyText(context.Background(), f.vault.ID, id, text, nil, wsync.ApplyOptions{Origin: "web", Mirror: wsync.MirrorNow}); err != nil {
		f.t.Fatal(err)
	}
}

func (f *opsFixture) text(id string) string {
	f.t.Helper()
	var txt string
	if err := f.hub.View(context.Background(), f.vault.ID, id, func(d *crdt.Doc) error {
		var err error
		txt, err = d.Text()
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
	return txt
}

func (f *opsFixture) disk(n domain.Note) (map[string]any, string) {
	f.t.Helper()
	front, body, err := f.fsm.ReadNote(f.vault.Slug, n.Path)
	if err != nil {
		f.t.Fatal(err)
	}
	return front, string(body)
}

type httpResp struct {
	status int
	body   OpsResponse
	raw    []byte
	header http.Header
}

func (f *opsFixture) do(method, path string, body any, hdr map[string]string) httpResp {
	f.t.Helper()
	var rd *bytes.Reader
	switch b := body.(type) {
	case nil:
		rd = bytes.NewReader(nil)
	case string:
		rd = bytes.NewReader([]byte(b))
	default:
		raw, _ := json.Marshal(b)
		rd = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, rd)
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := f.app.Test(req, -1)
	if err != nil {
		f.t.Fatal(err)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	out := httpResp{status: resp.StatusCode, raw: buf.Bytes(), header: resp.Header}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "application/json") {
		_ = json.Unmarshal(out.raw, &out.body)
	}
	return out
}

func (f *opsFixture) ops(req map[string]any) httpResp {
	f.t.Helper()
	return f.do("POST", "/api/vaults/"+f.vault.ID.String()+"/ops", req, nil)
}

func (f *opsFixture) revert(id string) httpResp {
	f.t.Helper()
	return f.do("POST", "/api/changesets/"+id+"/revert", nil, nil)
}

func op(name, note string, args any) map[string]any {
	m := map[string]any{"op": name, "args": args}
	if note != "" {
		m["note"] = note
	}
	return m
}

func errCode(r httpResp) string {
	if r.body.Error != nil {
		return r.body.Error.Code
	}
	return ""
}

func resultCodes(r httpResp) []string {
	out := make([]string, len(r.body.Results))
	for i, x := range r.body.Results {
		if x.OK {
			out[i] = "ok"
		} else if x.Error != nil {
			out[i] = x.Error.Code
		}
	}
	return out
}

func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
