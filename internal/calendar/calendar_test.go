package calendar

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/notes"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

var update = flag.Bool("update", false, "rewrite the ICS golden files")

func golden(t *testing.T, name string, got []byte) {
	t.Helper()
	p := filepath.Join("testdata", name)
	if *update {
		if err := os.WriteFile(p, got, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("%v (run with -update)", err)
	}
	if string(want) != string(got) {
		t.Fatalf("%s differs:\n--- got ---\n%s\n--- want ---\n%s", name, got, want)
	}
}

// checkRFC5545 checks the line rules every feed must meet.
func checkRFC5545(t *testing.T, b []byte) {
	t.Helper()
	s := string(b)
	if !strings.HasSuffix(s, "END:VCALENDAR\r\n") {
		t.Fatal("not CRLF-terminated")
	}
	for i, l := range strings.Split(strings.TrimSuffix(s, "\r\n"), "\r\n") {
		if strings.Contains(l, "\n") || strings.Contains(l, "\r") {
			t.Fatalf("line %d holds a bare line break: %q", i, l)
		}
		if len(l) > 75 {
			t.Fatalf("line %d longer than 75 octets: %q", i, l)
		}
		if !utf8.ValidString(l) {
			t.Fatalf("line %d splits a UTF-8 sequence: %q", i, l)
		}
	}
}

func TestICSWriter(t *testing.T) {
	sp, _ := time.LoadLocation("America/Sao_Paulo")
	alarm := time.Date(2026, 12, 10, 9, 0, 0, 0, sp).UTC()
	cal := Calendar{
		Name: "Agenda, pessoal; lumi", Timezone: "America/Sao_Paulo",
		Stamp: time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC),
		Events: []Event{
			{UID: "a@lumi", Summary: "Pagar aluguel", AllDay: true, Start: time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC),
				URL: "https://lumi.example/#/b/v/n/semana", RRule: "FREQ=MONTHLY", Alarm: &alarm},
			{UID: "b@lumi", Summary: "Reunião: \"planejamento\", sprint; backslash \\ e\nnova linha",
				Start: time.Date(2026, 12, 11, 14, 30, 0, 0, sp).UTC(), End: time.Date(2026, 12, 11, 15, 30, 0, 0, sp).UTC()},
			{UID: "c@lumi", Summary: strings.Repeat("Viagem ção 👩‍💻 ", 8), AllDay: true,
				Start: time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC), End: time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)},
		},
	}
	b := cal.Bytes()
	checkRFC5545(t, b)
	golden(t, "writer.ics", b)
	// Unfolding gives back the escaped summary.
	unfolded := strings.ReplaceAll(string(b), "\r\n ", "")
	if !strings.Contains(unfolded, `SUMMARY:Reunião: "planejamento"\, sprint\; backslash \\ e\nnova linha`) {
		t.Fatalf("escaping: %s", unfolded)
	}
	if !strings.Contains(unfolded, "DTSTART:20261211T173000Z") {
		t.Fatal("São Paulo 14:30 is 17:30 UTC")
	}
	if !strings.Contains(unfolded, "SUMMARY:"+strings.Repeat("Viagem ção 👩‍💻 ", 8)[:len(strings.Repeat("Viagem ção 👩‍💻 ", 8))-1]) {
		t.Fatal("folded summary does not unfold")
	}
}

// ---- fakes ------------------------------------------------------------------

type memStore struct {
	mu       sync.Mutex
	tokens   map[uuid.UUID]domain.CalendarToken
	settings map[uuid.UUID]domain.BookSettings
}

func newMemStore() *memStore {
	return &memStore{tokens: map[uuid.UUID]domain.CalendarToken{}, settings: map[uuid.UUID]domain.BookSettings{}}
}

func (m *memStore) CreateCalendarToken(_ context.Context, t domain.CalendarToken, max int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, x := range m.tokens {
		if x.UserID == t.UserID && x.RevokedAt == nil {
			n++
		}
	}
	if n >= max {
		return domain.ErrConflict
	}
	m.tokens[t.ID] = t
	return nil
}
func (m *memStore) CalendarTokenByHash(_ context.Context, h string) (domain.CalendarToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.tokens {
		if t.TokenHash == h {
			return t, nil
		}
	}
	return domain.CalendarToken{}, domain.ErrNotFound
}
func (m *memStore) ListCalendarTokens(_ context.Context, u uuid.UUID) ([]domain.CalendarToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []domain.CalendarToken{}
	for _, t := range m.tokens {
		if t.UserID == u {
			out = append(out, t)
		}
	}
	return out, nil
}
func (m *memStore) RevokeCalendarToken(_ context.Context, u, id uuid.UUID, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tokens[id]
	if !ok || t.UserID != u {
		return domain.ErrNotFound
	}
	if t.RevokedAt == nil {
		t.RevokedAt = &now
	}
	m.tokens[id] = t
	return nil
}
func (m *memStore) TouchCalendarToken(context.Context, uuid.UUID, time.Time) error { return nil }
func (m *memStore) BookSettings(_ context.Context, v uuid.UUID) (domain.BookSettings, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.settings[v], nil
}
func (m *memStore) SetBookSettings(_ context.Context, v uuid.UUID, b domain.BookSettings) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.settings[v] = b
	return nil
}

type memRoles struct {
	mu   sync.Mutex
	m    map[[2]uuid.UUID]domain.Role
	fail map[uuid.UUID]bool // books whose role cannot be read
}

func (r *memRoles) RoleForUser(_ context.Context, v, u uuid.UUID) (domain.Role, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.fail[v] {
		return domain.Role{}, errors.New("the database did not answer")
	}
	role, ok := r.m[[2]uuid.UUID{v, u}]
	if !ok {
		return domain.Role{}, domain.ErrNotFound
	}
	return role, nil
}
func (r *memRoles) set(v, u uuid.UUID, name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if name == "" {
		delete(r.m, [2]uuid.UUID{v, u})
		return
	}
	r.m[[2]uuid.UUID{v, u}] = domain.Role{Name: name, Capabilities: domain.SeedRoles()[name]}
}

// fakeAgenda runs the shared planner over fixed notes per book.
type fakeAgenda map[uuid.UUID]map[string]ops.NoteIn

func (f fakeAgenda) Agenda(_ context.Context, v uuid.UUID, q ops.AgendaQuery, today string) ([]notes.AgendaEntry, bool, error) {
	var all []ops.AgendaItem
	for _, p := range []string{"Semana.md", "Quadro.md", "Viagem.md", "Mapa.canvas", "Diário/2026-12-02.md"} {
		if n, ok := f[v][p]; ok {
			all = append(all, ops.AgendaNote(p, n, ops.Ctx{Frontmatter: ops.FrontmatterExternal})...)
		}
	}
	res := ops.FilterAgenda(all, q, today)
	var out []notes.AgendaEntry
	for _, it := range res["items"].([]ops.AgendaItem) {
		out = append(out, notes.AgendaEntry{AgendaItem: it, NoteID: strings.TrimSuffix(strings.ToLower(it.Note), ".md")})
	}
	return out, false, nil
}

type fixture struct {
	svc         *Service
	store       *memStore
	roles       *memRoles
	user, other uuid.UUID
	bookA       uuid.UUID
	bookB       uuid.UUID
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{store: newMemStore(), roles: &memRoles{m: map[[2]uuid.UUID]domain.Role{}},
		user: uuid.MustParse("11111111-1111-1111-1111-111111111111"), other: uuid.New(),
		bookA: uuid.MustParse("aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"), bookB: uuid.MustParse("bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb")}
	f.roles.set(f.bookA, f.user, "Editor")
	f.roles.set(f.bookB, f.user, "Viewer")
	f.store.settings[f.bookB] = domain.BookSettings{Timezone: "Europe/Lisbon"}
	ag := fakeAgenda{
		f.bookA: {
			"Semana.md":            {Text: "- [ ] Pagar aluguel 🔁 every month 📅 2026-12-10 (@2026-12-10 08:30)\n- [x] Feita 📅 2026-12-01\n- [ ] Ligar 📅 2026-12-04 (@2026-12-04)\n- [ ] Sem data\n- [ ] Antiga 📅 2026-01-02\n"},
			"Quadro.md":            {Text: "## A fazer\n\n- [ ] Revisar PR @{2026-12-05} @@{14:00} #p1\n", Kind: "board"},
			"Viagem.md":            {Text: "# Viagem\n", Meta: map[string]any{"title": "Viagem, Lisboa", "start": "2026-12-18", "end": "2026-12-22"}},
			"Mapa.canvas":          {Text: `{"nodes":[{"id":"n1","type":"text","text":"Kickoff 📅 2026-12-03","x":0,"y":0,"width":250,"height":60}],"edges":[]}`},
			"Diário/2026-12-02.md": {Text: "# hoje\n"},
		},
		f.bookB: {
			"Semana.md": {Text: "- [ ] Voo 📅 2026-12-20 (@2026-12-20 07:00) @@{09:15}\n"},
		},
	}
	f.svc = NewService(f.store, f.roles, ag, nil, nil, "https://lumi.example/")
	f.svc.SetClock(func() time.Time { return time.Date(2026, 12, 2, 15, 0, 0, 0, time.UTC) })
	return f
}

func TestFeedGolden(t *testing.T) {
	f := newFixture(t)
	secret, tok, err := f.svc.Create(context.Background(), f.user, "Minha agenda", []uuid.UUID{f.bookA, f.bookB, f.bookA})
	if err != nil {
		t.Fatal(err)
	}
	if !ValidSecret(secret) || !strings.HasPrefix(tok.Prefix, "lpc_") || len(tok.Books) != 2 || tok.TokenHash == secret || strings.Contains(tok.TokenHash, secret) {
		t.Fatalf("token: %+v", tok)
	}
	got, err := f.svc.Resolve(context.Background(), secret)
	if err != nil {
		t.Fatal(err)
	}
	body, err := f.svc.Feed(context.Background(), got)
	if err != nil {
		t.Fatal(err)
	}
	checkRFC5545(t, body)
	golden(t, "feed.ics", body)
	s := strings.ReplaceAll(string(body), "\r\n ", "")
	for _, absent := range []string{"Sem data", "Antiga", "hoje", "Diário"} {
		if strings.Contains(s, absent) {
			t.Fatalf("feed lists %q", absent)
		}
	}

	// Losing access to a book drops it from the feed on the next fetch.
	f.roles.set(f.bookB, f.user, "")
	body, _ = f.svc.Feed(context.Background(), got)
	if strings.Contains(string(body), "Voo") {
		t.Fatal("a book the user left is still in the feed")
	}
	// Revocation: the secret stops resolving.
	if err := f.svc.Revoke(context.Background(), f.user, tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Resolve(context.Background(), secret); err == nil {
		t.Fatal("revoked token still resolves")
	}
	// Someone else cannot revoke it.
	if err := f.svc.Revoke(context.Background(), f.other, tok.ID); err == nil {
		t.Fatal("another user revoked the token")
	}
}

// A calendar app drops the events of a book that is missing from the feed, and
// keeps what it has when the feed fails.
func TestFeed_UnreadableBookFailsTheFeed(t *testing.T) {
	f := newFixture(t)
	app, _ := newApp(f, false)
	secret, tok, err := f.svc.Create(context.Background(), f.user, "Agenda", []uuid.UUID{f.bookA, f.bookB})
	if err != nil {
		t.Fatal(err)
	}
	unavailable := func(why string) {
		t.Helper()
		if body, err := f.svc.Feed(context.Background(), tok); err == nil {
			t.Fatalf("%s: a feed without the book: %d bytes", why, len(body))
		}
		if resp, body := call(t, app, "GET", FeedPath(secret), "", nil); resp.StatusCode != 503 || !strings.Contains(body, "unavailable") {
			t.Fatalf("%s: %d %s", why, resp.StatusCode, body)
		}
	}
	f.roles.fail = map[uuid.UUID]bool{f.bookB: true}
	unavailable("role")
	if _, _, err := f.svc.Create(context.Background(), f.user, "x", []uuid.UUID{f.bookB}); err == nil || errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("create with an unreadable role: %v", err)
	}
	f.roles.fail = nil

	hook := capguard.ViewHook
	t.Cleanup(func() { capguard.ViewHook = hook })
	capguard.ViewHook = func(ctx context.Context, v, _ uuid.UUID, _ domain.CapabilitySet) (context.Context, error) {
		if v == f.bookB {
			return nil, errors.New("the database did not answer")
		}
		return ctx, nil
	}
	unavailable("folder rules")
	capguard.ViewHook = hook
	if body, err := f.svc.Feed(context.Background(), tok); err != nil || !strings.Contains(string(body), "Voo") {
		t.Fatalf("afterwards: %v", err)
	}
}

func TestCreateScope(t *testing.T) {
	f := newFixture(t)
	if _, _, err := f.svc.Create(context.Background(), f.other, "x", []uuid.UUID{f.bookA}); err == nil {
		t.Fatal("a non-member scoped a token to the book")
	}
	if _, _, err := f.svc.Create(context.Background(), f.user, "x", nil); err == nil {
		t.Fatal("no books")
	}
	for i := 0; i < domain.CalendarTokensPerUser; i++ {
		if _, _, err := f.svc.Create(context.Background(), f.user, "x", []uuid.UUID{f.bookA}); err != nil {
			t.Fatal(err)
		}
	}
	if _, _, err := f.svc.Create(context.Background(), f.user, "x", []uuid.UUID{f.bookA}); err == nil {
		t.Fatal("over the per-user cap")
	}
	for _, s := range []string{"", "lpc_", "lpk_" + strings.Repeat("a", 43), "lpc_" + strings.Repeat("*", 43), "lpc_" + strings.Repeat("a", 44)} {
		if ValidSecret(s) {
			t.Fatalf("ValidSecret(%q)", s)
		}
	}
}

func TestSettings(t *testing.T) {
	f := newFixture(t)
	v, err := f.svc.Settings(context.Background(), f.bookA)
	if err != nil || v.Timezone != "America/Sao_Paulo" || v.Daily.Folder != "Diário" || v.Daily.Format != "YYYY-MM-DD" {
		t.Fatalf("defaults: %+v %v", v, err)
	}
	tz := "Europe/Lisbon"
	v, err = f.svc.UpdateSettings(context.Background(), f.user, f.bookA, SettingsPatch{Timezone: &tz, Daily: &domain.DailySettings{Folder: "/Dias/", Format: "YYYY/MM-DD", Template: "Modelos/Dia.md"}})
	if err != nil || v.Timezone != tz || v.Daily.Folder != "Dias" || v.Daily.Format != "YYYY/MM-DD" {
		t.Fatalf("patch: %+v %v", v, err)
	}
	bad := []SettingsPatch{
		{Timezone: ptr("Mars/Olympus")},
		{Timezone: ptr("Local")},
		{Daily: &domain.DailySettings{Folder: "../fora"}},
		{Daily: &domain.DailySettings{Folder: ".lumi"}},
		{Daily: &domain.DailySettings{Format: "Diário"}},
		{Daily: &domain.DailySettings{Format: "YYYY-MM"}},
		{Daily: &domain.DailySettings{Format: "../YYYY-MM-DD"}},
		{Daily: &domain.DailySettings{Template: "../x.md"}},
	}
	for i, p := range bad {
		if _, err := f.svc.UpdateSettings(context.Background(), f.user, f.bookA, p); err == nil {
			t.Fatalf("bad patch %d accepted", i)
		}
	}
}

func ptr(s string) *string { return &s }

// Task statuses (docs/SPEC-PROJECTS.md §2): defaults in the view, a custom
// registry validated with the planners' rule, [] restores the defaults.
func TestSettingsTaskStatuses(t *testing.T) {
	f := newFixture(t)
	v, err := f.svc.Settings(context.Background(), f.bookA)
	if err != nil || v.TaskStatusesCustom || len(v.TaskStatuses) != 16 || v.TaskStatuses[2].Symbol != "/" || v.TaskStatuses[2].Type != "IN_PROGRESS" {
		t.Fatalf("defaults: %+v %v", v, err)
	}
	custom := []domain.TaskStatus{
		{Symbol: " ", Name: " Aberta ", Type: "TODO", Next: "r"},
		{Symbol: "r", Name: "Em revisão", Type: "IN_PROGRESS", Next: "x", Icon: "eye", Tone: "info"},
		{Symbol: "x", Name: "Feita", Type: "DONE", Next: " "},
	}
	v, err = f.svc.UpdateSettings(context.Background(), f.user, f.bookA, SettingsPatch{TaskStatuses: &custom})
	if err != nil || !v.TaskStatusesCustom || len(v.TaskStatuses) != 3 || v.TaskStatuses[0].Name != "Aberta" {
		t.Fatalf("custom: %+v %v", v, err)
	}
	// another field's patch keeps the registry
	tz := "Europe/Lisbon"
	if v, err = f.svc.UpdateSettings(context.Background(), f.user, f.bookA, SettingsPatch{Timezone: &tz}); err != nil || len(v.TaskStatuses) != 3 {
		t.Fatalf("kept: %+v %v", v, err)
	}
	bad := [][]domain.TaskStatus{
		{{Symbol: " ", Name: "A", Type: "TODO", Next: " "}},                                                    // no x
		{{Symbol: " ", Name: "A", Type: "TODO", Next: "x"}, {Symbol: "x", Name: "B", Type: "TODO", Next: " "}}, // x not DONE
		{{Symbol: " ", Name: "A", Type: "TODO", Next: "x"}, {Symbol: "x", Name: "B", Type: "DONE", Next: "q"}}, // next unknown
		{{Symbol: " ", Name: "A", Type: "TODO", Next: "x"}, {Symbol: "x", Name: "B", Type: "DONE", Next: " "}, {Symbol: "]", Name: "C", Type: "TODO", Next: " "}},
		{{Symbol: " ", Name: "A", Type: "TODO", Next: "x"}, {Symbol: "xy", Name: "B", Type: "DONE", Next: " "}},
		{{Symbol: " ", Name: "", Type: "TODO", Next: "x"}, {Symbol: "x", Name: "B", Type: "DONE", Next: " "}},
		{{Symbol: " ", Name: "A", Type: "WAITING", Next: "x"}, {Symbol: "x", Name: "B", Type: "DONE", Next: " "}},
		{{Symbol: " ", Name: "A", Type: "TODO", Next: "x", Icon: "<script>"}, {Symbol: "x", Name: "B", Type: "DONE", Next: " "}},
	}
	for i, ts := range bad {
		ts := ts
		if _, err := f.svc.UpdateSettings(context.Background(), f.user, f.bookA, SettingsPatch{TaskStatuses: &ts}); err == nil {
			t.Fatalf("bad registry %d accepted", i)
		}
	}
	empty := []domain.TaskStatus{}
	if v, err = f.svc.UpdateSettings(context.Background(), f.user, f.bookA, SettingsPatch{TaskStatuses: &empty}); err != nil || v.TaskStatusesCustom || len(v.TaskStatuses) != 16 {
		t.Fatalf("reset: %+v %v", v, err)
	}
}

// ---- HTTP ----------------------------------------------------------------------

func newApp(f *fixture, agent bool) (*fiber.App, *Handlers) {
	h := NewHandlers(f.svc, f.roles)
	app := fiber.New(fiber.Config{Immutable: true})
	h.RegisterPublic(app)
	authed := app.Group("/api", func(c *fiber.Ctx) error {
		uid := f.user
		if s := c.Get("X-Test-User"); s != "" {
			uid = uuid.MustParse(s)
		}
		capguard.SetUserID(c, uid)
		c.Locals("auth.user", &domain.User{ID: uid})
		if agent {
			capguard.SetAgent(c, &domain.AgentContext{})
		}
		return c.Next()
	})
	h.Register(authed)
	return app, h
}

func call(t *testing.T, app *fiber.App, method, path, body string, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := app.Test(req, -1)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

func TestHTTP(t *testing.T) {
	f := newFixture(t)
	app, h := newApp(f, false)
	resp, body := call(t, app, "POST", "/api/calendars", `{"name":"Agenda","books":["`+f.bookA.String()+`"]}`, nil)
	if resp.StatusCode != 201 {
		t.Fatalf("create: %d %s", resp.StatusCode, body)
	}
	var created struct {
		Token    string    `json:"token"`
		Path     string    `json:"path"`
		Calendar TokenView `json:"calendar"`
	}
	_ = json.Unmarshal([]byte(body), &created)
	if created.Path != "/api/calendars/"+created.Token+".ics" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("create body: %s", body)
	}
	resp, body = call(t, app, "GET", "/api/calendars", "", nil)
	if resp.StatusCode != 200 || strings.Contains(body, created.Token) || !strings.Contains(body, created.Calendar.Prefix) {
		t.Fatalf("list leaks the secret or misses the token: %s", body)
	}

	resp, body = call(t, app, "GET", created.Path, "", nil)
	if resp.StatusCode != 200 || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/calendar") ||
		resp.Header.Get("Cache-Control") != "private, max-age=300" || resp.Header.Get("Set-Cookie") != "" ||
		resp.Header.Get("Referrer-Policy") != "no-referrer" || !strings.HasPrefix(body, "BEGIN:VCALENDAR\r\n") {
		t.Fatalf("feed: %d %v %q", resp.StatusCode, resp.Header, body[:min(len(body), 80)])
	}
	etag := resp.Header.Get("ETag")
	if resp, _ = call(t, app, "GET", created.Path, "", map[string]string{"If-None-Match": etag}); resp.StatusCode != 304 {
		t.Fatalf("conditional GET: %d", resp.StatusCode)
	}
	for _, p := range []string{"/api/calendars/" + created.Token, "/api/calendars/lpc_nope.ics", "/api/calendars/" + strings.Replace(created.Token, "lpc_", "lpk_", 1) + ".ics"} {
		if resp, _ = call(t, app, "GET", p, "", nil); resp.StatusCode != 404 && resp.StatusCode != 401 {
			t.Fatalf("%s: %d", p, resp.StatusCode)
		}
	}
	// Per-token rate limit.
	h.tokRL = newWindowLimiter(1, time.Minute)
	call(t, app, "GET", created.Path, "", nil)
	if resp, _ = call(t, app, "GET", created.Path, "", nil); resp.StatusCode != 429 || resp.Header.Get("Retry-After") == "" {
		t.Fatalf("rate limit: %d", resp.StatusCode)
	}
	h.tokRL = newWindowLimiter(FeedPerTokenPerMinute, time.Minute)

	// Revoke, then the feed is gone.
	if resp, _ = call(t, app, "DELETE", "/api/calendars/"+created.Calendar.ID.String(), "", map[string]string{"X-Test-User": f.other.String()}); resp.StatusCode != 404 {
		t.Fatalf("revoke by another user: %d", resp.StatusCode)
	}
	if resp, _ = call(t, app, "DELETE", "/api/calendars/"+created.Calendar.ID.String(), "", nil); resp.StatusCode != 204 {
		t.Fatalf("revoke: %d", resp.StatusCode)
	}
	if resp, _ = call(t, app, "GET", created.Path, "", nil); resp.StatusCode != 404 {
		t.Fatalf("revoked feed: %d", resp.StatusCode)
	}

	// Settings: readers read, only vault.manage writes.
	if resp, body = call(t, app, "GET", "/api/vaults/"+f.bookB.String()+"/settings", "", nil); resp.StatusCode != 200 || !strings.Contains(body, "Europe/Lisbon") {
		t.Fatalf("settings get: %d %s", resp.StatusCode, body)
	}
	if resp, _ = call(t, app, "PATCH", "/api/vaults/"+f.bookB.String()+"/settings", `{"timezone":"UTC"}`, nil); resp.StatusCode != 403 {
		t.Fatalf("viewer patched settings: %d", resp.StatusCode)
	}
	f.roles.set(f.bookA, f.user, "Admin")
	if resp, body = call(t, app, "PATCH", "/api/vaults/"+f.bookA.String()+"/settings", `{"daily":{"folder":"Dias","format":"DD-MM-YYYY"}}`, nil); resp.StatusCode != 200 || !strings.Contains(body, `"folder":"Dias"`) {
		t.Fatalf("admin patch: %d %s", resp.StatusCode, body)
	}
	if resp, _ = call(t, app, "PATCH", "/api/vaults/"+f.bookA.String()+"/settings", `{"timezone":"UTC","extra":1}`, nil); resp.StatusCode != 400 {
		t.Fatalf("unknown field: %d", resp.StatusCode)
	}
}

// An `lpk_` agent token never reaches the calendar token routes.
func TestHTTP_AgentRefused(t *testing.T) {
	f := newFixture(t)
	app, _ := newApp(f, true)
	for _, r := range [][2]string{{"GET", "/api/calendars"}, {"POST", "/api/calendars"}, {"DELETE", "/api/calendars/" + uuid.NewString()}, {"PATCH", "/api/vaults/" + f.bookA.String() + "/settings"}} {
		resp, body := call(t, app, r[0], r[1], `{"books":["`+f.bookA.String()+`"]}`, nil)
		if resp.StatusCode != 403 || !strings.Contains(body, "agent_forbidden") {
			t.Fatalf("%s %s: %d %s", r[0], r[1], resp.StatusCode, body)
		}
	}
}

// Templates folder and folder rules (SPEC-TEMPLATES §3): validated by the
// shared spec code, normalised, the whole list replaced.
func TestSettingsTemplatesRules(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	v, err := f.svc.Settings(ctx, f.bookA)
	if err != nil || v.Templates.Folder != "Modelos" || v.Rules == nil || len(v.Rules) != 0 {
		t.Fatalf("defaults: %+v %v", v, err)
	}
	rules := []domain.FolderRule{
		{Folder: "/Projetos/", Template: "Modelos/Projeto", Name: "{{date:YYYY-MM-DD}} {{title}}"},
		{Folder: "Inbox", PromoteTarget: true},
	}
	v, err = f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{Templates: &domain.TemplatesSettings{Folder: "_tpl/"}, Rules: &rules})
	if err != nil || v.Templates.Folder != "_tpl" || len(v.Rules) != 2 || v.Rules[0].Folder != "Projetos" || v.Rules[0].Template != "Modelos/Projeto.md" {
		t.Fatalf("patch: %+v %v", v, err)
	}
	// A daily-only patch keeps the rules.
	if v, err = f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{Timezone: ptr("UTC")}); err != nil || len(v.Rules) != 2 {
		t.Fatalf("keep: %+v %v", v, err)
	}
	many := make([]domain.FolderRule, 51)
	for i := range many {
		many[i] = domain.FolderRule{Folder: "r" + string(rune('a'+i%26)) + string(rune('a'+i/26))}
	}
	bad := []SettingsPatch{
		{Rules: &[]domain.FolderRule{{Folder: "../fora"}}},
		{Rules: &[]domain.FolderRule{{Folder: "A"}, {Folder: "A/"}}},
		{Rules: &[]domain.FolderRule{{Folder: "A", Template: "../x.md"}}},
		{Rules: &[]domain.FolderRule{{Folder: "A", Kind: "canvas", Template: "T.md"}}},
		{Rules: &[]domain.FolderRule{{Folder: "A", PromoteTarget: true}, {Folder: "B", PromoteTarget: true}}},
		{Rules: &many},
		{Templates: &domain.TemplatesSettings{Folder: ".lumi"}},
	}
	for i, p := range bad {
		if _, err := f.svc.UpdateSettings(ctx, f.user, f.bookA, p); err == nil {
			t.Fatalf("bad patch %d accepted", i)
		}
	}
	// An empty list clears the rules.
	if v, err = f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{Rules: &[]domain.FolderRule{}}); err != nil || len(v.Rules) != 0 || v.Templates.Folder != "_tpl" {
		t.Fatalf("clear: %+v %v", v, err)
	}
}

// fakeUsage answers the issue index questions of a settings change.
type fakeUsage struct {
	status, typ []string
	v1          int
}

func (u fakeUsage) IssueFieldValues(_ context.Context, _ uuid.UUID, field string) ([]string, error) {
	if field == "status" {
		return u.status, nil
	}
	return u.typ, nil
}
func (u fakeUsage) V1ProjectCount(context.Context, uuid.UUID) (int, error) { return u.v1, nil }

// Projects v2 settings (docs/SPEC-PROJECTS-V2.md §4, §9): defaults in the
// view, validated registries, key prefix, folders, the model switch and the
// server-owned issues.seq.
func TestSettingsProjectsV2(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.svc.SetProjectsUsage(fakeUsage{})
	v, err := f.svc.Settings(ctx, f.bookA)
	if err != nil || v.Projects.Model != 1 || v.Projects.Folders.Issues != "Issues" || v.Projects.Folders.Projects != "Projetos" ||
		v.Issues.Prefix != "ISS" || v.Issues.Seq != 0 || v.IssueStatusesCustom || len(v.IssueStatuses) != 6 || v.IssueTypesCustom || len(v.IssueTypes) != 5 {
		t.Fatalf("defaults: %+v %v", v, err)
	}
	two, one := 2, 1
	v, err = f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{
		Projects: &ProjectsPatch{Model: &two, Overview: ptrBool(true), Folders: &domain.ProjectFolders{Issues: "/Tickets/"}},
		Issues:   &IssuesPatch{Prefix: ptr("LUMI")},
	})
	if err != nil || v.Projects.Model != 2 || !v.Projects.Overview || v.Projects.Folders.Issues != "Tickets" || v.Projects.Folders.Cycles != "Ciclos" || v.Issues.Prefix != "LUMI" {
		t.Fatalf("patch: %+v %v", v, err)
	}
	// the counter is the server's: raised, never lowered, never patched
	if err := f.svc.RaiseIssueSeq(ctx, f.bookA, 41); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.RaiseIssueSeq(ctx, f.bookA, 7); err != nil {
		t.Fatal(err)
	}
	if v, _ = f.svc.Settings(ctx, f.bookA); v.Issues.Seq != 41 || v.Issues.Prefix != "LUMI" {
		t.Fatalf("seq %+v", v.Issues)
	}
	seq := 3
	if _, err := f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{Issues: &IssuesPatch{Seq: &seq}}); err == nil {
		t.Fatal("issues.seq was patched")
	}
	if v, _ = f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{Issues: &IssuesPatch{Prefix: ptr("WEB")}}); v.Issues.Seq != 41 || v.Issues.Prefix != "WEB" {
		t.Fatalf("a prefix patch dropped the counter: %+v", v.Issues)
	}
	for i, p := range []SettingsPatch{
		{Issues: &IssuesPatch{Prefix: ptr("lumi")}},
		{Issues: &IssuesPatch{Prefix: ptr("1AB")}},
		{Issues: &IssuesPatch{Prefix: ptr("TOOLONGPREFIX")}},
		{Projects: &ProjectsPatch{Folders: &domain.ProjectFolders{Issues: "../fora"}}},
		{Projects: &ProjectsPatch{Folders: &domain.ProjectFolders{Cycles: ".lumi"}}},
		{Projects: &ProjectsPatch{Model: ptrInt(3)}},
	} {
		if _, err := f.svc.UpdateSettings(ctx, f.user, f.bookA, p); err == nil {
			t.Errorf("bad patch %d accepted", i)
		}
	}
	// back to model 1 is always allowed; model 2 is refused while v1 projects remain
	if _, err := f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{Projects: &ProjectsPatch{Model: &one}}); err != nil {
		t.Fatal(err)
	}
	f.svc.SetProjectsUsage(fakeUsage{v1: 2})
	if _, err := f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{Projects: &ProjectsPatch{Model: &two}}); err == nil {
		t.Fatal("model 2 accepted with v1 projects left")
	}
}

func ptrBool(b bool) *bool { return &b }
func ptrInt(i int) *int    { return &i }

// The two registries: validated like task_statuses, [] restores the
// defaults, and dropping an id that issues use is 409 in_use unless forced.
func TestSettingsIssueRegistries(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	custom := []domain.IssueStatus{
		{ID: "backlog", Name: " Backlog ", Category: "backlog", Default: true},
		{ID: "todo", Name: "A fazer", Category: "todo"},
		{ID: "review", Name: "Revisão", Category: "active", Icon: "eye", Tone: "info"},
		{ID: "done", Name: "Feito", Category: "done"},
	}
	v, err := f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{IssueStatuses: &custom})
	if err != nil || !v.IssueStatusesCustom || len(v.IssueStatuses) != 4 || v.IssueStatuses[0].Name != "Backlog" {
		t.Fatalf("custom statuses: %+v %v", v, err)
	}
	types := []domain.IssueType{{ID: "epic", Name: "Épico", Level: 0}, {ID: "task", Name: "Tarefa", Level: 1, Default: true}}
	if v, err = f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{IssueTypes: &types}); err != nil || !v.IssueTypesCustom || len(v.IssueTypes) != 2 {
		t.Fatalf("custom types: %+v %v", v, err)
	}
	bad := [][]domain.IssueStatus{
		{{ID: "a", Name: "A", Category: "todo", Default: true}},                                                        // one entry
		{{ID: "a", Name: "A", Category: "todo", Default: true}, {ID: "b", Name: "B", Category: "active"}},              // no done
		{{ID: "a", Name: "A", Category: "todo", Default: true}, {ID: "a", Name: "B", Category: "done"}},                // duplicate id
		{{ID: "a", Name: "A", Category: "todo"}, {ID: "b", Name: "B", Category: "done"}},                               // no default
		{{ID: "a", Name: "A", Category: "later", Default: true}, {ID: "b", Name: "B", Category: "done"}},               // unknown category
		{{ID: "A B", Name: "A", Category: "todo", Default: true}, {ID: "b", Name: "B", Category: "done"}},              // bad id
		{{ID: "a", Name: "A", Category: "todo", Default: true, Icon: "a\x01"}, {ID: "b", Name: "B", Category: "done"}}, // control character in the icon
	}
	for i, l := range bad {
		l := l
		if _, err := f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{IssueStatuses: &l}); err == nil {
			t.Errorf("bad statuses %d accepted", i)
		}
	}
	for i, l := range [][]domain.IssueType{
		{{ID: "a", Name: "A", Level: 4, Default: true}},
		{{ID: "a", Name: "A", Level: 1}},
		{{ID: "a", Name: "A", Level: 1, Default: true}, {ID: "b", Name: "B", Level: 1, Default: true}},
	} {
		l := l
		if _, err := f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{IssueTypes: &l}); err == nil {
			t.Errorf("bad types %d accepted", i)
		}
	}

	// in use: removing `review` while issues use it
	f.svc.SetProjectsUsage(fakeUsage{status: []string{"review", "review", "done"}, typ: []string{"epic", "bug"}})
	without := []domain.IssueStatus{custom[0], custom[1], custom[3]}
	_, err = f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{IssueStatuses: &without})
	var inUse *InUseError
	if !errors.As(err, &inUse) || inUse.InUse["review"] != 2 || inUse.Field != "status" {
		t.Fatalf("want in_use {review: 2}, got %v", err)
	}
	// the HTTP answer is 409 {in_use}
	f.roles.set(f.bookA, f.user, "Admin")
	app, _ := newApp(f, false)
	body, _ := json.Marshal(map[string]any{"issue_statuses": without})
	resp, raw := call(t, app, "PATCH", "/api/vaults/"+f.bookA.String()+"/settings", string(body), nil)
	var out struct {
		Error string         `json:"error"`
		InUse map[string]int `json:"in_use"`
	}
	_ = json.Unmarshal([]byte(raw), &out)
	if resp.StatusCode != 409 || out.Error != "in_use" || out.InUse["review"] != 2 {
		t.Fatalf("http: %d %s", resp.StatusCode, raw)
	}
	// force goes through; restoring the defaults checks too (the type "bug" is a default id)
	forced := SettingsPatch{IssueStatuses: &without, Force: true}
	if v, err = f.svc.UpdateSettings(ctx, f.user, f.bookA, forced); err != nil || len(v.IssueStatuses) != 3 {
		t.Fatalf("force: %+v %v", v, err)
	}
	// types: "epic" is kept, "bug" was never in the custom registry; reset to defaults keeps both
	empty := []domain.IssueType{}
	if v, err = f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{IssueTypes: &empty}); err != nil || v.IssueTypesCustom || len(v.IssueTypes) != 5 {
		t.Fatalf("reset types: %+v %v", v, err)
	}
	// removing the last custom `task` entry for one without `epic` while epics exist
	noEpic := []domain.IssueType{{ID: "task", Name: "Tarefa", Level: 2, Default: true}}
	_, err = f.svc.UpdateSettings(ctx, f.user, f.bookA, SettingsPatch{IssueTypes: &noEpic})
	if !errors.As(err, &inUse) || inUse.InUse["epic"] != 1 || inUse.Field != "type" {
		t.Fatalf("want in_use {epic: 1}, got %v", err)
	}
}

type fakeOverview struct{ calls int }

func (o *fakeOverview) EnsureOverview(context.Context, uuid.UUID, uuid.UUID) error {
	o.calls++
	return nil
}

// Enabling the overview on a model-2 book asks for the overview note
// (LUMI-101); nothing else in a patch does.
func TestSettingsOverviewEnsuresTheNote(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.svc.SetProjectsUsage(fakeUsage{})
	o := &fakeOverview{}
	f.svc.SetOverviewEnsurer(o)
	two := 2
	up := func(p SettingsPatch) {
		t.Helper()
		if _, err := f.svc.UpdateSettings(ctx, f.user, f.bookA, p); err != nil {
			t.Fatal(err)
		}
	}
	up(SettingsPatch{Projects: &ProjectsPatch{Overview: ptrBool(true)}}) // model 1: no overview exists yet
	if o.calls != 0 {
		t.Fatalf("model 1 asked for the note: %d", o.calls)
	}
	up(SettingsPatch{Projects: &ProjectsPatch{Model: &two}}) // the book moves to model 2 with the overview on
	if o.calls != 1 {
		t.Fatalf("model switch with the overview on: %d", o.calls)
	}
	up(SettingsPatch{Issues: &IssuesPatch{Prefix: ptr("LUMI")}})
	up(SettingsPatch{Projects: &ProjectsPatch{Overview: ptrBool(false)}})
	if o.calls != 1 {
		t.Fatalf("unrelated or disabling patches asked: %d", o.calls)
	}
	up(SettingsPatch{Projects: &ProjectsPatch{Overview: ptrBool(true)}})
	if o.calls != 2 {
		t.Fatalf("enabling: %d", o.calls)
	}
}

type tokensAway struct{ *memStore }

func (tokensAway) CalendarTokenByHash(context.Context, string) (domain.CalendarToken, error) {
	return domain.CalendarToken{}, errors.New("connection refused")
}

// A failed read is not a revoked address: a calendar app may drop the feed.
func TestResolve_FailedReadIsNotNotFound(t *testing.T) {
	f := newFixture(t)
	secret, _, err := f.svc.Create(context.Background(), f.user, "x", []uuid.UUID{f.bookA})
	if err != nil {
		t.Fatal(err)
	}
	f.svc.store = tokensAway{newMemStore()}
	if _, err := f.svc.Resolve(context.Background(), secret); err == nil || errors.Is(err, domain.ErrNotFound) {
		t.Errorf("resolve: %v", err)
	}
}
