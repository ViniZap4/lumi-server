package access

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// fakeStore is an in-memory Store counting reads.
type fakeStore struct {
	mu     sync.Mutex
	snap   *Snapshot
	books  map[uuid.UUID]*Book
	direct map[uuid.UUID]map[uuid.UUID]domain.Role // vault → user → role
	reads  atomic.Int64
}

func newFakeStore() *fakeStore {
	return &fakeStore{
		snap: &Snapshot{OrgRoles: map[uuid.UUID]string{}, Groups: map[uuid.UUID]*Group{},
			Memberships: map[uuid.UUID]map[uuid.UUID]string{}},
		books:  map[uuid.UUID]*Book{},
		direct: map[uuid.UUID]map[uuid.UUID]domain.Role{},
	}
}

func (f *fakeStore) LoadSnapshot(context.Context) (*Snapshot, error) {
	f.reads.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := *f.snap
	cp.OrgRoles = map[uuid.UUID]string{}
	for k, v := range f.snap.OrgRoles {
		cp.OrgRoles[k] = v
	}
	cp.Memberships = map[uuid.UUID]map[uuid.UUID]string{}
	for u, gs := range f.snap.Memberships {
		m := map[uuid.UUID]string{}
		for g, r := range gs {
			m[g] = r
		}
		cp.Memberships[u] = m
	}
	cp.Groups = map[uuid.UUID]*Group{}
	for k, v := range f.snap.Groups {
		g := *v
		cp.Groups[k] = &g
	}
	return &cp, nil
}

func (f *fakeStore) LoadBooks(_ context.Context, ids []uuid.UUID) (map[uuid.UUID]*Book, error) {
	f.reads.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[uuid.UUID]*Book{}
	for _, id := range ids {
		if b := f.books[id]; b != nil {
			cp := *b
			cp.Grants = append([]Grant(nil), b.Grants...)
			out[id] = &cp
		}
	}
	return out, nil
}

func (f *fakeStore) DirectRole(_ context.Context, v, u uuid.UUID) (domain.Role, error) {
	f.reads.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if r, ok := f.direct[v][u]; ok {
		return r, nil
	}
	return domain.Role{}, domain.ErrNotFound
}

func (f *fakeStore) DirectRoles(_ context.Context, v uuid.UUID) (map[uuid.UUID]domain.Role, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[uuid.UUID]domain.Role{}
	for u, r := range f.direct[v] {
		out[u] = r
	}
	return out, nil
}

func (f *fakeStore) BooksDirectRoles(_ context.Context, ids []uuid.UUID) (map[uuid.UUID]map[uuid.UUID]domain.Role, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[uuid.UUID]map[uuid.UUID]domain.Role{}
	for _, id := range ids {
		m := map[uuid.UUID]domain.Role{}
		for u, r := range f.direct[id] {
			m[u] = r
		}
		out[id] = m
	}
	return out, nil
}

func (f *fakeStore) UserDirectRoles(_ context.Context, u uuid.UUID) (map[uuid.UUID]domain.Role, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := map[uuid.UUID]domain.Role{}
	for v, m := range f.direct {
		if r, ok := m[u]; ok {
			out[v] = r
		}
	}
	return out, nil
}

func (f *fakeStore) CandidateBooks(_ context.Context, user uuid.UUID, groups, ancestors, owned []uuid.UUID, org bool) ([]uuid.UUID, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	in := func(ids []uuid.UUID, id uuid.UUID) bool {
		for _, x := range ids {
			if x == id {
				return true
			}
		}
		return false
	}
	var out []uuid.UUID
	for id, b := range f.books {
		ok := b.Owner == user
		if _, m := f.direct[id][user]; m {
			ok = true
		}
		for _, g := range b.Grants {
			switch g.SubjectKind {
			case "org":
				ok = ok || org
			case "group":
				ok = ok || in(groups, g.SubjectID) || (!g.NoInherit && in(ancestors, g.SubjectID))
			}
		}
		if b.OwnerGroup != nil && in(owned, *b.OwnerGroup) {
			ok = true
		}
		if ok {
			out = append(out, id)
		}
	}
	return out, nil
}

func seedRoles(vault uuid.UUID) map[uuid.UUID]domain.Role {
	mk := func(name string, caps ...domain.Capability) domain.Role {
		return domain.Role{ID: uuid.New(), VaultID: vault, Name: name, Capabilities: caps, IsSeed: true}
	}
	out := map[uuid.UUID]domain.Role{}
	for _, r := range []domain.Role{
		mk("Admin", domain.CapAll),
		mk("Editor", domain.CapNoteRead, domain.CapNoteCreate, domain.CapNoteEdit, domain.CapNoteDelete, domain.CapNoteMove, domain.CapNoteComment, domain.CapVaultExport),
		mk("Viewer", domain.CapNoteRead, domain.CapVaultExport),
	} {
		out[r.ID] = r
	}
	return out
}

func roleNamed(b *Book, name string) domain.Role {
	for _, r := range b.Roles {
		if r.Name == name {
			return r
		}
	}
	panic(name)
}

// fixture: an org, group parent > child, a standard book granted to
// parent as Editor, a user in child.
type fixture struct {
	store         *fakeStore
	r             *Resolver
	owner, user   uuid.UUID
	parent, child uuid.UUID
	book          uuid.UUID
}

func newFixture(t testing.TB) *fixture {
	f := &fixture{store: newFakeStore(), owner: uuid.New(), user: uuid.New(), parent: uuid.New(), child: uuid.New(), book: uuid.New()}
	s := f.store
	s.snap.Exists = true
	s.snap.OrgRoles[f.owner] = OrgOwner
	s.snap.OrgRoles[f.user] = OrgMember
	s.snap.Groups[f.parent] = &Group{ID: f.parent, Slug: "eng", Name: "Eng", Depth: 1}
	p := f.parent
	s.snap.Groups[f.child] = &Group{ID: f.child, Slug: "backend", Name: "Backend", ParentID: &p, Depth: 2}
	s.snap.Memberships[f.user] = map[uuid.UUID]string{f.child: GroupMember}
	b := &Book{ID: f.book, Kind: domain.KindStandard, Owner: f.owner, Roles: seedRoles(f.book)}
	b.Grants = []Grant{{ID: uuid.New(), SubjectKind: "group", SubjectID: f.parent, RoleID: roleNamed(b, "Editor").ID}}
	s.books[f.book] = b
	s.direct[f.book] = map[uuid.UUID]domain.Role{f.owner: roleNamed(b, "Admin")}
	f.r = NewResolver(s)
	return f
}

func TestResolver_SubGroupInheritsEditor(t *testing.T) {
	f := newFixture(t)
	role, err := f.r.RoleForUser(context.Background(), f.book, f.user)
	if err != nil {
		t.Fatal(err)
	}
	if !role.Capabilities.Has(domain.CapNoteEdit) || role.Access == nil || role.Access.Level != "edit" {
		t.Fatalf("sub-group member should edit: %+v %+v", role, role.Access)
	}
	if len(role.Access.Via) != 1 || role.Access.Via[0] != "group:eng" {
		t.Fatalf("via = %v", role.Access.Via)
	}
}

func TestResolver_NoOrgKeepsDirectRole(t *testing.T) {
	s := newFakeStore()
	owner, book := uuid.New(), uuid.New()
	b := &Book{ID: book, Kind: domain.KindStandard, Owner: owner, Roles: seedRoles(book)}
	s.books[book] = b
	admin := roleNamed(b, "Admin")
	s.direct[book] = map[uuid.UUID]domain.Role{owner: admin}
	r := NewResolver(s)
	got, err := r.RoleForUser(context.Background(), book, owner)
	if err != nil {
		t.Fatal(err)
	}
	if got.ID != admin.ID || got.Name != "Admin" || len(got.Capabilities) != 1 || got.Access == nil || got.Access.Org {
		t.Fatalf("compat role changed: %+v", got)
	}
	if _, err := r.RoleForUser(context.Background(), book, uuid.New()); err == nil {
		t.Fatal("stranger must not resolve")
	}
}

func TestResolver_CacheOnlyWhileHealthy(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	if _, err := f.r.RoleForUser(ctx, f.book, f.user); err != nil {
		t.Fatal(err)
	}
	before := f.store.reads.Load()
	_, _ = f.r.RoleForUser(ctx, f.book, f.user)
	if f.store.reads.Load() == before {
		t.Fatal("unhealthy resolver must not cache")
	}
	f.r.SetHealthy(true)
	_, _ = f.r.RoleForUser(ctx, f.book, f.user)
	before = f.store.reads.Load()
	for i := 0; i < 10; i++ {
		_, _ = f.r.RoleForUser(ctx, f.book, f.user)
	}
	if f.store.reads.Load() != before {
		t.Fatalf("warm cache read the store %d times", f.store.reads.Load()-before)
	}
	// Losing the listener drops the cache at once.
	f.r.SetHealthy(false)
	_, _ = f.r.RoleForUser(ctx, f.book, f.user)
	if f.store.reads.Load() == before {
		t.Fatal("cache must be bypassed when unhealthy")
	}
}

func TestResolver_InvalidationRevokes(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	f.r.SetHealthy(true)
	if _, err := f.r.RoleForUser(ctx, f.book, f.user); err != nil {
		t.Fatal(err)
	}
	// Remove the user from the group; the notification flushes all.
	f.store.mu.Lock()
	delete(f.store.snap.Memberships, f.user)
	f.store.mu.Unlock()
	if _, err := f.r.RoleForUser(ctx, f.book, f.user); err != nil {
		t.Fatal("before invalidation the cached answer stands (bounded by the listener)")
	}
	f.r.InvalidateAll()
	if _, err := f.r.RoleForUser(ctx, f.book, f.user); err == nil {
		t.Fatal("after invalidation the user must lose the book")
	}
}

func TestResolver_TTLBackstop(t *testing.T) {
	f := newFixture(t)
	ctx := context.Background()
	now := time.Now()
	f.r.now = func() time.Time { return now }
	f.r.SetHealthy(true)
	_, _ = f.r.RoleForUser(ctx, f.book, f.user)
	f.store.mu.Lock()
	delete(f.store.snap.Memberships, f.user)
	f.store.mu.Unlock()
	now = now.Add(DefaultTTL + time.Second)
	if _, err := f.r.RoleForUser(ctx, f.book, f.user); err == nil {
		t.Fatal("an entry older than the TTL must be re-read")
	}
}

// slowStore blocks LoadSnapshot until released, to race an invalidation
// against an in-flight resolve.
type slowStore struct {
	*fakeStore
	gate chan struct{}
	hold atomic.Bool
}

func (s *slowStore) LoadSnapshot(ctx context.Context) (*Snapshot, error) {
	snap, err := s.fakeStore.LoadSnapshot(ctx)
	if s.hold.Load() {
		<-s.gate
	}
	return snap, err
}

func TestResolver_InflightResultNotCachedAfterInvalidation(t *testing.T) {
	f := newFixture(t)
	ss := &slowStore{fakeStore: f.store, gate: make(chan struct{})}
	r := NewResolver(ss)
	r.SetHealthy(true)
	ss.hold.Store(true)
	done := make(chan error, 1)
	go func() {
		_, err := r.RoleForUser(context.Background(), f.book, f.user)
		done <- err
	}()
	time.Sleep(20 * time.Millisecond)
	// The change lands while the old snapshot is in flight.
	f.store.mu.Lock()
	delete(f.store.snap.Memberships, f.user)
	f.store.mu.Unlock()
	r.InvalidateAll()
	ss.hold.Store(false)
	close(ss.gate)
	<-done
	if _, err := r.RoleForUser(context.Background(), f.book, f.user); err == nil {
		t.Fatal("a result computed before the invalidation must not be cached")
	}
}

func TestPropagator_RoutesNotifications(t *testing.T) {
	f := newFixture(t)
	hooks := &recHooks{}
	p := NewPropagator(f.r, hooks, hooks)
	p.debounce = time.Millisecond
	p.Notify("m:" + f.book.String() + ":" + f.user.String())
	p.Notify("garbage")
	waitFor(t, func() bool { return hooks.count("all") == 1 })
	p.Notify("v:" + f.book.String())
	waitFor(t, func() bool { return hooks.count("vault") == 1 })
	p.Notify("m:" + f.book.String() + ":" + f.user.String())
	waitFor(t, func() bool { return hooks.count("user") == 1 && hooks.count("member") == 1 })
}

type recHooks struct {
	mu  sync.Mutex
	got []string
}

func (h *recHooks) add(s string) { h.mu.Lock(); h.got = append(h.got, s); h.mu.Unlock() }
func (h *recHooks) count(s string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, g := range h.got {
		if g == s {
			n++
		}
	}
	return n
}
func (h *recHooks) AccessChanged(uuid.UUID, ...uuid.UUID) { h.add("member") }
func (h *recHooks) VaultAccessChanged(uuid.UUID)          { h.add("vault-feed") }
func (h *recHooks) AccessRecheckAll()                     { h.add("all-feed") }
func (h *recHooks) RevalidateUser(uuid.UUID)              { h.add("user") }
func (h *recHooks) RevalidateVault(uuid.UUID)             { h.add("vault") }
func (h *recHooks) RevalidateAll()                        { h.add("all") }

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(2 * time.Millisecond)
	}
	t.Fatal("condition not met")
}

// ---- performance (docs/PERF-BUDGETS.md: p99 < 1 ms warm; matrix < 300 ms) ----

// bigFixture: 5 000 users, 1 000 books, 50 groups in a tree of depth 3;
// every book has 3 group grants and an org grant on every 10th.
func bigFixture(tb testing.TB) (*fakeStore, []uuid.UUID, []uuid.UUID) {
	s := newFakeStore()
	s.snap.Exists = true
	groups := make([]uuid.UUID, 50)
	for i := range groups {
		groups[i] = uuid.New()
		g := &Group{ID: groups[i], Slug: fmt.Sprintf("g%02d", i), Name: fmt.Sprintf("G%d", i), Depth: 1}
		if i >= 5 {
			p := groups[i/5-1]
			g.ParentID = &p
			g.Depth = s.snap.Groups[p].Depth + 1
		}
		s.snap.Groups[groups[i]] = g
	}
	users := make([]uuid.UUID, 5000)
	for i := range users {
		users[i] = uuid.New()
		s.snap.OrgRoles[users[i]] = OrgMember
		s.snap.Memberships[users[i]] = map[uuid.UUID]string{groups[i%50]: GroupMember, groups[(i*7)%50]: GroupMember}
	}
	books := make([]uuid.UUID, 1000)
	for i := range books {
		id := uuid.New()
		books[i] = id
		b := &Book{ID: id, Kind: domain.KindStandard, Owner: users[i%len(users)], Roles: seedRoles(id)}
		for k := 0; k < 3; k++ {
			b.Grants = append(b.Grants, Grant{ID: uuid.New(), SubjectKind: "group", SubjectID: groups[(i+k*17)%50], RoleID: roleNamed(b, "Viewer").ID})
		}
		if i%10 == 0 {
			b.Grants = append(b.Grants, Grant{ID: uuid.New(), SubjectKind: "org", RoleID: roleNamed(b, "Viewer").ID})
		}
		s.books[id] = b
		s.direct[id] = map[uuid.UUID]domain.Role{b.Owner: roleNamed(b, "Admin")}
	}
	return s, users, books
}

func TestPerf_WarmResolveP99(t *testing.T) {
	if testing.Short() {
		t.Skip("perf")
	}
	s, users, books := bigFixture(t)
	r := NewResolver(s)
	r.SetHealthy(true)
	ctx := context.Background()
	pairs := 2000
	for i := 0; i < pairs; i++ {
		_, _ = r.Effective(ctx, books[i%len(books)], users[(i*13)%len(users)])
	}
	lat := make([]time.Duration, 0, pairs*5)
	for k := 0; k < 5; k++ {
		for i := 0; i < pairs; i++ {
			t0 := time.Now()
			_, _ = r.Effective(ctx, books[i%len(books)], users[(i*13)%len(users)])
			lat = append(lat, time.Since(t0))
		}
	}
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	p99 := lat[len(lat)*99/100]
	t.Logf("warm resolve p99 = %v", p99)
	if p99 > time.Millisecond && !raceEnabled {
		t.Fatalf("warm p99 %v exceeds 1 ms", p99)
	}
}

func TestPerf_MatrixAllUsersAllBooks(t *testing.T) {
	if testing.Short() {
		t.Skip("perf")
	}
	s, _, books := bigFixture(t)
	r := NewResolver(s)
	r.SetHealthy(true)
	ctx := context.Background()
	snap, _ := r.Snapshot(ctx)
	bs, _ := r.Books(ctx, books)
	list := make([]*Book, 0, len(bs))
	for _, b := range bs {
		list = append(list, b)
	}
	direct, _ := s.BooksDirectRoles(ctx, books)
	best := time.Hour
	var rows int
	for k := 0; k < 3; k++ {
		t0 := time.Now()
		rows = len(MatrixAll(snap, list, direct, nil))
		if d := time.Since(t0); d < best {
			best = d
		}
	}
	t.Logf("matrix 5000 users × 1000 books: %d rows in %v", rows, best)
	if best > 300*time.Millisecond && !raceEnabled {
		t.Fatalf("matrix took %v, budget 300 ms", best)
	}
}

// TestMatrixAll_MatchesResolve holds the bulk matrix to Resolve on every
// pair of a mixed fixture (kinds, ceilings, no_inherit, owners).
func TestMatrixAll_MatchesResolve(t *testing.T) {
	s, users, books := bigFixture(t)
	users = users[:300]
	books = books[:120]
	// Mix kinds and ceilings in.
	for i, id := range books {
		b := s.books[id]
		switch i % 6 {
		case 1:
			b.Kind = domain.KindPersonal
			s.direct[id][users[(i+1)%len(users)]] = roleNamed(b, "Editor") // ignored
		case 2:
			b.ReadOnly = true
		case 3:
			b.Archived = true
		case 4:
			b.Kind = domain.KindGroup
			var g uuid.UUID
			for gid := range s.snap.Groups {
				g = gid
				break
			}
			b.OwnerGroup = &g
			s.snap.Memberships[users[i%len(users)]][g] = GroupOwner
		case 5:
			if len(b.Grants) > 0 {
				b.Grants[0].NoInherit = true
			}
			s.direct[id][users[(i+2)%len(users)]] = roleNamed(b, "Viewer")
		}
	}
	snap, _ := s.LoadSnapshot(context.Background())
	list := make([]*Book, 0, len(books))
	for _, id := range books {
		list = append(list, s.books[id])
	}
	inUsers := map[uuid.UUID]bool{}
	for _, u := range users {
		inUsers[u] = true
	}
	got := MatrixAll(snap, list, s.direct, inUsers)
	var want []MatrixRow
	for _, b := range list {
		for _, u := range users {
			var d *domain.Role
			if role, ok := s.direct[b.ID][u]; ok {
				d = &role
			}
			if mr, ok := row(u, b.ID, Resolve(snap, b, u, d, false)); ok {
				want = append(want, mr)
			}
		}
	}
	sortRows(want)
	if len(got) != len(want) {
		t.Fatalf("rows: bulk %d, resolve %d", len(got), len(want))
	}
	for i := range got {
		g, w := got[i], want[i]
		if g.UserID != w.UserID || g.VaultID != w.VaultID || g.Level != w.Level ||
			fmt.Sprint(g.Via) != fmt.Sprint(w.Via) || fmt.Sprint(g.Ceilings) != fmt.Sprint(w.Ceilings) {
			t.Fatalf("row %d: bulk %+v, resolve %+v", i, g, w)
		}
	}
}

func BenchmarkResolveWarm(b *testing.B) {
	s, users, books := bigFixture(b)
	r := NewResolver(s)
	r.SetHealthy(true)
	ctx := context.Background()
	for i := 0; i < 1000; i++ {
		_, _ = r.Effective(ctx, books[i%len(books)], users[i%len(users)])
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = r.Effective(ctx, books[i%1000%len(books)], users[i%1000%len(users)])
	}
}

func BenchmarkResolveCold(b *testing.B) {
	s, users, books := bigFixture(b)
	snap, _ := s.LoadSnapshot(context.Background())
	bk := s.books
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		book := bk[books[i%len(books)]]
		_ = Resolve(snap, book, users[i%len(users)], nil, false)
	}
}
