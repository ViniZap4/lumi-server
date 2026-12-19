package federation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/files"
	lfs "github.com/ViniZap4/lumi-server/internal/storage/fs"
)

// Harness of the attachment tests (E10a): each relay side gets a real
// files.Service over a temp book, an in-memory FileLinkStore and a
// partial dir under t.TempDir() (never ~/.config/lumi).

// ---- in-memory store -------------------------------------------------------------------

type memFileStore struct {
	mu       sync.Mutex
	rows     map[string]FileLink // fed|dir|path
	refs     map[uuid.UUID][]NoteRef
	fedVault map[uuid.UUID]uuid.UUID
	fedPeer  map[uuid.UUID]string
	failDel  bool // DeleteFileLinksFor fails (sweep retry test)
	failRow  bool // DeleteFileLink fails (held release test)
}

func newMemFileStore() *memFileStore {
	return &memFileStore{rows: map[string]FileLink{}, refs: map[uuid.UUID][]NoteRef{},
		fedVault: map[uuid.UUID]uuid.UUID{}, fedPeer: map[uuid.UUID]string{}}
}

func rowKey(fed uuid.UUID, dir, p string) string { return fed.String() + "|" + dir + "|" + p }

func (m *memFileStore) register(fed, vault uuid.UUID, peer string) {
	m.mu.Lock()
	m.fedVault[fed], m.fedPeer[fed] = vault, peer
	m.mu.Unlock()
}

func (m *memFileStore) FileLinks(_ context.Context, fed uuid.UUID, dir string) ([]FileLink, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []FileLink
	for _, r := range m.rows {
		if r.FederationID == fed && r.Direction == dir {
			out = append(out, r)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

func (m *memFileStore) row(fed uuid.UUID, dir, p string) (FileLink, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.rows[rowKey(fed, dir, p)]
	return r, ok
}

func (m *memFileStore) UpsertFileLinks(_ context.Context, rows []FileLink) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range rows {
		m.rows[rowKey(r.FederationID, r.Direction, r.Path)] = r
	}
	return nil
}

func (m *memFileStore) DeleteFileLink(_ context.Context, fed uuid.UUID, dir, p string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failRow {
		return os.ErrPermission
	}
	delete(m.rows, rowKey(fed, dir, p))
	return nil
}

func (m *memFileStore) DeleteFileLinksFor(_ context.Context, fed uuid.UUID, dir string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.failDel {
		return os.ErrPermission
	}
	for k, r := range m.rows {
		if r.FederationID == fed && r.Direction == dir {
			delete(m.rows, k)
		}
	}
	return nil
}

func (m *memFileStore) MarkFileRemoving(_ context.Context, vault uuid.UUID, p string, at time.Time) ([]uuid.UUID, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []uuid.UUID
	for k, r := range m.rows {
		if r.Direction == fileDirOut && r.Path == p && m.fedVault[r.FederationID] == vault && r.State != fileStateRemoving {
			r.State, r.UpdatedAt = fileStateRemoving, at
			m.rows[k] = r
			out = append(out, r.FederationID)
		}
	}
	return out, nil
}

func (m *memFileStore) NoteRefs(_ context.Context, vault uuid.UUID) ([]NoteRef, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]NoteRef(nil), m.refs[vault]...), nil
}

func (m *memFileStore) ReplaceNoteRefs(_ context.Context, vault uuid.UUID, id string, refs []NoteRef) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	kept := m.refs[vault][:0:0]
	for _, r := range m.refs[vault] {
		if r.NoteID != id {
			kept = append(kept, r)
		}
	}
	m.refs[vault] = append(kept, refs...)
	return nil
}

func (m *memFileStore) ReplaceVaultRefs(_ context.Context, vault uuid.UUID, refs []NoteRef) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.refs[vault] = append([]NoteRef(nil), refs...)
	return nil
}

func (m *memFileStore) FileLinkStats(context.Context) ([]FileLinkStat, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	by := map[uuid.UUID]*FileLinkStat{}
	for _, r := range m.rows {
		st := by[r.FederationID]
		if st == nil {
			st = &FileLinkStat{FederationID: r.FederationID, VaultID: m.fedVault[r.FederationID], PeerURL: m.fedPeer[r.FederationID]}
			by[r.FederationID] = st
		}
		switch {
		case r.Direction == fileDirOut && r.State == fileStateRemoving:
			st.Removing++
			if at := r.UpdatedAt; st.OldestRemoving == nil || at.Before(*st.OldestRemoving) {
				st.OldestRemoving = &at
			}
		case r.Direction == fileDirIn && r.State == fileStatePending:
			st.PendingIn++
		case r.Direction == fileDirIn && r.State == fileStatePresent:
			st.QuotaUsed += r.Size
		}
	}
	var out []FileLinkStat
	for _, st := range by {
		out = append(out, *st)
	}
	return out, nil
}

// ---- book (real files.Service) -----------------------------------------------------------

type bookVaultLookup struct{ v domain.Vault }

func (f bookVaultLookup) GetByID(_ context.Context, id uuid.UUID) (domain.Vault, error) {
	if id != f.v.ID {
		return domain.Vault{}, domain.ErrNotFound
	}
	return f.v, nil
}

type nopChangeLog struct{}

func (nopChangeLog) RecordFile(context.Context, uuid.UUID, domain.FileChange) (int64, error) {
	return 1, nil
}

type nopResolver struct{}

func (nopResolver) RoleForUser(context.Context, uuid.UUID, uuid.UUID) (domain.Role, error) {
	return domain.Role{}, domain.ErrNotFound
}

// fileSide is a relay side with attachments wired.
type fileSide struct {
	*relaySide
	t       *testing.T
	vault   uuid.UUID
	root    string // book dir
	book    *files.Service
	store   *memFileStore
	partial string
	bodies  sync.Map // note id → body
	scan    func(string) ScanResult
}

func newFileSide(t *testing.T, vault uuid.UUID, maxBytes int64) *fileSide {
	t.Helper()
	return attachFiles(t, newRelaySide(t), vault, maxBytes)
}

// attachFiles wires attachments onto an existing relay side.
func attachFiles(t *testing.T, rs *relaySide, vault uuid.UUID, maxBytes int64) *fileSide {
	t.Helper()
	base := t.TempDir()
	mgr, err := lfs.NewManager(base)
	if err != nil {
		t.Fatal(err)
	}
	v := domain.Vault{ID: vault, Slug: "book"}
	dir, err := mgr.EnsureVaultDir(v.Slug)
	if err != nil {
		t.Fatal(err)
	}
	fsd := &fileSide{relaySide: rs, t: t, vault: vault, root: dir, store: newMemFileStore(),
		partial: filepath.Join(t.TempDir(), "fed-partial")}
	fsd.book = files.NewService(mgr, bookVaultLookup{v}, nopChangeLog{}, nil, nil, nopResolver{}, maxBytes)
	fsd.book.SetNotifier(rs.links)
	rs.links.deps.Files = &FileDeps{
		Store: fsd.store,
		Book:  fsd.book,
		ReadNote: func(_ context.Context, _ uuid.UUID, id string) (string, map[string]any, error) {
			b, ok := fsd.bodies.Load(id)
			if !ok {
				return "", nil, domain.ErrNotFound
			}
			return b.(string), nil, nil
		},
		Locate: func(ctx context.Context, slug, rel string) (uuid.UUID, string, error) {
			ns, _ := rs.notes.ListForVault(ctx, vault, 10000, 0)
			for _, n := range ns {
				if n.Path == rel {
					return vault, n.ID, nil
				}
			}
			return uuid.Nil, "", domain.ErrNotFound
		},
		PartialDir:   fsd.partial,
		MaxFileBytes: maxBytes,
		Scan: func(_ context.Context, p string) ScanResult {
			if fsd.scan == nil {
				return ScanClean
			}
			return fsd.scan(p)
		},
	}
	return fsd
}

// note seeds a note with body (CRDT and the reference source).
func (f *fileSide) note(id, path, body string) {
	f.t.Helper()
	f.bodies.Store(id, body)
	f.seedNote(f.t, f.vault, id, path, id, body)
}

// editRefs changes a note's references (as a note write would).
func (f *fileSide) editRefs(id, body string) {
	f.t.Helper()
	f.bodies.Store(id, body)
	n, err := f.notes.Get(context.Background(), f.vault, id)
	if err != nil {
		f.t.Fatal(err)
	}
	f.links.NoteFileWritten("book", n.Path)
}

// pngBytes is a valid PNG head padded to n bytes, distinct per seed.
func pngBytes(n int, seed byte) []byte {
	b := make([]byte, n)
	copy(b, []byte("\x89PNG\r\n\x1a\n"))
	for i := 8; i < n; i++ {
		b[i] = byte(i) ^ seed
	}
	return b
}

func (f *fileSide) put(path string, data []byte) Hash {
	f.t.Helper()
	if _, _, err := f.book.Put(context.Background(), f.vault, files.PutInput{Path: path, Body: bytes.NewReader(data)}); err != nil {
		f.t.Fatalf("put %s: %v", path, err)
	}
	return sha256.Sum256(data)
}

func (f *fileSide) has(path string) bool {
	_, err := os.Stat(filepath.Join(f.root, filepath.FromSlash(path)))
	return err == nil
}

func (f *fileSide) read(path string) []byte {
	b, _ := os.ReadFile(filepath.Join(f.root, filepath.FromSlash(path)))
	return b
}

// fileLink is a live link with attachments between two sides.
type fileLink struct {
	home, follower     *Session
	spy                *spyConn // home's writes (what the follower receives)
	back               *spyConn // follower's writes
	homeFed, followFed uuid.UUID
	cancel             func()
}

type linkOpts struct {
	peer      string
	mode      string
	proto     int
	homeOff   bool
	followOff bool
	homeFed   uuid.UUID
	followFed uuid.UUID
}

func linkFiles(t *testing.T, home, follower *fileSide, o linkOpts) *fileLink {
	t.Helper()
	if o.peer == "" {
		o.peer = peerA
	}
	if o.proto == 0 {
		o.proto = RelayProtoVersion
	}
	if o.homeFed == uuid.Nil {
		o.homeFed = uuid.New()
	}
	if o.followFed == uuid.Nil {
		o.followFed = uuid.New()
	}
	home.store.register(o.homeFed, home.vault, o.peer)
	follower.store.register(o.followFed, follower.vault, "https://home.example")
	homeConn, followerConn := newPipePair()
	spy := &spyConn{pipeConn: homeConn}
	back := &spyConn{pipeConn: followerConn}
	ctx, cancel := context.WithCancel(context.Background())
	hs := home.links.NewSessionWith(ctx, spy, home.vault, o.peer, "home", SessionOptions{
		PeerProto: o.proto, Mode: o.mode, FederationID: o.homeFed, FilesOff: o.homeOff})
	fs := follower.links.NewSessionWith(ctx, back, follower.vault, "https://home.example", "follower", SessionOptions{
		PeerProto: o.proto, Mode: o.mode, FederationID: o.followFed, FilesOff: o.followOff})
	go func() { _ = hs.Run() }()
	go func() { _ = fs.Run() }()
	l := &fileLink{home: hs, follower: fs, spy: spy, back: back, homeFed: o.homeFed, followFed: o.followFed, cancel: cancel}
	t.Cleanup(cancel)
	return l
}

// fileFrames returns the file frames home sent, decoded.
func (s *spyConn) fileFrames(t *testing.T) []FileFrame {
	t.Helper()
	var out []FileFrame
	for _, f := range s.decoded(t) {
		if f.File != nil {
			out = append(out, *f.File)
		}
	}
	return out
}

func (s *spyConn) countFile(t *testing.T, typ uint64, path string) int {
	n := 0
	for _, f := range s.fileFrames(t) {
		if f.Type == typ && (path == "" || f.Path == path) {
			n++
		}
	}
	return n
}

// manifestPaths: every path any fileManifest page or announce named.
func (s *spyConn) namedPaths(t *testing.T) map[string]bool {
	out := map[string]bool{}
	for _, f := range s.fileFrames(t) {
		switch f.Type {
		case frameFileManifest:
			for _, e := range f.Entries {
				out[e.Path] = true
			}
		case frameFileAnnounce, frameFileRemove, frameBlobChunk, frameBlobNack:
			out[f.Path] = true
		}
	}
	return out
}

func (s *spyConn) chunkBytes(t *testing.T, path string) int {
	n := 0
	for _, f := range s.fileFrames(t) {
		if f.Type == frameBlobChunk && f.Path == path {
			n += len(f.Data)
		}
	}
	return n
}

// fastRetries shortens the receiver backoffs for one test.
func fastRetries(t *testing.T) {
	old := recvTiming.Load()
	fast := func(int) time.Duration { return 10 * time.Millisecond }
	recvTiming.Store(&recvTimes{integrity: fast, scan: fast, stall: 150 * time.Millisecond, manifest: 200 * time.Millisecond})
	t.Cleanup(func() { recvTiming.Store(old) })
}

func (f *fileSide) auditsOf(action string) []auditRec {
	var out []auditRec
	for _, a := range f.auditActions() {
		if a.action == action {
			out = append(out, a)
		}
	}
	return out
}
