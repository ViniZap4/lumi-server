package notes

// The issue index (docs/SPEC-PROJECTS-V2.md §3.5, §7 "Reads without the
// note limit"): the raw frontmatter of every `lumi: issue | project |
// cycle | release` note of a book, plus every note's path, kept in memory
// and persisted in Postgres (migration 0018, IssueIndexStore).
//
// Updates are incremental and keyed by note id. An op (or any other write
// path: PATCH, live edits, fswatch) bumps notes.change_seq; the next read
// asks the change log (NoteRepo.Changes, the /changes source) for what
// moved after the index watermark and re-reads only those notes'
// frontmatter (the first 8 KiB, never the body). A write therefore costs
// one indexed query plus one frontmatter read per changed note, never a
// walk of the book. Boot loads the persisted rows and reads only notes
// whose change_seq passed the persisted watermark, so a restart at 50 000
// issues reads no file. `issue.list {since}` is the same change log
// filtered through the index (ops.ComputeIndexDelta).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"path"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// maxProjectsRead bounds the notes whose text one project op reads
// (project.migrate reads the v1 project folders).
const maxProjectsRead = 5000

// issueSyncPage is the page of the change-log reads the index makes.
const issueSyncPage = 1000

// persistLag is how far the persisted watermark may trail the in-memory
// one when only plain notes changed (rows changed persist at once).
const persistLag = 500

// indexedKinds are the `lumi:` kinds the index keeps rows for.
var indexedKinds = map[string]bool{"issue": true, "project": true, "cycle": true, "release": true}

// IssueIndexStore persists the index (pg.IssueIndexStore). nil = memory
// only: every boot rebuilds from the files.
type IssueIndexStore interface {
	LoadIssueIndex(ctx context.Context, vaultID uuid.UUID) (rows []domain.IssueIndexRow, watermark int64, ok bool, err error)
	SaveIssueIndex(ctx context.Context, vaultID uuid.UUID, upsert []domain.IssueIndexRow, remove []string, watermark int64) error
	ResetIssueIndex(ctx context.Context, vaultID uuid.UUID) error
}

// SetIssueIndexStore wires the persisted index.
func (s *Service) SetIssueIndexStore(st IssueIndexStore) { s.issueStore = st }

// issueEntry is one note as the index knows it.
type issueEntry struct {
	note domain.Note
	kind string         // an indexed kind, or ""
	meta map[string]any // raw frontmatter, kept when kind != "" or retired
	// retired: not an indexed kind but carries released_key / legacy_key,
	// which the planners read to keep a retired number retired.
	retired bool
	// tasks are an issue's body task counts (SPEC-QUADRO-VIVO §6.3).
	tasks *domain.IssueTasks
	// km is the kind-index subset of the frontmatter (SPEC-CORES-TIPOS
	// §3.1) of any note, served as `meta` by the note list and /changes.
	km *domain.KindMeta
}

// held: the entry is a planner row (an indexed kind or retired).
func (e *issueEntry) held() bool { return e.kind != "" || e.retired }

// persisted: the entry has a stored row (a planner row, or a plain note
// with kind meta: a board, a table view, an unknown `lumi:` value).
func (e *issueEntry) persisted() bool { return e.held() || e.km != nil }

// kindMetaRow is the stored kind of a row kept only for its kind meta
// (Meta holds the KindMeta map); never a planner row.
const kindMetaRow = "~meta"

// entryOfRow rebuilds an entry from a stored row.
func entryOfRow(n domain.Note, r domain.IssueIndexRow) *issueEntry {
	if r.Kind == kindMetaRow {
		return &issueEntry{note: n, km: domain.KindMetaOf(r.Meta)}
	}
	return &issueEntry{note: n, kind: r.Kind, meta: r.Meta, retired: r.Kind == "", tasks: r.Tasks, km: domain.KindMetaOf(r.Meta)}
}

type bookIssueIdx struct {
	// lock is the book's projects lock (key counter and rank, §5, §7).
	lock sync.Mutex
	// mu guards everything below: a sync takes it for writing, a plan
	// holds it for reading (issueView), so the maps handed to planners
	// never change under them.
	mu          sync.RWMutex
	ready       bool
	wm          int64 // the vault seq the index is current to
	persistedWM int64
	byID        map[string]*issueEntry
	byPath      map[string]domain.Note
	pos         map[string]int
	paths       []string
	rows        map[string]ops.NoteIn // planner input by path (held entries only)
	retry       map[string]domain.Note
	// statuses is the task status registry the issue task counts use;
	// regKey fingerprints it (a registry change recounts).
	statuses []ops.TaskStatus
	regKey   string
	// stats
	reads int // frontmatter reads since boot (tests, metrics)
}

type issueIdx struct {
	mu    sync.Mutex
	books map[uuid.UUID]*bookIssueIdx
}

func (s *Service) issueBook(vaultID uuid.UUID) *bookIssueIdx {
	s.issueOnce.Do(func() { s.issues = &issueIdx{books: map[uuid.UUID]*bookIssueIdx{}} })
	s.issues.mu.Lock()
	defer s.issues.mu.Unlock()
	b := s.issues.books[vaultID]
	if b == nil {
		b = &bookIssueIdx{}
		b.reset()
		s.issues.books[vaultID] = b
	}
	return b
}

// countsCurrent: an entry of this kind needs no recount (an issue's
// counts were made with the current registry).
func (b *bookIssueIdx) countsCurrent(kind string, t *domain.IssueTasks) bool {
	return kind != "issue" || (t != nil && t.Reg == b.regKey)
}

func (b *bookIssueIdx) reset() {
	b.ready, b.wm, b.persistedWM = false, 0, 0
	b.byID = map[string]*issueEntry{}
	b.byPath = map[string]domain.Note{}
	b.pos = map[string]int{}
	b.paths = nil
	b.rows = map[string]ops.NoteIn{}
	b.retry = map[string]domain.Note{}
}

// forgetIssues drops a book's index (book deleted; the rows go with the
// vault row, ON DELETE CASCADE).
func (s *Service) forgetIssues(vaultID uuid.UUID) {
	if s.issues == nil {
		return
	}
	s.issues.mu.Lock()
	delete(s.issues.books, vaultID)
	s.issues.mu.Unlock()
}

// lockProjects takes the book's projects lock: issue keys (issues.seq) and
// ranks are minted under it, so two requests never get the same key or
// rank neighbours from a stale order. The returned func unlocks.
func (s *Service) lockProjects(vaultID uuid.UUID) func() {
	b := s.issueBook(vaultID)
	b.lock.Lock()
	return b.lock.Unlock
}

// link puts an entry in the lookup structures (caller holds mu).
func (b *bookIssueIdx) link(e *issueEntry) {
	b.byID[e.note.ID] = e
	b.byPath[e.note.Path] = e.note
	b.pos[e.note.Path] = len(b.paths)
	b.paths = append(b.paths, e.note.Path)
	if e.held() {
		n := ops.NoteIn{Kind: "markdown", Meta: e.meta}
		if !e.note.CreatedAt.IsZero() {
			n.CreatedAt = e.note.CreatedAt.Format(time.RFC3339)
		}
		b.rows[e.note.Path] = n
	}
}

// unlink removes an entry from the lookup structures (caller holds mu).
func (b *bookIssueIdx) unlink(e *issueEntry) {
	p := e.note.Path
	if cur, ok := b.byPath[p]; ok && cur.ID == e.note.ID {
		delete(b.byPath, p)
		delete(b.rows, p)
		if i, ok := b.pos[p]; ok {
			last := len(b.paths) - 1
			b.paths[i] = b.paths[last]
			b.pos[b.paths[i]] = i
			b.paths = b.paths[:last]
			delete(b.pos, p)
		}
	}
	if b.byID[e.note.ID] == e {
		delete(b.byID, e.note.ID)
	}
}

func (b *bookIssueIdx) put(e *issueEntry) {
	if old, ok := b.byID[e.note.ID]; ok {
		b.unlink(old)
	}
	b.link(e)
}

// readEntry reads a note's frontmatter and classifies it; an issue's body
// is scanned for its task counts (the first issueTaskScan bytes).
func (s *Service) readEntry(slug string, n domain.Note, b *bookIssueIdx) (*issueEntry, bool) {
	if strings.HasSuffix(n.Path, ".md") {
		b.reads++
	}
	return s.readFrontEntry(slug, n, b.statuses, b.regKey)
}

// issueTaskScan bounds the body scan of an issue (SPEC-QUADRO-VIVO §6.3).
const issueTaskScan = 256 << 10

// issueTasks counts an issue body's tasks with the registry.
func issueTasks(body string, statuses []ops.TaskStatus, regKey string) *domain.IssueTasks {
	p := ops.TaskProgress(body, statuses, "")
	return &domain.IssueTasks{Done: p.Done, Doing: p.Doing, Todo: p.Todo, Canceled: p.Canceled, DueOpen: p.DueOpen, Reg: regKey}
}

// taskRegKey fingerprints the effective task status registry.
func taskRegKey(ts []ops.TaskStatus) string {
	if len(ts) == 0 {
		ts = ops.DefaultTaskStatuses
	}
	raw, _ := json.Marshal(ts)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:8])
}

// readFrontEntry is readEntry without the read counter (safe to call from
// several goroutines).
func (s *Service) readFrontEntry(slug string, n domain.Note, statuses []ops.TaskStatus, regKey string) (*issueEntry, bool) {
	e := &issueEntry{note: n}
	if !strings.HasSuffix(n.Path, ".md") {
		return e, true
	}
	front, err := s.fs.ReadFrontmatter(slug, n.Path)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return e, true // no file yet: plain until its seq moves
		}
		return e, false // unreadable now: retry on the next sync
	}
	classify(e, front)
	if e.kind == "issue" {
		body, err := s.fs.ReadNoteBody(slug, n.Path, issueTaskScan)
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return e, false
		}
		e.tasks = issueTasks(string(body), statuses, regKey)
	}
	return e, true
}

// classify sets an entry's kind and meta from its frontmatter.
func classify(e *issueEntry, front map[string]any) {
	e.km = domain.KindMetaOf(front)
	if k, _ := front["lumi"].(string); indexedKinds[k] {
		e.kind, e.meta = k, jsonMeta(front)
		return
	}
	if front["released_key"] != nil || front["legacy_key"] != nil {
		e.retired, e.meta = true, jsonMeta(front)
	}
}

func (e *issueEntry) row() domain.IssueIndexRow {
	if !e.held() {
		return domain.IssueIndexRow{NoteID: e.note.ID, Path: e.note.Path, Kind: kindMetaRow, ChangeSeq: e.note.ChangeSeq, Meta: e.km.Map()}
	}
	return domain.IssueIndexRow{NoteID: e.note.ID, Path: e.note.Path, Kind: e.kind, ChangeSeq: e.note.ChangeSeq, Meta: e.meta, Tasks: e.tasks}
}

// syncIssues brings a book's index current (first use: load and
// reconcile; later: the change-log delta).
func (s *Service) syncIssues(ctx context.Context, vaultID uuid.UUID, b *bookIssueIdx) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	v, err := s.vaults.GetByID(ctx, vaultID)
	if err != nil {
		return err
	}
	// the task registry the issue counts use: a change recounts (the
	// reconcile re-reads only issues counted with another registry)
	statuses := taskStatuses(s.settingsFor(ctx, vaultID))
	if key := taskRegKey(statuses); key != b.regKey {
		b.statuses, b.regKey = statuses, key
		b.ready = false
	}
	if !b.ready {
		return s.reconcileIssues(ctx, vaultID, v.Slug, b)
	}
	err = s.deltaIssues(ctx, vaultID, v.Slug, b)
	var rs *domain.ResyncRequiredError
	if errors.As(err, &rs) {
		// idle past the tombstone floor: deletions are unknown, so list
		return s.reconcileIssues(ctx, vaultID, v.Slug, b)
	}
	return err
}

// deltaIssues applies the change log after the watermark (caller holds mu).
func (s *Service) deltaIssues(ctx context.Context, vaultID uuid.UUID, slug string, b *bookIssueIdx) error {
	var up []domain.IssueIndexRow
	var rm []string
	for {
		ch, err := s.notes.Changes(ctx, vaultID, b.wm, issueSyncPage)
		if err != nil {
			return err
		}
		last := b.wm
		type ev struct {
			seq  int64
			note *domain.Note
			del  string
		}
		evs := make([]ev, 0, len(ch.Notes)+len(ch.Deleted))
		for i := range ch.Notes {
			evs = append(evs, ev{seq: ch.Notes[i].ChangeSeq, note: &ch.Notes[i]})
		}
		for _, t := range ch.Deleted {
			evs = append(evs, ev{seq: t.Seq, del: t.ID})
		}
		for _, f := range ch.Files {
			last = max(last, f.Seq)
		}
		sort.SliceStable(evs, func(i, j int) bool { return evs[i].seq < evs[j].seq })
		for _, x := range evs {
			last = max(last, x.seq)
			if x.note == nil {
				if old, ok := b.byID[x.del]; ok {
					if old.persisted() {
						rm = append(rm, x.del)
					}
					b.unlink(old)
				}
				delete(b.retry, x.del)
				continue
			}
			e, ok := s.readEntry(slug, *x.note, b)
			if !ok {
				b.retry[x.note.ID] = *x.note
			} else {
				delete(b.retry, x.note.ID)
			}
			old := b.byID[x.note.ID]
			b.put(e)
			switch {
			case e.persisted():
				up = append(up, e.row())
			case old != nil && old.persisted():
				rm = append(rm, x.note.ID)
			}
		}
		if ch.More {
			b.wm = last
			continue
		}
		b.wm = max(last, ch.Head)
		break
	}
	// notes whose file could not be read last time
	for id, n := range b.retry {
		if cur, ok := b.byID[id]; !ok || cur.note.ChangeSeq != n.ChangeSeq {
			delete(b.retry, id)
			continue
		}
		if e, ok := s.readEntry(slug, n, b); ok {
			delete(b.retry, id)
			b.put(e)
			if e.persisted() {
				up = append(up, e.row())
			}
		}
	}
	s.persistIssues(ctx, vaultID, b, up, rm)
	return nil
}

// persistIssues writes a delta (caller holds mu). A failure only costs the
// next boot a re-read: the persisted watermark did not move.
func (s *Service) persistIssues(ctx context.Context, vaultID uuid.UUID, b *bookIssueIdx, up []domain.IssueIndexRow, rm []string) {
	if s.issueStore == nil {
		return
	}
	if len(up) == 0 && len(rm) == 0 && b.wm-b.persistedWM < persistLag {
		return
	}
	if err := s.issueStore.SaveIssueIndex(ctx, vaultID, up, rm, b.wm); err == nil {
		b.persistedWM = b.wm
	}
}

// reconcileIssues rebuilds the index from the book's note list: the
// persisted rows (and the entries already in memory) are reused for
// notes whose change_seq did not move, everything else is read. Caller
// holds mu.
func (s *Service) reconcileIssues(ctx context.Context, vaultID uuid.UUID, slug string, b *bookIssueIdx) error {
	head0 := int64(0)
	if ch, err := s.notes.Changes(ctx, vaultID, math.MaxInt64, 1); err == nil {
		head0 = ch.Head
	}
	persisted := map[string]domain.IssueIndexRow{}
	pwm := int64(0)
	if !b.ready && s.issueStore != nil {
		rows, wm, ok, err := s.issueStore.LoadIssueIndex(ctx, vaultID)
		if err == nil && ok {
			pwm = wm
			for _, r := range rows {
				persisted[r.NoteID] = r
			}
		}
	}
	all, err := s.listAllNotes(ctx, vaultID)
	if err != nil {
		return err
	}
	prev := b.byID
	b.reset()
	type slot struct {
		n domain.Note
		e *issueEntry
	}
	slots := make([]slot, len(all))
	var toRead []int
	for i, n := range all {
		slots[i].n = n
		if old := prev[n.ID]; old != nil && old.note.ChangeSeq == n.ChangeSeq && b.countsCurrent(old.kind, old.tasks) {
			slots[i].e = &issueEntry{note: n, kind: old.kind, meta: old.meta, retired: old.retired, tasks: old.tasks, km: old.km}
		} else if r, ok := persisted[n.ID]; ok && r.ChangeSeq == n.ChangeSeq && r.Path == n.Path && b.countsCurrent(r.Kind, r.Tasks) {
			slots[i].e = entryOfRow(n, r)
		} else if _, had := persisted[n.ID]; !had && pwm > 0 && n.ChangeSeq <= pwm {
			slots[i].e = &issueEntry{note: n} // checked plain at or before the watermark
		} else {
			toRead = append(toRead, i)
		}
	}
	// the files that must be read (first boot, a rebuild): in parallel
	ok := make([]bool, len(slots))
	var wg sync.WaitGroup
	var next atomic.Int64
	workers := 1
	if len(toRead) > 64 {
		workers = 8
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				k := int(next.Add(1)) - 1
				if k >= len(toRead) || ctx.Err() != nil {
					return
				}
				i := toRead[k]
				slots[i].e, ok[i] = s.readFrontEntry(slug, slots[i].n, b.statuses, b.regKey)
			}
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		b.reset()
		return err
	}
	b.reads += len(toRead)
	var up []domain.IssueIndexRow
	for _, i := range toRead {
		if !ok[i] {
			b.retry[slots[i].n.ID] = slots[i].n
		}
		if slots[i].e.persisted() {
			up = append(up, slots[i].e.row())
		}
	}
	for _, sl := range slots {
		b.link(sl.e)
	}
	var rm []string
	for id, r := range persisted {
		if cur := b.byID[id]; cur == nil || !cur.persisted() {
			_ = r
			rm = append(rm, id)
		}
	}
	b.wm = head0
	if len(all) > 0 {
		for _, n := range all {
			if n.ChangeSeq > b.wm {
				b.wm = n.ChangeSeq
			}
		}
	}
	b.ready = true
	b.persistedWM = pwm
	s.persistIssues(ctx, vaultID, b, up, rm)
	if s.issueStore != nil && b.persistedWM != b.wm && len(up) == 0 && len(rm) == 0 {
		if err := s.issueStore.SaveIssueIndex(ctx, vaultID, nil, nil, b.wm); err == nil {
			b.persistedWM = b.wm
		}
	}
	return nil
}

// issueView is a book's index under a read lock: Notes (the planner rows
// by path), ByPath and Paths are the index's own maps, valid, and not to
// be modified, until Release.
type issueView struct {
	b      *bookIssueIdx
	Notes  map[string]ops.NoteIn
	ByPath map[string]domain.Note
	Paths  []string
	WM     int64
	once   sync.Once
}

// Release ends the read lock; the view must not be used after it.
func (v *issueView) Release() { v.once.Do(v.b.mu.RUnlock) }

// issueView syncs the index and returns it read-locked.
func (s *Service) issueView(ctx context.Context, vaultID uuid.UUID) (*issueView, error) {
	b := s.issueBook(vaultID)
	// The index is shared by every caller: it is built unfiltered and
	// filtered per caller below (docs/SPEC-ENTERPRISE.md §8.5 "indexes
	// are filtered at query time").
	if err := s.syncIssues(systemCtx(ctx), vaultID, b); err != nil {
		return nil, err
	}
	b.mu.RLock()
	v := &issueView{b: b, Notes: b.rows, ByPath: b.byPath, Paths: b.paths, WM: b.wm}
	if fv := folders.ForVault(ctx, vaultID); fv.Restricted() {
		v.Notes = make(map[string]ops.NoteIn, len(b.rows))
		for p, n := range b.rows {
			if fv.Visible(p) {
				v.Notes[p] = n
			}
		}
		v.ByPath = make(map[string]domain.Note, len(b.byPath))
		for p, n := range b.byPath {
			if fv.Visible(p) {
				v.ByPath[p] = n
			}
		}
		v.Paths = make([]string, 0, len(b.paths))
		for _, p := range b.paths {
			if fv.Visible(p) {
				v.Paths = append(v.Paths, p)
			}
		}
	}
	return v, nil
}

// copyNotes is a private copy of the planner rows, for an op that adds
// the text of notes it reads.
func (v *issueView) copyNotes() map[string]ops.NoteIn {
	out := make(map[string]ops.NoteIn, len(v.Notes)+8)
	for p, n := range v.Notes {
		out[p] = n
	}
	return out
}

// issueRows returns the planner rows by path (a private copy).
func (s *Service) issueRows(ctx context.Context, vaultID uuid.UUID) (map[string]ops.NoteIn, error) {
	v, err := s.issueView(ctx, vaultID)
	if err != nil {
		return nil, err
	}
	defer v.Release()
	return v.copyNotes(), nil
}

// issueFieldValues are the raw values of one issue field ("status" or
// "type") across the book's issues: calendar's registry-in-use check.
func (s *Service) issueFieldValues(ctx context.Context, vaultID uuid.UUID, field string) ([]string, error) {
	if field != "status" && field != "type" {
		return nil, nil
	}
	v, err := s.issueView(ctx, vaultID)
	if err != nil {
		return nil, err
	}
	defer v.Release()
	var out []string
	for _, n := range v.Notes {
		if k, _ := n.Meta["lumi"].(string); k != "issue" {
			continue
		}
		if v, ok := n.Meta[field].(string); ok && v != "" {
			out = append(out, v)
		}
	}
	return out, nil
}

// IssueFieldValues serves calendar.ProjectsUsage.
func (s *Service) IssueFieldValues(ctx context.Context, vaultID uuid.UUID, field string) ([]string, error) {
	return s.issueFieldValues(ctx, vaultID, field)
}

// V1ProjectCount serves calendar.ProjectsUsage: the v1 project notes the
// book still has (`lumi: project` named project.md outside the projects
// folder).
func (s *Service) V1ProjectCount(ctx context.Context, vaultID uuid.UUID) (int, error) {
	v, err := s.issueView(ctx, vaultID)
	if err != nil {
		return 0, err
	}
	defer v.Release()
	folder := projectsFolderOf(s.settingsFor(ctx, vaultID))
	return len(v1ProjectPaths(v.Notes, folder)), nil
}

func projectsFolderOf(b domain.BookSettings) string {
	if b.Projects != nil && b.Projects.Folders != nil {
		if f := strings.Trim(strings.TrimSpace(b.Projects.Folders.Projects), "/"); f != "" {
			return f
		}
	}
	return "Projetos"
}

// v1ProjectPaths are the v1 project notes, sorted: `lumi: project` named
// project.md heading its own folder. The rule is the planner's
// (isV1ProjectNote, LUMI-287): only a direct child of the v2 projects
// folder is excluded, so a v1 folder nested in it (`Projetos/Lumi
// App/project.md`) is still v1 and its notes are read in full for
// project.migrate (skipping them handed the planner title-only
// milestones, sprints and boards, and phase 1 never converged).
func v1ProjectPaths(rows map[string]ops.NoteIn, projectsFolder string) []string {
	var out []string
	for p, n := range rows {
		if k, _ := n.Meta["lumi"].(string); k == "project" && path.Base(p) == "project.md" && path.Dir(p) != projectsFolder {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}
