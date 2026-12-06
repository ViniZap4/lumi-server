package notes

// The issue index (docs/SPEC-PROJECTS-V2.md §7 "Reads without the note
// limit"): the parsed frontmatter of every `lumi: issue | project | cycle |
// release` note of a book, kept in memory like the agenda index. The
// projects v2 planners are handed these rows (path + frontmatter, no text),
// so a book of 5 000 issues is planned without reading 5 000 documents.
// An entry is validated against the note row's change_seq on every read
// (every write path bumps it: ops, PATCH, live edits, fswatch), so the
// index needs no hooks of its own and a restart only costs one rebuild.

import (
	"context"
	"errors"
	"path"
	"sort"
	"strings"
	"sync"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// maxProjectsRead bounds the notes whose text one project op reads
// (project.migrate reads the v1 project folders).
const maxProjectsRead = 5000

// indexedKinds are the `lumi:` kinds the index keeps rows for.
var indexedKinds = map[string]bool{"issue": true, "project": true, "cycle": true, "release": true}

type issueIdxEntry struct {
	seq  int64
	path string
	kind string // "" = not an indexed kind
	meta map[string]any
}

type bookIssueIdx struct {
	mu    sync.Mutex
	notes map[string]issueIdxEntry // by note id
	// lock is the book's projects lock (key counter and rank, §5, §7).
	lock sync.Mutex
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
		b = &bookIssueIdx{notes: map[string]issueIdxEntry{}}
		s.issues.books[vaultID] = b
	}
	return b
}

// forgetIssues drops a book's index (book deleted).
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

// issueRows refreshes the index against the book's note rows and returns
// the indexed notes by path as planner input (frontmatter only).
func (s *Service) issueRows(ctx context.Context, vaultID uuid.UUID, all []domain.Note) (map[string]ops.NoteIn, error) {
	v, err := s.vaults.GetByID(ctx, vaultID)
	if err != nil {
		return nil, err
	}
	b := s.issueBook(vaultID)
	b.mu.Lock()
	defer b.mu.Unlock()
	seen := make(map[string]bool, len(all))
	out := map[string]ops.NoteIn{}
	for _, n := range all {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !strings.HasSuffix(n.Path, ".md") {
			continue
		}
		seen[n.ID] = true
		e, ok := b.notes[n.ID]
		if !ok || e.seq != n.ChangeSeq || e.path != n.Path {
			e = issueIdxEntry{seq: n.ChangeSeq, path: n.Path}
			front, _, rerr := s.fs.ReadNote(v.Slug, n.Path)
			if rerr != nil && !errors.Is(rerr, domain.ErrNotFound) {
				continue // unreadable now: retry on the next read
			}
			if rerr == nil {
				if k, _ := front["lumi"].(string); indexedKinds[k] {
					e.kind, e.meta = k, jsonMeta(front)
				}
			}
			b.notes[n.ID] = e
		}
		if e.kind != "" {
			out[e.path] = ops.NoteIn{Kind: "markdown", Meta: e.meta}
		}
	}
	for id := range b.notes {
		if !seen[id] {
			delete(b.notes, id)
		}
	}
	return out, nil
}

// issueFieldValues are the raw values of one issue field ("status" or
// "type") across the book's issues: calendar's registry-in-use check.
func (s *Service) issueFieldValues(ctx context.Context, vaultID uuid.UUID, field string) ([]string, error) {
	if field != "status" && field != "type" {
		return nil, nil
	}
	all, err := s.listAllNotes(ctx, vaultID)
	if err != nil {
		return nil, err
	}
	rows, err := s.issueRows(ctx, vaultID, all)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, n := range rows {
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
	all, err := s.listAllNotes(ctx, vaultID)
	if err != nil {
		return 0, err
	}
	rows, err := s.issueRows(ctx, vaultID, all)
	if err != nil {
		return 0, err
	}
	folder := projectsFolderOf(s.settingsFor(ctx, vaultID))
	return len(v1ProjectPaths(rows, folder)), nil
}

func projectsFolderOf(b domain.BookSettings) string {
	if b.Projects != nil && b.Projects.Folders != nil {
		if f := strings.Trim(strings.TrimSpace(b.Projects.Folders.Projects), "/"); f != "" {
			return f
		}
	}
	return "Projetos"
}

// v1ProjectPaths are the v1 project notes (`lumi: project` named
// project.md, outside the v2 projects folder), sorted.
func v1ProjectPaths(rows map[string]ops.NoteIn, projectsFolder string) []string {
	var out []string
	for p, n := range rows {
		if k, _ := n.Meta["lumi"].(string); k == "project" && path.Base(p) == "project.md" && !strings.HasPrefix(p, projectsFolder+"/") {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}
