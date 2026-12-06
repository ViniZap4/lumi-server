package notes

// The agenda index (docs/SPEC-DATES.md §3.2): agenda.read through the
// executor, and the items behind the ICS feed. Per book, an in-memory map
// note id → the note's agenda items (ops.AgendaNote, the planner code the
// clients run), keyed by the note's change_seq and path. A query lists the
// book's note rows (cheap, Postgres) and recomputes only the notes whose
// change_seq or path moved since the last query (a content edit, a meta
// patch, a rename) or that are new; rows that vanished drop out. A change
// of the book's daily setting rebuilds the book. Nothing is persisted: a
// restart rebuilds lazily on the first query.

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"sync"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// agendaMaxNotes bounds a book's index; larger books answer truncated.
const agendaMaxNotes = 20000

// BookSettingsSource reads a book's settings (vaults.book_settings).
type BookSettingsSource interface {
	BookSettings(ctx context.Context, vaultID uuid.UUID) (domain.BookSettings, error)
}

// SettingsWriter is what the executor writes back to a book's settings
// beyond reading them (calendar.Service): the issues.seq high-water mark
// and projects.model (the migration's finish and its revert).
type SettingsWriter interface {
	RaiseIssueSeq(ctx context.Context, vaultID uuid.UUID, n int) error
	SetProjectsModel(ctx context.Context, vaultID uuid.UUID, model int) error
}

// SetBookSettings wires the book settings (timezone, daily notes). nil =
// defaults for every book.
func (s *Service) SetBookSettings(src BookSettingsSource) { s.bookSettings = src }

// settingsFor returns the book's settings, defaults on any error.
func (s *Service) settingsFor(ctx context.Context, vaultID uuid.UUID) domain.BookSettings {
	if s.bookSettings == nil {
		return domain.BookSettings{}
	}
	b, err := s.bookSettings.BookSettings(ctx, vaultID)
	if err != nil {
		return domain.BookSettings{}
	}
	return b
}

// taskStatuses is the book's status registry for planners (nil = the
// default registry).
func taskStatuses(b domain.BookSettings) []ops.TaskStatus {
	if len(b.TaskStatuses) == 0 {
		return nil
	}
	out := make([]ops.TaskStatus, len(b.TaskStatuses))
	for i, t := range b.TaskStatuses {
		out[i] = ops.TaskStatus{Symbol: t.Symbol, Name: t.Name, Type: t.Type, Next: t.Next, Icon: t.Icon, Tone: t.Tone}
	}
	return out
}

// statusKey fingerprints a registry (the agenda index rebuilds a book when
// it changes, like the daily setting).
func statusKey(ts []ops.TaskStatus) string {
	if len(ts) == 0 {
		return ""
	}
	raw, _ := json.Marshal(ts)
	return string(raw)
}

func dailyConfig(b domain.BookSettings) *ops.DailyConfig {
	d := b.EffectiveDaily()
	return &ops.DailyConfig{Folder: d.Folder, Format: d.Format, Template: d.Template}
}

// AgendaEntry is one agenda item plus the note id (items name notes by
// path, like the local planner) and, for a task or card standing for a
// promoted note, that note's id.
type AgendaEntry struct {
	ops.AgendaItem
	NoteID       string `json:"note_id"`
	LinkedNoteID string `json:"linked_note_id,omitempty"`
}

type agendaNoteEntry struct {
	seq   int64
	path  string
	items []ops.AgendaItem
	// a project.md with a workflow: its folder and lanes (the last lane
	// closes the notes under it, ops.CloseAgendaByWorkflow)
	project  bool
	wfDir    string
	workflow []string
}

type bookAgenda struct {
	mu       sync.Mutex
	daily    ops.DailyConfig
	statuses string // statusKey of the registry the entries were built with
	notes    map[string]agendaNoteEntry
}

type agendaIndex struct {
	mu    sync.Mutex
	books map[uuid.UUID]*bookAgenda
}

func (s *Service) agendaBook(vaultID uuid.UUID) *bookAgenda {
	s.agendaOnce.Do(func() { s.agenda = &agendaIndex{books: map[uuid.UUID]*bookAgenda{}} })
	s.agenda.mu.Lock()
	defer s.agenda.mu.Unlock()
	b := s.agenda.books[vaultID]
	if b == nil {
		b = &bookAgenda{notes: map[string]agendaNoteEntry{}}
		s.agenda.books[vaultID] = b
	}
	return b
}

// ForgetAgenda drops a book's index (book deleted, access model changed).
func (s *Service) ForgetAgenda(vaultID uuid.UUID) {
	s.forgetIssues(vaultID)
	if s.agenda == nil {
		return
	}
	s.agenda.mu.Lock()
	delete(s.agenda.books, vaultID)
	s.agenda.mu.Unlock()
}

// Agenda answers agenda.read for one book: the index refreshed, then
// ops.LinkAgenda over the whole book (a task or card linking a note with
// the same due or remind stands for it: the promoted-item dedupe) and
// ops.FilterAgenda. today is the book's local date.
func (s *Service) Agenda(ctx context.Context, vaultID uuid.UUID, q ops.AgendaQuery, today string) ([]AgendaEntry, bool, error) {
	items, ids, truncated, err := s.agendaItems(ctx, vaultID)
	if err != nil {
		return nil, false, err
	}
	paths := make([]string, 0, len(ids))
	for p := range ids {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	ops.LinkAgenda(items, paths)
	res := ops.FilterAgenda(items, q, today)
	sel := res["items"].([]ops.AgendaItem)
	out := make([]AgendaEntry, len(sel))
	for i, it := range sel {
		out[i] = AgendaEntry{AgendaItem: it, NoteID: ids[it.Note]}
		if it.LinkedNote != "" {
			out[i].LinkedNoteID = ids[it.LinkedNote]
		}
	}
	if t, _ := res["truncated"].(bool); t {
		truncated = true
	}
	return out, truncated, nil
}

// agendaItems refreshes the book's index and returns every item, plus
// path → note id.
func (s *Service) agendaItems(ctx context.Context, vaultID uuid.UUID) ([]ops.AgendaItem, map[string]string, bool, error) {
	all, err := s.listAllNotes(ctx, vaultID)
	if err != nil {
		return nil, nil, false, err
	}
	truncated := false
	if len(all) > agendaMaxNotes {
		all, truncated = all[:agendaMaxNotes], true
	}
	v, err := s.vaults.GetByID(ctx, vaultID)
	if err != nil {
		return nil, nil, false, err
	}
	bs := s.settingsFor(ctx, vaultID)
	daily := dailyConfig(bs)
	statuses := taskStatuses(bs)
	b := s.agendaBook(vaultID)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.daily != *daily || b.statuses != statusKey(statuses) {
		b.daily = *daily
		b.statuses = statusKey(statuses)
		b.notes = map[string]agendaNoteEntry{}
	}
	seen := make(map[string]bool, len(all))
	ids := make(map[string]string, len(all))
	var items []ops.AgendaItem
	workflows := map[string][]string{}
	pctx := ops.Ctx{Frontmatter: ops.FrontmatterExternal, Daily: daily, TaskStatuses: statuses}
	for _, n := range all {
		if err := ctx.Err(); err != nil {
			return nil, nil, false, err
		}
		seen[n.ID] = true
		ids[n.Path] = n.ID
		e, ok := b.notes[n.ID]
		if !ok || e.seq != n.ChangeSeq || e.path != n.Path {
			e = agendaNoteEntry{seq: n.ChangeSeq, path: n.Path}
			front, body, rerr := s.fs.ReadNote(v.Slug, n.Path)
			if rerr != nil && !errors.Is(rerr, domain.ErrNotFound) {
				continue // unreadable now: retry on the next query
			}
			if rerr == nil {
				text := string(s.liveBody(vaultID, n.ID, body))
				in := ops.NoteIn{Text: text, Kind: opKind(n.Path, front), Meta: jsonMeta(front)}
				e.items = ops.AgendaNote(n.Path, in, pctx)
				e.wfDir, e.workflow, e.project = ops.ProjectWorkflow(n.Path, in, pctx)
			}
			b.notes[n.ID] = e
		}
		items = append(items, e.items...)
		if e.project {
			workflows[e.wfDir] = e.workflow
		}
	}
	// SPEC-DATES §3.2: a note whose status is its project's last workflow
	// lane is done (the closing words are already applied per note)
	ops.CloseAgendaByWorkflow(items, workflows)
	for id := range b.notes {
		if !seen[id] {
			delete(b.notes, id)
		}
	}
	return items, ids, truncated, nil
}

// TodayIn is the book's local date now.
func (s *Service) TodayIn(ctx context.Context, vaultID uuid.UUID) string {
	return s.now().In(s.settingsFor(ctx, vaultID).Location()).Format("2006-01-02")
}

// execAgenda runs agenda.read through the executor.
func (rs *runState) execAgenda(ctx context.Context, c checkedOp) {
	q, oe := ops.ParseAgendaQuery(c.call.Args)
	if oe != nil {
		rs.fail(c.idx, c.call, fromPlanError(oe))
		return
	}
	items, truncated, err := rs.s.Agenda(ctx, rs.vaultID, q, rs.today)
	if err != nil {
		rs.fail(c.idx, c.call, newOpError(codeInternal, nil))
		return
	}
	res := map[string]any{"from": q.From, "to": q.To, "today": rs.today, "items": items}
	if truncated {
		res["truncated"] = true
	}
	rs.results[c.idx] = OpResult{OK: true, Op: c.call.Op, Result: res}
}
