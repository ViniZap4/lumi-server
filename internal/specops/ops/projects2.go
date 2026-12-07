package ops

// Projects v2 (docs/SPEC-PROJECTS-V2.md): issues are notes, projects are
// views over them. This file is the pure model every client ports:
// registries (§4), the issue rows read from frontmatter (§3), references
// and their resolution chain (§3.4), the parent tree with its level rule
// (§4.2), the filter grammar (§6.1) and the quick-capture line (§6.1).
// The planners that write are in projects2_ops.go, the v1 → v2 conversion
// is in projects2_migrate.go. Nothing here reads a clock or a file: the
// executor hands rows in `MultiIn.Notes` ({path, frontmatter}) and the
// context in `Ctx`.

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ---- configuration -------------------------------------------------------------

// ProjectFolders are the folders lumi creates v2 notes in (book setting
// projects.folders); kind is the `lumi:` key, never the folder.
type ProjectFolders struct {
	Projects string `json:"projects,omitempty"`
	Issues   string `json:"issues,omitempty"`
	Cycles   string `json:"cycles,omitempty"`
	Releases string `json:"releases,omitempty"`
}

// ProjectsConfig is the book's projects v2 configuration.
type ProjectsConfig struct {
	// Model is projects.model: 2 selects the v2 planners; 0 or 1 the v1 ones.
	Model    int             `json:"model,omitempty"`
	Folders  *ProjectFolders `json:"folders,omitempty"`
	Overview bool            `json:"overview,omitempty"`
	// Prefix is issues.prefix (default ISS) and Seq issues.seq, the
	// server-maintained key high-water mark (never lowered).
	Prefix string `json:"prefix,omitempty"`
	Seq    int    `json:"seq,omitempty"`
}

// Neighbors are the anchor ranks of issue.move / issue.create. BeforeRank
// is the rank of the issue the moved one goes BEFORE (its upper bound),
// AfterRank the rank of the issue it goes AFTER (its lower bound); an
// empty side is open.
type Neighbors struct {
	BeforeRank string `json:"before_rank,omitempty"`
	AfterRank  string `json:"after_rank,omitempty"`
}

const (
	defaultIssuesFolder   = "Issues"
	defaultProjectsFolder = "Projetos"
	defaultCyclesFolder   = "Ciclos"
	defaultReleasesFolder = "Releases"
	defaultIssuePrefix    = "ISS"
)

func (c *Ctx) model2() bool { return c.Projects != nil && c.Projects.Model == 2 }

func (c *Ctx) folder(kind string) string {
	var f ProjectFolders
	if c.Projects != nil && c.Projects.Folders != nil {
		f = *c.Projects.Folders
	}
	pick := func(v, def string) string {
		if v = strings.Trim(strings.TrimSpace(v), "/"); v != "" {
			return v
		}
		return def
	}
	switch kind {
	case "project":
		return pick(f.Projects, defaultProjectsFolder)
	case "cycle":
		return pick(f.Cycles, defaultCyclesFolder)
	case "release":
		return pick(f.Releases, defaultReleasesFolder)
	}
	return pick(f.Issues, defaultIssuesFolder)
}

func (c *Ctx) issuePrefix() string {
	if c.Projects != nil && c.Projects.Prefix != "" {
		return c.Projects.Prefix
	}
	return defaultIssuePrefix
}

// ---- registries (§4) -----------------------------------------------------------

// Issue status categories (a closed set): logic uses only the category.
const (
	CatBacklog  = "backlog"
	CatTodo     = "todo"
	CatActive   = "active"
	CatDone     = "done"
	CatCanceled = "canceled"
)

// IssueStatus is one entry of the book's `issue_statuses`.
type IssueStatus struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Category string `json:"category"`
	Default  bool   `json:"default,omitempty"`
	Icon     string `json:"icon,omitempty"`
	Tone     string `json:"tone,omitempty"`
}

// IssueType is one entry of the book's `issue_types`.
type IssueType struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Level   int    `json:"level"`
	Default bool   `json:"default,omitempty"`
	Icon    string `json:"icon,omitempty"`
	Tone    string `json:"tone,omitempty"`
}

// DefaultIssueStatuses is the registry of a book that sets none (§4.1).
func DefaultIssueStatuses() []IssueStatus {
	return []IssueStatus{
		{ID: "backlog", Name: "Backlog", Category: CatBacklog, Default: true},
		{ID: "todo", Name: "A fazer", Category: CatTodo},
		{ID: "doing", Name: "Fazendo", Category: CatActive},
		{ID: "review", Name: "Revisão", Category: CatActive},
		{ID: "done", Name: "Feito", Category: CatDone},
		{ID: "canceled", Name: "Cancelado", Category: CatCanceled},
	}
}

// DefaultIssueTypes is the registry of a book that sets none (§4.2).
func DefaultIssueTypes() []IssueType {
	return []IssueType{
		{ID: "epic", Name: "Épico", Level: 0},
		{ID: "feature", Name: "Feature", Level: 1},
		{ID: "task", Name: "Tarefa", Level: 2, Default: true},
		{ID: "bug", Name: "Bug", Level: 2},
		{ID: "chore", Name: "Manutenção", Level: 2},
	}
}

var reRegID = regexp.MustCompile(`^[a-z0-9-]{1,24}$`)

func badToken(s string, max int) bool {
	if utf8.RuneCountInString(s) > max {
		return true
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

func validRegEntry(id, name, icon, tone string) string {
	if !reRegID.MatchString(id) {
		return "invalid id " + strconv.Quote(id) + " (a-z, 0-9, -; 1 to 24 characters)"
	}
	if n := utf8.RuneCountInString(name); n == 0 || n > 40 || badToken(name, 40) {
		return "the name of " + id + " has 1 to 40 characters and no control characters"
	}
	if icon != "" && badToken(icon, 16) {
		return "invalid icon on " + id
	}
	if tone != "" && !reColor.MatchString(tone) {
		return "invalid tone on " + id
	}
	return ""
}

// ValidateIssueStatuses checks `issue_statuses` before it is stored
// (§4.1): 2 to 12 entries, unique ids, a known category, at least one
// todo and one done entry, exactly one default. "" when valid.
func ValidateIssueStatuses(list []IssueStatus) string {
	if len(list) < 2 || len(list) > 12 {
		return "issue_statuses needs 2 to 12 entries"
	}
	seen := map[string]bool{}
	todo, done, def := 0, 0, 0
	for _, s := range list {
		if m := validRegEntry(s.ID, s.Name, s.Icon, s.Tone); m != "" {
			return m
		}
		if seen[s.ID] {
			return "duplicate id " + s.ID
		}
		seen[s.ID] = true
		switch s.Category {
		case CatBacklog, CatActive, CatCanceled:
		case CatTodo:
			todo++
		case CatDone:
			done++
		default:
			return "unknown category " + strconv.Quote(s.Category) + " on " + s.ID
		}
		if s.Default {
			def++
		}
	}
	if todo == 0 || done == 0 {
		return "issue_statuses needs a todo and a done entry"
	}
	if def != 1 {
		return "exactly one status is the default"
	}
	return ""
}

// ValidateIssueTypes checks `issue_types` (§4.2): 1 to 12 entries,
// unique ids, level 0 to 3, exactly one default. "" when valid.
func ValidateIssueTypes(list []IssueType) string {
	if len(list) < 1 || len(list) > 12 {
		return "issue_types needs 1 to 12 entries"
	}
	seen := map[string]bool{}
	def := 0
	for _, t := range list {
		if m := validRegEntry(t.ID, t.Name, t.Icon, t.Tone); m != "" {
			return m
		}
		if seen[t.ID] {
			return "duplicate id " + t.ID
		}
		seen[t.ID] = true
		if t.Level < 0 || t.Level > 3 {
			return "the level of " + t.ID + " is 0 to 3"
		}
		if t.Default {
			def++
		}
	}
	if def != 1 {
		return "exactly one type is the default"
	}
	return ""
}

// IssueRegistry answers every question the planners and readers ask of
// the two registries.
type IssueRegistry struct {
	Statuses []IssueStatus
	Types    []IssueType
}

// NewIssueRegistry returns the registry of ctx (defaults where unset).
func (c *Ctx) issueRegistry() (*IssueRegistry, *OpError) {
	r := &IssueRegistry{Statuses: c.IssueStatuses, Types: c.IssueTypes}
	if len(r.Statuses) == 0 {
		r.Statuses = DefaultIssueStatuses()
	}
	if len(r.Types) == 0 {
		r.Types = DefaultIssueTypes()
	}
	if m := ValidateIssueStatuses(r.Statuses); m != "" {
		return nil, errf(ErrInvalidArgs, "ctx.issue_statuses: %s", m)
	}
	if m := ValidateIssueTypes(r.Types); m != "" {
		return nil, errf(ErrInvalidArgs, "ctx.issue_types: %s", m)
	}
	return r, nil
}

// Status finds an entry by id, else by folded id or display name.
func (r *IssueRegistry) Status(v string) (IssueStatus, bool) {
	v = strings.TrimSpace(v)
	for _, s := range r.Statuses {
		if s.ID == v {
			return s, true
		}
	}
	f := FoldStatus(v)
	if f == "" {
		return IssueStatus{}, false
	}
	for _, s := range r.Statuses {
		if s.ID == f || FoldStatus(s.Name) == f {
			return s, true
		}
	}
	return IssueStatus{}, false
}

// DefaultStatus is the entry with default: true.
func (r *IssueRegistry) DefaultStatus() IssueStatus {
	for _, s := range r.Statuses {
		if s.Default {
			return s
		}
	}
	return r.Statuses[0]
}

// FirstOf is the first entry of a category.
func (r *IssueRegistry) FirstOf(cat string) (IssueStatus, bool) {
	for _, s := range r.Statuses {
		if s.Category == cat {
			return s, true
		}
	}
	return IssueStatus{}, false
}

// Category is the category of a raw status; an unknown id reads as todo
// (known is false: shown with its raw text under "Outros").
func (r *IssueRegistry) Category(v string) (cat string, known bool) {
	if s, ok := r.Status(v); ok {
		return s.Category, true
	}
	return CatTodo, false
}

// Type finds an entry by id, else by folded id or name.
func (r *IssueRegistry) Type(v string) (IssueType, bool) {
	v = strings.TrimSpace(v)
	for _, t := range r.Types {
		if t.ID == v {
			return t, true
		}
	}
	f := FoldStatus(v)
	if f == "" {
		return IssueType{}, false
	}
	for _, t := range r.Types {
		if t.ID == f || FoldStatus(t.Name) == f {
			return t, true
		}
	}
	return IssueType{}, false
}

// DefaultType is the entry with default: true.
func (r *IssueRegistry) DefaultType() IssueType {
	for _, t := range r.Types {
		if t.Default {
			return t
		}
	}
	return r.Types[0]
}

// Level is the hierarchy level of a raw type; an unknown id reads with
// the default type's level (a leaf).
func (r *IssueRegistry) Level(v string) (level int, known bool) {
	if t, ok := r.Type(v); ok {
		return t.Level, true
	}
	return r.DefaultType().Level, false
}

// CategoryOpen reports backlog / todo / active.
func CategoryOpen(cat string) bool {
	return cat == CatBacklog || cat == CatTodo || cat == CatActive
}

// CategoryClosed reports done / canceled.
func CategoryClosed(cat string) bool { return cat == CatDone || cat == CatCanceled }

// RegistryUse counts, for `in_use` (409 on PATCH /settings), how many
// rows use each id of field (status | type) that is NOT in the registry
// after the change. rows are the raw values of every issue.
func RegistryInUse(rawValues []string, removed []string) map[string]int {
	out := map[string]int{}
	gone := map[string]bool{}
	for _, id := range removed {
		gone[id] = true
	}
	for _, v := range rawValues {
		if gone[v] {
			out[v]++
		}
	}
	return out
}

// ---- the book model ------------------------------------------------------------

type lumiNote struct {
	path    string
	stem    string
	title   string
	aliases []string
	meta    map[string]any
	overall bool // lumi: project with scope: all
}

type kindIndex struct {
	notes []*lumiNote
	ix    *LinkIndex
	keys  map[string][]*lumiNote // issues by `key`
}

// Ref states (§3.4).
const (
	RefOK        = "ok"
	RefStale     = "stale"
	RefAmbiguous = "ambiguous"
	RefBroken    = "broken"
)

// Ref is a resolved reference: Path is "" for ambiguous and broken.
type Ref struct {
	Path  string `json:"path,omitempty"`
	State string `json:"state"`
}

// issueRow is an issue as read from frontmatter, with its references
// resolved. Nothing is written back.
type issueRow struct {
	path, key, title, typ, status, category  string
	priority, assignee, due, start, closedAt string
	rank                                     string
	est                                      *float64
	labels                                   []string
	projectsRaw                              []string
	parentRaw, cycleRaw, releaseRaw          string
	meta                                     map[string]any

	// resolved references
	projects                           []string // paths of resolved projects (overview excluded), in written order
	parent, cycle, rel                 *Ref
	treeParent                         *issueRow // the parent when the edge is valid
	level                              int
	levelKnown, statusKnown, typeKnown bool

	dupKey, incomplete, broken, stale, brokenParent bool
}

type book struct {
	in    *MultiIn
	ctx   *Ctx
	reg   *IssueRegistry
	today string

	rows   []*issueRow // global order
	byPath map[string]*issueRow
	kinds  map[string]*kindIndex // project, cycle, release, issue
	all    *LinkIndex            // every file of the book, for writing links
	maxN   int                   // highest numeric key suffix of any issue
}

var reKeyToken = regexp.MustCompile(`^([A-Za-z][A-Za-z0-9]*-[0-9]+)(?:[\s]|$)`)

func foldName(s string) string { return FoldStatus(s) }

func metaStrings(v any) []string {
	var out []string
	for _, s := range stringList(v) {
		out = append(out, s)
	}
	return out
}

// loadBook indexes the notes handed over. Notes of other kinds (and
// plain notes) only matter as link targets.
func loadBook(in *MultiIn, ctx *Ctx) (*book, *OpError) {
	reg, err := ctx.issueRegistry()
	if err != nil {
		return nil, err
	}
	b := &book{in: in, ctx: ctx, reg: reg, today: ctx.today(), byPath: map[string]*issueRow{},
		kinds: map[string]*kindIndex{}}
	b.all = NewLinkIndex(linkFiles(in))
	paths := make([]string, 0, len(in.Notes))
	for p := range in.Notes {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	byKind := map[string][]*lumiNote{}
	for _, p := range paths {
		if !strings.HasSuffix(p, ".md") {
			continue
		}
		n := in.Notes[p]
		meta := noteMeta(n, ctx)
		// a released key stays retired whatever the note became (§7.1)
		if rk := metaString(meta, "released_key"); rk != "" {
			if v := keyNumber(rk); v > b.maxN {
				b.maxN = v
			}
		}
		kind, _ := meta["lumi"].(string)
		switch kind {
		case "issue", "project", "cycle", "release":
		default:
			continue
		}
		if tf := ctx.templatesFolder(); p == tf || strings.HasPrefix(p, tf+"/") {
			continue // a `lumi:` note in the templates folder is a template (§3.5)
		}
		ln := &lumiNote{path: p, stem: linkStem(p), meta: meta, title: pmTitle(p, meta), aliases: stringList(meta["aliases"])}
		if kind == "project" {
			ln.overall = metaString(meta, "scope") == "all"
		}
		byKind[kind] = append(byKind[kind], ln)
	}
	for _, k := range []string{"issue", "project", "cycle", "release"} {
		ki := &kindIndex{notes: byKind[k], keys: map[string][]*lumiNote{}}
		ps := make([]string, len(ki.notes))
		for i, n := range ki.notes {
			ps[i] = n.path
			if k == "issue" {
				if key := metaString(n.meta, "key"); key != "" {
					ki.keys[key] = append(ki.keys[key], n)
				}
			}
		}
		ki.ix = NewLinkIndex(ps)
		b.kinds[k] = ki
	}
	for _, ln := range byKind["issue"] {
		r := b.readIssue(ln)
		b.rows = append(b.rows, r)
		b.byPath[r.path] = r
	}
	b.resolveRows()
	sort.SliceStable(b.rows, func(i, j int) bool {
		return RankLess(RankRow{b.rows[i].path, b.rows[i].key, b.rows[i].rank}, RankRow{b.rows[j].path, b.rows[j].key, b.rows[j].rank})
	})
	return b, nil
}

func (b *book) readIssue(ln *lumiNote) *issueRow {
	m := ln.meta
	r := &issueRow{path: ln.path, meta: m, key: metaString(m, "key"), title: ln.title}
	r.typ = metaString(m, "type")
	r.status = metaString(m, "status")
	if r.status == "" {
		r.status = b.reg.DefaultStatus().ID
		r.incomplete = true
	}
	if r.typ == "" {
		r.typ = b.reg.DefaultType().ID
		r.incomplete = true
	}
	if metaString(m, "title") == "" {
		r.incomplete = true
	}
	r.category, r.statusKnown = b.reg.Category(r.status)
	r.level, r.typeKnown = b.reg.Level(r.typ)
	r.priority = metaString(m, "priority")
	r.assignee = metaString(m, "assignee")
	r.due, r.start, r.closedAt = metaString(m, "due"), metaString(m, "start"), metaString(m, "closed_at")
	if v, ok := metaNumber(m, "est"); ok {
		r.est = &v
	}
	r.labels = metaStrings(m["labels"])
	r.projectsRaw = metaStrings(m["projects"])
	if len(r.projectsRaw) == 0 {
		r.incomplete = true
	}
	r.parentRaw, r.cycleRaw, r.releaseRaw = metaString(m, "parent"), metaString(m, "cycle"), metaString(m, "release")
	if rk := metaString(m, "rank"); ValidRank(rk) {
		r.rank = rk
	}
	// a v1 issue carries its key in the file name only; the counter still passes it
	if n := keyNumber(r.key); n > b.maxN {
		b.maxN = n
	}
	if n := keyNumber(issueKeyOf(ln.path)); n > b.maxN {
		b.maxN = n
	}
	return r
}

func keyNumber(key string) int {
	_, n, ok := SplitKey(key)
	if !ok || len(n) > 12 {
		return 0
	}
	v, _ := strconv.Atoi(n)
	return v
}

// resolveRows resolves every reference of every row and builds the
// parent edges with the level rule (§4.2).
func (b *book) resolveRows() {
	keyCount := map[string]int{}
	for _, r := range b.rows {
		if r.key != "" {
			keyCount[r.key]++
		}
	}
	for _, r := range b.rows {
		if r.key != "" && keyCount[r.key] > 1 {
			r.dupKey = true
		}
		seen := map[string]bool{}
		for _, raw := range r.projectsRaw {
			res := b.resolve("project", r.path, raw)
			switch res.State {
			case RefBroken, RefAmbiguous:
				r.broken = true
				continue
			case RefStale:
				r.stale = true
			}
			if pn := b.noteOf("project", res.Path); pn != nil && pn.overall {
				continue // the overview is never a membership target
			}
			if !seen[res.Path] {
				seen[res.Path] = true
				r.projects = append(r.projects, res.Path)
			}
		}
		ref := func(kind, raw string) *Ref {
			if raw == "" {
				return nil
			}
			res := b.resolve(kind, r.path, raw)
			switch res.State {
			case RefBroken, RefAmbiguous:
				r.broken = true
			case RefStale:
				r.stale = true
			}
			return &res
		}
		r.parent = ref("issue", r.parentRaw)
		r.cycle = ref("cycle", r.cycleRaw)
		r.rel = ref("release", r.releaseRaw)
	}
	// level rule, then cycle / depth walk over the level-valid edges
	cand := map[*issueRow]*issueRow{}
	for _, r := range b.rows {
		if r.parent == nil || r.parent.Path == "" {
			continue
		}
		p := b.byPath[r.parent.Path]
		if p == nil || p == r || p.level >= r.level {
			r.brokenParent = true
			continue
		}
		cand[r] = p
	}
	for _, r := range b.rows {
		p, ok := cand[r]
		if !ok {
			continue
		}
		visited := map[*issueRow]bool{r: true}
		cur, steps, bad := p, 1, false
		for {
			if visited[cur] || steps > 8 {
				bad = true
				break
			}
			visited[cur] = true
			next, has := cand[cur]
			if !has {
				break
			}
			cur = next
			steps++
		}
		if bad {
			r.brokenParent = true
			continue
		}
		r.treeParent = p
	}
}

func (b *book) noteOf(kind, path string) *lumiNote {
	for _, n := range b.kinds[kind].notes {
		if n.path == path {
			return n
		}
	}
	return nil
}

// refName is the name a reference points at, for the key and name stages:
// the base of a wikilink target or markdown destination, else the value.
func refName(v string) (name string, linkLike bool) {
	v = strings.TrimSpace(v)
	if m := reRefWiki.FindStringSubmatch(v); m != nil {
		return stemOfTarget(m[1]), true
	}
	if m := reRefMD.FindStringSubmatch(v); m != nil {
		d := strings.TrimSpace(m[2])
		if strings.HasPrefix(d, "<") && strings.HasSuffix(d, ">") {
			d = d[1 : len(d)-1]
		}
		if i := strings.IndexAny(d, "#?"); i >= 0 {
			d = d[:i]
		}
		if d != "" {
			return stemOfTarget(unescapeMD(d)), true
		}
		return strings.TrimSpace(m[1]), true
	}
	return stemOfTarget(v), false
}

func stemOfTarget(t string) string {
	t = strings.TrimSpace(t)
	if i := strings.LastIndexByte(t, '/'); i >= 0 {
		t = t[i+1:]
	}
	return strings.TrimSuffix(t, ".md")
}

// resolve is the §3.4 chain: (1) the link by the shared resolver among
// notes of that kind, (2) for issues the leading KEY token, (3) stem,
// title or alias folded. Several matches at one stage are ambiguous.
func (b *book) resolve(kind, from, raw string) Ref {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Ref{State: RefBroken}
	}
	ki := b.kinds[kind]
	if ki == nil {
		return Ref{State: RefBroken}
	}
	name, linkLike := refName(raw)
	if m := reRefMD.FindStringSubmatch(raw); m != nil {
		if p, ok := ki.ix.ResolveMarkdown(from, m[2]); ok {
			return Ref{Path: p, State: RefOK}
		}
	} else if m := reRefWiki.FindStringSubmatch(raw); m != nil {
		if p, amb, ok := ki.ix.Resolve(from, m[1], nil); ok {
			if amb {
				return Ref{State: RefAmbiguous}
			}
			return Ref{Path: p, State: RefOK}
		}
	} else if strings.Contains(raw, "/") || strings.HasSuffix(raw, ".md") {
		if p, amb, ok := ki.ix.Resolve(from, raw, nil); ok {
			if amb {
				return Ref{State: RefAmbiguous}
			}
			return Ref{Path: p, State: RefOK}
		}
	}
	_ = linkLike
	if kind == "issue" {
		if m := reKeyToken.FindStringSubmatch(name); m != nil {
			switch hits := ki.keys[m[1]]; len(hits) {
			case 0:
			case 1:
				return Ref{Path: hits[0].path, State: RefStale}
			default:
				return Ref{State: RefAmbiguous}
			}
		}
	}
	f := foldName(name)
	if f == "" {
		return Ref{State: RefBroken}
	}
	var hits []*lumiNote
	for _, n := range ki.notes {
		match := foldName(n.stem) == f || foldName(n.title) == f
		for _, a := range n.aliases {
			if foldName(a) == f {
				match = true
			}
		}
		if match {
			hits = append(hits, n)
		}
	}
	switch len(hits) {
	case 0:
		return Ref{State: RefBroken}
	case 1:
		return Ref{Path: hits[0].path, State: RefStale}
	}
	return Ref{State: RefAmbiguous}
}

// ResolveRefInBook resolves one reference against a set of notes: the
// refs.json vectors run it.
func ResolveRefInBook(kind, from, raw string, notes map[string]NoteIn, ctx Ctx) (Ref, *OpError) {
	in := &MultiIn{Notes: notes}
	if ctx.Frontmatter == "" {
		ctx.Frontmatter = FrontmatterExternal
	}
	b, err := loadBook(in, &ctx)
	if err != nil {
		return Ref{}, err
	}
	return b.resolve(kind, from, raw), nil
}

// wikiLink is the shortest unambiguous wikilink from `from` to target,
// whatever ctx.link_style (§3.4: Obsidian properties only read wikilinks).
func (b *book) wikiLink(from, target string, extra ...string) string {
	ix := b.all
	if len(extra) > 0 {
		ix = NewLinkIndex(append(linkFiles(b.in), extra...))
	}
	if t, ok := ix.ShortestWikiTarget(from, target); ok {
		return "[[" + t + "]]"
	}
	return "[[" + linkName(target) + "]]"
}

// ---- the tree (§4.2, §6.1) ---------------------------------------------------------

// Rollup is a parent's computed progress over its descendant leaves.
type Rollup struct {
	Leaves  int     `json:"leaves"`
	Done    int     `json:"done"`
	Est     float64 `json:"est"`
	DoneEst float64 `json:"done_est"`
	Percent int     `json:"percent"`
}

func (r *issueRow) leafEst() float64 {
	if r.est != nil {
		return *r.est
	}
	return 1
}

func (b *book) children() map[*issueRow][]*issueRow {
	ch := map[*issueRow][]*issueRow{}
	for _, r := range b.rows { // global order
		if r.treeParent != nil {
			ch[r.treeParent] = append(ch[r.treeParent], r)
		}
	}
	return ch
}

// rollup sums the descendant leaves of r; canceled leaves are not work and
// count in neither total.
func rollup(r *issueRow, ch map[*issueRow][]*issueRow) (Rollup, bool) {
	if len(ch[r]) == 0 {
		return Rollup{}, false
	}
	var out Rollup
	var walk func(x *issueRow)
	walk = func(x *issueRow) {
		kids := ch[x]
		if len(kids) == 0 {
			if x.category == CatCanceled {
				return
			}
			out.Leaves++
			out.Est += x.leafEst()
			if x.category == CatDone {
				out.Done++
				out.DoneEst += x.leafEst()
			}
			return
		}
		for _, k := range kids {
			walk(k)
		}
	}
	walk(r)
	out.Est, out.DoneEst = round2(out.Est), round2(out.DoneEst)
	out.Percent = percent(out.DoneEst, out.Est)
	return out, true
}

// ---- the filter grammar (§6.1) ------------------------------------------------------

// QueryTerm is one `field:value[,value]` term; Negate is `field:!value`.
type QueryTerm struct {
	Field  string   `json:"field"`
	Values []string `json:"values"`
	Negate bool     `json:"negate,omitempty"`
}

// Query is a parsed filter: terms are ANDed, values inside a term ORed,
// the bare words must all appear in the key or title.
type Query struct {
	Terms []QueryTerm `json:"terms"`
	Text  []string    `json:"text,omitempty"`
}

var queryFields = map[string]bool{"type": true, "status": true, "project": true, "assignee": true,
	"cycle": true, "release": true, "parent": true, "label": true, "priority": true, "due": true}

// splitQuoted splits on sep outside double quotes, keeping the quotes.
func splitQuoted(s string, sep func(rune) bool) []string {
	var out []string
	var cur strings.Builder
	in := false
	for _, r := range s {
		switch {
		case r == '"':
			in = !in
			cur.WriteRune(r)
		case !in && sep(r):
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(r)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

func unquote(s string) string {
	return strings.ReplaceAll(s, `"`, "")
}

// ParseQuery parses the filter text. It never fails: a term with an
// unknown field or no value is a bare word.
func ParseQuery(s string) Query {
	q := Query{Terms: []QueryTerm{}}
	for _, tok := range splitQuoted(s, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' }) {
		// `#tag` is an alias of `label:tag`, `-#tag` of `label:!tag` (§6.1)
		if neg := strings.HasPrefix(tok, "-#"); (strings.HasPrefix(tok, "#") || neg) && len(tok) > 1+b2i(neg) {
			rest := tok[1+b2i(neg):]
			t := QueryTerm{Field: "label", Negate: neg}
			for _, v := range splitQuoted(rest, func(r rune) bool { return r == ',' }) {
				if v = strings.TrimPrefix(unquote(v), "#"); v != "" {
					t.Values = append(t.Values, v)
				}
			}
			if len(t.Values) > 0 {
				q.Terms = append(q.Terms, t)
				continue
			}
		}
		field, rest, ok := strings.Cut(tok, ":")
		field = strings.ToLower(field)
		if !ok || !queryFields[field] || strings.Contains(field, `"`) || rest == "" {
			if w := unquote(tok); w != "" {
				q.Text = append(q.Text, w)
			}
			continue
		}
		t := QueryTerm{Field: field}
		if strings.HasPrefix(rest, "!") {
			t.Negate = true
			rest = rest[1:]
		}
		for _, v := range splitQuoted(rest, func(r rune) bool { return r == ',' }) {
			if v = unquote(v); v != "" {
				t.Values = append(t.Values, v)
			}
		}
		if len(t.Values) == 0 {
			if w := unquote(tok); w != "" {
				q.Text = append(q.Text, w)
			}
			continue
		}
		q.Terms = append(q.Terms, t)
	}
	return q
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

func (q Query) hasField(f string) bool {
	for _, t := range q.Terms {
		if t.Field == f {
			return true
		}
	}
	return false
}

// queryCtx is what `me`, `current`, `next` and the date terms resolve against.
type queryCtx struct {
	today, me     string
	current, next string // cycle paths
	b             *book
}

func (b *book) queryCtx() *queryCtx {
	qc := &queryCtx{today: b.today, me: b.ctx.Me, b: b}
	qc.current, qc.next = b.currentCycles()
	return qc
}

// currentCycles: current is the first cycle (by start, path) with
// status active, else the first whose start ≤ today ≤ end; next is the
// first not-closed cycle by (start, path) starting after the current
// one's end (after today when there is no current).
func (b *book) currentCycles() (current, next string) {
	type cy struct{ path, start, end, status string }
	var cs []cy
	for _, n := range b.kinds["cycle"].notes {
		cs = append(cs, cy{n.path, metaString(n.meta, "start"), metaString(n.meta, "end"), foldName(metaString(n.meta, "status"))})
	}
	sort.SliceStable(cs, func(i, j int) bool {
		if cs[i].start != cs[j].start {
			return cs[i].start < cs[j].start
		}
		return cs[i].path < cs[j].path
	})
	for _, c := range cs {
		if c.status == "active" {
			current = c.path
			break
		}
	}
	if current == "" {
		for _, c := range cs {
			if c.status != "closed" && c.start != "" && c.end != "" && c.start <= b.today && b.today <= c.end {
				current = c.path
				break
			}
		}
	}
	after := b.today
	for _, c := range cs {
		if c.path == current {
			after = c.end
		}
	}
	for _, c := range cs {
		if c.path != current && c.status != "closed" && c.start > after {
			next = c.path
			break
		}
	}
	return
}

func (b *book) nameMatches(kind, path, name string) bool {
	n := b.noteOf(kind, path)
	if n == nil {
		return false
	}
	f := foldName(name)
	if foldName(n.stem) == f || foldName(n.title) == f {
		return true
	}
	for _, a := range n.aliases {
		if foldName(a) == f {
			return true
		}
	}
	return false
}

func addDays(date string, n int) string {
	t, ok := parseDay(date)
	if !ok {
		return ""
	}
	return t.AddDate(0, 0, n).Format("2006-01-02")
}

func (qc *queryCtx) termMatches(r *issueRow, t QueryTerm) bool {
	m := false
	for _, v := range t.Values {
		if qc.valueMatches(r, t.Field, v) {
			m = true
			break
		}
	}
	return m != t.Negate
}

func (qc *queryCtx) valueMatches(r *issueRow, field, v string) bool {
	b := qc.b
	switch field {
	case "type":
		if t, ok := b.reg.Type(v); ok {
			return t.ID == r.typ || foldName(r.typ) == foldName(t.ID) || foldName(r.typ) == foldName(t.Name)
		}
		return foldName(r.typ) == foldName(v)
	case "status":
		switch fv := foldName(v); fv {
		case "all":
			return true
		case "open":
			return CategoryOpen(r.category)
		case CatBacklog, CatTodo, CatActive, CatDone, CatCanceled:
			return r.category == fv
		}
		if s, ok := b.reg.Status(v); ok {
			return r.statusKnown && foldName(r.status) != "" && (r.status == s.ID || foldName(r.status) == foldName(s.Name) || foldName(r.status) == s.ID)
		}
		return foldName(r.status) == foldName(v)
	case "project":
		if foldName(v) == "none" {
			return len(r.projects) == 0
		}
		for _, p := range r.projects {
			if b.nameMatches("project", p, v) {
				return true
			}
		}
		return false
	case "assignee":
		switch fv := foldName(v); fv {
		case "none":
			return r.assignee == ""
		case "me":
			return qc.me != "" && r.assignee == qc.me
		}
		return r.assignee == v || foldName(r.assignee) == foldName(v)
	case "cycle":
		if r.cycle == nil || r.cycle.Path == "" {
			return foldName(v) == "none" && r.cycleRaw == ""
		}
		switch fv := foldName(v); fv {
		case "none":
			return false
		case "current":
			return qc.current != "" && r.cycle.Path == qc.current
		case "next":
			return qc.next != "" && r.cycle.Path == qc.next
		}
		return b.nameMatches("cycle", r.cycle.Path, v)
	case "release":
		if r.rel == nil || r.rel.Path == "" {
			return foldName(v) == "none" && r.releaseRaw == ""
		}
		if foldName(v) == "none" {
			return false
		}
		return b.nameMatches("release", r.rel.Path, v)
	case "parent":
		if foldName(v) == "none" {
			return r.treeParent == nil
		}
		return r.treeParent != nil && (r.treeParent.key == v || foldName(r.treeParent.key) == foldName(v))
	case "label":
		for _, l := range r.labels {
			if foldName(l) == foldName(v) {
				return true
			}
		}
		return false
	case "priority":
		return foldName(r.priority) == foldName(v)
	case "due":
		fv := foldName(v)
		switch {
		case fv == "none":
			return r.due == ""
		case fv == "overdue":
			return r.due != "" && r.due < qc.today && CategoryOpen(r.category)
		case isoDate(v):
			return r.due == v
		case strings.HasSuffix(fv, "d"):
			n, err := strconv.Atoi(strings.TrimSuffix(fv, "d"))
			if err != nil || n < 0 || n > 3650 {
				return false
			}
			return r.due != "" && r.due >= qc.today && r.due <= addDays(qc.today, n)
		}
		return false
	}
	return false
}

// matches applies the whole query: every term, the bare words, and the
// default `status:open` when the query names no status.
func (qc *queryCtx) matches(r *issueRow, q Query) bool {
	if !q.hasField("status") && !CategoryOpen(r.category) {
		return false
	}
	for _, t := range q.Terms {
		if !qc.termMatches(r, t) {
			return false
		}
	}
	hay := foldName(r.key + " " + r.title)
	for _, w := range q.Text {
		if !strings.Contains(hay, foldName(w)) {
			return false
		}
	}
	return true
}

// ---- the capture line (§6.1) ---------------------------------------------------------

// Capture is a parsed quick-capture line.
type Capture struct {
	Title    string   `json:"title"`
	Type     string   `json:"type,omitempty"`
	Assignee string   `json:"assignee,omitempty"`
	Priority string   `json:"priority,omitempty"`
	Labels   []string `json:"labels"`
	Projects []string `json:"projects"`
	Parent   string   `json:"parent,omitempty"`
	Est      *float64 `json:"est,omitempty"`
	Warnings []string `json:"warnings"`
}

var (
	rePrioToken = regexp.MustCompile(`^p[0-3]$`)
	reKeyArg    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*-[0-9]+$`)
)

// ParseCapture parses `!bug Crash ao abrir canvas @ana p1 #sync +Web >LUMI-3 ~5`.
// Tokens: `!type` (an id, folded name or unique id prefix of types), `@user`,
// a whole-word `p0`..`p3`, `#label`, `+Project` / `+"Name with spaces"`
// (repeatable), `>KEY` (parent), `~5` (estimate). A `\` before a token
// keeps it literal in the title. An unknown or ambiguous `!type`, a bad
// `>`/`~` or a repeated single-valued token stays in the title and adds a
// warning; the last valid single-valued token wins.
func ParseCapture(line string, types []IssueType) Capture {
	if len(types) == 0 {
		types = DefaultIssueTypes()
	}
	c := Capture{Labels: []string{}, Projects: []string{}, Warnings: []string{}}
	var title []string
	for _, tok := range splitQuoted(line, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' }) {
		if strings.HasPrefix(tok, `\`) && len(tok) > 1 {
			title = append(title, unquote(tok[1:]))
			continue
		}
		switch {
		case len(tok) > 1 && tok[0] == '!':
			id, ok := matchTypePrefix(types, tok[1:])
			if !ok {
				c.Warnings = append(c.Warnings, "unknown_type:"+tok[1:])
				title = append(title, tok)
				continue
			}
			c.Type = id
		case len(tok) > 1 && tok[0] == '@':
			c.Assignee = tok[1:]
		case rePrioToken.MatchString(tok):
			c.Priority = tok
		case len(tok) > 1 && tok[0] == '#':
			if l := tok[1:]; !containsFoldStr(c.Labels, l) {
				c.Labels = append(c.Labels, l)
			}
		case len(tok) > 1 && tok[0] == '+':
			if p := strings.TrimSpace(unquote(tok[1:])); p != "" {
				if !containsFoldStr(c.Projects, p) {
					c.Projects = append(c.Projects, p)
				}
			} else {
				title = append(title, tok)
			}
		case len(tok) > 1 && tok[0] == '>':
			if reKeyArg.MatchString(tok[1:]) {
				c.Parent = tok[1:]
			} else {
				c.Warnings = append(c.Warnings, "bad_parent:"+tok[1:])
				title = append(title, tok)
			}
		case len(tok) > 1 && tok[0] == '~':
			if f, err := strconv.ParseFloat(tok[1:], 64); err == nil && f >= 0 && reYAMLNum.MatchString(tok[1:]) {
				c.Est = &f
			} else {
				c.Warnings = append(c.Warnings, "bad_estimate:"+tok[1:])
				title = append(title, tok)
			}
		default:
			title = append(title, unquote(tok))
		}
	}
	c.Title = strings.Join(title, " ")
	return c
}

func containsFoldStr(xs []string, x string) bool {
	for _, y := range xs {
		if foldName(y) == foldName(x) {
			return true
		}
	}
	return false
}

// matchTypePrefix: an exact id or folded name wins, else a unique id prefix.
func matchTypePrefix(types []IssueType, v string) (string, bool) {
	f := foldName(v)
	if f == "" {
		return "", false
	}
	for _, t := range types {
		if t.ID == f || foldName(t.Name) == f {
			return t.ID, true
		}
	}
	hit := ""
	for _, t := range types {
		if strings.HasPrefix(t.ID, f) {
			if hit != "" {
				return "", false
			}
			hit = t.ID
		}
	}
	return hit, hit != ""
}

// NewIssueRegistry builds a registry from the two lists (defaults where a
// list is empty) after validating them; the reads in the vectors use it.
func NewIssueRegistry(statuses []IssueStatus, types []IssueType) (*IssueRegistry, string) {
	c := &Ctx{IssueStatuses: statuses, IssueTypes: types}
	r, err := c.issueRegistry()
	if err != nil {
		return nil, err.Message
	}
	return r, ""
}

// ---- labels (tags) registry (§4.3) ------------------------------------------------------

// IssueLabel is one entry of the optional book registry `issues.labels`:
// an id as written in an issue's `labels` and an optional colour, a
// tone name of the theme palette (never a hex value). A label absent from
// the registry is still a valid label, shown with the neutral tone.
type IssueLabel struct {
	ID    string `json:"id"`
	Color string `json:"color,omitempty"`
}

var reLabelColor = regexp.MustCompile(`^([1-6]|[a-z][a-z0-9-]{0,31})$`)

// ValidateIssueLabels checks `issues.labels` before it is stored: at most
// 200 entries, ids of 1 to 32 characters without spaces, control
// characters, `#`, `,`, `:` or `"`, unique ignoring case and accents, a
// colour that is a palette tone name or 1 to 6. "" when valid.
func ValidateIssueLabels(list []IssueLabel) string {
	if len(list) > 200 {
		return "issues.labels has at most 200 entries"
	}
	seen := map[string]bool{}
	for _, l := range list {
		if n := utf8.RuneCountInString(l.ID); n == 0 || n > 32 || badToken(l.ID, 32) || strings.ContainsAny(l.ID, " \t#,:\"") {
			return "invalid label id " + strconv.Quote(l.ID)
		}
		f := foldName(l.ID)
		if seen[f] {
			return "duplicate label " + l.ID
		}
		seen[f] = true
		if l.Color != "" && !reLabelColor.MatchString(l.Color) {
			return "invalid colour on " + l.ID + " (a palette tone name or 1 to 6, not hex)"
		}
	}
	return ""
}

// CanonLabels maps each label to the spelling of the registry entry that
// matches it ignoring case and accents (an unknown label stays as written),
// without duplicates.
func CanonLabels(labels []string, reg []IssueLabel) []string {
	out := []string{}
	for _, l := range labels {
		for _, e := range reg {
			if foldName(e.ID) == foldName(l) {
				l = e.ID
				break
			}
		}
		if !containsFoldStr(out, l) {
			out = append(out, l)
		}
	}
	return out
}

// ParseCaptureLabels is ParseCapture whose `#tag` tokens are spelled as
// the book's label registry spells them.
func ParseCaptureLabels(line string, types []IssueType, labels []IssueLabel) Capture {
	c := ParseCapture(line, types)
	c.Labels = CanonLabels(c.Labels, labels)
	return c
}
