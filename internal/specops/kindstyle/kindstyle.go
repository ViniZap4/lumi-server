// Package kindstyle is the Go reference of docs/SPEC-CORES-TIPOS.md
// (colours and styles by kind): the tone grammar, kind resolution from path
// and frontmatter, issue type and folder styles, folder-style validation and
// rename rewrite, and the internal link icon decision. Every function is
// pure; the vectors in vectors/kindstyle hold each port (web, Apple, TUI) to
// the same answers.
package kindstyle

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// ---- tones (§2) --------------------------------------------------------------

// ToneGrammar is the stored tone grammar. Everything else, hex included, is
// not a tone.
const ToneGrammar = `^(ink|muted)$|^(primary|secondary|accent|success|warning|danger|info)(-strong)?$|^[1-6]$`

var reTone = regexp.MustCompile(ToneGrammar)

// ValidTone reports whether s is a storable tone token.
func ValidTone(s string) bool { return reTone.MatchString(s) }

// ---- tables (§4, §5.1, §7.2) -------------------------------------------------

// Style is `{icon, tone}` for one item; Unregistered marks an issue type that
// the book's registry does not hold (the dashed issue.unknown glyph).
type Style struct {
	Icon         string `json:"icon"`
	Tone         string `json:"tone"`
	Unregistered bool   `json:"unregistered,omitempty"`
}

// KindRow is one row of the §4 table (issues excepted: §5).
type KindRow struct{ Kind, Icon, Tone string }

// Kinds is the §4 table.
var Kinds = []KindRow{
	{"note", "note", "ink"},
	{"note.daily", "note.daily", "info"},
	{"note.template", "note.template", "muted"},
	{"project", "project", "primary"},
	{"project.overview", "project.overview", "accent"},
	{"cycle", "cycle", "info"},
	{"release", "release", "success"},
	{"canvas", "canvas", "secondary"},
	{"board", "board", "warning"},
	{"view.table", "view.table", "ink"},
	{"view.calendar", "view.calendar", "ink"},
	{"sheet", "sheet", "success"},
	{"slides", "slides", "accent"},
	{"folder", "folder", "muted"},
	{"attachment.image", "attachment.image", "muted"},
	{"attachment.pdf", "attachment.pdf", "muted"},
	{"attachment.audio", "attachment.audio", "muted"},
	{"attachment.video", "attachment.video", "muted"},
	{"attachment.archive", "attachment.archive", "muted"},
	{"attachment.other", "attachment.other", "muted"},
	{"book", "book", "ink"},
	{"book.bound", "book.bound", "ink"},
	{"book.mirror", "book.mirror", "ink"},
	{"link.unresolved", "link.note", "muted"},
}

func row(kind string) Style {
	for _, r := range Kinds {
		if r.Kind == kind {
			return Style{Icon: r.Icon, Tone: r.Tone}
		}
	}
	return Style{Icon: "note", Tone: "ink"}
}

// NoteExtensions are the extensions that stay notes (§3 rule 2).
var NoteExtensions = []string{"md", "markdown", "mdown", "txt"}

// AttachmentExtensions mirrors vectors/icons/icons.json `attachment_extensions`
// (SPEC-CORES-TIPOS §12 C5: that file wins until it becomes the union).
var AttachmentExtensions = map[string][]string{
	"image":   {"png", "jpg", "jpeg", "gif", "webp", "svg", "heic", "avif"},
	"pdf":     {"pdf"},
	"audio":   {"mp3", "m4a", "wav", "ogg", "flac"},
	"video":   {"mp4", "mov", "webm", "mkv"},
	"archive": {"zip", "tar", "gz", "tgz", "7z"},
}

// IssueIcons are the icon ids an issue type entry may pick (§5.1, §5.2).
var IssueIcons = []string{"issue.epic", "issue.feature", "issue.task", "issue.bug", "issue.chore", "issue.hotfix", "issue.test", "issue.docs"}

// FolderIcons are the closed set of §7.2.
var FolderIcons = []string{"folder", "folder.star", "folder.archive", "folder.inbox", "folder.people", "folder.code", "folder.media", "folder.journal"}

// issueDefaults is §5.1, keyed by type id. It applies whenever the registry
// entry has no valid icon or tone of its own (hotfix, test, teste and docs
// only once the book registers them).
var issueDefaults = map[string]Style{
	"epic":    {Icon: "issue.epic", Tone: "secondary"},
	"feature": {Icon: "issue.feature", Tone: "accent"},
	"task":    {Icon: "issue.task", Tone: "primary"},
	"bug":     {Icon: "issue.bug", Tone: "danger"},
	"chore":   {Icon: "issue.chore", Tone: "muted"},
	"hotfix":  {Icon: "issue.hotfix", Tone: "danger-strong"},
	"test":    {Icon: "issue.test", Tone: "info"},
	"teste":   {Icon: "issue.test", Tone: "info"},
	"docs":    {Icon: "issue.docs", Tone: "ink"},
}

// ---- inputs ------------------------------------------------------------------

// Meta is the frontmatter subset of the kind index (§3.1). Empty strings are
// absent keys.
type Meta struct {
	Lumi           string `json:"lumi,omitempty"`
	Type           string `json:"type,omitempty"`
	Scope          string `json:"scope,omitempty"`
	LumiView       string `json:"lumi-view,omitempty"`
	KanbanPlugin   string `json:"kanban-plugin,omitempty"`
	LegacyOverview bool   `json:"overview,omitempty"`
}

// Item is `{path, is_dir, meta?}`; paths are book-relative and `/`-separated.
type Item struct {
	Path  string `json:"path"`
	IsDir bool   `json:"is_dir,omitempty"`
	Meta  *Meta  `json:"meta,omitempty"`
}

// IssueType is one entry of the book's `issue_types` registry.
type IssueType struct {
	ID      string `json:"id"`
	Name    string `json:"name,omitempty"`
	Level   int    `json:"level,omitempty"`
	Default bool   `json:"default,omitempty"`
	Icon    string `json:"icon,omitempty"`
	Tone    string `json:"tone,omitempty"`
}

// DefaultIssueTypes is the default registry (SPEC-PROJECTS-V2 §4.2).
func DefaultIssueTypes() []IssueType {
	return []IssueType{
		{ID: "epic", Name: "Épico", Level: 0},
		{ID: "feature", Name: "Feature", Level: 1},
		{ID: "task", Name: "Tarefa", Level: 2, Default: true},
		{ID: "bug", Name: "Bug", Level: 2},
		{ID: "chore", Name: "Manutenção", Level: 2},
	}
}

// FolderEntry is one `explorer.folders` entry (§7.1). Inherit nil means true.
type FolderEntry struct {
	Path    string `json:"path"`
	Tone    string `json:"tone,omitempty"`
	Icon    string `json:"icon,omitempty"`
	Inherit *bool  `json:"inherit,omitempty"`
}

// Book is the slice of book settings the resolvers read. IssueTypes nil means
// the default registry; an empty non-nil slice is an empty registry.
type Book struct {
	TemplatesFolder string        `json:"templates_folder,omitempty"`
	DailyFolder     string        `json:"daily_folder,omitempty"`
	IssueTypes      []IssueType   `json:"issue_types,omitempty"`
	Folders         []FolderEntry `json:"folders,omitempty"`
}

// Result is `{kind, type?, icon, tone, unregistered?}`.
type Result struct {
	Kind string `json:"kind"`
	Type string `json:"type,omitempty"`
	Style
}

// ---- helpers -----------------------------------------------------------------

func key(s string) string { return ops.NFDKey(s) }

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}

// inFolder reports whether path is below folder (whole segments, case
// sensitive, canonically equivalent Unicode).
func inFolder(path, folder string) bool {
	folder = strings.Trim(folder, "/")
	if folder == "" {
		return false
	}
	return strings.HasPrefix(key(path), key(folder)+"/")
}

var reExt = regexp.MustCompile(`\.([^./]+)$`)

func attachmentKind(ext string) string {
	for _, k := range []string{"image", "pdf", "audio", "video", "archive"} {
		if contains(AttachmentExtensions[k], ext) {
			return "attachment." + k
		}
	}
	return "attachment.other"
}

// ---- KindOf (§3) -------------------------------------------------------------

// KindOf resolves the kind, icon and tone of an item, first rule wins.
func KindOf(item Item, book Book) Result {
	if item.IsDir {
		st := FolderStyle(item.Path, book.Folders)
		return Result{Kind: "folder", Style: st}
	}
	last := item.Path
	if i := strings.LastIndex(last, "/"); i >= 0 {
		last = last[i+1:]
	}
	if m := reExt.FindStringSubmatch(last); m != nil {
		ext := asciiLower(m[1])
		if ext == "canvas" {
			return Result{Kind: "canvas", Style: row("canvas")}
		}
		if !contains(NoteExtensions, ext) {
			k := attachmentKind(ext)
			return Result{Kind: k, Style: row(k)}
		}
	}
	tf := book.TemplatesFolder
	if tf == "" {
		tf = "Modelos"
	}
	if inFolder(item.Path, tf) {
		return Result{Kind: "note.template", Style: row("note.template")}
	}
	meta := item.Meta
	if meta == nil {
		meta = &Meta{}
	}
	simple := func(k string) Result { return Result{Kind: k, Style: row(k)} }
	switch strings.TrimSpace(meta.Lumi) {
	case "project":
		if meta.Scope == "all" || meta.LegacyOverview {
			return simple("project.overview")
		}
		return simple("project")
	case "issue":
		return issueResult(strings.TrimSpace(meta.Type), book.IssueTypes)
	case "epic":
		return issueResult("epic", book.IssueTypes)
	case "cycle", "sprint":
		return simple("cycle")
	case "release", "milestone":
		return simple("release")
	case "sheet":
		return simple("sheet")
	case "slides":
		return simple("slides")
	}
	if meta.LumiView == "table" {
		return simple("view.table")
	}
	if meta.KanbanPlugin != "" {
		return simple("board")
	}
	if inFolder(item.Path, book.DailyFolder) {
		return simple("note.daily")
	}
	return simple("note")
}

func issueResult(typ string, reg []IssueType) Result {
	if reg == nil {
		reg = DefaultIssueTypes()
	}
	if typ == "" {
		typ = "task"
		for _, t := range reg {
			if t.Default {
				typ = t.ID
				break
			}
		}
	}
	return Result{Kind: "issue", Type: typ, Style: IssueStyle(typ, reg)}
}

// ---- IssueStyle (§5.1) -------------------------------------------------------

// IssueStyle resolves the icon and tone of an issue type against the book's
// registry (nil = the default registry). An invalid stored icon or tone, hex
// included, reads as the default and is never an error.
func IssueStyle(typ string, registry []IssueType) Style {
	if registry == nil {
		registry = DefaultIssueTypes()
	}
	var entry *IssueType
	for i := range registry {
		if registry[i].ID == typ {
			entry = &registry[i]
			break
		}
	}
	if entry == nil {
		return Style{Icon: "issue.unknown", Tone: "muted", Unregistered: true}
	}
	def, hasDef := issueDefaults[typ]
	st := Style{Icon: "issue.unknown", Tone: "muted"}
	if hasDef {
		st = def
	}
	if contains(IssueIcons, entry.Icon) {
		st.Icon = entry.Icon
	}
	if ValidTone(entry.Tone) {
		st.Tone = entry.Tone
	}
	return st
}

// ---- Folder styles (§7) ------------------------------------------------------

func validFolderPath(p string) string {
	switch {
	case p == "" || len(p) > 512:
		return "path is 1 to 512 bytes"
	case strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/"):
		return "leading or trailing slash"
	case strings.ContainsRune(p, '\\') || hasControl(p):
		return "backslash or control character"
	case !isNFC(p):
		return "path not NFC"
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "empty, . or .. segment"
		}
	}
	if p == ".lumi" || strings.HasPrefix(p, ".lumi/") {
		return ".lumi is reserved"
	}
	return ""
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return true
		}
	}
	return false
}

// isNFC is conservative: any combining mark means "not NFC" (a mark that does
// not compose is vanishingly rare in folder names).
func isNFC(s string) bool {
	for _, r := range s {
		if (r >= 0x300 && r <= 0x36f) || (r >= 0x1ab0 && r <= 0x1aff) || (r >= 0x1dc0 && r <= 0x1dff) || (r >= 0x20d0 && r <= 0x20ff) || (r >= 0xfe20 && r <= 0xfe2f) {
			return false
		}
	}
	return true
}

// ValidateFolderStyles checks a raw `explorer.folders` list before it is
// stored (§7.1). It returns "" when valid, else the first error; the whole
// list is refused. Entries are raw maps so unknown keys and a non-boolean
// `inherit` are caught.
func ValidateFolderStyles(list []map[string]any) string {
	if len(list) > 500 {
		return "at most 500 entries"
	}
	if b, err := json.Marshal(list); err != nil || len(b) > 64<<10 {
		return "explorer.folders is larger than 64 KiB"
	}
	seen := map[string]bool{}
	for _, e := range list {
		for k := range e {
			if k != "path" && k != "tone" && k != "icon" && k != "inherit" {
				return "unknown key"
			}
		}
		path, ok := e["path"].(string)
		if !ok {
			return "path is a string"
		}
		if m := validFolderPath(path); m != "" {
			return m
		}
		if seen[path] {
			return "duplicate path"
		}
		seen[path] = true
		tone, hasTone := e["tone"]
		icon, hasIcon := e["icon"]
		if hasTone {
			if s, ok := tone.(string); !ok || !ValidTone(s) {
				return "invalid tone"
			}
		}
		if hasIcon {
			if s, ok := icon.(string); !ok || !contains(FolderIcons, s) {
				return "invalid icon"
			}
		}
		if v, has := e["inherit"]; has {
			if _, ok := v.(bool); !ok {
				return "inherit is a boolean"
			}
		}
		if !hasTone && !hasIcon {
			return "needs tone or icon"
		}
	}
	return ""
}

// ReadFolderStyles is the read-side clean-up: an entry with an invalid path is
// dropped, an invalid tone or icon reads as absent, an entry left without
// either is dropped; the first entry of a duplicated path wins. Never an
// error (a style is cosmetic).
func ReadFolderStyles(list []FolderEntry) []FolderEntry {
	var out []FolderEntry
	seen := map[string]bool{}
	for _, e := range list {
		p := strings.TrimSpace(e.Path)
		if e.Path != p || validFolderPathRead(p) != "" || seen[key(p)] {
			continue
		}
		seen[key(p)] = true
		if !ValidTone(e.Tone) {
			e.Tone = ""
		}
		if !contains(FolderIcons, e.Icon) {
			e.Icon = ""
		}
		if e.Tone == "" && e.Icon == "" {
			continue
		}
		out = append(out, e)
	}
	return out
}

// validFolderPathRead is validFolderPath minus the NFC rule: a decomposed
// path from a hand edit still names the folder (compared by NFD key).
func validFolderPathRead(p string) string {
	if p == "" || len(p) > 512 || strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") || strings.ContainsRune(p, '\\') || hasControl(p) {
		return "invalid"
	}
	for _, seg := range strings.Split(p, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "invalid"
		}
	}
	return ""
}

// FolderStyle is the effective icon and tone of a folder (§7.3): the icon is
// the folder's own entry, else `folder` (icons never inherit); the tone is
// the entry's own, else the nearest ancestor entry that has a tone when that
// entry's `inherit` is not false (else stop), else `muted`.
func FolderStyle(path string, folders []FolderEntry) Style {
	byPath := map[string]FolderEntry{}
	for _, e := range ReadFolderStyles(folders) {
		byPath[key(e.Path)] = e
	}
	st := Style{Icon: "folder", Tone: "muted"}
	own, hasOwn := byPath[key(path)]
	if hasOwn && own.Icon != "" {
		st.Icon = own.Icon
	}
	if hasOwn && own.Tone != "" {
		st.Tone = own.Tone
		return st
	}
	for p := path; ; {
		i := strings.LastIndex(p, "/")
		if i < 0 {
			break
		}
		p = p[:i]
		if e, ok := byPath[key(p)]; ok && e.Tone != "" {
			if e.Inherit == nil || *e.Inherit {
				st.Tone = e.Tone
			}
			break
		}
	}
	return st
}

// RewriteFolderStyles follows a folder move or delete (§7.4): every entry
// whose path equals `from` or lies under `from/` gets the new prefix, or is
// removed when to is nil. Only keys change, never a style.
func RewriteFolderStyles(list []FolderEntry, from string, to *string) []FolderEntry {
	out := make([]FolderEntry, 0, len(list))
	fk := key(from)
	for _, e := range list {
		k := key(e.Path)
		switch {
		case k == fk:
			if to == nil {
				continue
			}
			e.Path = *to
		case strings.HasPrefix(k, fk+"/"):
			if to == nil {
				continue
			}
			// from is a whole-segment prefix of e.Path in NFD terms; cut by
			// segment count so the original spelling of the rest is kept.
			n := strings.Count(from, "/") + 1
			segs := strings.SplitN(e.Path, "/", n+1)
			e.Path = *to + "/" + segs[n]
		}
		out = append(out, e)
	}
	return out
}

// ---- LinkIcon (§8) -----------------------------------------------------------

// Link is the inline link being decorated.
type Link struct {
	T         string `json:"t"` // "link" or "wikilink"
	Href      string `json:"href,omitempty"`
	Target    string `json:"target,omitempty"`
	Heading   string `json:"heading,omitempty"`
	InCode    bool   `json:"in_code,omitempty"`
	Embed     bool   `json:"embed,omitempty"`
	ImageOnly bool   `json:"image_only,omitempty"`
}

// Resolution is the shared link resolver's answer (vectors/links); nil means
// unresolved. KnownKind false: the kind index has no meta for the target yet.
type Resolution struct {
	Path      string `json:"path"`
	Ambiguous bool   `json:"ambiguous,omitempty"`
	KindKnown *bool  `json:"kind_known,omitempty"`
}

// Settings are the two toggles; the zero value is both off, use
// DefaultSettings for the shipped defaults.
type Settings struct {
	LinkKindIcons bool
	KindTones     bool
}

// DefaultSettings has both toggles on.
func DefaultSettings() Settings { return Settings{LinkKindIcons: true, KindTones: true} }

// LinkResult is the icon decision. Tone `link` means the link colour; Style
// is normal, ambiguous or unresolved; Dash marks an unregistered issue type.
type LinkResult struct {
	Icon  string `json:"icon"`
	Tone  string `json:"tone"`
	Style string `json:"style"`
	Dash  bool   `json:"dash,omitempty"`
}

var reScheme = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*:`)

// LinkIcon decides the kind icon of an internal link, or nil for none. files
// is the book's path index (path -> kind inputs); a resolved path that is not
// in it is read by its path alone.
func LinkIcon(from string, link Link, res *Resolution, files []Item, book Book, s Settings) *LinkResult {
	if !s.LinkKindIcons || link.Embed || link.InCode || link.ImageOnly {
		return nil
	}
	switch link.T {
	case "link":
		if reScheme.MatchString(link.Href) || strings.HasPrefix(link.Href, "#") {
			return nil
		}
	case "wikilink":
		if link.Target == "" {
			return nil
		}
	default:
		return nil
	}
	if res == nil {
		return &LinkResult{Icon: "link.note", Tone: "muted", Style: "unresolved"}
	}
	if key(res.Path) == key(from) {
		return nil
	}
	style := "normal"
	if res.Ambiguous {
		style = "ambiguous"
	}
	if res.KindKnown != nil && !*res.KindKnown {
		return &LinkResult{Icon: "note", Tone: "link", Style: style}
	}
	item := Item{Path: res.Path}
	for _, f := range files {
		if key(f.Path) == key(res.Path) {
			item = f
			break
		}
	}
	r := KindOf(item, book)
	out := &LinkResult{Icon: r.Icon, Tone: r.Tone, Style: style}
	if r.Kind == "issue" && r.Unregistered {
		out.Dash = true
	}
	if !s.KindTones || out.Tone == "ink" {
		out.Tone = "link"
	}
	return out
}
