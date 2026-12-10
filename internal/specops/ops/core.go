package ops

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Error codes (SPEC-OPS §6). The HTTP status is the executor's concern.
const (
	ErrInvalidArgs  = "invalid_args"  // 422: args do not match the schema or are inconsistent
	ErrWrongKind    = "wrong_kind"    // 422: the op does not apply to this note kind
	ErrStaleAddress = "stale_address" // 409: the address no longer resolves; details.fresh holds a fresh read
	ErrAmbiguous    = "ambiguous"     // 409: the address resolves to more than one target
	ErrUnparseable  = "unparseable"   // 409: the note text cannot be parsed for this op (invalid canvas JSON)
	ErrNotFound     = "not_found"     // 404: a note named in a multi-note op does not exist
	ErrConflict     = "conflict"      // 409: a create target already exists
	ErrUnknownOp    = "unknown_op"    // 422
	ErrImmutable    = "immutable_key" // 422: note.meta.set on id / created_at
	// ErrUnsupportedModel: a v1 project op on a book with projects.model 2, or a v2-only op
	// on a model-1 book (SPEC-PROJECTS-V2 §7).
	ErrUnsupportedModel = "unsupported_model" // 409
)

// OpError is a planner failure. A failed plan never yields edits.
type OpError struct {
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Details map[string]any `json:"details,omitempty"`
}

func (e *OpError) Error() string { return e.Code + ": " + e.Message }

func errf(code, format string, a ...any) *OpError {
	return &OpError{Code: code, Message: fmt.Sprintf(format, a...)}
}

// Frontmatter modes (SPEC-OPS §4.3).
const (
	// FrontmatterExternal: the text is a note body as the server CRDT holds
	// it (no frontmatter). Meta changes are returned as Plan.Meta and
	// applied by the executor through PATCH meta (per-key LWW).
	FrontmatterExternal = "external"
	// FrontmatterInline: the text is a whole file (local books, TUI). Meta
	// changes are lowered into edits of the YAML block.
	FrontmatterInline = "inline"
)

// Ctx is the planning context the executor supplies. Everything a
// planner needs that is not in the text or the args is here, so plans
// are deterministic and replayable.
type Ctx struct {
	// Kind of the note: markdown | board | canvas.
	Kind string `json:"kind,omitempty"`
	// Frontmatter mode: external (default) or inline.
	Frontmatter string `json:"frontmatter,omitempty"`
	// Meta is the note's current frontmatter in external mode.
	Meta map[string]any `json:"meta,omitempty"`
	// Today is the local date (YYYY-MM-DD) used by stamps and sprints.
	Today string `json:"today,omitempty"`
	// Seed makes generated ids deterministic (executor: idempotency key + op index).
	Seed string `json:"seed,omitempty"`
	// Stamp enables ✅/➕ date stamps (default on for `lumi: sprint` boards).
	Stamp *bool `json:"stamp,omitempty"`
	// Path of the note (multi-note ops resolve relative paths from it).
	Path string `json:"path,omitempty"`
	// LinkStyle is how planners write links to notes (card.promote, …):
	// "markdown" (default, `[Título](<rel/path.md>)`) or "wiki" (the
	// shortest unambiguous `[[…]]`). Clients pass their link_format.
	LinkStyle string `json:"link_style,omitempty"`
	// Daily is the book's daily-note setting (daily.open, agenda.read;
	// SPEC-DATES §5). Nil = DefaultDaily.
	Daily *DailyConfig `json:"daily,omitempty"`
	// Now is the wall clock in the book's zone, `YYYY-MM-DDTHH:MM[:SS]`
	// (a zone suffix is ignored): {{time}} in templates (SPEC-TEMPLATES).
	// Absent = no clock ({{time}} is left as written).
	Now string `json:"now,omitempty"`
	// TZ is the book timezone (IANA name, SPEC-DATES `timezone`). It
	// resolves an instant in Now (one with a Z or ±hh:mm suffix) to the
	// book's wall clock; empty or invalid = America/Sao_Paulo.
	TZ string `json:"tz,omitempty"`
	// Project is the call's project context (SPEC-PROJECTS-V2 §3.6): the
	// project whose view or capture line created the issue.
	Project string `json:"project,omitempty"`
	// Book is the book's name ({{book}}).
	Book string `json:"book,omitempty"`
	// Templates is the book setting `templates` (nil = folder "Modelos").
	Templates *TemplatesConfig `json:"templates,omitempty"`
	// Rules are the book's folder rules (SPEC-TEMPLATES §3).
	Rules []FolderRule `json:"rules,omitempty"`
	// Template is the template note a single-note op names
	// (template.insert); the runner reads it.
	Template *TemplateNote `json:"template,omitempty"`
	// Projects is the book's projects v2 configuration (book settings
	// projects.model/overview/folders, issues.prefix/seq; SPEC-PROJECTS-V2).
	// Nil = model 1: the v1 project planners run.
	Projects *ProjectsConfig `json:"projects,omitempty"`
	// IssueStatuses and IssueTypes are the book's registries (SPEC-PROJECTS-V2
	// §4). Empty = the defaults.
	IssueStatuses []IssueStatus `json:"issue_statuses,omitempty"`
	IssueTypes    []IssueType   `json:"issue_types,omitempty"`
	// IssueLabels is the optional label registry (`issues.labels`, §4.3).
	IssueLabels []IssueLabel `json:"issue_labels,omitempty"`
	// Neighbors are the ranks of the anchors of issue.move / issue.create
	// the executor read under the rank lock (SPEC-PROJECTS-V2 §5). Nil =
	// the planner derives them from the rows it was handed.
	Neighbors *Neighbors `json:"neighbors,omitempty"`
	// Me is the signed-in username (the filter term assignee:me).
	Me string `json:"me,omitempty"`
	// TaskStatuses is the book's status registry (book_settings
	// task_statuses; SPEC-PROJECTS §2). Empty = DefaultTaskStatuses.
	TaskStatuses []TaskStatus `json:"task_statuses,omitempty"`
	// Quadro vivo (SPEC-QUADRO-VIVO §14). Author is the session's username
	// (comment.* writes it; never from args), Agent is true for ai:* origins
	// (written " (agente)"). FlowPolicy is issues.flow_policy (free when
	// empty; planners enforce only block). Follow is the issue's resolved
	// follow rule (book default merged with the project override; nil =
	// the book default {started: doing, all_done: done}; `false` = off).
	// Trail is issues.trail (nil = true). CommentsHeading is
	// comments.heading (default "Comentários").
	Author          string      `json:"author,omitempty"`
	Agent           bool        `json:"agent,omitempty"`
	FlowPolicy      string      `json:"flow_policy,omitempty"`
	Follow          *FollowRule `json:"follow,omitempty"`
	Trail           *bool       `json:"trail,omitempty"`
	CommentsHeading string      `json:"comments_heading,omitempty"`

	idn       int
	statusSet *StatusSet
	// text is the note's whole text in inline mode (its frontmatter is
	// what Meta is in external mode, for stamp).
	text string
}

func (c *Ctx) inline() bool { return c.Frontmatter == FrontmatterInline }

func (c *Ctx) stamp() bool {
	if c.Stamp != nil {
		return *c.Stamp
	}
	meta := c.Meta
	if meta == nil && c.inline() && c.text != "" {
		meta = ReadFrontmatter(c.text) // inline: the note's own frontmatter
	}
	v, _ := meta["lumi"].(string)
	return v == "sprint"
}

// stamped is ctx with stamps on: a recurring item that enters DONE is
// always stamped ✅ (SPEC-DATES §3.4), whatever ctx.stamp says.
func (c *Ctx) stamped() *Ctx {
	if c.stamp() {
		return c
	}
	cp := *c
	on := true
	cp.Stamp = &on
	return &cp
}

func (c *Ctx) today() string {
	if c.Today != "" {
		return c.Today
	}
	if w := c.wallNow(); w != "" {
		return w[:10]
	}
	return time.Now().Format("2006-01-02")
}

// MetaPatch is a frontmatter change (per-key last-writer-wins).
type MetaPatch struct {
	Set   map[string]any `json:"set,omitempty"`
	Unset []string       `json:"unset,omitempty"`
}

func (m *MetaPatch) empty() bool { return m == nil || (len(m.Set) == 0 && len(m.Unset) == 0) }

// Plan is a planner's output in byte offsets.
type Plan struct {
	Edits  []Edit
	Result any
	Meta   *MetaPatch
}

// Output is a plan in wire form (UTF-16), with its inverse.
type Output struct {
	Edits   []WireEdit `json:"edits"`
	Inverse []WireEdit `json:"inverse"`
	Result  any        `json:"result,omitempty"`
	Meta    *MetaPatch `json:"meta,omitempty"`
	// MetaInverse restores the previous values of the keys Meta touched.
	MetaInverse *MetaPatch `json:"meta_inverse,omitempty"`
}

// ---- hashing and ids -------------------------------------------------------

// FNV1a32 is the 32-bit FNV-1a hash of s's UTF-8 bytes.
func FNV1a32(s string) uint32 {
	h := uint32(2166136261)
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	return h
}

// Hash is the address hash: FNV-1a 32 as 8 lowercase hex digits.
func Hash(s string) string { return fmt.Sprintf("%08x", FNV1a32(s)) }

const base36 = "0123456789abcdefghijklmnopqrstuvwxyz"

// nextBlockID is a deterministic 6-char base36 `^id` from the seed.
func (c *Ctx) nextBlockID() string {
	c.idn++
	h := FNV1a32(c.Seed + "#" + strconv.Itoa(c.idn))
	var b [6]byte
	for i := 5; i >= 0; i-- {
		b[i] = base36[h%36]
		h /= 36
	}
	return string(b[:])
}

// nextCanvasID is a deterministic 16-hex canvas id (Obsidian's shape).
func (c *Ctx) nextCanvasID() string {
	c.idn++
	n := strconv.Itoa(c.idn)
	return fmt.Sprintf("%08x%08x", FNV1a32(c.Seed+"#"+n), FNV1a32(c.Seed+"@"+n))
}

// ---- args decoding ------------------------------------------------------------

func decodeArgs(raw json.RawMessage, v any) *OpError {
	if len(raw) == 0 {
		raw = json.RawMessage("{}")
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errf(ErrInvalidArgs, "args: %v", err)
	}
	return nil
}

// oneLine collapses line breaks to spaces and trims (titles, card first lines).
func oneLine(s string) string {
	s = strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ").Replace(s)
	return strings.TrimSpace(s)
}

// lineAt returns the line containing offset i: [start, contentEnd) and next.
func lineAt(t string, i int) (start, cEnd, next int) {
	start = strings.LastIndexByte(t[:i], '\n') + 1
	next = len(t)
	if nl := strings.IndexByte(t[i:], '\n'); nl >= 0 {
		next = i + nl + 1
	}
	cEnd = next
	if cEnd > start && t[cEnd-1] == '\n' {
		cEnd--
	}
	if cEnd > start && t[cEnd-1] == '\r' {
		cEnd--
	}
	return
}

func eolOf(t string) string {
	if strings.Contains(t, "\r\n") {
		return "\r\n"
	}
	return "\n"
}

var isoDate = func(s string) bool {
	_, err := time.Parse("2006-01-02", s)
	return err == nil
}

// BlockID is the n-th (1-based) `^id` a plan with this seed generates.
func BlockID(seed string, n int) string { c := Ctx{Seed: seed, idn: n - 1}; return c.nextBlockID() }

// CanvasID is the n-th (1-based) canvas id a plan with this seed generates.
func CanvasID(seed string, n int) string { c := Ctx{Seed: seed, idn: n - 1}; return c.nextCanvasID() }
