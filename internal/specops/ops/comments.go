package ops

// Comments as [!comment] callouts (docs/SPEC-QUADRO-VIVO.md §10):
//
//	> [!comment]- @vinizap (agente) · 2026-12-07 21:20 · editado · re ^c1 ^c2
//	> body (markdown)
//
// A comment is a top-level callout of kind `comment` (any case) whose
// title matches the header grammar; anything else of that kind is
// malformed (rendered, never edited by ops). Threads are flat: a root
// and its replies (`re ^<root>`). Resolved = folded (`[!comment]-`), the
// root decides. comment.* planners edit only inside comment blocks and
// the section heading they create. Vectors: vectors/quadro/comments.json.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// CommentsHeading is the default section heading (book setting comments.heading).
const CommentsHeading = "Comentários"

// Comment is one parsed comment. Lines are 1-based and inclusive.
type Comment struct {
	Line      int    `json:"line"`
	EndLine   int    `json:"end_line"`
	Malformed bool   `json:"malformed,omitempty"`
	ID        string `json:"id,omitempty"`
	Author    string `json:"author,omitempty"`
	Agent     bool   `json:"agent"`
	At        string `json:"at,omitempty"` // YYYY-MM-DD HH:MM, floating in the book zone
	Edited    bool   `json:"edited"`
	Fold      string `json:"fold"` // "", "-" (resolved) or "+"
	Re        string `json:"re,omitempty"`
	Body      string `json:"body,omitempty"`
	// Header is the title after the kind and fold sign (`@author … ^id`),
	// what the ledger's header_sha256 hashes.
	Header string `json:"-"`

	start, end   int // byte range of the callout lines, the last EOL included
	headerStart  int // offset of the title text
	foldAt       int // offset just past `]` (where the fold sign is or goes)
	bodyStart    int // offset of the first body line (== end when none)
	bodyEnd      int // end of the last body line's content
	lastLineCEnd int // end of the callout's last line content
	lineIdx      int // 0-based index of the header line
	endIdx       int // 0-based index of the last line
}

// CommentThread is a root and its replies in document order.
type CommentThread struct {
	Root     string   `json:"root"`
	Replies  []string `json:"replies"`
	Resolved bool     `json:"resolved"`
	// RootMissing: the root was deleted; the replies read "resposta a um
	// comentário removido".
	RootMissing bool `json:"root_missing,omitempty"`
}

var (
	reCommentHead = regexp.MustCompile(`^>[ \t]?\[!([A-Za-z]+)\]([+-]?)(.*)$`)
	reCommentID   = `c[1-9][0-9]{0,8}`
	reCommentTtl  = regexp.MustCompile(`^@([A-Za-z0-9._-]{1,64})( \(agente\))? · (\d{4}-\d{2}-\d{2}) (\d{2}:\d{2})( · editado)?(?: · re \^(` + reCommentID + `))? \^(` + reCommentID + `)$`)
	reBodyTailID  = regexp.MustCompile(`(^|[ \t])\^([A-Za-z0-9-]+)$`)
	reBodyTailEsc = regexp.MustCompile(`(^|[ \t])\\\^([A-Za-z0-9-]+)$`)
)

// commentBlocks finds every top-level [!comment] callout (well-formed or not).
func commentBlocks(text string, ls []mdLine) []Comment {
	var out []Comment
	for i := 0; i < len(ls); i++ {
		l := ls[i]
		if l.inFence {
			continue
		}
		m := reCommentHead.FindStringSubmatchIndex(l.s)
		if m == nil || !strings.EqualFold(l.s[m[2]:m[3]], "comment") {
			continue
		}
		j := i
		for j+1 < len(ls) && !ls[j+1].inFence && strings.HasPrefix(ls[j+1].s, ">") {
			j++
		}
		c := Comment{Line: i + 1, EndLine: j + 1, lineIdx: i, endIdx: j,
			start: l.start, end: ls[j].end, foldAt: l.start + m[3] + 1, lastLineCEnd: ls[j].cEnd}
		c.Fold = l.s[m[4]:m[5]]
		title := l.s[m[6]:m[7]]
		lead := len(title) - len(strings.TrimLeft(title, " \t"))
		c.headerStart = l.start + m[6] + lead
		title = strings.TrimSpace(title)
		var body []string
		for k := i + 1; k <= j; k++ {
			s := ls[k].s[1:]
			if strings.HasPrefix(s, " ") {
				s = s[1:]
			}
			body = append(body, s)
		}
		if n := len(body); n > 0 {
			body[n-1] = reBodyTailEsc.ReplaceAllString(body[n-1], "$1^$2")
		}
		c.bodyStart, c.bodyEnd = l.end, l.end
		if j > i {
			c.bodyStart, c.bodyEnd = ls[i+1].start, ls[j].cEnd
		}
		t := reCommentTtl.FindStringSubmatch(title)
		if t == nil || !validCommentTime(t[3], t[4]) {
			out = append(out, Comment{Line: c.Line, EndLine: c.EndLine, Malformed: true, start: c.start, end: c.end, lineIdx: i, endIdx: j})
			i = j
			continue
		}
		c.Header = title
		c.Author, c.Agent, c.At, c.Edited, c.Re, c.ID = t[1], t[2] != "", t[3]+" "+t[4], t[5] != "", t[6], t[7]
		c.Body = strings.Join(body, "\n")
		out = append(out, c)
		i = j
	}
	return out
}

func validCommentTime(d, hm string) bool {
	_, err := time.Parse("2006-01-02 15:04", d+" "+hm)
	return err == nil
}

// commentLines marks the 0-based lines inside comment callouts.
func commentLines(text string, ls []mdLine) map[int]bool {
	out := map[int]bool{}
	for _, c := range commentBlocks(text, ls) {
		for k := c.lineIdx; k <= c.endIdx; k++ {
			out[k] = true
		}
	}
	return out
}

// ParseComments reads every comment of a note and groups the threads.
func ParseComments(text string) ([]Comment, []CommentThread) {
	cs := commentBlocks(text, scanMarkdown(text))
	return cs, commentThreads(cs)
}

func commentThreads(cs []Comment) []CommentThread {
	threads := []CommentThread{}
	at := map[string]int{}
	byID := map[string]Comment{}
	for _, c := range cs {
		if !c.Malformed {
			if _, dup := byID[c.ID]; !dup {
				byID[c.ID] = c
			}
		}
	}
	for _, c := range cs {
		if c.Malformed {
			continue
		}
		root := c.ID
		if c.Re != "" {
			root = c.Re
		}
		k, ok := at[root]
		if !ok {
			k = len(threads)
			at[root] = k
			_, have := byID[root]
			threads = append(threads, CommentThread{Root: root, Replies: []string{}, RootMissing: !have})
			if r, have := byID[root]; have {
				threads[k].Resolved = r.Fold == "-"
			} else {
				threads[k].Resolved = c.Fold == "-"
			}
		}
		if c.ID != root {
			threads[k].Replies = append(threads[k].Replies, c.ID)
		}
	}
	return threads
}

// NextCommentID is the highest well-formed id + 1 ("c1" when none).
func NextCommentID(text string) string {
	cs, _ := ParseComments(text)
	return nextCommentID(cs)
}

func nextCommentID(cs []Comment) string {
	max := 0
	for _, c := range cs {
		if c.Malformed {
			continue
		}
		if n, err := strconv.Atoi(c.ID[1:]); err == nil && n > max {
			max = n
		}
	}
	return "c" + strconv.Itoa(max+1)
}

// commentTitle is the header after the kind and fold sign.
func commentTitle(c Comment) string {
	s := "@" + c.Author
	if c.Agent {
		s += " (agente)"
	}
	s += " · " + c.At
	if c.Edited {
		s += " · editado"
	}
	if c.Re != "" {
		s += " · re ^" + c.Re
	}
	return s + " ^" + c.ID
}

// CommentHeaderHash is the ledger's header_sha256 (§10.2): the SHA-256
// of the title after the kind and the fold sign, so resolve / reopen
// never change it.
func CommentHeaderHash(header string) string {
	h := sha256.Sum256([]byte(strings.TrimSpace(header)))
	return hex.EncodeToString(h[:])
}

func serializeBody(body string) []string {
	lines := strings.Split(body, "\n")
	n := len(lines)
	lines[n-1] = reBodyTailID.ReplaceAllString(lines[n-1], `$1\^$2`)
	out := make([]string, n)
	for i, l := range lines {
		if strings.TrimSpace(l) == "" {
			out[i] = ">"
		} else {
			out[i] = "> " + l
		}
	}
	return out
}

// SerializeComment writes a comment's callout lines (no trailing EOL).
func SerializeComment(c Comment) string {
	lines := append([]string{"> [!comment]" + c.Fold + " " + commentTitle(c)}, serializeBody(c.Body)...)
	return strings.Join(lines, "\n")
}

// ---- planners ------------------------------------------------------------------

// commentCtx is what every writing comment op needs from the context.
func commentAuthor(ctx *Ctx) (string, string, *OpError) {
	if !reCommentAuthor.MatchString(ctx.Author) {
		return "", "", errf(ErrInvalidArgs, "ctx.author is required: a username [A-Za-z0-9._-]{1,64}")
	}
	w := ctx.wallNow()
	if w == "" {
		return "", "", errf(ErrInvalidArgs, "ctx.now is required")
	}
	return ctx.Author, w[:10] + " " + w[11:16], nil
}

var reCommentAuthor = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)

func commentBody(s string) (string, *OpError) {
	s = strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
	s = strings.Trim(s, "\n")
	if strings.TrimSpace(s) == "" {
		return "", errf(ErrInvalidArgs, "body is empty")
	}
	if len(s) > 64*1024 {
		return "", errf(ErrInvalidArgs, "body exceeds 64 KiB")
	}
	return s, nil
}

func (c *Ctx) commentsHeading() string {
	if h := strings.TrimSpace(c.CommentsHeading); h != "" {
		return h
	}
	return CommentsHeading
}

// CommentSectionLines is the note's comments section as 0-based line
// indices (lines split on "\n"): start is its heading line, end the
// first line after it (the next heading of the same or a higher level,
// or the line count). heading is the book's comments.heading ("" = the
// default); comentarios / comments always match, folded. Only the first
// such heading counts, headings in fenced code and frontmatter never do,
// exactly as comment.add finds where to write. ok is false when absent.
// Readers hide [start, end) from the prose (SPEC-QUADRO-VIVO §10.5).
func CommentSectionLines(text, heading string) (start, end int, ok bool) {
	if h := strings.TrimSpace(heading); h == "" {
		heading = CommentsHeading
	}
	return commentSection(scanMarkdown(text), heading)
}

// commentSection is the comments section: the first heading whose folded
// text is comentarios / comments (or the book's heading), up to the next
// heading of the same or a higher level. ok is false when absent.
func commentSection(ls []mdLine, heading string) (head, end int, ok bool) {
	want := map[string]bool{"comentarios": true, "comments": true, FoldStatus(heading): true}
	for i, l := range ls {
		if l.inFence || l.heading == 0 || !want[FoldStatus(l.headingText)] {
			continue
		}
		end = len(ls)
		for j := i + 1; j < len(ls); j++ {
			if !ls[j].inFence && ls[j].heading > 0 && ls[j].heading <= l.heading {
				end = j
				break
			}
		}
		return i, end, true
	}
	return -1, -1, false
}

// insertAfterLine puts block (lines without a trailing EOL) after line i
// as its own paragraph: a blank line before it, and one after it when the
// next line is not blank.
func insertAfterLine(text string, ls []mdLine, i int, block, eol string) Edit {
	l := ls[i]
	ins := eol + block + eol
	if l.end == l.cEnd { // the last line has no EOL
		ins = eol + ins
	}
	if i+1 < len(ls) && strings.TrimSpace(ls[i+1].s) != "" {
		ins += eol
	}
	return Edit{l.end, l.end, ins}
}

func withEOL(block, eol string) string { return strings.ReplaceAll(block, "\n", eol) }

func findComment(cs []Comment, id string) (Comment, bool) {
	for _, c := range cs {
		if !c.Malformed && c.ID == id {
			return c, true
		}
	}
	return Comment{}, false
}

func commentStale(text, id string) *OpError {
	e := errf(ErrStaleAddress, "no comment ^%s", id)
	e.Details = map[string]any{"fresh": commentListResult(text)}
	return e
}

// threadOf is the root id and the comments of id's thread, document order.
func threadOf(cs []Comment, id string) (string, []Comment) {
	c, _ := findComment(cs, id)
	root := c.ID
	if c.Re != "" {
		root = c.Re
	}
	var out []Comment
	for _, x := range cs {
		if !x.Malformed && (x.ID == root || x.Re == root) {
			out = append(out, x)
		}
	}
	return root, out
}

func planCommentList(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	if err := decodeArgs(raw, &struct{}{}); err != nil {
		return nil, err
	}
	if err := needMarkdown(ctx); err != nil {
		return nil, err
	}
	return &Plan{Result: commentListResult(text)}, nil
}

func commentListResult(text string) map[string]any {
	cs, ths := ParseComments(text)
	byID := map[string]Comment{}
	for _, c := range cs {
		if !c.Malformed {
			byID[c.ID] = c
		}
	}
	view := func(id string, resolved bool) map[string]any {
		c := byID[id]
		v := map[string]any{"id": c.ID, "author": c.Author, "agent": c.Agent, "at": c.At, "edited": c.Edited,
			"resolved": resolved, "body": c.Body, "line": c.Line}
		if c.Re != "" {
			v["re"] = c.Re
		}
		return v
	}
	threads := []map[string]any{}
	open := 0
	for _, t := range ths {
		th := map[string]any{"resolved": t.Resolved}
		if !t.RootMissing {
			th["root"] = view(t.Root, t.Resolved)
		} else {
			th["root"] = nil
			th["root_id"] = t.Root
		}
		reps := []map[string]any{}
		for _, r := range t.Replies {
			reps = append(reps, view(r, t.Resolved))
		}
		th["replies"] = reps
		threads = append(threads, th)
		if !t.Resolved {
			open++
		}
	}
	return map[string]any{"threads": threads, "open": open}
}

func planCommentAdd(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Body string `json:"body"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	return planCommentWrite(text, a.Body, "", ctx)
}

func planCommentReply(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		Re   string `json:"re"`
		Body string `json:"body"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if a.Re == "" {
		return nil, errf(ErrInvalidArgs, "re is required")
	}
	return planCommentWrite(text, a.Body, strings.TrimPrefix(a.Re, "^"), ctx)
}

// planCommentWrite adds a root (re == "") at the end of the comments
// section, or a reply after its thread's last comment (reopening it).
func planCommentWrite(text, body, re string, ctx *Ctx) (*Plan, *OpError) {
	if err := needMarkdown(ctx); err != nil {
		return nil, err
	}
	body, err := commentBody(body)
	if err != nil {
		return nil, err
	}
	author, at, err := commentAuthor(ctx)
	if err != nil {
		return nil, err
	}
	ls := scanMarkdown(text)
	cs := commentBlocks(text, ls)
	eol := eolOf(text)
	c := Comment{ID: nextCommentID(cs), Author: author, Agent: ctx.Agent, At: at, Body: body}
	var es []Edit
	if re != "" {
		if _, ok := findComment(cs, re); !ok {
			return nil, commentStale(text, re)
		}
		root, thread := threadOf(cs, re)
		c.Re = root
		last := thread[len(thread)-1]
		for _, x := range thread {
			if x.Fold == "-" { // replying reopens the thread
				es = append(es, Edit{x.foldAt, x.foldAt + 1, ""})
			}
		}
		es = append(es, insertAfterLine(text, ls, last.endIdx, withEOL(SerializeComment(c), eol), eol))
	} else if head, end, ok := commentSection(ls, ctx.commentsHeading()); ok {
		at := head
		for k := head + 1; k < end; k++ {
			if strings.TrimSpace(ls[k].s) != "" {
				at = k
			}
		}
		es = append(es, insertAfterLine(text, ls, at, withEOL(SerializeComment(c), eol), eol))
	} else {
		var b strings.Builder
		if text != "" {
			if !strings.HasSuffix(text, "\n") {
				b.WriteString(eol)
			}
			if n := len(ls); n > 0 && strings.TrimSpace(ls[n-1].s) != "" {
				b.WriteString(eol)
			}
		}
		b.WriteString("## " + ctx.commentsHeading() + eol + eol + withEOL(SerializeComment(c), eol) + eol)
		es = append(es, Edit{len(text), len(text), b.String()})
	}
	return &Plan{Edits: es, Result: map[string]any{"id": c.ID}}, nil
}

func commentIDArg(raw json.RawMessage) (string, *OpError) {
	var a struct {
		ID string `json:"id"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return "", err
	}
	id := strings.TrimPrefix(a.ID, "^")
	if id == "" {
		return "", errf(ErrInvalidArgs, "id is required")
	}
	return id, nil
}

func planCommentResolve(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	return planCommentFold(text, raw, ctx, true)
}

func planCommentReopen(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	return planCommentFold(text, raw, ctx, false)
}

// planCommentFold adds (resolve) or removes (reopen) the fold sign on
// every comment of the thread: one character each, idempotent.
func planCommentFold(text string, raw json.RawMessage, ctx *Ctx, resolve bool) (*Plan, *OpError) {
	id, err := commentIDArg(raw)
	if err != nil {
		return nil, err
	}
	if err := needMarkdown(ctx); err != nil {
		return nil, err
	}
	cs := commentBlocks(text, scanMarkdown(text))
	if _, ok := findComment(cs, id); !ok {
		return nil, commentStale(text, id)
	}
	_, thread := threadOf(cs, id)
	var es []Edit
	for _, c := range thread {
		switch {
		case resolve && c.Fold == "":
			es = append(es, Edit{c.foldAt, c.foldAt, "-"})
		case resolve && c.Fold == "+":
			es = append(es, Edit{c.foldAt, c.foldAt + 1, "-"})
		case !resolve && c.Fold == "-":
			es = append(es, Edit{c.foldAt, c.foldAt + 1, ""})
		}
	}
	return &Plan{Edits: es, Result: map[string]any{}}, nil
}

// planCommentEdit replaces the body and marks the header `· editado`.
// Authorship (the ledger's user, never the header text) is the executor's
// check; the planner never reads an author from args.
func planCommentEdit(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	var a struct {
		ID   string `json:"id"`
		Body string `json:"body"`
	}
	if err := decodeArgs(raw, &a); err != nil {
		return nil, err
	}
	if err := needMarkdown(ctx); err != nil {
		return nil, err
	}
	id := strings.TrimPrefix(a.ID, "^")
	body, err := commentBody(a.Body)
	if err != nil {
		return nil, err
	}
	cs := commentBlocks(text, scanMarkdown(text))
	c, ok := findComment(cs, id)
	if !ok {
		return nil, commentStale(text, id)
	}
	eol := eolOf(text)
	var es []Edit
	n := c
	n.Edited, n.Body = true, body
	if e, ok := DiffRange(c.Header, commentTitle(n), c.headerStart); ok {
		es = append(es, e)
	}
	newBody := withEOL(strings.Join(serializeBody(body), "\n"), eol)
	if c.bodyStart == c.end { // a header without body lines
		at := c.lastLineCEnd
		es = append(es, Edit{at, at, eol + newBody})
	} else if e, ok := DiffRange(text[c.bodyStart:c.bodyEnd], newBody, c.bodyStart); ok {
		es = append(es, e)
	}
	return &Plan{Edits: es, Result: map[string]any{"id": id}}, nil
}

// planCommentDelete removes the callout and one blank line beside it.
// Replies of a deleted root stay.
func planCommentDelete(text string, raw json.RawMessage, ctx *Ctx) (*Plan, *OpError) {
	id, err := commentIDArg(raw)
	if err != nil {
		return nil, err
	}
	if err := needMarkdown(ctx); err != nil {
		return nil, err
	}
	ls := scanMarkdown(text)
	cs := commentBlocks(text, ls)
	c, ok := findComment(cs, id)
	if !ok {
		return nil, commentStale(text, id)
	}
	from, to := c.start, c.end
	switch {
	case c.endIdx+1 < len(ls) && strings.TrimSpace(ls[c.endIdx+1].s) == "":
		to = ls[c.endIdx+1].end
	case c.lineIdx > 0 && strings.TrimSpace(ls[c.lineIdx-1].s) == "":
		from = ls[c.lineIdx-1].start
	}
	return &Plan{Edits: []Edit{{from, to, ""}}, Result: map[string]any{"id": id, "deleted": true}}, nil
}
