package notes

// Comments in the executor (docs/SPEC-QUADRO-VIVO.md §10): the comment.*
// planners write `[!comment]` callouts with the author taken from the
// session (ctx.author, never args or note text). Around them the executor
// adds what only a server can:
//
//   - the edit-range guard: an op whose caps lack note.edit may only
//     change comment callouts and the comments heading (checked under the
//     room lock against the text it planned on, before anything applies);
//   - authorship from the ledger (note_comments, migration 0019):
//     comment.edit needs the ledger's author, comment.delete the author or
//     note.edit; a comment without a matching ledger row (hand typed,
//     altered header) needs note.edit;
//   - `verified` on comment.list (the header's hash matches the ledger);
//   - the comment.added feed event (ids only);
//   - account erasure: the author token of every ledger-matched header is
//     rewritten to a per-book pseudonym (§10.4).

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
	"github.com/ViniZap4/lumi-server/internal/wsync"
)

// CommentStore is the comment ledger (pg.CommentStore).
type CommentStore interface {
	CommentLedger(ctx context.Context, vaultID uuid.UUID, noteID string) ([]domain.CommentLedgerRow, error)
	PutComment(ctx context.Context, c domain.CommentLedgerRow) error
	EditComment(ctx context.Context, vaultID uuid.UUID, noteID, commentID, header string, at time.Time) error
	UserComments(ctx context.Context, userID uuid.UUID) ([]domain.CommentLedgerRow, error)
	VaultPseudonyms(ctx context.Context, vaultID uuid.UUID) ([]string, error)
	PseudonymiseComment(ctx context.Context, vaultID uuid.UUID, noteID, commentID, pseudonym, header string) error
	DetachCommentAuthor(ctx context.Context, userID uuid.UUID) (int64, error)
	MemberIDsByUsername(ctx context.Context, vaultID uuid.UUID, names []string) ([]uuid.UUID, error)
}

// CommentFeed publishes comment.added (feed.Broker).
type CommentFeed interface {
	CommentAdded(vaultID uuid.UUID, data any)
}

// SetComments wires the comment ledger and the feed. Without a store
// comments still work, but none verifies and only note.edit edits or
// deletes them.
func (s *Service) SetComments(store CommentStore, feed CommentFeed) {
	s.comments, s.commentFeed = store, feed
}

// SetUsernameLookup resolves an account's username for requests that
// carry none (an `lpk_` agent token authenticates without a session): the
// comment author is always the account's own name.
func (s *Service) SetUsernameLookup(fn func(ctx context.Context, userID uuid.UUID) (string, error)) {
	s.usernameOf = fn
}

// originSystem is the origin of the server's own rewrites (erasure).
const originSystem = "op:system"

// commentOnlyChangeset: every op of a changeset is a comment write and no
// entry creates, moves or patches frontmatter.
func commentOnlyChangeset(raw []byte, inv csInverse) bool {
	var list []csOp
	if json.Unmarshal(raw, &list) != nil || len(list) == 0 {
		return false
	}
	for _, o := range list {
		if !commentWriteOps[strings.TrimSuffix(o.Op, ":revert")] {
			return false
		}
	}
	for _, e := range inv.Entries {
		if e.Created || e.MovedFrom != "" || e.MetaInverse != nil {
			return false
		}
	}
	return true
}

// commentWriteOps are the comment ops that write.
var commentWriteOps = map[string]bool{
	"comment.add": true, "comment.reply": true, "comment.resolve": true, "comment.reopen": true,
	"comment.edit": true, "comment.delete": true,
}

// commentLedgerAct is one ledger write a planned group owes after it applies.
type commentLedgerAct struct {
	op     string // comment.add | comment.reply | comment.edit
	id     string
	re     string
	header string // sha256 of the header after the write
	body   string // the body arg (mentions only; never stored)
}

// canEditNotes: the caller holds note.edit (role ∩ agent ceiling).
func (rs *runState) canEditNotes() bool {
	if !rs.caller.caps.Has(domain.CapNoteEdit) {
		return false
	}
	a := rs.caller.Agent
	return a == nil || a.Ceiling.Has(domain.CapNoteEdit)
}

// needsEditGuard: a write whose registry caps lack note.edit (the
// comment ops) may only touch comment callouts (§10.2 defence in depth).
func needsEditGuard(o *ops.Output, c checkedOp) bool {
	if c.reg.Read {
		return false
	}
	for _, cp := range opCaps(c.reg) {
		if cp == string(domain.CapNoteEdit) {
			return false
		}
	}
	return true
}

// commentArgs reads the id/re/body args of a comment op.
type commentArgs struct {
	ID   string `json:"id"`
	Re   string `json:"re"`
	Body string `json:"body"`
}

// commentPre checks authorship before comment.edit / comment.delete plan
// (under the room lock, on the text they will plan on).
func (rs *runState) commentPre(c checkedOp, text string) *OpError {
	if c.call.Op != "comment.edit" && c.call.Op != "comment.delete" {
		return nil
	}
	var a commentArgs
	_ = json.Unmarshal(c.call.Args, &a)
	id := strings.TrimPrefix(a.ID, "^")
	cs, _ := ops.ParseComments(text)
	var cur *ops.Comment
	for i := range cs {
		if !cs[i].Malformed && cs[i].ID == id {
			cur = &cs[i]
			break
		}
	}
	if cur == nil {
		return nil // the planner answers stale_address
	}
	if rs.isLedgerAuthor(id, cur.Header) {
		return nil
	}
	if rs.canEditNotes() {
		return nil
	}
	return newOpError(codeForbidden, map[string]any{"op_index": c.idx, "reason": "not_author", "capability": string(domain.CapNoteEdit)})
}

// isLedgerAuthor: the ledger names the caller as the comment's author and
// the header still matches (a forged or altered header never does).
func (rs *runState) isLedgerAuthor(id, header string) bool {
	row, ok := rs.ledger[id]
	return ok && row.UserID != nil && *row.UserID == rs.caller.UserID && row.HeaderSHA256 == ops.CommentHeaderHash(header)
}

// commentPost runs after a comment op planned: the edit-range guard for
// writes, the ledger acts they owe, and `verified` on comment.list.
func (rs *runState) commentPost(c checkedOp, before, after string, out *ops.Output, gp *groupPlan) *OpError {
	if needsEditGuard(out, c) {
		heading := rs.bs.CommentsHeading()
		if out.Meta != nil || commentProjection(before, heading) != commentProjection(after, heading) {
			return newOpError(codeForbidden, map[string]any{"op_index": c.idx, "reason": "outside_comments"})
		}
	}
	switch c.call.Op {
	case "comment.list":
		rs.markVerified(after, out.Result)
	case "comment.add", "comment.reply", "comment.edit":
		var a commentArgs
		_ = json.Unmarshal(c.call.Args, &a)
		res, _ := out.Result.(map[string]any)
		id, _ := res["id"].(string)
		cs, _ := ops.ParseComments(after)
		for _, x := range cs {
			if !x.Malformed && x.ID == id {
				gp.ledger = append(gp.ledger, commentLedgerAct{op: c.call.Op, id: id, re: x.Re, header: ops.CommentHeaderHash(x.Header), body: a.Body})
				break
			}
		}
	}
	return nil
}

// markVerified sets `verified` on every comment view of a comment.list
// result: the ledger has the comment and its header hash matches.
func (rs *runState) markVerified(text string, result any) {
	res, ok := result.(map[string]any)
	if !ok {
		return
	}
	hash := map[string]string{}
	cs, _ := ops.ParseComments(text)
	for _, c := range cs {
		if !c.Malformed {
			if _, dup := hash[c.ID]; !dup {
				hash[c.ID] = ops.CommentHeaderHash(c.Header)
			}
		}
	}
	mark := func(v any) {
		m, ok := v.(map[string]any)
		if !ok {
			return
		}
		id, _ := m["id"].(string)
		row, ok := rs.ledger[id]
		m["verified"] = ok && row.HeaderSHA256 == hash[id]
	}
	threads, _ := res["threads"].([]map[string]any)
	for _, th := range threads {
		mark(th["root"])
		if reps, ok := th["replies"].([]map[string]any); ok {
			for _, r := range reps {
				mark(r)
			}
		}
	}
}

// commentProjection is the note without its comment callouts, its
// comments heading and blank lines: a comment op must leave it unchanged.
func commentProjection(text, heading string) string {
	cs, _ := ops.ParseComments(text)
	lines := strings.Split(text, "\n")
	skip := make([]bool, len(lines)+1)
	for _, c := range cs {
		if c.Malformed {
			continue
		}
		for l := c.Line; l <= c.EndLine && l-1 < len(lines); l++ {
			if l >= 1 {
				skip[l-1] = true
			}
		}
	}
	want := map[string]bool{"comentarios": true, "comments": true, ops.FoldStatus(heading): true}
	var b strings.Builder
	for i, l := range lines {
		if skip[i] {
			continue
		}
		t := strings.TrimRight(l, "\r")
		if strings.TrimSpace(t) == "" {
			continue
		}
		if h := strings.TrimLeft(t, "#"); len(h) < len(t) && len(t)-len(h) <= 6 && strings.HasPrefix(h, " ") && want[ops.FoldStatus(strings.TrimSpace(h))] {
			continue
		}
		b.WriteString(t)
		b.WriteByte('\n')
	}
	return b.String()
}

// loadLedger reads a note's ledger for a group with comment ops.
func (rs *runState) loadLedger(ctx context.Context, noteID string, group []checkedOp) {
	rs.ledger = nil
	if rs.s.comments == nil {
		return
	}
	has := false
	for _, c := range group {
		if strings.HasPrefix(c.call.Op, "comment.") {
			has = true
		}
	}
	if !has {
		return
	}
	rows, err := rs.s.comments.CommentLedger(ctx, rs.vaultID, noteID)
	if err != nil {
		return
	}
	rs.ledger = make(map[string]domain.CommentLedgerRow, len(rows))
	for _, r := range rows {
		rs.ledger[r.CommentID] = r
	}
}

// recordComments writes the ledger acts of an applied group and announces
// new comments on the feed (ids only, never text).
func (rs *runState) recordComments(ctx context.Context, n domain.Note, acts []commentLedgerAct) {
	s := rs.s
	if len(acts) == 0 {
		return
	}
	now := s.now().UTC()
	for _, a := range acts {
		if a.op == "comment.edit" {
			if s.comments != nil {
				_ = s.comments.EditComment(ctx, rs.vaultID, n.ID, a.id, a.header, now)
			}
			continue
		}
		uid := rs.caller.UserID
		if s.comments != nil {
			_ = s.comments.PutComment(ctx, domain.CommentLedgerRow{
				VaultID: rs.vaultID, NoteID: n.ID, CommentID: a.id, UserID: &uid,
				Origin: rs.caller.Origin, CreatedAt: now, HeaderSHA256: a.header,
			})
		}
		if s.commentFeed == nil {
			continue
		}
		mentions := []uuid.UUID{}
		if names := mentionNames(a.body, rs.caller.Username); len(names) > 0 && s.comments != nil {
			if ids, err := s.comments.MemberIDsByUsername(ctx, rs.vaultID, names); err == nil && ids != nil {
				mentions = ids
			}
		}
		data := map[string]any{
			"vault_id": rs.vaultID, "note_id": n.ID, "comment_id": a.id, "author_id": uid,
			"origin": rs.caller.Origin, "mentions": mentions, "created_at": now,
		}
		if a.re != "" {
			data["re"] = a.re
		}
		if s.sendFolderFiltered(ctx, rs.vaultID, "comment.added", data, "note_id", []string{n.ID}) {
			continue
		}
		s.commentFeed.CommentAdded(rs.vaultID, data)
	}
}

var reMention = regexp.MustCompile(`(?:^|[^A-Za-z0-9._@-])@([A-Za-z0-9._-]{1,64})`)

// mentionNames are the distinct @usernames of a body (not the author's).
func mentionNames(body, self string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range reMention.FindAllStringSubmatch(body, 64) {
		name := strings.TrimRight(m[1], ".")
		if name == "" || name == self || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// ---- account erasure (§10.4) ---------------------------------------------------

// commentPseudonym is "ex-membro-" + 4 random hex digits, unique in the book.
func commentPseudonym(taken map[string]bool) string {
	for i := 0; i < 64; i++ {
		var b [2]byte
		_, _ = rand.Read(b[:])
		p := "ex-membro-" + hex.EncodeToString(b[:])
		if !taken[p] {
			return p
		}
	}
	var b [4]byte
	_, _ = rand.Read(b[:])
	return "ex-membro-" + hex.EncodeToString(b[:])
}

// PseudonymiseComments runs before an account is erased: in every book
// the user commented in, the author token of each ledger-matched header
// becomes the book's pseudonym for them (one system changeset per note,
// origin op:system, ranged edits of the author token only; bodies are
// never touched), the ledger rows lose the user id, and the audit gets
// counts only. A note that cannot be rewritten keeps its header and its
// row is still detached; only a ledger failure is an error.
func (s *Service) PseudonymiseComments(ctx context.Context, userID uuid.UUID) error {
	if s.comments == nil {
		return nil
	}
	rows, err := s.comments.UserComments(ctx, userID)
	if err != nil {
		return err
	}
	byVault := map[uuid.UUID]map[string][]domain.CommentLedgerRow{}
	var vaults []uuid.UUID
	for _, r := range rows {
		if byVault[r.VaultID] == nil {
			byVault[r.VaultID] = map[string][]domain.CommentLedgerRow{}
			vaults = append(vaults, r.VaultID)
		}
		byVault[r.VaultID][r.NoteID] = append(byVault[r.VaultID][r.NoteID], r)
	}
	for _, vid := range vaults {
		taken := map[string]bool{}
		if ps, err := s.comments.VaultPseudonyms(ctx, vid); err == nil {
			for _, p := range ps {
				taken[p] = true
			}
		}
		pseudo := commentPseudonym(taken)
		rewritten, kept := 0, 0
		noteIDs := make([]string, 0, len(byVault[vid]))
		for id := range byVault[vid] {
			noteIDs = append(noteIDs, id)
		}
		sort.Strings(noteIDs)
		for _, noteID := range noteIDs {
			list := byVault[vid][noteID]
			headers := s.rewriteCommentAuthors(ctx, vid, noteID, userID, list, pseudo)
			for _, r := range list {
				h := headers[r.CommentID]
				if h != "" {
					rewritten++
				} else {
					kept++
				}
				if err := s.comments.PseudonymiseComment(ctx, vid, noteID, r.CommentID, pseudo, h); err != nil {
					return err
				}
			}
		}
		v := vid
		s.recordAudit(ctx, userID, v, domain.ActionCommentPseudonymise, "", "", map[string]any{
			"comments": len(rows), "rewritten": rewritten, "unchanged": kept, "notes": len(noteIDs),
		})
	}
	_, err = s.comments.DetachCommentAuthor(ctx, userID)
	return err
}

// rewriteCommentAuthors rewrites the author token of the ledger-matched
// comments of one note and returns the new header hash by comment id.
func (s *Service) rewriteCommentAuthors(ctx context.Context, vaultID uuid.UUID, noteID string, userID uuid.UUID, list []domain.CommentLedgerRow, pseudo string) map[string]string {
	out := map[string]string{}
	pd, ok := s.docs.(plannedDocs)
	if !ok {
		return out
	}
	want := map[string]string{}
	for _, r := range list {
		want[r.CommentID] = r.HeaderSHA256
	}
	csID := newChangesetID(s.now())
	var inv []csEdit
	var fwd []ops.WireEdit
	var applied string
	_, err := pd.ApplyPlannedSeq(ctx, vaultID, noteID, func(text string) ([][]crdt.Edit, error) {
		edits, next := pseudonymEdits(text, want, pseudo)
		if len(edits) == 0 {
			return nil, nil
		}
		es, err := ops.Normalize(text, edits)
		if err != nil {
			return nil, err
		}
		w := ops.ToWire(text, es)
		fwd = w
		inv = csBatch(w, ops.ToWire(next, ops.Inverse(text, es)))
		applied = next
		return [][]crdt.Edit{toCRDTEdits(w)}, nil
	}, wsync.ApplyOptions{Actor: uuid.Nil, Origin: originSystem, Mirror: wsync.MirrorNow, ChangesetID: csID})
	if err != nil || applied == "" {
		return out
	}
	cs, _ := ops.ParseComments(applied)
	for _, c := range cs {
		if _, ok := want[c.ID]; ok && !c.Malformed && strings.HasPrefix(c.Header, "@"+pseudo) {
			out[c.ID] = ops.CommentHeaderHash(c.Header)
		}
	}
	if s.ops != nil && s.ops.store != nil && len(fwd) > 0 {
		// the system changeset (op:system); it belongs to the erased user,
		// so it is erased with them and no member can revert it
		n, _ := s.notes.Get(ctx, vaultID, noteID)
		e := csEntry{NoteID: noteID, Path: n.Path, Epoch: n.CRDTEpoch, Batches: [][]csEdit{inv}}
		opsJSON, _ := json.Marshal([]csOp{{Op: "comment.pseudonymise", NoteID: noteID, Path: n.Path}})
		invJSON, _ := json.Marshal(csInverse{Entries: []csEntry{e}})
		now := s.now().UTC()
		_ = s.ops.store.InsertChangeset(ctx, domain.Changeset{
			ID: csID, UserID: userID, VaultID: vaultID, Origin: originSystem, NoteIDs: []string{noteID},
			Ops: opsJSON, Inverse: invJSON, CreatedAt: now, ExpiresAt: now.Add(domain.ChangesetTTL),
		})
	}
	return out
}

// pseudonymEdits replaces the author token (`@name`) of the comments whose
// header hash is in want with `@pseudo`: one ranged edit per header.
func pseudonymEdits(text string, want map[string]string, pseudo string) ([]ops.Edit, string) {
	cs, _ := ops.ParseComments(text)
	lines := splitLinesKeep(text)
	offs := make([]int, len(lines)+1)
	for i, l := range lines {
		offs[i+1] = offs[i] + len(l)
	}
	var edits []ops.Edit
	for _, c := range cs {
		h, ok := want[c.ID]
		if !ok || c.Malformed || ops.CommentHeaderHash(c.Header) != h || c.Line < 1 || c.Line > len(lines) {
			continue
		}
		line := lines[c.Line-1]
		at := strings.Index(line, "@"+c.Author)
		if at < 0 {
			continue
		}
		from := offs[c.Line-1] + at + 1
		edits = append(edits, ops.Edit{From: from, To: from + len(c.Author), Insert: pseudo})
	}
	if len(edits) == 0 {
		return nil, text
	}
	return edits, ops.Apply(text, edits)
}

func splitLinesKeep(text string) []string {
	var out []string
	for len(text) > 0 {
		i := strings.IndexByte(text, '\n')
		if i < 0 {
			out = append(out, text)
			break
		}
		out = append(out, text[:i+1])
		text = text[i+1:]
	}
	return out
}
