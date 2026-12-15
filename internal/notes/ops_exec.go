package notes

// The operations executor: POST /api/vaults/:vault/ops (docs/SPEC-OPS.md
// §10, CRDT-CLIENT-PROTOCOL §14.5). Planning uses the lumi-spec reference
// planners (internal/specops/ops); every edit reaches the note's
// authoritative Yjs doc through wsync.Hub.ApplyPlannedSeq, so live peers
// see an ordinary remote update and the disk mirror runs like for a WS
// update.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
	"github.com/ViniZap4/lumi-server/internal/wsync"
)

// plannedDocs is the part of the doc authority (wsync.Hub) the executor
// needs on top of LiveDocs.
type plannedDocs interface {
	ApplyPlannedSeq(ctx context.Context, vaultID uuid.UUID, noteID string, plan crdt.SeqPlanner, opts wsync.ApplyOptions) (wsync.ApplyResult, error)
}

// opsDeps is the executor's wiring (SetOps).
type opsDeps struct {
	reg       *specops.Registry
	store     OpsStore
	sealed    func(ctx context.Context, vaultID uuid.UUID) bool
	userLimit *opsLimiter
	vaultLim  *opsLimiter
	// tokenLimit is the per-`lpk_` write limit (SPEC-AI §7).
	tokenLimit *opsLimiter
	tz         *time.Location
}

// OpsOption configures SetOps.
type OpsOption func(*opsDeps)

// WithSealedCheck wires "is this book sealed (E2E)" (docs/SPEC-ESPELHO-
// SELADO.md part B). Sealed books do not exist on the server yet; when
// they land, the executor answers 409 sealed_client_only for them.
func WithSealedCheck(fn func(ctx context.Context, vaultID uuid.UUID) bool) OpsOption {
	return func(d *opsDeps) { d.sealed = fn }
}

// WithOpsTimezone sets the zone for ctx.today (default America/Sao_Paulo).
func WithOpsTimezone(loc *time.Location) OpsOption {
	return func(d *opsDeps) { d.tz = loc }
}

// WithOpsRegistry replaces the embedded registry (tests).
func WithOpsRegistry(r *specops.Registry) OpsOption {
	return func(d *opsDeps) { d.reg = r }
}

// SetOps enables the executor. store may be nil only in tests that never
// write (no idempotency, no changesets).
func (s *Service) SetOps(store OpsStore, opts ...OpsOption) {
	d := &opsDeps{
		reg:        specops.MustDefault(),
		store:      store,
		userLimit:  newOpsLimiter(opsPerUserPerMinute, func() time.Time { return s.now() }),
		vaultLim:   newOpsLimiter(opsPerVaultPerMinute, func() time.Time { return s.now() }),
		tokenLimit: newOpsLimiter(domain.AgentWritesPerMinute, func() time.Time { return s.now() }),
	}
	if loc, err := time.LoadLocation("America/Sao_Paulo"); err == nil {
		d.tz = loc
	} else {
		// The runtime image has no zoneinfo; Brazil has had no DST since 2019.
		d.tz = time.FixedZone("-03", -3*60*60)
	}
	for _, o := range opts {
		o(d)
	}
	s.ops = d
}

// serverOps are the registry's `executor: server` ops this executor runs
// (ops_search.go).
var serverOps = map[string]bool{"search": true}

// ---- request-level checks ---------------------------------------------------

type checkedOp struct {
	idx  int
	call OpCall
	reg  *specops.Op
}

// requestHash is the sha256 of the request without its idempotency key,
// canonicalised (object keys sorted), bound to the vault.
func requestHash(vaultID uuid.UUID, req OpsRequest) (string, error) {
	type canon struct {
		DryRun       bool     `json:"dry_run"`
		IncludeEdits bool     `json:"include_edits"`
		LinkStyle    string   `json:"link_style,omitempty"`
		Ops          []OpCall `json:"ops"`
	}
	c := canon{DryRun: req.DryRun, IncludeEdits: req.IncludeEdits, LinkStyle: req.LinkStyle, Ops: make([]OpCall, len(req.Ops))}
	for i, o := range req.Ops {
		c.Ops[i] = o
		if len(o.Args) > 0 {
			var v any
			if err := json.Unmarshal(o.Args, &v); err != nil {
				return "", err
			}
			b, _ := json.Marshal(v)
			c.Ops[i].Args = b
		}
	}
	b, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte(vaultID.String()+"\n"), b...))
	return hex.EncodeToString(sum[:]), nil
}

// validIdempotencyKey: 1–128 printable ASCII characters without spaces.
func validIdempotencyKey(k string) bool {
	if k == "" || len(k) > 128 {
		return false
	}
	for i := 0; i < len(k); i++ {
		if k[i] <= ' ' || k[i] > '~' {
			return false
		}
	}
	return true
}

// immutableKeyViolation reports whether a note.meta.set refused by the
// schema touches id or created_at: §6 gives that its own code.
func immutableKeyViolation(name string, raw json.RawMessage) bool {
	if name != "note.meta.set" {
		return false
	}
	var a struct {
		Set   map[string]json.RawMessage `json:"set"`
		Unset []string                   `json:"unset"`
	}
	if json.Unmarshal(raw, &a) != nil {
		return false
	}
	for _, k := range []string{"id", "created_at"} {
		if _, ok := a.Set[k]; ok {
			return true
		}
		for _, u := range a.Unset {
			if u == k {
				return true
			}
		}
	}
	return false
}

// failRequest is a whole-request failure.
func failRequest(code string, details map[string]any) (int, OpsResponse) {
	return opStatus(code), OpsResponse{Results: []OpResult{}, Error: newOpError(code, details)}
}

// ExecOps runs one executor request and returns the HTTP status and body.
// header carries extra response headers (Retry-After, replay marker).
func (s *Service) ExecOps(ctx context.Context, vaultID uuid.UUID, caller OpsCaller, req OpsRequest, header map[string]string) (int, OpsResponse) {
	if s.ops == nil {
		return failRequest(codeInternal, map[string]any{"reason": "executor not configured"})
	}
	if s.docs == nil {
		return failRequest(codeCRDTUnavailable, nil)
	}
	if !wsync.ValidPlannedOrigin(caller.Origin) || strings.HasSuffix(caller.Origin, wsync.OriginRevertSuffix) {
		return failRequest(codeInternal, map[string]any{"reason": "bad origin"})
	}
	n := len(req.Ops)
	if n == 0 || n > maxOpsPerRequest {
		return failRequest(ops.ErrInvalidArgs, map[string]any{"reason": fmt.Sprintf("a request carries 1 to %d ops", maxOpsPerRequest)})
	}
	switch req.LinkStyle {
	case "", ops.LinkStyleMarkdown, ops.LinkStyleWiki:
	default:
		return failRequest(ops.ErrInvalidArgs, map[string]any{"reason": "link_style must be markdown or wiki"})
	}
	if req.IdempotencyKey != "" && !validIdempotencyKey(req.IdempotencyKey) {
		return failRequest(ops.ErrInvalidArgs, map[string]any{"reason": "idempotency_key must be 1-128 printable ASCII characters"})
	}

	// 1. Validate every op against the registry before anything runs.
	checked := make([]checkedOp, n)
	hasWrite := false
	for i, call := range req.Ops {
		o, ok := s.ops.reg.Op(call.Op)
		if !ok {
			return failRequest(ops.ErrUnknownOp, map[string]any{"op_index": i, "op": call.Op})
		}
		if o.Executor != specops.ExecutorPlanner && !serverOps[call.Op] {
			// A server-executed op this server does not implement.
			return failRequest(ops.ErrUnknownOp, map[string]any{"op_index": i, "op": call.Op, "reason": "not available through /ops on this server"})
		}
		switch o.Scope {
		case specops.ScopeVault:
			if call.Note != "" || call.Epoch != "" {
				return failRequest(ops.ErrInvalidArgs, map[string]any{"op_index": i, "reason": "book-wide ops take no note"})
			}
		case specops.ScopeNote:
			if strings.TrimSpace(call.Note) == "" {
				return failRequest(ops.ErrInvalidArgs, map[string]any{"op_index": i, "reason": "note is required"})
			}
		case specops.ScopeMulti:
			if call.Note != "" || call.Epoch != "" {
				return failRequest(ops.ErrInvalidArgs, map[string]any{"op_index": i, "reason": "multi-note ops name their notes in args"})
			}
		}
		if caller.Agent != nil {
			// before the schema: a refusal for an agent is agent_forbidden,
			// whatever the registry's key list says (SPEC-PROJECTS-V2 §7.1)
			if code, det := s.agentCallRefused(ctx, vaultID, checkedOp{idx: i, call: call, reg: o}); code != "" {
				return failRequest(code, det)
			}
		}
		if errs := o.ValidateArgs(call.Args); len(errs) > 0 {
			code := ops.ErrInvalidArgs
			if immutableKeyViolation(call.Op, call.Args) {
				code = ops.ErrImmutable
			}
			return failRequest(code, map[string]any{"op_index": i, "errors": errs})
		}
		if !o.Read {
			hasWrite = true
		}
		checked[i] = checkedOp{idx: i, call: call, reg: o}
	}

	// 2. Capabilities (role, mirror clamp), mirrors and sealed books.
	role, err := s.resolver.RoleForUser(ctx, vaultID, caller.UserID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return failRequest(codeForbidden, nil)
		}
		return failRequest(codeInternal, nil)
	}
	if s.ops.sealed != nil && s.ops.sealed(ctx, vaultID) {
		return failRequest(codeSealedClientOnly, nil)
	}
	mirror := role.MirrorReadOnly || s.isMirror(ctx, vaultID)
	agent := caller.Agent
	if agent != nil && (s.agentLayer == nil || agent.VaultID != vaultID) {
		// The auth middleware scopes an agent to the route's book; anything
		// else is a wiring error: refuse.
		return failRequest(codeAgentForbidden, nil)
	}
	for _, c := range checked {
		if mirror && !c.reg.Read {
			return failRequest(codeMirrorReadOnly, map[string]any{"op_index": c.idx})
		}
		if agent != nil {
			if code, det := agentCapCheck(role.Capabilities, agent, c); code != "" {
				if det == nil {
					det = map[string]any{}
				}
				det["op_index"] = c.idx
				return failRequest(code, det)
			}
		}
		for _, cp := range append(append([]string(nil), opCaps(c.reg)...), callCaps(c)...) {
			if !role.Capabilities.Has(domain.Capability(cp)) {
				return failRequest(codeForbidden, map[string]any{"op_index": c.idx, "capability": cp})
			}
		}
	}

	// 3. Rate limits, counted in ops (§10.6), plus the per-token write
	// limit of agents (SPEC-AI §7).
	uk := caller.UserID.String()
	if ok, wait := s.ops.userLimit.take(uk, n); !ok {
		header["Retry-After"] = strconv.Itoa(int(max(wait/time.Second, 1)))
		return failRequest(codeRateLimited, nil)
	}
	if ok, wait := s.ops.vaultLim.take(vaultID.String(), n); !ok {
		s.ops.userLimit.refund(uk, n)
		header["Retry-After"] = strconv.Itoa(int(max(wait/time.Second, 1)))
		return failRequest(codeRateLimited, nil)
	}
	writes := 0
	if agent != nil && !req.DryRun {
		writes = countWrites(checked)
		if !s.takeAgentWrites(agent, writes, header) {
			s.ops.userLimit.refund(uk, n)
			s.ops.vaultLim.refund(vaultID.String(), n)
			return failRequest(codeRateLimited, map[string]any{"limit": "agent_token"})
		}
	}
	refund := func() {
		s.ops.userLimit.refund(uk, n)
		s.ops.vaultLim.refund(vaultID.String(), n)
		if agent != nil {
			s.ops.tokenLimit.refund(agent.Token.ID.String(), writes)
		}
	}

	// 4. Idempotency (§10.4): writes only; a dry run applies nothing.
	useKey := req.IdempotencyKey != "" && hasWrite && !req.DryRun && s.ops.store != nil
	if useKey {
		hash, err := requestHash(vaultID, req)
		if err != nil {
			return failRequest(ops.ErrInvalidArgs, nil)
		}
		now := s.now().UTC()
		rec, reserved, err := s.ops.store.ReserveOpRequest(ctx, domain.OpRequest{
			UserID: caller.UserID, IdempotencyKey: req.IdempotencyKey, VaultID: vaultID,
			RequestSHA256: hash, CreatedAt: now, ExpiresAt: now.Add(domain.OpRequestTTL),
		}, opRequestStaleAfter)
		if err != nil {
			return failRequest(codeInternal, nil)
		}
		if !reserved {
			if rec.RequestSHA256 != hash || rec.VaultID != vaultID {
				return failRequest(codeIdempotencyMismatch, nil)
			}
			if rec.Status == 0 {
				return failRequest(ops.ErrConflict, map[string]any{"reason": "a request with this idempotency_key is still running"})
			}
			// A replay names notes: only while the caller still sees every
			// one of them (docs/SPEC-ENTERPRISE.md §8.5).
			if !s.visibleIDs(ctx, vaultID, rec.NoteIDs) {
				return failRequest(ops.ErrNotFound, nil)
			}
			var stored OpsResponse
			if err := json.Unmarshal(rec.Response, &stored); err != nil {
				return failRequest(codeInternal, nil)
			}
			header["Idempotent-Replayed"] = "true"
			return rec.Status, stored
		}
	}

	// 4b. Agent writes: destructive or tainted → a person confirms from a
	// session (SPEC-AI §6.3). After the idempotency lookup, so the replay
	// of an applied request is not asked again; dry runs need none.
	if agent != nil && hasWrite && !req.DryRun {
		if ok, st, resp := s.agentConfirm(ctx, vaultID, caller, agent, req, checked); !ok {
			if useKey {
				_ = s.ops.store.ReleaseOpRequest(ctx, caller.UserID, req.IdempotencyKey)
			}
			refund()
			return st, resp
		}
	}

	caller.caps = role.Capabilities
	if caller.Username == "" && s.usernameOf != nil {
		// an agent token carries no session user: the account's own name
		// (ctx.me, the comment author)
		if name, err := s.usernameOf(ctx, caller.UserID); err == nil {
			caller.Username = name
		}
	}
	status, resp, noteIDs, applied := s.runOps(ctx, vaultID, caller, req, checked)

	if useKey {
		if applied {
			body, _ := json.Marshal(resp)
			_ = s.ops.store.FinishOpRequest(ctx, caller.UserID, req.IdempotencyKey, status, body, noteIDs)
		} else {
			// Nothing applied: a retry should run again, not replay a failure.
			_ = s.ops.store.ReleaseOpRequest(ctx, caller.UserID, req.IdempotencyKey)
		}
	}
	return status, resp
}

// ---- execution -------------------------------------------------------------

// runState accumulates one request's execution.
type runState struct {
	s        *Service
	vaultID  uuid.UUID
	caller   OpsCaller
	req      OpsRequest
	csID     string
	seedBase string
	today    string
	daily    *ops.DailyConfig
	// SPEC-TEMPLATES: the book's clock, name, templates folder and rules,
	// and the template notes read for template.insert (by op index).
	now       string // the server's instant (RFC 3339, book zone offset)
	tz        string // the book's zone name (ctx.tz)
	book      string
	templates *ops.TemplatesConfig
	rules     []ops.FolderRule
	tplNotes  map[int]*ops.TemplateNote
	statuses  []ops.TaskStatus // the book's task_statuses (nil = defaults)
	// projects v2: the book's settings read at the start of the request
	// (model, registries, folders, prefix); re-read under the projects lock
	// by the ops that mint keys or ranks.
	bs domain.BookSettings
	// modelFrom is set when this request's project.migrate finish flips
	// projects.model (the changeset restores it on revert).
	modelFrom *int

	// ledger is the comment ledger of the note the current group runs on
	// (loaded only for groups with comment ops).
	ledger map[string]domain.CommentLedgerRow

	results []OpResult
	primary *OpError // first real failure, for the status
	entries []csEntry
	csOps   []csOp
	notes   map[string]bool
}

func (rs *runState) seed(idx int) string { return rs.seedBase + "#" + strconv.Itoa(idx) }

func (rs *runState) touch(id string) {
	if id != "" {
		rs.notes[id] = true
	}
}

func (rs *runState) fail(idx int, call OpCall, e *OpError) {
	rs.results[idx] = OpResult{OK: false, Op: call.Op, Note: call.Note, Error: e}
	if rs.primary == nil && (e.Details == nil || e.Details["aborted_by"] == nil) {
		rs.primary = e
	}
}

// newRunState prepares one request's execution state (the book's clock,
// settings and changeset id) for n ops.
func (s *Service) newRunState(ctx context.Context, vaultID uuid.UUID, caller OpsCaller, req OpsRequest, n int) *runState {
	rs := &runState{
		s: s, vaultID: vaultID, caller: caller, req: req,
		results: make([]OpResult, n),
		notes:   map[string]bool{},
		today:   s.now().In(s.ops.tz).Format("2006-01-02"),
		now:     s.now().In(s.ops.tz).Format(time.RFC3339),
		tz:      domain.DefaultBookTimezone,
	}
	bs := domain.BookSettings{}
	if s.bookSettings != nil {
		// The book's zone (SPEC-DATES §5); the executor default otherwise.
		bs = s.settingsFor(ctx, vaultID)
		rs.today = s.now().In(bs.Location()).Format("2006-01-02")
		rs.now = s.now().In(bs.Location()).Format(time.RFC3339)
		rs.tz = bs.Zone()
	}
	rs.daily = dailyConfig(bs)
	rs.statuses = taskStatuses(bs)
	rs.bs = bs
	rs.templates, rs.rules = templatesConfig(bs)
	if v, err := s.vaults.GetByID(ctx, vaultID); err == nil {
		rs.book = v.Name
	}
	rs.csID = newChangesetID(s.now())
	rs.seedBase = req.IdempotencyKey
	if rs.seedBase == "" {
		rs.seedBase = rs.csID
	}
	return rs
}

func (s *Service) runOps(ctx context.Context, vaultID uuid.UUID, caller OpsCaller, req OpsRequest, checked []checkedOp) (int, OpsResponse, []string, bool) {
	rs := s.newRunState(ctx, vaultID, caller, req, len(checked))

	// Group consecutive single-note ops on the same note (§10.2 step 3).
	for i := 0; i < len(checked); {
		c := checked[i]
		if c.reg.Scope == specops.ScopeVault {
			if c.call.Op == "agenda.read" {
				rs.execAgenda(ctx, c)
			} else {
				rs.execSearch(ctx, c)
			}
			i++
			continue
		}
		if c.reg.Scope == specops.ScopeMulti {
			rs.execMulti(ctx, c)
			i++
			continue
		}
		j := i + 1
		for j < len(checked) && checked[j].reg.Scope == specops.ScopeNote && checked[j].call.Note == c.call.Note {
			j++
		}
		rs.execGroup(ctx, checked[i:j])
		i = j
	}

	resp := OpsResponse{Results: rs.results, DryRun: req.DryRun}
	applied := len(rs.entries) > 0
	if applied {
		resp.ChangesetID = rs.csID
		rs.saveChangeset(ctx, "")
		s.publishAIChangeset(rs, "")
	}
	okCount := 0
	for _, r := range rs.results {
		if r.OK {
			okCount++
		}
	}
	status := http.StatusOK
	switch {
	case okCount == len(rs.results):
	case okCount > 0 || applied:
		status = http.StatusMultiStatus
	default:
		status = opStatus(rs.primary.Code)
		resp.Error = rs.primary
	}
	if applied {
		names := make([]string, 0, len(checked))
		for _, c := range checked {
			names = append(names, c.call.Op)
		}
		payload := map[string]any{
			"ops": names, "count": len(names), "changeset_id": rs.csID, "origin": caller.Origin, "notes": rs.noteIDs(),
		}
		if caller.Agent != nil {
			payload["agent_token_id"] = caller.Agent.Token.ID
			payload["run_id"] = caller.Agent.RunID
		}
		s.recordAudit(ctx, caller.UserID, vaultID, domain.ActionNoteOp, caller.IP, caller.UA, payload)
	}
	return status, resp, rs.noteIDs(), applied
}

func (rs *runState) noteIDs() []string {
	out := make([]string, 0, len(rs.notes))
	for id := range rs.notes {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// saveChangeset stores the request's changeset (§12). A failure is
// logged in the audit trail only: the edits are already applied and the
// response must still report them.
func (rs *runState) saveChangeset(ctx context.Context, reverts string) {
	if rs.s.ops.store == nil {
		return
	}
	opsJSON, _ := json.Marshal(rs.csOps)
	invJSON, _ := json.Marshal(csInverse{Entries: rs.entries, ModelFrom: rs.modelFrom})
	now := rs.s.now().UTC()
	cs := domain.Changeset{
		ID: rs.csID, UserID: rs.caller.UserID, VaultID: rs.vaultID, Origin: rs.caller.Origin,
		NoteIDs: rs.noteIDs(), Ops: opsJSON, Inverse: invJSON, Reverts: reverts,
		CreatedAt: now, ExpiresAt: now.Add(domain.ChangesetTTL),
	}
	if a := rs.caller.Agent; a != nil {
		id := a.Token.ID
		cs.AgentTokenID, cs.RunID = &id, a.RunID
	}
	_ = rs.s.ops.store.InsertChangeset(ctx, cs)
}

// newChangesetID is "cs_" + a ULID (48-bit ms time + 80 random bits,
// Crockford base32).
func newChangesetID(now time.Time) string {
	const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
	var b [16]byte
	ms := uint64(now.UnixMilli())
	for i := 5; i >= 0; i-- {
		b[i] = byte(ms)
		ms >>= 8
	}
	_, _ = rand.Read(b[6:])
	// 128 bits → 26 base32 digits (the first carries 3 bits).
	out := make([]byte, 26)
	var acc uint64
	bits := 0
	idx := 25
	for i := 15; i >= 0; i-- {
		acc |= uint64(b[i]) << bits
		bits += 8
		for bits >= 5 && idx >= 0 {
			out[idx] = alphabet[acc&31]
			acc >>= 5
			bits -= 5
			idx--
		}
	}
	if idx >= 0 {
		out[idx] = alphabet[acc&31]
	}
	return "cs_" + string(out)
}

// ---- notes, kinds, meta ------------------------------------------------------

// resolveOpNote finds a note by id, else by path (".md" appended when the
// path has no extension).
func (s *Service) resolveOpNote(ctx context.Context, vaultID uuid.UUID, ref string) (domain.Note, error) {
	ref = strings.TrimSpace(ref)
	if !strings.ContainsAny(ref, "/\\") {
		if n, err := s.notes.Get(ctx, vaultID, ref); err == nil {
			return n, nil
		} else if !errors.Is(err, domain.ErrNotFound) {
			return domain.Note{}, err
		}
	}
	if n, err := s.notes.GetByPath(ctx, vaultID, ref); err == nil {
		return n, nil
	} else if !errors.Is(err, domain.ErrNotFound) {
		return domain.Note{}, err
	}
	if path.Ext(ref) == "" {
		return s.notes.GetByPath(ctx, vaultID, ref+domain.NoteExtMarkdown)
	}
	return domain.Note{}, domain.ErrNotFound
}

// opKind is the planner kind of a note: canvas by extension, board when
// its frontmatter carries kanban-plugin (Obsidian Kanban), else markdown.
func opKind(p string, front map[string]any) string {
	if domain.IsCanvasPath(p) {
		return "canvas"
	}
	if v, ok := front["kanban-plugin"]; ok && fmt.Sprint(v) != "" {
		return "board"
	}
	return "markdown"
}

// jsonMeta converts on-disk frontmatter to JSON-shaped values (what the
// planners see in ctx.meta): dates as YYYY-MM-DD, numbers as float64.
func jsonMeta(front map[string]any) map[string]any {
	if len(front) == 0 {
		return nil
	}
	var conv func(v any) any
	conv = func(v any) any {
		switch t := v.(type) {
		case time.Time:
			if t.Hour() == 0 && t.Minute() == 0 && t.Second() == 0 && t.Nanosecond() == 0 {
				return t.Format("2006-01-02")
			}
			return t.Format(time.RFC3339)
		case map[string]any:
			m := make(map[string]any, len(t))
			for k, x := range t {
				m[k] = conv(x)
			}
			return m
		case map[any]any:
			m := make(map[string]any, len(t))
			for k, x := range t {
				m[fmt.Sprint(k)] = conv(x)
			}
			return m
		case []any:
			l := make([]any, len(t))
			for i, x := range t {
				l[i] = conv(x)
			}
			return l
		default:
			return t
		}
	}
	m := conv(front).(map[string]any)
	b, err := json.Marshal(m)
	if err != nil {
		return m
	}
	var out map[string]any
	if json.Unmarshal(b, &out) != nil {
		return m
	}
	return out
}

// noteFront reads a note's frontmatter from disk ({} for canvases and
// notes whose file has not landed).
func (s *Service) noteFront(ctx context.Context, vaultID uuid.UUID, n domain.Note) (map[string]any, error) {
	if domain.IsCanvasPath(n.Path) {
		return map[string]any{}, nil
	}
	v, err := s.vaults.GetByID(ctx, vaultID)
	if err != nil {
		return nil, err
	}
	front, _, err := s.fs.ReadNote(v.Slug, n.Path)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return map[string]any{}, nil
		}
		return nil, err
	}
	return front, nil
}

// readText reads a note's current CRDT text and state vector.
func (s *Service) readText(ctx context.Context, vaultID uuid.UUID, id string) (string, []byte, domain.Note, error) {
	var text string
	var sv []byte
	n, err := s.viewWithEpoch(ctx, vaultID, id, func(doc *crdt.Doc) error {
		var err error
		if text, err = doc.Text(); err != nil {
			return err
		}
		sv, err = doc.StateVectorV1()
		return err
	})
	return text, sv, n, err
}

// ---- planning --------------------------------------------------------------

// planFailure carries a planner error out of a SeqPlanner.
type planFailure struct {
	at  int // index in the group
	err *OpError
}

func (p *planFailure) Error() string { return "plan failed: " + p.err.Code }

// runPlanner runs a single-note planner, turning a panic into internal.
func runPlanner(name, text string, args json.RawMessage, ctx ops.Ctx) (out *ops.Output, oe *ops.OpError) {
	defer func() {
		if r := recover(); r != nil {
			out, oe = nil, &ops.OpError{Code: ops.ErrUnparseable, Message: "the note text could not be planned"}
		}
	}()
	return ops.Run(name, text, args, ctx)
}

func runMultiPlanner(name string, in ops.MultiIn, args json.RawMessage, ctx ops.Ctx) (out *ops.MultiOutput, oe *ops.OpError) {
	defer func() {
		if r := recover(); r != nil {
			out, oe = nil, &ops.OpError{Code: ops.ErrUnparseable, Message: "the note text could not be planned"}
		}
	}()
	return ops.RunMulti(name, in, args, ctx)
}

func toCRDTEdits(w []ops.WireEdit) []crdt.Edit {
	out := make([]crdt.Edit, len(w))
	for i, e := range w {
		out[i] = crdt.Edit{Pos: e.From, Del: e.To - e.From, Ins: e.Insert}
	}
	return out
}

func csBatch(out []ops.WireEdit, inv []ops.WireEdit) []csEdit {
	b := make([]csEdit, len(inv))
	for i, e := range inv {
		b[i] = csEdit{From: e.From, To: e.To, Insert: e.Insert}
		if i < len(out) {
			b[i].Expect = out[i].Insert
		}
	}
	return b
}

// metaFold folds a sequence of meta patches into one, plus its inverse
// against orig.
type metaFold struct {
	set   map[string]any
	unset map[string]bool
	order []string
}

func (m *metaFold) add(p *ops.MetaPatch) {
	if p == nil {
		return
	}
	if m.set == nil {
		m.set, m.unset = map[string]any{}, map[string]bool{}
	}
	keys := make([]string, 0, len(p.Set))
	for k := range p.Set {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		m.touch(k)
		m.set[k] = p.Set[k]
		delete(m.unset, k)
	}
	for _, k := range p.Unset {
		m.touch(k)
		delete(m.set, k)
		m.unset[k] = true
	}
}

func (m *metaFold) touch(k string) {
	if _, ok := m.set[k]; ok {
		return
	}
	if m.unset[k] {
		return
	}
	m.order = append(m.order, k)
}

func (m *metaFold) patch() *ops.MetaPatch {
	if len(m.order) == 0 {
		return nil
	}
	p := &ops.MetaPatch{}
	for _, k := range m.order {
		if v, ok := m.set[k]; ok {
			if p.Set == nil {
				p.Set = map[string]any{}
			}
			p.Set[k] = v
		} else if m.unset[k] {
			p.Unset = append(p.Unset, k)
		}
	}
	return p
}

func (m *metaFold) inverse(orig map[string]any) *ops.MetaPatch {
	if len(m.order) == 0 {
		return nil
	}
	p := &ops.MetaPatch{}
	for _, k := range m.order {
		if v, ok := orig[k]; ok {
			if p.Set == nil {
				p.Set = map[string]any{}
			}
			p.Set[k] = v
		} else {
			p.Unset = append(p.Unset, k)
		}
	}
	return p
}

func applyMetaPatchMap(meta map[string]any, p *ops.MetaPatch) map[string]any {
	out := make(map[string]any, len(meta))
	for k, v := range meta {
		out[k] = v
	}
	if p == nil {
		return out
	}
	for k, v := range p.Set {
		out[k] = v
	}
	for _, k := range p.Unset {
		delete(out, k)
	}
	return out
}

// groupPlan is the plan of a run of ops on one note.
type groupPlan struct {
	outs    []*ops.Output
	batches [][]crdt.Edit
	meta    metaFold
	// ledger are the comment ledger writes owed once the group applies.
	ledger []commentLedgerAct
}

// planGroup plans ops one after the other, each against the text the
// previous left (§10.2 step 3). It is pure: it runs under the room lock.
func (rs *runState) planGroup(text string, group []checkedOp, base ops.Ctx) (*groupPlan, *planFailure) {
	gp := &groupPlan{}
	meta := base.Meta
	cur := text
	for i, c := range group {
		ctx := base
		ctx.Meta = meta
		ctx.Seed = rs.seed(c.idx)
		ctx.Template = rs.tplNotes[c.idx]
		if oe := rs.commentPre(c, cur); oe != nil {
			return nil, &planFailure{at: i, err: oe}
		}
		out, oe := runPlanner(c.call.Op, cur, c.call.Args, ctx)
		if oe != nil {
			return nil, &planFailure{at: i, err: fromPlanError(oe)}
		}
		next, err := ops.ApplyWire(cur, out.Edits)
		if err != nil {
			return nil, &planFailure{at: i, err: newOpError(codeInternal, nil)}
		}
		if oe := rs.commentPost(c, cur, next, out, gp); oe != nil {
			return nil, &planFailure{at: i, err: oe}
		}
		cur = next
		gp.outs = append(gp.outs, out)
		gp.batches = append(gp.batches, toCRDTEdits(out.Edits))
		if out.Meta != nil {
			gp.meta.add(out.Meta)
			meta = applyMetaPatchMap(meta, out.Meta)
		}
	}
	return gp, nil
}

// execGroup runs a run of single-note ops on one note atomically.
func (rs *runState) execGroup(ctx context.Context, group []checkedOp) {
	s := rs.s
	failAll := func(at int, e *OpError) {
		for i, c := range group {
			if i == at {
				rs.fail(c.idx, c.call, e)
				continue
			}
			d := map[string]any{"aborted_by": group[at].idx}
			rs.fail(c.idx, c.call, &OpError{Code: e.Code, MessagePT: "Não aplicada: outra operação desta nota falhou.", Details: d})
		}
	}
	n, err := s.resolveOpNote(ctx, rs.vaultID, group[0].call.Note)
	if err != nil {
		code := codeInternal
		if errors.Is(err, domain.ErrNotFound) {
			code = ops.ErrNotFound
		}
		failAll(0, newOpError(code, nil))
		return
	}
	for i, c := range group {
		if !c.reg.Read {
			if err := requireWrite(ctx, rs.vaultID, n.Path); err != nil {
				failAll(i, newOpError(codeFolderDenied, nil))
				return
			}
		}
	}
	for i, c := range group {
		if c.call.Epoch != "" && c.call.Epoch != n.CRDTEpoch {
			failAll(i, newOpError(codeLineageChanged, map[string]any{"crdt_epoch": n.CRDTEpoch}))
			return
		}
	}
	front, err := s.noteFront(ctx, rs.vaultID, n)
	if err != nil {
		failAll(0, newOpError(codeInternal, nil))
		return
	}
	kind := opKind(n.Path, front)
	for i, c := range group {
		if !c.reg.AppliesTo(kind) {
			failAll(i, newOpError(ops.ErrWrongKind, map[string]any{"kind": kind}))
			return
		}
	}
	origMeta := jsonMeta(front)
	base := rs.planCtx()
	base.Kind, base.Meta, base.Path = kind, origMeta, n.Path
	rs.loadInsertTemplates(ctx, group, base)
	rs.loadLedger(ctx, n.ID, group)
	for _, c := range group {
		if followOps[c.call.Op] && !c.reg.Read && metaStr(origMeta, "lumi") == "issue" {
			// the issue's rule: the book default or its project's (§8.1)
			base.Follow = rs.issueFollowRule(ctx, n.Path, origMeta)
			break
		}
	}

	readOnly := true
	for _, c := range group {
		if !c.reg.Read {
			readOnly = false
		}
	}

	var gp *groupPlan
	var res wsync.ApplyResult
	epoch := n.CRDTEpoch
	if readOnly || rs.req.DryRun {
		text, sv, cur, err := s.readText(ctx, rs.vaultID, n.ID)
		if err != nil {
			failAll(0, newOpError(codeInternal, nil))
			return
		}
		epoch = cur.CRDTEpoch
		var pf *planFailure
		if gp, pf = rs.planGroup(text, group, base); pf != nil {
			failAll(pf.at, pf.err)
			return
		}
		res.StateVector = sv
	} else {
		pd, ok := s.docs.(plannedDocs)
		if !ok {
			failAll(0, newOpError(codeCRDTUnavailable, nil))
			return
		}
		res, err = pd.ApplyPlannedSeq(ctx, rs.vaultID, n.ID, func(text string) ([][]crdt.Edit, error) {
			p, pf := rs.planGroup(text, group, base)
			if pf != nil {
				return nil, pf
			}
			gp = p
			return p.batches, nil
		}, wsync.ApplyOptions{
			Actor: rs.caller.UserID, Origin: rs.caller.Origin, Mirror: wsync.MirrorNow,
			WantText: true, ChangesetID: rs.csID,
		})
		var pf *planFailure
		switch {
		case errors.As(err, &pf):
			failAll(pf.at, pf.err)
			return
		case errors.Is(err, domain.ErrMirrorReadOnly):
			failAll(0, newOpError(codeMirrorReadOnly, nil))
			return
		case err != nil:
			failAll(0, newOpError(codeInternal, nil))
			return
		}
		rs.touch(n.ID)
		var metaInv *ops.MetaPatch
		if mp := gp.meta.patch(); mp != nil {
			metaInv = gp.meta.inverse(origMeta)
			if err := s.applyMetaPatch(ctx, rs.vaultID, n.ID, mp, rs.caller); err != nil {
				// The text is applied (and recorded below); the frontmatter
				// is not. Report it on the last op.
				rs.recordGroupEntry(n, epoch, group, gp, nil)
				for i, c := range group[:len(group)-1] {
					rs.results[c.idx] = rs.okResult(c, gp.outs[i], epoch, res.StateVector)
				}
				last := group[len(group)-1]
				rs.fail(last.idx, last.call, newOpError(codeInternal, map[string]any{"reason": "frontmatter not written"}))
				return
			}
		}
		if res.Changed || metaInv != nil {
			rs.recordGroupEntry(n, epoch, group, gp, metaInv)
		}
		if res.Changed {
			rs.recordComments(ctx, n, gp.ledger)
		}
		if cur, err := s.notes.Get(ctx, rs.vaultID, n.ID); err == nil {
			epoch = cur.CRDTEpoch
		}
	}
	for i, c := range group {
		rs.results[c.idx] = rs.okResult(c, gp.outs[i], epoch, res.StateVector)
	}
}

func (rs *runState) okResult(c checkedOp, out *ops.Output, epoch string, sv []byte) OpResult {
	r := OpResult{OK: true, Op: c.call.Op, Note: c.call.Note, Result: out.Result, CRDTEpoch: epoch}
	if len(sv) > 0 {
		r.StateVector = base64.StdEncoding.EncodeToString(sv)
	}
	if rs.req.DryRun || rs.req.IncludeEdits {
		e, inv := out.Edits, out.Inverse
		r.Edits, r.Inverse = &e, &inv
		r.Meta, r.MetaInverse = out.Meta, out.MetaInverse
	}
	return r
}

func (rs *runState) recordGroupEntry(n domain.Note, epoch string, group []checkedOp, gp *groupPlan, metaInv *ops.MetaPatch) {
	e := csEntry{NoteID: n.ID, Path: n.Path, Epoch: epoch, MetaInverse: metaInv}
	for i, c := range group {
		out := gp.outs[i]
		e.Batches = append(e.Batches, csBatch(out.Edits, out.Inverse))
		rs.csOps = append(rs.csOps, csOp{Op: c.call.Op, NoteID: n.ID, Path: n.Path, Address: opAddress(c.call.Args)})
	}
	rs.entries = append(rs.entries, e)
}
