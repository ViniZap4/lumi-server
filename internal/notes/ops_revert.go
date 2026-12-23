package notes

// Changeset revert: POST /api/changesets/:id/revert (docs/SPEC-OPS.md §12).

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
	"github.com/ViniZap4/lumi-server/internal/wsync"
)

// revertBatch checks one stored inverse batch against text (every edit
// must remove exactly the bytes its forward edit inserted) and returns
// it as crdt edits, the text after it, and the redo batch (its own
// inverse, for the revert's changeset).
func revertBatch(text string, b []csEdit) ([]crdt.Edit, string, []csEdit, bool) {
	wire := make([]ops.WireEdit, len(b))
	for i, e := range b {
		wire[i] = ops.WireEdit{From: e.From, To: e.To, Insert: e.Insert}
	}
	byteEdits, err := ops.FromWire(text, wire)
	if err != nil {
		return nil, "", nil, false
	}
	for i, e := range byteEdits {
		if text[e.From:e.To] != b[i].Expect {
			return nil, "", nil, false
		}
		if i > 0 && e.From < byteEdits[i-1].To {
			return nil, "", nil, false
		}
	}
	next := ops.Apply(text, byteEdits)
	inv := ops.ToWire(next, ops.Inverse(text, byteEdits))
	redo := make([]csEdit, len(inv))
	for i, e := range inv {
		redo[i] = csEdit{From: e.From, To: e.To, Insert: e.Insert, Expect: b[i].Insert}
	}
	return toCRDTEdits(wire), next, redo, true
}

// RevertChangeset applies a changeset's stored inverse, note by note in
// reverse apply order. A note whose text drifted from what the changeset
// left gets 409 stale_address and is not touched; the others revert
// (207). The revert is itself a changeset with origin "<origin>:revert".
func (s *Service) RevertChangeset(ctx context.Context, id string, caller OpsCaller, header map[string]string) (int, OpsResponse) {
	if s.ops == nil || s.ops.store == nil {
		return failRequest(codeInternal, map[string]any{"reason": "executor not configured"})
	}
	if s.docs == nil {
		return failRequest(codeCRDTUnavailable, nil)
	}
	cs, err := s.ops.store.GetChangeset(ctx, id)
	if err == nil && caller.Agent != nil && (cs.AgentTokenID == nil || *cs.AgentTokenID != caller.Agent.Token.ID) {
		// An agent reverts only what it wrote itself (SPEC-AI §6.5).
		err = domain.ErrNotFound
	}
	if err != nil || cs.UserID != caller.UserID {
		// Someone else's changeset is "not found": ids are not probeable.
		if err != nil && !errors.Is(err, domain.ErrNotFound) {
			return failRequest(codeInternal, nil)
		}
		return failRequest(ops.ErrNotFound, map[string]any{"changeset_id": id})
	}
	if cs.Origin == originSystem {
		// a system changeset (comment pseudonymisation on erasure) is
		// never a member's to revert (SPEC-QUADRO-VIVO §10.4)
		return failRequest(ops.ErrNotFound, map[string]any{"changeset_id": id})
	}
	if cs.RevertedBy != "" {
		return failRequest(ops.ErrConflict, map[string]any{"reason": "already reverted", "reverted_by": cs.RevertedBy})
	}
	var inv csInverse
	if err := json.Unmarshal(cs.Inverse, &inv); err != nil {
		return failRequest(codeInternal, nil)
	}
	role, err := s.resolver.RoleForUser(ctx, cs.VaultID, caller.UserID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return failRequest(codeForbidden, nil)
		}
		return failRequest(codeInternal, nil)
	}
	if s.ops.sealed != nil && s.ops.sealed(ctx, cs.VaultID) {
		return failRequest(codeSealedClientOnly, nil)
	}
	// The route has no :vault, so no view travels yet: attach the
	// caller's, so every note of the changeset is re-checked (§8.5).
	if s.folders.View != nil && folders.FromContext(ctx) == nil {
		v, err := s.folders.View(ctx, cs.VaultID, caller.UserID, role.Capabilities)
		if err != nil {
			return failRequest(codeInternal, nil)
		}
		ctx = folders.WithView(ctx, v)
	}
	if role.MirrorReadOnly || s.isMirror(ctx, cs.VaultID) {
		return failRequest(codeMirrorReadOnly, nil)
	}
	// An agent revert passes the book gate again (policy, consent may
	// have changed) and needs, in its ceiling, the cap that wrote: edit,
	// or create for undoing a note it created (SPEC-AI §6.5).
	var agent *domain.AgentContext
	if caller.Agent != nil {
		if s.agentLayer == nil {
			return failRequest(codeAgentForbidden, nil)
		}
		scoped, d := s.agentLayer.GateVault(ctx, caller.Agent, cs.VaultID)
		if d != nil {
			return fromDenied(d)
		}
		agent = scoped
		caller.Agent = scoped
	}
	// a changeset of comment ops only is undone with note.comment: its
	// inverse touches comment callouts only (SPEC-QUADRO-VIVO §10.2)
	commentOnly := commentOnlyChangeset(cs.Ops, inv)
	for _, e := range inv.Entries {
		need := domain.CapNoteEdit
		if commentOnly {
			need = domain.CapNoteComment
		}
		if e.Created {
			need = domain.CapNoteDelete
		}
		if !role.Capabilities.Has(need) {
			return failRequest(codeForbidden, map[string]any{"capability": string(need)})
		}
		if e.MovedFrom != "" && !role.Capabilities.Has(domain.CapNoteMove) {
			return failRequest(codeForbidden, map[string]any{"capability": string(domain.CapNoteMove)})
		}
		if agent != nil {
			own := domain.CapNoteEdit
			if commentOnly {
				own = domain.CapNoteComment
			}
			if e.Created {
				own = domain.CapNoteCreate
			}
			if !agent.Ceiling.Has(own) || (e.MovedFrom != "" && !agent.Ceiling.Has(domain.CapNoteMove)) {
				if agent.Policy == domain.AIPolicyRead {
					return failRequest(codeAIPolicyReadOnly, nil)
				}
				return failRequest(codeForbidden, map[string]any{"capability": string(own), "reason": "token_scope"})
			}
		}
	}
	n := max(len(inv.Entries), 1)
	if ok, wait := s.ops.userLimit.take(caller.UserID.String(), n); !ok {
		header["Retry-After"] = itoaSeconds(wait)
		return failRequest(codeRateLimited, nil)
	}
	if !s.takeAgentWrites(agent, n, header) {
		s.ops.userLimit.refund(caller.UserID.String(), n)
		return failRequest(codeRateLimited, map[string]any{"limit": "agent_token"})
	}

	origin := strings.TrimSuffix(cs.Origin, wsync.OriginRevertSuffix) + wsync.OriginRevertSuffix
	rs := &runState{
		s: s, vaultID: cs.VaultID, caller: OpsCaller{UserID: caller.UserID, Origin: origin, IP: caller.IP, UA: caller.UA, Agent: caller.Agent},
		results: make([]OpResult, 0, len(inv.Entries)), notes: map[string]bool{},
	}
	rs.csID = newChangesetID(s.now())
	if ok, err := s.ops.store.ClaimRevert(ctx, cs.ID, rs.csID); err != nil {
		return failRequest(codeInternal, nil)
	} else if !ok {
		return failRequest(ops.ErrConflict, map[string]any{"reason": "already reverted"})
	}

	var primary *OpError
	okCount := 0
	for i := len(inv.Entries) - 1; i >= 0; i-- {
		e := inv.Entries[i]
		r, entry, oe := s.revertEntry(ctx, rs, e)
		r.Op, r.Note = "changeset.revert", e.Path
		if oe != nil {
			r.Error = oe
			if primary == nil {
				primary = oe
			}
		} else {
			okCount++
			id := e.NoteID
			if entry != nil {
				id = entry.NoteID
			}
			rs.touch(id)
			rs.csOps = append(rs.csOps, csOp{Op: "changeset.revert", NoteID: id, Path: e.Path, Reverts: cs.ID})
			if entry != nil {
				rs.entries = append(rs.entries, *entry)
			}
		}
		rs.results = append(rs.results, r)
	}
	resp := OpsResponse{Reverted: cs.ID, Results: rs.results}
	if okCount == 0 {
		_, _ = s.ops.store.ClaimRevert(ctx, cs.ID, "")
		if primary == nil {
			primary = newOpError(codeInternal, nil)
		}
		resp.Error = primary
		return opStatus(primary.Code), resp
	}
	if inv.ModelFrom != nil && okCount == len(inv.Entries) {
		// the finish of project.migrate flipped projects.model: the full
		// revert flips it back; reverting the revert flips it forward again
		if w, ok := s.bookSettings.(SettingsWriter); ok {
			if err := w.SetProjectsModel(ctx, rs.vaultID, *inv.ModelFrom); err == nil {
				cur := 2
				if *inv.ModelFrom == 2 {
					cur = 1
				}
				rs.modelFrom = &cur
			}
		}
	}
	resp.ChangesetID = rs.csID
	rs.saveChangeset(ctx, cs.ID)
	s.publishAIChangeset(rs, cs.ID)
	s.recordAudit(ctx, caller.UserID, cs.VaultID, domain.ActionChangesetRevert, caller.IP, caller.UA, map[string]any{
		"changeset_id": cs.ID, "revert_changeset_id": rs.csID, "origin": origin, "notes": rs.noteIDs(),
	})
	status := http.StatusOK
	if okCount < len(inv.Entries) {
		status = http.StatusMultiStatus
	}
	return status, resp
}

// revertEntry reverts one note. entry is the revert's own changeset
// entry (nil when the note was deleted: a deletion has no edit inverse).
func (s *Service) revertEntry(ctx context.Context, rs *runState, e csEntry) (OpResult, *csEntry, *OpError) {
	n, err := s.notes.Get(ctx, rs.vaultID, e.NoteID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return OpResult{}, nil, newOpError(ops.ErrNotFound, nil)
		}
		return OpResult{}, nil, newOpError(codeInternal, nil)
	}
	if e.Epoch != "" && n.CRDTEpoch != e.Epoch {
		return OpResult{}, nil, newOpError(codeLineageChanged, map[string]any{"crdt_epoch": n.CRDTEpoch})
	}
	stale := newOpError(ops.ErrStaleAddress, map[string]any{"reason": "the note changed where the changeset edited it"})

	if e.Created {
		text, _, _, err := s.readText(ctx, rs.vaultID, n.ID)
		if err != nil {
			return OpResult{}, nil, newOpError(codeInternal, nil)
		}
		cur := text
		for i := len(e.Batches) - 1; i >= 0; i-- {
			_, next, _, ok := revertBatch(cur, e.Batches[i])
			if !ok {
				return OpResult{}, nil, stale
			}
			cur = next
		}
		if cur != "" {
			return OpResult{}, nil, stale
		}
		if err := s.deleteInternal(ctx, rs.vaultID, n.ID, rs.caller.UserID, rs.caller.IP, rs.caller.UA, true); err != nil {
			return OpResult{}, nil, newOpError(codeInternal, nil)
		}
		return OpResult{OK: true}, nil, nil
	}

	if e.MovedFrom != "" {
		// note.move: the note must still be where the op put it, and its
		// old path free.
		if n.Path != e.Path {
			return OpResult{}, nil, newOpError(ops.ErrStaleAddress, map[string]any{"reason": "the note moved again since the changeset"})
		}
		if _, err := s.notes.GetByPath(ctx, rs.vaultID, e.MovedFrom); err == nil {
			return OpResult{}, nil, newOpError(ops.ErrConflict, map[string]any{"path": e.MovedFrom})
		} else if !errors.Is(err, domain.ErrNotFound) {
			return OpResult{}, nil, newOpError(codeInternal, nil)
		}
		if len(e.Batches) == 0 {
			return s.revertMove(ctx, rs, n, e, nil, nil)
		}
	}

	pd, ok := s.docs.(plannedDocs)
	if !ok {
		return OpResult{}, nil, newOpError(codeCRDTUnavailable, nil)
	}
	var redo [][]csEdit
	res, err := pd.ApplyPlannedSeq(ctx, rs.vaultID, n.ID, func(text string) ([][]crdt.Edit, error) {
		redo = redo[:0]
		var batches [][]crdt.Edit
		cur := text
		for i := len(e.Batches) - 1; i >= 0; i-- {
			b, next, r, ok := revertBatch(cur, e.Batches[i])
			if !ok {
				return nil, &planFailure{err: stale}
			}
			batches = append(batches, b)
			redo = append(redo, r)
			cur = next
		}
		return batches, nil
	}, wsync.ApplyOptions{
		Actor: rs.caller.UserID, Origin: rs.caller.Origin, Mirror: wsync.MirrorNow, WantText: true, ChangesetID: rs.csID,
	})
	var pf *planFailure
	switch {
	case errors.As(err, &pf):
		return OpResult{}, nil, pf.err
	case errors.Is(err, domain.ErrMirrorReadOnly):
		return OpResult{}, nil, newOpError(codeMirrorReadOnly, nil)
	case err != nil:
		return OpResult{}, nil, newOpError(codeInternal, nil)
	}
	entry := &csEntry{NoteID: n.ID, Path: n.Path, Epoch: n.CRDTEpoch, Batches: redo}
	if e.MetaInverse != nil {
		// The redo of a frontmatter revert restores the current values.
		front, _ := s.noteFront(ctx, rs.vaultID, n)
		var fold metaFold
		fold.add(e.MetaInverse)
		entry.MetaInverse = fold.inverse(jsonMeta(front))
		if err := s.applyMetaPatch(ctx, rs.vaultID, n.ID, e.MetaInverse, rs.caller); err != nil {
			return OpResult{}, nil, newOpError(codeInternal, map[string]any{"reason": "frontmatter not written"})
		}
	}
	r := OpResult{OK: true, CRDTEpoch: n.CRDTEpoch}
	if len(res.StateVector) > 0 {
		r.StateVector = base64.StdEncoding.EncodeToString(res.StateVector)
	}
	if e.MovedFrom != "" {
		return s.revertMove(ctx, rs, n, e, &r, entry)
	}
	return r, entry, nil
}

// revertMove moves a note back to where a note.move found it (after its
// own rewrites were reverted). The redo entry moves it forward again.
func (s *Service) revertMove(ctx context.Context, rs *runState, n domain.Note, e csEntry, r *OpResult, entry *csEntry) (OpResult, *csEntry, *OpError) {
	back := e.MovedFrom
	moved, err := s.Update(ctx, rs.vaultID, n.ID, UpdateInput{Path: &back, Actor: rs.caller.UserID, IP: rs.caller.IP, UA: rs.caller.UA})
	if err != nil {
		code := codeInternal
		if errors.Is(err, domain.ErrConflict) {
			code = ops.ErrConflict
		}
		return OpResult{}, nil, newOpError(code, map[string]any{"reason": "the note could not be moved back", "path": back})
	}
	if r == nil {
		r = &OpResult{OK: true, CRDTEpoch: n.CRDTEpoch}
	}
	if entry == nil {
		entry = &csEntry{NoteID: n.ID, Epoch: n.CRDTEpoch, Batches: [][]csEdit{}}
	}
	// Back into a restricted folder is another id again (§8.7).
	entry.NoteID, entry.Path, entry.MovedFrom = moved.ID, moved.Path, e.Path
	return *r, entry, nil
}
