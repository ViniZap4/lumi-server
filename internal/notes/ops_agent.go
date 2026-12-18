package notes

// Agent (`lpk_`) requests through the executor (docs/SPEC-AI.md §3, §6,
// §7): the capability intersection, the per-token write limit, human-only
// confirmation of destructive or tainted writes, and the ai.changeset
// feed event. The AI layer itself (internal/agent) is reached through
// AgentLayer so this package does not import it.

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Agent error codes (SPEC-AI §8).
const (
	codeAgentForbidden       = "agent_forbidden"
	codeAIPolicyOff          = "ai_policy_off"
	codeAIPolicyReadOnly     = "ai_policy_read_only"
	codeAIConsentRequired    = "ai_consent_required"
	codeAIConsentDenied      = "ai_consent_denied"
	codeConfirmationPending  = "confirmation_pending"
	codeConfirmationDenied   = "confirmation_denied"
	confirmStatusOK          = "ok"
	confirmStatusInvalid     = "invalid"
	confirmStatusPendingWord = "pending"
	confirmStatusDeniedWord  = "denied"
)

// AgentConfirmTicket is what a needs_confirmation answer carries.
type AgentConfirmTicket struct {
	ID        string
	Token     string
	ExpiresAt time.Time
}

// AgentLayer is the part of internal/agent the executor needs.
type AgentLayer interface {
	GateVault(ctx context.Context, a *domain.AgentContext, vaultID uuid.UUID) (*domain.AgentContext, *domain.AgentDenied)
	RequestConfirm(ctx context.Context, a *domain.AgentContext, vaultID uuid.UUID, requestSHA string, reasons, ops, notes []string, addsURLs bool) (AgentConfirmTicket, error)
	RedeemConfirm(ctx context.Context, a *domain.AgentContext, secret, requestSHA string) (string, error)
}

// AIFeed publishes ai.changeset on the account feed (feed.Broker).
type AIFeed interface {
	AIChangeset(vaultID uuid.UUID, data any)
}

// SetAgentLayer enables agent requests on the executor. Without it an
// agent request is refused (agent_forbidden).
func (s *Service) SetAgentLayer(l AgentLayer, f AIFeed) {
	s.agentLayer, s.aiFeed = l, f
}

func agentOpStatus(code string) (int, bool) {
	switch code {
	case codeAgentForbidden, codeAIPolicyOff, codeAIPolicyReadOnly, codeAIConsentRequired, codeAIConsentDenied, codeConfirmationDenied:
		return http.StatusForbidden, true
	case codeConfirmationPending:
		return http.StatusConflict, true
	}
	return 0, false
}

func agentMessagePT(code string) (string, bool) {
	switch code {
	case codeAgentForbidden:
		return "Tokens de IA não podem fazer isto.", true
	case codeAIPolicyOff:
		return "A IA está desativada neste livro.", true
	case codeAIPolicyReadOnly:
		return "Neste livro a IA só pode ler.", true
	case codeAIConsentRequired:
		return "Autorize o uso de IA neste livro no app lumi.", true
	case codeAIConsentDenied:
		return "Você recusou o uso de IA neste livro.", true
	case codeConfirmationPending:
		return "Aguardando aprovação no app lumi.", true
	case codeConfirmationDenied:
		return "A alteração da IA foi recusada.", true
	}
	return "", false
}

// agentCapCheck is the intersection for one op (SPEC-AI §3.2): every
// registry cap in role ∩ ceiling, and the destructive right for a
// destructive op. "" = allowed; else the error code and details.
func agentCapCheck(role domain.CapabilitySet, a *domain.AgentContext, c checkedOp) (string, map[string]any) {
	o := c.reg
	caps := append(append([]string(nil), opCaps(o)...), callCaps(c)...)
	for _, cp := range caps {
		c := domain.Capability(cp)
		if domain.InAgentHardFloor(c) {
			return codeAgentForbidden, map[string]any{"reason": "hard_floor", "capability": cp}
		}
		if !role.Has(c) {
			return codeForbidden, map[string]any{"capability": cp}
		}
		if !a.Ceiling.Has(c) {
			if a.Policy == domain.AIPolicyRead && !o.Read {
				return codeAIPolicyReadOnly, nil
			}
			return codeForbidden, map[string]any{"capability": cp, "reason": "token_scope"}
		}
	}
	if destructiveCall(c) && !a.Ceiling.Destructive {
		return codeForbidden, map[string]any{"capability": "destructive", "reason": "token_scope"}
	}
	return "", nil
}

// destructiveCall is the registry's destructive flag, plus the calls
// that contain a move: issue.adopt {relocate} is SPEC-AI's `destructive`
// scope (SPEC-PROJECTS-V2 §7.1).
func destructiveCall(c checkedOp) bool {
	return c.reg.Destructive || (c.call.Op == "issue.adopt" && adoptRelocates(c.call.Args))
}

// protectedMetaKeys are frontmatter keys no agent writes through
// note.meta.set: a retired or minted key would forge or recycle an issue
// key (SPEC-PROJECTS-V2 §7.1).
// `trail` is op-owned too (SPEC-QUADRO-VIVO §5.2): only status writes
// record it, and `carried` (registry 1.13.0): only cycle.close writes it.
var protectedMetaKeys = map[string]bool{"key": true, "released_key": true, "legacy_key": true, "trail": true, "carried": true}

// agentCallRefused is the agent-only refusals that depend on a call's
// arguments (SPEC-PROJECTS-V2 §7.1): project rules (what future creates
// do) and the key properties are a person's. "" = allowed.
func (s *Service) agentCallRefused(ctx context.Context, vaultID uuid.UUID, c checkedOp) (string, map[string]any) {
	switch c.call.Op {
	case "project.set":
		var a struct {
			Field string `json:"field"`
		}
		_ = json.Unmarshal(c.call.Args, &a)
		if a.Field == "rules" {
			return codeAgentForbidden, map[string]any{"reason": "project_rules", "op_index": c.idx}
		}
	case "note.meta.set":
		var a struct {
			Set   map[string]json.RawMessage `json:"set"`
			Unset []string                   `json:"unset"`
		}
		_ = json.Unmarshal(c.call.Args, &a)
		keys := append([]string(nil), a.Unset...)
		for k := range a.Set {
			keys = append(keys, k)
		}
		for _, k := range keys {
			if protectedMetaKeys[k] {
				return codeAgentForbidden, map[string]any{"reason": "protected_key", "key": k, "op_index": c.idx}
			}
		}
		// `rules` is a person's on every note (registry 1.10.0 lists it in
		// the key schema): a plain note may become a project later (`lumi:
		// project` in the same patch or a later one), so refusing it only
		// on today's project notes would let an agent plant rules.
		for _, k := range keys {
			if k == "rules" {
				return codeAgentForbidden, map[string]any{"reason": "project_rules", "key": k, "op_index": c.idx}
			}
		}
	}
	return "", nil
}

// fromDenied maps a gate refusal to a whole-request failure.
func fromDenied(d *domain.AgentDenied) (int, OpsResponse) {
	code := d.Code
	if code == "capability_missing" {
		code = codeForbidden
	}
	if code == "internal" {
		return failRequest(codeInternal, nil)
	}
	return failRequest(code, d.Details)
}

// addsRemoteURL reports whether any op arg carries an http(s) URL: the
// exfiltration channel of a tainted run (SPEC-AI §6.2).
func addsRemoteURL(ops []OpCall) bool {
	for _, o := range ops {
		l := strings.ReplaceAll(strings.ToLower(string(o.Args)), `\/`, "/")
		if strings.Contains(l, "http://") || strings.Contains(l, "https://") {
			return true
		}
	}
	return false
}

// agentConfirm runs the confirmation step for an agent write (§6.3).
// ok = true lets the request run; otherwise status/resp is the answer.
func (s *Service) agentConfirm(ctx context.Context, vaultID uuid.UUID, caller OpsCaller, a *domain.AgentContext, req OpsRequest, checked []checkedOp) (bool, int, OpsResponse) {
	var reasons []string
	for _, c := range checked {
		if destructiveCall(c) {
			reasons = append(reasons, domain.ConfirmReasonDestructive)
			break
		}
	}
	if a.Tainted {
		reasons = append(reasons, domain.ConfirmReasonTainted)
	}
	if s.agentBulk(ctx, vaultID, caller, a, req, checked) {
		reasons = append(reasons, domain.ConfirmReasonBulk)
	}
	if len(reasons) == 0 {
		return true, 0, OpsResponse{}
	}
	hash, err := requestHash(vaultID, req)
	if err != nil {
		st, r := failRequest(codeInternal, nil)
		return false, st, r
	}
	if req.ConfirmToken != nil && *req.ConfirmToken != "" {
		st, err := s.agentLayer.RedeemConfirm(ctx, a, *req.ConfirmToken, hash)
		if err != nil {
			s2, r := failRequest(codeInternal, nil)
			return false, s2, r
		}
		switch st {
		case confirmStatusOK:
			return true, 0, OpsResponse{}
		case confirmStatusPendingWord:
			s2, r := failRequest(codeConfirmationPending, map[string]any{"reasons": reasons})
			return false, s2, r
		case confirmStatusDeniedWord:
			s2, r := failRequest(codeConfirmationDenied, nil)
			return false, s2, r
		}
		// expired, used or not this request's: ask again.
	}
	names := make([]string, 0, len(checked))
	notes := []string{}
	seen := map[string]bool{}
	for _, c := range checked {
		names = append(names, c.call.Op)
		if c.call.Note != "" && !seen[c.call.Note] {
			seen[c.call.Note] = true
			notes = append(notes, c.call.Note)
		}
	}
	urls := addsRemoteURL(req.Ops)
	t, err := s.agentLayer.RequestConfirm(ctx, a, vaultID, hash, reasons, names, notes, urls)
	if err != nil {
		s2, r := failRequest(codeInternal, nil)
		return false, s2, r
	}
	s2, r := failRequest(codeNeedsConfirmation, map[string]any{
		"confirmation_id": t.ID, "confirm_token": t.Token, "expires_at": t.ExpiresAt,
		"reasons": reasons, "adds_remote_urls": urls, "approve": "session",
	})
	return false, s2, r
}

// countWrites is the number of write ops (the per-token limit counts
// writes, SPEC-AI §7).
func countWrites(checked []checkedOp) int {
	n := 0
	for _, c := range checked {
		if !c.reg.Read {
			n++
		}
	}
	return n
}

// takeAgentWrites charges the per-token write limit.
func (s *Service) takeAgentWrites(a *domain.AgentContext, n int, header map[string]string) bool {
	if a == nil || n == 0 {
		return true
	}
	if ok, wait := s.ops.tokenLimit.take(a.Token.ID.String(), n); !ok {
		header["Retry-After"] = strconv.Itoa(int(max(wait/time.Second, 1)))
		return false
	}
	return true
}

// publishAIChangeset emits ai.changeset for an agent changeset (or the
// revert of one) to every stream that can read the book.
func (s *Service) publishAIChangeset(rs *runState, reverts string) {
	if s.aiFeed == nil || !strings.HasPrefix(rs.caller.Origin, "ai:") {
		return
	}
	names := make([]string, 0, len(rs.csOps))
	for _, o := range rs.csOps {
		names = append(names, o.Op)
	}
	data := map[string]any{
		"vault_id": rs.vaultID, "changeset_id": rs.csID, "origin": rs.caller.Origin, "user_id": rs.caller.UserID,
		"ops": names, "notes": rs.noteIDs(), "created_at": s.now().UTC(),
	}
	if a := rs.caller.Agent; a != nil {
		data["token_name"] = a.Token.Name
	}
	if reverts != "" {
		data["reverts"] = reverts
	}
	if s.sendFolderFiltered(context.Background(), rs.vaultID, "ai.changeset", data, "notes", rs.noteIDs()) {
		return
	}
	s.aiFeed.AIChangeset(rs.vaultID, data)
}
