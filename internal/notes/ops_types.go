package notes

// Wire types and error vocabulary of the operations executor
// (docs/SPEC-OPS.md §6, §10). The JSON shapes here are the contract the
// CLI, MCP and the clients build against: keep them exactly as §10.

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/specops/ops"
)

// Executor limits (SPEC-OPS §10.1).
const (
	maxOpsPerRequest  = 100
	maxOpsRequestBody = 1 << 20
	// maxMultiNotes bounds how many notes one multi-note op may read.
	maxMultiNotes = 500
	// opRequestStaleAfter: a reservation still pending after this long
	// belongs to a crashed run and may be taken over by a retry.
	opRequestStaleAfter = 2 * time.Minute
)

// Error codes (SPEC-OPS §6) the executor adds to the planners' own.
const (
	codeLineageChanged      = "lineage_changed"
	codeForbidden           = "forbidden"
	codeMirrorReadOnly      = "mirror_read_only"
	codeSealedClientOnly    = "sealed_client_only"
	codeNeedsConfirmation   = "needs_confirmation"
	codeIdempotencyMismatch = "idempotency_mismatch"
	codeRateLimited         = "rate_limited"
	codeInternal            = "internal"
	codeUnsupportedModel    = ops.ErrUnsupportedModel
	codeCRDTUnavailable     = "crdt_unavailable"
	// codeUnavailable: this note was not created, the server is busy with the
	// book (errCreateBusy). A POST, or an entry of an import, may be sent
	// again as it is. A call with several steps may have applied the ones
	// before: applied_steps says how many.
	codeUnavailable = "unavailable"
	// codeFolderDenied: a write to a path below write level for the
	// caller (docs/SPEC-ENTERPRISE.md §8.5).
	codeFolderDenied = "folder_denied"
	// codeFolderDeclassify: a move out of a rule without folder.manage
	// on it.
	codeFolderDeclassify = "folder_declassify"
)

// opStatus maps an error code to the executor's HTTP status (§6).
func opStatus(code string) int {
	if st, ok := agentOpStatus(code); ok {
		return st
	}
	switch code {
	case ops.ErrInvalidArgs, ops.ErrImmutable, ops.ErrWrongKind, ops.ErrUnknownOp, codeIdempotencyMismatch:
		return http.StatusUnprocessableEntity
	case ops.ErrStaleAddress, ops.ErrAmbiguous, ops.ErrConflict, ops.ErrUnparseable, ops.ErrUnsupportedModel,
		codeLineageChanged, codeSealedClientOnly, codeNeedsConfirmation:
		return http.StatusConflict
	case ops.ErrNotFound:
		return http.StatusNotFound
	case codeResyncRequired:
		return http.StatusGone
	case codeForbidden, codeMirrorReadOnly, codeFolderDenied, codeFolderDeclassify:
		return http.StatusForbidden
	case codeRateLimited:
		return http.StatusTooManyRequests
	case codeCRDTUnavailable, codeUnavailable:
		return http.StatusServiceUnavailable
	}
	return http.StatusInternalServerError
}

// opMessagePT is the pt-BR message for people (never parsed, §13.2).
func opMessagePT(code string) string {
	if m, ok := agentMessagePT(code); ok {
		return m
	}
	switch code {
	case codeUnavailable:
		return "O servidor está ocupado com este livro. Tente de novo."
	case codeFolderDenied:
		return "Você não pode escrever nesta pasta."
	case codeFolderDeclassify:
		return "Só quem gerencia a pasta restrita pode tirar notas dela."
	case ops.ErrInvalidArgs:
		return "Argumentos inválidos para a operação."
	case ops.ErrImmutable:
		return "Esta chave do cabeçalho não pode ser alterada."
	case ops.ErrWrongKind:
		return "Esta operação não se aplica a este tipo de nota."
	case ops.ErrUnknownOp:
		return "Operação desconhecida."
	case ops.ErrStaleAddress:
		return "O alvo mudou desde a última leitura. Leia de novo."
	case ops.ErrAmbiguous:
		return "O endereço aponta para mais de um alvo. Leia de novo."
	case ops.ErrConflict:
		return "Já existe algo com esse nome ou caminho."
	case ops.ErrUnparseable:
		return "Não foi possível interpretar o conteúdo desta nota."
	case ops.ErrNotFound:
		return "Nota não encontrada."
	case codeResyncRequired:
		return "O índice está antigo demais. Releia o livro."
	case ops.ErrUnsupportedModel:
		return "Esta operação não vale para o modelo de projetos deste livro."
	case codeLineageChanged:
		return "A nota foi recriada desde a última leitura."
	case codeForbidden:
		return "Você não tem permissão para esta operação."
	case codeMirrorReadOnly:
		return "Este livro é um espelho somente leitura."
	case codeSealedClientOnly:
		return "Livro selado: faça a operação no aplicativo."
	case codeNeedsConfirmation:
		return "Esta operação precisa de confirmação."
	case codeIdempotencyMismatch:
		return "Esta chave de idempotência já foi usada com outro pedido."
	case codeRateLimited:
		return "Muitas operações seguidas. Tente de novo em instantes."
	case codeCRDTUnavailable:
		return "Sincronização indisponível neste servidor."
	}
	return "Erro interno."
}

// OpsRequest is the body of POST /api/vaults/:vault/ops (§10.1).
type OpsRequest struct {
	IdempotencyKey string `json:"idempotency_key,omitempty"`
	DryRun         bool   `json:"dry_run,omitempty"`
	// ConfirmToken is reserved for agent (`lpk_`) runs (§14); session
	// callers never need one.
	ConfirmToken *string `json:"confirm_token,omitempty"`
	IncludeEdits bool    `json:"include_edits,omitempty"`
	// LinkStyle is the caller's link_format ("markdown", the default, or
	// "wiki"): planners that write links (card.promote) use it (ctx.link_style).
	LinkStyle string   `json:"link_style,omitempty"`
	Ops       []OpCall `json:"ops"`
}

// OpCall is one op of a request.
type OpCall struct {
	Op    string          `json:"op"`
	Note  string          `json:"note,omitempty"`
	Epoch string          `json:"epoch,omitempty"`
	Args  json.RawMessage `json:"args,omitempty"`
}

// OpError is the error object of a result or of a failed request.
type OpError struct {
	Code      string         `json:"code"`
	MessagePT string         `json:"message_pt"`
	Details   map[string]any `json:"details,omitempty"`
}

func newOpError(code string, details map[string]any) *OpError {
	return &OpError{Code: code, MessagePT: opMessagePT(code), Details: details}
}

// fromPlanError converts a planner failure.
func fromPlanError(e *ops.OpError) *OpError {
	d := e.Details
	if e.Message != "" {
		if d == nil {
			d = map[string]any{}
		}
		if _, set := d["reason"]; set {
			// a planner's own reason code (out_of_flow, SPEC-QUADRO-VIVO
			// §4.1) wins; the text goes in message
			d["message"] = e.Message
		} else {
			d["reason"] = e.Message
		}
	}
	code := e.Code
	if code == "internal" {
		code = codeInternal
	}
	return newOpError(code, d)
}

// StepResult is one note of a multi-note op's result.
type StepResult struct {
	Note        string          `json:"note"`
	ID          string          `json:"id,omitempty"`
	Create      bool            `json:"create,omitempty"`
	MoveTo      string          `json:"move_to,omitempty"`
	Kind        string          `json:"kind,omitempty"`
	CRDTEpoch   string          `json:"crdt_epoch,omitempty"`
	Edits       *[]ops.WireEdit `json:"edits,omitempty"`
	Inverse     *[]ops.WireEdit `json:"inverse,omitempty"`
	Meta        *ops.MetaPatch  `json:"meta,omitempty"`
	MetaInverse *ops.MetaPatch  `json:"meta_inverse,omitempty"`
}

// OpResult is one op's outcome (§10.3).
type OpResult struct {
	OK          bool            `json:"ok"`
	Op          string          `json:"op"`
	Note        string          `json:"note,omitempty"`
	Result      any             `json:"result,omitempty"`
	CRDTEpoch   string          `json:"crdt_epoch,omitempty"`
	StateVector string          `json:"state_vector,omitempty"`
	Edits       *[]ops.WireEdit `json:"edits,omitempty"`
	Inverse     *[]ops.WireEdit `json:"inverse,omitempty"`
	Meta        *ops.MetaPatch  `json:"meta,omitempty"`
	MetaInverse *ops.MetaPatch  `json:"meta_inverse,omitempty"`
	Steps       []StepResult    `json:"steps,omitempty"`
	Error       *OpError        `json:"error,omitempty"`
}

// OpsResponse is the executor's answer (§10.3). Error is set when the
// request failed as a whole (validation, permissions, limits, or every op
// failed); Results then may be empty. On the wire a whole-request error
// is flat, like every other route of the API:
//
//	{"error": "<code>", "message_pt": "…", "details": {…}, "results": […]}
//
// while a per-op error inside results is the object {code, message_pt,
// details}.
type OpsResponse struct {
	ChangesetID string
	Reverted    string
	DryRun      bool
	Results     []OpResult
	Error       *OpError
}

type opsResponseWire struct {
	ChangesetID string         `json:"changeset_id,omitempty"`
	Reverted    string         `json:"reverted,omitempty"`
	DryRun      bool           `json:"dry_run,omitempty"`
	Results     []OpResult     `json:"results"`
	Error       string         `json:"error,omitempty"`
	MessagePT   string         `json:"message_pt,omitempty"`
	Details     map[string]any `json:"details,omitempty"`
}

func (r OpsResponse) MarshalJSON() ([]byte, error) {
	w := opsResponseWire{ChangesetID: r.ChangesetID, Reverted: r.Reverted, DryRun: r.DryRun, Results: r.Results}
	if w.Results == nil {
		w.Results = []OpResult{}
	}
	if r.Error != nil {
		w.Error, w.MessagePT, w.Details = r.Error.Code, r.Error.MessagePT, r.Error.Details
	}
	return json.Marshal(w)
}

func (r *OpsResponse) UnmarshalJSON(b []byte) error {
	var w opsResponseWire
	if err := json.Unmarshal(b, &w); err != nil {
		return err
	}
	*r = OpsResponse{ChangesetID: w.ChangesetID, Reverted: w.Reverted, DryRun: w.DryRun, Results: w.Results}
	if w.Error != "" {
		r.Error = &OpError{Code: w.Error, MessagePT: w.MessagePT, Details: w.Details}
	}
	return nil
}

// OpsCaller is who runs a request: the user and the server-derived
// origin (§10.5).
type OpsCaller struct {
	UserID uuid.UUID
	// Username is the signed-in user's name (ctx.me: the assignee:me filter).
	Username string
	Origin   string
	IP, UA   string
	// Agent is set for an `lpk_` request (docs/SPEC-AI.md): scoped to the
	// route's book by the auth middleware.
	Agent *domain.AgentContext
	// caps is the caller's role in the book, set by ExecOps (the comment
	// ops' authorship fallback, SPEC-QUADRO-VIVO §10.2).
	caps domain.CapabilitySet
}

// OpsStore persists idempotency records and changesets
// (pg.OpsStore; migration 0013).
type OpsStore interface {
	ReserveOpRequest(ctx context.Context, r domain.OpRequest, staleAfter time.Duration) (domain.OpRequest, bool, error)
	FinishOpRequest(ctx context.Context, userID uuid.UUID, key string, status int, response json.RawMessage, noteIDs []string) error
	ReleaseOpRequest(ctx context.Context, userID uuid.UUID, key string) error
	InsertChangeset(ctx context.Context, c domain.Changeset) error
	GetChangeset(ctx context.Context, id string) (domain.Changeset, error)
	ClaimRevert(ctx context.Context, id, by string) (bool, error)
	PurgeExpiredOps(ctx context.Context, now time.Time) (int64, error)
}

// csEdit is one stored inverse edit (UTF-16, in the coordinates of the
// text after the forward edits of its op) plus the text it must remove:
// the forward edit's insert. Revert refuses when that text drifted.
type csEdit struct {
	From   int    `json:"from"`
	To     int    `json:"to"`
	Insert string `json:"insert"`
	Expect string `json:"expect"`
}

// csEntry is one note's part of a changeset, in apply order: per op, the
// inverse batch; plus the frontmatter inverse.
type csEntry struct {
	NoteID  string `json:"note_id"`
	Path    string `json:"path"`
	Epoch   string `json:"epoch,omitempty"`
	Created bool   `json:"created,omitempty"`
	// MovedFrom is set when the op moved the note (note.move) from this
	// path to Path; a revert moves it back after reverting its edits.
	MovedFrom   string         `json:"moved_from,omitempty"`
	Batches     [][]csEdit     `json:"batches"`
	MetaInverse *ops.MetaPatch `json:"meta_inverse,omitempty"`
}

// csInverse is changesets.inverse.
type csInverse struct {
	Entries []csEntry `json:"entries"`
	// ModelFrom is the projects.model a project.migrate finish replaced
	// (1): reverting the changeset restores it (SPEC-PROJECTS-V2 §9).
	ModelFrom *int `json:"model_from,omitempty"`
}

// csOp is one entry of changesets.ops: names, notes and addresses only.
type csOp struct {
	Op      string         `json:"op"`
	NoteID  string         `json:"note_id,omitempty"`
	Path    string         `json:"path,omitempty"`
	Address map[string]any `json:"address,omitempty"`
	Reverts string         `json:"reverts,omitempty"`
}

// addressKeys are the args that address a target (no free text).
var addressKeys = []string{"card", "task", "item", "lane", "id", "ids", "from", "to", "parent", "after", "board", "sprint", "backlog", "next", "path", "project", "cards", "issue", "field"}

func opAddress(raw json.RawMessage) map[string]any {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return nil
	}
	out := map[string]any{}
	for _, k := range addressKeys {
		v, ok := m[k]
		if !ok {
			continue
		}
		// "after" is a task/item address object; a string would be text.
		if k == "after" || k == "lane" {
			if _, isStr := v.(string); isStr && k == "after" {
				continue
			}
		}
		out[k] = v
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
