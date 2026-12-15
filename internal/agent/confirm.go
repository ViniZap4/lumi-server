package agent

// Human-only confirmation of destructive or tainted agent writes
// (docs/SPEC-AI.md §6.3, §6.4). The executor asks for one and redeems it;
// only a session of a client with a human UI (web, apple, tui) decides
// it — never the `lpk_` token, never a `cli` session.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// ConfirmTicket is what the executor returns with 409 needs_confirmation.
type ConfirmTicket struct {
	ID        string    `json:"confirmation_id"`
	Token     string    `json:"confirm_token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// ConfirmSummary is what a person sees before deciding (names and ids
// only, never note text).
type ConfirmSummary struct {
	Ops            []string `json:"ops"`
	Notes          []string `json:"notes"`
	AddsRemoteURLs bool     `json:"adds_remote_urls"`
}

// Redeem outcomes beyond the confirmation statuses.
const (
	RedeemOK      = "ok"
	RedeemInvalid = "invalid"
)

// RequestConfirmation stores a pending confirmation of the request
// (bound to its hash, the token and the run) and tells the user's
// streams.
func (s *Service) RequestConfirmation(ctx context.Context, a *domain.AgentContext, vaultID uuid.UUID, requestSHA string, reasons []string, sum ConfirmSummary) (ConfirmTicket, error) {
	if a == nil {
		return ConfirmTicket{}, errors.New("agent: confirmation without an agent")
	}
	secret, err := randomSecret("lct_")
	if err != nil {
		return ConfirmTicket{}, err
	}
	now := s.now()
	if sum.Ops == nil {
		sum.Ops = []string{}
	}
	if sum.Notes == nil {
		sum.Notes = []string{}
	}
	body, _ := json.Marshal(sum)
	c := domain.AIConfirmation{
		ID: "lcf_" + newULID(now), SecretHash: HashSecret(secret), TokenID: a.Token.ID, UserID: a.Token.UserID,
		VaultID: vaultID, RunID: a.RunID, RequestSHA256: requestSHA, Reasons: reasons, Summary: body,
		Status: domain.ConfirmPending, CreatedAt: now, ExpiresAt: now.Add(domain.AIConfirmationTTL),
	}
	if err := s.store.InsertAIConfirmation(ctx, c); err != nil {
		return ConfirmTicket{}, err
	}
	vid := vaultID
	s.record(ctx, a.Token.UserID, &vid, domain.ActionAIConfirmRequest, map[string]any{
		"confirmation_id": c.ID, "token_id": a.Token.ID, "run_id": a.RunID, "ops": sum.Ops, "reasons": reasons,
	})
	if s.feed != nil {
		s.feed.AIConfirm(a.Token.UserID, map[string]any{
			"confirmation_id": c.ID, "vault_id": vaultID, "token_name": a.Token.Name, "runtime": a.Token.Runtime,
			"ops": sum.Ops, "notes": s.visibleNotes(ctx, a.Token.UserID, vaultID, sum.Notes), "reasons": reasons, "adds_remote_urls": sum.AddsRemoteURLs, "expires_at": c.ExpiresAt,
		})
	}
	return ConfirmTicket{ID: c.ID, Token: secret, ExpiresAt: c.ExpiresAt}, nil
}

// RedeemConfirmation consumes an approved confirmation for exactly this
// request. Returns RedeemOK, a status (pending, denied, expired, used) or
// RedeemInvalid (unknown secret, another token, another request).
func (s *Service) RedeemConfirmation(ctx context.Context, a *domain.AgentContext, secret, requestSHA string) (string, error) {
	if a == nil || secret == "" {
		return RedeemInvalid, nil
	}
	c, ok, err := s.store.RedeemAIConfirmation(ctx, HashSecret(secret), a.Token.ID, requestSHA, s.now())
	if err != nil {
		return "", err
	}
	if ok {
		return RedeemOK, nil
	}
	if c.ID == "" || c.RequestSHA256 != requestSHA {
		return RedeemInvalid, nil
	}
	st := c.StatusAt(s.now())
	if st == domain.ConfirmApproved {
		// Approved but not redeemable: lost a race with another redeem.
		return domain.ConfirmUsed, nil
	}
	return st, nil
}

// ConfirmView is a confirmation as clients see it.
type ConfirmView struct {
	ID              string          `json:"id"`
	VaultID         uuid.UUID       `json:"vault_id"`
	TokenID         uuid.UUID       `json:"token_id"`
	RunID           string          `json:"run_id"`
	Reasons         []string        `json:"reasons"`
	Summary         json.RawMessage `json:"summary"`
	Status          string          `json:"status"`
	CreatedAt       time.Time       `json:"created_at"`
	ExpiresAt       time.Time       `json:"expires_at"`
	DecidedAt       *time.Time      `json:"decided_at,omitempty"`
	DecidedByClient string          `json:"decided_by_client,omitempty"`
}

// SetNoteFilter wires the restricted-folder filter (docs/SPEC-ENTERPRISE.md
// §8.5): confirmation summaries and ai.confirm events name only notes the
// owner can see now.
func (s *Service) SetNoteFilter(fn func(ctx context.Context, userID, vaultID uuid.UUID, ids []string) []string) {
	s.noteFilter = fn
}

func (s *Service) visibleNotes(ctx context.Context, userID, vaultID uuid.UUID, ids []string) []string {
	if s.noteFilter == nil || len(ids) == 0 {
		return ids
	}
	out := s.noteFilter(ctx, userID, vaultID, ids)
	if out == nil {
		out = []string{}
	}
	return out
}

func (s *Service) confirmView(ctx context.Context, c domain.AIConfirmation) ConfirmView {
	summary := c.Summary
	if s.noteFilter != nil {
		var sum ConfirmSummary
		if json.Unmarshal(c.Summary, &sum) == nil && len(sum.Notes) > 0 {
			if kept := s.visibleNotes(ctx, c.UserID, c.VaultID, sum.Notes); len(kept) != len(sum.Notes) {
				sum.Notes = kept
				if sum.Ops == nil {
					sum.Ops = []string{}
				}
				summary, _ = json.Marshal(sum)
			}
		}
	}
	return ConfirmView{ID: c.ID, VaultID: c.VaultID, TokenID: c.TokenID, RunID: c.RunID, Reasons: c.Reasons, Summary: summary,
		Status: c.StatusAt(s.now()), CreatedAt: c.CreatedAt, ExpiresAt: c.ExpiresAt, DecidedAt: c.DecidedAt, DecidedByClient: c.DecidedByClient}
}

// PendingConfirmations lists the user's undecided confirmations.
func (s *Service) PendingConfirmations(ctx context.Context, userID uuid.UUID) ([]ConfirmView, error) {
	rows, err := s.store.ListPendingAIConfirmations(ctx, userID, s.now())
	if err != nil {
		return nil, err
	}
	out := make([]ConfirmView, 0, len(rows))
	for _, c := range rows {
		out = append(out, s.confirmView(ctx, c))
	}
	return out, nil
}

// ConfirmationFor returns one confirmation to its owner: the user's
// session, or the token that caused it. Anyone else → ErrNotFound.
func (s *Service) ConfirmationFor(ctx context.Context, id string, userID uuid.UUID, a *domain.AgentContext) (ConfirmView, error) {
	c, err := s.store.GetAIConfirmation(ctx, id)
	if err != nil {
		return ConfirmView{}, err
	}
	if c.UserID != userID || (a != nil && c.TokenID != a.Token.ID) {
		return ConfirmView{}, fmt.Errorf("agent: confirmation: %w", domain.ErrNotFound)
	}
	return s.confirmView(ctx, c), nil
}

// ErrNeedsApp refuses a decision from a session without a human UI.
var ErrNeedsApp = errors.New("confirmation needs the app")

// Decide approves or denies the user's pending confirmation. client is
// the deciding session's client kind: only web, apple and tui may decide
// (a person at an app); a cli session (a script) may not.
func (s *Service) Decide(ctx context.Context, userID uuid.UUID, client, id string, approve bool) (ConfirmView, error) {
	switch client {
	case domain.ClientWeb, domain.ClientApple, domain.ClientTUI:
	default:
		return ConfirmView{}, ErrNeedsApp
	}
	status, action := domain.ConfirmDenied, domain.ActionAIConfirmDeny
	if approve {
		status, action = domain.ConfirmApproved, domain.ActionAIConfirmApprove
	}
	c, err := s.store.DecideAIConfirmation(ctx, userID, id, status, client, s.now())
	if err != nil {
		return ConfirmView{}, err
	}
	vid := c.VaultID
	s.record(ctx, userID, &vid, action, map[string]any{"confirmation_id": c.ID, "token_id": c.TokenID, "client": client})
	return s.confirmView(ctx, c), nil
}
