// Package agenttest is an in-memory agent.Store with pg.AgentStore's
// semantics, for tests of the AI layer across packages.
package agenttest

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/storage/pg"
)

// MemStore is an in-memory agent.Store.
type MemStore struct {
	mu       sync.Mutex
	tokens   map[uuid.UUID]domain.AgentToken
	runs     map[string]domain.AgentRun
	policies map[uuid.UUID]pg.AIPolicyRecord
	Shared   map[uuid.UUID]bool
	consents map[uuid.UUID]domain.AIConsent
	confirms map[string]domain.AIConfirmation
}

// New returns an empty store.
func New() *MemStore {
	return &MemStore{
		tokens: map[uuid.UUID]domain.AgentToken{}, runs: map[string]domain.AgentRun{},
		policies: map[uuid.UUID]pg.AIPolicyRecord{}, Shared: map[uuid.UUID]bool{},
		consents: map[uuid.UUID]domain.AIConsent{}, confirms: map[string]domain.AIConfirmation{},
	}
}

// AddVault registers a vault (policy unset).
func (m *MemStore) AddVault(id uuid.UUID, shared bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.policies[id] = pg.AIPolicyRecord{}
	m.Shared[id] = shared
}

func (m *MemStore) CreateAgentToken(_ context.Context, t domain.AgentToken, max int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, x := range m.tokens {
		if x.UserID == t.UserID && x.Active(t.CreatedAt) {
			n++
		}
	}
	if n >= max {
		return domain.ErrConflict
	}
	m.tokens[t.ID] = t
	return nil
}

func (m *MemStore) AgentTokenByHash(_ context.Context, hash string) (domain.AgentToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.tokens {
		if t.TokenHash == hash {
			return t, nil
		}
	}
	return domain.AgentToken{}, domain.ErrNotFound
}

func (m *MemStore) ListAgentTokens(_ context.Context, userID uuid.UUID) ([]domain.AgentToken, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []domain.AgentToken{}
	for _, t := range m.tokens {
		if t.UserID == userID {
			out = append(out, t)
		}
	}
	return out, nil
}

func (m *MemStore) RevokeAgentToken(_ context.Context, userID, id uuid.UUID, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tokens[id]
	if !ok || t.UserID != userID {
		return domain.ErrNotFound
	}
	if t.RevokedAt == nil {
		t.RevokedAt = &now
	}
	m.tokens[id] = t
	return nil
}

func (m *MemStore) TouchAgentToken(_ context.Context, id uuid.UUID, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tokens[id]
	t.LastUsedAt = &now
	m.tokens[id] = t
	return nil
}

// SetExpiry changes a token's expiry (tests).
func (m *MemStore) SetExpiry(id uuid.UUID, at time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t := m.tokens[id]
	t.ExpiresAt = at
	m.tokens[id] = t
}

func runKey(t uuid.UUID, r string) string { return t.String() + "/" + r }

func (m *MemStore) UpsertAgentRun(_ context.Context, tokenID uuid.UUID, runID string, now time.Time) (domain.AgentRun, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := runKey(tokenID, runID)
	r, ok := m.runs[k]
	if !ok || !r.LastSeenAt.After(now.Add(-domain.AgentRunTTL)) {
		r = domain.AgentRun{TokenID: tokenID, RunID: runID, CreatedAt: now}
	}
	r.LastSeenAt = now
	m.runs[k] = r
	return r, nil
}

func (m *MemStore) TaintAgentRun(_ context.Context, tokenID uuid.UUID, runID, reason string, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := runKey(tokenID, runID)
	r, ok := m.runs[k]
	if !ok {
		r = domain.AgentRun{TokenID: tokenID, RunID: runID, CreatedAt: now, LastSeenAt: now}
	}
	if r.TaintedAt == nil {
		r.TaintedAt, r.TaintReason = &now, reason
	}
	m.runs[k] = r
	return nil
}

// Run returns a run (tests).
func (m *MemStore) Run(tokenID uuid.UUID, runID string) (domain.AgentRun, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.runs[runKey(tokenID, runID)]
	return r, ok
}

func (m *MemStore) GetAIPolicy(_ context.Context, vaultID uuid.UUID) (pg.AIPolicyRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.policies[vaultID]
	if !ok {
		return pg.AIPolicyRecord{}, domain.ErrNotFound
	}
	return r, nil
}

func (m *MemStore) SetAIPolicy(_ context.Context, vaultID uuid.UUID, policy string, by uuid.UUID, now time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.policies[vaultID]; !ok {
		return domain.ErrNotFound
	}
	m.policies[vaultID] = pg.AIPolicyRecord{Policy: policy, SetBy: &by, SetAt: &now}
	return nil
}

func (m *MemStore) IsSharedBook(_ context.Context, vaultID uuid.UUID) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.Shared[vaultID], nil
}

func (m *MemStore) ListAIConsents(_ context.Context, userID uuid.UUID) ([]domain.AIConsent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []domain.AIConsent{}
	for _, c := range m.consents {
		if c.UserID == userID {
			out = append(out, c)
		}
	}
	return out, nil
}

func (m *MemStore) UpsertAIConsent(_ context.Context, c domain.AIConsent) (domain.AIConsent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, x := range m.consents {
		if x.UserID == c.UserID && x.Provider == c.Provider && ((x.VaultID == nil && c.VaultID == nil) || (x.VaultID != nil && c.VaultID != nil && *x.VaultID == *c.VaultID)) {
			x.Scope, x.UpdatedAt, x.ExpiresAt = c.Scope, c.UpdatedAt, c.ExpiresAt
			m.consents[id] = x
			return x, nil
		}
	}
	m.consents[c.ID] = c
	return c, nil
}

func (m *MemStore) DeleteAIConsent(_ context.Context, userID, id uuid.UUID) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.consents[id]
	if !ok || c.UserID != userID {
		return domain.ErrNotFound
	}
	delete(m.consents, id)
	return nil
}

func (m *MemStore) EraseAIConsents(_ context.Context, userID uuid.UUID) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for id, c := range m.consents {
		if c.UserID == userID {
			delete(m.consents, id)
			n++
		}
	}
	return n, nil
}

func (m *MemStore) InsertAIConfirmation(_ context.Context, c domain.AIConfirmation) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.confirms[c.ID] = c
	return nil
}

func (m *MemStore) GetAIConfirmation(_ context.Context, id string) (domain.AIConfirmation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.confirms[id]
	if !ok {
		return domain.AIConfirmation{}, domain.ErrNotFound
	}
	return c, nil
}

func (m *MemStore) ListPendingAIConfirmations(_ context.Context, userID uuid.UUID, now time.Time) ([]domain.AIConfirmation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []domain.AIConfirmation{}
	for _, c := range m.confirms {
		if c.UserID == userID && c.Status == domain.ConfirmPending && now.Before(c.ExpiresAt) {
			out = append(out, c)
		}
	}
	return out, nil
}

func (m *MemStore) DecideAIConfirmation(_ context.Context, userID uuid.UUID, id, status, client string, now time.Time) (domain.AIConfirmation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.confirms[id]
	if !ok || c.UserID != userID || c.Status != domain.ConfirmPending || !now.Before(c.ExpiresAt) || c.UsedAt != nil {
		return domain.AIConfirmation{}, domain.ErrNotFound
	}
	c.Status, c.DecidedAt, c.DecidedByClient = status, &now, client
	m.confirms[id] = c
	return c, nil
}

func (m *MemStore) RedeemAIConfirmation(_ context.Context, secretHash string, tokenID uuid.UUID, requestSHA string, now time.Time) (domain.AIConfirmation, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for id, c := range m.confirms {
		if c.SecretHash != secretHash || c.TokenID != tokenID {
			continue
		}
		if c.RequestSHA256 == requestSHA && c.Status == domain.ConfirmApproved && c.UsedAt == nil && now.Before(c.ExpiresAt) {
			c.UsedAt = &now
			m.confirms[id] = c
			return c, true, nil
		}
		return c, false, nil
	}
	return domain.AIConfirmation{}, false, nil
}

func (m *MemStore) PurgeAgent(_ context.Context, now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for k, r := range m.runs {
		if !r.LastSeenAt.After(now.Add(-domain.AgentRunTTL)) {
			delete(m.runs, k)
			n++
		}
	}
	for k, c := range m.confirms {
		if !c.CreatedAt.After(now.Add(-domain.AIConfirmationRetain)) {
			delete(m.confirms, k)
			n++
		}
	}
	return n, nil
}

// Resolver is a capguard.Resolver over a (vault, user) → role map.
type Resolver struct {
	mu    sync.Mutex
	roles map[string]domain.Role
}

// NewResolver returns an empty resolver.
func NewResolver() *Resolver { return &Resolver{roles: map[string]domain.Role{}} }

// Set gives user a role in vault.
func (r *Resolver) Set(vault, user uuid.UUID, caps ...domain.Capability) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.roles[vault.String()+"/"+user.String()] = domain.Role{VaultID: vault, Capabilities: slices.Clone(domain.CapabilitySet(caps))}
}

func (r *Resolver) RoleForUser(_ context.Context, vault, user uuid.UUID) (domain.Role, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	role, ok := r.roles[vault.String()+"/"+user.String()]
	if !ok {
		return domain.Role{}, domain.ErrNotFound
	}
	return role, nil
}
