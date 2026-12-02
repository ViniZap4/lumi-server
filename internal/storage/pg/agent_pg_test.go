package pg

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// TestAgentStoreAgainstPostgres covers migrations 0014/0015 on a real
// database: agent tokens (cap, hash lookup, revoke), runs and taint,
// ai_policy and the shared-book query, the consent ledger (one row per
// provider and book, NULL = all books), confirmations (decide once,
// redeem once, bound to token and request, expiry), changeset agent
// columns, and erasure with the user. Needs LUMI_TEST_DATABASE_URL.
func TestAgentStoreAgainstPostgres(t *testing.T) {
	dsn := os.Getenv("LUMI_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("LUMI_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	if err := Migrate(ctx, dsn, "../../../migrations"); err != nil {
		t.Fatal(err)
	}
	pool, err := New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	users, vaults, roles, members, ops, store := NewUserStore(pool), NewVaultStore(pool), NewRoleStore(pool), NewMemberStore(pool), NewOpsStore(pool), NewAgentStore(pool)
	suffix := uuid.NewString()[:8]
	u, err := users.CreateUser(ctx, CreateUserInput{Username: "ai-" + suffix, PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	u2, err := users.CreateUser(ctx, CreateUserInput{Username: "ai2-" + suffix, PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	v, err := vaults.Create(ctx, domain.Vault{ID: uuid.New(), Slug: "ai-" + suffix, Name: "AI", CreatedBy: u.ID, OwnerUserID: u.ID, CreatedAt: now})
	if err != nil {
		t.Fatal(err)
	}

	// ---- tokens
	tok := domain.AgentToken{ID: uuid.New(), UserID: u.ID, TokenHash: strings.Repeat("a", 64), Prefix: "abcd1234", Name: "Claude",
		Runtime: "mcp", Provider: "anthropic", Books: []uuid.UUID{v.ID}, Scope: []string{"read", "write"}, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := store.CreateAgentToken(ctx, tok, 2); err != nil {
		t.Fatal(err)
	}
	all := tok
	all.ID, all.TokenHash, all.AllBooks, all.Books = uuid.New(), strings.Repeat("b", 64), true, nil
	if err := store.CreateAgentToken(ctx, all, 2); err != nil {
		t.Fatal(err)
	}
	third := tok
	third.ID, third.TokenHash = uuid.New(), strings.Repeat("c", 64)
	if err := store.CreateAgentToken(ctx, third, 2); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("cap: %v", err)
	}
	bad := tok
	bad.ID, bad.TokenHash, bad.Scope = uuid.New(), strings.Repeat("d", 64), []string{"members"}
	if err := store.CreateAgentToken(ctx, bad, 99); err == nil {
		t.Fatal("scope outside the AI set accepted")
	}
	bad.Scope, bad.Books = []string{"read"}, nil
	if err := store.CreateAgentToken(ctx, bad, 99); err == nil {
		t.Fatal("a token without books and without all_books accepted")
	}
	got, err := store.AgentTokenByHash(ctx, tok.TokenHash)
	if err != nil || got.ID != tok.ID || len(got.Books) != 1 || got.Books[0] != v.ID || len(got.Scope) != 2 || got.Runtime != "mcp" {
		t.Fatalf("by hash: %+v %v", got, err)
	}
	if err := store.TouchAgentToken(ctx, tok.ID, now); err != nil {
		t.Fatal(err)
	}
	if err := store.RevokeAgentToken(ctx, u2.ID, tok.ID, now); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("revoke by another user: %v", err)
	}
	if err := store.RevokeAgentToken(ctx, u.ID, all.ID, now); err != nil {
		t.Fatal(err)
	}
	if l, _ := store.ListAgentTokens(ctx, u.ID); len(l) != 2 {
		t.Fatalf("list: %d", len(l))
	}
	// A revoked token frees a slot.
	if err := store.CreateAgentToken(ctx, third, 2); err != nil {
		t.Fatalf("slot after revoke: %v", err)
	}

	// ---- runs
	r, err := store.UpsertAgentRun(ctx, tok.ID, "run-1", now)
	if err != nil || r.TaintedAt != nil {
		t.Fatalf("run: %+v %v", r, err)
	}
	if err := store.TaintAgentRun(ctx, tok.ID, "run-1", "shared_read", now); err != nil {
		t.Fatal(err)
	}
	_ = store.TaintAgentRun(ctx, tok.ID, "run-1", "external", now)
	if r, _ := store.UpsertAgentRun(ctx, tok.ID, "run-1", now.Add(time.Minute)); r.TaintedAt == nil || r.TaintReason != "shared_read" {
		t.Fatalf("taint sticks with its first reason: %+v", r)
	}
	if r, _ := store.UpsertAgentRun(ctx, tok.ID, "run-1", now.Add(domain.AgentRunTTL+2*time.Minute)); r.TaintedAt != nil {
		t.Fatalf("an idle run starts over: %+v", r)
	}
	if _, err := store.UpsertAgentRun(ctx, tok.ID, "bad run", now); err == nil {
		t.Fatal("bad run id accepted")
	}

	// ---- policy and sharing
	if p, err := store.GetAIPolicy(ctx, v.ID); err != nil || p.Policy != "" || p.SetBy != nil {
		t.Fatalf("default policy: %+v %v", p, err)
	}
	if err := store.SetAIPolicy(ctx, v.ID, "read", u.ID, now); err != nil {
		t.Fatal(err)
	}
	if p, _ := store.GetAIPolicy(ctx, v.ID); p.Policy != "read" || p.SetByUsername != u.Username || p.SetAt == nil {
		t.Fatalf("policy: %+v", p)
	}
	if err := store.SetAIPolicy(ctx, v.ID, "bogus", u.ID, now); err == nil {
		t.Fatal("bogus policy accepted")
	}
	if err := store.SetAIPolicy(ctx, uuid.New(), "off", u.ID, now); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("unknown vault: %v", err)
	}
	if err := store.SetAIPolicy(ctx, v.ID, "", u.ID, now); err != nil {
		t.Fatal(err)
	}
	role, err := roles.Create(ctx, domain.Role{VaultID: v.ID, Name: "Ed-" + suffix, Capabilities: domain.CapabilitySet{domain.CapNoteRead}})
	if err != nil {
		t.Fatal(err)
	}
	if err := members.Add(ctx, domain.Member{VaultID: v.ID, UserID: u.ID, RoleID: role.ID, JoinedAt: now}); err != nil {
		t.Fatal(err)
	}
	if shared, err := store.IsSharedBook(ctx, v.ID); err != nil || shared {
		t.Fatalf("one member: shared=%v %v", shared, err)
	}
	if err := members.Add(ctx, domain.Member{VaultID: v.ID, UserID: u2.ID, RoleID: role.ID, JoinedAt: now}); err != nil {
		t.Fatal(err)
	}
	if shared, _ := store.IsSharedBook(ctx, v.ID); !shared {
		t.Fatal("two members must be shared")
	}

	// ---- consents
	c1, err := store.UpsertAIConsent(ctx, domain.AIConsent{ID: uuid.New(), UserID: u.ID, Provider: "anthropic", Scope: "always", CreatedAt: now, UpdatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	// Same (user, provider, NULL) → update, not a second row.
	c2, err := store.UpsertAIConsent(ctx, domain.AIConsent{ID: uuid.New(), UserID: u.ID, Provider: "anthropic", Scope: "never", CreatedAt: now, UpdatedAt: now})
	if err != nil || c2.ID != c1.ID || c2.Scope != "never" {
		t.Fatalf("all-books upsert: %+v %v", c2, err)
	}
	exp := now.Add(time.Hour)
	if _, err := store.UpsertAIConsent(ctx, domain.AIConsent{ID: uuid.New(), UserID: u.ID, Provider: "anthropic", VaultID: &v.ID, Scope: "once", CreatedAt: now, UpdatedAt: now, ExpiresAt: &exp}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpsertAIConsent(ctx, domain.AIConsent{ID: uuid.New(), UserID: u.ID, Provider: "openai", Scope: "always", CreatedAt: now, UpdatedAt: now}); err == nil {
		t.Fatal("unknown provider accepted")
	}
	if l, _ := store.ListAIConsents(ctx, u.ID); len(l) != 2 {
		t.Fatalf("consents: %d", len(l))
	}
	if err := store.DeleteAIConsent(ctx, u2.ID, c1.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("delete by another user: %v", err)
	}
	if n, err := store.EraseAIConsents(ctx, u.ID); err != nil || n != 2 {
		t.Fatalf("erase: %d %v", n, err)
	}

	// ---- confirmations
	sha := strings.Repeat("e", 64)
	conf := domain.AIConfirmation{ID: "lcf_01JF8Z5V9Q3W8T6Y2N4M7K1H0C", SecretHash: strings.Repeat("f", 64), TokenID: tok.ID, UserID: u.ID, VaultID: v.ID,
		RunID: "run-1", RequestSHA256: sha, Reasons: []string{"destructive"}, Summary: json.RawMessage(`{"ops":["card.delete"]}`),
		CreatedAt: now, ExpiresAt: now.Add(domain.AIConfirmationTTL)}
	if err := store.InsertAIConfirmation(ctx, conf); err != nil {
		t.Fatal(err)
	}
	if _, ok, _ := store.RedeemAIConfirmation(ctx, conf.SecretHash, tok.ID, sha, now); ok {
		t.Fatal("pending redeemed")
	}
	if l, _ := store.ListPendingAIConfirmations(ctx, u.ID, now); len(l) != 1 {
		t.Fatalf("pending: %d", len(l))
	}
	if _, err := store.DecideAIConfirmation(ctx, u2.ID, conf.ID, "approved", "web", now); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("another user decided: %v", err)
	}
	if _, err := store.DecideAIConfirmation(ctx, u.ID, conf.ID, "approved", "cli", now); err == nil {
		t.Fatal("a cli decision stored")
	}
	if c, err := store.DecideAIConfirmation(ctx, u.ID, conf.ID, "approved", "apple", now); err != nil || c.Status != "approved" || c.DecidedByClient != "apple" {
		t.Fatalf("decide: %+v %v", c, err)
	}
	if _, err := store.DecideAIConfirmation(ctx, u.ID, conf.ID, "denied", "web", now); err == nil {
		t.Fatal("decided twice")
	}
	if _, ok, _ := store.RedeemAIConfirmation(ctx, conf.SecretHash, third.ID, sha, now); ok {
		t.Fatal("another token redeemed")
	}
	if _, ok, _ := store.RedeemAIConfirmation(ctx, conf.SecretHash, tok.ID, strings.Repeat("0", 64), now); ok {
		t.Fatal("another request redeemed")
	}
	if _, ok, _ := store.RedeemAIConfirmation(ctx, conf.SecretHash, tok.ID, sha, now.Add(domain.AIConfirmationTTL)); ok {
		t.Fatal("redeemed after expiry")
	}
	if _, ok, err := store.RedeemAIConfirmation(ctx, conf.SecretHash, tok.ID, sha, now); !ok || err != nil {
		t.Fatalf("redeem: %v", err)
	}
	if c, ok, _ := store.RedeemAIConfirmation(ctx, conf.SecretHash, tok.ID, sha, now); ok || c.UsedAt == nil || c.StatusAt(now) != domain.ConfirmUsed {
		t.Fatalf("redeemed twice: %+v", c)
	}

	// ---- changeset agent columns
	csID := "cs_01JF8Z5V9Q3W8T6Y2N4M7K1H0Z"
	if err := ops.InsertChangeset(ctx, domain.Changeset{ID: csID, UserID: u.ID, VaultID: v.ID, Origin: "ai:mcp", Ops: json.RawMessage(`[]`),
		Inverse: json.RawMessage(`{"entries":[]}`), CreatedAt: now, ExpiresAt: now.Add(domain.ChangesetTTL), AgentTokenID: &tok.ID, RunID: "run-1"}); err != nil {
		t.Fatal(err)
	}
	if cs, err := ops.GetChangeset(ctx, csID); err != nil || cs.AgentTokenID == nil || *cs.AgentTokenID != tok.ID || cs.RunID != "run-1" {
		t.Fatalf("changeset agent fields: %+v %v", cs, err)
	}

	// ---- erasure with the user, then the purge
	if _, err := store.UpsertAIConsent(ctx, domain.AIConsent{ID: uuid.New(), UserID: u.ID, Provider: "apple", Scope: "always", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatal(err)
	}
	_ = store.InsertAIConfirmation(ctx, domain.AIConfirmation{ID: "lcf_01JF8Z5V9Q3W8T6Y2N4M7K1H0D", SecretHash: strings.Repeat("9", 64), TokenID: third.ID, UserID: u.ID, VaultID: v.ID,
		RunID: "r", RequestSHA256: sha, Reasons: []string{"tainted"}, Summary: json.RawMessage(`{}`), CreatedAt: now, ExpiresAt: now.Add(time.Minute)})
	_, _ = store.UpsertAgentRun(ctx, third.ID, "r", now)
	if err := users.Delete(ctx, u.ID, true); err != nil {
		t.Fatal(err)
	}
	var left int
	_ = pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM agent_tokens WHERE user_id = $1) + (SELECT count(*) FROM ai_consents WHERE user_id = $1)
	  + (SELECT count(*) FROM ai_confirmations WHERE user_id = $1) + (SELECT count(*) FROM agent_runs WHERE token_id = $2)`, u.ID, third.ID).Scan(&left)
	if left != 0 {
		t.Fatalf("%d AI rows survived the user", left)
	}
	if _, err := store.PurgeAgent(ctx, now.Add(400*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
}
