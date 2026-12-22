package pg

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// A book has one link row per peer, whatever its state (UNIQUE vault_id,
// peer_url): a peer that was revoked cannot join the same book again, and its
// invite stays unused.
func TestFederation_RevokedPeerCannotJoinAgain(t *testing.T) {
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
	suffix, now := uuid.NewString()[:8], time.Now().UTC().Truncate(time.Microsecond)
	u, err := NewUserStore(pool).CreateUser(ctx, CreateUserInput{Username: "rj-" + suffix, PasswordHash: "x"})
	if err != nil {
		t.Fatal(err)
	}
	v, err := NewVaultStore(pool).Create(ctx, domain.Vault{ID: uuid.New(), Slug: "rj-" + suffix, Name: "Rj", CreatedBy: u.ID, OwnerUserID: u.ID, CreatedAt: now})
	if err != nil {
		t.Fatal(err)
	}
	feds, invites := NewFederationStore(pool), NewFederationInviteStore(pool)
	join := func(token string) (domain.Federation, error) {
		if err := invites.Create(ctx, domain.FederationInvite{Token: token, VaultID: v.ID, InviterUserID: u.ID, ExpiresAt: now.Add(time.Hour), CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
		f := domain.Federation{ID: uuid.New(), VaultID: v.ID, PeerURL: "https://peer-" + suffix + ".example", PeerPubKey: make([]byte, 32), Role: "home", Status: "active", CreatedAt: now}
		return f, invites.Accept(ctx, token, f, func(context.Context) (bool, error) { return true, nil })
	}
	first, err := join("one-" + suffix)
	if err != nil {
		t.Fatal(err)
	}
	if err := feds.UpdateStatus(ctx, first.ID, "revoked", now); err != nil {
		t.Fatal(err)
	}
	if _, err := join("two-" + suffix); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("joined again: %v", err)
	}
	if inv, err := invites.Get(ctx, "two-"+suffix); err != nil || inv.UsedAt != nil {
		t.Fatalf("the invite: %+v, %v", inv, err)
	}
	if rows, err := feds.ListForVault(ctx, v.ID); err != nil || len(rows) != 1 || rows[0].ID != first.ID {
		t.Fatalf("rows: %+v, %v", rows, err)
	}
}
