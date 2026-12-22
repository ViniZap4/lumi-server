package federation

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

type oneUser struct {
	u   domain.User
	err error
}

func (o oneUser) GetByID(context.Context, uuid.UUID) (domain.User, error) { return o.u, o.err }

type oneRole struct {
	caps []domain.Capability
	err  error
}

func (o oneRole) RoleForUser(context.Context, uuid.UUID, uuid.UUID) (domain.Role, error) {
	return domain.Role{Capabilities: domain.CapabilitySet(o.caps)}, o.err
}

// Who counts as an inviter: an active account with vault.federate, and
// vault.manage too for a publish mirror.
func TestInviters_MayFederate(t *testing.T) {
	now := time.Now()
	fed := []domain.Capability{domain.CapVaultFederate}
	for name, c := range map[string]struct {
		user    oneUser
		role    oneRole
		publish bool
		want    bool
	}{
		"holds it":                {role: oneRole{caps: fed}, want: true},
		"demoted":                 {role: oneRole{caps: []domain.Capability{domain.CapNoteRead}}},
		"no access":               {role: oneRole{err: domain.ErrNotFound}},
		"disabled":                {user: oneUser{u: domain.User{DisabledAt: &now}}, role: oneRole{caps: fed}},
		"erased":                  {user: oneUser{err: domain.ErrNotFound}, role: oneRole{caps: fed}},
		"publish without manage":  {role: oneRole{caps: fed}, publish: true},
		"publish holding manage ": {role: oneRole{caps: append(fed, domain.CapVaultManage)}, publish: true, want: true},
	} {
		got, err := NewInviters(c.role, c.user).MayFederate(context.Background(), uuid.New(), uuid.New(), c.publish)
		if err != nil || got != c.want {
			t.Errorf("%s: %v %v, want %v", name, got, err, c.want)
		}
	}
	boom := errors.New("db down")
	if ok, err := NewInviters(oneRole{err: boom}, oneUser{}).MayFederate(context.Background(), uuid.New(), uuid.New(), false); ok || !errors.Is(err, boom) {
		t.Errorf("a failed lookup answered %v %v", ok, err)
	}
}

// H1: an invite is refused while its author may not federate the book,
// like an unknown token, and the refusal does not burn it.
func TestAccept_RechecksTheInviter(t *testing.T) {
	fx := newFedFixture(t, "https://home.example.com")
	inv := fx.mintInvite(t, "")
	req, _ := signedAccept(t, inv.Token, "https://follower.example.com")
	fx.lost = map[uuid.UUID]bool{inv.InviterUserID: true}
	_, err := fx.svc.Accept(context.Background(), req)
	if !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("accept with the author's access gone: %v", err)
	}
	unknown, _ := signedAccept(t, "nope", "https://follower.example.com")
	if _, e2 := fx.svc.Accept(context.Background(), unknown); e2 == nil || e2.Error() != err.Error() {
		t.Fatalf("the refusal differs from an unknown token: %v / %v", err, e2)
	}
	if fx.invites.rows[inv.Token].UsedAt != nil || len(fx.feds.rows) != 0 {
		t.Fatal("a refused accept left a mark")
	}
	fx.lost = nil
	if _, err := fx.svc.Accept(context.Background(), req); err != nil {
		t.Fatalf("accept with the access back: %v", err)
	}

	// Not wired: nobody.
	inv = fx.mintInvite(t, "")
	fx.svc.inviters = nil
	req, _ = signedAccept(t, inv.Token, "https://other.example.com")
	if _, err := fx.svc.Accept(context.Background(), req); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("accept without a checker: %v", err)
	}
}

func TestCreateInvite_ExpiryIsCapped(t *testing.T) {
	fx := newFedFixture(t, "https://home.example.com")
	mint := func(at time.Time) time.Time {
		inv, err := fx.svc.CreateInvite(context.Background(), CreateInviteInput{VaultID: fx.vault.ID, Actor: fx.vault.OwnerUserID, ExpiresAt: at})
		if err != nil {
			t.Fatal(err)
		}
		return inv.ExpiresAt
	}
	if got := mint(time.Now().AddDate(10, 0, 0)); got.After(time.Now().Add(InviteTTLMax)) {
		t.Fatalf("expiry %s is past the cap", got)
	}
	soon := time.Now().Add(20 * 24 * time.Hour).UTC()
	if got := mint(soon); !got.Equal(soon) {
		t.Fatalf("a shorter expiry changed: %s, want %s", got, soon)
	}
}

// A1: the author is asked about again inside the write, so losing the book
// after the first check refuses too, and nothing is stored.
func TestAccept_AuthorLosesTheBookMeanwhile(t *testing.T) {
	fx := newFedFixture(t, "https://home.example.com")
	inv := fx.mintInvite(t, "")
	req, _ := signedAccept(t, inv.Token, "https://follower.example.com")
	fx.losing = map[uuid.UUID]bool{inv.InviterUserID: true}
	if _, err := fx.svc.Accept(context.Background(), req); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("accept: %v", err)
	}
	if fx.invites.rows[inv.Token].UsedAt != nil || len(fx.feds.rows) != 0 {
		t.Fatal("a refused accept left a used invite or a link")
	}
	fx.losing = nil
	if _, err := fx.svc.Accept(context.Background(), req); err != nil {
		t.Fatalf("the control: %v", err)
	}
}

type countingRoles struct {
	oneRole
	forgot int
}

func (c *countingRoles) Forget(uuid.UUID) { c.forgot++ }

func TestInviters_StillMayFederateSkipsTheCache(t *testing.T) {
	r := &countingRoles{oneRole: oneRole{caps: []domain.Capability{domain.CapVaultFederate}}}
	in := NewInviters(r, oneUser{})
	if ok, err := in.MayFederate(context.Background(), uuid.New(), uuid.New(), false); !ok || err != nil || r.forgot != 0 {
		t.Fatalf("%v %v, forgot %d", ok, err, r.forgot)
	}
	if ok, err := in.StillMayFederate(context.Background(), uuid.New(), uuid.New(), false); !ok || err != nil || r.forgot != 1 {
		t.Fatalf("%v %v, forgot %d", ok, err, r.forgot)
	}
}
