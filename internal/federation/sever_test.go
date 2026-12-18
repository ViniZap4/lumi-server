package federation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// §14.5: a follower whose link ends keeps its replica (sever policy
// keep) but never the restricted notes home granted to named subjects
// through that link, and it keeps enforcing home's last signed folders
// with no owner bypass. Three ways a link ends: unlink, home's revoke
// notice, and revoking the org trust in home.

const severHome = "https://home.example"

type severFixture struct {
	fx       *fedFixture
	side     *relaySide
	fedID    uuid.UUID
	homePriv ed25519.PrivateKey
	trusts   *fakeTrustStore
	hidden   sync.Map
}

func newSeverFixture(t *testing.T) *severFixture {
	t.Helper()
	fx := newFedFixture(t, "https://follower.example")
	homePub, homePriv, _ := ed25519.GenerateKey(rand.Reader)
	sf := &severFixture{fx: fx, homePriv: homePriv, trusts: newFakeTrustStore()}
	vaultID := fx.vault.ID
	row := domain.Federation{ID: uuid.New(), VaultID: vaultID, PeerURL: severHome, PeerPubKey: homePub,
		Role: "follower", Status: "active", Mode: ModeReplica, CreatedAt: time.Now().Add(-time.Hour)}
	fx.feds.rows[row.ID] = row
	sf.fedID = row.ID
	links := listingFedRepo{fx.feds}
	fx.svc.federations = links

	repl := newMemReplicated()
	doc := ControlState{Seq: 1, Folders: []ControlFolder{{Prefix: "RH/", ACL: []ControlACL{
		{Kind: "group", Ref: "eng@https://follower.example", Level: "read"},
	}}}}
	b, _ := json.Marshal(doc)
	_ = repl.Upsert(context.Background(), vaultID, 1, b)
	fx.svc.SetControlPlane(ControlPlaneDeps{States: newMemControlStates(), Replicated: repl,
		FedMembers: newMemFedMembers(), Members: &fakeMemberLister{}, Roles: &fakeRoleLister{}, Acks: &fakeAcks{}})
	NewControlResolver(staticResolver{}, nil).Bind(fx.svc)

	sf.side = newRelaySide(t)
	sf.side.links.deps.Hide = func(ctx context.Context, v uuid.UUID, id string) error {
		sf.hidden.Store(id, true)
		return sf.side.links.deps.Delete(ctx, v, id)
	}
	fx.svc.SetLinks(sf.side.links)
	sf.side.seedNote(t, vaultID, "pub", "pub.md", "Pub", "PUBLIC")
	sf.side.seedNote(t, vaultID, "nsec", "RH/Sec.md", "Sec", "SECRET")
	fx.svc.SetTrust(sf.trusts, links)
	return sf
}

func (sf *severFixture) check(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	if _, ok := sf.hidden.Load("nsec"); !ok || hasNote(sf.side, sf.fx.vault.ID, "nsec") {
		t.Fatal("restricted note kept on the severed replica")
	}
	if _, ok := sf.hidden.Load("pub"); ok || !hasNote(sf.side, sf.fx.vault.ID, "pub") {
		t.Fatal("a public note was hidden")
	}
	rules, followed, err := sf.fx.svc.FollowedRules(ctx, sf.fx.vault.ID)
	if err != nil || !followed || len(rules) != 1 || rules[0].Prefix != "RH/" {
		t.Fatalf("kept replica must keep home's folders with no owner bypass: rules %v followed %v err %v", rules, followed, err)
	}
}

func TestFed_SeveredReplicaKeepsHomeFolders_Unlink(t *testing.T) {
	sf := newSeverFixture(t)
	if err := sf.fx.svc.RevokeFederation(context.Background(), sf.fx.vault.ID, sf.fedID, uuid.New(), "", ""); err != nil {
		t.Fatal(err)
	}
	sf.check(t)
}

func TestFed_SeveredReplicaKeepsHomeFolders_HomeRevoke(t *testing.T) {
	sf := newSeverFixture(t)
	at := time.Now().UTC().Format(time.RFC3339Nano)
	msg := RevokeNoticeMessage(sf.fx.vault.ID, severHome, "https://follower.example", at)
	if err := sf.fx.svc.ApplyRevokeNotice(context.Background(), RevokeNotice{VaultID: sf.fx.vault.ID, HomeURL: severHome,
		FollowerURL: "https://follower.example", RevokedAt: at, Signature: hex.EncodeToString(ed25519.Sign(sf.homePriv, msg))}); err != nil {
		t.Fatal(err)
	}
	sf.check(t)
}

func TestFed_SeveredReplicaKeepsHomeFolders_TrustRevoke(t *testing.T) {
	sf := newSeverFixture(t)
	tr := domain.TrustedServer{ID: uuid.New(), URL: severHome, PublicKey: sf.homePriv.Public().(ed25519.PublicKey),
		TrustLevel: domain.TrustLinkGroups, ApprovedAt: time.Now()}
	_ = sf.trusts.InsertTrusted(context.Background(), tr)
	if err := sf.fx.svc.RevokeTrust(context.Background(), TrustActor{}, tr.ID); err != nil {
		t.Fatal(err)
	}
	sf.check(t)
}

// N3: a sever that did not hide (crash between the status change and the
// hide, a failed hide, a mirror promoted from the CLI) is caught by the
// sweep that runs at boot and on each monitor tick. The row is then
// marked: notes written on the kept replica afterwards are its own and
// no later sweep (in this process or the next) touches them.
func TestFed_SweepHidesOnSeveredReplicas(t *testing.T) {
	ctx := context.Background()
	sf := newSeverFixture(t)
	at := time.Now().UTC()
	row := sf.fx.feds.rows[sf.fedID]
	row.Status, row.RevokedAt, row.PromotedAt = "severed", &at, &at
	sf.fx.feds.rows[sf.fedID] = row

	var fail atomic.Bool
	fail.Store(true)
	hide := sf.side.links.deps.Hide
	sf.side.links.deps.Hide = func(ctx context.Context, v uuid.UUID, id string) error {
		if fail.Load() {
			return errors.New("disk full")
		}
		return hide(ctx, v, id)
	}
	sf.fx.svc.SweepSevered(ctx)
	if !hasNote(sf.side, sf.fx.vault.ID, "nsec") || sf.fx.feds.rows[sf.fedID].SeverHiddenAt != nil {
		t.Fatal("a failed hide was marked done")
	}
	fail.Store(false)
	sf.fx.svc.SweepSevered(ctx)
	sf.check(t)
	if sf.fx.feds.rows[sf.fedID].SeverHiddenAt == nil {
		t.Fatal("swept row not marked")
	}
	// Written on the kept replica afterwards; a new process sweeps again.
	sf.side.seedNote(t, sf.fx.vault.ID, "mine", "RH/Written-after.md", "Mine", "LOCAL")
	sf.fx.svc.swept = sweptVaults{}
	sf.fx.svc.SweepSevered(ctx)
	if !hasNote(sf.side, sf.fx.vault.ID, "mine") {
		t.Fatal("a note written on the kept replica after the sever was swept")
	}
}

// A created_at in home's frontmatter (here 2099) does not keep a
// restricted note from being hidden when the link ends.
func TestFed_SeverHidesWhateverCreatedAt(t *testing.T) {
	sf := newSeverFixture(t)
	n, _ := sf.side.notes.Get(context.Background(), sf.fx.vault.ID, "nsec")
	n.CreatedAt = time.Date(2099, 1, 1, 0, 0, 0, 0, time.UTC)
	_ = sf.side.notes.Upsert(context.Background(), n)
	if err := sf.fx.svc.RevokeFederation(context.Background(), sf.fx.vault.ID, sf.fedID, uuid.New(), "", ""); err != nil {
		t.Fatal(err)
	}
	sf.check(t)
}

type flakyReplicated struct {
	ReplicatedControlRepo
	fail atomic.Bool
}

func (f *flakyReplicated) Get(ctx context.Context, v uuid.UUID) (int64, []byte, error) {
	if f.fail.Load() {
		return 0, nil, errors.New("db down")
	}
	return f.ReplicatedControlRepo.Get(ctx, v)
}

// An unreadable replicated document is a failure: the sweep retries
// instead of marking the book done.
func TestFed_SweepRetriesUnreadableDocument(t *testing.T) {
	ctx := context.Background()
	sf := newSeverFixture(t)
	fr := &flakyReplicated{ReplicatedControlRepo: sf.fx.svc.control.Replicated}
	fr.fail.Store(true)
	sf.fx.svc.control.Replicated = fr
	at := time.Now().UTC()
	row := sf.fx.feds.rows[sf.fedID]
	row.Status, row.RevokedAt = "revoked", &at
	sf.fx.feds.rows[sf.fedID] = row
	sf.fx.svc.SweepSevered(ctx)
	if sf.fx.feds.rows[sf.fedID].SeverHiddenAt != nil || !hasNote(sf.side, sf.fx.vault.ID, "nsec") {
		t.Fatal("unreadable document treated as done")
	}
	fr.fail.Store(false)
	sf.fx.svc.SweepSevered(ctx)
	sf.check(t)
}
