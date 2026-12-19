package federation

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Service-level fixtures of the attachment tests: a severed replica
// (sever_test.go's fixture with files wired) and a home with links whose
// file removals wait for acks.

type fileSeverFixture struct {
	sf   *severFixture
	side *fileSide
	fed  domain.Federation
	svc  *Service
}

func newFileSeverFixture(t *testing.T) *fileSeverFixture {
	t.Helper()
	sf := newSeverFixture(t)
	side := attachFiles(t, sf.side, sf.fx.vault.ID, testMax)
	side.store.register(sf.fedID, sf.fx.vault.ID, severHome)
	return &fileSeverFixture{sf: sf, side: side, fed: sf.fx.feds.rows[sf.fedID], svc: sf.fx.svc}
}

// receive puts a file as if it had landed from the link.
func (fx *fileSeverFixture) receive(path string, data []byte) {
	fx.side.put(path, data)
	_ = fx.side.store.UpsertFileLinks(context.Background(), []FileLink{{FederationID: fx.fed.ID, Direction: fileDirIn,
		Path: path, Hash: sha256.Sum256(data), Size: int64(len(data)), State: fileStatePresent, UpdatedAt: time.Now()}})
}

func (fx *fileSeverFixture) sever(how string) {
	t := fx.side.t
	ctx := context.Background()
	sf := fx.sf
	switch how {
	case "unlink":
		if err := fx.svc.RevokeFederation(ctx, sf.fx.vault.ID, sf.fedID, uuid.New(), "", ""); err != nil {
			t.Fatal(err)
		}
	case "home_revoke":
		at := time.Now().UTC().Format(time.RFC3339Nano)
		msg := RevokeNoticeMessage(sf.fx.vault.ID, severHome, "https://follower.example", at)
		if err := fx.svc.ApplyRevokeNotice(ctx, RevokeNotice{VaultID: sf.fx.vault.ID, HomeURL: severHome,
			FollowerURL: "https://follower.example", RevokedAt: at, Signature: hex.EncodeToString(ed25519.Sign(sf.homePriv, msg))}); err != nil {
			t.Fatal(err)
		}
	case "trust_revoke":
		tr := domain.TrustedServer{ID: uuid.New(), URL: severHome, PublicKey: sf.homePriv.Public().(ed25519.PublicKey),
			TrustLevel: domain.TrustLinkGroups, ApprovedAt: time.Now()}
		_ = sf.trusts.InsertTrusted(ctx, tr)
		if err := fx.svc.RevokeTrust(ctx, TrustActor{}, tr.ID); err != nil {
			t.Fatal(err)
		}
	case "promote_sweep":
		at := time.Now().UTC()
		row := sf.fx.feds.rows[sf.fedID]
		row.Status, row.RevokedAt, row.PromotedAt = "severed", &at, &at
		sf.fx.feds.rows[sf.fedID] = row
		fx.svc.SweepSevered(ctx)
	default:
		t.Fatalf("unknown sever %q", how)
	}
}

func (fx *fileSeverFixture) marked() bool {
	return fx.svc.swept.has(fx.sf.fedID) || fx.sf.fx.feds.rows[fx.sf.fedID].SeverHiddenAt != nil
}

type erasureFixture struct {
	fx    *fedFixture
	svc   *Service
	side  *fileSide
	fedID uuid.UUID
}

func newErasureFixture(t *testing.T) *erasureFixture {
	t.Helper()
	fx := newFedFixture(t, "https://home.example")
	row := domain.Federation{ID: uuid.New(), VaultID: fx.vault.ID, PeerURL: peerA, Role: "home", Status: "active",
		Mode: ModeReplica, CreatedAt: time.Now().Add(-48 * time.Hour)}
	fx.feds.rows[row.ID] = row
	side := newFileSide(t, fx.vault.ID, testMax)
	side.store.register(row.ID, fx.vault.ID, peerA)
	fx.svc.SetLinks(side.links)
	return &erasureFixture{fx: fx, svc: fx.svc, side: side, fedID: row.ID}
}

// removing adds n out rows waiting for the peer's removal ack since ago.
func (e *erasureFixture) removing(n int, ago time.Duration) {
	var rows []FileLink
	for i := 0; i < n; i++ {
		rows = append(rows, FileLink{FederationID: e.fedID, Direction: fileDirOut, Path: "x/" + string(rune('a'+i)) + ".png",
			Hash: sha256.Sum256([]byte{byte(i)}), Size: 10, State: fileStateRemoving, UpdatedAt: time.Now().Add(-ago)})
	}
	_ = e.side.store.UpsertFileLinks(context.Background(), rows)
}

func (e *erasureFixture) audits(action string) []map[string]any {
	e.fx.audit.mu.Lock()
	defer e.fx.audit.mu.Unlock()
	var out []map[string]any
	for _, en := range e.fx.audit.entries {
		if en.Action != action {
			continue
		}
		m := map[string]any{}
		d := json.NewDecoder(bytesReader(en.Payload))
		d.UseNumber()
		_ = d.Decode(&m)
		for k, v := range m {
			if n, ok := v.(json.Number); ok {
				if i, err := n.Int64(); err == nil {
					m[k] = i
				}
			}
		}
		out = append(out, m)
	}
	return out
}
