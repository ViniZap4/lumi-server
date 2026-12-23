package federation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/crdt"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/wsync"
)

// Findings of the fifth E6 review, pinned.

// severed runs one way a follower link ends.
var severPaths = map[string]func(t *testing.T, sf *severFixture){
	"unlink": func(t *testing.T, sf *severFixture) {
		if err := sf.fx.svc.RevokeFederation(context.Background(), sf.fx.vault.ID, sf.fedID, uuid.New(), "", ""); err != nil {
			t.Fatal(err)
		}
	},
	"home_revoke": func(t *testing.T, sf *severFixture) {
		at := time.Now().UTC().Format(time.RFC3339Nano)
		msg := RevokeNoticeMessage(sf.fx.vault.ID, severHome, "https://follower.example", at)
		if err := sf.fx.svc.ApplyRevokeNotice(context.Background(), RevokeNotice{VaultID: sf.fx.vault.ID, HomeURL: severHome,
			FollowerURL: "https://follower.example", RevokedAt: at, Signature: hex.EncodeToString(ed25519.Sign(sf.homePriv, msg))}); err != nil {
			t.Fatal(err)
		}
	},
	"trust_revoke": func(t *testing.T, sf *severFixture) {
		tr := domain.TrustedServer{ID: uuid.New(), URL: severHome, PublicKey: sf.homePriv.Public().(ed25519.PublicKey),
			TrustLevel: domain.TrustLinkGroups, ApprovedAt: time.Now()}
		_ = sf.trusts.InsertTrusted(context.Background(), tr)
		if err := sf.fx.svc.RevokeTrust(context.Background(), TrustActor{}, tr.ID); err != nil {
			t.Fatal(err)
		}
	},
	"promote_sweep": func(t *testing.T, sf *severFixture) {
		at := time.Now().UTC()
		row := sf.fx.feds.rows[sf.fedID]
		row.Status, row.RevokedAt, row.PromotedAt = "severed", &at, &at
		sf.fx.feds.rows[sf.fedID] = row
		sf.fx.svc.SweepSevered(context.Background())
	},
}

// F1: a sever parks nothing. No link will restore what it hides, so no
// byte of home's restricted body may stay on the follower, and deltas
// parked by earlier live hides go too.
func TestFed_SeverParksNothing(t *testing.T) {
	for name, sever := range severPaths {
		t.Run(name, func(t *testing.T) {
			sf := newSeverFixture(t)
			park := &memPark{}
			park.install(sf.side)
			sf.fx.svc.SetParkStore(park)
			vaultID := sf.fx.vault.ID
			sf.side.localEdit(t, vaultID, "nsec", "SECRET LOCAL")
			_ = park.Park(context.Background(), vaultID, "older", "e", []byte("LOCAL-ONLY"))
			park.parks = 0
			sever(t, sf)
			sf.check(t)
			if park.parks != 0 {
				t.Fatalf("a sever parked %d notes", park.parks)
			}
			if n := park.size(); n != 0 {
				t.Fatalf("%d parked entries after a sever", n)
			}
			sf.side.repo.mu.Lock()
			defer sf.side.repo.mu.Unlock()
			for k, snap := range sf.side.repo.snaps {
				if bytes.Contains(snap, []byte("SECRET")) {
					t.Fatalf("restricted body left in snapshot %s", k)
				}
			}
			for k, rows := range sf.side.repo.updates {
				for _, r := range rows {
					if bytes.Contains(r.Update, []byte("SECRET")) {
						t.Fatalf("restricted body left in update log %s", k)
					}
				}
			}
		})
	}
}

// F3: the rotate endpoint is no oracle of which peers this server knows:
// malformed, unsigned and rate-limited notices answer the same for a
// known and an unknown URL.
func TestFed_RotateNoKnownPeerOracle(t *testing.T) {
	tf := newTrustFixture(t)
	tf.approve(t, nil)
	tf.svc.markPeersDirty()
	unknown := "https://unknown-peer.example"
	cases := map[string]struct {
		n     func(url string) RotationNotice
		allow bool
	}{
		"bad_key": {func(u string) RotationNotice {
			return RotationNotice{URL: u, NewKey: "zz", Sig: strings.Repeat("ab", 64)}
		}, true},
		"bad_sig": {func(u string) RotationNotice {
			return RotationNotice{URL: u, NewKey: strings.Repeat("ab", 32), Sig: "00"}
		}, true},
		"unsigned": {func(u string) RotationNotice {
			return RotationNotice{URL: u, NewKey: strings.Repeat("ab", 32), Sig: strings.Repeat("ab", 64)}
		}, true},
		// The pinned key itself, unsigned: no idempotent 204 for it.
		"pinned_key": {func(u string) RotationNotice {
			return RotationNotice{URL: u, NewKey: hex.EncodeToString(tf.pub), Sig: strings.Repeat("ab", 64)}
		}, true},
		"limited": {func(u string) RotationNotice {
			return RotationNotice{URL: u, NewKey: strings.Repeat("ab", 32), Sig: strings.Repeat("ab", 64)}
		}, false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			answer := func(url string) (int, string) {
				n := c.n(url)
				if !c.allow {
					// The budget is spent: the service's answer, as served.
					err := tf.svc.ApplyRotationLimited(context.Background(), n, func(string) bool { return false })
					return mapped(err)
				}
				app := fiber.New(fiber.Config{Immutable: true})
				NewHandlers(tf.svc, nil).RegisterPublic(app)
				body := `{"url":"` + n.URL + `","new_key":"` + n.NewKey + `","sig":"` + n.Sig + `"}`
				req := httptest.NewRequest("POST", "/api/federation/rotate", strings.NewReader(body))
				req.Header.Set("Content-Type", "application/json")
				res, err := app.Test(req, -1)
				if err != nil {
					t.Fatal(err)
				}
				var b bytes.Buffer
				_, _ = b.ReadFrom(res.Body)
				return res.StatusCode, b.String()
			}
			ks, kb := answer(trustPeer)
			us, ub := answer(unknown)
			if ks != us || kb != ub {
				t.Fatalf("known %d %s, unknown %d %s", ks, kb, us, ub)
			}
		})
	}
}

// mapped is how the rotate handler serves a service error.
func mapped(err error) (int, string) {
	app := fiber.New(fiber.Config{Immutable: true})
	app.Get("/", func(c *fiber.Ctx) error { return mapErr(c, err) })
	res, _ := app.Test(httptest.NewRequest("GET", "/", nil), -1)
	var b bytes.Buffer
	_, _ = b.ReadFrom(res.Body)
	return res.StatusCode, b.String()
}

// The applied rotation, replayed as sent (signed by the key rotated away
// from), stays idempotent.
func TestFed_RotationReplayStillIdempotent(t *testing.T) {
	ctx := context.Background()
	tf := newTrustFixture(t)
	tf.approve(t, nil)
	np, npp, _ := ed25519.GenerateKey(rand.Reader)
	n := rotationNotice(np, npp, tf.priv, tf.clock.Unix())
	if err := tf.svc.ApplyRotation(ctx, n); err != nil {
		t.Fatal(err)
	}
	if err := tf.svc.ApplyRotation(ctx, n); err != nil {
		t.Fatalf("replay of the applied rotation: %v", err)
	}
}

// §8.6/§8.7 (pre-existing): a restricted note's delete reaches only the
// links that carried it; a peer that never held it never learns its id.
func TestFed_RestrictedDeleteOnlyToCarryingLinks(t *testing.T) {
	ctx := context.Background()
	vaultID := uuid.New()
	home, a, b := newRelaySide(t), newRelaySide(t), newRelaySide(t)
	e6 := &e6Home{}
	e6.set(folders.ACL{SubjectKind: folders.SubjectRemoteGroup, SubjectRef: "eng@" + peerA, Level: folders.Read})
	e6.install(home, "RH/")
	home.seedNote(t, vaultID, "pub", "pub.md", "Pub", "PUBLIC")
	home.seedNote(t, vaultID, "nsec", "RH/Sec.md", "Sec", "SECRET")
	_, stopA := liveLinkTo(t, home, a, vaultID, peerA)
	defer stopA()
	spyB, stopB := liveLinkTo(t, home, b, vaultID, peerB)
	defer stopB()
	waitFor(t, "restricted note on A", func() bool { return hasNote(a, vaultID, "nsec") })
	waitFor(t, "public note on B", func() bool { return hasNote(b, vaultID, "pub") })
	if err := home.links.deps.Delete(ctx, vaultID, "nsec"); err != nil {
		t.Fatal(err)
	}
	home.links.NoteDeleted(vaultID, "nsec")
	if err := home.links.deps.Delete(ctx, vaultID, "pub"); err != nil {
		t.Fatal(err)
	}
	home.links.NoteDeleted(vaultID, "pub")
	waitFor(t, "delete reaches A", func() bool { return !hasNote(a, vaultID, "nsec") })
	waitFor(t, "public delete reaches B", func() bool { return !hasNote(b, vaultID, "pub") })
	if spyB.contains("nsec") {
		t.Fatal("the restricted note's id reached a peer that never held it")
	}
}

// F2 (round 6): after a restart the first frame home sends for a note can
// be a live update (home relays before its opening's Step1s). Until
// home's Step1 for the note arrives in this session its vector is not
// known, and a hide parks nothing rather than home's earlier content.
func TestFed_PartialHomeVectorParksNothing(t *testing.T) {
	ctx := context.Background()
	vaultID := uuid.New()
	f := newRelaySide(t)
	park := &memPark{}
	park.install(f)
	if err := f.notes.Upsert(ctx, domain.Note{ID: "sec", VaultID: vaultID, Path: "RH/Sec.md", Title: "Sec",
		CreatedAt: time.Now(), UpdatedAt: time.Now(), CRDTEpoch: "e1"}); err != nil {
		t.Fatal(err)
	}
	if err := f.registry.InitFromText(ctx, vaultID, "sec", "HOME-SECRET-BASE", uuid.Nil, "seed"); err != nil {
		t.Fatal(err)
	}
	doc, _ := f.registry.LoadDoc(ctx, vaultID, "sec")
	base, _ := doc.EncodeStateAsUpdate()
	doc.Close()
	homeDoc, _ := crdt.LoadDoc(base)
	later, _ := homeDoc.ApplyTextDiff("HOME-SECRET-BASE HOME-LATER", "home")
	homeDoc.Close()
	_, conn := newPipePair()
	s := f.links.NewSessionWith(ctx, conn, vaultID, "https://home.example", "follower", SessionOptions{PeerProto: RelayProtoVersion})
	if err := s.handleFrame(Frame{Type: frameNoteSync, NoteID: "sec", Payload: wsync.EncodeSyncUpdate(later)}); err != nil {
		t.Fatal(err)
	}
	f.localEdit(t, vaultID, "sec", "HOME-SECRET-BASE HOME-LATER LOCAL-EDIT")
	if err := s.handleFrame(Frame{Type: frameNoteHide, NoteID: "sec"}); err != nil {
		t.Fatal(err)
	}
	if hasNote(f, vaultID, "sec") {
		t.Fatal("not hidden")
	}
	if p := park.state(vaultID, "sec"); p != nil {
		t.Fatalf("parked %d bytes with home's vector only partly known (home content: %v)",
			len(p), bytes.Contains(p, []byte("HOME-SECRET-BASE")))
	}
	// A new session starts unknown again, whatever the last one learned.
	s2 := f.links.NewSessionWith(ctx, conn, vaultID, "https://home.example", "follower", SessionOptions{PeerProto: RelayProtoVersion})
	s.noteHomeSV("sec", []byte{0})
	if s2.knownHomeSV("sec") != nil {
		t.Fatal("a session inherited another session's known vector")
	}
}
