package federation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gofiber/fiber/v2"
	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// Findings of the E6 review, pinned.

// §14.5: a pre-E6 (relay proto < 3) follower can neither read nor
// enforce home's folders, so a restricted note never crosses to it,
// whatever its ACL rows say, and its writes there are dropped.
func TestFed_PreE6PeerNeverGetsRestricted(t *testing.T) {
	vaultID := uuid.New()
	home, a := newRelaySide(t), newRelaySide(t)
	e6 := &e6Home{}
	e6.set(folders.ACL{SubjectKind: folders.SubjectRemoteGroup, SubjectRef: "eng@" + peerA, Level: folders.Write})
	e6.install(home, "RH/")
	// Even if a document with folders reached it (ControlLink unset:
	// every link gets the full document), the relay holds the line.
	home.links.deps.ControlLink = nil
	home.seedNote(t, vaultID, "pub", "pub.md", "Pub", "PUBLIC-BODY")
	home.seedNote(t, vaultID, "nsec", "RH/Sec.md", "Sec", "SECRET-BODY")
	a.seedNote(t, vaultID, "evil", "RH/evil.md", "Evil", "EVIL-BODY")
	homeConn, followerConn := newPipePair()
	spy := &spyConn{pipeConn: homeConn}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hs := home.links.NewSessionWith(ctx, spy, vaultID, peerA, "home", SessionOptions{PeerProto: 2})
	fs := a.links.NewSessionWith(ctx, followerConn, vaultID, "https://home.example", "follower", SessionOptions{PeerProto: 2})
	go func() { _ = hs.Run() }()
	go func() { _ = fs.Run() }()
	waitFor(t, "public note on the v2 peer", func() bool { return hasNote(a, vaultID, "pub") })
	home.localEdit(t, vaultID, "nsec", "SECRET-BODY edited")
	home.links.NoteMetaChanged(vaultID, "nsec")
	time.Sleep(300 * time.Millisecond)
	for _, needle := range []string{"SECRET", "nsec", "Sec.md"} {
		if spy.contains(needle) {
			t.Fatalf("%q crossed to a peer that cannot enforce folders", needle)
		}
	}
	if hasNote(home, vaultID, "evil") {
		t.Fatal("a v2 peer created a note under a restricted folder")
	}
}

// §14.5: the document a pre-E6 peer gets names no folder and no group
// (it cannot apply them; folder names are metadata); a v3 peer gets its
// own rows.
func TestFed_PreE6PeerGetsNoFolderNames(t *testing.T) {
	ctx := context.Background()
	cf := newControlFixture(t)
	cf.federate(t)
	const follower = "https://follower.example"
	trusts := newFakeTrustStore()
	_ = trusts.InsertTrusted(ctx, domain.TrustedServer{ID: uuid.New(), URL: follower, PublicKey: make([]byte, 32),
		TrustLevel: domain.TrustLinkGroups, ApprovedAt: time.Now()})
	cf.home.svc.SetTrust(trusts, nil)
	cf.home.svc.control.Folders = func(context.Context, uuid.UUID) ([]*folders.Rule, error) {
		return []*folders.Rule{{Prefix: "RH/", PrefixFold: "rh/", ACL: []folders.ACL{
			{SubjectKind: folders.SubjectRemoteGroup, SubjectRef: "eng@" + follower, Level: folders.Read}}}}, nil
	}
	cf.home.svc.control.RemoteGrants = func(context.Context, uuid.UUID) ([]RemoteGrant, error) {
		return []RemoteGrant{{Ref: "eng@" + follower, RoleName: "Editor"}}, nil
	}
	if _, _, _, err := cf.home.svc.RebuildControlState(ctx, cf.home.vault.ID); err != nil {
		t.Fatal(err)
	}
	v3, _, ok := cf.home.svc.ControlStateForPeer(ctx, cf.home.vault.ID, follower, false, 3)
	if !ok || !strings.Contains(string(v3), "RH/") || !strings.Contains(string(v3), "eng@") {
		t.Fatalf("v3 document lacks its folders/groups: %s", v3)
	}
	v2, sig, ok := cf.home.svc.ControlStateForPeer(ctx, cf.home.vault.ID, follower, false, 2)
	if !ok || strings.Contains(string(v2), "RH/") || strings.Contains(string(v2), "eng@") {
		t.Fatalf("v2 document names folders or groups: %s", v2)
	}
	if !ed25519.Verify(cf.home.svc.pub, controlSigMessage(cf.home.vault.ID, v2), sig) {
		t.Fatal("v2 document not re-signed")
	}
}

// §14.5: a row removed from a folder ACL takes effect at once on the
// link, before (or without) the re-signed document reaching it.
func TestFed_ACLRemovalEnforcedBeforeRebuild(t *testing.T) {
	vaultID := uuid.New()
	home, a := newRelaySide(t), newRelaySide(t)
	e6 := &e6Home{}
	e6.set(folders.ACL{SubjectKind: folders.SubjectRemoteGroup, SubjectRef: "eng@" + peerA, Level: folders.Write})
	e6.install(home, "RH/")
	home.seedNote(t, vaultID, "nsec", "RH/Sec.md", "Sec", "SECRET-BODY")
	spy, stop := liveLinkTo(t, home, a, vaultID, peerA)
	defer stop()
	waitFor(t, "on A", func() bool { _, ok := a.mirror.get(vaultID, "nsec"); return ok })
	e6.set() // removed at home; no document pushed
	home.localEdit(t, vaultID, "nsec", "AFTER-REMOVAL")
	a.localEdit(t, vaultID, "nsec", "A-AFTER-REMOVAL")
	time.Sleep(300 * time.Millisecond)
	if spy.contains("AFTER-REMOVAL") {
		t.Fatal("an edit crossed after the ACL row was removed")
	}
	if got := home.text(t, vaultID, "nsec"); strings.Contains(got, "A-AFTER") {
		t.Fatalf("removed peer still wrote: %q", got)
	}
}

type countingPusher struct{ n atomic.Int32 }

func (p *countingPusher) PushControl(uuid.UUID, []byte, []byte) { p.n.Add(1) }

// A failed control rebuild is retried until it lands.
func TestFed_ControlRebuildRetried(t *testing.T) {
	cf := newControlFixture(t)
	cf.federate(t)
	defer func(r int, b time.Duration) { controlRetries, controlRetryBase = r, b }(controlRetries, controlRetryBase)
	controlRetries, controlRetryBase = 6, time.Millisecond
	var calls atomic.Int32
	cf.home.svc.control.Folders = func(context.Context, uuid.UUID) ([]*folders.Rule, error) {
		if calls.Add(1) <= 2 {
			return nil, errors.New("db down")
		}
		return nil, nil
	}
	p := &countingPusher{}
	cf.home.svc.control.Pusher = p
	cf.home.svc.ControlChanged(cf.home.vault.ID)
	waitFor(t, "pushed after retries", func() bool { return p.n.Load() == 1 })
	if calls.Load() != 3 {
		t.Fatalf("rebuild attempts %d, want 3", calls.Load())
	}
}

func rotationNotice(newPub ed25519.PublicKey, newPriv, signer ed25519.PrivateKey, nb int64) RotationNotice {
	m := RotateMessage(trustPeer, hex.EncodeToString(newPub), nb)
	return RotationNotice{URL: trustPeer, NewKey: hex.EncodeToString(newPub), NotBefore: nb,
		Sig: hex.EncodeToString(ed25519.Sign(signer, m)), Proof: hex.EncodeToString(ed25519.Sign(newPriv, m))}
}

// §14.4: the anonymous rotate endpoint parks at most one unverified key,
// never replaced by a later notice and never pinned by default.
func TestFed_PendingKeyNeverOverwrittenOrPinnedByDefault(t *testing.T) {
	ctx := context.Background()
	tf := newTrustFixture(t)
	tr := tf.approve(t, nil)
	first, firstPriv, _ := ed25519.GenerateKey(rand.Reader)
	evil, evilPriv, _ := ed25519.GenerateKey(rand.Reader)
	nb := tf.clock.Unix()
	_ = tf.svc.ApplyRotation(ctx, rotationNotice(first, firstPriv, firstPriv, nb))
	for i := 0; i < 3; i++ {
		if err := tf.svc.ApplyRotation(ctx, rotationNotice(evil, evilPriv, evilPriv, nb)); !errors.Is(err, domain.ErrForbidden) {
			t.Fatalf("unsigned rotation: %v", err)
		}
	}
	got, _ := tf.store.GetTrusted(ctx, tr.ID)
	if string(got.PendingKey) != string(first) {
		t.Fatal("an unauthenticated notice replaced the pending key")
	}
	n := 0
	for _, a := range tf.audit.actions() {
		if a == domain.ActionFederationTrustKeyRefused {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("key_refused audited %d times, want 1", n)
	}
	if _, err := tf.svc.RepinTrust(ctx, TrustActor{}, tr.ID, RepinInput{Fingerprint: Fingerprint(first)}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("re-pin without an explicit key: %v", err)
	}
	if v, err := tf.svc.RepinTrust(ctx, TrustActor{}, tr.ID, RepinInput{PublicKey: hex.EncodeToString(first), Fingerprint: Fingerprint(first)}); err != nil || v.Fingerprint != Fingerprint(first) {
		t.Fatalf("explicit re-pin: %v", err)
	}
	// The key re-pinned away from is retired.
	if _, err := tf.svc.RepinTrust(ctx, TrustActor{}, tr.ID, RepinInput{PublicKey: hex.EncodeToString(tf.pub), Fingerprint: Fingerprint(tf.pub)}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("re-pin to a retired key: %v", err)
	}
}

// §14.4: replaying an older, validly signed rotation names a retired key:
// refused, nothing parked.
func TestFed_RotationRefusesRetiredKey(t *testing.T) {
	ctx := context.Background()
	tf := newTrustFixture(t)
	tr := tf.approve(t, nil)
	k2, k2p, _ := ed25519.GenerateKey(rand.Reader)
	k3, k3p, _ := ed25519.GenerateKey(rand.Reader)
	nb := tf.clock.Unix()
	n12 := rotationNotice(k2, k2p, tf.priv, nb)
	if err := tf.svc.ApplyRotation(ctx, n12); err != nil {
		t.Fatal(err)
	}
	if err := tf.svc.ApplyRotation(ctx, rotationNotice(k3, k3p, k2p, nb)); err != nil {
		t.Fatal(err)
	}
	if err := tf.svc.ApplyRotation(ctx, n12); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("replayed rotation to a retired key: %v", err)
	}
	// Back to the very first key, signed by the current one: refused too.
	if err := tf.svc.ApplyRotation(ctx, rotationNotice(tf.pub, tf.priv, k3p, nb)); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("rotation back to the first key: %v", err)
	}
	got, _ := tf.store.GetTrusted(ctx, tr.ID)
	if string(got.PublicKey) != string(k3) || got.PendingKey != nil {
		t.Fatalf("after replays: pinned k3 %v, pending %x", string(got.PublicKey) == string(k3), got.PendingKey)
	}
}

// §14.4: the old key stays valid 7 days from acceptance, whatever
// not_before says.
func TestFed_RotationOverlapIsSevenDays(t *testing.T) {
	ctx := context.Background()
	tf := newTrustFixture(t)
	tr := tf.approve(t, nil)
	np, npp, _ := ed25519.GenerateKey(rand.Reader)
	if err := tf.svc.ApplyRotation(ctx, rotationNotice(np, npp, tf.priv, tf.clock.Add(30*24*time.Hour).Unix())); err != nil {
		t.Fatal(err)
	}
	got, _ := tf.store.GetTrusted(ctx, tr.ID)
	if d := got.PreviousKeyUntil.Sub(tf.clock); d != RotationOverlap || RotationOverlap != 7*24*time.Hour {
		t.Fatalf("overlap %v, want 7 days", d)
	}
}

// Subject refs are stored canonical: host case and a trailing slash
// do not make a second subject.
func TestFed_SubjectRefsCanonical(t *testing.T) {
	ctx := context.Background()
	tf := newTrustFixture(t)
	tf.approve(t, nil)
	ref, err := tf.svc.CheckRemoteSubject(ctx, "group", "eng@HTTPS://Peer.Example/")
	if err != nil || ref != "eng@"+trustPeer {
		t.Fatalf("canonical ref %q err %v", ref, err)
	}
	doc := ControlState{Groups: []ControlGroup{{Ref: "eng@https://PEER.example/", Role: "Editor"}}}
	if !doc.ForPeer(trustPeer) || len(doc.Groups) != 1 {
		t.Fatal("ref of another spelling not matched to its peer")
	}
}

// The anonymous rotate endpoint is rate limited per caller.
func TestFed_RotateEndpointRateLimited(t *testing.T) {
	tf := newTrustFixture(t)
	tf.approve(t, nil)
	app := fiber.New(fiber.Config{Immutable: true})
	h := NewHandlers(tf.svc, nil)
	h.RegisterPublic(app)
	body := `{"url":"` + trustPeer + `","new_key":"` + strings.Repeat("ab", 32) + `","sig":"` + strings.Repeat("ab", 64) + `"}`
	for i := 0; i < 15; i++ {
		req := httptest.NewRequest("POST", "/api/federation/rotate", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		res, err := app.Test(req, -1)
		if err != nil {
			t.Fatal(err)
		}
		// Limited or not, a refused notice answers alike (no oracle).
		if res.StatusCode != fiber.StatusForbidden {
			t.Fatalf("unsigned rotation answered %d", res.StatusCode)
		}
	}
	// 15 unverified notices from one caller spent its budget of 10.
	if h.rotateByIP.Allow("0.0.0.0") {
		t.Fatal("unverified rotations were not charged to the caller's budget")
	}
}
