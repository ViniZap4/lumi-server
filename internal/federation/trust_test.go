package federation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Federation v2, org trust (docs/SPEC-ENTERPRISE.md §14, threats T15,
// T16, T23).

type fakeTrustStore struct {
	mu   sync.Mutex
	rows map[uuid.UUID]domain.TrustedServer
}

func newFakeTrustStore() *fakeTrustStore {
	return &fakeTrustStore{rows: map[uuid.UUID]domain.TrustedServer{}}
}

func (f *fakeTrustStore) ListTrusted(context.Context) ([]domain.TrustedServer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []domain.TrustedServer
	for _, t := range f.rows {
		out = append(out, t)
	}
	return out, nil
}

func (f *fakeTrustStore) GetTrusted(_ context.Context, id uuid.UUID) (domain.TrustedServer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	t, ok := f.rows[id]
	if !ok {
		return domain.TrustedServer{}, domain.ErrNotFound
	}
	return t, nil
}

func (f *fakeTrustStore) TrustByURL(_ context.Context, url string) (domain.TrustedServer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, t := range f.rows {
		if t.URL == url && t.RevokedAt == nil {
			return t, nil
		}
	}
	return domain.TrustedServer{}, domain.ErrNotFound
}

func (f *fakeTrustStore) InsertTrusted(_ context.Context, t domain.TrustedServer) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, o := range f.rows {
		if o.URL == t.URL && o.RevokedAt == nil {
			return domain.ErrTrustExists
		}
	}
	f.rows[t.ID] = t
	return nil
}

func (f *fakeTrustStore) UpdateTrusted(_ context.Context, t domain.TrustedServer) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows[t.ID] = t
	return nil
}

// listingFedRepo adds ListAll (pg has it) and RepinLinks to the fake.
type listingFedRepo struct{ *fakeFedRepo }

func (l listingFedRepo) ListAll(context.Context) ([]domain.Federation, error) {
	var out []domain.Federation
	for _, f := range l.rows {
		out = append(out, f)
	}
	return out, nil
}

func (l listingFedRepo) RepinLinks(_ context.Context, peerURL string, oldKey, newKey []byte) (int64, error) {
	n := int64(0)
	for id, f := range l.rows {
		if f.PeerURL != peerURL || (oldKey != nil && string(f.PeerPubKey) != string(oldKey)) {
			continue
		}
		f.PeerPubKey = newKey
		l.rows[id] = f
		n++
	}
	return n, nil
}

type stopRecorder struct {
	mu      sync.Mutex
	stopped []string
}

func (r *stopRecorder) StartLink(context.Context, uuid.UUID, string) {}
func (r *stopRecorder) StopLink(vaultID uuid.UUID, peerURL string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stopped = append(r.stopped, vaultID.String()+"|"+peerURL)
}

const trustPeer = "https://peer.example"

type trustFixture struct {
	*fedFixture
	store *fakeTrustStore
	links listingFedRepo
	stops *stopRecorder
	clock time.Time
	pub   ed25519.PublicKey
	priv  ed25519.PrivateKey
}

func newTrustFixture(t *testing.T) *trustFixture {
	t.Helper()
	fx := newFedFixture(t, "https://home.example")
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	tf := &trustFixture{fedFixture: fx, store: newFakeTrustStore(), links: listingFedRepo{fx.feds},
		stops: &stopRecorder{}, clock: time.Now().UTC(), pub: pub, priv: priv}
	fx.svc.federations = tf.links
	fx.svc.now = func() time.Time { return tf.clock }
	fx.svc.SetTrust(tf.store, tf.links)
	fx.svc.SetLinkController(tf.stops)
	return tf
}

// trustPeerKey approves trust in trustPeer pinned to the fixture's key.
func (tf *trustFixture) approve(t *testing.T, mutate func(*domain.TrustedServer)) domain.TrustedServer {
	t.Helper()
	tr := domain.TrustedServer{ID: uuid.New(), URL: trustPeer, PublicKey: tf.pub,
		TrustLevel: domain.TrustLinkGroups, ApprovedAt: tf.clock}
	if mutate != nil {
		mutate(&tr)
	}
	if err := tf.store.InsertTrusted(context.Background(), tr); err != nil {
		t.Fatal(err)
	}
	tf.svc.invalidateTrust(trustPeer)
	return tr
}

func (tf *trustFixture) link(role string, key []byte) domain.Federation {
	f := domain.Federation{ID: uuid.New(), VaultID: uuid.New(), PeerURL: trustPeer, PeerPubKey: key,
		Role: role, Status: "active", Mode: "replica"}
	tf.links.rows[f.ID] = f
	return f
}

// T15: a trusted peer is pinned to the trust's key. A link row that pins
// another key (an invite redeemed by an impostor before the trust, or a
// tampered row) does not widen it, and approval needs the fingerprint the
// admin compared out of band.
func TestFed_TrustPinnedKey(t *testing.T) {
	ctx := context.Background()
	tf := newTrustFixture(t)
	otherPub, otherPriv, _ := ed25519.GenerateKey(rand.Reader)

	// Approve: a fingerprint of another key is refused, the right one
	// pins the key.
	_, err := tf.svc.ApproveTrust(ctx, TrustActor{}, TrustInput{URL: trustPeer,
		PublicKey: hex.EncodeToString(tf.pub), Fingerprint: Fingerprint(otherPub)})
	if !errors.Is(err, domain.ErrFingerprintMismatch) {
		t.Fatalf("approve with a wrong fingerprint: %v", err)
	}
	v, err := tf.svc.ApproveTrust(ctx, TrustActor{}, TrustInput{URL: trustPeer,
		PublicKey: hex.EncodeToString(tf.pub), Fingerprint: Fingerprint(tf.pub)})
	if err != nil {
		t.Fatalf("approve: %v", err)
	}
	if v.Fingerprint != Fingerprint(tf.pub) || v.Status != "active" {
		t.Fatalf("view: %+v", v)
	}
	if _, err := tf.svc.ApproveTrust(ctx, TrustActor{}, TrustInput{URL: trustPeer,
		PublicKey: hex.EncodeToString(tf.pub), Fingerprint: Fingerprint(tf.pub)}); !errors.Is(err, domain.ErrTrustExists) {
		t.Fatalf("second approve: %v", err)
	}

	// A link row pinning the other key: its signatures are refused.
	l := tf.link("home", otherPub)
	msg := []byte("lumi-federation-control-v1|x")
	if tf.svc.verifyPeer(ctx, l.PeerURL, l.PeerPubKey, msg, ed25519.Sign(otherPriv, msg)) {
		t.Fatal("a key other than the trust's was accepted")
	}
	if !tf.svc.verifyPeer(ctx, l.PeerURL, l.PeerPubKey, msg, ed25519.Sign(tf.priv, msg)) {
		t.Fatal("the pinned key was refused")
	}
	if err := tf.svc.keyPinned(ctx, trustPeer, otherPub); !errors.Is(err, domain.ErrPeerKeyMismatch) {
		t.Fatalf("accept/join with another key: %v", err)
	}
	if err := tf.svc.keyPinned(ctx, trustPeer, tf.pub); err != nil {
		t.Fatalf("accept/join with the pinned key: %v", err)
	}
	if got, _ := tf.svc.GetTrust(ctx, v.ID); got.LinksKeyMismatch != 1 {
		t.Fatalf("links_key_mismatch = %d, want 1", got.LinksKeyMismatch)
	}
	// Without a trust, the link key still decides (pre-E6 behaviour).
	if !tf.svc.verifyPeer(ctx, "https://other.example", otherPub, msg, ed25519.Sign(otherPriv, msg)) {
		t.Fatal("untrusted peer: link key refused")
	}
}

// T15/§14.4: a key change is accepted only when signed by the pinned key;
// the old key keeps working for the overlap only. An unsigned change is
// refused and parked for a manual re-pin.
func TestFed_RotationNeedsOldKeySignature(t *testing.T) {
	ctx := context.Background()
	tf := newTrustFixture(t)
	tr := tf.approve(t, nil)
	l := tf.link("follower", tf.pub)
	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	newHex := hex.EncodeToString(newPub)
	nb := tf.clock.Unix()
	msg := RotateMessage(trustPeer, newHex, nb)

	// Signed only by the new key (an attacker holding it, or a lost
	// old key): refused, kept as pending, audited.
	err := tf.svc.ApplyRotation(ctx, RotationNotice{URL: trustPeer, NewKey: newHex, NotBefore: nb,
		Sig: hex.EncodeToString(ed25519.Sign(newPriv, msg)), Proof: hex.EncodeToString(ed25519.Sign(newPriv, msg))})
	if !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("unsigned rotation: %v", err)
	}
	got, _ := tf.store.GetTrusted(ctx, tr.ID)
	if string(got.PublicKey) != string(tf.pub) || string(got.PendingKey) != string(newPub) {
		t.Fatalf("after a refused rotation: key %x pending %x", got.PublicKey, got.PendingKey)
	}
	if !containsAction(tf.audit.actions(), domain.ActionFederationTrustKeyRefused) {
		t.Fatal("no key_refused audit")
	}
	if tf.svc.verifyPeer(ctx, trustPeer, l.PeerPubKey, msg, ed25519.Sign(newPriv, msg)) {
		t.Fatal("the pending key signs before a re-pin")
	}

	// Signed by the pinned key: accepted, links re-pinned, overlap kept.
	if err := tf.svc.ApplyRotation(ctx, RotationNotice{URL: trustPeer, NewKey: newHex, NotBefore: nb,
		Sig: hex.EncodeToString(ed25519.Sign(tf.priv, msg))}); err != nil {
		t.Fatalf("signed rotation: %v", err)
	}
	got, _ = tf.store.GetTrusted(ctx, tr.ID)
	if string(got.PublicKey) != string(newPub) || got.PendingKey != nil || string(got.PreviousKey) != string(tf.pub) {
		t.Fatalf("after rotation: %+v", got)
	}
	if string(tf.links.rows[l.ID].PeerPubKey) != string(newPub) {
		t.Fatal("link not re-pinned")
	}
	probe := []byte("probe")
	if !tf.svc.verifyPeer(ctx, trustPeer, nil, probe, ed25519.Sign(newPriv, probe)) ||
		!tf.svc.verifyPeer(ctx, trustPeer, nil, probe, ed25519.Sign(tf.priv, probe)) {
		t.Fatal("inside the overlap both keys verify")
	}
	tf.clock = tf.clock.Add(RotationOverlap + time.Minute)
	tf.svc.invalidateTrust(trustPeer)
	if tf.svc.verifyPeer(ctx, trustPeer, nil, probe, ed25519.Sign(tf.priv, probe)) {
		t.Fatal("old key verifies after the overlap")
	}
	// A rotation signed by the retired key is refused too.
	thirdPub, _, _ := ed25519.GenerateKey(rand.Reader)
	m3 := RotateMessage(trustPeer, hex.EncodeToString(thirdPub), tf.clock.Unix())
	if err := tf.svc.ApplyRotation(ctx, RotationNotice{URL: trustPeer, NewKey: hex.EncodeToString(thirdPub),
		NotBefore: tf.clock.Unix(), Sig: hex.EncodeToString(ed25519.Sign(tf.priv, m3))}); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("rotation signed by the retired key: %v", err)
	}
}

// §14.3: a remote group exists only as its own server names it, and only
// with a link_groups trust in that server. A grant to group@B never
// reaches peer C, and a follower only applies refs naming itself.
func TestFed_RemoteGroupOnlyFromItsPeer(t *testing.T) {
	ctx := context.Background()
	tf := newTrustFixture(t)
	if _, err := tf.svc.CheckRemoteSubject(ctx, "group", "eng@"+trustPeer); !errors.Is(err, domain.ErrTrustRequired) {
		t.Fatalf("no trust: %v", err)
	}
	tr := tf.approve(t, func(t *domain.TrustedServer) { t.TrustLevel = domain.TrustLink })
	if _, err := tf.svc.CheckRemoteSubject(ctx, "group", "eng@"+trustPeer); err == nil {
		t.Fatal("a link-level trust admitted a remote group")
	}
	if _, err := tf.svc.CheckRemoteSubject(ctx, "user", "ana@"+trustPeer); err != nil {
		t.Fatalf("remote user on a link trust: %v", err)
	}
	tr.TrustLevel = domain.TrustLinkGroups
	tr.AllowedSubjects = []string{"group:eng@" + trustPeer}
	_ = tf.store.UpdateTrusted(ctx, tr)
	tf.svc.invalidateTrust(trustPeer)
	if _, err := tf.svc.CheckRemoteSubject(ctx, "group", "eng@"+trustPeer); err != nil {
		t.Fatalf("allowed group: %v", err)
	}
	if _, err := tf.svc.CheckRemoteSubject(ctx, "group", "ops@"+trustPeer); !errors.Is(err, domain.ErrSubjectNotAllowed) {
		t.Fatalf("group outside allowed_subjects: %v", err)
	}
	if _, err := tf.svc.CheckRemoteSubject(ctx, "group", "eng@https://other.example"); !errors.Is(err, domain.ErrTrustRequired) {
		t.Fatalf("group of an untrusted server: %v", err)
	}

	// Home's document carries both peers' grants; each link gets its own.
	doc := ControlState{
		Groups: []ControlGroup{{Ref: "eng@" + trustPeer, Role: "Editor"}, {Ref: "eng@https://other.example", Role: "Admin"}},
		Folders: []ControlFolder{{Prefix: "RH/", ACL: []ControlACL{
			{Kind: "group", Ref: "eng@https://other.example", Level: "write"},
		}}},
	}
	narrowed := doc
	narrowed.ForPeer(trustPeer)
	if len(narrowed.Groups) != 1 || narrowed.Groups[0].Ref != "eng@"+trustPeer || len(narrowed.Folders) != 0 {
		t.Fatalf("narrowed for %s: %+v", trustPeer, narrowed)
	}
	// A follower (peer.example) applies only refs naming itself, even if
	// home's document named another server's group.
	reach := GroupReach{Direct: map[string]bool{"eng": true}, Inherited: map[string]bool{}}
	if roles := localGroupRoles(&doc, trustPeer, reach); len(roles) != 1 || roles[0] != "Editor" {
		t.Fatalf("follower group roles: %v", roles)
	}
	if roles := localGroupRoles(&doc, "https://third.example", reach); len(roles) != 0 {
		t.Fatalf("a third server picked up another's group: %v", roles)
	}
}

// §14.2/T16: revoking a trust cuts every link with the peer at once, both
// roles, with notices and audit; well under 5 s.
func TestFed_RevokedPeerCutWithin5s(t *testing.T) {
	ctx := context.Background()
	tf := newTrustFixture(t)
	tr := tf.approve(t, nil)
	home := tf.link("home", tf.pub)
	follow := tf.link("follower", tf.pub)
	other := domain.Federation{ID: uuid.New(), VaultID: uuid.New(), PeerURL: "https://other.example",
		PeerPubKey: tf.pub, Role: "home", Status: "active"}
	tf.links.rows[other.ID] = other
	msg := []byte("m")
	if !tf.svc.verifyPeer(ctx, trustPeer, tf.pub, msg, ed25519.Sign(tf.priv, msg)) {
		t.Fatal("before revoke the peer verifies")
	}
	start := time.Now()
	if err := tf.svc.RevokeTrust(ctx, TrustActor{}, tr.ID); err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el > 5*time.Second {
		t.Fatalf("revoke took %v", el)
	}
	for _, f := range []domain.Federation{home, follow} {
		if tf.links.rows[f.ID].Status != "revoked" {
			t.Fatalf("link %s not revoked", f.Role)
		}
	}
	if tf.links.rows[other.ID].Status != "active" {
		t.Fatal("a link with another peer was revoked")
	}
	tf.stops.mu.Lock()
	stopped := len(tf.stops.stopped)
	tf.stops.mu.Unlock()
	if stopped != 2 {
		t.Fatalf("StopLink called %d times, want 2", stopped)
	}
	if !containsAction(tf.audit.actions(), domain.ActionFederationTrustRevoke) {
		t.Fatal("no trust revoke audit")
	}
	if err := tf.svc.RevokeTrust(ctx, TrustActor{}, tr.ID); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("second revoke: %v", err)
	}
	// Remote subjects of the peer leave every control document at once.
	if tf.svc.remoteSubjectLive(ctx, "group", "eng@"+trustPeer) {
		t.Fatal("remote group still live after revoke")
	}
}

// §14.2: an expired trust pauses its links (no handshake) until renewed;
// the expiry is audited once.
func TestFed_TrustExpiryPausesLinks(t *testing.T) {
	ctx := context.Background()
	tf := newTrustFixture(t)
	exp := tf.clock.Add(time.Hour)
	tr := tf.approve(t, func(t *domain.TrustedServer) { t.ExpiresAt = &exp })
	if tf.svc.TrustPaused(ctx, trustPeer) {
		t.Fatal("paused before expiry")
	}
	tf.clock = exp.Add(time.Second)
	if !tf.svc.TrustPaused(ctx, trustPeer) {
		t.Fatal("not paused after expiry")
	}
	if _, err := tf.svc.CheckRemoteSubject(ctx, "group", "eng@"+trustPeer); err == nil {
		t.Fatal("expired trust admits remote subjects")
	}
	tf.svc.ExpireTrusts(ctx)
	tf.svc.ExpireTrusts(ctx)
	n := 0
	for _, a := range tf.audit.actions() {
		if a == domain.ActionFederationTrustExpire {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("expire audited %d times", n)
	}
	later := tf.clock.Add(24 * time.Hour)
	lp := &later
	if _, err := tf.svc.UpdateTrust(ctx, TrustActor{}, tr.ID, TrustInput{ExpiresAt: &lp}); err != nil {
		t.Fatal(err)
	}
	if tf.svc.TrustPaused(ctx, trustPeer) {
		t.Fatal("renewed trust still paused")
	}
	if got, _ := tf.store.GetTrusted(ctx, tr.ID); got.ExpiredAt != nil {
		t.Fatal("renewal kept expired_at")
	}
}

// §14.2: the trust ceiling only narrows a link (hard rule: nothing widens
// today's per-link ceiling).
func TestFed_TrustCeilingOnlyNarrows(t *testing.T) {
	ctx := context.Background()
	tf := newTrustFixture(t)
	tf.approve(t, func(t *domain.TrustedServer) {
		t.Ceiling = domain.CapabilitySet{domain.CapNoteRead, domain.CapNoteEdit, domain.CapVaultManage}
	})
	got := tf.svc.clampTrust(ctx, trustPeer, domain.CapabilitySet{domain.CapNoteRead, domain.CapNoteCreate})
	if !got.Has(domain.CapNoteRead) || got.Has(domain.CapNoteCreate) || got.Has(domain.CapVaultManage) || got.Has(domain.CapNoteEdit) {
		t.Fatalf("clamp: %v", got)
	}
	all := tf.svc.clampTrust(ctx, trustPeer, domain.CapabilitySet{domain.CapAll})
	if all.Has(domain.CapAll) || !all.Has(domain.CapNoteEdit) || all.Has(domain.CapNoteDelete) {
		t.Fatalf("clamp of *: %v", all)
	}
	if c := tf.svc.clampTrust(ctx, "https://other.example", domain.CapabilitySet{domain.CapNoteRead}); !c.Has(domain.CapNoteRead) {
		t.Fatalf("untrusted peer clamped: %v", c)
	}
}

func (l listingFedRepo) MarkSeverHidden(_ context.Context, id uuid.UUID, at time.Time) error {
	f, ok := l.rows[id]
	if !ok {
		return domain.ErrNotFound
	}
	if f.SeverHiddenAt == nil {
		f.SeverHiddenAt = &at
		l.rows[id] = f
	}
	return nil
}

// TestFed_RemoteManagerLiveOnTrustedActiveLink (LUMI-356, §8.2): a remote
// writer of a folder rule counts as a manager only while its server's
// trust is live and the book's link with it is active. A severed link, a
// mirror link, an untrusted or expired peer, a group on a link-only trust
// and a subject outside allowed_subjects do not count.
func TestFed_RemoteManagerLiveOnTrustedActiveLink(t *testing.T) {
	ctx := context.Background()
	tf := newTrustFixture(t)
	f := tf.link("home", tf.pub)
	ref := "ana@" + trustPeer
	check := func(what string, vault uuid.UUID, kind, ref string, want bool) {
		t.Helper()
		got, err := tf.svc.RemoteManagerLive(ctx, vault, kind, ref)
		if err != nil || got != want {
			t.Fatalf("%s: live=%v err=%v, want %v", what, got, err, want)
		}
	}
	check("no trust", f.VaultID, "user", ref, false)
	tr := tf.approve(t, func(t *domain.TrustedServer) { t.TrustLevel = domain.TrustLink })
	check("trusted active link", f.VaultID, "user", ref, true)
	check("other spelling of the peer", f.VaultID, "user", "ana@HTTPS://Peer.Example/", true)
	check("another book", uuid.New(), "user", ref, false)
	check("group on a link-only trust", f.VaultID, "group", "eng@"+trustPeer, false)
	check("malformed ref", f.VaultID, "user", "no-peer", false)
	check("this server", f.VaultID, "user", "ana@https://home.example", false)

	tr.AllowedSubjects = []string{"bia@" + trustPeer}
	_ = tf.store.UpdateTrusted(ctx, tr)
	tf.svc.invalidateTrust(trustPeer)
	check("outside allowed_subjects", f.VaultID, "user", ref, false)
	tr.AllowedSubjects = nil
	_ = tf.store.UpdateTrusted(ctx, tr)
	tf.svc.invalidateTrust(trustPeer)
	check("allowed again", f.VaultID, "user", ref, true)

	m := f
	m.Mode = ModeMirror
	tf.links.rows[f.ID] = m
	check("mirror link (its peer never writes)", f.VaultID, "user", ref, false)
	f.Status = "severed"
	tf.links.rows[f.ID] = f
	check("severed link", f.VaultID, "user", ref, false)
	f.Status = "active"
	tf.links.rows[f.ID] = f
	check("active again", f.VaultID, "user", ref, true)

	exp := tf.clock.Add(-time.Minute)
	tr.ExpiresAt = &exp
	_ = tf.store.UpdateTrusted(ctx, tr)
	tf.svc.invalidateTrust(trustPeer)
	check("expired trust", f.VaultID, "user", ref, false)
}
