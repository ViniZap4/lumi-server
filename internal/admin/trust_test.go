package admin

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/federation"
)

// fakeTrust plays the federation service's org-trust surface for the
// HTTP layer: fingerprint check, one live trust per url, revoke, repin.
type fakeTrust struct {
	mu     sync.Mutex
	org    bool
	rows   map[uuid.UUID]*federation.TrustView
	health []federation.LinkHealth
	actors []federation.TrustActor
}

func newFakeTrust() *fakeTrust { return &fakeTrust{rows: map[uuid.UUID]*federation.TrustView{}} }

func (f *fakeTrust) ListTrusts(context.Context) ([]federation.TrustView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := []federation.TrustView{}
	for _, v := range f.rows {
		out = append(out, *v)
	}
	return out, nil
}

func (f *fakeTrust) GetTrust(_ context.Context, id uuid.UUID) (federation.TrustView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.rows[id]
	if !ok {
		return federation.TrustView{}, domain.ErrNotFound
	}
	return *v, nil
}

func keyMatches(pubHex, fp string) ([]byte, error) {
	key, err := hex.DecodeString(pubHex)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, domain.ErrValidation
	}
	if strings.ReplaceAll(fp, " ", "") != strings.ReplaceAll(federation.Fingerprint(key), " ", "") {
		return nil, domain.ErrFingerprintMismatch
	}
	return key, nil
}

func (f *fakeTrust) ApproveTrust(_ context.Context, a federation.TrustActor, in federation.TrustInput) (federation.TrustView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actors = append(f.actors, a)
	if in.Fingerprint == "" {
		return federation.TrustView{}, domain.ErrValidation
	}
	key, err := keyMatches(in.PublicKey, in.Fingerprint)
	if err != nil {
		return federation.TrustView{}, err
	}
	for _, v := range f.rows {
		if v.URL == in.URL && v.Status != "revoked" {
			return federation.TrustView{}, domain.ErrTrustExists
		}
	}
	v := &federation.TrustView{ID: uuid.New(), URL: in.URL, PublicKey: hex.EncodeToString(key),
		Fingerprint: federation.Fingerprint(key), TrustLevel: "link", Status: "active", ApprovedAt: time.Now().UTC(),
		ApprovedBy: a.UserID}
	if in.TrustLevel != nil {
		v.TrustLevel = *in.TrustLevel
	}
	if in.AllowedSubjects != nil {
		v.AllowedSubjects = *in.AllowedSubjects
	}
	f.rows[v.ID] = v
	return *v, nil
}

func (f *fakeTrust) UpdateTrust(_ context.Context, a federation.TrustActor, id uuid.UUID, in federation.TrustInput) (federation.TrustView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actors = append(f.actors, a)
	v, ok := f.rows[id]
	if !ok {
		return federation.TrustView{}, domain.ErrNotFound
	}
	if v.Status == "revoked" {
		return federation.TrustView{}, domain.ErrConflict
	}
	if in.OrgName != nil {
		v.OrgName = *in.OrgName
	}
	if in.TrustLevel != nil {
		if *in.TrustLevel != "link" && *in.TrustLevel != "link_groups" {
			return federation.TrustView{}, domain.ErrValidation
		}
		v.TrustLevel = *in.TrustLevel
	}
	if in.Ceiling != nil {
		v.Ceiling = *in.Ceiling
	}
	return *v, nil
}

func (f *fakeTrust) RevokeTrust(_ context.Context, a federation.TrustActor, id uuid.UUID) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actors = append(f.actors, a)
	v, ok := f.rows[id]
	if !ok {
		return domain.ErrNotFound
	}
	if v.Status == "revoked" {
		return domain.ErrConflict
	}
	now := time.Now().UTC()
	v.Status, v.RevokedAt = "revoked", &now
	return nil
}

func (f *fakeTrust) RepinTrust(_ context.Context, a federation.TrustActor, id uuid.UUID, in federation.RepinInput) (federation.TrustView, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.actors = append(f.actors, a)
	v, ok := f.rows[id]
	if !ok {
		return federation.TrustView{}, domain.ErrNotFound
	}
	if v.Status == "revoked" {
		return federation.TrustView{}, domain.ErrConflict
	}
	key, err := keyMatches(in.PublicKey, in.Fingerprint)
	if err != nil {
		return federation.TrustView{}, err
	}
	now := time.Now().UTC()
	v.PreviousFingerprint = v.Fingerprint
	v.PublicKey, v.Fingerprint, v.RotatedAt = hex.EncodeToString(key), federation.Fingerprint(key), &now
	return *v, nil
}

func (f *fakeTrust) SelfFingerprint() string { return "aaaa bbbb cccc dddd eeee ffff 0000 1111" }
func (f *fakeTrust) Identity() (federation.Identity, error) {
	return federation.Identity{URL: "https://self.example"}, nil
}
func (f *fakeTrust) OrgExists(context.Context) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.org, nil
}
func (f *fakeTrust) LinkHealth() []federation.LinkHealth { return f.health }

func peerKey(t *testing.T) (string, string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(pub), federation.Fingerprint(pub)
}

// TestTrustRoutes_ApproveNeedsOrgFingerprintAndStepUp covers §14.2 /
// §15.2: approval needs an organization, the fingerprint the admin
// compared, a fresh step-up on a panel session, and one live trust per
// url. Each response is an OpenAPI sample.
func TestTrustRoutes_ApproveNeedsOrgFingerprintAndStepUp(t *testing.T) {
	h, _, _ := newSessionHarness(t)
	tr := newFakeTrust()
	h.api.Trust = tr
	pub, fp := peerKey(t)
	_, otherFP := peerKey(t)
	body := func(fp string) string {
		return `{"url":"https://peer.example","public_key":"` + pub + `","fingerprint":"` + fp + `","trust_level":"link_groups","allowed_subjects":["eng"]}`
	}
	expect := func(r resp, want int, code string) resp {
		t.Helper()
		if r.status != want {
			t.Fatalf("status %d, want %d: %s", r.status, want, r.body)
		}
		if code != "" && !strings.Contains(r.body, `"error":"`+code+`"`) {
			t.Fatalf("want %s: %s", code, r.body)
		}
		return r
	}

	// A panel session that has not stepped up is refused before anything.
	sess := h.login(t, "alice", "correct horse 9").json(t)["token"].(string)
	expect(h.do(t, http.MethodPost, "/admin/v1/trusted-servers", sess, body(fp)), 428, "step_up_required")
	if len(tr.actors) != 0 {
		t.Fatal("approve reached the service without step-up")
	}

	// No organization: org trust is an organization feature.
	expect(h.do(t, http.MethodPost, "/admin/v1/trusted-servers", h.token, body(fp)), 422, "org_required")
	tr.org = true

	expect(h.do(t, http.MethodPost, "/admin/v1/trusted-servers", h.token, body(otherFP)), 409, "fingerprint_mismatch")
	expect(h.do(t, http.MethodPost, "/admin/v1/trusted-servers", h.token, `{"url":"https://peer.example","nope":1}`), 400, "validation_failed")
	expect(h.do(t, http.MethodPost, "/admin/v1/trusted-servers", h.token, `{"url":`), 400, "validation_failed")
	created := expect(h.do(t, http.MethodPost, "/admin/v1/trusted-servers", h.token, body(fp)), 201, "").json(t)
	if created["fingerprint"] != fp || created["status"] != "active" {
		t.Fatalf("approved trust: %v", created)
	}
	expect(h.do(t, http.MethodPost, "/admin/v1/trusted-servers", h.token, body(fp)), 409, "trust_exists")

	list := expect(h.do(t, http.MethodGet, "/admin/v1/trusted-servers", h.token, ""), 200, "").json(t)
	if self := list["self"].(map[string]any); self["fingerprint"] == "" || self["url"] != "https://self.example" {
		t.Fatalf("self: %v", self)
	}
	id := created["id"].(string)
	expect(h.do(t, http.MethodGet, "/admin/v1/trusted-servers/"+id, h.token, ""), 200, "")
	expect(h.do(t, http.MethodGet, "/admin/v1/trusted-servers/"+uuid.NewString(), h.token, ""), 404, "not_found")
	expect(h.do(t, http.MethodGet, "/admin/v1/trusted-servers/not-a-uuid", h.token, ""), 404, "not_found")
}

// TestTrustRoutes_UpdateRevokeRepin covers PATCH (step-up only for a
// widening change; url and key never change), revoke and repin.
func TestTrustRoutes_UpdateRevokeRepin(t *testing.T) {
	h, _, _ := newSessionHarness(t)
	tr := newFakeTrust()
	tr.org = true
	h.api.Trust = tr
	pub, fp := peerKey(t)
	expect := func(r resp, want int, code string) resp {
		t.Helper()
		if r.status != want {
			t.Fatalf("status %d, want %d: %s", r.status, want, r.body)
		}
		if code != "" && !strings.Contains(r.body, `"error":"`+code+`"`) {
			t.Fatalf("want %s: %s", code, r.body)
		}
		return r
	}
	id := expect(h.do(t, http.MethodPost, "/admin/v1/trusted-servers", h.token,
		`{"url":"https://peer.example","public_key":"`+pub+`","fingerprint":"`+fp+`"}`), 201, "").json(t)["id"].(string)
	path := "/admin/v1/trusted-servers/" + id
	sess := h.login(t, "alice", "correct horse 9").json(t)["token"].(string)

	// org_name alone needs no step-up; a level or ceiling change does.
	expect(h.do(t, http.MethodPatch, path, sess, `{"org_name":"Peer Org"}`), 200, "")
	expect(h.do(t, http.MethodPatch, path, sess, `{"trust_level":"link_groups"}`), 428, "step_up_required")
	expect(h.do(t, http.MethodPatch, path, sess, `{"ceiling":["note.read"]}`), 428, "step_up_required")
	got := expect(h.do(t, http.MethodPatch, path, h.token, `{"trust_level":"link_groups","ceiling":null}`), 200, "").json(t)
	if got["trust_level"] != "link_groups" || got["org_name"] != "Peer Org" {
		t.Fatalf("patched: %v", got)
	}
	// The url and the key never change on PATCH.
	expect(h.do(t, http.MethodPatch, path, h.token, `{"url":"https://evil.example"}`), 400, "validation_failed")
	expect(h.do(t, http.MethodPatch, path, h.token, `{"fingerprint":"`+fp+`"}`), 400, "validation_failed")
	expect(h.do(t, http.MethodPatch, path, h.token, `{"trust_level":"everything"}`), 400, "validation_failed")
	expect(h.do(t, http.MethodPatch, "/admin/v1/trusted-servers/"+uuid.NewString(), h.token, `{"org_name":"x"}`), 404, "not_found")

	// Repin: step-up, the compared fingerprint, the new key.
	newPub, newFP := peerKey(t)
	repin := path + "/repin"
	expect(h.do(t, http.MethodPost, repin, sess, `{"public_key":"`+newPub+`","fingerprint":"`+newFP+`"}`), 428, "step_up_required")
	expect(h.do(t, http.MethodPost, repin, h.token, `{"public_key":"`+newPub+`","fingerprint":"`+fp+`"}`), 409, "fingerprint_mismatch")
	expect(h.do(t, http.MethodPost, repin, h.token, `{"public_key":"`+newPub+`","fingerprint":"`+newFP+`","extra":1}`), 400, "validation_failed")
	r := expect(h.do(t, http.MethodPost, repin, h.token, `{"public_key":"`+newPub+`","fingerprint":"`+newFP+`"}`), 200, "").json(t)
	if r["fingerprint"] != newFP || r["previous_fingerprint"] != fp {
		t.Fatalf("repinned: %v", r)
	}
	expect(h.do(t, http.MethodPost, "/admin/v1/trusted-servers/"+uuid.NewString()+"/repin", h.token,
		`{"public_key":"`+newPub+`","fingerprint":"`+newFP+`"}`), 404, "not_found")

	// Revoke: step-up, then 204, then a conflict; a revoked trust takes
	// no PATCH or repin.
	expect(h.do(t, http.MethodDelete, path, sess, ""), 428, "step_up_required")
	if r := h.do(t, http.MethodDelete, path, h.token, ""); r.status != 204 || r.body != "" {
		t.Fatalf("revoke: %d %s", r.status, r.body)
	}
	expect(h.do(t, http.MethodDelete, path, h.token, ""), 409, "conflict")
	expect(h.do(t, http.MethodPatch, path, h.token, `{"org_name":"x"}`), 409, "conflict")
	expect(h.do(t, http.MethodPost, repin, h.token, `{"public_key":"`+newPub+`","fingerprint":"`+newFP+`"}`), 409, "conflict")
	expect(h.do(t, http.MethodDelete, "/admin/v1/trusted-servers/"+uuid.NewString(), h.token, ""), 404, "not_found")

	// Session actors carry the user; lpa_ actors the token.
	for _, a := range tr.actors {
		if a.UserID == nil && a.AdminTokenID == nil {
			t.Fatalf("actor without identity: %+v", a)
		}
	}
}

// TestTrustRoutes_Health lists per-link counters: ids, peer URLs and
// numbers only.
func TestTrustRoutes_Health(t *testing.T) {
	h := newHarness(t)
	tr := newFakeTrust()
	h.api.Trust = tr
	r := h.do(t, http.MethodGet, "/admin/v1/federation/health", h.token, "")
	if r.status != 200 || !strings.Contains(r.body, `"items":[]`) {
		t.Fatalf("empty health: %d %s", r.status, r.body)
	}
	at := time.Now().UTC()
	tr.health = []federation.LinkHealth{
		{VaultID: uuid.New(), PeerURL: "https://a.example", FramesIn: 3, FramesOut: 5, LastFrameAt: &at,
			Denied: map[string]int64{federation.DenyFolder: 1}, Connected: true},
		{VaultID: uuid.New(), PeerURL: "https://b.example"},
	}
	r = h.do(t, http.MethodGet, "/admin/v1/federation/health", h.token, "")
	if r.status != 200 || !strings.Contains(r.body, `"folder":1`) {
		t.Fatalf("health: %d %s", r.status, r.body)
	}
	if r := h.do(t, http.MethodGet, "/admin/v1/federation/health", "", ""); r.status != 401 {
		t.Fatalf("health without a token: %d", r.status)
	}
}
