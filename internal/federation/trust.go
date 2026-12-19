// Federation v2 (docs/SPEC-ENTERPRISE.md §14, wave E6): org trust in peer
// servers. A trust is an additional, optional layer on top of per-book
// links (§14.1). It pins a peer to (url, public key) once an admin compared
// the key fingerprint out of band (T15), lets members create and accept
// links with that peer without an operator, clamps every link with the
// peer by its ceiling, gates which remote subjects grants may name, and
// severs every link with the peer when revoked (T16).
package federation

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/access"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// RotationOverlap is how long a rotated-away key stays accepted (§14.4).
const RotationOverlap = 7 * 24 * time.Hour

// rotateMessagePrefix versions the signed key-rotation notice (§14.4).
const rotateMessagePrefix = "lumi-federation-rotate-v1"

// RotateMessage is the canonical byte string a peer signs with its pinned
// key to announce newKeyHex: lumi-federation-rotate-v1|<url>|<new key>|<not_before>.
func RotateMessage(url, newKeyHex string, notBefore int64) []byte {
	return []byte(fmt.Sprintf("%s|%s|%s|%d", rotateMessagePrefix, url, newKeyHex, notBefore))
}

// RotationNotice is the body of POST /api/federation/rotate.
type RotationNotice struct {
	URL       string `json:"url"`
	NewKey    string `json:"new_key"`    // hex Ed25519 public key
	NotBefore int64  `json:"not_before"` // unix seconds
	Sig       string `json:"sig"`        // hex, by the pinned (old) key
	// Proof is the same message signed by the new key (possession). It
	// is what lets a refused key be kept as pending_key for a manual
	// re-pin without letting anyone write arbitrary keys there.
	Proof string `json:"proof,omitempty"`
}

// TrustStore persists trusted_servers (*pg.TrustStore).
type TrustStore interface {
	ListTrusted(ctx context.Context) ([]domain.TrustedServer, error)
	GetTrusted(ctx context.Context, id uuid.UUID) (domain.TrustedServer, error)
	TrustByURL(ctx context.Context, url string) (domain.TrustedServer, error)
	InsertTrusted(ctx context.Context, t domain.TrustedServer) error
	UpdateTrusted(ctx context.Context, t domain.TrustedServer) error
}

// LinkRepinner moves the pinned key of a peer's links (*pg.FederationStore).
type LinkRepinner interface {
	RepinLinks(ctx context.Context, peerURL string, oldKey, newKey []byte) (int64, error)
}

// trustCacheTTL bounds how long another process's trust change can take
// to be seen here (this process invalidates on its own writes).
const trustCacheTTL = 5 * time.Second

type trustCacheEntry struct {
	t   *domain.TrustedServer // nil: no unrevoked trust
	exp time.Time
}

type trustState struct {
	store  TrustStore
	repin  LinkRepinner
	joiner func(ctx context.Context, userID uuid.UUID) (bool, error)
	mu     sync.Mutex
	cache  map[string]trustCacheEntry
}

// SetTrust enables org trust (E6). repin may be nil (tests). Without it,
// federation behaves exactly as before E6.
func (s *Service) SetTrust(store TrustStore, repin LinkRepinner) {
	s.trust = &trustState{store: store, repin: repin, cache: map[string]trustCacheEntry{}}
}

// SetTrustJoiner decides who, besides operators, may join a book homed on
// a live trusted peer (§14.2 trust_level link). The narrowest reading of
// "book Admins with vault.federate": a follower-side join creates a new
// book, so the joiner must be a non-guest member of this server's
// organization.
func (s *Service) SetTrustJoiner(fn func(ctx context.Context, userID uuid.UUID) (bool, error)) {
	if s.trust != nil {
		s.trust.joiner = fn
	}
}

// Fingerprint renders a public key as 8 groups of 4 hex characters (the
// first 128 bits of its SHA-256), the form admins compare out of band.
func Fingerprint(pub []byte) string {
	sum := sha256.Sum256(pub)
	h := hex.EncodeToString(sum[:16])
	parts := make([]string, 0, 8)
	for i := 0; i < len(h); i += 4 {
		parts = append(parts, h[i:i+4])
	}
	return strings.Join(parts, " ")
}

func normFingerprint(f string) string {
	r := strings.NewReplacer(" ", "", ":", "", "-", "")
	return strings.ToLower(r.Replace(strings.TrimSpace(f)))
}

// fingerprintMatches compares a typed fingerprint with a key in constant time.
func fingerprintMatches(typed string, pub []byte) bool {
	want := normFingerprint(Fingerprint(pub))
	got := normFingerprint(typed)
	return len(got) == len(want) && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// SelfFingerprint is this server's key fingerprint (the panel shows both
// sides' fingerprints, §14.2).
func (s *Service) SelfFingerprint() string { return Fingerprint(s.pub) }

// TrustEnabled reports whether org trust is wired.
func (s *Service) TrustEnabled() bool { return s.trust != nil }

// trustFor returns the unrevoked trust of a peer (live or expired), nil
// when none or when trust is not wired. A lookup failure fails closed for
// the callers that matter: they treat an error as "pinned to nothing".
func (s *Service) trustFor(ctx context.Context, peerURL string) (*domain.TrustedServer, error) {
	if s.trust == nil {
		return nil, nil
	}
	peerURL = canonPeer(peerURL)
	now := s.now()
	s.trust.mu.Lock()
	if e, ok := s.trust.cache[peerURL]; ok && now.Before(e.exp) {
		s.trust.mu.Unlock()
		return e.t, nil
	}
	s.trust.mu.Unlock()
	t, err := s.trust.store.TrustByURL(ctx, peerURL)
	var out *domain.TrustedServer
	switch {
	case err == nil:
		out = &t
	case errors.Is(err, domain.ErrNotFound):
	default:
		return nil, err
	}
	// Only peers this server knows are cached: a lookup for any other
	// URL (an anonymous notice) leaves nothing behind.
	if out != nil || s.peerCached(peerURL) {
		s.trust.mu.Lock()
		s.trust.putTrustCache(peerURL, trustCacheEntry{t: out, exp: now.Add(trustCacheTTL)}, now)
		s.trust.mu.Unlock()
	}
	return out, nil
}

func (s *Service) invalidateTrust(peerURL string) {
	s.markPeersDirty()
	if s.trust == nil {
		return
	}
	s.trust.mu.Lock()
	delete(s.trust.cache, canonPeer(peerURL))
	s.trust.mu.Unlock()
}

// trustKeys are the keys a trusted peer may sign with: the pinned key and,
// during a rotation overlap, the previous one.
func (s *Service) trustKeys(t *domain.TrustedServer) [][]byte {
	keys := [][]byte{t.PublicKey}
	if len(t.PreviousKey) == ed25519.PublicKeySize && t.PreviousKeyUntil != nil && s.now().Before(*t.PreviousKeyUntil) {
		keys = append(keys, t.PreviousKey)
	}
	return keys
}

// peerKeys returns the keys accepted for a peer on a link whose row pins
// linkKey. A trusted peer is pinned to the trust's keys only, whatever
// the link row says (T15); an untrusted peer to the link's key. A trust
// lookup error accepts nothing (fail closed).
func (s *Service) peerKeys(ctx context.Context, peerURL string, linkKey []byte) [][]byte {
	t, err := s.trustFor(ctx, peerURL)
	if err != nil {
		return nil
	}
	if t != nil {
		return s.trustKeys(t)
	}
	if len(linkKey) != ed25519.PublicKeySize {
		return nil
	}
	return [][]byte{linkKey}
}

// verifyPeer checks sig over msg against the keys accepted for a peer.
func (s *Service) verifyPeer(ctx context.Context, peerURL string, linkKey, msg, sig []byte) bool {
	if len(sig) != ed25519.SignatureSize {
		return false
	}
	for _, k := range s.peerKeys(ctx, peerURL, linkKey) {
		if len(k) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(k), msg, sig) {
			return true
		}
	}
	return false
}

// keyPinned reports whether key is acceptable for a peer that presents it
// at accept or join time: with a trust it must be a trust key; without a
// trust anything goes (the invite token authorises, as before E6).
func (s *Service) keyPinned(ctx context.Context, peerURL string, key []byte) error {
	t, err := s.trustFor(ctx, peerURL)
	if err != nil {
		return err
	}
	if t == nil {
		return nil
	}
	for _, k := range s.trustKeys(t) {
		if subtle.ConstantTimeCompare(k, key) == 1 {
			return nil
		}
	}
	return domain.ErrPeerKeyMismatch
}

// TrustPaused reports a peer whose trust expired: its links pause (not
// revoke) until the trust is renewed (§14.2).
func (s *Service) TrustPaused(ctx context.Context, peerURL string) bool {
	t, err := s.trustFor(ctx, peerURL)
	if err != nil {
		return true // fail closed: a link we cannot vet does not run
	}
	return t != nil && !t.Live(s.now())
}

// liveTrust returns the peer's trust when it is live.
func (s *Service) liveTrust(ctx context.Context, peerURL string) (*domain.TrustedServer, error) {
	t, err := s.trustFor(ctx, peerURL)
	if err != nil || t == nil || !t.Live(s.now()) {
		return nil, err
	}
	return t, nil
}

// clampTrust intersects a link ceiling with the peer's trust ceiling.
func (s *Service) clampTrust(ctx context.Context, peerURL string, caps domain.CapabilitySet) domain.CapabilitySet {
	t, err := s.trustFor(ctx, peerURL)
	if err != nil {
		return nil
	}
	if t == nil || t.Ceiling == nil {
		return caps
	}
	return intersectCaps(caps, t.Ceiling)
}

// intersectCaps keeps the vocabulary capabilities both sets grant.
func intersectCaps(a, b domain.CapabilitySet) domain.CapabilitySet {
	out := domain.CapabilitySet{}
	for _, c := range access.Vocabulary {
		if a.Has(c) && b.Has(c) {
			out = append(out, c)
		}
	}
	return out
}

// ---- subjects (§14.2 allowed_subjects, §14.3) --------------------------------------

var subjectLocalRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// SplitSubject splits "local@https://peer" into its parts.
// canonPeer is the canonical server part of a subject ref: scheme and
// host lower-cased, no trailing slash. Refs are stored canonical and
// compared canonical, so "eng@https://B.example/" and
// "eng@https://b.example" are one subject.
func canonPeer(raw string) string {
	u := normalizeServerURL(raw)
	i := strings.Index(u, "://")
	if i < 0 {
		return u
	}
	rest := u[i+3:]
	host, path := rest, ""
	if j := strings.IndexByte(rest, '/'); j >= 0 {
		host, path = rest[:j], rest[j:]
	}
	return strings.ToLower(u[:i]) + "://" + strings.ToLower(host) + path
}

// CanonicalSubject returns ref with its server part canonical.
func CanonicalSubject(ref string) string {
	at := strings.Index(ref, "@")
	if at <= 0 {
		return ref
	}
	return ref[:at] + "@" + canonPeer(ref[at+1:])
}

func SplitSubject(ref string) (local, peer string, err error) {
	at := strings.Index(ref, "@")
	if at <= 0 || at == len(ref)-1 {
		return "", "", fmt.Errorf("%w: subject must be name@server-url", domain.ErrValidation)
	}
	local, peer = ref[:at], canonPeer(ref[at+1:])
	if !subjectLocalRe.MatchString(local) {
		return "", "", fmt.Errorf("%w: invalid subject name", domain.ErrValidation)
	}
	if err := validateServerURL(peer); err != nil {
		return "", "", err
	}
	return local, peer, nil
}

// subjectAllowed reports whether a trust's allowed_subjects admit
// "<local>@<peer>" of the given kind (patterns user@peer / group@peer with
// '*' on the local part; a pattern names its kind by a "group:" prefix,
// none = user, so a user pattern never admits a group of the same name).
func subjectAllowed(t *domain.TrustedServer, kind, local string) bool {
	if t.AllowedSubjects == nil {
		return true
	}
	for _, p := range t.AllowedSubjects {
		pk := "user"
		if strings.HasPrefix(p, "group:") {
			pk, p = "group", strings.TrimPrefix(p, "group:")
		}
		if pk != kind {
			continue
		}
		at := strings.Index(p, "@")
		if at <= 0 || canonPeer(p[at+1:]) != canonPeer(t.URL) {
			continue
		}
		if globMatch(p[:at], local) {
			return true
		}
	}
	return false
}

func globMatch(pattern, s string) bool {
	if pattern == "*" {
		return true
	}
	if i := strings.Index(pattern, "*"); i >= 0 {
		pre, suf := pattern[:i], pattern[i+1:]
		return len(s) >= len(pre)+len(suf) && strings.HasPrefix(s, pre) && strings.HasSuffix(s, suf)
	}
	return pattern == s
}

// CheckRemoteSubject vets a remote subject a grant or folder ACL row names
// (kind "user" or "group"): the peer must have a live trust (link_groups
// for groups) and the subject must be in its allowed_subjects.
func (s *Service) CheckRemoteSubject(ctx context.Context, kind, ref string) (string, error) {
	local, peer, err := SplitSubject(ref)
	if err != nil {
		return "", err
	}
	if peer == canonPeer(s.baseURL) {
		return "", fmt.Errorf("%w: a remote subject cannot name this server", domain.ErrValidation)
	}
	t, err := s.liveTrust(ctx, peer)
	if err != nil {
		return "", err
	}
	if t == nil || (kind == "group" && t.TrustLevel != domain.TrustLinkGroups) {
		return "", domain.ErrTrustRequired
	}
	if !subjectAllowed(t, kind, local) {
		return "", domain.ErrSubjectNotAllowed
	}
	return local + "@" + peer, nil
}

// remoteSubjectLive is CheckRemoteSubject as a predicate for document
// building: a subject that no longer passes is left out of the control
// state (a narrowed or revoked trust takes effect at once).
func (s *Service) remoteSubjectLive(ctx context.Context, kind, ref string) bool {
	_, err := s.CheckRemoteSubject(ctx, kind, ref)
	return err == nil
}

// RemoteManagerLive reports whether a remote write row of a folder rule
// of vaultID still manages it (SPEC-ENTERPRISE §8.2, LUMI-356): its ref
// passes CheckRemoteSubject (a live trust in its server, link_groups for
// a group, inside allowed_subjects) and the book has an active replica
// link with that server. A severed or revoked link, a mirror (its peer
// never writes), a paused link (it refuses relay) and an expired, revoked
// or narrowed trust do not count.
// A malformed ref is not live; a store failure is an error.
func (s *Service) RemoteManagerLive(ctx context.Context, vaultID uuid.UUID, kind, ref string) (bool, error) {
	local, peer, err := SplitSubject(ref)
	if err != nil || peer == canonPeer(s.baseURL) {
		return false, nil
	}
	t, err := s.liveTrust(ctx, peer)
	if err != nil {
		return false, err
	}
	if t == nil || (kind == "group" && t.TrustLevel != domain.TrustLinkGroups) || !subjectAllowed(t, kind, local) {
		return false, nil
	}
	links, err := s.federations.ListForVault(ctx, vaultID)
	if err != nil {
		return false, err
	}
	for _, f := range links {
		if f.Status == "active" && f.PausedAt == nil && f.Mode != ModeMirror && canonPeer(f.PeerURL) == peer {
			return true, nil
		}
	}
	return false, nil
}

// memberKeyAllowed gates a user@peer member key: allowed unless the peer
// has a trust whose allowed_subjects leave it out (untrusted peers keep
// the pre-E6 behaviour).
func (s *Service) memberKeyAllowed(ctx context.Context, key string) bool {
	local, peer, err := SplitSubject(key)
	if err != nil {
		return true // legacy keys predate the stricter syntax: unchanged
	}
	if peer == s.baseURL {
		return true
	}
	t, err := s.trustFor(ctx, peer)
	if err != nil {
		return false
	}
	if t == nil {
		return true
	}
	return subjectAllowed(t, "user", local)
}

// ---- admin surface (§14.6, §15.1) ---------------------------------------------------

// TrustActor is who acts on a trust (an admin session or token).
type TrustActor struct {
	UserID       *uuid.UUID
	AdminTokenID *uuid.UUID
	IP           string
}

// TrustInput is POST /admin/v1/trusted-servers and PATCH /{id}. On PATCH
// nil fields stay unchanged.
type TrustInput struct {
	URL         string  `json:"url"`
	PublicKey   string  `json:"public_key,omitempty"`  // hex; fetched from the peer when empty
	Fingerprint string  `json:"fingerprint,omitempty"` // what the admin compared out of band
	OrgName     *string `json:"-"`
	TrustLevel  *string `json:"-"`
	// Ceiling: nil unchanged; a pointer to nil clears it (no clamp).
	Ceiling         *[]string   `json:"-"`
	AllowedSubjects *[]string   `json:"-"`
	ExpiresAt       **time.Time `json:"-"`
	// FileQuotaMB (§14.8.8): nil unchanged; a pointer to nil = the server
	// default; 0 = no files from this peer.
	FileQuotaMB **int `json:"-"`
}

// TrustView is a trust as the admin API shows it: fingerprints, never raw
// keys beyond the pinned one's hex.
type TrustView struct {
	ID                  uuid.UUID  `json:"id"`
	URL                 string     `json:"url"`
	PublicKey           string     `json:"public_key"`
	Fingerprint         string     `json:"fingerprint"`
	OrgName             string     `json:"org_name"`
	TrustLevel          string     `json:"trust_level"`
	Ceiling             []string   `json:"ceiling"`
	AllowedSubjects     []string   `json:"allowed_subjects"`
	ExpiresAt           *time.Time `json:"expires_at"`
	Status              string     `json:"status"` // active | expired | revoked
	ApprovedBy          *uuid.UUID `json:"approved_by"`
	ApprovedAt          time.Time  `json:"approved_at"`
	PreviousFingerprint string     `json:"previous_fingerprint,omitempty"`
	PreviousUntil       *time.Time `json:"previous_until,omitempty"`
	PendingFingerprint  string     `json:"unverified_pending_fingerprint,omitempty"` // information only; never pinned by default
	PendingAt           *time.Time `json:"pending_at,omitempty"`
	RotatedAt           *time.Time `json:"rotated_at,omitempty"`
	RevokedAt           *time.Time `json:"revoked_at,omitempty"`
	Links               int        `json:"links"`
	// LinksKeyMismatch counts active links whose row pins another key
	// than the trust: they stay down until a re-pin (shown on approve).
	LinksKeyMismatch int `json:"links_key_mismatch"`
	// FileQuotaMB is the receiver's file quota per link with this peer
	// (null: the server default; 0: no files, §14.8.8).
	FileQuotaMB *int `json:"file_quota_mb"`
}

func (s *Service) view(ctx context.Context, t domain.TrustedServer) TrustView {
	v := TrustView{
		ID: t.ID, URL: t.URL, PublicKey: hex.EncodeToString(t.PublicKey), Fingerprint: Fingerprint(t.PublicKey),
		OrgName: t.OrgName, TrustLevel: t.TrustLevel, ExpiresAt: t.ExpiresAt, ApprovedBy: t.ApprovedBy,
		ApprovedAt: t.ApprovedAt, PreviousUntil: t.PreviousKeyUntil, PendingAt: t.PendingKeyAt,
		RotatedAt: t.RotatedAt, RevokedAt: t.RevokedAt, AllowedSubjects: t.AllowedSubjects,
		FileQuotaMB: t.FileQuotaMB,
	}
	if t.Ceiling != nil {
		v.Ceiling = make([]string, len(t.Ceiling))
		for i, c := range t.Ceiling {
			v.Ceiling[i] = string(c)
		}
	}
	switch {
	case t.RevokedAt != nil:
		v.Status = "revoked"
	case !t.Live(s.now()):
		v.Status = "expired"
	default:
		v.Status = "active"
	}
	if len(t.PreviousKey) > 0 && t.PreviousKeyUntil != nil && s.now().Before(*t.PreviousKeyUntil) {
		v.PreviousFingerprint = Fingerprint(t.PreviousKey)
	}
	if len(t.PendingKey) > 0 {
		v.PendingFingerprint = Fingerprint(t.PendingKey)
	}
	if t.RevokedAt == nil {
		for _, l := range s.linksWithPeer(ctx, t.URL) {
			if l.Status != "active" {
				continue
			}
			v.Links++
			if subtle.ConstantTimeCompare(l.PeerPubKey, t.PublicKey) != 1 &&
				(len(t.PreviousKey) == 0 || subtle.ConstantTimeCompare(l.PeerPubKey, t.PreviousKey) != 1) {
				v.LinksKeyMismatch++
			}
		}
	}
	return v
}

// linksWithPeer lists every link (any vault, role, status) with a peer.
func (s *Service) linksWithPeer(ctx context.Context, peerURL string) []domain.Federation {
	var rows []domain.Federation
	var err error
	if bp, ok := s.federations.(peerLinkLister); ok {
		rows, err = bp.ListByPeer(ctx, peerURL)
	} else if lister, ok := s.federations.(allLinkLister); ok {
		rows, err = lister.ListAll(ctx)
	} else {
		return nil
	}
	if err != nil {
		return nil
	}
	peer := canonPeer(peerURL)
	out := rows[:0]
	for _, r := range rows {
		if canonPeer(r.PeerURL) == peer {
			out = append(out, r)
		}
	}
	return out
}

// peerLinkLister is the indexed lookup of one peer's links (pg).
type peerLinkLister interface {
	ListByPeer(ctx context.Context, peerURL string) ([]domain.Federation, error)
}

// ListTrusts lists every trust (live first).
func (s *Service) ListTrusts(ctx context.Context) ([]TrustView, error) {
	if s.trust == nil {
		return []TrustView{}, nil
	}
	rows, err := s.trust.store.ListTrusted(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]TrustView, 0, len(rows))
	for _, t := range rows {
		out = append(out, s.view(ctx, t))
	}
	return out, nil
}

// GetTrust returns one trust.
func (s *Service) GetTrust(ctx context.Context, id uuid.UUID) (TrustView, error) {
	if s.trust == nil {
		return TrustView{}, domain.ErrNotFound
	}
	t, err := s.trust.store.GetTrusted(ctx, id)
	if err != nil {
		return TrustView{}, err
	}
	return s.view(ctx, t), nil
}

func validCapPattern(c string) bool {
	if c == "*" {
		return true
	}
	if strings.HasSuffix(c, ".*") {
		pre := strings.TrimSuffix(c, "*")
		for _, v := range access.Vocabulary {
			if strings.HasPrefix(string(v), pre) {
				return true
			}
		}
		return false
	}
	for _, v := range access.Vocabulary {
		if string(v) == c {
			return true
		}
	}
	return false
}

func parseCeiling(in []string) (domain.CapabilitySet, error) {
	if in == nil {
		return nil, nil
	}
	if len(in) > len(access.Vocabulary)+8 {
		return nil, fmt.Errorf("%w: ceiling too long", domain.ErrValidation)
	}
	out := domain.CapabilitySet{}
	for _, c := range in {
		if !validCapPattern(c) {
			return nil, fmt.Errorf("%w: unknown capability %q in ceiling", domain.ErrValidation, c)
		}
		out = append(out, domain.Capability(c))
	}
	return out, nil
}

func parseAllowed(in []string, peer string) ([]string, error) {
	if in == nil {
		return nil, nil
	}
	if len(in) > 200 {
		return nil, fmt.Errorf("%w: too many allowed_subjects", domain.ErrValidation)
	}
	out := make([]string, 0, len(in))
	for _, p := range in {
		raw := strings.TrimPrefix(p, "group:")
		at := strings.Index(raw, "@")
		if at <= 0 || canonPeer(raw[at+1:]) != canonPeer(peer) {
			return nil, fmt.Errorf("%w: allowed_subjects entries must be name@%s (or group:name@…)", domain.ErrValidation, peer)
		}
		local := raw[:at]
		if local != "*" && !subjectLocalRe.MatchString(strings.ReplaceAll(local, "*", "x")) {
			return nil, fmt.Errorf("%w: invalid allowed_subjects entry", domain.ErrValidation)
		}
		prefix := ""
		if strings.HasPrefix(p, "group:") {
			prefix = "group:"
		}
		out = append(out, prefix+local+"@"+canonPeer(raw[at+1:]))
	}
	return out, nil
}

// ApproveTrust records an org trust in a peer (§14.2). The key is the
// one the peer serves at /api/federation/identity unless given; either
// way the admin's typed fingerprint must match it (the out-of-band
// comparison is the whole point). Step-up is the caller's (§15.2).
func (s *Service) ApproveTrust(ctx context.Context, a TrustActor, in TrustInput) (TrustView, error) {
	if s.trust == nil {
		return TrustView{}, errors.New("federation: trust not wired")
	}
	if _, err := s.Identity(); err != nil {
		return TrustView{}, err
	}
	url := canonPeer(in.URL)
	if err := s.net.CheckPeerURL(url); err != nil {
		return TrustView{}, err
	}
	if url == s.baseURL {
		return TrustView{}, fmt.Errorf("%w: a server cannot trust itself", domain.ErrValidation)
	}
	if strings.TrimSpace(in.Fingerprint) == "" {
		return TrustView{}, fmt.Errorf("%w: fingerprint is required (compare it with the peer's admin)", domain.ErrValidation)
	}
	var key []byte
	if in.PublicKey != "" {
		k, err := hex.DecodeString(in.PublicKey)
		if err != nil || len(k) != ed25519.PublicKeySize {
			return TrustView{}, fmt.Errorf("%w: public_key must be a hex Ed25519 public key", domain.ErrValidation)
		}
		key = k
	} else {
		ident, err := s.client.Identity(ctx, url)
		if err != nil {
			return TrustView{}, fmt.Errorf("federation: peer identity: %w", err)
		}
		k, err := hex.DecodeString(ident.PublicKey)
		if err != nil || len(k) != ed25519.PublicKeySize || canonPeer(ident.URL) != url {
			return TrustView{}, fmt.Errorf("%w: peer returned an invalid identity", domain.ErrValidation)
		}
		key = k
	}
	if !fingerprintMatches(in.Fingerprint, key) {
		return TrustView{}, domain.ErrFingerprintMismatch
	}
	t := domain.TrustedServer{
		ID: uuid.New(), URL: url, PublicKey: key, TrustLevel: domain.TrustLink,
		ApprovedBy: a.UserID, ApprovedAt: s.now().UTC(),
	}
	if err := applyTrustInput(&t, in, s.now()); err != nil {
		return TrustView{}, err
	}
	if err := s.trust.store.InsertTrusted(ctx, t); err != nil {
		return TrustView{}, err
	}
	s.invalidateTrust(url)
	v := s.view(ctx, t)
	s.trustAudit(ctx, a, domain.ActionFederationTrustApprove, map[string]any{
		"trust_id": t.ID, "url": url, "fingerprint": v.Fingerprint, "trust_level": t.TrustLevel,
		"ceiling": v.Ceiling, "allowed_subjects": t.AllowedSubjects, "expires_at": t.ExpiresAt,
		"links_key_mismatch": v.LinksKeyMismatch,
	})
	s.peerTrustChanged(ctx, url)
	return v, nil
}

func applyTrustInput(t *domain.TrustedServer, in TrustInput, now time.Time) error {
	if in.OrgName != nil {
		name := strings.TrimSpace(*in.OrgName)
		if len([]rune(name)) > 200 {
			return fmt.Errorf("%w: org_name too long", domain.ErrValidation)
		}
		t.OrgName = name
	}
	if in.TrustLevel != nil {
		if *in.TrustLevel != domain.TrustLink && *in.TrustLevel != domain.TrustLinkGroups {
			return fmt.Errorf("%w: trust_level must be link or link_groups", domain.ErrValidation)
		}
		t.TrustLevel = *in.TrustLevel
	}
	if in.Ceiling != nil {
		c, err := parseCeiling(*in.Ceiling)
		if err != nil {
			return err
		}
		t.Ceiling = c
	}
	if in.AllowedSubjects != nil {
		al, err := parseAllowed(*in.AllowedSubjects, t.URL)
		if err != nil {
			return err
		}
		t.AllowedSubjects = al
	}
	if in.ExpiresAt != nil {
		exp := *in.ExpiresAt
		if exp != nil {
			if !exp.After(now) {
				return fmt.Errorf("%w: expires_at must be in the future", domain.ErrValidation)
			}
			u := exp.UTC()
			exp = &u
		}
		t.ExpiresAt = exp
		t.ExpiredAt = nil // a renewal resumes paused links
	}
	if in.FileQuotaMB != nil {
		q := *in.FileQuotaMB
		if q != nil {
			if *q < 0 || *q > 1<<30 {
				return fmt.Errorf("%w: file_quota_mb must be between 0 and 1073741824", domain.ErrValidation)
			}
			v := *q
			q = &v
		}
		t.FileQuotaMB = q
	}
	return nil
}

// UpdateTrust changes a live trust's level, ceiling, subjects, name or
// expiry (renewing an expired trust resumes its links).
func (s *Service) UpdateTrust(ctx context.Context, a TrustActor, id uuid.UUID, in TrustInput) (TrustView, error) {
	if s.trust == nil {
		return TrustView{}, domain.ErrNotFound
	}
	t, err := s.trust.store.GetTrusted(ctx, id)
	if err != nil {
		return TrustView{}, err
	}
	if t.RevokedAt != nil {
		return TrustView{}, fmt.Errorf("%w: trust is revoked", domain.ErrConflict)
	}
	old := s.view(ctx, t)
	if err := applyTrustInput(&t, in, s.now()); err != nil {
		return TrustView{}, err
	}
	if err := s.trust.store.UpdateTrusted(ctx, t); err != nil {
		return TrustView{}, err
	}
	s.invalidateTrust(t.URL)
	v := s.view(ctx, t)
	s.trustAudit(ctx, a, domain.ActionFederationTrustUpdate, map[string]any{
		"trust_id": t.ID, "url": t.URL,
		"old": map[string]any{"trust_level": old.TrustLevel, "ceiling": old.Ceiling, "allowed_subjects": old.AllowedSubjects, "expires_at": old.ExpiresAt, "org_name": old.OrgName, "file_quota_mb": old.FileQuotaMB},
		"new": map[string]any{"trust_level": v.TrustLevel, "ceiling": v.Ceiling, "allowed_subjects": v.AllowedSubjects, "expires_at": v.ExpiresAt, "org_name": v.OrgName, "file_quota_mb": v.FileQuotaMB},
	})
	s.peerTrustChanged(ctx, t.URL)
	return v, nil
}

// RevokeTrust ends a trust (§14.4): every active link with the peer is
// revoked like a per-book revoke (signed notice to followers, live relay
// sessions closed at once, audited), and the peer falls back to no trust.
func (s *Service) RevokeTrust(ctx context.Context, a TrustActor, id uuid.UUID) error {
	if s.trust == nil {
		return domain.ErrNotFound
	}
	t, err := s.trust.store.GetTrusted(ctx, id)
	if err != nil {
		return err
	}
	if t.RevokedAt != nil {
		return fmt.Errorf("%w: trust already revoked", domain.ErrConflict)
	}
	now := s.now().UTC().Truncate(time.Microsecond)
	t.RevokedAt = &now
	if err := s.trust.store.UpdateTrusted(ctx, t); err != nil {
		return err
	}
	s.invalidateTrust(t.URL)
	severed := s.severPeer(ctx, t.URL, "trust_revoked")
	s.trustAudit(ctx, a, domain.ActionFederationTrustRevoke, map[string]any{
		"trust_id": t.ID, "url": t.URL, "links": severed,
	})
	return nil
}

// severPeer revokes every active link with a peer (both roles) and closes
// their sessions. Returns how many links it revoked.
func (s *Service) severPeer(ctx context.Context, peerURL, reason string) int {
	n := 0
	for _, f := range s.linksWithPeer(ctx, peerURL) {
		if f.Status != "active" {
			continue
		}
		at := s.now().UTC().Truncate(time.Microsecond)
		if err := s.federations.UpdateStatus(ctx, f.ID, "revoked", at); err != nil {
			continue
		}
		n++
		if s.relay != nil {
			s.relay.StopLink(f.VaultID, f.PeerURL)
		} else if s.links != nil {
			s.links.ClosePeer(f.VaultID, f.PeerURL)
		}
		if f.Role == "home" && s.baseURL != "" {
			s.notifyRevokedAsync(s.signRevokeNotice(f.VaultID, f.PeerURL, at))
		}
		s.feedFederationChanged(f.VaultID)
		hidden := 0
		if f.Role == "follower" {
			hidden = s.severHide(ctx, f.VaultID)
			s.invalidateVault(f.VaultID)
			if s.feed != nil {
				s.feed.VaultAccessChanged(f.VaultID)
			}
		}
		s.recordAudit(ctx, nil, f.VaultID, domain.ActionFederationRevoke, "", "", map[string]any{
			"kind": "federation", "peer_url": f.PeerURL, "reason": reason, "restricted_hidden": hidden,
		})
	}
	return n
}

// RepinInput is POST /admin/v1/trusted-servers/{id}/repin: the new key
// (hex, required: an unverified pending key is never pinned by default)
// and the fingerprint the admin compared out of band.
type RepinInput struct {
	PublicKey   string `json:"public_key,omitempty"`
	Fingerprint string `json:"fingerprint"`
}

// RepinTrust pins a new key for a trusted peer after a manual comparison
// (§14.4): a key change that was not signed by the pinned key. Every
// link with the peer moves to the new key; no overlap is kept.
func (s *Service) RepinTrust(ctx context.Context, a TrustActor, id uuid.UUID, in RepinInput) (TrustView, error) {
	if s.trust == nil {
		return TrustView{}, domain.ErrNotFound
	}
	t, err := s.trust.store.GetTrusted(ctx, id)
	if err != nil {
		return TrustView{}, err
	}
	if t.RevokedAt != nil {
		return TrustView{}, fmt.Errorf("%w: trust is revoked", domain.ErrConflict)
	}
	// The key is always the one the admin gives: an unverified pending
	// key (anyone may have posted it) is never pinned by default.
	key, err := hex.DecodeString(in.PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return TrustView{}, fmt.Errorf("%w: public_key must be a hex Ed25519 public key", domain.ErrValidation)
	}
	if !fingerprintMatches(in.Fingerprint, key) {
		return TrustView{}, domain.ErrFingerprintMismatch
	}
	if keyRetired(t, key) {
		return TrustView{}, fmt.Errorf("%w: this key was retired; a peer gets a new key, never an old one", domain.ErrValidation)
	}
	oldFP := Fingerprint(t.PublicKey)
	if subtle.ConstantTimeCompare(t.PublicKey, key) != 1 {
		t.RetiredKeys = retire(t.RetiredKeys, t.PublicKey)
	}
	t.PublicKey = key
	t.PreviousKey, t.PreviousKeyUntil = nil, nil
	t.PendingKey, t.PendingKeyAt = nil, nil
	now := s.now().UTC()
	t.RotatedAt = &now
	if err := s.trust.store.UpdateTrusted(ctx, t); err != nil {
		return TrustView{}, err
	}
	s.invalidateTrust(t.URL)
	moved := int64(0)
	if s.trust.repin != nil {
		moved, _ = s.trust.repin.RepinLinks(ctx, t.URL, nil, key)
	}
	s.trustAudit(ctx, a, domain.ActionFederationTrustRepin, map[string]any{
		"trust_id": t.ID, "url": t.URL, "old_fingerprint": oldFP, "fingerprint": Fingerprint(key), "links": moved,
	})
	s.closePeerSessions(ctx, t.URL) // sessions authenticated with the old key end
	return s.view(ctx, t), nil
}

// ApplyRotation handles a peer's key-rotation notice (§14.4). A notice
// signed by the pinned key moves the trust (and the peer's links) to the
// new key and keeps the old one for RotationOverlap. A notice not signed
// by the pinned key is refused; when it proves possession of the new key
// it is kept as pending_key for a manual re-pin (audited). For a peer
// without a trust the link keys play the pinned key's part (no overlap).
func (s *Service) ApplyRotation(ctx context.Context, n RotationNotice) error {
	return s.ApplyRotationLimited(ctx, n, nil)
}

// ApplyRotationLimited is ApplyRotation with a budget for unverified
// notices: allowUnverified is charged only when a notice is not signed
// by the pinned key (the pending-key branch), so junk naming a peer
// never starves that peer's real, signed rotation.
func (s *Service) ApplyRotationLimited(ctx context.Context, n RotationNotice, allowUnverified func(url string) bool) error {
	charged := false
	url := canonPeer(n.URL)
	charge := func() bool {
		charged = true
		return allowUnverified == nil || allowUnverified(url)
	}
	err := s.applyRotation(ctx, n, charge)
	if errors.Is(err, errRotateClosed) {
		return err
	}
	if errors.Is(err, errUnknownPeer) || errors.Is(err, errRotateMalformed) {
		// No lookup was made and no per-URL budget is keyed by junk; the
		// answer is the one every refused notice gets.
		return fmt.Errorf("%w: rotation not signed by the pinned key", domain.ErrForbidden)
	}
	// Every notice that did not verify spends the budget, once; a signed
	// one never does, so no flood (per caller or per named peer) can keep
	// a peer's real rotation out.
	if err != nil && !charged && !charge() {
		return errRotateLimited
	}
	return err
}

// applyRotation is ApplyRotation; charge is asked before a notice not
// signed by the pinned key may write anything (the unverified key).
func (s *Service) applyRotation(ctx context.Context, n RotationNotice, charge func() bool) error {
	url := canonPeer(n.URL)
	refused := fmt.Errorf("%w: rotation not signed by the pinned key", domain.ErrForbidden)
	if validateServerURL(url) != nil || url == s.baseURL {
		return refused
	}
	// Shape before anything about the peer: a malformed notice answers
	// the same whether this server knows the URL or not (no oracle).
	newKey, err := hex.DecodeString(n.NewKey)
	if err != nil || len(newKey) != ed25519.PublicKeySize {
		return errRotateMalformed
	}
	sig, err := hex.DecodeString(n.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errRotateMalformed
	}
	// In memory first: a URL with no trust and no link is refused with
	// no database lookup; a server with neither answers 404.
	known, anyPeer, indexed, err := s.peerKnown(ctx, url)
	if err != nil {
		return err
	}
	if indexed && !anyPeer {
		return errRotateClosed
	}
	if !known {
		return errUnknownPeer
	}
	msg := RotateMessage(url, hex.EncodeToString(newKey), n.NotBefore)
	now := s.now().UTC()
	t, err := s.trustFor(ctx, url)
	if err != nil {
		return err
	}
	if t != nil && s.trust != nil {
		fresh, err := s.trust.store.GetTrusted(ctx, t.ID)
		if err != nil {
			return err
		}
		if subtle.ConstantTimeCompare(fresh.PublicKey, newKey) == 1 {
			// A replay of the applied rotation (signed by a key rotated
			// away from) is idempotent; naming the pinned key without
			// that signature learns nothing.
			for _, k := range fresh.RetiredKeys {
				if len(k) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(k), msg, sig) {
					return nil
				}
			}
			return refused
		}
		if keyRetired(fresh, newKey) {
			// A replayed older rotation: the key was rotated away from.
			return refused
		}
		if !ed25519.Verify(ed25519.PublicKey(fresh.PublicKey), msg, sig) {
			if !charge() {
				return errRotateLimited
			}
			// Anyone can post here. A key that proves its own possession is
			// recorded once, unverified, for the admin's information: it is
			// never overwritten by a later notice and never pinned from
			// here (a re-pin takes a key the admin compared out of band).
			proof, perr := hex.DecodeString(n.Proof)
			if fresh.PendingKey == nil && perr == nil && len(proof) == ed25519.SignatureSize &&
				ed25519.Verify(ed25519.PublicKey(newKey), msg, proof) {
				fresh.PendingKey, fresh.PendingKeyAt = newKey, &now
				if s.trust.store.UpdateTrusted(ctx, fresh) == nil {
					s.invalidateTrust(url)
					s.trustAudit(ctx, TrustActor{}, domain.ActionFederationTrustKeyRefused, map[string]any{
						"trust_id": fresh.ID, "url": url, "fingerprint": Fingerprint(newKey),
					})
				}
			}
			return refused
		}
		// The old key stays valid for RotationOverlap from acceptance
		// (§14.4: 7 days), whatever not_before says.
		until := now.Add(RotationOverlap)
		old := fresh.PublicKey
		fresh.RetiredKeys = retire(fresh.RetiredKeys, old)
		fresh.PreviousKey, fresh.PreviousKeyUntil = old, &until
		fresh.PublicKey = newKey
		fresh.PendingKey, fresh.PendingKeyAt = nil, nil
		fresh.RotatedAt = &now
		if err := s.trust.store.UpdateTrusted(ctx, fresh); err != nil {
			return err
		}
		s.invalidateTrust(url)
		moved := int64(0)
		if s.trust.repin != nil {
			moved, _ = s.trust.repin.RepinLinks(ctx, url, old, newKey)
		}
		s.trustAudit(ctx, TrustActor{}, domain.ActionFederationTrustRotate, map[string]any{
			"trust_id": fresh.ID, "url": url, "old_fingerprint": Fingerprint(old),
			"fingerprint": Fingerprint(newKey), "overlap_until": until, "links": moved,
		})
		return nil
	}
	// Untrusted peer: each link pinned to the signing key follows it.
	var signer []byte
	for _, l := range s.linksWithPeer(ctx, url) {
		if len(l.PeerPubKey) == ed25519.PublicKeySize && ed25519.Verify(ed25519.PublicKey(l.PeerPubKey), msg, sig) {
			signer = l.PeerPubKey
			break
		}
	}
	if signer == nil || s.trust == nil || s.trust.repin == nil {
		return refused
	}
	moved, err := s.trust.repin.RepinLinks(ctx, url, signer, newKey)
	if err != nil {
		return err
	}
	s.recordAudit(ctx, nil, uuid.Nil, domain.ActionFederationTrustRotate, "", "", map[string]any{
		"url": url, "old_fingerprint": Fingerprint(signer), "fingerprint": Fingerprint(newKey), "links": moved, "trusted": false,
	})
	return nil
}

// ExpireTrusts applies trust expiry (§14.2): links with an expired peer
// pause (their sessions close and no new one opens) until the trust is
// renewed; each expiry is audited once. Called periodically.
func (s *Service) ExpireTrusts(ctx context.Context) {
	if s.trust == nil {
		return
	}
	rows, err := s.trust.store.ListTrusted(ctx)
	if err != nil {
		return
	}
	now := s.now().UTC()
	for _, t := range rows {
		if t.RevokedAt != nil || t.ExpiresAt == nil || now.Before(*t.ExpiresAt) || t.ExpiredAt != nil {
			continue
		}
		t.ExpiredAt = &now
		if err := s.trust.store.UpdateTrusted(ctx, t); err != nil {
			continue
		}
		s.invalidateTrust(t.URL)
		s.closePeerSessions(ctx, t.URL)
		s.trustAudit(ctx, TrustActor{}, domain.ActionFederationTrustExpire, map[string]any{
			"trust_id": t.ID, "url": t.URL, "expires_at": t.ExpiresAt,
		})
	}
}

// RunTrustMonitor runs ExpireTrusts and SweepSevered every interval
// (first at once: the boot sweep) until ctx ends.
func (s *Service) RunTrustMonitor(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		s.ExpireTrusts(ctx)
		// Kept replicas whose link ended (also by a CLI promote or a
		// crash mid-sever) drop home's restricted notes; the first tick
		// is the boot sweep.
		s.SweepSevered(ctx)
		s.purgeParked(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// closePeerSessions closes every live session with a peer (all vaults);
// follower loops redial and meet the gate.
func (s *Service) closePeerSessions(ctx context.Context, peerURL string) {
	if s.links == nil {
		return
	}
	for _, f := range s.linksWithPeer(ctx, peerURL) {
		s.links.ClosePeer(f.VaultID, f.PeerURL)
	}
}

// peerTrustChanged re-evaluates everything a trust shapes for a peer: the
// control documents of the books linked with it (allowed subjects,
// remote groups) and the live ceilings of its sessions.
func (s *Service) peerTrustChanged(ctx context.Context, peerURL string) {
	seen := map[uuid.UUID]bool{}
	for _, f := range s.linksWithPeer(ctx, peerURL) {
		if f.Status != "active" || seen[f.VaultID] {
			continue
		}
		seen[f.VaultID] = true
		if f.Role == "home" {
			s.ControlChanged(f.VaultID)
		} else {
			s.invalidateVault(f.VaultID)
			if s.feed != nil {
				s.feed.VaultAccessChanged(f.VaultID)
			}
		}
		if s.links != nil {
			s.links.RefreshCaps(f.VaultID, peerURL)
		}
	}
	if s.TrustPaused(ctx, peerURL) {
		s.closePeerSessions(ctx, peerURL)
	}
}

func (s *Service) trustAudit(ctx context.Context, a TrustActor, action string, payload map[string]any) {
	if a.AdminTokenID != nil {
		payload["admin_token_id"] = *a.AdminTokenID
	}
	entry := domain.AuditEntry{Action: action, CreatedAt: s.now()}
	if a.UserID != nil && *a.UserID != uuid.Nil {
		entry.UserID = a.UserID
	}
	if a.IP != "" {
		ip := a.IP
		entry.IP = &ip
	}
	if b, err := marshalPayload(payload); err == nil {
		entry.Payload = b
	}
	_ = s.audit.Record(context.WithoutCancel(ctx), entry)
}

// ---- own key rotation (§14.4, sending side) -------------------------------------------

// KeyRotator persists a new server keypair (*pg.ServerKeyStore).
type KeyRotator interface {
	SetServerKey(ctx context.Context, pub, priv []byte) error
}

// RotationResult is one peer's answer to a rotation announcement.
type RotationResult struct {
	Peer  string `json:"peer"`
	Error string `json:"error,omitempty"`
}

// PeerURLs lists every peer this server has an active link or a live
// trust with.
func (s *Service) PeerURLs(ctx context.Context) []string {
	set := map[string]bool{}
	if lister, ok := s.federations.(allLinkLister); ok {
		if rows, err := lister.ListAll(ctx); err == nil {
			for _, r := range rows {
				if r.Status == "active" {
					set[r.PeerURL] = true
				}
			}
		}
	}
	if s.trust != nil {
		if rows, err := s.trust.store.ListTrusted(ctx); err == nil {
			for _, t := range rows {
				if t.RevokedAt == nil {
					set[t.URL] = true
				}
			}
		}
	}
	out := make([]string, 0, len(set))
	for u := range set {
		out = append(out, u)
	}
	return out
}

// RotateKey mints a new server key, announces it to every peer signed by
// the current key (peers keep both for RotationOverlap) and persists it.
// The running server keeps signing with the old key until it restarts
// (CLI use); peers accept either during the overlap.
func (s *Service) RotateKey(ctx context.Context, store KeyRotator) (string, []RotationResult, error) {
	if _, err := s.Identity(); err != nil {
		return "", nil, err
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return "", nil, err
	}
	nb := s.now().Unix()
	msg := RotateMessage(s.baseURL, hex.EncodeToString(pub), nb)
	n := RotationNotice{
		URL: s.baseURL, NewKey: hex.EncodeToString(pub), NotBefore: nb,
		Sig:   hex.EncodeToString(ed25519.Sign(s.priv, msg)),
		Proof: hex.EncodeToString(ed25519.Sign(priv, msg)),
	}
	results := s.announceAll(ctx, s.PeerURLs(ctx), n)
	if err := store.SetServerKey(ctx, pub, priv); err != nil {
		return "", results, err
	}
	s.recordAudit(ctx, nil, uuid.Nil, domain.ActionFederationTrustRotate, "", "", map[string]any{
		"self": true, "old_fingerprint": Fingerprint(s.pub), "fingerprint": Fingerprint(pub), "peers": len(results),
	})
	return Fingerprint(pub), results, nil
}

// maxRetiredKeys bounds the retired-key list of a trust.
const maxRetiredKeys = 32

func keyRetired(t domain.TrustedServer, key []byte) bool {
	if len(t.PreviousKey) > 0 && subtle.ConstantTimeCompare(t.PreviousKey, key) == 1 {
		return true
	}
	for _, k := range t.RetiredKeys {
		if subtle.ConstantTimeCompare(k, key) == 1 {
			return true
		}
	}
	return false
}

func retire(list [][]byte, key []byte) [][]byte {
	if len(key) == 0 {
		return list
	}
	for _, k := range list {
		if subtle.ConstantTimeCompare(k, key) == 1 {
			return list
		}
	}
	list = append(list, key)
	if len(list) > maxRetiredKeys {
		list = list[len(list)-maxRetiredKeys:]
	}
	return list
}

// errRotateRetry marks a rotation notice a peer did not take for now (rate
// limited, unavailable, unreachable): worth sending again.
var errRotateRetry = errors.New("federation: rotation notice not delivered, retry")

// Rotation announce retries (vars for tests): rotations are push-only,
// so a peer that answered 429 or was down gets the notice again.
var (
	rotateAttempts = 4
	rotateBackoff  = 30 * time.Second
	rotateSleep    = func(ctx context.Context, d time.Duration) error {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
			return nil
		}
	}
)

func (s *Service) announceRotation(ctx context.Context, peer string, n RotationNotice) error {
	delay := rotateBackoff
	var err error
	for attempt := 0; attempt < rotateAttempts; attempt++ {
		if attempt > 0 {
			if serr := rotateSleep(ctx, delay); serr != nil {
				return err
			}
			delay *= 2
		}
		if err = s.client.AnnounceRotation(ctx, peer, n); err == nil || !errors.Is(err, errRotateRetry) {
			return err
		}
	}
	return err
}

// errRotateLimited refuses unverified rotation notices past budget. It
// answers exactly like any refused notice (403 forbidden): a distinct
// status would tell a caller which URLs this server knows (the budget is
// charged only for known peers).
var errRotateMalformed = errors.New("federation: malformed rotation notice")

var errRotateLimited = fmt.Errorf("%w: rotation not signed by the pinned key", domain.ErrForbidden)

// rotateWorkers bounds concurrent rotation announces: one slow or rate
// limited peer (retried with backoff) does not hold up the others.
var rotateWorkers = 8

// announceAll sends the notice to every peer through a bounded pool and
// returns one outcome per peer, in the peers' order.
func (s *Service) announceAll(ctx context.Context, peers []string, n RotationNotice) []RotationResult {
	results := make([]RotationResult, len(peers))
	jobs := make(chan int)
	var wg sync.WaitGroup
	workers := min(rotateWorkers, len(peers))
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				r := RotationResult{Peer: peers[i]}
				if err := s.announceRotation(ctx, peers[i], n); err != nil {
					r.Error = err.Error()
				}
				results[i] = r
			}
		}()
	}
	for i := range peers {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	return results
}
