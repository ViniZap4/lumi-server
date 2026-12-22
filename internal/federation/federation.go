// Package federation implements v3 Phase F1: server identity (Ed25519
// keypair), federation invites, and the home↔follower handshake that binds a
// vault to a peer server. Content-plane relay is F2; the signed control
// plane is F3. See SPEC-V3.md "Federation".
package federation

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/audit"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/vaults"
)

// acceptMessagePrefix versions the signed handshake payload. The follower
// signs prefix|token|follower_url with its private key; home verifies with
// the public key presented in the same request. The signature proves the
// accepting party controls the private key it is enrolling — the invite
// token (high-entropy, single-use, out-of-band) is what proves authorisation.
const acceptMessagePrefix = "lumi-federation-accept-v1"

// acceptMessagePrefixV2 also signs the link mode, so a replica invite
// cannot be replayed as a mirror one or the other way round (§A3). Home
// accepts v1 signatures only for replica invites.
const acceptMessagePrefixV2 = "lumi-federation-accept-v2"

// InviteTTLDefault bounds how long a federation invite stays usable.
const InviteTTLDefault = 7 * 24 * time.Hour

// AcceptMessage builds the canonical byte string both sides sign/verify.
func AcceptMessage(token, followerURL string) []byte {
	return []byte(acceptMessagePrefix + "|" + token + "|" + followerURL)
}

// AcceptMessageV2 is the v2 accept payload: v1 plus the link mode.
func AcceptMessageV2(token, followerURL, mode string) []byte {
	return []byte(acceptMessagePrefixV2 + "|" + token + "|" + followerURL + "|" + mode)
}

// ---- storage boundaries ------------------------------------------------------

type KeyStore interface {
	Get(ctx context.Context) (pub, priv []byte, err error)
	Insert(ctx context.Context, pub, priv []byte) error
}

type FederationRepo interface {
	Insert(ctx context.Context, f domain.Federation) (domain.Federation, error)
	Get(ctx context.Context, id uuid.UUID) (domain.Federation, error)
	ListForVault(ctx context.Context, vaultID uuid.UUID) ([]domain.Federation, error)
	ListActiveByRole(ctx context.Context, role string) ([]domain.Federation, error)
	GetActiveByVaultAndPeer(ctx context.Context, vaultID uuid.UUID, peerURL string) (domain.Federation, error)
	UpdateStatus(ctx context.Context, id uuid.UUID, status string, at time.Time) error
}

type InviteRepo interface {
	Create(ctx context.Context, inv domain.FederationInvite) error
	Get(ctx context.Context, token string) (domain.FederationInvite, error)
	// Accept uses the invite and stores the link it makes, both or
	// neither: may is asked while the invite, its book and its author's
	// account are held, with a context that reads on the write's own
	// connection. domain.ErrForbidden when the invite was used or
	// revoked meanwhile or may says no, ErrConflict when the book already
	// has a link with that peer.
	Accept(ctx context.Context, token string, link domain.Federation, may func(context.Context) (bool, error)) error
	Revoke(ctx context.Context, token string, at time.Time) error
	ListForVault(ctx context.Context, vaultID uuid.UUID) ([]domain.FederationInvite, error)
}

type VaultLookup interface {
	GetByID(ctx context.Context, id uuid.UUID) (domain.Vault, error)
}

// VaultCreator provisions the local replica vault when this server joins a
// federation as follower. Implemented by *vaults.Service.
type VaultCreator interface {
	Create(ctx context.Context, in vaults.CreateInput) (domain.Vault, error)
}

// HomeClient talks to peer servers: to home during join and relay setup,
// and (as home) to a follower to deliver a revocation notice.
// Implemented by httpClient; faked in tests.
type HomeClient interface {
	Identity(ctx context.Context, homeURL string) (Identity, error)
	Accept(ctx context.Context, homeURL string, req AcceptRequest) (AcceptResponse, error)
	// SyncChallenge returns a relay nonce, or *RevokedError when home
	// reports the link revoked.
	SyncChallenge(ctx context.Context, homeURL string, req ChallengeRequest) (nonce string, err error)
	// NotifyRevoked delivers a revocation notice to a follower.
	NotifyRevoked(ctx context.Context, followerURL string, n RevokeNotice) error
	// AnnounceRotation tells a peer about this server's new key (§14.4).
	AnnounceRotation(ctx context.Context, peerURL string, n RotationNotice) error
}

// ChallengeRequest is the sync-challenge payload. TS/Sig are the optional
// status proof (StatusProofMessage signed by the follower key) that lets
// home answer 410 + RevokeNotice instead of a uniform 403.
type ChallengeRequest struct {
	VaultID uuid.UUID `json:"vault_id"`
	PeerURL string    `json:"peer_url"`
	TS      int64     `json:"ts,omitempty"`
	Sig     string    `json:"sig,omitempty"`
}

// ---- wire shapes (shared by handlers and client) ------------------------------

// Identity is the public identity of a server.
type Identity struct {
	URL       string `json:"url"`
	PublicKey string `json:"public_key"` // hex-encoded Ed25519 public key
}

// AcceptRequest is the server-to-server accept payload.
type AcceptRequest struct {
	Token           string `json:"token"`
	FollowerURL     string `json:"follower_url"`
	FollowerPubKey  string `json:"follower_pubkey"` // hex
	Signature       string `json:"signature"`       // hex, over AcceptMessage (v1) or AcceptMessageV2
	JurisdictionOpt string `json:"jurisdiction,omitempty"`
	// Mode, when set, means the signature is over AcceptMessageV2 with
	// this mode. v1 followers leave it empty.
	Mode string `json:"mode,omitempty"`
}

// AcceptResponse is home's answer: the vault being federated + home identity.
type AcceptResponse struct {
	Vault VaultInfo `json:"vault"`
	Home  Identity  `json:"home"`
	// Mode and SeverPolicy come from home's invite row (v2 homes).
	Mode        string `json:"mode,omitempty"`
	SeverPolicy string `json:"sever_policy,omitempty"`
	// Publish is the owner's publish consent of a publish mirror (M3).
	Publish *PublishPolicy `json:"publish,omitempty"`
}

type VaultInfo struct {
	ID   uuid.UUID `json:"id"`
	Slug string    `json:"slug"`
	Name string    `json:"name"`
}

// ---- service -------------------------------------------------------------------

type Service struct {
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey

	federations FederationRepo
	invites     InviteRepo
	vaults      VaultLookup
	creator     VaultCreator
	client      HomeClient
	audit       audit.Recorder
	baseURL     string
	relay       LinkController
	now         func() time.Time
	swept       sweptVaults
	net         NetPolicy
	operators   OperatorChecker
	inviters    InviterChecker

	// F3 control plane (nil = disabled).
	control       *ControlPlaneDeps
	renamer       VaultRenamer
	resolverCache *resolverCache
	controlLocks  sync.Map // vaultID -> *sync.Mutex (RebuildControlState)

	feed Feed

	// One-way mirrors (mirror.go).
	mirrors      MirrorStore
	deleter      VaultDeleter
	mirrorCache  *mirrorCache
	violationsMu sync.Mutex
	violations   map[string][]time.Time

	// M2 (mirror_ops.go): erasure SLA alerting and integrity bookkeeping.
	erasureSLA   time.Duration
	erasureMu    sync.Mutex
	erasureAlert map[uuid.UUID]time.Time // link id → last alert
	links        *Links

	// E6 org trust (trust.go); nil = disabled.
	trust *trustState
	// users resolves local usernames (SubjectRefs); folderChanged is told
	// when a followed book's signed folders change.
	users         UserGetter
	folderChanged func(vaultID uuid.UUID)
	// peerIdx: every trusted or linked peer URL (peerindex.go).
	peerIdx peerIndex
	// parked keeps hidden notes' histories pending (park.go); nil = off.
	parked ParkStore
	// held: held folders when the replicated store has no column (held.go).
	held heldMem
}

// Feed is the account-feed surface the federation layer publishes to
// (implemented by *feed.Broker). Must not block.
type Feed interface {
	VaultUpdated(vaultID uuid.UUID, fields ...string)
	VaultAccessChanged(vaultID uuid.UUID)
}

// SetFeed wires the account feed; nil disables.
func (s *Service) SetFeed(f Feed) { s.feed = f }

func (s *Service) feedFederationChanged(vaultID uuid.UUID) {
	if s.feed != nil {
		s.feed.VaultUpdated(vaultID, "federation")
	}
}

// PublicKeyHex is this server's Ed25519 public key, hex-encoded (the same
// encoding as GET /api/federation/identity). Available without a public
// base URL, for GET /api/info.
func (s *Service) PublicKeyHex() string { return hex.EncodeToString(s.pub) }

type Deps struct {
	Keys        KeyStore
	Federations FederationRepo
	Invites     InviteRepo
	Vaults      VaultLookup
	Creator     VaultCreator
	Client      HomeClient // nil → default HTTP client
	Audit       audit.Recorder
	BaseURL     string // LUMI_PUBLIC_BASE_URL; empty disables federation endpoints
	// Net is the outbound peer-connection policy (zero value = strict:
	// https only, public addresses only).
	Net NetPolicy
	// Operators decides who may make this server join a remote vault
	// (an operator-to-operator trust decision, SPEC-V3). nil = nobody.
	Operators OperatorChecker
	// Inviters decides whether the person behind an invite may still
	// federate the book when it is accepted (inviter.go). nil = nobody.
	Inviters InviterChecker
}

// OperatorChecker reports whether a local user is a server operator,
// i.e. allowed to federate this server with a remote home (Join).
type OperatorChecker interface {
	IsOperator(ctx context.Context, userID uuid.UUID) (bool, error)
}

// NewService loads (or mints, on first boot) the server keypair and wires the
// federation service.
func NewService(ctx context.Context, d Deps) (*Service, error) {
	if d.Keys == nil || d.Federations == nil || d.Invites == nil || d.Vaults == nil {
		return nil, errors.New("federation.NewService: missing dependency")
	}
	if d.Audit == nil {
		d.Audit = audit.Noop{}
	}
	pub, priv, err := loadOrCreateKeys(ctx, d.Keys)
	if err != nil {
		return nil, err
	}
	svc := &Service{
		pub:          pub,
		priv:         priv,
		federations:  d.Federations,
		invites:      d.Invites,
		vaults:       d.Vaults,
		creator:      d.Creator,
		client:       d.Client,
		audit:        d.Audit,
		baseURL:      strings.TrimRight(d.BaseURL, "/"),
		now:          time.Now,
		net:          d.Net,
		operators:    d.Operators,
		inviters:     d.Inviters,
		mirrorCache:  newMirrorCache(),
		violations:   map[string][]time.Time{},
		erasureAlert: map[uuid.UUID]time.Time{},
	}
	if svc.client == nil {
		svc.client = newHTTPClient(d.Net)
	}
	return svc, nil
}

func loadOrCreateKeys(ctx context.Context, store KeyStore) (ed25519.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := store.Get(ctx)
	if err == nil {
		if len(pub) != ed25519.PublicKeySize || len(priv) != ed25519.PrivateKeySize {
			return nil, nil, fmt.Errorf("federation: stored keypair has invalid size (%d/%d)", len(pub), len(priv))
		}
		return ed25519.PublicKey(pub), ed25519.PrivateKey(priv), nil
	}
	if !errors.Is(err, domain.ErrNotFound) {
		return nil, nil, err
	}
	newPub, newPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("federation: generate keypair: %w", err)
	}
	if err := store.Insert(ctx, newPub, newPriv); err != nil {
		return nil, nil, err
	}
	// Re-read: a concurrent first boot may have won the id=1 insert race;
	// both replicas must end up using the same key.
	pub, priv, err = store.Get(ctx)
	if err != nil {
		return nil, nil, err
	}
	return ed25519.PublicKey(pub), ed25519.PrivateKey(priv), nil
}

// Identity returns this server's public identity. Requires BaseURL.
func (s *Service) Identity() (Identity, error) {
	if s.baseURL == "" {
		return Identity{}, fmt.Errorf("%w: LUMI_PUBLIC_BASE_URL must be set for federation", domain.ErrValidation)
	}
	return Identity{URL: s.baseURL, PublicKey: hex.EncodeToString(s.pub)}, nil
}

// ---- invites (home side) -------------------------------------------------------

type CreateInviteInput struct {
	VaultID       uuid.UUID
	Actor         uuid.UUID
	ServerURLHint string
	ExpiresAt     time.Time
	// Mode is ModeReplica (default) or ModeMirror. SeverPolicy is
	// SeverKeep (default) or SeverPurge.
	Mode        string
	SeverPolicy string
	// Publish makes a publish mirror (M3): mirror mode only. The caller
	// must hold vault.manage as well as vault.federate (handler).
	Publish       *PublishPolicy
	IP, UserAgent string
}

func (s *Service) CreateInvite(ctx context.Context, in CreateInviteInput) (domain.FederationInvite, error) {
	if s.baseURL == "" {
		return domain.FederationInvite{}, fmt.Errorf("%w: LUMI_PUBLIC_BASE_URL must be set for federation", domain.ErrValidation)
	}
	if in.ServerURLHint != "" {
		if err := s.net.CheckPeerURL(normalizeServerURL(in.ServerURLHint)); err != nil {
			return domain.FederationInvite{}, err
		}
	}
	if _, err := s.vaults.GetByID(ctx, in.VaultID); err != nil {
		return domain.FederationInvite{}, err
	}
	expires := in.ExpiresAt
	if expires.IsZero() {
		expires = s.now().Add(InviteTTLDefault)
	}
	if !expires.After(s.now()) {
		return domain.FederationInvite{}, fmt.Errorf("%w: expires_at must be in the future", domain.ErrValidation)
	}
	if last := s.now().Add(InviteTTLMax); expires.After(last) {
		expires = last
	}
	mode := in.Mode
	if mode == "" {
		mode = ModeReplica
	}
	if mode != ModeReplica && mode != ModeMirror {
		return domain.FederationInvite{}, fmt.Errorf("%w: mode must be replica or mirror", domain.ErrValidation)
	}
	var publish *PublishPolicy
	if in.Publish != nil {
		if mode != ModeMirror {
			return domain.FederationInvite{}, fmt.Errorf("%w: publish requires mode mirror", domain.ErrValidation)
		}
		p, err := in.Publish.Normalize()
		if err != nil {
			return domain.FederationInvite{}, err
		}
		publish = &p
	}
	policy := in.SeverPolicy
	if policy == "" {
		policy = SeverKeep
		if publish != nil {
			policy = SeverPurge // D7 (a): publish mirrors purge on revoke
		}
	}
	if policy != SeverKeep && policy != SeverPurge {
		return domain.FederationInvite{}, fmt.Errorf("%w: sever_policy must be keep or purge", domain.ErrValidation)
	}
	if mode == ModeReplica && policy != SeverKeep {
		return domain.FederationInvite{}, fmt.Errorf("%w: sever_policy applies to mirrors only", domain.ErrValidation)
	}
	inv := domain.FederationInvite{
		Mode:          mode,
		SeverPolicy:   policy,
		Publish:       MarshalPublish(publish),
		Token:         newToken(),
		VaultID:       in.VaultID,
		InviterUserID: in.Actor,
		ServerURLHint: normalizeServerURL(in.ServerURLHint),
		ExpiresAt:     expires.UTC(),
		CreatedAt:     s.now().UTC(),
	}
	if err := s.invites.Create(ctx, inv); err != nil {
		return domain.FederationInvite{}, err
	}
	s.recordAudit(ctx, &in.Actor, in.VaultID, domain.ActionFederationInvite, in.IP, in.UserAgent, map[string]any{
		"vault_id":        in.VaultID,
		"server_url_hint": inv.ServerURLHint,
		"expires_at":      inv.ExpiresAt,
		"mode":            inv.Mode,
		"sever_policy":    inv.SeverPolicy,
		"publish":         publish,
	})
	return inv, nil
}

func (s *Service) ListInvites(ctx context.Context, vaultID uuid.UUID) ([]domain.FederationInvite, error) {
	return s.invites.ListForVault(ctx, vaultID)
}

func (s *Service) RevokeInvite(ctx context.Context, vaultID uuid.UUID, token string, actor uuid.UUID, ip, ua string) error {
	inv, err := s.invites.Get(ctx, token)
	if err != nil {
		return err
	}
	if inv.VaultID != vaultID {
		return domain.ErrNotFound
	}
	if err := s.invites.Revoke(ctx, token, s.now().UTC()); err != nil {
		return err
	}
	s.recordAudit(ctx, &actor, vaultID, domain.ActionFederationRevoke, ip, ua, map[string]any{
		"kind":     "invite",
		"vault_id": vaultID,
	})
	return nil
}

// ---- accept (home side, server-to-server) --------------------------------------

// Accept validates a follower's signed handshake and records the federation.
// Unauthenticated by design: the single-use high-entropy token authorises,
// the Ed25519 signature binds the enrolled key to the request.
//
// It ends within acceptTimeout, waiting for a connection and for the book
// included: nobody signs in to ask, so nobody may keep the pool waiting.
func (s *Service) Accept(ctx context.Context, req AcceptRequest) (AcceptResponse, error) {
	bounded, cancel := context.WithTimeout(ctx, acceptTimeout)
	defer cancel()
	resp, err := s.accept(bounded, req)
	if err != nil && errors.Is(bounded.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
		return AcceptResponse{}, errAcceptBusy
	}
	return resp, err
}

// acceptTimeout bounds one accept; a variable for the tests.
var acceptTimeout = 10 * time.Second

var errAcceptBusy = &domain.CodedError{Status: http.StatusServiceUnavailable, Code: "unavailable",
	Detail: "the server is busy; try the invite again"}

func (s *Service) accept(ctx context.Context, req AcceptRequest) (AcceptResponse, error) {
	ident, err := s.Identity()
	if err != nil {
		return AcceptResponse{}, err
	}
	followerURL := normalizeServerURL(req.FollowerURL)
	if err := s.net.CheckPeerURL(followerURL); err != nil {
		return AcceptResponse{}, err
	}
	if followerURL == s.baseURL {
		return AcceptResponse{}, fmt.Errorf("%w: a server cannot federate with itself", domain.ErrValidation)
	}
	pubKey, err := hex.DecodeString(req.FollowerPubKey)
	if err != nil || len(pubKey) != ed25519.PublicKeySize {
		return AcceptResponse{}, fmt.Errorf("%w: follower_pubkey must be a hex Ed25519 public key", domain.ErrValidation)
	}
	sig, err := hex.DecodeString(req.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return AcceptResponse{}, fmt.Errorf("%w: signature must be a hex Ed25519 signature", domain.ErrValidation)
	}
	// v1 followers sign without a mode; v2 followers sign the mode they
	// were asked to join as.
	signedMode := ""
	switch req.Mode {
	case "":
		if !ed25519.Verify(ed25519.PublicKey(pubKey), AcceptMessage(req.Token, followerURL), sig) {
			return AcceptResponse{}, fmt.Errorf("%w: signature verification failed", domain.ErrForbidden)
		}
	case ModeReplica, ModeMirror:
		if !ed25519.Verify(ed25519.PublicKey(pubKey), AcceptMessageV2(req.Token, followerURL, req.Mode), sig) {
			return AcceptResponse{}, fmt.Errorf("%w: signature verification failed", domain.ErrForbidden)
		}
		signedMode = req.Mode
	default:
		return AcceptResponse{}, fmt.Errorf("%w: mode must be replica or mirror", domain.ErrValidation)
	}

	inv, err := s.invites.Get(ctx, req.Token)
	if err != nil {
		// Uniform failure for unknown tokens: no oracle for token guessing.
		return AcceptResponse{}, fmt.Errorf("%w: invite not usable", domain.ErrForbidden)
	}
	now := s.now()
	switch {
	case inv.RevokedAt != nil, inv.UsedAt != nil, !inv.ExpiresAt.After(now):
		return AcceptResponse{}, fmt.Errorf("%w: invite not usable", domain.ErrForbidden)
	case inv.ServerURLHint != "" && inv.ServerURLHint != followerURL:
		return AcceptResponse{}, fmt.Errorf("%w: invite not usable", domain.ErrForbidden)
	}
	// An invite is worth what its author may still do (inviter.go). Before
	// it is used, answered like an unknown token, and asked again with the
	// write.
	if ok, err := s.inviterMay(ctx, inv); err != nil {
		return AcceptResponse{}, err
	} else if !ok {
		return AcceptResponse{}, fmt.Errorf("%w: invite not usable", domain.ErrForbidden)
	}
	// The mode comes from home's own invite row, never from the joiner.
	// Checked before the invite is used, so a refused follower does not
	// burn it.
	mode := inv.Mode
	if mode == "" {
		mode = ModeReplica
	}
	if mode == ModeMirror && signedMode != ModeMirror {
		if signedMode == "" {
			// A v1 follower must not join a mirror invite as a
			// writable replica.
			return AcceptResponse{}, domain.ErrMirrorUnsupported
		}
		return AcceptResponse{}, fmt.Errorf("%w: invite mode is %s", domain.ErrConflict, mode)
	}
	if mode == ModeReplica && signedMode == ModeMirror {
		return AcceptResponse{}, fmt.Errorf("%w: invite mode is %s", domain.ErrConflict, mode)
	}
	policy := inv.SeverPolicy
	if policy == "" {
		policy = SeverKeep
	}
	// A trusted peer is pinned to its trust's key (T15): an invite token
	// does not let another key speak for that URL.
	if err := s.keyPinned(ctx, followerURL, pubKey); err != nil {
		return AcceptResponse{}, err
	}
	v, err := s.vaults.GetByID(ctx, inv.VaultID)
	if err != nil {
		return AcceptResponse{}, err
	}
	var jurisdiction *string
	if j := strings.TrimSpace(req.JurisdictionOpt); j != "" {
		jurisdiction = &j
	}
	defer s.markPeersDirty()
	// Concurrent accepts race safely, exactly one wins; so does an accept
	// against the author losing the book.
	err = s.invites.Accept(ctx, req.Token, domain.Federation{
		ID:           uuid.New(),
		VaultID:      v.ID,
		Role:         "home",
		PeerURL:      followerURL,
		PeerPubKey:   pubKey,
		Jurisdiction: jurisdiction,
		Status:       "active",
		CreatedAt:    now.UTC(),
		Mode:         mode,
		SeverPolicy:  policy,
		Publish:      inv.Publish,
	}, func(ctx context.Context) (bool, error) { return s.inviterStillMay(ctx, inv) })
	if errors.Is(err, domain.ErrForbidden) {
		return AcceptResponse{}, fmt.Errorf("%w: invite not usable", domain.ErrForbidden)
	}
	if err != nil {
		return AcceptResponse{}, err
	}
	s.feedFederationChanged(v.ID)

	// The link is made: its audit row does not depend on the time left.
	s.recordAudit(context.WithoutCancel(ctx), nil, v.ID, domain.ActionFederationAccept, "", "", map[string]any{
		"role":         "home",
		"peer_url":     followerURL,
		"jurisdiction": req.JurisdictionOpt,
		"mode":         mode,
		"sever_policy": policy,
	})
	return AcceptResponse{
		Vault:       VaultInfo{ID: v.ID, Slug: v.Slug, Name: v.Name},
		Home:        ident,
		Mode:        mode,
		SeverPolicy: policy,
		Publish:     UnmarshalPublish(inv.Publish),
	}, nil
}

// ---- join (follower side) -------------------------------------------------------

type JoinInput struct {
	HomeURL      string
	Token        string
	Jurisdiction string
	// Mode is what the operator expects the invite to be: ModeReplica
	// (default) or ModeMirror. A mirror join signs the v2 accept; a
	// replica join keeps signing v1 so old homes still accept it.
	Mode          string
	Actor         uuid.UUID
	IP, UserAgent string
}

// Join makes this server a follower for a vault homed elsewhere: it performs
// the signed accept handshake against home and provisions a local replica
// vault (same UUID, home's slug, joining user as local Admin — provisional
// until F3 replicates home's control plane). Content sync lands in F2.
func (s *Service) Join(ctx context.Context, in JoinInput) (domain.Vault, domain.Federation, error) {
	if s.creator == nil {
		return domain.Vault{}, domain.Federation{}, errors.New("federation: join deps not wired")
	}
	// Joining makes this server dial an arbitrary URL and store a full
	// replica of someone else's vault: operator-only (SPEC-V3 "operator-
	// to-operator trust decision"), never any logged-in user.
	homeURL := normalizeServerURL(in.HomeURL)
	if err := s.mayJoin(ctx, in.Actor, homeURL); err != nil {
		return domain.Vault{}, domain.Federation{}, err
	}
	if _, err := s.Identity(); err != nil {
		return domain.Vault{}, domain.Federation{}, err
	}
	if err := s.net.CheckPeerURL(homeURL); err != nil {
		return domain.Vault{}, domain.Federation{}, err
	}
	if homeURL == s.baseURL {
		return domain.Vault{}, domain.Federation{}, fmt.Errorf("%w: a server cannot federate with itself", domain.ErrValidation)
	}
	if strings.TrimSpace(in.Token) == "" {
		return domain.Vault{}, domain.Federation{}, fmt.Errorf("%w: token is required", domain.ErrValidation)
	}

	homeIdent, err := s.client.Identity(ctx, homeURL)
	if err != nil {
		return domain.Vault{}, domain.Federation{}, fmt.Errorf("federation: home identity: %w", err)
	}
	homePub, err := hex.DecodeString(homeIdent.PublicKey)
	if err != nil || len(homePub) != ed25519.PublicKeySize {
		return domain.Vault{}, domain.Federation{}, fmt.Errorf("%w: home returned an invalid public key", domain.ErrValidation)
	}
	// A trusted home must present its pinned key (T15).
	if err := s.keyPinned(ctx, homeURL, homePub); err != nil {
		return domain.Vault{}, domain.Federation{}, err
	}

	mode := in.Mode
	if mode == "" {
		mode = ModeReplica
	}
	if mode != ModeReplica && mode != ModeMirror {
		return domain.Vault{}, domain.Federation{}, fmt.Errorf("%w: mode must be replica or mirror", domain.ErrValidation)
	}
	req := AcceptRequest{
		Token:           in.Token,
		FollowerURL:     s.baseURL,
		FollowerPubKey:  hex.EncodeToString(s.pub),
		JurisdictionOpt: strings.TrimSpace(in.Jurisdiction),
	}
	if mode == ModeMirror {
		req.Mode = ModeMirror
		req.Signature = hex.EncodeToString(ed25519.Sign(s.priv, AcceptMessageV2(in.Token, s.baseURL, ModeMirror)))
	} else {
		req.Signature = hex.EncodeToString(ed25519.Sign(s.priv, AcceptMessage(in.Token, s.baseURL)))
	}
	resp, err := s.client.Accept(ctx, homeURL, req)
	if err != nil {
		return domain.Vault{}, domain.Federation{}, fmt.Errorf("federation: accept at home: %w", err)
	}
	respMode := resp.Mode
	if respMode == "" {
		respMode = ModeReplica // v1 home
	}
	if respMode != mode {
		// Home and the operator disagree about what this link is: never
		// provision a writable replica for a mirror or the reverse.
		return domain.Vault{}, domain.Federation{}, fmt.Errorf("%w: home answered mode %q, expected %q", domain.ErrConflict, respMode, mode)
	}
	policy := resp.SeverPolicy
	if policy != SeverPurge {
		policy = SeverKeep
	}
	var publish []byte
	if resp.Publish != nil {
		if mode != ModeMirror {
			return domain.Vault{}, domain.Federation{}, fmt.Errorf("%w: publish on a replica link", domain.ErrConflict)
		}
		p, err := resp.Publish.Normalize()
		if err != nil {
			return domain.Vault{}, domain.Federation{}, fmt.Errorf("federation: home sent an invalid publish policy: %w", err)
		}
		publish = MarshalPublish(&p)
	}

	replica, err := s.provisionLocal(ctx, resp.Vault, mode, in)
	if err != nil {
		return domain.Vault{}, domain.Federation{}, fmt.Errorf("federation: provision replica vault: %w", err)
	}

	var jurisdiction *string
	if j := strings.TrimSpace(in.Jurisdiction); j != "" {
		jurisdiction = &j
	}
	defer s.markPeersDirty()
	fed, err := s.federations.Insert(ctx, domain.Federation{
		VaultID:      replica.ID,
		Role:         "follower",
		PeerURL:      homeURL,
		PeerPubKey:   homePub,
		Jurisdiction: jurisdiction,
		Status:       "active",
		CreatedAt:    s.now().UTC(),
		Mode:         mode,
		SeverPolicy:  policy,
		Publish:      publish,
	})
	if err != nil {
		return domain.Vault{}, domain.Federation{}, err
	}
	s.invalidateVault(replica.ID)
	s.feedFederationChanged(replica.ID)

	// Kick the F2 relay so content starts flowing without a restart.
	if s.relay != nil {
		s.relay.StartLink(context.WithoutCancel(ctx), replica.ID, homeURL)
	}

	s.recordAudit(ctx, &in.Actor, replica.ID, domain.ActionFederationAccept, in.IP, in.UserAgent, map[string]any{
		"role":         "follower",
		"peer_url":     homeURL,
		"mode":         mode,
		"sever_policy": policy,
	})
	return replica, fed, nil
}

// mayJoin decides who may make this server join a remote book: server
// operators always (SPEC-V3 operator-to-operator trust); with a live org
// trust in that home (§14.2), also the members the trust joiner admits.
func (s *Service) mayJoin(ctx context.Context, actor uuid.UUID, homeURL string) error {
	denied := fmt.Errorf("%w: federation join is restricted to server operators", domain.ErrForbidden)
	if s.operators != nil {
		isOp, err := s.operators.IsOperator(ctx, actor)
		if err != nil {
			return err
		}
		if isOp {
			return nil
		}
	}
	if s.trust == nil || s.trust.joiner == nil {
		return denied
	}
	t, err := s.liveTrust(ctx, homeURL)
	if err != nil {
		return err
	}
	if t == nil {
		return denied
	}
	ok, err := s.trust.joiner(ctx, actor)
	if err != nil {
		return err
	}
	if !ok {
		return denied
	}
	return nil
}

// provisionLocal creates the local vault for a link (same UUID, home's
// slug). A mirror whose slug clashes takes "-m", "-m2", … (a local slug is
// not part of the identity, §A3).
func (s *Service) provisionLocal(ctx context.Context, v VaultInfo, mode string, in JoinInput) (domain.Vault, error) {
	in2 := vaults.CreateInput{
		ID: v.ID, Name: v.Name, Slug: v.Slug, CreatedBy: in.Actor, IP: in.IP, UserAgent: in.UserAgent,
	}
	created, err := s.creator.Create(ctx, in2)
	if err == nil || mode != ModeMirror {
		return created, err
	}
	var taken *vaults.SlugTakenError
	for i := 1; i <= 20 && errors.As(err, &taken); i++ {
		suffix := "-m"
		if i > 1 {
			suffix = fmt.Sprintf("-m%d", i)
		}
		base := v.Slug
		if len(base)+len(suffix) > 63 {
			base = strings.TrimRight(base[:63-len(suffix)], "-")
		}
		in2.Slug = base + suffix
		if created, err = s.creator.Create(ctx, in2); err == nil {
			return created, nil
		}
	}
	return domain.Vault{}, err
}

// ---- federation links -----------------------------------------------------------

func (s *Service) ListFederations(ctx context.Context, vaultID uuid.UUID) ([]domain.Federation, error) {
	return s.federations.ListForVault(ctx, vaultID)
}

// LinkController is the relay-manager surface the service pokes on
// lifecycle changes: start a follower loop after Join, tear a link down on
// revoke. Wired via SetLinkController; nil-safe.
type LinkController interface {
	StartLink(ctx context.Context, vaultID uuid.UUID, homeURL string)
	StopLink(vaultID uuid.UUID, peerURL string)
}

// SetLinkController wires the F2 relay manager. Called by the composition
// root after both objects exist (they reference each other).
func (s *Service) SetLinkController(lc LinkController) { s.relay = lc }

// RevokeFederation severs a link from this side: the row flips to revoked,
// the live relay session (if any) is closed, and reconnect loops stop. When
// this server is home, the follower is sent a signed RevokeNotice (see
// revoke.go) so it marks its side severed.
func (s *Service) RevokeFederation(ctx context.Context, vaultID, fedID, actor uuid.UUID, ip, ua string) error {
	f, err := s.federations.Get(ctx, fedID)
	if err != nil {
		return err
	}
	if f.VaultID != vaultID {
		return domain.ErrNotFound
	}
	if f.Status != "active" {
		return fmt.Errorf("%w: federation already %s", domain.ErrConflict, f.Status)
	}
	// Microsecond precision = what Postgres stores, so the pushed notice
	// and a later pulled one (built from the row) carry the same instant.
	revokedAt := s.now().UTC().Truncate(time.Microsecond)
	if err := s.federations.UpdateStatus(ctx, fedID, "revoked", revokedAt); err != nil {
		return err
	}
	if s.relay != nil {
		s.relay.StopLink(vaultID, f.PeerURL)
	}
	if f.Role == "home" && s.baseURL != "" {
		// Tell the follower so it severs instead of redialling forever.
		s.notifyRevokedAsync(s.signRevokeNotice(vaultID, f.PeerURL, revokedAt))
	}
	s.feedFederationChanged(vaultID)
	hidden := 0
	if f.Role == "follower" {
		hidden = s.severHide(ctx, vaultID)
		// Authorization falls back from home's control state to local
		// membership once the follower link is gone (a mirror stays
		// clamped read-only).
		s.invalidateVault(vaultID)
		if s.feed != nil {
			s.feed.VaultAccessChanged(vaultID)
		}
	}
	payload := map[string]any{"kind": "federation", "peer_url": f.PeerURL}
	if hidden > 0 {
		payload["restricted_hidden"] = hidden
	}
	s.recordAudit(ctx, &actor, vaultID, domain.ActionFederationRevoke, ip, ua, payload)
	return nil
}

// RecordRelayAudit is the relay's audit sink (RelayDeps.Audit).
func (s *Service) RecordRelayAudit(ctx context.Context, vaultID uuid.UUID, action string, payload map[string]any) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	s.recordAudit(ctx, nil, vaultID, action, "", "", payload)
}

// ---- helpers ---------------------------------------------------------------------

func newToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return hex.EncodeToString(b)
}

func normalizeServerURL(raw string) string {
	return strings.TrimRight(strings.TrimSpace(raw), "/")
}

func (s *Service) recordAudit(ctx context.Context, userID *uuid.UUID, vaultID uuid.UUID, action, ip, ua string, payload map[string]any) {
	entry := domain.AuditEntry{Action: action, CreatedAt: s.now()}
	if userID != nil && *userID != uuid.Nil {
		entry.UserID = userID
	}
	if vaultID != uuid.Nil {
		vid := vaultID
		entry.VaultID = &vid
	}
	if ip != "" {
		entry.IP = &ip
	}
	if ua != "" {
		entry.UserAgent = &ua
	}
	if b, err := marshalPayload(payload); err == nil {
		entry.Payload = b
	}
	_ = s.audit.Record(ctx, entry)
}
