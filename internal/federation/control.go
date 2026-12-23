// F3 control plane: home authors ONE signed control-state document per vault
// (roles + members + name, versioned by seq), pushes it to followers over
// the relay link, and followers answer authorization for federated vaults
// from the replicated document instead of local membership. Full-state
// replication is idempotent — no event ordering, no replay windows.
package federation

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
	"github.com/ViniZap4/lumi-server/internal/members"
)

// controlSigPrefix versions the signed control document.
const controlSigPrefix = "lumi-federation-control-v1"

// controlSigMessage binds the signature to the vault and the exact JSON
// bytes on the wire. seq is NOT duplicated here — it lives inside the
// signed JSON — so followers verify the signature BEFORE parsing anything
// from the untrusted payload.
func controlSigMessage(vaultID uuid.UUID, stateJSON []byte) []byte {
	head := controlSigPrefix + "|" + vaultID.String() + "|"
	out := make([]byte, 0, len(head)+len(stateJSON))
	out = append(out, head...)
	return append(out, stateJSON...)
}

// ---- document shape ----------------------------------------------------------------

type ControlRole struct {
	Name         string   `json:"name"`
	Capabilities []string `json:"capabilities"`
	IsSeed       bool     `json:"is_seed"`
}

type ControlMember struct {
	Key  string `json:"key"` // username@server-base-url
	Role string `json:"role"`
}

type ControlState struct {
	V       int             `json:"v"`
	VaultID uuid.UUID       `json:"vault_id"`
	Seq     int64           `json:"seq"`
	Name    string          `json:"name"`
	Roles   []ControlRole   `json:"roles"`
	Members []ControlMember `json:"members"`
	// Groups are home's remote_group grants (§14.3): "<slug>@<peer>"
	// subjects the peer resolves against its own groups. Folders are the
	// restricted folders whose allow-lists name remote subjects (§14.5).
	// Both are omitted when empty, so a book without them signs the same
	// bytes as before E6; each link receives only its own peer's part.
	Groups  []ControlGroup  `json:"groups,omitempty"`
	Folders []ControlFolder `json:"folders,omitempty"`
}

// ---- storage + collaborator boundaries -----------------------------------------------

type ControlStateRepo interface {
	Get(ctx context.Context, vaultID uuid.UUID) (seq int64, state, sig []byte, err error)
	// Upsert persists iff seq advances and reports whether it did.
	Upsert(ctx context.Context, vaultID uuid.UUID, seq int64, state, sig []byte) (bool, error)
}

type ReplicatedControlRepo interface {
	Get(ctx context.Context, vaultID uuid.UUID) (seq int64, state []byte, err error)
	Upsert(ctx context.Context, vaultID uuid.UUID, seq int64, state []byte) error
}

// FederatedMember is the home-side cross-server grant.
type FederatedMember struct {
	MemberKey string
	RoleID    uuid.UUID
	RoleName  string
	JoinedAt  time.Time
}

type FederatedMemberRepo interface {
	Add(ctx context.Context, vaultID uuid.UUID, memberKey string, roleID uuid.UUID, addedBy uuid.UUID) error
	// ChangeRole and Remove act only while the member holds was, the role
	// the caller's right was checked against; domain.ErrConflict when it is
	// another one now.
	ChangeRole(ctx context.Context, vaultID uuid.UUID, memberKey string, roleID, was uuid.UUID) error
	Remove(ctx context.Context, vaultID uuid.UUID, memberKey string, was uuid.UUID) error
	ListForVault(ctx context.Context, vaultID uuid.UUID) ([]FederatedMember, error)
}

// ControlMemberLister exposes home's local member list with usernames+roles.
type ControlMemberLister interface {
	List(ctx context.Context, vaultID uuid.UUID) ([]members.MemberJoined, error)
}

type RoleLister interface {
	ListForVault(ctx context.Context, vaultID uuid.UUID) ([]domain.Role, error)
	Get(ctx context.Context, vaultID, roleID uuid.UUID) (domain.Role, error)
}

type AckRecorder interface {
	UpdateLastAcked(ctx context.Context, vaultID uuid.UUID, peerURL string, seq int64) error
}

// ControlPusher fans a fresh signed state to live home-role links.
// Implemented by *Links.
type ControlPusher interface {
	PushControl(vaultID uuid.UUID, state, sig []byte)
}

// ControlPlaneDeps wires the F3 surface onto the federation Service.
type ControlPlaneDeps struct {
	States     ControlStateRepo
	Replicated ReplicatedControlRepo
	FedMembers FederatedMemberRepo
	Members    ControlMemberLister
	Roles      RoleLister
	Acks       AckRecorder
	Pusher     ControlPusher
	// E6 (nil-safe): home's remote_group grants and restricted folders.
	RemoteGrants func(ctx context.Context, vaultID uuid.UUID) ([]RemoteGrant, error)
	Folders      func(ctx context.Context, vaultID uuid.UUID) ([]*folders.Rule, error)
}

// SetControlPlane enables F3. Without it, F1/F2 behavior is unchanged.
func (s *Service) SetControlPlane(d ControlPlaneDeps) {
	s.control = &d
}

// ---- home side: build / sign / push ----------------------------------------------------

// MemberKey renders a local username as a federation member key.
func (s *Service) MemberKey(username string) string {
	return username + "@" + s.baseURL
}

// hasActiveHomeFederation gates control-plane work to vaults that are
// actually federated as home.
func (s *Service) hasActiveHomeFederation(ctx context.Context, vaultID uuid.UUID) bool {
	rows, err := s.federations.ListForVault(ctx, vaultID)
	if err != nil {
		return false
	}
	for _, r := range rows {
		if r.Role == "home" && r.Status == "active" {
			return true
		}
	}
	return false
}

// RebuildControlState recomputes, signs, and persists the vault's control
// document. Returns (nil, nil, 0) when the vault has no active home-role
// federation (nothing to author).
func (s *Service) RebuildControlState(ctx context.Context, vaultID uuid.UUID) (state, sig []byte, seq int64, err error) {
	if s.control == nil {
		return nil, nil, 0, nil
	}
	if !s.hasActiveHomeFederation(ctx, vaultID) {
		return nil, nil, 0, nil
	}
	// Serialise rebuilds per vault: seq = prev+1 is read-then-write, and
	// two concurrent rebuilds would both sign seq N+1 from different
	// membership snapshots — the stale one could win persistence while
	// the fresh one was still pushed to followers. Under the lock each
	// rebuild reads the snapshot after the previous one committed.
	unlock := s.lockControl(vaultID)
	defer unlock()
	v, err := s.vaults.GetByID(ctx, vaultID)
	if err != nil {
		return nil, nil, 0, err
	}
	roles, err := s.control.Roles.ListForVault(ctx, vaultID)
	if err != nil {
		return nil, nil, 0, err
	}
	local, err := s.control.Members.List(ctx, vaultID)
	if err != nil {
		return nil, nil, 0, err
	}
	fed, err := s.control.FedMembers.ListForVault(ctx, vaultID)
	if err != nil {
		return nil, nil, 0, err
	}

	prevSeq, _, _, err := s.control.States.Get(ctx, vaultID)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return nil, nil, 0, err
	}
	doc := ControlState{V: 1, VaultID: vaultID, Seq: prevSeq + 1, Name: v.Name}
	for _, r := range roles {
		caps := make([]string, len(r.Capabilities))
		for i, c := range r.Capabilities {
			caps[i] = string(c)
		}
		doc.Roles = append(doc.Roles, ControlRole{Name: r.Name, Capabilities: caps, IsSeed: r.IsSeed})
	}
	for _, m := range local {
		doc.Members = append(doc.Members, ControlMember{Key: s.MemberKey(m.User.Username), Role: m.Role.Name})
	}
	for _, m := range fed {
		// A trust's allowed_subjects narrow which user@peer keys count.
		if !s.memberKeyAllowed(ctx, m.MemberKey) {
			continue
		}
		doc.Members = append(doc.Members, ControlMember{Key: m.MemberKey, Role: m.RoleName})
	}
	if err := s.addRemoteParts(ctx, vaultID, &doc); err != nil {
		return nil, nil, 0, err
	}

	stateJSON, err := json.Marshal(doc)
	if err != nil {
		return nil, nil, 0, err
	}
	signature := ed25519.Sign(s.priv, controlSigMessage(vaultID, stateJSON))
	persisted, err := s.control.States.Upsert(ctx, vaultID, doc.Seq, stateJSON, signature)
	if err != nil {
		return nil, nil, 0, err
	}
	if !persisted {
		// Another writer (e.g. a second process on the same DB) advanced
		// seq first. Never hand out an unpersisted document: return the
		// authoritative stored one so only persisted state is pushed.
		curSeq, curState, curSig, err := s.control.States.Get(ctx, vaultID)
		if err != nil {
			return nil, nil, 0, err
		}
		return curState, curSig, curSeq, nil
	}
	return stateJSON, signature, doc.Seq, nil
}

// lockControl takes the per-vault control-state rebuild lock.
func (s *Service) lockControl(vaultID uuid.UUID) (unlock func()) {
	mu, _ := s.controlLocks.LoadOrStore(vaultID, &sync.Mutex{})
	m := mu.(*sync.Mutex)
	m.Lock()
	return m.Unlock
}

// ControlChanged is the notifier target for members/roles/vaults/users
// services: rebuild and push asynchronously so write paths never block on
// federation work.
func (s *Service) ControlChanged(vaultID uuid.UUID) {
	if s.control == nil {
		return
	}
	go func() {
		// A failed rebuild is retried with backoff: until it lands, links
		// keep the old document, and a removal is already enforced by
		// home against the current rules (relay levelWith).
		delay := controlRetryBase
		for attempt := 0; ; attempt++ {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			state, sig, _, err := s.RebuildControlState(ctx, vaultID)
			cancel()
			if err == nil {
				if state != nil && s.control.Pusher != nil {
					s.control.Pusher.PushControl(vaultID, state, sig)
				}
				return
			}
			if attempt+1 >= controlRetries {
				return
			}
			time.Sleep(delay)
			delay *= 2
		}
	}()
}

// Control rebuild retries (vars for tests).
var (
	controlRetries   = 6
	controlRetryBase = time.Second
)

// CurrentControlState returns the persisted signed document, lazily
// building it the first time a link comes up. A stored document whose
// signature does not verify against this server's key (rows written while
// the column was JSONB, which reorders the signed bytes) is re-signed
// under the next seq instead of being handed to a follower that would
// reject it.
func (s *Service) CurrentControlState(ctx context.Context, vaultID uuid.UUID) (state, sig []byte, ok bool) {
	if s.control == nil {
		return nil, nil, false
	}
	_, st, sg, err := s.control.States.Get(ctx, vaultID)
	if err == nil && ed25519.Verify(s.pub, controlSigMessage(vaultID, st), sg) {
		return st, sg, true
	}
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return nil, nil, false
	}
	st, sg, seq, err := s.RebuildControlState(ctx, vaultID)
	if err != nil || seq == 0 {
		return nil, nil, false
	}
	return st, sg, true
}

// RecordControlAck stores follower replication progress.
func (s *Service) RecordControlAck(vaultID uuid.UUID, peerURL string, seq int64) {
	if s.control == nil || s.control.Acks == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = s.control.Acks.UpdateLastAcked(ctx, vaultID, peerURL, seq)
}

// ---- follower side: verify / apply -------------------------------------------------------

// ApplyControlState verifies and stores a control document received from
// home. Returns the follower's current cursor (which is the incoming seq
// when the document advanced state, or the existing cursor when stale).
// Errors mean verification/parse failure — callers should treat the link
// as hostile or misconfigured.
func (s *Service) ApplyControlState(ctx context.Context, vaultID uuid.UUID, peerURL string, stateJSON, sig []byte) (int64, error) {
	if s.control == nil {
		return 0, errors.New("federation: control plane not wired")
	}
	fed, err := s.federations.GetActiveByVaultAndPeer(ctx, vaultID, peerURL)
	if err != nil || fed.Role != "follower" {
		return 0, fmt.Errorf("%w: no active follower link", domain.ErrForbidden)
	}
	// Verify BEFORE parsing: nothing from the payload is interpreted until
	// home's signature over the raw bytes checks out.
	if !s.verifyPeer(ctx, peerURL, fed.PeerPubKey, controlSigMessage(vaultID, stateJSON), sig) {
		return 0, fmt.Errorf("%w: control state signature invalid", domain.ErrForbidden)
	}
	// One that names a folder this server could not enforce is not taken:
	// the last good one stays, and the link ends.
	doc, err := decodeControlState(stateJSON)
	if err != nil {
		return 0, fmt.Errorf("federation: control state parse: %w", err)
	}
	if doc.V != 1 || doc.VaultID != vaultID {
		return 0, fmt.Errorf("%w: control state vault mismatch", domain.ErrValidation)
	}

	cur, prevJSON, err := s.control.Replicated.Get(ctx, vaultID)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return 0, err
	}
	var prev ControlState
	broken := false
	if len(prevJSON) > 0 {
		var perr error
		prev, perr = decodeControlState(prevJSON)
		broken = perr != nil
	}
	// Home sends its document at every opening: the same one repairs a stored
	// one that this server cannot read (loadEntry).
	if doc.Seq < cur || doc.Seq == cur && !broken {
		return cur, nil // stale replay — ack our real cursor
	}
	if broken {
		// Decoding stops being reliable where the damage is: read the folders
		// one by one, so that none is taken for "home never had it".
		if prev.Folders, err = foldersOfDamaged(prevJSON); err != nil {
			if s.links != nil {
				s.links.deps.Log.Error().Err(err).Str("vault", vaultID.String()).Str("peer", peerURL).
					Msg("federation: THIS BOOK STAYS CLOSED on this server until it is repaired: the stored document of home is damaged and does not say which folders were restricted; write the list again (docs/ADMIN.md, \"Livro fechado por documento danificado\")")
			}
			return 0, err
		}
	}
	// Folders the new document drops stay enforced until a link settles
	// them (held.go); recorded before the document itself.
	if err := s.holdVanished(ctx, vaultID, &prev, &doc); err != nil {
		return 0, err
	}
	if err := s.control.Replicated.Upsert(ctx, vaultID, doc.Seq, stateJSON); err != nil {
		return 0, err
	}
	// Home authors the vault name too; keep the replica row in sync.
	if v, err := s.vaults.GetByID(ctx, vaultID); err == nil && v.Name != doc.Name && s.renamer != nil {
		_ = s.renamer.UpdateName(ctx, vaultID, doc.Name, uuid.Nil, "", "")
	}
	if s.resolverCache != nil {
		s.resolverCache.invalidate(vaultID)
	}
	// Restricted folders home signed for us (§14.5): the follower's
	// visibility filter reads them; clients resync when they change.
	if s.folderChanged != nil {
		s.folderChanged(vaultID)
	}
	if s.feed != nil && !sameFolders(prev.Folders, doc.Folders) {
		s.feed.VaultUpdated(vaultID, "folders")
	}
	// Members/roles may have changed for local users: the feed diffs each
	// connected user's access and emits vault.access / vault.revoked.
	if s.feed != nil {
		s.feed.VaultAccessChanged(vaultID)
	}
	return doc.Seq, nil
}

// VaultRenamer lets the follower apply home-authored renames to the local
// replica row. Implemented by *vaults.Service.
type VaultRenamer interface {
	UpdateName(ctx context.Context, vaultID uuid.UUID, newName string, actor uuid.UUID, ip, ua string) error
}

// SetVaultRenamer wires replica-rename application; nil disables.
func (s *Service) SetVaultRenamer(r VaultRenamer) { s.renamer = r }

// ---- federated members (home-side admin surface) ------------------------------------------

// ValidateMemberKey enforces "<username>@<absolute http(s) url>".
func ValidateMemberKey(key string) error {
	at := strings.Index(key, "@")
	if at <= 0 || at == len(key)-1 {
		return fmt.Errorf("%w: member_key must be username@server-url", domain.ErrValidation)
	}
	if err := validateServerURL(key[at+1:]); err != nil {
		return fmt.Errorf("%w: member_key server part must be an absolute http(s) URL", domain.ErrValidation)
	}
	return nil
}

// mayGrantFederated is the no-escalation rule of local members
// (capguard.AuthorizeGrant) for a member of a peer server: the actor's own
// role covers the one handed out (role, nil for a removal) and the one the
// member has now. It answers that role (uuid.Nil for nobody), and the
// write that follows holds only for it.
func (s *Service) mayGrantFederated(ctx context.Context, r capguard.Resolver, vaultID, actor uuid.UUID, memberKey string, role *uuid.UUID) (uuid.UUID, error) {
	if s.control == nil {
		return uuid.Nil, errors.New("federation: control plane not wired")
	}
	v, err := s.vaults.GetByID(ctx, vaultID)
	if err != nil {
		return uuid.Nil, err
	}
	var was uuid.UUID
	var roles []uuid.UUID
	if role != nil {
		roles = append(roles, *role)
	}
	now, err := s.control.FedMembers.ListForVault(ctx, vaultID)
	if err != nil {
		return uuid.Nil, err
	}
	for _, m := range now {
		if m.MemberKey == strings.TrimSpace(memberKey) {
			was = m.RoleID
			roles = append(roles, was)
		}
	}
	for _, id := range roles {
		target, err := s.control.Roles.Get(ctx, vaultID, id)
		if err != nil {
			return uuid.Nil, fmt.Errorf("%w: role does not belong to vault", domain.ErrValidation)
		}
		if err := capguard.AuthorizeGrant(ctx, r, v, actor, target); err != nil {
			return uuid.Nil, err
		}
	}
	return was, nil
}

func (s *Service) AddFederatedMember(ctx context.Context, vaultID uuid.UUID, memberKey string, roleID, actor uuid.UUID, ip, ua string) error {
	if s.control == nil {
		return errors.New("federation: control plane not wired")
	}
	memberKey = strings.TrimSpace(memberKey)
	if err := ValidateMemberKey(memberKey); err != nil {
		return err
	}
	if _, err := s.control.Roles.Get(ctx, vaultID, roleID); err != nil {
		return fmt.Errorf("%w: role does not belong to vault", domain.ErrValidation)
	}
	if err := s.control.FedMembers.Add(ctx, vaultID, memberKey, roleID, actor); err != nil {
		return err
	}
	s.recordAudit(ctx, &actor, vaultID, domain.ActionMemberAdd, ip, ua, map[string]any{
		"member_key": memberKey,
		"role_id":    roleID,
		"federated":  true,
	})
	s.ControlChanged(vaultID)
	return nil
}

func (s *Service) ChangeFederatedMemberRole(ctx context.Context, vaultID uuid.UUID, memberKey string, roleID, was, actor uuid.UUID, ip, ua string) error {
	if s.control == nil {
		return errors.New("federation: control plane not wired")
	}
	if _, err := s.control.Roles.Get(ctx, vaultID, roleID); err != nil {
		return fmt.Errorf("%w: role does not belong to vault", domain.ErrValidation)
	}
	if err := s.control.FedMembers.ChangeRole(ctx, vaultID, strings.TrimSpace(memberKey), roleID, was); err != nil {
		return err
	}
	s.recordAudit(ctx, &actor, vaultID, domain.ActionMemberRoleChange, ip, ua, map[string]any{
		"member_key": memberKey,
		"role_id":    roleID,
		"federated":  true,
	})
	s.ControlChanged(vaultID)
	return nil
}

func (s *Service) RemoveFederatedMember(ctx context.Context, vaultID uuid.UUID, memberKey string, was, actor uuid.UUID, ip, ua string) error {
	if s.control == nil {
		return errors.New("federation: control plane not wired")
	}
	if err := s.control.FedMembers.Remove(ctx, vaultID, strings.TrimSpace(memberKey), was); err != nil {
		return err
	}
	s.recordAudit(ctx, &actor, vaultID, domain.ActionMemberRemove, ip, ua, map[string]any{
		"member_key": memberKey,
		"federated":  true,
	})
	s.ControlChanged(vaultID)
	return nil
}

func (s *Service) ListFederatedMembers(ctx context.Context, vaultID uuid.UUID) ([]FederatedMember, error) {
	if s.control == nil {
		return nil, nil
	}
	return s.control.FedMembers.ListForVault(ctx, vaultID)
}

// ---- follower-side authorization resolver ---------------------------------------------------

// UserGetter resolves the local user for member-key derivation.
type UserGetter interface {
	GetByID(ctx context.Context, id uuid.UUID) (domain.User, error)
}

// resolverCacheEntry memoizes per-vault federation status + parsed state.
type resolverCacheEntry struct {
	isFollower bool
	// isMirror: this server holds the vault as a read-only mirror (any
	// link status, until promoted). Every role is clamped (§A6).
	isMirror bool
	seq      int64
	doc      *ControlState
	// homeURL is the active follower link's home; rules are the
	// restricted folders home signed for this server (E6).
	homeURL string
	rules   []*folders.Rule
	// kept: the follower link ended (unlinked, revoked by home, trust
	// revoked) and the replica was kept. The last folders home signed
	// stay enforced, with no owner bypass (§14.5); roles are local.
	kept    bool
	expires time.Time
}

type resolverCache struct {
	mu       sync.Mutex
	m        map[uuid.UUID]resolverCacheEntry
	reported map[uuid.UUID]time.Time // failed loads in the log
	ttl      time.Duration
	now      func() time.Time
}

// report says whether a failed load of the book is to be logged now.
func (c *resolverCache) report(vaultID uuid.UUID) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if at, ok := c.reported[vaultID]; ok && c.now().Sub(at) < c.ttl {
		return false
	}
	if c.reported == nil {
		c.reported = map[uuid.UUID]time.Time{}
	}
	c.reported[vaultID] = c.now()
	return true
}

func newResolverCache(ttl time.Duration) *resolverCache {
	return &resolverCache{m: map[uuid.UUID]resolverCacheEntry{}, ttl: ttl, now: time.Now}
}

func (c *resolverCache) get(vaultID uuid.UUID) (resolverCacheEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[vaultID]
	if !ok || e.expires.Before(c.now()) {
		return resolverCacheEntry{}, false
	}
	return e, true
}

func (c *resolverCache) put(vaultID uuid.UUID, e resolverCacheEntry) {
	e.expires = c.now().Add(c.ttl)
	c.mu.Lock()
	c.m[vaultID] = e
	c.mu.Unlock()
}

func (c *resolverCache) invalidate(vaultID uuid.UUID) {
	c.mu.Lock()
	delete(c.m, vaultID)
	c.mu.Unlock()
}

// ControlResolver wraps the normal membership resolver: for vaults this
// server FOLLOWS, authorization comes from home's replicated control state
// (member key = username@this-server). Until the first document arrives
// (bootstrap), local membership still answers so a fresh join isn't locked
// out before home has pushed state.
//
// Construction is two-phase (the resolver is needed by services the
// federation Service itself depends on): NewControlResolver first, Bind
// once the Service exists. Unbound, it transparently delegates to base.
type ControlResolver struct {
	base    capguard.Resolver
	users   UserGetter
	cache   *resolverCache
	mu      sync.RWMutex
	svc     *Service
	baseURL string
	// groups answers a local user's group slugs for home's remote group
	// grants (§14.3); nil = no group grant applies.
	groups func(ctx context.Context, userID uuid.UUID) (GroupReach, error)
}

// SetGroupReach wires the local group lookup (E6 remote group grants).
func (r *ControlResolver) SetGroupReach(fn func(ctx context.Context, userID uuid.UUID) (GroupReach, error)) {
	r.mu.Lock()
	r.groups = fn
	r.mu.Unlock()
}

func NewControlResolver(base capguard.Resolver, users UserGetter) *ControlResolver {
	return &ControlResolver{
		base:  base,
		users: users,
		cache: newResolverCache(30 * time.Second),
	}
}

// Bind attaches the federation service and registers the cache so
// ApplyControlState invalidates on fresh documents.
func (r *ControlResolver) Bind(svc *Service) {
	r.mu.Lock()
	r.svc = svc
	r.baseURL = svc.baseURL
	r.mu.Unlock()
	svc.resolverCache = r.cache
}

// Forget drops what is cached about a book and about who belongs to which
// group and organization, here and below: the next answer is the database's.
func (r *ControlResolver) Forget(vaultID uuid.UUID) {
	r.cache.invalidate(vaultID)
	if b, ok := r.base.(interface{ InvalidateAll() }); ok {
		b.InvalidateAll()
	}
}

func (r *ControlResolver) service() (*Service, string) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.svc, r.baseURL
}

func (r *ControlResolver) RoleForUser(ctx context.Context, vaultID, userID uuid.UUID) (domain.Role, error) {
	svc, baseURL := r.service()
	if svc == nil {
		return r.base.RoleForUser(ctx, vaultID, userID)
	}
	entry, ok := r.cache.get(vaultID)
	if !ok {
		var err error
		if entry, err = svc.loadEntry(ctx, vaultID); err != nil {
			return domain.Role{}, err
		}
		r.cache.put(vaultID, entry)
	}
	role, err := r.resolve(ctx, entry, baseURL, vaultID, userID)
	if err != nil {
		return domain.Role{}, err
	}
	// The org trust in home clamps what home's document grants here too
	// (§14.2: every link with the peer); never widens.
	if entry.isFollower && entry.doc != nil && entry.homeURL != "" {
		t, err := svc.trustFor(ctx, entry.homeURL)
		if err != nil {
			return domain.Role{}, err
		}
		if t != nil && t.Ceiling != nil {
			role.Capabilities = intersectCaps(role.Capabilities, t.Ceiling)
		}
	}
	// The single choke point of the mirror read-only rule: whatever the
	// role says (home's grant, or the joining operator's local Admin),
	// a mirror only reads.
	if entry.isMirror {
		role = role.ClampToMirror()
	}
	return role, nil
}

func (r *ControlResolver) resolve(ctx context.Context, entry resolverCacheEntry, baseURL string, vaultID, userID uuid.UUID) (domain.Role, error) {
	if !entry.isFollower || entry.doc == nil {
		// Not federated, or bootstrap window: local membership rules.
		return r.base.RoleForUser(ctx, vaultID, userID)
	}

	u, err := r.users.GetByID(ctx, userID)
	if err != nil {
		return domain.Role{}, err
	}
	key := u.Username + "@" + baseURL
	var names []string
	for _, m := range entry.doc.Members {
		if m.Key == key {
			names = append(names, m.Role)
			break
		}
	}
	// Remote group grants (§14.3): resolved against this server's own
	// groups, only for grants naming this server.
	if len(entry.doc.Groups) > 0 {
		r.mu.RLock()
		groups := r.groups
		r.mu.RUnlock()
		if groups != nil {
			reach, err := groups(ctx, userID)
			if err != nil {
				return domain.Role{}, err
			}
			names = append(names, localGroupRoles(entry.doc, baseURL, reach)...)
		}
	}
	if len(names) == 0 {
		return domain.Role{}, domain.ErrNotFound
	}
	var out *domain.Role
	for _, name := range names {
		var found *ControlRole
		for i := range entry.doc.Roles {
			if entry.doc.Roles[i].Name == name {
				found = &entry.doc.Roles[i]
				break
			}
		}
		if found == nil {
			return domain.Role{}, fmt.Errorf("federation: member role %q missing from control state: %w", name, domain.ErrNotFound)
		}
		if out == nil {
			caps := make(domain.CapabilitySet, len(found.Capabilities))
			for i, c := range found.Capabilities {
				caps[i] = domain.Capability(c)
			}
			out = &domain.Role{VaultID: vaultID, Name: found.Name, Capabilities: caps, IsSeed: found.IsSeed}
			continue
		}
		// Union of every applicable role (§6.3).
		for _, c := range found.Capabilities {
			if !out.Capabilities.Has(domain.Capability(c)) {
				out.Capabilities = append(out.Capabilities, domain.Capability(c))
			}
		}
	}
	return *out, nil
}

// loadEntry reads a vault's federation status and replicated document. A
// failed read is an error and must not be cached: an empty entry means "not
// federated", which gives local roles, no folder rules and a writable mirror.
func (svc *Service) loadEntry(ctx context.Context, vaultID uuid.UUID) (entry resolverCacheEntry, err error) {
	defer func() {
		if err != nil {
			svc.logUnreadable(vaultID, err)
		}
	}()
	rows, err := svc.federations.ListForVault(ctx, vaultID)
	if err != nil {
		return entry, fmt.Errorf("federation: links of the book: %w", err)
	}
	for _, row := range rows {
		if row.IsMirrorFollower() {
			entry.isMirror = true
		}
		if row.Role == "follower" && row.Status == "active" {
			entry.isFollower = true
			entry.homeURL = row.PeerURL
		}
		if row.Role == "follower" && row.Status != "active" {
			entry.kept = true
		}
	}
	if (!entry.isFollower && !entry.kept) || svc.control == nil {
		return entry, nil
	}
	seq, stateJSON, err := svc.control.Replicated.Get(ctx, vaultID)
	if errors.Is(err, domain.ErrNotFound) {
		return entry, nil // bootstrap: no state yet
	}
	if err != nil {
		return entry, fmt.Errorf("federation: replicated control state: %w", err)
	}
	doc, err := decodeControlState(stateJSON)
	if err != nil {
		return entry, fmt.Errorf("federation: replicated control state seq %d not understood: %w", seq, err)
	}
	held, err := svc.heldRulesOf(ctx, vaultID, &doc)
	if err != nil {
		return entry, fmt.Errorf("federation: held folders: %w", err)
	}
	entry.rules = append(compileFolders(vaultID, &doc), held...)
	if entry.isFollower {
		entry.seq = seq
		entry.doc = &doc
	}
	return entry, nil
}

// logUnreadable names the book whose access cannot be decided, at most once
// per cache lifetime: every request for the book comes here meanwhile.
func (svc *Service) logUnreadable(vaultID uuid.UUID, err error) {
	if svc.links == nil || errors.Is(err, context.Canceled) || !svc.resolverCache.report(vaultID) {
		return
	}
	svc.links.deps.Log.Error().Err(err).Str("vault", vaultID.String()).
		Msg("federation: cannot read whether the book is followed and what home allows; it answers with an error until this can be read")
}

// ---- home side: per-link capability ceiling (G3) ---------------------------------------------

// PeerCeiling returns the capabilities home's control document grants to
// the users of one peer server: the union of the roles of every member
// whose key is "<username>@<peerURL>". A follower relays its users' writes
// without per-user attribution, so this union is the most any frame from
// that link may do. A peer with no member in the document gets nothing.
func PeerCeiling(stateJSON []byte, peerURL string) domain.CapabilitySet {
	var doc ControlState
	if err := json.Unmarshal(stateJSON, &doc); err != nil {
		return nil
	}
	return doc.peerCeiling(peerURL)
}

func (doc *ControlState) peerCeiling(peerURL string) domain.CapabilitySet {
	peer := normalizeServerURL(peerURL)
	if peer == "" {
		return nil
	}
	roles := make(map[string][]string, len(doc.Roles))
	for _, r := range doc.Roles {
		roles[r.Name] = r.Capabilities
	}
	var out domain.CapabilitySet
	for _, m := range doc.Members {
		at := strings.Index(m.Key, "@")
		if at <= 0 || normalizeServerURL(m.Key[at+1:]) != peer {
			continue
		}
		for _, c := range roles[m.Role] {
			out = append(out, domain.Capability(c))
		}
	}
	// group@peer grants reach that peer's users too (§14.3); a grant
	// naming another peer never counts here (T15).
	for _, g := range doc.Groups {
		if refPeer(g.Ref) != canonPeer(peer) {
			continue
		}
		for _, c := range roles[g.Role] {
			out = append(out, domain.Capability(c))
		}
	}
	return out
}

// PeerCapabilities is the home-side ceiling for a link, read from the
// current signed control document. No document (control plane off, or not
// built yet) means no capability: fail closed.
func (s *Service) PeerCapabilities(ctx context.Context, vaultID uuid.UUID, peerURL string) domain.CapabilitySet {
	state, _, ok := s.CurrentControlState(ctx, vaultID)
	if !ok {
		return nil
	}
	// The org trust's ceiling clamps every link with the peer on top of
	// the per-link one (§14.2).
	return s.clampTrust(ctx, peerURL, PeerCeiling(state, peerURL))
}
