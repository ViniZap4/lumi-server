// Package domain holds canonical types shared across the server. Types are
// pure data: no behaviour, no I/O. Service packages embed or wrap these.
package domain

import (
	"sort"
	"time"

	"github.com/google/uuid"
)

// User represents a server-scoped account. Identity is independent per server
// (no central identity provider). See SPEC.md "Identity".
//
// DisabledAt, FailedLogins and LockedUntil are operator-managed account
// state (docs/ADMIN.md): a disabled account cannot log in or use any
// session; a locked one refuses logins until LockedUntil.
type User struct {
	ID           uuid.UUID
	Username     string
	PasswordHash string
	DisplayName  string
	CreatedAt    time.Time
	DisabledAt   *time.Time
	FailedLogins int
	LockedUntil  *time.Time
	// ServerAdmin lets the account sign in to the admin panel with its
	// password (migration 0009, SPEC-PARTE2 §10).
	ServerAdmin bool
}

// Session is a bearer credential issued at login. Validated via constant-time
// compare. Treat as a password; never log raw tokens.
type Session struct {
	Token      string
	UserID     uuid.UUID
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastUsedAt time.Time
	// Client is the kind of client the session was issued to (web, tui,
	// apple, cli; "" reads as cli). See client.go.
	Client string
	// Lineage (docs/SPEC-ENTERPRISE.md §9.8): AuthMethod is how this
	// session was established (password, sso:<slug>, device,
	// device_link; "" reads as password), RootAuthMethod the method of
	// the session it descends from, ParentRef the parent's SessionRef,
	// and RootExpiresAt the absolute deadline inherited from an SSO root
	// (nil = none): sliding renewal never passes it.
	AuthMethod     string
	RootAuthMethod string
	ParentRef      string
	RootExpiresAt  *time.Time
	// RootAuthenticatedAt is when the person last authenticated with a
	// password or SSO; derived sessions inherit it (nil = unknown, never
	// fresh). Fresh-authentication gates read it, never CreatedAt.
	RootAuthenticatedAt *time.Time
	// Restricted is "" or SessionRestrictedMFAEnrolment (§13.3).
	Restricted string
	// StepUpAt is the session's last step-up (§13.4), nil if none.
	StepUpAt *time.Time
	// ExchangeClientID is the exchange client of a ClientExchange
	// session (§9.12.5), nil otherwise.
	ExchangeClientID *uuid.UUID
}

// SessionTouchInterval bounds the writes of a session in use: at most one
// per interval. Its expiry is never more than this behind.
const SessionTouchInterval = time.Minute

// TouchDue reports whether a use of s at now, which moves its expiry to
// expires, has to be written: the last written use is an interval old, or
// the expiry moves by more than one (a restriction was lifted).
func (s Session) TouchDue(now, expires time.Time) bool {
	return now.Sub(s.LastUsedAt) >= SessionTouchInterval || expires.Sub(s.ExpiresAt) > SessionTouchInterval
}

// IsExchange reports a token-exchange session (§9.12.5).
func (s Session) IsExchange() bool { return s.Client == ClientExchange }

// AuthMethodOf is AuthMethod with "" read as password.
func (s Session) AuthMethodOf() string {
	if s.AuthMethod == "" {
		return "password"
	}
	return s.AuthMethod
}

// RootAuthMethodOf is RootAuthMethod with "" read as the session's own
// method.
func (s Session) RootAuthMethodOf() string {
	if s.RootAuthMethod == "" {
		return s.AuthMethodOf()
	}
	return s.RootAuthMethod
}

// Vault is the unit of organisation. May be local-only on disk or
// server-bound. Server-side rows exist only for server-bound vaults.
//
// OwnerUserID is the single owner (v3 Phase O): always holds an
// Admin-equivalent grant that members.manage cannot revoke; transferable via
// the transfer-ownership endpoint. CreatedBy is historical provenance and is
// nullified (uuid.Nil) when the creator exercises LGPD erasure after
// transferring ownership away. CopiedFrom is non-nil JSON provenance when the
// vault was created by share-a-copy.
type Vault struct {
	ID          uuid.UUID
	Slug        string
	Name        string
	CreatedBy   uuid.UUID
	OwnerUserID uuid.UUID
	CopiedFrom  []byte
	CreatedAt   time.Time

	// Enterprise (docs/SPEC-ENTERPRISE.md §5, migration 0020). Kind is
	// standard|personal|group|org ("" reads as standard); OwnerGroupID is
	// set iff Kind is group; ReadOnly is the book-wide read-only flag
	// (§6.4); ArchivedAt clamps everyone to ARCHIVE_KEEP (§6.3).
	Kind         string
	OwnerGroupID *uuid.UUID
	ReadOnly     bool
	ArchivedAt   *time.Time
}

// Book kinds (docs/SPEC-ENTERPRISE.md §5.1).
const (
	KindStandard = "standard"
	KindPersonal = "personal"
	KindGroup    = "group"
	KindOrg      = "org"
)

// BookKind is v.Kind with the empty value read as standard.
func (v Vault) BookKind() string {
	if v.Kind == "" {
		return KindStandard
	}
	return v.Kind
}

// Role is a named capability set scoped to a single vault. Seed roles
// (Admin/Editor/Viewer/Commenter) are protected by IsSeed = true.
type Role struct {
	ID           uuid.UUID
	VaultID      uuid.UUID
	Name         string
	Capabilities CapabilitySet
	IsSeed       bool
	// MirrorReadOnly marks a role clamped to read-only because the vault
	// is a mirror on this server: denials answer "mirror_read_only".
	MirrorReadOnly bool
	// Access is the enterprise summary of how the role was resolved
	// (docs/SPEC-ENTERPRISE.md §5.5, §6.6); nil when the resolver that
	// produced the role does not compute it (federation followers, tests).
	Access *Access
}

// Access explains an effective role: the level, every source that
// contributed (via) and every ceiling that removed something.
type Access struct {
	Level    string   `json:"level"` // admin|edit|comment|read
	ReadOnly bool     `json:"read_only"`
	Via      []string `json:"via"`
	Ceilings []string `json:"ceilings"`
	// Org reports that an organization exists: only then do payloads
	// carry kind, group and access (§2).
	Org bool `json:"-"`
}

// HasCeiling reports whether the named ceiling removed a capability.
func (a *Access) HasCeiling(name string) bool {
	if a == nil {
		return false
	}
	for _, c := range a.Ceilings {
		if c == name {
			return true
		}
	}
	return false
}

// MirrorCapabilities is everything a role may keep on a mirror vault.
var MirrorCapabilities = CapabilitySet{CapNoteRead, CapVaultExport}

// ClampToMirror intersects the role with MirrorCapabilities.
func (r Role) ClampToMirror() Role {
	clamped := CapabilitySet{}
	for _, c := range MirrorCapabilities {
		if r.Capabilities.Has(c) {
			clamped = append(clamped, c)
		}
	}
	cut := len(clamped) < len(r.Capabilities)
	r.Capabilities = clamped
	r.MirrorReadOnly = true
	if r.Access != nil {
		// The access summary is shared with the resolver's cache: copy.
		a := *r.Access
		a.Ceilings = append([]string(nil), a.Ceilings...)
		if cut && !a.HasCeiling("mirror") {
			a.Ceilings = append(a.Ceilings, "mirror")
			sort.Strings(a.Ceilings)
		}
		a.ReadOnly = clamped.Has(CapNoteRead) && !clamped.Has(CapNoteEdit)
		if a.Level != "none" {
			a.Level = "read"
			if !clamped.Has(CapNoteRead) {
				a.Level = "none"
			}
		}
		r.Access = &a
	}
	return r
}

// Member is a (user, vault, role) triple.
type Member struct {
	VaultID  uuid.UUID
	UserID   uuid.UUID
	RoleID   uuid.UUID
	JoinedAt time.Time
	// InvitedBy is who invited the member (LUMI-21); nil when unknown.
	InvitedBy *uuid.UUID
}

// Invite is a one-shot or limited-use registration/join token.
type Invite struct {
	Token         string
	VaultID       uuid.UUID
	InviterUserID uuid.UUID
	RoleID        uuid.UUID
	EmailHint     string
	MaxUses       int
	UseCount      int
	ExpiresAt     time.Time
	CreatedAt     time.Time
	RevokedAt     *time.Time
	// InviteeUserID addresses the invite to one account (LUMI-26): only
	// that account may accept it. nil for link invites.
	InviteeUserID *uuid.UUID
}

// PendingInvite is an invite addressed to the reader (LUMI-26).
type PendingInvite struct {
	Token           string
	VaultID         uuid.UUID
	VaultName       string
	VaultSlug       string
	RoleID          uuid.UUID
	RoleName        string
	InviterUserID   uuid.UUID
	InviterUsername string
	ExpiresAt       time.Time
	CreatedAt       time.Time
}

// Note is metadata for a markdown file inside a vault. ID is the filename
// stem; uniqueness is per-vault (composite PK with VaultID).
//
// ChangeSeq is the vault seq of the note's last change on this server
// (SPEC-LIVROS §3.4); stamped by the store, ignored on input.
//
// CRDTEpoch identifies the note's CRDT history ("lineage", see
// docs/CRDT-CLIENT-PROTOCOL.md §12). It is opaque and changes whenever a
// new history starts for the id: creation, delete+recreate, seeding from
// the file. Edits, FS diff merges, compaction and moves keep it. On
// insert an empty value is replaced by a fresh epoch; on update the
// stored value is kept (only the CRDT registry rotates it).
type Note struct {
	ID        string
	VaultID   uuid.UUID
	Path      string
	Title     string
	CreatedAt time.Time
	UpdatedAt time.Time
	ChangeSeq int64
	CRDTEpoch string
	// Meta is the kind-index subset of the frontmatter (SPEC-CORES-TIPOS
	// §3.1), filled only by the note list and /changes; nil = none known.
	Meta *KindMeta
}

// KindMeta is the frontmatter subset clients need to resolve a note's
// kind without reading it (SPEC-CORES-TIPOS §3.1): only these keys, only
// when present, strings of at most KindMetaMaxLen bytes (longer → absent).
type KindMeta struct {
	Lumi         string `json:"lumi,omitempty"`
	Type         string `json:"type,omitempty"`
	Scope        string `json:"scope,omitempty"`
	LumiView     string `json:"lumi-view,omitempty"`
	KanbanPlugin string `json:"kanban-plugin,omitempty"`
	Overview     *bool  `json:"overview,omitempty"`
}

// KindMetaMaxLen bounds each KindMeta string (bytes).
const KindMetaMaxLen = 64

// KindMetaOf extracts the kind-index subset of a parsed frontmatter; nil
// when none of the keys is present with a usable value.
func KindMetaOf(front map[string]any) *KindMeta {
	if len(front) == 0 {
		return nil
	}
	str := func(k string) string {
		v, ok := front[k].(string)
		if !ok || len(v) > KindMetaMaxLen {
			return ""
		}
		return v
	}
	m := KindMeta{Lumi: str("lumi"), Type: str("type"), Scope: str("scope"),
		LumiView: str("lumi-view"), KanbanPlugin: str("kanban-plugin")}
	if b, ok := front["overview"].(bool); ok {
		m.Overview = &b
	}
	if m == (KindMeta{}) {
		return nil
	}
	return &m
}

// Map is the KindMeta as a JSON-shaped map (the index persistence form).
func (m *KindMeta) Map() map[string]any {
	if m == nil {
		return nil
	}
	out := map[string]any{}
	for k, v := range map[string]string{"lumi": m.Lumi, "type": m.Type, "scope": m.Scope, "lumi-view": m.LumiView, "kanban-plugin": m.KanbanPlugin} {
		if v != "" {
			out[k] = v
		}
	}
	if m.Overview != nil {
		out["overview"] = *m.Overview
	}
	return out
}

// NoteTombstone records a deleted note id at the vault seq of the delete.
type NoteTombstone struct {
	ID  string
	Seq int64
	// Reason is why the id left (docs/SPEC-ENTERPRISE.md §8.8): "deleted"
	// (also for rows older than migration 0026), "hidden" (moved into a
	// restricted folder) or "rekeyed" (NewID is the note's id now).
	Reason  string
	OldPath string
	NewID   string
}

// RetiredID says where the note of an id that no longer names it is
// (docs/SPEC-ENTERPRISE.md §8.7).
type RetiredID struct {
	// Paths is where it is now, or the last path it had ("" = unknown). An
	// id that left more than one note has more than one.
	Paths []string
	// Hidden: home took a note with this id from this server, and did not say
	// more.
	Hidden bool
	// At is when the id last left a note (zero: not known).
	At time.Time
}

// NoteChanges is one page of a vault's change log: notes whose ChangeSeq
// and tombstones whose Seq lie in (after, head], merged in seq order.
// More reports that the page was cut at the limit; the caller continues
// from the highest seq it received.
type NoteChanges struct {
	Notes   []Note
	Deleted []NoteTombstone
	// Files are attachment changes (SPEC.md "Files"), merged into the
	// same seq order and counted against the same page limit.
	Files []FileChange
	Head  int64
	More  bool
}

// File change ops (vault_files.op).
const (
	FileOpPut    = "put"
	FileOpDelete = "delete"
)

// FileChange is the latest change of one attachment path at a vault seq:
// a put (SHA256 and Size of the new bytes) or a delete (both empty).
type FileChange struct {
	Path   string
	Op     string
	SHA256 string
	Size   int64
	Seq    int64
}

// Consent records a user's acceptance of a specific ToS+Privacy version pair.
// Immutable: every acceptance is a new row.
type Consent struct {
	ID             int64
	UserID         uuid.UUID
	TosVersion     string
	PrivacyVersion string
	AcceptedAt     time.Time
	IP             *string
	UserAgent      *string
}

// AuditEntry is recorded for every sensitive action. PII fields are nullable
// because user erasure nullifies them (rows retained for audit integrity).
type AuditEntry struct {
	ID        int64
	UserID    *uuid.UUID
	VaultID   *uuid.UUID
	Action    string
	Payload   []byte
	IP        *string
	UserAgent *string
	CreatedAt time.Time
}

// AuditAction values. Keep in sync with SPEC.md vocabulary.
const (
	ActionAuthLogin       = "auth.login"
	ActionAuthLoginFailed = "auth.login_failed"
	// ActionAdminLoginFailed is a refused admin-panel password login
	// (POST /admin/v1/session); same payload as auth.login_failed.
	ActionAdminLoginFailed   = "admin.login_failed"
	ActionAuthLogout         = "auth.logout"
	ActionAuthRegister       = "auth.register"
	ActionAuthPasswordChange = "auth.password_change"
	ActionUserUpdate         = "user.update"
	ActionUserDelete         = "user.delete"
	ActionUserExportRequest  = "user.export_request"
	ActionVaultCreate        = "vault.create"
	ActionVaultDelete        = "vault.delete"
	ActionVaultUpdate        = "vault.update"
	ActionVaultTransfer      = "vault.transfer"
	ActionVaultCopy          = "vault.copy"
	ActionMemberInvite       = "member.invite"
	ActionMemberAdd          = "member.add"
	ActionMemberRemove       = "member.remove"
	ActionMemberRoleChange   = "member.role_change"
	ActionRoleCreate         = "role.create"
	ActionRoleUpdate         = "role.update"
	ActionRoleDelete         = "role.delete"
	ActionInviteCreate       = "invite.create"
	ActionInviteAccept       = "invite.accept"
	ActionInviteRevoke       = "invite.revoke"
	ActionConsentAccept      = "consent.accept"
	ActionConsentUpdate      = "consent.update"
	ActionNoteCreate         = "note.create"
	ActionNoteEdit           = "note.edit"
	ActionNoteMove           = "note.move"
	ActionNoteDelete         = "note.delete"
	ActionFilePut            = "file.put"     // attachment uploaded or replaced (SPEC.md "Files")
	ActionFileDelete         = "file.delete"  // attachment removed
	ActionImportBatch        = "import.batch" // a batch import ran (counts only; docs/SPEC-LIVROS-SERVIDORES.md §2.4)
	ActionFederationInvite   = "federation.invite"
	ActionFederationAccept   = "federation.accept"
	// ActionFederationRetiredID: a server that has the book from here made a
	// note under an id another note left (docs/SPEC-ENTERPRISE.md §8.7).
	ActionFederationRetiredID = "federation.retired_id"
	ActionFederationRevoke    = "federation.revoke"
	// ActionFederationPeerDenied: home refused a write a follower relayed
	// (the link's users lack the capability in home's control state).
	ActionFederationPeerDenied = "federation.peer_denied"
	// One-way mirrors (docs/SPEC-ESPELHO-SELADO.md part A).
	ActionFederationMirrorViolation = "federation.mirror_violation" // home: a mirror sent content
	ActionMirrorLocalWriteBlocked   = "mirror.local_write_blocked"  // mirror: a local write was refused
	ActionMirrorPromote             = "mirror.promote"
	ActionMirrorPurged              = "mirror.purged"
	// M2/M3 (docs/SPEC-ESPELHO-SELADO.md §A8, §A9, §A15).
	ActionFederationMirrorDivergent = "federation.mirror_divergent" // home: a mirror's copy is not dominated by home's
	ActionFederationErasureLagging  = "federation.erasure_lagging"  // home: a mirror has not applied deletes within the SLA
	ActionFederationUnlinked        = "federation.unlinked"         // home: the mirror's operator unlinked
	// Federation v2 trust (docs/SPEC-ENTERPRISE.md §14, §16.1).
	ActionFederationTrustApprove = "federation.trust.approve"
	ActionFederationTrustUpdate  = "federation.trust.update"
	ActionFederationTrustRevoke  = "federation.trust.revoke"
	ActionFederationTrustRepin   = "federation.trust.repin"
	ActionFederationTrustExpire  = "federation.trust.expire"
	// ActionFederationTrustRotate: a pinned peer rotated its key with a
	// notice signed by the pinned key (overlap starts).
	ActionFederationTrustRotate = "federation.trust.rotate"
	// ActionFederationTrustKeyRefused: a peer presented a key not signed
	// by the pinned one (kept as pending_key for a manual re-pin).
	ActionFederationTrustKeyRefused = "federation.trust.key_refused"
	ActionMirrorIntegrity           = "mirror.integrity" // mirror: an integrity pass rewrote files
	ActionPublishEnable             = "publish.enable"
	ActionPublishDisable            = "publish.disable"

	// Attachments in federation (docs/SPEC-ENTERPRISE.md §14.8.9). No
	// payload holds a path, file name or note title.
	ActionFederationFileRejected = "federation.file_rejected" // receiver: integrity, scan, type or path failure
	ActionFederationFileQuota    = "federation.file_quota"    // receiver: a link reached its file quota (once a day)
	ActionFederationFilesSet     = "federation.files_set"     // a link's `files` switch changed

	// Enterprise (docs/SPEC-ENTERPRISE.md §16.1).
	ActionOrgCreate          = "org.create"
	ActionOrgUpdate          = "org.update"
	ActionOrgDelete          = "org.delete"
	ActionOrgMemberRole      = "org.member_role"
	ActionOrgSelfAdd         = "org.self_add"
	ActionGroupCreate        = "group.create"
	ActionGroupUpdate        = "group.update"
	ActionGroupDelete        = "group.delete"
	ActionGroupReparent      = "group.reparent"
	ActionGroupSelfJoin      = "group.self_join"
	ActionGroupMemberAdd     = "group.member_add"
	ActionGroupMemberRemove  = "group.member_remove"
	ActionGroupMemberRole    = "group.member_role"
	ActionGrantCreate        = "grant.create"
	ActionGrantUpdate        = "grant.update"
	ActionGrantDelete        = "grant.delete"
	ActionVaultKindChange    = "vault.kind_change"
	ActionVaultReadOnly      = "vault.read_only"
	ActionVaultOwnerAutoMove = "vault.owner_auto_transfer"
	ActionAuthStepUp         = "auth.step_up"
)

// Federation binds a vault to a peer server (v3 F1). On the home server the
// row points at a follower; on a follower it points at home. Content/control
// replication over this link lands in F2/F3.
type Federation struct {
	ID           uuid.UUID
	VaultID      uuid.UUID
	Role         string // "home" | "follower" — this server's role for the vault
	PeerURL      string
	PeerPubKey   []byte // Ed25519 public key of the peer
	Jurisdiction *string
	Status       string // "active" | "revoked" | "severed"
	LastAckedSeq int64  // home side: follower's confirmed control-state cursor
	CreatedAt    time.Time
	RevokedAt    *time.Time

	// Mode is "replica" (bidirectional) or "mirror" (one-way, read-only
	// copy). SeverPolicy is what a mirror does when home revokes it.
	Mode        string
	SeverPolicy string // "keep" | "purge"
	// MirrorAckedSeq (home side): highest home vault seq the mirror
	// acknowledged. HomeSeq (mirror side): highest home seq applied.
	MirrorAckedSeq    int64
	HomeSeq           int64
	LastContactAt     *time.Time
	PausedAt          *time.Time
	ResyncRequestedAt *time.Time
	PromotedAt        *time.Time
	// LastIntegrityAt (mirror side): last completed integrity pass.
	LastIntegrityAt *time.Time
	// Publish is the publish policy JSON of a publish mirror link (nil
	// for every other link); see federation.PublishPolicy.
	Publish []byte
	// SeverHiddenAt (follower side, E6): when the kept replica dropped
	// home's restricted notes after this link ended.
	SeverHiddenAt *time.Time
	// Files is the link's attachments switch (docs/SPEC-ENTERPRISE.md
	// §14.8.9; default on).
	Files bool
}

// IsMirrorFollower reports whether this row makes the local vault a
// read-only mirror: a follower-side mirror link not promoted, whatever its
// status (a revoked mirror stays a frozen read-only copy).
func (f Federation) IsMirrorFollower() bool {
	return f.Role == "follower" && f.Mode == "mirror" && f.PromotedAt == nil
}

// TrustedServer is an org trust in a peer server
// (docs/SPEC-ENTERPRISE.md §14.2): pinned to (URL, PublicKey).
type TrustedServer struct {
	ID         uuid.UUID
	URL        string
	PublicKey  []byte
	OrgName    string
	TrustLevel string // "link" | "link_groups"
	// Ceiling clamps every link with the peer (nil: no extra clamp).
	Ceiling CapabilitySet
	// AllowedSubjects are user@peer / group@peer patterns ('*' wildcard
	// on the local part) grants may name (nil: all).
	AllowedSubjects  []string
	ExpiresAt        *time.Time
	ExpiredAt        *time.Time // set once the expiry was applied (links paused, audited)
	ApprovedBy       *uuid.UUID
	ApprovedAt       time.Time
	PreviousKey      []byte
	PreviousKeyUntil *time.Time
	// PendingKey is an unverified key a notice not signed by the pinned
	// key named: shown for information only, never pinned from here.
	PendingKey   []byte
	PendingKeyAt *time.Time
	// RetiredKeys are keys rotated or re-pinned away from: never again.
	RetiredKeys [][]byte
	RotatedAt   *time.Time
	RevokedAt   *time.Time
	UpdatedAt   time.Time
	// FileQuotaMB overrides the receiver's file quota per link with this
	// peer (nil: the server default; 0: no files, §14.8.8).
	FileQuotaMB *int
}

// Trust levels (§14.2).
const (
	TrustLink       = "link"
	TrustLinkGroups = "link_groups"
)

// Live reports a trust that is neither revoked nor past its expiry.
func (t TrustedServer) Live(now time.Time) bool {
	return t.RevokedAt == nil && (t.ExpiresAt == nil || now.Before(*t.ExpiresAt))
}

// FederationInvite is a single-use token a vault admin hands to another
// server's operator out-of-band; accepting it federates the vault.
type FederationInvite struct {
	Token         string
	VaultID       uuid.UUID
	InviterUserID uuid.UUID
	ServerURLHint string
	ExpiresAt     time.Time
	CreatedAt     time.Time
	UsedAt        *time.Time
	RevokedAt     *time.Time
	// Mode ("replica" | "mirror") and SeverPolicy ("keep" | "purge") are
	// fixed by home at invite time.
	Mode        string
	SeverPolicy string
	// Publish is the publish policy JSON (nil = not a publish mirror).
	Publish []byte
}

// PublishSetting is a mirror operator's opt-in to serve a publish mirror
// anonymously (publish_settings, migration 0012).
type PublishSetting struct {
	VaultID   uuid.UUID
	BasePath  string // "/p/<slug>"
	Robots    string // "noindex" | "index"
	EnabledAt time.Time
}

// IssueIndexRow is one persisted row of the issue index (migration 0018,
// docs/SPEC-PROJECTS-V2.md §3.5): a note of an indexed kind (or one that
// carries a retired key, Kind "") with its raw frontmatter, read at
// ChangeSeq.
type IssueIndexRow struct {
	NoteID    string
	Path      string
	Kind      string
	ChangeSeq int64
	Meta      map[string]any
	// Tasks are the body's task counts of an issue row (SPEC-QUADRO-VIVO
	// §6.3); nil for other kinds.
	Tasks *IssueTasks
}

// IssueTasks is an issue's task counts and its open tasks' due dates
// (sorted, at most 32): `late` is derived at query time from DueOpen and
// ctx.today. Reg fingerprints the task status registry the counts were
// made with (a registry change recounts).
type IssueTasks struct {
	Done     int      `json:"done"`
	Doing    int      `json:"doing"`
	Todo     int      `json:"todo"`
	Canceled int      `json:"canceled"`
	DueOpen  []string `json:"due_open"`
	Reg      string   `json:"reg,omitempty"`
}

// IssueIndexSchema is index_schema: bump it when the row shape or the
// kinds change, so persisted rows of the old shape are rebuilt.
const IssueIndexSchema = 2 // 2: issue rows carry task counts (SPEC-QUADRO-VIVO §6.3)

// IssueIndexStoreSchema is the persisted form's version (issue_index_state
// .schema): another value rebuilds the index from the files once. It moves
// with IssueIndexSchema and also when only the stored rows change shape
// (3: kind-meta rows of plain notes, SPEC-CORES-TIPOS §3.1), which clients
// never see.
const IssueIndexStoreSchema = 3
