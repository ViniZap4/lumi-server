package domain

import "strings"

// Capability is a permission identifier in dotted form. Examples: "note.read",
// "members.invite", "vault.manage". The wildcards "*" and "<prefix>.*" are
// allowed in CapabilitySet values (not in capability lookup needles).
type Capability string

// Built-in capability constants. Keep this list in sync with SPEC.md
// "Capability vocabulary".
const (
	CapAll Capability = "*"

	CapNoteRead   Capability = "note.read"
	CapNoteCreate Capability = "note.create"
	CapNoteEdit   Capability = "note.edit"
	CapNoteDelete Capability = "note.delete"
	CapNoteMove   Capability = "note.move"
	// CapNoteComment writes comments through the comment.* ops only
	// (docs/SPEC-QUADRO-VIVO.md §10.3).
	CapNoteComment Capability = "note.comment"
	CapNoteAll     Capability = "note.*"

	CapMembersInvite Capability = "members.invite"
	CapMembersManage Capability = "members.manage"
	CapMembersAll    Capability = "members.*"

	CapRolesManage Capability = "roles.manage"
	CapRolesAll    Capability = "roles.*"

	CapVaultManage   Capability = "vault.manage"
	CapVaultExport   Capability = "vault.export"
	CapVaultFederate Capability = "vault.federate"
	CapVaultAll      Capability = "vault.*"

	CapAuditRead Capability = "audit.read"

	// CapFolderManage manages restricted folders (docs/SPEC-ENTERPRISE.md
	// §8, wave E5); CapBookKind changes a book's kind and owning group
	// (§5.4). Both are held only through "*" among the seed roles.
	CapFolderManage Capability = "folder.manage"
	CapBookKind     Capability = "book.kind"

	// CapWebhookManage creates, changes, rotates, tests and redrives a
	// book's outbound webhooks (docs/SPEC-EVENTS.md §6.1). Held through
	// "*" among the seed roles (Admin), assignable to custom roles, and in
	// the agent hard floor (§6.3): a webhook is a standing channel.
	CapWebhookManage Capability = "webhook.manage"
)

// CapabilitySet is the capability list granted to a role. Values may include
// wildcards. Use Has() rather than membership tests; wildcards must expand.
type CapabilitySet []Capability

// Has reports whether the set grants the requested capability.
//
// Wildcard semantics:
//   - "*" matches any capability.
//   - "note.*" matches "note.read", "note.edit", etc., but not "note" alone.
//   - exact strings match themselves only.
//
// The needle should not contain wildcards.
func (cs CapabilitySet) Has(c Capability) bool {
	needle := string(c)
	for _, granted := range cs {
		s := string(granted)
		if s == "*" || s == needle {
			return true
		}
		if strings.HasSuffix(s, ".*") {
			prefix := strings.TrimSuffix(s, "*") // keeps trailing dot
			if strings.HasPrefix(needle, prefix) && len(needle) > len(prefix) {
				return true
			}
		}
	}
	return false
}

// Covers reports whether cs grants everything other grants, i.e. whether a
// holder of cs may hand out a role carrying other without escalating. Each
// entry of other (wildcards included) must be matched by Has: "*" is only
// covered by "*", "note.*" by "*" or "note.*", and an exact capability by
// any pattern that matches it. An empty other is always covered.
func (cs CapabilitySet) Covers(other CapabilitySet) bool {
	for _, c := range other {
		if !cs.Has(c) {
			return false
		}
	}
	return true
}

// SeedRoles returns the canonical seed-role definitions. Vault creation seeds
// these into vault_roles with is_seed = true.
func SeedRoles() map[string]CapabilitySet {
	return map[string]CapabilitySet{
		"Admin": {CapAll},
		"Editor": {
			CapNoteRead, CapNoteCreate, CapNoteEdit, CapNoteDelete, CapNoteMove, CapNoteComment,
		},
		"Viewer":    {CapNoteRead},
		"Commenter": {CapNoteRead, CapNoteComment},
	}
}
