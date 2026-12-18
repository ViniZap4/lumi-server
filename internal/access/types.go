package access

import (
	"time"

	"github.com/google/uuid"
)

// Rows shared by the enterprise store (internal/storage/pg), the services
// (internal/orgs, internal/groups) and the admin API.

// Org is the organization row (§3.1).
type Org struct {
	ID                 uuid.UUID
	Name               string
	Slug               string
	DefaultRole        string
	AuditRetentionDays int
	CreatedAt          time.Time
}

// OrgMemberRow is one account with its org role.
type OrgMemberRow struct {
	UserID      uuid.UUID
	Username    string
	DisplayName string
	Role        string
	Disabled    bool
}

// GroupInfo is a group with its tree position and member count.
type GroupInfo struct {
	ID          uuid.UUID
	Slug        string
	Name        string
	ParentID    *uuid.UUID
	Depth       int
	Description string
	Members     int
	CreatedAt   time.Time
}

// GroupMemberRow is one membership of a group.
type GroupMemberRow struct {
	GroupID     uuid.UUID
	UserID      uuid.UUID
	Username    string
	DisplayName string
	Role        string
	Manual      bool
	IdP         bool
	AddedAt     time.Time
}

// UserGroup is one group of a user, for /api/me/groups and
// /admin/v1/users/{id}/groups.
type UserGroup struct {
	Group GroupInfo
	Role  string
}

// GrantRow is a book grant as listed (§6.1).
type GrantRow struct {
	ID          uuid.UUID
	VaultID     uuid.UUID
	SubjectKind string
	SubjectID   *uuid.UUID
	// SubjectRef is "<slug>@<peer url>" of a remote_group grant (E6).
	SubjectRef string
	GroupSlug  string
	GroupName  string
	RoleID     uuid.UUID
	RoleName   string
	NoInherit  bool
	CreatedAt  time.Time
}

// BookMeta is what admins may see of a book (§7.1): metadata only.
// Members and Grants are left zero for personal books.
type BookMeta struct {
	ID              uuid.UUID
	Slug            string
	Name            string
	Kind            string
	OwnerID         uuid.UUID
	OwnerUsername   string
	GroupID         *uuid.UUID
	GroupSlug       string
	GroupName       string
	ReadOnly        bool
	Archived        bool
	CreatedAt       time.Time
	Bytes           int64
	Notes           int
	Attachments     int
	LastActivityAt  *time.Time
	Members         int
	Grants          int
	FederationLinks int
}

// OwnerTransfer is an automatic ownership move of a group or org book
// (§5.3).
type OwnerTransfer struct {
	VaultID  uuid.UUID
	OldOwner uuid.UUID
	NewOwner uuid.UUID
}
