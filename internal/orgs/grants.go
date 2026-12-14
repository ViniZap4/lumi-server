package orgs

import (
	"context"
	"errors"
	"strings"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/access"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// GrantInput is PUT /api/vaults/:vault/grants.
type GrantInput struct {
	SubjectKind string
	SubjectID   *uuid.UUID
	RoleID      uuid.UUID
	NoInherit   bool
}

// sensitiveRole reports a role whose grant needs step-up (§15.2): a
// wildcard, members.*, roles.*, vault.*, folder.manage or book.kind.
func sensitiveRole(r domain.Role) bool {
	for _, c := range r.Capabilities {
		s := string(c)
		switch {
		case s == "*", strings.HasSuffix(s, ".*"),
			strings.HasPrefix(s, "members."), strings.HasPrefix(s, "roles."), strings.HasPrefix(s, "vault."),
			c == domain.CapFolderManage, c == domain.CapBookKind:
			return true
		}
	}
	return false
}

func grantError(code string) error {
	switch code {
	case access.GrantOK:
		return nil
	case access.GrantBookKind:
		return domain.ErrBookKind
	case access.GrantOrgRequired:
		return domain.ErrOrgRequired
	case access.GrantUnknownGroup:
		return domain.ErrUnknownGroup
	case access.GrantUnknownRole:
		return domain.ErrUnknownRole
	}
	return domain.ErrOrgForbidden
}

// grantContext loads what a grant check reads. A server admin acts with
// the owner's standing (§3.2) except on personal books (§7.2).
func (s *Service) grantContext(ctx context.Context, a Actor, vaultID uuid.UUID) (*access.Snapshot, *access.Book, domain.Role, uuid.UUID, error) {
	snap, err := s.resolver.Snapshot(ctx)
	if err != nil {
		return nil, nil, domain.Role{}, uuid.Nil, err
	}
	book, err := s.resolver.Book(ctx, vaultID)
	if err != nil {
		return nil, nil, domain.Role{}, uuid.Nil, err
	}
	if a.ServerAdmin {
		// Group and org books only (§7.3): an admin never acts with a
		// standard or personal book's owner standing.
		if book.Kind != domain.KindGroup && book.Kind != domain.KindOrg {
			return nil, nil, domain.Role{}, uuid.Nil, domain.ErrBookKind
		}
		// Owner's standing; ceilings still apply (archived takes no grant).
		eff := access.Resolve(snap, book, book.Owner, nil, s.isMirror(ctx, vaultID))
		return snap, book, eff.Role, book.Owner, nil
	}
	role, err := s.roles().RoleForUser(ctx, vaultID, a.UserID)
	if err != nil {
		return nil, nil, domain.Role{}, uuid.Nil, err
	}
	return snap, book, role, a.UserID, nil
}

// ListGrants lists a book's grants. Anyone with access may list; a guest
// sees names only of the groups they belong to (§6.1).
func (s *Service) ListGrants(ctx context.Context, a Actor, vaultID uuid.UUID) ([]access.GrantRow, error) {
	snap, err := s.resolver.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	if !a.ServerAdmin {
		if _, err := s.roles().RoleForUser(ctx, vaultID, a.UserID); err != nil {
			return nil, err
		}
	} else {
		b, err := s.resolver.Book(ctx, vaultID)
		if err != nil {
			return nil, err
		}
		if b.Kind == domain.KindPersonal {
			return []access.GrantRow{}, nil
		}
	}
	rows, err := s.store.ListGrants(ctx, vaultID)
	if err != nil {
		return nil, err
	}
	if !a.ServerAdmin && snap.OrgRole(a.UserID) == access.OrgGuest {
		for i := range rows {
			if rows[i].SubjectKind == "group" && rows[i].SubjectID != nil && snap.GroupRole(a.UserID, *rows[i].SubjectID) == "" {
				rows[i].GroupSlug, rows[i].GroupName = "", "Outro grupo"
				rows[i].SubjectID = nil
			}
		}
	}
	return rows, nil
}

// PutGrant creates or changes the grant of (book, subject) (§6.1).
func (s *Service) PutGrant(ctx context.Context, a Actor, vaultID uuid.UUID, in GrantInput) (access.GrantRow, bool, error) {
	snap, book, role, actorID, err := s.grantContext(ctx, a, vaultID)
	if err != nil {
		return access.GrantRow{}, false, err
	}
	if role.MirrorReadOnly {
		return access.GrantRow{}, false, domain.ErrMirrorReadOnly
	}
	var subject uuid.UUID
	switch in.SubjectKind {
	case "group":
		if in.SubjectID == nil {
			return access.GrantRow{}, false, domain.ErrUnknownGroup
		}
		subject = *in.SubjectID
	case "org":
		if in.SubjectID != nil {
			return access.GrantRow{}, false, invalid("subject_id", "must be empty for an org grant")
		}
	default:
		return access.GrantRow{}, false, invalid("subject_kind", "group or org")
	}
	var target *domain.Role
	if r, ok := book.Roles[in.RoleID]; ok {
		target = &r
	}
	if err := grantError(access.AuthorizeGrant(snap, book, actorID, role.Capabilities, in.SubjectKind, subject, target)); err != nil {
		return access.GrantRow{}, false, err
	}
	if sensitiveRole(*target) && !a.StepUp {
		return access.GrantRow{}, false, domain.ErrStepUpRequired
	}
	// Changing an existing grant is checked against its current role too
	// (no lowering someone else's admin grant without covering it).
	if prev, err := s.store.FindGrant(ctx, vaultID, in.SubjectKind, in.SubjectID); err == nil {
		if pr, ok := book.Roles[prev.RoleID]; ok {
			if err := grantError(access.AuthorizeGrant(snap, book, actorID, role.Capabilities, in.SubjectKind, subject, &pr)); err != nil {
				return access.GrantRow{}, false, err
			}
			if sensitiveRole(pr) && !a.StepUp {
				return access.GrantRow{}, false, domain.ErrStepUpRequired
			}
		}
	} else if !errors.Is(err, domain.ErrNotFound) {
		return access.GrantRow{}, false, err
	}
	vid := vaultID
	row := access.GrantRow{VaultID: vaultID, SubjectKind: in.SubjectKind, SubjectID: in.SubjectID, RoleID: in.RoleID, NoInherit: in.NoInherit}
	out, created, err := s.store.PutGrant(ctx, row, a.ptr(), func(created bool, prev access.GrantRow) domain.AuditEntry {
		action := domain.ActionGrantCreate
		payload := map[string]any{"vault_id": vaultID, "subject_kind": in.SubjectKind, "role_id": in.RoleID,
			"role": target.Name, "no_inherit": in.NoInherit}
		if in.SubjectID != nil {
			payload["subject_id"] = *in.SubjectID
		}
		if !created {
			action = domain.ActionGrantUpdate
			payload["grant_id"] = prev.ID
			payload["old_role_id"] = prev.RoleID
			payload["old_no_inherit"] = prev.NoInherit
		}
		return audit(a, &vid, action, payload)
	})
	if err != nil {
		return access.GrantRow{}, false, err
	}
	s.resolver.InvalidateVault(vaultID)
	return out, created, nil
}

// DeleteGrant removes a grant (§6.1): the same checks as creating it.
func (s *Service) DeleteGrant(ctx context.Context, a Actor, vaultID, grantID uuid.UUID) error {
	snap, book, role, actorID, err := s.grantContext(ctx, a, vaultID)
	if err != nil {
		return err
	}
	if role.MirrorReadOnly {
		return domain.ErrMirrorReadOnly
	}
	g, err := s.store.GetGrant(ctx, vaultID, grantID)
	if err != nil {
		return err
	}
	var subject uuid.UUID
	if g.SubjectID != nil {
		subject = *g.SubjectID
	}
	var target *domain.Role
	if r, ok := book.Roles[g.RoleID]; ok {
		target = &r
	}
	if err := grantError(access.AuthorizeGrant(snap, book, actorID, role.Capabilities, g.SubjectKind, subject, target)); err != nil {
		return err
	}
	if sensitiveRole(*target) && !a.StepUp {
		return domain.ErrStepUpRequired
	}
	vid := vaultID
	if err := s.store.DeleteGrant(ctx, vaultID, grantID, a.ptr(), func(g access.GrantRow) domain.AuditEntry {
		payload := map[string]any{"vault_id": vaultID, "grant_id": g.ID, "subject_kind": g.SubjectKind, "role_id": g.RoleID, "role": g.RoleName}
		if g.SubjectID != nil {
			payload["subject_id"] = *g.SubjectID
		}
		return audit(a, &vid, domain.ActionGrantDelete, payload)
	}); err != nil {
		return err
	}
	s.resolver.InvalidateVault(vaultID)
	return nil
}
