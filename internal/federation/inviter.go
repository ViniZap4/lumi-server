package federation

import (
	"context"
	"errors"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/capguard"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// InviteTTLMax is the longest a new federation invite lives; a later
// expiry is brought back to it.
const InviteTTLMax = 30 * 24 * time.Hour

// InviterChecker reports whether a person may federate a book right now:
// an active account holding vault.federate on it, and vault.manage too
// for a publish mirror (the rule of creating the invite).
type InviterChecker interface {
	MayFederate(ctx context.Context, vaultID, userID uuid.UUID, publish bool) (bool, error)
	// StillMayFederate is the same from the database, past every cache.
	StillMayFederate(ctx context.Context, vaultID, userID uuid.UUID, publish bool) (bool, error)
}

type inviters struct {
	roles capguard.Resolver
	users UserGetter
}

// NewInviters answers InviterChecker from the effective access of every
// path (membership, owner, groups, organization).
func NewInviters(roles capguard.Resolver, users UserGetter) InviterChecker {
	return inviters{roles: roles, users: users}
}

func (i inviters) MayFederate(ctx context.Context, vaultID, userID uuid.UUID, publish bool) (bool, error) {
	u, err := i.users.GetByID(ctx, userID)
	if errors.Is(err, domain.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if u.DisabledAt != nil {
		return false, nil
	}
	role, err := i.roles.RoleForUser(ctx, vaultID, userID)
	if errors.Is(err, domain.ErrNotFound) || errors.Is(err, domain.ErrForbidden) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return role.Capabilities.Has(domain.CapVaultFederate) &&
		(!publish || role.Capabilities.Has(domain.CapVaultManage)), nil
}

func (i inviters) StillMayFederate(ctx context.Context, vaultID, userID uuid.UUID, publish bool) (bool, error) {
	if c, ok := i.roles.(interface{ Forget(vaultID uuid.UUID) }); ok {
		c.Forget(vaultID)
	}
	return i.MayFederate(ctx, vaultID, userID, publish)
}

// inviterMay re-checks an invite's author when it is accepted. The invite
// hands a whole copy of the book to another server, so it must not outlive
// the access of the person who made it, however that access ended.
func (s *Service) inviterMay(ctx context.Context, inv domain.FederationInvite) (bool, error) {
	if s.inviters == nil {
		return false, nil
	}
	return s.inviters.MayFederate(ctx, inv.VaultID, inv.InviterUserID, UnmarshalPublish(inv.Publish) != nil)
}

// inviterStillMay asks again inside the write that uses the invite: the
// author may have lost the book since inviterMay.
func (s *Service) inviterStillMay(ctx context.Context, inv domain.FederationInvite) (bool, error) {
	if s.inviters == nil {
		return false, nil
	}
	return s.inviters.StillMayFederate(ctx, inv.VaultID, inv.InviterUserID, UnmarshalPublish(inv.Publish) != nil)
}
