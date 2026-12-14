package access

import (
	"bytes"
	"context"
	"slices"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// MatrixRow is one (user, book) pair of the access matrix
// (docs/SPEC-ENTERPRISE.md §15.1): levels and sources, never content.
type MatrixRow struct {
	UserID   uuid.UUID
	VaultID  uuid.UUID
	Level    string
	Via      []string
	Ceilings []string
}

func row(user, vault uuid.UUID, eff Effective) (MatrixRow, bool) {
	if !eff.Found || eff.Role.Access == nil || eff.Role.Access.Level == "none" {
		return MatrixRow{}, false
	}
	a := eff.Role.Access
	return MatrixRow{UserID: user, VaultID: vault, Level: a.Level, Via: a.Via, Ceilings: a.Ceilings}, true
}

// sortRows orders by book then user (byte order equals the order of the
// canonical string form).
func sortRows(rows []MatrixRow) {
	slices.SortFunc(rows, func(a, b MatrixRow) int {
		if c := bytes.Compare(a.VaultID[:], b.VaultID[:]); c != 0 {
			return c
		}
		return bytes.Compare(a.UserID[:], b.UserID[:])
	})
}

// MatrixForVault lists everyone with access to one book.
func (r *Resolver) MatrixForVault(ctx context.Context, vaultID uuid.UUID) ([]MatrixRow, error) {
	snap, err := r.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	book, err := r.Book(ctx, vaultID)
	if err != nil {
		return nil, err
	}
	direct, err := r.store.DirectRoles(ctx, vaultID)
	if err != nil {
		return nil, err
	}
	candidates := map[uuid.UUID]bool{book.Owner: true}
	for u := range direct {
		candidates[u] = true
	}
	if snap.Exists && book.Kind != domain.KindPersonal {
		for _, g := range book.Grants {
			switch g.SubjectKind {
			case "org":
				for u := range snap.OrgRoles {
					candidates[u] = true
				}
			case "group":
				if g.NoInherit {
					for u, gs := range snap.Memberships {
						if _, ok := gs[g.SubjectID]; ok {
							candidates[u] = true
						}
					}
				} else {
					for u := range snap.UsersInSubtree(g.SubjectID) {
						candidates[u] = true
					}
				}
			}
		}
		if book.OwnerGroup != nil {
			for u, gs := range snap.Memberships {
				if gs[*book.OwnerGroup] == GroupOwner {
					candidates[u] = true
				}
			}
		}
	}
	out := make([]MatrixRow, 0, len(candidates))
	for u := range candidates {
		var d *domain.Role
		if role, ok := direct[u]; ok {
			d = &role
		}
		if mr, ok := row(u, vaultID, Resolve(snap, book, u, d, false)); ok {
			out = append(out, mr)
		}
	}
	sortRows(out)
	return out, nil
}

// MatrixForUser lists every book one user can reach.
func (r *Resolver) MatrixForUser(ctx context.Context, userID uuid.UUID) ([]MatrixRow, error) {
	snap, err := r.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	ids, err := r.CandidateBooks(ctx, userID)
	if err != nil {
		return nil, err
	}
	books, err := r.Books(ctx, ids)
	if err != nil {
		return nil, err
	}
	direct, err := r.store.UserDirectRoles(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]MatrixRow, 0, len(books))
	for id, b := range books {
		var d *domain.Role
		if role, ok := direct[id]; ok {
			d = &role
		}
		if mr, ok := row(userID, id, Resolve(snap, b, userID, d, false)); ok {
			out = append(out, mr)
		}
	}
	sortRows(out)
	return out, nil
}

// MatrixForGroup lists what the members of a group (and of its
// sub-groups) reach: every book granted to the group or to an ancestor
// whose grant inherits down, or owned by the group (grantBooks), with
// each member's full effective access there. It runs the bulk matrix.
func (r *Resolver) MatrixForGroup(ctx context.Context, groupID uuid.UUID, grantBooks []uuid.UUID) ([]MatrixRow, error) {
	snap, err := r.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	if snap.Groups[groupID] == nil {
		return nil, domain.ErrNotFound
	}
	users := snap.UsersInSubtree(groupID)
	books, err := r.Books(ctx, grantBooks)
	if err != nil {
		return nil, err
	}
	direct, err := r.store.BooksDirectRoles(ctx, grantBooks)
	if err != nil {
		return nil, err
	}
	list := make([]*Book, 0, len(books))
	for _, b := range books {
		list = append(list, b)
	}
	return MatrixAll(snap, list, direct, users), nil
}
