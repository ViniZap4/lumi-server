package access

import (
	"bytes"
	"slices"
	"sort"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// The bulk matrix (§15.1 access matrix over many users and books) computes
// the same level, via and ceilings as Resolve with capability bitmasks
// over the vocabulary, walking each grant's reached users once instead of
// resolving every (user, book) pair. TestMatrixAll_MatchesResolve holds
// the two together.

type capMask uint32

var vocabBit = func() map[domain.Capability]capMask {
	m := map[domain.Capability]capMask{}
	for i, c := range Vocabulary {
		m[c] = 1 << i
	}
	return m
}()

func maskOf(set domain.CapabilitySet) capMask {
	var m capMask
	for i, c := range Vocabulary {
		if set.Has(c) {
			m |= 1 << i
		}
	}
	return m
}

var (
	archiveMask  = maskOf(archiveKeep)
	readOnlyMask = maskOf(readOnlyKeep)
	mirrorMask   = maskOf(domain.MirrorCapabilities)
	bitManage    = vocabBit[domain.CapVaultManage]
	bitEdit      = vocabBit[domain.CapNoteEdit]
	bitComment   = vocabBit[domain.CapNoteComment]
	bitRead      = vocabBit[domain.CapNoteRead]
)

func levelOf(m capMask) string {
	switch {
	case m&bitManage != 0:
		return "admin"
	case m&bitEdit != 0:
		return "edit"
	case m&bitComment != 0:
		return "comment"
	case m&bitRead != 0:
		return "read"
	}
	return "none"
}

// matrixIndex numbers every user in byte order (so rows come out sorted)
// and lists, per group, the users it reaches: members of the group and of
// its descendants (subtree), its direct members, and its owners.
type matrixIndex struct {
	users   []uuid.UUID
	idx     map[uuid.UUID]int
	subtree map[uuid.UUID][]int
	direct  map[uuid.UUID][]int
	owners  map[uuid.UUID][]int
	orgUser []int
}

func buildIndex(s *Snapshot, books []*Book, direct map[uuid.UUID]map[uuid.UUID]domain.Role) *matrixIndex {
	ix := &matrixIndex{idx: map[uuid.UUID]int{}, subtree: map[uuid.UUID][]int{}, direct: map[uuid.UUID][]int{}, owners: map[uuid.UUID][]int{}}
	seen := map[uuid.UUID]bool{}
	note := func(u uuid.UUID) {
		if !seen[u] {
			seen[u] = true
			ix.users = append(ix.users, u)
		}
	}
	for _, b := range books {
		note(b.Owner)
		for u := range direct[b.ID] {
			note(u)
		}
	}
	if s != nil && s.Exists {
		for u := range s.OrgRoles {
			note(u)
		}
		for u := range s.Memberships {
			note(u)
		}
	}
	slices.SortFunc(ix.users, func(a, b uuid.UUID) int { return bytes.Compare(a[:], b[:]) })
	for i, u := range ix.users {
		ix.idx[u] = i
	}
	if s == nil || !s.Exists {
		return ix
	}
	for u, gs := range s.Memberships {
		for g, role := range gs {
			if s.Groups[g] == nil {
				continue
			}
			ix.direct[g] = append(ix.direct[g], ix.idx[u])
			if role == GroupOwner {
				ix.owners[g] = append(ix.owners[g], ix.idx[u])
			}
		}
	}
	for g := range s.Groups {
		in := map[int]bool{}
		for _, x := range append([]uuid.UUID{g}, s.Descendants(g)...) {
			for _, u := range ix.direct[x] {
				if !in[u] {
					in[u] = true
					ix.subtree[g] = append(ix.subtree[g], u)
				}
			}
		}
	}
	for u := range s.OrgRoles {
		if s.ReceivesOrgGrants(u) {
			ix.orgUser = append(ix.orgUser, ix.idx[u])
		}
	}
	return ix
}

type source struct {
	via  string
	mask capMask
}

// MatrixAll computes the access rows of every user in every given book,
// ordered by book then user. direct maps book → user → direct role.
// users, when not nil, restricts the rows to those users.
func MatrixAll(s *Snapshot, books []*Book, direct map[uuid.UUID]map[uuid.UUID]domain.Role, users map[uuid.UUID]bool) []MatrixRow {
	books = slices.Clone(books)
	slices.SortFunc(books, func(a, b *Book) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	ix := buildIndex(s, books, direct)
	allowed := make([]bool, len(ix.users))
	for i, u := range ix.users {
		allowed[i] = users == nil || users[u]
	}
	bits := make([]uint64, len(ix.users))
	var out []MatrixRow
	var sources []source
	empty := []string{}
	for _, b := range books {
		clear(bits)
		sources = sources[:0]
		// addSource registers a source; a book with more than 64 distinct
		// sources (one grant per subject, so not in practice) merges the
		// overflow into the last slot.
		addSource := func(via string, m capMask) int {
			for i, src := range sources {
				if src.via == via && src.mask == m {
					return i
				}
			}
			if len(sources) == 64 {
				sources[63].mask |= m
				return 63
			}
			sources = append(sources, source{via: via, mask: m})
			return len(sources) - 1
		}
		markAll := func(list []int, i int) {
			bit := uint64(1) << uint(i)
			for _, u := range list {
				bits[u] |= bit
			}
		}
		kind := b.Kind
		if kind == "" {
			kind = domain.KindStandard
		}
		adminMask := maskOf(b.adminRole().Capabilities)
		if b.Owner != uuid.Nil {
			markAll([]int{ix.idx[b.Owner]}, addSource("owner", adminMask))
		}
		for u, r := range direct[b.ID] {
			if kind == domain.KindPersonal && u != b.Owner {
				continue
			}
			markAll([]int{ix.idx[u]}, addSource("direct", maskOf(r.Capabilities)))
		}
		if kind != domain.KindPersonal && s != nil && s.Exists {
			for _, g := range b.Grants {
				r, ok := b.Roles[g.RoleID]
				if !ok {
					continue
				}
				m := maskOf(r.Capabilities)
				switch g.SubjectKind {
				case "org":
					markAll(ix.orgUser, addSource("org", m))
				case "group":
					grp := s.Groups[g.SubjectID]
					if grp == nil {
						continue
					}
					reached := ix.subtree[g.SubjectID]
					if g.NoInherit {
						reached = ix.direct[g.SubjectID]
					}
					markAll(reached, addSource("group:"+grp.Slug, m))
				}
			}
			if kind == domain.KindGroup && b.OwnerGroup != nil {
				if grp := s.Groups[*b.OwnerGroup]; grp != nil {
					markAll(ix.owners[*b.OwnerGroup], addSource("group-owner:"+grp.Slug, adminMask))
				}
			}
		}
		// One mask and via slice per distinct source combination.
		type combo struct {
			mask capMask
			via  []string
		}
		combos := map[uint64]combo{}
		for u, set := range bits {
			if set == 0 || !allowed[u] {
				continue
			}
			cb, ok := combos[set]
			if !ok {
				seen := map[string]bool{}
				for i := range sources {
					if set&(1<<uint(i)) == 0 || sources[i].mask == 0 {
						continue
					}
					cb.mask |= sources[i].mask
					if !seen[sources[i].via] {
						seen[sources[i].via] = true
						cb.via = append(cb.via, sources[i].via)
					}
				}
				sort.Strings(cb.via)
				combos[set] = cb
			}
			m := cb.mask
			var ceilings []string
			hadManage := m&bitManage != 0
			if b.Archived && m&^archiveMask != 0 {
				m &= archiveMask
				ceilings = append(ceilings, CeilingArchived)
			}
			if b.ReadOnly && !hadManage && m&^readOnlyMask != 0 {
				m &= readOnlyMask
				ceilings = append(ceilings, CeilingReadOnly)
			}
			lvl := levelOf(m)
			if lvl == "none" {
				continue
			}
			if ceilings == nil {
				ceilings = empty
			}
			out = append(out, MatrixRow{UserID: ix.users[u], VaultID: b.ID, Level: lvl, Via: cb.via, Ceilings: ceilings})
		}
	}
	return out
}
