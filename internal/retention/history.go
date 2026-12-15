// Package retention implements wave E7 of docs/SPEC-ENTERPRISE.md (§16.2):
// the audit retention policy and its nightly prune, and the
// access_history replay that answers "who had access to book X on date Y".
package retention

import (
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"
)

// Row is one access_history row (migrations 0020, 0023).
type Row struct {
	ID          int64
	At          time.Time
	VaultID     *uuid.UUID
	SubjectKind string // user, group, org (remote_group reserved)
	SubjectID   *uuid.UUID
	RoleName    string
	Change      string // add, remove, role, reparent, create, delete, kind, seed, baseline
	Via         string
}

// Via is one reason a user had access.
type Via struct {
	Kind string `json:"kind"` // direct, group, org
	Role string `json:"role"`
	// GroupID is the granted group; ThroughGroupID the sub-group the user
	// was in when the grant reached them by inheritance.
	GroupID        *uuid.UUID `json:"group_id,omitempty"`
	ThroughGroupID *uuid.UUID `json:"through_group_id,omitempty"`
}

// Holder is a user who had access in the window.
type Holder struct {
	UserID uuid.UUID `json:"user_id"`
	Roles  []string  `json:"roles"`
	Via    []Via     `json:"via"`
}

type grantKey struct {
	kind    string
	subject uuid.UUID
}

type grant struct {
	role      string
	noInherit bool
}

// state is the access picture of one book at one instant.
type state struct {
	vault   uuid.UUID
	direct  map[uuid.UUID]string
	grants  map[grantKey]grant
	parent  map[uuid.UUID]*uuid.UUID // group -> parent (present = exists)
	members map[uuid.UUID]map[uuid.UUID]bool
	orgRole map[uuid.UUID]string
}

func newState(vault uuid.UUID) *state {
	return &state{vault: vault, direct: map[uuid.UUID]string{}, grants: map[grantKey]grant{},
		parent: map[uuid.UUID]*uuid.UUID{}, members: map[uuid.UUID]map[uuid.UUID]bool{},
		orgRole: map[uuid.UUID]string{}}
}

func removed(change string) bool { return change == "remove" || change == "delete" }

func parseRef(via, prefix string) *uuid.UUID {
	if !strings.HasPrefix(via, prefix) {
		return nil
	}
	id, err := uuid.Parse(strings.TrimPrefix(via, prefix))
	if err != nil {
		return nil
	}
	return &id
}

func (s *state) apply(r Row) {
	if r.VaultID != nil {
		if *r.VaultID != s.vault {
			return
		}
		switch r.SubjectKind {
		case "book": // kind rows: read by WasPersonal, not access
		case "user":
			if r.SubjectID == nil {
				return // erased account
			}
			if removed(r.Change) {
				delete(s.direct, *r.SubjectID)
			} else {
				s.direct[*r.SubjectID] = r.RoleName
			}
		case "group", "org":
			k := grantKey{kind: r.SubjectKind}
			if r.SubjectKind == "group" {
				if r.SubjectID == nil {
					return
				}
				k.subject = *r.SubjectID
			}
			if removed(r.Change) {
				delete(s.grants, k)
			} else {
				s.grants[k] = grant{role: r.RoleName, noInherit: r.Via == "no_inherit"}
			}
		}
		return
	}
	if r.SubjectID == nil {
		return
	}
	switch {
	case r.SubjectKind == "group":
		if removed(r.Change) {
			delete(s.parent, *r.SubjectID)
		} else {
			s.parent[*r.SubjectID] = parseRef(r.Via, "parent:")
		}
	case r.SubjectKind == "user" && r.Via == "org":
		if removed(r.Change) {
			delete(s.orgRole, *r.SubjectID)
		} else {
			s.orgRole[*r.SubjectID] = r.RoleName
		}
	case r.SubjectKind == "user":
		g := parseRef(r.Via, "group:")
		if g == nil {
			return
		}
		if removed(r.Change) {
			if m := s.members[*g]; m != nil {
				delete(m, *r.SubjectID)
			}
			return
		}
		if s.members[*g] == nil {
			s.members[*g] = map[uuid.UUID]bool{}
		}
		s.members[*g][*r.SubjectID] = true
	}
}

// subtree lists g and its descendants (depth-bounded, cycle-safe).
func (s *state) subtree(g uuid.UUID) []uuid.UUID {
	children := map[uuid.UUID][]uuid.UUID{}
	for id, p := range s.parent {
		if p != nil {
			children[*p] = append(children[*p], id)
		}
	}
	seen := map[uuid.UUID]bool{g: true}
	out, frontier := []uuid.UUID{g}, []uuid.UUID{g}
	for depth := 0; depth < 8 && len(frontier) > 0; depth++ {
		var next []uuid.UUID
		for _, f := range frontier {
			for _, c := range children[f] {
				if !seen[c] {
					seen[c] = true
					out = append(out, c)
					next = append(next, c)
				}
			}
		}
		frontier = next
	}
	return out
}

type viaKey struct {
	kind, role       string
	group, through   uuid.UUID
	hasGroup, hasThr bool
}

func (s *state) collect(into map[uuid.UUID]map[viaKey]Via) {
	add := func(u uuid.UUID, v Via) {
		k := viaKey{kind: v.Kind, role: v.Role}
		if v.GroupID != nil {
			k.group, k.hasGroup = *v.GroupID, true
		}
		if v.ThroughGroupID != nil {
			k.through, k.hasThr = *v.ThroughGroupID, true
		}
		if into[u] == nil {
			into[u] = map[viaKey]Via{}
		}
		into[u][k] = v
	}
	for u, role := range s.direct {
		add(u, Via{Kind: "direct", Role: role})
	}
	for k, g := range s.grants {
		switch k.kind {
		case "org":
			// Organization grants never reach guests (§6.2, T26).
			for u, r := range s.orgRole {
				if r != "" && r != "guest" {
					add(u, Via{Kind: "org", Role: g.role})
				}
			}
		case "group":
			if _, ok := s.parent[k.subject]; !ok {
				continue // the group did not exist then
			}
			gid := k.subject
			targets := []uuid.UUID{gid}
			if !g.noInherit {
				targets = s.subtree(gid)
			}
			for _, t := range targets {
				for u := range s.members[t] {
					v := Via{Kind: "group", Role: g.role, GroupID: &gid}
					if t != gid {
						tt := t
						v.ThroughGroupID = &tt
					}
					add(u, v)
				}
			}
		}
	}
}

// Replay answers who held access to vault at any instant of [from, to]
// (from == to for one instant). rows must hold every row with at <= to
// that names the vault or no vault, ordered by (at, id).
func Replay(vault uuid.UUID, rows []Row, from, to time.Time) []Holder {
	st := newState(vault)
	acc := map[uuid.UUID]map[viaKey]Via{}
	i := 0
	for ; i < len(rows) && !rows[i].At.After(from); i++ {
		st.apply(rows[i])
	}
	st.collect(acc)
	for ; i < len(rows) && !rows[i].At.After(to); i++ {
		st.apply(rows[i])
		st.collect(acc)
	}
	out := make([]Holder, 0, len(acc))
	for u, vias := range acc {
		h := Holder{UserID: u}
		roles := map[string]bool{}
		for _, v := range vias {
			h.Via = append(h.Via, v)
			roles[v.Role] = true
		}
		for r := range roles {
			h.Roles = append(h.Roles, r)
		}
		sort.Strings(h.Roles)
		sort.Slice(h.Via, func(a, b int) bool { return viaLess(h.Via[a], h.Via[b]) })
		out = append(out, h)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].UserID.String() < out[b].UserID.String() })
	return out
}

func idStr(id *uuid.UUID) string {
	if id == nil {
		return ""
	}
	return id.String()
}

func viaLess(a, b Via) bool {
	if a.Kind != b.Kind {
		return a.Kind < b.Kind
	}
	if a.Role != b.Role {
		return a.Role < b.Role
	}
	if x, y := idStr(a.GroupID), idStr(b.GroupID); x != y {
		return x < y
	}
	return idStr(a.ThroughGroupID) < idStr(b.ThroughGroupID)
}

// WasPersonal reports whether the book's recorded kind was personal at
// any instant of [from, to] (rows in replay order, as for Replay).
func WasPersonal(vault uuid.UUID, rows []Row, from, to time.Time) bool {
	kind := ""
	for _, r := range rows {
		if r.SubjectKind != "book" || r.VaultID == nil || *r.VaultID != vault {
			continue
		}
		if r.At.After(to) {
			break
		}
		if !r.At.After(from) {
			kind = r.RoleName
			continue
		}
		if r.RoleName == "personal" {
			return true
		}
	}
	return kind == "personal"
}
