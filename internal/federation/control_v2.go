package federation

// Control-state parts added by federation v2 (docs/SPEC-ENTERPRISE.md
// §14.3, §14.5, wave E6): remote group grants and the restricted folders
// whose allow-lists name remote subjects. Home signs them in the control
// document; each link receives only the entries that name its own peer
// (a link never learns another peer's subjects or folders).

import (
	"context"
	"encoding/json"
	"sort"
	"strings"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
	"github.com/ViniZap4/lumi-server/internal/folders"
)

// ControlGroup is a remote_group grant: "<slug>@<peer url>" holds Role.
type ControlGroup struct {
	Ref       string `json:"ref"`
	Role      string `json:"role"`
	NoInherit bool   `json:"no_inherit,omitempty"`
}

// ControlACL is one remote allow-list row of a restricted folder.
type ControlACL struct {
	Kind  string `json:"kind"` // "user" | "group"
	Ref   string `json:"ref"`  // "<name>@<peer url>"
	Level string `json:"level"`
}

// ControlFolder is a restricted folder with its remote allow-list.
type ControlFolder struct {
	Prefix string       `json:"prefix"`
	ACL    []ControlACL `json:"acl"`
}

// RemoteGrant is a home-side remote_group grant resolved to its role name.
type RemoteGrant struct {
	Ref       string
	RoleName  string
	NoInherit bool
}

// refPeer returns the normalised server part of "<name>@<url>" ("" when
// malformed).
func refPeer(ref string) string {
	at := strings.Index(ref, "@")
	if at <= 0 || at == len(ref)-1 {
		return ""
	}
	return canonPeer(ref[at+1:])
}

func remoteKind(subjectKind string) string {
	if subjectKind == folders.SubjectRemoteGroup {
		return "group"
	}
	return "user"
}

// addRemoteParts fills the document's Groups and Folders from home's
// grants and rules. A subject whose peer no longer has a live trust of
// the needed level (or that left the trust's allowed_subjects) is left
// out at once.
func (s *Service) addRemoteParts(ctx context.Context, vaultID uuid.UUID, doc *ControlState) error {
	if s.control == nil {
		return nil
	}
	if s.control.RemoteGrants != nil {
		gs, err := s.control.RemoteGrants(ctx, vaultID)
		if err != nil {
			return err
		}
		for _, g := range gs {
			if !s.remoteSubjectLive(ctx, "group", g.Ref) {
				continue
			}
			doc.Groups = append(doc.Groups, ControlGroup{Ref: g.Ref, Role: g.RoleName, NoInherit: g.NoInherit})
		}
		sort.Slice(doc.Groups, func(i, j int) bool { return doc.Groups[i].Ref < doc.Groups[j].Ref })
	}
	if s.control.Folders != nil {
		rules, err := s.control.Folders(ctx, vaultID)
		if err != nil {
			return err
		}
		for _, r := range rules {
			var acl []ControlACL
			for _, a := range r.ACL {
				if a.SubjectKind != folders.SubjectRemoteUser && a.SubjectKind != folders.SubjectRemoteGroup {
					continue
				}
				kind := remoteKind(a.SubjectKind)
				if !s.remoteSubjectLive(ctx, kind, a.SubjectRef) {
					continue
				}
				acl = append(acl, ControlACL{Kind: kind, Ref: a.SubjectRef, Level: a.Level.String()})
			}
			if len(acl) == 0 {
				continue
			}
			sort.Slice(acl, func(i, j int) bool { return acl[i].Kind+acl[i].Ref < acl[j].Kind+acl[j].Ref })
			doc.Folders = append(doc.Folders, ControlFolder{Prefix: r.Prefix, ACL: acl})
		}
		sort.Slice(doc.Folders, func(i, j int) bool { return doc.Folders[i].Prefix < doc.Folders[j].Prefix })
	}
	return nil
}

// ForPeer keeps only the groups and folder rows that name peer (a folder
// with none is dropped). A document without remote parts is returned
// as is (same bytes, same signature).
func (doc *ControlState) ForPeer(peerURL string) bool {
	if len(doc.Groups) == 0 && len(doc.Folders) == 0 {
		return false
	}
	peer := canonPeer(peerURL)
	var gs []ControlGroup
	for _, g := range doc.Groups {
		if refPeer(g.Ref) == peer {
			gs = append(gs, g)
		}
	}
	var fs []ControlFolder
	for _, f := range doc.Folders {
		var acl []ControlACL
		for _, a := range f.ACL {
			if refPeer(a.Ref) == peer {
				acl = append(acl, a)
			}
		}
		if len(acl) > 0 {
			fs = append(fs, ControlFolder{Prefix: f.Prefix, ACL: acl})
		}
	}
	doc.Groups, doc.Folders = gs, fs
	return true
}

// ControlStateForLink returns the control document one link receives: a
// publish mirror gets the minimised copy (no member list, no folders, no
// groups); any other link gets the full document narrowed to its peer's
// groups and folders, re-signed under the same seq when it changed.
func (s *Service) ControlStateForLink(ctx context.Context, vaultID uuid.UUID, peerURL string, publish bool) (state, sig []byte, ok bool) {
	return s.ControlStateForPeer(ctx, vaultID, peerURL, publish, RelayProtoVersion)
}

// ControlStateForPeer is ControlStateForLink for a peer speaking relay
// protocol proto: below 3 the document carries no groups or folders.
func (s *Service) ControlStateForPeer(ctx context.Context, vaultID uuid.UUID, peerURL string, publish bool, proto int) (state, sig []byte, ok bool) {
	if publish {
		st, sg, ok := s.ControlStateFor(ctx, vaultID, peerURL)
		if !ok {
			return nil, nil, false
		}
		var doc ControlState
		if json.Unmarshal(st, &doc) != nil {
			return nil, nil, false
		}
		if len(doc.Groups) == 0 && len(doc.Folders) == 0 {
			return st, sg, true
		}
		doc.Groups, doc.Folders = nil, nil
		out, err := json.Marshal(doc)
		if err != nil {
			return nil, nil, false
		}
		return out, s.signControl(vaultID, out), true
	}
	full, fullSig, ok := s.CurrentControlState(ctx, vaultID)
	if !ok {
		return nil, nil, false
	}
	var doc ControlState
	if json.Unmarshal(full, &doc) != nil {
		return nil, nil, false
	}
	if !doc.ForPeer(peerURL) {
		return full, fullSig, true
	}
	if proto < 3 {
		doc.Groups, doc.Folders = nil, nil
	}
	out, err := json.Marshal(doc)
	if err != nil {
		return nil, nil, false
	}
	return out, s.signControl(vaultID, out), true
}

// ---- follower side ----------------------------------------------------------------------

// GroupReach is the follower's answer about a local user's groups: the
// slugs of the groups they are in directly, and of the ancestors of
// those (a grant reaches sub-groups unless no_inherit).
type GroupReach struct {
	Direct    map[string]bool
	Inherited map[string]bool
}

// grantApplies reports whether a remote group grant reaches a user.
func (g ControlGroup) applies(slug string, reach GroupReach) bool {
	if reach.Direct[slug] {
		return true
	}
	return !g.NoInherit && reach.Inherited[slug]
}

// localGroupRoles returns the roles home's group grants give a local user
// of this server: only grants whose ref names this server count (a grant
// for another peer's group of the same slug never applies, T15).
func localGroupRoles(doc *ControlState, baseURL string, reach GroupReach) []string {
	var out []string
	for _, g := range doc.Groups {
		at := strings.Index(g.Ref, "@")
		if at <= 0 || canonPeer(g.Ref[at+1:]) != canonPeer(baseURL) {
			continue
		}
		if g.applies(g.Ref[:at], reach) {
			out = append(out, g.Role)
		}
	}
	return out
}

// FollowedRules returns the restricted folders home signed for a book
// this server follows (§14.5), as folder rules whose allow-lists hold
// remote subjects. followed is false for books this server does not
// follow (or before the first document).
func (s *Service) FollowedRules(ctx context.Context, vaultID uuid.UUID) ([]*folders.Rule, bool, error) {
	if s.control == nil || s.resolverCache == nil {
		return nil, false, nil
	}
	entry, ok := s.resolverCache.get(vaultID)
	if !ok {
		var err error
		if entry, err = s.loadEntry(ctx, vaultID); err != nil {
			return nil, false, err
		}
		s.resolverCache.put(vaultID, entry)
	}
	if !entry.isFollower && !entry.kept {
		return nil, false, nil
	}
	return entry.rules, true, nil
}

// compileFolders turns a document's folders into rules.
func compileFolders(vaultID uuid.UUID, doc *ControlState) []*folders.Rule {
	var out []*folders.Rule
	for _, f := range doc.Folders {
		prefix, ok := folders.NormalizePrefix(f.Prefix)
		if !ok {
			continue
		}
		r := &folders.Rule{
			ID:         uuid.NewSHA1(vaultID, []byte("lumi-federation-folder|"+folders.Fold(prefix))),
			VaultID:    vaultID,
			Prefix:     prefix,
			PrefixFold: folders.Fold(prefix),
		}
		for _, a := range f.ACL {
			l, ok := folders.ParseLevel(a.Level)
			if !ok {
				continue
			}
			kind := folders.SubjectRemoteUser
			if a.Kind == "group" {
				kind = folders.SubjectRemoteGroup
			}
			r.ACL = append(r.ACL, folders.ACL{SubjectKind: kind, SubjectRef: a.Ref, Level: l})
		}
		out = append(out, r)
	}
	return out
}

// SubjectRefs returns the remote subjects a local user of this server is
// for allow-list rows home signed: "remote_user|<username>@<this url>" and
// "remote_group|<slug>@<this url>" for each group they are in (directly
// or below it). Implements folders.FederatedSource.
func (s *Service) SubjectRefs(ctx context.Context, userID uuid.UUID, groupSlugs []string) (map[string]bool, error) {
	out := map[string]bool{}
	if s.users == nil {
		return out, nil
	}
	u, err := s.users.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	base := canonPeer(s.baseURL)
	out[folders.SubjectRemoteUser+"|"+u.Username+"@"+base] = true
	for _, g := range groupSlugs {
		out[folders.SubjectRemoteGroup+"|"+g+"@"+base] = true
	}
	return out, nil
}

// SetUsers wires the local user lookup SubjectRefs reads.
func (s *Service) SetUsers(u UserGetter) { s.users = u }

// remoteLevel is a peer's level on a path (§14.5) under the narrowest
// reading of "some subject of that peer may read its path": one single
// subject of the peer (user@peer or group@peer) must be on the allow-list
// of every rule matching the path; the level is the best such subject's
// minimum over those rules. caps is the link ceiling: without note.read
// the level is none, without note.edit at most read (§8.3).
func remoteLevel(rules []*folders.Rule, peerURL, path string, caps domain.CapabilitySet) folders.Level {
	if !caps.Has(domain.CapNoteRead) {
		return folders.None
	}
	top := folders.Write
	if !caps.Has(domain.CapNoteEdit) {
		top = folders.Read
	}
	peer := canonPeer(peerURL)
	var matching []*folders.Rule
	for _, r := range rules {
		if r.Matches(path) {
			matching = append(matching, r)
		}
	}
	if len(matching) == 0 {
		return top
	}
	// Candidate subjects: every remote row of the first matching rule
	// that names the peer.
	best := folders.None
	for _, a := range matching[0].ACL {
		if (a.SubjectKind != folders.SubjectRemoteUser && a.SubjectKind != folders.SubjectRemoteGroup) || refPeer(a.SubjectRef) != peer {
			continue
		}
		l := top
		for _, r := range matching {
			l = min(l, ruleLevelFor(r, a.SubjectKind, a.SubjectRef))
		}
		best = max(best, l)
	}
	return best
}

func ruleLevelFor(r *folders.Rule, kind, ref string) folders.Level {
	best := folders.None
	for _, a := range r.ACL {
		if a.SubjectKind == kind && a.SubjectRef == ref && a.Level > best {
			best = a.Level
		}
	}
	return best
}

func sameFolders(a, b []ControlFolder) bool {
	ja, _ := json.Marshal(a)
	jb, _ := json.Marshal(b)
	return string(ja) == string(jb)
}

// SetFolderChanged wires the follower's folder-rule cache invalidation.
func (s *Service) SetFolderChanged(fn func(vaultID uuid.UUID)) { s.folderChanged = fn }
