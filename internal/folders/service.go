package folders

import (
	"context"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/access"
	"github.com/ViniZap4/lumi-server/internal/domain"
)

// RuleSource reads a book's rules (*pg.FolderStore).
type RuleSource interface {
	LoadRules(ctx context.Context, vaultID uuid.UUID) ([]*Rule, error)
}

// AccessSource is the slice of *access.Resolver the views read: the
// organization snapshot (groups, org roles) and the book (kind, owner).
type AccessSource interface {
	Snapshot(ctx context.Context) (*access.Snapshot, error)
	Book(ctx context.Context, vaultID uuid.UUID) (*access.Book, error)
	Healthy() bool
}

// FederatedSource is the federation layer's side of a followed book
// (E6, §14.5): the restricted folders home signed for this server, and
// the remote subjects a local user is.
type FederatedSource interface {
	FollowedRules(ctx context.Context, vaultID uuid.UUID) ([]*Rule, bool, error)
	SubjectRefs(ctx context.Context, userID uuid.UUID, groupSlugs []string) (map[string]bool, error)
}

// ruleTTL bounds a cached rule set without an invalidation (backstop).
const ruleTTL = 60 * time.Second

type ruleEntry struct {
	rules []*Rule
	at    time.Time
}

// Service caches each book's rules and compiles caller views (§8.4). The
// cache is used only while the access resolver is healthy (its change
// listener is attached); Invalidate is wired to the same notifications.
type Service struct {
	store RuleSource
	acc   AccessSource
	fed   FederatedSource

	mu    sync.RWMutex
	gen   uint64
	cache map[uuid.UUID]ruleEntry
	// changing counts the writes of a book's rules under way: nothing read
	// meanwhile is kept in the cache.
	changing map[uuid.UUID]int
}

// NewService builds the filter.
func NewService(store RuleSource, acc AccessSource) *Service {
	return &Service{store: store, acc: acc, cache: map[uuid.UUID]ruleEntry{}, changing: map[uuid.UUID]int{}}
}

// SetFederated wires followed books' rules (E6). nil disables.
func (s *Service) SetFederated(f FederatedSource) { s.fed = f }

// followed returns home's rules for a book this server follows.
func (s *Service) followed(ctx context.Context, vaultID uuid.UUID) ([]*Rule, bool, error) {
	if s.fed == nil {
		return nil, false, nil
	}
	return s.fed.FollowedRules(ctx, vaultID)
}

// Invalidate drops the cached rules of one book (nil = every book).
func (s *Service) Invalidate(vaultID *uuid.UUID) {
	s.mu.Lock()
	s.gen++
	if vaultID == nil {
		s.cache = map[uuid.UUID]ruleEntry{}
	} else {
		delete(s.cache, *vaultID)
	}
	s.mu.Unlock()
}

// Changing wraps a write of a book's rules: call it before, and what it
// returns after the commit and before anybody is told of the change. A reader
// in between sees the database, and no reader after it the rules of before.
func (s *Service) Changing(vaultID uuid.UUID) (done func()) {
	mark := func(by int) {
		s.mu.Lock()
		s.gen++
		if s.changing[vaultID] += by; s.changing[vaultID] == 0 {
			delete(s.changing, vaultID)
		}
		delete(s.cache, vaultID)
		s.mu.Unlock()
	}
	mark(1)
	return func() { mark(-1) }
}

// Rules returns a book's rules (shared; callers must not mutate).
func (s *Service) Rules(ctx context.Context, vaultID uuid.UUID) ([]*Rule, error) {
	healthy := s.acc != nil && s.acc.Healthy()
	s.mu.RLock()
	if e, ok := s.cache[vaultID]; ok && healthy && time.Since(e.at) < ruleTTL {
		s.mu.RUnlock()
		return e.rules, nil
	}
	gen := s.gen
	s.mu.RUnlock()
	rules, err := s.store.LoadRules(ctx, vaultID)
	if err != nil {
		return nil, err
	}
	// A followed book also enforces the folders home signed for this
	// server (§14.5); extra rules only narrow.
	if remote, ok, err := s.followed(ctx, vaultID); err != nil {
		return nil, err
	} else if ok && len(remote) > 0 {
		rules = append(append([]*Rule{}, rules...), remote...)
	}
	if healthy {
		s.mu.Lock()
		if s.gen == gen && s.changing[vaultID] == 0 {
			s.cache[vaultID] = ruleEntry{rules: rules, at: time.Now()}
		}
		s.mu.Unlock()
	}
	return rules, nil
}

// SubjectOf resolves who the user is for ACL matching in a book.
func (s *Service) SubjectOf(ctx context.Context, vaultID, user uuid.UUID) (Subject, error) {
	sub := Subject{User: user}
	book, err := s.acc.Book(ctx, vaultID)
	if err != nil {
		return sub, err
	}
	_, followed, err := s.followed(ctx, vaultID)
	if err != nil {
		return sub, err
	}
	// On a followed book the local owner is only whoever joined it: never
	// on home's allow-lists (§14.5).
	if !followed && user == book.Owner && (book.Kind == "" || book.Kind == "standard" || book.Kind == "personal") {
		sub.Owner = true
	}
	snap, err := s.acc.Snapshot(ctx)
	if err != nil {
		return sub, err
	}
	reach := snap.ReachOf(user)
	sub.Groups = make(map[uuid.UUID]bool, len(reach.Direct)+len(reach.Inherited))
	var slugs []string
	for g := range reach.Direct {
		sub.Groups[g] = true
	}
	for g := range reach.Inherited {
		sub.Groups[g] = true
	}
	sub.OrgMember = snap.ReceivesOrgGrants(user)
	if followed {
		for g := range sub.Groups {
			if gr := snap.Groups[g]; gr != nil {
				slugs = append(slugs, gr.Slug)
			}
		}
		if sub.Remote, err = s.fed.SubjectRefs(ctx, user, slugs); err != nil {
			return sub, err
		}
	}
	return sub, nil
}

// View compiles the caller's view of a book from their effective
// capabilities. A book without rules answers at once (fast path).
func (s *Service) View(ctx context.Context, vaultID, user uuid.UUID, caps domain.CapabilitySet) (*View, error) {
	canRead, canEdit := caps.Has(domain.CapNoteRead), caps.Has(domain.CapNoteEdit)
	rules, err := s.Rules(ctx, vaultID)
	if err != nil {
		return nil, err
	}
	manage := caps.Has(domain.CapFolderManage)
	if len(rules) == 0 {
		return Unrestricted(vaultID, user, canRead, canEdit).WithManage(manage), nil
	}
	sub, err := s.SubjectOf(ctx, vaultID, user)
	if err != nil {
		return nil, err
	}
	return Compile(vaultID, sub, canRead, canEdit, rules).WithManage(manage), nil
}

// LevelFor answers one user's level on one path with the given caps
// (sockets, feeds, ICS: callers outside a request).
func (s *Service) LevelFor(ctx context.Context, vaultID, user uuid.UUID, caps domain.CapabilitySet, path string) (Level, error) {
	v, err := s.View(ctx, vaultID, user, caps)
	if err != nil {
		return None, err
	}
	return v.Level(path), nil
}
