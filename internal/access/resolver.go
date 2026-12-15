package access

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// Store is the persistence the resolver reads (*pg.EnterpriseStore).
type Store interface {
	// LoadSnapshot reads the organization, org roles, groups and group
	// memberships. Without an organization it returns an empty snapshot.
	LoadSnapshot(ctx context.Context) (*Snapshot, error)
	// LoadBooks reads books with their roles and grants; unknown ids are
	// absent from the result.
	LoadBooks(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]*Book, error)
	// DirectRole is the user's vault_members role (domain.ErrNotFound if
	// not a direct member).
	DirectRole(ctx context.Context, vaultID, userID uuid.UUID) (domain.Role, error)
	// DirectRoles lists a book's direct members (matrix).
	DirectRoles(ctx context.Context, vaultID uuid.UUID) (map[uuid.UUID]domain.Role, error)
	// BooksDirectRoles lists the direct members of several books (bulk
	// matrix): book → user → role.
	BooksDirectRoles(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]map[uuid.UUID]domain.Role, error)
	// UserDirectRoles lists a user's direct memberships (matrix).
	UserDirectRoles(ctx context.Context, userID uuid.UUID) (map[uuid.UUID]domain.Role, error)
	// CandidateBooks lists the ids of every book the user may reach: a
	// membership, a group grant (direct, or inheritable from an ancestor),
	// an org grant, or ownership of the owning group.
	CandidateBooks(ctx context.Context, userID uuid.UUID, groups, ancestors, ownedGroups []uuid.UUID, orgGrant bool) ([]uuid.UUID, error)
}

// DefaultTTL bounds how long a cached answer lives even without an
// invalidation (a backstop for a lost notification).
const DefaultTTL = 60 * time.Second

type resultEntry struct {
	eff Effective
	at  time.Time
}

type bookEntry struct {
	book *Book // nil = the book does not exist
	at   time.Time
}

// Resolver is capguard.Resolver over the enterprise model: one cached
// answer per (user, book), invalidated by Invalidate (wired to the
// database's lumi_access notifications and to the services' feed calls).
//
// The cache is used only while Healthy is true: whoever delivers the
// change notifications turns it on once it listens and off when it loses
// the connection (a missed notification must never leave a revoked user
// with access). Without the cache every check reads the database.
type Resolver struct {
	store Store
	ttl   time.Duration
	now   func() time.Time

	mu      sync.RWMutex
	enabled bool
	gen     uint64
	snap    *Snapshot
	snapAt  time.Time
	books   map[uuid.UUID]bookEntry
	results map[uuid.UUID]map[uuid.UUID]resultEntry // user → vault → answer
	entries int

	// hooks hear every book (nil = all) invalidation: caches built on
	// the same notifications (restricted folder rules) follow it.
	hooks []func(vaultID *uuid.UUID)
}

// OnInvalidate registers a hook called after each invalidation (nil
// vault = everything). Register before serving; hooks must not block.
func (r *Resolver) OnInvalidate(fn func(vaultID *uuid.UUID)) {
	r.mu.Lock()
	r.hooks = append(r.hooks, fn)
	r.mu.Unlock()
}

func (r *Resolver) fire(vaultID *uuid.UUID) {
	r.mu.RLock()
	hooks := r.hooks
	r.mu.RUnlock()
	for _, h := range hooks {
		h(vaultID)
	}
}

// maxEntries bounds the result cache; past it the cache is flushed.
const maxEntries = 500_000

// NewResolver builds a resolver over store with the cache off.
func NewResolver(store Store) *Resolver {
	return &Resolver{store: store, ttl: DefaultTTL, now: time.Now,
		books: map[uuid.UUID]bookEntry{}, results: map[uuid.UUID]map[uuid.UUID]resultEntry{}}
}

// SetHealthy turns the cache on (the notifier is listening) or off (it
// lost its connection). Both flush.
func (r *Resolver) SetHealthy(ok bool) {
	r.mu.Lock()
	r.enabled = ok
	r.flushLocked()
	r.mu.Unlock()
	r.fire(nil)
}

// Healthy reports whether the cache is in use.
func (r *Resolver) Healthy() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.enabled
}

func (r *Resolver) flushLocked() {
	r.gen++
	r.snap = nil
	r.books = map[uuid.UUID]bookEntry{}
	r.results = map[uuid.UUID]map[uuid.UUID]resultEntry{}
	r.entries = 0
}

// InvalidateAll drops every cached answer (an org, org role, group or
// group membership change).
func (r *Resolver) InvalidateAll() {
	r.mu.Lock()
	r.flushLocked()
	r.mu.Unlock()
	r.fire(nil)
}

// InvalidateVault drops every cached answer about one book (its row,
// roles or grants changed).
func (r *Resolver) InvalidateVault(vaultID uuid.UUID) {
	r.mu.Lock()
	r.gen++
	delete(r.books, vaultID)
	for _, m := range r.results {
		if _, ok := m[vaultID]; ok {
			delete(m, vaultID)
			r.entries--
		}
	}
	r.mu.Unlock()
	r.fire(&vaultID)
}

// InvalidateMember drops the cached answer of one user in one book.
func (r *Resolver) InvalidateMember(vaultID, userID uuid.UUID) {
	r.mu.Lock()
	r.gen++
	if m := r.results[userID]; m != nil {
		if _, ok := m[vaultID]; ok {
			delete(m, vaultID)
			r.entries--
		}
	}
	r.mu.Unlock()
}

// Snapshot returns the organization state (cached while healthy).
func (r *Resolver) Snapshot(ctx context.Context) (*Snapshot, error) {
	r.mu.RLock()
	if r.enabled && r.snap != nil && r.now().Sub(r.snapAt) < r.ttl {
		s := r.snap
		r.mu.RUnlock()
		return s, nil
	}
	gen := r.gen
	r.mu.RUnlock()
	s, err := r.store.LoadSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	if r.enabled && r.gen == gen {
		r.snap, r.snapAt = s, r.now()
	}
	r.mu.Unlock()
	return s, nil
}

// Book returns one book's resolver view; domain.ErrNotFound when it does
// not exist.
func (r *Resolver) Book(ctx context.Context, vaultID uuid.UUID) (*Book, error) {
	bs, err := r.Books(ctx, []uuid.UUID{vaultID})
	if err != nil {
		return nil, err
	}
	b := bs[vaultID]
	if b == nil {
		return nil, fmt.Errorf("access: book: %w", domain.ErrNotFound)
	}
	return b, nil
}

// Books returns the resolver view of several books (missing ones absent).
func (r *Resolver) Books(ctx context.Context, ids []uuid.UUID) (map[uuid.UUID]*Book, error) {
	out := make(map[uuid.UUID]*Book, len(ids))
	var missing []uuid.UUID
	r.mu.RLock()
	now := r.now()
	for _, id := range ids {
		if e, ok := r.books[id]; r.enabled && ok && now.Sub(e.at) < r.ttl {
			if e.book != nil {
				out[id] = e.book
			}
			continue
		}
		missing = append(missing, id)
	}
	gen := r.gen
	r.mu.RUnlock()
	if len(missing) == 0 {
		return out, nil
	}
	loaded, err := r.store.LoadBooks(ctx, missing)
	if err != nil {
		return nil, err
	}
	r.mu.Lock()
	cache := r.enabled && r.gen == gen
	for _, id := range missing {
		b := loaded[id]
		if b != nil {
			out[id] = b
		}
		if cache {
			r.books[id] = bookEntry{book: b, at: now}
		}
	}
	r.mu.Unlock()
	return out, nil
}

// RoleForUser implements capguard.Resolver: the effective role of the
// user in the book (§6.3), domain.ErrNotFound when no source applies.
func (r *Resolver) RoleForUser(ctx context.Context, vaultID, userID uuid.UUID) (domain.Role, error) {
	eff, err := r.Effective(ctx, vaultID, userID)
	if err != nil {
		return domain.Role{}, err
	}
	if !eff.Found {
		return domain.Role{}, fmt.Errorf("access: role for user: %w", domain.ErrNotFound)
	}
	return eff.Role, nil
}

// Effective resolves one user in one book through the cache.
func (r *Resolver) Effective(ctx context.Context, vaultID, userID uuid.UUID) (Effective, error) {
	r.mu.RLock()
	if r.enabled {
		if e, ok := r.results[userID][vaultID]; ok && r.now().Sub(e.at) < r.ttl {
			r.mu.RUnlock()
			return e.eff, nil
		}
	}
	gen := r.gen
	r.mu.RUnlock()

	snap, err := r.Snapshot(ctx)
	if err != nil {
		return Effective{}, err
	}
	book, err := r.Book(ctx, vaultID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return r.store1(gen, vaultID, userID, Effective{}), nil
		}
		return Effective{}, err
	}
	var direct *domain.Role
	if d, err := r.store.DirectRole(ctx, vaultID, userID); err == nil {
		direct = &d
	} else if !errors.Is(err, domain.ErrNotFound) {
		return Effective{}, err
	}
	return r.store1(gen, vaultID, userID, Resolve(snap, book, userID, direct, false)), nil
}

func (r *Resolver) store1(gen uint64, vaultID, userID uuid.UUID, eff Effective) Effective {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.enabled || r.gen != gen {
		return eff
	}
	if r.entries >= maxEntries {
		r.flushLocked()
		return eff
	}
	m := r.results[userID]
	if m == nil {
		m = map[uuid.UUID]resultEntry{}
		r.results[userID] = m
	}
	if _, ok := m[vaultID]; !ok {
		r.entries++
	}
	m[vaultID] = resultEntry{eff: eff, at: r.now()}
	return eff
}

// CandidateBooks lists every book the user may reach (memberships and,
// with an organization, grants and owned groups); the caller resolves
// each.
func (r *Resolver) CandidateBooks(ctx context.Context, userID uuid.UUID) ([]uuid.UUID, error) {
	snap, err := r.Snapshot(ctx)
	if err != nil {
		return nil, err
	}
	reach := snap.ReachOf(userID)
	return r.store.CandidateBooks(ctx, userID, IDs(reach.Direct), IDs(reach.Inherited), IDs(reach.Owned), snap.ReceivesOrgGrants(userID))
}

// UsersInSubtree returns every user who is a member of the group or of
// any group below it.
func (s *Snapshot) UsersInSubtree(group uuid.UUID) map[uuid.UUID]bool {
	in := map[uuid.UUID]bool{group: true}
	for _, d := range s.Descendants(group) {
		in[d] = true
	}
	out := map[uuid.UUID]bool{}
	for u, gs := range s.Memberships {
		for g := range gs {
			if in[g] {
				out[u] = true
				break
			}
		}
	}
	return out
}
