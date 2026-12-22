package federation

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/rs/zerolog"

	"github.com/ViniZap4/lumi-server/internal/domain"
)

// A failed read of what home says about a followed book gives an error, and
// is forgotten at once. Taken for "not followed" it would answer with local
// membership: a role home took away, no restricted folder, a mirror that can
// be written.

var errRead = errors.New("the database did not answer")

type faultyFeds struct {
	FederationRepo
	fail bool
}

func (f *faultyFeds) ListForVault(ctx context.Context, v uuid.UUID) ([]domain.Federation, error) {
	if f.fail {
		return nil, errRead
	}
	return f.FederationRepo.ListForVault(ctx, v)
}

type faultyReplicated struct {
	*memReplicated
	failDoc, failHeld bool
}

func (f *faultyReplicated) Get(ctx context.Context, v uuid.UUID) (int64, []byte, error) {
	if f.failDoc {
		return 0, nil, errRead
	}
	return f.memReplicated.Get(ctx, v)
}

func (f *faultyReplicated) Held(context.Context, uuid.UUID) ([]byte, error) {
	if f.failHeld {
		return nil, errRead
	}
	return nil, nil
}

func (f *faultyReplicated) SetHeld(context.Context, uuid.UUID, []byte) error { return nil }

type followedBook struct {
	cf       *controlFixture
	id       uuid.UUID
	feds     *faultyFeds
	repl     *faultyReplicated
	resolver *ControlResolver
	bob      uuid.UUID // in home's document
	carol    uuid.UUID // a local member home took out
	log      *bytes.Buffer
	state    []byte
	sig      []byte
}

func newFollowedBook(t *testing.T) *followedBook {
	t.Helper()
	ctx := context.Background()
	b := &followedBook{cf: newControlFixture(t), bob: uuid.New(), carol: uuid.New(), log: &bytes.Buffer{}}
	b.id = b.cf.federate(t)
	svc := b.cf.follower.svc
	b.feds = &faultyFeds{FederationRepo: svc.federations}
	svc.federations = b.feds
	b.repl = &faultyReplicated{memReplicated: b.cf.followerRepl}
	svc.control.Replicated = b.repl
	side := newRelaySide(t)
	side.links.deps.Log = zerolog.New(b.log)
	svc.links = side.links
	users := &fakeUsersByID{byID: map[uuid.UUID]domain.User{
		b.bob: {ID: b.bob, Username: "bob"}, b.carol: {ID: b.carol, Username: "carol"},
	}}
	b.resolver = NewControlResolver(staticResolver{role: domain.Role{Name: "LocalAdmin", Capabilities: domain.CapabilitySet{domain.CapAll}}}, users)
	b.resolver.Bind(svc)

	if err := b.cf.fedMembers.Add(ctx, b.cf.home.vault.ID, "bob@https://follower.example", b.cf.editorRole.ID, uuid.New()); err != nil {
		t.Fatal(err)
	}
	var err error
	if b.state, b.sig, _, err = b.cf.home.svc.RebuildControlState(ctx, b.cf.home.vault.ID); err != nil {
		t.Fatal(err)
	}
	b.apply(t)
	return b
}

func (b *followedBook) apply(t *testing.T) {
	t.Helper()
	if _, err := b.cf.follower.svc.ApplyControlState(context.Background(), b.id, "https://home.example", b.state, b.sig); err != nil {
		t.Fatal(err)
	}
}

// unreadable checks every answer about the book while a read fails.
func (b *followedBook) unreadable(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	for name, user := range map[string]uuid.UUID{"member": b.bob, "removed member": b.carol} {
		role, err := b.resolver.RoleForUser(ctx, b.id, user)
		// ErrNotFound is "no access": clients drop their copy on it.
		if err == nil || errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("%s: role %q, err %v", name, role.Name, err)
		}
	}
	if rules, followed, err := b.cf.follower.svc.FollowedRules(ctx, b.id); err == nil {
		t.Fatalf("folder rules answered: %v, followed %v", rules, followed)
	}
}

func (b *followedBook) readable(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	if role, err := b.resolver.RoleForUser(ctx, b.id, b.bob); err != nil || role.Name != "Editor" {
		t.Fatalf("member: role %q, err %v", role.Name, err)
	}
	if role, err := b.resolver.RoleForUser(ctx, b.id, b.carol); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("removed member: role %q, err %v", role.Name, err)
	}
	if _, followed, err := b.cf.follower.svc.FollowedRules(ctx, b.id); err != nil || !followed {
		t.Fatalf("folder rules: followed %v, err %v", followed, err)
	}
}

func TestFollowedRead_FailureIsAnErrorAndNotKept(t *testing.T) {
	for name, set := range map[string]func(*followedBook, bool){
		"links":        func(b *followedBook, on bool) { b.feds.fail = on },
		"document":     func(b *followedBook, on bool) { b.repl.failDoc = on },
		"held folders": func(b *followedBook, on bool) { b.repl.failHeld = on },
	} {
		t.Run(name, func(t *testing.T) {
			b := newFollowedBook(t)
			set(b, true)
			b.unreadable(t)
			set(b, false)
			b.readable(t) // at once: the failure was not cached
			set(b, true)
			b.readable(t) // and a good answer is used while it lasts
			if n := strings.Count(b.log.String(), b.id.String()); n != 1 {
				t.Errorf("the book is named in %d log lines, want 1: %s", n, b.log)
			}
		})
	}
}

func TestFollowedRead_MirrorStaysReadOnly(t *testing.T) {
	b := newFollowedBook(t)
	for id, row := range b.cf.follower.feds.rows {
		if row.VaultID == b.id {
			row.Mode = ModeMirror
			b.cf.follower.feds.rows[id] = row
		}
	}
	b.feds.fail = true
	if role, err := b.resolver.RoleForUser(context.Background(), b.id, b.bob); err == nil {
		t.Fatalf("role %q with %v", role.Name, role.Capabilities)
	}
	b.feds.fail = false
	role, err := b.resolver.RoleForUser(context.Background(), b.id, b.bob)
	if err != nil || !role.MirrorReadOnly || role.Capabilities.Has(domain.CapNoteEdit) {
		t.Fatalf("role %+v, err %v", role, err)
	}
}

// A fresh join has no document yet: local membership answers, as before.
func TestFollowedRead_FreshJoinIsNotAFailure(t *testing.T) {
	b := newFollowedBook(t)
	delete(b.cf.followerRepl.rows, b.id)
	role, err := b.resolver.RoleForUser(context.Background(), b.id, b.carol)
	if err != nil || role.Name != "LocalAdmin" {
		t.Fatalf("role %q, err %v", role.Name, err)
	}
	if b.log.Len() != 0 {
		t.Errorf("logged: %s", b.log)
	}
}

// Home sends its document at every opening, with the same seq when nothing
// changed: that repairs a stored one this server cannot read.
func TestFollowedRead_HomeRepairsABrokenDocument(t *testing.T) {
	b := newFollowedBook(t)
	row := b.cf.followerRepl.rows[b.id]
	row.state = []byte(`{"seq": 1, "members": "not a list"}`)
	b.cf.followerRepl.rows[b.id] = row
	b.unreadable(t)
	b.apply(t)
	b.readable(t)
}
