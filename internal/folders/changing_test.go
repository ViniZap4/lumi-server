package folders

import (
	"context"
	"testing"

	"github.com/google/uuid"
)

type sliceRules struct {
	RuleSource
	rules  []*Rule
	loaded func()
}

func (s *sliceRules) LoadRules(context.Context, uuid.UUID) ([]*Rule, error) {
	out := s.rules
	if s.loaded != nil {
		s.loaded()
	}
	return out, nil
}

// While the rules are written nobody is answered from the cache, and a list
// read before the commit is not kept after it.
func TestRules_NoneOfBeforeAfterAChange(t *testing.T) {
	ctx, vault := context.Background(), uuid.New()
	was, now := []*Rule{{PrefixFold: "rh/"}}, []*Rule{{PrefixFold: "pessoas/"}}
	store := &sliceRules{rules: was}
	svc := NewService(store, failingAccess{})
	want := func(when string, rules []*Rule) {
		t.Helper()
		if got, err := svc.Rules(ctx, vault); err != nil || got[0] != rules[0] {
			t.Fatalf("%s: %v, %v", when, got, err)
		}
	}
	want("before", was)
	done := svc.Changing(vault)
	want("not committed", was)
	store.rules = now
	want("committed", now)
	store.rules = was
	store.loaded = func() { // the change ends while a list is on its way
		store.loaded, store.rules = nil, now
		done()
	}
	want("in flight", was)
	want("after", now)
	store.rules = was
	want("cached again", now)
}
